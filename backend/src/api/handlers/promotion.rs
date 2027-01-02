//! Artifact promotion handlers.
//!
//! Handles promotion of artifacts from staging repositories to release repositories.

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::dto::Pagination;
use crate::api::handlers::repositories::{
    require_config_visible, require_repo_access, require_repo_admin, require_repo_write_access,
    require_visible, require_visible_for_action,
};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::quality::{QualityGateEvaluation, QualityGateViolation};
use crate::models::repository::{Repository, RepositoryType, RepositoryVisibility};
use crate::models::sbom::PolicyAction;
use crate::services::audit_service::{
    audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
};
use crate::services::promotion_policy_service::PromotionPolicyService;
use crate::services::quality_check_service::QualityCheckService;
use crate::services::quarantine_service::{enforce_hold_gate_rows, GateRow};
use crate::services::repository_service::RepositoryService;

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/repositories/:key/promote", post(promote_artifacts_bulk))
        .route(
            "/repositories/:key/artifacts/:artifact_id/promote",
            post(promote_artifact),
        )
        .route(
            "/repositories/:key/artifacts/:artifact_id/reject",
            post(reject_artifact),
        )
        .route(
            "/repositories/:key/promotion-history",
            get(promotion_history),
        )
        .route(
            "/repositories/:key/release-target",
            get(get_release_target).put(set_release_target),
        )
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PromoteArtifactRequest {
    /// Target release repository key. When omitted, the staging repository's
    /// linked release target (from `repository_config`) is used instead.
    pub target_repository: Option<String>,
    #[serde(default)]
    pub skip_policy_check: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkPromoteRequest {
    /// Target release repository key. When omitted, the staging repository's
    /// linked release target (from `repository_config`) is used instead.
    pub target_repository: Option<String>,
    pub artifact_ids: Vec<Uuid>,
    #[serde(default)]
    pub skip_policy_check: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionResponse {
    pub promoted: bool,
    pub source: String,
    pub target: String,
    pub promotion_id: Option<Uuid>,
    pub policy_violations: Vec<PolicyViolation>,
    pub message: Option<String>,
    /// Every gate rule the promotion was evaluated against, passed or not,
    /// with the reason: `[{"rule","passed","reason"}]`. Empty when the policy
    /// check was skipped or never reached.
    pub gate_results: Vec<GateResult>,
    /// What followed the bytes into the target. Null when nothing was copied.
    pub scan_state: Option<PromotionScanState>,
}

/// What a promotion carried into the target (#5153).
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct PromotionScanState {
    /// Whether the source's scan verdict was copied. If not, the target sees an
    /// unscanned artifact, and a target policy with `block_unscanned` refuses it.
    pub verdict_carried: bool,
    /// Why not, when it was not.
    pub verdict_not_carried_reason: Option<String>,
    pub acknowledgements_carried: usize,
    /// Decisions the promoter could not carry: the finding is open in the target.
    pub acknowledgements_left_behind: usize,
    /// Whether a scan of the copy, arriving without a verdict, was started or
    /// queued in the target because the target scans uploads (#7403)
    pub scan_queued: bool,
}

pub use crate::services::promotion_policy_service::GateResult;

/// Failing per-pair promotion rules as failed [`GateResult`]s.
fn rule_failures_to_gate_results(
    failing: &[crate::services::promotion_rule_service::RuleEvaluationResult],
) -> Vec<GateResult> {
    failing
        .iter()
        .map(|e| GateResult {
            rule: e.rule_name.clone(),
            passed: false,
            reason: e.violations.join("; "),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PolicyViolation {
    pub rule: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BulkPromotionResponse {
    pub total: usize,
    pub promoted: usize,
    pub failed: usize,
    pub results: Vec<PromotionResponse>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RejectArtifactRequest {
    pub reason: String,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RejectionResponse {
    pub rejected: bool,
    pub artifact_id: Uuid,
    pub source: String,
    pub reason: String,
    pub rejection_id: Uuid,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PromotionHistoryQuery {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub artifact_id: Option<Uuid>,
    pub status: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionHistoryEntry {
    pub id: Uuid,
    pub artifact_id: Uuid,
    pub artifact_path: String,
    /// Key of the repository the artifact was promoted (or rejected) from.
    /// Empty when that repository was deleted or the caller cannot read it.
    pub source_repo_key: String,
    /// Key of the repository the artifact was promoted into. Empty when that
    /// repository was deleted or the caller cannot read it.
    pub target_repo_key: String,
    pub status: String,
    pub rejection_reason: Option<String>,
    pub promoted_by: Option<Uuid>,
    pub promoted_by_username: Option<String>,
    /// Null when the caller cannot read the target repository, for which it
    /// was evaluated. On a rejection, `rejected_checksum_sha256` names the
    /// content that was rejected.
    #[schema(value_type = Option<Object>)]
    pub policy_result: Option<serde_json::Value>,
    pub notes: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionHistoryResponse {
    pub items: Vec<PromotionHistoryEntry>,
    pub pagination: Pagination,
}

/// Validate that source is staging and target is local, with matching formats.
///
/// The staging-source check is split out so that the promotion handler can
/// evaluate quality gates and policies BEFORE rejecting on shape grounds.
/// Quality-gate violations carry more diagnostic value than the staging shape
/// error, so the handler must surface them first when both apply (see #1376).
pub fn validate_promotion_repos(
    source: &crate::models::repository::Repository,
    target: &crate::models::repository::Repository,
) -> Result<()> {
    validate_promotion_source_is_staging(source)?;
    validate_promotion_target_and_format(source, target)
}

/// Verify that the promotion source repository is a hosted repository
/// (`Local` or `Staging`).
///
/// Split from `validate_promotion_repos` so the source-shape check can be
/// deferred until after quality-gate evaluation in the promotion handler
/// (#1376).
///
/// # Why hosted, not staging-only (#1376 / B12)
///
/// The promotion source only needs to be a repository that physically stores
/// artifacts so the bytes can be copied into the release repository. Both
/// `Local` and `Staging` are hosted ([`RepositoryType::is_hosted`]); `Remote`
/// (proxy) and `Virtual` (aggregate) repositories do not own artifact bytes
/// and cannot be a promotion source.
///
/// The earlier staging-only restriction caused the release-gate
/// `quality-gate-blocks-upload` suite to fail its "promotion succeeds after
/// gate loosened" assertion: that suite promotes from a `Local` source, so
/// once the gate stopped blocking, the promotion 400'd on the staging-shape
/// check instead of succeeding. Quality-gate enforcement, not a hard
/// staging-type requirement, is the policy that governs whether a promotion
/// is allowed; the source-shape check only rejects repositories that have no
/// bytes to promote.
pub fn validate_promotion_source_is_staging(
    source: &crate::models::repository::Repository,
) -> Result<()> {
    if !source.repo_type.is_hosted() {
        return Err(AppError::Validation(format!(
            "Source repository must be a hosted (local or staging) repository, got {:?}",
            source.repo_type
        )));
    }
    Ok(())
}

/// Verify the target is a local repository and that the formats match.
///
/// Split from `validate_promotion_repos` so the handler can run gate
/// evaluation between the source-staging check and these target-shape checks
/// when needed.
pub fn validate_promotion_target_and_format(
    source: &crate::models::repository::Repository,
    target: &crate::models::repository::Repository,
) -> Result<()> {
    if target.repo_type != RepositoryType::Local {
        return Err(AppError::Validation(
            "Target repository must be a local (release) repository".to_string(),
        ));
    }
    if source.format != target.format {
        return Err(AppError::Validation(format!(
            "Repository format mismatch: source is {:?}, target is {:?}",
            source.format, target.format
        )));
    }
    Ok(())
}

/// The per-item error of a bulk promotion whose copy failed. A disk-threshold
/// refusal (#5191) names its code, so the item reads as refused for disk
/// rather than as an internal error, and the rest of the batch goes on.
fn bulk_copy_failure_message(e: &AppError) -> String {
    match e {
        AppError::QuotaRefused(refusal) => format!("{} ({})", refusal.message, refusal.code()),
        e => crate::api::handlers::internal_err_message("Failed to copy artifact", e).to_string(),
    }
}

/// Copy an artifact body from `source` storage to `target` storage by streaming
/// rather than buffering the whole object in memory (#1608, Core Invariant ①).
///
/// Promotion resolves the source and target backends independently, so the two
/// `StorageBackend` handles can be different backends (e.g. a filesystem staging
/// repo promoted to an S3 release repo). [`StorageBackend::copy`] only operates
/// within a single backend, so it cannot be used here; instead we tee the
/// `get_stream` from the source directly into `put_stream` on the target. Peak
/// memory therefore stays O(chunk) regardless of artifact size, which is what
/// prevents an OOM on multi-GB cross-backend promotions.
///
/// A missing source key surfaces as [`AppError::NotFound`] from `get_stream`,
/// matching the storage NotFound contract (#1016). Returns the
/// [`PutStreamResult`](crate::storage::PutStreamResult) so callers can verify
/// the streamed digest/byte count if desired.
pub async fn stream_copy_artifact(
    source: &dyn crate::storage::StorageBackend,
    target: &dyn crate::storage::StorageBackend,
    storage_key: &str,
) -> Result<crate::storage::PutStreamResult> {
    // A promotion writes the bytes again: refused at the disk block
    // threshold (#5191), as an OCI promotion's copy is.
    if let Some(refusal) = crate::services::quota::disk::refusal(None) {
        return Err(AppError::QuotaRefused(Box::new(refusal)));
    }
    let stream = source.get_stream(storage_key).await?;
    target.put_stream(storage_key, stream).await
}

/// Outcome of a single quality-gate evaluation, used by `promote_artifact` to
/// drive both the block (409) and warn (attach-to-response) branches from one
/// underlying DB query.
///
/// `evaluate_quality_gate` is the most expensive call in the promotion path
/// (it joins `quality_gates`, `artifact_health_scores`, and a handful of
/// related rows). Calling it twice for the same request opens a TOCTOU window
/// where a gate flips between calls and the second call observes a different
/// state than the first. We collapse both branches onto a single evaluation by
/// folding the raw `QualityGateEvaluation` into this three-state outcome up
/// front, then matching on it.
///
/// `NotEvaluated` covers the non-fatal cases where skipping the gate is the
/// documented behaviour:
///   * `skip_policy_check = true` in the request (the admin break-glass
///     override, #4203)
///   * `quality_check_service` is not wired into application state
///   * the applicable gate has `enforce_on_promotion` off
///   * the repository has no enabled gate, or the artifact has no health
///     score yet (the `AppError::NotFound` defaults, #4156)
///
/// A GENUINE evaluation failure (a database error, say) is none of those:
/// downgrading it to `NotEvaluated` promoted the artifact without the gate
/// having run — a fail-open (#4204). `evaluate_gate_once` now returns it as
/// `Err` and both promote routes refuse the promotion for that artifact.
#[derive(Debug, Clone)]
pub enum GateOutcome {
    /// Gate evaluation says this promotion must be rejected. The handler
    /// surfaces this as `AppError::Conflict` -> HTTP 409 with the gate name,
    /// health score and grade, and violation count.
    Block(QualityGateEvaluation),
    /// Gate evaluation produced violations but the gate is configured to
    /// `warn` (or anything other than `block`). The promotion proceeds and
    /// the violations are attached to the response payload.
    Warn(Vec<QualityGateViolation>),
    /// No actionable gate state: either the gate passed, or the evaluation
    /// was legitimately skipped (caller opt-out, service not wired, or one
    /// of the `AppError::NotFound` "nothing to evaluate" defaults).
    NotEvaluated,
}

/// Evaluate the quality gate for `(artifact_id, repository_id)` exactly once
/// per promotion request and reduce the result to a `GateOutcome`.
///
/// Skips evaluation when the caller passed `skip_policy_check = true` or when
/// `quality_check_service` is not wired into application state. The two
/// `AppError::NotFound` defaults (no enabled gate for the repository, no
/// health score for the artifact) are logged at debug and downgraded to
/// `NotEvaluated`: promotions on an ungated repository are the common case,
/// not an error (#4156).
///
/// Any OTHER evaluation error is returned as `Err` and fails the promotion
/// closed (#4204): a gate that could not be evaluated must not silently
/// promote. The single route maps the error to a retryable 503; the bulk
/// route fails just that item.
///
/// Returning a single owned outcome here is what lets the handler avoid the
/// double-evaluation pattern that existed before (#1382 review): the same
/// underlying DB read powers both the block path and the warn path.
pub async fn evaluate_gate_once(
    quality_check_service: Option<&QualityCheckService>,
    artifact_id: Uuid,
    repository_id: Uuid,
    skip_policy_check: bool,
) -> Result<GateOutcome> {
    if skip_policy_check {
        return Ok(GateOutcome::NotEvaluated);
    }
    let Some(qc) = quality_check_service else {
        return Ok(GateOutcome::NotEvaluated);
    };
    match qc
        .evaluate_quality_gate_for_promotion(artifact_id, repository_id)
        .await
    {
        Ok(Some(eval)) => Ok(classify_gate_evaluation(eval)),
        Ok(None) => Ok(GateOutcome::NotEvaluated),
        Err(e) if gate_error_is_no_op(&e) => {
            tracing::debug!(
                "Quality gate not evaluated for artifact {}: {}",
                artifact_id,
                e
            );
            Ok(GateOutcome::NotEvaluated)
        }
        Err(e) => {
            tracing::warn!(
                "Quality gate evaluation failed for artifact {}: {}",
                artifact_id,
                e
            );
            Err(e)
        }
    }
}

/// Is this evaluation error the normal "nothing to evaluate" state rather than
/// a genuine failure?
///
/// `evaluate_quality_gate` returns `AppError::NotFound` for the two default
/// states: the repository has no enabled quality gate, and the artifact has no
/// health score yet. Neither is an error, so logging them at WARN made every
/// successful promotion on an ungated repository look like a failure to
/// log-based alerting (#4156). Matching on the variant rather than on the
/// message keeps the classification stable if the wording changes. Anything
/// else (a database error, say) is a real evaluation failure and propagates
/// out of [`evaluate_gate_once`] as `Err` (#4204).
fn gate_error_is_no_op(err: &AppError) -> bool {
    matches!(err, AppError::NotFound(_))
}

/// Pure classifier from `QualityGateEvaluation` to `GateOutcome`.
///
/// Split out so that the block / warn / pass decision can be unit tested
/// without spinning up a `QualityCheckService` or a database. The classifier
/// pins the contract that "gate failed AND action == 'block'" maps to Block,
/// "gate failed AND action != 'block'" maps to Warn, anything else passes.
pub fn classify_gate_evaluation(eval: QualityGateEvaluation) -> GateOutcome {
    if eval.passed {
        return GateOutcome::NotEvaluated;
    }
    if eval.action == "block" {
        return GateOutcome::Block(eval);
    }
    GateOutcome::Warn(eval.violations)
}

/// Render a `GateOutcome::Block` payload as `AppError::Conflict` (HTTP 409).
///
/// Centralised so the handler doesn't carry the format string and the message
/// shape is asserted by a single unit test rather than duplicated.
pub fn gate_block_error(eval: &QualityGateEvaluation) -> AppError {
    AppError::Conflict(gate_block_message(eval))
}

/// The `promotion_history.policy_result` document for a completed policy
/// evaluation, shared by the single and bulk paths so the same artifact leaves
/// the same audit record whichever route promoted it (#3977).
fn build_policy_result_json(
    eval_result: &crate::services::promotion_policy_service::PolicyEvaluationResult,
) -> serde_json::Value {
    serde_json::json!({
        "passed": eval_result.passed,
        "action": format!("{:?}", eval_result.action).to_lowercase(),
        "violations": eval_result.violations,
        "cve_summary": eval_result.cve_summary,
        "license_summary": eval_result.license_summary,
    })
}

/// The `promotion_history.policy_result` document written when an admin used
/// the `skip_policy_check` override (#4203): the override must be visible in
/// the audit trail rather than indistinguishable from a policy that ran and
/// passed. Shared by the single and bulk paths so the marker cannot drift.
fn skipped_policy_result_json() -> serde_json::Value {
    serde_json::json!({
        "passed": true,
        "violations": [],
        "policy_check_skipped": true,
    })
}

/// The gate-block message, shared by the single path (which renders it as a
/// `409`) and the bulk path (which renders it as that item's failure reason).
/// One format string so the two surfaces cannot drift.
pub fn gate_block_message(eval: &QualityGateEvaluation) -> String {
    format!(
        "Promotion blocked by quality gate '{}' (health score: {}, grade: {}, violations: {})",
        eval.gate_name,
        eval.health_score
            .map_or_else(|| "unrated".to_string(), |s| s.to_string()),
        eval.health_grade.as_deref().unwrap_or("unrated"),
        eval.violations.len(),
    )
}

/// Look up the linked release repository key for a staging repository.
///
/// Reads the `release_repository_id` value from the `repository_config` table,
/// then resolves it to a repository key. Returns `None` when no link is configured.
pub async fn resolve_release_target_key(
    db: &sqlx::PgPool,
    staging_repo_id: Uuid,
) -> Result<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = 'release_repository_id'",
    )
    .bind(staging_repo_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let release_id_str = match row {
        Some((v,)) => v,
        None => return Ok(None),
    };

    let release_id: Uuid = release_id_str.parse().map_err(|_| {
        AppError::Internal(format!(
            "Invalid UUID in release_repository_id config: {}",
            release_id_str
        ))
    })?;

    let key: Option<(String,)> = sqlx::query_as("SELECT key FROM repositories WHERE id = $1")
        .bind(release_id)
        .fetch_optional(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(key.map(|(k,)| k))
}

/// Determine the effective target repository key for a promotion.
///
/// If the caller supplied an explicit target, it is used directly. Otherwise the
/// linked release target from `repository_config` is used. Returns an error when
/// neither is available.
async fn resolve_effective_target(
    db: &sqlx::PgPool,
    explicit_target: Option<&str>,
    staging_repo_id: Uuid,
) -> Result<String> {
    if let Some(target) = explicit_target {
        return Ok(target.to_string());
    }

    resolve_release_target_key(db, staging_repo_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation(
                "No target_repository specified and no linked release repository configured \
                 for this staging repository. Set a release target via PATCH /api/v1/repositories/{key} \
                 with the release_repository_key field, or provide target_repository in the request."
                    .to_string(),
            )
        })
}

/// Validate that the explicit promotion target matches the staging repository's
/// linked release target, if one is configured.
///
/// When a staging repository has a linked release repository, promotions to any
/// other repository are rejected. The refusal names the linked repository only
/// to a caller who could read it, as `GET .../release-target` does
/// (GHSA-v5vh-rj82-h9p9).
async fn enforce_release_target_link(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    staging_repo_id: Uuid,
    actual_target_key: &str,
) -> Result<()> {
    if let Some(linked_key) = resolve_release_target_key(db, staging_repo_id).await? {
        if linked_key != actual_target_key {
            let linked: Option<(Uuid, RepositoryVisibility)> =
                sqlx::query_as("SELECT id, visibility FROM repositories WHERE key = $1")
                    .bind(&linked_key)
                    .fetch_optional(db)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
            let nameable = match linked {
                Some((id, visibility)) => {
                    auth.can_access_repo(id)
                        && super::last_promotion::readable_repo_ids(
                            db,
                            [(id, visibility)],
                            Some(auth),
                        )
                        .await
                        .contains(&id)
                }
                None => false,
            };
            return Err(AppError::Validation(release_link_mismatch(
                nameable.then_some(linked_key.as_str()),
                actual_target_key,
            )));
        }
    }
    Ok(())
}

/// The refusal for a promotion that names a target other than the linked
/// release repository. `linked_key` is `None` when the caller may not learn it.
fn release_link_mismatch(linked_key: Option<&str>, actual_target_key: &str) -> String {
    match linked_key {
        Some(linked) => format!(
            "This staging repository is linked to release repository '{}'. \
             Promotion to '{}' is not allowed.",
            linked, actual_target_key,
        ),
        None => format!(
            "This staging repository is linked to a release repository. \
             Promotion to '{}' is not allowed.",
            actual_target_key,
        ),
    }
}

/// Promotion and rejection require an admin or an admin-granted scope on an
/// API token or scoped JWT (including device sessions). Tenant and approval
/// checks apply independently.
fn ensure_promotion_authorized(auth: &AuthExtension) -> Result<()> {
    // `has_scope` alone also passes unscoped sessions, which have no explicit grant.
    let has_promote_scope = auth.scopes.is_some() && auth.has_scope("promote:artifacts");
    if !auth.is_admin && !has_promote_scope {
        return Err(AppError::Authorization(
            "Only admins or tokens with the 'promote:artifacts' scope can promote artifacts"
                .to_string(),
        ));
    }
    Ok(())
}

/// `skip_policy_check` is a break-glass ADMIN override (#4203): one flag
/// switches off the quality gate, the CVE/licence policy and the promotion
/// rules together, so honouring it for any caller holding `promote:artifacts`
/// would hand every scoped CI token a standing policy bypass. A non-admin
/// caller that sets the flag is refused with 403 naming it — failing loudly
/// beats silently evaluating anyway, because the caller passed the flag
/// believing the checks did not run and must not be allowed to keep that
/// belief while they did.
///
/// Pure so the allow/deny decision is unit-testable without a database;
/// enforced for both promote routes inside [`authorize_and_resolve_promotion`].
fn ensure_skip_policy_check_authorized(is_admin: bool, skip_policy_check: bool) -> Result<()> {
    if skip_policy_check && !is_admin {
        return Err(AppError::Authorization(
            "skip_policy_check is an admin-only override; remove the flag or promote as an admin"
                .to_string(),
        ));
    }
    Ok(())
}

/// Pure tenant-ownership decision for one repository in a promotion.
///
/// A promotion crosses a tenant boundary when the caller is authorized for one
/// tenant's repositories but names another tenant's repository as the source or
/// target. The codebase models tenancy as per-repository role-assignment
/// membership (see [`RepositoryService::user_can_access_repo`] and the
/// `require_repo_write_access` write gate): a caller "owns" a private repo only
/// if they hold a role assignment scoped to it (direct) or a global,
/// NULL-scoped assignment (the genuine super-admin seeded in migration 002).
///
/// Unlike `require_repo_write_access`, this check does NOT blanket-bypass on the
/// global `is_admin` flag. The `is_admin` boolean is a capability flag, not a
/// tenant identity: in a multi-tenant deployment each tenant has admin-capable
/// principals, and the cross-tenant promote-injection finding (campaign-#4
/// systemic authz pattern) was reproduced by exactly such a principal promoting
/// a corp artifact into a globex repository. Defense-in-depth therefore demands
/// the tenant-ownership check be enforced independent of the admin flag: a
/// genuine super-admin still passes via their NULL-scoped grant, while a
/// tenant-scoped admin is rejected for a repository in a tenant they do not own.
///
/// A public repository can be read by anyone, so it passes as a SOURCE. It does
/// not pass as a target (GHSA-gj2p-hv3v-g2cr): the promotion writes into it,
/// and being public says who may read a repository, not who may publish to it.
/// Callers pass `repo_is_public` as `true` only for a public source.
///
/// A public target therefore takes exactly the check a private one does, and
/// nothing beyond it. That holds for an admin too: an unrestricted admin
/// (session or token) passes into a public target exactly where it would pass
/// into a private one, that is with a grant on it (creating a repository gives
/// its creator one) or a global role assignment. The bootstrap and SSO admins
/// hold no global role assignment, so they need such a grant on a target they
/// did not create, public or private alike. A tenant-bound admin cannot be told
/// apart from them by anything but its grants, which is why no admin bypass
/// exists here.
///
/// Split out as a pure boolean so the allow/deny decision is unit-testable
/// without a database; the DB lookup lives in [`require_promotion_tenant_access`].
fn promotion_tenant_access_allowed(repo_is_public: bool, has_repo_grant: bool) -> bool {
    repo_is_public || has_repo_grant
}

/// Enforce tenant ownership on BOTH the source and target repositories of a
/// promotion before any copy/insert happens.
///
/// Rejects cross-tenant promotion (e.g. a corp-tenant artifact promoted into a
/// globex-tenant repository) with HTTP 403. Applied to every promote path —
/// single, bulk, and the approval-execute path — so the governance workflow
/// cannot be used to launder an artifact across the tenant boundary.
///
/// The denial is an `Authorization` error (403) rather than `NotFound` because
/// the caller, being admin-capable, already proved knowledge of the repository
/// keys via the source/target lookups; the 403 names which repository is out of
/// the caller's tenant so legitimate operators get an actionable message.
pub(crate) async fn require_promotion_tenant_access(
    repo_service: &RepositoryService,
    user_id: Uuid,
    source: &crate::models::repository::Repository,
    target: &crate::models::repository::Repository,
) -> Result<()> {
    for (repo, is_target) in [(source, false), (target, true)] {
        // TENANT-GATE-ONLY (#3331). The question here is literally tenant
        // OWNERSHIP — "is this repository in a tenant this principal holds" —
        // asked of the source and target of a promotion, and deliberately
        // enforced independently of the `is_admin` capability flag (see this
        // function's doc comment). It is not a capability check, so it carries
        // no action: the promote capability itself is gated separately by the
        // admin / `promote:artifacts` scope check above.
        let has_grant = repo_service
            .user_can_access_repo(
                repo.id,
                user_id,
                crate::services::repository_service::RepoAccess::TenantOnly,
            )
            .await?;
        // GHSA-gj2p-hv3v-g2cr: a public TARGET still takes a grant. It used
        // to pass like a public source, so an admin-capable principal bound to
        // one tenant's staging repository could publish into any public
        // repository of the instance.
        if !promotion_tenant_access_allowed(repo.is_public && !is_target, has_grant) {
            return Err(AppError::Authorization(format!(
                "You are not authorized to promote into the '{}' repository's tenant",
                repo.key
            )));
        }
    }
    Ok(())
}

/// The repositories and identifiers both promotion endpoints resolve before
/// they can do anything: the authorization check, the source repository, the
/// effective target key and the target repository.
struct PromotionEndpoints {
    repo_service: RepositoryService,
    source_repo: crate::models::repository::Repository,
    target_key: String,
    target_repo: crate::models::repository::Repository,
}

/// The token-scope half of every promotion decision (GHSA-v5vh-rj82-h9p9).
///
/// A promotion reads from one repository and writes into another, so a
/// repository-restricted credential must name BOTH. The capability check and
/// the tenant gate ([`require_promotion_tenant_access`]) answer what the
/// token's OWNER may do, and pass a public repository outright; neither looks
/// at the credential's allowlist. Unrestricted tokens and sessions pass.
pub(crate) fn require_token_scope_for_pair(
    auth: &AuthExtension,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
) -> Result<()> {
    require_repo_access(auth, source_repo_id)?;
    require_repo_access(auth, target_repo_id)
}

/// The token-scope check for a repository the caller named BY KEY
/// (GHSA-v5vh-rj82-h9p9): outside a restricted token's allowlist it answers
/// exactly like a key that does not exist, so the token cannot test which
/// keys exist. The id-addressed routes (approvals, rules) keep the 403 of
/// [`require_token_scope_for_pair`].
pub(crate) fn require_repo_in_scope_or_missing(auth: &AuthExtension, repo_id: Uuid) -> Result<()> {
    if auth.can_access_repo(repo_id) {
        Ok(())
    } else {
        Err(AppError::NotFound(
            crate::api::handlers::repositories::REPOSITORY_NOT_FOUND.to_string(),
        ))
    }
}

/// Resolve the release repository a staging repository is being linked to,
/// for `PUT /promotion/repositories/{key}/release-target` and
/// `PATCH /repositories/{key}` (`release_repository_key`). A key that does
/// not exist, one the caller cannot read, and one outside a restricted
/// token's allowlist all give the same answer, so the link cannot probe for
/// keys (GHSA-v5vh-rj82-h9p9).
pub(crate) async fn resolve_linkable_release_repo(
    repo_service: &RepositoryService,
    auth: &AuthExtension,
    release_key: &str,
) -> Result<crate::models::repository::Repository> {
    let not_found =
        || AppError::Validation(format!("Release repository '{}' not found", release_key));
    let release_repo = repo_service
        .get_by_key(release_key)
        .await
        .map_err(|_| not_found())?;
    require_config_visible(&release_repo, &Some(auth.clone()), repo_service)
        .await
        .map_err(|e| match e {
            AppError::NotFound(_) => not_found(),
            other => other,
        })?;
    // The visibility check passes a public repository for any token.
    if !auth.can_access_repo(release_repo.id) {
        return Err(not_found());
    }
    Ok(release_repo)
}

/// Authorize the caller and resolve the source/target repositories for a
/// promotion request.
///
/// `promote_artifact` and `promote_artifacts_bulk` opened with a byte-identical
/// prologue; sharing it keeps the two endpoints from drifting on the
/// authorization rule or on target resolution. Deliberately stops at the
/// resolved repositories: the two endpoints order the shape check
/// (`validate_promotion_repos`) and the tenant gate differently on purpose —
/// the single-artifact path defers the shape check until after quality-gate
/// evaluation so a violating artifact cannot be masked by a 400 (#1376) — so
/// neither check is folded in here.
async fn authorize_and_resolve_promotion(
    state: &SharedState,
    auth: &AuthExtension,
    repo_key: &str,
    requested_target: Option<&str>,
    skip_policy_check: bool,
) -> Result<PromotionEndpoints> {
    ensure_promotion_authorized(auth)?;
    // The break-glass override is admin-only (#4203): checked at the shared
    // choke point so neither the single nor the bulk route can forget it.
    ensure_skip_policy_check_authorized(auth.is_admin, skip_policy_check)?;

    let repo_service = RepositoryService::new(state.db.clone());

    let source_repo = repo_service.get_by_key(repo_key).await?;
    // Before the release link is read, so neither its target nor the 400 of
    // `enforce_release_target_link` can describe an out-of-scope source.
    require_repo_in_scope_or_missing(auth, source_repo.id)?;
    // GHSA-gj2p-hv3v-g2cr: a promotion copies the source's bytes out, so the
    // caller must be able to read it, and one who cannot gets the missing-key
    // 404 before anything below describes the repository (the release-link
    // 400s, the shape check's 400, the tenant gate's 403 naming the key).
    // `promote:artifacts` stands in for `read:artifacts`, as on rejection.
    require_visible_for_action(
        &source_repo,
        &Some(auth.clone()),
        &repo_service,
        "promote:artifacts",
    )
    .await?;

    // Resolve the target: explicit request field, or linked release repo from config.
    let target_key = resolve_effective_target(&state.db, requested_target, source_repo.id).await?;

    // When a release link is configured, reject promotions to any other repo.
    enforce_release_target_link(&state.db, auth, source_repo.id, &target_key).await?;

    let target_repo = repo_service.get_by_key(&target_key).await?;
    // Explicit or release-linked, before anything is read or written.
    require_repo_in_scope_or_missing(auth, target_repo.id)?;

    Ok(PromotionEndpoints {
        repo_service,
        source_repo,
        target_key,
        target_repo,
    })
}

/// Read a live (not soft-deleted) artifact from the source repository.
///
/// The raw `sqlx` result is returned rather than an `AppError` because the two
/// callers answer a miss differently: the single-artifact endpoint fails the
/// request with 404, the bulk endpoint records a per-item failure and carries
/// on with the rest of the batch.
async fn fetch_source_artifact(
    db: &sqlx::PgPool,
    artifact_id: Uuid,
    source_repo_id: Uuid,
) -> std::result::Result<Option<crate::models::artifact::Artifact>, sqlx::Error> {
    sqlx::query_as!(
        crate::models::artifact::Artifact,
        r#"
        SELECT
            id, repository_id, path, name, version, size_bytes,
            checksum_sha256, checksum_md5, checksum_sha1,
            content_type, storage_key, is_deleted, uploaded_by,
            quarantine_status, quarantine_until,
            created_at, updated_at
        FROM artifacts
        WHERE id = $1 AND repository_id = $2 AND is_deleted = false
        "#,
        artifact_id,
        source_repo_id
    )
    .fetch_optional(db)
    .await
}

/// The source rows a promotion of one artifact answers to for holds: the
/// artifact's own row and, for a Docker/OCI manifest, every live alias (tag
/// or digest path) of every manifest digest the copy carries. A hold on any
/// alias of a manifest holds its bytes under every reference (#5457), and an
/// index's children are copied with it, so each of them must pass too.
#[derive(Debug, Clone)]
pub(crate) struct SourceHoldScope {
    artifact_id: Uuid,
    repository_id: Uuid,
    /// The sha256 of the bytes the promotion read and copies. The row is
    /// recorded only while the source still holds exactly these bytes.
    checksum_sha256: String,
    /// Bare sha256 hex of every manifest digest in scope.
    manifest_hexes: Vec<String>,
    /// The promotion policy gate this promotion ran before the copy, run
    /// again where the copy is recorded; `None` when it was skipped
    /// (`skip_policy_check`).
    promotion_policy: Option<crate::services::promotion_policy_service::PromotionGateContext>,
}

impl SourceHoldScope {
    /// The artifact `artifact_id` at `path` in `repository_id`, whose bytes
    /// hash to `checksum_sha256`. A manifest path brings its own digest in.
    pub(crate) fn new(
        artifact_id: Uuid,
        repository_id: Uuid,
        path: &str,
        checksum_sha256: &str,
    ) -> Self {
        let manifest_hexes = if is_manifest_shaped_path(path) {
            vec![checksum_sha256.trim().to_string()]
        } else {
            Vec::new()
        };
        Self {
            artifact_id,
            repository_id,
            checksum_sha256: checksum_sha256.trim().to_string(),
            manifest_hexes,
            promotion_policy: None,
        }
    }

    /// This scope with the promotion policy gate the promotion ran before
    /// the copy (`None`: it was skipped), so the commit runs it again
    /// ([`refuse_held_source_in_tx`]).
    pub(crate) fn with_promotion_policy(
        mut self,
        gate: Option<crate::services::promotion_policy_service::PromotionGateContext>,
    ) -> Self {
        self.promotion_policy = gate;
        self
    }

    /// This scope with every manifest digest of `image` (the root and the
    /// children an index names) added.
    pub(crate) fn with_image(
        mut self,
        image: Option<&crate::services::oci_promotion::PreparedOciImage>,
    ) -> Self {
        if let Some(image) = image {
            for digest in image.manifest_lock_digests() {
                let hex = digest.split_once(':').map_or(digest.as_str(), |(_, h)| h);
                self.manifest_hexes.push(hex.to_string());
            }
            self.manifest_hexes.sort();
            self.manifest_hexes.dedup();
        }
        self
    }
}

/// Whether `path` has one of the manifest shapes the alias rows are matched
/// on ([`crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql`]):
/// the canonical `v2/<image>/manifests/<reference>` and the source-layout
/// `<image>/<reference>/manifest.json` / `list.manifest.json` rows older
/// imports wrote. A legacy row is one of the manifest's aliases (the download
/// gate holds it with the others), and the startup reindex registers a
/// migrated legacy row, the promoted copy included, so it is pullable.
fn is_manifest_shaped_path(path: &str) -> bool {
    path.ends_with("/manifest.json")
        || path.ends_with("/list.manifest.json")
        || path.contains("/manifests/")
}

/// The rows of a [`SourceHoldScope`], rejected first, then held, so the
/// refusal is the strongest one. A manifest row deleted under a hold counts, as
/// in the download gate (GHSA-x3pm-8w29-7whr).
macro_rules! source_hold_rows_sql {
    () => {
        concat!(
            "SELECT a.id, a.repository_id, a.quarantine_status, a.quarantine_until, \
                    a.checksum_sha256 \
               FROM artifacts a \
              WHERE a.repository_id = $1 AND (a.is_deleted = false OR ",
            crate::services::oci_manifests::trashed_hold_sql!(),
            ") AND (a.id = $2 OR (a.checksum_sha256 = ANY($3::bpchar[]) AND ",
            crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!(),
            ")) ORDER BY CASE a.quarantine_status WHEN 'rejected' THEN 0 \
                     WHEN 'quarantined' THEN 1 ELSE 2 END, a.path"
        )
    };
}

type SourceHoldRow = (
    Uuid,
    Uuid,
    Option<String>,
    Option<chrono::DateTime<chrono::Utc>>,
    String,
);

async fn refuse_held_rows(db: &sqlx::PgPool, rows: &[SourceHoldRow]) -> Result<()> {
    let gate: Vec<GateRow<'_>> = rows
        .iter()
        .map(|(id, repo, status, until, _)| GateRow {
            artifact_id: *id,
            repository_id: *repo,
            quarantine_status: status.as_deref(),
            quarantine_until: *until,
        })
        .collect();
    enforce_hold_gate_rows(db, &gate).await
}

/// Refuse to promote a source artifact its own repository would not let be
/// downloaded, with the download gate's answers: 409 while it is held, 403
/// when it was rejected or the hold is a scan-policy hold
/// ([`enforce_hold_gate`]). Every row of `scope` must pass.
///
/// The promoted copy is inserted with no quarantine columns, so a held or
/// rejected artifact promoted anyway would download normally from the target.
/// `skip_policy_check` does not reach this check: it overrides the promotion
/// policy, not a hold.
///
/// Read before the copy, so a held artifact is refused without writing
/// anything; [`refuse_held_source_in_tx`] reads the rows again where the
/// promoted row is inserted.
pub(crate) async fn refuse_held_source(db: &sqlx::PgPool, scope: &SourceHoldScope) -> Result<()> {
    let rows: Vec<SourceHoldRow> = sqlx::query_as(source_hold_rows_sql!())
        .bind(scope.repository_id)
        .bind(scope.artifact_id)
        .bind(&scope.manifest_hexes)
        .fetch_all(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    refuse_held_rows(db, &rows).await
}

/// [`refuse_held_source`] inside the transaction that inserts the promoted
/// row, reading the source rows `FOR SHARE`: a hold placed after the first
/// check and committed before this read is seen, and one placed after it
/// waits for the promotion to commit (and then holds the source, not the
/// copy it already made).
///
/// The source's own row must also still be live and hold the bytes the
/// promotion copied ([`source_bytes_refusal`]): a source trashed while it
/// was copied (after a rejection, say) returns no row here, and one
/// overwritten in place returns other bytes, and neither is promoted.
///
/// Then the promotion policy the promotion ran before the copy runs again
/// over those bytes (GHSA-3637-345m-6f46): a scan that completed with a
/// finding while the bytes were copied refuses the promotion here, as it
/// would have before the copy. Unless the policy was skipped
/// (`skip_policy_check`), as the pre-copy check was.
pub(crate) async fn refuse_held_source_in_tx(
    conn: &mut sqlx::PgConnection,
    db: &sqlx::PgPool,
    scope: &SourceHoldScope,
) -> Result<()> {
    let rows: Vec<SourceHoldRow> = sqlx::query_as(concat!(source_hold_rows_sql!(), " FOR SHARE"))
        .bind(scope.repository_id)
        .bind(scope.artifact_id)
        .bind(&scope.manifest_hexes)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    if let Some(refusal) = source_bytes_refusal(scope, &rows) {
        return Err(refusal);
    }
    refuse_held_rows(db, &rows).await?;
    if let Some(gate) = scope.promotion_policy {
        let policy = PromotionPolicyService::new(db.clone())
            .evaluate_promotion(scope.artifact_id, scope.repository_id, Some(gate))
            .await?;
        if let Some(refusal) = promotion_policy_refusal_at_commit(&policy) {
            return Err(refusal);
        }
    }
    Ok(())
}

/// The 409 for a promotion whose policy, run again where the copy is
/// recorded, now blocks it (refused on the condition the pre-copy check
/// refuses on); `None` when it still passes or only warns. Pure.
fn promotion_policy_refusal_at_commit(
    policy: &crate::services::promotion_policy_service::PolicyEvaluationResult,
) -> Option<AppError> {
    if policy.passed || policy.action != PolicyAction::Block {
        return None;
    }
    let detail = policy
        .violations
        .iter()
        .map(|v| v.message.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Some(AppError::Conflict(format!(
        "The source artifact's promotion policy refused it while it was being promoted \
         ({detail}). Nothing was promoted."
    )))
}

/// The 409 for a promotion whose source row, read where the copy is
/// recorded, is gone or holds other bytes than the ones copied; `None` when
/// the source row is live and unchanged. Pure, over the rows
/// [`refuse_held_source_in_tx`] read.
fn source_bytes_refusal(scope: &SourceHoldScope, rows: &[SourceHoldRow]) -> Option<AppError> {
    let current = rows
        .iter()
        .find(|(id, ..)| *id == scope.artifact_id)
        .map(|(.., checksum)| checksum.trim());
    match current {
        None => Some(AppError::Conflict(
            "The source artifact was deleted while it was being promoted. \
             Nothing was promoted."
                .to_string(),
        )),
        Some(now) if now != scope.checksum_sha256 => Some(AppError::Conflict(format!(
            "The source artifact changed during the promotion (copied sha256:{}..., \
             now sha256:{}...). Nothing was promoted; promote it again.",
            crate::api::handlers::approval::short_digest(&scope.checksum_sha256),
            crate::api::handlers::approval::short_digest(now)
        ))),
        Some(_) => None,
    }
}

/// [`source_bytes_refusal`] for a source row now holding `now`, for the
/// message-length test in `approval.rs`. Compiled in every test build, as
/// the shard gates are for test modules only; only the handlers-1 build
/// calls it.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn source_bytes_refusal_for_test(
    scope: &SourceHoldScope,
    now: &str,
) -> Option<AppError> {
    source_bytes_refusal(
        scope,
        &[(
            scope.artifact_id,
            scope.repository_id,
            None,
            None,
            now.to_string(),
        )],
    )
}

/// Audit an approval's execution refused by a hold on its source, or because
/// the source was deleted during the copy
/// (`PROMOTION_REFUSED`, as the single and bulk routes record it).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit_hold_refusal(
    state: &SharedState,
    auth: &AuthExtension,
    source_key: &str,
    target_key: &str,
    skip_policy_check: bool,
    artifact_id: Uuid,
    artifact_path: &str,
    error: &AppError,
) {
    let audit = PromotionAudit {
        state,
        auth,
        source_repository: source_key,
        target_repository: target_key,
        skip_policy_check,
        bulk: false,
    };
    let refusal = failed_response(
        build_promotion_source_display(source_key, artifact_path),
        build_promotion_target_display(target_key, artifact_path),
        error.to_string(),
    );
    audit.record(artifact_id, artifact_path, &refusal).await;
}

/// Whether `error` is the download gate's refusal of a held (409) or rejected
/// (403) source, the only `Conflict` / `Authorization` that
/// [`crate::services::oci_promotion::prepare`] returns.
pub(crate) fn is_hold_refusal(error: &AppError) -> bool {
    matches!(error, AppError::Conflict(_) | AppError::Authorization(_))
}

/// Journal the objects a promotion copied into the target storage and then did
/// not record (the insert was refused or failed) as storage GC candidates.
/// The sweep keeps any object something still references after its grace
/// window: the source's own object on a shared backend, or the same bytes a
/// concurrent promotion did record. A delete lease on the key is neither
/// created nor renewed, so a retry is not refused because of this entry. Best
/// effort: a failure is logged.
pub(crate) async fn journal_unrecorded_copy(
    db: &sqlx::PgPool,
    target_repo: &crate::models::repository::Repository,
    storage_key: &str,
    oci_image: Option<&crate::services::oci_promotion::PreparedOciImage>,
) {
    let mut keys = vec![storage_key.to_string()];
    if let Some(image) = oci_image {
        keys.extend(image.storage_keys());
    }
    keys.sort();
    keys.dedup();
    let journalled = async {
        let mut tx = db.begin().await.map_err(AppError::from)?;
        for key in &keys {
            crate::services::artifact_service::record_unrecorded_copy_gc_candidate(
                &mut tx,
                target_repo,
                key,
            )
            .await?;
        }
        tx.commit().await.map_err(AppError::from)
    }
    .await;
    if let Err(e) = journalled {
        tracing::warn!(
            repository_id = %target_repo.id,
            error = %e,
            "failed to journal an unrecorded promotion copy for storage GC"
        );
    }
}

/// Why the target repository cannot take a promotion copy
/// ([`reserve_promotion_target`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetTaken {
    /// A live row already holds the artifact's path.
    Path,
    /// A deleted row at the path holds other bytes that must survive: it
    /// names the object the copy would write, or it is a released version
    /// (`cleanup_soft_deleted_artifact_checked`'s rule).
    TrashedPath,
    /// The path has no row, but a deleted release with other bytes is
    /// reserved there ([`crate::services::release_ledger`]).
    Reserved,
    /// Another row (live or deleted) names the object the copy would write,
    /// with other bytes.
    StorageKey,
    /// The artifact's own storage key has an empty, `.` or `..` segment
    /// (stored before uploads refused those). Storage may drop the segment,
    /// so the copy could land on the object of another row whose key does not
    /// compare equal.
    KeySpelling,
}

impl TargetTaken {
    /// The message of the refusal.
    fn message(self, path: &str, storage_key: &str) -> String {
        match self {
            Self::Path => format!("Artifact already exists in target repository: {}", path),
            Self::TrashedPath => format!(
                "A deleted version with other content is kept in the target repository at {}",
                path
            ),
            Self::Reserved => crate::services::release_ledger::reserved_release_message(path),
            Self::StorageKey => format!(
                "Another artifact in the target repository is stored at {}",
                storage_key
            ),
            Self::KeySpelling => format!(
                "{} is stored under a path with an empty, '.' or '..' segment and cannot be \
                 promoted; publish it again under its plain path",
                path
            ),
        }
    }

    /// The 409 of the single-promote and approval-execute routes.
    pub(crate) fn conflict(self, path: &str, storage_key: &str) -> AppError {
        AppError::Conflict(self.message(path, storage_key))
    }

    /// The per-item failure message of the bulk route.
    fn bulk_message(self, path: &str, storage_key: &str) -> String {
        match self {
            Self::Path => "Artifact already exists in target".to_string(),
            other => other.message(path, storage_key),
        }
    }
}

/// The outcome of [`reserve_promotion_target`].
pub(crate) enum TargetReservation {
    /// The target can take the copy. The transaction holds the target's
    /// publish lock for the object and has purged any deleted row at the
    /// path: write the copy, then record its row in this transaction and
    /// commit it. A rollback restores the deleted row.
    Free(sqlx::Transaction<'static, sqlx::Postgres>),
    /// The target cannot take the copy; nothing was written.
    Taken(TargetTaken),
}

/// How long a promotion waits for the target's publish lock on the object
/// before it answers 503: the holder keeps the lock, and a pooled
/// connection, for its whole copy, so an unbounded wait let concurrent
/// promotions of one object park the pool (the hosted publishes bound theirs
/// the same way).
const PROMOTION_LOCK_WAIT: &str = "10s";

/// The message of the 503 a promotion answers when [`PROMOTION_LOCK_WAIT`]
/// runs out.
pub(crate) const PROMOTION_BUSY_MESSAGE: &str =
    "Another promotion or publish of this artifact is in progress, retry shortly";

/// The `(path taken, deleted row at the path must survive, release reserved
/// at the path, key taken)` decision of [`reserve_promotion_target`], read
/// through `conn`.
async fn target_taken<'e>(
    conn: impl sqlx::PgExecutor<'e>,
    target_repo: &crate::models::repository::Repository,
    path: &str,
    storage_key: &str,
    checksum_sha256: &str,
) -> std::result::Result<Option<TargetTaken>, sqlx::Error> {
    // A deleted version is released unless the path is a format's mutable
    // index file (`cleanup_soft_deleted_artifact_checked`).
    let index =
        crate::services::cache_classifier::is_explicitly_mutable_index(&target_repo.format, path);
    let immutable_path =
        crate::services::cache_classifier::classify_stored(&target_repo.format, path)
            .is_immutable();
    let (path_taken, trashed_kept, reserved, key_taken): (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT \
             EXISTS (SELECT 1 FROM artifacts \
                      WHERE repository_id = $1 AND path = $2 AND is_deleted = false), \
             EXISTS (SELECT 1 FROM artifacts \
                      WHERE repository_id = $1 AND path = $2 AND is_deleted = true \
                        AND LOWER(TRIM(checksum_sha256)) <> LOWER(TRIM($4)) \
                        AND (storage_key = $3 \
                             OR (NOT $6 AND (version IS NOT NULL OR $7)))), \
             EXISTS (SELECT 1 FROM released_artifact_ledger l \
                      WHERE l.repository_id = $1 AND l.path = $2 AND NOT $6 \
                        AND LOWER(TRIM(l.checksum_sha256)) <> LOWER(TRIM($4)) \
                        AND NOT EXISTS (SELECT 1 FROM artifacts a \
                                         WHERE a.repository_id = $1 AND a.path = $2)), \
             EXISTS (SELECT 1 FROM artifacts \
                      WHERE storage_key = $3 \
                        AND NOT (repository_id = $1 AND path = $2) \
                        AND (repository_id = $1 OR NOT $5) \
                        AND LOWER(TRIM(checksum_sha256)) <> LOWER(TRIM($4)))",
    )
    .bind(target_repo.id)
    .bind(path)
    .bind(storage_key)
    .bind(checksum_sha256)
    .bind(crate::storage::registry::backend_is_repo_isolated(
        &target_repo.storage_backend,
    ))
    .bind(index)
    .bind(immutable_path)
    .fetch_one(conn)
    .await?;
    Ok(if path_taken {
        Some(TargetTaken::Path)
    } else if trashed_kept {
        Some(TargetTaken::TrashedPath)
    } else if reserved {
        Some(TargetTaken::Reserved)
    } else if key_taken {
        Some(TargetTaken::StorageKey)
    } else {
        None
    })
}

/// Open the transaction that records a promotion copy, take the target's
/// publish lock for the object the copy writes, and check under that lock
/// that the target can take it (GHSA-6vhh-x2pp-j3q8).
///
/// The copy writes `storage_key` in the TARGET's storage before its row is
/// inserted. On a repo-isolated backend (filesystem) most formats derive the
/// key from the path alone, so the key also names the object of the target's
/// own row at that path: a copy written first, and refused afterwards by the
/// insert, replaced that row's bytes. So the check runs before any write, and
/// the caller holds the lock until the copy's row commits: a concurrent
/// promotion of the same object, or a hosted publish of it where the format
/// takes a publish lock (Maven, npm), waits and then sees the committed row.
///
/// The target cannot take the copy when ([`TargetTaken`]):
/// * a live row holds the path;
/// * a deleted row at the path holds other bytes and either names the same
///   object or is a released version (the rule hosted uploads apply through
///   `cleanup_soft_deleted_artifact_checked`); a deleted row the copy may
///   replace is purged here, in the reserved transaction, so a promotion
///   refused or failed later restores it;
/// * the path has no row and a deleted release with other bytes is reserved
///   there (storage GC may have removed its deleted row since the unlocked
///   checks, GHSA-2f3m-rx6c-qp6f);
/// * the storage key has an empty or dot segment, so it may name an object
///   under a spelling no other row's key compares equal to;
/// * another row, live or deleted, names the object with other bytes: in the
///   target on a repo-isolated backend, anywhere on a shared namespace. The same bytes at the key (content-addressed keys share one
///   object, and the source's own row on a shared backend) do not count:
///   writing them again changes nothing.
///
/// An unlocked read decides the obvious refusals first, so they take no
/// lock. The lock wait is bounded by [`PROMOTION_LOCK_WAIT`]; past it the
/// promotion answers 503 ([`PROMOTION_BUSY_MESSAGE`]). A promotion holds this
/// transaction's connection for the whole copy and may check out a second
/// one meanwhile, so it uses up to two pooled connections.
pub(crate) async fn reserve_promotion_target(
    db: &sqlx::PgPool,
    target_repo: &crate::models::repository::Repository,
    path: &str,
    storage_key: &str,
    checksum_sha256: &str,
) -> Result<TargetReservation> {
    reserve_promotion_target_waiting(
        db,
        target_repo,
        (path, storage_key, checksum_sha256),
        PROMOTION_LOCK_WAIT,
    )
    .await
}

/// [`reserve_promotion_target`] with the lock wait as a parameter.
async fn reserve_promotion_target_waiting(
    db: &sqlx::PgPool,
    target_repo: &crate::models::repository::Repository,
    (path, storage_key, checksum_sha256): (&str, &str, &str),
    lock_wait: &str,
) -> Result<TargetReservation> {
    if crate::services::upload_service::has_empty_or_dot_segment(storage_key) {
        return Ok(TargetReservation::Taken(TargetTaken::KeySpelling));
    }
    if let Some(taken) = target_taken(db, target_repo, path, storage_key, checksum_sha256)
        .await
        .map_err(AppError::from)?
    {
        return Ok(TargetReservation::Taken(taken));
    }
    // Commit the root object's GC candidate independently *before* copying
    // bytes (#6978). A rollback or worker crash must leave it discoverable.
    // Do this before taking the reservation connection. A later refusal can
    // leave a candidate for an absent or referenced key, both safe for the
    // reference-checking sweep. Never create or extend a delete lease.
    let mut journal = db.begin().await.map_err(AppError::from)?;
    crate::services::artifact_service::record_unrecorded_copy_gc_candidate(
        &mut journal,
        target_repo,
        storage_key,
    )
    .await?;
    journal.commit().await.map_err(AppError::from)?;

    let mut tx = db.begin().await.map_err(AppError::from)?;
    let previous_wait: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from)?;
    set_lock_wait(&mut tx, lock_wait).await?;
    super::publish_lock::lock_publish_key(
        &mut tx,
        super::publish_lock::publish_lock_namespace(&target_repo.format),
        target_repo.id,
        &target_repo.storage_backend,
        storage_key,
    )
    .await
    .map_err(|e| {
        // 55P03 lock_not_available: the wait ran past `lock_timeout`.
        if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("55P03") {
            AppError::ServiceUnavailable(PROMOTION_BUSY_MESSAGE.to_string())
        } else {
            AppError::from(e)
        }
    })?;
    set_lock_wait(&mut tx, &previous_wait).await?;
    if let Some(taken) = target_taken(&mut *tx, target_repo, path, storage_key, checksum_sha256)
        .await
        .map_err(AppError::from)?
    {
        return Ok(TargetReservation::Taken(taken));
    }
    sqlx::query("DELETE FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted")
        .bind(target_repo.id)
        .bind(path)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from)?;
    Ok(TargetReservation::Free(tx))
}

/// Set the transaction's `lock_timeout`.
async fn set_lock_wait(conn: &mut sqlx::PgConnection, wait: &str) -> Result<()> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(wait)
        .execute(conn)
        .await
        .map(|_| ())
        .map_err(AppError::from)
}

/// Audit context of one promotion request (#4710): who promoted, between
/// which repositories, and whether the policy check was overridden. Each
/// artifact's outcome is recorded through [`PromotionAudit::record`].
struct PromotionAudit<'a> {
    state: &'a SharedState,
    auth: &'a AuthExtension,
    source_repository: &'a str,
    target_repository: &'a str,
    skip_policy_check: bool,
    bulk: bool,
}

impl PromotionAudit<'_> {
    /// Record `ARTIFACT_PROMOTED` for a promotion, or `PROMOTION_REFUSED` for
    /// a quality-gate, policy or promotion-rule refusal, with a summary of the
    /// gate results (how many rules were evaluated, which ones failed).
    async fn record(&self, artifact_id: Uuid, artifact_path: &str, resp: &PromotionResponse) {
        let action = if resp.promoted {
            AuditAction::ArtifactPromoted
        } else {
            AuditAction::PromotionRefused
        };
        let failed_rules: Vec<&str> = resp
            .gate_results
            .iter()
            .filter(|g| !g.passed)
            .map(|g| g.rule.as_str())
            .collect();
        let details = serde_json::json!({
            "artifact_id": artifact_id,
            "artifact_path": artifact_path,
            "source_repository": self.source_repository,
            "target_repository": self.target_repository,
            "promotion_id": resp.promotion_id,
            "skip_policy_check": self.skip_policy_check,
            "bulk": self.bulk,
            "gate_results": {
                "evaluated": resp.gate_results.len(),
                "failed": failed_rules.len(),
                "failed_rules": failed_rules,
            },
            "policy_violations": resp.policy_violations.len(),
            "message": if resp.promoted { None } else { resp.message.as_deref() },
            "scan_state": resp.scan_state,
        });
        audit_fire_and_forget(
            self.state.db.clone(),
            AuditEntry::for_principal(action, ResourceType::Artifact, self.auth)
                .resource(artifact_id)
                .resource_name(artifact_path)
                .details(details),
        )
        .await;
    }
}

/// The refusal a quality-gate block produces, as a [`PromotionResponse`]
/// (shared by the single route's 409 audit row and the bulk item result).
fn gate_block_refusal(
    source: String,
    target: String,
    eval: &QualityGateEvaluation,
) -> PromotionResponse {
    let message = gate_block_message(eval);
    PromotionResponse {
        gate_results: vec![quality_gate_block_result(&message)],
        ..failed_response(source, target, message)
    }
}

/// The failed `quality-gate` [`GateResult`] a gate block reports.
fn quality_gate_block_result(message: &str) -> GateResult {
    GateResult {
        rule: "quality-gate".to_string(),
        passed: false,
        reason: message.to_string(),
    }
}

fn failed_response(source: String, target: String, message: String) -> PromotionResponse {
    PromotionResponse {
        promoted: false,
        source,
        target,
        promotion_id: None,
        policy_violations: vec![],
        message: Some(message),
        gate_results: vec![],
        scan_state: None,
    }
}

/// Flatten failing promotion-rule evaluations into the [`PolicyViolation`] shape
/// used by the promotion response, tagging each with the rule name. Pure so it is
/// unit-testable without a DB. Returns an empty vec when there are no failing
/// rules.
fn rule_violations_to_policy_violations(
    failing: &[crate::services::promotion_rule_service::RuleEvaluationResult],
) -> Vec<PolicyViolation> {
    failing
        .iter()
        .flat_map(|e| {
            e.violations.iter().map(move |v| PolicyViolation {
                rule: e.rule_name.clone(),
                severity: "high".to_string(),
                message: v.clone(),
            })
        })
        .collect()
}

/// The warnings of promotion rules that passed, as `medium` violations for the
/// response of a promotion they did not refuse (#7692).
fn rule_warnings_to_policy_violations(
    warned: &[crate::services::promotion_rule_service::RuleEvaluationResult],
) -> Vec<PolicyViolation> {
    warned
        .iter()
        .flat_map(|e| {
            e.warnings.iter().map(move |w| PolicyViolation {
                rule: e.rule_name.clone(),
                severity: "medium".to_string(),
                message: w.clone(),
            })
        })
        .collect()
}

/// What the quality gate and the CVE/licence policy decided for one item of a
/// bulk promotion, before its per-pair promotion_rules are checked.
#[derive(Debug)]
enum BulkItemScreening {
    /// The item goes on to the promotion_rules check. `violations` are the
    /// warn-level findings reported if it is promoted; `policy_result` is its
    /// `promotion_history.policy_result` document.
    Proceed {
        violations: Vec<PolicyViolation>,
        policy_result: serde_json::Value,
        /// Every gate rule evaluated for the item, passed or not.
        gate_results: Vec<GateResult>,
    },
    /// The item fails with `message`; the batch continues.
    Refused {
        message: String,
        violations: Vec<PolicyViolation>,
        /// Every gate rule evaluated before the refusal, passed or not, so a
        /// bulk item reports the same per-rule decision a single promotion
        /// does.
        gate_results: Vec<GateResult>,
    },
}

/// Decide one bulk item from its gate outcome and policy evaluation, in the
/// single route's order: gate block, then policy block, then warn-level
/// violations (policy findings first, then gate violations). `policy` is `None`
/// when the policy was not evaluated (`skip_policy_check`, or a gate block),
/// and `Err` carries the already-sanitised evaluation error. Pure so the
/// per-item decision #3977 added is unit-testable without a database.
fn screen_bulk_item(
    gate_outcome: GateOutcome,
    policy: Option<
        std::result::Result<
            crate::services::promotion_policy_service::PolicyEvaluationResult,
            &'static str,
        >,
    >,
) -> BulkItemScreening {
    if let GateOutcome::Block(ref eval) = gate_outcome {
        let message = gate_block_message(eval);
        return BulkItemScreening::Refused {
            gate_results: vec![quality_gate_block_result(&message)],
            message,
            violations: vec![],
        };
    }

    // Recorded in promotion_history exactly as the single path records it:
    // the full evaluation when the policy ran, the empty pass otherwise.
    let mut violations: Vec<PolicyViolation> = vec![];
    let mut policy_result = serde_json::json!({"passed": true, "violations": []});
    let mut gate_results: Vec<GateResult> = vec![];

    match policy {
        None => {}
        Some(Err(e)) => {
            return BulkItemScreening::Refused {
                message: format!("Policy evaluation failed: {}", e),
                violations: vec![],
                gate_results: vec![],
            };
        }
        Some(Ok(eval_result)) => {
            violations = eval_result
                .violations
                .iter()
                .map(|v| PolicyViolation {
                    rule: v.rule.clone(),
                    severity: v.severity.clone(),
                    message: v.message.clone(),
                })
                .collect();
            policy_result = build_policy_result_json(&eval_result);
            gate_results = eval_result.gate_results.clone();
            if !eval_result.passed && eval_result.action == PolicyAction::Block {
                return BulkItemScreening::Refused {
                    message: "Promotion blocked by policy violations".to_string(),
                    violations,
                    gate_results,
                };
            }
        }
    }

    if let GateOutcome::Warn(gate_violations) = gate_outcome {
        violations.extend(gate_violations.into_iter().map(|v| PolicyViolation {
            rule: v.rule,
            severity: "medium".to_string(),
            message: v.message,
        }));
    }

    BulkItemScreening::Proceed {
        violations,
        policy_result,
        gate_results,
    }
}

/// Whether this principal could itself acknowledge a finding in `target_repo_id`.
/// A promotion gate counts a source decision only if it would reach the target, and
/// the carry moves one only for such a promoter, so the two ask the same question.
pub(crate) async fn promoter_may_acknowledge(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    target_repo_id: Uuid,
) -> bool {
    use crate::services::finding_acknowledgements::{AckActor, FindingAcknowledgementService};
    auth.is_admin
        && FindingAcknowledgementService::new(db.clone())
            .authorize_repository(
                &AckActor::new(auth.user_id, auth.access_scope()),
                target_repo_id,
            )
            .await
            .is_ok()
}

/// Give a promoted copy its source's scan verdict and, when the promoter could
/// acknowledge in the target, its acknowledgements (#5153).
///
/// The bytes are already in the target and the promotion is already recorded, so
/// a failure here does not undo it. The carry is one transaction, so a failure
/// leaves the copy with no scan rows and its findings unacknowledged. A copy that
/// gets no verdict, carried or failed, is scanned in the target when the target
/// scans uploads (#7403), and until that scan completes a target policy with
/// `block_unscanned` refuses it
pub(super) async fn carry_scan_state_to_promoted(
    state: &SharedState,
    source_artifact_id: Uuid,
    new_artifact_id: Uuid,
    target_repo_id: Uuid,
    auth: &AuthExtension,
) -> PromotionScanState {
    let mut scan_state = carry_source_scan_state(
        &state.db,
        source_artifact_id,
        new_artifact_id,
        target_repo_id,
        auth,
    )
    .await;
    // A copy with no verdict is unscanned in the target, so it is scanned there
    // the way an upload is (#7403)
    if !scan_state.verdict_carried {
        scan_state.scan_queued =
            crate::services::scanner_service::trigger_scan_of_unscanned_arrival(
                &state.db,
                state.scanner_service.clone(),
                target_repo_id,
                new_artifact_id,
                crate::services::scan_queue::PRIORITY_HOSTED,
            )
            .await;
    }
    scan_state
}

async fn carry_source_scan_state(
    db: &sqlx::PgPool,
    source_artifact_id: Uuid,
    new_artifact_id: Uuid,
    target_repo_id: Uuid,
    auth: &AuthExtension,
) -> PromotionScanState {
    use crate::services::finding_acknowledgements::{
        CarryPrincipal, FindingAcknowledgementService,
    };
    let service = FindingAcknowledgementService::new(db.clone());
    let may_acknowledge = promoter_may_acknowledge(db, auth, target_repo_id).await;
    let principal = CarryPrincipal {
        user_id: auth.user_id,
        may_acknowledge,
    };
    match service
        .carry_to_promoted_artifact(source_artifact_id, new_artifact_id, principal)
        .await
    {
        Ok(outcome) => PromotionScanState {
            verdict_carried: outcome.verdict_carried,
            verdict_not_carried_reason: outcome.verdict_not_carried_reason,
            acknowledgements_carried: outcome.acknowledgements_carried,
            acknowledgements_left_behind: outcome.acknowledgements_left_behind,
            scan_queued: false,
        },
        Err(e) => {
            tracing::warn!(
                source_artifact = %source_artifact_id,
                new_artifact = %new_artifact_id,
                error = %e,
                "Promoted copy did not receive its scan state; it has no scan on record"
            );
            PromotionScanState {
                verdict_not_carried_reason: Some("the copy failed; see the server log".to_string()),
                ..Default::default()
            }
        }
    }
}

/// Insert the target-repository row for a promoted artifact.
///
/// Shared by the single and bulk promote paths, which wrote byte-identical
/// statements and were the two largest clones the duplication gate measured in
/// this file. The error is returned raw so each caller keeps its own shape: the
/// single path maps a duplicate key to `409 Conflict` for the whole request,
/// the bulk path turns it into that one item's failure and carries on.
///
/// `origin` is the SOURCE artifact's recorded origin (#4152), looked up by
/// each caller so it can apply its own error shape; passing it explicitly
/// stops the `artifacts_origin_fill` trigger relabelling the copy `hosted`.
/// Why [`insert_promoted_artifact_row`] stored nothing.
#[derive(Debug)]
enum PromotedInsertError {
    Admission(AppError),
    Db(sqlx::Error),
    /// The copy is an MCP server version whose name is a case-only twin of
    /// one the target registry recorded (#5435): the stored spelling.
    NameCaseConflict(String),
    /// The source, or an alias of its manifest digest, came under a hold
    /// before the row was inserted (the download gate's refusal), or the
    /// source row was deleted or given other bytes while they were copied
    /// (409, [`source_bytes_refusal`]).
    Held(AppError),
    /// The approval this promotion requires was spent (or withdrawn) while
    /// the bytes were copied: the approval gate's 409.
    ApprovalNotConsumable(AppError),
    /// Storage GC or a repository delete removed the copied object, or is
    /// about to ([`guard_promoted_object`]): a retryable 503.
    ObjectUnavailable(AppError),
    /// The target PyPI repository already holds this release file with other
    /// bytes ([`claim_promoted_pypi_file`]): the upload's 409.
    ReleaseFileTaken(AppError),
}

impl From<sqlx::Error> for PromotedInsertError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl PromotedInsertError {
    /// The `409 mcp_name_case_conflict` a promotion answers, with the
    /// publish route's wording.
    fn name_case_conflict(name: &str, existing: String) -> AppError {
        let e = crate::formats::mcp::McpError::NameCaseConflict {
            name: name.to_string(),
            existing,
        };
        AppError::CodedConflict {
            code: e.code(),
            message: e.detail(),
        }
    }
}

/// Take the storage GC slot of the object a promotion copied, in the
/// transaction that records the copy, and refuse when the object is gone or is
/// being deleted
/// ([`guard_cas_key_for_commit`](crate::services::artifact_service::guard_cas_key_for_commit)).
///
/// The copy keeps the source's storage key, so on shared storage it is the
/// source's own object; on separate storage a promotion that failed earlier may
/// have journalled the same key in the target for storage GC. Whoever deletes
/// the object checks for references with the slot held, right before the delete:
/// it either waits for this transaction and then finds the copy, or has the
/// slot first and is seen here.
///
/// Lock order: call it after the source rows are locked (a repository delete
/// locks the rows and then the slot) and before the copy is inserted (an upload
/// takes the slot and then the target's rows). A caller that already holds a
/// row at the target path, such as a deleted one it cleared in the same
/// transaction, can deadlock with an upload of the same content to that path.
/// Postgres then aborts one of the two, and nothing half recorded remains.
pub(crate) async fn guard_promoted_object(
    conn: &mut sqlx::PgConnection,
    target: &dyn crate::storage::StorageBackend,
    location: &crate::storage::StorageLocation,
    storage_key: &str,
) -> Result<()> {
    use crate::services::artifact_service::{guard_cas_key_for_commit, CasKeyGuard};
    match guard_cas_key_for_commit(conn, target, location, storage_key).await? {
        CasKeyGuard::Clear => Ok(()),
        CasKeyGuard::Collecting | CasKeyGuard::Missing => Err(AppError::ServiceUnavailable(
            "The content of this artifact was removed from storage while it was promoted; \
             retry the promotion"
                .to_string(),
        )),
    }
}

/// Acquire the storage guards in deterministic order, including OCI
/// children whose original catalog rows may be concurrently collected.
pub(crate) async fn guard_promoted_objects(
    conn: &mut sqlx::PgConnection,
    target: &dyn crate::storage::StorageBackend,
    location: &crate::storage::StorageLocation,
    root: &str,
    image: Option<&crate::services::oci_promotion::PreparedOciImage>,
) -> Result<()> {
    let Some(image) = image else {
        return guard_promoted_object(conn, target, location, root).await;
    };
    let mut keys = image.storage_keys();
    keys.push(root.to_string());
    keys.sort();
    keys.dedup();
    for key in keys {
        guard_promoted_object(conn, target, location, &key).await?;
    }
    Ok(())
}

pub(crate) async fn admit_promotion(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    db: &sqlx::PgPool,
    target: Uuid,
    artifact: &crate::models::artifact::Artifact,
    image: Option<&crate::services::oci_promotion::PreparedOciImage>,
) -> Result<()> {
    // Match migration 446. Tags and child manifests describe image sizes,
    // but their bytes are charged by distinct oci_blobs rows.
    let mut bytes = if artifact.storage_key.starts_with("oci-manifests/")
        || artifact.storage_key.starts_with("proxy-cache/")
    {
        0
    } else {
        artifact.size_bytes
    };
    if let Some(image) = image {
        let extra = image.additional_blob_bytes(tx, target).await?;
        bytes = bytes
            .checked_add(extra)
            .ok_or_else(|| AppError::Validation("Promotion size exceeds the limit".into()))?;
    }
    let admission = RepositoryService::new(db.clone())
        .check_quota_locked(tx, target, &artifact.path, bytes)
        .await?;
    if let Some(denial) = admission.denied_by {
        return Err(denial.into_error());
    }
    Ok(())
}

/// GHSA-wprr-wrrq-4m66: a PyPI release file keeps one set of bytes in the
/// target repository too. Called by every promote path once the copy's row is
/// written ([`claim_pypi_file`](crate::services::artifact_service::claim_pypi_file)).
/// Only a file named like a Python distribution reads the target's format.
pub(crate) async fn claim_promoted_pypi_file(
    conn: &mut sqlx::PgConnection,
    target_repo_id: Uuid,
    (path, name, checksum_sha256): (&str, &str, &str),
) -> Result<()> {
    let filename = path.rsplit('/').next().unwrap_or(path);
    if !crate::formats::pypi::PypiHandler::is_distribution_filename(filename) {
        return Ok(());
    }
    let format: crate::models::repository::RepositoryFormat =
        sqlx::query_scalar("SELECT format FROM repositories WHERE id = $1")
            .bind(target_repo_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(AppError::from)?;
    if format.handler_key() != "pypi" {
        return Ok(());
    }
    crate::services::artifact_service::claim_pypi_file(
        conn,
        target_repo_id,
        path,
        name,
        checksum_sha256,
    )
    .await
}

/// `stored` is the target storage the object was copied into, for
/// [`guard_promoted_object`].
#[allow(clippy::too_many_arguments)]
async fn insert_promoted_artifact_row(
    mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
    db: &sqlx::PgPool,
    new_artifact_id: Uuid,
    target_repo_id: Uuid,
    artifact: &crate::models::artifact::Artifact,
    uploaded_by: Uuid,
    origin: Option<serde_json::Value>,
    oci_image: Option<&crate::services::oci_promotion::PreparedOciImage>,
    mcp_server_name: Option<&str>,
    hold_scope: Option<&SourceHoldScope>,
    consume_approval: bool,
    stored: Option<(
        &dyn crate::storage::StorageBackend,
        &crate::storage::StorageLocation,
    )>,
) -> std::result::Result<(), PromotedInsertError> {
    // The row, its metadata and (for a Docker/OCI manifest) the rows that make
    // the image pullable commit together (#4578), in the transaction of
    // `reserve_promotion_target`, which holds the target's publish lock.
    // The source rows again, `FOR SHARE`, where the copy is recorded: a hold
    // placed while the bytes were copied refuses the promotion here.
    if let Some(scope) = hold_scope {
        refuse_held_source_in_tx(&mut tx, db, scope)
            .await
            .map_err(PromotedInsertError::Held)?;
    }
    // The approval an approval-required source needs is spent here, with the
    // copy it authorizes: a refusal or failure below rolls it back.
    if consume_approval {
        super::approval::require_and_consume_approval(
            &mut tx,
            artifact.id,
            artifact.repository_id,
            target_repo_id,
            &artifact.checksum_sha256,
        )
        .await
        .map_err(PromotedInsertError::ApprovalNotConsumable)?;
    }
    if let Some((target, location)) = stored {
        guard_promoted_objects(&mut tx, target, location, &artifact.storage_key, oci_image)
            .await
            .map_err(PromotedInsertError::ObjectUnavailable)?;
    }
    // #5435: an MCP server version copied into a hosted registry obeys the
    // publish rule against case-only name twins (#5434), under the same
    // lowercased-name lock, so a look-alike cannot reach a Local registry
    // by way of a Staging one. A name the target already recorded never
    // conflicts with itself.
    if let Some(name) = mcp_server_name {
        if let Some(existing) =
            super::mcp::locked_case_twin_of(&mut tx, target_repo_id, name).await?
        {
            return Err(PromotedInsertError::NameCaseConflict(existing));
        }
    }
    // Both single and bulk promotions charge the destination. Use the same
    // locked admission as an upload, in the transaction that accounts for
    // this row. A refusal also rolls back approval consumption.
    admit_promotion(&mut tx, db, target_repo_id, artifact, oci_image)
        .await
        .map_err(PromotedInsertError::Admission)?;
    // NO-SCAN-ON-UPLOAD: promotion copies an existing artifact whose own scans
    // gated the promotion; it is not an upload (#4166 scope). Those scans and the
    // acknowledgements on them travel with the copy (#5153), and a copy they
    // cannot travel with is scanned in the target (#7403), both in
    // `carry_scan_state_to_promoted`
    sqlx::query!(
        r#"
        INSERT INTO artifacts (
            id, repository_id, path, name, version, size_bytes,
            checksum_sha256, checksum_md5, checksum_sha1,
            content_type, storage_key, uploaded_by, origin
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        "#,
        new_artifact_id,
        target_repo_id,
        artifact.path,
        artifact.name,
        artifact.version,
        artifact.size_bytes,
        artifact.checksum_sha256,
        artifact.checksum_md5,
        artifact.checksum_sha1,
        artifact.content_type,
        artifact.storage_key,
        uploaded_by,
        origin
    )
    .execute(&mut *tx)
    .await?;

    claim_promoted_pypi_file(
        &mut tx,
        target_repo_id,
        (&artifact.path, &artifact.name, &artifact.checksum_sha256),
    )
    .await
    .map_err(PromotedInsertError::ReleaseFileTaken)?;

    // Carry the format metadata document across (F9). The copy is a new
    // artifact row, and everything format handlers serve about it is read
    // from `artifact_metadata` keyed by THAT row: a conda channel builds each
    // repodata record (depends, constrains, md5, license, the CEP-50
    // attestation sidecar and its verdict) from it. Without the copy a
    // promoted package was served with no dependencies and no attestation.
    sqlx::query(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         SELECT $1, format, metadata FROM artifact_metadata WHERE artifact_id = $2 \
         ON CONFLICT (artifact_id) DO NOTHING",
    )
    .bind(new_artifact_id)
    .bind(artifact.id)
    .execute(&mut *tx)
    .await?;

    if let Some(image) = oci_image {
        image
            .register_in_tx(&mut tx, target_repo_id, uploaded_by)
            .await?;
    }
    // #6525: a conda package promoted into a hosted channel is indexed there
    // when it is visible there: now, or (under the target's scan policy) at
    // its first listing. A promotion is not an upload, so no upload hold.
    crate::services::index_time::settle_written_row(&mut tx, new_artifact_id, None).await?;
    Ok(tx.commit().await?)
}

/// A promotion copy is a new artifact in the target repository, written with
/// raw SQL rather than through `finalize_upload`, so each promote path
/// announces it like an upload: the target's `artifact.uploaded` (#3939) and a
/// push to the target's subscribed push/mirror peers (#6549). For a Docker/OCI
/// manifest the sync worker sends the blob closure with it (#4790). A copy
/// into a Cargo repository also drops the crate's cached sparse-index entry
/// there and in the Virtuals serving it, as publish does
/// (GHSA-r6vp-hhh9-xm97).
/// The target catalog update is best-effort and must not emit a second
/// `artifact.uploaded` event.
pub(crate) async fn announce_promoted_copy(
    state: &SharedState,
    new_artifact_id: Uuid,
    target: &Repository,
    artifact: &crate::models::artifact::Artifact,
    oci_image: Option<&crate::services::oci_promotion::PreparedOciImage>,
    promoted_by: Uuid,
) {
    if let Some(image) = oci_image {
        image.register_package(&state.db, target.id, artifact).await;
    } else {
        register_promoted_package(&state.db, target, artifact).await;
    }

    state
        .event_bus
        .emit_artifact_uploaded(new_artifact_id, target.id, Some(promoted_by));
    super::queue_push_sync_tasks_now(
        &state.db,
        target.id,
        new_artifact_id,
        &artifact.path,
        artifact.size_bytes,
    )
    .await;
    invalidate_promoted_crate_index(state, new_artifact_id, target.id).await;
}

/// Use the same coordinates as the native handler. A Maven artifact's name
/// alone loses the group, and checksum sidecars are not separate packages.
async fn register_promoted_package(
    db: &sqlx::PgPool,
    target: &Repository,
    artifact: &crate::models::artifact::Artifact,
) {
    use crate::services::package_service::{backfill_catalog_coordinates, PackageService};

    let format = target.format.handler_key();
    if !matches!(format, "pypi" | "cargo" | "npm" | "maven") {
        return;
    }
    let Some((name, version)) = backfill_catalog_coordinates(
        format,
        &artifact.path,
        &artifact.name,
        artifact.version.as_deref(),
    ) else {
        return;
    };

    // The source package describes its current version. Never attach that
    // metadata to an older version promoted out of order.
    let (description, metadata) = sqlx::query_as::<_, (Option<String>, Option<serde_json::Value>)>(
        "SELECT description, metadata FROM packages \
         WHERE repository_id = $1 AND name = $2 AND version = $3",
    )
    .bind(artifact.repository_id)
    .bind(&name)
    .bind(&version)
    .fetch_optional(db)
    .await
    .unwrap_or_else(|error| {
        tracing::warn!(%error, "could not read source package metadata during promotion");
        None
    })
    .unwrap_or_default();

    let packages = PackageService::new(db.clone());
    packages
        .try_create_or_update_from_artifact(
            target.id,
            &name,
            &version,
            artifact.size_bytes,
            &artifact.checksum_sha256,
            description.as_deref(),
            metadata,
        )
        .await;
    if format == "maven" {
        if let Some(directory) = super::maven::maven_version_directory(&artifact.path) {
            packages
                .try_set_version_size_to_directory_total(target.id, &name, &version, directory)
                .await;
        }
    }
}

/// Drop the target's cached sparse-index entry for a crate a promotion just
/// copied in, so the index lists the new version on the next fetch instead of
/// up to 300 s later. Not a Cargo target, or a failed lookup: nothing to do
/// (the entry still ages out by its TTL).
async fn invalidate_promoted_crate_index(
    state: &SharedState,
    new_artifact_id: Uuid,
    target_repo_id: Uuid,
) {
    let crate_name: Option<String> = sqlx::query_scalar(
        "SELECT a.name FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
         WHERE a.id = $1 AND r.format::text = 'cargo'",
    )
    .bind(new_artifact_id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "promoted crate lookup failed; its index converges on TTL");
        None
    });
    if let Some(name) = crate_name {
        super::cargo::invalidate_crate_index_caches(
            &state.db,
            &state.index_cache,
            target_repo_id,
            &[name],
        )
        .await;
    }
}

/// One row of the promotion audit trail. A struct rather than a parameter list
/// because the row carries five ids that are all `Uuid` and would otherwise be
/// positional at the call site.
struct PromotionHistoryRecord {
    promotion_id: Uuid,
    artifact_id: Uuid,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
    promoted_by: Uuid,
    policy_result: serde_json::Value,
    notes: Option<String>,
}

/// Record one promotion in the audit trail. Shared by the single and bulk
/// promote paths for the same reason as
/// [`insert_promoted_artifact_row`]; the error is likewise returned raw
/// because the single path surfaces it and the bulk path ignores it.
async fn insert_promotion_history_row(
    db: &sqlx::PgPool,
    record: PromotionHistoryRecord,
) -> std::result::Result<(), sqlx::Error> {
    sqlx::query!(
        r#"
        INSERT INTO promotion_history (
            id, artifact_id, source_repo_id, target_repo_id,
            promoted_by, policy_result, notes
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        record.promotion_id,
        record.artifact_id,
        record.source_repo_id,
        record.target_repo_id,
        record.promoted_by,
        record.policy_result,
        record.notes
    )
    .execute(db)
    .await
    .map(|_| ())
}

#[utoipa::path(
    post,
    path = "/repositories/{key}/artifacts/{artifact_id}/promote",
    context_path = "/api/v1/promotion",
    tag = "promotion",
    params(
        ("key" = String, Path, description = "Source repository key"),
        ("artifact_id" = Uuid, Path, description = "Artifact ID to promote"),
    ),
    request_body = PromoteArtifactRequest,
    responses(
        (status = 200, description = "Artifact promotion result", body = PromotionResponse),
        (status = 404, description = "Artifact or repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Artifact already exists in target", body = crate::api::openapi::ErrorResponse),
        (status = 400, description = "Validation error (repo type/format mismatch)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn promote_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((repo_key, artifact_id)): Path<(String, Uuid)>,
    Json(req): Json<PromoteArtifactRequest>,
) -> Result<Json<PromotionResponse>> {
    let PromotionEndpoints {
        repo_service,
        source_repo,
        target_key,
        target_repo,
    } = authorize_and_resolve_promotion(
        &state,
        &auth,
        &repo_key,
        req.target_repository.as_deref(),
        req.skip_policy_check,
    )
    .await?;
    let audit = PromotionAudit {
        state: &state,
        auth: &auth,
        source_repository: &repo_key,
        target_repository: &target_key,
        skip_policy_check: req.skip_policy_check,
        bulk: false,
    };

    // Tenant-ownership gate (campaign-#4 systemic authz). The admin-capability
    // check above does NOT bind the caller to a tenant; without this, an
    // admin-capable corp principal could promote into a globex repository. Reject
    // cross-tenant promotion on either the source or target repo with 403.
    require_promotion_tenant_access(&repo_service, auth.user_id, &source_repo, &target_repo)
        .await?;

    // Look up the artifact first. The artifact lookup is keyed by the source
    // repository id, not by repository type, so it works even when the source
    // is not a staging repository. This lets quality-gate evaluation run
    // before the staging-source shape check below: a violating artifact must
    // be rejected with a gate-rejection code, not a 400 shape error
    // (see #1376).
    let artifact = fetch_source_artifact(&state.db, artifact_id, source_repo.id)
        .await
        .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Artifact not found in source repository".to_string()))?;

    // A held or rejected source (or, for a manifest, any alias of its digest)
    // is refused before anything else looks at it.
    let hold_scope = SourceHoldScope::new(
        artifact.id,
        artifact.repository_id,
        &artifact.path,
        &artifact.checksum_sha256,
    );
    if let Err(error) = refuse_held_source(&state.db, &hold_scope).await {
        let refusal = failed_response(
            build_promotion_source_display(&repo_key, &artifact.path),
            build_promotion_target_display(&target_key, &artifact.path),
            error.to_string(),
        );
        audit.record(artifact_id, &artifact.path, &refusal).await;
        return Err(error);
    }

    // Evaluate the quality gate exactly once per request. The block path and
    // the warn path both branch off this single outcome so we never re-query
    // the gate mid-flight; that closes the TOCTOU window where a gate could
    // flip from "warn" to "block" between two evaluations (#1382 review).
    //
    // This call also runs BEFORE the staging-source shape check so gate
    // violations take precedence in the error response. A gate-blocked
    // promotion returns HTTP 409 Conflict, which is the documented rejection
    // code for promotions blocked by gate policy (#1376).
    //
    // Fail closed on a genuine evaluation error (#4204): the raw error is
    // already logged inside `evaluate_gate_once`; the caller gets a retryable
    // 503 with a sanitised, actionable message rather than a promotion that
    // never ran the gate.
    let gate_outcome = evaluate_gate_once(
        state.quality_check_service.as_deref(),
        artifact_id,
        source_repo.id,
        req.skip_policy_check,
    )
    .await
    .map_err(|_| {
        AppError::ServiceUnavailable(
            "Quality gate could not be evaluated; promotion refused for safety. \
             Retry shortly, or ask an administrator to skip the policy check."
                .to_string(),
        )
    })?;

    if let GateOutcome::Block(ref eval) = gate_outcome {
        let refusal = gate_block_refusal(
            build_promotion_source_display(&repo_key, &artifact.path),
            build_promotion_target_display(&target_key, &artifact.path),
            eval,
        );
        audit.record(artifact_id, &artifact.path, &refusal).await;
        return Err(gate_block_error(eval));
    }

    // Now run shape validation. Gate evaluation has already finished above so
    // a violating artifact cannot be masked by a 400 staging-source error.
    validate_promotion_repos(&source_repo, &target_repo)?;
    crate::services::rpm_layout::validate_copy(
        &state.db,
        target_repo.id,
        &artifact.path,
        &artifact.checksum_sha256,
        &artifact.storage_key,
    )
    .await?;

    // Ordering note (#1382 review): quality-gate block precedes
    // approval-required. A gate-violating artifact in an approval-required
    // repository returns 409 (gate block) rather than the approval-required
    // response. This is intentional: a gate-blocked artifact will never be
    // promotable until the underlying violations are resolved, so routing it
    // through the approval workflow would only produce an approval request that
    // is guaranteed to fail re-evaluation. Security and policy enforcement
    // therefore take precedence over the approval requirement. See
    // `test_gate_block_precedes_approval_required` for the regression pin.
    //
    // Couple the /promote route to the approval workflow: when the source repo
    // requires approval, the promotion is only authorized by an APPROVED +
    // unconsumed `promotion_approvals` row for the exact (artifact, source,
    // target) pair. We record the requirement here (after the gate-block early
    // return) but defer the atomic consume to just before the byte copy below so
    // a later policy/rule rejection does not spend the approval. Without this an
    // admin could promote directly while a request sits unconsumed, bypassing
    // the gate (the promotion-approval-gate-bypass finding).
    let approval_required =
        super::approval::check_approval_required(&state.db, source_repo.id).await?;

    let mut policy_violations: Vec<PolicyViolation> = vec![];
    let mut gate_results: Vec<GateResult> = vec![];
    // #4203: an admin's skip_policy_check override is recorded in the audit
    // trail as exactly that — not as a policy that ran and passed.
    let mut policy_result_json = if req.skip_policy_check {
        tracing::info!(
            artifact_id = %artifact_id,
            source_repo = %repo_key,
            target_repo = %target_key,
            promoted_by = %auth.user_id,
            "skip_policy_check admin override used for promotion"
        );
        skipped_policy_result_json()
    } else {
        serde_json::json!({"passed": true, "violations": []})
    };

    // The promotion policy gate, run here and again where the copy is
    // recorded (`SourceHoldScope::with_promotion_policy`).
    let promotion_policy = if req.skip_policy_check {
        None
    } else {
        Some(
            crate::services::promotion_policy_service::PromotionGateContext {
                target_repository_id: target_repo.id,
                promoter_may_acknowledge: promoter_may_acknowledge(
                    &state.db,
                    &auth,
                    target_repo.id,
                )
                .await,
            },
        )
    };
    if let Some(gate) = promotion_policy {
        let policy_service = PromotionPolicyService::new(state.db.clone());
        let eval_result = policy_service
            .evaluate_promotion(artifact_id, source_repo.id, Some(gate))
            .await?;

        policy_violations = eval_result
            .violations
            .iter()
            .map(|v| PolicyViolation {
                rule: v.rule.clone(),
                severity: v.severity.clone(),
                message: v.message.clone(),
            })
            .collect();

        policy_result_json = build_policy_result_json(&eval_result);
        gate_results = eval_result.gate_results.clone();

        if !eval_result.passed && eval_result.action == PolicyAction::Block {
            let refusal = PromotionResponse {
                promoted: false,
                source: build_promotion_source_display(&repo_key, &artifact.path),
                target: build_promotion_target_display(&target_key, &artifact.path),
                promotion_id: None,
                policy_violations,
                message: Some("Promotion blocked by policy violations".to_string()),
                gate_results,
                scan_state: None,
            };
            audit.record(artifact_id, &artifact.path, &refusal).await;
            return Ok(Json(refusal));
        }
    }

    // Enforce the per-pair promotion_rules (min_staging_hours, require_signature,
    // min_health_score, max_cve_severity, ...) created via /api/v1/promotion-rules.
    // These are a separate policy system from PromotionPolicyService above; reuse
    // the same evaluator the advisory /evaluate dry-run uses so enforcement and
    // dry-run can never diverge. Gated behind `skip_policy_check` to match the
    // other promotion gates' documented admin override.
    if !req.skip_policy_check {
        let rule_service =
            crate::services::promotion_rule_service::PromotionRuleService::new(state.db.clone());
        let (failing, warned) = rule_service
            .evaluate_for_promotion(
                artifact_id,
                source_repo.id,
                target_repo.id,
                promoter_may_acknowledge(&state.db, &auth, target_repo.id).await,
            )
            .await?;
        if !failing.is_empty() {
            let refusal = PromotionResponse {
                promoted: false,
                source: build_promotion_source_display(&repo_key, &artifact.path),
                target: build_promotion_target_display(&target_key, &artifact.path),
                promotion_id: None,
                policy_violations: rule_violations_to_policy_violations(&failing),
                message: Some("Promotion blocked by promotion rule violations".to_string()),
                gate_results: gate_results
                    .into_iter()
                    .chain(rule_failures_to_gate_results(&failing))
                    .collect(),
                scan_state: None,
            };
            audit.record(artifact_id, &artifact.path, &refusal).await;
            return Ok(Json(refusal));
        }
        policy_violations.extend(rule_warnings_to_policy_violations(&warned));
    }

    // Attach any warn-level gate violations to the response. This uses the
    // SAME `gate_outcome` value produced by `evaluate_gate_once` above; the
    // gate is not re-evaluated here.
    if let GateOutcome::Warn(violations) = gate_outcome {
        for v in violations {
            policy_violations.push(PolicyViolation {
                rule: v.rule,
                severity: "medium".to_string(),
                message: v.message,
            });
        }
    }

    // Approval gate (promotion-approval-gate-bypass): when the source requires
    // approval, an APPROVED + unconsumed approval row for this exact
    // (artifact, source, target) pair must exist before any bytes are copied
    // (a miss, or only a pending request, returns 409), and it is consumed in
    // the transaction that records the copy (`insert_promoted_artifact_row`):
    // a single-row UPDATE ... SET consumed_at claim is the concurrency
    // boundary, and a promotion refused or failed after its copy (a held
    // child, a hold placed meanwhile) rolls the claim back and does not spend
    // the approval. Done after the gate/policy/rule checks so a rejected
    // promotion never spends the approval.
    if approval_required {
        super::approval::require_consumable_approval(
            &state.db,
            artifact_id,
            source_repo.id,
            target_repo.id,
            &artifact.checksum_sha256,
        )
        .await?;
    }

    let new_artifact_id = Uuid::new_v4();

    // Cross-repository write guard (#2511): the promotion copy re-uses the
    // SOURCE artifact's flat storage key when writing into the TARGET repo. On a
    // shared-namespace cloud backend that key may already be owned by a third
    // repository, so a grant-holding promoter could overwrite/collide another
    // repo's object. This is the same guard the per-format upload handlers apply;
    // it is skipped for repo-isolated (filesystem) backends where each repo has
    // its own directory tree. `require_promotion_tenant_access` above already
    // gates who may promote — this closes the residual write attribution hole.
    crate::services::artifact_service::guard_foreign_storage_key_for_promotion(
        &state.db,
        target_repo.id,
        source_repo.id,
        &target_repo.storage_backend,
        &artifact.storage_key,
        &artifact.checksum_sha256,
    )
    .await?;

    // A recorded MCP server version is write-once (#5253): refused before
    // anything is written to the target.
    let reused = crate::services::mcp_write::copy_reuses_recorded_version(
        &state.db,
        &target_repo.format,
        target_repo.id,
        &artifact.path,
        &artifact.name,
        artifact.version.as_deref(),
    )
    .await;
    if !matches!(reused, Ok(false)) {
        return Err(match reused {
            Ok(_) => {
                AppError::Conflict(crate::services::mcp_write::COPY_REUSES_VERSION.to_string())
            }
            Err(e) => AppError::Database(e.to_string()),
        });
    }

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
    // until the copy's row commits in this transaction.
    let tx = match reserve_promotion_target(
        &state.db,
        &target_repo,
        &artifact.path,
        &artifact.storage_key,
        &artifact.checksum_sha256,
    )
    .await?
    {
        TargetReservation::Free(tx) => tx,
        TargetReservation::Taken(taken) => {
            return Err(taken.conflict(&artifact.path, &artifact.storage_key))
        }
    };

    let source_storage = state.storage_for_repo(&source_repo.storage_location())?;
    let target_storage = state.storage_for_repo(&target_repo.storage_location())?;

    // Stream the artifact body across (possibly distinct) storage backends
    // instead of buffering it in memory (#1608, Core Invariant ①). Shares the
    // same tee helper as the bulk path.
    stream_copy_artifact(&*source_storage, &*target_storage, &artifact.storage_key)
        .await
        .map_err(|e| match e {
            // The disk threshold's 403 (#5191) keeps its code.
            e @ AppError::QuotaRefused(_) => e,
            e => AppError::Internal(format!("Failed to copy artifact: {}", e)),
        })?;

    // A Docker/OCI manifest needs its child manifests and blobs in the target
    // too, and the rows a pull resolves through (#4578). `None` for every
    // other artifact.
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
            journal_unrecorded_copy(&state.db, &target_repo, &artifact.storage_key, None).await;
            if is_hold_refusal(&error) {
                let refusal = failed_response(
                    build_promotion_source_display(&repo_key, &artifact.path),
                    build_promotion_target_display(&target_key, &artifact.path),
                    error.to_string(),
                );
                audit.record(artifact_id, &artifact.path, &refusal).await;
            }
            return Err(error);
        }
    };

    // A deleted row at the target path was purged in the reserved
    // transaction (`reserve_promotion_target`), so a refusal below restores it.

    // Carry the SOURCE artifact's origin onto the copy (#4152). Without an
    // explicit value the `artifacts_origin_fill` trigger derives the origin
    // from the TARGET repository, so a proxied or migrated artifact is
    // relabelled `{"kind":"hosted"}` by the promotion hop and the upstream
    // that actually supplied the bytes is lost — the shadowing #4050 exists
    // to expose becomes invisible on the path most content takes into a
    // serving repository. The trigger keeps an explicitly supplied origin.
    let source_origin =
        match crate::services::artifact_origin::recorded_origin(&state.db, artifact.id).await {
            Ok(origin) => origin,
            Err(e) => {
                journal_unrecorded_copy(
                    &state.db,
                    &target_repo,
                    &artifact.storage_key,
                    oci_image.as_ref(),
                )
                .await;
                return Err(AppError::Database(e.to_string()));
            }
        };

    let mcp_server_name =
        crate::services::mcp_write::copy_is_mcp_server_json(&target_repo.format, &artifact.path)
            .then_some(artifact.name.as_str());
    let inserted = insert_promoted_artifact_row(
        tx,
        &state.db,
        new_artifact_id,
        target_repo.id,
        &artifact,
        auth.user_id,
        source_origin,
        oci_image.as_ref(),
        mcp_server_name,
        Some(
            &hold_scope
                .clone()
                .with_image(oci_image.as_ref())
                .with_promotion_policy(promotion_policy),
        ),
        approval_required,
        Some((&*target_storage, &target_repo.storage_location())),
    )
    .await;
    if let Err(e) = inserted {
        journal_unrecorded_copy(
            &state.db,
            &target_repo,
            &artifact.storage_key,
            oci_image.as_ref(),
        )
        .await;
        return Err(match e {
            PromotedInsertError::NameCaseConflict(existing) => {
                PromotedInsertError::name_case_conflict(&artifact.name, existing)
            }
            PromotedInsertError::Admission(error)
            | PromotedInsertError::ApprovalNotConsumable(error)
            | PromotedInsertError::ObjectUnavailable(error)
            | PromotedInsertError::ReleaseFileTaken(error) => error,
            PromotedInsertError::Held(error) => {
                let refusal = failed_response(
                    build_promotion_source_display(&repo_key, &artifact.path),
                    build_promotion_target_display(&target_key, &artifact.path),
                    error.to_string(),
                );
                audit.record(artifact_id, &artifact.path, &refusal).await;
                error
            }
            PromotedInsertError::Db(e) if e.to_string().contains("duplicate key") => {
                AppError::Conflict(format!(
                    "Artifact already exists in target repository: {}",
                    artifact.path
                ))
            }
            PromotedInsertError::Db(e) => AppError::Database(e.to_string()),
        });
    }

    let promotion_id = Uuid::new_v4();
    insert_promotion_history_row(
        &state.db,
        PromotionHistoryRecord {
            promotion_id,
            artifact_id,
            source_repo_id: source_repo.id,
            target_repo_id: target_repo.id,
            promoted_by: auth.user_id,
            policy_result: policy_result_json,
            notes: req.notes.clone(),
        },
    )
    .await
    .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?;

    let scan_state =
        carry_scan_state_to_promoted(&state, artifact_id, new_artifact_id, target_repo.id, &auth)
            .await;

    announce_promoted_copy(
        &state,
        new_artifact_id,
        &target_repo,
        &artifact,
        oci_image.as_ref(),
        auth.user_id,
    )
    .await;

    tracing::info!(
        source_repo = %repo_key,
        target_repo = %target_key,
        artifact = %artifact.path,
        promoted_by = %auth.user_id,
        "Artifact promoted successfully"
    );

    // Warn-level violations ride along with the successful result. They were
    // accumulated above (policy warn-level findings, then any
    // `GateOutcome::Warn` gate violations); passing them here is what makes a
    // gate configured to `warn` visible to the caller at all. Before this was
    // wired the vector was pushed to and then dropped, so every successful
    // promotion reported an empty list no matter what the gate found.
    let mut response = build_success_response(
        build_promotion_source_display(&repo_key, &artifact.path),
        build_promotion_target_display(&target_key, &artifact.path),
        promotion_id,
        policy_violations,
    );
    response.gate_results = gate_results;
    response.scan_state = Some(scan_state);
    audit.record(artifact_id, &artifact.path, &response).await;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/repositories/{key}/promote",
    context_path = "/api/v1/promotion",
    tag = "promotion",
    params(
        ("key" = String, Path, description = "Source repository key"),
    ),
    request_body = BulkPromoteRequest,
    responses(
        (status = 200, description = "Bulk promotion results", body = BulkPromotionResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 400, description = "Validation error (repo type/format mismatch)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn promote_artifacts_bulk(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
    Json(req): Json<BulkPromoteRequest>,
) -> Result<Json<BulkPromotionResponse>> {
    let PromotionEndpoints {
        repo_service,
        source_repo,
        target_key,
        target_repo,
    } = authorize_and_resolve_promotion(
        &state,
        &auth,
        &repo_key,
        req.target_repository.as_deref(),
        req.skip_policy_check,
    )
    .await?;

    let audit = PromotionAudit {
        state: &state,
        auth: &auth,
        source_repository: &repo_key,
        target_repository: &target_key,
        skip_policy_check: req.skip_policy_check,
        bulk: true,
    };

    // #4203: record the break-glass override once per request; each promoted
    // item also carries the `policy_check_skipped` marker in its
    // promotion_history row (see below).
    if req.skip_policy_check {
        tracing::info!(
            source_repo = %repo_key,
            target_repo = %target_key,
            promoted_by = %auth.user_id,
            item_count = req.artifact_ids.len(),
            "skip_policy_check admin override used for bulk promotion"
        );
    }
    // Tenant-ownership gate (campaign-#4 systemic authz). Enforced once for the
    // whole batch since source/target are fixed across all items; rejects a
    // cross-tenant bulk promotion (corp artifacts -> globex repo) with 403.
    //
    // GHSA-gj2p-hv3v-g2cr: ahead of the shape check, as on the single route.
    // The shape check's 400 says what type and format a repository has, and
    // used to say it of a target the caller holds no grant on.
    require_promotion_tenant_access(&repo_service, auth.user_id, &source_repo, &target_repo)
        .await?;

    // Unlike the single route (gate before shape, #1376), the shape check runs
    // before the quality gate here: it is batch-wide and the gate is per item,
    // so a mis-shaped batch is refused with 400 before any item's gate is
    // evaluated.
    validate_promotion_repos(&source_repo, &target_repo)?;

    // Approval gate (promotion-approval-gate-bypass). When the source requires
    // approval, each artifact must independently consume its own APPROVED +
    // unconsumed approval row for this (artifact, source, target) pair before its
    // bytes are copied; a missing/used approval fails that item per-batch (the
    // others remain promotable). The require_approval flag is per-source so it is
    // resolved once for the whole batch.
    let approval_required =
        super::approval::check_approval_required(&state.db, source_repo.id).await?;

    let mut results = Vec::new();
    let mut promoted = 0;
    let mut failed = 0;

    for artifact_id in &req.artifact_ids {
        let artifact = match fetch_source_artifact(&state.db, *artifact_id, source_repo.id).await {
            Ok(Some(a)) => a,
            Ok(None) => {
                failed += 1;
                results.push(failed_response(
                    format!("{}/{}", repo_key, artifact_id),
                    target_key.clone(),
                    "Artifact not found".to_string(),
                ));
                continue;
            }
            Err(e) => {
                failed += 1;
                results.push(failed_response(
                    format!("{}/{}", repo_key, artifact_id),
                    target_key.clone(),
                    crate::api::handlers::db_err_message(&e).to_string(),
                ));
                continue;
            }
        };

        let source_display = build_promotion_source_display(&repo_key, &artifact.path);
        let target_display = build_promotion_target_display(&target_key, &artifact.path);
        // A held or rejected source fails this item, as the single route
        // refuses it.
        let hold_scope = SourceHoldScope::new(
            artifact.id,
            artifact.repository_id,
            &artifact.path,
            &artifact.checksum_sha256,
        );
        if let Err(error) = refuse_held_source(&state.db, &hold_scope).await {
            failed += 1;
            let resp = failed_response(source_display, target_display, error.to_string());
            audit.record(*artifact_id, &artifact.path, &resp).await;
            results.push(resp);
            continue;
        }
        match crate::services::rpm_layout::validate_copy(
            &state.db,
            target_repo.id,
            &artifact.path,
            &artifact.checksum_sha256,
            &artifact.storage_key,
        )
        .await
        {
            Ok(()) => {}
            Err(error) => {
                failed += 1;
                results.push(failed_response(
                    source_display,
                    target_display,
                    error.to_string(),
                ));
                continue;
            }
        };

        // Quality gate, per item. The bulk path ran ONLY the promotion_rules
        // check before this: it never evaluated the quality gate and never
        // evaluated the CVE/licence policy, so an artifact the single-promote
        // route refuses on either was promoted here regardless — a one-element
        // array was enough to bypass both. Evaluated once per item, exactly as
        // `promote_artifact` does, and honouring the same `skip_policy_check`
        // admin override.
        //
        // A gate block fails THIS ITEM and the batch continues, where the
        // single path returns 409 for the whole request. That difference is
        // deliberate: a bulk promotion reports per-artifact outcomes so a
        // partial result stays distinguishable from a wholesale refusal.
        //
        // A genuine evaluation error fails the item closed (#4204) — the
        // promotion must not proceed with the gate unevaluated. The raw
        // error was logged inside `evaluate_gate_once`; the per-item message
        // is the same sanitised wording other DB failures use here.
        let gate_outcome = match evaluate_gate_once(
            state.quality_check_service.as_deref(),
            *artifact_id,
            source_repo.id,
            req.skip_policy_check,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                failed += 1;
                results.push(failed_response(
                    source_display,
                    target_display,
                    crate::api::handlers::internal_err_message(
                        "Quality gate evaluation failed; item not promoted",
                        &e,
                    )
                    .to_string(),
                ));
                continue;
            }
        };

        // CVE / licence policy, per item. Not queried for a gate-blocked item:
        // the gate refusal wins, so the evaluation would be discarded.
        // The promotion policy gate, run here and again where the copy is
        // recorded (`SourceHoldScope::with_promotion_policy`).
        let promotion_policy = if req.skip_policy_check {
            None
        } else {
            Some(
                crate::services::promotion_policy_service::PromotionGateContext {
                    target_repository_id: target_repo.id,
                    promoter_may_acknowledge: promoter_may_acknowledge(
                        &state.db,
                        &auth,
                        target_repo.id,
                    )
                    .await,
                },
            )
        };
        let policy = match promotion_policy {
            Some(gate) if !matches!(gate_outcome, GateOutcome::Block(_)) => Some(
                PromotionPolicyService::new(state.db.clone())
                    .evaluate_promotion(*artifact_id, source_repo.id, Some(gate))
                    .await
                    .map_err(|e| crate::api::handlers::db_err_message(&e)),
            ),
            _ => None,
        };

        let (mut item_violations, screening_policy_result, item_gate_results) =
            match screen_bulk_item(gate_outcome, policy) {
                BulkItemScreening::Proceed {
                    violations,
                    policy_result,
                    gate_results,
                } => (violations, policy_result, gate_results),
                BulkItemScreening::Refused {
                    message,
                    violations,
                    gate_results,
                } => {
                    failed += 1;
                    let mut resp = failed_response(source_display, target_display, message);
                    resp.policy_violations = violations;
                    resp.gate_results = gate_results;
                    audit.record(*artifact_id, &artifact.path, &resp).await;
                    results.push(resp);
                    continue;
                }
            };

        // #4203: an item promoted under the admin's skip_policy_check override
        // carries the override marker in the audit trail (the policy never
        // ran for it), not the empty-pass document a real evaluation writes.
        let item_policy_result = if req.skip_policy_check {
            skipped_policy_result_json()
        } else {
            screening_policy_result
        };

        // Enforce per-pair promotion_rules per item before copying. Mirrors the
        // single-promote gate; a rule-blocked item fails and the batch continues
        // so the rest of the artifacts remain promotable. Honors the
        // skip_policy_check admin override.
        if !req.skip_policy_check {
            let rule_service = crate::services::promotion_rule_service::PromotionRuleService::new(
                state.db.clone(),
            );
            match rule_service
                .evaluate_for_promotion(
                    *artifact_id,
                    source_repo.id,
                    target_repo.id,
                    promoter_may_acknowledge(&state.db, &auth, target_repo.id).await,
                )
                .await
            {
                Ok((failing, _)) if !failing.is_empty() => {
                    failed += 1;
                    let mut resp = failed_response(
                        source_display,
                        target_display,
                        "Promotion blocked by promotion rule violations".to_string(),
                    );
                    resp.policy_violations = rule_violations_to_policy_violations(&failing);
                    resp.gate_results = item_gate_results
                        .iter()
                        .cloned()
                        .chain(rule_failures_to_gate_results(&failing))
                        .collect();
                    audit.record(*artifact_id, &artifact.path, &resp).await;
                    results.push(resp);
                    continue;
                }
                Ok((_, warned)) => {
                    item_violations.extend(rule_warnings_to_policy_violations(&warned));
                }
                Err(e) => {
                    failed += 1;
                    results.push(failed_response(
                        source_display,
                        target_display,
                        format!(
                            "Rule evaluation failed: {}",
                            crate::api::handlers::db_err_message(&e)
                        ),
                    ));
                    continue;
                }
            }
        }

        // Approval gate (promotion-approval-gate-bypass): this item's own
        // APPROVED + unconsumed approval row must exist before copying, and is
        // consumed where the copy is recorded (see the single route). Runs
        // after the rule check so a rule-blocked item never spends an approval,
        // and fails the item (not the batch) when no consumable approval
        // exists.
        if approval_required {
            if let Err(e) = super::approval::require_consumable_approval(
                &state.db,
                *artifact_id,
                source_repo.id,
                target_repo.id,
                &artifact.checksum_sha256,
            )
            .await
            {
                failed += 1;
                results.push(failed_response(
                    source_display,
                    target_display,
                    e.to_string(),
                ));
                continue;
            }
        }

        // Cross-repository write guard (#2511): fail just this item (not the
        // batch) if the source's flat storage key is already owned by another
        // repository on a shared-namespace cloud backend. Same guard the
        // per-format upload handlers apply; skipped for repo-isolated
        // (filesystem) backends. See the single-promote path for the rationale.
        if let Err(e) = crate::services::artifact_service::guard_foreign_storage_key_for_promotion(
            &state.db,
            target_repo.id,
            source_repo.id,
            &target_repo.storage_backend,
            &artifact.storage_key,
            &artifact.checksum_sha256,
        )
        .await
        {
            failed += 1;
            results.push(failed_response(
                source_display,
                target_display,
                e.to_string(),
            ));
            continue;
        }

        // A recorded MCP server version is write-once (#5253): refused
        // before anything is written to the target.
        let reused = crate::services::mcp_write::copy_reuses_recorded_version(
            &state.db,
            &target_repo.format,
            target_repo.id,
            &artifact.path,
            &artifact.name,
            artifact.version.as_deref(),
        )
        .await;
        if !matches!(reused, Ok(false)) {
            failed += 1;
            let msg = match reused {
                Ok(_) => crate::services::mcp_write::COPY_REUSES_VERSION.to_string(),
                Err(e) => crate::api::handlers::db_err_message(&e).to_string(),
            };
            results.push(failed_response(source_display, target_display, msg));
            continue;
        }

        // GHSA-2f3m-rx6c-qp6f: as on the single-promote path, before the copy.
        let refused = match super::refuse_trashed_release_swap(
            &state.db,
            &target_repo.format,
            target_repo.id,
            &artifact.path,
            artifact.checksum_sha256.trim(),
        )
        .await
        {
            Ok(()) => {
                super::refuse_copy_of_version_at_other_path(
                    &state.db,
                    &target_repo.format,
                    target_repo.id,
                    (&artifact.name, artifact.version.as_deref(), &artifact.path),
                )
                .await
            }
            refused => refused,
        };
        if let Err(e) = refused {
            failed += 1;
            results.push(failed_response(
                source_display,
                target_display,
                e.to_string(),
            ));
            continue;
        }

        // GHSA-6vhh-x2pp-j3q8: checked before the copy is written, under the
        // target's publish lock, held until this item's row commits. See
        // `reserve_promotion_target`.
        let tx = match reserve_promotion_target(
            &state.db,
            &target_repo,
            &artifact.path,
            &artifact.storage_key,
            &artifact.checksum_sha256,
        )
        .await
        {
            Ok(TargetReservation::Free(tx)) => tx,
            Ok(TargetReservation::Taken(taken)) => {
                failed += 1;
                results.push(failed_response(
                    source_display,
                    target_display,
                    taken.bulk_message(&artifact.path, &artifact.storage_key),
                ));
                continue;
            }
            Err(e) => {
                failed += 1;
                let msg = match e {
                    AppError::ServiceUnavailable(msg) => msg,
                    e => {
                        crate::api::handlers::internal_err_message("Failed to check the target", &e)
                            .to_string()
                    }
                };
                results.push(failed_response(source_display, target_display, msg));
                continue;
            }
        };

        let source_storage = state.storage_for_repo(&source_repo.storage_location())?;
        let target_storage = state.storage_for_repo(&target_repo.storage_location())?;

        // Stream the artifact body from source to target instead of buffering
        // the whole object in memory (#1608, Core Invariant ①). See
        // `stream_copy_artifact` for why `StorageBackend::copy` cannot be used
        // when source and target are distinct backends.
        if let Err(e) =
            stream_copy_artifact(&*source_storage, &*target_storage, &artifact.storage_key).await
        {
            failed += 1;
            results.push(failed_response(
                source_display,
                target_display,
                bulk_copy_failure_message(&e),
            ));
            continue;
        }

        // Same Docker/OCI content copy as the single-promote path (#4578).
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
            Err(e) => {
                failed += 1;
                journal_unrecorded_copy(&state.db, &target_repo, &artifact.storage_key, None).await;
                if is_hold_refusal(&e) {
                    let resp = failed_response(source_display, target_display, e.to_string());
                    audit.record(*artifact_id, &artifact.path, &resp).await;
                    results.push(resp);
                    continue;
                }
                results.push(failed_response(
                    source_display,
                    target_display,
                    crate::api::handlers::internal_err_message("Failed to copy artifact", &e)
                        .to_string(),
                ));
                continue;
            }
        };

        let new_artifact_id = Uuid::new_v4();
        // A deleted row at the target path was purged in this item's
        // reserved transaction.
        // Same origin carry-over as the single-promote path (#4152): the
        // copy records where the SOURCE artifact's bytes came from, not a
        // fresh `hosted` derivation for the target repository.
        let source_origin =
            match crate::services::artifact_origin::recorded_origin(&state.db, artifact.id).await {
                Ok(origin) => origin,
                Err(e) => {
                    failed += 1;
                    journal_unrecorded_copy(
                        &state.db,
                        &target_repo,
                        &artifact.storage_key,
                        oci_image.as_ref(),
                    )
                    .await;
                    results.push(failed_response(
                        source_display,
                        target_display,
                        crate::api::handlers::db_err_message(&e).to_string(),
                    ));
                    continue;
                }
            };

        let mcp_server_name = crate::services::mcp_write::copy_is_mcp_server_json(
            &target_repo.format,
            &artifact.path,
        )
        .then_some(artifact.name.as_str());
        let insert_result = insert_promoted_artifact_row(
            tx,
            &state.db,
            new_artifact_id,
            target_repo.id,
            &artifact,
            auth.user_id,
            source_origin,
            oci_image.as_ref(),
            mcp_server_name,
            Some(
                &hold_scope
                    .clone()
                    .with_image(oci_image.as_ref())
                    .with_promotion_policy(promotion_policy),
            ),
            approval_required,
            Some((&*target_storage, &target_repo.storage_location())),
        )
        .await;

        if let Err(e) = insert_result {
            failed += 1;
            journal_unrecorded_copy(
                &state.db,
                &target_repo,
                &artifact.storage_key,
                oci_image.as_ref(),
            )
            .await;
            let (msg, held) = match e {
                PromotedInsertError::NameCaseConflict(existing) => (
                    PromotedInsertError::name_case_conflict(&artifact.name, existing).to_string(),
                    false,
                ),
                PromotedInsertError::Held(error) => (error.to_string(), true),
                PromotedInsertError::Admission(error) => (bulk_copy_failure_message(&error), false),
                PromotedInsertError::ApprovalNotConsumable(error)
                | PromotedInsertError::ReleaseFileTaken(error) => (error.to_string(), false),
                PromotedInsertError::ObjectUnavailable(error @ AppError::ServiceUnavailable(_)) => {
                    (error.to_string(), false)
                }
                PromotedInsertError::ObjectUnavailable(error) => (
                    crate::api::handlers::internal_err_message("Failed to record the copy", &error)
                        .to_string(),
                    false,
                ),
                PromotedInsertError::Db(e) if e.to_string().contains("duplicate key") => {
                    ("Artifact already exists in target".to_string(), false)
                }
                PromotedInsertError::Db(e) => {
                    (crate::api::handlers::db_err_message(&e).to_string(), false)
                }
            };
            let resp = failed_response(source_display, target_display, msg);
            if held {
                audit.record(*artifact_id, &artifact.path, &resp).await;
            }
            results.push(resp);
            continue;
        }

        let promotion_id = Uuid::new_v4();

        let _ = insert_promotion_history_row(
            &state.db,
            PromotionHistoryRecord {
                promotion_id,
                artifact_id: *artifact_id,
                source_repo_id: source_repo.id,
                target_repo_id: target_repo.id,
                promoted_by: auth.user_id,
                policy_result: item_policy_result,
                notes: req.notes.clone(),
            },
        )
        .await;

        let scan_state = carry_scan_state_to_promoted(
            &state,
            *artifact_id,
            new_artifact_id,
            target_repo.id,
            &auth,
        )
        .await;

        announce_promoted_copy(
            &state,
            new_artifact_id,
            &target_repo,
            &artifact,
            oci_image.as_ref(),
            auth.user_id,
        )
        .await;

        promoted += 1;
        let resp = PromotionResponse {
            promoted: true,
            source: source_display,
            target: target_display,
            promotion_id: Some(promotion_id),
            policy_violations: item_violations,
            message: Some("Promoted successfully".to_string()),
            gate_results: item_gate_results,
            scan_state: Some(scan_state),
        };
        audit.record(*artifact_id, &artifact.path, &resp).await;
        results.push(resp);
    }

    tracing::info!(
        source_repo = %repo_key,
        target_repo = %target_key,
        total = req.artifact_ids.len(),
        promoted = promoted,
        failed = failed,
        "Bulk promotion completed"
    );

    Ok(Json(build_bulk_summary(
        req.artifact_ids.len(),
        promoted,
        failed,
        results,
    )))
}

#[utoipa::path(
    post,
    path = "/repositories/{key}/artifacts/{artifact_id}/reject",
    context_path = "/api/v1/promotion",
    tag = "promotion",
    description = "Reject a staged artifact. The rejection applies to the bytes \
        the artifact holds: every promotion of them is refused until other \
        content is uploaded in their place, unless an administrator promotes \
        them with `skip_policy_check`.",
    params(
        ("key" = String, Path, description = "Source repository key"),
        ("artifact_id" = Uuid, Path, description = "Artifact ID to reject"),
    ),
    request_body = RejectArtifactRequest,
    responses(
        (status = 200, description = "Artifact rejection result", body = RejectionResponse),
        (status = 403, description = "Caller is not an admin and holds no promote:artifacts token scope, or the repository is outside its tenant", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Artifact or repository not found, or the repository is not readable by the caller", body = crate::api::openapi::ErrorResponse),
        (status = 400, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn reject_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((repo_key, artifact_id)): Path<(String, Uuid)>,
    Json(req): Json<RejectArtifactRequest>,
) -> Result<Json<RejectionResponse>> {
    let repo_service = RepositoryService::new(state.db.clone());
    let source_repo = repo_service.get_by_key(&repo_key).await?;
    // GHSA-mvmh-g8wm-r3cp: a rejection is the other half of the promotion
    // decision and writes an attributed `promotion_history` row, so it needs
    // the promotion capability (an admin, or a `promote:artifacts` token)
    // and the tenant gate the promote routes apply. Visibility comes first so
    // a caller who cannot read the repository gets its 404 for every
    // artifact id, and the endpoint is not an existence oracle.
    // GHSA-cq62-w9h8-9q63: `promote:artifacts` stands in for the read scope.
    require_visible_for_action(
        &source_repo,
        &Some(auth.clone()),
        &repo_service,
        "promote:artifacts",
    )
    .await?;
    // The visibility check returns early for a public repository, so the
    // token allowlist is applied here as well (GHSA-v5vh-rj82-h9p9).
    require_repo_in_scope_or_missing(&auth, source_repo.id)?;
    ensure_promotion_authorized(&auth)?;
    // The shared gate words its refusal for a promotion; say what was refused
    // here.
    require_promotion_tenant_access(&repo_service, auth.user_id, &source_repo, &source_repo)
        .await
        .map_err(|error| match error {
            AppError::Authorization(_) => AppError::Authorization(format!(
                "You are not authorized to reject artifacts in the '{}' repository's tenant",
                source_repo.key
            )),
            other => other,
        })?;

    if source_repo.repo_type != RepositoryType::Staging {
        return Err(AppError::Validation(
            "Artifacts can only be rejected from staging repositories".to_string(),
        ));
    }

    // The rejection names the bytes it was made on: it refuses their promotion
    // (`standing_rejection`), not that of other bytes uploaded over them. The
    // row lock waits for a promotion that is recording its copy (which reads
    // the row `FOR SHARE`); any later one sees the rejection (#7654).
    let rejection_id = Uuid::new_v4();
    let rejected = sqlx::query(
        r#"
        INSERT INTO promotion_history (
            id, artifact_id, source_repo_id, target_repo_id,
            promoted_by, status, rejection_reason, notes, policy_result
        )
        SELECT $1::uuid, a.id, a.repository_id, a.repository_id,
               $4::uuid, 'rejected', $5::text, $6::text,
               jsonb_build_object(
                   'passed', false,
                   'violations', '[]'::jsonb,
                   'rejected_checksum_sha256', TRIM(a.checksum_sha256)
               )
          FROM artifacts a
         WHERE a.id = $2 AND a.repository_id = $3 AND a.is_deleted = false
           FOR NO KEY UPDATE OF a
        "#,
    )
    .bind(rejection_id)
    .bind(artifact_id)
    .bind(source_repo.id)
    .bind(auth.user_id)
    .bind(&req.reason)
    .bind(&req.notes)
    .execute(&state.db)
    .await
    .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?
    .rows_affected();
    if rejected == 0 {
        return Err(AppError::NotFound(
            "Artifact not found in staging repository".to_string(),
        ));
    }

    tracing::info!(
        source_repo = %repo_key,
        artifact_id = %artifact_id,
        rejected_by = %auth.user_id,
        reason = %req.reason,
        "Artifact rejected"
    );

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::PromotionRejected,
            ResourceType::Artifact,
            &auth,
        )
        .resource(artifact_id)
        .details(serde_json::json!({
            "artifact_id": artifact_id,
            "source_repository": repo_key,
            "rejection_id": rejection_id,
            "reason": req.reason,
            "notes": req.notes,
        })),
    )
    .await;

    Ok(Json(build_rejection_response(
        artifact_id,
        repo_key,
        req.reason,
        rejection_id,
    )))
}

#[utoipa::path(
    get,
    path = "/repositories/{key}/promotion-history",
    context_path = "/api/v1/promotion",
    tag = "promotion",
    params(
        ("key" = String, Path, description = "Repository key"),
        ("page" = Option<u32>, Query, description = "Page number (1-indexed)"),
        ("per_page" = Option<u32>, Query, description = "Items per page (max 100)"),
        ("artifact_id" = Option<Uuid>, Query, description = "Filter by artifact ID"),
        ("status" = Option<String>, Query, description = "Filter by status (promoted, rejected, pending_approval)"),
    ),
    responses(
        (status = 200, description = "Promotion history for repository. The key of a counterpart repository the caller cannot read is returned as an empty string. `policy_result` is null when the caller cannot read the target repository.", body = PromotionHistoryResponse),
        (status = 404, description = "Repository not found, or not readable by the caller", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn promotion_history(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
    Query(query): Query<PromotionHistoryQuery>,
) -> Result<Json<PromotionHistoryResponse>> {
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&repo_key).await?;
    // #4418: the history names artifact paths, the counterpart repository,
    // rejection reasons, actors and policy results, so it is a READ of the
    // repository and takes the same existence-hiding gate as the sibling read
    // endpoints: a caller who cannot read the repository gets the same 404 as
    // for a repository that does not exist.
    require_visible(&repo, &Some(auth.clone()), &repo_service).await?;

    let (page, per_page, offset) = compute_promotion_pagination(query.page, query.per_page);

    #[derive(sqlx::FromRow)]
    struct HistoryRow {
        id: Uuid,
        artifact_id: Uuid,
        artifact_path: Option<String>,
        source_repo_id: Option<Uuid>,
        source_repo_key: Option<String>,
        source_visibility: Option<RepositoryVisibility>,
        target_repo_id: Option<Uuid>,
        target_repo_key: Option<String>,
        target_visibility: Option<RepositoryVisibility>,
        status: String,
        rejection_reason: Option<String>,
        promoted_by: Option<Uuid>,
        promoted_by_username: Option<String>,
        policy_result: Option<serde_json::Value>,
        notes: Option<String>,
        created_at: chrono::DateTime<chrono::Utc>,
    }

    let status_filter = query.status.as_deref();

    let rows: Vec<HistoryRow> = sqlx::query_as(
        r#"
        SELECT
            ph.id,
            ph.artifact_id,
            a.path as artifact_path,
            sr.id as source_repo_id,
            sr.key as source_repo_key,
            sr.visibility as source_visibility,
            tr.id as target_repo_id,
            tr.key as target_repo_key,
            tr.visibility as target_visibility,
            ph.status,
            ph.rejection_reason,
            ph.promoted_by,
            u.username as promoted_by_username,
            ph.policy_result,
            ph.notes,
            ph.created_at
        FROM promotion_history ph
        LEFT JOIN artifacts a ON a.id = ph.artifact_id
        LEFT JOIN repositories sr ON sr.id = ph.source_repo_id
        LEFT JOIN repositories tr ON tr.id = ph.target_repo_id
        LEFT JOIN users u ON u.id = ph.promoted_by
        WHERE (ph.source_repo_id = $1 OR ph.target_repo_id = $1)
          AND ($4::TEXT IS NULL OR ph.status = $4)
          AND ($5::UUID IS NULL OR ph.artifact_id = $5)
        ORDER BY ph.created_at DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(repo.id)
    .bind(per_page as i64)
    .bind(offset)
    .bind(status_filter)
    .bind(query.artifact_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?;

    let total: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)::BIGINT FROM promotion_history
           WHERE (source_repo_id = $1 OR target_repo_id = $1)
             AND ($2::TEXT IS NULL OR status = $2)
             AND ($3::UUID IS NULL OR artifact_id = $3)"#,
    )
    .bind(repo.id)
    .bind(status_filter)
    .bind(query.artifact_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?;

    let total_pages = compute_total_pages(total, per_page);

    // The other side of each row (the release target of a staging repo's
    // history, or the staging source of a release repo's) may be a repository
    // the caller cannot read; its key is blanked exactly as the per-artifact
    // `last_promotion` state redacts it (#4384, #4418). The policy result was
    // evaluated for the target and counts the findings still open there, so it
    // is left out with the target's key, as on the approval routes. The
    // requested repository passed `require_visible` above.
    let mut readable = super::last_promotion::readable_repo_ids(
        &state.db,
        rows.iter().flat_map(|r| {
            [
                r.source_repo_id.zip(r.source_visibility),
                r.target_repo_id.zip(r.target_visibility),
            ]
            .into_iter()
            .flatten()
        }),
        Some(&auth),
    )
    .await;
    readable.insert(repo.id);

    let items = rows
        .into_iter()
        .map(|row| PromotionHistoryEntry {
            id: row.id,
            artifact_id: row.artifact_id,
            artifact_path: row.artifact_path.unwrap_or_default(),
            source_repo_key: readable_repo_key(row.source_repo_id, row.source_repo_key, &readable),
            target_repo_key: readable_repo_key(row.target_repo_id, row.target_repo_key, &readable),
            status: row.status,
            rejection_reason: row.rejection_reason,
            promoted_by: row.promoted_by,
            promoted_by_username: row.promoted_by_username,
            policy_result: row
                .policy_result
                .filter(|_| row.target_repo_id.is_some_and(|id| readable.contains(&id))),
            notes: row.notes,
            created_at: row.created_at,
        })
        .collect();

    Ok(Json(PromotionHistoryResponse {
        items,
        pagination: Pagination {
            page,
            per_page,
            total,
            total_pages,
        },
    }))
}

/// A promotion-history repository key as the caller may see it: the key when
/// the repository is in `readable`, otherwise empty (the same value the
/// response already carries for a repository that has since been deleted), so
/// the history never names a repository its viewer could not open (#4418).
fn readable_repo_key(
    repo_id: Option<Uuid>,
    key: Option<String>,
    readable: &std::collections::HashSet<Uuid>,
) -> String {
    match repo_id {
        Some(id) if readable.contains(&id) => key.unwrap_or_default(),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Release target linking
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct ReleaseTargetResponse {
    /// Whether this staging repository has a linked release target.
    pub linked: bool,
    /// The release repository key, if linked and readable by the caller.
    pub release_repository_key: Option<String>,
    /// The release repository ID, if linked and readable by the caller.
    pub release_repository_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetReleaseTargetRequest {
    /// Repository key of the release (local) repository to link.
    /// Pass `null` or omit to remove the link.
    pub release_repository_key: Option<String>,
}

/// Get the linked release target for a staging repository.
#[utoipa::path(
    get,
    path = "/repositories/{key}/release-target",
    context_path = "/api/v1/promotion",
    tag = "promotion",
    params(
        ("key" = String, Path, description = "Staging repository key"),
    ),
    responses(
        (status = 200, description = "Release target information. When the caller cannot read the linked release repository, `linked` is true and its key and id are null.", body = ReleaseTargetResponse),
        (status = 404, description = "Repository not found, or not readable by the caller", body = crate::api::openapi::ErrorResponse),
        (status = 400, description = "Repository is not a staging repository", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_release_target(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
) -> Result<Json<ReleaseTargetResponse>> {
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&repo_key).await?;
    // #4473: a READ of the staging repository's configuration, gated like
    // promotion history (#4418) and before the type check, so a caller who
    // cannot read the repository learns neither its link nor its type.
    require_config_visible(&repo, &Some(auth.clone()), &repo_service).await?;

    if repo.repo_type != RepositoryType::Staging {
        return Err(AppError::Validation(
            "Release target linking is only available for staging repositories".to_string(),
        ));
    }

    let row: Option<(String,)> = sqlx::query_as(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = 'release_repository_id'",
    )
    .bind(repo.id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    match row {
        Some((release_id_str,)) => {
            let release_id: Uuid = release_id_str.parse().map_err(|_| {
                AppError::Internal(format!(
                    "Invalid UUID in release_repository_id config: {}",
                    release_id_str
                ))
            })?;
            let release: Option<(String, RepositoryVisibility)> =
                sqlx::query_as("SELECT key, visibility FROM repositories WHERE id = $1")
                    .bind(release_id)
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;

            match release {
                Some((key, visibility)) => {
                    let readable = super::last_promotion::readable_repo_ids(
                        &state.db,
                        [(release_id, visibility)],
                        Some(&auth),
                    )
                    .await
                    .contains(&release_id);
                    Ok(Json(linked_release_target(release_id, key, readable)))
                }
                None => {
                    // The linked repo was deleted; treat as unlinked.
                    Ok(Json(ReleaseTargetResponse {
                        linked: false,
                        release_repository_key: None,
                        release_repository_id: None,
                    }))
                }
            }
        }
        None => Ok(Json(ReleaseTargetResponse {
            linked: false,
            release_repository_key: None,
            release_repository_id: None,
        })),
    }
}

/// The response for a staging repository linked to `release_id`. The link is
/// always reported, but the release repository's key and id only when the
/// caller can read it, matching the promotion-history redaction (#4473).
fn linked_release_target(release_id: Uuid, key: String, readable: bool) -> ReleaseTargetResponse {
    ReleaseTargetResponse {
        linked: true,
        release_repository_key: readable.then_some(key),
        release_repository_id: readable.then_some(release_id),
    }
}

/// Set or remove the linked release target for a staging repository.
///
/// The release repository must exist, be type Local, and share the same package
/// format as the staging repository. Pass `null` for `release_repository_key` to
/// remove the link.
#[utoipa::path(
    put,
    path = "/repositories/{key}/release-target",
    context_path = "/api/v1/promotion",
    tag = "promotion",
    params(
        ("key" = String, Path, description = "Staging repository key"),
    ),
    request_body = SetReleaseTargetRequest,
    responses(
        (status = 200, description = "Release target updated", body = ReleaseTargetResponse),
        (status = 403, description = "Caller lacks the repository admin action on the staging repository, or the token lacks write:repositories", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found, or not readable by the caller", body = crate::api::openapi::ErrorResponse),
        (status = 400, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn set_release_target(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
    Json(req): Json<SetReleaseTargetRequest>,
) -> Result<Json<ReleaseTargetResponse>> {
    let repo_service = RepositoryService::new(state.db.clone());
    let staging_repo = repo_service.get_by_key(&repo_key).await?;
    // GHSA-mvmh-g8wm-r3cp: the link decides where every release promotion
    // without an explicit target lands, so changing it is repository
    // administration of the staging repository. Visibility first, as on the
    // GET (#4473), so a caller who cannot read the repository learns neither
    // its existence nor its type; then the token scope, the tenant gate and
    // the repository `admin` action, as on the other configuration routes.
    let caller = Some(auth.clone());
    require_config_visible(&staging_repo, &caller, &repo_service).await?;

    if staging_repo.repo_type != RepositoryType::Staging {
        return Err(AppError::Validation(
            "Release target linking is only available for staging repositories".to_string(),
        ));
    }

    auth.require_scope("write:repositories")?;
    require_repo_write_access(&auth, &staging_repo, &repo_service).await?;
    require_repo_admin(&auth, staging_repo.id, &state.permission_service).await?;

    match req.release_repository_key {
        Some(release_key) => {
            // Missing, unreadable and out-of-scope keys answer alike.
            let release_repo =
                resolve_linkable_release_repo(&repo_service, &auth, &release_key).await?;

            validate_release_target_link(&staging_repo, &release_repo)?;

            // Store the link in repository_config
            sqlx::query(
                "INSERT INTO repository_config (repository_id, key, value) \
                 VALUES ($1, 'release_repository_id', $2) \
                 ON CONFLICT (repository_id, key) DO UPDATE SET value = $2, updated_at = NOW()",
            )
            .bind(staging_repo.id)
            .bind(release_repo.id.to_string())
            .execute(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            tracing::info!(
                staging_repo = %repo_key,
                release_repo = %release_key,
                "Linked staging repository to release target"
            );

            Ok(Json(ReleaseTargetResponse {
                linked: true,
                release_repository_key: Some(release_key),
                release_repository_id: Some(release_repo.id),
            }))
        }
        None => {
            // Remove the link
            sqlx::query(
                "DELETE FROM repository_config WHERE repository_id = $1 AND key = 'release_repository_id'",
            )
            .bind(staging_repo.id)
            .execute(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            tracing::info!(
                staging_repo = %repo_key,
                "Removed release target link from staging repository"
            );

            Ok(Json(ReleaseTargetResponse {
                linked: false,
                release_repository_key: None,
                release_repository_id: None,
            }))
        }
    }
}

/// Validate that a release repository is a valid target for a staging repo link.
pub fn validate_release_target_link(
    staging: &crate::models::repository::Repository,
    release: &crate::models::repository::Repository,
) -> Result<()> {
    if release.repo_type != RepositoryType::Local {
        return Err(AppError::Validation(
            "Release target must be a local repository".to_string(),
        ));
    }
    if staging.format != release.format {
        return Err(AppError::Validation(format!(
            "Format mismatch: staging repository is {:?}, release repository is {:?}. \
             Both must use the same package format.",
            staging.format, release.format
        )));
    }
    if staging.id == release.id {
        return Err(AppError::Validation(
            "A staging repository cannot be linked to itself".to_string(),
        ));
    }
    Ok(())
}

#[derive(OpenApi)]
#[openapi(
    paths(
        promote_artifact,
        promote_artifacts_bulk,
        reject_artifact,
        promotion_history,
        get_release_target,
        set_release_target,
    ),
    components(schemas(
        PromoteArtifactRequest,
        BulkPromoteRequest,
        PromotionResponse,
        PromotionScanState,
        PolicyViolation,
        GateResult,
        BulkPromotionResponse,
        RejectArtifactRequest,
        RejectionResponse,
        PromotionHistoryQuery,
        PromotionHistoryEntry,
        PromotionHistoryResponse,
        ReleaseTargetResponse,
        SetReleaseTargetRequest,
    ))
)]
pub struct PromotionApiDoc;

// ---------------------------------------------------------------------------
// Display/response builders (single source of truth; unit tests pin these
// against hardcoded literals so a format change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Build the source display string for promotion responses.
fn build_promotion_source_display(repo_key: &str, artifact_path: &str) -> String {
    format!("{}/{}", repo_key, artifact_path)
}

/// Build the target display string for promotion responses.
fn build_promotion_target_display(target_repo: &str, artifact_path: &str) -> String {
    format!("{}/{}", target_repo, artifact_path)
}

/// Compute promotion pagination values (page, per_page, offset).
/// Returns `(page, per_page, offset)`.
fn compute_promotion_pagination(
    raw_page: Option<u32>,
    raw_per_page: Option<u32>,
) -> (u32, u32, i64) {
    let (page, per_page, offset) =
        ak_gates::bounds::page_offset_within(raw_page, raw_per_page, 20, 0, 100);
    (page, per_page, offset)
}

/// Compute total pages from total items and per_page.
fn compute_total_pages(total: i64, per_page: u32) -> u32 {
    ((total as f64) / (per_page as f64)).ceil() as u32
}

/// Build a successful promotion response.
fn build_success_response(
    source: String,
    target: String,
    promotion_id: Uuid,
    policy_violations: Vec<PolicyViolation>,
) -> PromotionResponse {
    PromotionResponse {
        promoted: true,
        source,
        target,
        promotion_id: Some(promotion_id),
        policy_violations,
        message: Some("Artifact promoted successfully".to_string()),
        gate_results: vec![],
        scan_state: None,
    }
}

/// Build a bulk promotion summary response.
fn build_bulk_summary(
    total: usize,
    promoted: usize,
    failed: usize,
    results: Vec<PromotionResponse>,
) -> BulkPromotionResponse {
    BulkPromotionResponse {
        total,
        promoted,
        failed,
        results,
    }
}

/// Build a rejection response.
fn build_rejection_response(
    artifact_id: Uuid,
    source: String,
    reason: String,
    rejection_id: Uuid,
) -> RejectionResponse {
    RejectionResponse {
        rejected: true,
        artifact_id,
        source,
        reason,
        rejection_id,
    }
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use super::*;

    /// GHSA-r6vp-hhh9-xm97: a promotion copy into a Cargo repository drops
    /// the crate's cached sparse-index entry there, as publish does, and
    /// leaves other crates' entries alone.
    #[tokio::test]
    async fn promoted_crate_drops_the_target_index_cache_entry() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target_id, _target_key, dir) = tdh::create_repo(&pool, "local", "cargo").await;
        let artifact_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
             checksum_sha256, content_type, storage_key, is_deleted) \
             VALUES ($1, $2, 'promoted-crate', $3, '1.0.0', 1, $4, \
             'application/x-tar', $3, false)",
        )
        .bind(artifact_id)
        .bind(target_id)
        .bind(format!(
            "crates/promoted-crate/promoted-crate-1.0.0-{artifact_id}.crate"
        ))
        .bind("0".repeat(64))
        .execute(&pool)
        .await
        .expect("seed the promoted copy");
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        for name in ["promoted-crate", "other-crate"] {
            state.index_cache.write().await.insert(
                format!("{target_id}:{name}"),
                (bytes::Bytes::from_static(b"{}"), std::time::Instant::now()),
            );
        }

        invalidate_promoted_crate_index(&state, artifact_id, target_id).await;

        let left: Vec<String> = state.index_cache.read().await.keys().cloned().collect();
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(target_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(left, [format!("{target_id}:other-crate")]);
    }

    /// The source row read where the copy is recorded passes only while it
    /// is live and holds the bytes that were copied.
    #[test]
    fn source_bytes_refusal_needs_the_live_row_with_the_copied_bytes() {
        let (id, repo) = (Uuid::new_v4(), Uuid::new_v4());
        let copied = "a".repeat(64);
        let scope = SourceHoldScope::new(id, repo, "pkg/1.0/pkg.tgz", &copied);
        let row =
            |id: Uuid, checksum: String| -> SourceHoldRow { (id, repo, None, None, checksum) };
        assert!(source_bytes_refusal(&scope, &[row(id, copied.clone())]).is_none());
        // CHAR(64) padding is not a change.
        assert!(source_bytes_refusal(&scope, &[row(id, format!("{copied} "))]).is_none());
        match source_bytes_refusal(&scope, &[]) {
            Some(AppError::Conflict(msg)) => assert!(msg.contains("deleted"), "{msg}"),
            other => panic!("a missing source row is a 409, got {other:?}"),
        }
        // An alias row of a manifest is not the source's own row.
        assert!(matches!(
            source_bytes_refusal(&scope, &[row(Uuid::new_v4(), copied.clone())]),
            Some(AppError::Conflict(_))
        ));
        let now = "b".repeat(64);
        match source_bytes_refusal(&scope, &[row(id, now.clone())]) {
            Some(AppError::Conflict(msg)) => assert!(
                msg.contains(&format!("sha256:{}...", &copied[..12]))
                    && msg.contains(&format!("sha256:{}...", &now[..12])),
                "{msg}"
            ),
            other => panic!("other bytes are a 409, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn announced_copies_register_target_catalog_coordinates_7002() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::artifact::Artifact;

        for (format, path, expected) in [
            ("pypi", "probe/1.2.3", "probe"),
            ("poetry", "probe/1.2.3", "probe"),
            ("jupyter", "probe/1.2.3", "probe"),
            ("cargo", "probe/1.2.3", "probe"),
            ("npm", "probe/-/probe-1.2.3.tgz", "probe"),
            (
                "maven",
                "org/acme/probe/1.2.3/probe-1.2.3.jar",
                "org.acme:probe",
            ),
        ] {
            let Some(fixture) = tdh::Fixture::setup("local", format).await else {
                return;
            };
            let target = RepositoryService::new(fixture.pool.clone())
                .get_by_id(fixture.repo_id)
                .await
                .expect("load promotion target");
            let checksum = "a".repeat(64);
            let artifact = sqlx::query_as::<_, Artifact>(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $3, 'probe', '1.2.3', 37, $2, \
                         'application/octet-stream', $3) RETURNING *",
            )
            .bind(fixture.repo_id)
            .bind(&checksum)
            .bind(path)
            .fetch_one(&fixture.pool)
            .await
            .expect("insert committed promotion copy");

            announce_promoted_copy(
                &fixture.state,
                artifact.id,
                &target,
                &artifact,
                None,
                fixture.user_id,
            )
            .await;

            let version: Option<(String, i64, String)> = sqlx::query_as(
                "SELECT pv.version, pv.size_bytes, pv.checksum_sha256 \
                 FROM packages p JOIN package_versions pv ON pv.package_id = p.id \
                 WHERE p.repository_id = $1 AND p.name = $2",
            )
            .bind(fixture.repo_id)
            .bind(expected)
            .fetch_optional(&fixture.pool)
            .await
            .expect("read destination catalog");
            fixture.teardown().await;

            assert_eq!(
                version,
                Some(("1.2.3".to_string(), 37, checksum)),
                "{format}"
            );
        }
    }

    /// #5435: a promotion into an MCP registry refuses a case-only twin of
    /// a recorded server name (`409 mcp_name_case_conflict`, nothing
    /// stored), as publish does; the recorded spelling itself still
    /// promotes. A peer replication stores the twin and reports it.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)] // a bounded read of a small test body
    async fn mcp_case_only_twins_promotion_refused_replication_reported_5435() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target, target_key, dir) = tdh::create_repo(&pool, "local", "mcp").await;
        let (user, _) = tdh::create_user(&pool).await;
        sqlx::query(
            "INSERT INTO mcp_version_tombstones (repository_id, name, version) \
             VALUES ($1, 'io.acme/tool', '1.0.0')",
        )
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
        let copy = |name: &str, version: &str| crate::models::artifact::Artifact {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path: crate::formats::mcp::storage_path(name, version),
            name: name.to_string(),
            version: Some(version.to_string()),
            size_bytes: 2,
            checksum_sha256: "a".repeat(64),
            checksum_md5: None,
            checksum_sha1: None,
            content_type: "application/json".into(),
            storage_key: format!("mcp/{name}/{version}/x.json"),
            is_deleted: false,
            uploaded_by: None,
            quarantine_status: None,
            quarantine_until: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let stored = |name: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND name = $2",
                )
                .bind(target)
                .bind(name)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let twin = copy("io.Acme/tool", "2.0.0");
        let err = insert_promoted_artifact_row(
            pool.begin().await.unwrap(),
            &pool,
            Uuid::new_v4(),
            target,
            &twin,
            user,
            None,
            None,
            Some(twin.name.as_str()),
            None,
            false,
            None,
        )
        .await
        .expect_err("a case-only twin is refused");
        let PromotedInsertError::NameCaseConflict(existing) = err else {
            panic!("expected the case conflict, got {err:?}");
        };
        assert_eq!(existing, "io.acme/tool");
        assert_eq!(stored("io.Acme/tool").await, 0, "nothing stored");
        let resp = PromotedInsertError::name_case_conflict(&twin.name, existing).into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["code"], "mcp_name_case_conflict", "{body}");
        assert!(
            body["message"].as_str().unwrap().contains("io.acme/tool"),
            "{body}"
        );

        // The recorded spelling promotes a new version.
        let same = copy("io.acme/tool", "2.0.0");
        insert_promoted_artifact_row(
            pool.begin().await.unwrap(),
            &pool,
            Uuid::new_v4(),
            target,
            &same,
            user,
            None,
            None,
            Some(same.name.as_str()),
            None,
            false,
            None,
        )
        .await
        .expect("the recorded spelling is not a twin of itself");
        assert_eq!(stored("io.acme/tool").await, 1);

        // Replication: the twin is stored as sent, then reported.
        let replicated = copy("IO.ACME/tool", "3.0.0");
        insert_promoted_artifact_row(
            pool.begin().await.unwrap(),
            &pool,
            replicated.id,
            target,
            &replicated,
            user,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
        .expect("a replication path stores the twin");
        let twins = crate::api::handlers::repositories::audit_replicated_case_twin(
            &pool,
            target,
            &target_key,
            user,
            replicated.id,
            &replicated.name,
            "3.0.0",
        )
        .await;
        assert_eq!(twins, ["io.acme/tool"]);
        assert!(
            crate::api::handlers::repositories::audit_replicated_case_twin(
                &pool,
                target,
                &target_key,
                user,
                same.id,
                "io.other/tool",
                "1.0.0",
            )
            .await
            .is_empty()
        );

        sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(target)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(target)
            .execute(&pool)
            .await
            .unwrap();
        tdh::cleanup_user(&pool, user).await;
        let _ = std::fs::remove_dir_all(dir);
    }

    // -----------------------------------------------------------------------
    // ensure_promotion_authorized
    // -----------------------------------------------------------------------

    #[test]
    fn test_ensure_promotion_authorized_admin_ok() {
        let admin = AuthExtension {
            is_admin: true,
            ..Default::default()
        };
        assert!(ensure_promotion_authorized(&admin).is_ok());
    }

    #[test]
    fn test_ensure_promotion_authorized_promote_scope_ok() {
        for is_api_token in [false, true] {
            let auth = AuthExtension {
                is_api_token,
                scopes: Some(vec!["promote:artifacts".into()]),
                ..Default::default()
            };
            assert!(ensure_promotion_authorized(&auth).is_ok());
        }
    }

    #[test]
    fn test_ensure_promotion_authorized_non_admin_denied() {
        for scopes in [None, Some(vec![]), Some(vec!["write:artifacts".into()])] {
            let auth = AuthExtension {
                scopes,
                ..Default::default()
            };
            let err = ensure_promotion_authorized(&auth).unwrap_err();
            assert!(matches!(err, AppError::Authorization(_)));
            assert!(err.to_string().contains("promote"));
        }
    }

    // -----------------------------------------------------------------------
    // rule_violations_to_policy_violations (promotion_rules -> response shape)
    // -----------------------------------------------------------------------

    fn rule_eval(
        name: &str,
        passed: bool,
        violations: &[&str],
    ) -> crate::services::promotion_rule_service::RuleEvaluationResult {
        crate::services::promotion_rule_service::RuleEvaluationResult {
            rule_id: Uuid::new_v4(),
            rule_name: name.to_string(),
            passed,
            violations: violations.iter().map(|v| v.to_string()).collect(),
            warnings: vec![],
        }
    }

    /// #3667: a failed batch item reports its reason in the promotion
    /// response's own `message` field, which used to carry the raw sqlx text.
    #[test]
    fn test_failed_response_db_message_carries_no_driver_text_3667() {
        let raw =
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#;
        let response = failed_response(
            "src/a.jar".to_string(),
            "release".to_string(),
            crate::api::handlers::db_err_message(raw).to_string(),
        );

        let message = response.message.expect("a failed item carries a message");
        assert!(
            !message.contains("invalid byte sequence") && !message.contains("UTF8"),
            "the promotion result leaked the driver message: {message}"
        );
        assert_eq!(message, "Database operation failed");
        assert!(!response.promoted);
    }

    #[test]
    fn test_rule_violations_empty_when_no_failing_rules() {
        let out = rule_violations_to_policy_violations(&[]);
        assert!(out.is_empty());
    }

    #[test]
    fn test_rule_violations_single_failing_rule_maps_name_and_messages() {
        let failing = vec![rule_eval(
            "strict-release",
            false,
            &[
                "Artifact does not have a valid signature",
                "Health score 20 < 100",
            ],
        )];
        let out = rule_violations_to_policy_violations(&failing);
        assert_eq!(out.len(), 2);
        for v in &out {
            assert_eq!(v.rule, "strict-release");
            assert_eq!(v.severity, "high");
        }
        assert_eq!(out[0].message, "Artifact does not have a valid signature");
        assert_eq!(out[1].message, "Health score 20 < 100");
    }

    #[test]
    fn test_rule_violations_many_failing_rules_flattened() {
        let failing = vec![
            rule_eval("rule-a", false, &["a1", "a2"]),
            rule_eval("rule-b", false, &["b1"]),
        ];
        let out = rule_violations_to_policy_violations(&failing);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].rule, "rule-a");
        assert_eq!(out[0].message, "a1");
        assert_eq!(out[1].rule, "rule-a");
        assert_eq!(out[1].message, "a2");
        assert_eq!(out[2].rule, "rule-b");
        assert_eq!(out[2].message, "b1");
    }

    // -----------------------------------------------------------------------
    // ensure_skip_policy_check_authorized (#4203)
    //
    // skip_policy_check switches off every promotion check in one flag, so it
    // is a break-glass admin override: a scoped non-admin token that sets it
    // is refused with 403 naming the flag, on both promote routes.
    // -----------------------------------------------------------------------

    #[test]
    fn test_skip_policy_check_admin_allowed() {
        assert!(ensure_skip_policy_check_authorized(true, true).is_ok());
        assert!(ensure_skip_policy_check_authorized(true, false).is_ok());
    }

    #[test]
    fn test_skip_policy_check_unset_always_allowed() {
        assert!(ensure_skip_policy_check_authorized(false, false).is_ok());
    }

    #[test]
    fn test_skip_policy_check_non_admin_denied_and_names_the_flag() {
        let err = ensure_skip_policy_check_authorized(false, true).unwrap_err();
        assert!(
            matches!(err, AppError::Authorization(_)),
            "a non-admin skip_policy_check must be a 403; got {err:?}"
        );
        assert!(
            err.to_string().contains("skip_policy_check"),
            "the refusal must name the flag so the caller knows what to drop; got {err}"
        );
    }

    #[test]
    fn test_skipped_policy_result_marks_the_override() {
        let doc = skipped_policy_result_json();
        assert_eq!(doc["policy_check_skipped"], serde_json::json!(true));
        assert_eq!(doc["passed"], serde_json::json!(true));
        assert!(
            doc["violations"].as_array().expect("array").is_empty(),
            "a skipped evaluation records no violations"
        );
    }

    // -----------------------------------------------------------------------
    // promotion_tenant_access_allowed (cross-tenant promote-target gate)
    //
    // Pure decision behind require_promotion_tenant_access. A repo passes the
    // tenant-ownership gate when it is public OR the caller holds a grant on it
    // (per-repo or global NULL-scoped). The is_admin capability flag is NOT a
    // tenant identity, so it is intentionally absent here.
    // -----------------------------------------------------------------------

    #[test]
    fn test_tenant_access_open_source_repo_allowed() {
        // A public source passes without a grant. Callers never pass a target
        // as open (GHSA-gj2p-hv3v-g2cr).
        assert!(promotion_tenant_access_allowed(true, false));
        assert!(promotion_tenant_access_allowed(true, true));
    }

    #[test]
    fn test_tenant_access_private_with_grant_allowed() {
        // A genuine super-admin (NULL-scoped grant) or a same-tenant operator
        // holds a grant on the private repo -> allowed.
        assert!(promotion_tenant_access_allowed(false, true));
    }

    #[test]
    fn test_tenant_access_private_without_grant_denied() {
        // The cross-tenant case: private repo in another tenant, no grant -> deny.
        assert!(!promotion_tenant_access_allowed(false, false));
    }

    // -----------------------------------------------------------------------
    // validate_promotion_repos
    // -----------------------------------------------------------------------

    fn make_repo(
        repo_type: RepositoryType,
        format: crate::models::repository::RepositoryFormat,
    ) -> crate::models::repository::Repository {
        crate::models::repository::Repository {
            versioning_enabled: false,
            id: Uuid::new_v4(),
            key: "test-repo".to_string(),
            name: "Test Repo".to_string(),
            description: None,
            format,
            repo_type,
            storage_backend: "filesystem".to_string(),
            storage_path: "/tmp/test".to_string(),
            upstream_url: None,
            visibility: crate::models::repository::RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: crate::models::repository::ReplicationPriority::LocalOnly,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn test_validate_promotion_repos_valid() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Maven,
        );
        assert!(validate_promotion_repos(&source, &target).is_ok());
    }

    #[test]
    fn test_validate_promotion_repos_source_local_is_allowed() {
        // B12 / #1376: a Local source is a hosted repository and is now an
        // allowed promotion source (local -> local release). Previously this
        // 400'd on a staging-only shape check, which broke the release-gate
        // "promotion succeeds after gate loosened" assertion.
        let source = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Maven,
        );
        assert!(validate_promotion_repos(&source, &target).is_ok());
    }

    #[test]
    fn test_validate_promotion_repos_source_remote() {
        // Remote (proxy) repos own no bytes and cannot be a promotion source.
        let source = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let err = validate_promotion_repos(&source, &target).unwrap_err();
        assert!(err.to_string().contains("hosted"));
    }

    #[test]
    fn test_validate_promotion_repos_source_virtual() {
        // Virtual (aggregate) repos own no bytes and cannot be a source.
        let source = make_repo(
            RepositoryType::Virtual,
            crate::models::repository::RepositoryFormat::Pypi,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Pypi,
        );
        let err = validate_promotion_repos(&source, &target).unwrap_err();
        assert!(err.to_string().contains("hosted"));
    }

    #[test]
    fn test_validate_promotion_repos_target_not_local() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let err = validate_promotion_repos(&source, &target).unwrap_err();
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn test_validate_promotion_repos_target_remote() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Cargo,
        );
        let target = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Cargo,
        );
        let err = validate_promotion_repos(&source, &target).unwrap_err();
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn test_validate_promotion_repos_format_mismatch() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let err = validate_promotion_repos(&source, &target).unwrap_err();
        assert!(err.to_string().contains("mismatch"));
    }

    #[test]
    fn test_validate_promotion_repos_remote_source_check_precedes_target() {
        // Source-shape check runs before the target check. A Remote source is
        // rejected for the source reason ("hosted") regardless of the target.
        let source = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Docker,
        );
        let target = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Helm,
        );
        let err = validate_promotion_repos(&source, &target).unwrap_err();
        assert!(err.to_string().contains("hosted"));
    }

    // -----------------------------------------------------------------------
    // Split validators (regression for #1376)
    //
    // The single-artifact promotion handler must be able to run quality-gate
    // evaluation BEFORE rejecting on staging-source shape. To support that
    // ordering, `validate_promotion_repos` is split into two helpers:
    //   - `validate_promotion_source_is_staging` (the staging check)
    //   - `validate_promotion_target_and_format` (target type + format match)
    //
    // These tests pin the split so a future refactor cannot silently
    // re-collapse them and re-introduce the bug from #1376.
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_promotion_source_is_staging_ok() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        assert!(validate_promotion_source_is_staging(&source).is_ok());
    }

    #[test]
    fn test_validate_promotion_source_is_staging_accepts_local() {
        // B12 / #1376: Local is hosted, so it is now an accepted source. The
        // staging-only restriction broke the release-gate loosened-promotion
        // assertion because that suite promotes from a Local source.
        let source = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Maven,
        );
        assert!(validate_promotion_source_is_staging(&source).is_ok());
    }

    #[test]
    fn test_validate_promotion_source_is_staging_rejects_remote_message_mentions_hosted() {
        // The rejection message must NOT be the legacy
        // "must be a staging repository" string, which the release-gate
        // greps for to detect the #1376 regression; it now says "hosted".
        let source = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let err = validate_promotion_source_is_staging(&source).unwrap_err();
        assert!(err.to_string().contains("hosted"));
        assert!(!err
            .to_string()
            .contains("Source repository must be a staging repository"));
    }

    #[test]
    fn test_validate_promotion_source_is_staging_rejects_remote() {
        let source = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Npm,
        );
        assert!(validate_promotion_source_is_staging(&source).is_err());
    }

    #[test]
    fn test_validate_promotion_source_is_staging_rejects_virtual() {
        let source = make_repo(
            RepositoryType::Virtual,
            crate::models::repository::RepositoryFormat::Pypi,
        );
        assert!(validate_promotion_source_is_staging(&source).is_err());
    }

    #[test]
    fn test_validate_promotion_target_and_format_ok() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Maven,
        );
        assert!(validate_promotion_target_and_format(&source, &target).is_ok());
    }

    #[test]
    fn test_validate_promotion_target_and_format_target_not_local() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let err = validate_promotion_target_and_format(&source, &target).unwrap_err();
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn test_validate_promotion_target_and_format_format_mismatch() {
        let source = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let target = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let err = validate_promotion_target_and_format(&source, &target).unwrap_err();
        assert!(err.to_string().contains("mismatch"));
    }

    /// Documents the precedence the promotion handler relies on (#1376).
    ///
    /// The handler calls `validate_promotion_source_is_staging` AFTER quality
    /// gate evaluation. If a non-hosted source (Remote/Virtual) ever appears at
    /// the handler after gate eval, the resulting error must still be a
    /// `Validation` error (HTTP 400), not silently swallowed.
    #[test]
    fn test_validate_promotion_source_is_staging_error_status_is_validation() {
        let source = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let err = validate_promotion_source_is_staging(&source).unwrap_err();
        match err {
            AppError::Validation(msg) => {
                assert!(msg.contains("hosted"));
            }
            other => panic!("expected Validation error, got {:?}", other),
        }
    }

    /// Documents the rejection-code contract for gate-blocked promotions.
    ///
    /// When the promotion handler raises an `AppError::Conflict` for a
    /// gate-blocked artifact, the response must serialize to HTTP 409 with
    /// the CONFLICT code. The release-gate accepts 403/409/422 as the valid
    /// gate-rejection set, and we pin 409 here so a future refactor cannot
    /// silently downgrade gate violations to a generic 400.
    #[test]
    fn test_quality_gate_block_returns_conflict() {
        let err = AppError::Conflict(
            "Promotion blocked by quality gate 'no-critical' \
             (health score: 42, grade: D, violations: 1)"
                .to_string(),
        );
        match err {
            AppError::Conflict(msg) => {
                assert!(msg.contains("quality gate"));
                assert!(msg.contains("blocked"));
            }
            other => panic!("expected Conflict error, got {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // Single-evaluation gate outcome (regression for #1382 review)
    //
    // The promotion handler must evaluate the quality gate exactly once per
    // request and drive both the block path (HTTP 409) and the warn path
    // (violations attached to response) from that single outcome. The tests
    // below pin:
    //   * the classifier mapping QualityGateEvaluation -> GateOutcome
    //   * the rendered Conflict message for a Block outcome
    //   * the documented ordering: gate-block precedes approval-required
    // -----------------------------------------------------------------------

    use crate::models::quality::{ComponentScores, QualityGateEvaluation, QualityGateViolation};

    fn make_gate_eval(
        passed: bool,
        action: &str,
        violations: Vec<QualityGateViolation>,
    ) -> QualityGateEvaluation {
        QualityGateEvaluation {
            passed,
            action: action.to_string(),
            gate_name: "test-gate".to_string(),
            health_score: Some(42),
            health_grade: Some("D".to_string()),
            violations,
            component_scores: ComponentScores {
                security: Some(50),
                license: Some(60),
                quality: Some(40),
                metadata: Some(70),
            },
        }
    }

    fn make_violation(rule: &str) -> QualityGateViolation {
        QualityGateViolation {
            rule: rule.to_string(),
            expected: ">=70".to_string(),
            actual: "42".to_string(),
            message: format!("Rule {} failed", rule),
        }
    }

    #[test]
    fn test_classify_gate_passed_is_not_evaluated() {
        let eval = make_gate_eval(true, "block", vec![]);
        assert!(matches!(
            classify_gate_evaluation(eval),
            GateOutcome::NotEvaluated
        ));
    }

    #[test]
    fn test_classify_gate_failed_block_is_block() {
        let eval = make_gate_eval(false, "block", vec![make_violation("min_health_score")]);
        match classify_gate_evaluation(eval) {
            GateOutcome::Block(inner) => {
                assert_eq!(inner.gate_name, "test-gate");
                assert_eq!(inner.violations.len(), 1);
            }
            other => panic!("expected Block, got {:?}", other),
        }
    }

    #[test]
    fn test_classify_gate_failed_warn_is_warn() {
        let eval = make_gate_eval(
            false,
            "warn",
            vec![
                make_violation("min_security_score"),
                make_violation("min_metadata_score"),
            ],
        );
        match classify_gate_evaluation(eval) {
            GateOutcome::Warn(violations) => {
                assert_eq!(violations.len(), 2);
                assert_eq!(violations[0].rule, "min_security_score");
                assert_eq!(violations[1].rule, "min_metadata_score");
            }
            other => panic!("expected Warn, got {:?}", other),
        }
    }

    /// Non-standard actions (anything that is not "block") fall through to
    /// the warn path. Pinning so a future "audit" or "log" action does not
    /// accidentally become a block.
    #[test]
    fn test_classify_gate_failed_unknown_action_is_warn() {
        let eval = make_gate_eval(false, "audit", vec![make_violation("min_quality_score")]);
        assert!(matches!(
            classify_gate_evaluation(eval),
            GateOutcome::Warn(_)
        ));
    }

    /// #4156: "no enabled quality gate" (and "no health score yet") are the
    /// default states of a repository, not evaluation failures, so they must
    /// be classified as a no-op and logged at DEBUG.
    #[test]
    fn test_gate_not_found_error_is_no_op() {
        assert!(gate_error_is_no_op(&AppError::NotFound(
            "No enabled quality gate found for this repository".to_string()
        )));
        assert!(gate_error_is_no_op(&AppError::NotFound(
            "No health score found for artifact; run quality checks first".to_string()
        )));
    }

    /// A genuine evaluation failure keeps the WARN log.
    #[test]
    fn test_gate_other_error_is_not_no_op() {
        assert!(!gate_error_is_no_op(&AppError::Database(
            "connection reset".to_string()
        )));
        assert!(!gate_error_is_no_op(&AppError::Internal(
            "boom".to_string()
        )));
    }

    #[test]
    fn test_gate_block_error_renders_conflict_with_gate_metadata() {
        let eval = make_gate_eval(false, "block", vec![make_violation("min_health_score")]);
        let err = gate_block_error(&eval);
        match err {
            AppError::Conflict(msg) => {
                assert!(msg.contains("Promotion blocked by quality gate"));
                assert!(msg.contains("test-gate"));
                assert!(msg.contains("health score: 42"));
                assert!(msg.contains("grade: D"));
                assert!(msg.contains("violations: 1"));
            }
            other => panic!("expected Conflict, got {:?}", other),
        }
    }

    /// Regression for #1382 review concern (1): gate evaluation must happen
    /// exactly once per request. We can't drive the full async handler from a
    /// unit test (no DB), so we assert the invariant structurally: there is
    /// exactly one call to `evaluate_quality_gate` reachable from
    /// `promote_artifact`, routed through `evaluate_gate_once`.
    #[test]
    fn test_promote_artifact_uses_single_gate_evaluation() {
        let src = include_str!("promotion.rs");

        // Locate the promote_artifact handler body. Bounded by the next
        // `pub async fn` declaration to avoid scanning the bulk handler.
        let handler_start = src
            .find("pub async fn promote_artifact(")
            .expect("promote_artifact handler must exist");
        let after_handler = &src[handler_start + 1..];
        let next_pub_async = after_handler
            .find("pub async fn ")
            .expect("expected a following pub async fn to bound the handler scope");
        let handler_body = &src[handler_start..handler_start + 1 + next_pub_async];

        // Direct `.evaluate_quality_gate(` calls inside the handler must be
        // zero: the handler must route through `evaluate_gate_once` instead.
        let direct_calls = handler_body.matches(".evaluate_quality_gate(").count();
        assert_eq!(
            direct_calls, 0,
            "promote_artifact must not call evaluate_quality_gate directly; \
             use evaluate_gate_once to enforce single-evaluation. Found {} direct call(s).",
            direct_calls
        );

        // And exactly one `evaluate_gate_once(` invocation in the handler.
        let helper_calls = handler_body.matches("evaluate_gate_once(").count();
        assert_eq!(
            helper_calls, 1,
            "promote_artifact must call evaluate_gate_once exactly once per request; \
             found {} call(s).",
            helper_calls
        );
    }

    /// Regression for #1382 review concern (2): documented ordering between
    /// quality-gate block and approval-required.
    ///
    /// Quality-gate block (HTTP 409) precedes the "approval required" hint
    /// (HTTP 200 with `promoted: false`). A gate-violating artifact in an
    /// approval-required repository must return 409, NOT the approval hint,
    /// because the approval request would be guaranteed to re-fail the gate.
    ///
    /// We assert this structurally on the handler source: the `Block` early
    /// return must appear before the `check_approval_required` call.
    /// Slice the source text of a handler body, bounded by its `pub async fn`
    /// signature and the next `pub async fn`. Shared by the structural tests so
    /// the handler-bounding boilerplate lives in one place.
    fn handler_source_body<'a>(src: &'a str, signature: &str) -> &'a str {
        let start = src
            .find(signature)
            .unwrap_or_else(|| panic!("handler not found: {signature}"));
        let after = &src[start + 1..];
        let next = after
            .find("pub async fn ")
            .expect("expected a following pub async fn to bound the handler scope");
        &src[start..start + 1 + next]
    }

    #[test]
    fn test_gate_block_precedes_approval_required() {
        let src = include_str!("promotion.rs");
        let body = handler_source_body(src, "pub async fn promote_artifact(");

        let gate_block_idx = body
            .find("GateOutcome::Block")
            .expect("handler must early-return on GateOutcome::Block");
        let approval_idx = body
            .find("check_approval_required(")
            .expect("handler must call check_approval_required");

        assert!(
            gate_block_idx < approval_idx,
            "Gate-block early return must come before approval-required check. \
             Reordering this changes the documented precedence (#1382): a \
             gate-blocked artifact in an approval-required repo returns 409, \
             not the 200 approval-required hint."
        );
    }

    /// promotion-approval-gate-bypass: when the source requires approval the
    /// /promote route must require AND consume an approved approval row before
    /// copying. We assert structurally that `promote_artifact` calls
    /// `require_and_consume_approval` and that the call sits AFTER both the
    /// `GateOutcome::Block` early return and the `check_approval_required`
    /// lookup (so the gate-block precedence and the approval gate both hold).
    #[test]
    fn test_promote_consumes_approval_after_gate_and_check() {
        let src = include_str!("promotion.rs");
        let body = handler_source_body(src, "pub async fn promote_artifact(");

        let gate_block_idx = body
            .find("GateOutcome::Block")
            .expect("handler must early-return on GateOutcome::Block");
        let check_idx = body
            .find("check_approval_required(")
            .expect("handler must call check_approval_required");
        let consume_idx = body
            .find("require_consumable_approval(")
            .expect("handler must require an approved approval row when required");
        assert!(
            body.contains("approval_required,") && {
                let insert = handler_source_body(src, "async fn insert_promoted_artifact_row(");
                insert.contains("require_and_consume_approval(")
            },
            "the approval is consumed in the transaction that records the copy"
        );

        assert!(
            gate_block_idx < consume_idx && check_idx < consume_idx,
            "the approval consume must run after the gate-block early return and \
             after the check_approval_required lookup"
        );
    }

    /// GHSA-3637-345m-6f46 item 3: every path that records a promoted copy
    /// hands the commit the promotion policy it ran before the copy, so the
    /// commit runs it again (`refuse_held_source_in_tx`).
    #[test]
    fn test_every_promote_path_runs_the_promotion_policy_again_at_commit() {
        let src = include_str!("promotion.rs");
        for handler in [
            "pub async fn promote_artifact(",
            "pub async fn promote_artifacts_bulk(",
        ] {
            assert!(
                handler_source_body(src, handler)
                    .contains(".with_promotion_policy(promotion_policy)"),
                "{handler} does not hand its promotion policy to the commit"
            );
        }
        let approval = include_str!("approval.rs");
        assert!(
            approval.contains(".with_promotion_policy(promotion_policy)"),
            "approve-execute does not hand its promotion policy to the commit"
        );
        let in_tx = handler_source_body(src, "pub(crate) async fn refuse_held_source_in_tx(");
        assert!(in_tx.contains("evaluate_promotion("));
    }

    /// promotion-approval-gate-bypass: the bulk promote path must also consume an
    /// approval per item when the source requires approval.
    #[test]
    fn test_bulk_promote_consumes_approval() {
        let src = include_str!("promotion.rs");
        let body = handler_source_body(src, "pub async fn promote_artifacts_bulk(");

        assert!(
            body.contains("check_approval_required(")
                && body.contains("require_consumable_approval(")
                && body.contains("approval_required,"),
            "bulk promote must require and consume an approval per item when required"
        );
    }

    // -----------------------------------------------------------------------
    // failed_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_failed_response_basic() {
        let resp = failed_response(
            "staging/artifact.jar".to_string(),
            "release/artifact.jar".to_string(),
            "Not found".to_string(),
        );
        assert!(!resp.promoted);
        assert_eq!(resp.source, "staging/artifact.jar");
        assert_eq!(resp.target, "release/artifact.jar");
        assert!(resp.promotion_id.is_none());
        assert!(resp.policy_violations.is_empty());
        assert_eq!(resp.message, Some("Not found".to_string()));
    }

    #[test]
    fn test_failed_response_duplicate_key() {
        let resp = failed_response(
            "staging/lib.tar.gz".to_string(),
            "release/lib.tar.gz".to_string(),
            "Artifact already exists in target".to_string(),
        );
        assert!(!resp.promoted);
        assert!(resp.message.unwrap().contains("already exists"));
    }

    #[test]
    fn test_failed_response_empty_strings() {
        let resp = failed_response(String::new(), String::new(), String::new());
        assert!(!resp.promoted);
        assert_eq!(resp.source, "");
        assert_eq!(resp.target, "");
        assert_eq!(resp.message, Some(String::new()));
    }

    // -----------------------------------------------------------------------
    // build_promotion_source_display / build_promotion_target_display
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_promotion_source_display() {
        let result = build_promotion_source_display("staging-maven", "com/example/lib-1.0.jar");
        assert_eq!(result, "staging-maven/com/example/lib-1.0.jar");
    }

    #[test]
    fn test_build_promotion_source_display_simple() {
        let result = build_promotion_source_display("my-repo", "artifact.tar.gz");
        assert_eq!(result, "my-repo/artifact.tar.gz");
    }

    #[test]
    fn test_build_promotion_target_display() {
        let result = build_promotion_target_display("release-maven", "com/example/lib-1.0.jar");
        assert_eq!(result, "release-maven/com/example/lib-1.0.jar");
    }

    #[test]
    fn test_build_promotion_target_display_nested() {
        let result = build_promotion_target_display(
            "releases",
            "org/apache/commons/commons-lang3/3.14/commons-lang3-3.14.jar",
        );
        assert_eq!(
            result,
            "releases/org/apache/commons/commons-lang3/3.14/commons-lang3-3.14.jar"
        );
    }

    // -----------------------------------------------------------------------
    // compute_promotion_pagination
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_promotion_pagination_defaults() {
        let (page, per_page, offset) = compute_promotion_pagination(None, None);
        assert_eq!(page, 1);
        assert_eq!(per_page, 20);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_compute_promotion_pagination_page_2() {
        let (page, per_page, offset) = compute_promotion_pagination(Some(2), Some(25));
        assert_eq!(page, 2);
        assert_eq!(per_page, 25);
        assert_eq!(offset, 25);
    }

    #[test]
    fn test_compute_promotion_pagination_page_3() {
        let (page, per_page, offset) = compute_promotion_pagination(Some(3), Some(10));
        assert_eq!(page, 3);
        assert_eq!(per_page, 10);
        assert_eq!(offset, 20);
    }

    #[test]
    fn test_compute_promotion_pagination_zero_page_clamps_to_1() {
        let (page, _per_page, offset) = compute_promotion_pagination(Some(0), Some(10));
        assert_eq!(page, 1);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_compute_promotion_pagination_per_page_capped_at_100() {
        let (_page, per_page, _offset) = compute_promotion_pagination(Some(1), Some(200));
        assert_eq!(per_page, 100);
    }

    #[test]
    fn test_compute_promotion_pagination_large_page() {
        let (page, per_page, offset) = compute_promotion_pagination(Some(100), Some(50));
        assert_eq!(page, 100);
        assert_eq!(per_page, 50);
        assert_eq!(offset, 4950);
    }

    // -----------------------------------------------------------------------
    // compute_total_pages
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_total_pages_exact() {
        assert_eq!(compute_total_pages(100, 20), 5);
    }

    #[test]
    fn test_compute_total_pages_remainder() {
        assert_eq!(compute_total_pages(101, 20), 6);
    }

    #[test]
    fn test_compute_total_pages_one_item() {
        assert_eq!(compute_total_pages(1, 20), 1);
    }

    #[test]
    fn test_compute_total_pages_zero_items() {
        assert_eq!(compute_total_pages(0, 20), 0);
    }

    #[test]
    fn test_compute_total_pages_per_page_one() {
        assert_eq!(compute_total_pages(5, 1), 5);
    }

    // -----------------------------------------------------------------------
    // build_success_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_success_response() {
        let promo_id = Uuid::new_v4();
        let resp = build_success_response(
            "staging/lib.jar".to_string(),
            "release/lib.jar".to_string(),
            promo_id,
            vec![],
        );
        assert!(resp.promoted);
        assert_eq!(resp.source, "staging/lib.jar");
        assert_eq!(resp.target, "release/lib.jar");
        assert_eq!(resp.promotion_id, Some(promo_id));
        assert!(resp.policy_violations.is_empty());
        assert_eq!(
            resp.message,
            Some("Artifact promoted successfully".to_string())
        );
    }

    /// A successful promotion must still REPORT warn-level violations. The
    /// builder previously hardcoded an empty list, so the violations the
    /// handler collects for a `warn`-configured quality gate were dropped on
    /// the way out and a warning gate was silent to every client.
    #[test]
    fn test_build_success_response_carries_warn_level_violations() {
        let promo_id = Uuid::new_v4();
        let resp = build_success_response(
            "staging/lib.jar".to_string(),
            "release/lib.jar".to_string(),
            promo_id,
            vec![PolicyViolation {
                rule: "min_health_score".to_string(),
                severity: "medium".to_string(),
                message: "Health score 10 is below the required 90".to_string(),
            }],
        );
        assert!(resp.promoted, "a warn-level violation must not block");
        assert_eq!(
            resp.policy_violations.len(),
            1,
            "warn-level violations must survive into the response"
        );
        assert_eq!(resp.policy_violations[0].rule, "min_health_score");
    }

    #[test]
    fn test_build_success_response_different_paths() {
        let promo_id = Uuid::new_v4();
        let resp = build_success_response(
            "staging-npm/@scope/pkg-1.0.0.tgz".to_string(),
            "releases-npm/@scope/pkg-1.0.0.tgz".to_string(),
            promo_id,
            vec![],
        );
        assert!(resp.promoted);
        assert_eq!(resp.promotion_id, Some(promo_id));
    }

    // -----------------------------------------------------------------------
    // screen_bulk_item (per-item gate + policy decision on the bulk path, #3977)
    // -----------------------------------------------------------------------

    /// F18: a bulk item refused by a scan-policy predicate reports the same
    /// per-rule gate results the single route returns, passed rules included,
    /// and a promoted item reports its passed rules too.
    #[test]
    fn screen_bulk_item_carries_every_gate_result() {
        let gate = |rule: &str, passed: bool| GateResult {
            rule: rule.to_string(),
            passed,
            reason: format!("{rule} {passed}"),
        };
        let mut blocked = policy_eval(false, PolicyAction::Block, &["policy-predicate"]);
        blocked.gate_results = vec![
            gate("cve-severity-threshold", true),
            gate("license-compliance", true),
            gate("policy-predicate", false),
        ];
        match screen_bulk_item(GateOutcome::NotEvaluated, Some(Ok(blocked))) {
            BulkItemScreening::Refused { gate_results, .. } => {
                assert_eq!(gate_results.len(), 3);
                assert!(gate_results
                    .iter()
                    .any(|g| g.rule == "policy-predicate" && !g.passed));
                assert!(gate_results.iter().filter(|g| g.passed).count() == 2);
            }
            _ => panic!("a predicate block must refuse the item"),
        }

        let mut clean = policy_eval(true, PolicyAction::Allow, &[]);
        clean.gate_results = vec![gate("require-signature", true)];
        match screen_bulk_item(GateOutcome::NotEvaluated, Some(Ok(clean))) {
            BulkItemScreening::Proceed { gate_results, .. } => {
                assert_eq!(gate_results, vec![gate("require-signature", true)]);
            }
            _ => panic!("a clean item must proceed"),
        }
    }

    fn policy_eval(
        passed: bool,
        action: PolicyAction,
        rules: &[&str],
    ) -> crate::services::promotion_policy_service::PolicyEvaluationResult {
        crate::services::promotion_policy_service::PolicyEvaluationResult {
            passed,
            action,
            violations: rules
                .iter()
                .map(
                    |r| crate::services::promotion_policy_service::PolicyViolation {
                        rule: r.to_string(),
                        severity: "critical".to_string(),
                        message: format!("{} violated", r),
                        details: None,
                    },
                )
                .collect(),
            cve_summary: None,
            license_summary: None,
            gate_results: vec![],
        }
    }

    fn rules_of(violations: &[PolicyViolation]) -> Vec<&str> {
        violations.iter().map(|v| v.rule.as_str()).collect()
    }

    #[test]
    fn test_screen_bulk_item_gate_block_refuses_with_gate_message() {
        let eval = make_gate_eval(false, "block", vec![make_violation("min_health_score")]);
        let expected = gate_block_message(&eval);
        match screen_bulk_item(GateOutcome::Block(eval), None) {
            BulkItemScreening::Refused {
                message,
                violations,
                ..
            } => {
                assert_eq!(message, expected);
                assert!(violations.is_empty());
            }
            other => panic!("gate block must refuse the item, got {:?}", other),
        }
    }

    #[test]
    fn test_screen_bulk_item_gate_block_wins_over_passing_policy() {
        let eval = make_gate_eval(false, "block", vec![]);
        let policy = Some(Ok(policy_eval(true, PolicyAction::Allow, &[])));
        assert!(matches!(
            screen_bulk_item(GateOutcome::Block(eval), policy),
            BulkItemScreening::Refused { .. }
        ));
    }

    #[test]
    fn test_screen_bulk_item_policy_block_refuses_with_its_violations() {
        let policy = Some(Ok(policy_eval(
            false,
            PolicyAction::Block,
            &["max_cve_severity", "denied_license"],
        )));
        match screen_bulk_item(GateOutcome::NotEvaluated, policy) {
            BulkItemScreening::Refused {
                message,
                violations,
                ..
            } => {
                assert_eq!(message, "Promotion blocked by policy violations");
                assert_eq!(
                    rules_of(&violations),
                    vec!["max_cve_severity", "denied_license"]
                );
                assert_eq!(violations[0].severity, "critical");
            }
            other => panic!("policy block must refuse the item, got {:?}", other),
        }
    }

    #[test]
    fn test_screen_bulk_item_policy_error_refuses_with_sanitised_message() {
        let policy = Some(Err("Database operation failed"));
        match screen_bulk_item(GateOutcome::NotEvaluated, policy) {
            BulkItemScreening::Refused {
                message,
                violations,
                ..
            } => {
                assert_eq!(
                    message,
                    "Policy evaluation failed: Database operation failed"
                );
                assert!(violations.is_empty());
            }
            other => panic!("a policy error must refuse the item, got {:?}", other),
        }
    }

    #[test]
    fn test_screen_bulk_item_failed_warn_policy_proceeds_with_violations() {
        // A failed evaluation whose action is `warn` does not block.
        let policy = Some(Ok(policy_eval(
            false,
            PolicyAction::Warn,
            &["max_cve_severity"],
        )));
        match screen_bulk_item(GateOutcome::NotEvaluated, policy) {
            BulkItemScreening::Proceed {
                violations,
                policy_result,
                ..
            } => {
                assert_eq!(rules_of(&violations), vec!["max_cve_severity"]);
                assert_eq!(policy_result["passed"], false);
                assert_eq!(policy_result["action"], "warn");
            }
            other => panic!("a warn policy must not refuse, got {:?}", other),
        }
    }

    #[test]
    fn test_screen_bulk_item_orders_policy_before_gate_warnings() {
        let gate = GateOutcome::Warn(vec![make_violation("min_health_score")]);
        let policy = Some(Ok(policy_eval(
            false,
            PolicyAction::Warn,
            &["denied_license"],
        )));
        match screen_bulk_item(gate, policy) {
            BulkItemScreening::Proceed { violations, .. } => {
                assert_eq!(
                    rules_of(&violations),
                    vec!["denied_license", "min_health_score"]
                );
                assert_eq!(violations[1].severity, "medium");
                assert_eq!(violations[1].message, "Rule min_health_score failed");
            }
            other => panic!("warnings must not refuse, got {:?}", other),
        }
    }

    #[test]
    fn test_screen_bulk_item_skipped_policy_records_empty_pass() {
        let gate = GateOutcome::Warn(vec![make_violation("min_health_score")]);
        match screen_bulk_item(gate, None) {
            BulkItemScreening::Proceed {
                violations,
                policy_result,
                ..
            } => {
                assert_eq!(rules_of(&violations), vec!["min_health_score"]);
                assert_eq!(
                    policy_result,
                    serde_json::json!({"passed": true, "violations": []})
                );
            }
            other => panic!("no evaluation must not refuse, got {:?}", other),
        }
    }

    #[test]
    fn test_screen_bulk_item_clean_item_proceeds_without_violations() {
        let policy = Some(Ok(policy_eval(true, PolicyAction::Allow, &[])));
        match screen_bulk_item(GateOutcome::NotEvaluated, policy) {
            BulkItemScreening::Proceed {
                violations,
                policy_result,
                ..
            } => {
                assert!(violations.is_empty());
                assert_eq!(policy_result["passed"], true);
                assert_eq!(policy_result["action"], "allow");
                assert!(policy_result["cve_summary"].is_null());
            }
            other => panic!("a clean item must proceed, got {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // build_bulk_summary
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_bulk_summary_all_promoted() {
        let results = vec![
            build_success_response("s/a".to_string(), "t/a".to_string(), Uuid::new_v4(), vec![]),
            build_success_response("s/b".to_string(), "t/b".to_string(), Uuid::new_v4(), vec![]),
        ];
        let summary = build_bulk_summary(2, 2, 0, results);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.promoted, 2);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.results.len(), 2);
    }

    #[test]
    fn test_build_bulk_summary_mixed_results() {
        let results = vec![
            build_success_response("s/a".to_string(), "t/a".to_string(), Uuid::new_v4(), vec![]),
            failed_response(
                "s/b".to_string(),
                "t/b".to_string(),
                "Not found".to_string(),
            ),
        ];
        let summary = build_bulk_summary(2, 1, 1, results);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.promoted, 1);
        assert_eq!(summary.failed, 1);
        assert!(summary.results[0].promoted);
        assert!(!summary.results[1].promoted);
    }

    #[test]
    fn test_build_bulk_summary_all_failed() {
        let results = vec![
            failed_response("s/a".to_string(), "t/a".to_string(), "err1".to_string()),
            failed_response("s/b".to_string(), "t/b".to_string(), "err2".to_string()),
        ];
        let summary = build_bulk_summary(2, 0, 2, results);
        assert_eq!(summary.promoted, 0);
        assert_eq!(summary.failed, 2);
    }

    #[test]
    fn test_build_bulk_summary_empty() {
        let summary = build_bulk_summary(0, 0, 0, vec![]);
        assert_eq!(summary.total, 0);
        assert_eq!(summary.promoted, 0);
        assert_eq!(summary.failed, 0);
        assert!(summary.results.is_empty());
    }

    // -----------------------------------------------------------------------
    // build_rejection_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_rejection_response() {
        let artifact_id = Uuid::new_v4();
        let rejection_id = Uuid::new_v4();
        let resp = build_rejection_response(
            artifact_id,
            "staging-maven".to_string(),
            "Failed security scan".to_string(),
            rejection_id,
        );
        assert!(resp.rejected);
        assert_eq!(resp.artifact_id, artifact_id);
        assert_eq!(resp.source, "staging-maven");
        assert_eq!(resp.reason, "Failed security scan");
        assert_eq!(resp.rejection_id, rejection_id);
    }

    #[test]
    fn test_build_rejection_response_long_reason() {
        let artifact_id = Uuid::new_v4();
        let rejection_id = Uuid::new_v4();
        let reason = "CVE-2024-12345: Critical vulnerability in log4j dependency. \
                       Artifact contains known malicious code pattern."
            .to_string();
        let resp = build_rejection_response(
            artifact_id,
            "staging".to_string(),
            reason.clone(),
            rejection_id,
        );
        assert!(resp.rejected);
        assert_eq!(resp.reason, reason);
    }

    #[test]
    fn test_build_rejection_response_empty_reason() {
        let artifact_id = Uuid::new_v4();
        let rejection_id = Uuid::new_v4();
        let resp = build_rejection_response(
            artifact_id,
            "staging".to_string(),
            String::new(),
            rejection_id,
        );
        assert!(resp.rejected);
        assert_eq!(resp.reason, "");
    }

    // -----------------------------------------------------------------------
    // Serde round-trip tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_promotion_response_serialization() {
        let resp = PromotionResponse {
            promoted: true,
            source: "staging/lib.jar".to_string(),
            target: "release/lib.jar".to_string(),
            promotion_id: Some(Uuid::nil()),
            policy_violations: vec![],
            message: Some("OK".to_string()),
            gate_results: vec![GateResult {
                rule: "require-signature".to_string(),
                passed: true,
                reason: "verified CEP-27 attestation".to_string(),
            }],
            scan_state: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            json["gate_results"],
            serde_json::json!([{
                "rule": "require-signature",
                "passed": true,
                "reason": "verified CEP-27 attestation"
            }])
        );
        assert_eq!(json["promoted"], true);
        assert_eq!(json["source"], "staging/lib.jar");
        assert_eq!(json["target"], "release/lib.jar");
        assert_eq!(json["message"], "OK");
    }

    #[test]
    fn test_bulk_promotion_response_serialization() {
        let resp = BulkPromotionResponse {
            total: 3,
            promoted: 2,
            failed: 1,
            results: vec![],
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["total"], 3);
        assert_eq!(json["promoted"], 2);
        assert_eq!(json["failed"], 1);
    }

    #[test]
    fn test_rejection_response_serialization() {
        let id = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let resp = RejectionResponse {
            rejected: true,
            artifact_id: id,
            source: "staging".to_string(),
            reason: "policy violation".to_string(),
            rejection_id: rid,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["rejected"], true);
        assert_eq!(json["artifact_id"], id.to_string());
        assert_eq!(json["rejection_id"], rid.to_string());
    }

    #[test]
    fn test_policy_violation_serialization() {
        let v = PolicyViolation {
            rule: "max-severity".to_string(),
            severity: "high".to_string(),
            message: "Critical vulnerability found".to_string(),
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["rule"], "max-severity");
        assert_eq!(json["severity"], "high");
        assert_eq!(json["message"], "Critical vulnerability found");
    }

    // -----------------------------------------------------------------------
    // Deserialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_promote_artifact_request_deserialization() {
        let json = serde_json::json!({
            "target_repository": "release-maven",
            "notes": "Promoted after review"
        });
        let req: PromoteArtifactRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.target_repository, Some("release-maven".to_string()));
        assert!(!req.skip_policy_check);
        assert_eq!(req.notes, Some("Promoted after review".to_string()));
    }

    #[test]
    fn test_promote_artifact_request_skip_policy() {
        let json = serde_json::json!({
            "target_repository": "releases",
            "skip_policy_check": true
        });
        let req: PromoteArtifactRequest = serde_json::from_value(json).unwrap();
        assert!(req.skip_policy_check);
        assert!(req.notes.is_none());
    }

    #[test]
    fn test_promote_artifact_request_no_target() {
        let json = serde_json::json!({
            "skip_policy_check": false
        });
        let req: PromoteArtifactRequest = serde_json::from_value(json).unwrap();
        assert!(req.target_repository.is_none());
        assert!(!req.skip_policy_check);
    }

    #[test]
    fn test_bulk_promote_request_deserialization() {
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let json = serde_json::json!({
            "target_repository": "releases",
            "artifact_ids": [id1, id2],
            "notes": "Bulk promotion"
        });
        let req: BulkPromoteRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.target_repository, Some("releases".to_string()));
        assert_eq!(req.artifact_ids.len(), 2);
        assert!(!req.skip_policy_check);
        assert_eq!(req.notes, Some("Bulk promotion".to_string()));
    }

    #[test]
    fn test_bulk_promote_request_no_target() {
        let id1 = Uuid::new_v4();
        let json = serde_json::json!({
            "artifact_ids": [id1]
        });
        let req: BulkPromoteRequest = serde_json::from_value(json).unwrap();
        assert!(req.target_repository.is_none());
        assert_eq!(req.artifact_ids.len(), 1);
    }

    #[test]
    fn test_reject_artifact_request_deserialization() {
        let json = serde_json::json!({
            "reason": "Contains known vulnerability",
            "notes": "CVE-2024-12345"
        });
        let req: RejectArtifactRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.reason, "Contains known vulnerability");
        assert_eq!(req.notes, Some("CVE-2024-12345".to_string()));
    }

    #[test]
    fn test_reject_artifact_request_no_notes() {
        let json = serde_json::json!({ "reason": "Policy violation" });
        let req: RejectArtifactRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.reason, "Policy violation");
        assert!(req.notes.is_none());
    }

    #[test]
    fn test_promotion_history_query_deserialization_defaults() {
        let json = serde_json::json!({});
        let query: PromotionHistoryQuery = serde_json::from_value(json).unwrap();
        assert!(query.page.is_none());
        assert!(query.per_page.is_none());
        assert!(query.artifact_id.is_none());
        assert!(query.status.is_none());
    }

    #[test]
    fn test_promotion_history_query_deserialization_full() {
        let art_id = Uuid::new_v4();
        let json = serde_json::json!({
            "page": 3,
            "per_page": 50,
            "artifact_id": art_id,
            "status": "promoted"
        });
        let query: PromotionHistoryQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.page, Some(3));
        assert_eq!(query.per_page, Some(50));
        assert_eq!(query.artifact_id, Some(art_id));
        assert_eq!(query.status, Some("promoted".to_string()));
    }

    // -----------------------------------------------------------------------
    // validate_release_target_link
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_release_target_link_valid() {
        let staging = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let release = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Maven,
        );
        assert!(validate_release_target_link(&staging, &release).is_ok());
    }

    #[test]
    fn test_validate_release_target_link_target_not_local() {
        let staging = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let remote = make_repo(
            RepositoryType::Remote,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let err = validate_release_target_link(&staging, &remote).unwrap_err();
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn test_validate_release_target_link_target_staging() {
        let staging1 = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let staging2 = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let err = validate_release_target_link(&staging1, &staging2).unwrap_err();
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn test_validate_release_target_link_format_mismatch() {
        let staging = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Maven,
        );
        let release = make_repo(
            RepositoryType::Local,
            crate::models::repository::RepositoryFormat::Npm,
        );
        let err = validate_release_target_link(&staging, &release).unwrap_err();
        assert!(err.to_string().contains("Format mismatch"));
    }

    #[test]
    fn test_validate_release_target_link_same_repo() {
        let staging = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Pypi,
        );
        let mut release = staging.clone();
        release.repo_type = RepositoryType::Local;
        // They share the same ID because release was cloned from staging.
        let err = validate_release_target_link(&staging, &release).unwrap_err();
        assert!(err.to_string().contains("itself"));
    }

    #[test]
    fn test_validate_release_target_link_virtual_target() {
        let staging = make_repo(
            RepositoryType::Staging,
            crate::models::repository::RepositoryFormat::Docker,
        );
        let virtual_repo = make_repo(
            RepositoryType::Virtual,
            crate::models::repository::RepositoryFormat::Docker,
        );
        let err = validate_release_target_link(&staging, &virtual_repo).unwrap_err();
        assert!(err.to_string().contains("local"));
    }

    // -----------------------------------------------------------------------
    // ReleaseTargetResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_release_target_response_linked() {
        let id = Uuid::new_v4();
        let resp = ReleaseTargetResponse {
            linked: true,
            release_repository_key: Some("release-maven".to_string()),
            release_repository_id: Some(id),
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["linked"], true);
        assert_eq!(json["release_repository_key"], "release-maven");
        assert_eq!(json["release_repository_id"], id.to_string());
    }

    #[test]
    fn test_release_target_response_not_linked() {
        let resp = ReleaseTargetResponse {
            linked: false,
            release_repository_key: None,
            release_repository_id: None,
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["linked"], false);
        assert!(json["release_repository_key"].is_null());
        assert!(json["release_repository_id"].is_null());
    }

    // -----------------------------------------------------------------------
    // SetReleaseTargetRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_set_release_target_request_with_key() {
        let json = serde_json::json!({
            "release_repository_key": "releases-maven"
        });
        let req: SetReleaseTargetRequest = serde_json::from_value(json).unwrap();
        assert_eq!(
            req.release_repository_key,
            Some("releases-maven".to_string())
        );
    }

    #[test]
    fn test_set_release_target_request_null_key() {
        let json = serde_json::json!({
            "release_repository_key": null
        });
        let req: SetReleaseTargetRequest = serde_json::from_value(json).unwrap();
        assert!(req.release_repository_key.is_none());
    }

    #[test]
    fn test_set_release_target_request_empty() {
        let json = serde_json::json!({});
        let req: SetReleaseTargetRequest = serde_json::from_value(json).unwrap();
        assert!(req.release_repository_key.is_none());
    }

    // -----------------------------------------------------------------------
    // stream_copy_artifact (#1608 cross-backend streaming promotion)
    // -----------------------------------------------------------------------

    use crate::error::AppError;
    use crate::storage::{PutStreamResult, StorageBackend};
    use async_trait::async_trait;
    use bytes::Bytes;
    use futures::stream::BoxStream;
    use std::sync::Arc;
    use std::sync::Mutex;

    /// A source backend that emits its payload over `get_stream` in several
    /// chunks, so the test proves we tee a multi-chunk stream rather than
    /// buffering. `get()` panics to guarantee the streaming path is used.
    struct ChunkedSource {
        payload: Bytes,
        missing: bool,
    }

    #[async_trait]
    impl StorageBackend for ChunkedSource {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            panic!("source put must not be called");
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            panic!("stream_copy_artifact must use get_stream, not get");
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(!self.missing)
        }
        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get_stream(
            &self,
            key: &str,
        ) -> crate::error::Result<BoxStream<'static, crate::error::Result<Bytes>>> {
            if self.missing {
                return Err(AppError::NotFound(format!("missing: {}", key)));
            }
            // Split the payload into two chunks to exercise multi-chunk teeing.
            let mid = self.payload.len() / 2;
            let first = self.payload.slice(0..mid);
            let second = self.payload.slice(mid..);
            let chunks: Vec<crate::error::Result<Bytes>> = vec![Ok(first), Ok(second)];
            Ok(Box::pin(futures::stream::iter(chunks)))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    /// A target backend that captures whatever was streamed into it via
    /// `put_stream`, plus the computed checksum/byte count, so the test can
    /// assert the copied object is byte-identical to the source.
    #[derive(Default)]
    struct CapturingTarget {
        received: Arc<Mutex<Vec<u8>>>,
    }

    #[async_trait]
    impl StorageBackend for CapturingTarget {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            panic!("target put must not be called; put_stream is the streaming path");
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(Bytes::from(self.received.lock().unwrap().clone()))
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }
        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }
        async fn put_stream(
            &self,
            _key: &str,
            stream: BoxStream<'static, crate::error::Result<Bytes>>,
        ) -> crate::error::Result<PutStreamResult> {
            use futures::StreamExt;
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            let mut buf = Vec::new();
            let mut total: u64 = 0;
            tokio::pin!(stream);
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                hasher.update(&chunk);
                total += chunk.len() as u64;
                buf.extend_from_slice(&chunk);
            }
            *self.received.lock().unwrap() = buf;
            Ok(PutStreamResult {
                checksum_sha256: format!("{:x}", hasher.finalize()),
                bytes_written: total,
            })
        }
    }

    #[tokio::test]
    async fn test_stream_copy_artifact_copies_bytes_across_backends() {
        // Source and target are DISTINCT backend types — the exact scenario
        // where StorageBackend::copy cannot be used and tee streaming is
        // required (#1608).
        let payload = Bytes::from_static(b"multi-gb-artifact-stand-in-payload-bytes");
        let source = ChunkedSource {
            payload: payload.clone(),
            missing: false,
        };
        let target = CapturingTarget::default();

        let result = stream_copy_artifact(&source, &target, "rpm/repo/pkg.rpm")
            .await
            .expect("stream copy should succeed");

        // The target received the exact source bytes.
        assert_eq!(
            &target.received.lock().unwrap()[..],
            &payload[..],
            "copied bytes must match the source artifact exactly"
        );
        // Byte count and digest are propagated from put_stream, preserving
        // integrity verification capability.
        assert_eq!(result.bytes_written, payload.len() as u64);
        let expected_digest = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(&payload);
            format!("{:x}", h.finalize())
        };
        assert_eq!(result.checksum_sha256, expected_digest);
    }

    #[tokio::test]
    async fn test_stream_copy_artifact_is_refused_at_the_disk_block_threshold_5191() {
        let source = ChunkedSource {
            payload: Bytes::from_static(b"bytes"),
            missing: false,
        };
        let target = CapturingTarget::default();
        crate::services::quota::disk::block_for_tests(true);
        let err = stream_copy_artifact(&source, &target, "rpm/repo/pkg.rpm")
            .await
            .expect_err("blocked: no copy");
        crate::services::quota::disk::block_for_tests(false);
        let AppError::QuotaRefused(ref refusal) = err else {
            panic!("want the disk refusal, got {err:?}");
        };
        assert_eq!(refusal.code(), "DISK_THRESHOLD_EXCEEDED");
        assert!(
            target.received.lock().unwrap().is_empty(),
            "nothing written"
        );
        // The bulk path reports the item as refused for disk, by code.
        let msg = bulk_copy_failure_message(&err);
        assert!(msg.starts_with("server storage nearly full"), "{msg}");
        assert!(msg.ends_with("(DISK_THRESHOLD_EXCEEDED)"), "{msg}");
        // Any other copy error keeps the generic message.
        assert!(
            !bulk_copy_failure_message(&AppError::Internal("x".into())).contains("DISK_THRESHOLD")
        );
        // Unblocked, the copy goes through.
        stream_copy_artifact(&source, &target, "rpm/repo/pkg.rpm")
            .await
            .expect("copies once freed");
    }

    #[tokio::test]
    async fn test_stream_copy_artifact_propagates_source_not_found() {
        // A missing source object must surface as AppError::NotFound from
        // get_stream (the storage NotFound contract, #1016) and never reach
        // the target backend.
        let source = ChunkedSource {
            payload: Bytes::new(),
            missing: true,
        };
        let target = CapturingTarget::default();

        let err = stream_copy_artifact(&source, &target, "rpm/repo/missing.rpm")
            .await
            .expect_err("missing source must error");
        assert!(matches!(err, AppError::NotFound(_)), "got {:?}", err);
        // Target must remain untouched.
        assert!(target.received.lock().unwrap().is_empty());
    }

    // -----------------------------------------------------------------------
    // DB-backed promotion_rules enforcement tests (PR #1940).
    //
    // These exercise the new promotion_rules gate on the SINGLE and BULK
    // promote handlers, plus the `max_cve_severity` unset-vs-set default fix
    // via the shared evaluator. They run under `cargo llvm-cov --lib` with a
    // live DATABASE_URL (the CI coverage job), and runtime-skip cleanly when
    // no DATABASE_URL is configured (NOT `#[ignore]`, so the coverage instrument
    // sees these paths). Mirrors the in-`src` DB-test pattern used elsewhere in
    // this crate (e.g. quality_gates.rs): `let Some(pool) = try_pool().await
    // else { return; };`.
    //
    // Relocated from backend/tests/promotion_rules_gate_tests.rs, which lived in
    // the integration target and therefore did not count toward `--lib`
    // coverage.
    // -----------------------------------------------------------------------
    mod gate_db {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::auth::AuthExtension;
        use crate::api::SharedState;
        use crate::services::promotion_rule_service::PromotionRuleService;
        use sqlx::PgPool;
        use std::sync::Arc;

        /// Create a hosted ('local') repo with its own filesystem storage dir.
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
            // genuine super-admin seeded by migration 002. The promotion
            // tenant-ownership gate requires a grant on the source/target repos;
            // a NULL-scoped assignment satisfies it for every repository, which is
            // exactly what a real cross-tenant super-admin holds.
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

        /// Create a non-super-admin user that is admin-capable (the `is_admin`
        /// capability flag is true) but tenant-scoped: it holds NO global,
        /// NULL-scoped role assignment, only the per-repo grants explicitly added
        /// via `grant_repo`. This models a tenant admin (e.g. a corp admin) in a
        /// multi-tenant deployment for the cross-tenant promotion tests.
        async fn make_tenant_admin(pool: &PgPool, tag: &str) -> Uuid {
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
            .expect("insert tenant admin");
            id
        }

        /// Grant `user` the `developer` role scoped to a single repository,
        /// mirroring the owner auto-grant in `RepositoryService::create`. Used to
        /// place a tenant admin inside one tenant's repositories only.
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

        /// A NON-admin service-account API token bearing the given scopes. Used to
        /// exercise the grantable `promote:artifacts` capability (#2042): promote
        /// is authorized for such a token, but the tenant-ownership gate still
        /// applies via the user's per-repo role grants.
        fn scoped_token_ext(user_id: Uuid, scopes: &[&str]) -> AuthExtension {
            AuthExtension {
                user_id,
                username: "pr2042-sa".to_string(),
                email: "pr2042-sa@test.local".to_string(),
                is_admin: false,
                is_api_token: true,
                is_service_account: true,
                scopes: Some(scopes.iter().map(|s| s.to_string()).collect()),
                allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
                iat_ms: None,
            }
        }

        /// Storage backend resolved through the repo's own storage_location().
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

        /// Insert an artifact whose `created_at` is now() with real bytes in the
        /// repo's storage, so any positive `min_staging_hours` rule is violated.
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

        /// Like [`make_artifact`], but at a real Maven GAV layout path
        /// (`<group path>/<artifactId>/<version>/<file>`) and with NO
        /// `packages` catalog row — the shape `promote_artifact` produces in a
        /// target repository (#3382).
        async fn make_maven_artifact(
            pool: &PgPool,
            repo_id: Uuid,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            path: &str,
        ) -> Uuid {
            let id = Uuid::new_v4();
            let bytes = bytes::Bytes::from_static(b"pr3382-maven-artifact-content");
            let checksum = {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(&bytes);
                format!("{:x}", h.finalize())
            };
            storage.put(path, bytes).await.expect("write storage");
            sqlx::query(
                r#"
                INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes,
                                       checksum_sha256, content_type, storage_key, is_deleted)
                VALUES ($1, $2, 'widget', $3, '1.0', 29, $4,
                        'application/java-archive', $3, false)
                "#,
            )
            .bind(id)
            .bind(repo_id)
            .bind(path)
            .bind(&checksum)
            .execute(pool)
            .await
            .expect("insert maven artifact");
            id
        }

        /// Like [`make_artifact`], but stamps an explicit `origin` on the row
        /// — the shape a proxied, mirrored or migrated artifact has once it
        /// sits in a hosted staging repository. The migration-227 fill
        /// trigger keeps a supplied origin and derives only when the column
        /// is NULL, so this models a real source row rather than a fixture
        /// the database would reject. Returns `(artifact_id, path)`.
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

        /// The stored path of an artifact row, so a test can look the
        /// promotion copy up in the target repository by the same path.
        async fn artifact_path(pool: &PgPool, id: Uuid) -> String {
            let (path,): (String,) = sqlx::query_as("SELECT path FROM artifacts WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("artifact path");
            path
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

        // ---- tenant-ownership gate on promote target (xtenant) ---------------
        //
        // A promotion crosses a tenant boundary when an admin-capable principal
        // authorized for one tenant's repos names another tenant's repo as the
        // target. `require_promotion_tenant_access` rejects this with 403 on
        // every promote path. These tests drive a tenant-scoped admin (per-repo
        // grants only, NO global NULL-scoped assignment) across the single, bulk,
        // and approval-execute paths.

        /// Cross-tenant SINGLE promote: tenant admin owns the SOURCE (corp) but
        /// not the TARGET (globex) -> 403, no copy.
        #[tokio::test]
        async fn test_single_promote_cross_tenant_target_blocked() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-xt-ss-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-xt-st-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "xt-corp-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "xt-globex-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let corp_admin = make_tenant_admin(&pool, "xt-corp").await;
            // corp admin owns only the source (corp) repo, NOT the globex target.
            grant_repo(&pool, corp_admin, src).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "xt").await;

            let err = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(corp_admin)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect_err("cross-tenant single promote must be rejected");
            assert!(
                matches!(err, AppError::Authorization(_)),
                "cross-tenant promote must be a 403 Authorization error; got {:?}",
                err
            );
            assert!(
                !target_has_artifact(&pool, tgt, "xt").await,
                "a cross-tenant single promote must NOT copy the artifact"
            );

            cleanup(&pool, &[src, tgt], corp_admin).await;
        }

        /// Seed a completed scan with one high finding on `artifact` and acknowledge
        /// it. Returns the scan id.
        async fn seed_acknowledged_scan(
            pool: &PgPool,
            repo: Uuid,
            artifact: Uuid,
            by: Uuid,
        ) -> Uuid {
            let scan: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                           findings_count, high_count, completed_at, checksum_sha256) \
                 SELECT $1, $2, 'dependency', 'completed', 1, 1, NOW(), checksum_sha256 \
                 FROM artifacts WHERE id = $1 RETURNING id",
            )
            .bind(artifact)
            .bind(repo)
            .fetch_one(pool)
            .await
            .expect("insert scan");
            let finding: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
                                            affected_component, affected_version) \
                 VALUES ($1, $2, 'high', 'seed', 'CVE-2031-5153', 'lodash', '4') RETURNING id",
            )
            .bind(scan)
            .bind(artifact)
            .fetch_one(pool)
            .await
            .expect("insert finding");
            crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                pool.clone(),
            )
            .acknowledge_finding(
                finding,
                &crate::services::finding_acknowledgements::AckActor::new(
                    by,
                    crate::models::access_scope::AccessScope::Admin,
                ),
                Some("accepted"),
                Default::default(),
            )
            .await
            .expect("acknowledge");
            scan
        }

        /// #5153: both promote routes hand the copy its verdict and decisions, so
        /// the target's policy sees a scanned artifact with an accepted finding.
        #[tokio::test]
        async fn test_promote_carries_verdict_and_acknowledgements_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "c5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "c5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "c5153").await;
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                            block_on_fail, is_enabled) \
                 VALUES ($1, $2, 'high', true, false, true)",
            )
            .bind(format!("c5153-{tgt}"))
            .bind(tgt)
            .execute(&pool)
            .await
            .expect("target policy");
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            let single = make_artifact(&pool, src, &storage, "c5153a").await;
            seed_acknowledged_scan(&pool, src, single, user).await;
            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), single)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("single promote");
            assert!(res.0.promoted, "{:?}", res.0.message);

            let bulk = make_artifact(&pool, src, &storage, "c5153b").await;
            seed_acknowledged_scan(&pool, src, bulk, user).await;
            let res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![bulk],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote");
            assert_eq!(res.0.promoted, 1, "{:?}", res.0.results);

            let copies: Vec<Uuid> =
                sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_all(&pool)
                    .await
                    .expect("copies");
            assert_eq!(copies.len(), 2);
            for copy in copies {
                let result = crate::services::policy_service::PolicyService::new(pool.clone())
                    .evaluate_artifact(copy, tgt)
                    .await
                    .expect("evaluate");
                assert!(
                    result.allowed,
                    "the copy must arrive scanned and acknowledged: {:?}",
                    result.violations
                );
                let (rows, acknowledged): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE is_acknowledged) \
                     FROM scan_findings_effective WHERE artifact_id = $1",
                )
                .bind(copy)
                .fetch_one(&pool)
                .await
                .expect("copied findings");
                assert_eq!((rows, acknowledged), (1, 1));
            }

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// #6549: a copy arriving by promotion is pushed to the target's
        /// subscribed peers right away, on both promote routes, like an upload.
        #[tokio::test]
        async fn test_promote_queues_push_to_subscribed_peers_6549() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr6549-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr6549-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "c6549-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "c6549-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "c6549").await;
            let peer = tdh::subscribe_push_peer(&pool, tgt, "promote-6549").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            let single = make_artifact(&pool, src, &storage, "c6549a").await;
            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), single)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("single promote");
            assert!(res.0.promoted, "{:?}", res.0.message);

            let bulk = make_artifact(&pool, src, &storage, "c6549b").await;
            let res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![bulk],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote");
            assert_eq!(res.0.promoted, 1, "{:?}", res.0.results);

            let mut expected: Vec<String> =
                sqlx::query_scalar("SELECT path FROM artifacts WHERE id = ANY($1)")
                    .bind(vec![single, bulk])
                    .fetch_all(&pool)
                    .await
                    .expect("source paths");
            expected.sort();
            let queued = tdh::queued_push_paths(&pool, peer, tgt).await;
            tdh::delete_push_peer(&pool, peer).await;
            cleanup(&pool, &[src, tgt], user).await;
            assert_eq!(
                queued, expected,
                "both promoted copies must be queued for the peer"
            );
        }

        #[tokio::test]
        async fn concurrent_promotions_cannot_both_spend_the_remaining_quota_6978() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-src-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-tgt-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "quota-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "quota-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "quota").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let one = make_artifact(&pool, src, &storage, "one").await;
            let two = make_artifact(&pool, src, &storage, "two").await;
            // One copy fits. Drive two different keys against the same target.
            sqlx::query("UPDATE repositories SET quota_bytes = 23 WHERE id = $1")
                .bind(tgt)
                .execute(&pool)
                .await
                .unwrap();
            let promote = |id| {
                promote_artifact(
                    State(state.clone()),
                    Extension(admin_ext(user)),
                    Path((src_key.clone(), id)),
                    Json(PromoteArtifactRequest {
                        target_repository: Some(tgt_key.clone()),
                        skip_policy_check: true,
                        notes: None,
                    }),
                )
            };
            let (left, right) = tokio::join!(promote(one), promote(two));
            let (winner, loser) = if left.is_ok() {
                (left, right)
            } else {
                (right, left)
            };
            assert!(winner.unwrap().0.promoted);
            assert!(matches!(loser, Err(AppError::QuotaRefused(_))));
            let charged: i64 = sqlx::query_scalar(
                "SELECT hosted_bytes FROM repository_usage_ledger WHERE repository_id = $1",
            )
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(charged, 23);
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(count, 1);
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
        }

        #[tokio::test]
        async fn promotion_charges_target_and_journals_before_copy_6978() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-src-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-tgt-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "quota-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "quota-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "quota").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let one = make_artifact(&pool, src, &storage, "one").await;
            let two = make_artifact(&pool, src, &storage, "two").await;
            let target = RepositoryService::new(pool.clone())
                .get_by_id(tgt)
                .await
                .unwrap();
            let key = format!("one/{one}");
            let digest: String =
                sqlx::query_scalar("SELECT checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(one)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let reserved = reserve_promotion_target(&pool, &target, &key, &key, &digest)
                .await
                .unwrap();
            assert!(matches!(reserved, TargetReservation::Free(_)));
            // Simulate worker loss after the storage write, before the row
            // is published. Only the independent journal should survive.
            let destination = storage_for(&state, &pool, tgt).await;
            stream_copy_artifact(&*storage, &*destination, &key)
                .await
                .unwrap();
            drop(reserved);
            assert!(destination.exists(&key).await.unwrap());
            let missing: bool = sqlx::query_scalar(
                "SELECT NOT EXISTS(SELECT 1 FROM artifacts WHERE repository_id = $1 AND path = $2)",
            )
            .bind(tgt)
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(missing);
            let durable: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM oci_gc_candidates WHERE source_repository_id = $1 \
                 AND storage_key = $2 AND leased_at IS NULL)",
            )
            .bind(tgt)
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(durable);
            sqlx::query("UPDATE repositories SET quota_bytes = 1 WHERE id = $1")
                .bind(tgt)
                .execute(&pool)
                .await
                .unwrap();
            let single = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), one)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            assert!(matches!(single, Err(AppError::QuotaRefused(_))));
            sqlx::query("UPDATE repositories SET quota_bytes = 23 WHERE id = $1")
                .bind(tgt)
                .execute(&pool)
                .await
                .unwrap();
            let bulk = promote_artifacts_bulk(
                State(state),
                Extension(admin_ext(user)),
                Path(src_key),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key),
                    artifact_ids: vec![one, two],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .unwrap();
            assert_eq!((bulk.0.promoted, bulk.0.failed), (1, 1));
            let copies: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(copies, 1);
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
        }

        /// A source artifact its own repository holds or has rejected is not
        /// promoted, on either route and even with `skip_policy_check`: the
        /// single route answers the download gate's 409 (held) or 403
        /// (rejected), the bulk route fails the item, and nothing reaches the
        /// target, where the copy would carry no hold.
        #[tokio::test]
        async fn test_promote_refuses_a_held_or_rejected_source() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-held-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-held-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "held-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "held-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "held").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let hold = |id: Uuid, status: &'static str| {
                let pool = pool.clone();
                async move {
                    sqlx::query(
                        "UPDATE artifacts SET quarantine_status = $2, \
                         quarantine_until = NOW() + INTERVAL '1 day' WHERE id = $1",
                    )
                    .bind(id)
                    .bind(status)
                    .execute(&pool)
                    .await
                    .expect("hold the artifact");
                }
            };
            let single = |artifact: Uuid| {
                promote_artifact(
                    State(state.clone()),
                    Extension(admin_ext(user)),
                    Path((src_key.clone(), artifact)),
                    Json(PromoteArtifactRequest {
                        target_repository: Some(tgt_key.clone()),
                        skip_policy_check: true,
                        notes: None,
                    }),
                )
            };

            let held = make_artifact(&pool, src, &storage, "heldq").await;
            hold(held, "quarantined").await;
            let held_res = single(held).await;

            let rejected = make_artifact(&pool, src, &storage, "heldr").await;
            hold(rejected, "rejected").await;
            let rejected_res = single(rejected).await;

            let bulk = make_artifact(&pool, src, &storage, "heldb").await;
            hold(bulk, "quarantined").await;
            let clean = make_artifact(&pool, src, &storage, "heldc").await;
            let bulk_res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![bulk, clean],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;

            let copies: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("copies");
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            // Every sub-case is checked before failing, so each one's answer
            // is on record.
            let mut failures = Vec::new();
            if !matches!(held_res, Err(AppError::Conflict(_))) {
                failures.push(format!(
                    "a held source answers the download gate's 409, got {:?}",
                    held_res.map(|r| r.0.promoted)
                ));
            }
            if !matches!(rejected_res, Err(AppError::Authorization(_))) {
                failures.push(format!(
                    "a rejected source answers the download gate's 403, got {:?}",
                    rejected_res.map(|r| r.0.promoted)
                ));
            }
            let bulk_res = bulk_res.expect("bulk answers per item");
            if (bulk_res.0.promoted, bulk_res.0.failed) != (1, 1) {
                failures.push(format!(
                    "a held source fails its bulk item and the clean one is promoted: {:?}",
                    bulk_res.0.results
                ));
            }
            if copies != 1 {
                failures.push(format!(
                    "only the clean bulk item may reach the target, found {copies} rows"
                ));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// Store `body` as an OCI manifest object of `repo` and record an
        /// `artifacts` row for it at `v2/<image>/manifests/<reference>`, with
        /// `status` as its quarantine status. Returns the row id and digest.
        async fn put_manifest_row(
            pool: &PgPool,
            repo: Uuid,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            image: &str,
            reference: Option<&str>,
            body: &[u8],
            status: Option<&str>,
        ) -> (Uuid, String) {
            let hex = {
                use sha2::{Digest, Sha256};
                format!("{:x}", Sha256::digest(body))
            };
            let digest = format!("sha256:{hex}");
            let key = crate::api::handlers::oci_v2::manifest_storage_key(&digest);
            storage
                .put(&key, bytes::Bytes::copy_from_slice(body))
                .await
                .expect("put manifest");
            let reference = reference.unwrap_or(&digest);
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted, quarantine_status, \
                 quarantine_until) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, \
                 'application/vnd.oci.image.manifest.v1+json', $8, false, $9, \
                 CASE WHEN $9::text IS NULL THEN NULL ELSE NOW() + INTERVAL '1 day' END)",
            )
            .bind(id)
            .bind(repo)
            .bind(image)
            .bind(format!("v2/{image}/manifests/{reference}"))
            .bind(reference)
            .bind(body.len() as i64)
            .bind(&hex)
            .bind(&key)
            .bind(status)
            .execute(pool)
            .await
            .expect("insert manifest row");
            (id, digest)
        }

        async fn tag_manifest(
            pool: &PgPool,
            repo: Uuid,
            image: &str,
            tag: &str,
            digest: &str,
            ct: &str,
        ) {
            sqlx::query(
                "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, \
                 manifest_content_type) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(repo)
            .bind(image)
            .bind(tag)
            .bind(digest)
            .bind(ct)
            .execute(pool)
            .await
            .expect("tag manifest");
        }

        /// A hold on an OCI manifest binds to its bytes, under every reference
        /// (#5457): with tag `1.0` rejected and tag `latest` naming the same
        /// digest unheld, promoting `latest` is refused with the rejection's
        /// 403, on the single and the bulk route, and nothing reaches the
        /// target, where the copy would carry no hold.
        #[tokio::test]
        async fn test_promote_refuses_a_clean_tag_of_a_rejected_manifest() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-alias-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-alias-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "alias-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "alias-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "alias").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let body = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":2},"layers":[]}"#;
            let (_, digest) = put_manifest_row(
                &pool,
                src,
                &storage,
                "img",
                Some("1.0"),
                body,
                Some("rejected"),
            )
            .await;
            let (latest, _) =
                put_manifest_row(&pool, src, &storage, "img", Some("latest"), body, None).await;
            assert!(digest.starts_with("sha256:"));

            let single = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), latest)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let bulk = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![latest],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let copies: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("copies");
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if !matches!(single, Err(AppError::Authorization(_))) {
                failures.push(format!(
                    "a clean tag of a rejected manifest answers 403, got {:?}",
                    single.map(|r| r.0.promoted)
                ));
            }
            let bulk = bulk.expect("bulk answers per item");
            if (bulk.0.promoted, bulk.0.failed) != (0, 1) {
                failures.push(format!("the bulk item fails: {:?}", bulk.0.results));
            }
            if copies != 0 {
                failures.push(format!("nothing may reach the target, found {copies} rows"));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// A migrated manifest's source-layout row
        /// (`<image>/<reference>/manifest.json`) is one of its aliases: with
        /// the canonical `v2/.../manifests/1.0` row rejected, promoting the
        /// clean legacy row is refused with the rejection's 403, and nothing
        /// reaches the target (where the startup reindex would register the
        /// migrated copy and serve it).
        #[tokio::test]
        async fn test_promote_refuses_a_clean_legacy_alias_of_a_rejected_manifest() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-legacy-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-legacy-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "legacy-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "legacy-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "legacy").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let body = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","size":2},"layers":[]}"#;
            let (_, digest) = put_manifest_row(
                &pool,
                src,
                &storage,
                "img",
                Some("1.0"),
                body,
                Some("rejected"),
            )
            .await;
            let hex = digest.trim_start_matches("sha256:").to_string();
            let legacy = Uuid::new_v4();
            let legacy_path = "img/1.0/manifest.json";
            storage
                .put(legacy_path, bytes::Bytes::from_static(body))
                .await
                .expect("put legacy object");
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'img', $3, '1.0', $4, $5, \
                 'application/vnd.oci.image.manifest.v1+json', $3, false)",
            )
            .bind(legacy)
            .bind(src)
            .bind(legacy_path)
            .bind(body.len() as i64)
            .bind(&hex)
            .execute(&pool)
            .await
            .expect("insert legacy row");

            let single = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), legacy)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let copies: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("copies");
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if !matches!(single, Err(AppError::Authorization(_))) {
                failures.push(format!(
                    "a clean legacy alias of a rejected manifest answers 403, got {:?}",
                    single.map(|r| r.0.promoted)
                ));
            }
            if copies != 0 {
                failures.push(format!("nothing may reach the target, found {copies} rows"));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// The approval an approval-required source needs is spent only with
        /// the copy it authorizes: a promotion refused after the approval
        /// check (here, an index whose child manifest is held, found while
        /// the image is walked) answers the hold's 409 and leaves the
        /// approval unconsumed for a later promotion.
        #[tokio::test]
        async fn test_a_late_hold_refusal_does_not_spend_the_approval() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-spend-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-spend-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "spend-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "spend-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "spend").await;
            let requester = make_admin(&pool, "spend-r").await;
            sqlx::query("UPDATE repositories SET require_approval = true WHERE id = $1")
                .bind(src)
                .execute(&pool)
                .await
                .expect("require approval");
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let child = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","size":2},"layers":[]}"#;
            let (_, child_digest) = put_manifest_row(
                &pool,
                src,
                &storage,
                "app",
                None,
                child,
                Some("quarantined"),
            )
            .await;
            let index = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{child_digest}","size":{}}}]}}"#,
                child.len()
            );
            let (root, index_digest) = put_manifest_row(
                &pool,
                src,
                &storage,
                "app",
                Some("v1"),
                index.as_bytes(),
                None,
            )
            .await;
            tag_manifest(
                &pool,
                src,
                "app",
                "v1",
                &index_digest,
                "application/vnd.oci.image.index.v1+json",
            )
            .await;
            let approval = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
                 requested_by, status, skip_policy_check, reviewed_at, consumed_at) \
                 VALUES ($1, $2, $3, $4, $5, 'approved', true, NOW(), NULL)",
            )
            .bind(approval)
            .bind(root)
            .bind(src)
            .bind(tgt)
            .bind(requester)
            .execute(&pool)
            .await
            .expect("approved approval");

            let single = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), root)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let (unspent,): (bool,) =
                sqlx::query_as("SELECT consumed_at IS NULL FROM promotion_approvals WHERE id = $1")
                    .bind(approval)
                    .fetch_one(&pool)
                    .await
                    .expect("approval row");
            cleanup(&pool, &[src, tgt], user).await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(requester)
                .execute(&pool)
                .await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if !matches!(single, Err(AppError::Conflict(_))) {
                failures.push(format!(
                    "an index with a held child answers 409, got {:?}",
                    single.map(|r| r.0.promoted)
                ));
            }
            if !unspent {
                failures.push("the refused promotion spent the approval".into());
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// Write `content` over `artifact`'s object and row in place, as a
        /// re-upload to the same path does: the row keeps its id and gets new
        /// bytes. Returns the new sha256.
        async fn overwrite_in_place(
            pool: &PgPool,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            artifact: Uuid,
            content: &'static [u8],
        ) -> String {
            use sha2::{Digest, Sha256};
            let checksum = format!("{:x}", Sha256::digest(content));
            let key: String = sqlx::query_scalar("SELECT storage_key FROM artifacts WHERE id = $1")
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

        /// An approval authorizes the bytes it was requested for. Once other
        /// bytes are written over the artifact (same id), promoting it from an
        /// approval-required source is refused, single and bulk, nothing
        /// reaches the target, and the approval is not spent.
        #[tokio::test]
        async fn test_promote_refuses_an_approval_for_bytes_written_after_it() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-pswap-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-pswap-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "pswap-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "pswap-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "pswap").await;
            let requester = make_admin(&pool, "pswap-r").await;
            sqlx::query("UPDATE repositories SET require_approval = true WHERE id = $1")
                .bind(src)
                .execute(&pool)
                .await
                .expect("require approval");
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pswap").await;
            let approval = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
                 requested_by, status, skip_policy_check, reviewed_by, reviewed_at, consumed_at) \
                 VALUES ($1, $2, $3, $4, $5, 'approved', true, $6, NOW(), NULL)",
            )
            .bind(approval)
            .bind(artifact)
            .bind(src)
            .bind(tgt)
            .bind(requester)
            .bind(user)
            .execute(&pool)
            .await
            .expect("approved approval");
            let written =
                overwrite_in_place(&pool, &storage, artifact, b"bytes written after approval")
                    .await;

            let single = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let bulk = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![artifact],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let promoted: Vec<String> = sqlx::query_scalar(
                "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1",
            )
            .bind(tgt)
            .fetch_all(&pool)
            .await
            .expect("target rows");
            let (unspent,): (bool,) =
                sqlx::query_as("SELECT consumed_at IS NULL FROM promotion_approvals WHERE id = $1")
                    .bind(approval)
                    .fetch_one(&pool)
                    .await
                    .expect("approval row");
            cleanup(&pool, &[src, tgt], user).await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(requester)
                .execute(&pool)
                .await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            match &single {
                Err(AppError::Conflict(msg)) if msg.contains("bytes it holds now") => {}
                other => failures.push(format!(
                    "an approval for other bytes answers the OtherBytes 409, got {:?}",
                    other
                        .as_ref()
                        .map(|r| r.0.promoted)
                        .map_err(|e| e.to_string())
                )),
            }
            match bulk {
                Ok(res)
                    if res.0.promoted == 0
                        && res.0.failed == 1
                        && res.0.results.iter().all(|r| {
                            r.message
                                .as_deref()
                                .is_some_and(|m| m.contains("bytes it holds now"))
                        }) => {}
                other => failures.push(format!(
                    "the bulk item fails with the OtherBytes refusal, got {:?}",
                    other.map(|r| r.0.results).map_err(|e| e.to_string())
                )),
            }
            if !promoted.is_empty() {
                failures.push(format!(
                    "nothing may reach the target, found {promoted:?} (overwritten: {written})"
                ));
            }
            if !unspent {
                failures.push("the refused promotion spent the approval".into());
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// The source row is read again where the copy is recorded. If it was
        /// rejected and trashed while its bytes were copied, or overwritten
        /// with other bytes, the copy is not recorded: the commit answers 409
        /// and the target gets no row.
        #[tokio::test]
        async fn test_a_source_trashed_or_overwritten_during_the_copy_is_not_recorded() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-tcopy-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-tcopy-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "tcopy-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "tcopy-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "tcopy").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let mut failures = Vec::new();
            for case in ["rejected then trashed", "overwritten"] {
                let id = make_artifact(&pool, src, &storage, "tcopy").await;
                // What the promotion read and copied.
                let captured = fetch_source_artifact(&pool, id, src)
                    .await
                    .expect("read source")
                    .expect("live source");
                let scope = SourceHoldScope::new(
                    captured.id,
                    captured.repository_id,
                    &captured.path,
                    &captured.checksum_sha256,
                );
                // Meanwhile, during the copy.
                if case == "overwritten" {
                    overwrite_in_place(&pool, &storage, id, b"bytes written during the copy").await;
                } else {
                    sqlx::query(
                        "UPDATE artifacts SET quarantine_status = 'rejected' WHERE id = $1",
                    )
                    .bind(id)
                    .execute(&pool)
                    .await
                    .expect("reject");
                    sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                        .bind(id)
                        .execute(&pool)
                        .await
                        .expect("trash");
                }
                let recorded = insert_promoted_artifact_row(
                    pool.begin().await.unwrap(),
                    &pool,
                    Uuid::new_v4(),
                    tgt,
                    &captured,
                    user,
                    None,
                    None,
                    None,
                    Some(&scope),
                    false,
                    None,
                )
                .await;
                if !matches!(
                    recorded,
                    Err(PromotedInsertError::Held(AppError::Conflict(_)))
                ) {
                    failures.push(format!(
                        "a source {case} during the copy is refused with 409, got {recorded:?}"
                    ));
                }
                let copies: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                        .bind(tgt)
                        .fetch_one(&pool)
                        .await
                        .expect("copies");
                if copies != 0 {
                    failures.push(format!(
                        "a source {case} during the copy reached the target"
                    ));
                    let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                        .bind(tgt)
                        .execute(&pool)
                        .await;
                }
            }
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// GHSA-3637-345m-6f46 item 3: the promotion policy the promotion ran
        /// before the copy runs again where the copy is recorded, after the
        /// source rows are read `FOR SHARE`. A critical finding on the copied
        /// bytes that lands while they are copied refuses the promotion, and
        /// nothing reaches the target. Controls: with no new finding the copy
        /// is recorded, and with the policy skipped (`skip_policy_check`) the
        /// commit-time check is skipped too, as the pre-copy one is.
        #[tokio::test]
        async fn test_a_finding_that_lands_during_the_copy_refuses_the_promotion() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-tpol-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-tpol-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "tpol-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "tpol-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "tpol").await;
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                            block_on_fail, is_enabled) \
                 VALUES ($1, $2, 'high', true, false, true)",
            )
            .bind(format!("tpol-{src}"))
            .bind(src)
            .execute(&pool)
            .await
            .expect("source policy");
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let gate = crate::services::promotion_policy_service::PromotionGateContext {
                target_repository_id: tgt,
                promoter_may_acknowledge: false,
            };
            let mut failures = Vec::new();
            for (case, finding_lands, policy_runs) in [
                ("a critical finding lands", true, true),
                ("nothing lands (control)", false, true),
                ("policy skipped (control)", true, false),
            ] {
                let id = make_artifact(&pool, src, &storage, "tpol").await;
                // The clean scan the pre-copy gate passed on.
                sqlx::query(
                    "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                               findings_count, completed_at, checksum_sha256) \
                     SELECT $1, $2, 'dependency', 'completed', 0, NOW() - interval '1 minute', \
                            checksum_sha256 \
                     FROM artifacts WHERE id = $1",
                )
                .bind(id)
                .bind(src)
                .execute(&pool)
                .await
                .expect("clean scan");
                let captured = fetch_source_artifact(&pool, id, src)
                    .await
                    .expect("read source")
                    .expect("live source");
                let before = PromotionPolicyService::new(pool.clone())
                    .evaluate_promotion(id, src, Some(gate))
                    .await
                    .expect("pre-copy policy");
                if !before.passed {
                    failures.push(format!(
                        "{case}: control: the pre-copy policy refused {:?}",
                        before.violations
                    ));
                }
                let scope = SourceHoldScope::new(
                    captured.id,
                    captured.repository_id,
                    &captured.path,
                    &captured.checksum_sha256,
                )
                .with_promotion_policy(policy_runs.then_some(gate));
                // Meanwhile, during the copy: a rescan of the same bytes
                // completes with a critical finding.
                if finding_lands {
                    let scan: Uuid = sqlx::query_scalar(
                        "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                                   findings_count, critical_count, completed_at, \
                                                   checksum_sha256) \
                         SELECT $1, $2, 'dependency', 'completed', 1, 1, NOW(), checksum_sha256 \
                         FROM artifacts WHERE id = $1 RETURNING id",
                    )
                    .bind(id)
                    .bind(src)
                    .fetch_one(&pool)
                    .await
                    .expect("critical scan");
                    sqlx::query(
                        "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, \
                                                    cve_id, affected_component, affected_version) \
                         VALUES ($1, $2, 'critical', 'landed', 'CVE-2031-3637', 'libx', '1')",
                    )
                    .bind(scan)
                    .bind(id)
                    .execute(&pool)
                    .await
                    .expect("critical finding");
                }
                let recorded = insert_promoted_artifact_row(
                    pool.begin().await.expect("begin"),
                    &pool,
                    Uuid::new_v4(),
                    tgt,
                    &captured,
                    user,
                    None,
                    None,
                    None,
                    Some(&scope),
                    false,
                    None,
                )
                .await;
                let copies: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                        .bind(tgt)
                        .fetch_one(&pool)
                        .await
                        .expect("copies");
                let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .execute(&pool)
                    .await;
                eprintln!("{case}: insert -> {recorded:?}, copies in the target = {copies}");
                let refused = matches!(recorded, Err(PromotedInsertError::Held(_)));
                let should_refuse = finding_lands && policy_runs;
                if should_refuse && (!refused || copies != 0) {
                    failures.push(format!(
                        "{case}: the promotion was recorded with a critical finding on the \
                         copied bytes ({recorded:?}, {copies} copies)"
                    ));
                }
                if !should_refuse && (recorded.is_err() || copies != 1) {
                    failures.push(format!(
                        "{case}: control: expected the copy recorded, got {recorded:?}, \
                         {copies} copies"
                    ));
                }
            }
            let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
                .bind(src)
                .execute(&pool)
                .await;
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// An index's child manifests are copied with it (#4578), so a hold on
        /// a child holds the promotion: an unheld index tag whose child is
        /// quarantined is refused with the hold's 409, and nothing (no row,
        /// no object) reaches the target.
        #[tokio::test]
        async fn test_promote_refuses_an_index_with_a_held_child() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-child-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-child-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "child-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "child-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "child").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let target_storage = storage_for(&state, &pool, tgt).await;
            // A complete image: the child's config blob is in the source.
            let config = b"{}";
            let config_digest = {
                use sha2::{Digest, Sha256};
                format!("sha256:{:x}", Sha256::digest(config))
            };
            let config_key = format!("oci-blobs/{config_digest}");
            storage
                .put(&config_key, bytes::Bytes::from_static(config))
                .await
                .expect("put config");
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 VALUES ($1, $2, 2, $3)",
            )
            .bind(src)
            .bind(&config_digest)
            .bind(&config_key)
            .execute(&pool)
            .await
            .expect("blob row");
            let child = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":2}},"layers":[]}}"#
            );
            let child = child.as_bytes();
            let (_, child_digest) = put_manifest_row(
                &pool,
                src,
                &storage,
                "app",
                None,
                child,
                Some("quarantined"),
            )
            .await;
            let index = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{child_digest}","size":{}}}]}}"#,
                child.len()
            );
            let (root, index_digest) = put_manifest_row(
                &pool,
                src,
                &storage,
                "app",
                Some("v1"),
                index.as_bytes(),
                None,
            )
            .await;
            tag_manifest(
                &pool,
                src,
                "app",
                "v1",
                &index_digest,
                "application/vnd.oci.image.index.v1+json",
            )
            .await;

            let single = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), root)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let copies: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("copies");
            let child_copied = target_storage
                .exists(&crate::api::handlers::oci_v2::manifest_storage_key(
                    &child_digest,
                ))
                .await
                .unwrap_or(false);
            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if !matches!(single, Err(AppError::Conflict(_))) {
                failures.push(format!(
                    "an index with a held child answers 409, got {:?}",
                    single.map(|r| r.0.promoted)
                ));
            }
            if copies != 0 {
                failures.push(format!("no row may reach the target, found {copies}"));
            }
            if child_copied {
                failures.push("the held child's object was copied to the target".into());
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// #6549: the approval execute path is the third promote route and
        /// announces its copy through the same helper.
        #[test]
        fn every_promote_route_announces_its_copy_6549() {
            let promotion = include_str!("promotion.rs");
            for handler in [
                "pub async fn promote_artifact(",
                "pub async fn promote_artifacts_bulk(",
            ] {
                let body = handler_source_body(promotion, handler);
                assert!(body.contains("announce_promoted_copy("), "{handler}");
            }
            let approval = include_str!("approval.rs");
            let body = handler_source_body(approval, "pub async fn approve_promotion(");
            assert!(body.contains("announce_promoted_copy("));
        }

        /// #5153 finding 5: `promote:artifacts` does not include deciding for the
        /// target. The verdict travels and the finding is open there; the audit
        /// log says what stayed behind.
        #[tokio::test]
        async fn test_a_promote_scoped_token_carries_no_acknowledgement_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153n-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153n-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "n5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "n5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let admin = make_admin(&pool, "n5153a").await;
            let promoter = make_tenant_admin(&pool, "n5153p").await;
            grant_repo(&pool, promoter, src).await;
            grant_repo(&pool, promoter, tgt).await;
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                            block_on_fail, is_enabled) \
                 VALUES ($1, $2, 'high', true, false, true)",
            )
            .bind(format!("n5153-{tgt}"))
            .bind(tgt)
            .execute(&pool)
            .await
            .expect("target policy");
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "n5153").await;
            seed_acknowledged_scan(&pool, src, artifact, admin).await;

            let mut token = admin_ext(promoter);
            token.is_admin = false;
            token.is_api_token = true;
            token.scopes = Some(vec!["promote:artifacts".to_string()]);
            let res = promote_artifact(
                State(state.clone()),
                Extension(token),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote");
            assert!(res.0.promoted, "{:?}", res.0.message);

            let copy: Uuid =
                sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("copy");
            let result = crate::services::policy_service::PolicyService::new(pool.clone())
                .evaluate_artifact(copy, tgt)
                .await
                .expect("evaluate");
            assert!(
                !result.allowed,
                "the finding must be open in the target: {:?}",
                result.violations
            );
            assert!(result
                .violations
                .iter()
                .any(|v| v.contains("findings at or above")));
            cleanup(&pool, &[src, tgt], admin).await;
        }

        /// #5153 finding 1: a blind rescan on top of a critical baseline must not
        /// pass a `max_cve_severity` rule.
        #[tokio::test]
        async fn test_a_blind_rescan_does_not_pass_a_cve_rule_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153r-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153r-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "r5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "r5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "r5153").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "r5153").await;
            make_rule(&pool, src, tgt, Some("high"), Some(0)).await;
            sqlx::query(
                "WITH baseline AS ( \
                     INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                         findings_count, critical_count, completed_at, scan_completeness) \
                     VALUES ($1, $2, 'dependency', 'completed', 1, 1, NOW() - INTERVAL '1 hour', 'complete') \
                     RETURNING id \
                 ), blind AS ( \
                     INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                         findings_count, critical_count, completed_at, scan_completeness) \
                     VALUES ($1, $2, 'dependency', 'completed', 0, 0, NOW(), 'not_cataloged') \
                 ) \
                 INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id) \
                 SELECT id, $1, 'critical', 't', 'CVE-2031-5153' FROM baseline",
            )
            .bind(artifact)
            .bind(src)
            .execute(&pool)
            .await
            .expect("scans");

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote answers");
            assert!(!res.0.promoted, "the critical baseline still counts");
            cleanup(&pool, &[src, tgt], user).await;
        }

        /// #5153: whether a verdict travelled is on the response and in the audit
        /// log. A clean verdict past the 1-day limit does not, and that is visible.
        #[tokio::test]
        async fn test_a_promotion_says_whether_the_verdict_travelled_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153v-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153v-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "v5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "v5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "v5153").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            for (tag, age, carried) in [("fresh", "0 hours", true), ("soaked", "2 days", false)] {
                let artifact = make_artifact(&pool, src, &storage, tag).await;
                sqlx::query(
                    "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                               findings_count, completed_at, checksum_sha256) \
                     SELECT $1, $2, 'dependency', 'completed', 0, NOW() - $3::interval, checksum_sha256 \
                     FROM artifacts WHERE id = $1",
                )
                .bind(artifact)
                .bind(src)
                .bind(age)
                .execute(&pool)
                .await
                .expect("clean scan");
                let res = promote_artifact(
                    State(state.clone()),
                    Extension(admin_ext(user)),
                    Path((src_key.clone(), artifact)),
                    Json(PromoteArtifactRequest {
                        target_repository: Some(tgt_key.clone()),
                        skip_policy_check: true,
                        notes: None,
                    }),
                )
                .await
                .expect("promote");
                assert!(res.0.promoted, "{tag}: {:?}", res.0.message);
                let scan_state = res.0.scan_state.clone().expect("the response says");
                assert_eq!(scan_state.verdict_carried, carried, "{tag}");
                assert_eq!(
                    scan_state.verdict_not_carried_reason.is_some(),
                    !carried,
                    "{tag}"
                );
                let row = tdh::audit_row_eventually(&pool, artifact, "ARTIFACT_PROMOTED").await;
                assert_eq!(
                    row.details["scan_state"]["verdict_carried"], carried,
                    "{tag}"
                );
            }
            cleanup(&pool, &[src, tgt], user).await;
        }

        /// #5250: what roles an administrator holds does not change what the gate and the
        /// carry read: they ask the same question, and it follows the decision rule.
        #[tokio::test]
        async fn test_an_admin_holding_repository_roles_carries_into_the_target_5250() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153b-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153b-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "b5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "b5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let admin = make_admin(&pool, "b5153a").await;
            let tenant_admin = make_tenant_admin(&pool, "b5153t").await;
            grant_repo(&pool, tenant_admin, src).await;
            // GHSA-gj2p-hv3v-g2cr: a public target takes a grant like any other.
            grant_repo(&pool, tenant_admin, tgt).await;
            tdh::publish_repo(&pool, tgt).await;
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                            block_on_fail, is_enabled) \
                 VALUES ($1, $2, 'high', true, false, true)",
            )
            .bind(format!("b5153-{tgt}"))
            .bind(tgt)
            .execute(&pool)
            .await
            .expect("target policy");
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "b5153").await;
            seed_acknowledged_scan(&pool, src, artifact, admin).await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(tenant_admin)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote");
            assert!(res.0.promoted, "{:?}", res.0.message);
            let copy: Uuid =
                sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("copy");
            let result = crate::services::policy_service::PolicyService::new(pool.clone())
                .evaluate_artifact(copy, tgt)
                .await
                .expect("evaluate");
            assert!(
                result.allowed,
                "the decision reaches the target: {:?}",
                result.violations
            );
            assert_eq!(
                res.0
                    .scan_state
                    .clone()
                    .expect("scan state")
                    .acknowledgements_carried,
                1
            );

            // The gate and the carry both follow `promoter_may_acknowledge`.
            let mut admin_token = admin_ext(tenant_admin);
            assert!(promoter_may_acknowledge(&pool, &admin_token, tgt).await);
            admin_token.allowed_repo_ids =
                crate::models::access_scope::AccessScope::Restricted(vec![src]);
            assert!(
                !promoter_may_acknowledge(&pool, &admin_token, tgt).await,
                "a credential restricted to the source does not reach the target"
            );
            let mut plain = admin_ext(tenant_admin);
            plain.is_admin = false;
            assert!(!promoter_may_acknowledge(&pool, &plain, tgt).await);
            cleanup(&pool, &[src, tgt], admin).await;
        }

        /// #5153: a decision scoped to the source says nothing about the target, so
        /// it does not open a gate guarding the target for a promoter who could not
        /// have made it there. For one who could, it passes and is carried.
        #[tokio::test]
        async fn test_a_source_decision_opens_a_target_gate_only_if_it_reaches_there_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153g-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153g-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "g5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "g5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let admin = make_admin(&pool, "g5153a").await;
            let promoter = make_tenant_admin(&pool, "g5153p").await;
            grant_repo(&pool, promoter, src).await;
            grant_repo(&pool, promoter, tgt).await;
            make_rule(&pool, src, tgt, Some("high"), Some(0)).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            // A plain promote token: the decision does not reach the target.
            let artifact = make_artifact(&pool, src, &storage, "g5153n").await;
            seed_acknowledged_critical(&pool, src, artifact, admin).await;
            let mut token = admin_ext(promoter);
            token.is_admin = false;
            token.is_api_token = true;
            token.scopes = Some(vec!["promote:artifacts".to_string()]);
            let refused = promote_artifact(
                State(state.clone()),
                Extension(token),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await;
            match refused {
                Ok(res) => assert!(!res.0.promoted, "the gate guards the target"),
                Err(AppError::Conflict(_)) | Err(AppError::Authorization(_)) => {}
                Err(other) => panic!("unexpected: {other:?}"),
            }
            assert!(!target_has_artifact(&pool, tgt, "g5153n").await);

            // An administrator who could acknowledge there: passes, and carries it.
            let artifact = make_artifact(&pool, src, &storage, "g5153y").await;
            seed_acknowledged_critical(&pool, src, artifact, admin).await;
            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(admin)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote");
            assert!(res.0.promoted, "{:?}", res.0.message);
            // Both findings `seed_acknowledged_critical` acknowledges travel.
            assert_eq!(
                res.0
                    .scan_state
                    .expect("scan state")
                    .acknowledgements_carried,
                2
            );
            cleanup(&pool, &[src, tgt], admin).await;
        }

        async fn seed_acknowledged_critical(pool: &PgPool, repo: Uuid, artifact: Uuid, by: Uuid) {
            let scan = seed_acknowledged_scan(pool, repo, artifact, by).await;
            let finding: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
                                            affected_component, affected_version) \
                 VALUES ($1, $2, 'critical', 'c', 'CVE-2031-5154', 'lodash', '4') RETURNING id",
            )
            .bind(scan)
            .bind(artifact)
            .fetch_one(pool)
            .await
            .expect("critical finding");
            crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                pool.clone(),
            )
            .acknowledge_finding(
                finding,
                &crate::services::finding_acknowledgements::AckActor::new(
                    by,
                    crate::models::access_scope::AccessScope::Admin,
                ),
                Some("accepted"),
                Default::default(),
            )
            .await
            .expect("acknowledge the critical");
        }

        /// Same-tenant SINGLE promote: tenant admin owns BOTH repos -> succeeds.
        #[tokio::test]
        async fn test_single_promote_same_tenant_allowed() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-st-ss-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-st-st-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "st-corp-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "st-corp-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let corp_admin = make_tenant_admin(&pool, "st-corp").await;
            // corp admin owns BOTH the corp source and corp target.
            grant_repo(&pool, corp_admin, src).await;
            grant_repo(&pool, corp_admin, tgt).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "st").await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(corp_admin)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("same-tenant single promote must succeed");
            assert!(res.0.promoted, "same-tenant single promote must promote");
            assert!(target_has_artifact(&pool, tgt, "st").await);

            cleanup(&pool, &[src, tgt], corp_admin).await;
        }

        /// GHSA-gj2p-hv3v-g2cr: a public target carries no tenant, but writing
        /// into it is still a write: an admin bound to the source has no
        /// standing in the target until it holds a grant there.
        #[tokio::test]
        async fn test_promote_into_public_target_takes_a_grant() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-pub-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-pub-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "pub-corp-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "pub-open-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            tdh::publish_repo(&pool, tgt).await;
            let corp_admin = make_tenant_admin(&pool, "pub-corp").await;
            grant_repo(&pool, corp_admin, src).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pub").await;

            let single = || {
                promote_artifact(
                    State(state.clone()),
                    Extension(admin_ext(corp_admin)),
                    Path((src_key.clone(), artifact)),
                    Json(PromoteArtifactRequest {
                        target_repository: Some(tgt_key.clone()),
                        skip_policy_check: false,
                        notes: None,
                    }),
                )
            };
            let refused_single = single().await;
            let refused_bulk = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(corp_admin)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![artifact],
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await;
            let copied_when_refused = target_has_artifact(&pool, tgt, "pub").await;
            // Control: the grant is the only thing missing.
            grant_repo(&pool, corp_admin, tgt).await;
            let granted = single().await;
            let copied_when_granted = target_has_artifact(&pool, tgt, "pub").await;
            cleanup(&pool, &[src, tgt], corp_admin).await;

            assert!(
                matches!(refused_single, Err(AppError::Authorization(_))),
                "single: {:?}",
                refused_single.map(|r| r.0.promoted)
            );
            assert!(
                matches!(refused_bulk, Err(AppError::Authorization(_))),
                "bulk: {:?}",
                refused_bulk.map(|_| ())
            );
            assert!(
                !copied_when_refused,
                "the artifact must not reach the public repository"
            );
            assert!(
                granted.is_ok_and(|r| r.0.promoted),
                "a grant on the public target promotes"
            );
            assert!(copied_when_granted);
        }

        // ---- #2042: grantable promote:artifacts scope on service-account tokens

        /// A non-admin SERVICE-ACCOUNT token that holds the `promote:artifacts`
        /// scope AND owns both repos (per-repo grants) may promote: the scope
        /// satisfies the promote-authorization gate and the tenant gate passes.
        #[tokio::test]
        async fn test_single_promote_scoped_token_with_grant_allowed() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr2042-ok-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr2042-ok-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sa-ok-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sa-ok-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let sa = make_tenant_admin(&pool, "sa-ok").await;
            grant_repo(&pool, sa, src).await;
            grant_repo(&pool, sa, tgt).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "saok").await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(scoped_token_ext(sa, &["promote:artifacts"])),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("scoped-token promote with grants must succeed");
            assert!(res.0.promoted, "scoped-token promote must promote");
            assert!(target_has_artifact(&pool, tgt, "saok").await);

            cleanup(&pool, &[src, tgt], sa).await;
        }

        /// A non-admin service-account token WITHOUT the `promote:artifacts`
        /// scope is denied at the promote-authorization gate (403), even when it
        /// owns both repos — the scope is the grantable promote capability.
        #[tokio::test]
        async fn test_single_promote_scoped_token_without_scope_blocked() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr2042-no-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr2042-no-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sa-no-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sa-no-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let sa = make_tenant_admin(&pool, "sa-no").await;
            grant_repo(&pool, sa, src).await;
            grant_repo(&pool, sa, tgt).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "sano").await;

            let err = promote_artifact(
                State(state.clone()),
                Extension(scoped_token_ext(sa, &["read:artifacts", "write:artifacts"])),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect_err("token without promote:artifacts must be rejected");
            assert!(
                matches!(err, AppError::Authorization(_)),
                "missing promote scope must be a 403; got {:?}",
                err
            );
            assert!(
                !target_has_artifact(&pool, tgt, "sano").await,
                "a denied promote must NOT copy the artifact"
            );

            cleanup(&pool, &[src, tgt], sa).await;
        }

        /// #4203 (single route): a non-admin token holding `promote:artifacts`
        /// and grants on both repos sets `skip_policy_check` on a
        /// rule-BLOCKED artifact. Before the fix the flag was honoured and the
        /// artifact promoted; now the request is refused with 403 naming the
        /// flag — and the artifact must NOT have been copied. The rule is
        /// there to prove the refusal is the authz gate, not a policy block:
        /// the error must name `skip_policy_check`, not a rule violation.
        #[tokio::test]
        async fn test_single_promote_skip_policy_check_non_admin_forbidden() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4203-skip-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4203-skip-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sa-skip-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sa-skip-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let sa = make_tenant_admin(&pool, "sa-skip").await;
            grant_repo(&pool, sa, src).await;
            grant_repo(&pool, sa, tgt).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "saskip").await;
            // A rule the artifact violates (720h staging on a fresh artifact):
            // if the flag were honoured, the promote would GO THROUGH.
            make_rule(&pool, src, tgt, None, Some(720)).await;

            let err = promote_artifact(
                State(state.clone()),
                Extension(scoped_token_ext(sa, &["promote:artifacts"])),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect_err("non-admin skip_policy_check must be refused");
            assert!(
                matches!(err, AppError::Authorization(_)),
                "non-admin skip_policy_check must be a 403; got {err:?}"
            );
            assert!(
                err.to_string().contains("skip_policy_check"),
                "the refusal must name the flag; got {err}"
            );
            assert!(
                !target_has_artifact(&pool, tgt, "saskip").await,
                "the refused promote must NOT copy the artifact"
            );

            cleanup(&pool, &[src, tgt], sa).await;
        }

        /// #4203 (bulk route): the same scoped token gets the same 403 on the
        /// batch route — the one-element-array bypass must not survive there
        /// either.
        #[tokio::test]
        async fn test_bulk_promote_skip_policy_check_non_admin_forbidden() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4203b-skip-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4203b-skip-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sb-skip-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sb-skip-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let sa = make_tenant_admin(&pool, "sb-skip").await;
            grant_repo(&pool, sa, src).await;
            grant_repo(&pool, sa, tgt).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "sbskip").await;
            make_rule(&pool, src, tgt, None, Some(720)).await;

            let err = promote_artifacts_bulk(
                State(state.clone()),
                Extension(scoped_token_ext(sa, &["promote:artifacts"])),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![artifact],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect_err("non-admin skip_policy_check must be refused on bulk too");
            assert!(
                matches!(err, AppError::Authorization(_)),
                "non-admin skip_policy_check must be a 403; got {err:?}"
            );
            assert!(err.to_string().contains("skip_policy_check"));
            assert!(
                !target_has_artifact(&pool, tgt, "sbskip").await,
                "the refused bulk promote must NOT copy the artifact"
            );

            cleanup(&pool, &[src, tgt], sa).await;
        }

        /// #4204: a quality-gate evaluation that fails with a genuine error
        /// (here: the gate service's database is unreachable) must FAIL CLOSED.
        /// Before the fix the error was logged and downgraded to NotEvaluated,
        /// so the artifact was promoted with the gate never having run.
        ///
        /// The harness wires a `QualityCheckService` backed by a dead pool
        /// (connection refused) into the otherwise-real state: every gate
        /// query errors, which is exactly the "the gate could not be
        /// evaluated" case the issue calls out.
        fn state_with_broken_gate_service(state: &SharedState) -> SharedState {
            let broken = sqlx::PgPool::connect_lazy("postgresql://127.0.0.1:1/ak_gate_eval_broken")
                .expect("connect_lazy never fails");
            let mut app = (**state).clone();
            app.quality_check_service = Some(std::sync::Arc::new(QualityCheckService::new(broken)));
            std::sync::Arc::new(app)
        }

        #[tokio::test]
        async fn test_single_promote_gate_evaluation_error_fails_closed() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4204-gate-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4204-gate-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "gf-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "gf-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "gf").await;
            let state = state_with_broken_gate_service(&tdh::build_state(
                pool.clone(),
                sdir.to_str().unwrap(),
            ));
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "gfclosed").await;

            let err = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect_err("a gate evaluation error must refuse the promotion");
            assert!(
                matches!(err, AppError::ServiceUnavailable(_)),
                "the fail-closed refusal is a retryable 503; got {err:?}"
            );
            assert!(
                !target_has_artifact(&pool, tgt, "gfclosed").await,
                "the artifact must NOT be promoted when the gate cannot run"
            );
            let (history_rows,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM promotion_history WHERE artifact_id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("count history rows");
            assert_eq!(
                history_rows, 0,
                "a refused promotion leaves no audit-trail success row"
            );

            cleanup(&pool, &[src, tgt], user).await;
        }

        #[tokio::test]
        async fn test_bulk_promote_gate_evaluation_error_fails_item_closed() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4204b-gate-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4204b-gate-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "gbf-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "gbf-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "gbf").await;
            let state = state_with_broken_gate_service(&tdh::build_state(
                pool.clone(),
                sdir.to_str().unwrap(),
            ));
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "gbfclosed").await;

            let res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![artifact],
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("bulk reports per-item outcomes rather than failing the batch");
            assert_eq!(res.0.promoted, 0, "nothing may be promoted");
            assert_eq!(res.0.failed, 1);
            let message = res.0.results[0].message.as_deref().unwrap_or_default();
            assert!(
                message.contains("Quality gate evaluation failed"),
                "the item failure must name the gate evaluation; got {message:?}"
            );
            assert!(
                !target_has_artifact(&pool, tgt, "gbfclosed").await,
                "the artifact must NOT be promoted when the gate cannot run"
            );

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// A blocking gate on `src` that the artifact fails (health 20 under a
        /// minimum of 100), with `enforce_on_promotion` as given, and a state
        /// that evaluates gates.
        async fn state_with_failing_gate(
            pool: &sqlx::PgPool,
            state: &SharedState,
            src: Uuid,
            artifact: Uuid,
            enforce_on_promotion: bool,
        ) -> (SharedState, Uuid) {
            let gate: Uuid = sqlx::query_scalar(
                "INSERT INTO quality_gates (repository_id, name, min_health_score, action, \
                     is_enabled, accepted_grade_status, enforce_on_promotion) \
                 VALUES ($1, $2, 100, 'block', true, 'any', $3) RETURNING id",
            )
            .bind(src)
            .bind(format!("gate-7411-{src}"))
            .bind(enforce_on_promotion)
            .fetch_one(pool)
            .await
            .expect("gate");
            sqlx::query(
                "INSERT INTO artifact_health_scores (artifact_id, health_score, health_grade, \
                     calculated_at, last_checked_at) VALUES ($1, 20, 'F', NOW(), NOW())",
            )
            .bind(artifact)
            .execute(pool)
            .await
            .expect("health");
            let mut app = (**state).clone();
            app.quality_check_service =
                Some(std::sync::Arc::new(QualityCheckService::new(pool.clone())));
            (std::sync::Arc::new(app), gate)
        }

        async fn set_enforce_on_promotion(pool: &sqlx::PgPool, gate: Uuid, on: bool) {
            sqlx::query("UPDATE quality_gates SET enforce_on_promotion = $2 WHERE id = $1")
                .bind(gate)
                .bind(on)
                .execute(pool)
                .await
                .expect("flip gate");
        }

        /// #7411: a gate with `enforce_on_promotion` off does not block a promotion.
        #[tokio::test]
        async fn test_single_promote_skips_a_gate_not_enforced_on_promotion_7411() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr7411-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr7411-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "g7411-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "g7411-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "g7411").await;
            let base = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&base, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "g7411").await;
            let (state, gate) = state_with_failing_gate(&pool, &base, src, artifact, true).await;
            let promote = || {
                promote_artifact(
                    State(state.clone()),
                    Extension(admin_ext(user)),
                    Path((src_key.clone(), artifact)),
                    Json(PromoteArtifactRequest {
                        target_repository: Some(tgt_key.clone()),
                        skip_policy_check: false,
                        notes: None,
                    }),
                )
            };

            let err = promote().await.expect_err("an enforced gate blocks");
            assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
            assert!(!target_has_artifact(&pool, tgt, "g7411").await);

            set_enforce_on_promotion(&pool, gate, false).await;
            let _promoted = promote()
                .await
                .expect("a gate not enforced on promotion lets it through");
            assert!(target_has_artifact(&pool, tgt, "g7411").await);

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// #7411: a repository gate with `enforce_on_promotion` off is the gate
        /// that applies, the promotion does not fall back to the global gate.
        #[tokio::test]
        async fn test_a_repo_gate_not_enforced_does_not_fall_back_to_the_global_gate_7411() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr7411g-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr7411g-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "g7411g-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "g7411g-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "g7411g").await;
            let base = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&base, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "g7411g").await;
            let (state, _gate) = state_with_failing_gate(&pool, &base, src, artifact, false).await;
            // `warn` and a check no artifact has: a test that evaluates another
            // ungated repository in the same moment gets a warning, not a block.
            let check = format!("check-7411-{}", Uuid::new_v4());
            let global: Uuid = sqlx::query_scalar(
                "INSERT INTO quality_gates (repository_id, name, min_health_score, \
                     max_critical_issues, required_checks, action, is_enabled) \
                 VALUES (NULL, $1, NULL, NULL, ARRAY[$1], 'warn', true) RETURNING id",
            )
            .bind(&check)
            .fetch_one(&pool)
            .await
            .expect("global gate");
            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await;
            sqlx::query("DELETE FROM quality_gates WHERE id = $1")
                .bind(global)
                .execute(&pool)
                .await
                .expect("drop global gate");
            let res = res.expect("the repository gate is off for promotion");
            assert!(
                res.0
                    .policy_violations
                    .iter()
                    .all(|v| v.rule != "required_checks"),
                "the global gate must not apply: {:?}",
                res.0.policy_violations
            );
            assert!(target_has_artifact(&pool, tgt, "g7411g").await);

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// #7411: the bulk route honours `enforce_on_promotion` the same way.
        #[tokio::test]
        async fn test_bulk_promote_skips_a_gate_not_enforced_on_promotion_7411() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr7411b-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr7411b-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "g7411b-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "g7411b-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "g7411b").await;
            let base = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&base, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "g7411b").await;
            let (state, gate) = state_with_failing_gate(&pool, &base, src, artifact, true).await;
            let promote = || {
                promote_artifacts_bulk(
                    State(state.clone()),
                    Extension(admin_ext(user)),
                    Path(src_key.clone()),
                    Json(BulkPromoteRequest {
                        target_repository: Some(tgt_key.clone()),
                        artifact_ids: vec![artifact],
                        skip_policy_check: false,
                        notes: None,
                    }),
                )
            };

            let res = promote().await.expect("bulk reports per item");
            assert_eq!(
                (res.0.promoted, res.0.failed),
                (0, 1),
                "an enforced gate blocks"
            );

            set_enforce_on_promotion(&pool, gate, false).await;
            let res = promote().await.expect("bulk reports per item");
            assert_eq!(
                (res.0.promoted, res.0.failed),
                (1, 0),
                "a gate not enforced on promotion lets it through: {:?}",
                res.0.results
            );
            assert!(target_has_artifact(&pool, tgt, "g7411b").await);

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// Cross-tenant BULK promote: tenant admin lacks the target tenant -> 403.
        #[tokio::test]
        async fn test_bulk_promote_cross_tenant_target_blocked() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-xtb-ss-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-xtb-st-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "xtb-corp-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "xtb-globex-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let corp_admin = make_tenant_admin(&pool, "xtb-corp").await;
            grant_repo(&pool, corp_admin, src).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "xtb").await;

            let err = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(corp_admin)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![artifact],
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect_err("cross-tenant bulk promote must be rejected");
            assert!(
                matches!(err, AppError::Authorization(_)),
                "cross-tenant bulk promote must be a 403; got {:?}",
                err
            );
            assert!(
                !target_has_artifact(&pool, tgt, "xtb").await,
                "a cross-tenant bulk promote must NOT copy the artifact"
            );

            cleanup(&pool, &[src, tgt], corp_admin).await;
        }

        // ---- single-promote handler: rule-MET promotes -----------------------

        #[tokio::test]
        async fn test_single_promote_rule_met_promotes() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-sok-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-sok-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sok-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sok-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "sok").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "sok").await;
            // Satisfied rule: min_staging_hours = 0, no CVE gate.
            make_rule(&pool, src, tgt, None, Some(0)).await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote should succeed");
            assert!(res.0.promoted, "a rule-met single promote must promote");
            assert!(
                target_has_artifact(&pool, tgt, "sok").await,
                "rule-met single promote must copy the artifact into the target"
            );
            // #4710: the promotion is audited with the actor and both repos.
            let row = tdh::audit_row_eventually(&pool, artifact, "ARTIFACT_PROMOTED").await;

            cleanup(&pool, &[src, tgt], user).await;

            assert_eq!(row.user_id, Some(user));
            assert_eq!(row.resource_type, "artifact");
            assert_eq!(row.details["source_repository"], src_key.as_str());
            assert_eq!(row.details["target_repository"], tgt_key.as_str());
            assert_eq!(
                row.details["promotion_id"],
                res.0.promotion_id.expect("promotion id").to_string()
            );
            assert_eq!(row.details["bulk"], false);
            assert!(row.details["gate_results"]["evaluated"].is_u64());
        }

        // ---- F9: promotion carries the artifact's metadata --------------------

        /// Seed a conda artifact with the metadata document a conda upload and
        /// an attestation upload write (depends, md5, attestation + verdict).
        async fn make_conda_artifact_with_metadata(
            pool: &PgPool,
            repo_id: Uuid,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            filename: &str,
        ) -> (Uuid, serde_json::Value) {
            let path = format!("noarch/{filename}");
            let id = make_maven_artifact(pool, repo_id, storage, &path).await;
            let metadata = serde_json::json!({
                "name": "acme-core",
                "version": "1.0",
                "build": "py_0",
                "subdir": "noarch",
                "depends": ["python >=3.10", "rich"],
                "md5": "0123456789abcdef0123456789abcdef",
                "license": "BSD-3-Clause",
                "attestation": {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"},
                "attestation_verification": {"state": "verified", "method": "sigstore-key"},
            });
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                 VALUES ($1, 'conda', $2)",
            )
            .bind(id)
            .bind(&metadata)
            .execute(pool)
            .await
            .expect("insert conda metadata");
            (id, metadata)
        }

        async fn target_metadata(
            pool: &PgPool,
            repo: Uuid,
            path: &str,
        ) -> Option<serde_json::Value> {
            sqlx::query_scalar(
                "SELECT am.metadata FROM artifacts a \
                 JOIN artifact_metadata am ON am.artifact_id = a.id \
                 WHERE a.repository_id = $1 AND a.path = $2 AND a.is_deleted = false",
            )
            .bind(repo)
            .bind(path)
            .fetch_optional(pool)
            .await
            .expect("query target metadata")
        }

        /// GHSA-2f3m-rx6c-qp6f: a trashed release in the target repository is
        /// not replaced by a promotion of other bytes (single or bulk), and
        /// the refused promotion never writes: the trashed row's object sits
        /// under the very key the copy would write, and must keep its bytes.
        /// A promotion of the same bytes revives it.
        #[tokio::test]
        async fn promotion_over_trashed_target_release_keeps_it_immutable() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (src, src_key, sdir) = tdh::create_repo(&pool, "staging", "generic").await;
            let (tgt, tgt_key, tdir) = tdh::create_repo(&pool, "local", "generic").await;
            let user = make_admin(&pool, "trashadmin").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let target_storage = storage_for(&state, &pool, tgt).await;
            let single = make_artifact(&pool, src, &storage, "trashed-single").await;
            let bulk = make_artifact(&pool, src, &storage, "trashed-bulk").await;
            let same = make_artifact(&pool, src, &storage, "trashed-same").await;
            const TRASHED: &[u8] = b"trashed-release-original-bytes";
            let single_key =
                tdh::seed_trashed_twin(&pool, tgt, &target_storage, single, TRASHED).await;
            let bulk_key = tdh::seed_trashed_twin(&pool, tgt, &target_storage, bulk, TRASHED).await;
            tdh::seed_trashed_twin(
                &pool,
                tgt,
                &target_storage,
                same,
                b"pr1940-artifact-content",
            )
            .await;
            let promote = |id: Uuid| {
                promote_artifact(
                    State(state.clone()),
                    Extension(admin_ext(user)),
                    Path((src_key.clone(), id)),
                    Json(PromoteArtifactRequest {
                        target_repository: Some(tgt_key.clone()),
                        skip_policy_check: true,
                        notes: None,
                    }),
                )
            };

            let single_res = promote(single).await;
            let bulk_res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![bulk],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote");
            let same_res = promote(same).await;
            let single_bytes = tdh::stored_bytes(&target_storage, &single_key).await;
            let bulk_bytes = tdh::stored_bytes(&target_storage, &bulk_key).await;
            let rows: Vec<(String, bool)> = sqlx::query_as(
                "SELECT name, is_deleted FROM artifacts WHERE repository_id = $1 ORDER BY name",
            )
            .bind(tgt)
            .fetch_all(&pool)
            .await
            .expect("target rows");

            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                matches!(single_res, Err(crate::error::AppError::Conflict(_))),
                "single promote over a trashed release must be refused: {:?}",
                single_res.map(|r| r.0.promoted)
            );
            assert_eq!(bulk_res.0.promoted, 0, "{:?}", bulk_res.0.results);
            assert_eq!(
                &single_bytes[..],
                TRASHED,
                "single: trashed object untouched"
            );
            assert_eq!(&bulk_bytes[..], TRASHED, "bulk: trashed object untouched");
            assert!(same_res.expect("same bytes revive").0.promoted);
            assert_eq!(
                rows,
                vec![
                    ("trashed-bulk".to_string(), true),
                    ("trashed-same".to_string(), false),
                    ("trashed-single".to_string(), true),
                ],
                "refused promotions keep their tombstones; the same bytes revive"
            );
        }

        /// F9: a promoted conda package keeps its `depends`, `md5` and
        /// attestation. The copy is a new `artifacts` row, and the target
        /// channel's repodata is built from that row's `artifact_metadata`,
        /// so a copy without it is served with no dependencies at all.
        #[tokio::test]
        async fn test_promotion_copies_artifact_metadata() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (src, src_key, sdir) = tdh::create_repo(&pool, "staging", "conda").await;
            let (tgt, tgt_key, tdir) = tdh::create_repo(&pool, "local", "conda").await;
            let user = make_admin(&pool, "f9meta").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let (single, metadata) =
                make_conda_artifact_with_metadata(&pool, src, &storage, "acme-core-1.0-py_0.conda")
                    .await;
            let (bulk, _) =
                make_conda_artifact_with_metadata(&pool, src, &storage, "acme-util-1.0-py_0.conda")
                    .await;

            let single_res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), single)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("single promote");
            let bulk_res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(tgt_key.clone()),
                    artifact_ids: vec![bulk],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote");
            let single_meta = target_metadata(&pool, tgt, "noarch/acme-core-1.0-py_0.conda").await;
            let bulk_meta = target_metadata(&pool, tgt, "noarch/acme-util-1.0-py_0.conda").await;

            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(single_res.0.promoted, "{:?}", single_res.0.message);
            assert_eq!(bulk_res.0.promoted, 1, "{:?}", bulk_res.0.results);
            assert_eq!(
                single_meta.as_ref(),
                Some(&metadata),
                "the promoted copy must carry the source's metadata"
            );
            let bulk_meta = bulk_meta.expect("bulk copy must carry metadata");
            for key in [
                "build",
                "depends",
                "md5",
                "license",
                "attestation",
                "attestation_verification",
            ] {
                assert_eq!(bulk_meta[key], metadata[key], "bulk copy lost `{key}`");
            }
        }

        // ---- promoted artifact must appear in the target's prefixes.txt ------

        /// #3382 round 2 blocker: `promote_artifact` inserts into `artifacts`
        /// only — it never writes the `packages` catalog row the upload
        /// handler writes. While the Maven prefixes file was derived from that
        /// catalog, a Staging -> Release promotion therefore landed an
        /// artifact whose groupId was ABSENT from the target repository's
        /// `.meta/prefixes.txt`. Resolver loads that file as authoritative and
        /// stops asking the repository for the groupId, so the just-promoted
        /// artifact became unresolvable through the very repository it was
        /// promoted into while a direct GET still worked.
        ///
        /// This fixture deliberately seeds NO `packages` row, exactly as
        /// promotion leaves the target.
        #[tokio::test]
        async fn test_promoted_artifact_is_listed_in_target_prefixes_file_3382() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (src, src_key, sdir) = tdh::create_repo(&pool, "local", "maven").await;
            let (tgt, tgt_key, tdir) = tdh::create_repo(&pool, "local", "maven").await;
            let user = make_admin(&pool, "px3382").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let gav_path = "com/acme/prfxprom/widget/1.0/widget-1.0.jar";
            let artifact = make_maven_artifact(&pool, src, &storage, gav_path).await;
            // Satisfied rule: min_staging_hours = 0, no CVE gate.
            make_rule(&pool, src, tgt, None, Some(0)).await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote should succeed");
            assert!(
                res.0.promoted,
                "the rule is satisfied, so this must promote"
            );

            let auth = tdh::make_auth(user, "px3382");
            let router =
                tdh::router_with_auth(crate::api::handlers::maven::router(), state.clone(), auth);
            let req = axum::http::Request::builder()
                .method("GET")
                .uri(format!("/{}/.meta/prefixes.txt", tgt_key))
                .body(axum::body::Body::empty())
                .expect("build GET prefixes.txt");
            let (status, body) = tdh::send(router, req).await;

            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert_eq!(
                status,
                axum::http::StatusCode::OK,
                "the target repository must serve its prefixes file"
            );
            let text = String::from_utf8_lossy(&body);
            assert!(
                text.lines().any(|l| l == "/com/acme/prfxprom"),
                "the promoted artifact's groupId must be advertised by the \
                 repository it was promoted into, or Resolver will refuse to \
                 ask for it: {}",
                text
            );
        }

        // ---- single-promote handler: rule-UNMET blocks -----------------------

        #[tokio::test]
        async fn test_single_promote_rule_unmet_blocks() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-sno-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-sno-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sno-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sno-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "sno").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "sno").await;
            // The live-bypass rule: 720h staging on a seconds-old artifact.
            make_rule(&pool, src, tgt, None, Some(720)).await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("handler returns Ok with promoted:false on a rule block");
            assert!(
                !res.0.promoted,
                "a rule-unmet single promote must be blocked"
            );
            assert!(
                res.0
                    .message
                    .as_deref()
                    .unwrap_or_default()
                    .contains("promotion rule"),
                "block message must cite the promotion rule; got {:?}",
                res.0.message
            );
            assert!(
                !res.0.policy_violations.is_empty(),
                "blocked single promote must surface rule violations"
            );
            assert!(
                !target_has_artifact(&pool, tgt, "sno").await,
                "a rule-blocked single promote must NOT copy the artifact"
            );
            // #4710: the refusal is audited with the failing rule.
            let row = tdh::audit_row_eventually(&pool, artifact, "PROMOTION_REFUSED").await;

            cleanup(&pool, &[src, tgt], user).await;

            assert_eq!(row.user_id, Some(user));
            assert_eq!(row.details["target_repository"], tgt_key.as_str());
            assert!(row.details["promotion_id"].is_null());
            assert!(row.details["gate_results"]["failed"].as_u64() >= Some(1));
            assert!(row.details["message"]
                .as_str()
                .unwrap_or_default()
                .contains("promotion rule"));
        }

        /// #4710: rejecting an artifact in a staging repository is audited
        /// with the reason.
        #[tokio::test]
        async fn test_reject_artifact_is_audited() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4710-rej-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "rej4710", &sdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            sqlx::query("UPDATE repositories SET repo_type = 'staging' WHERE id = $1")
                .bind(src)
                .execute(&pool)
                .await
                .expect("make staging");
            let user = make_admin(&pool, "rej4710").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "rej4710").await;

            let res = reject_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(RejectArtifactRequest {
                    reason: "license".to_string(),
                    notes: None,
                }),
            )
            .await;
            let row = tdh::audit_row_eventually(&pool, artifact, "PROMOTION_REJECTED").await;

            cleanup(&pool, &[src], user).await;

            let res = res.expect("reject must succeed");
            assert_eq!(row.user_id, Some(user));
            assert_eq!(row.details["source_repository"], src_key.as_str());
            assert_eq!(row.details["reason"], "license");
            assert_eq!(row.details["rejection_id"], res.0.rejection_id.to_string());
        }

        // ---- single-promote handler: skip_policy_check override --------------

        #[tokio::test]
        async fn test_single_promote_skip_policy_check_override() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-ssk-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-ssk-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "ssk-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "ssk-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "ssk").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "ssk").await;
            make_rule(&pool, src, tgt, None, Some(720)).await;

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await
            .expect("skip_policy_check must bypass the rule gate");
            assert!(res.0.promoted, "break-glass single promote must promote");
            assert!(target_has_artifact(&pool, tgt, "ssk").await);

            // #4203: the override is visible in the audit trail — the
            // promotion_history row names the skip rather than reading like a
            // policy that ran and passed.
            let promotion_id = res.0.promotion_id.expect("promotion id");
            let (marker,): (Option<String>,) = sqlx::query_as(
                "SELECT policy_result->>'policy_check_skipped' FROM promotion_history WHERE id = $1",
            )
            .bind(promotion_id)
            .fetch_one(&pool)
            .await
            .expect("read promotion history marker");
            assert_eq!(
                marker.as_deref(),
                Some("true"),
                "the audit trail must record the admin override"
            );

            cleanup(&pool, &[src, tgt], user).await;
        }

        // ---- bulk-promote handler: rule-MET vs rule-UNMET --------------------

        #[tokio::test]
        async fn test_bulk_promote_rule_met_and_unmet() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-bulk-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-bulk-t-{}", Uuid::new_v4()));
            // rule-MET case
            let met_s_key = make_repo_key(&pool, "bok-s", &sdir).await;
            let met_t_key = make_repo_key(&pool, "bok-t", &tdir).await;
            let met_s = repo_id_for_key(&pool, &met_s_key).await;
            let met_t = repo_id_for_key(&pool, &met_t_key).await;
            let user = make_admin(&pool, "bulk").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let met_storage = storage_for(&state, &pool, met_s).await;
            let met_art = make_artifact(&pool, met_s, &met_storage, "bok").await;
            make_rule(&pool, met_s, met_t, None, Some(0)).await;

            let met_res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(met_s_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(met_t_key.clone()),
                    artifact_ids: vec![met_art],
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote ok");
            assert_eq!(met_res.0.promoted, 1, "rule-met bulk item must promote");
            assert_eq!(met_res.0.failed, 0);
            assert!(target_has_artifact(&pool, met_t, "bok").await);

            // rule-UNMET case (separate repo pair).
            let sdir2 = std::env::temp_dir().join(format!("pr1940-bno-s-{}", Uuid::new_v4()));
            let tdir2 = std::env::temp_dir().join(format!("pr1940-bno-t-{}", Uuid::new_v4()));
            let no_s_key = make_repo_key(&pool, "bno-s", &sdir2).await;
            let no_t_key = make_repo_key(&pool, "bno-t", &tdir2).await;
            let no_s = repo_id_for_key(&pool, &no_s_key).await;
            let no_t = repo_id_for_key(&pool, &no_t_key).await;
            let no_storage = storage_for(&state, &pool, no_s).await;
            let no_art = make_artifact(&pool, no_s, &no_storage, "bno").await;
            make_rule(&pool, no_s, no_t, None, Some(720)).await;

            let no_res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(no_s_key.clone()),
                Json(BulkPromoteRequest {
                    target_repository: Some(no_t_key.clone()),
                    artifact_ids: vec![no_art],
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote ok");
            assert_eq!(
                no_res.0.promoted, 0,
                "rule-unmet bulk item must NOT promote"
            );
            assert_eq!(no_res.0.failed, 1);
            assert!(
                no_res.0.results[0]
                    .message
                    .as_deref()
                    .unwrap_or_default()
                    .contains("promotion rule"),
                "bulk block must cite the promotion rule; got {:?}",
                no_res.0.results[0].message
            );
            assert!(
                !no_res.0.results[0].policy_violations.is_empty(),
                "blocked bulk item must surface rule violations"
            );
            assert!(
                !target_has_artifact(&pool, no_t, "bno").await,
                "a rule-blocked bulk item must NOT copy the artifact"
            );
            // #4710: one audit row per bulk item, promoted or refused.
            let promoted_row = tdh::audit_row_eventually(&pool, met_art, "ARTIFACT_PROMOTED").await;
            let refused_row = tdh::audit_row_eventually(&pool, no_art, "PROMOTION_REFUSED").await;

            cleanup(&pool, &[met_s, met_t, no_s, no_t], user).await;

            assert_eq!(promoted_row.user_id, Some(user));
            assert_eq!(promoted_row.details["bulk"], true);
            assert_eq!(refused_row.user_id, Some(user));
            assert_eq!(refused_row.details["bulk"], true);
            assert!(refused_row.details["gate_results"]["failed"].as_u64() >= Some(1));
        }

        // ---- max_cve_severity default fix (shared evaluator) -----------------

        /// #1940: a rule that does NOT set max_cve_severity (NULL) must NOT
        /// silently require a clean scan, so an unscanned artifact under a
        /// satisfied hours-only rule is not falsely blocked.
        #[tokio::test]
        async fn test_unset_cve_severity_does_not_require_scan() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-nocve-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-nocve-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "nocve-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "nocve-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "nocve").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            // Unscanned artifact (no scan_results rows).
            let artifact = make_artifact(&pool, src, &storage, "nocve").await;
            make_rule(&pool, src, tgt, None, Some(0)).await;

            let svc = PromotionRuleService::new(pool.clone());
            let (failing, _) = svc
                .evaluate_for_promotion(artifact, src, tgt, true)
                .await
                .expect("evaluate");
            assert!(
                failing.is_empty(),
                "an hours-only rule (max_cve_severity NULL) must NOT block an unscanned artifact; got {:?}",
                failing
            );

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// Conservative counterpart: a rule that DOES set max_cve_severity still
        /// blocks an unscanned artifact (the CVE gate is opt-in, fail-closed when
        /// requested).
        #[tokio::test]
        async fn test_explicit_cve_severity_still_requires_scan() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-cve-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-cve-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "cve-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "cve-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "cve").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "cve").await;
            // Explicit CVE bound + satisfied hours -> unscanned must fail closed.
            make_rule(&pool, src, tgt, Some("medium"), Some(0)).await;

            let svc = PromotionRuleService::new(pool.clone());
            let (failing, _) = svc
                .evaluate_for_promotion(artifact, src, tgt, true)
                .await
                .expect("evaluate");
            assert!(
                !failing.is_empty(),
                "an explicit max_cve_severity rule must still block an unscanned artifact (fail-closed)"
            );

            cleanup(&pool, &[src, tgt], user).await;
        }

        // ---- #4152: copies must carry the SOURCE artifact's origin ---------

        /// #4152: a promotion copy re-derived `artifacts.origin` from the
        /// TARGET repository instead of carrying the source artifact's. A
        /// proxied/mirrored artifact promoted into a release repo therefore
        /// read back as `{"kind":"hosted","repository_key":"<target>"}` and the
        /// upstream that actually supplied the bytes vanished from the
        /// catalogue — the shadowing #4050 exists to expose, erased at the hop
        /// most content takes into a serving repository.
        #[tokio::test]
        async fn test_single_promote_carries_source_proxy_origin_4152() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4152-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4152-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "o1-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "o1-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "o1").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            let proxy_origin = tdh::mint_proxy_origin(&pool).await;
            assert_eq!(
                proxy_origin["kind"], "proxy",
                "fixture must supply a non-hosted origin: {proxy_origin}"
            );
            let (artifact, path) =
                make_artifact_with_origin(&pool, src, &storage, "o4152", &proxy_origin).await;

            let mut events = state.event_bus.subscribe();
            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote should succeed");
            assert!(res.0.promoted, "the promotion must succeed");

            // #3939: the copy is a new artifact in the TARGET repository and
            // fires its one artifact.uploaded there.
            let copy_id = tdh::artifact_id_at(&pool, tgt, &path).await;
            tdh::assert_one_artifact_uploaded_event(&mut events, tgt, copy_id);

            let copied = tdh::origin_at(&pool, tgt, &path).await;
            assert_eq!(
                copied, proxy_origin,
                "the promotion copy must record the SOURCE artifact's origin \
                 byte-for-byte, not a fresh derivation for the target repo"
            );
            assert_eq!(
                copied["upstream_url"], proxy_origin["upstream_url"],
                "the upstream that supplied the bytes must survive the promotion hop"
            );

            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
        }

        /// The bulk promote path writes its own INSERT and must carry origin
        /// identically (#4152) — a batch promotion is the same laundering hop.
        #[tokio::test]
        async fn test_bulk_promote_carries_source_proxy_origin_4152() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4152-bs-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4152-bt-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "o2-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "o2-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "o2").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            let proxy_origin = tdh::mint_proxy_origin(&pool).await;
            let (artifact, path) =
                make_artifact_with_origin(&pool, src, &storage, "b4152", &proxy_origin).await;

            let mut events = state.event_bus.subscribe();
            let res = promote_artifacts_bulk(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.clone()),
                Json(BulkPromoteRequest {
                    artifact_ids: vec![artifact],
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("bulk promote should succeed");
            assert_eq!(
                res.0.promoted, 1,
                "the single item must promote: {:?}",
                res.0
            );

            assert_eq!(
                tdh::origin_at(&pool, tgt, &path).await,
                proxy_origin,
                "a bulk promotion copy must carry the source origin verbatim too"
            );
            // #3939: one artifact.uploaded per promoted copy, on the target.
            let copy_id = tdh::artifact_id_at(&pool, tgt, &path).await;
            tdh::assert_one_artifact_uploaded_event(&mut events, tgt, copy_id);

            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
        }

        /// Negative control for #4152. Carrying the source origin must not
        /// disturb the migration-227 derivation: a plain upload into a hosted
        /// repository still gets `{"kind":"hosted"}` naming THAT repository,
        /// and promoting it keeps the SOURCE repository key — the repository
        /// of first arrival — instead of being re-stamped for the target.
        #[tokio::test]
        async fn test_hosted_upload_still_derives_hosted_origin_4152() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4152-hs-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4152-ht-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "o3-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "o3-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "o3").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            // Plain upload shape: no explicit origin, so the trigger derives.
            let artifact = make_artifact(&pool, src, &storage, "h4152").await;
            let path = artifact_path(&pool, artifact).await;
            let uploaded = tdh::origin_at(&pool, src, &path).await;
            assert_eq!(
                uploaded["kind"], "hosted",
                "an upload is hosted: {uploaded}"
            );
            assert_eq!(
                uploaded["repository_key"], src_key,
                "the derivation must name the repository the bytes were uploaded to"
            );
            assert!(
                uploaded.get("upstream_url").is_none(),
                "a hosted upload has no upstream: {uploaded}"
            );

            let res = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: false,
                    notes: None,
                }),
            )
            .await
            .expect("promote should succeed");
            assert!(res.0.promoted);

            assert_eq!(
                tdh::origin_at(&pool, tgt, &path).await,
                uploaded,
                "the copy keeps the repository of first arrival, not the target"
            );

            cleanup(&pool, &[src, tgt], user).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
        }

        // ---- GHSA-v5vh-rj82-h9p9: repository-restricted tokens -----------
        //
        // A token restricted to repository A must not promote, reject, file,
        // approve or reject approvals for a pair outside its allowlist, even
        // when its owner holds grants on both repositories or the repository
        // is public. Each denial case fails on the unpatched handlers; the
        // allowlisted cases pass on both.
        mod ghsa_v5vh {
            use super::*;
            use crate::api::handlers::approval;
            use crate::models::access_scope::AccessScope;

            struct World {
                pool: PgPool,
                state: SharedState,
                a_key: String,
                b_key: String,
                pub_key: String,
                a: Uuid,
                b: Uuid,
                c: Uuid,
                public: Uuid,
                owner: Uuid,
                admin: Uuid,
                approver: Uuid,
                storage: Arc<dyn crate::storage::StorageBackend>,
                pub_storage: Arc<dyn crate::storage::StorageBackend>,
            }

            async fn set_staging(pool: &PgPool, id: Uuid) {
                sqlx::query("UPDATE repositories SET repo_type = 'staging' WHERE id = $1")
                    .bind(id)
                    .execute(pool)
                    .await
                    .expect("make staging");
            }

            /// staging-a (private staging), release-b and release-c (private
            /// local), staging-pub (public staging). `owner` holds grants on
            /// A and B; `admin` and `approver` are global admins.
            async fn world() -> Option<World> {
                let pool = tdh::try_pool().await?;
                let dir =
                    |t: &str| std::env::temp_dir().join(format!("v5vh-{t}-{}", Uuid::new_v4()));
                let (ad, bd, cd, pd) = (dir("a"), dir("b"), dir("c"), dir("p"));
                let a_key = make_repo_key(&pool, "v5vh-a", &ad).await;
                let b_key = make_repo_key(&pool, "v5vh-b", &bd).await;
                let c_key = make_repo_key(&pool, "v5vh-c", &cd).await;
                let pub_key = make_repo_key(&pool, "v5vh-p", &pd).await;
                let a = repo_id_for_key(&pool, &a_key).await;
                let b = repo_id_for_key(&pool, &b_key).await;
                let c = repo_id_for_key(&pool, &c_key).await;
                let public = repo_id_for_key(&pool, &pub_key).await;
                set_staging(&pool, a).await;
                set_staging(&pool, public).await;
                sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
                    .bind(public)
                    .execute(&pool)
                    .await
                    .expect("make public");
                let owner = make_tenant_admin(&pool, "v5vh-ci").await;
                grant_repo(&pool, owner, a).await;
                grant_repo(&pool, owner, b).await;
                let admin = make_admin(&pool, "v5vh-adm").await;
                let approver = make_admin(&pool, "v5vh-apr").await;
                let state = tdh::build_state(pool.clone(), ad.to_str().unwrap());
                let storage = storage_for(&state, &pool, a).await;
                let pub_storage = storage_for(&state, &pool, public).await;
                Some(World {
                    pool,
                    state,
                    a_key,
                    b_key,
                    pub_key,
                    a,
                    b,
                    c,
                    public,
                    owner,
                    admin,
                    approver,
                    storage,
                    pub_storage,
                })
            }

            impl World {
                async fn teardown(self) {
                    cleanup(
                        &self.pool,
                        &[self.a, self.b, self.c, self.public],
                        self.owner,
                    )
                    .await;
                    cleanup(&self.pool, &[], self.admin).await;
                    cleanup(&self.pool, &[], self.approver).await;
                }
            }

            /// The `ci` token: non-admin, `promote:artifacts`, restricted.
            fn ci_token(user: Uuid, allowed: Vec<Uuid>) -> AuthExtension {
                let mut ext = scoped_token_ext(user, &["promote:artifacts"]);
                ext.allowed_repo_ids = AccessScope::Restricted(allowed);
                ext
            }

            /// The `approver` token: admin with the `admin` scope, restricted.
            fn admin_token(user: Uuid, allowed: Vec<Uuid>) -> AuthExtension {
                let mut ext = admin_ext(user);
                ext.is_api_token = true;
                ext.scopes = Some(vec!["admin".to_string()]);
                ext.allowed_repo_ids = AccessScope::Restricted(allowed);
                ext
            }

            /// The error of a request the test expects to be refused.
            fn denied<T>(res: Result<T>, what: &str) -> AppError {
                match res {
                    Err(e) => e,
                    Ok(_) => panic!("{what}"),
                }
            }

            /// Out of scope by key answers like a key that does not exist.
            fn is_missing_key(err: &AppError) -> bool {
                matches!(err, AppError::NotFound(m) if m == "Repository not found")
            }

            fn is_missing_release_key(err: &AppError) -> bool {
                matches!(err, AppError::Validation(m) if m.starts_with("Release repository") && m.ends_with("not found"))
            }

            fn is_token_scope_denial(err: &AppError) -> bool {
                matches!(err, AppError::Authorization(m) if m.contains("Token does not have access"))
            }

            fn review() -> approval::ReviewRequest {
                approval::ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }
            }

            async fn file_approval(w: &World, artifact: Uuid) -> Uuid {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
                     requested_by, status, skip_policy_check) \
                     VALUES ($1, $2, $3, $4, $5, 'pending', false)",
                )
                .bind(id)
                .bind(artifact)
                .bind(w.a)
                .bind(w.b)
                .bind(w.admin)
                .execute(&w.pool)
                .await
                .expect("file approval");
                id
            }

            async fn approval_status(pool: &PgPool, id: Uuid) -> String {
                sqlx::query_scalar("SELECT status FROM promotion_approvals WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .expect("approval status")
            }

            fn promote_req(target: &str) -> PromoteArtifactRequest {
                PromoteArtifactRequest {
                    target_repository: Some(target.to_string()),
                    skip_policy_check: false,
                    notes: None,
                }
            }

            /// A promotion decision needs BOTH repositories in the token:
            /// either one alone is refused. No database.
            #[test]
            fn pair_check_needs_source_and_target() {
                let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
                let user = Uuid::new_v4();
                let pair = |allowed: Vec<Uuid>| {
                    require_token_scope_for_pair(&ci_token(user, allowed), a, b)
                };
                assert!(pair(vec![a, b]).is_ok(), "both named");
                let source_only = denied(pair(vec![a]), "source only");
                assert!(is_token_scope_denial(&source_only), "{source_only:?}");
                let target_only = denied(pair(vec![b]), "target only");
                assert!(is_token_scope_denial(&target_only), "{target_only:?}");
                assert!(pair(vec![]).is_err(), "empty allowlist");
                assert!(
                    require_token_scope_for_pair(&scoped_token_ext(user, &[]), a, b).is_ok(),
                    "an unrestricted token passes"
                );
            }

            /// Approve and reject with a token naming only one end.
            #[tokio::test]
            async fn approve_and_reject_naming_one_end_denied() {
                let Some(w) = world().await else { return };
                let a10 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a10").await;
                let ap = file_approval(&w, a10).await;
                let mut results = Vec::new();
                for allowed in [vec![w.a], vec![w.b]] {
                    results.push(
                        approval::approve_promotion(
                            State(w.state.clone()),
                            Extension(admin_token(w.approver, allowed.clone())),
                            Path(ap),
                            Json(review()),
                        )
                        .await
                        .map(|_| ()),
                    );
                    results.push(
                        approval::reject_promotion(
                            State(w.state.clone()),
                            Extension(admin_token(w.approver, allowed)),
                            Path(ap),
                            Json(review()),
                        )
                        .await
                        .map(|_| ()),
                    );
                }
                let status = approval_status(&w.pool, ap).await;
                let leaked = target_has_artifact(&w.pool, w.b, "v5vh-a10").await;
                w.teardown().await;
                for (i, res) in results.into_iter().enumerate() {
                    let err = denied(res, "one end outside the allowlist");
                    assert!(is_token_scope_denial(&err), "case {i}: {err:?}");
                }
                assert_eq!(status, "pending");
                assert!(!leaked, "nothing may land in release-b");
            }

            /// A public source passes the visibility check for any token, so
            /// only the allowlist keeps an approval request out of it.
            #[tokio::test]
            async fn approval_request_from_public_source_outside_allowlist_denied() {
                let Some(w) = world().await else { return };
                let p2 = make_artifact(&w.pool, w.public, &w.pub_storage, "v5vh-p2").await;
                let res = approval::request_approval(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.b])),
                    Json(approval::ApprovalRequest {
                        source_repository: w.pub_key.clone(),
                        target_repository: w.b_key.clone(),
                        artifact_id: p2,
                        notes: None,
                        skip_policy_check: false,
                    }),
                )
                .await;
                let filed: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM promotion_approvals WHERE artifact_id = $1",
                )
                .bind(p2)
                .fetch_one(&w.pool)
                .await
                .expect("count");
                w.teardown().await;
                let err = denied(res, "request from a public source outside the allowlist");
                assert!(is_missing_key(&err), "request: {err:?}");
                assert_eq!(filed, 0, "no approval row may be written");
            }

            /// Bulk promotion from a source the token does not name.
            #[tokio::test]
            async fn bulk_promote_from_out_of_scope_source_hidden() {
                let Some(w) = world().await else { return };
                let a11 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a11").await;
                let res = promote_artifacts_bulk(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.b])),
                    Path(w.a_key.clone()),
                    Json(BulkPromoteRequest {
                        target_repository: Some(w.b_key.clone()),
                        artifact_ids: vec![a11],
                        skip_policy_check: false,
                        notes: None,
                    }),
                )
                .await;
                let leaked = target_has_artifact(&w.pool, w.b, "v5vh-a11").await;
                w.teardown().await;
                let err = denied(res, "bulk promote from an out-of-scope source");
                assert!(is_missing_key(&err), "bulk: {err:?}");
                assert!(!leaked, "nothing may land in release-b");
            }

            /// The refusal for a target other than the linked release
            /// repository names that repository only to a caller who can
            /// read it.
            #[tokio::test]
            async fn release_link_refusal_names_the_link_only_to_a_reader() {
                let Some(w) = world().await else { return };
                let a12 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a12").await;
                let c_key: String =
                    sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
                        .bind(w.c)
                        .fetch_one(&w.pool)
                        .await
                        .expect("c key");
                sqlx::query(
                    "INSERT INTO repository_config (repository_id, key, value) \
                     VALUES ($1, 'release_repository_id', $2)",
                )
                .bind(w.a)
                .bind(w.c.to_string())
                .execute(&w.pool)
                .await
                .expect("link staging-a to release-c");
                let promote = |auth: AuthExtension| {
                    promote_artifact(
                        State(w.state.clone()),
                        Extension(auth),
                        Path((w.a_key.clone(), a12)),
                        Json(promote_req(&w.b_key)),
                    )
                };
                let scoped = promote(ci_token(w.owner, vec![w.a, w.b])).await;
                let admin = promote(admin_ext(w.admin)).await;
                let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                    .bind(w.a)
                    .execute(&w.pool)
                    .await;
                w.teardown().await;
                let scoped = denied(scoped, "a target other than the link");
                assert!(
                    matches!(&scoped, AppError::Validation(m)
                        if m.contains("linked to a release repository") && !m.contains(&c_key)),
                    "the link must not be named: {scoped:?}"
                );
                let admin = denied(admin, "a target other than the link");
                assert!(
                    matches!(&admin, AppError::Validation(m) if m.contains(&c_key)),
                    "an admin is still told the link: {admin:?}"
                );
            }

            /// Through the production router with a real API token pinned to
            /// staging-a: the credential the middleware actually builds.
            #[tokio::test]
            async fn real_restricted_token_through_the_router() {
                let Some(w) = world().await else { return };
                let a13 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a13").await;
                let auth_service = crate::services::auth_service::AuthService::new(
                    w.state.db.clone(),
                    Arc::new(w.state.config.clone()),
                );
                let mut tokens = Vec::new();
                for repos in [vec![w.a], vec![w.a, w.b]] {
                    let (token, token_id) = auth_service
                        .generate_api_token(
                            w.owner,
                            "v5vh-router",
                            vec!["promote:artifacts".to_string()],
                            None,
                        )
                        .await
                        .expect("mint API token");
                    for repo in repos {
                        sqlx::query(
                            "INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)",
                        )
                        .bind(token_id)
                        .bind(repo)
                        .execute(&w.pool)
                        .await
                        .expect("pin token to repo");
                    }
                    tokens.push(token);
                }
                let app = crate::api::routes::create_router(w.state.clone());
                let send = |token: String| {
                    let req = axum::http::Request::builder()
                        .method("POST")
                        .uri(format!(
                            "/api/v1/promotion/repositories/{}/artifacts/{a13}/promote",
                            w.a_key
                        ))
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .body(axum::body::Body::from(
                            serde_json::json!({ "target_repository": w.b_key }).to_string(),
                        ))
                        .expect("request");
                    tdh::send(app.clone(), req)
                };
                let (refused, refused_body) = send(tokens[0].clone()).await;
                let leaked = target_has_artifact(&w.pool, w.b, "v5vh-a13").await;
                let (allowed, allowed_body) = send(tokens[1].clone()).await;
                let landed = target_has_artifact(&w.pool, w.b, "v5vh-a13").await;
                w.teardown().await;
                assert_eq!(
                    refused,
                    axum::http::StatusCode::NOT_FOUND,
                    "{}",
                    String::from_utf8_lossy(&refused_body)
                );
                assert!(!leaked, "nothing may land in release-b");
                assert_eq!(
                    allowed,
                    axum::http::StatusCode::OK,
                    "{}",
                    String::from_utf8_lossy(&allowed_body)
                );
                assert!(landed, "a token naming both repositories promotes");
            }

            #[tokio::test]
            async fn single_and_bulk_promote_outside_allowlist_denied() {
                let Some(w) = world().await else { return };
                let a1 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a1").await;
                let a3 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a3").await;

                let single = promote_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a])),
                    Path((w.a_key.clone(), a1)),
                    Json(promote_req(&w.b_key)),
                )
                .await;
                let bulk = promote_artifacts_bulk(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a])),
                    Path(w.a_key.clone()),
                    Json(BulkPromoteRequest {
                        target_repository: Some(w.b_key.clone()),
                        artifact_ids: vec![a3],
                        skip_policy_check: false,
                        notes: None,
                    }),
                )
                .await;
                let leaked_1 = target_has_artifact(&w.pool, w.b, "v5vh-a1").await;
                let leaked_3 = target_has_artifact(&w.pool, w.b, "v5vh-a3").await;
                // Allowlisted control: the same token naming both repositories.
                let allowed = promote_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a, w.b])),
                    Path((w.a_key.clone(), a1)),
                    Json(promote_req(&w.b_key)),
                )
                .await;
                w.teardown().await;

                let single = denied(single, "single promote A->B must be refused");
                assert!(is_missing_key(&single), "single: {single:?}");
                let bulk = denied(bulk, "bulk promote A->B must be refused");
                assert!(is_missing_key(&bulk), "bulk: {bulk:?}");
                assert!(!leaked_1 && !leaked_3, "nothing may land in release-b");
                assert!(
                    allowed.map(|r| r.0.promoted).unwrap_or(false),
                    "a token naming both repositories still promotes"
                );
            }

            #[tokio::test]
            async fn reject_in_public_staging_outside_allowlist_denied() {
                let Some(w) = world().await else { return };
                let p1 = make_artifact(&w.pool, w.public, &w.pub_storage, "v5vh-p1").await;
                // Rejecting writes to the repository, and a public repository
                // is open to read only (GHSA-gj2p-hv3v-g2cr), so the owner
                // holds a grant here: what differs between the two calls is
                // the token's allowlist alone.
                grant_repo(&w.pool, w.owner, w.public).await;
                let req = || RejectArtifactRequest {
                    reason: "x".to_string(),
                    notes: None,
                };
                let res = reject_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a])),
                    Path((w.pub_key.clone(), p1)),
                    Json(req()),
                )
                .await;
                let allowed = reject_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a, w.public])),
                    Path((w.pub_key.clone(), p1)),
                    Json(req()),
                )
                .await;
                w.teardown().await;
                let err = denied(res, "reject in a public repo outside the allowlist");
                assert!(is_missing_key(&err), "reject: {err:?}");
                assert!(allowed.is_ok(), "allowlisted reject: {:?}", allowed.err());
            }

            #[tokio::test]
            async fn approval_request_naming_target_outside_allowlist_denied() {
                let Some(w) = world().await else { return };
                let a2 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a2").await;
                let req = || approval::ApprovalRequest {
                    source_repository: w.a_key.clone(),
                    target_repository: w.b_key.clone(),
                    artifact_id: a2,
                    notes: None,
                    skip_policy_check: false,
                };
                let res = approval::request_approval(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a])),
                    Json(req()),
                )
                .await;
                let filed: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM promotion_approvals WHERE artifact_id = $1",
                )
                .bind(a2)
                .fetch_one(&w.pool)
                .await
                .expect("count");
                let allowed = approval::request_approval(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a, w.b])),
                    Json(req()),
                )
                .await;
                w.teardown().await;
                let err = denied(res, "request naming release-b must be refused");
                assert!(is_missing_key(&err), "request: {err:?}");
                assert_eq!(filed, 0, "no approval row may be written");
                assert!(allowed.is_ok(), "allowlisted request: {:?}", allowed.err());
            }

            #[tokio::test]
            async fn approve_and_reject_with_admin_token_outside_allowlist_denied() {
                let Some(w) = world().await else { return };
                let a4 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a4").await;
                let a5 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a5").await;
                let ap4 = file_approval(&w, a4).await;
                let ap5 = file_approval(&w, a5).await;

                let approve = approval::approve_promotion(
                    State(w.state.clone()),
                    Extension(admin_token(w.approver, vec![w.c])),
                    Path(ap4),
                    Json(review()),
                )
                .await;
                let reject = approval::reject_promotion(
                    State(w.state.clone()),
                    Extension(admin_token(w.approver, vec![w.c])),
                    Path(ap5),
                    Json(review()),
                )
                .await;
                let s4 = approval_status(&w.pool, ap4).await;
                let s5 = approval_status(&w.pool, ap5).await;
                let leaked = target_has_artifact(&w.pool, w.b, "v5vh-a4").await;
                let allowed = approval::reject_promotion(
                    State(w.state.clone()),
                    Extension(admin_token(w.approver, vec![w.a, w.b])),
                    Path(ap5),
                    Json(review()),
                )
                .await;
                w.teardown().await;

                let approve = denied(approve, "approve outside the allowlist");
                assert!(is_token_scope_denial(&approve), "approve: {approve:?}");
                let reject = denied(reject, "reject outside the allowlist");
                assert!(is_token_scope_denial(&reject), "reject: {reject:?}");
                assert_eq!((s4.as_str(), s5.as_str()), ("pending", "pending"));
                assert!(!leaked, "a refused approve must not copy the artifact");
                assert!(allowed.is_ok(), "allowlisted reject: {:?}", allowed.err());
            }

            #[tokio::test]
            async fn unfiltered_approval_listings_refuse_scoped_admin_token() {
                let Some(w) = world().await else { return };
                let pending_q = || approval::PendingQuery {
                    page: None,
                    per_page: None,
                    source_repository: None,
                };
                let pending = approval::list_pending_approvals(
                    State(w.state.clone()),
                    Extension(admin_token(w.approver, vec![w.c])),
                    axum::extract::Query(pending_q()),
                )
                .await;
                let history = approval::list_approval_history(
                    State(w.state.clone()),
                    Extension(admin_token(w.approver, vec![w.c])),
                    axum::extract::Query(approval::ApprovalHistoryQuery {
                        page: None,
                        per_page: None,
                        status: None,
                        source_repository: None,
                    }),
                )
                .await;
                let unscoped = approval::list_pending_approvals(
                    State(w.state.clone()),
                    Extension(admin_ext(w.approver)),
                    axum::extract::Query(pending_q()),
                )
                .await;
                w.teardown().await;
                assert!(
                    matches!(pending, Err(AppError::Authorization(_))),
                    "pending"
                );
                assert!(
                    matches!(history, Err(AppError::Authorization(_))),
                    "history"
                );
                assert!(unscoped.is_ok(), "an unscoped admin still lists approvals");
            }

            #[tokio::test]
            async fn release_link_to_public_repo_outside_allowlist_denied() {
                let Some(w) = world().await else { return };
                // A public LOCAL release repository outside the allowlist.
                sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
                    .bind(w.c)
                    .execute(&w.pool)
                    .await
                    .expect("make release-c public");
                let c_key: String =
                    sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
                        .bind(w.c)
                        .fetch_one(&w.pool)
                        .await
                        .expect("c key");
                let mut token = admin_token(w.admin, vec![w.a]);
                token.scopes = Some(vec!["admin".to_string(), "write:repositories".to_string()]);
                let res = set_release_target(
                    State(w.state.clone()),
                    Extension(token),
                    Path(w.a_key.clone()),
                    Json(SetReleaseTargetRequest {
                        release_repository_key: Some(c_key),
                    }),
                )
                .await;
                let linked: Option<String> = sqlx::query_scalar(
                    "SELECT value FROM repository_config \
                     WHERE repository_id = $1 AND key = 'release_repository_id'",
                )
                .bind(w.a)
                .fetch_optional(&w.pool)
                .await
                .expect("read link");
                let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                    .bind(w.a)
                    .execute(&w.pool)
                    .await;
                w.teardown().await;
                let err = denied(res, "link to a repo outside the allowlist");
                assert!(is_missing_release_key(&err), "release link: {err:?}");
                assert!(linked.is_none(), "no link may be stored");
            }

            #[tokio::test]
            async fn promote_from_out_of_scope_source_and_empty_allowlist_hidden() {
                let Some(w) = world().await else { return };
                let a6 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a6").await;
                // Token names only the target.
                let source_out = promote_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.b])),
                    Path((w.a_key.clone(), a6)),
                    Json(promote_req(&w.b_key)),
                )
                .await;
                // An empty allowlist denies everything.
                let empty = promote_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![])),
                    Path((w.a_key.clone(), a6)),
                    Json(promote_req(&w.b_key)),
                )
                .await;
                let empty_request = approval::request_approval(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![])),
                    Json(approval::ApprovalRequest {
                        source_repository: w.a_key.clone(),
                        target_repository: w.b_key.clone(),
                        artifact_id: a6,
                        notes: None,
                        skip_policy_check: false,
                    }),
                )
                .await;
                // A key that does not exist answers the same.
                let missing = promote_artifact(
                    State(w.state.clone()),
                    Extension(ci_token(w.owner, vec![w.a])),
                    Path((w.a_key.clone(), a6)),
                    Json(promote_req("v5vh-no-such-repo")),
                )
                .await;
                let leaked = target_has_artifact(&w.pool, w.b, "v5vh-a6").await;
                w.teardown().await;
                let source_out = denied(source_out, "out-of-scope source");
                assert!(is_missing_key(&source_out), "source: {source_out:?}");
                let empty = denied(empty, "empty allowlist promote");
                assert!(is_missing_key(&empty), "empty: {empty:?}");
                let empty_request = denied(empty_request, "empty allowlist request");
                assert!(is_missing_key(&empty_request), "request: {empty_request:?}");
                let missing = denied(missing, "missing target");
                assert!(
                    is_missing_key(&missing),
                    "out of scope must look like missing: {missing:?}"
                );
                assert!(!leaked, "nothing may land in release-b");
            }

            #[tokio::test]
            async fn promote_to_release_linked_target_outside_allowlist_hidden() {
                let Some(w) = world().await else { return };
                // staging-a is linked to release-c; the token names only A.
                sqlx::query(
                    "INSERT INTO repository_config (repository_id, key, value) \
                     VALUES ($1, 'release_repository_id', $2)",
                )
                .bind(w.a)
                .bind(w.c.to_string())
                .execute(&w.pool)
                .await
                .expect("link release-c");
                let a7 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a7").await;
                let res = promote_artifact(
                    State(w.state.clone()),
                    Extension(admin_token(w.admin, vec![w.a])),
                    Path((w.a_key.clone(), a7)),
                    Json(PromoteArtifactRequest {
                        target_repository: None,
                        skip_policy_check: false,
                        notes: None,
                    }),
                )
                .await;
                let leaked = target_has_artifact(&w.pool, w.c, "v5vh-a7").await;
                let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                    .bind(w.a)
                    .execute(&w.pool)
                    .await;
                w.teardown().await;
                let err = denied(res, "implicit release-linked target outside the allowlist");
                assert!(is_missing_key(&err), "linked: {err:?}");
                assert!(!leaked, "nothing may land in release-c");
            }

            /// Review fix 1: `PATCH /repositories/{key}` with
            /// `release_repository_key` is the twin of the release-target
            /// route. Out of scope, unreadable and missing answer alike.
            #[tokio::test]
            async fn patch_release_link_outside_allowlist_or_unreadable_hidden() {
                let Some(w) = world().await else { return };
                let c_key: String =
                    sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
                        .bind(w.c)
                        .fetch_one(&w.pool)
                        .await
                        .expect("c key");
                let patch = |auth: AuthExtension, release_key: &str| {
                    let payload: crate::api::handlers::repositories::UpdateRepositoryRequest =
                        serde_json::from_value(
                            serde_json::json!({ "release_repository_key": release_key }),
                        )
                        .expect("payload");
                    crate::api::handlers::repositories::update_repository(
                        State(w.state.clone()),
                        Extension(Some(auth)),
                        Path(w.a_key.clone()),
                        crate::api::extractors::Json(payload),
                    )
                };
                let mut scoped = admin_token(w.admin, vec![w.a]);
                scoped.scopes = Some(vec!["admin".to_string(), "write:repositories".to_string()]);
                // Public release repository outside the allowlist.
                sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
                    .bind(w.c)
                    .execute(&w.pool)
                    .await
                    .expect("make release-c public");
                let out_of_scope = patch(scoped.clone(), &c_key).await;
                let missing = patch(scoped, "v5vh-no-such-release").await;
                // Private release repository the owner cannot read: owner
                // holds grants on A and B only.
                sqlx::query("UPDATE repositories SET visibility = 'private' WHERE id = $1")
                    .bind(w.c)
                    .execute(&w.pool)
                    .await
                    .expect("make release-c private");
                // Repository admin on staging-a, so the PATCH reaches the link.
                sqlx::query(
                    "INSERT INTO role_assignments (user_id, role_id, repository_id) \
                     SELECT $1, r.id, $2 FROM roles r WHERE r.name = 'admin' \
                     ON CONFLICT (user_id, role_id, repository_id) DO NOTHING",
                )
                .bind(w.owner)
                .bind(w.a)
                .execute(&w.pool)
                .await
                .expect("grant repo admin on staging-a");
                let mut owner = scoped_token_ext(w.owner, &["write:repositories"]);
                owner.allowed_repo_ids = AccessScope::Restricted(vec![w.a, w.c]);
                let unreadable = patch(owner, &c_key).await;
                let linked: Option<String> = sqlx::query_scalar(
                    "SELECT value FROM repository_config \
                     WHERE repository_id = $1 AND key = 'release_repository_id'",
                )
                .bind(w.a)
                .fetch_optional(&w.pool)
                .await
                .expect("read link");
                let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                    .bind(w.a)
                    .execute(&w.pool)
                    .await;
                w.teardown().await;
                let out_of_scope = denied(out_of_scope, "link outside the allowlist");
                assert!(
                    is_missing_release_key(&out_of_scope),
                    "scope: {out_of_scope:?}"
                );
                let missing = denied(missing, "link to a missing key");
                assert!(is_missing_release_key(&missing), "missing: {missing:?}");
                let unreadable = denied(unreadable, "link to an unreadable repo");
                assert!(
                    is_missing_release_key(&unreadable),
                    "unreadable: {unreadable:?}"
                );
                assert!(linked.is_none(), "no link may be stored");
            }

            /// Review nit: a tenant-scoped admin rejecting another tenant's
            /// approval with a credential that cannot read it gets the same
            /// 404 as a nonexistent approval, whether it is pending or already
            /// decided, and nothing changes. One that can read it gets the 403
            /// of approve (#7714, tested in `approval.rs`).
            #[tokio::test]
            async fn reject_approval_cross_tenant_answers_like_missing() {
                let Some(w) = world().await else { return };
                let a8 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a8").await;
                let a9 = make_artifact(&w.pool, w.a, &w.storage, "v5vh-a9").await;
                let pending = file_approval(&w, a8).await;
                let decided = file_approval(&w, a9).await;
                sqlx::query("UPDATE promotion_approvals SET status = 'rejected' WHERE id = $1")
                    .bind(decided)
                    .execute(&w.pool)
                    .await
                    .expect("decide approval");
                // Admin-capable, but holds grants only on release-c.
                let other_tenant = make_tenant_admin(&w.pool, "v5vh-xt").await;
                grant_repo(&w.pool, other_tenant, w.c).await;
                // Without a reading scope the private repositories are hidden.
                let mut no_read = admin_ext(other_tenant);
                no_read.scopes = Some(vec!["write:repositories".to_string()]);
                let reject = |id: Uuid| {
                    approval::reject_promotion(
                        State(w.state.clone()),
                        Extension(no_read.clone()),
                        Path(id),
                        Json(review()),
                    )
                };
                let on_pending = reject(pending).await;
                let on_decided = reject(decided).await;
                let on_missing = reject(Uuid::new_v4()).await;
                let status = approval_status(&w.pool, pending).await;
                cleanup(&w.pool, &[], other_tenant).await;
                w.teardown().await;
                let msg = |r: Result<Json<approval::ApprovalResponse>>| match denied(
                    r,
                    "cross-tenant reject",
                ) {
                    AppError::NotFound(m) => m,
                    other => panic!("expected the missing-approval 404, got {other:?}"),
                };
                let missing = msg(on_missing);
                assert_eq!(
                    msg(on_pending),
                    missing,
                    "pending approval of another tenant"
                );
                assert_eq!(
                    msg(on_decided),
                    missing,
                    "decided approval of another tenant"
                );
                assert_eq!(status, "pending", "a refused reject changes nothing");
            }
        }
    }

    // -----------------------------------------------------------------------
    // #4418: promotion-history read gate and counterpart-key redaction.
    // -----------------------------------------------------------------------
    mod history_authz_db {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use sqlx::PgPool;

        /// Two private repositories with one recorded promotion from the
        /// first (staging side) into the second (release side).
        struct HistoryFixture {
            pool: PgPool,
            state: SharedState,
            user: Uuid,
            username: String,
            staging: (Uuid, String),
            release: (Uuid, String),
        }

        impl HistoryFixture {
            async fn setup() -> Option<Self> {
                let pool = tdh::try_pool().await?;
                let (user, username) = tdh::create_user(&pool).await;
                let (s_id, s_key, s_dir) = tdh::create_repo(&pool, "staging", "generic").await;
                let (r_id, r_key, _r_dir) = tdh::create_repo(&pool, "local", "generic").await;
                let artifact: Uuid = sqlx::query_scalar(
                    "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                     checksum_sha256, content_type, storage_key) \
                     VALUES ($1, 'app/1.0/app.bin', 'app', 1, repeat('0', 64), \
                             'application/octet-stream', 'ph-4418') RETURNING id",
                )
                .bind(s_id)
                .fetch_one(&pool)
                .await
                .expect("seed artifact");
                sqlx::query(
                    "INSERT INTO promotion_history \
                     (artifact_id, source_repo_id, target_repo_id, status, policy_result) \
                     VALUES ($1, $2, $3, 'promoted', $4)",
                )
                .bind(artifact)
                .bind(s_id)
                .bind(r_id)
                .bind(policy_result())
                .execute(&pool)
                .await
                .expect("seed promotion history");
                sqlx::query(
                    "INSERT INTO repository_config (repository_id, key, value) \
                     VALUES ($1, 'release_repository_id', $2)",
                )
                .bind(s_id)
                .bind(r_id.to_string())
                .execute(&pool)
                .await
                .expect("link release target");
                let state = tdh::build_state(pool.clone(), s_dir.to_str().unwrap());
                Some(Self {
                    pool,
                    state,
                    user,
                    username,
                    staging: (s_id, s_key),
                    release: (r_id, r_key),
                })
            }

            /// GET `/repositories/{key}/{endpoint}` on the promotion router.
            async fn read(
                &self,
                key: &str,
                endpoint: &str,
                auth: AuthExtension,
            ) -> (StatusCode, serde_json::Value) {
                let app = tdh::router_with_auth_ext(router(), self.state.clone(), auth);
                let uri = format!("/repositories/{key}/{endpoint}");
                let (status, body) = tdh::send(app, tdh::get(uri)).await;
                let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                (status, json)
            }

            async fn history(
                &self,
                key: &str,
                auth: AuthExtension,
            ) -> (StatusCode, serde_json::Value) {
                self.read(key, "promotion-history", auth).await
            }

            async fn release_target(
                &self,
                key: &str,
                auth: AuthExtension,
            ) -> (StatusCode, serde_json::Value) {
                self.read(key, "release-target", auth).await
            }

            fn scoped_to_release(&self) -> AuthExtension {
                AuthExtension {
                    is_api_token: true,
                    allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(vec![
                        self.release.0,
                    ]),
                    ..self.member()
                }
            }

            fn member(&self) -> AuthExtension {
                tdh::make_auth(self.user, &self.username)
            }

            async fn teardown(self) {
                let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                    .bind(self.staging.0)
                    .execute(&self.pool)
                    .await;
                tdh::cleanup(&self.pool, self.staging.0, self.user).await;
                tdh::cleanup(&self.pool, self.release.0, self.user).await;
            }
        }

        /// The policy result recorded with the fixture's promotion.
        fn policy_result() -> serde_json::Value {
            serde_json::json!({"passed": true, "cve_summary": {"open": 3}})
        }

        fn keys(json: &serde_json::Value) -> (String, String) {
            let item = &json["items"][0];
            (
                item["source_repo_key"].as_str().unwrap_or("?").to_string(),
                item["target_repo_key"].as_str().unwrap_or("?").to_string(),
            )
        }

        /// A caller with no grant on a private repository gets the same 404 a
        /// missing repository gets, not the history.
        #[tokio::test]
        async fn non_member_gets_404_on_private_repo() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            let (status, json) = f.history(&f.staging.1, f.member()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
            assert!(json.get("items").is_none(), "{json}");
            let (missing, _) = f.history("ph-4418-no-such-repo", f.member()).await;
            assert_eq!(missing, StatusCode::NOT_FOUND);
            f.teardown().await;
        }

        /// A repository-scoped token outside its scope is refused like a
        /// non-member, even when the user holds a grant.
        #[tokio::test]
        async fn out_of_scope_token_gets_404() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            tdh::grant_repo_access(&f.pool, f.staging.0, f.user).await;
            let (status, json) = f.history(&f.staging.1, f.scoped_to_release()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
            assert!(json.get("items").is_none(), "{json}");
            f.teardown().await;
        }

        /// A member of the staging repository reads its history, but the
        /// release repository it cannot read is not named and the policy
        /// result evaluated for it is left out.
        #[tokio::test]
        async fn member_reads_history_with_unreadable_target_redacted() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            tdh::grant_repo_access(&f.pool, f.staging.0, f.user).await;
            let (status, json) = f.history(&f.staging.1, f.member()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["pagination"]["total"], 1, "{json}");
            assert_eq!(keys(&json), (f.staging.1.clone(), String::new()));
            assert!(json["items"][0]["policy_result"].is_null(), "{json}");

            // Readable on both sides: both keys and the result are shown.
            tdh::grant_repo_access(&f.pool, f.release.0, f.user).await;
            let (status, json) = f.history(&f.staging.1, f.member()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(keys(&json), (f.staging.1.clone(), f.release.1.clone()));
            assert_eq!(json["items"][0]["policy_result"], policy_result(), "{json}");
            f.teardown().await;
        }

        /// Visibility, not only grants: an `internal` repository is readable
        /// by any authenticated principal and a `public` one by everyone,
        /// while the private counterpart stays redacted. Admins see all.
        #[tokio::test]
        async fn visibility_and_admin_paths() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            for visibility in ["internal", "public"] {
                sqlx::query(
                    "UPDATE repositories SET visibility = $2::repository_visibility WHERE id = $1",
                )
                .bind(f.release.0)
                .bind(visibility)
                .execute(&f.pool)
                .await
                .expect("set visibility");
                let (status, json) = f.history(&f.release.1, f.member()).await;
                assert_eq!(status, StatusCode::OK, "{visibility}: {json}");
                assert_eq!(
                    keys(&json),
                    (String::new(), f.release.1.clone()),
                    "{visibility}: the private staging source stays redacted"
                );
                assert_eq!(
                    json["items"][0]["policy_result"],
                    policy_result(),
                    "{visibility}: a reader of the target sees the result"
                );
            }
            let admin = AuthExtension {
                is_admin: true,
                ..f.member()
            };
            let (status, json) = f.history(&f.staging.1, admin).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(keys(&json), (f.staging.1.clone(), f.release.1.clone()));
            assert_eq!(json["items"][0]["policy_result"], policy_result(), "{json}");
            f.teardown().await;
        }

        /// #5209: `artifact_id` filters both the page and `pagination.total`.
        #[tokio::test]
        async fn history_filters_by_artifact_id() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            let first: Uuid =
                sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1")
                    .bind(f.staging.0)
                    .fetch_one(&f.pool)
                    .await
                    .expect("fixture artifact");
            let second: Uuid = sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, 'app/2.0/app.bin', 'app', 1, repeat('1', 64), \
                         'application/octet-stream', 'ph-5209') RETURNING id",
            )
            .bind(f.staging.0)
            .fetch_one(&f.pool)
            .await
            .expect("seed second artifact");
            sqlx::query(
                "INSERT INTO promotion_history \
                 (artifact_id, source_repo_id, target_repo_id, status, rejection_reason) \
                 VALUES ($1, $2, $3, 'rejected', 'no')",
            )
            .bind(second)
            .bind(f.staging.0)
            .bind(f.release.0)
            .execute(&f.pool)
            .await
            .expect("seed second history row");
            let admin = AuthExtension {
                is_admin: true,
                ..f.member()
            };
            let get = |query: String| {
                let admin = admin.clone();
                let key = f.staging.1.clone();
                let f = &f;
                async move {
                    f.read(&key, &format!("promotion-history{query}"), admin)
                        .await
                }
            };

            let (status, json) = get(String::new()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["pagination"]["total"], 2, "unfiltered: {json}");

            for artifact in [first, second] {
                let (status, json) = get(format!("?artifact_id={artifact}")).await;
                assert_eq!(status, StatusCode::OK, "{json}");
                assert_eq!(json["pagination"]["total"], 1, "{artifact}: {json}");
                let items = json["items"].as_array().expect("items");
                assert_eq!(items.len(), 1, "{artifact}: {json}");
                assert_eq!(items[0]["artifact_id"], artifact.to_string(), "{json}");
            }

            // No artifact has this id: empty page, zero total.
            let (status, json) = get(format!("?artifact_id={}", Uuid::nil())).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["pagination"]["total"], 0, "{json}");
            assert_eq!(json["items"].as_array().map(Vec::len), Some(0), "{json}");

            // Combined with status, both filters apply.
            let (_, json) = get(format!("?artifact_id={second}&status=promoted")).await;
            assert_eq!(json["pagination"]["total"], 0, "{json}");
            let (_, json) = get(format!("?artifact_id={second}&status=rejected")).await;
            assert_eq!(json["pagination"]["total"], 1, "{json}");
            f.teardown().await;
        }

        /// #4473: release-target is gated like history. A non-member gets 404
        /// for the staging repository, and 404 rather than the type-revealing
        /// 400 for a non-staging one; a token scoped away gets 404.
        #[tokio::test]
        async fn release_target_hides_repositories_the_caller_cannot_read() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            for key in [&f.staging.1, &f.release.1] {
                let (status, json) = f.release_target(key, f.member()).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{key}: {json}");
                assert!(
                    json.to_string().contains("not found") && json.get("linked").is_none(),
                    "{key}: {json}"
                );
            }
            tdh::grant_repo_access(&f.pool, f.staging.0, f.user).await;
            let (status, json) = f.release_target(&f.staging.1, f.scoped_to_release()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
            assert!(json.get("linked").is_none(), "{json}");
            f.teardown().await;
        }

        /// #4473: a member of the staging repository sees that it is linked,
        /// but the release repository's key and id only once they can read it.
        #[tokio::test]
        async fn release_target_member_sees_link_with_unreadable_release_redacted() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            tdh::grant_repo_access(&f.pool, f.staging.0, f.user).await;
            let (status, json) = f.release_target(&f.staging.1, f.member()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["linked"], true, "{json}");
            assert!(json["release_repository_key"].is_null(), "{json}");
            assert!(json["release_repository_id"].is_null(), "{json}");

            tdh::grant_repo_access(&f.pool, f.release.0, f.user).await;
            let (status, json) = f.release_target(&f.staging.1, f.member()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(
                json["release_repository_key"],
                f.release.1.as_str(),
                "{json}"
            );
            assert_eq!(
                json["release_repository_id"],
                f.release.0.to_string().as_str(),
                "{json}"
            );
            // The non-staging repository is now readable, so its type is no
            // longer a secret: the documented 400 applies.
            let (status, _) = f.release_target(&f.release.1, f.member()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            f.teardown().await;
        }

        /// Anonymous callers never reach either handler: the `/promotion` nest
        /// sits behind the mandatory auth middleware, guest access or not.
        #[tokio::test]
        async fn anonymous_callers_get_401_through_the_production_router() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            let state = tdh::build_state_with(f.pool.clone(), "/tmp/promotion-anon-4473", |c| {
                c.guest_access_enabled = true;
            });
            let app = crate::api::routes::create_router(state);
            for endpoint in ["promotion-history", "release-target"] {
                let uri = format!("/api/v1/promotion/repositories/{}/{endpoint}", f.staging.1);
                let (status, body) = tdh::send(app.clone(), tdh::get(uri)).await;
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{endpoint}: {}",
                    String::from_utf8_lossy(&body)
                );
            }
            f.teardown().await;
        }

        // -------------------------------------------------------------------
        // GHSA-mvmh-g8wm-r3cp findings #1 and #3: the release-target link and
        // the reject endpoint are mutations and must pass the same visibility
        // and capability gates as the rest of the promotion surface.
        // -------------------------------------------------------------------

        impl HistoryFixture {
            async fn send_json(
                &self,
                method: &str,
                uri: String,
                body: serde_json::Value,
                auth: AuthExtension,
            ) -> (StatusCode, serde_json::Value) {
                let app = tdh::router_with_auth_ext(router(), self.state.clone(), auth);
                let req = axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .expect("request");
                let (status, body) = tdh::send(app, req).await;
                let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                (status, json)
            }

            async fn put_release_target(
                &self,
                key: &str,
                release_key: Option<&str>,
                auth: AuthExtension,
            ) -> (StatusCode, serde_json::Value) {
                self.send_json(
                    "PUT",
                    format!("/repositories/{key}/release-target"),
                    serde_json::json!({ "release_repository_key": release_key }),
                    auth,
                )
                .await
            }

            async fn reject(
                &self,
                artifact: Uuid,
                auth: AuthExtension,
            ) -> (StatusCode, serde_json::Value) {
                self.send_json(
                    "POST",
                    format!(
                        "/repositories/{}/artifacts/{artifact}/reject",
                        self.staging.1
                    ),
                    serde_json::json!({ "reason": "ghsa-mvmh" }),
                    auth,
                )
                .await
            }

            async fn staged_artifact(&self) -> Uuid {
                sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1")
                    .bind(self.staging.0)
                    .fetch_one(&self.pool)
                    .await
                    .expect("staged artifact")
            }

            async fn linked_release(&self) -> Option<String> {
                sqlx::query_scalar(
                    "SELECT value FROM repository_config \
                     WHERE repository_id = $1 AND key = 'release_repository_id'",
                )
                .bind(self.staging.0)
                .fetch_optional(&self.pool)
                .await
                .expect("read link")
            }

            async fn rejections(&self) -> i64 {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM promotion_history \
                     WHERE source_repo_id = $1 AND status = 'rejected'",
                )
                .bind(self.staging.0)
                .fetch_one(&self.pool)
                .await
                .expect("count rejections")
            }

            /// Make the fixture's user a global admin and store the object of
            /// the staged artifact, so a promotion can copy it.
            async fn make_promotable(&self) {
                sqlx::query(
                    "INSERT INTO role_assignments (user_id, role_id) \
                     SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
                )
                .bind(self.user)
                .execute(&self.pool)
                .await
                .expect("grant global admin role");
                let staging = RepositoryService::new(self.pool.clone())
                    .get_by_id(self.staging.0)
                    .await
                    .expect("staging repository");
                self.state
                    .storage_for_repo(&staging.storage_location())
                    .expect("staging storage")
                    .put("ph-4418", bytes::Bytes::from_static(b"x"))
                    .await
                    .expect("store the staged object");
            }

            /// A state with an empty permission cache, so a grant made after
            /// an earlier denial is read from the database.
            fn refresh_state(&mut self) {
                self.state = tdh::build_state(self.pool.clone(), "/tmp/ph-mvmh-promotion");
            }
        }

        /// GHSA-mvmh #1: relinking (or unlinking) a staging repository's
        /// release target is repository administration. A caller who cannot
        /// see the private staging repository gets its 404, a member without
        /// the repository `admin` action gets 403, and a release repository
        /// the caller cannot read answers like a missing one. None of the
        /// refusals touches the stored link.
        #[tokio::test]
        async fn set_release_target_requires_staging_admin_and_a_readable_release() {
            let Some(mut f) = HistoryFixture::setup().await else {
                return;
            };
            let before = f.linked_release().await;
            assert!(
                before.is_some(),
                "precondition: the fixture links a release"
            );

            // 1) No grant on the private staging repository: 404, link kept.
            let (status, json) = f.put_release_target(&f.staging.1, None, f.member()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
            let (status, json) = f
                .put_release_target(&f.staging.1, Some(&f.release.1), f.member())
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
            assert_eq!(
                f.linked_release().await,
                before,
                "a refusal must not unlink"
            );

            // 2) Write membership on staging but no `admin` action: 403.
            tdh::grant_repo_access(&f.pool, f.staging.0, f.user).await;
            f.refresh_state();
            let (status, json) = f.put_release_target(&f.staging.1, None, f.member()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
            assert_eq!(
                f.linked_release().await,
                before,
                "a refusal must not unlink"
            );

            // 3) Staging admin, release repository private and unreadable:
            //    the same answer a nonexistent key gets.
            tdh::grant_repo_admin(&f.pool, f.staging.0, f.user).await;
            f.refresh_state();
            let (hidden, hidden_json) = f
                .put_release_target(&f.staging.1, Some(&f.release.1), f.member())
                .await;
            let (missing, missing_json) = f
                .put_release_target(&f.staging.1, Some("ph-mvmh-no-such-repo"), f.member())
                .await;
            assert_eq!(hidden, missing, "{hidden_json} vs {missing_json}");
            assert_ne!(hidden, StatusCode::OK, "{hidden_json}");
            assert_eq!(
                hidden_json["message"]
                    .as_str()
                    .map(|m| m.replace(&f.release.1, "K")),
                missing_json["message"]
                    .as_str()
                    .map(|m| m.replace("ph-mvmh-no-such-repo", "K")),
                "an unreadable release must be indistinguishable from a missing one"
            );
            assert_eq!(f.linked_release().await, before);

            // 4) Staging admin who can read the release repository: allowed.
            tdh::grant_repo_access(&f.pool, f.release.0, f.user).await;
            f.refresh_state();
            let (status, json) = f.put_release_target(&f.staging.1, None, f.member()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(f.linked_release().await, None);
            let (status, json) = f
                .put_release_target(&f.staging.1, Some(&f.release.1), f.member())
                .await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(f.linked_release().await, before);

            // 5) A global admin is unaffected.
            let (status, json) = f
                .put_release_target(
                    &f.staging.1,
                    Some(&f.release.1),
                    tdh::admin_auth(f.user, "root"),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{json}");
            f.teardown().await;
        }

        /// GHSA-mvmh #3: rejecting a staged artifact needs the same
        /// capability as promoting it (an admin, or a `promote:artifacts`
        /// token), and a caller who cannot see the private staging
        /// repository cannot use the endpoint as an existence oracle.
        #[tokio::test]
        async fn reject_artifact_requires_promotion_capability() {
            let Some(mut f) = HistoryFixture::setup().await else {
                return;
            };
            let artifact = f.staged_artifact().await;

            // 1) No grant on the private staging repository: the same 404 for
            //    a real artifact and a random UUID, and nothing written.
            let (real, real_json) = f.reject(artifact, f.member()).await;
            let (random, random_json) = f.reject(Uuid::new_v4(), f.member()).await;
            assert_eq!(real, StatusCode::NOT_FOUND, "{real_json}");
            assert_eq!(random, StatusCode::NOT_FOUND, "{random_json}");
            assert_eq!(f.rejections().await, 0);

            // 2) A member who can see the repository but holds no promotion
            //    capability: 403, nothing written.
            tdh::grant_repo_access(&f.pool, f.staging.0, f.user).await;
            f.refresh_state();
            let (status, json) = f.reject(artifact, f.member()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
            assert_eq!(f.rejections().await, 0);

            // 3) The member's API token and device session both hold the scope.
            for is_api_token in [true, false] {
                let promoter = AuthExtension {
                    is_api_token,
                    scopes: Some(vec!["promote:artifacts".to_string()]),
                    ..f.member()
                };
                let (status, json) = f.reject(artifact, promoter).await;
                assert_eq!(status, StatusCode::OK, "{json}");
            }
            assert_eq!(f.rejections().await, 2);

            // 4) A global admin: allowed.
            let (status, json) = f.reject(artifact, tdh::admin_auth(f.user, "root")).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(f.rejections().await, 3);

            let _ = sqlx::query("DELETE FROM promotion_history WHERE source_repo_id = $1")
                .bind(f.staging.0)
                .execute(&f.pool)
                .await;
            f.teardown().await;
        }

        /// #7654: a rejected artifact is refused by the single, bulk and
        /// approval routes and by the rules the automatic path evaluates. An
        /// administrator's `skip_policy_check` promotes it anyway, and other
        /// bytes uploaded over it are not rejected.
        #[tokio::test]
        async fn rejected_artifact_is_refused_by_every_promote_path_7654() {
            use crate::api::handlers::approval;
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            let requester = tdh::create_user(&f.pool).await;
            f.make_promotable().await;
            let admin = || tdh::admin_auth(f.user, &f.username);
            let artifact = f.staged_artifact().await;
            sqlx::query(
                "INSERT INTO promotion_rules (name, source_repo_id, target_repo_id, is_enabled, \
                 max_cve_severity, require_signature, auto_promote) \
                 VALUES ($1, $2, $3, true, NULL, false, true)",
            )
            .bind(format!("r7654-{}", f.staging.0))
            .bind(f.staging.0)
            .bind(f.release.0)
            .execute(&f.pool)
            .await
            .expect("seed rule");
            let approval_id: Uuid = sqlx::query_scalar(
                "INSERT INTO promotion_approvals (artifact_id, source_repo_id, target_repo_id, \
                 requested_by, status, artifact_checksum_sha256) \
                 SELECT id, repository_id, $2, $3, 'pending', checksum_sha256 \
                 FROM artifacts WHERE id = $1 RETURNING id",
            )
            .bind(artifact)
            .bind(f.release.0)
            .bind(requester.0)
            .fetch_one(&f.pool)
            .await
            .expect("seed approval");
            let rules =
                crate::services::promotion_rule_service::PromotionRuleService::new(f.pool.clone());
            let auto = rules
                .try_auto_promote(artifact, f.staging.0)
                .await
                .expect("rules before the rejection");
            assert!(auto[0].promoted, "control: {auto:?}");

            let (status, json) = f.reject(artifact, admin()).await;
            assert_eq!(status, StatusCode::OK, "{json}");

            let single = |skip: bool| {
                f.send_json(
                    "POST",
                    format!("/repositories/{}/artifacts/{artifact}/promote", f.staging.1),
                    serde_json::json!({
                        "target_repository": f.release.1,
                        "skip_policy_check": skip,
                    }),
                    admin(),
                )
            };
            let (status, json) = single(false).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["promoted"], false, "single: {json}");
            assert_eq!(
                json["policy_violations"][0]["rule"], "artifact-rejected",
                "{json}"
            );

            let (status, json) = f
                .send_json(
                    "POST",
                    format!("/repositories/{}/promote", f.staging.1),
                    serde_json::json!({
                        "target_repository": f.release.1,
                        "artifact_ids": [artifact],
                    }),
                    admin(),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["promoted"], 0, "bulk: {json}");

            let approved = approval::approve_promotion(
                State(f.state.clone()),
                Extension(admin()),
                Path(approval_id),
                Json(approval::ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(
                matches!(&approved, Err(AppError::Authorization(m)) if m.contains("rejected")),
                "approval: {:?}",
                approved.err()
            );

            let auto = rules
                .try_auto_promote(artifact, f.staging.0)
                .await
                .expect("rules after the rejection");
            assert!(!auto[0].promoted, "automatic path: {auto:?}");

            let policy = PromotionPolicyService::new(f.pool.clone());
            let refused = || async {
                policy
                    .evaluate_artifact(artifact, f.staging.0)
                    .await
                    .expect("evaluate")
                    .violations
                    .iter()
                    .any(|v| v.rule == "artifact-rejected")
            };
            let set_checksum = |digit: &'static str| {
                sqlx::query(
                    "UPDATE artifacts SET checksum_sha256 = repeat($2, 64), updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(artifact)
                .bind(digit)
                .execute(&f.pool)
            };
            set_checksum("7").await.expect("upload other bytes");
            assert!(!refused().await, "other bytes were never rejected");
            set_checksum("0").await.expect("upload the rejected bytes");
            assert!(refused().await, "the rejected bytes are still rejected");

            // A rejection from before the checksum was recorded stands until
            // the row is written again.
            sqlx::query(
                "UPDATE promotion_history SET policy_result = NULL, created_at = NOW() \
                 WHERE artifact_id = $1 AND status = 'rejected'",
            )
            .bind(artifact)
            .execute(&f.pool)
            .await
            .expect("strip the checksum");
            assert!(refused().await, "an older rejection of an unchanged row");
            set_checksum("0").await.expect("write the row again");
            assert!(!refused().await, "an older rejection of a rewritten row");

            let (status, json) = f.reject(artifact, admin()).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            let (status, json) = single(true).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["promoted"], true, "admin override: {json}");

            for sql in [
                "DELETE FROM promotion_approvals WHERE source_repo_id = $1",
                "DELETE FROM promotion_rules WHERE source_repo_id = $1",
                "DELETE FROM promotion_history WHERE source_repo_id = $1",
            ] {
                let _ = sqlx::query(sql).bind(f.staging.0).execute(&f.pool).await;
            }
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(f.user)
                .execute(&f.pool)
                .await;
            tdh::cleanup_user(&f.pool, requester.0).await;
            f.teardown().await;
        }

        /// #7692: an artifact without a known license is promoted with a
        /// warning, never as "allowed", when the license policy does not allow
        /// unknown licenses (even with the action "block") and when a rule
        /// lists the allowed ones. The rule itself still passes.
        #[tokio::test]
        async fn unknown_license_is_a_warning_and_not_allowed_7692() {
            let Some(f) = HistoryFixture::setup().await else {
                return;
            };
            f.make_promotable().await;
            let admin = || tdh::admin_auth(f.user, &f.username);
            let artifact = f.staged_artifact().await;
            sqlx::query(
                "INSERT INTO license_policies (repository_id, name, allowed_licenses, \
                 allow_unknown, action) VALUES ($1, $2, ARRAY['MIT'], false, 'block')",
            )
            .bind(f.staging.0)
            .bind(format!("p7692-{}", f.staging.0))
            .execute(&f.pool)
            .await
            .expect("seed license policy");
            let rule = format!("r7692-{}", f.staging.0);
            sqlx::query(
                "INSERT INTO promotion_rules (name, source_repo_id, target_repo_id, is_enabled, \
                 max_cve_severity, allowed_licenses, require_signature, auto_promote) \
                 VALUES ($1, $2, $3, true, NULL, ARRAY['MIT'], false, true)",
            )
            .bind(&rule)
            .bind(f.staging.0)
            .bind(f.release.0)
            .execute(&f.pool)
            .await
            .expect("seed rule");

            let policy = PromotionPolicyService::new(f.pool.clone());
            let evaluate = || async {
                policy
                    .evaluate_artifact(artifact, f.staging.0)
                    .await
                    .expect("evaluate")
            };
            // No SBOM, then an SBOM without a license.
            let no_sbom = evaluate().await;
            sqlx::query(
                "INSERT INTO sbom_documents (artifact_id, repository_id, format, \
                 format_version, content, content_hash, licenses) \
                 VALUES ($1, $2, 'cyclonedx', '1.5', '{}'::jsonb, 'h7692', '{}')",
            )
            .bind(artifact)
            .bind(f.staging.0)
            .execute(&f.pool)
            .await
            .expect("seed SBOM");
            let no_license = evaluate().await;
            for result in [&no_sbom, &no_license] {
                assert_eq!(result.action, PolicyAction::Warn, "{result:?}");
                let gate = result
                    .gate_results
                    .iter()
                    .find(|g| g.rule == "license-compliance")
                    .expect("the license policy is reported");
                assert!(!gate.passed, "{gate:?}");
                assert!(gate.reason.contains("No license is known"), "{gate:?}");
            }

            let auto =
                crate::services::promotion_rule_service::PromotionRuleService::new(f.pool.clone())
                    .try_auto_promote(artifact, f.staging.0)
                    .await
                    .expect("evaluate the rule");
            assert!(auto[0].promoted, "the rule still passes: {auto:?}");
            assert_eq!(auto[0].warnings.len(), 1, "{auto:?}");

            // Promoted by the single route, then again by the bulk one.
            let (status, single) = f
                .send_json(
                    "POST",
                    format!("/repositories/{}/artifacts/{artifact}/promote", f.staging.1),
                    serde_json::json!({ "target_repository": f.release.1 }),
                    admin(),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{single}");
            sqlx::query("UPDATE artifacts SET path = 'app/1.0/moved.bin' WHERE repository_id = $1")
                .bind(f.release.0)
                .execute(&f.pool)
                .await
                .expect("make room for the second copy");
            let (status, bulk) = f
                .send_json(
                    "POST",
                    format!("/repositories/{}/promote", f.staging.1),
                    serde_json::json!({
                        "target_repository": f.release.1,
                        "artifact_ids": [artifact],
                    }),
                    admin(),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{bulk}");
            for response in [&bulk["results"][0], &single] {
                assert_eq!(response["promoted"], true, "{response}");
                let warned: Vec<(&str, &str)> = response["policy_violations"]
                    .as_array()
                    .expect("violations")
                    .iter()
                    .map(|v| {
                        (
                            v["rule"].as_str().unwrap_or("?"),
                            v["severity"].as_str().unwrap_or("?"),
                        )
                    })
                    .collect();
                assert_eq!(
                    warned,
                    [("license-compliance", "medium"), (rule.as_str(), "medium")],
                    "{response}"
                );
            }

            for sql in [
                "DELETE FROM promotion_rules WHERE source_repo_id = $1",
                "DELETE FROM license_policies WHERE repository_id = $1",
                "DELETE FROM promotion_history WHERE source_repo_id = $1",
            ] {
                let _ = sqlx::query(sql).bind(f.staging.0).execute(&f.pool).await;
            }
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(f.user)
                .execute(&f.pool)
                .await;
            f.teardown().await;
        }

        /// #7654: a rejection of an image follows its manifest to the other
        /// tags of the same digest and to an index that carries it, not to
        /// other images or to identical bytes at an ordinary path.
        #[tokio::test]
        async fn rejection_follows_a_manifest_to_its_aliases_7654() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (user, _) = tdh::create_user(&pool).await;
            let (repo, key, dir) = tdh::create_repo(&pool, "staging", "docker").await;
            tdh::grant_repo_access(&pool, repo, user).await;
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let mut ids = Vec::new();
            for (path, digit) in [
                ("v2/app/manifests/v1", "1"),
                ("v2/app/manifests/latest", "1"),
                ("v2/app/manifests/multi", "2"),
                ("v2/app/manifests/other", "3"),
                ("plain/file.bin", "1"),
            ] {
                let id: Uuid = sqlx::query_scalar(
                    "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                     checksum_sha256, content_type, storage_key) \
                     VALUES ($1, $2, 'app', 1, repeat($3, 64), 'application/json', $2) \
                     RETURNING id",
                )
                .bind(repo)
                .bind(path)
                .bind(digit)
                .fetch_one(&pool)
                .await
                .expect("seed manifest row");
                ids.push(id);
            }
            sqlx::query(
                "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
                 VALUES ('sha256:' || repeat('2', 64), 'sha256:' || repeat('1', 64), $1)",
            )
            .bind(repo)
            .execute(&pool)
            .await
            .expect("seed index edge");
            let _ = reject_artifact(
                State(state),
                Extension(tdh::admin_auth(user, "root")),
                Path((key, ids[0])),
                Json(RejectArtifactRequest {
                    reason: "bad layer".to_string(),
                    notes: None,
                }),
            )
            .await
            .expect("reject the tag");
            let mut standing = Vec::new();
            for id in &ids {
                standing.push(
                    crate::services::promotion_policy_service::standing_rejection(&pool, *id)
                        .await
                        .expect("standing rejection")
                        .is_some(),
                );
            }
            let _ = sqlx::query("DELETE FROM promotion_history WHERE source_repo_id = $1")
                .bind(repo)
                .execute(&pool)
                .await;
            tdh::cleanup(&pool, repo, user).await;
            assert_eq!(standing, [true, true, true, false, false]);
        }

        #[test]
        fn linked_release_target_redacts_unreadable_release() {
            let id = Uuid::new_v4();
            let shown = linked_release_target(id, "rel".to_string(), true);
            assert!(shown.linked);
            assert_eq!(shown.release_repository_key.as_deref(), Some("rel"));
            assert_eq!(shown.release_repository_id, Some(id));
            let hidden = linked_release_target(id, "rel".to_string(), false);
            assert!(hidden.linked);
            assert_eq!(hidden.release_repository_key, None);
            assert_eq!(hidden.release_repository_id, None);
        }

        #[test]
        fn readable_repo_key_blanks_unreadable_and_deleted() {
            let open = Uuid::new_v4();
            let readable: std::collections::HashSet<Uuid> = [open].into_iter().collect();
            let key = || Some("k".to_string());
            assert_eq!(readable_repo_key(Some(open), key(), &readable), "k");
            assert_eq!(
                readable_repo_key(Some(Uuid::new_v4()), key(), &readable),
                ""
            );
            assert_eq!(readable_repo_key(None, None, &readable), "");
            assert_eq!(readable_repo_key(Some(open), None, &readable), "");
        }
    }
}

/// GHSA-6vhh-x2pp-j3q8: a promotion onto a version the target already holds
/// is refused without touching the target's object. On the repo-isolated
/// filesystem backend path-keyed formats (Helm, Maven) use the same key string
/// in both repositories, so the check has to run before the copy is written.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod promote_target_overwrite_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::middleware::auth::AuthExtension;
    use crate::api::SharedState;
    use crate::error::AppError;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use sqlx::PgPool;
    use uuid::Uuid;

    fn sha(b: &[u8]) -> String {
        format!("{:x}", Sha256::digest(b))
    }

    fn tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, *body).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    /// A Helm chart `name`-`version` whose bytes depend on `flavour`.
    fn chart(name: &str, version: &str, flavour: &str) -> Vec<u8> {
        let yaml =
            format!("apiVersion: v2\nname: {name}\nversion: {version}\ndescription: {flavour}\n");
        let values = format!("flavour: {flavour}\n");
        tgz(&[
            (&format!("{name}/Chart.yaml"), yaml.as_bytes()),
            (&format!("{name}/values.yaml"), values.as_bytes()),
        ])
    }

    /// A pacman package (zstd tar with .PKGINFO) whose bytes depend on `flavour`.
    fn pacman_pkg(name: &str, version: &str, flavour: &str) -> (String, Vec<u8>) {
        let pkginfo = format!("pkgname = {name}\npkgver = {version}\narch = any\n");
        let body = format!("#!/bin/sh\necho {flavour}\n");
        let mut builder = tar::Builder::new(Vec::new());
        for (path, b) in [
            (".PKGINFO", pkginfo.as_bytes()),
            ("usr/bin/tool", body.as_bytes()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(b.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, path, b).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        (
            format!("{name}-{version}-any.pkg.tar.zst"),
            zstd::encode_all(&tar[..], 1).unwrap(),
        )
    }

    fn multipart(boundary: &str, field: &str, filename: &str, content: &[u8]) -> Bytes {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Bytes::from(body)
    }

    struct Env {
        pool: PgPool,
        state: SharedState,
        admin: Uuid,
        src: (Uuid, String, std::path::PathBuf),
        tgt: (Uuid, String, std::path::PathBuf),
        extra_users: Vec<Uuid>,
    }

    fn admin_ext(user_id: Uuid) -> AuthExtension {
        AuthExtension {
            is_admin: true,
            ..tdh::make_auth(user_id, "pto-admin")
        }
    }

    impl Env {
        async fn setup(format: &str) -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let admin = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
                 VALUES ($1, $2, $3, 'x', 'local', true, true)",
            )
            .bind(admin)
            .bind(format!("pto-admin-{admin}"))
            .bind(format!("pto-admin-{admin}@test.local"))
            .execute(&pool)
            .await
            .expect("admin user");
            // Global (NULL-scoped) admin role, like the seeded super-admin:
            // passes the promotion tenant gate on both repositories.
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id) \
                 SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
            )
            .bind(admin)
            .execute(&pool)
            .await
            .expect("global admin role");
            let src = tdh::create_repo(&pool, "local", format).await;
            let tgt = tdh::create_repo(&pool, "local", format).await;
            let backend: (String, String) = sqlx::query_as(
                "SELECT storage_backend, (SELECT storage_backend FROM repositories WHERE id = $2) \
                 FROM repositories WHERE id = $1",
            )
            .bind(src.0)
            .bind(tgt.0)
            .fetch_one(&pool)
            .await
            .unwrap();
            eprintln!(
                "setup format={format} src={} ({}) tgt={} ({}) backends={backend:?} \
                 src_dir={} tgt_dir={}",
                src.1,
                src.0,
                tgt.1,
                tgt.0,
                src.2.display(),
                tgt.2.display()
            );
            let state = tdh::build_state(pool.clone(), src.2.to_str().unwrap());
            Some(Self {
                pool,
                state,
                admin,
                src,
                tgt,
                extra_users: Vec::new(),
            })
        }

        async fn helm_upload(&self, repo_key: &str, name: &str, version: &str, bytes: &[u8]) {
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::helm::router(),
                self.state.clone(),
                admin_ext(self.admin),
            );
            let req = tdh::post(
                format!("/{repo_key}/api/charts"),
                "multipart/form-data; boundary=BOUNDARY",
                multipart("BOUNDARY", "chart", &format!("{name}-{version}.tgz"), bytes),
            );
            let (status, body) = tdh::send(app, req).await;
            eprintln!(
                "helm upload {repo_key} {name}-{version}: {status} {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(status, StatusCode::CREATED, "setup upload must succeed");
        }

        async fn helm_download(&self, repo_key: &str, filename: &str) -> (StatusCode, Bytes) {
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::helm::router(),
                self.state.clone(),
                admin_ext(self.admin),
            );
            tdh::send(app, tdh::get(format!("/{repo_key}/charts/{filename}"))).await
        }

        async fn pacman_upload(&self, repo_key: &str, filename: &str, bytes: &[u8]) {
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::pacman::router(),
                self.state.clone(),
                admin_ext(self.admin),
            );
            let (status, body) = tdh::send(
                app,
                tdh::put(
                    format!("/{repo_key}/{filename}"),
                    Bytes::from(bytes.to_vec()),
                ),
            )
            .await;
            eprintln!(
                "pacman upload {repo_key} {filename}: {status} {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(status, StatusCode::CREATED, "setup upload must succeed");
        }

        async fn pacman_download(&self, repo_key: &str, filename: &str) -> (StatusCode, Bytes) {
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::pacman::router(),
                self.state.clone(),
                admin_ext(self.admin),
            );
            tdh::send(app, tdh::get(format!("/{repo_key}/any/{filename}"))).await
        }

        /// (artifact id, path, storage_key, checksum) of the live row whose
        /// path ends with `suffix`.
        async fn row(&self, repo: Uuid, suffix: &str) -> (Uuid, String, String, String) {
            sqlx::query_as(
                "SELECT id, path, storage_key, checksum_sha256 FROM artifacts \
                 WHERE repository_id = $1 AND path LIKE '%' || $2 AND is_deleted = false",
            )
            .bind(repo)
            .bind(suffix)
            .fetch_one(&self.pool)
            .await
            .expect("artifact row")
        }

        /// sha256 of the object at `key` in `repo`'s own storage.
        async fn stored_sha(&self, repo: Uuid, key: &str) -> String {
            let r = crate::services::repository_service::RepositoryService::new(self.pool.clone())
                .get_by_id(repo)
                .await
                .unwrap();
            let storage = self.state.storage_for_repo(&r.storage_location()).unwrap();
            match storage.get(key).await {
                Ok(b) => sha(&b),
                Err(e) => format!("<missing: {e}>"),
            }
        }

        async fn promote_single(&self, auth: AuthExtension, artifact: Uuid) -> (StatusCode, Bytes) {
            let app = tdh::router_with_auth_ext(super::router(), self.state.clone(), auth);
            let req = tdh::post(
                format!("/repositories/{}/artifacts/{artifact}/promote", self.src.1),
                "application/json",
                Bytes::from(
                    serde_json::json!({"target_repository": self.tgt.1, "skip_policy_check": false})
                        .to_string(),
                ),
            );
            let t = std::time::Instant::now();
            let out = tdh::send(app, req).await;
            eprintln!(
                "single promote -> {} in {:?}: {}",
                out.0,
                t.elapsed(),
                String::from_utf8_lossy(&out.1)
            );
            out
        }

        async fn promote_bulk(&self, artifact: Uuid) -> (StatusCode, Bytes) {
            let app = tdh::router_with_auth_ext(
                super::router(),
                self.state.clone(),
                admin_ext(self.admin),
            );
            let req = tdh::post(
                format!("/repositories/{}/promote", self.src.1),
                "application/json",
                Bytes::from(
                    serde_json::json!({
                        "target_repository": self.tgt.1,
                        "artifact_ids": [artifact],
                        "skip_policy_check": false
                    })
                    .to_string(),
                ),
            );
            let out = tdh::send(app, req).await;
            eprintln!(
                "bulk promote -> {}: {}",
                out.0,
                String::from_utf8_lossy(&out.1)
            );
            out
        }

        async fn approve(&mut self, artifact: Uuid) -> (StatusCode, Bytes) {
            let (requester, _) = tdh::create_user(&self.pool).await;
            self.extra_users.push(requester);
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
                 requested_by, status, skip_policy_check) \
                 VALUES ($1, $2, $3, $4, $5, 'pending', false)",
            )
            .bind(id)
            .bind(artifact)
            .bind(self.src.0)
            .bind(self.tgt.0)
            .bind(requester)
            .execute(&self.pool)
            .await
            .expect("pending approval");
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::approval::router(),
                self.state.clone(),
                admin_ext(self.admin),
            );
            let req = tdh::post(
                format!("/{id}/approve"),
                "application/json",
                Bytes::from(serde_json::json!({"notes": "pto"}).to_string()),
            );
            let out = tdh::send(app, req).await;
            eprintln!("approve -> {}: {}", out.0, String::from_utf8_lossy(&out.1));
            out
        }

        async fn teardown(self) {
            for r in [self.src.0, self.tgt.0] {
                for sql in [
                    "DELETE FROM promotion_approvals WHERE source_repo_id = $1 OR target_repo_id = $1",
                    "DELETE FROM promotion_history WHERE source_repo_id = $1 OR target_repo_id = $1",
                    "DELETE FROM artifacts WHERE repository_id = $1",
                    "DELETE FROM repositories WHERE id = $1",
                ] {
                    let _ = sqlx::query(sql).bind(r).execute(&self.pool).await;
                }
            }
            for u in self.extra_users.iter().chain([&self.admin]) {
                let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                    .bind(u)
                    .execute(&self.pool)
                    .await;
                tdh::cleanup_user(&self.pool, *u).await;
            }
            let _ = std::fs::remove_dir_all(&self.src.2);
            let _ = std::fs::remove_dir_all(&self.tgt.2);
        }
    }

    /// #7403: a target that scans uploads and refuses unscanned artifacts. The
    /// state scans with the clean upload probe, and `queued` turns the durable
    /// scan queue on with no worker
    async fn scanning_target(env: &mut Env, scan_on_upload: bool, queued: bool) {
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
                 scan_on_proxy, block_on_policy_violation, severity_threshold) \
             VALUES ($1, true, $2, false, true, 'high')",
        )
        .bind(env.tgt.0)
        .bind(scan_on_upload)
        .execute(&env.pool)
        .await
        .expect("target scan config");
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'high', true, true, true)",
        )
        .bind(format!("pto-7403-{}", env.tgt.0))
        .bind(env.tgt.0)
        .execute(&env.pool)
        .await
        .expect("target policy");
        let state = tdh::build_state_with_scanners(
            env.pool.clone(),
            env.src.2.to_str().unwrap(),
            vec![tdh::upload_probe_scanner()],
        );
        env.state = if queued {
            tdh::with_scan_queue(state)
        } else {
            state
        };
    }

    async fn drop_scanning_target(env: &Env) {
        for sql in [
            "DELETE FROM scan_queue WHERE artifact_id IN \
                 (SELECT id FROM artifacts WHERE repository_id = $1)",
            "DELETE FROM scan_results WHERE repository_id = $1",
            "DELETE FROM scan_policies WHERE repository_id = $1",
            "DELETE FROM scan_configs WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sql).bind(env.tgt.0).execute(&env.pool).await;
        }
    }

    /// The copy of `filename` in the target: its id and its probe scan rows
    async fn copy_scans(env: &Env, filename: &str) -> (Uuid, Vec<String>) {
        let (id, _, _, _) = env.row(env.tgt.0, filename).await;
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT status FROM scan_results WHERE artifact_id = $1 AND scan_type = 'malware'",
        )
        .bind(id)
        .fetch_all(&env.pool)
        .await
        .expect("copy scans");
        (id, rows)
    }

    /// Poll until the copy of `filename` has a completed probe scan
    async fn copy_scanned_eventually(env: &Env, filename: &str) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let (_, rows) = copy_scans(env, filename).await;
            if rows.iter().any(|s| s == "completed") {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    fn scan_state_of(body: &[u8]) -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        v.get("scan_state")
            .cloned()
            .or_else(|| v["results"][0].get("scan_state").cloned())
            .unwrap_or_default()
    }

    /// #7403: a source that was never scanned has no verdict to carry. Through
    /// each promote route (single, bulk, approval) the copy is scanned in a
    /// target that scans uploads, and once scanned its `block_unscanned`
    /// policy serves it instead of refusing it for good
    #[tokio::test]
    async fn an_unscanned_copy_is_scanned_in_a_block_unscanned_target_7403() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        scanning_target(&mut env, true, false).await;
        let mut failures = Vec::new();
        for route in ["single", "bulk", "approval"] {
            let name = format!("pto7403-{route}");
            let filename = format!("{name}-1.0.0.tgz");
            env.helm_upload(
                &env.src.1.clone(),
                &name,
                "1.0.0",
                &chart(&name, "1.0.0", route),
            )
            .await;
            let (source, _, _, _) = env.row(env.src.0, &filename).await;
            let (status, body) = match route {
                "single" => env.promote_single(admin_ext(env.admin), source).await,
                "bulk" => env.promote_bulk(source).await,
                _ => env.approve(source).await,
            };
            if !status.is_success() {
                failures.push(format!("{route}: promotion answered {status}"));
                continue;
            }
            if route != "approval" {
                let state = scan_state_of(&body);
                if state["verdict_carried"] != false || state["scan_queued"] != true {
                    failures.push(format!("{route}: scan_state {state}"));
                }
            }
            if !copy_scanned_eventually(&env, &filename).await {
                failures.push(format!("{route}: the copy was never scanned"));
                continue;
            }
            let (status, _) = env.helm_download(&env.tgt.1, &filename).await;
            if status != StatusCode::OK {
                failures.push(format!("{route}: the scanned copy answers {status}"));
            }
        }
        drop_scanning_target(&env).await;
        env.teardown().await;
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// #7403: a clean verdict past its 1-day carry limit stays behind, and the
    /// copy is scanned in the target instead
    #[tokio::test]
    async fn a_copy_whose_verdict_is_too_old_to_carry_is_scanned_7403() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        scanning_target(&mut env, true, false).await;
        let name = "pto7403-soaked";
        let filename = format!("{name}-1.0.0.tgz");
        env.helm_upload(
            &env.src.1.clone(),
            name,
            "1.0.0",
            &chart(name, "1.0.0", "soaked"),
        )
        .await;
        let (source, _, _, _) = env.row(env.src.0, &filename).await;
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                       findings_count, completed_at, checksum_sha256) \
             SELECT $1, $2, 'dependency', 'completed', 0, NOW() - INTERVAL '2 days', checksum_sha256 \
             FROM artifacts WHERE id = $1",
        )
        .bind(source)
        .bind(env.src.0)
        .execute(&env.pool)
        .await
        .expect("old clean scan");
        let (status, body) = env.promote_single(admin_ext(env.admin), source).await;
        let state = scan_state_of(&body);
        let scanned = copy_scanned_eventually(&env, &filename).await;
        let download = if scanned {
            Some(env.helm_download(&env.tgt.1, &filename).await.0)
        } else {
            None
        };
        let _ = sqlx::query("DELETE FROM scan_results WHERE repository_id = $1")
            .bind(env.src.0)
            .execute(&env.pool)
            .await;
        drop_scanning_target(&env).await;
        env.teardown().await;
        assert!(status.is_success(), "{status}");
        assert_eq!(state["verdict_carried"], false, "{state}");
        assert_eq!(state["scan_queued"], true, "{state}");
        assert!(scanned, "the copy was never scanned");
        assert_eq!(download, Some(StatusCode::OK));
    }

    /// #7403: with the durable scan queue on, the copy is queued in the hosted
    /// band like an upload, and nothing is scanned in the request. `_queued`
    /// puts it in nextest's `db-serial` group, so no other test's worker claims
    /// the job first
    #[tokio::test]
    async fn an_unscanned_copy_is_queued_in_the_hosted_band_7403_queued() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        scanning_target(&mut env, true, true).await;
        let name = "pto7403-queued";
        let filename = format!("{name}-1.0.0.tgz");
        env.helm_upload(
            &env.src.1.clone(),
            name,
            "1.0.0",
            &chart(name, "1.0.0", "queued"),
        )
        .await;
        let (source, _, _, _) = env.row(env.src.0, &filename).await;
        let (status, body) = env.promote_single(admin_ext(env.admin), source).await;
        let state = scan_state_of(&body);
        let (copy, scans) = copy_scans(&env, &filename).await;
        let jobs: Vec<(String, i16)> = sqlx::query_as(
            "SELECT kind, priority FROM scan_queue WHERE artifact_id = $1 AND state = 'pending'",
        )
        .bind(copy)
        .fetch_all(&env.pool)
        .await
        .expect("queue rows");
        drop_scanning_target(&env).await;
        env.teardown().await;
        assert!(status.is_success(), "{status}");
        assert_eq!(state["scan_queued"], true, "{state}");
        assert_eq!(
            jobs,
            vec![(
                "hosted_upload".to_string(),
                crate::services::scan_queue::PRIORITY_HOSTED
            )]
        );
        assert!(scans.is_empty(), "{scans:?}");
    }

    /// #7403: a target that does not scan uploads gets no scan of the copy, as
    /// for an upload
    #[tokio::test]
    async fn a_copy_into_a_target_without_scan_on_upload_is_not_scanned_7403() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        scanning_target(&mut env, false, false).await;
        let name = "pto7403-off";
        let filename = format!("{name}-1.0.0.tgz");
        env.helm_upload(
            &env.src.1.clone(),
            name,
            "1.0.0",
            &chart(name, "1.0.0", "off"),
        )
        .await;
        let (source, _, _, _) = env.row(env.src.0, &filename).await;
        let (status, body) = env.promote_single(admin_ext(env.admin), source).await;
        let state = scan_state_of(&body);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let (_, scans) = copy_scans(&env, &filename).await;
        drop_scanning_target(&env).await;
        env.teardown().await;
        assert!(status.is_success(), "{status}");
        assert_eq!(state["scan_queued"], false, "{state}");
        assert!(scans.is_empty(), "{scans:?}");
    }

    /// Target R holds Helm chart x-1.0.0 with bytes A; staging S holds
    /// x-1.0.0 with bytes B. Returns (S artifact id, A, B, R row before).
    async fn helm_collision(env: &Env, name: &str) -> (Uuid, Vec<u8>, Vec<u8>) {
        let a = chart(name, "1.0.0", "release-A");
        let b = chart(name, "1.0.0", "staging-B");
        assert_ne!(sha(&a), sha(&b));
        env.helm_upload(&env.tgt.1, name, "1.0.0", &a).await;
        env.helm_upload(&env.src.1, name, "1.0.0", &b).await;
        let file = format!("{name}-1.0.0.tgz");
        let (sid, spath, skey, ssum) = env.row(env.src.0, &file).await;
        let (_, tpath, tkey, tsum) = env.row(env.tgt.0, &file).await;
        eprintln!("src row path={spath} key={skey} sha={ssum}");
        eprintln!("tgt row path={tpath} key={tkey} sha={tsum}");
        eprintln!("sha(A)={} sha(B)={}", sha(&a), sha(&b));
        assert_eq!(tsum, sha(&a));
        assert_eq!(env.stored_sha(env.tgt.0, &tkey).await, sha(&a));
        (sid, a, b)
    }

    /// Report and assert the target's state after a refused promotion.
    async fn assert_helm_target_keeps_a(env: &Env, name: &str, a: &[u8], b: &[u8], what: &str) {
        let file = format!("{name}-1.0.0.tgz");
        let (_, _, tkey, tsum) = env.row(env.tgt.0, &file).await;
        let stored = env.stored_sha(env.tgt.0, &tkey).await;
        let (dl_status, dl) = env.helm_download(&env.tgt.1, &file).await;
        let served = if dl == a {
            "A (release bytes)"
        } else if dl == b {
            "B (the promoted bytes)"
        } else {
            "other"
        };
        if served == "other" {
            eprintln!(
                "[{what}] download body: {}",
                String::from_utf8_lossy(&dl[..dl.len().min(400)])
            );
        }
        eprintln!(
            "[{what}] after: tgt row sha={tsum} stored_object_sha={stored} \
             download={dl_status} serves={served} (row==A: {}, stored==A: {}, stored==B: {})",
            tsum == sha(a),
            stored == sha(a),
            stored == sha(b)
        );
        assert_eq!(tsum, sha(a), "[{what}] target row checksum must stay A");
        assert_eq!(
            stored,
            sha(a),
            "[{what}] target's stored object must still hash to A (it hashes to {})",
            if stored == sha(b) {
                "B"
            } else {
                "something else"
            }
        );
        assert_eq!(dl_status, StatusCode::OK);
        assert!(
            dl == a,
            "[{what}] target download must serve A; it serves {served}"
        );
    }

    /// #7406: a staging row of other bytes for a release file the target PyPI
    /// repository holds, under another version spelling, is not promoted, so the
    /// target keeps one row for the file name.
    #[tokio::test]
    async fn promote_refuses_another_copy_of_a_stored_pypi_file_7406() {
        let Some(env) = Env::setup("pypi").await else {
            return;
        };
        let file = "proj7406-6.0.tar.gz";
        let (a, b) = (b"release-A".to_vec(), b"staging-B".to_vec());
        let seed =
            |repo: (Uuid, String, std::path::PathBuf), version: &'static str, bytes: Vec<u8>| {
                let env = &env;
                async move {
                    let info = tdh::make_repo_info(repo.0, &repo.1, &repo.2, "local", None);
                    tdh::seed_artifact_with_checksum(
                        &env.state,
                        &env.pool,
                        &info,
                        &format!("rows/{}", Uuid::new_v4()),
                        &format!("proj7406/{version}/{file}"),
                        "proj7406",
                        version,
                        "application/gzip",
                        Bytes::from(bytes.clone()),
                        env.admin,
                        &sha(&bytes),
                    )
                    .await
                }
            };
        seed(env.tgt.clone(), "6.0", a.clone()).await;
        let staged = seed(env.src.clone(), "6.0.0", b.clone()).await;
        let (status, body) = env.promote_single(admin_ext(env.admin), staged).await;
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 \
             AND path LIKE '%/proj7406-6.0.tar.gz'",
        )
        .bind(env.tgt.0)
        .fetch_one(&env.pool)
        .await
        .expect("count target rows");
        env.teardown().await;
        assert_eq!(
            (status, rows),
            (StatusCode::CONFLICT, 1),
            "promotion of other bytes for {file}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    /// Helm, single promote route.
    #[tokio::test]
    async fn single_promote_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let (sid, a, b) = helm_collision(&env, "ptosingle").await;
        let (status, _) = env.promote_single(admin_ext(env.admin), sid).await;
        let result = std::panic::AssertUnwindSafe(async {
            assert_eq!(status, StatusCode::CONFLICT, "promotion must be refused");
            assert_helm_target_keeps_a(&env, "ptosingle", &a, &b, "helm single").await;
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// Pacman: the key embeds the repository id, so the copy never named the
    /// target's object; the promotion is refused before it is written now.
    #[tokio::test]
    async fn pacman_promote_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(env) = Env::setup("pacman").await else {
            return;
        };
        let (fa, a) = pacman_pkg("ptopac", "1.0-1", "release-A");
        let (fb, b) = pacman_pkg("ptopac", "1.0-1", "staging-B");
        assert_eq!(fa, fb);
        assert_ne!(sha(&a), sha(&b));
        env.pacman_upload(&env.tgt.1, &fa, &a).await;
        env.pacman_upload(&env.src.1, &fb, &b).await;
        let (sid, spath, skey, _) = env.row(env.src.0, &fa).await;
        let (_, tpath, tkey, _) = env.row(env.tgt.0, &fa).await;
        eprintln!("pacman src row path={spath} key={skey}");
        eprintln!("pacman tgt row path={tpath} key={tkey}");
        let (status, _) = env.promote_single(admin_ext(env.admin), sid).await;
        let (_, _, tkey, tsum) = env.row(env.tgt.0, &fa).await;
        let stored = env.stored_sha(env.tgt.0, &tkey).await;
        let (dl_status, dl) = env.pacman_download(&env.tgt.1, &fa).await;
        let stray = env.stored_sha(env.tgt.0, &skey).await;
        eprintln!(
            "[pacman] after: status={status} tgt row sha={tsum} stored={stored} \
             download={dl_status} serves_A={} serves_B={} stray_copy_at_src_key_in_tgt={stray}",
            dl == a,
            dl == b
        );
        env.teardown().await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(tsum, sha(&a));
        assert_eq!(stored, sha(&a));
        assert_eq!(dl_status, StatusCode::OK);
        assert!(dl == a, "pacman target must still serve A");
        assert!(
            stray.starts_with("<missing"),
            "a refused promotion writes nothing into the target: {stray}"
        );
    }

    #[tokio::test]
    async fn instance_quota_blocks_a_copy_to_an_unlimited_repository_6978() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let bytes = chart("ptoinstance", "1.0.0", "staging");
        env.helm_upload(&env.src.1, "ptoinstance", "1.0.0", &bytes)
            .await;
        let (sid, _, _, _) = env.row(env.src.0, "ptoinstance-1.0.0.tgz").await;
        // nextest runs each test in its own process. Restore defaults before
        // assertions so the test also leaves the setting clean on failure.
        use crate::config::QuotaSettings;
        use crate::services::quota::storage;
        storage::install(&QuotaSettings {
            storage_quota_bytes: 1,
            ..QuotaSettings::default()
        });
        let (status, body) = env.promote_single(admin_ext(env.admin), sid).await;
        storage::install(&QuotaSettings::default());
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(env.tgt.0)
                .fetch_one(&env.pool)
                .await
                .unwrap();
        env.teardown().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&body).contains("STORAGE_QUOTA_EXCEEDED"));
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn quota_refusal_preserves_pending_approval_and_rejects_bulk_item_6978() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        let bytes = chart("ptoquota", "1.0.0", "staging");
        env.helm_upload(&env.src.1, "ptoquota", "1.0.0", &bytes)
            .await;
        let (sid, _, _, _) = env.row(env.src.0, "ptoquota-1.0.0.tgz").await;
        sqlx::query("UPDATE repositories SET quota_bytes = 1 WHERE id = $1")
            .bind(env.tgt.0)
            .execute(&env.pool)
            .await
            .unwrap();

        let (bulk, body) = env.promote_bulk(sid).await;
        let (approval, refusal) = env.approve(sid).await;
        let (pending, artifacts, history): (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM promotion_approvals \
                      WHERE artifact_id = $1 AND target_repo_id = $2 AND status = 'pending'), \
                    (SELECT COUNT(*) FROM artifacts WHERE repository_id = $2), \
                    (SELECT COUNT(*) FROM promotion_history WHERE target_repo_id = $2)",
        )
        .bind(sid)
        .bind(env.tgt.0)
        .fetch_one(&env.pool)
        .await
        .unwrap();
        env.teardown().await;

        assert_eq!(bulk, StatusCode::OK);
        let batch: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(batch["promoted"], 0, "{batch}");
        assert_eq!(batch["failed"], 1, "{batch}");
        assert!(batch.to_string().contains("QUOTA_EXCEEDED"), "{batch}");
        assert_eq!(approval, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&refusal).contains("QUOTA_EXCEEDED"));
        assert_eq!((pending, artifacts, history), (1, 0, 0));
    }

    /// A target without the version takes the copy and serves it.
    #[tokio::test]
    async fn promote_into_a_target_without_the_version_serves_the_copy() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let b = chart("ptofresh", "1.0.0", "staging-B");
        env.helm_upload(&env.src.1, "ptofresh", "1.0.0", &b).await;
        let (sid, _, _, _) = env.row(env.src.0, "ptofresh-1.0.0.tgz").await;
        let (status, body) = env.promote_single(admin_ext(env.admin), sid).await;
        let (dl_status, dl) = env.helm_download(&env.tgt.1, "ptofresh-1.0.0.tgz").await;
        eprintln!(
            "[positive] status={status} download={dl_status} serves_B={}",
            dl == b
        );
        env.teardown().await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["promoted"], true, "{v}");
        assert_eq!(dl_status, StatusCode::OK);
        assert!(dl == b);
    }

    /// Bulk route: the item fails, the batch answers 200.
    #[tokio::test]
    async fn bulk_promote_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let (sid, a, b) = helm_collision(&env, "ptobulk").await;
        let (status, body) = env.promote_bulk(sid).await;
        let result = std::panic::AssertUnwindSafe(async {
            assert_eq!(status, StatusCode::OK, "bulk reports per item");
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["promoted"], 0, "{v}");
            assert_helm_target_keeps_a(&env, "ptobulk", &a, &b, "helm bulk").await;
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// Approval-execute route.
    #[tokio::test]
    async fn approval_execute_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        let (sid, a, b) = helm_collision(&env, "ptoappr").await;
        let (status, _) = env.approve(sid).await;
        let result = std::panic::AssertUnwindSafe(async {
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "approval execute must be refused"
            );
            assert_helm_target_keeps_a(&env, "ptoappr", &a, &b, "helm approval").await;
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// Maven: path-keyed `maven/{path}` on filesystem. Release jar A in the
    /// target, staging jar B with the same coordinates in the source.
    #[tokio::test]
    async fn maven_promote_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(env) = Env::setup("maven").await else {
            return;
        };
        let rel = "com/acme/pto/lib/1.0/lib-1.0.jar";
        let a = tdh::maven_jar_fixture("com.acme.pto", "lib", "1.0");
        let b = tdh::maven_jar_fixture("com.acme.pto", "lib", "1.0");
        assert_ne!(sha(&a), sha(&b));
        for (repo, bytes) in [(&env.tgt.1, &a), (&env.src.1, &b)] {
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::maven::router(),
                env.state.clone(),
                admin_ext(env.admin),
            );
            let (status, body) = tdh::send(
                app,
                tdh::put(format!("/{repo}/{rel}"), Bytes::from(bytes.clone())),
            )
            .await;
            eprintln!(
                "maven upload {repo}: {status} {}",
                String::from_utf8_lossy(&body)
            );
            assert!(status.is_success(), "setup upload must succeed");
        }
        let (sid, _, skey, _) = env.row(env.src.0, "lib-1.0.jar").await;
        let (_, _, tkey, _) = env.row(env.tgt.0, "lib-1.0.jar").await;
        eprintln!("maven src key={skey} tgt key={tkey}");
        let (status, _) = env.promote_single(admin_ext(env.admin), sid).await;
        let (_, _, tkey, tsum) = env.row(env.tgt.0, "lib-1.0.jar").await;
        let stored = env.stored_sha(env.tgt.0, &tkey).await;
        let app = tdh::router_with_auth_ext(
            crate::api::handlers::maven::router(),
            env.state.clone(),
            admin_ext(env.admin),
        );
        let (dl_status, dl) = tdh::send(app, tdh::get(format!("/{}/{rel}", env.tgt.1))).await;
        if dl != a && dl != b {
            eprintln!(
                "[maven] download body: {}",
                String::from_utf8_lossy(&dl[..dl.len().min(400)])
            );
        }
        eprintln!(
            "[maven] after: status={status} tgt row sha={tsum} (==A: {}) stored={stored} \
             (==A: {}, ==B: {}) download={dl_status} serves_A={} serves_B={}",
            tsum == sha(&a),
            stored == sha(&a),
            stored == sha(&b),
            dl == a,
            dl == b
        );
        env.teardown().await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(stored, sha(&a), "maven target object must still hash to A");
        assert!(dl == a, "maven target must still serve A");
    }

    /// sbt stores under `sbt/{path}` and its download route does not check the
    /// served bytes against the row, so an overwritten object would be served
    /// as the release.
    #[tokio::test]
    async fn sbt_promote_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(env) = Env::setup("sbt").await else {
            return;
        };
        let rel = "com.acme/ptolib_2.13/1.0/jars/ptolib_2.13-1.0.jar";
        let a: Vec<u8> = b"sbt release jar bytes A".to_vec();
        let b: Vec<u8> = b"sbt staging jar bytes B!!".to_vec();
        for (repo, bytes) in [(&env.tgt.1, &a), (&env.src.1, &b)] {
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::sbt::router(),
                env.state.clone(),
                admin_ext(env.admin),
            );
            let (status, body) = tdh::send(
                app,
                tdh::put(format!("/{repo}/{rel}"), Bytes::from(bytes.clone())),
            )
            .await;
            eprintln!(
                "sbt upload {repo}: {status} {}",
                String::from_utf8_lossy(&body)
            );
            assert!(status.is_success(), "setup upload must succeed");
        }
        let (sid, _, _, _) = env.row(env.src.0, "ptolib_2.13-1.0.jar").await;
        let (status, body) = env.promote_single(admin_ext(env.admin), sid).await;
        let (_, _, tkey, tsum) = env.row(env.tgt.0, "ptolib_2.13-1.0.jar").await;
        let stored = env.stored_sha(env.tgt.0, &tkey).await;
        let app = tdh::router_with_auth_ext(
            crate::api::handlers::sbt::router(),
            env.state.clone(),
            admin_ext(env.admin),
        );
        let (dl_status, dl) = tdh::send(app, tdh::get(format!("/{}/{rel}", env.tgt.1))).await;
        eprintln!(
            "[sbt] after: promote={status} {} row==A: {} stored==A: {} stored==B: {} \
             download={dl_status} serves_A={} serves_B={}",
            String::from_utf8_lossy(&body),
            tsum == sha(&a),
            stored == sha(&a),
            stored == sha(&b),
            dl == a,
            dl == b
        );
        env.teardown().await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(stored, sha(&a), "sbt target object must still hash to A");
        assert!(dl == a, "sbt target must still serve A");
    }

    /// A non-admin service-account API token with the `promote:artifacts`
    /// scope and developer grants on both repositories gets the same 409.
    #[tokio::test]
    async fn scoped_token_promote_onto_an_existing_version_keeps_the_target_bytes() {
        let Some(mut env) = Env::setup("helm").await else {
            return;
        };
        let (sid, a, b) = helm_collision(&env, "ptotok").await;
        let (sa, _) = tdh::create_service_account(&env.pool).await;
        env.extra_users.push(sa);
        tdh::grant_repo_access(&env.pool, env.src.0, sa).await;
        tdh::grant_repo_access(&env.pool, env.tgt.0, sa).await;
        let token = AuthExtension {
            is_admin: false,
            is_api_token: true,
            is_service_account: true,
            scopes: Some(vec!["promote:artifacts".to_string()]),
            ..tdh::make_auth(sa, "pto-ci")
        };
        let (status, _) = env.promote_single(token, sid).await;
        let result = std::panic::AssertUnwindSafe(async {
            assert_ne!(
                status,
                StatusCode::FORBIDDEN,
                "the scoped token is a valid promoter (positive precondition)"
            );
            assert_eq!(status, StatusCode::CONFLICT, "promotion must be refused");
            assert_helm_target_keeps_a(&env, "ptotok", &a, &b, "helm scoped token").await;
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// Insert a live (or trashed) row into `repo` directly.
    async fn insert_row(
        pool: &PgPool,
        repo: Uuid,
        path: &str,
        key: &str,
        sum: &str,
        deleted: bool,
    ) {
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, is_deleted) \
             VALUES ($1, $2, 'pto', 1, $3, 'application/octet-stream', $4, $5)",
        )
        .bind(repo)
        .bind(path)
        .bind(sum)
        .bind(key)
        .bind(deleted)
        .execute(pool)
        .await
        .expect("insert artifact row");
    }

    async fn reserve(env: &Env, path: &str, key: &str, sum: &str) -> super::TargetReservation {
        let repo = crate::services::repository_service::RepositoryService::new(env.pool.clone())
            .get_by_id(env.tgt.0)
            .await
            .unwrap();
        super::reserve_promotion_target(&env.pool, &repo, path, key, sum)
            .await
            .expect("reserve")
    }

    fn taken(r: &super::TargetReservation) -> Option<super::TargetTaken> {
        match r {
            super::TargetReservation::Free(_) => None,
            super::TargetReservation::Taken(t) => Some(*t),
        }
    }

    /// What the target check counts: a live row at the path; a deleted row at
    /// the path with other bytes that names the object or is a released
    /// version; any other row of other bytes at the key. A row of the same
    /// bytes at the key (content-addressed keys) does not, and a deleted row
    /// the copy may replace is purged inside the reservation.
    #[tokio::test]
    async fn the_target_check_decides_on_the_path_the_deleted_row_and_the_key() {
        let Some(env) = Env::setup("generic").await else {
            return;
        };
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        insert_row(&env.pool, env.tgt.0, "live/1.0/x.bin", "k/live", &a, false).await;
        insert_row(&env.pool, env.tgt.0, "cas/one.bin", "cas/aaaa", &a, false).await;
        // Deleted rows: at a path the copy would take, same key; at such a
        // path, other key, a released version; at another path, same key.
        insert_row(&env.pool, env.tgt.0, "t1/1.0/x.bin", "k/t1", &a, true).await;
        insert_row(&env.pool, env.tgt.0, "t2/1.0/x.bin", "k/t2", &a, true).await;
        insert_row(&env.pool, env.tgt.0, "t3/1.0/x.bin", "k/t3", &a, true).await;
        sqlx::query("UPDATE artifacts SET version = '1.0' WHERE repository_id = $1 AND path = 't2/1.0/x.bin'")
            .bind(env.tgt.0)
            .execute(&env.pool)
            .await
            .unwrap();
        let deleted_rows = |path: &'static str| {
            let pool = env.pool.clone();
            let repo = env.tgt.0;
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM artifacts \
                     WHERE repository_id = $1 AND path = $2 AND is_deleted",
                )
                .bind(repo)
                .bind(path)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let result = std::panic::AssertUnwindSafe(async {
            let r = reserve(&env, "live/1.0/x.bin", "k/other", &b).await;
            assert_eq!(taken(&r), Some(super::TargetTaken::Path));
            drop(r);
            let r = reserve(&env, "fresh/1.0/x.bin", "k/live", &b).await;
            assert_eq!(taken(&r), Some(super::TargetTaken::StorageKey));
            drop(r);
            let r = reserve(&env, "cas/two.bin", "cas/aaaa", &a).await;
            assert_eq!(taken(&r), None, "the same bytes at a shared key");
            drop(r);
            let r = reserve(&env, "t1/1.0/x.bin", "k/t1", &b).await;
            assert_eq!(
                taken(&r),
                Some(super::TargetTaken::TrashedPath),
                "other bytes over a deleted row's own object"
            );
            drop(r);
            let r = reserve(&env, "t2/1.0/x.bin", "k/t2-new", &b).await;
            assert_eq!(
                taken(&r),
                Some(super::TargetTaken::TrashedPath),
                "other bytes over a deleted released version"
            );
            drop(r);
            let r = reserve(&env, "fresh/2.0/x.bin", "k/t3", &b).await;
            assert_eq!(
                taken(&r),
                Some(super::TargetTaken::StorageKey),
                "a deleted row at another path names the object"
            );
            drop(r);
            // The same bytes over a deleted row: purged in the reserved
            // transaction, restored when it rolls back.
            let r = reserve(&env, "t1/1.0/x.bin", "k/t1", &a).await;
            let super::TargetReservation::Free(mut tx) = r else {
                panic!("the same bytes may replace a deleted row");
            };
            let purged: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND path = 't1/1.0/x.bin'",
            )
            .bind(env.tgt.0)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            assert_eq!(purged, 0, "purged inside the reservation");
            assert_eq!(deleted_rows("t1/1.0/x.bin").await, 1, "not yet for others");
            tx.rollback().await.unwrap();
            assert_eq!(
                deleted_rows("t1/1.0/x.bin").await,
                1,
                "a rollback restores it"
            );
            let r = reserve(&env, "fresh/1.0/x.bin", "k/fresh", &b).await;
            assert_eq!(taken(&r), None);
            drop(r);
            // Another spelling of a live row's key names the same object.
            for key in ["k//live", "/k/live", "k/live/", "k/./live"] {
                let r = reserve(&env, "fresh/1.0/x.bin", key, &b).await;
                assert_eq!(taken(&r), Some(super::TargetTaken::KeySpelling), "{key}");
            }
            // GHSA-2f3m-rx6c-qp6f: no row, but storage GC recorded a release.
            sqlx::query(
                "INSERT INTO released_artifact_ledger \
                     (repository_id, path, name, version, checksum_sha256) \
                 VALUES ($1, 'gone/1.0/x.bin', 'pto', '1.0', $2)",
            )
            .bind(env.tgt.0)
            .bind(&a)
            .execute(&env.pool)
            .await
            .unwrap();
            let r = reserve(&env, "gone/1.0/x.bin", "k/gone", &b).await;
            assert_eq!(
                taken(&r),
                Some(super::TargetTaken::Reserved),
                "other bytes over a reserved release"
            );
            drop(r);
            let r = reserve(&env, "gone/1.0/x.bin", "k/gone", &a).await;
            assert_eq!(taken(&r), None, "the reserved release's own bytes");
            drop(r);
            assert_eq!(
                super::TargetTaken::Path
                    .conflict("p", "k")
                    .into_response()
                    .status(),
                StatusCode::CONFLICT
            );
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// The reservation holds the target's lock for the object until its
    /// transaction ends: a second promotion of the same object waits, then
    /// sees the row the first committed and is refused before writing.
    #[tokio::test]
    async fn a_concurrent_promotion_of_the_same_object_waits_for_the_first() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let sum = "c".repeat(64);
        let path = "ptolock/1.0.0/ptolock-1.0.0.tgz";
        let key = "helm/ptolock/1.0.0/ptolock-1.0.0.tgz";
        let result = std::panic::AssertUnwindSafe(async {
            let super::TargetReservation::Free(mut first) = reserve(&env, path, key, &sum).await
            else {
                panic!("an empty target is free");
            };
            let second = reserve(&env, path, key, &sum);
            tokio::pin!(second);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(300), &mut second)
                    .await
                    .is_err(),
                "the second reservation waits for the first"
            );
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                 content_type, storage_key) \
                 VALUES ($1, $2, 'ptolock', 1, $3, 'application/gzip', $4)",
            )
            .bind(env.tgt.0)
            .bind(path)
            .bind(&sum)
            .bind(key)
            .execute(&mut *first)
            .await
            .unwrap();
            first.commit().await.unwrap();
            let r = second.await;
            assert_eq!(taken(&r), Some(super::TargetTaken::Path));
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// The lock wait is bounded: past it the promotion answers 503. An
    /// obvious refusal is decided before the lock, so it never waits.
    #[tokio::test]
    async fn the_lock_wait_is_bounded_and_obvious_refusals_take_no_lock() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let sum = "d".repeat(64);
        let key = "helm/ptowait/1.0.0/ptowait-1.0.0.tgz";
        insert_row(
            &env.pool,
            env.tgt.0,
            "ptolive/1.0.0/x.tgz",
            "k/ptolive",
            &sum,
            false,
        )
        .await;
        let repo = crate::services::repository_service::RepositoryService::new(env.pool.clone())
            .get_by_id(env.tgt.0)
            .await
            .unwrap();
        let result = std::panic::AssertUnwindSafe(async {
            let super::TargetReservation::Free(first) =
                reserve(&env, "ptowait/1.0.0/ptowait-1.0.0.tgz", key, &sum).await
            else {
                panic!("an empty target is free");
            };
            let busy = super::reserve_promotion_target_waiting(
                &env.pool,
                &repo,
                ("ptowait/1.0.0/ptowait-1.0.0.tgz", key, &sum),
                "200ms",
            )
            .await;
            match busy {
                Err(AppError::ServiceUnavailable(msg)) => {
                    assert_eq!(msg, super::PROMOTION_BUSY_MESSAGE)
                }
                Err(e) => panic!("expected 503, got {e:?}"),
                Ok(_) => panic!("expected 503, got a reservation"),
            }
            let obvious = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                reserve(&env, "ptolive/1.0.0/x.tgz", key, &sum),
            )
            .await
            .expect("a live path is refused without waiting for the lock");
            assert_eq!(taken(&obvious), Some(super::TargetTaken::Path));
            drop(first);
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// A hosted Maven deploy of the object a promotion has reserved waits for
    /// the promotion, then sees its row and writes nothing.
    #[tokio::test]
    async fn a_maven_deploy_waits_for_a_promotion_of_the_same_object() {
        let Some(env) = Env::setup("maven").await else {
            return;
        };
        let rel = "com/acme/pto/lock/1.0/lock-1.0.jar";
        let repo = crate::services::repository_service::RepositoryService::new(env.pool.clone())
            .get_by_id(env.tgt.0)
            .await
            .unwrap();
        // The key the deploy writes and locks.
        let key = crate::storage::StorageKeyScheme::from_env().write_key(
            &repo.storage_backend,
            "maven",
            repo.id,
            rel,
        );
        let jar = tdh::maven_jar_fixture("com.acme.pto", "lock", "1.0");
        let sum = sha(&jar);
        let result = std::panic::AssertUnwindSafe(async {
            let super::TargetReservation::Free(mut first) = reserve(&env, rel, &key, &sum).await
            else {
                panic!("an empty target is free");
            };
            let app = tdh::router_with_auth_ext(
                crate::api::handlers::maven::router(),
                env.state.clone(),
                admin_ext(env.admin),
            );
            let deploy = tdh::send(
                app,
                tdh::put(format!("/{}/{rel}", env.tgt.1), Bytes::from(jar.clone())),
            );
            tokio::pin!(deploy);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(500), &mut deploy)
                    .await
                    .is_err(),
                "the deploy waits for the promotion's lock"
            );
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'lock', '1.0', 1, $3, 'application/java-archive', $4)",
            )
            .bind(env.tgt.0)
            .bind(rel)
            .bind("e".repeat(64))
            .bind(&key)
            .execute(&mut *first)
            .await
            .unwrap();
            first.commit().await.unwrap();
            let (status, body) = deploy.await;
            assert!(
                !status.is_success(),
                "the deploy sees the promoted row: {status} {}",
                String::from_utf8_lossy(&body)
            );
            assert!(
                env.stored_sha(env.tgt.0, &key)
                    .await
                    .starts_with("<missing"),
                "the refused deploy wrote nothing"
            );
        });
        let r = futures::FutureExt::catch_unwind(result).await;
        env.teardown().await;
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// Through the route: another row of the target naming the object with
    /// other bytes refuses the promotion, and the object is left as it was.
    #[tokio::test]
    async fn promote_onto_a_key_another_artifact_uses_keeps_its_object() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let b = chart("ptokey", "1.0.0", "staging-B");
        env.helm_upload(&env.src.1, "ptokey", "1.0.0", &b).await;
        let (sid, _, skey, _) = env.row(env.src.0, "ptokey-1.0.0.tgz").await;
        let other = b"another artifact's object".to_vec();
        insert_row(
            &env.pool,
            env.tgt.0,
            "elsewhere/1.0/o.bin",
            &skey,
            &sha(&other),
            false,
        )
        .await;
        let repo = crate::services::repository_service::RepositoryService::new(env.pool.clone())
            .get_by_id(env.tgt.0)
            .await
            .unwrap();
        env.state
            .storage_for_repo(&repo.storage_location())
            .unwrap()
            .put(&skey, Bytes::from(other.clone()))
            .await
            .unwrap();
        let (status, body) = env.promote_single(admin_ext(env.admin), sid).await;
        let stored = env.stored_sha(env.tgt.0, &skey).await;
        env.teardown().await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            String::from_utf8_lossy(&body).contains("Another artifact in the target repository"),
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            stored,
            sha(&other),
            "the other artifact's object is untouched"
        );
    }

    /// Through the route: a deleted release with other bytes at the target
    /// path refuses the promotion; the deleted row and its object stay, so it
    /// can still be restored.
    #[tokio::test]
    async fn promote_onto_a_deleted_release_keeps_it_restorable() {
        let Some(env) = Env::setup("helm").await else {
            return;
        };
        let (sid, a, _b) = helm_collision(&env, "ptotrash").await;
        let file = "ptotrash-1.0.0.tgz";
        let (tid, _, tkey, _) = env.row(env.tgt.0, file).await;
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
            .bind(tid)
            .execute(&env.pool)
            .await
            .unwrap();
        let (status, body) = env.promote_single(admin_ext(env.admin), sid).await;
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM artifacts WHERE id = $1 AND is_deleted)",
        )
        .bind(tid)
        .fetch_one(&env.pool)
        .await
        .unwrap();
        let stored = env.stored_sha(env.tgt.0, &tkey).await;
        env.teardown().await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(kept, "the deleted release is kept");
        assert_eq!(stored, sha(&a), "its object still holds the release bytes");
    }

    /// A promotion copy takes the hosted publish lock of the handler that
    /// serves the format, where it has one: the full mapping.
    #[test]
    fn promotion_copies_share_the_hosted_publish_lock() {
        use crate::api::handlers::publish_lock::{
            publish_lock_namespace, MAVEN_PUBLISH_LOCK_NAMESPACE, NPM_PUBLISH_LOCK_NAMESPACE,
            PROMOTION_COPY_LOCK_NAMESPACE,
        };
        use crate::models::repository::RepositoryFormat as F;
        for f in F::ALL {
            let expected = match f {
                F::Maven | F::Gradle => MAVEN_PUBLISH_LOCK_NAMESPACE,
                F::Npm | F::Yarn | F::Pnpm | F::Bower => NPM_PUBLISH_LOCK_NAMESPACE,
                _ => PROMOTION_COPY_LOCK_NAMESPACE,
            };
            assert_eq!(publish_lock_namespace(f), expected, "{f:?}");
        }
    }
}
