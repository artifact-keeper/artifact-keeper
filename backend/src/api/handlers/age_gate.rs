//! Age-gate admin API and per-repository configuration.

use axum::extract::{Extension, Path, Query, State};
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::dto::Pagination;
use crate::api::handlers::repositories::{
    hide_write_denial_from_non_readers, require_repo_admin, require_repo_write_access,
};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::repository::{Repository, RepositoryType};
use crate::services::age_gate_service::{ActorTier, AgeGatePolicy, AgeGateReview};
use crate::services::audit_export::details as audit_details;
use crate::services::audit_service::{AuditAction, AuditEntry, AuditService, ResourceType};
use crate::services::repository_service::RepositoryService as RepoSvc;

fn require_auth(auth: Option<AuthExtension>) -> Result<AuthExtension> {
    auth.ok_or_else(|| AppError::Unauthorized("Authentication required".to_string()))
}

/// The global capability that lets a non-admin decide package exceptions.
pub const CAP_SECURITY_REVIEW: &str = "security_review";

/// Gate a reviewer action on admin OR the `security_review` capability.
///
/// Admin is checked first and without a query, so the existing admin-only
/// surfaces keep costing exactly what they cost before. The capability lookup
/// happens here, per call, rather than in `auth_middleware`: these endpoints
/// are low-traffic, and resolving it in middleware would put a second authz
/// query on every proxy pull to serve a handful of reviewer routes.
async fn require_security_review(db: &sqlx::PgPool, auth: &AuthExtension) -> Result<()> {
    // The queue spans every repository, so a repository-restricted credential
    // never reads or decides it, not even an admin's (#4273, #4550). Checked
    // ahead of the admin shortcut for that reason.
    if matches!(
        auth.allowed_repo_ids,
        crate::models::access_scope::AccessScope::Restricted(_)
    ) {
        return Err(AppError::Authorization(
            "Repository-scoped tokens cannot read or decide package exceptions".to_string(),
        ));
    }
    if auth.is_admin {
        return Ok(());
    }
    // A scoped token never wields the capability
    if auth.scopes.is_some() {
        return Err(AppError::Authorization(
            "Security review requires an unrestricted credential".to_string(),
        ));
    }
    let svc = crate::services::permission_service::PermissionService::new(db.clone());
    if svc
        .has_global_capability(auth.user_id, CAP_SECURITY_REVIEW)
        .await?
    {
        return Ok(());
    }
    Err(AppError::Authorization(
        "Security reviewer access required".to_string(),
    ))
}

/// Parse a comma-separated `status` query value into a trimmed, non-empty list.
/// Returns `None` when no concrete status is present so the filter is disabled.
fn parse_status_filter(raw: &str) -> Option<Vec<String>> {
    let parsed: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    (!parsed.is_empty()).then_some(parsed)
}

pub fn admin_router() -> Router<SharedState> {
    Router::new()
        .route("/reviews", get(list_reviews))
        .route("/reviews/:id", get(get_review))
        .route("/reviews/:id/approve", post(approve_review))
        .route("/reviews/:id/reject", post(reject_review))
        .route("/reviews/:id/reopen", post(reopen_review))
}

/// The `/api/v1/exceptions` mount, behind plain auth: each handler checks the capability itself
pub fn exceptions_router() -> Router<SharedState> {
    Router::new()
        .route("/reviews", get(list_exceptions))
        .route("/reviews/:id", get(get_exception))
        .route("/reviews/:id/approve", post(approve_exception))
        .route("/reviews/:id/reject", post(reject_exception))
        .route("/reviews/:id/reopen", post(reopen_exception))
        .route("/requests", get(list_my_requests).post(request_exception))
        .route("/requests/:id", get(get_my_request))
}

pub fn repo_config_routes() -> Router<SharedState> {
    Router::new().route(
        "/:key/age-gate",
        get(get_repo_age_gate).put(update_repo_age_gate),
    )
}

/// The repository-scoped review queue (#4238).
///
/// These are the same five operations [`admin_router`] exposes, restricted to a
/// single repository and reachable by that repository's admins rather than only
/// by an instance admin. The repository is named by the path segment and the
/// filter is derived from it, never from the query string, so a repository admin
/// can neither see nor act on another repository's reviews.
///
/// `/api/v1/admin/age-gate/*` is deliberately left as it is: it remains the
/// unscoped, instance-wide queue.
pub fn repo_review_routes() -> Router<SharedState> {
    Router::new()
        .route("/:key/age-gate/reviews", get(list_repo_reviews))
        .route("/:key/age-gate/reviews/:id", get(get_repo_review))
        .route(
            "/:key/age-gate/reviews/:id/:decision",
            post(decide_repo_review),
        )
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ReviewListQuery {
    pub repository_key: Option<String>,
    pub status: Option<String>,
    /// Comma-separated gates (`age,scan,curation`). What an OMITTED value
    /// means depends on the mount: `age` only under `/admin/age-gate` (that
    /// page's original contract), every gate under `/exceptions`.
    pub gate: Option<String>,
    /// `true` restricts the list to rows a human justified, the reviewer's
    /// default view. Omitted/`false` also shows every refused pull the gates
    /// auto-filed, which is demand signal rather than a request.
    pub justified_only: Option<bool>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgeGateReviewResponse {
    pub id: Uuid,
    pub repository_key: String,
    pub package_name: String,
    pub package_version: String,
    pub upstream_published_at: Option<chrono::DateTime<chrono::Utc>>,
    pub status: String,
    pub requested_at: chrono::DateTime<chrono::Utc>,
    pub reviewed_by: Option<Uuid>,
    /// Username of the principal that recorded the current decision, and
    /// whether that principal is a service account (#4238). `reviewed_by` alone
    /// is a bare id: the queue could not say who promoted a package without a
    /// lookup per row, and a CI service account was indistinguishable from a
    /// person. Both are `None` for an automatic (unreviewed) row, and
    /// `reviewed_by_username` is also `None` if the account has since been
    /// deleted — the audit log keeps the decision in that case.
    pub reviewed_by_username: Option<String>,
    pub reviewed_by_is_service_account: Option<bool>,
    /// An instance administrator has decided this review, so a repository
    /// administrator may reject it but not approve or reopen it (#4238).
    pub instance_locked: bool,
    pub reviewed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub review_reason: Option<String>,
    /// Who filed the justification. `None` on an auto-filed row.
    pub requested_by: Option<Uuid>,
    /// The requester's username, `None` on an auto-filed row or a deleted account.
    pub requested_by_username: Option<String>,
    pub request_count: i32,
    pub last_requested_at: chrono::DateTime<chrono::Utc>,
    /// When a granted exception lapses. `null` = never expires.
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The requester's stated reason, if a human filed one.
    pub justification: Option<String>,
    /// `requested` when a human justified this, `attempted` when the row only
    /// exists because a pull was refused. Derived from `justification` rather
    /// than stored, so the two can never disagree.
    pub origin: &'static str,
    /// Which gate refused it: `age`, `scan` or `curation`. Without this the
    /// `/exceptions` queue can filter by gate but cannot label a row, so a
    /// mixed queue renders as one undifferentiated list. A NULL column reads
    /// as `age`, the only gate that predates the column.
    pub gate: String,
    /// Scan gate only: the digest of the refused bytes this row decides. An
    /// approval sends it back as `expected_digest`.
    pub basis_digest: Option<String>,
    /// Scan gate only: `blocked` (graded and over the threshold) or
    /// `unscannable` (could not be graded). A grant covers only that refusal.
    pub basis_refusal: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateExceptionRequest {
    /// Repository the package is being pulled from.
    pub repository_key: String,
    /// Which gate is (or will be) refusing it: `age`, `scan` or `curation`.
    pub gate: String,
    pub package_name: String,
    /// Omitted means the whole package. npm and OCI curation blocks carry no
    /// version at their seam, so `*` is the only coordinate that can match
    /// there.
    #[serde(default)]
    pub package_version: Option<String>,
    /// Why this package is needed. Required: it is what distinguishes a
    /// request from a refused pull the gate filed on its own.
    pub justification: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgeGateReviewListResponse {
    pub items: Vec<AgeGateReviewResponse>,
    pub pagination: Pagination,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ReviewActionRequest {
    pub reason: Option<String>,
}

/// How long a granted exception lasts when the reviewer does not say.
pub const DEFAULT_EXPIRY_DAYS: u32 = 90;

/// Upper bound on an explicit window, mirroring `age_gate_min_age_days`'s
/// range. Not a cap on the *power* to grant forever, `never_expires` is the
/// sanctioned way to do that, and it is a separate, visible choice.
const MAX_EXPIRY_DAYS: u32 = 3650;

/// Approve carries an expiry; reject and reopen clear it, so they keep using
/// the plain [`ReviewActionRequest`] rather than accepting a field they would
/// silently ignore.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ApproveReviewRequest {
    pub reason: Option<String>,
    /// Days until the exception lapses. Omitted = [`DEFAULT_EXPIRY_DAYS`], or never on the age gate
    #[serde(default)]
    pub expires_in_days: Option<u32>,
    /// Grant it permanently. Mutually exclusive with `expires_in_days`, and
    /// separate from it on purpose: "forever" should be something a reviewer
    /// states, never something they reach by leaving a field blank.
    #[serde(default)]
    pub never_expires: bool,
    /// The `basis_digest` of the scan row the reviewer looked at. Required to
    /// approve a scan exception (400 without it), and the approval answers 409
    /// when the row no longer decides those bytes.
    #[serde(default)]
    pub expected_digest: Option<String>,
}

/// A scan exception is bound to the digest of the bytes the gate refused, so
/// a row filed before any refusal has nothing to bind and would serve nothing.
/// Refused instead of approved in vain: it becomes grantable once the gate
/// refuses a pull of it and records the digest
fn require_scan_digest(gate: Option<&str>, basis_digest: Option<&str>) -> Result<()> {
    if gate == Some(crate::services::age_gate_service::GATE_SCAN) && basis_digest.is_none() {
        return Err(AppError::Conflict(
            "No refused download of this package has been recorded yet, so there are no \
             bytes to grant this scan exception for. It can be granted once the scan gate \
             has refused a pull of it"
                .to_string(),
        ));
    }
    Ok(())
}

/// A grant MUST carry a reason.
///
/// Releasing a package a gate refused is the one action here that widens what
/// the estate will serve, and the queue's whole purpose is attributable risk
/// acceptance: an approval with no recorded "why" is an audit row that cannot
/// answer the only question anyone asks of it later. Enforced server-side
/// because the UI is not a control -- the same route is reachable from a
/// script, the SDK and curl. Refusing and reopening are deliberately NOT
/// bound by this: both leave the package withheld.
fn require_grant_reason(reason: Option<&str>) -> Result<&str> {
    match reason.map(str::trim) {
        Some(r) if !r.is_empty() => Ok(r),
        _ => Err(AppError::Validation(
            "A reason is required to grant an exception".to_string(),
        )),
    }
}

/// Separation of duties on a scan or curation grant: nobody who filed a
/// request on the row can be the one who grants it, admins included, like
/// promotion approvals (`approval_separation_of_duties_ok`). Checked by the
/// approval's own UPDATE (`ApproveGuard::excluded_requester`), so a request
/// filed between reading the row and approving it still counts. The age gate
/// keeps its old contract, an admin could always approve any age row. It does
/// not stop a reviewer granting an auto-filed row for a pull they made, which
/// needs no request at all.
fn excluded_requester(actor: Uuid, age: bool) -> Option<Uuid> {
    (!age).then_some(actor)
}

/// A scan approval names the bytes the reviewer saw
fn require_expected_digest(gate: Option<&str>, expected: Option<&str>) -> Result<()> {
    if gate == Some(crate::services::age_gate_service::GATE_SCAN)
        && expected.is_none_or(|d| d.trim().is_empty())
    {
        return Err(AppError::Validation(
            "expected_digest is required to approve a scan exception: send the basis_digest \
             of the row you reviewed"
                .to_string(),
        ));
    }
    Ok(())
}

/// Resolve the request's expiry choice into a concrete instant.
///
/// Pure, so the default / bounds / mutual-exclusion rules are testable without
/// a DB or a clock. `Ok(None)` means never expires.
fn resolve_expiry(
    expires_in_days: Option<u32>,
    never_expires: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
    if never_expires {
        if expires_in_days.is_some() {
            return Err(AppError::Validation(
                "expires_in_days and never_expires are mutually exclusive".to_string(),
            ));
        }
        return Ok(None);
    }
    let days = expires_in_days.unwrap_or(DEFAULT_EXPIRY_DAYS);
    if days == 0 || days > MAX_EXPIRY_DAYS {
        return Err(AppError::Validation(format!(
            "expires_in_days must be between 1 and {MAX_EXPIRY_DAYS}, or set never_expires"
        )));
    }
    Ok(Some(now + chrono::Duration::days(i64::from(days))))
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AgeGateConfigResponse {
    pub repository_key: String,
    pub enabled: bool,
    pub min_age_days: i32,
    /// Age-source mode: `upstream_publish_time` or `first_seen` (#2264).
    pub mode: String,
    /// An instance administrator set this policy, so a repository
    /// administrator may tighten it but not relax it (#4238). Returned on the
    /// read too, so a client can explain a refused write before attempting it.
    pub instance_locked: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAgeGateConfigRequest {
    pub enabled: bool,
    pub min_age_days: i32,
    /// Age-source mode. Omitted = keep the repository's current mode, so
    /// pre-mode clients that PUT `{enabled, min_age_days}` stay valid.
    #[serde(default)]
    pub mode: Option<String>,
    /// Instance administrators only (#4238): `false` hands the policy back to
    /// the repository's administrators, `true` locks it. Omitted from an
    /// instance administrator locks it — an instance write is an instance
    /// decision unless it says otherwise. Any value from a repository
    /// administrator is refused.
    #[serde(default)]
    pub instance_locked: Option<bool>,
}

fn review_to_response(review: AgeGateReview) -> AgeGateReviewResponse {
    AgeGateReviewResponse {
        id: review.id,
        repository_key: review.repository_key.unwrap_or_default(),
        package_name: review.package_name,
        package_version: review.package_version,
        upstream_published_at: review.upstream_published_at,
        status: review.status,
        requested_at: review.requested_at,
        reviewed_by: review.reviewed_by,
        reviewed_by_username: review.reviewed_by_username,
        reviewed_by_is_service_account: review.reviewed_by_is_service_account,
        instance_locked: review.instance_locked,
        reviewed_at: review.reviewed_at,
        review_reason: review.review_reason,
        requested_by: review.requested_by,
        requested_by_username: review.requested_by_username,
        request_count: review.request_count,
        last_requested_at: review.last_requested_at,
        expires_at: review.expires_at,
        gate: review
            .gate
            .unwrap_or_else(|| crate::services::age_gate_service::GATE_AGE.to_string()),
        origin: if review.justification.is_some() {
            "requested"
        } else {
            "attempted"
        },
        justification: review.justification,
        basis_digest: review.basis_digest,
        basis_refusal: review.basis_refusal,
    }
}

fn age_gate_service(
    state: &SharedState,
) -> Result<std::sync::Arc<crate::services::age_gate_service::AgeGateService>> {
    state
        .age_gate_service
        .clone()
        .ok_or_else(|| AppError::Internal("Age gate service not initialized".to_string()))
}

/// Build the audit-log details for an approve/reject action.
fn build_review_audit_details(review: &AgeGateReview, reason: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "review_id": review.id,
        "gate": review.gate,
        "package": review.package_name,
        "version": review.package_version,
        "reason": reason,
        // The acceptance window is the substance of the decision, so it belongs
        // in the audit trail. `null` here means granted permanently.
        "expires_at": review.expires_at,
        // The bytes and the refusal a scan decision was made for
        "basis_digest": review.basis_digest,
        "basis_refusal": review.basis_refusal,
    })
}

/// Emit the audit entry for a review state change and return the JSON response.
/// Shared by approve/reject/reopen so the audit-logging tail lives in one place.
///
/// The entry carries `actor_name` and `resource_name` as well as the ids
/// (#4238), matching `update_repo_age_gate` below: the DB row records the
/// acting principal as `user_id`, but the exported envelope had no label for
/// it, so an age-gate decision reached a SIEM without naming who made it or
/// which repository it was made on.
async fn log_review_action(
    state: &SharedState,
    auth: &AuthExtension,
    action: AuditAction,
    review: AgeGateReview,
    details: serde_json::Value,
) -> Json<AgeGateReviewResponse> {
    let repository_id = review.repository_id;
    let repository_key = review.repository_key.clone();
    let resp = review_to_response(review);
    let audit = AuditService::new(state.db.clone());
    let mut entry = AuditEntry::new(action, ResourceType::Repository)
        .user(auth.user_id)
        .resource(repository_id)
        .actor_name(auth.username.clone())
        .details(details);
    if let Some(key) = repository_key {
        entry = entry.resource_name(key);
    }
    let _ = audit.log(entry).await;
    Json(resp)
}

/// Build the audit-log details for a reopen action, capturing the prior state.
fn build_reopen_audit_details(
    review: &AgeGateReview,
    previous_status: &str,
    reason: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "review_id": review.id,
        "package": review.package_name,
        "version": review.package_version,
        "previous_status": previous_status,
        "reason": reason,
    })
}

/// Authorize a repository-scoped age-gate operation and resolve its repository.
///
/// This is the single gate for every `/api/v1/repositories/{key}/age-gate*`
/// route, and it is the canonical repository-administration chain the rest of
/// the repository configuration surface already uses (`set_cache_ttl`,
/// `set_routing_rules`, `set_upstream_auth`, `update_repo_security`):
///
/// * `require_repo_write_access` — the tenant gate. TENANT-GATE-ONLY: it admits
///   any grantee, and the capability half is `require_repo_admin` immediately
///   below it.
/// * `require_repo_admin` — the repository `admin` action. A global admin
///   bypasses; every other caller must hold `admin` on this repository, which
///   `PermissionService::check_permission` resolves from a grant held DIRECTLY,
///   through a GROUP the principal belongs to, or inherited from the owning
///   PROJECT. Delegating through a group therefore behaves exactly like
///   delegating to the principal itself, which is how teams are actually
///   granted access (#4238).
///
/// Operating the gate is repository configuration, not artifact publishing, so
/// `write` alone deliberately does not suffice — the same line `require_repo_admin`
/// draws for every other configuration subresource (#2603 area 3).
async fn authorize_repo_age_gate(
    state: &SharedState,
    auth: &AuthExtension,
    key: &str,
) -> Result<Repository> {
    let service = RepoSvc::new(state.db.clone());
    let repo = service.get_by_key(key).await?;
    require_repo_write_access(auth, &repo, &service).await?;
    // #5645: an admin refusal to a caller who cannot read the repository (a
    // publish-only grantee) is the unknown-key 404, like the write gate's own
    // refusals (#5458).
    let admin = require_repo_admin(auth, repo.id, &state.permission_service).await;
    hide_write_denial_from_non_readers(admin, auth, &repo, &service).await?;
    Ok(repo)
}

/// A state change applied to one review.
///
/// Also the typed `{decision}` segment of the repository-scoped decision route,
/// so an unknown decision is refused by the extractor before any handler runs
/// and the OpenAPI document enumerates exactly the three allowed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ReviewDecision {
    Approve,
    Reject,
    Reopen,
}

impl ReviewDecision {
    fn audit_action(self) -> AuditAction {
        match self {
            Self::Approve => AuditAction::AgeGateApproved,
            Self::Reject => AuditAction::AgeGateRejected,
            Self::Reopen => AuditAction::AgeGateReopened,
        }
    }
}

/// Audit label for the tier an age-gate action was taken at (#4238), so a
/// repository administrator's decision is distinguishable from an instance
/// administrator's in the trail.
fn actor_tier_label(tier: ActorTier) -> &'static str {
    match tier {
        ActorTier::Instance => "instance_admin",
        ActorTier::Repository => "repository_admin",
    }
}

/// The audit action for a lock moving from `was` to `now`, if it moved
/// (#4238). Setting and releasing are distinct actions so a SIEM can alert on
/// a release — every hand-back is a relaxation — without parsing details.
fn lock_transition_action(was: bool, now: bool) -> Option<AuditAction> {
    match (was, now) {
        (false, true) => Some(AuditAction::AgeGateLockSet),
        (true, false) => Some(AuditAction::AgeGateLockReleased),
        _ => None,
    }
}

/// Emit `AGE_GATE_LOCK_SET` / `AGE_GATE_LOCK_RELEASED` when an action moved a
/// policy or review lock (#4238), naming the actor, its tier, the repository
/// and the state at that moment (`subject`). Nothing is emitted when the lock
/// did not move.
async fn log_lock_transition(
    state: &SharedState,
    auth: &AuthExtension,
    tier: ActorTier,
    repository_id: Uuid,
    repository_key: Option<String>,
    (was, now): (bool, bool),
    mut subject: serde_json::Value,
) {
    let Some(action) = lock_transition_action(was, now) else {
        return;
    };
    subject["actor_tier"] = serde_json::json!(actor_tier_label(tier));
    subject["repository_key"] = serde_json::json!(repository_key);
    let mut entry = AuditEntry::new(action, ResourceType::Repository)
        .user(auth.user_id)
        .resource(repository_id)
        .actor_name(auth.username.clone())
        .details(subject);
    if let Some(key) = repository_key {
        entry = entry.resource_name(key);
    }
    let _ = AuditService::new(state.db.clone()).log(entry).await;
}

/// The audit record of one age-gate policy change (#4238): the policy it
/// replaced, the actor's tier, and whether it weakened the gate — so a
/// repository administrator relaxing a policy they set is visible in the
/// trail as exactly that.
fn age_gate_change_details(
    previous: AgeGatePolicy,
    next: AgeGatePolicy,
    tier: ActorTier,
) -> audit_details::AgeGateChangeDetails {
    audit_details::AgeGateChangeDetails {
        previous_enabled: previous.enabled,
        previous_min_age_days: previous.min_age_days,
        previous_mode: previous.mode.as_str().to_string(),
        actor_tier: actor_tier_label(tier).to_string(),
        relaxed: previous.is_relaxed_by(next),
    }
}

/// Load review `id`, confirming it lies inside the caller's authority.
///
/// `scope` is `None` for the instance-wide `/admin` queue and `Some(repo_id)`
/// for a repository admin acting through `/repositories/{key}/age-gate/reviews`.
/// A review belonging to another repository is reported as NotFound rather than
/// Forbidden: a repository admin must not be able to probe which review ids
/// exist elsewhere on the instance.
async fn load_review_in_scope(
    svc: &crate::services::age_gate_service::AgeGateService,
    id: Uuid,
    scope: Option<Uuid>,
) -> Result<AgeGateReview> {
    let review = svc.get_review_by_id(id).await?;
    match scope {
        // A repository admin operates its own AGE gate. Scan and curation
        // exceptions share the table but are decided by a security reviewer,
        // so they are as invisible here as another repository's reviews.
        Some(repo_id)
            if review.repository_id != repo_id
                || !crate::services::age_gate_service::is_age_gate(review.gate.as_deref()) =>
        {
            Err(AppError::NotFound("Age gate review not found".to_string()))
        }
        _ => Ok(review),
    }
}

/// Apply a decision to one review and record who made it.
///
/// Shared by the instance-admin and repository-admin routes so the two surfaces
/// cannot drift: the only difference between them is `scope`, and the
/// authorization that produced it.
async fn apply_review_decision(
    state: &SharedState,
    auth: &AuthExtension,
    id: Uuid,
    decision: ReviewDecision,
    reason: Option<&str>,
    (expires_in_days, never_expires, expected_digest): (Option<u32>, bool, Option<&str>),
    scope: Option<Uuid>,
) -> Result<Json<AgeGateReviewResponse>> {
    // Reject and reopen clear any expiry, so an expiry on them is refused
    // rather than silently ignored.
    if decision != ReviewDecision::Approve && (expires_in_days.is_some() || never_expires) {
        return Err(AppError::Validation(
            "An expiry applies only to approve".to_string(),
        ));
    }
    if decision != ReviewDecision::Approve && expected_digest.is_some() {
        return Err(AppError::Validation(
            "expected_digest applies only to approve".to_string(),
        ));
    }
    let svc = age_gate_service(state)?;
    let current = load_review_in_scope(&svc, id, scope).await?;
    let was_locked = current.instance_locked;
    // An age approval keeps its old contract: reason optional, no expiry unless asked for
    let age = crate::services::age_gate_service::is_age_gate(current.gate.as_deref());

    // The actor's TIER, not the route, decides what it may relax: an instance
    // admin acting through a repository route is still an instance admin, and
    // only an instance admin may approve or reopen a review another instance
    // admin decided (#4238, enforced in the service's compare-and-set).
    let tier = ActorTier::of(auth.is_admin);
    let (review, mut details) = match decision {
        ReviewDecision::Approve => {
            require_scan_digest(current.gate.as_deref(), current.basis_digest.as_deref())?;
            require_expected_digest(current.gate.as_deref(), expected_digest)?;
            let reason = if age {
                reason
            } else {
                Some(require_grant_reason(reason)?)
            };
            let never = never_expires || (age && expires_in_days.is_none());
            let expires_at = resolve_expiry(expires_in_days, never, chrono::Utc::now())?;
            let review = svc
                .approve_as(
                    id,
                    auth.user_id,
                    tier,
                    reason,
                    expires_at,
                    crate::services::age_gate_service::ApproveGuard {
                        expected_digest: expected_digest.map(str::trim),
                        excluded_requester: excluded_requester(auth.user_id, age),
                    },
                )
                .await?;
            let details = build_review_audit_details(&review, reason);
            (review, details)
        }
        ReviewDecision::Reject => {
            let review = svc.reject_as(id, auth.user_id, tier, reason).await?;
            let details = build_review_audit_details(&review, reason);
            (review, details)
        }
        ReviewDecision::Reopen => {
            let (previous_status, review) = svc.reopen_as(id, auth.user_id, tier, reason).await?;
            let details = build_reopen_audit_details(&review, &previous_status, reason);
            (review, details)
        }
    };
    details["actor_tier"] = serde_json::json!(actor_tier_label(tier));
    log_lock_transition(
        state,
        auth,
        tier,
        review.repository_id,
        review.repository_key.clone(),
        (was_locked, review.instance_locked),
        serde_json::json!({
            "lock": "review",
            "review_id": review.id,
            "package": review.package_name,
            "version": review.package_version,
            "status": review.status,
        }),
    )
    .await;

    Ok(log_review_action(state, auth, decision.audit_action(), review, details).await)
}

/// List reviews, optionally narrowed to one repository.
///
/// `repository_key` is supplied by the caller's authorization, not parsed here:
/// the instance-admin route passes the (optional) query filter through, and the
/// repository-scoped route passes its authorized path segment, so the latter
/// cannot be widened from the query string.
async fn list_reviews_scoped(
    state: &SharedState,
    repository_key: Option<&str>,
    gates: Option<Vec<String>>,
    requester: Option<&AuthExtension>,
    query: &ReviewListQuery,
) -> Result<Json<AgeGateReviewListResponse>> {
    let svc = age_gate_service(state)?;
    let (page, per_page, offset) = Pagination::clamp_offset(query.page, query.per_page);

    // `status` accepts a comma-separated list (e.g. "approved,rejected") so the UI
    // can fetch multiple states in one page while keeping pagination totals honest.
    let statuses: Option<Vec<String>> = query.status.as_deref().and_then(parse_status_filter);

    let readable = match requester {
        Some(auth) => Some(readable_request_repository_ids(state, auth).await?),
        None => None,
    };

    let filter = crate::services::age_gate_service::ReviewFilter {
        gates: gates.as_deref(),
        repository_key,
        statuses: statuses.as_deref(),
        justified_only: query.justified_only.unwrap_or(false),
        requested_by: requester.map(|a| a.user_id),
        repository_ids: readable.as_deref(),
    };
    let (items, total) = svc
        .list_reviews(&filter, offset, i64::from(per_page))
        .await?;

    Ok(Json(AgeGateReviewListResponse {
        items: items.into_iter().map(review_to_response).collect(),
        pagination: Pagination::for_page(page, per_page, total),
    }))
}

/// The repositories among the caller's requests that the caller can read now.
/// A request does not outlive the read access it was filed under, so a
/// revoked grant, a narrower token or a repository made private hides it
async fn readable_request_repository_ids(
    state: &SharedState,
    auth: &AuthExtension,
) -> Result<Vec<Uuid>> {
    let candidates: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT repository_id FROM age_gate_reviews WHERE requested_by = $1",
    )
    .bind(auth.user_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let mut readable = Vec::with_capacity(candidates.len());
    for repo_id in candidates {
        match crate::api::handlers::repositories::require_repo_id_visible(
            &state.db,
            auth,
            repo_id,
            "Repository not found",
        )
        .await
        {
            Ok(()) => readable.push(repo_id),
            Err(AppError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(readable)
}

/// Return `Err` when the repository type does not support age-gating.
fn require_remote_repo_for_age_gate(repo_type: &RepositoryType) -> Result<()> {
    if *repo_type != RepositoryType::Remote {
        return Err(AppError::Validation(
            "Age gate applies only to remote (proxy) repositories".to_string(),
        ));
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/age-gate/reviews",
    context_path = "/api/v1/admin",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    params(
        ("repository_key" = Option<String>, Query),
        ("status" = Option<String>, Query),
        ("gate" = Option<String>, Query),
        ("justified_only" = Option<bool>, Query),
        ("page" = Option<u32>, Query),
        ("per_page" = Option<u32>, Query),
    ),
    responses(
        (status = 200, body = AgeGateReviewListResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, or a scoped or repository-restricted token"),
    )
)]
pub async fn list_reviews(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ReviewListQuery>,
) -> Result<Json<AgeGateReviewListResponse>> {
    // Belt-and-suspenders with the `/admin` `admin_middleware` on this mount,
    // and load-bearing on the `/exceptions` mount, which sits under plain
    // `auth_middleware`: there this call is the ONLY thing standing between an
    // authenticated non-reviewer and the queue.
    require_security_review(&state.db, &auth).await?;
    // Instance-wide queue: the optional `repository_key` filter is a
    // convenience, not an authorization boundary.
    let gates = resolve_gates(query.gate.as_deref(), DefaultGates::AgeOnly);
    list_reviews_scoped(&state, query.repository_key.as_deref(), gates, None, &query).await
}

/// The `/exceptions` sibling of [`list_reviews`]: an omitted `gate` means every gate, not just `age`
#[utoipa::path(
    get,
    path = "/reviews",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    params(
        ("repository_key" = Option<String>, Query),
        ("status" = Option<String>, Query),
        ("gate" = Option<String>, Query),
        ("justified_only" = Option<bool>, Query),
        ("page" = Option<u32>, Query),
        ("per_page" = Option<u32>, Query),
    ),
    responses(
        (status = 200, body = AgeGateReviewListResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, or a scoped or repository-restricted token"),
    )
)]
pub async fn list_exceptions(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ReviewListQuery>,
) -> Result<Json<AgeGateReviewListResponse>> {
    require_security_review(&state.db, &auth).await?;
    let gates = resolve_gates(query.gate.as_deref(), DefaultGates::All);
    list_reviews_scoped(&state, query.repository_key.as_deref(), gates, None, &query).await
}

/// What an omitted `gate` parameter means, which differs per mount.
///
/// The legacy `/admin/age-gate/reviews` page sends no `gate` and renders an
/// age-specific view (publish dates, "min N days"). Letting an omitted
/// parameter mean "every gate" there would put scan and curation rows into a
/// queue titled Age Gate the moment those gates start blocking, an existing
/// page changing behaviour because a different feature shipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DefaultGates {
    AgeOnly,
    All,
}

/// Resolve the effective gate filter. An explicit `gate` always wins; only
/// what an OMITTED one means differs per mount. `None` means every gate.
fn resolve_gates(explicit: Option<&str>, default_gates: DefaultGates) -> Option<Vec<String>> {
    if let Some(parsed) = explicit.and_then(parse_status_filter) {
        return Some(parsed);
    }
    match default_gates {
        DefaultGates::AgeOnly => {
            Some(vec![crate::services::age_gate_service::GATE_AGE.to_string()])
        }
        DefaultGates::All => None,
    }
}

#[utoipa::path(
    get,
    path = "/age-gate/reviews/{id}",
    context_path = "/api/v1/admin",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, or a scoped or repository-restricted token"),
        (status = 404, description = "Review not found"),
    )
)]
pub async fn get_review(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgeGateReviewResponse>> {
    // Load-bearing under the `/exceptions` mount (see `list_reviews`).
    require_security_review(&state.db, &auth).await?;
    let svc = age_gate_service(&state)?;
    let review = svc.get_review_by_id(id).await?;
    Ok(Json(review_to_response(review)))
}

#[utoipa::path(
    post,
    path = "/age-gate/reviews/{id}/approve",
    context_path = "/api/v1/admin",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = ApproveReviewRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "Already approved, a scan or curation grant without a reason, a scan grant without expected_digest, or an invalid expiry"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, a narrowed token, the caller requested this exception, or an instance administrator decided it"),
        (status = 404, description = "Review not found"),
        (status = 409, description = "A scan exception with no refused download recorded yet, a row that no longer decides expected_digest, or the review changed concurrently"),
    )
)]
pub async fn approve_review(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<ApproveReviewRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    require_security_review(&state.db, &auth).await?;
    apply_review_decision(
        &state,
        &auth,
        id,
        ReviewDecision::Approve,
        body.reason.as_deref(),
        (
            body.expires_in_days,
            body.never_expires,
            body.expected_digest.as_deref(),
        ),
        None,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/age-gate/reviews/{id}/reject",
    context_path = "/api/v1/admin",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = ReviewActionRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "The review is already in that state"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, or a scoped or repository-restricted token"),
        (status = 404, description = "Review not found"),
        (status = 409, description = "The review changed concurrently, retry"),
    )
)]
pub async fn reject_review(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<ReviewActionRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    require_security_review(&state.db, &auth).await?;
    apply_review_decision(
        &state,
        &auth,
        id,
        ReviewDecision::Reject,
        body.reason.as_deref(),
        (None, false, None),
        None,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/age-gate/reviews/{id}/reopen",
    context_path = "/api/v1/admin",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = ReviewActionRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "The review is already in that state"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, a scoped or repository-restricted token, or an instance administrator decided it"),
        (status = 404, description = "Review not found"),
        (status = 409, description = "The review changed concurrently, retry"),
    )
)]
pub async fn reopen_review(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<ReviewActionRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    require_security_review(&state.db, &auth).await?;
    apply_review_decision(
        &state,
        &auth,
        id,
        ReviewDecision::Reopen,
        body.reason.as_deref(),
        (None, false, None),
        None,
    )
    .await
}

#[utoipa::path(
    get,
    path = "/reviews/{id}",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, or a scoped or repository-restricted token"),
        (status = 404, description = "Review not found"),
    )
)]
pub async fn get_exception(
    state: State<SharedState>,
    auth: Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgeGateReviewResponse>> {
    get_review(state, auth, Path(id)).await
}

#[utoipa::path(
    post,
    path = "/reviews/{id}/approve",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = ApproveReviewRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "Already approved, a scan or curation grant without a reason, a scan grant without expected_digest, or an invalid expiry"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, a narrowed token, the caller requested this exception, or an instance administrator decided it"),
        (status = 404, description = "Review not found"),
        (status = 409, description = "A scan exception with no refused download recorded yet, a row that no longer decides expected_digest, or the review changed concurrently"),
    )
)]
pub async fn approve_exception(
    state: State<SharedState>,
    auth: Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    body: Json<ApproveReviewRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    approve_review(state, auth, Path(id), body).await
}

#[utoipa::path(
    post,
    path = "/reviews/{id}/reject",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = ReviewActionRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "The review is already in that state"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, or a scoped or repository-restricted token"),
        (status = 404, description = "Review not found"),
        (status = 409, description = "The review changed concurrently, retry"),
    )
)]
pub async fn reject_exception(
    state: State<SharedState>,
    auth: Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    body: Json<ReviewActionRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    reject_review(state, auth, Path(id), body).await
}

#[utoipa::path(
    post,
    path = "/reviews/{id}/reopen",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = ReviewActionRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "The review is already in that state"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "No security_review capability, a scoped or repository-restricted token, or an instance administrator decided it"),
        (status = 404, description = "Review not found"),
        (status = 409, description = "The review changed concurrently, retry"),
    )
)]
pub async fn reopen_exception(
    state: State<SharedState>,
    auth: Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    body: Json<ReviewActionRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    reopen_review(state, auth, Path(id), body).await
}

#[utoipa::path(
    post,
    path = "/requests",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = CreateExceptionRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "Unknown gate, or a missing or oversized field"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "An API token without the write:repositories scope"),
        (status = 404, description = "Repository not found or not visible to the caller"),
        (status = 409, description = "The caller already has the maximum number of open requests"),
    )
)]
pub async fn request_exception(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Json(body): Json<CreateExceptionRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    use crate::services::exception_queue;

    let auth = require_auth(auth)?;
    // Filing writes a row against the repository, as a repository write does
    auth.require_scope("write:repositories")?;

    // Any authenticated user may ask, an API token only with a write scope.
    // The guards below are what keep that from being an unbounded row-insert primitive:
    //   * the repository must be VISIBLE to the caller, so this cannot be used
    //     to enumerate private repositories or file against them;
    //   * the gate name must be real, or the row would sit in a queue no seam
    //     ever consults;
    //   * the coordinate and justification are length-bounded.
    let gate = crate::services::age_gate_service::parse_gate(&body.gate)?;
    let version = body.package_version.as_deref().unwrap_or("*");
    exception_queue::validate_request(&body.package_name, version, &body.justification)?;

    let repo = RepoSvc::new(state.db.clone())
        .get_by_key(&body.repository_key)
        .await?;
    crate::api::handlers::repositories::require_repo_id_visible(
        &state.db,
        &auth,
        repo.id,
        "Repository not found",
    )
    .await?;

    let coord = exception_queue::ExceptionCoord {
        gate,
        repository_id: repo.id,
        package_name: body.package_name.trim().to_string(),
        package_version: version.trim().to_string(),
        // A requester never supplies a digest: on the scan gate the binding is
        // evidence recorded by the seam when it refused specific bytes, not
        // something the person asking gets to choose.
        digest: None,
        refusal: None,
    };

    exception_queue::require_open_request_budget(&state.db, auth.user_id, &coord).await?;

    let id = exception_queue::file_request(
        &state.db,
        Some(&state.event_bus),
        &coord,
        auth.user_id,
        &body.justification,
    )
    .await?;

    let svc = age_gate_service(&state)?;
    let review = svc.get_review_by_id(id).await?;
    let held_by_caller = review.requested_by == Some(auth.user_id);

    let audit = AuditService::new(state.db.clone());
    let _ = audit
        .log(
            AuditEntry::new(AuditAction::ExceptionRequested, ResourceType::Repository)
                .user(auth.user_id)
                .resource(repo.id)
                .details(serde_json::json!({
                    "review_id": id,
                    "gate": gate,
                    "package": coord.package_name,
                    "version": coord.package_version,
                    // The row keeps only the latest requester's reason, so the audit keeps each one
                    "justification": body.justification.trim(),
                })),
        )
        .await;

    let mut response = review_to_response(review);
    // A granted row keeps its first requester, whose name and reason are not the caller's to read
    if !held_by_caller {
        response.requested_by = None;
        response.requested_by_username = None;
        response.justification = None;
    }
    Ok(Json(response))
}

/// The caller's own exception requests, for any authenticated user. A row
/// shows here while the caller holds its request: a later requester takes it
/// over, unless it was already granted. Only rows in repositories the caller
/// can read now are listed
#[utoipa::path(
    get,
    path = "/requests",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    params(
        ("repository_key" = Option<String>, Query),
        ("status" = Option<String>, Query),
        ("gate" = Option<String>, Query),
        ("page" = Option<u32>, Query),
        ("per_page" = Option<u32>, Query),
    ),
    responses(
        (status = 200, body = AgeGateReviewListResponse),
        (status = 401, description = "Authentication required"),
    )
)]
pub async fn list_my_requests(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(query): Query<ReviewListQuery>,
) -> Result<Json<AgeGateReviewListResponse>> {
    let auth = require_auth(auth)?;
    let gates = resolve_gates(query.gate.as_deref(), DefaultGates::All);
    list_reviews_scoped(
        &state,
        query.repository_key.as_deref(),
        gates,
        Some(&auth),
        &query,
    )
    .await
}

/// One of the caller's own requests. Anything else is a 404, so this cannot
/// probe which review ids exist
#[utoipa::path(
    get,
    path = "/requests/{id}",
    context_path = "/api/v1/exceptions",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 401, description = "Authentication required"),
        (status = 404, description = "No request with this id is held by the caller, or its repository is no longer readable"),
    )
)]
pub async fn get_my_request(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgeGateReviewResponse>> {
    let auth = require_auth(auth)?;
    let not_found = || AppError::NotFound("Exception request not found".to_string());
    let svc = age_gate_service(&state)?;
    let review = match svc.get_review_by_id(id).await {
        Err(AppError::NotFound(_)) => return Err(not_found()),
        other => other?,
    };
    if review.requested_by != Some(auth.user_id) {
        return Err(not_found());
    }
    crate::api::handlers::repositories::require_repo_id_visible(
        &state.db,
        &auth,
        review.repository_id,
        "Exception request not found",
    )
    .await?;
    Ok(Json(review_to_response(review)))
}

#[utoipa::path(
    get,
    path = "/{key}/age-gate",
    context_path = "/api/v1/repositories",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    responses((status = 200, body = AgeGateConfigResponse))
)]
pub async fn get_repo_age_gate(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
) -> Result<Json<AgeGateConfigResponse>> {
    let auth = require_auth(auth)?;
    auth.require_scope("read:repositories")?;
    // Repository-administration tier, for parity with the PUT below: gate
    // posture (enabled + threshold) is operator configuration, not package
    // metadata (#2264), so a read-only member still cannot see it and blocked
    // download callers still learn `min_age_days` only from the structured 451
    // body. What changed in #4238 is WHICH administrator: this repository's
    // admins now qualify, not only an instance admin.
    let repo = authorize_repo_age_gate(&state, &auth, &key).await?;

    // `age_gate_mode` is deliberately not on the Repository model; read the
    // full policy from the source of truth.
    let params = crate::services::age_gate_service::resolve_repo_params(&state.db, repo.id).await?;
    let instance_locked =
        crate::services::age_gate_service::repo_policy_locked(&state.db, repo.id).await?;

    Ok(Json(AgeGateConfigResponse {
        repository_key: key,
        enabled: params.age_gate_enabled,
        min_age_days: params.age_gate_min_age_days,
        mode: params.age_gate_mode.as_str().to_string(),
        instance_locked,
    }))
}

#[utoipa::path(
    put,
    path = "/{key}/age-gate",
    context_path = "/api/v1/repositories",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    request_body = UpdateAgeGateConfigRequest,
    responses((status = 200, body = AgeGateConfigResponse))
)]
pub async fn update_repo_age_gate(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Json(body): Json<UpdateAgeGateConfigRequest>,
) -> Result<Json<AgeGateConfigResponse>> {
    let auth = require_auth(auth)?;
    auth.require_scope("write:repositories")?;

    use crate::services::age_gate_service::{self as ags, AgeGateMode, AgeGateService};

    crate::services::age_gate_service::validate_min_age_days(body.min_age_days)?;

    let repo = authorize_repo_age_gate(&state, &auth, &key).await?;

    require_remote_repo_for_age_gate(&repo.repo_type)?;

    // Omitted mode keeps the repository's current one (pre-mode client
    // compatibility); a supplied mode must parse.
    let mode = match &body.mode {
        Some(raw) => AgeGateMode::parse(raw)?,
        None => {
            ags::resolve_repo_params(&state.db, repo.id)
                .await?
                .age_gate_mode
        }
    };

    // Reject ENABLING the gate on a (format, mode) pair this server cannot
    // enforce: a 200 here would record an operator's intent that every
    // download seam then fails closed on (or silently ignores) — the
    // false-assurance gap flagged on #2930. Disabling is always allowed.
    if body.enabled {
        let format = AgeGateService::normalize_format(repo.format.clone());
        if !AgeGateService::supports_format_mode(&format, mode) {
            return Err(AppError::Validation(format!(
                "The age gate cannot be enforced for format {:?} in '{}' mode; \
                 supported today: npm, pypi, and vscode (both modes), go (first_seen), \
                 cargo (upstream_publish_time)",
                repo.format,
                mode.as_str()
            )));
        }
    }

    let svc = age_gate_service(&state)?;
    let next = AgeGatePolicy {
        enabled: body.enabled,
        min_age_days: body.min_age_days,
        mode,
    };
    // A repository admin may tighten a policy an instance admin set, but not
    // relax it (#4238); the service decides that under the row lock.
    let tier = ActorTier::of(auth.is_admin);
    let write = svc
        .update_repo_config_as(repo.id, next, tier, body.instance_locked)
        .await?;
    let previous = write.previous;

    let audit = AuditService::new(state.db.clone());
    let _ = audit
        .log(
            AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
                .user(auth.user_id)
                .resource(repo.id)
                .actor_name(auth.username.clone())
                .resource_name(repo.key.clone())
                .details_typed(audit_details::RepositoryDetails {
                    actor_id: auth.user_id,
                    key: repo.key.clone(),
                    is_public: repo.is_public,
                    format: Some(crate::services::repository_service::derive_format_key(
                        &repo.format,
                    )),
                    // Authoritative three-state value; see the same change in
                    // `repositories.rs`.
                    visibility: Some(repo.visibility.as_str().to_owned()),
                    age_gate_enabled: Some(body.enabled),
                    age_gate_min_age_days: Some(body.min_age_days),
                    age_gate_mode: Some(mode.as_str().to_string()),
                    scan_config: None,
                    previous_scan_config: None,
                    scan_config_changed: None,
                    upstream_change: None,
                    project_change: None,
                    allow_public_with_upstream_credentials: None,
                    upstream_auth_change: None,
                    age_gate_change: Some(age_gate_change_details(previous, next, tier)),
                    upstream_mode_change: None,
                    upstream_limits_change: None,
                }),
        )
        .await;
    log_lock_transition(
        &state,
        &auth,
        tier,
        repo.id,
        Some(repo.key.clone()),
        (write.was_locked, write.now_locked),
        serde_json::json!({
            "lock": "policy",
            "age_gate_enabled": next.enabled,
            "age_gate_min_age_days": next.min_age_days,
            "age_gate_mode": next.mode.as_str(),
        }),
    )
    .await;

    Ok(Json(AgeGateConfigResponse {
        repository_key: key,
        enabled: body.enabled,
        min_age_days: body.min_age_days,
        mode: mode.as_str().to_string(),
        instance_locked: write.now_locked,
    }))
}

// ---------------------------------------------------------------------------
// Repository-scoped review queue (#4238)
//
// The same five operations as `/api/v1/admin/age-gate/*` (list, read, and the
// three decisions behind one typed `{decision}` segment), narrowed to one
// repository and reachable by that repository's admins. Each handler resolves
// its authority through `authorize_repo_age_gate` and then hands the resulting
// repository id to the SAME `list_reviews_scoped` / `apply_review_decision`
// helpers the instance-admin routes use, so the two surfaces cannot drift.
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/{key}/age-gate/reviews",
    context_path = "/api/v1/repositories",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    params(
        ("key" = String, Path, description = "Repository key"),
        ("status" = Option<String>, Query),
        ("page" = Option<u32>, Query),
        ("per_page" = Option<u32>, Query),
    ),
    responses(
        (status = 200, body = AgeGateReviewListResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Repository admin required"),
        (status = 404, description = "Repository not found"),
    )
)]
pub async fn list_repo_reviews(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Query(query): Query<ReviewListQuery>,
) -> Result<Json<AgeGateReviewListResponse>> {
    let auth = require_auth(auth)?;
    auth.require_scope("read:repositories")?;
    authorize_repo_age_gate(&state, &auth, &key).await?;
    // The filter comes from the authorized path segment. Any `repository_key`
    // in the query string is ignored rather than honoured, so this route cannot
    // be widened to a repository the caller does not administer.
    // Same for `gate`: this queue is the repository's age gate only.
    let gates = Some(vec![crate::services::age_gate_service::GATE_AGE.to_string()]);
    list_reviews_scoped(&state, Some(&key), gates, None, &query).await
}

#[utoipa::path(
    get,
    path = "/{key}/age-gate/reviews/{id}",
    context_path = "/api/v1/repositories",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    params(
        ("key" = String, Path, description = "Repository key"),
        ("id" = Uuid, Path, description = "Review id"),
    ),
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 403, description = "Repository admin required"),
        (status = 404, description = "Repository or review not found"),
    )
)]
pub async fn get_repo_review(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((key, id)): Path<(String, Uuid)>,
) -> Result<Json<AgeGateReviewResponse>> {
    let auth = require_auth(auth)?;
    auth.require_scope("read:repositories")?;
    let repo = authorize_repo_age_gate(&state, &auth, &key).await?;
    let svc = age_gate_service(&state)?;
    let review = load_review_in_scope(&svc, id, Some(repo.id)).await?;
    Ok(Json(review_to_response(review)))
}

#[utoipa::path(
    post,
    path = "/{key}/age-gate/reviews/{id}/{decision}",
    context_path = "/api/v1/repositories",
    tag = "age-gate",
    security(("bearer_auth" = [])),
    params(
        ("key" = String, Path, description = "Repository key"),
        ("id" = Uuid, Path, description = "Review id"),
        ("decision" = ReviewDecision, Path, description = "`approve`, `reject` or `reopen`"),
    ),
    request_body = ApproveReviewRequest,
    responses(
        (status = 200, body = AgeGateReviewResponse),
        (status = 400, description = "Unknown decision"),
        (status = 403, description = "Repository admin required"),
        (status = 404, description = "Repository or review not found"),
    )
)]
/// Approve, reject or reopen one review on a repository the caller administers.
///
/// One route rather than three: the decisions differ only in which
/// `ReviewDecision` they apply, and the typed path segment keeps the URLs
/// identical to the instance-admin routes (`.../{id}/approve` and so on).
/// The body is the approve body; its expiry fields are refused on the other
/// two decisions.
pub async fn decide_repo_review(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((key, id, decision)): Path<(String, Uuid, ReviewDecision)>,
    Json(body): Json<ApproveReviewRequest>,
) -> Result<Json<AgeGateReviewResponse>> {
    let auth = require_auth(auth)?;
    auth.require_scope("write:repositories")?;
    let repo = authorize_repo_age_gate(&state, &auth, &key).await?;
    apply_review_decision(
        &state,
        &auth,
        id,
        decision,
        body.reason.as_deref(),
        (
            body.expires_in_days,
            body.never_expires,
            body.expected_digest.as_deref(),
        ),
        Some(repo.id),
    )
    .await
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_reviews,
        list_exceptions,
        get_exception,
        approve_exception,
        reject_exception,
        reopen_exception,
        get_review,
        approve_review,
        reject_review,
        reopen_review,
        request_exception,
        list_my_requests,
        get_my_request,
        get_repo_age_gate,
        update_repo_age_gate,
        list_repo_reviews,
        get_repo_review,
        decide_repo_review
    ),
    components(schemas(
        AgeGateReviewResponse,
        AgeGateReviewListResponse,
        ReviewActionRequest,
        ApproveReviewRequest,
        CreateExceptionRequest,
        AgeGateConfigResponse,
        UpdateAgeGateConfigRequest,
        ReviewListQuery,
        ReviewDecision
    )),
    tags((name = "age-gate", description = "Age-based proxy quality gate"))
)]
pub struct AgeGateApi;

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn auth(is_admin: bool) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "age-gate-admin".to_string(),
            email: "age-gate-admin@example.invalid".to_string(),
            is_admin,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: if is_admin {
                crate::models::access_scope::AccessScope::Admin
            } else {
                crate::models::access_scope::AccessScope::default()
            },
            iat_ms: None,
        }
    }

    /// Every repository-scoped age-gate handler must route its authorization
    /// through `authorize_repo_age_gate` (#4238), which is the only place the
    /// `require_repo_write_access` + `require_repo_admin` chain is applied.
    /// String-grep, mirroring `test_repo_config_handlers_require_repo_admin` in
    /// `repositories.rs`, so a future handler on this surface cannot silently
    /// drop the gate — or re-instate the instance-admin-only check the
    /// delegation exists to replace.
    #[test]
    fn repo_scoped_age_gate_handlers_go_through_the_repo_admin_gate() {
        let source = include_str!("age_gate.rs");
        for handler in [
            "get_repo_age_gate",
            "update_repo_age_gate",
            "list_repo_reviews",
            "get_repo_review",
            "decide_repo_review",
        ] {
            let marker = format!("fn {}(", handler);
            let start = source
                .find(&marker)
                .unwrap_or_else(|| panic!("handler `{}` not found in age_gate.rs", handler));
            let rest = &source[start + marker.len()..];
            let end = rest.find("\n}\n").map_or(rest.len(), |e| e + 2);
            let body = &rest[..end];
            assert!(
                body.contains("authorize_repo_age_gate("),
                "handler `{}` does not call `authorize_repo_age_gate` (#4238). Every \
                 repository-scoped age-gate route must resolve its authority through \
                 that one chain, so the tenant gate and the repository `admin` action \
                 cannot be forgotten on a new route.",
                handler
            );
        }
    }

    #[test]
    fn routers_build_admin_and_repo_config_routes() {
        let _admin = admin_router();
        let _repo = repo_config_routes();
        let _reviews = repo_review_routes();
    }

    #[test]
    fn require_auth_accepts_present_auth_and_rejects_missing() {
        let present = auth(false);
        let accepted = require_auth(Some(present.clone())).expect("auth should pass through");
        assert_eq!(accepted.user_id, present.user_id);
        assert!(require_auth(None).is_err());
    }

    #[test]
    fn parse_status_filter_splits_and_trims() {
        assert_eq!(
            parse_status_filter("approved, rejected"),
            Some(vec!["approved".to_string(), "rejected".to_string()])
        );
    }

    #[test]
    fn parse_status_filter_single_value() {
        assert_eq!(
            parse_status_filter("pending"),
            Some(vec!["pending".to_string()])
        );
    }

    #[test]
    fn parse_status_filter_empty_is_none() {
        assert_eq!(parse_status_filter(""), None);
        assert_eq!(parse_status_filter("  , ,"), None);
    }

    #[test]
    fn require_remote_repo_for_age_gate_rejects_local() {
        assert!(require_remote_repo_for_age_gate(&RepositoryType::Local).is_err());
        assert!(require_remote_repo_for_age_gate(&RepositoryType::Remote).is_ok());
    }

    /// Build an `AgeGateReview` fixture for the pure detail/mapping tests.
    fn sample_review(name: &str, version: &str, status: &str) -> AgeGateReview {
        let now = Utc::now();
        AgeGateReview {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            package_name: name.to_string(),
            package_version: version.to_string(),
            upstream_published_at: None,
            status: status.to_string(),
            requested_at: now,
            reviewed_by: None,
            reviewed_at: None,
            review_reason: None,
            request_count: 1,
            last_requested_at: now,
            repository_key: None,
            basis_mode: None,
            basis_upstream_fingerprint: None,
            reviewed_by_username: None,
            reviewed_by_is_service_account: None,
            instance_locked: false,
            gate: Some("age".to_string()),
            justification: None,
            requested_by: None,
            requested_by_username: None,
            expires_at: None,
            basis_digest: None,
            basis_refusal: None,
        }
    }

    #[test]
    fn both_mounts_build_without_a_route_collision() {
        // a duplicate path+method panics at router construction, so this is a startup check
        let _admin = admin_router();
        let _exceptions = exceptions_router();
    }

    #[test]
    fn each_mount_keeps_its_own_gate_default() {
        // The legacy Age Gate page sends no `gate` and renders an age-specific
        // view. If an omitted value meant "every gate" there, scan and
        // curation rows would appear in it the moment those gates start
        // blocking: an existing page changing because a different feature
        // shipped.
        assert_eq!(
            resolve_gates(None, DefaultGates::AgeOnly).as_deref(),
            Some(&["age".to_string()][..])
        );
        assert_eq!(
            resolve_gates(None, DefaultGates::All),
            None,
            "the unified queue defaults to every gate"
        );
        // An explicit value wins on either mount, so the age-gate page can
        // still ask for something else and the queue can narrow.
        assert_eq!(
            resolve_gates(Some("scan,curation"), DefaultGates::AgeOnly).as_deref(),
            Some(&["scan".to_string(), "curation".to_string()][..])
        );
        // A blank or comma-only value is not an explicit choice.
        assert_eq!(
            resolve_gates(Some(" , "), DefaultGates::AgeOnly).as_deref(),
            Some(&["age".to_string()][..])
        );
    }

    #[tokio::test]
    async fn a_narrowed_token_never_wields_security_review() {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = tdh::lazy_pool();
        let mut auth = tdh::make_auth(Uuid::new_v4(), "reviewer");
        auth.scopes = Some(vec!["read:artifacts".to_string()]);
        assert!(matches!(
            require_security_review(&pool, &auth).await,
            Err(AppError::Authorization(_))
        ));
        auth.scopes = None;
        auth.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![Uuid::new_v4()]);
        assert!(matches!(
            require_security_review(&pool, &auth).await,
            Err(AppError::Authorization(_))
        ));
    }

    /// The queue spans every repository, so a repo-restricted admin token is refused too
    #[tokio::test]
    async fn a_repo_restricted_admin_token_cannot_reach_the_queue() {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = tdh::lazy_pool();
        let mut auth = tdh::make_auth(Uuid::new_v4(), "admin");
        auth.is_admin = true;
        assert!(require_security_review(&pool, &auth).await.is_ok());
        auth.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![Uuid::new_v4()]);
        assert!(matches!(
            require_security_review(&pool, &auth).await,
            Err(AppError::Authorization(_))
        ));
    }

    #[test]
    fn a_requester_is_excluded_from_granting_only_off_the_age_gate() {
        let me = Uuid::new_v4();
        assert_eq!(excluded_requester(me, false), Some(me));
        // The age gate keeps its contract: an admin could always approve any age row
        assert_eq!(excluded_requester(me, true), None);
    }

    #[test]
    fn a_scan_approval_names_the_bytes_it_grants() {
        use crate::services::age_gate_service::{GATE_CURATION, GATE_SCAN};
        assert!(require_expected_digest(Some(GATE_SCAN), None).is_err());
        assert!(require_expected_digest(Some(GATE_SCAN), Some("  ")).is_err());
        assert!(require_expected_digest(Some(GATE_SCAN), Some("sha256:aa")).is_ok());
        assert!(require_expected_digest(Some(GATE_CURATION), None).is_ok());
        assert!(require_expected_digest(None, None).is_ok());
    }

    #[test]
    fn resolve_expiry_defaults_to_ninety_days() {
        let now = Utc::now();
        let at = resolve_expiry(None, false, now).expect("default is valid");
        assert_eq!(
            at,
            Some(now + chrono::Duration::days(i64::from(DEFAULT_EXPIRY_DAYS)))
        );
    }

    #[test]
    fn resolve_expiry_honours_explicit_window_and_never() {
        let now = Utc::now();
        assert_eq!(
            resolve_expiry(Some(7), false, now).expect("7 days is valid"),
            Some(now + chrono::Duration::days(7))
        );
        assert_eq!(
            resolve_expiry(None, true, now).expect("never is valid"),
            None,
            "never_expires means no instant at all, not a far-future one"
        );
    }

    #[test]
    fn a_grant_requires_a_non_blank_reason() {
        assert!(require_grant_reason(None).is_err());
        assert!(require_grant_reason(Some("")).is_err());
        assert!(require_grant_reason(Some("   ")).is_err());
        // Trimmed on the way through, so the audit row never stores padding.
        assert_eq!(
            require_grant_reason(Some("  vendor confirmed the release  ")).unwrap(),
            "vendor confirmed the release"
        );
    }

    #[test]
    fn resolve_expiry_rejects_contradictions_and_out_of_range() {
        let now = Utc::now();
        // Saying both is ambiguous, so it is refused rather than one silently
        // winning.
        assert!(resolve_expiry(Some(30), true, now).is_err());
        assert!(resolve_expiry(Some(0), false, now).is_err());
        assert!(resolve_expiry(Some(3651), false, now).is_err());
        assert!(resolve_expiry(Some(3650), false, now).is_ok());
    }

    #[test]
    fn review_to_response_derives_origin_from_justification() {
        let attempted = review_to_response(sample_review("react", "18.0.0", "pending"));
        assert_eq!(
            attempted.origin, "attempted",
            "a row nobody justified is demand signal, not a request"
        );

        let mut justified = sample_review("react", "18.0.0", "pending");
        justified.justification = Some("needed for the build".to_string());
        let requested = review_to_response(justified);
        assert_eq!(requested.origin, "requested");
        assert_eq!(
            requested.justification.as_deref(),
            Some("needed for the build")
        );
    }

    #[test]
    fn build_review_audit_details_records_the_acceptance_window() {
        let mut review = sample_review("react", "18.0.0", "approved");
        let until = Utc::now();
        review.expires_at = Some(until);
        review.gate = Some("scan".to_string());
        let details = build_review_audit_details(&review, Some("accepted"));
        assert_eq!(details["expires_at"], serde_json::json!(until));
        assert_eq!(
            details["gate"], "scan",
            "an auditor tells a scan exception from an age approval"
        );

        // Permanent acceptance is recorded as an explicit null, so the audit
        // record distinguishes "forever" from "field not written".
        let permanent = sample_review("react", "18.0.0", "approved");
        assert!(build_review_audit_details(&permanent, None)["expires_at"].is_null());
    }

    #[test]
    fn build_review_audit_details_includes_fields() {
        let review = sample_review("react", "18.0.0", "pending");
        let details = build_review_audit_details(&review, Some("looks safe"));
        assert_eq!(details["package"], "react");
        assert_eq!(details["version"], "18.0.0");
        assert_eq!(details["reason"], "looks safe");
    }

    #[test]
    fn build_reopen_audit_details_includes_previous_status() {
        let review = sample_review("left-pad", "1.3.0", "pending");
        let details = build_reopen_audit_details(&review, "approved", Some("turned out bad"));
        assert_eq!(details["package"], "left-pad");
        assert_eq!(details["version"], "1.3.0");
        assert_eq!(details["previous_status"], "approved");
        assert_eq!(details["reason"], "turned out bad");
    }

    #[test]
    fn review_to_response_maps_fields_and_default_key() {
        let resp = review_to_response(sample_review("lodash", "4.0.0", "pending"));
        assert_eq!(resp.repository_key, "");
        assert_eq!(resp.package_name, "lodash");
        assert_eq!(resp.status, "pending");
    }

    /// #4238: the reviewer's identity survives the row -> response mapping, and
    /// an unreviewed row carries no identity at all.
    #[test]
    fn review_to_response_carries_reviewer_identity() {
        let mut review = sample_review("left-pad", "1.3.0", "approved");
        let reviewer = Uuid::new_v4();
        review.reviewed_by = Some(reviewer);
        review.reviewed_by_username = Some("ci-approver".to_string());
        review.reviewed_by_is_service_account = Some(true);
        let resp = review_to_response(review);
        assert_eq!(resp.reviewed_by, Some(reviewer));
        assert_eq!(resp.reviewed_by_username.as_deref(), Some("ci-approver"));
        assert_eq!(resp.reviewed_by_is_service_account, Some(true));

        let pending = review_to_response(sample_review("left-pad", "1.3.0", "pending"));
        assert!(pending.reviewed_by_username.is_none());
        assert!(pending.reviewed_by_is_service_account.is_none());
    }

    /// Each decision keeps its own audit action after the three handlers were
    /// collapsed onto one dispatcher — a mix-up here would silently mislabel
    /// every age-gate event in the audit trail.
    #[test]
    fn review_decision_maps_to_its_audit_action() {
        for (decision, expected) in [
            (ReviewDecision::Approve, AuditAction::AgeGateApproved),
            (ReviewDecision::Reject, AuditAction::AgeGateRejected),
            (ReviewDecision::Reopen, AuditAction::AgeGateReopened),
        ] {
            assert_eq!(decision.audit_action().as_str(), expected.as_str());
        }
    }

    // -----------------------------------------------------------------------
    // #2264 low-sev disclosure: GET /repositories/{key}/age-gate needs an
    // administrative grant — the repository `admin` action or instance admin
    // since #4238, in parity with the PUT. Previously any authenticated caller
    // with the "read" scope could read gate posture for any repository.
    // DB-backed: skips without DATABASE_URL; the CI coverage job runs these
    // against Postgres. The external-vantage twin lives in
    // tests/security_regression_tests.rs.
    // -----------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;

    fn config_app(state: SharedState, caller: AuthExtension) -> axum::Router {
        tdh::router_with_auth(repo_config_routes(), state, caller)
    }

    /// The exact pre-fix caller: an authenticated API token carrying only the
    /// "read" scope, which passed the old `require_scope("read")` gate.
    fn read_scope_token() -> AuthExtension {
        AuthExtension {
            is_api_token: true,
            scopes: Some(vec!["read".to_string()]),
            ..auth(false)
        }
    }

    #[tokio::test]
    async fn get_repo_age_gate_read_scope_token_forbidden_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let caller = read_scope_token();
        let caller_id = caller.user_id;
        let (status, body) = tdh::send(
            config_app(state, caller),
            tdh::get(format!("/{key}/age-gate")),
        )
        .await;
        // #5458: the caller holds no grant on this private repository, so the
        // refusal is the unknown-key 404, not a 403 that confirms the key.
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        let body = String::from_utf8_lossy(&body).to_string();
        assert!(
            !body.contains("min_age_days") && !body.contains("enabled"),
            "the refusal body must not leak gate config: {body}"
        );
        tdh::cleanup(&pool, repo_id, caller_id).await;
    }

    #[tokio::test]
    async fn get_repo_age_gate_non_admin_user_forbidden_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // Non-admin session user with unrestricted repo access: repo-access
        // bits must not grant config reads either.
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let caller = auth(false);
        let caller_id = caller.user_id;
        let (status, _body) = tdh::send(
            config_app(state, caller),
            tdh::get(format!("/{key}/age-gate")),
        )
        .await;
        // #5458: no grant on this private repository, so the unknown-key 404.
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        tdh::cleanup(&pool, repo_id, caller_id).await;
    }

    #[tokio::test]
    async fn get_repo_age_gate_admin_ok_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let caller = auth(true);
        let caller_id = caller.user_id;
        let (status, body) = tdh::send(
            config_app(state, caller),
            tdh::get(format!("/{key}/age-gate")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let cfg: AgeGateConfigResponse = serde_json::from_slice(&body).expect("valid config body");
        assert_eq!(cfg.repository_key, key);
        // Column defaults from migration 146: disabled, 7-day threshold.
        assert!(!cfg.enabled);
        assert_eq!(cfg.min_age_days, 7);
        tdh::cleanup(&pool, repo_id, caller_id).await;
    }

    /// Enabling the gate on a (format, mode) pair the server cannot enforce
    /// is rejected up front — recording an operator's intent every seam then
    /// fails closed on (or silently ignores) is the #2930 false-assurance
    /// gap. Go has no trustworthy publish-time resolver, so only `first_seen`
    /// is accepted; disabling is always allowed.
    #[tokio::test]
    async fn put_repo_age_gate_rejects_unenforceable_format_mode_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "go").await;
        let storage = dir.to_string_lossy().to_string();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), &storage);
        let state = tdh::build_state_with_proxy_and_age_gate(pool.clone(), &storage, proxy);
        let caller = auth(true);
        let caller_id = caller.user_id;

        let put = |body: serde_json::Value| {
            tdh::put_json(
                format!("/{key}/age-gate"),
                bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
            )
        };

        let (status, _body) = tdh::send(
            config_app(state.clone(), caller.clone()),
            put(serde_json::json!({
                "enabled": true, "min_age_days": 30, "mode": "upstream_publish_time"
            })),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "go has no publish-time resolver: enabling that mode must be rejected"
        );

        let (status, body) = tdh::send(
            config_app(state.clone(), caller.clone()),
            put(serde_json::json!({
                "enabled": true, "min_age_days": 30, "mode": "first_seen"
            })),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let cfg: AgeGateConfigResponse = serde_json::from_slice(&body).expect("valid config body");
        assert!(cfg.enabled);
        assert_eq!(cfg.mode, "first_seen");

        // Disabling is always allowed, whatever mode rides along.
        let (status, _body) = tdh::send(
            config_app(state, caller),
            put(serde_json::json!({
                "enabled": false, "min_age_days": 30, "mode": "upstream_publish_time"
            })),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);

        tdh::cleanup(&pool, repo_id, caller_id).await;
    }

    // -----------------------------------------------------------------------
    // #4238: repository-scoped operation of the age gate.
    //
    // The gate is configured per repository but could only be OPERATED by an
    // instance admin. These cover the delegated path: who now gets in, who
    // still does not, that a grant held through a GROUP behaves exactly like a
    // direct one, and that a repository admin's authority stops at its own
    // repository. DB-backed: they skip without DATABASE_URL (CI's coverage job
    // runs them against Postgres).
    // -----------------------------------------------------------------------

    /// The repository-scoped review router under a caller, with the age-gate
    /// service wired on (the reviews routes need it; `repo_config_routes` does
    /// not).
    fn review_app(state: SharedState, caller: AuthExtension) -> axum::Router {
        tdh::router_with_auth(repo_review_routes(), state, caller)
    }

    /// State carrying an `AgeGateService`, which the review routes require.
    fn gated_state(pool: sqlx::PgPool, dir: &std::path::Path) -> SharedState {
        let storage = dir.to_string_lossy().to_string();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), &storage);
        tdh::build_state_with_proxy_and_age_gate(pool, &storage, proxy)
    }

    /// Insert one pending review for `repo_id` and return its id.
    async fn seed_review(pool: &sqlx::PgPool, repo_id: Uuid, package: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO age_gate_reviews \
             (repository_id, package_name, package_version, status) \
             VALUES ($1, $2, '1.0.0', 'pending') RETURNING id",
        )
        .bind(repo_id)
        .bind(package)
        .fetch_one(pool)
        .await
        .expect("seed age gate review")
    }

    fn put_config(key: &str, enabled: bool) -> axum::http::Request<axum::body::Body> {
        let body = serde_json::json!({
            "enabled": enabled, "min_age_days": 30, "mode": "first_seen"
        });
        tdh::put_json(
            format!("/{key}/age-gate"),
            bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
        )
    }

    /// A repository admin — the fine-grained `repository:admin` action, no
    /// instance admin bit — can read AND write its own repository's gate
    /// posture. This is the exact call that returned 403 before #4238.
    #[tokio::test]
    async fn repo_admin_operates_own_age_gate_config_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);

        let (status, body) = tdh::send(
            config_app(state.clone(), caller.clone()),
            tdh::get(format!("/{key}/age-gate")),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a repository admin must be able to READ its own gate posture"
        );
        let cfg: AgeGateConfigResponse = serde_json::from_slice(&body).expect("valid config body");
        assert!(!cfg.enabled);

        let (status, body) = tdh::send(config_app(state, caller), put_config(&key, true)).await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a repository admin must be able to ENABLE its own gate"
        );
        let cfg: AgeGateConfigResponse = serde_json::from_slice(&body).expect("valid config body");
        assert!(cfg.enabled);
        assert_eq!(cfg.mode, "first_seen");

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// Operating the gate is repository CONFIGURATION, not publishing: a
    /// member holding only `write` is still refused. This is the line
    /// `require_repo_admin` draws for every other configuration subresource
    /// (#2603 area 3), and #4238 must not lower it.
    #[tokio::test]
    async fn repo_write_member_cannot_operate_age_gate_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        // Tenant membership plus an explicit write grant — everything except
        // the `admin` action.
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        tdh::grant_repo_actions(&pool, repo_id, user_id, &["read", "write"]).await;
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);

        for req in [tdh::get(format!("/{key}/age-gate")), put_config(&key, true)] {
            let (status, body) = tdh::send(config_app(state.clone(), caller.clone()), req).await;
            assert_eq!(
                status,
                axum::http::StatusCode::FORBIDDEN,
                "`write` must not confer gate operation"
            );
            let body = String::from_utf8_lossy(&body).to_string();
            assert!(
                !body.contains("min_age_days"),
                "403 body must not leak gate config: {body}"
            );
        }

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// A grant held through a GROUP the principal belongs to is resolved by
    /// the same `check_permission` path as a direct grant, so delegating
    /// repository administration to a team works exactly like delegating it to
    /// a person — the case #4238 is actually about. The principal here is a
    /// SERVICE ACCOUNT, which is what a CI approval flow presents.
    #[tokio::test]
    async fn group_granted_repo_admin_operates_age_gate_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (sa_id, sa_name) = tdh::create_service_account(&pool).await;
        let (group_id, _group_name) = tdh::create_group(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(sa_id)
            .bind(group_id)
            .execute(&pool)
            .await
            .expect("add service account to group");
        // The `admin` action is granted to the GROUP, never to the principal.
        tdh::grant_permission(&pool, "group", group_id, "repository", repo_id, &["admin"]).await;

        let state = gated_state(pool.clone(), &dir);
        let caller = AuthExtension {
            is_service_account: true,
            ..tdh::make_auth(sa_id, &sa_name)
        };

        let (status, _body) = tdh::send(config_app(state, caller), put_config(&key, true)).await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a group-held `admin` grant must operate the gate like a direct one"
        );

        let _ = sqlx::query("DELETE FROM user_group_members WHERE group_id = $1")
            .bind(group_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, sa_id).await;
        let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, sa_id).await;
    }

    /// The repository-scoped queue lists ONLY its own repository's reviews,
    /// ignores a `repository_key` supplied in the query string, and answers
    /// 404 (not 403) for a review id belonging to a repository the caller does
    /// not administer — so it cannot be used to probe ids elsewhere.
    #[tokio::test]
    async fn repo_scoped_review_queue_is_confined_to_its_repository_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (mine_id, mine_key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let (other_id, other_key, other_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, mine_id, user_id).await;
        let my_review = seed_review(&pool, mine_id, "left-pad").await;
        let other_review = seed_review(&pool, other_id, "lodash").await;

        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);

        // Widening the query string must not widen the result.
        let (status, body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!(
                "/{mine_key}/age-gate/reviews?repository_key={other_key}"
            )),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        // The response types are Serialize-only, so assert over the JSON the
        // client actually receives.
        let list: serde_json::Value = serde_json::from_slice(&body).expect("valid review list");
        assert_eq!(
            list["pagination"]["total"], 1,
            "queue must be one repository wide"
        );
        assert_eq!(list["items"][0]["id"], my_review.to_string());
        assert_eq!(list["items"][0]["repository_key"], mine_key.as_str());

        // Its own review is readable.
        let (status, _body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!("/{mine_key}/age-gate/reviews/{my_review}")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);

        // Another repository's review id is existence-hidden.
        let (status, _body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!("/{mine_key}/age-gate/reviews/{other_review}")),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::NOT_FOUND,
            "a cross-repository review id must be 404, not 403"
        );

        // And it cannot be acted on through the caller's own repository.
        let (status, _body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::post(
                format!("/{mine_key}/age-gate/reviews/{other_review}/approve"),
                "application/json",
                bytes::Bytes::from_static(b"{}"),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(
            review_status(&pool, other_review).await,
            "pending",
            "the refused cross-repository approve must not have touched the review"
        );

        // The other repository itself is refused outright: no grant there,
        // so the unknown-key 404 (#5458).
        let (status, _body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!("/{other_key}/age-gate/reviews")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);

        tdh::cleanup(&pool, mine_id, user_id).await;
        tdh::cleanup_member_repo(&pool, other_id, &other_dir).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// Approving through the repository-scoped route records WHO approved:
    /// the decision comes back naming the principal and saying whether it is a
    /// machine identity, instead of a bare id (#4238).
    #[tokio::test]
    async fn repo_admin_approval_records_the_approving_principal_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (sa_id, sa_name) = tdh::create_service_account(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, sa_id).await;
        let review_id = seed_review(&pool, repo_id, "left-pad").await;

        let state = gated_state(pool.clone(), &dir);
        let caller = AuthExtension {
            is_service_account: true,
            ..tdh::make_auth(sa_id, &sa_name)
        };

        let (status, body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::post(
                format!("/{key}/age-gate/reviews/{review_id}/approve"),
                "application/json",
                bytes::Bytes::from_static(br#"{"reason":"vetted by the owning team"}"#),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_slice(&body).expect("valid review");
        assert_eq!(resp["status"], "approved");
        assert_eq!(resp["reviewed_by"], sa_id.to_string());
        assert_eq!(
            resp["reviewed_by_username"],
            sa_name.as_str(),
            "the approval must name the principal that made it"
        );
        assert_eq!(
            resp["reviewed_by_is_service_account"], true,
            "a machine identity must be distinguishable from a person"
        );
        // And the decision reaches the audit trail under the age-gate action.
        assert_eq!(
            tdh::audit_count_eventually(&pool, repo_id, AuditAction::AgeGateApproved.as_str(), 1)
                .await,
            1
        );

        // The other two decisions go through the same typed `{decision}`
        // segment, and each lands as its own state and audit action.
        for (decision, status, action) in [
            ("reopen", "pending", AuditAction::AgeGateReopened),
            ("reject", "rejected", AuditAction::AgeGateRejected),
        ] {
            let (code, body) = tdh::send(
                review_app(state.clone(), caller.clone()),
                tdh::post(
                    format!("/{key}/age-gate/reviews/{review_id}/{decision}"),
                    "application/json",
                    bytes::Bytes::from_static(b"{}"),
                ),
            )
            .await;
            assert_eq!(code, axum::http::StatusCode::OK, "{decision}");
            let resp: serde_json::Value = serde_json::from_slice(&body).expect("valid review");
            assert_eq!(resp["status"], status, "{decision}");
            assert_eq!(
                tdh::audit_count_eventually(&pool, repo_id, action.as_str(), 1).await,
                1,
                "{decision} must be audited as its own action"
            );
        }

        // An unknown decision is refused by the extractor and changes nothing.
        let (code, _body) = tdh::send(
            review_app(state, caller),
            tdh::post(
                format!("/{key}/age-gate/reviews/{review_id}/promote"),
                "application/json",
                bytes::Bytes::from_static(b"{}"),
            ),
        )
        .await;
        assert_eq!(code, axum::http::StatusCode::BAD_REQUEST);
        let still: String = sqlx::query_scalar("SELECT status FROM age_gate_reviews WHERE id = $1")
            .bind(review_id)
            .fetch_one(&pool)
            .await
            .expect("read review status");
        assert_eq!(
            still, "rejected",
            "an unknown decision must not move the review"
        );

        tdh::cleanup(&pool, repo_id, sa_id).await;
        tdh::cleanup_user(&pool, sa_id).await;
    }
    // -----------------------------------------------------------------------
    // #4238 review follow-ups: token scopes, cross-repository tokens, virtual
    // keys, and the instance-admin lock on decisions and policy.
    // -----------------------------------------------------------------------

    async fn review_status(pool: &sqlx::PgPool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM age_gate_reviews WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read review status")
    }

    fn decide(key: &str, id: Uuid, decision: &str) -> axum::http::Request<axum::body::Body> {
        tdh::post(
            format!("/{key}/age-gate/reviews/{id}/{decision}"),
            "application/json",
            bytes::Bytes::from_static(b"{}"),
        )
    }

    fn put_policy(
        key: &str,
        enabled: bool,
        min_age_days: i32,
        mode: &str,
    ) -> axum::http::Request<axum::body::Body> {
        let body = serde_json::json!({
            "enabled": enabled, "min_age_days": min_age_days, "mode": mode
        });
        tdh::put_json(
            format!("/{key}/age-gate"),
            bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
        )
    }

    /// An API token for `user` carrying exactly `scopes`.
    fn token(user: Uuid, name: &str, scopes: &[&str]) -> AuthExtension {
        AuthExtension {
            is_api_token: true,
            scopes: Some(scopes.iter().map(|s| s.to_string()).collect()),
            ..tdh::make_auth(user, name)
        }
    }

    /// The newest `REPOSITORY_UPDATED` details recorded for `repo_id`.
    async fn latest_repository_update(pool: &sqlx::PgPool, repo_id: Uuid) -> serde_json::Value {
        for _ in 0..40 {
            let details: Option<serde_json::Value> = sqlx::query_scalar(
                "SELECT details FROM audit_log \
                 WHERE resource_id = $1 AND action = 'REPOSITORY_UPDATED' \
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(repo_id)
            .fetch_optional(pool)
            .await
            .expect("read audit row")
            .flatten();
            if let Some(details) = details {
                return details;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("no REPOSITORY_UPDATED audit row for {repo_id}");
    }

    /// A repository admin's own grant does not stretch a narrow token: a
    /// read-only or publish-only token is refused on the decision and policy
    /// routes, which need `write:repositories`.
    #[tokio::test]
    async fn a_repo_admins_narrow_tokens_cannot_decide_or_set_policy_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let review_id = seed_review(&pool, repo_id, "left-pad").await;
        let state = gated_state(pool.clone(), &dir);

        for scopes in [&["read:repositories"][..], &["write:artifacts"][..]] {
            let caller = token(user_id, &username, scopes);
            let (status, _) = tdh::send(
                review_app(state.clone(), caller.clone()),
                decide(&key, review_id, "approve"),
            )
            .await;
            assert_eq!(
                status,
                axum::http::StatusCode::FORBIDDEN,
                "decide with {scopes:?}"
            );
            let (status, _) = tdh::send(
                config_app(state.clone(), caller),
                put_policy(&key, true, 30, "first_seen"),
            )
            .await;
            assert_eq!(
                status,
                axum::http::StatusCode::FORBIDDEN,
                "PUT with {scopes:?}"
            );
        }
        assert_eq!(review_status(&pool, review_id).await, "pending");

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// The repository-scoped queue is the repository's AGE gate. A scan or
    /// curation exception in the same table is a security reviewer's call, so
    /// a repository admin can neither list, read nor decide one.
    #[tokio::test]
    async fn a_repo_admin_cannot_reach_another_gates_exception_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let scan_id: Uuid = sqlx::query_scalar(
            "INSERT INTO age_gate_reviews \
             (gate, repository_id, package_name, package_version, status) \
             VALUES ('scan', $1, 'left-pad', '1.0.0', 'pending') RETURNING id",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("seed scan exception");
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);

        let (status, body) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!("/{key}/age-gate/reviews?gate=scan")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["pagination"]["total"], 0, "`gate` must not widen it");

        let (status, _) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!("/{key}/age-gate/reviews/{scan_id}")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);

        let (status, _) = tdh::send(
            review_app(state.clone(), caller),
            decide(&key, scan_id, "approve"),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(review_status(&pool, scan_id).await, "pending");

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// `/exceptions` sits behind plain auth, so the in-handler capability check is the only gate
    #[tokio::test]
    async fn the_exceptions_mount_needs_security_review_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let scan_id: Uuid = sqlx::query_scalar(
            "INSERT INTO age_gate_reviews \
             (gate, repository_id, package_name, package_version, status, basis_digest) \
             VALUES ('scan', $1, 'left-pad', '1.0.0', 'pending', 'sha256:aaa') RETURNING id",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("seed scan exception");
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);
        let app = || tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller.clone());
        let body = || bytes::Bytes::from_static(br#"{"reason":"decided in a test"}"#);
        let approve_body = || {
            bytes::Bytes::from_static(
                br#"{"reason":"decided in a test","expected_digest":"sha256:aaa"}"#,
            )
        };

        for req in [
            tdh::get(format!("/reviews?repository_key={key}")),
            tdh::get(format!("/reviews/{scan_id}")),
            tdh::post(
                format!("/reviews/{scan_id}/approve"),
                "application/json",
                approve_body(),
            ),
            tdh::post(
                format!("/reviews/{scan_id}/reject"),
                "application/json",
                body(),
            ),
            tdh::post(
                format!("/reviews/{scan_id}/reopen"),
                "application/json",
                body(),
            ),
        ] {
            let (status, _) = tdh::send(app(), req).await;
            assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        }
        assert_eq!(review_status(&pool, scan_id).await, "pending");

        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id, repository_id) \
             SELECT $1, id, NULL FROM roles WHERE name = 'security-reviewer'",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("grant security-reviewer");

        let (status, list) =
            tdh::send(app(), tdh::get(format!("/reviews?repository_key={key}"))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
        assert_eq!(
            list["pagination"]["total"], 1,
            "an omitted gate lists every gate here"
        );
        assert_eq!(list["items"][0]["gate"], "scan");

        // Separation of duties: the reviewer who asked for it cannot grant it
        sqlx::query(
            "UPDATE age_gate_reviews SET requested_by = $2, requesters = ARRAY[$2], \
             justification = 'mine' WHERE id = $1",
        )
        .bind(scan_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("file as the reviewer");
        let (status, _) = tdh::send(
            app(),
            tdh::post(
                format!("/reviews/{scan_id}/approve"),
                "application/json",
                approve_body(),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(review_status(&pool, scan_id).await, "pending");
        sqlx::query(
            "UPDATE age_gate_reviews SET requested_by = NULL, requesters = '{}' WHERE id = $1",
        )
        .bind(scan_id)
        .execute(&pool)
        .await
        .expect("clear requester");

        let (status, _) = tdh::send(
            app(),
            tdh::post(
                format!("/reviews/{scan_id}/approve"),
                "application/json",
                approve_body(),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(review_status(&pool, scan_id).await, "approved");

        let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// A requester who is not a reviewer sees their own requests and nothing else
    #[tokio::test]
    async fn a_requester_reads_only_their_own_requests_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (other_id, _) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let seed = |package: &'static str, requester: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO age_gate_reviews \
                     (gate, repository_id, package_name, package_version, status, \
                      justification, requested_by) \
                     VALUES ('curation', $1, $2, '*', 'pending', 'needed', $3) RETURNING id",
                )
                .bind(repo_id)
                .bind(package)
                .bind(requester)
                .fetch_one(&pool)
                .await
                .expect("seed request")
            }
        };
        tdh::grant_repo_role(&pool, repo_id, user_id, "reader").await;
        let mine = seed("left-pad", user_id).await;
        let theirs = seed("right-pad", other_id).await;
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);
        let app = || tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller.clone());

        let (status, list) =
            tdh::send(app(), tdh::get(format!("/requests?repository_key={key}"))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
        assert_eq!(list["pagination"]["total"], 1);
        assert_eq!(list["items"][0]["id"], mine.to_string());
        assert_eq!(list["items"][0]["status"], "pending");

        let (status, _) = tdh::send(app(), tdh::get(format!("/requests/{mine}"))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let (status, _) = tdh::send(app(), tdh::get(format!("/requests/{theirs}"))).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        // The reviewer queue itself stays closed to them
        let (status, _) = tdh::send(app(), tdh::get(format!("/reviews/{mine}"))).await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, other_id).await;
    }

    /// A request is listed and read back only while its requester can still
    /// read the repository, and an anonymous caller reaches none of it
    #[tokio::test]
    async fn requests_follow_the_requesters_current_read_access_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_role(&pool, repo_id, user_id, "reader").await;
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);
        let app = || tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller.clone());
        let total = |body: &[u8]| -> serde_json::Value {
            serde_json::from_slice::<serde_json::Value>(body).unwrap()["pagination"]["total"]
                .clone()
        };

        let (status, filed) = tdh::send(
            app(),
            tdh::post(
                "/requests".to_string(),
                "application/json",
                file_request_body(&key, "left-pad", "filed while I could read it"),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let id = serde_json::from_slice::<serde_json::Value>(&filed).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (status, list) = tdh::send(app(), tdh::get("/requests".to_string())).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(total(&list), 1, "positive control");
        let (status, _) = tdh::send(app(), tdh::get(format!("/requests/{id}"))).await;
        assert_eq!(status, axum::http::StatusCode::OK, "positive control");

        sqlx::query("DELETE FROM role_assignments WHERE user_id = $1 AND repository_id = $2")
            .bind(user_id)
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("revoke read");

        for uri in [
            "/requests".to_string(),
            format!("/requests?repository_key={key}"),
        ] {
            let (status, list) = tdh::send(app(), tdh::get(uri.clone())).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{uri}");
            assert_eq!(total(&list), 0, "{uri} after losing read access");
        }
        let (status, body) = tdh::send(app(), tdh::get(format!("/requests/{id}"))).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        let body = String::from_utf8_lossy(&body).to_string();
        assert!(!body.contains("left-pad"), "{body}");
        let (status, _) = tdh::send(app(), tdh::get(format!("/requests/{}", Uuid::new_v4()))).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);

        let anon = || tdh::router_anon(exceptions_router(), state.clone());
        for req in [
            tdh::get("/requests".to_string()),
            tdh::get(format!("/requests/{id}")),
            tdh::post(
                "/requests".to_string(),
                "application/json",
                file_request_body(&key, "right-pad", "anonymous"),
            ),
        ] {
            let (status, _) = tdh::send(anon(), req).await;
            assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        }

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// Filing a request writes a row, so a read-only token cannot, while a
    /// write token and a session can
    #[tokio::test]
    async fn filing_a_request_needs_a_write_scope_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("make the repository public");
        let state = gated_state(pool.clone(), &dir);
        let file = |caller: AuthExtension, package: &'static str| {
            let app = tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller);
            let body = file_request_body(&key, package, "needed for the build");
            async move {
                tdh::send(
                    app,
                    tdh::post("/requests".to_string(), "application/json", body),
                )
                .await
                .0
            }
        };
        let rows = || {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM age_gate_reviews WHERE repository_id = $1",
                )
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count requests")
            }
        };

        let read_only = token(user_id, &username, &["read:repositories", "read:artifacts"]);
        assert_eq!(
            file(read_only, "left-pad").await,
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(rows().await, 0, "a refused request writes nothing");

        let write = token(user_id, &username, &["write:repositories"]);
        assert_eq!(file(write, "left-pad").await, axum::http::StatusCode::OK);
        let session = tdh::make_auth(user_id, &username);
        assert_eq!(file(session, "right-pad").await, axum::http::StatusCode::OK);
        assert_eq!(rows().await, 2);

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    fn file_request_body(key: &str, package: &str, why: &str) -> bytes::Bytes {
        bytes::Bytes::from(
            serde_json::json!({
                "repository_key": key,
                "gate": "curation",
                "package_name": package,
                "justification": why,
            })
            .to_string(),
        )
    }

    /// `requested_by` names only the latest requester, so a reviewer who asked
    /// first could grant it once someone else asked too
    #[tokio::test]
    async fn a_co_requester_cannot_grant_the_exception_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (reviewer_id, reviewer) = tdh::create_user(&pool).await;
        let (other_id, other) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("make the repository public");
        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id, repository_id) \
             SELECT $1, id, NULL FROM roles WHERE name = 'security-reviewer'",
        )
        .bind(reviewer_id)
        .execute(&pool)
        .await
        .expect("grant security-reviewer");
        let state = gated_state(pool.clone(), &dir);
        let app = |caller: AuthExtension| {
            tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller)
        };
        let as_reviewer = tdh::make_auth(reviewer_id, &reviewer);
        let as_other = tdh::make_auth(other_id, &other);

        let (status, first) = tdh::send(
            app(as_reviewer.clone()),
            tdh::post(
                "/requests".to_string(),
                "application/json",
                file_request_body(&key, "left-pad", "the reviewer needs it"),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let id: serde_json::Value = serde_json::from_slice(&first).unwrap();
        let id = id["id"].as_str().unwrap().to_string();
        let (status, _) = tdh::send(
            app(as_other),
            tdh::post(
                "/requests".to_string(),
                "application/json",
                file_request_body(&key, "left-pad", "so does someone else"),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);

        let (status, _) = tdh::send(
            app(as_reviewer),
            tdh::post(
                format!("/reviews/{id}/approve"),
                "application/json",
                bytes::Bytes::from_static(br#"{"reason":"granting my own ask"}"#),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(review_status(&pool, id.parse().unwrap()).await, "pending");

        let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
            .bind(reviewer_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, reviewer_id).await;
        tdh::cleanup_user(&pool, reviewer_id).await;
        tdh::cleanup_user(&pool, other_id).await;
    }

    /// Asking for a package someone was already granted answers with the row,
    /// but not with the first requester's name and reason
    #[tokio::test]
    async fn a_request_on_a_granted_row_hides_the_first_requester_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (first_id, first) = tdh::create_user(&pool).await;
        let (later_id, later) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("make the repository public");
        let state = gated_state(pool.clone(), &dir);
        let app = |caller: AuthExtension| {
            tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller)
        };

        let (status, body) = tdh::send(
            app(tdh::make_auth(first_id, &first)),
            tdh::post(
                "/requests".to_string(),
                "application/json",
                file_request_body(&key, "left-pad", "private reason of the first requester"),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["requested_by_username"], first.as_str());
        sqlx::query("UPDATE age_gate_reviews SET status = 'approved' WHERE id = $1")
            .bind(body["id"].as_str().unwrap().parse::<Uuid>().unwrap())
            .execute(&pool)
            .await
            .expect("grant it");

        let (status, body) = tdh::send(
            app(tdh::make_auth(later_id, &later)),
            tdh::post(
                "/requests".to_string(),
                "application/json",
                file_request_body(&key, "left-pad", "me too"),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["status"], "approved");
        assert!(body["requested_by"].is_null(), "{body}");
        assert!(body["requested_by_username"].is_null(), "{body}");
        assert!(body["justification"].is_null(), "{body}");

        tdh::cleanup(&pool, repo_id, first_id).await;
        tdh::cleanup_user(&pool, first_id).await;
        tdh::cleanup_user(&pool, later_id).await;
    }

    /// A scan request filed before any refusal has no digest to bind, so it
    /// cannot be granted until the gate records one
    #[tokio::test]
    async fn a_scan_request_without_a_digest_cannot_be_granted_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO age_gate_reviews \
             (gate, repository_id, package_name, package_version, status, justification) \
             VALUES ('scan', $1, 'left-pad', '1.0.0', 'pending', 'needed') RETURNING id",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("seed scan request");
        let state = gated_state(pool.clone(), &dir);
        let caller = AuthExtension {
            user_id,
            username,
            ..auth(true)
        };
        let app = || tdh::router_with_auth_ext(exceptions_router(), state.clone(), caller.clone());
        let approve = |body: &'static str| {
            tdh::post(
                format!("/reviews/{id}/approve"),
                "application/json",
                bytes::Bytes::from_static(body.as_bytes()),
            )
        };

        let (status, _) = tdh::send(
            app(),
            approve(r#"{"reason":"decided in a test","expected_digest":"sha256:aaa"}"#),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
        assert_eq!(review_status(&pool, id).await, "pending");

        sqlx::query("UPDATE age_gate_reviews SET basis_digest = 'sha256:aaa' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("a refusal recorded the digest");
        let (status, _) = tdh::send(app(), approve(r#"{"reason":"decided in a test"}"#)).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "a scan approval must name the bytes it grants"
        );
        assert_eq!(review_status(&pool, id).await, "pending");
        let (status, _) = tdh::send(
            app(),
            approve(r#"{"reason":"decided in a test","expected_digest":"sha256:aaa"}"#),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(review_status(&pool, id).await, "approved");

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// The reviewer read the findings for one digest, the row now decides
    /// other bytes: the approval answers 409 and grants nothing
    #[tokio::test]
    async fn a_scan_approval_for_bytes_the_row_no_longer_decides_is_refused_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO age_gate_reviews \
             (gate, repository_id, package_name, package_version, status, basis_digest, basis_refusal) \
             VALUES ('scan', $1, 'left-pad', '1.0.0', 'pending', 'sha256:d2', 'blocked') RETURNING id",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("seed scan row");
        let state = gated_state(pool.clone(), &dir);
        let caller = AuthExtension {
            user_id,
            username,
            ..auth(true)
        };
        let app = tdh::router_with_auth_ext(exceptions_router(), state, caller);
        let (status, body) = tdh::send(
            app,
            tdh::post(
                format!("/reviews/{id}/approve"),
                "application/json",
                bytes::Bytes::from_static(
                    br#"{"reason":"the moderate CVE is fine","expected_digest":"sha256:d1"}"#,
                ),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(String::from_utf8_lossy(&body).contains("re-review"));
        assert_eq!(review_status(&pool, id).await, "pending");

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// A token restricted to repository A is refused on repository B even
    /// when the user administers both: the token's ceiling, not the user's
    /// grants, bounds what it can reach.
    #[tokio::test]
    async fn a_token_restricted_to_one_repo_cannot_reach_another_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_a, key_a, dir_a) = tdh::create_repo(&pool, "remote", "npm").await;
        let (repo_b, key_b, dir_b) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_a, user_id).await;
        tdh::grant_repo_admin(&pool, repo_b, user_id).await;
        let review_b = seed_review(&pool, repo_b, "left-pad").await;
        let state = gated_state(pool.clone(), &dir_a);
        let caller = AuthExtension {
            allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(vec![repo_a]),
            ..token(
                user_id,
                &username,
                &["read:repositories", "write:repositories"],
            )
        };

        let (status, _) = tdh::send(
            config_app(state.clone(), caller.clone()),
            tdh::get(format!("/{key_a}/age-gate")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "positive control on A");
        let (status, _) = tdh::send(
            config_app(state.clone(), caller.clone()),
            tdh::get(format!("/{key_b}/age-gate")),
        )
        .await;
        // #5458: B is outside the token's scope, so the token cannot read it
        // and the refusal is the unknown-key 404.
        assert_eq!(
            status,
            axum::http::StatusCode::NOT_FOUND,
            "config read on B"
        );
        let (status, _) = tdh::send(
            review_app(state, caller),
            decide(&key_b, review_b, "approve"),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "decide on B");
        assert_eq!(review_status(&pool, review_b).await, "pending");

        tdh::cleanup(&pool, repo_a, user_id).await;
        tdh::cleanup_member_repo(&pool, repo_b, &dir_b).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// A member's review is not reachable through the virtual repository
    /// that aggregates it: the review belongs to the member, so the virtual
    /// key's scope does not contain it.
    #[tokio::test]
    async fn a_members_review_is_not_reachable_through_a_virtual_key_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (virtual_id, virtual_key, dir) = tdh::create_repo(&pool, "virtual", "npm").await;
        let (member_id, _member_key, member_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::link_virtual_member(&pool, virtual_id, member_id, 1).await;
        tdh::grant_repo_admin(&pool, virtual_id, user_id).await;
        let review_id = seed_review(&pool, member_id, "left-pad").await;
        let state = gated_state(pool.clone(), &dir);
        let caller = tdh::make_auth(user_id, &username);

        let (status, _) = tdh::send(
            review_app(state.clone(), caller.clone()),
            tdh::get(format!("/{virtual_key}/age-gate/reviews/{review_id}")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        let (status, _) = tdh::send(
            review_app(state, caller),
            decide(&virtual_key, review_id, "approve"),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(review_status(&pool, review_id).await, "pending");

        tdh::cleanup_member_repo(&pool, member_id, &member_dir).await;
        tdh::cleanup(&pool, virtual_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    /// An instance admin's decision can be TIGHTENED by a repository admin but
    /// never relaxed (#4238). A rejection cannot be approved or reopened; an
    /// approval can be rejected, and once rejected it stays locked, so the
    /// repository admin cannot tighten-then-relax past the instance admin. A
    /// repository admin's decisions on an unlocked review stay theirs to change.
    #[tokio::test]
    async fn an_instance_admins_review_decision_cannot_be_relaxed_by_a_repo_admin_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let rejected = seed_review(&pool, repo_id, "rejected-pkg").await;
        let approved = seed_review(&pool, repo_id, "approved-pkg").await;
        let own = seed_review(&pool, repo_id, "own-pkg").await;
        let state = gated_state(pool.clone(), &dir);
        // A real row: a decision's `reviewed_by` references `users`.
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let instance = tdh::admin_auth(admin_id, &admin_name);
        let repo_admin = tdh::make_auth(user_id, &username);
        let send = |caller: &AuthExtension, id, decision| {
            tdh::send(
                review_app(state.clone(), caller.clone()),
                decide(&key, id, decision),
            )
        };

        // The instance admin decides through the repository route: the tier is
        // the actor's, not the route's.
        let (status, body) = send(&instance, rejected, "reject").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["instance_locked"], true);
        for decision in ["approve", "reopen"] {
            let (status, _) = send(&repo_admin, rejected, decision).await;
            assert_eq!(
                status,
                axum::http::StatusCode::FORBIDDEN,
                "a repository admin must not {decision} an instance admin's rejection"
            );
        }
        assert_eq!(review_status(&pool, rejected).await, "rejected");

        let (status, _) = send(&instance, approved, "approve").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let (status, _) = send(&repo_admin, approved, "reject").await;
        assert_eq!(status, axum::http::StatusCode::OK, "tightening is allowed");
        let (status, _) = send(&repo_admin, approved, "approve").await;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "tighten-then-relax must not get past the instance admin"
        );

        for (decision, want) in [
            ("reject", "rejected"),
            ("approve", "approved"),
            ("reopen", "pending"),
        ] {
            let (status, _) = send(&repo_admin, own, decision).await;
            assert_eq!(status, axum::http::StatusCode::OK, "own review: {decision}");
            assert_eq!(review_status(&pool, own).await, want);
        }

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, admin_id).await;
    }

    /// A policy an instance admin set can be tightened by a repository admin
    /// but not relaxed, and every change records what it replaced (#4238).
    /// A policy the repository admin set themselves stays theirs to relax,
    /// and that relaxation is flagged in the audit trail.
    #[tokio::test]
    async fn an_instance_set_gate_policy_can_only_be_tightened_by_a_repo_admin_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (locked_id, locked_key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let (own_id, own_key, own_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, locked_id, user_id).await;
        tdh::grant_repo_admin(&pool, own_id, user_id).await;
        let state = gated_state(pool.clone(), &dir);
        // A real row: a decision's `reviewed_by` references `users`.
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let instance = tdh::admin_auth(admin_id, &admin_name);
        let repo_admin = tdh::make_auth(user_id, &username);
        let put = |caller: &AuthExtension, key: &str, enabled, days, mode| {
            tdh::send(
                config_app(state.clone(), caller.clone()),
                put_policy(key, enabled, days, mode),
            )
        };

        let (status, _) = put(&instance, &locked_key, true, 30, "first_seen").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        for (enabled, days, mode) in [
            (false, 30, "first_seen"),
            (true, 10, "first_seen"),
            (true, 30, "upstream_publish_time"),
        ] {
            let (status, _) = put(&repo_admin, &locked_key, enabled, days, mode).await;
            assert_eq!(
                status,
                axum::http::StatusCode::FORBIDDEN,
                "relaxing an instance-set policy: enabled={enabled} days={days} mode={mode}"
            );
        }
        let (status, _) = put(&repo_admin, &locked_key, true, 60, "first_seen").await;
        assert_eq!(status, axum::http::StatusCode::OK, "tightening is allowed");
        let change = &latest_repository_update(&pool, locked_id).await["age_gate_change"];
        assert_eq!(change["previous_min_age_days"], 30);
        assert_eq!(change["actor_tier"], "repository_admin");
        assert_eq!(change["relaxed"], false);
        // Still locked after the tightening: it cannot then be dropped.
        let (status, _) = put(&repo_admin, &locked_key, true, 30, "first_seen").await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);

        let (status, _) = put(&repo_admin, &own_key, true, 30, "first_seen").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let (status, _) = put(&repo_admin, &own_key, false, 30, "first_seen").await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a repo admin's own policy"
        );
        let change = &latest_repository_update(&pool, own_id).await["age_gate_change"];
        assert_eq!(change["previous_enabled"], true);
        assert_eq!(
            change["relaxed"], true,
            "the weakening is visible in the trail"
        );

        tdh::cleanup(&pool, locked_id, user_id).await;
        tdh::cleanup_member_repo(&pool, own_id, &own_dir).await;
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, admin_id).await;
    }

    #[test]
    fn age_gate_change_details_record_what_was_replaced() {
        use crate::services::age_gate_service::AgeGateMode;
        let before = AgeGatePolicy {
            enabled: true,
            min_age_days: 30,
            mode: AgeGateMode::FirstSeen,
        };
        let weaker = AgeGatePolicy {
            min_age_days: 7,
            ..before
        };
        let details = age_gate_change_details(before, weaker, ActorTier::Repository);
        assert!(details.previous_enabled);
        assert_eq!(details.previous_min_age_days, 30);
        assert_eq!(details.previous_mode, "first_seen");
        assert_eq!(details.actor_tier, "repository_admin");
        assert!(details.relaxed);
        let tighter = AgeGatePolicy {
            min_age_days: 60,
            ..before
        };
        let details = age_gate_change_details(before, tighter, ActorTier::Instance);
        assert_eq!(details.actor_tier, "instance_admin");
        assert!(!details.relaxed);
    }
    // -----------------------------------------------------------------------
    // #4238 owner decision: tighten-only, with an explicit hand-back.
    // -----------------------------------------------------------------------

    async fn audit_rows(pool: &sqlx::PgPool, repo_id: Uuid, action: AuditAction) -> i64 {
        tdh::audit_count_eventually(pool, repo_id, action.as_str(), 1).await
    }

    fn put_policy_locking(
        key: &str,
        days: i32,
        lock: bool,
    ) -> axum::http::Request<axum::body::Body> {
        let body = serde_json::json!({
            "enabled": true, "min_age_days": days, "mode": "first_seen", "instance_locked": lock
        });
        tdh::put_json(
            format!("/{key}/age-gate"),
            bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
        )
    }

    /// Only an instance admin can hand a locked policy back, the lock is
    /// visible on the policy read, and setting and releasing it are distinct
    /// audit actions. Once handed back, the repository admin may relax it.
    #[tokio::test]
    async fn an_instance_admin_can_hand_a_locked_policy_back_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let state = gated_state(pool.clone(), &dir);
        let instance = tdh::admin_auth(admin_id, &admin_name);
        let repo_admin = tdh::make_auth(user_id, &username);
        let read_lock = || async {
            let (status, body) = tdh::send(
                config_app(state.clone(), repo_admin.clone()),
                tdh::get(format!("/{key}/age-gate")),
            )
            .await;
            assert_eq!(status, axum::http::StatusCode::OK);
            serde_json::from_slice::<AgeGateConfigResponse>(&body)
                .unwrap()
                .instance_locked
        };

        assert!(!read_lock().await, "an unconfigured policy is unlocked");
        let (status, body) = tdh::send(
            config_app(state.clone(), instance.clone()),
            put_policy(&key, true, 30, "first_seen"),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let cfg: AgeGateConfigResponse = serde_json::from_slice(&body).unwrap();
        assert!(cfg.instance_locked, "an instance write locks by default");
        assert!(read_lock().await, "the read shows the lock");
        assert_eq!(
            audit_rows(&pool, repo_id, AuditAction::AgeGateLockSet).await,
            1
        );

        for lock in [false, true] {
            let (status, _) = tdh::send(
                config_app(state.clone(), repo_admin.clone()),
                put_policy_locking(&key, 30, lock),
            )
            .await;
            assert_eq!(
                status,
                axum::http::StatusCode::FORBIDDEN,
                "a repository admin must not touch the lock (instance_locked={lock})"
            );
        }

        let (status, body) = tdh::send(
            config_app(state.clone(), instance.clone()),
            put_policy_locking(&key, 30, false),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let cfg: AgeGateConfigResponse = serde_json::from_slice(&body).unwrap();
        assert!(!cfg.instance_locked, "handed back");
        assert!(!read_lock().await);
        assert_eq!(
            audit_rows(&pool, repo_id, AuditAction::AgeGateLockReleased).await,
            1
        );

        let (status, _) = tdh::send(
            config_app(state, repo_admin),
            put_policy(&key, false, 30, "first_seen"),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a handed-back policy is the repository admin's to relax"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, admin_id).await;
    }

    /// An instance admin's reopen releases the review lock: a reopened review
    /// is undecided, so the repository's admins may decide it. The lock set
    /// by the rejection and its release are both audited.
    #[tokio::test]
    async fn an_instance_admins_reopen_releases_the_review_lock_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let review_id = seed_review(&pool, repo_id, "reopened-pkg").await;
        let state = gated_state(pool.clone(), &dir);
        let instance = tdh::admin_auth(admin_id, &admin_name);
        let repo_admin = tdh::make_auth(user_id, &username);
        let send = |caller: &AuthExtension, decision| {
            tdh::send(
                review_app(state.clone(), caller.clone()),
                decide(&key, review_id, decision),
            )
        };

        let (status, _) = send(&instance, "reject").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            audit_rows(&pool, repo_id, AuditAction::AgeGateLockSet).await,
            1
        );

        let (status, body) = send(&instance, "reopen").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["instance_locked"], false,
            "a reopened review is undecided"
        );
        assert_eq!(
            audit_rows(&pool, repo_id, AuditAction::AgeGateLockReleased).await,
            1
        );

        let (status, _) = send(&repo_admin, "approve").await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(review_status(&pool, review_id).await, "approved");

        tdh::cleanup(&pool, repo_id, user_id).await;
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, admin_id).await;
    }

    #[test]
    fn a_lock_transition_maps_to_its_own_audit_action() {
        assert_eq!(
            lock_transition_action(false, true).map(|a| a.as_str()),
            Some("AGE_GATE_LOCK_SET")
        );
        assert_eq!(
            lock_transition_action(true, false).map(|a| a.as_str()),
            Some("AGE_GATE_LOCK_RELEASED")
        );
        assert!(lock_transition_action(true, true).is_none());
        assert!(lock_transition_action(false, false).is_none());
    }
}
