//! Auto-promotion rules CRUD and evaluation handlers.
//!
//! Manages rules that automatically promote artifacts from staging repositories
//! to release repositories when all configured policies pass.

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::promotion::{require_token_scope_for_pair, validate_promotion_repos};
use crate::api::handlers::repositories::{require_repo_id_config_visible, require_repo_id_visible};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::promotion::PromotionRule;
use crate::models::security::AcceptedGradeStatus;
use crate::services::promotion_rule_service::{
    CreatePromotionRuleInput, PromotionRuleService, RuleEvaluationResult, UpdatePromotionRuleInput,
};
use crate::services::repository_service::RepositoryService;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", get(list_rules).post(create_rule))
        .route("/:id", get(get_rule).put(update_rule).delete(delete_rule))
        .route("/:id/evaluate", post(evaluate_rule))
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListRulesQuery {
    pub source_repo_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRuleRequest {
    pub name: String,
    pub source_repo_id: Uuid,
    pub target_repo_id: Uuid,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
    // No serde default: omitting `max_cve_severity` leaves it unset (None / SQL
    // NULL) so the rule does NOT impose a CVE-severity gate. Previously this
    // defaulted to Some("medium"), which silently turned every rule (e.g. a
    // staging-hours-only rule) into a "requires a clean, completed scan" rule
    // once promotion_rules became enforced — falsely blocking legitimately
    // unscanned promotions. A CVE bound is now enforced only when the caller
    // explicitly sets one.
    #[serde(default)]
    pub max_cve_severity: Option<String>,
    pub allowed_licenses: Option<Vec<String>>,
    #[serde(default)]
    pub require_signature: bool,
    pub min_staging_hours: Option<i32>,
    pub max_artifact_age_days: Option<i32>,
    pub min_health_score: Option<i32>,
    // Safe default: a request that omits `auto_promote` parses to `false`. This
    // rule governs the auto-flow gate from staging to release, so it must never
    // be silently turned on by an omitted field — auto-promotion is enabled only
    // when the caller explicitly opts in.
    #[serde(default)]
    pub auto_promote: bool,
    /// The weakest grade status of the source repository `min_health_score`
    /// accepts (#4994): `rated` (default: a repository whose scans failed,
    /// cataloged nothing or assessed only in part fails the rule whatever the
    /// score), `incomplete` (only a repository with nothing assessed fails)
    /// or `any` (the score alone decides, the behaviour before 1.12). Not
    /// checked when `min_health_score` is unset.
    #[serde(default)]
    #[schema(default = "rated")]
    pub accepted_grade_status: AcceptedGradeStatus,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRuleRequest {
    pub name: Option<String>,
    pub is_enabled: Option<bool>,
    /// Omit a criterion to keep the stored value, send `null` to remove it
    /// (#7690).
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_double_option"
    )]
    #[schema(value_type = Option<String>)]
    pub max_cve_severity: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_double_option"
    )]
    #[schema(value_type = Option<Vec<String>>)]
    pub allowed_licenses: Option<Option<Vec<String>>>,
    pub require_signature: Option<bool>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_double_option"
    )]
    #[schema(value_type = Option<i32>)]
    pub min_staging_hours: Option<Option<i32>>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_double_option"
    )]
    #[schema(value_type = Option<i32>)]
    pub max_artifact_age_days: Option<Option<i32>>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_double_option"
    )]
    #[schema(value_type = Option<i32>)]
    pub min_health_score: Option<Option<i32>>,
    pub auto_promote: Option<bool>,
    /// See [`CreateRuleRequest::accepted_grade_status`]; omitted leaves it as is.
    #[serde(default)]
    pub accepted_grade_status: Option<AcceptedGradeStatus>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionRuleResponse {
    pub id: Uuid,
    pub name: String,
    pub source_repo_id: Uuid,
    pub target_repo_id: Uuid,
    pub is_enabled: bool,
    pub max_cve_severity: Option<String>,
    pub allowed_licenses: Option<Vec<String>>,
    pub require_signature: bool,
    pub min_staging_hours: Option<i32>,
    pub max_artifact_age_days: Option<i32>,
    pub min_health_score: Option<i32>,
    pub auto_promote: bool,
    /// The weakest grade status of the source repository `min_health_score`
    /// accepts (#4994): `rated` (default: a repository whose scans failed,
    /// cataloged nothing or assessed only in part fails the rule whatever the
    /// score), `incomplete` (only a repository with nothing assessed fails)
    /// or `any` (the score alone decides, the behaviour before 1.12). Not
    /// checked when `min_health_score` is unset.
    pub accepted_grade_status: AcceptedGradeStatus,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionRuleListResponse {
    pub items: Vec<PromotionRuleResponse>,
    pub total: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleEvaluationResponse {
    pub rule_id: Uuid,
    pub rule_name: String,
    pub passed: bool,
    pub violations: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BulkEvaluationResponse {
    pub rule_id: Uuid,
    pub rule_name: String,
    pub total_artifacts: usize,
    pub passed: usize,
    pub failed: usize,
    pub results: Vec<ArtifactEvalEntry>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtifactEvalEntry {
    pub artifact_id: Uuid,
    pub passed: bool,
    pub violations: Vec<String>,
    /// What the rule asks for and could not be checked, such as the license of
    /// an artifact for which none is known. Does not fail the rule.
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

/// Gate for authoring/mutating promotion rules.
///
/// Promotion rules govern the auto-flow gate from staging to release, so only
/// admins may create, update, or delete them. Mirrors the admin gate on direct
/// promotion (`promotion::ensure_promotion_authorized`) and on the approval
/// workflow's approve/reject handlers. Non-admins still keep read and dry-run
/// access (list/get/evaluate).
///
/// Split into a pure helper so the decision is shared by all three mutating
/// handlers and can be unit tested without a DB or storage.
fn ensure_rule_management_authorized(is_admin: bool) -> Result<()> {
    if !is_admin {
        return Err(crate::error::AppError::Authorization(
            "Only admins can manage promotion rules".to_string(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Repository pair
// ---------------------------------------------------------------------------

/// Refuse a pair of repositories no promotion can go between (#7715): what a
/// promotion itself refuses, and a repository paired with itself, which
/// `validate_promotion_repos` lets pass.
async fn require_promotable_pair(
    db: &sqlx::PgPool,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
) -> Result<()> {
    let repo_service = RepositoryService::new(db.clone());
    let source = repo_service.get_by_id(source_repo_id).await?;
    let target = repo_service.get_by_id(target_repo_id).await?;
    if source.id == target.id {
        return Err(AppError::Validation(
            "Source and target must be different repositories".to_string(),
        ));
    }
    validate_promotion_repos(&source, &target)
}

/// The violation every artifact has under a rule stored for a pair that
/// [`require_promotable_pair`] refuses. Why the pair is refused tells the type
/// or format of the target, so only a caller who may read the target sees it.
async fn pair_violation(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    rule: &PromotionRule,
) -> Result<Option<String>> {
    let reason = match require_promotable_pair(db, rule.source_repo_id, rule.target_repo_id).await {
        Ok(()) => return Ok(None),
        Err(AppError::Validation(reason)) => reason,
        Err(e) => return Err(e),
    };
    match require_repo_id_config_visible(db, auth, rule.target_repo_id, "").await {
        Ok(()) => Ok(Some(reason)),
        Err(AppError::NotFound(_)) => Ok(Some(
            "Nothing can be promoted between the repositories of this rule".to_string(),
        )),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Converters
// ---------------------------------------------------------------------------

fn rule_to_response(rule: PromotionRule) -> PromotionRuleResponse {
    PromotionRuleResponse {
        id: rule.id,
        name: rule.name,
        source_repo_id: rule.source_repo_id,
        target_repo_id: rule.target_repo_id,
        is_enabled: rule.is_enabled,
        max_cve_severity: rule.max_cve_severity,
        allowed_licenses: rule.allowed_licenses,
        require_signature: rule.require_signature,
        min_staging_hours: rule.min_staging_hours,
        max_artifact_age_days: rule.max_artifact_age_days,
        min_health_score: rule.min_health_score,
        auto_promote: rule.auto_promote,
        accepted_grade_status: AcceptedGradeStatus::from_db(&rule.accepted_grade_status),
        created_at: rule.created_at,
        updated_at: rule.updated_at,
    }
}

#[allow(dead_code)]
fn eval_to_response(eval: &RuleEvaluationResult) -> RuleEvaluationResponse {
    RuleEvaluationResponse {
        rule_id: eval.rule_id,
        rule_name: eval.rule_name.clone(),
        passed: eval.passed,
        violations: eval.violations.clone(),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// List all promotion rules
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/promotion-rules",
    tag = "promotion",
    params(ListRulesQuery),
    responses(
        (status = 200, description = "List of promotion rules", body = PromotionRuleListResponse),
        (status = 500, description = "Internal server error"),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn list_rules(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListRulesQuery>,
) -> Result<Json<PromotionRuleListResponse>> {
    // Cross-repo authorization (#2443): a rule discloses its source/target repo
    // pairing and gate config. When filtered by `source_repo_id`, gate on that
    // repo's visibility (member/admin/public pass; others get an
    // existence-hiding 404). The unfiltered form is a whole-instance aggregate
    // over every repo, so it is admin-only (mirrors the health dashboard).
    match query.source_repo_id {
        Some(repo_id) => {
            require_repo_id_config_visible(&state.db, &auth, repo_id, "Repository not found")
                .await?
        }
        // A repository-scoped token is refused the unfiltered form (#4273,
        // GHSA-v5vh-rj82-h9p9).
        None => auth.require_unscoped_admin("promotion rules across all repositories")?,
    }
    let service = PromotionRuleService::new(state.db.clone());
    let rules = service.list(query.source_repo_id).await?;
    let items: Vec<PromotionRuleResponse> = rules.into_iter().map(rule_to_response).collect();
    let total = items.len();
    Ok(Json(PromotionRuleListResponse { items, total }))
}

/// Create a promotion rule
#[utoipa::path(
    post,
    path = "",
    context_path = "/api/v1/promotion-rules",
    tag = "promotion",
    request_body = CreateRuleRequest,
    responses(
        (status = 200, description = "Promotion rule created", body = PromotionRuleResponse),
        (status = 400, description = "Validation error, or nothing can be promoted between the two repositories", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 500, description = "Internal server error"),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn create_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<CreateRuleRequest>,
) -> Result<Json<PromotionRuleResponse>> {
    ensure_rule_management_authorized(auth.is_admin)?;
    // A rule (an `auto_promote` one above all) governs promotion between its
    // two repositories, so a restricted token must name both
    // (GHSA-v5vh-rj82-h9p9).
    require_token_scope_for_pair(&auth, body.source_repo_id, body.target_repo_id)?;
    require_promotable_pair(&state.db, body.source_repo_id, body.target_repo_id).await?;
    let service = PromotionRuleService::new(state.db.clone());
    let input = CreatePromotionRuleInput {
        name: body.name,
        source_repo_id: body.source_repo_id,
        target_repo_id: body.target_repo_id,
        is_enabled: body.is_enabled,
        max_cve_severity: body.max_cve_severity,
        allowed_licenses: body.allowed_licenses,
        require_signature: body.require_signature,
        min_staging_hours: body.min_staging_hours,
        max_artifact_age_days: body.max_artifact_age_days,
        min_health_score: body.min_health_score,
        auto_promote: body.auto_promote,
        accepted_grade_status: body.accepted_grade_status,
    };
    let rule = service.create(input).await?;
    Ok(Json(rule_to_response(rule)))
}

/// Get a promotion rule by ID
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/promotion-rules",
    tag = "promotion",
    params(
        ("id" = Uuid, Path, description = "Promotion rule ID"),
    ),
    responses(
        (status = 200, description = "Promotion rule details", body = PromotionRuleResponse),
        (status = 404, description = "Rule not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<PromotionRuleResponse>> {
    let service = PromotionRuleService::new(state.db.clone());
    let rule = service.get(id).await?;
    // Cross-repo authorization (#2443): resolve the rule's source repo and gate
    // before returning it. A caller who cannot see the source repo gets the
    // SAME 404 as a missing rule so the id is not an existence oracle.
    require_repo_id_config_visible(
        &state.db,
        &auth,
        rule.source_repo_id,
        "Promotion rule not found",
    )
    .await?;
    Ok(Json(rule_to_response(rule)))
}

/// Update a promotion rule
#[utoipa::path(
    put,
    path = "/{id}",
    context_path = "/api/v1/promotion-rules",
    tag = "promotion",
    params(
        ("id" = Uuid, Path, description = "Promotion rule ID"),
    ),
    request_body = UpdateRuleRequest,
    responses(
        (status = 200, description = "Promotion rule updated", body = PromotionRuleResponse),
        (status = 404, description = "Rule not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn update_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateRuleRequest>,
) -> Result<Json<PromotionRuleResponse>> {
    ensure_rule_management_authorized(auth.is_admin)?;
    let service = PromotionRuleService::new(state.db.clone());
    let existing = service.get(id).await?;
    require_token_scope_for_pair(&auth, existing.source_repo_id, existing.target_repo_id)?;
    let input = UpdatePromotionRuleInput {
        name: body.name,
        is_enabled: body.is_enabled,
        max_cve_severity: body.max_cve_severity,
        allowed_licenses: body.allowed_licenses,
        require_signature: body.require_signature,
        min_staging_hours: body.min_staging_hours,
        max_artifact_age_days: body.max_artifact_age_days,
        min_health_score: body.min_health_score,
        auto_promote: body.auto_promote,
        accepted_grade_status: body.accepted_grade_status,
    };
    let rule = service.update(id, input).await?;
    Ok(Json(rule_to_response(rule)))
}

/// Delete a promotion rule
#[utoipa::path(
    delete,
    path = "/{id}",
    context_path = "/api/v1/promotion-rules",
    tag = "promotion",
    params(
        ("id" = Uuid, Path, description = "Promotion rule ID"),
    ),
    responses(
        (status = 200, description = "Promotion rule deleted"),
        (status = 404, description = "Rule not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn delete_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    ensure_rule_management_authorized(auth.is_admin)?;
    let service = PromotionRuleService::new(state.db.clone());
    let existing = service.get(id).await?;
    require_token_scope_for_pair(&auth, existing.source_repo_id, existing.target_repo_id)?;
    service.delete(id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// Dry-run evaluate a rule against all artifacts in its source repository
#[utoipa::path(
    post,
    path = "/{id}/evaluate",
    context_path = "/api/v1/promotion-rules",
    tag = "promotion",
    params(
        ("id" = Uuid, Path, description = "Promotion rule ID to evaluate"),
    ),
    responses(
        (status = 200, description = "Evaluation results", body = BulkEvaluationResponse),
        (status = 404, description = "Rule not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn evaluate_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<BulkEvaluationResponse>> {
    let service = PromotionRuleService::new(state.db.clone());
    let rule = service.get(id).await?;

    // Cross-repo authorization (#2443): evaluation enumerates every artifact in
    // the rule's source repo, so gate on that repo's visibility BEFORE the
    // enumeration. Missing rule and hidden source repo return the SAME 404.
    require_repo_id_visible(
        &state.db,
        &auth,
        rule.source_repo_id,
        "Promotion rule not found",
    )
    .await?;

    // A rule from before the pair was checked on create (#7715).
    let pair_violation = pair_violation(&state.db, &auth, &rule).await?;

    // Get all non-deleted artifacts in the source repo
    let artifact_ids: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
        r#"SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false ORDER BY created_at DESC"#,
    )
    .bind(rule.source_repo_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

    let mut entries = Vec::new();
    let mut passed_count = 0;
    let mut failed_count = 0;
    let may_acknowledge = crate::api::handlers::promotion::promoter_may_acknowledge(
        &state.db,
        &auth,
        rule.target_repo_id,
    )
    .await;

    for artifact_id in &artifact_ids {
        let mut eval = service
            .evaluate_artifact(*artifact_id, &rule, may_acknowledge)
            .await?;
        if let Some(violation) = &pair_violation {
            eval.passed = false;
            eval.violations.insert(0, violation.clone());
        }
        if eval.passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        entries.push(ArtifactEvalEntry {
            artifact_id: *artifact_id,
            passed: eval.passed,
            violations: eval.violations,
            warnings: eval.warnings,
        });
    }

    Ok(Json(BulkEvaluationResponse {
        rule_id: rule.id,
        rule_name: rule.name,
        total_artifacts: artifact_ids.len(),
        passed: passed_count,
        failed: failed_count,
        results: entries,
    }))
}

// ---------------------------------------------------------------------------
// OpenAPI doc
// ---------------------------------------------------------------------------

#[derive(OpenApi)]
#[openapi(
    paths(
        list_rules,
        create_rule,
        get_rule,
        update_rule,
        delete_rule,
        evaluate_rule,
    ),
    components(schemas(
        CreateRuleRequest,
        UpdateRuleRequest,
        PromotionRuleResponse,
        PromotionRuleListResponse,
        RuleEvaluationResponse,
        BulkEvaluationResponse,
        ArtifactEvalEntry,
        AcceptedGradeStatus,
    )),
    tags((name = "promotion", description = "Staging-to-release artifact promotion"))
)]
pub struct PromotionRulesApiDoc;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_rule_request_deserialization_minimal() {
        let json = r#"{
            "name": "staging-to-prod",
            "source_repo_id": "00000000-0000-0000-0000-000000000001",
            "target_repo_id": "00000000-0000-0000-0000-000000000002"
        }"#;
        let req: CreateRuleRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, "staging-to-prod");
        assert!(req.is_enabled);
        // Safe default: an omitted `auto_promote` must parse to false so a rule
        // is never silently created with auto-promotion enabled.
        assert!(!req.auto_promote);
        // Omitting max_cve_severity leaves it unset so the rule imposes no CVE
        // gate (a staging-hours-only rule must not silently require a scan).
        assert!(req.max_cve_severity.is_none());
        assert!(!req.require_signature);
        assert!(req.allowed_licenses.is_none());
        assert!(req.min_staging_hours.is_none());
        assert!(req.max_artifact_age_days.is_none());
        assert!(req.min_health_score.is_none());
    }

    #[test]
    fn test_create_rule_request_deserialization_full() {
        let json = r#"{
            "name": "strict-gate",
            "source_repo_id": "00000000-0000-0000-0000-000000000001",
            "target_repo_id": "00000000-0000-0000-0000-000000000002",
            "is_enabled": false,
            "max_cve_severity": "high",
            "allowed_licenses": ["MIT", "Apache-2.0"],
            "require_signature": true,
            "min_staging_hours": 48,
            "max_artifact_age_days": 90,
            "min_health_score": 80,
            "auto_promote": false
        }"#;
        let req: CreateRuleRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, "strict-gate");
        assert!(!req.is_enabled);
        assert_eq!(req.max_cve_severity, Some("high".to_string()));
        assert_eq!(
            req.allowed_licenses,
            Some(vec!["MIT".to_string(), "Apache-2.0".to_string()])
        );
        assert!(req.require_signature);
        assert_eq!(req.min_staging_hours, Some(48));
        assert_eq!(req.max_artifact_age_days, Some(90));
        assert_eq!(req.min_health_score, Some(80));
        assert!(!req.auto_promote);
    }

    #[test]
    fn test_update_rule_request_partial() {
        let json = r#"{"name": "renamed-rule", "is_enabled": false}"#;
        let req: UpdateRuleRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, Some("renamed-rule".to_string()));
        assert_eq!(req.is_enabled, Some(false));
        assert!(req.max_cve_severity.is_none());
        assert!(req.require_signature.is_none());
    }

    #[test]
    fn test_update_rule_request_empty() {
        let json = r#"{}"#;
        let req: UpdateRuleRequest = serde_json::from_str(json).unwrap();
        assert!(req.name.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.auto_promote.is_none());
    }

    /// #7690: an update keeps the criteria it leaves out, removes those it
    /// sends as `null` and sets the others.
    #[tokio::test]
    async fn test_update_rule_null_removes_a_criterion_db_7690() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (admin, aname) = tdh::create_user(&pool).await;
        let (src, _sk, _sd) = tdh::create_repo(&pool, "staging", "generic").await;
        let (tgt, _tk, _td) = tdh::create_repo(&pool, "local", "generic").await;
        let rule = seed_rule(&pool, src, tgt).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let criteria = serde_json::json!({
            "max_cve_severity": "high",
            "allowed_licenses": ["MIT"],
            "min_staging_hours": 48,
            "max_artifact_age_days": 30,
            "min_health_score": 70,
        });
        let criteria = criteria.as_object().unwrap();
        let nulls: serde_json::Map<String, serde_json::Value> = criteria
            .keys()
            .map(|field| (field.clone(), serde_json::Value::Null))
            .collect();

        let mut answers = Vec::new();
        for body in [
            serde_json::Value::Object(criteria.clone()),
            serde_json::json!({ "is_enabled": true }),
            nulls.clone().into(),
        ] {
            let updated = super::update_rule(
                State(state.clone()),
                Extension(tdh::admin_auth(admin, &aname)),
                Path(rule),
                Json(serde_json::from_value(body).unwrap()),
            )
            .await
            .expect("update rule")
            .0;
            let mut updated = serde_json::to_value(updated).unwrap();
            let updated = updated.as_object_mut().unwrap();
            updated.retain(|field, _| criteria.contains_key(field));
            answers.push(updated.clone());
        }
        let _ = sqlx::query("DELETE FROM promotion_rules WHERE id = $1")
            .bind(rule)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, src, admin).await;
        tdh::cleanup(&pool, tgt, admin).await;

        assert_eq!(&answers[0], criteria, "a value: set");
        assert_eq!(&answers[1], criteria, "left out: kept");
        assert_eq!(answers[2], nulls, "null: removed");
    }

    #[test]
    fn test_promotion_rule_response_serialization() {
        let resp = PromotionRuleResponse {
            id: Uuid::nil(),
            name: "test-rule".to_string(),
            source_repo_id: Uuid::nil(),
            target_repo_id: Uuid::nil(),
            is_enabled: true,
            max_cve_severity: Some("high".to_string()),
            allowed_licenses: Some(vec!["MIT".to_string()]),
            require_signature: false,
            min_staging_hours: Some(24),
            max_artifact_age_days: None,
            min_health_score: Some(75),
            auto_promote: true,
            accepted_grade_status: AcceptedGradeStatus::Rated,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "test-rule");
        assert_eq!(json["max_cve_severity"], "high");
        assert_eq!(json["min_staging_hours"], 24);
        assert!(json["max_artifact_age_days"].is_null());
    }

    #[test]
    fn test_promotion_rule_response_all_fields_present() {
        let resp = PromotionRuleResponse {
            id: Uuid::nil(),
            name: "contract-test".to_string(),
            source_repo_id: Uuid::nil(),
            target_repo_id: Uuid::nil(),
            is_enabled: true,
            max_cve_severity: None,
            allowed_licenses: None,
            require_signature: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            min_health_score: None,
            auto_promote: true,
            accepted_grade_status: AcceptedGradeStatus::Rated,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        for field in [
            "id",
            "name",
            "source_repo_id",
            "target_repo_id",
            "is_enabled",
            "max_cve_severity",
            "allowed_licenses",
            "require_signature",
            "min_staging_hours",
            "max_artifact_age_days",
            "min_health_score",
            "auto_promote",
            "accepted_grade_status",
            "created_at",
            "updated_at",
        ] {
            assert!(
                json.get(field).is_some(),
                "Missing field '{}' in PromotionRuleResponse JSON",
                field
            );
        }
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 15, "PromotionRuleResponse should have 15 fields");
    }

    #[test]
    fn test_list_response_serialization() {
        let resp = PromotionRuleListResponse {
            items: vec![],
            total: 0,
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["total"], 0);
        assert!(json["items"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_rule_evaluation_response_serialization() {
        let resp = RuleEvaluationResponse {
            rule_id: Uuid::nil(),
            rule_name: "test".to_string(),
            passed: false,
            violations: vec!["CVE threshold exceeded".to_string()],
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["passed"], false);
        assert_eq!(json["violations"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_bulk_evaluation_response_serialization() {
        let resp = BulkEvaluationResponse {
            rule_id: Uuid::nil(),
            rule_name: "gate".to_string(),
            total_artifacts: 3,
            passed: 2,
            failed: 1,
            results: vec![
                ArtifactEvalEntry {
                    artifact_id: Uuid::nil(),
                    passed: true,
                    violations: vec![],
                    warnings: vec![],
                },
                ArtifactEvalEntry {
                    artifact_id: Uuid::nil(),
                    passed: false,
                    violations: vec!["too old".to_string()],
                    warnings: vec![],
                },
            ],
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["total_artifacts"], 3);
        assert_eq!(json["passed"], 2);
        assert_eq!(json["failed"], 1);
        assert_eq!(json["results"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn test_rule_to_response_mapping() {
        let rule = PromotionRule {
            id: Uuid::nil(),
            name: "test".to_string(),
            source_repo_id: Uuid::nil(),
            target_repo_id: Uuid::nil(),
            is_enabled: true,
            max_cve_severity: Some("medium".to_string()),
            allowed_licenses: None,
            require_signature: false,
            min_staging_hours: Some(12),
            max_artifact_age_days: None,
            min_health_score: None,
            auto_promote: true,
            accepted_grade_status: "rated".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let resp = rule_to_response(rule);
        assert_eq!(resp.name, "test");
        assert_eq!(resp.min_staging_hours, Some(12));
        assert!(resp.is_enabled);
    }

    #[test]
    fn test_eval_to_response_mapping() {
        let eval = RuleEvaluationResult {
            rule_id: Uuid::nil(),
            rule_name: "eval-test".to_string(),
            passed: false,
            violations: vec!["v1".to_string(), "v2".to_string()],
            warnings: vec![],
        };
        let resp = eval_to_response(&eval);
        assert_eq!(resp.rule_name, "eval-test");
        assert!(!resp.passed);
        assert_eq!(resp.violations.len(), 2);
    }

    #[test]
    fn test_ensure_rule_management_authorized_admin_ok() {
        assert!(ensure_rule_management_authorized(true).is_ok());
    }

    #[test]
    fn test_ensure_rule_management_authorized_non_admin_denied() {
        let err = ensure_rule_management_authorized(false).unwrap_err();
        // Non-admin rule management is an authorization failure (HTTP 403),
        // matching the direct-promotion and approve/reject admin gates.
        assert!(matches!(err, crate::error::AppError::Authorization(_)));
        assert!(err.to_string().contains("admin"));
    }

    // ----------------------------------------------------------------------
    // #2443 cross-repo authorization for list_rules / get_rule / evaluate_rule
    // ----------------------------------------------------------------------

    #[cfg(test)]
    async fn seed_rule(pool: &sqlx::PgPool, source: Uuid, target: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO promotion_rules (name, source_repo_id, target_repo_id) \
             VALUES ('r2443', $1, $2) RETURNING id",
        )
        .bind(source)
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("seed rule")
    }

    // get_rule: a caller who cannot see the source repo gets the SAME 404 as a
    // missing rule; a member of the source repo gets 200.
    #[tokio::test]
    async fn test_get_rule_authz_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::error::AppError;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (src, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (tgt, _tk, _td) = tdh::create_repo(&pool, "local", "rpm").await;
        let rule = seed_rule(&pool, src, tgt).await;
        let (member, mname) = tdh::create_user(&pool).await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, src, member).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let denied = super::get_rule(
            State(state.clone()),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(rule),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member of source repo must 404: {denied:?}"
        );

        let seen = super::get_rule(
            State(state),
            Extension(tdh::make_auth(member, &mname)),
            Path(rule),
        )
        .await;
        assert!(
            seen.is_ok(),
            "member of source repo must see rule: {seen:?}"
        );

        tdh::cleanup(&pool, src, member).await;
        tdh::cleanup(&pool, tgt, outsider).await;
    }

    // evaluate_rule: gate runs BEFORE artifact enumeration — non-member 404.
    #[tokio::test]
    async fn test_evaluate_rule_non_member_404_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::error::AppError;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (src, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (tgt, _tk, _td) = tdh::create_repo(&pool, "local", "rpm").await;
        let rule = seed_rule(&pool, src, tgt).await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let denied = super::evaluate_rule(
            State(state),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(rule),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member must 404 before enumeration: {denied:?}"
        );
        tdh::cleanup(&pool, src, outsider).await;
        tdh::cleanup(&pool, tgt, outsider).await;
    }

    // list_rules: unfiltered aggregate is admin-only (403 for non-admin, 200 for
    // admin); the per-source-repo filter admits a member.
    #[tokio::test]
    async fn test_list_rules_aggregate_admin_only_and_filter_member_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::error::AppError;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (src, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (tgt, _tk, _td) = tdh::create_repo(&pool, "local", "rpm").await;
        let _rule = seed_rule(&pool, src, tgt).await;
        let (member, mname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, src, member).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // Unfiltered aggregate: non-admin 403.
        let denied = super::list_rules(
            State(state.clone()),
            Extension(tdh::make_auth(member, &mname)),
            Query(ListRulesQuery {
                source_repo_id: None,
            }),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "unfiltered list must be admin-only: {denied:?}"
        );

        // Unfiltered aggregate: admin 200.
        let admin_ok = super::list_rules(
            State(state.clone()),
            Extension(tdh::admin_auth(member, &mname)),
            Query(ListRulesQuery {
                source_repo_id: None,
            }),
        )
        .await;
        assert!(admin_ok.is_ok(), "admin sees the aggregate: {admin_ok:?}");

        // Filtered by the member's source repo: 200.
        let member_ok = super::list_rules(
            State(state),
            Extension(tdh::make_auth(member, &mname)),
            Query(ListRulesQuery {
                source_repo_id: Some(src),
            }),
        )
        .await;
        assert!(
            member_ok.is_ok(),
            "member sees rules of their source repo: {member_ok:?}"
        );

        tdh::cleanup(&pool, src, member).await;
        tdh::cleanup(&pool, tgt, member).await;
    }

    // GHSA-v5vh-rj82-h9p9: an admin token restricted to an unrelated
    // repository must not create, edit, delete or list rules for a pair
    // outside its allowlist; an unscoped admin and an allowlisted token can.
    #[tokio::test]
    async fn test_rule_management_honours_token_allowlist_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::error::AppError;
        use crate::models::access_scope::AccessScope;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (src, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (tgt, _tk, _td) = tdh::create_repo(&pool, "local", "rpm").await;
        let (other, _ok, _od) = tdh::create_repo(&pool, "local", "rpm").await;
        let rule = seed_rule(&pool, src, tgt).await;
        // The column defaults to true; start from false so a refused update
        // that set it would show.
        sqlx::query("UPDATE promotion_rules SET auto_promote = false WHERE id = $1")
            .bind(rule)
            .execute(&pool)
            .await
            .expect("reset auto_promote");
        let (admin, aname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let token = |allowed: Vec<Uuid>| {
            let mut auth = tdh::make_auth(admin, &aname);
            auth.is_admin = true;
            auth.is_api_token = true;
            auth.scopes = Some(vec!["admin".to_string()]);
            auth.allowed_repo_ids = AccessScope::Restricted(allowed);
            auth
        };
        let create_body = || {
            serde_json::from_value::<CreateRuleRequest>(serde_json::json!({
                "name": "v5vh-rule",
                "source_repo_id": src,
                "target_repo_id": tgt,
                "auto_promote": true,
            }))
            .expect("create body")
        };
        let update_body = || {
            serde_json::from_value::<UpdateRuleRequest>(serde_json::json!({ "auto_promote": true }))
                .expect("update body")
        };

        let created = super::create_rule(
            State(state.clone()),
            Extension(token(vec![other])),
            Json(create_body()),
        )
        .await;
        let updated = super::update_rule(
            State(state.clone()),
            Extension(token(vec![other])),
            Path(rule),
            Json(update_body()),
        )
        .await;
        let deleted = super::delete_rule(
            State(state.clone()),
            Extension(token(vec![other])),
            Path(rule),
        )
        .await;
        let listed = super::list_rules(
            State(state.clone()),
            Extension(token(vec![other])),
            Query(ListRulesQuery {
                source_repo_id: None,
            }),
        )
        .await;
        let auto: bool =
            sqlx::query_scalar("SELECT auto_promote FROM promotion_rules WHERE id = $1")
                .bind(rule)
                .fetch_one(&pool)
                .await
                .expect("rule survives");
        let allowed = super::update_rule(
            State(state.clone()),
            Extension(token(vec![src, tgt])),
            Path(rule),
            Json(update_body()),
        )
        .await;

        let _ = sqlx::query("DELETE FROM promotion_rules WHERE source_repo_id = $1")
            .bind(src)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, src, admin).await;
        tdh::cleanup(&pool, tgt, admin).await;
        tdh::cleanup(&pool, other, admin).await;

        let denial =
            |r: &std::result::Result<(), AppError>| matches!(r, Err(AppError::Authorization(_)));
        assert!(denial(&created.map(|_| ())), "create outside the allowlist");
        assert!(denial(&updated.map(|_| ())), "update outside the allowlist");
        assert!(denial(&deleted.map(|_| ())), "delete outside the allowlist");
        assert!(
            denial(&listed.map(|_| ())),
            "unfiltered list with a scoped token"
        );
        assert!(!auto, "a refused update must not change the rule");
        assert!(allowed.is_ok(), "allowlisted update: {:?}", allowed.err());
    }

    fn create_body(source: Uuid, target: Uuid) -> CreateRuleRequest {
        serde_json::from_value(serde_json::json!({
            "name": "r7715",
            "source_repo_id": source,
            "target_repo_id": target,
        }))
        .expect("create body")
    }

    /// #7715: a rule is created only for a pair a promotion accepts. Any other
    /// pair answers 400, an unknown repository 404, and nothing is stored.
    #[tokio::test]
    async fn test_create_rule_refuses_a_pair_without_promotion_db_7715() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (admin, aname) = tdh::create_user(&pool).await;
        let (local, _, _d1) = tdh::create_repo(&pool, "local", "npm").await;
        let (release, _, _d2) = tdh::create_repo(&pool, "local", "npm").await;
        let (staging, _, _d3) = tdh::create_repo(&pool, "staging", "npm").await;
        let (remote, _, _d4) = tdh::create_repo(&pool, "remote", "npm").await;
        let (group, _, _d5) = tdh::create_repo(&pool, "virtual", "npm").await;
        let (generic, _, _d6) = tdh::create_repo(&pool, "local", "generic").await;
        let repos = vec![local, release, staging, remote, group, generic];
        let state = tdh::build_state(pool.clone(), "/tmp");
        let create = |source: Uuid, target: Uuid| {
            super::create_rule(
                State(state.clone()),
                Extension(tdh::admin_auth(admin, &aname)),
                Json(create_body(source, target)),
            )
        };

        let mut refused = Vec::new();
        for (what, source, target) in [
            ("another format", local, generic),
            ("the same repository", local, local),
            ("a remote source", remote, release),
            ("a virtual source", group, release),
            ("a staging target", local, staging),
            ("a remote target", local, remote),
        ] {
            refused.push((what, create(source, target).await));
        }
        let unknown = create(local, Uuid::new_v4()).await;
        let stored: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM promotion_rules WHERE source_repo_id = ANY($1)",
        )
        .bind(&repos)
        .fetch_one(&pool)
        .await
        .expect("count rules");
        let from_local = create(local, release).await;
        let from_staging = create(staging, release).await;
        let _ = sqlx::query("DELETE FROM promotion_rules WHERE source_repo_id = ANY($1)")
            .bind(&repos)
            .execute(&pool)
            .await;
        for repo in repos {
            tdh::cleanup(&pool, repo, admin).await;
        }

        for (what, answer) in refused {
            assert!(
                matches!(answer, Err(AppError::Validation(_))),
                "{what}: {answer:?}"
            );
        }
        assert!(matches!(unknown, Err(AppError::NotFound(_))), "{unknown:?}");
        assert_eq!(stored, 0, "a refused create stores nothing");
        assert!(from_local.is_ok(), "local to local: {from_local:?}");
        assert!(from_staging.is_ok(), "staging to local: {from_staging:?}");
    }

    /// #7715: a rule already stored for such a pair loads, fails every
    /// artifact when evaluated, and can be edited and deleted. The reason
    /// names the formats only to a caller who can read the target.
    #[tokio::test]
    async fn test_a_stored_rule_for_an_impossible_pair_fails_db_7715() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (admin, aname) = tdh::create_user(&pool).await;
        let (member, mname) = tdh::create_user(&pool).await;
        let (src, _, _sd) = tdh::create_repo(&pool, "local", "npm").await;
        let (tgt, _, _td) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET visibility = 'private' WHERE id = $1")
            .bind(tgt)
            .execute(&pool)
            .await
            .expect("make the target private");
        tdh::grant_repo_access(&pool, src, member).await;
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, 'p7715/1.0', 'p7715', '1.0', 1, repeat('a', 64), \
             'application/octet-stream', 'p7715')",
        )
        .bind(src)
        .execute(&pool)
        .await
        .expect("seed artifact");
        let rule = seed_rule(&pool, src, tgt).await;
        // No criterion, so that only the pair can fail the rule.
        sqlx::query("UPDATE promotion_rules SET max_cve_severity = NULL WHERE id = $1")
            .bind(rule)
            .execute(&pool)
            .await
            .expect("clear the criterion");
        let state = tdh::build_state(pool.clone(), "/tmp");
        let evaluate = |auth: AuthExtension| {
            super::evaluate_rule(State(state.clone()), Extension(auth), Path(rule))
        };

        let by_admin = evaluate(tdh::admin_auth(admin, &aname)).await;
        let by_member = evaluate(tdh::make_auth(member, &mname)).await;
        let loaded = super::get_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(rule),
        )
        .await;
        let edited = super::update_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(rule),
            Json(serde_json::from_value(serde_json::json!({ "is_enabled": false })).unwrap()),
        )
        .await;
        let deleted = super::delete_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(rule),
        )
        .await;
        let _ = sqlx::query("DELETE FROM promotion_rules WHERE id = $1")
            .bind(rule)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, src, member).await;
        tdh::cleanup(&pool, tgt, admin).await;

        let by_admin = by_admin.expect("evaluate as admin").0;
        assert_eq!((by_admin.passed, by_admin.failed), (0, 1));
        assert!(!by_admin.results[0].passed);
        assert!(
            by_admin.results[0].violations[0].contains("format mismatch"),
            "{:?}",
            by_admin.results[0].violations
        );
        let by_member = by_member.expect("evaluate as a member of the source").0;
        assert_eq!((by_member.passed, by_member.failed), (0, 1));
        assert!(
            !format!("{:?}", by_member.results[0].violations).contains("Generic"),
            "the target's format is hidden: {:?}",
            by_member.results[0].violations
        );
        assert!(loaded.is_ok(), "{loaded:?}");
        assert!(!edited.expect("edit an old rule").0.is_enabled);
        assert!(deleted.is_ok(), "{deleted:?}");
    }
}
