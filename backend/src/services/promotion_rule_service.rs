//! Promotion rule service.
//!
//! Manages auto-promotion rules and evaluates artifacts against rule criteria
//! to determine if they can be automatically promoted from staging to release.

use std::future::Future;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::promotion::PromotionRule;
use crate::models::security::AcceptedGradeStatus;
use crate::services::scan_state::{ScanState, ScanStateRow, SCAN_STATE_SQL};

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePromotionRuleInput {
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
    #[serde(default)]
    pub accepted_grade_status: AcceptedGradeStatus,
}

/// For the criteria, `None` keeps the stored value and `Some(None)` removes it
/// (#7690).
#[derive(Debug, Clone)]
pub struct UpdatePromotionRuleInput {
    pub name: Option<String>,
    pub is_enabled: Option<bool>,
    pub max_cve_severity: Option<Option<String>>,
    pub allowed_licenses: Option<Option<Vec<String>>>,
    pub require_signature: Option<bool>,
    pub min_staging_hours: Option<Option<i32>>,
    pub max_artifact_age_days: Option<Option<i32>>,
    pub min_health_score: Option<Option<i32>>,
    pub auto_promote: Option<bool>,
    pub accepted_grade_status: Option<AcceptedGradeStatus>,
}

/// Result of evaluating a single artifact against a single rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleEvaluationResult {
    pub rule_id: Uuid,
    pub rule_name: String,
    pub passed: bool,
    pub violations: Vec<String>,
    /// What the rule asks for and could not be checked. Does not fail the rule.
    pub warnings: Vec<String>,
}

/// Result of an auto-promotion attempt for one rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoPromotionResult {
    pub rule_id: Uuid,
    pub rule_name: String,
    pub artifact_id: Uuid,
    /// Whether the artifact was actually promoted by the caller's promote
    /// callback. False when the rule's criteria failed or the promotion was
    /// refused by another gate.
    pub promoted: bool,
    pub target_repo_id: Uuid,
    /// Criteria the rule found unmet; empty when the rule passed.
    pub violations: Vec<String>,
    /// See [`RuleEvaluationResult::warnings`].
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Pure evaluation helpers (no DB access, testable in isolation)
// ---------------------------------------------------------------------------

/// Decide whether a CVE-severity rule should block auto-promotion based purely
/// on the artifact's [`ScanState`], when no completed scan exists.
///
/// A rule with `max_cve_severity` set requires the artifact to be scanned, so
/// this fails CLOSED: a genuinely-unscanned artifact (never scanned, mid-scan,
/// or a crashed scanner -- see [`ScanState::is_unscanned`]) is a VIOLATION and
/// must not be auto-promoted. This mirrors `block_unscanned` on the manual
/// (policy) path. `Completed` and `NotApplicable` never reach this function via
/// the unscanned branch in practice, but are handled defensively as passes so
/// the deny-by-default applies ONLY to genuinely-unscanned artifacts.
pub(crate) fn check_scan_state_for_cve_rule(state: ScanState) -> Option<String> {
    if ak_gates::scan::cve_rule_blocks_on_scan_state(state) {
        Some(format!(
            "Artifact has no completed security scan (scan state: {}); \
             a CVE severity rule requires a completed scan before auto-promotion",
            state.reason_token()
        ))
    } else {
        None
    }
}

/// Whether a `max_cve_severity` rule looks at the finding counts in this state,
/// or decides on the state alone. The match names every state, so one added
/// later does not compile until it is given an answer here.
fn cve_rule_reads_counts(state: ScanState) -> bool {
    match state {
        ScanState::Inconclusive | ScanState::ArchiveUnread => false,
        ScanState::Completed
        | ScanState::InProgress
        | ScanState::Failed
        | ScanState::NeverScanned
        | ScanState::NotApplicable => true,
    }
}

/// Check if the highest severity found in scan results exceeds the max allowed
/// severity from the rule.
///
/// Returns a violation message if any severity level exceeds the threshold.
pub fn check_cve_severity(
    max_cve_severity: &str,
    critical_count: i32,
    high_count: i32,
    medium_count: i32,
    low_count: i32,
) -> Option<String> {
    let threshold = severity_to_level(max_cve_severity);

    // Check from most severe to least severe — if any level above threshold
    // has findings, it's a violation.
    if critical_count > 0 && severity_to_level("critical") < threshold {
        return Some(format!(
            "Found {} critical CVEs (max allowed severity: {})",
            critical_count, max_cve_severity
        ));
    }
    if high_count > 0 && severity_to_level("high") < threshold {
        return Some(format!(
            "Found {} high CVEs (max allowed severity: {})",
            high_count, max_cve_severity
        ));
    }
    if medium_count > 0 && severity_to_level("medium") < threshold {
        return Some(format!(
            "Found {} medium CVEs (max allowed severity: {})",
            medium_count, max_cve_severity
        ));
    }
    if low_count > 0 && severity_to_level("low") < threshold {
        return Some(format!(
            "Found {} low CVEs (max allowed severity: {})",
            low_count, max_cve_severity
        ));
    }

    None
}

/// Convert severity string to a numeric level (lower = more severe).
/// critical=0, high=1, medium=2, low=3, info/none=4
fn severity_to_level(severity: &str) -> i32 {
    match severity.to_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" | "moderate" => 2,
        "low" => 3,
        "info" | "informational" | "none" => 4,
        _ => 2, // default to medium
    }
}

/// Check if the artifact has been in staging long enough.
pub fn check_min_staging_hours(
    min_hours: i32,
    artifact_created_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Option<String> {
    let hours_in_staging = (now - artifact_created_at).num_hours();
    if hours_in_staging < min_hours as i64 {
        Some(format!(
            "Artifact has only been in staging for {} hours (minimum: {})",
            hours_in_staging, min_hours
        ))
    } else {
        None
    }
}

/// Check if the artifact is too old.
pub fn check_max_artifact_age(
    max_days: i32,
    artifact_created_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Option<String> {
    let age_days = (now - artifact_created_at).num_days();
    if age_days > max_days as i64 {
        Some(format!(
            "Artifact is {} days old (maximum: {})",
            age_days, max_days
        ))
    } else {
        None
    }
}

/// Check if the artifact health score meets the minimum.
pub fn check_min_health_score(min_score: i32, actual_score: i32) -> Option<String> {
    if actual_score < min_score {
        Some(format!(
            "Health score {} is below minimum required score of {}",
            actual_score, min_score
        ))
    } else {
        None
    }
}

/// Check if the artifact's licenses are in the allowed list.
pub fn check_allowed_licenses(allowed: &[String], found_licenses: &[String]) -> Option<String> {
    let allowed_upper: Vec<String> = allowed.iter().map(|l| l.to_uppercase()).collect();

    let disallowed: Vec<&String> = found_licenses
        .iter()
        .filter(|l| !allowed_upper.contains(&l.to_uppercase()))
        .collect();

    if disallowed.is_empty() {
        None
    } else {
        let names: Vec<&str> = disallowed.iter().map(|s| s.as_str()).collect();
        Some(format!(
            "Found licenses not in allowed list: {}",
            names.join(", ")
        ))
    }
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

pub struct PromotionRuleService {
    db: PgPool,
}

impl PromotionRuleService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    // -----------------------------------------------------------------------
    // CRUD
    // -----------------------------------------------------------------------

    pub async fn create(&self, input: CreatePromotionRuleInput) -> Result<PromotionRule> {
        let rule: PromotionRule = sqlx::query_as::<_, PromotionRule>(
            r#"
            INSERT INTO promotion_rules (
                name, source_repo_id, target_repo_id, is_enabled,
                max_cve_severity, allowed_licenses, require_signature,
                min_staging_hours, max_artifact_age_days, min_health_score,
                auto_promote, accepted_grade_status
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING *
            "#,
        )
        .bind(&input.name)
        .bind(input.source_repo_id)
        .bind(input.target_repo_id)
        .bind(input.is_enabled)
        .bind(&input.max_cve_severity)
        .bind(&input.allowed_licenses)
        .bind(input.require_signature)
        .bind(input.min_staging_hours)
        .bind(input.max_artifact_age_days)
        .bind(input.min_health_score)
        .bind(input.auto_promote)
        .bind(input.accepted_grade_status.as_str())
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(rule)
    }

    pub async fn list(&self, source_repo_id: Option<Uuid>) -> Result<Vec<PromotionRule>> {
        let rules: Vec<PromotionRule> = if let Some(repo_id) = source_repo_id {
            sqlx::query_as::<_, PromotionRule>(
                r#"SELECT * FROM promotion_rules WHERE source_repo_id = $1 ORDER BY created_at DESC"#,
            )
            .bind(repo_id)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
        } else {
            sqlx::query_as::<_, PromotionRule>(
                r#"SELECT * FROM promotion_rules ORDER BY created_at DESC"#,
            )
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
        };

        Ok(rules)
    }

    pub async fn get(&self, id: Uuid) -> Result<PromotionRule> {
        let rule: PromotionRule =
            sqlx::query_as::<_, PromotionRule>(r#"SELECT * FROM promotion_rules WHERE id = $1"#)
                .bind(id)
                .fetch_optional(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?
                .ok_or_else(|| AppError::NotFound("Promotion rule not found".to_string()))?;

        Ok(rule)
    }

    pub async fn update(&self, id: Uuid, input: UpdatePromotionRuleInput) -> Result<PromotionRule> {
        // Verify exists
        let existing = self.get(id).await?;

        let name = input.name.unwrap_or(existing.name);
        let is_enabled = input.is_enabled.unwrap_or(existing.is_enabled);
        let max_cve_severity = input.max_cve_severity.unwrap_or(existing.max_cve_severity);
        let require_signature = input
            .require_signature
            .unwrap_or(existing.require_signature);
        let min_staging_hours = input
            .min_staging_hours
            .unwrap_or(existing.min_staging_hours);
        let max_artifact_age_days = input
            .max_artifact_age_days
            .unwrap_or(existing.max_artifact_age_days);
        let min_health_score = input.min_health_score.unwrap_or(existing.min_health_score);
        let auto_promote = input.auto_promote.unwrap_or(existing.auto_promote);
        let allowed_licenses = input.allowed_licenses.unwrap_or(existing.allowed_licenses);
        let accepted_grade_status = input
            .accepted_grade_status
            .unwrap_or_else(|| AcceptedGradeStatus::from_db(&existing.accepted_grade_status));

        let rule: PromotionRule = sqlx::query_as::<_, PromotionRule>(
            r#"
            UPDATE promotion_rules
            SET name = $2, is_enabled = $3, max_cve_severity = $4,
                allowed_licenses = $5, require_signature = $6,
                min_staging_hours = $7, max_artifact_age_days = $8,
                min_health_score = $9, auto_promote = $10,
                accepted_grade_status = $11,
                updated_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(&name)
        .bind(is_enabled)
        .bind(&max_cve_severity)
        .bind(&allowed_licenses)
        .bind(require_signature)
        .bind(min_staging_hours)
        .bind(max_artifact_age_days)
        .bind(min_health_score)
        .bind(auto_promote)
        .bind(accepted_grade_status.as_str())
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(rule)
    }

    pub async fn delete(&self, id: Uuid) -> Result<()> {
        let result = sqlx::query(r#"DELETE FROM promotion_rules WHERE id = $1"#)
            .bind(id)
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("Promotion rule not found".to_string()));
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Evaluation
    // -----------------------------------------------------------------------

    /// Evaluate a single artifact against a promotion rule.
    ///
    /// `promoter_may_acknowledge`: whoever is promoting could acknowledge in the
    /// rule's target, so a decision live in the source will be carried and counts.
    /// False where there is no such person, as on the automatic path.
    pub async fn evaluate_artifact(
        &self,
        artifact_id: Uuid,
        rule: &PromotionRule,
        promoter_may_acknowledge: bool,
    ) -> Result<RuleEvaluationResult> {
        let mut violations: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let now = Utc::now();

        // 0. A reviewer's rejection of these bytes (#7654). The promote routes
        // already refuse on it through the promotion policy; the automatic path
        // and the dry run evaluate only the rules.
        violations.extend(
            crate::services::promotion_policy_service::standing_rejection(&self.db, artifact_id)
                .await?,
        );

        // 1. CVE severity check
        //
        // A rule that sets `max_cve_severity` REQUIRES the artifact to be
        // scanned. Auto-promotion must fail CLOSED here: if there is no
        // completed scan and the artifact is genuinely unscanned (never
        // scanned, mid-scan, or a crashed scanner -- see
        // [`ScanState::is_unscanned`]), record a violation instead of silently
        // skipping the check. This mirrors the manual path's `block_unscanned`
        // gate (`PromotionPolicyService::evaluate_block_unscanned`) so an
        // unscanned artifact is never auto-promoted past a CVE rule (#1648
        // fixed only the manual path; this closes the parallel auto path).
        //
        // A `not_applicable` scan state (scanning genuinely does not apply to
        // this artifact's format) and a `completed` scan both pass through to
        // the count-based check -- they must NOT be treated as unscanned.
        //
        // A completed scan that could not grade the whole artifact may record
        // no findings, so the counts would pass it: its state is read first,
        // and is a violation whatever the counts say (`cve_rule_reads_counts`).
        if let Some(ref max_severity) = rule.max_cve_severity {
            let state = self.get_scan_state(artifact_id).await?;
            if !cve_rule_reads_counts(state) {
                violations.extend(check_scan_state_for_cve_rule(state));
            } else if let Some(scan) = self
                .get_latest_scan(artifact_id, rule.target_repo_id, promoter_may_acknowledge)
                .await?
            {
                if let Some(v) = check_cve_severity(
                    max_severity,
                    scan.critical_count,
                    scan.high_count,
                    scan.medium_count,
                    scan.low_count,
                ) {
                    violations.push(v);
                }
            } else {
                // No completed scan: block only when the artifact is genuinely
                // unscanned.
                if let Some(v) = check_scan_state_for_cve_rule(state) {
                    violations.push(v);
                }
            }
        }

        // 2. License check. An artifact with no known license is only warned
        // about, as under a license policy (#7692).
        if let Some(ref allowed) = rule.allowed_licenses {
            if !allowed.is_empty() {
                let licenses = self.get_artifact_licenses(artifact_id).await?;
                if licenses.is_empty() {
                    warnings.push(
                        "No license is known for the artifact, so it could not be checked \
                         against the allowed licenses"
                            .to_string(),
                    );
                } else if let Some(v) = check_allowed_licenses(allowed, &licenses) {
                    violations.push(v);
                }
            }
        }

        // 3. Signature check
        if rule.require_signature {
            let has_sig = self
                .check_artifact_signature(artifact_id, rule.source_repo_id)
                .await?;
            if !has_sig {
                violations.push("Artifact does not have a valid signature".to_string());
            }
        }

        // 4. Min staging hours
        if let Some(min_hours) = rule.min_staging_hours {
            if let Some(created_at) = self.get_artifact_created_at(artifact_id).await? {
                if let Some(v) = check_min_staging_hours(min_hours, created_at, now) {
                    violations.push(v);
                }
            }
        }

        // 5. Max artifact age
        if let Some(max_days) = rule.max_artifact_age_days {
            if let Some(created_at) = self.get_artifact_created_at(artifact_id).await? {
                if let Some(v) = check_max_artifact_age(max_days, created_at, now) {
                    violations.push(v);
                }
            }
        }

        // 6. Health score check
        if let Some(min_score) = rule.min_health_score {
            if let Some(rated) = self.get_artifact_health_score(artifact_id).await? {
                // An unrated artifact (no component scored, #5656) does not
                // meet a health minimum.
                let violation = match rated {
                    Some(score) => check_min_health_score(min_score, score),
                    None => Some(format!(
                        "Health is unrated (no security, license, quality or metadata score), \
                         below minimum required score of {min_score}"
                    )),
                };
                if let Some(v) = violation {
                    violations.push(v);
                }
                // #4994: the health score weighs in the repository security
                // score, which stays 100 when the repository's scans failed or
                // cataloged nothing. Check the source repository's grade
                // status too, failing closed unless the rule was relaxed.
                // Only when the artifact has a health score: like a quality
                // gate (#4156), a rule skips an artifact that has none yet.
                let accepted = AcceptedGradeStatus::from_db(&rule.accepted_grade_status);
                if accepted != AcceptedGradeStatus::Any {
                    let state = crate::services::scan_result_service::repo_grade_state_of_artifact(
                        &self.db,
                        artifact_id,
                    )
                    .await?;
                    violations.extend(state.violation(accepted));
                }
            }
        }

        let passed = violations.is_empty();

        Ok(RuleEvaluationResult {
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            passed,
            violations,
            warnings,
        })
    }

    /// Evaluate an artifact against every ENABLED promotion rule that governs the
    /// given (source -> target) repository pair. Returns the failing rules, and
    /// the passing ones that carry a warning. No failing rule means promotion is
    /// allowed by the rules system (including the no-matching-rule case, which
    /// preserves the historical default-allow behavior for repos with no rules).
    ///
    /// Note: this is independent of `auto_promote`. `auto_promote` governs the
    /// background auto-promotion worker (#7404); a manually-triggered promotion
    /// must respect any enabled rule for the pair regardless of that flag.
    /// `is_enabled = false` rules are skipped (they are disabled). Reuses
    /// [`Self::evaluate_artifact`] so the live gate and the advisory dry-run can
    /// never diverge.
    pub async fn evaluate_for_promotion(
        &self,
        artifact_id: Uuid,
        source_repo_id: Uuid,
        target_repo_id: Uuid,
        promoter_may_acknowledge: bool,
    ) -> Result<(Vec<RuleEvaluationResult>, Vec<RuleEvaluationResult>)> {
        let rules: Vec<PromotionRule> = sqlx::query_as::<_, PromotionRule>(
            r#"
            SELECT * FROM promotion_rules
            WHERE source_repo_id = $1 AND target_repo_id = $2 AND is_enabled = true
            ORDER BY created_at ASC
            "#,
        )
        .bind(source_repo_id)
        .bind(target_repo_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let mut failing = Vec::new();
        let mut warned = Vec::new();
        for rule in &rules {
            let eval = self
                .evaluate_artifact(artifact_id, rule, promoter_may_acknowledge)
                .await?;
            if !eval.passed {
                failing.push(eval);
            } else if !eval.warnings.is_empty() {
                warned.push(eval);
            }
        }
        Ok((failing, warned))
    }

    /// All enabled `auto_promote` rules, oldest first. Read by the background
    /// worker (#7404) to discover the source repositories and targets to sweep.
    pub async fn list_auto_promote_rules(&self) -> Result<Vec<PromotionRule>> {
        sqlx::query_as::<_, PromotionRule>(
            r#"
            SELECT * FROM promotion_rules
            WHERE is_enabled = true AND auto_promote = true
            ORDER BY created_at ASC
            "#,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Find all enabled `auto_promote` rules for a source repository, evaluate
    /// each against the given artifact, and call `promote` for every rule whose
    /// criteria pass. The callback receives `(artifact_id, source_repo_id,
    /// target_repo_id, rule_name)` and returns whether the artifact was actually
    /// promoted; supplying it from the API layer lets the worker reuse the manual
    /// promotion stack (quality gate, policies, approval, holds, audit and
    /// scan-state carry-over) without coupling this service to the HTTP handler.
    /// Unscanned artifacts fail closed on CVE rules before `promote` is called.
    pub async fn try_auto_promote<F, Fut>(
        &self,
        artifact_id: Uuid,
        source_repo_id: Uuid,
        promote: F,
    ) -> Result<Vec<AutoPromotionResult>>
    where
        F: Fn(Uuid, Uuid, Uuid, String) -> Fut,
        Fut: Future<Output = Result<bool>>,
    {
        let rules: Vec<PromotionRule> = sqlx::query_as::<_, PromotionRule>(
            r#"
            SELECT * FROM promotion_rules
            WHERE source_repo_id = $1 AND is_enabled = true AND auto_promote = true
            ORDER BY created_at ASC
            "#,
        )
        .bind(source_repo_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let mut results = Vec::new();

        for rule in &rules {
            let eval = self.evaluate_artifact(artifact_id, rule, false).await?;
            let promoted = if eval.passed {
                promote(
                    artifact_id,
                    rule.source_repo_id,
                    rule.target_repo_id,
                    rule.name.clone(),
                )
                .await?
            } else {
                false
            };

            results.push(AutoPromotionResult {
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                artifact_id,
                promoted,
                target_repo_id: rule.target_repo_id,
                violations: eval.violations,
                warnings: eval.warnings,
            });
        }

        Ok(results)
    }

    // -----------------------------------------------------------------------
    // Internal DB helpers
    // -----------------------------------------------------------------------

    /// Fetch all `scan_results` rows for an artifact and classify the overall
    /// scan state. Thin DB wrapper around the pure
    /// [`classify_gated_scan_state`](crate::services::scan_state::classify_gated_scan_state),
    /// shared with `PromotionPolicyService` so both promotion paths agree on
    /// what counts as "unscanned".
    async fn get_scan_state(&self, artifact_id: Uuid) -> Result<ScanState> {
        let rows: Vec<ScanStateRow> = sqlx::query_as(SCAN_STATE_SQL)
            .bind(artifact_id)
            .bind(Option::<&str>::None)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let latest_completed = crate::services::scan_state::latest_completed_per_scan_type(
            &self.db,
            artifact_id,
            None,
        )
        .await?;

        Ok(crate::services::scan_state::classify_gated_scan_state(
            &rows,
            &latest_completed,
        ))
    }

    /// Severity counts across the latest completed scan of EVERY scanner.
    ///
    /// The old form was `ORDER BY created_at DESC LIMIT 1` over all completed
    /// rows regardless of `scan_type`, so whichever engine finished last supplied
    /// the entire CVE verdict for `max_cve_severity` and every other engine's
    /// findings were invisible to the gate — a clean-but-later scan silently hid
    /// an earlier scan's criticals. Per-severity `MAX` rather than `SUM` because
    /// the per-scanner aggregates describe overlapping finding sets, and `MAX`
    /// cannot weaken a "greater than allowed" threshold. `HAVING COUNT(*) > 0`
    /// preserves the `None` = "no completed scan" signal the caller falls back on.
    async fn get_latest_scan(
        &self,
        artifact_id: Uuid,
        target_repo_id: Uuid,
        promoter_may_acknowledge: bool,
    ) -> Result<Option<ScanCountsRow>> {
        // The same open findings the policy gate reads: a decision counts only if it
        // reaches this rule's target (#5153).
        let row: Option<ScanCountsRow> = sqlx::query_as::<_, ScanCountsRow>(
            crate::services::promotion_policy_service::OPEN_FINDING_COUNTS_SQL,
        )
        .bind(artifact_id)
        .bind(target_repo_id)
        .bind(promoter_may_acknowledge)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row)
    }

    async fn get_artifact_licenses(&self, artifact_id: Uuid) -> Result<Vec<String>> {
        let licenses: Option<Vec<String>> = sqlx::query_scalar::<_, Option<Vec<String>>>(
            r#"
            SELECT licenses
            FROM sbom_documents
            WHERE artifact_id = $1
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .flatten();

        Ok(licenses.unwrap_or_default())
    }

    async fn get_artifact_created_at(&self, artifact_id: Uuid) -> Result<Option<DateTime<Utc>>> {
        let ts: Option<DateTime<Utc>> = sqlx::query_scalar::<_, DateTime<Utc>>(
            r#"SELECT created_at FROM artifacts WHERE id = $1"#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(ts)
    }

    async fn check_artifact_signature(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
    ) -> Result<bool> {
        // A verified CEP-27 publish attestation is a signature over these
        // exact bytes by a trusted publisher identity or key, so it satisfies
        // `require_signature` the same way the promotion policy gate does.
        if crate::services::promotion_policy_service::verified_attestation_reason(
            &self.db,
            artifact_id,
        )
        .await?
        .is_some()
        {
            return Ok(true);
        }
        // #2535: require the signing key to still be active so a signature from
        // a revoked or rotated-away key does not satisfy the gate.
        // GHSA-g5cx-gp8x-3whr: and require the marker to name the bytes the
        // row holds now. Bytes written over a signed artifact under the same
        // row were never signed.
        let signed: bool = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM signing_key_audit ska
                JOIN signing_keys sk ON sk.id = ska.signing_key_id
                JOIN artifacts a ON a.id = $1
                WHERE sk.repository_id = $2
                  AND sk.is_active = true
                  AND ska.action = 'used_for_signing'
                  AND ska.details->>'artifact_id' = $1::TEXT
                  AND ska.details->>'checksum_sha256' = LOWER(TRIM(a.checksum_sha256))
            )
            "#,
        )
        .bind(artifact_id)
        .bind(repository_id)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(signed)
    }

    /// `None`: no health row yet (the rule skips the artifact, #4156).
    /// `Some(None)`: the row says unrated (#5656).
    async fn get_artifact_health_score(&self, artifact_id: Uuid) -> Result<Option<Option<i32>>> {
        let score: Option<Option<i32>> = sqlx::query_scalar::<_, Option<i32>>(
            r#"SELECT health_score FROM artifact_health_scores WHERE artifact_id = $1"#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(score)
    }
}

/// Internal row type for scan count queries.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ScanCountsRow {
    critical_count: i32,
    high_count: i32,
    medium_count: i32,
    low_count: i32,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // =======================================================================
    // check_cve_severity
    // =======================================================================

    #[test]
    fn test_cve_severity_all_clean() {
        // No CVEs at all — should always pass
        let result = check_cve_severity("medium", 0, 0, 0, 0);
        assert!(result.is_none());
    }

    #[test]
    fn test_cve_severity_critical_allowed_with_critical_threshold() {
        // Max severity "critical" means critical findings are tolerated
        let result = check_cve_severity("critical", 5, 10, 20, 30);
        assert!(result.is_none());
    }

    #[test]
    fn test_cve_severity_high_threshold_blocks_critical() {
        // max_cve_severity=high => critical is above threshold
        let result = check_cve_severity("high", 3, 0, 0, 0);
        assert!(result.is_some());
        assert!(result.unwrap().contains("critical"));
    }

    #[test]
    fn test_cve_severity_high_threshold_allows_high() {
        // max_cve_severity=high => high is at the threshold, allowed
        let result = check_cve_severity("high", 0, 5, 0, 0);
        assert!(result.is_none());
    }

    #[test]
    fn test_cve_severity_medium_threshold_blocks_high() {
        // max_cve_severity=medium => high is above threshold
        let result = check_cve_severity("medium", 0, 3, 0, 0);
        assert!(result.is_some());
        assert!(result.unwrap().contains("high"));
    }

    #[test]
    fn test_cve_severity_medium_threshold_allows_medium() {
        // max_cve_severity=medium => medium is at threshold, allowed
        let result = check_cve_severity("medium", 0, 0, 10, 0);
        assert!(result.is_none());
    }

    #[test]
    fn test_cve_severity_low_threshold_blocks_medium() {
        let result = check_cve_severity("low", 0, 0, 5, 0);
        assert!(result.is_some());
        assert!(result.unwrap().contains("medium"));
    }

    #[test]
    fn test_cve_severity_low_threshold_allows_low() {
        let result = check_cve_severity("low", 0, 0, 0, 100);
        assert!(result.is_none());
    }

    #[test]
    fn test_cve_severity_info_threshold_blocks_low() {
        let result = check_cve_severity("info", 0, 0, 0, 5);
        assert!(result.is_some());
        assert!(result.unwrap().contains("low"));
    }

    #[test]
    fn test_cve_severity_reports_first_violation_only() {
        // When multiple severity levels violate, the function returns the
        // first violation (most severe).
        let result = check_cve_severity("low", 2, 3, 4, 5);
        assert!(result.is_some());
        assert!(result.unwrap().contains("critical"));
    }

    #[test]
    fn test_cve_severity_case_insensitive() {
        let result = check_cve_severity("HIGH", 3, 0, 0, 0);
        assert!(result.is_some());
    }

    #[test]
    fn test_cve_severity_unknown_defaults_to_medium() {
        // Unknown severity string defaults to level 2 (medium)
        let result = check_cve_severity("unknown-value", 0, 3, 0, 0);
        assert!(result.is_some()); // high > medium threshold
    }

    // =======================================================================
    // check_scan_state_for_cve_rule (fail-closed on unscanned, #1648 follow-up)
    // =======================================================================

    #[test]
    fn test_scan_state_never_scanned_blocks() {
        // A CVE rule with no scan at all must BLOCK auto-promotion, not skip.
        let v = check_scan_state_for_cve_rule(ScanState::NeverScanned);
        assert!(v.is_some());
        let msg = v.unwrap();
        assert!(msg.contains("no completed security scan"));
        assert!(msg.contains("never_scanned"));
    }

    #[test]
    fn test_scan_state_in_progress_blocks() {
        // Mid-vetting artifact must not be auto-promoted as if clean.
        let v = check_scan_state_for_cve_rule(ScanState::InProgress);
        assert!(v.is_some());
        assert!(v.unwrap().contains("scan_in_progress"));
    }

    #[test]
    fn test_scan_state_failed_blocks() {
        // A crashed scanner means the artifact is NOT vetted -> block.
        let v = check_scan_state_for_cve_rule(ScanState::Failed);
        assert!(v.is_some());
        assert!(v.unwrap().contains("scan_failed"));
    }

    #[test]
    fn test_scan_state_completed_passes() {
        // A completed scan is handled by the count-based check; the unscanned
        // guard must not over-block it.
        assert!(check_scan_state_for_cve_rule(ScanState::Completed).is_none());
    }

    #[test]
    fn test_scan_state_not_applicable_passes() {
        // Scanning genuinely does not apply to this format -> never block.
        assert!(check_scan_state_for_cve_rule(ScanState::NotApplicable).is_none());
    }

    #[test]
    fn test_scan_state_block_matches_is_unscanned_matrix() {
        // The block decision must exactly track ScanState::is_unscanned so the
        // auto-promotion path agrees with the manual block_unscanned gate.
        for state in [
            ScanState::Completed,
            ScanState::InProgress,
            ScanState::Failed,
            ScanState::NeverScanned,
            ScanState::NotApplicable,
            ScanState::Inconclusive,
            ScanState::ArchiveUnread,
        ] {
            assert_eq!(
                check_scan_state_for_cve_rule(state).is_some(),
                state.is_unscanned(),
                "block decision diverged from is_unscanned for {state:?}"
            );
        }
    }

    #[test]
    fn test_a_state_decided_without_counts_is_a_violation() {
        for state in [ScanState::Inconclusive, ScanState::ArchiveUnread] {
            assert!(!cve_rule_reads_counts(state), "{state:?}");
            assert!(check_scan_state_for_cve_rule(state).is_some(), "{state:?}");
        }
        for state in [
            ScanState::Completed,
            ScanState::InProgress,
            ScanState::Failed,
            ScanState::NeverScanned,
            ScanState::NotApplicable,
        ] {
            assert!(cve_rule_reads_counts(state), "{state:?}");
        }
    }

    // =======================================================================
    // check_min_staging_hours
    // =======================================================================

    #[test]
    fn test_staging_hours_passes_when_enough_time() {
        let now = Utc::now();
        let created = now - chrono::Duration::hours(48);
        let result = check_min_staging_hours(24, created, now);
        assert!(result.is_none());
    }

    #[test]
    fn test_staging_hours_fails_when_too_recent() {
        let now = Utc::now();
        let created = now - chrono::Duration::hours(2);
        let result = check_min_staging_hours(24, created, now);
        assert!(result.is_some());
        assert!(result.unwrap().contains("minimum: 24"));
    }

    #[test]
    fn test_staging_hours_boundary_exact() {
        let now = Utc::now();
        let created = now - chrono::Duration::hours(24);
        let result = check_min_staging_hours(24, created, now);
        assert!(result.is_none()); // exactly 24 hours => passes
    }

    #[test]
    fn test_staging_hours_zero_minimum() {
        let now = Utc::now();
        let created = now - chrono::Duration::seconds(1);
        let result = check_min_staging_hours(0, created, now);
        assert!(result.is_none());
    }

    // =======================================================================
    // check_max_artifact_age
    // =======================================================================

    #[test]
    fn test_artifact_age_passes_when_young() {
        let now = Utc::now();
        let created = now - chrono::Duration::days(5);
        let result = check_max_artifact_age(30, created, now);
        assert!(result.is_none());
    }

    #[test]
    fn test_artifact_age_fails_when_too_old() {
        let now = Utc::now();
        let created = now - chrono::Duration::days(60);
        let result = check_max_artifact_age(30, created, now);
        assert!(result.is_some());
        assert!(result.unwrap().contains("maximum: 30"));
    }

    #[test]
    fn test_artifact_age_boundary_exact() {
        let now = Utc::now();
        let created = now - chrono::Duration::days(30);
        let result = check_max_artifact_age(30, created, now);
        assert!(result.is_none()); // exactly 30 days => passes
    }

    // =======================================================================
    // check_min_health_score
    // =======================================================================

    #[test]
    fn test_health_score_passes_when_above() {
        let result = check_min_health_score(75, 90);
        assert!(result.is_none());
    }

    #[test]
    fn test_health_score_fails_when_below() {
        let result = check_min_health_score(75, 50);
        let msg = result.expect("should have a violation message");
        assert!(msg.contains("50"));
    }

    #[test]
    fn test_health_score_boundary_exact() {
        let result = check_min_health_score(75, 75);
        assert!(result.is_none()); // exactly at minimum => passes
    }

    #[test]
    fn test_health_score_zero_minimum() {
        let result = check_min_health_score(0, 0);
        assert!(result.is_none());
    }

    // =======================================================================
    // check_allowed_licenses
    // =======================================================================

    #[test]
    fn test_licenses_all_allowed() {
        let allowed = vec!["MIT".to_string(), "Apache-2.0".to_string()];
        let found = vec!["MIT".to_string(), "Apache-2.0".to_string()];
        let result = check_allowed_licenses(&allowed, &found);
        assert!(result.is_none());
    }

    #[test]
    fn test_licenses_one_disallowed() {
        let allowed = vec!["MIT".to_string(), "Apache-2.0".to_string()];
        let found = vec!["MIT".to_string(), "GPL-3.0".to_string()];
        let result = check_allowed_licenses(&allowed, &found);
        assert!(result.is_some());
        assert!(result.unwrap().contains("GPL-3.0"));
    }

    #[test]
    fn test_licenses_case_insensitive() {
        let allowed = vec!["MIT".to_string()];
        let found = vec!["mit".to_string()];
        let result = check_allowed_licenses(&allowed, &found);
        assert!(result.is_none());
    }

    #[test]
    fn test_licenses_empty_found() {
        let allowed = vec!["MIT".to_string()];
        let found: Vec<String> = vec![];
        let result = check_allowed_licenses(&allowed, &found);
        assert!(result.is_none());
    }

    #[test]
    fn test_licenses_multiple_disallowed() {
        let allowed = vec!["MIT".to_string()];
        let found = vec![
            "MIT".to_string(),
            "GPL-3.0".to_string(),
            "AGPL-3.0".to_string(),
        ];
        let result = check_allowed_licenses(&allowed, &found);
        assert!(result.is_some());
        let msg = result.unwrap();
        assert!(msg.contains("GPL-3.0"));
        assert!(msg.contains("AGPL-3.0"));
    }

    // =======================================================================
    // Rule evaluation with all None criteria
    // =======================================================================

    #[test]
    fn test_rule_all_none_criteria_pass() {
        // A rule with no criteria at all should always pass (nothing to check).
        // We can't call evaluate_artifact without a DB, but we can verify that
        // all the pure check functions return None with empty/zero inputs.
        assert!(check_cve_severity("critical", 0, 0, 0, 0).is_none());
        assert!(check_min_health_score(0, 0).is_none());
        let now = Utc::now();
        let old = now - chrono::Duration::days(1);
        assert!(check_min_staging_hours(0, old, now).is_none());
        assert!(check_max_artifact_age(9999, old, now).is_none());
        assert!(check_allowed_licenses(&[], &[]).is_none());
    }

    // =======================================================================
    // severity_to_level
    // =======================================================================

    #[test]
    fn test_severity_to_level_ordering() {
        assert!(severity_to_level("critical") < severity_to_level("high"));
        assert!(severity_to_level("high") < severity_to_level("medium"));
        assert!(severity_to_level("medium") < severity_to_level("low"));
        assert!(severity_to_level("low") < severity_to_level("info"));
    }

    #[test]
    fn test_severity_to_level_aliases() {
        assert_eq!(severity_to_level("moderate"), severity_to_level("medium"));
        assert_eq!(
            severity_to_level("informational"),
            severity_to_level("info")
        );
        assert_eq!(severity_to_level("none"), severity_to_level("info"));
    }

    // =======================================================================
    // DTO serialization
    // =======================================================================

    #[test]
    fn test_rule_evaluation_result_serialization() {
        let result = RuleEvaluationResult {
            rule_id: Uuid::nil(),
            rule_name: "test-rule".to_string(),
            passed: true,
            violations: vec![],
            warnings: vec![],
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["passed"], true);
        assert!(json["violations"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_auto_promotion_result_serialization() {
        let result = AutoPromotionResult {
            rule_id: Uuid::nil(),
            rule_name: "release-gate".to_string(),
            artifact_id: Uuid::nil(),
            promoted: false,
            target_repo_id: Uuid::nil(),
            violations: vec!["CVE threshold exceeded".to_string()],
            warnings: vec![],
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["promoted"], false);
        assert_eq!(json["violations"].as_array().unwrap().len(), 1);
    }

    /// A rule with `max_cve_severity` refuses an operating-system package whose
    /// scan completed without a release to grade against: that scan recorded no
    /// findings, so the counts alone would pass it. A rescan that fails leaves it
    /// refused, and a scan that graded it passes.
    #[tokio::test]
    async fn test_max_cve_severity_refuses_an_ungraded_os_package() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_state::OS_RELEASE_UNKNOWN_REASON;
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let path = "pool/main/c/curl/curl_1-1_amd64.deb";
        let artifact = tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "curl",
            "1-1",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await;
        let rule = PromotionRule {
            id: Uuid::new_v4(),
            name: "cve-rule".to_string(),
            source_repo_id: fx.repo_id,
            target_repo_id: fx.repo_id,
            is_enabled: true,
            max_cve_severity: Some("high".to_string()),
            allowed_licenses: None,
            require_signature: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            min_health_score: None,
            auto_promote: true,
            accepted_grade_status: "any".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let svc = PromotionRuleService::new(fx.pool.clone());
        let mut seen = Vec::new();
        // (status, reason, age in seconds), oldest first: could not grade, then
        // the rescan failed, then a scan that graded it.
        let scans: [(&str, Option<&str>, f64); 3] = [
            ("completed", Some(OS_RELEASE_UNKNOWN_REASON), 120.0),
            ("failed", None, 60.0),
            ("completed", None, 0.0),
        ];
        for (status, reason, age) in scans {
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                     findings_count, critical_count, high_count, medium_count, low_count, \
                     info_count, scan_completeness, scan_completeness_reason, completed_at, \
                     created_at, checksum_sha256) \
                 VALUES ($1, $2, $3, 'grype', $6, 0, 0, 0, 0, 0, 0, 'partial', $4, \
                         NOW() - make_interval(secs => $5::double precision), \
                         NOW() - make_interval(secs => $5::double precision), \
                         (SELECT checksum_sha256 FROM artifacts WHERE id = $2))",
            )
            .bind(Uuid::new_v4())
            .bind(artifact)
            .bind(fx.repo_id)
            .bind(reason)
            .bind(age)
            .bind(status)
            .execute(&fx.pool)
            .await
            .expect("scan");
            let evaluation = svc
                .evaluate_artifact(artifact, &rule, false)
                .await
                .expect("evaluate");
            seen.push((evaluation.passed, evaluation.violations));
        }
        fx.teardown().await;
        assert!(!seen[0].0, "an ungraded package passed a CVE rule");
        assert!(
            seen[0].1.iter().any(|v| v.contains("os_release_unknown")),
            "{:?}",
            seen[0].1
        );
        // A rescan that failed is not a scan that graded it.
        assert!(!seen[1].0, "a failed rescan lifted the refusal");
        assert!(
            seen[1].1.iter().any(|v| v.contains("os_release_unknown")),
            "{:?}",
            seen[1].1
        );
        assert!(seen[2].0, "{:?}", seen[2].1);
    }

    #[test]
    fn test_create_input_serialization_roundtrip() {
        let input = CreatePromotionRuleInput {
            name: "staging-to-prod".to_string(),
            source_repo_id: Uuid::nil(),
            target_repo_id: Uuid::nil(),
            is_enabled: true,
            max_cve_severity: Some("high".to_string()),
            allowed_licenses: Some(vec!["MIT".to_string(), "Apache-2.0".to_string()]),
            require_signature: true,
            min_staging_hours: Some(24),
            max_artifact_age_days: Some(90),
            min_health_score: Some(75),
            auto_promote: true,
            accepted_grade_status: AcceptedGradeStatus::Rated,
        };
        let json = serde_json::to_string(&input).unwrap();
        let parsed: CreatePromotionRuleInput = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.name, "staging-to-prod");
        assert_eq!(parsed.min_staging_hours, Some(24));
    }
}
