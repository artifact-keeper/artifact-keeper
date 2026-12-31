//! Promotion policy service.
//!
//! Evaluates artifacts against security policies before promotion from staging to release.

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::error::Result;
use crate::models::sbom::PolicyAction;
use crate::models::security::ScanPolicy;
use crate::services::policy_service::{severities_at_or_above, PolicyService};
use crate::services::scan_state::{ScanState, ScanStateRow, SCAN_STATE_SQL};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluationResult {
    pub passed: bool,
    pub action: PolicyAction,
    pub violations: Vec<PolicyViolation>,
    pub cve_summary: Option<CveSummary>,
    pub license_summary: Option<LicenseSummary>,
    /// One entry per rule the evaluation applied, passed or not, so a caller
    /// can show WHY a promotion was allowed as well as why it was refused.
    #[serde(default)]
    pub gate_results: Vec<GateResult>,
}

/// The outcome of one promotion gate rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct GateResult {
    /// Stable rule token (`require-signature`, `cve-severity-threshold`, ...).
    pub rule: String,
    pub passed: bool,
    /// Why it passed, or the violation message(s) when it did not.
    pub reason: String,
}

/// Assemble [`GateResult`]s from the rules an evaluation applied (with the
/// reason each passes for) and the violations it found. A rule fails when any
/// violation carries its token; a violation whose rule was not in `applied`
/// (a predicate, a default policy) is reported as a failed rule of its own.
pub fn build_gate_results(
    applied: &[(String, String)],
    violations: &[PolicyViolation],
) -> Vec<GateResult> {
    let failures = |rule: &str| -> Vec<&str> {
        violations
            .iter()
            .filter(|v| v.rule == rule)
            .map(|v| v.message.as_str())
            .collect()
    };
    let mut out: Vec<GateResult> = Vec::new();
    for (rule, pass_reason) in applied {
        if out.iter().any(|g| &g.rule == rule) {
            continue;
        }
        let failed = failures(rule);
        out.push(GateResult {
            rule: rule.clone(),
            passed: failed.is_empty(),
            reason: if failed.is_empty() {
                pass_reason.clone()
            } else {
                failed.join("; ")
            },
        });
    }
    for v in violations {
        if !out.iter().any(|g| g.rule == v.rule) {
            out.push(GateResult {
                rule: v.rule.clone(),
                passed: false,
                reason: failures(&v.rule).join("; "),
            });
        }
    }
    out
}

/// Passed `policy-predicate` gate results, one per predicate that held. An
/// attestation predicate's reason is extended with how the attestation
/// verified when that is known.
pub fn predicate_pass_gate_results(
    passes: Vec<String>,
    attestation: Option<&str>,
) -> Vec<GateResult> {
    passes
        .into_iter()
        .map(|reason| {
            let reason = match attestation {
                Some(how) if reason.contains("[conda.attestation]") => format!("{reason}: {how}"),
                _ => reason,
            };
            GateResult {
                rule: "policy-predicate".to_string(),
                passed: true,
                reason,
            }
        })
        .collect()
}

/// When the artifact carries a VERIFIED CEP-27 publish attestation
/// (`artifact_metadata.attestation_verification`, written by the conda
/// attestation endpoint), a human-readable reason naming how it verified.
/// Such an attestation is a signature over these exact bytes by a trusted
/// publisher identity or key, so it satisfies `require_signature`.
pub(crate) async fn verified_attestation_reason(
    db: &PgPool,
    artifact_id: Uuid,
) -> Result<Option<String>> {
    let record: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT metadata -> 'attestation_verification' FROM artifact_metadata \
         WHERE artifact_id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await?
    .flatten();
    Ok(record.as_ref().and_then(attestation_pass_reason))
}

/// The pure half of [`verified_attestation_reason`].
pub(crate) fn attestation_pass_reason(record: &serde_json::Value) -> Option<String> {
    if record.get("state").and_then(|v| v.as_str()) != Some("verified") {
        return None;
    }
    let field = |k: &str| record.get(k).and_then(|v| v.as_str()).unwrap_or("unknown");
    Some(format!(
        "verified CEP-27 attestation ({}, identity {}, issuer {})",
        field("method"),
        field("identity"),
        field("issuer")
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveSummary {
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub total_count: i32,
    pub open_cves: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseSummary {
    pub licenses_found: Vec<String>,
    pub denied_licenses: Vec<String>,
    pub unknown_licenses: Vec<String>,
}

/// Severity counts from the latest completed scan for an artifact, used to
/// assemble a [`CveSummary`]. Lifted to module scope (out of the DB-bound
/// `get_cve_summary` body) so the row -> summary assembly is unit-testable
/// without a database.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ScanRow {
    critical_count: i32,
    high_count: i32,
    medium_count: i32,
    low_count: i32,
    findings_count: i32,
}

/// Where a promotion is going, and whether the promoter could acknowledge there.
#[derive(Debug, Clone, Copy)]
pub struct PromotionGateContext {
    pub target_repository_id: Uuid,
    pub promoter_may_acknowledge: bool,
}

/// The findings a promotion gate treats as open, as a CTE named `open_findings` with
/// one row per finding in the scans the download gate grades
/// (`artifact_current_scan_ids`). `$1` is the artifact, `$2` the repository the
/// artifact is going to (NULL: the one it is in), and `$3` whether the promoter could
/// acknowledge there.
///
/// A gate on a promotion guards the target, so a decision covers a finding here only
/// if it will apply there: a decision for every repository, one already live in the
/// target, or one live in the source when the promoter could have made it in the
/// target, in which case the carry moves it (#5153). A decision scoped to the source
/// and a promoter who could not make it says nothing about the target, so the finding
/// is open for the gate. Lapsed and revoked decisions cover nothing.
///
/// A decision live in the target speaks for the target, as it does at the download
/// gate, and the carry leaves it in place. So one whose ceiling is below this finding
/// keeps the finding open, whatever a wider or a source decision would accept.
macro_rules! gate_open_findings_cte {
    () => {
        r#"
    WITH open_findings AS (
        SELECT sf.finding_class, sf.cve_id, sf.title, sf.affected_component,
               sf.affected_version, sf.severity
        FROM scan_findings sf
        JOIN artifacts a ON a.id = sf.artifact_id
        WHERE sf.artifact_id = $1
          AND sf.scan_result_id IN (SELECT scan_result_id FROM artifact_current_scan_ids($1))
          AND NOT EXISTS (
              SELECT 1 FROM finding_acknowledgements fa
              WHERE fa.checksum_sha256 = a.checksum_sha256
                AND fa.revoked_at IS NULL
                AND (fa.expires_at IS NULL OR fa.expires_at > NOW())
                AND fa.finding_class = sf.finding_class
                AND fa.advisory_key = finding_advisory_key(sf.cve_id, sf.title)
                AND fa.component_key = finding_component_key(sf.affected_component)
                AND fa.component_version_key = finding_component_key(sf.affected_version)
                AND finding_severity_rank(sf.severity) <= fa.max_severity_rank
                AND (fa.repository_id = COALESCE($2::uuid, a.repository_id)
                     OR ((fa.repository_id IS NULL
                          OR ($3::boolean AND fa.repository_id = a.repository_id))
                         AND NOT EXISTS (
                             SELECT 1 FROM finding_acknowledgements narrower
                             WHERE narrower.repository_id = COALESCE($2::uuid, a.repository_id)
                               AND narrower.checksum_sha256 = fa.checksum_sha256
                               AND narrower.finding_class = fa.finding_class
                               AND narrower.advisory_key = fa.advisory_key
                               AND narrower.component_key = fa.component_key
                               AND narrower.component_version_key = fa.component_version_key
                               AND narrower.revoked_at IS NULL
                               AND (narrower.expires_at IS NULL OR narrower.expires_at > NOW())
                               AND finding_severity_rank(sf.severity) > narrower.max_severity_rank
                         )))
          )
    )
"#
    };
}

/// SQL for an artifact's open findings by severity (see [`gate_open_findings_cte`]).
/// One finding per identity, at the highest severity any scan reported, so two engines
/// reporting a CVE count once.
///
/// It used to read the counts stored on `scan_results`, which know nothing about
/// acknowledgements, so a finding the download gate let through still blocked
/// promotion. And because external submissions never leave the graded window, a
/// vendor's retracted and acknowledged false positive blocked promotion for ever.
/// A finding reported by a scan that did not finish counts, as at the download gate.
///
/// The stored counts still speak for a completed scan that claims findings and has no
/// rows for them: a dedup copy from before its two inserts shared a transaction
/// (#1035, #1058). Nothing can be acknowledged on such a row and a rescan replaces it,
/// and reading it as clean would be the wrong way to fail.
///
/// The `HAVING` preserves the caller's "no completed scan at all" signal: an
/// aggregate with no `GROUP BY` would otherwise always return one all-zeros row,
/// turning "never scanned" into "scanned and clean".
pub(crate) const OPEN_FINDING_COUNTS_SQL: &str = concat!(
    gate_open_findings_cte!(),
    r#"
    , by_identity AS (
        SELECT MAX(finding_severity_rank(severity)) AS severity_rank
        FROM open_findings
        GROUP BY finding_class,
                 finding_advisory_key(cve_id, title),
                 finding_component_key(affected_component),
                 finding_component_key(affected_version)
    ), rowless AS (
        SELECT COALESCE(MAX(critical_count), 0) AS critical,
               COALESCE(MAX(high_count), 0) AS high,
               COALESCE(MAX(medium_count), 0) AS medium,
               COALESCE(MAX(low_count), 0) AS low,
               COALESCE(MAX(findings_count), 0) AS total
        FROM scan_results sr
        WHERE sr.artifact_id = $1 AND sr.status = 'completed' AND sr.findings_count > 0
          AND sr.id IN (SELECT scan_result_id FROM artifact_current_scan_ids($1))
          AND NOT EXISTS (SELECT 1 FROM scan_findings f WHERE f.scan_result_id = sr.id)
    )
    SELECT GREATEST((COUNT(*) FILTER (WHERE severity_rank = 4))::int, MAX(r.critical))::int
               AS critical_count,
           GREATEST((COUNT(*) FILTER (WHERE severity_rank = 3))::int, MAX(r.high))::int
               AS high_count,
           GREATEST((COUNT(*) FILTER (WHERE severity_rank = 2))::int, MAX(r.medium))::int
               AS medium_count,
           GREATEST((COUNT(*) FILTER (WHERE severity_rank = 1))::int, MAX(r.low))::int
               AS low_count,
           GREATEST(COUNT(by_identity.severity_rank)::int, MAX(r.total))::int
               AS findings_count
    FROM rowless r
    LEFT JOIN by_identity ON TRUE
    HAVING EXISTS (SELECT 1 FROM current_scan_results WHERE artifact_id = $1 AND status = 'completed')
"#
);

/// SQL for an artifact's open CVEs: the cve_id-bearing findings open for this gate
/// (see [`gate_open_findings_cte`]), not the never-written `cve_history` table, whose
/// always-empty read let a "block on open CVEs" gate silently pass (#1620; data source
/// also addresses #1561).
///
/// `SELECT DISTINCT` collapses a CVE that several engines report.
const OPEN_CVES_SQL: &str = concat!(
    gate_open_findings_cte!(),
    r#"
    SELECT DISTINCT cve_id
    FROM open_findings
    WHERE cve_id IS NOT NULL
"#
);

/// SQL for the reason of the newest rejection that stands for artifact `$1`
/// (#7654); no row when none does.
///
/// A rejection is a decision about bytes: `reject_artifact` records their sha256
/// as `rejected_checksum_sha256` in the row's `policy_result`. It stands while
/// the row holds those bytes and lapses when other bytes are uploaded over them. A
/// rejection recorded before the checksum was kept stands while the row has not
/// been written since.
///
/// For a Docker/OCI manifest the promotion copies the manifests an index names
/// as well, so a rejection of any of them stands too, under whichever tag or
/// digest path it was made, as a hold does (#5457).
const STANDING_REJECTION_SQL: &str = concat!(
    "WITH RECURSIVE subject AS ( \
         SELECT a.id, a.repository_id, TRIM(a.checksum_sha256) AS checksum, a.updated_at, ",
    crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!("a"),
    " AS is_manifest \
           FROM artifacts a WHERE a.id = $1 \
     ), image(digest) AS ( \
         SELECT 'sha256:' || s.checksum FROM subject s WHERE s.is_manifest \
         UNION \
         SELECT r.child_digest \
           FROM image i \
           JOIN oci_manifest_refs r ON r.parent_digest = i.digest \
           JOIN subject s ON s.repository_id = r.repository_id \
     ) \
     SELECT COALESCE(ph.rejection_reason, '') \
       FROM subject s \
       JOIN promotion_history ph \
         ON ph.source_repo_id = s.repository_id AND ph.status = 'rejected' \
       JOIN artifacts a ON a.id = ph.artifact_id \
      WHERE (ph.artifact_id = s.id \
             AND COALESCE(ph.policy_result->>'rejected_checksum_sha256' = s.checksum, \
                          ph.created_at >= s.updated_at)) \
         OR (s.is_manifest AND ",
    crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!("a"),
    " AND 'sha256:' || (ph.policy_result->>'rejected_checksum_sha256') \
                    IN (SELECT digest FROM image)) \
      ORDER BY ph.created_at DESC \
      LIMIT 1"
);

/// Why `artifact_id` may not be promoted when a reviewer rejected the bytes it
/// holds ([`STANDING_REJECTION_SQL`]); `None` when no rejection stands. Read by
/// the promotion policy, which every promote path runs before the copy and
/// again where it is recorded, and by the promotion rules.
pub(crate) async fn standing_rejection(db: &PgPool, artifact_id: Uuid) -> Result<Option<String>> {
    let reason: Option<String> = sqlx::query_scalar(STANDING_REJECTION_SQL)
        .bind(artifact_id)
        .fetch_optional(db)
        .await?;
    Ok(reason.map(|reason| {
        format!(
            "Artifact was rejected for promotion ({reason}). Upload corrected content, \
             or have an administrator promote it with skip_policy_check"
        )
    }))
}

/// Build the block-unscanned violation for a genuinely-unscanned artifact.
/// Pure (no DB): the message is fixed and the detail payload carries the
/// machine-readable reason token. Caller is responsible for only invoking this
/// when `block_unscanned` is enabled and [`ScanState::is_unscanned`] is true.
fn build_unscanned_violation(state: ScanState) -> PolicyViolation {
    PolicyViolation {
        rule: "block-unscanned".to_string(),
        severity: "high".to_string(),
        message: "Artifact has no completed security scan".to_string(),
        details: Some(serde_json::json!({
            "scan_state": state.reason_token(),
        })),
    }
}

/// The `block_on_fail` violation (#7713): graded `high` like
/// `block-unscanned`, so it blocks.
fn build_scan_failed_violation() -> PolicyViolation {
    PolicyViolation {
        rule: "block-on-fail".to_string(),
        severity: "high".to_string(),
        message: "The latest security scan of the artifact failed".to_string(),
        details: None,
    }
}

/// The `block_uncataloged` violation (#4994): graded `high` like
/// `block-unscanned`, so it blocks.
fn build_uncataloged_violation() -> PolicyViolation {
    PolicyViolation {
        rule: "block-uncataloged".to_string(),
        severity: "high".to_string(),
        message: format!(
            "Artifact: {}",
            crate::services::policy_service::UNCATALOGED_VIOLATION
        ),
        details: Some(serde_json::json!({
            "scan_completeness": "not_cataloged",
        })),
    }
}

/// Assemble a [`CveSummary`] from a latest-scan [`ScanRow`] and the open-CVE
/// id list. Pure (no DB): the severity counts come straight from the scan row
/// and `open_cves` is carried through verbatim. Kept separate from the SQL
/// execution so the mapping is covered by unit tests.
fn build_cve_summary(scan: ScanRow, open_cves: Vec<String>) -> CveSummary {
    CveSummary {
        critical_count: scan.critical_count,
        high_count: scan.high_count,
        medium_count: scan.medium_count,
        low_count: scan.low_count,
        total_count: scan.findings_count,
        open_cves,
    }
}

/// Evaluate CVE counts against a severity threshold, returning a violation for
/// each severity at or above it that has findings.
fn evaluate_cve_thresholds(
    summary: &CveSummary,
    max_severity: &str,
    block_on_fail: bool,
) -> Vec<PolicyViolation> {
    let refused = severities_at_or_above(max_severity);
    [
        ("critical", summary.critical_count),
        ("high", summary.high_count),
        ("medium", summary.medium_count),
        ("low", summary.low_count),
    ]
    .into_iter()
    .filter(|(severity, count)| *count > 0 && refused.contains(severity))
    .map(|(severity, count)| PolicyViolation {
        rule: "cve-severity-threshold".to_string(),
        severity: severity.to_string(),
        message: format!(
            "Found {} {} vulnerabilities (max allowed: 0)",
            count,
            if severity == "high" {
                "high severity"
            } else {
                severity
            },
        ),
        details: Some(serde_json::json!({
            "count": count,
            "max_allowed": 0,
            "block_on_fail": block_on_fail
        })),
    })
    .collect()
}

/// Evaluate age-based promotion gates, returning violations when the artifact
/// hasn't been in staging long enough or is too old.
fn evaluate_age_gates(
    artifact_created_at: chrono::DateTime<chrono::Utc>,
    min_staging_hours: Option<i32>,
    max_artifact_age_days: Option<i32>,
) -> Vec<PolicyViolation> {
    let now = chrono::Utc::now();
    let mut violations = Vec::new();

    if let Some(min_hours) = min_staging_hours {
        let hours_in_staging = (now - artifact_created_at).num_hours();
        if hours_in_staging < min_hours as i64 {
            violations.push(PolicyViolation {
                rule: "min-staging-time".to_string(),
                severity: "high".to_string(),
                message: format!(
                    "Artifact has only been in staging for {} hours (minimum: {} hours)",
                    hours_in_staging, min_hours
                ),
                details: Some(serde_json::json!({
                    "hours_in_staging": hours_in_staging,
                    "min_staging_hours": min_hours
                })),
            });
        }
    }

    if let Some(max_days) = max_artifact_age_days {
        let age_days = (now - artifact_created_at).num_days();
        if age_days > max_days as i64 {
            violations.push(PolicyViolation {
                rule: "max-artifact-age".to_string(),
                severity: "medium".to_string(),
                message: format!(
                    "Artifact is {} days old (maximum: {} days)",
                    age_days, max_days
                ),
                details: Some(serde_json::json!({
                    "age_days": age_days,
                    "max_artifact_age_days": max_days
                })),
            });
        }
    }

    violations
}

/// Evaluate whether an artifact meets the signature requirement.
fn evaluate_signature_requirement(has_signature: bool) -> Vec<PolicyViolation> {
    if has_signature {
        return vec![];
    }

    vec![PolicyViolation {
        rule: "require-signature".to_string(),
        severity: "high".to_string(),
        message: "Artifact does not have a valid signature".to_string(),
        details: None,
    }]
}

/// Evaluate licenses found in an SBOM against a license policy, returning
/// violations for denied or unrecognized licenses.
fn evaluate_license_policy(
    summary: &LicenseSummary,
    policy: &LicensePolicyConfig,
) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();
    let mut denied_found = Vec::new();
    let mut unknown_found = Vec::new();

    for license in &summary.licenses_found {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};
        match license_standing(license, &policy.denied_licenses, &policy.allowed_licenses) {
            LicenseStanding::Denied => denied_found.push(license.clone()),
            LicenseStanding::Unlisted if !policy.allow_unknown => {
                unknown_found.push(license.clone())
            }
            LicenseStanding::Unlisted | LicenseStanding::Accepted => {}
        }
    }

    if !denied_found.is_empty() {
        violations.push(PolicyViolation {
            rule: "license-compliance".to_string(),
            severity: match policy.action {
                PolicyAction::Block => "critical".to_string(),
                PolicyAction::Warn => "medium".to_string(),
                PolicyAction::Allow => "low".to_string(),
            },
            message: format!(
                "Found {} denied licenses: {}",
                denied_found.len(),
                denied_found.join(", ")
            ),
            details: Some(serde_json::json!({
                "denied_licenses": denied_found,
                "policy_name": policy.name
            })),
        });
    }

    if !unknown_found.is_empty() {
        violations.push(PolicyViolation {
            rule: "license-compliance".to_string(),
            severity: "medium".to_string(),
            message: format!(
                "Found {} licenses not in allowed list: {}",
                unknown_found.len(),
                unknown_found.join(", ")
            ),
            details: Some(serde_json::json!({
                "unknown_licenses": unknown_found,
                "policy_name": policy.name
            })),
        });
    }

    violations
}

/// Escalate the current action based on a violation's severity.
/// "critical" or "high" severity always escalates to Block; anything else
/// escalates to Warn unless already at Block.
fn escalate_action_by_severity(current: PolicyAction, severity: &str) -> PolicyAction {
    if severity == "critical" || severity == "high" {
        return PolicyAction::Block;
    }
    if current != PolicyAction::Block {
        return PolicyAction::Warn;
    }
    current
}

/// Escalate the current action based on a policy's configured action.
fn escalate_action_by_policy(current: PolicyAction, policy_action: &PolicyAction) -> PolicyAction {
    match policy_action {
        PolicyAction::Block => PolicyAction::Block,
        PolicyAction::Warn if current != PolicyAction::Block => PolicyAction::Warn,
        _ => current,
    }
}

/// Collect violations and escalate the action for each one using a severity-based
/// escalation strategy.
fn collect_with_severity_escalation(
    violations: &mut Vec<PolicyViolation>,
    action: &mut PolicyAction,
    new_violations: Vec<PolicyViolation>,
) {
    for v in new_violations {
        *action = escalate_action_by_severity(*action, &v.severity);
        violations.push(v);
    }
}

/// Evaluate CVEs against a scan policy, or apply the default critical-CVE policy
/// when no scan policy is configured.
fn evaluate_cves_against_policy(
    summary: &CveSummary,
    scan_policy: Option<&ScanPolicyConfig>,
    violations: &mut Vec<PolicyViolation>,
    action: &mut PolicyAction,
) {
    if let Some(policy) = scan_policy {
        let cve_violations =
            evaluate_cve_thresholds(summary, &policy.max_severity, policy.block_on_fail);
        collect_with_severity_escalation(violations, action, cve_violations);
        return;
    }

    // Default policy: block on any critical CVEs
    if summary.critical_count > 0 {
        *action = PolicyAction::Block;
        violations.push(PolicyViolation {
            rule: "default-cve-policy".to_string(),
            severity: "critical".to_string(),
            message: format!(
                "Artifact has {} critical vulnerabilities",
                summary.critical_count
            ),
            details: Some(serde_json::json!({
                "cves": summary.open_cves
            })),
        });
    }
}

/// Evaluate licenses against a license policy.
///
/// An artifact with no known license is only warned about, whatever the
/// policy's action (#7692): most SBOMs do not record the license a package
/// declares, so refusing would stop well licensed packages.
fn evaluate_licenses_against_policy(
    summary: &LicenseSummary,
    policy: &LicensePolicyConfig,
    violations: &mut Vec<PolicyViolation>,
    action: &mut PolicyAction,
) {
    if summary.licenses_found.is_empty() {
        if !policy.allow_unknown {
            *action = escalate_action_by_policy(*action, &PolicyAction::Warn);
            violations.push(PolicyViolation {
                rule: "license-compliance".to_string(),
                severity: "medium".to_string(),
                message: format!(
                    "No license is known for the artifact, so it could not be checked against \
                     license policy '{}'",
                    policy.name
                ),
                details: Some(serde_json::json!({ "policy_name": policy.name })),
            });
        }
        return;
    }
    let license_violations = evaluate_license_policy(summary, policy);
    for v in license_violations {
        *action = escalate_action_by_policy(*action, &policy.action);
        violations.push(v);
    }
}

pub struct PromotionPolicyService {
    db: PgPool,
}

impl PromotionPolicyService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    pub async fn evaluate_artifact(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
    ) -> Result<PolicyEvaluationResult> {
        self.evaluate_promotion(artifact_id, repository_id, None)
            .await
    }

    /// [`Self::evaluate_artifact`] for a promotion into `gate`'s target.
    pub async fn evaluate_promotion(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        gate: Option<PromotionGateContext>,
    ) -> Result<PolicyEvaluationResult> {
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;
        // (rule, why it passes) for every rule this evaluation applies.
        let mut applied: Vec<(String, String)> = Vec::new();

        // #7654: a reviewer's rejection of these bytes refuses the promotion.
        if let Some(message) = standing_rejection(&self.db, artifact_id).await? {
            action = PolicyAction::Block;
            violations.push(PolicyViolation {
                rule: "artifact-rejected".to_string(),
                severity: "critical".to_string(),
                message,
                details: None,
            });
        }

        let cve_summary = self.get_cve_summary_for(artifact_id, gate).await?;
        let license_summary = self.get_license_summary(artifact_id).await?;
        let scan_policy = self.get_scan_policy(repository_id).await?;
        let license_policy = self.get_license_policy(repository_id).await?;

        if let Some(ref summary) = cve_summary {
            evaluate_cves_against_policy(
                summary,
                scan_policy.as_ref(),
                &mut violations,
                &mut action,
            );
        }

        if let Some(ref summary) = cve_summary {
            let rule = if scan_policy.is_some() {
                "cve-severity-threshold"
            } else {
                "default-cve-policy"
            };
            applied.push((
                rule.to_string(),
                format!(
                    "{} open finding(s), none above the policy threshold",
                    summary.total_count
                ),
            ));
        }

        if let Some(ref policy) = license_policy {
            // Without an SBOM no license is known either.
            let unknown = LicenseSummary {
                licenses_found: vec![],
                denied_licenses: vec![],
                unknown_licenses: vec![],
            };
            let summary = license_summary.as_ref().unwrap_or(&unknown);
            evaluate_licenses_against_policy(summary, policy, &mut violations, &mut action);
            applied.push((
                "license-compliance".to_string(),
                if summary.licenses_found.is_empty() {
                    format!(
                        "no license is known, which policy '{}' accepts",
                        policy.name
                    )
                } else {
                    format!(
                        "license(s) {} allowed by policy '{}'",
                        summary.licenses_found.join(", "),
                        policy.name
                    )
                },
            ));
        }

        if let Some(ref policy) = scan_policy {
            self.evaluate_block_unscanned(artifact_id, policy, &mut violations, &mut action)
                .await?;
            if policy.block_unscanned {
                applied.push((
                    "block-unscanned".to_string(),
                    "a security scan has completed".to_string(),
                ));
            }

            // #7713: the same `block_on_fail` the download gate enforces.
            if policy.block_on_fail {
                if crate::services::scan_state::any_latest_scan_failed(&self.db, artifact_id, None)
                    .await?
                {
                    let violation = build_scan_failed_violation();
                    action = escalate_action_by_severity(action, &violation.severity);
                    violations.push(violation);
                }
                applied.push((
                    "block-on-fail".to_string(),
                    "no scanner's latest scan failed".to_string(),
                ));
            }

            // #4994: the same `block_uncataloged` the download gate enforces.
            if policy.block_uncataloged {
                let uncataloged = crate::services::scan_state::any_latest_uncataloged(
                    &self.db,
                    artifact_id,
                    None,
                )
                .await?;
                if crate::services::policy_service::block_uncataloged_violated(
                    policy.block_uncataloged,
                    uncataloged,
                ) {
                    let violation = build_uncataloged_violation();
                    action = escalate_action_by_severity(action, &violation.severity);
                    violations.push(violation);
                }
                applied.push((
                    "block-uncataloged".to_string(),
                    "no scanner's latest scan left the artifact uncataloged".to_string(),
                ));
            }

            self.evaluate_age_and_signature(
                artifact_id,
                repository_id,
                policy,
                &mut violations,
                &mut action,
                &mut applied,
            )
            .await?;
        }

        // #4147: the `scan_policies.predicates` block (#4058 conda predicates,
        // #4050 origin predicates) was evaluated by the DOWNLOAD gate only.
        // This gate reads the same `scan_policies` rows for `max_severity`,
        // `block_unscanned`, the age gates and `require_signature`, but never
        // looked at `predicates` — so a channel allowlist or an origin-kind
        // restriction that blocked a download waved the SAME artifact through
        // a promotion, which is precisely the operation that raises its trust
        // level. Verified on a live deployment: a policy scoped to the source
        // repository with `conda.allowed_channels` (and, separately,
        // `conda.denied_channels`, `conda.denied_licenses` and
        // `origin.allowed_kinds`) promoted with `policy_violations: []`, while
        // the same policy's `max_severity` blocked correctly.
        //
        // Predicate violations are graded `high`, which escalates the action to
        // Block through the same rule `block-unscanned` and `require-signature`
        // use: a predicate is a categorical statement about what the artifact
        // IS, not a severity count, so there is no meaningful "warn" grade.
        let predicate_passes = self
            .evaluate_policy_predicates(artifact_id, repository_id, &mut violations, &mut action)
            .await?;

        let passed = violations.is_empty();
        let mut gate_results = build_gate_results(&applied, &violations);
        // Every predicate that was checked and held is reported too, one entry
        // each, under the same `policy-predicate` rule its failures use; the
        // reason carries the predicate token. A verified attestation names how
        // it verified (method, key or identity, issuer).
        let attestation = if predicate_passes
            .iter()
            .any(|p| p.contains("[conda.attestation]"))
        {
            verified_attestation_reason(&self.db, artifact_id).await?
        } else {
            None
        };
        gate_results.extend(predicate_pass_gate_results(
            predicate_passes,
            attestation.as_deref(),
        ));

        Ok(PolicyEvaluationResult {
            passed,
            action,
            violations,
            cve_summary,
            license_summary,
            gate_results,
        })
    }

    /// Evaluate the `scan_policies.predicates` blocks for this artifact,
    /// delegating to [`PolicyService::evaluate_predicates`] so the promotion
    /// gate and the download gate cannot disagree about what a predicate
    /// means. The message already names the policy and carries the fired
    /// predicate's stable token (`[conda.channel]`, `[origin.kind]`, ...), so
    /// it is used verbatim as the violation message (#4147).
    async fn evaluate_policy_predicates(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        violations: &mut Vec<PolicyViolation>,
        action: &mut PolicyAction,
    ) -> Result<Vec<String>> {
        let outcome = PolicyService::new(self.db.clone())
            .evaluate_predicates_with_passes(artifact_id, repository_id)
            .await?;

        for message in outcome.violations {
            let violation = PolicyViolation {
                rule: "policy-predicate".to_string(),
                severity: "high".to_string(),
                message,
                details: None,
            };
            *action = escalate_action_by_severity(*action, &violation.severity);
            violations.push(violation);
        }

        Ok(outcome.passes)
    }

    /// Evaluate age gates and signature requirements from a scan policy.
    async fn evaluate_age_and_signature(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        policy: &ScanPolicyConfig,
        violations: &mut Vec<PolicyViolation>,
        action: &mut PolicyAction,
        applied: &mut Vec<(String, String)>,
    ) -> Result<()> {
        if let Some(hours) = policy.min_staging_hours {
            applied.push((
                "min-staging-time".to_string(),
                format!("staged for at least {hours} hour(s)"),
            ));
        }
        if let Some(days) = policy.max_artifact_age_days {
            applied.push((
                "max-artifact-age".to_string(),
                format!("younger than {days} day(s)"),
            ));
        }
        let has_age_constraints =
            policy.min_staging_hours.is_some() || policy.max_artifact_age_days.is_some();

        if has_age_constraints {
            if let Some(created_at) = self.get_artifact_created_at(artifact_id).await? {
                let age_violations = evaluate_age_gates(
                    created_at,
                    policy.min_staging_hours,
                    policy.max_artifact_age_days,
                );
                collect_with_severity_escalation(violations, action, age_violations);
            }
        }

        if policy.require_signature {
            let attestation = verified_attestation_reason(&self.db, artifact_id).await?;
            applied.push((
                "require-signature".to_string(),
                attestation
                    .clone()
                    .unwrap_or_else(|| "signed by the repository's active signing key".to_string()),
            ));
            let has_signature = attestation.is_some()
                || self
                    .check_artifact_signature(artifact_id, repository_id)
                    .await?;
            let sig_violations = evaluate_signature_requirement(has_signature);
            for v in sig_violations {
                *action = PolicyAction::Block;
                violations.push(v);
            }
        }

        Ok(())
    }

    /// Enforce the `block_unscanned` gate (#1643). When the resolved scan
    /// policy sets `block_unscanned = true` and the artifact is genuinely
    /// unscanned -- no completed scan, with the reason being a missing,
    /// in-progress, or crashed scan rather than "scanning does not apply to
    /// this format" -- record a Block violation. When `block_unscanned = false`
    /// and the artifact is unscanned, the artifact is allowed through but a WARN
    /// is logged so the fail-open is never silent.
    ///
    /// A "not applicable" scan state (every scan row is a marker that the
    /// scanner does not apply to the artifact's format) is treated as
    /// scanned-OK and never blocks, regardless of the toggle.
    async fn evaluate_block_unscanned(
        &self,
        artifact_id: Uuid,
        policy: &ScanPolicyConfig,
        violations: &mut Vec<PolicyViolation>,
        action: &mut PolicyAction,
    ) -> Result<()> {
        let state = self.get_scan_state(artifact_id).await?;

        if !state.is_unscanned() {
            // Completed or NotApplicable: nothing to enforce here.
            return Ok(());
        }

        if policy.block_unscanned {
            let violation = build_unscanned_violation(state);
            *action = escalate_action_by_severity(*action, &violation.severity);
            violations.push(violation);
        } else {
            // Fail-open is a deliberate, documented choice when the operator
            // leaves block_unscanned = false -- but it must never be silent.
            warn!(
                artifact_id = %artifact_id,
                scan_state = state.reason_token(),
                "Promoting an artifact with no completed security scan: \
                 scan_policies.block_unscanned is false, so promotion is allowed. \
                 Set block_unscanned = true to block unscanned artifacts."
            );
        }

        Ok(())
    }

    /// Fetch all `scan_results` rows for an artifact and classify the overall
    /// scan state. Thin DB wrapper around the pure
    /// [`classify_gated_scan_state`](crate::services::scan_state::classify_gated_scan_state).
    async fn get_scan_state(&self, artifact_id: Uuid) -> Result<ScanState> {
        let rows: Vec<ScanStateRow> = sqlx::query_as(SCAN_STATE_SQL)
            .bind(artifact_id)
            .bind(Option::<&str>::None)
            .fetch_all(&self.db)
            .await?;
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

    #[cfg(test)]
    async fn get_cve_summary(&self, artifact_id: Uuid) -> Result<Option<CveSummary>> {
        self.get_cve_summary_for(artifact_id, None).await
    }

    async fn get_cve_summary_for(
        &self,
        artifact_id: Uuid,
        gate: Option<PromotionGateContext>,
    ) -> Result<Option<CveSummary>> {
        let target = gate.map(|g| g.target_repository_id);
        let may_acknowledge = gate.is_some_and(|g| g.promoter_may_acknowledge);
        let scan: Option<ScanRow> = sqlx::query_as(OPEN_FINDING_COUNTS_SQL)
            .bind(artifact_id)
            .bind(target)
            .bind(may_acknowledge)
            .fetch_optional(&self.db)
            .await?;

        let Some(scan) = scan else {
            return Ok(None);
        };

        let open_cves: Vec<String> = sqlx::query_scalar(OPEN_CVES_SQL)
            .bind(artifact_id)
            .bind(target)
            .bind(may_acknowledge)
            .fetch_all(&self.db)
            .await?;

        Ok(Some(build_cve_summary(scan, open_cves)))
    }

    async fn get_license_summary(&self, artifact_id: Uuid) -> Result<Option<LicenseSummary>> {
        #[derive(sqlx::FromRow)]
        struct SbomRow {
            licenses: Option<Vec<String>>,
        }

        let sbom: Option<SbomRow> = sqlx::query_as(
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
        .await?;

        Ok(sbom.map(|s| LicenseSummary {
            licenses_found: s.licenses.unwrap_or_default(),
            denied_licenses: vec![],
            unknown_licenses: vec![],
        }))
    }

    async fn get_artifact_created_at(
        &self,
        artifact_id: Uuid,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
        Ok(
            sqlx::query_scalar(r#"SELECT created_at FROM artifacts WHERE id = $1"#)
                .bind(artifact_id)
                .fetch_optional(&self.db)
                .await?,
        )
    }

    async fn check_artifact_signature(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
    ) -> Result<bool> {
        // Check if the repository has a signing config with active signing
        let has_sig: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM repository_signing_config rsc
                JOIN signing_keys sk ON sk.id = rsc.signing_key_id
                WHERE rsc.repository_id = $1 AND sk.is_active = true
            )
            "#,
        )
        .bind(repository_id)
        .fetch_one(&self.db)
        .await?;

        if !has_sig {
            // No signing config means we can't verify — treat as unsigned
            return Ok(false);
        }

        // Check if the artifact has been signed (has a signing audit entry).
        // #2535: require the signing key to still be active so a signature from
        // a revoked or rotated-away key does not satisfy the gate.
        // GHSA-g5cx-gp8x-3whr: and require the marker to name the bytes the
        // row holds now. Bytes written over a signed artifact under the same
        // row were never signed.
        let signed: bool = sqlx::query_scalar(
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
        .await?;

        Ok(signed)
    }

    /// The scan policy a promotion out of `repository_id` answers to: every
    /// enabled policy the download gate applies there, as one ([`strictest_policy`]).
    async fn get_scan_policy(&self, repository_id: Uuid) -> Result<Option<ScanPolicyConfig>> {
        let policies = PolicyService::new(self.db.clone())
            .applicable_policies(repository_id)
            .await?;
        Ok(strictest_policy(&policies))
    }

    async fn get_license_policy(&self, repository_id: Uuid) -> Result<Option<LicensePolicyConfig>> {
        #[derive(sqlx::FromRow)]
        struct LicensePolicyRow {
            name: String,
            allowed_licenses: Option<Vec<String>>,
            denied_licenses: Option<Vec<String>>,
            allow_unknown: bool,
            action: String,
        }

        let policy: Option<LicensePolicyRow> = sqlx::query_as(
            r#"
            SELECT name, allowed_licenses, denied_licenses, allow_unknown, action
            FROM license_policies
            WHERE (repository_id = $1 OR repository_id IS NULL) AND is_enabled = true
            ORDER BY repository_id DESC NULLS LAST, created_at DESC, id
            LIMIT 1
            "#,
        )
        .bind(repository_id)
        .fetch_optional(&self.db)
        .await?;

        Ok(policy.map(|p| LicensePolicyConfig {
            name: p.name,
            allowed_licenses: p.allowed_licenses.unwrap_or_default(),
            denied_licenses: p.denied_licenses.unwrap_or_default(),
            allow_unknown: p.allow_unknown,
            action: PolicyAction::parse(&p.action).unwrap_or(PolicyAction::Warn),
        }))
    }
}

/// What a promotion requires of an artifact under the scan policies that apply.
#[derive(Debug, Clone)]
struct ScanPolicyConfig {
    max_severity: String,
    block_unscanned: bool,
    block_on_fail: bool,
    block_uncataloged: bool,
    min_staging_hours: Option<i32>,
    max_artifact_age_days: Option<i32>,
    require_signature: bool,
}

/// `policies` as the one policy that refuses exactly what any of them refuses:
/// the strictest value of each setting. `None` when no policy applies. Their
/// predicates are evaluated per policy (`evaluate_policy_predicates`).
fn strictest_policy(policies: &[ScanPolicy]) -> Option<ScanPolicyConfig> {
    // The strictest threshold is the one that refuses the most severities.
    let max_severity = policies
        .iter()
        .map(|p| p.max_severity.as_str())
        .max_by_key(|severity| severities_at_or_above(severity).len())?;
    Some(ScanPolicyConfig {
        max_severity: max_severity.to_string(),
        block_unscanned: policies.iter().any(|p| p.block_unscanned),
        block_on_fail: policies.iter().any(|p| p.block_on_fail),
        block_uncataloged: policies.iter().any(|p| p.block_uncataloged),
        min_staging_hours: policies.iter().filter_map(|p| p.min_staging_hours).max(),
        max_artifact_age_days: policies
            .iter()
            .filter_map(|p| p.max_artifact_age_days)
            .min(),
        require_signature: policies.iter().any(|p| p.require_signature),
    })
}

#[derive(Debug, Clone)]
struct LicensePolicyConfig {
    name: String,
    allowed_licenses: Vec<String>,
    denied_licenses: Vec<String>,
    allow_unknown: bool,
    action: PolicyAction,
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // =======================================================================
    // build_cve_summary tests (row -> summary assembly, no DB)
    // =======================================================================

    fn scan_row(critical: i32, high: i32, medium: i32, low: i32, findings: i32) -> ScanRow {
        ScanRow {
            critical_count: critical,
            high_count: high,
            medium_count: medium,
            low_count: low,
            findings_count: findings,
        }
    }

    #[test]
    fn test_build_cve_summary_maps_counts_and_carries_open_cves() {
        let open = vec!["CVE-2021-44228".to_string(), "CVE-2019-10744".to_string()];
        let summary = build_cve_summary(scan_row(1, 2, 3, 4, 10), open.clone());

        assert_eq!(summary.critical_count, 1);
        assert_eq!(summary.high_count, 2);
        assert_eq!(summary.medium_count, 3);
        assert_eq!(summary.low_count, 4);
        // total_count maps from the scan row's findings_count, not the open-CVE len.
        assert_eq!(summary.total_count, 10);
        assert_eq!(summary.open_cves, open);
    }

    #[test]
    fn test_build_cve_summary_empty_open_cves_is_passing_shape() {
        let summary = build_cve_summary(scan_row(0, 0, 0, 0, 0), Vec::new());

        assert!(summary.open_cves.is_empty());
        assert_eq!(summary.total_count, 0);
        // An all-zero summary with no open CVEs must not trip a block-on-CVE gate.
        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_build_cve_summary_preserves_open_cve_order_and_dupes() {
        // The helper carries the open-CVE list through verbatim; dedupe/order is
        // the SQL's responsibility (DISTINCT), not this pure mapper's.
        let open = vec![
            "CVE-A".to_string(),
            "CVE-A".to_string(),
            "CVE-B".to_string(),
        ];
        let summary = build_cve_summary(scan_row(0, 1, 0, 0, 5), open.clone());
        assert_eq!(summary.open_cves, open);
    }

    #[test]
    fn test_open_cves_sql_targets_scan_findings_not_cve_history() {
        // Guards the #1620 repoint: the query must read unacknowledged,
        // cve_id-bearing rows from the latest completed scan's scan_findings,
        // and must NOT touch the dead cve_history table.
        assert!(OPEN_CVES_SQL.contains("FROM scan_findings sf"));
        assert!(OPEN_CVES_SQL.contains("FROM finding_acknowledgements fa"));
        assert!(OPEN_CVES_SQL.contains("cve_id IS NOT NULL"));
        assert!(OPEN_CVES_SQL.contains("artifact_current_scan_ids"));
        assert!(!OPEN_CVES_SQL.contains("cve_history"));
    }

    #[test]
    fn test_cve_sql_spans_every_scanner_not_just_the_last_to_finish() {
        // Regression: both queries used to pick ONE latest completed row with
        // `ORDER BY created_at DESC LIMIT 1`, ignoring scan_type. With two or more
        // engines enabled, whichever finished last supplied the entire CVE verdict
        // and the others' findings never reached the gate — so a clean scan that
        // completed after a critical-bearing one silently unblocked promotion.
        for sql in [OPEN_FINDING_COUNTS_SQL, OPEN_CVES_SQL] {
            assert!(
                sql.contains("artifact_current_scan_ids"),
                "query must window per scanner, not take one global latest row"
            );
            assert!(
                !sql.contains("LIMIT 1"),
                "a global LIMIT 1 is what hid other scanners' findings"
            );
        }
        // The counts query must not turn "never scanned" into "scanned, all zeros":
        // an unfiltered aggregate always returns a row, which the caller would read
        // as a clean scan instead of `None`.
        assert!(
            OPEN_FINDING_COUNTS_SQL.contains("HAVING EXISTS"),
            "no completed scan must still yield zero rows"
        );
        // One finding per identity at its highest severity, not a row count: two
        // engines reporting a CVE are one finding.
        assert!(OPEN_FINDING_COUNTS_SQL.contains("MAX(finding_severity_rank(severity))"));
        assert!(OPEN_FINDING_COUNTS_SQL.contains("GROUP BY finding_class"));
        assert!(!OPEN_FINDING_COUNTS_SQL.contains("SUM("));

        // Open findings: a decision counts only if it reaches the target (#5153).
        assert!(OPEN_FINDING_COUNTS_SQL.contains("FROM finding_acknowledgements fa"));
        assert!(OPEN_FINDING_COUNTS_SQL.contains("($3::boolean AND fa.repository_id"));
        assert!(OPEN_FINDING_COUNTS_SQL.contains("narrower.max_severity_rank"));
        assert!(OPEN_FINDING_COUNTS_SQL.contains("status = 'completed'"));
    }

    // =======================================================================
    // evaluate_cve_thresholds tests
    // =======================================================================

    #[test]
    fn test_cve_threshold_evaluation() {
        let summary = CveSummary {
            critical_count: 2,
            high_count: 5,
            medium_count: 10,
            low_count: 20,
            total_count: 37,
            open_cves: vec!["CVE-2024-1234".to_string()],
        };

        let violations = evaluate_cve_thresholds(&summary, "high", true);
        assert_eq!(violations.len(), 2);

        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn test_cve_threshold_medium_blocks_all_three() {
        let summary = CveSummary {
            critical_count: 1,
            high_count: 2,
            medium_count: 3,
            low_count: 0,
            total_count: 6,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "medium", true);
        assert_eq!(violations.len(), 3);

        let severities: Vec<&str> = violations.iter().map(|v| v.severity.as_str()).collect();
        assert!(severities.contains(&"critical"));
        assert!(severities.contains(&"high"));
        assert!(severities.contains(&"medium"));
    }

    /// #7712: the "low" threshold counts low findings too; "medium" does not.
    #[test]
    fn test_cve_threshold_low_counts_low_findings_7712() {
        let summary = CveSummary {
            critical_count: 1,
            high_count: 1,
            medium_count: 1,
            low_count: 10,
            total_count: 13,
            open_cves: vec![],
        };

        let severities = |max_severity: &str| -> Vec<String> {
            evaluate_cve_thresholds(&summary, max_severity, false)
                .into_iter()
                .map(|v| v.severity)
                .collect()
        };
        assert_eq!(severities("low"), ["critical", "high", "medium", "low"]);
        assert_eq!(severities("medium"), ["critical", "high", "medium"]);
    }

    #[test]
    fn test_cve_threshold_unknown_severity_defaults() {
        let summary = CveSummary {
            critical_count: 1,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            total_count: 2,
            open_cves: vec![],
        };

        // An unknown max_severity counts every severity, as on the download gate.
        let violations = evaluate_cve_thresholds(&summary, "foobar", true);
        assert_eq!(violations.len(), 2);
    }

    #[test]
    fn test_cve_threshold_no_violations_when_clean() {
        let summary = CveSummary {
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 5,
            total_count: 5,
            open_cves: vec![],
        };

        // critical threshold: only critical > 0 fails
        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert!(violations.is_empty());

        // high threshold: critical=0 ok, high=0 ok
        let violations = evaluate_cve_thresholds(&summary, "high", true);
        assert!(violations.is_empty());

        // medium threshold: critical=0 ok, high=0 ok, medium=0 ok
        let violations = evaluate_cve_thresholds(&summary, "medium", false);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_cve_threshold_case_insensitive() {
        let summary = CveSummary {
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            total_count: 1,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "CRITICAL", true);
        assert_eq!(violations.len(), 1);

        let violations = evaluate_cve_thresholds(&summary, "Critical", true);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn test_cve_threshold_violation_details_include_block_on_fail() {
        let summary = CveSummary {
            critical_count: 5,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            total_count: 5,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert_eq!(violations.len(), 1);
        let details = violations[0].details.as_ref().unwrap();
        assert_eq!(details["count"], 5);
        assert_eq!(details["max_allowed"], 0);
        assert_eq!(details["block_on_fail"], true);

        let violations = evaluate_cve_thresholds(&summary, "critical", false);
        let details = violations[0].details.as_ref().unwrap();
        assert_eq!(details["block_on_fail"], false);
    }

    #[test]
    fn test_cve_threshold_violation_rule_name() {
        let summary = CveSummary {
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            total_count: 1,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert_eq!(violations[0].rule, "cve-severity-threshold");
        assert_eq!(violations[0].severity, "critical");
    }

    #[test]
    fn test_cve_threshold_high_message_formatting() {
        let summary = CveSummary {
            critical_count: 0,
            high_count: 3,
            medium_count: 0,
            low_count: 0,
            total_count: 3,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "high", true);
        assert_eq!(violations.len(), 1);
        // "high" severity gets special message formatting "high severity"
        assert!(violations[0].message.contains("high severity"));
    }

    #[test]
    fn test_cve_threshold_critical_message_formatting() {
        let summary = CveSummary {
            critical_count: 2,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            total_count: 2,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert_eq!(violations.len(), 1);
        // "critical" does not get the "high severity" special formatting
        assert!(violations[0].message.contains("critical"));
        assert!(!violations[0].message.contains("critical severity"));
    }

    #[test]
    fn test_cve_threshold_critical_only_checks_critical() {
        // Only critical CVEs cause violations
        let summary = CveSummary {
            critical_count: 0,
            high_count: 100,
            medium_count: 200,
            low_count: 300,
            total_count: 600,
            open_cves: vec![],
        };

        let violations = evaluate_cve_thresholds(&summary, "critical", true);
        assert!(violations.is_empty());
    }

    // =======================================================================
    // evaluate_license_policy tests
    // =======================================================================

    #[test]
    fn test_license_policy_evaluation() {
        let summary = LicenseSummary {
            licenses_found: vec![
                "MIT".to_string(),
                "GPL-3.0".to_string(),
                "Apache-2.0".to_string(),
            ],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "test-policy".to_string(),
            allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("GPL-3.0"));
    }

    #[test]
    fn test_license_policy_no_violations_all_allowed() {
        let summary = LicenseSummary {
            licenses_found: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "permissive".to_string(),
            allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec![],
            allow_unknown: false,
            action: PolicyAction::Allow,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_license_policy_denied_takes_precedence_over_allowed() {
        // MIT is in both allowed and denied lists; denied should win
        let summary = LicenseSummary {
            licenses_found: vec!["MIT".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "contradictory".to_string(),
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec!["MIT".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "license-compliance");
        assert!(violations[0].message.contains("denied"));
    }

    #[test]
    fn test_license_policy_unknown_license_not_in_allowed_list() {
        let summary = LicenseSummary {
            licenses_found: vec!["BSD-3-Clause".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "strict".to_string(),
            allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec![],
            allow_unknown: false,
            action: PolicyAction::Warn,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("not in allowed list"));
        assert!(violations[0].message.contains("BSD-3-Clause"));
        assert_eq!(violations[0].severity, "medium");
    }

    #[test]
    fn test_license_policy_allow_unknown_permits_unlisted() {
        let summary = LicenseSummary {
            licenses_found: vec!["BSD-3-Clause".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "lenient".to_string(),
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec![],
            allow_unknown: true,
            action: PolicyAction::Warn,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_license_policy_empty_allowed_list_skips_unknown_check() {
        // When allowed_licenses is empty, the code has a guard:
        // !policy.allowed_licenses.is_empty() && ...
        // So no unknown violation should be produced.
        let summary = LicenseSummary {
            licenses_found: vec!["WhateverLicense".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "no-allowed-list".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec![],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_license_policy_case_insensitive_matching() {
        let summary = LicenseSummary {
            licenses_found: vec!["mit".to_string(), "gpl-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "case-test".to_string(),
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        // "mit" matches "MIT" via to_uppercase(), "gpl-3.0" matches "GPL-3.0"
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("denied"));
    }

    #[test]
    fn test_license_policy_severity_maps_to_action() {
        let summary = LicenseSummary {
            licenses_found: vec!["AGPL-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        // Block action => "critical" severity
        let policy_block = LicensePolicyConfig {
            name: "block-policy".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["AGPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };
        let violations = evaluate_license_policy(&summary, &policy_block);
        assert_eq!(violations[0].severity, "critical");

        // Warn action => "medium" severity
        let policy_warn = LicensePolicyConfig {
            name: "warn-policy".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["AGPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Warn,
        };
        let violations = evaluate_license_policy(&summary, &policy_warn);
        assert_eq!(violations[0].severity, "medium");

        // Allow action => "low" severity
        let policy_allow = LicensePolicyConfig {
            name: "allow-policy".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["AGPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Allow,
        };
        let violations = evaluate_license_policy(&summary, &policy_allow);
        assert_eq!(violations[0].severity, "low");
    }

    #[test]
    fn test_license_policy_details_include_policy_name() {
        let summary = LicenseSummary {
            licenses_found: vec!["GPL-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "corporate-policy".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        let details = violations[0].details.as_ref().unwrap();
        assert_eq!(details["policy_name"], "corporate-policy");
        let denied = details["denied_licenses"].as_array().unwrap();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0], "GPL-3.0");
    }

    #[test]
    fn test_license_policy_multiple_denied_and_unknown() {
        let summary = LicenseSummary {
            licenses_found: vec![
                "MIT".to_string(),
                "GPL-3.0".to_string(),
                "AGPL-3.0".to_string(),
                "WTFPL".to_string(),
                "Unlicense".to_string(),
            ],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "multi".to_string(),
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string(), "AGPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        // 2 denied licenses => 1 denied violation
        // WTFPL and Unlicense not in allowed list => 1 unknown violation
        assert_eq!(violations.len(), 2);
        assert_eq!(violations[0].rule, "license-compliance");
        assert!(violations[0].message.contains("2 denied"));
        assert_eq!(violations[1].rule, "license-compliance");
        assert!(violations[1]
            .message
            .contains("2 licenses not in allowed list"));
    }

    /// #7692: with unknown licenses not allowed, an artifact without a known
    /// license is reported, as a warning even under the action "block".
    #[test]
    fn test_no_known_license_warns_and_never_blocks_7692() {
        let summary = LicenseSummary {
            licenses_found: vec![],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        for policy_action in [
            PolicyAction::Allow,
            PolicyAction::Warn,
            PolicyAction::Block,
        ] {
            for allow_unknown in [false, true] {
                let policy = LicensePolicyConfig {
                    name: "mit-only".to_string(),
                    allowed_licenses: vec!["MIT".to_string()],
                    denied_licenses: vec![],
                    allow_unknown,
                    action: policy_action,
                };
                let mut violations = Vec::new();
                let mut action = PolicyAction::Allow;
                evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);
                if allow_unknown {
                    assert!(violations.is_empty());
                    assert_eq!(action, PolicyAction::Allow);
                } else {
                    assert_eq!(violations.len(), 1);
                    assert_eq!(violations[0].rule, "license-compliance");
                    assert_eq!(violations[0].severity, "medium");
                    assert_eq!(action, PolicyAction::Warn);
                }
            }
        }
    }

    #[test]
    fn test_license_policy_no_licenses_found() {
        let summary = LicenseSummary {
            licenses_found: vec![],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };

        let policy = LicensePolicyConfig {
            name: "empty".to_string(),
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };

        let violations = evaluate_license_policy(&summary, &policy);
        assert!(violations.is_empty());
    }

    // =======================================================================
    // Data model serialization tests
    // =======================================================================

    #[test]
    fn test_policy_violation_serialization() {
        let violation = PolicyViolation {
            rule: "cve-severity-threshold".to_string(),
            severity: "critical".to_string(),
            message: "Found 5 critical vulnerabilities".to_string(),
            details: Some(serde_json::json!({"count": 5})),
        };

        let json = serde_json::to_value(&violation).unwrap();
        assert_eq!(json["rule"], "cve-severity-threshold");
        assert_eq!(json["severity"], "critical");
        assert_eq!(json["details"]["count"], 5);
    }

    #[test]
    fn test_policy_violation_without_details() {
        let violation = PolicyViolation {
            rule: "test-rule".to_string(),
            severity: "low".to_string(),
            message: "test".to_string(),
            details: None,
        };

        let json = serde_json::to_value(&violation).unwrap();
        assert!(json["details"].is_null());
    }

    #[test]
    fn test_policy_evaluation_result_passed() {
        let result = PolicyEvaluationResult {
            passed: true,
            action: PolicyAction::Allow,
            violations: vec![],
            cve_summary: None,
            license_summary: None,
            gate_results: vec![],
        };

        assert!(result.passed);
        assert!(result.violations.is_empty());
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["passed"], true);
    }

    #[test]
    fn test_policy_evaluation_result_failed() {
        let result = PolicyEvaluationResult {
            passed: false,
            action: PolicyAction::Block,
            violations: vec![PolicyViolation {
                rule: "cve-severity-threshold".to_string(),
                severity: "critical".to_string(),
                message: "Found critical CVEs".to_string(),
                details: None,
            }],
            cve_summary: Some(CveSummary {
                critical_count: 3,
                high_count: 1,
                medium_count: 0,
                low_count: 0,
                total_count: 4,
                open_cves: vec!["CVE-2024-0001".to_string()],
            }),
            license_summary: None,
            gate_results: vec![],
        };

        assert!(!result.passed);
        assert_eq!(result.violations.len(), 1);
        assert_eq!(result.cve_summary.as_ref().unwrap().critical_count, 3);
    }

    #[test]
    fn test_cve_summary_serialization_roundtrip() {
        let summary = CveSummary {
            critical_count: 2,
            high_count: 5,
            medium_count: 10,
            low_count: 20,
            total_count: 37,
            open_cves: vec!["CVE-2024-1234".to_string(), "CVE-2024-5678".to_string()],
        };

        let json = serde_json::to_string(&summary).unwrap();
        let parsed: CveSummary = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.critical_count, 2);
        assert_eq!(parsed.high_count, 5);
        assert_eq!(parsed.medium_count, 10);
        assert_eq!(parsed.low_count, 20);
        assert_eq!(parsed.total_count, 37);
        assert_eq!(parsed.open_cves.len(), 2);
    }

    #[test]
    fn test_license_summary_serialization_roundtrip() {
        let summary = LicenseSummary {
            licenses_found: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string()],
            unknown_licenses: vec!["CustomLicense".to_string()],
        };

        let json = serde_json::to_string(&summary).unwrap();
        let parsed: LicenseSummary = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.licenses_found.len(), 2);
        assert_eq!(parsed.denied_licenses.len(), 1);
        assert_eq!(parsed.unknown_licenses.len(), 1);
    }

    #[test]
    fn test_policy_action_serialization() {
        let result = PolicyEvaluationResult {
            passed: true,
            action: PolicyAction::Warn,
            violations: vec![],
            cve_summary: None,
            license_summary: None,
            gate_results: vec![],
        };

        let json = serde_json::to_value(&result).unwrap();
        // PolicyAction should serialize to its string form
        assert!(json["action"].is_string());
    }

    // =======================================================================
    // evaluate_age_gates tests
    // =======================================================================

    #[test]
    fn test_age_gates_no_constraints() {
        let created = chrono::Utc::now() - chrono::Duration::hours(1);
        let violations = evaluate_age_gates(created, None, None);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_age_gates_min_staging_hours_passes() {
        let created = chrono::Utc::now() - chrono::Duration::hours(25);
        let violations = evaluate_age_gates(created, Some(24), None);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_age_gates_min_staging_hours_fails() {
        let created = chrono::Utc::now() - chrono::Duration::hours(2);
        let violations = evaluate_age_gates(created, Some(24), None);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "min-staging-time");
        assert_eq!(violations[0].severity, "high");
        assert!(violations[0].message.contains("minimum: 24 hours"));
    }

    #[test]
    fn test_age_gates_max_artifact_age_passes() {
        let created = chrono::Utc::now() - chrono::Duration::days(5);
        let violations = evaluate_age_gates(created, None, Some(30));
        assert!(violations.is_empty());
    }

    #[test]
    fn test_age_gates_max_artifact_age_fails() {
        let created = chrono::Utc::now() - chrono::Duration::days(60);
        let violations = evaluate_age_gates(created, None, Some(30));
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "max-artifact-age");
        assert_eq!(violations[0].severity, "medium");
        assert!(violations[0].message.contains("maximum: 30 days"));
    }

    #[test]
    fn test_age_gates_both_constraints_both_fail() {
        let created = chrono::Utc::now() - chrono::Duration::days(60);
        let violations = evaluate_age_gates(created, Some(2000), Some(30));
        // Too old (60 > 30 days) but also not in staging long enough (60 days < 2000 hours)
        assert_eq!(violations.len(), 2);
        let rules: Vec<&str> = violations.iter().map(|v| v.rule.as_str()).collect();
        assert!(rules.contains(&"min-staging-time"));
        assert!(rules.contains(&"max-artifact-age"));
    }

    #[test]
    fn test_age_gates_both_constraints_pass() {
        let created = chrono::Utc::now() - chrono::Duration::days(5);
        let violations = evaluate_age_gates(created, Some(24), Some(30));
        assert!(violations.is_empty());
    }

    #[test]
    fn test_age_gates_min_staging_boundary() {
        // Exactly at the boundary should pass (>= not >)
        let created = chrono::Utc::now() - chrono::Duration::hours(24);
        let violations = evaluate_age_gates(created, Some(24), None);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_age_gates_max_age_boundary() {
        // Exactly at the boundary should pass (<= not <)
        let created = chrono::Utc::now() - chrono::Duration::days(30);
        let violations = evaluate_age_gates(created, None, Some(30));
        assert!(violations.is_empty());
    }

    #[test]
    fn test_age_gates_details_include_values() {
        let created = chrono::Utc::now() - chrono::Duration::hours(2);
        let violations = evaluate_age_gates(created, Some(24), None);
        let details = violations[0].details.as_ref().unwrap();
        assert_eq!(details["min_staging_hours"], 24);
        assert!(details["hours_in_staging"].as_i64().unwrap() < 24);
    }

    // =======================================================================
    // evaluate_signature_requirement tests
    // =======================================================================

    #[test]
    fn test_signature_requirement_has_signature() {
        let violations = evaluate_signature_requirement(true);
        assert!(violations.is_empty());
    }

    #[test]
    fn test_signature_requirement_no_signature() {
        let violations = evaluate_signature_requirement(false);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "require-signature");
        assert_eq!(violations[0].severity, "high");
        assert!(violations[0]
            .message
            .contains("does not have a valid signature"));
    }

    // =======================================================================
    // escalate_action_by_severity tests
    // =======================================================================

    #[test]
    fn test_escalate_action_by_severity_critical_always_blocks() {
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, "critical"),
            PolicyAction::Block
        );
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Warn, "critical"),
            PolicyAction::Block
        );
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Block, "critical"),
            PolicyAction::Block
        );
    }

    #[test]
    fn test_escalate_action_by_severity_high_always_blocks() {
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, "high"),
            PolicyAction::Block
        );
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Warn, "high"),
            PolicyAction::Block
        );
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Block, "high"),
            PolicyAction::Block
        );
    }

    #[test]
    fn test_escalate_action_by_severity_medium_escalates_to_warn() {
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, "medium"),
            PolicyAction::Warn
        );
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Warn, "medium"),
            PolicyAction::Warn
        );
    }

    #[test]
    fn test_escalate_action_by_severity_medium_does_not_downgrade_block() {
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Block, "medium"),
            PolicyAction::Block
        );
    }

    #[test]
    fn test_escalate_action_by_severity_low_escalates_to_warn() {
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, "low"),
            PolicyAction::Warn
        );
    }

    #[test]
    fn test_escalate_action_by_severity_low_does_not_downgrade_block() {
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Block, "low"),
            PolicyAction::Block
        );
    }

    #[test]
    fn test_escalate_action_by_severity_unknown_severity_escalates_to_warn() {
        // Any severity string that is not "critical" or "high" follows the else branch
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, "unknown"),
            PolicyAction::Warn
        );
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, ""),
            PolicyAction::Warn
        );
    }

    // =======================================================================
    // escalate_action_by_policy tests
    // =======================================================================

    #[test]
    fn test_escalate_action_by_policy_block_always_wins() {
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Allow, &PolicyAction::Block),
            PolicyAction::Block
        );
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Warn, &PolicyAction::Block),
            PolicyAction::Block
        );
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Block, &PolicyAction::Block),
            PolicyAction::Block
        );
    }

    #[test]
    fn test_escalate_action_by_policy_warn_escalates_from_allow() {
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Allow, &PolicyAction::Warn),
            PolicyAction::Warn
        );
    }

    #[test]
    fn test_escalate_action_by_policy_warn_keeps_warn() {
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Warn, &PolicyAction::Warn),
            PolicyAction::Warn
        );
    }

    #[test]
    fn test_escalate_action_by_policy_warn_does_not_downgrade_block() {
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Block, &PolicyAction::Warn),
            PolicyAction::Block
        );
    }

    #[test]
    fn test_escalate_action_by_policy_allow_preserves_current() {
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Allow, &PolicyAction::Allow),
            PolicyAction::Allow
        );
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Warn, &PolicyAction::Allow),
            PolicyAction::Warn
        );
        assert_eq!(
            escalate_action_by_policy(PolicyAction::Block, &PolicyAction::Allow),
            PolicyAction::Block
        );
    }

    // =======================================================================
    // collect_with_severity_escalation tests
    // =======================================================================

    #[test]
    fn test_collect_with_severity_escalation_empty_input() {
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;
        collect_with_severity_escalation(&mut violations, &mut action, vec![]);
        assert!(violations.is_empty());
        assert_eq!(action, PolicyAction::Allow);
    }

    #[test]
    fn test_collect_with_severity_escalation_single_critical() {
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;
        let new = vec![PolicyViolation {
            rule: "test".to_string(),
            severity: "critical".to_string(),
            message: "critical issue".to_string(),
            details: None,
        }];
        collect_with_severity_escalation(&mut violations, &mut action, new);
        assert_eq!(violations.len(), 1);
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn test_collect_with_severity_escalation_single_medium() {
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;
        let new = vec![PolicyViolation {
            rule: "test".to_string(),
            severity: "medium".to_string(),
            message: "medium issue".to_string(),
            details: None,
        }];
        collect_with_severity_escalation(&mut violations, &mut action, new);
        assert_eq!(violations.len(), 1);
        assert_eq!(action, PolicyAction::Warn);
    }

    #[test]
    fn test_collect_with_severity_escalation_mixed_severities() {
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;
        let new = vec![
            PolicyViolation {
                rule: "rule-1".to_string(),
                severity: "low".to_string(),
                message: "low issue".to_string(),
                details: None,
            },
            PolicyViolation {
                rule: "rule-2".to_string(),
                severity: "medium".to_string(),
                message: "medium issue".to_string(),
                details: None,
            },
            PolicyViolation {
                rule: "rule-3".to_string(),
                severity: "high".to_string(),
                message: "high issue".to_string(),
                details: None,
            },
        ];
        collect_with_severity_escalation(&mut violations, &mut action, new);
        assert_eq!(violations.len(), 3);
        // After processing low -> Warn, medium -> Warn (already), high -> Block
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn test_collect_with_severity_escalation_appends_to_existing() {
        let mut violations = vec![PolicyViolation {
            rule: "existing".to_string(),
            severity: "low".to_string(),
            message: "pre-existing violation".to_string(),
            details: None,
        }];
        let mut action = PolicyAction::Warn;
        let new = vec![PolicyViolation {
            rule: "new".to_string(),
            severity: "medium".to_string(),
            message: "new violation".to_string(),
            details: None,
        }];
        collect_with_severity_escalation(&mut violations, &mut action, new);
        assert_eq!(violations.len(), 2);
        assert_eq!(violations[0].rule, "existing");
        assert_eq!(violations[1].rule, "new");
        // medium with current=Warn stays Warn
        assert_eq!(action, PolicyAction::Warn);
    }

    #[test]
    fn test_collect_with_severity_escalation_does_not_downgrade() {
        let mut violations = Vec::new();
        let mut action = PolicyAction::Block;
        let new = vec![PolicyViolation {
            rule: "test".to_string(),
            severity: "low".to_string(),
            message: "low issue".to_string(),
            details: None,
        }];
        collect_with_severity_escalation(&mut violations, &mut action, new);
        assert_eq!(violations.len(), 1);
        // Block should not be downgraded by a low severity violation
        assert_eq!(action, PolicyAction::Block);
    }

    // =======================================================================
    // evaluate_cves_against_policy tests
    // =======================================================================

    #[test]
    fn test_evaluate_cves_with_scan_policy() {
        let summary = CveSummary {
            critical_count: 2,
            high_count: 3,
            medium_count: 0,
            low_count: 0,
            total_count: 5,
            open_cves: vec!["CVE-2025-001".to_string()],
        };
        let scan_policy = ScanPolicyConfig {
            max_severity: "high".to_string(),
            block_unscanned: false,
            block_on_fail: true,
            block_uncataloged: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            require_signature: false,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_cves_against_policy(&summary, Some(&scan_policy), &mut violations, &mut action);

        // "high" threshold: max_critical=0, max_high=0
        // critical_count=2 > 0, high_count=3 > 0 => 2 violations
        assert_eq!(violations.len(), 2);
        // Both critical and high are >= "high" severity, so action should be Block
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn test_evaluate_cves_with_scan_policy_no_violations() {
        let summary = CveSummary {
            critical_count: 0,
            high_count: 0,
            medium_count: 5,
            low_count: 10,
            total_count: 15,
            open_cves: vec![],
        };
        let scan_policy = ScanPolicyConfig {
            max_severity: "critical".to_string(),
            block_unscanned: false,
            block_on_fail: false,
            block_uncataloged: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            require_signature: false,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_cves_against_policy(&summary, Some(&scan_policy), &mut violations, &mut action);

        assert!(violations.is_empty());
        assert_eq!(action, PolicyAction::Allow);
    }

    #[test]
    fn test_evaluate_cves_default_policy_blocks_on_critical() {
        let summary = CveSummary {
            critical_count: 3,
            high_count: 10,
            medium_count: 20,
            low_count: 30,
            total_count: 63,
            open_cves: vec!["CVE-2025-100".to_string(), "CVE-2025-101".to_string()],
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_cves_against_policy(&summary, None, &mut violations, &mut action);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "default-cve-policy");
        assert_eq!(violations[0].severity, "critical");
        assert!(violations[0].message.contains("3 critical"));
        assert_eq!(action, PolicyAction::Block);

        // Check that details include the open CVEs
        let details = violations[0].details.as_ref().unwrap();
        let cves = details["cves"].as_array().unwrap();
        assert_eq!(cves.len(), 2);
    }

    #[test]
    fn test_evaluate_cves_default_policy_ignores_non_critical() {
        let summary = CveSummary {
            critical_count: 0,
            high_count: 50,
            medium_count: 100,
            low_count: 200,
            total_count: 350,
            open_cves: vec![],
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_cves_against_policy(&summary, None, &mut violations, &mut action);

        // Default policy only cares about critical CVEs
        assert!(violations.is_empty());
        assert_eq!(action, PolicyAction::Allow);
    }

    #[test]
    fn test_evaluate_cves_against_policy_preserves_existing_violations() {
        let summary = CveSummary {
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            total_count: 1,
            open_cves: vec![],
        };
        let mut violations = vec![PolicyViolation {
            rule: "pre-existing".to_string(),
            severity: "low".to_string(),
            message: "already here".to_string(),
            details: None,
        }];
        let mut action = PolicyAction::Warn;

        evaluate_cves_against_policy(&summary, None, &mut violations, &mut action);

        // Should have the pre-existing + the new default-cve-policy violation
        assert_eq!(violations.len(), 2);
        assert_eq!(violations[0].rule, "pre-existing");
        assert_eq!(violations[1].rule, "default-cve-policy");
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn test_evaluate_cves_with_medium_threshold_policy() {
        let summary = CveSummary {
            critical_count: 0,
            high_count: 0,
            medium_count: 5,
            low_count: 0,
            total_count: 5,
            open_cves: vec![],
        };
        let scan_policy = ScanPolicyConfig {
            max_severity: "medium".to_string(),
            block_unscanned: false,
            block_on_fail: true,
            block_uncataloged: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            require_signature: false,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_cves_against_policy(&summary, Some(&scan_policy), &mut violations, &mut action);

        // "medium" threshold: (0, 0, 0) - medium_count=5 > 0 => violation
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].severity, "medium");
        // medium severity escalates to Warn (not Block)
        assert_eq!(action, PolicyAction::Warn);
    }

    // =======================================================================
    // evaluate_licenses_against_policy tests
    // =======================================================================

    #[test]
    fn test_evaluate_licenses_against_policy_denied_license_with_block() {
        let summary = LicenseSummary {
            licenses_found: vec!["GPL-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "strict".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);

        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("denied"));
        // Policy action is Block, so escalate_action_by_policy should set Block
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn test_evaluate_licenses_against_policy_denied_license_with_warn() {
        let summary = LicenseSummary {
            licenses_found: vec!["GPL-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "lenient".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Warn,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);

        assert_eq!(violations.len(), 1);
        // Policy action is Warn, current is Allow => escalated to Warn
        assert_eq!(action, PolicyAction::Warn);
    }

    #[test]
    fn test_evaluate_licenses_against_policy_no_violations() {
        let summary = LicenseSummary {
            licenses_found: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "permissive".to_string(),
            allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec![],
            allow_unknown: false,
            action: PolicyAction::Block,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);

        assert!(violations.is_empty());
        assert_eq!(action, PolicyAction::Allow);
    }

    #[test]
    fn test_evaluate_licenses_against_policy_preserves_existing_state() {
        let summary = LicenseSummary {
            licenses_found: vec!["AGPL-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "test".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["AGPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Warn,
        };
        let mut violations = vec![PolicyViolation {
            rule: "earlier-rule".to_string(),
            severity: "low".to_string(),
            message: "earlier".to_string(),
            details: None,
        }];
        let mut action = PolicyAction::Block;

        evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);

        // Should append the new violation
        assert_eq!(violations.len(), 2);
        assert_eq!(violations[0].rule, "earlier-rule");
        assert_eq!(violations[1].rule, "license-compliance");
        // Block should not be downgraded by Warn policy
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn test_evaluate_licenses_against_policy_allow_action_preserves_current() {
        let summary = LicenseSummary {
            licenses_found: vec!["GPL-3.0".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "report-only".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Allow,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);

        // Violations are still recorded even with Allow policy
        assert_eq!(violations.len(), 1);
        // Allow policy does not escalate the action
        assert_eq!(action, PolicyAction::Allow);
    }

    #[test]
    fn test_evaluate_licenses_against_policy_multiple_violations_escalate_once() {
        // Both denied and unknown violations with a Block policy
        let summary = LicenseSummary {
            licenses_found: vec!["GPL-3.0".to_string(), "WTFPL".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "strict-multi".to_string(),
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };
        let mut violations = Vec::new();
        let mut action = PolicyAction::Allow;

        evaluate_licenses_against_policy(&summary, &policy, &mut violations, &mut action);

        // 1 denied (GPL-3.0) + 1 unknown (WTFPL not in allowed list)
        assert_eq!(violations.len(), 2);
        assert_eq!(action, PolicyAction::Block);
    }

    // =======================================================================
    // block_unscanned violation tests (#1643). The scan-state classifier
    // itself is unit-tested in `crate::services::scan_state`.
    // =======================================================================

    #[test]
    fn test_build_unscanned_violation_shape() {
        let v = build_unscanned_violation(ScanState::NeverScanned);
        assert_eq!(v.rule, "block-unscanned");
        assert_eq!(v.severity, "high");
        assert_eq!(v.message, "Artifact has no completed security scan");
        let details = v.details.as_ref().unwrap();
        assert_eq!(details["scan_state"], "never_scanned");
    }

    #[test]
    fn test_build_unscanned_violation_high_severity_escalates_to_block() {
        // The violation severity is "high", which escalate_action_by_severity
        // always promotes to Block -- i.e. the gate genuinely blocks promotion.
        let v = build_unscanned_violation(ScanState::Failed);
        assert_eq!(
            escalate_action_by_severity(PolicyAction::Allow, &v.severity),
            PolicyAction::Block
        );
    }

    /// Every enabled policy counts, whatever order the rows come back in
    /// (#7691): the result is the strictest value of each setting.
    #[test]
    fn strictest_policy_does_not_depend_on_row_order_7691() {
        let policy = |max_severity: &str| ScanPolicy {
            id: Uuid::new_v4(),
            name: max_severity.to_string(),
            repository_id: None,
            max_severity: max_severity.to_string(),
            block_unscanned: false,
            block_on_fail: false,
            block_uncataloged: false,
            is_enabled: true,
            min_staging_hours: None,
            max_artifact_age_days: None,
            require_signature: false,
            predicates: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let mut policies = [
            ScanPolicy {
                block_unscanned: true,
                min_staging_hours: Some(24),
                max_artifact_age_days: Some(90),
                ..policy("critical")
            },
            ScanPolicy {
                require_signature: true,
                min_staging_hours: Some(48),
                max_artifact_age_days: Some(30),
                ..policy("medium")
            },
            ScanPolicy {
                block_on_fail: true,
                block_uncataloged: true,
                ..policy("high")
            },
        ];
        for _ in 0..policies.len() {
            policies.rotate_left(1);
            let merged = strictest_policy(&policies).expect("a policy applies");
            assert_eq!(merged.max_severity, "medium");
            assert!(merged.block_unscanned && merged.block_on_fail && merged.block_uncataloged);
            assert!(merged.require_signature);
            assert_eq!(merged.min_staging_hours, Some(48));
            assert_eq!(merged.max_artifact_age_days, Some(30));
        }
        assert!(strictest_policy(&[]).is_none());
    }

    // =======================================================================
    // check_artifact_signature: revocation re-gate (#2535)
    //
    // DB-backed: requires a live Postgres via DATABASE_URL (a throwaway,
    // migrated instance — NOT the rig DB). Each test scopes its rows to a
    // freshly-created repository so it is safe against a shared test database.
    // =======================================================================

    async fn sig_test_pool() -> Option<PgPool> {
        crate::testing::try_pool_with(4).await
    }

    async fn seed_repo(pool: &PgPool) -> Uuid {
        let key = format!("sig-gate-test-{}", Uuid::new_v4().as_simple());
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO repositories (key, name, format, repo_type, storage_path) \
             VALUES ($1, $1, 'rpm', 'local', '/tmp/test') RETURNING id",
        )
        .bind(&key)
        .fetch_one(pool)
        .await
        .expect("failed to create test repository")
    }

    async fn seed_artifact(pool: &PgPool, repo: Uuid) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO artifacts \
                (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $2, 1, repeat('a', 64), 'application/octet-stream', $2) \
             RETURNING id",
        )
        .bind(repo)
        .bind(format!("pkg-{}.rpm", Uuid::new_v4().as_simple()))
        .fetch_one(pool)
        .await
        .expect("failed to create test artifact")
    }

    /// Insert one scan row for `artifact`, optionally carrying an
    /// unacknowledged finding with `cve`. `age_seconds` orders the rows.
    #[allow(clippy::too_many_arguments)]
    async fn seed_scan_with_counts(
        pool: &PgPool,
        artifact: Uuid,
        repo: Uuid,
        scan_type: &str,
        critical: i32,
        high: i32,
        cve: Option<&str>,
        age_seconds: i64,
    ) -> Uuid {
        let scan_id = sqlx::query_scalar::<_, Uuid>(
            r#"
            INSERT INTO scan_results (
                artifact_id, repository_id, scan_type, status,
                findings_count, critical_count, high_count, medium_count, low_count, info_count,
                started_at, completed_at, created_at, checksum_sha256
            )
            VALUES ($1, $2, $3, 'completed', $4 + $5, $4, $5, 0, 0, 0,
                    NOW() - make_interval(secs => $6::double precision),
                    NOW() - make_interval(secs => $6::double precision),
                    NOW() - make_interval(secs => $6::double precision),
                    (SELECT checksum_sha256 FROM artifacts WHERE id = $1))
            RETURNING id
            "#,
        )
        .bind(artifact)
        .bind(repo)
        .bind(scan_type)
        .bind(critical)
        .bind(high)
        .bind(age_seconds as f64)
        .fetch_one(pool)
        .await
        .expect("failed to insert scan_result");

        if let Some(cve) = cve {
            sqlx::query(
                "INSERT INTO scan_findings \
                 (scan_result_id, artifact_id, severity, title, cve_id, source, is_acknowledged) \
                 VALUES ($1, $2, 'critical', 'seeded', $3, 'test', false)",
            )
            .bind(scan_id)
            .bind(artifact)
            .bind(cve)
            .execute(pool)
            .await
            .expect("failed to insert scan_finding");
        }
        // The counts come from open findings (#5153), so seed the highs as rows.
        for i in 0..high {
            sqlx::query(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, source) \
                 VALUES ($1, $2, 'high', $3, 'test')",
            )
            .bind(scan_id)
            .bind(artifact)
            .bind(format!("seeded high {i}"))
            .execute(pool)
            .await
            .expect("failed to insert a high finding");
        }
        scan_id
    }

    /// Executes the rewritten `OPEN_FINDING_COUNTS_SQL` and `OPEN_CVES_SQL`
    /// against a real database with TWO scanners.
    ///
    /// The sibling test in this module pins the SQL *strings*, which guards
    /// against a revert but proves nothing about what Postgres actually
    /// returns — and these are runtime-checked `query_as` calls, so a broken
    /// query ships and fails at request time. This test is the behavioural
    /// half: a clean scan that completed AFTER a critical-bearing one from a
    /// different engine must not hide that engine's findings.
    #[tokio::test]
    async fn cve_summary_spans_every_scanner_not_just_the_last_to_finish() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;

        let artifact = seed_artifact(&pool, repo).await;
        // Older engine found a critical + 2 highs...
        seed_scan_with_counts(
            &pool,
            artifact,
            repo,
            "grype",
            1,
            2,
            Some("CVE-3138-1111"),
            3600,
        )
        .await;
        // ...a different engine then finished clean, more recently.
        seed_scan_with_counts(&pool, artifact, repo, "dependency", 0, 0, None, 60).await;

        let summary = svc
            .get_cve_summary(artifact)
            .await
            .expect("cve summary query failed")
            .expect("an artifact with completed scans must have a summary");

        assert_eq!(
            summary.critical_count, 1,
            "a later clean scan from a second engine must not hide the first engine's critical"
        );
        assert_eq!(summary.high_count, 2, "high counts must span scanners too");
        assert!(
            summary.open_cves.contains(&"CVE-3138-1111".to_string()),
            "the older engine's open CVE must still reach the gate, got {:?}",
            summary.open_cves
        );

        // "Never scanned" must stay distinguishable from "scanned and clean":
        // an ungrouped aggregate without `HAVING COUNT(*) > 0` would return one
        // all-zeros row here and read as a clean scan.
        let unscanned = seed_artifact(&pool, repo).await;
        assert!(
            svc.get_cve_summary(unscanned)
                .await
                .expect("cve summary query failed")
                .is_none(),
            "an artifact with no completed scan must yield None, not a zeroed summary"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
    }

    /// GHSA-x3mh-8r9w-7f29: a completed scan that could not grade an
    /// operating-system package is no scan to `block_unscanned`, so the
    /// promotion is refused. The same row without the reason is a scan.
    #[tokio::test]
    async fn block_unscanned_refuses_an_os_package_no_scan_graded() {
        use crate::services::scan_state::OS_RELEASE_UNKNOWN_REASON;
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;
        sqlx::query(
            "INSERT INTO scan_policies \
                (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                 is_enabled, require_signature) \
             VALUES ($1, $2, 'critical', true, false, true, false)",
        )
        .bind(format!("x3mh-unscanned-{repo}"))
        .bind(repo)
        .execute(&pool)
        .await
        .expect("seed block_unscanned policy");

        let mut refused = Vec::new();
        for reason in [Some(OS_RELEASE_UNKNOWN_REASON), None] {
            let artifact = seed_artifact(&pool, repo).await;
            sqlx::query(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                     scan_completeness, scan_completeness_reason, started_at, completed_at) \
                 VALUES ($1, $2, 'grype', 'completed', 'partial', $3, NOW(), NOW())",
            )
            .bind(artifact)
            .bind(repo)
            .bind(reason)
            .execute(&pool)
            .await
            .expect("seed scan");
            let result = svc
                .evaluate_artifact(artifact, repo)
                .await
                .expect("evaluate");
            let unscanned = result
                .violations
                .iter()
                .find(|v| v.rule == "block-unscanned")
                .and_then(|v| v.details.as_ref())
                .map(|d| d["scan_state"].clone());
            refused.push(unscanned);
        }

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
        assert_eq!(
            refused,
            [Some(serde_json::json!("os_release_unknown")), None]
        );
    }

    /// A rescan that fails after a scan that could not grade the package does
    /// not make it a scanned one: `block_unscanned` still refuses the promotion.
    #[tokio::test]
    async fn block_unscanned_still_refuses_after_a_failed_rescan() {
        use crate::services::scan_state::OS_RELEASE_UNKNOWN_REASON;
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;
        sqlx::query(
            "INSERT INTO scan_policies \
                (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                 is_enabled, require_signature) \
             VALUES ($1, $2, 'critical', true, false, true, false)",
        )
        .bind(format!("x3mh-failed-rescan-{repo}"))
        .bind(repo)
        .execute(&pool)
        .await
        .expect("seed block_unscanned policy");
        let artifact = seed_artifact(&pool, repo).await;
        // (status, reason, age in seconds): could not grade, then the rescan failed.
        let scans: [(&str, Option<&str>, f64); 2] = [
            ("completed", Some(OS_RELEASE_UNKNOWN_REASON), 60.0),
            ("failed", None, 0.0),
        ];
        for (status, reason, age) in scans {
            sqlx::query(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                     scan_completeness, scan_completeness_reason, started_at, completed_at, \
                     created_at, checksum_sha256) \
                 VALUES ($1, $2, 'grype', $3, 'partial', $4, \
                         NOW() - make_interval(secs => $5::double precision), \
                         NOW() - make_interval(secs => $5::double precision), \
                         NOW() - make_interval(secs => $5::double precision), \
                         (SELECT checksum_sha256 FROM artifacts WHERE id = $1))",
            )
            .bind(artifact)
            .bind(repo)
            .bind(status)
            .bind(reason)
            .bind(age)
            .execute(&pool)
            .await
            .expect("seed scan");
        }
        let result = svc
            .evaluate_artifact(artifact, repo)
            .await
            .expect("evaluate");
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
        let unscanned = result
            .violations
            .iter()
            .find(|v| v.rule == "block-unscanned")
            .and_then(|v| v.details.as_ref())
            .map(|d| d["scan_state"].clone());
        assert_eq!(unscanned, Some(serde_json::json!("os_release_unknown")));
    }

    /// #7691: a promotion answers to every enabled policy of the source
    /// repository, and saving one of them again does not change the answer.
    #[tokio::test]
    async fn promotion_evaluates_every_enabled_scan_policy_7691() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;
        let artifact = seed_artifact(&pool, repo).await;
        seed_scan_with_counts(&pool, artifact, repo, "grype", 0, 1, None, 60).await;
        for severity in ["high", "critical"] {
            sqlx::query(
                "INSERT INTO scan_policies \
                    (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                     is_enabled, require_signature) \
                 VALUES ($1, $2, $3, false, false, true, false)",
            )
            .bind(format!("7691-{severity}-{repo}"))
            .bind(repo)
            .bind(severity)
            .execute(&pool)
            .await
            .expect("seed policy");
        }
        let mut refused = Vec::new();
        // Saving a policy again moves its row, which is what used to decide.
        for resaved in ["none", "high", "critical"] {
            sqlx::query(
                "UPDATE scan_policies SET updated_at = NOW() \
                 WHERE repository_id = $1 AND max_severity = $2",
            )
            .bind(repo)
            .bind(resaved)
            .execute(&pool)
            .await
            .expect("save the policy again");
            let result = svc
                .evaluate_artifact(artifact, repo)
                .await
                .expect("evaluate");
            refused.push(
                result.action == PolicyAction::Block
                    && result
                        .violations
                        .iter()
                        .any(|v| v.rule == "cve-severity-threshold"),
            );
        }
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
        assert_eq!(refused, [true, true, true]);
    }

    /// #7712: for every threshold, the promotion gate reports a finding exactly
    /// when the download gate refuses it. Low and medium ones only warn there.
    #[tokio::test]
    async fn promotion_counts_the_findings_a_download_is_refused_for_7712() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;
        sqlx::query(
            "INSERT INTO scan_policies \
                (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                 is_enabled, require_signature) \
             VALUES ($1, $2, 'low', false, false, true, false)",
        )
        .bind(format!("7712-{repo}"))
        .bind(repo)
        .execute(&pool)
        .await
        .expect("seed policy");

        let mut decisions = Vec::new();
        for severity in ["critical", "high", "medium", "low", "info"] {
            let artifact = seed_artifact(&pool, repo).await;
            let scan = seed_scan_with_counts(&pool, artifact, repo, "grype", 0, 0, None, 60).await;
            sqlx::query(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, source) \
                 VALUES ($1, $2, $3, 'seeded', 'test')",
            )
            .bind(scan)
            .bind(artifact)
            .bind(severity)
            .execute(&pool)
            .await
            .expect("seed finding");
            for threshold in ["critical", "high", "medium", "low"] {
                sqlx::query("UPDATE scan_policies SET max_severity = $2 WHERE repository_id = $1")
                    .bind(repo)
                    .bind(threshold)
                    .execute(&pool)
                    .await
                    .expect("set the threshold");
                let promotion = svc
                    .evaluate_artifact(artifact, repo)
                    .await
                    .expect("promotion gate");
                let download = PolicyService::new(pool.clone())
                    .evaluate_artifact(artifact, repo)
                    .await
                    .expect("download gate");
                decisions.push((
                    format!("{severity} finding, threshold {threshold}"),
                    promotion.passed,
                    download.allowed,
                    promotion.action,
                ));
            }
        }
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;

        for (case, promotion, download, _) in &decisions {
            assert_eq!(promotion, download, "{case}");
        }
        let (case, passed, _, action) = &decisions[15];
        assert_eq!(case, "low finding, threshold low");
        assert_eq!((*passed, *action), (false, PolicyAction::Warn));
    }

    /// #7713: `block_on_fail` refuses a promotion on the failed scan the
    /// download gate refuses on: some scanner's latest scan failed, whatever
    /// another scanner concluded, and not a scanner that does not apply.
    #[tokio::test]
    async fn block_on_fail_refuses_a_promotion_like_a_download_7713() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;
        sqlx::query(
            "INSERT INTO scan_policies \
                (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                 is_enabled, require_signature) \
             VALUES ($1, $2, 'critical', false, true, true, false)",
        )
        .bind(format!("7713-{repo}"))
        .bind(repo)
        .execute(&pool)
        .await
        .expect("seed block_on_fail policy");

        let mut decisions = Vec::new();
        // (scan type, status, age in seconds) of each scan of the artifact.
        let cases: [&[(&str, &str, f64)]; 4] = [
            &[("grype", "failed", 0.0)],
            &[("grype", "failed", 60.0), ("dependency", "completed", 0.0)],
            &[("grype", "failed", 60.0), ("grype", "completed", 0.0)],
            &[("grype", "not_applicable", 0.0)],
        ];
        for scans in cases {
            let artifact = seed_artifact(&pool, repo).await;
            for (scan_type, status, age) in scans {
                sqlx::query(
                    "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                         started_at, completed_at, created_at, checksum_sha256) \
                     SELECT id, $2, $3, $4, \
                            NOW() - make_interval(secs => $5::double precision), \
                            NOW() - make_interval(secs => $5::double precision), \
                            NOW() - make_interval(secs => $5::double precision), \
                            checksum_sha256 \
                     FROM artifacts WHERE id = $1",
                )
                .bind(artifact)
                .bind(repo)
                .bind(*scan_type)
                .bind(*status)
                .bind(*age)
                .execute(&pool)
                .await
                .expect("seed scan");
            }
            let promotion = svc
                .evaluate_artifact(artifact, repo)
                .await
                .expect("promotion gate");
            let download = PolicyService::new(pool.clone())
                .evaluate_artifact(artifact, repo)
                .await
                .expect("download gate");
            let refused = promotion.action == PolicyAction::Block
                && promotion
                    .violations
                    .iter()
                    .any(|v| v.rule == "block-on-fail");
            decisions.push((refused, !download.allowed));
        }
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
        assert_eq!(
            decisions,
            [(true, true), (true, true), (false, false), (false, false)]
        );
    }

    /// Insert a minimal signing_keys row (no real key material is needed: the
    /// gate never decrypts the key, it only reads `is_active`).
    async fn seed_key(pool: &PgPool, repo: Uuid, is_active: bool) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO signing_keys \
                (repository_id, name, key_type, public_key_pem, private_key_enc, is_active) \
             VALUES ($1, 'gate-test-key', 'rsa', 'pub', '\\x00', $2) RETURNING id",
        )
        .bind(repo)
        .bind(is_active)
        .fetch_one(pool)
        .await
        .expect("failed to create test signing key")
    }

    async fn seed_signing_config(pool: &PgPool, repo: Uuid, key_id: Uuid) {
        sqlx::query(
            "INSERT INTO repository_signing_config (repository_id, signing_key_id, sign_metadata) \
             VALUES ($1, $2, true)",
        )
        .bind(repo)
        .bind(key_id)
        .execute(pool)
        .await
        .expect("failed to create signing config");
    }

    /// A marker for the bytes `artifact_id` holds now, as signing writes it.
    async fn seed_used_for_signing(pool: &PgPool, key_id: Uuid, artifact_id: Uuid) {
        seed_used_for_signing_of(pool, key_id, artifact_id, None).await;
    }

    /// A marker naming the bytes `checksum`, or the current ones when `None`.
    async fn seed_used_for_signing_of(
        pool: &PgPool,
        key_id: Uuid,
        artifact_id: Uuid,
        checksum: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO signing_key_audit (signing_key_id, action, details) \
             SELECT $1, 'used_for_signing', \
                    jsonb_build_object('artifact_id', $2::text, 'checksum_sha256', \
                                       COALESCE($3, LOWER(TRIM(a.checksum_sha256)))) \
               FROM artifacts a WHERE a.id = $2",
        )
        .bind(key_id)
        .bind(artifact_id)
        .bind(checksum)
        .execute(pool)
        .await
        .expect("failed to insert used_for_signing audit row");
    }

    // The gate is satisfied only by a `used_for_signing` row whose key is still
    // active. The repository keeps an active signing config throughout (so the
    // gate's signing-config precondition holds), which isolates the revocation
    // re-gate to the per-artifact signature query itself:
    //   (a) signed by the active key            -> gate true
    //   (b) only signed by a revoked/rotated key -> gate false (revocation)
    //   (c) unsigned                             -> gate false
    #[tokio::test]
    async fn check_artifact_signature_requires_active_key() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_repo(&pool).await;

        // Active key backs the repo's signing config; a second key is revoked
        // (models a rotated-away / compromised key that once signed an artifact).
        let active_key = seed_key(&pool, repo, true).await;
        let revoked_key = seed_key(&pool, repo, false).await;
        seed_signing_config(&pool, repo, active_key).await;

        // (c) unsigned artifact: no audit row -> gate false.
        let unsigned = seed_artifact(&pool, repo).await;
        assert!(
            !svc.check_artifact_signature(unsigned, repo)
                .await
                .expect("gate query failed"),
            "unsigned artifact must not satisfy the signature gate"
        );

        // (a) artifact signed by the ACTIVE key -> gate true.
        let signed = seed_artifact(&pool, repo).await;
        seed_used_for_signing(&pool, active_key, signed).await;
        assert!(
            svc.check_artifact_signature(signed, repo)
                .await
                .expect("gate query failed"),
            "artifact signed by an active key must satisfy the gate"
        );

        // (b) artifact whose only signature is from the REVOKED key -> gate false.
        let stale = seed_artifact(&pool, repo).await;
        seed_used_for_signing(&pool, revoked_key, stale).await;
        assert!(
            !svc.check_artifact_signature(stale, repo)
                .await
                .expect("gate query failed"),
            "a signature from a revoked key must not satisfy the gate"
        );

        // (d) GHSA-g5cx-gp8x-3whr: a marker for other bytes than the row holds
        // now (the row was overwritten after it was signed) -> gate false.
        let overwritten = seed_artifact(&pool, repo).await;
        seed_used_for_signing_of(&pool, active_key, overwritten, Some(&"b".repeat(64))).await;
        assert!(
            !svc.check_artifact_signature(overwritten, repo)
                .await
                .expect("gate query failed"),
            "a signature over other bytes must not satisfy the gate"
        );
    }

    // -----------------------------------------------------------------------
    // #4147: the promotion gate must evaluate the SAME
    // `scan_policies.predicates` block the download gate does.
    //
    // Verified against a live deployment before this fix: a policy scoped to
    // the source repository with `predicates.conda.allowed_channels` (and,
    // separately, `denied_channels`, `denied_licenses` and
    // `origin.allowed_kinds`) promoted the artifact with
    // `policy_violations: []`, while the same policy's `max_severity` blocked
    // correctly — so the gate ran and only the predicate block was inert.
    //
    // These drive `PromotionPolicyService::evaluate_artifact` — the exact call
    // `promotion.rs` makes with `skip_policy_check: false` — rather than a
    // hand-built `CondaFacts`, because "the predicate logic is right" was
    // never the thing in doubt; "this gate reaches the predicate logic at all"
    // was.
    // -----------------------------------------------------------------------

    async fn seed_conda_repo_4147(pool: &PgPool) -> Uuid {
        let key = format!("pred-gate-4147-{}", Uuid::new_v4().as_simple());
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO repositories (key, name, format, repo_type, storage_path) \
             VALUES ($1, $1, 'conda', 'local', '/tmp/test') RETURNING id",
        )
        .bind(&key)
        .fetch_one(pool)
        .await
        .expect("failed to create conda test repository")
    }

    /// A conda artifact plus the `artifact_metadata` row ingest writes.
    /// `channel` is the `channel` qualifier of the identity purl; `None`
    /// records no identity block at all, i.e. an unknown channel of origin.
    async fn seed_conda_artifact_4147(pool: &PgPool, repo: Uuid, channel: Option<&str>) -> Uuid {
        let path = format!(
            "linux-64/pkg-{}-1.0.0-py311_0.conda",
            Uuid::new_v4().as_simple()
        );
        let artifact = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO artifacts \
                (repository_id, path, name, version, size_bytes, checksum_sha256, \
                 content_type, storage_key) \
             VALUES ($1, $2, $2, '1.0.0', 1, repeat('a', 64), \
                     'application/octet-stream', $2) \
             RETURNING id",
        )
        .bind(repo)
        .bind(&path)
        .fetch_one(pool)
        .await
        .expect("failed to create conda test artifact");

        let metadata = match channel {
            Some(c) => serde_json::json!({
                "license": "MIT",
                "identity": {
                    "purl": format!(
                        "pkg:conda/pkg@1.0.0?build=py311_0&channel={c}&subdir=linux-64&type=conda"
                    )
                }
            }),
            None => serde_json::json!({ "license": "MIT" }),
        };
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'conda', $2)",
        )
        .bind(artifact)
        .bind(&metadata)
        .execute(pool)
        .await
        .expect("failed to seed conda artifact_metadata");
        artifact
    }

    /// A repository-scoped, enabled policy carrying only a predicate document.
    /// `max_severity` is `critical` and every legacy gate is off, so anything
    /// this policy reports can only have come from `predicates`.
    async fn seed_predicate_policy_4147(pool: &PgPool, repo: Uuid, predicates: serde_json::Value) {
        sqlx::query(
            "INSERT INTO scan_policies \
                (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                 is_enabled, require_signature, predicates) \
             VALUES ($1, $2, 'critical', false, false, true, false, $3)",
        )
        .bind(format!("4147-predicates-{repo}"))
        .bind(repo)
        .bind(&predicates)
        .execute(pool)
        .await
        .expect("failed to seed predicate policy");
    }

    async fn delete_repo_policies_4147(pool: &PgPool, repo: Uuid) {
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(repo)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn promotion_gate_enforces_conda_channel_predicates_4147() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_conda_repo_4147(&pool).await;
        seed_predicate_policy_4147(
            &pool,
            repo,
            serde_json::json!({"conda": {"allowed_channels": ["trusted-channel"]}}),
        )
        .await;

        let unlisted = seed_conda_artifact_4147(&pool, repo, Some("evil-channel")).await;
        let allowed = seed_conda_artifact_4147(&pool, repo, Some("trusted-channel")).await;
        // No identity block: the channel of origin is UNKNOWN, and #4147's
        // other half is that this must not resolve to the repository key.
        let unknown = seed_conda_artifact_4147(&pool, repo, None).await;

        let unlisted_result = svc
            .evaluate_artifact(unlisted, repo)
            .await
            .expect("evaluate unlisted");
        let allowed_result = svc
            .evaluate_artifact(allowed, repo)
            .await
            .expect("evaluate allowed");
        let unknown_result = svc
            .evaluate_artifact(unknown, repo)
            .await
            .expect("evaluate unknown-channel");

        delete_repo_policies_4147(&pool, repo).await;

        assert!(
            !unlisted_result.passed,
            "an unlisted channel must block a promotion, got: {:?}",
            unlisted_result.violations
        );
        assert_eq!(
            unlisted_result.action,
            PolicyAction::Block,
            "a predicate violation must escalate the promotion action to Block"
        );
        assert!(
            unlisted_result.violations.iter().any(|v| {
                v.rule == "policy-predicate"
                    && v.message.contains("[conda.channel]")
                    && v.message.contains("evil-channel")
            }),
            "the promotion decision must record the fired predicate, got: {:?}",
            unlisted_result.violations
        );

        assert!(
            allowed_result.passed,
            "an allowlisted channel must still promote, got: {:?}",
            allowed_result.violations
        );

        assert!(
            !unknown_result.passed
                && unknown_result
                    .violations
                    .iter()
                    .any(|v| v.message.contains("[conda.channel]")
                        && v.message.contains("unknown")),
            "an unknown channel of origin must fail the allowlist closed on the \
             promotion path too, got: {:?}",
            unknown_result.violations
        );
    }

    /// The denylist half of the same gap, and the shape the live run exercised
    /// with the repository key itself: `denied_channels` naming the declared
    /// channel must block a promotion.
    #[tokio::test]
    async fn promotion_gate_enforces_conda_denylist_predicates_4147() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_conda_repo_4147(&pool).await;
        seed_predicate_policy_4147(
            &pool,
            repo,
            serde_json::json!({
                "conda": {
                    "denied_channels": ["untrusted-channel"],
                    "denied_licenses": ["mit"]
                }
            }),
        )
        .await;

        let artifact = seed_conda_artifact_4147(&pool, repo, Some("untrusted-channel")).await;
        let result = svc
            .evaluate_artifact(artifact, repo)
            .await
            .expect("evaluate denied");

        delete_repo_policies_4147(&pool, repo).await;

        assert!(
            !result.passed,
            "a denied channel must block a promotion, got: {:?}",
            result.violations
        );
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.message.contains("[conda.channel]")),
            "the channel denylist must fire on the promotion path, got: {:?}",
            result.violations
        );
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.message.contains("[conda.license]")),
            "the license denylist must fire on the promotion path, got: {:?}",
            result.violations
        );
    }

    /// A policy with no predicate document must behave exactly as before:
    /// the predicate path adds nothing and costs no violation.
    #[tokio::test]
    async fn promotion_gate_is_unchanged_without_predicates_4147() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_conda_repo_4147(&pool).await;
        seed_predicate_policy_4147(&pool, repo, serde_json::json!({})).await;

        let artifact = seed_conda_artifact_4147(&pool, repo, None).await;
        let result = svc
            .evaluate_artifact(artifact, repo)
            .await
            .expect("evaluate predicate-free");

        delete_repo_policies_4147(&pool, repo).await;

        assert!(
            result.passed,
            "a predicate-free policy must not block, got: {:?}",
            result.violations
        );
        assert_eq!(result.action, PolicyAction::Allow);
    }

    // -----------------------------------------------------------------------
    // F7: a verified CEP-27 attestation satisfies `require_signature`, and
    // every applied rule is reported in `gate_results`.
    // -----------------------------------------------------------------------

    fn violation(rule: &str, message: &str) -> PolicyViolation {
        PolicyViolation {
            rule: rule.to_string(),
            severity: "high".to_string(),
            message: message.to_string(),
            details: None,
        }
    }

    /// F20: passed predicates become passed `policy-predicate` results, and a
    /// verified attestation's reason names how it verified.
    #[test]
    fn predicate_passes_become_passed_gate_results() {
        let results = predicate_pass_gate_results(
            vec![
                "Policy 'g' [conda.license]: license 'mit' is allowed".to_string(),
                "Policy 'g' [conda.attestation]: attestation is verified".to_string(),
            ],
            Some("verified CEP-27 attestation (sigstore-key, identity ci, issuer key:abc)"),
        );
        assert_eq!(results.len(), 2);
        assert!(results
            .iter()
            .all(|g| g.passed && g.rule == "policy-predicate"));
        assert_eq!(
            results[0].reason,
            "Policy 'g' [conda.license]: license 'mit' is allowed"
        );
        assert!(results[1].reason.ends_with("identity ci, issuer key:abc)"));
    }

    #[test]
    fn gate_results_report_passes_failures_and_unlisted_violations() {
        let applied = vec![
            ("require-signature".to_string(), "signed".to_string()),
            ("block-unscanned".to_string(), "scanned".to_string()),
        ];
        let violations = vec![
            violation("block-unscanned", "no scan"),
            violation("policy-predicate", "[conda.license] GPL"),
            violation("policy-predicate", "[conda.channel] evil"),
        ];
        let results = build_gate_results(&applied, &violations);
        assert_eq!(
            results,
            vec![
                GateResult {
                    rule: "require-signature".into(),
                    passed: true,
                    reason: "signed".into()
                },
                GateResult {
                    rule: "block-unscanned".into(),
                    passed: false,
                    reason: "no scan".into()
                },
                GateResult {
                    rule: "policy-predicate".into(),
                    passed: false,
                    reason: "[conda.license] GPL; [conda.channel] evil".into()
                },
            ]
        );
    }

    #[test]
    fn attestation_pass_reason_only_for_verified_records() {
        assert_eq!(
            attestation_pass_reason(&serde_json::json!({"state": "failed"})),
            None
        );
        let reason = attestation_pass_reason(&serde_json::json!({
            "state": "verified",
            "method": "sigstore-key",
            "identity": "acme-ci",
            "issuer": "key:8ef972c8a32ae989",
        }))
        .unwrap();
        assert!(
            reason.contains("sigstore-key") && reason.contains("acme-ci"),
            "{reason}"
        );
    }

    #[tokio::test]
    async fn verified_attestation_satisfies_require_signature() {
        let Some(pool) = sig_test_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let svc = PromotionPolicyService::new(pool.clone());
        let repo = seed_conda_repo_4147(&pool).await;
        sqlx::query(
            "INSERT INTO scan_policies \
                (name, repository_id, max_severity, block_unscanned, block_on_fail, \
                 is_enabled, require_signature) \
             VALUES ($1, $2, 'critical', false, false, true, true)",
        )
        .bind(format!("f7-signature-{repo}"))
        .bind(repo)
        .execute(&pool)
        .await
        .expect("seed require_signature policy");

        let attested = seed_conda_artifact_4147(&pool, repo, Some("ch")).await;
        sqlx::query(
            "UPDATE artifact_metadata SET metadata = metadata || $2::jsonb WHERE artifact_id = $1",
        )
        .bind(attested)
        .bind(serde_json::json!({"attestation_verification": {
            "state": "verified", "method": "sigstore-key",
            "identity": "acme-ci", "issuer": "key:8ef972c8a32ae989"
        }}))
        .execute(&pool)
        .await
        .expect("record verified attestation");
        let unattested = seed_conda_artifact_4147(&pool, repo, Some("ch")).await;

        let ok = svc
            .evaluate_artifact(attested, repo)
            .await
            .expect("attested");
        let refused = svc
            .evaluate_artifact(unattested, repo)
            .await
            .expect("unattested");
        delete_repo_policies_4147(&pool, repo).await;

        assert!(
            ok.passed,
            "a verified attestation must satisfy require_signature: {ok:?}"
        );
        let sig = ok
            .gate_results
            .iter()
            .find(|g| g.rule == "require-signature")
            .expect("require-signature reported");
        assert!(sig.passed && sig.reason.contains("sigstore-key"), "{sig:?}");

        assert!(!refused.passed);
        assert_eq!(refused.action, PolicyAction::Block);
        let sig = refused
            .gate_results
            .iter()
            .find(|g| g.rule == "require-signature")
            .expect("require-signature reported");
        assert!(!sig.passed, "{sig:?}");
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod compound_license_tests {
    use super::*;

    #[test]
    fn a_denied_license_inside_a_compound_expression_is_a_violation() {
        let summary = LicenseSummary {
            licenses_found: vec!["GPL-3.0-only AND MIT".to_string()],
            denied_licenses: vec![],
            unknown_licenses: vec![],
        };
        let policy = LicensePolicyConfig {
            name: "no-gpl".to_string(),
            allowed_licenses: vec![],
            denied_licenses: vec!["GPL-3.0-only".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
        };
        let violations = evaluate_license_policy(&summary, &policy);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("denied"));
    }
}
