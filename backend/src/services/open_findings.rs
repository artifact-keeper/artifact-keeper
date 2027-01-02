//! The one definition of "open findings by severity" (#4338).
//!
//! Every place that shows a severity count reads it from here: the security
//! dashboard tiles (`GET /api/v1/security/dashboard`), the per-repository
//! scores (`repo_security_scores`, recomputed by
//! [`ScanResultService::recalculate_score`](super::scan_result_service::ScanResultService::recalculate_score)),
//! and the Overview dashboard's CVE summary (`GET /api/v1/sbom/cve/trends`).
//! Before #4338 each of them counted something different on the same data:
//!
//! * the security tiles and the per-repository scores counted finding ROWS,
//!   so one CVE reported for two packages of an image, or by two scanners,
//!   counted two or more times;
//! * the per-repository scores were only recomputed when a scan finished, so
//!   acknowledging a finding changed the tiles but not the repository row;
//! * the Overview summary counted every (artifact, CVE) ever recorded,
//!   including CVEs a later rescan no longer reports, and put acknowledged
//!   CVEs in its severity buckets.
//!
//! The shared definition:
//!
//! 1. **Which scans.** For each artifact that is not deleted, the latest
//!    completed scan of each scan type, and every external submission. A rescan
//!    that no longer reports a vulnerability removes it. The download gate also
//!    keeps a complete scan's verdict past a later incomplete or crashed scan
//!    (`artifact_current_scan_ids`); these counts do not, so in that one case a
//!    tile can read clear while the gate refuses.
//! 2. **What is counted.** One vulnerability per (artifact, advisory). OCI
//!    manifest tags in the same repository with the same image name and
//!    digest share one vulnerability per advisory. The advisory is the
//!    CVE id, case-insensitively, or the finding title when a
//!    scanner reported no CVE id (GHSA/OSV-only advisories, OpenSCAP rules).
//!    The same advisory reported for several packages of one artifact, or by
//!    several scanners, is one vulnerability.
//! 3. **Severity.** The highest severity any of those scans reported for it.
//! 4. **Open or acknowledged.** Acknowledged only when a decision covers every
//!    finding row behind it (#5153, `scan_findings_effective`). The severity counts are of OPEN
//!    vulnerabilities; acknowledged ones are counted separately.

use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// Which artifacts a count covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingScope {
    /// Every artifact (dashboards).
    All,
    /// The artifacts of one repository.
    Repository(Uuid),
    /// One artifact.
    Artifact(Uuid),
}

impl FindingScope {
    fn filter(self) -> &'static str {
        match self {
            FindingScope::All => "",
            FindingScope::Repository(_) => "AND a.repository_id = $1",
            FindingScope::Artifact(_) => "AND a.id = $1",
        }
    }

    /// The restriction that lets a scoped count read only its own findings
    /// (#7233). `scan_findings_effective` left-joins every finding to the
    /// acknowledgement decisions before the join to `latest_scans`, and the
    /// planner evaluated it over the whole of `scan_findings`: every
    /// repository score recalculation read the full table. An `= ANY` over the
    /// scope's latest scan ids is a restriction on `scan_findings` itself, so
    /// the scan is driven by `idx_scan_findings_scan` and costs what the
    /// repository holds. The dashboards (`All`) read every latest scan anyway
    /// and keep the plain join.
    fn findings_filter(self) -> &'static str {
        match self {
            FindingScope::All => "",
            FindingScope::Repository(_) | FindingScope::Artifact(_) => {
                "WHERE sf.scan_result_id = ANY (ARRAY(SELECT id FROM latest_scans))"
            }
        }
    }

    fn bind(self) -> Option<Uuid> {
        match self {
            FindingScope::All => None,
            FindingScope::Repository(id) | FindingScope::Artifact(id) => Some(id),
        }
    }
}

/// The severity rank used to pick "the highest severity reported". Also the
/// table the CVE-history projections use, so the two cannot disagree on order.
pub(crate) const SEVERITY_RANK_SQL: &str = "CASE LOWER(sf.severity) \
     WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 \
     WHEN 'low' THEN 1 ELSE 0 END";

/// The advisory key: the CVE id (case-insensitive) or, without one, the title.
pub(crate) const ADVISORY_KEY_SQL: &str = "COALESCE(NULLIF(UPPER(BTRIM(sf.cve_id)), ''), sf.title)";

/// `WITH latest_scans AS (...), vulnerabilities AS (...)` for `scope`: one row
/// per advisory for each artifact or OCI manifest with its `severity_rank`
/// (4 critical .. 0 info) and whether it is `acknowledged`. Bind the scope's
/// id as `$1` when it has one (see [`FindingScope`]).
pub fn vulnerabilities_cte(scope: FindingScope) -> String {
    format!(
        r#"WITH latest_scans AS (
    SELECT DISTINCT ON (sr.artifact_id, sr.scan_type,
                        CASE WHEN sr.scan_type = 'external' THEN sr.id END)
           sr.id,
           a.repository_id,
           a.checksum_sha256,
           CASE WHEN r.format IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                     AND a.checksum_sha256 <> ''
                THEN substring(a.path FROM '^v2/(?:-/)?(.+)/manifests/[^/]+$')
           END AS oci_image
    FROM scan_results sr
    JOIN artifacts a ON a.id = sr.artifact_id
    JOIN repositories r ON r.id = a.repository_id
    WHERE sr.status = 'completed'
      AND NOT a.is_deleted
      {filter}
    ORDER BY sr.artifact_id, sr.scan_type,
             CASE WHEN sr.scan_type = 'external' THEN sr.id END,
             sr.completed_at DESC NULLS LAST, sr.created_at DESC
),
vulnerabilities AS (
    -- Link to an actionable tag even when its alias was already acknowledged.
    SELECT (ARRAY_AGG(sf.artifact_id ORDER BY sf.is_acknowledged, {rank} DESC,
                      sf.artifact_id))[1] AS artifact_id,
           ls.oci_image,
           CASE WHEN ls.oci_image IS NOT NULL THEN ls.checksum_sha256 END AS oci_checksum,
           ARRAY_AGG(DISTINCT sf.artifact_id) AS finding_artifact_ids,
           ARRAY_AGG(DISTINCT sf.artifact_id) FILTER (WHERE NOT sf.is_acknowledged)
               AS open_artifact_ids,
           {key} AS advisory,
           MAX({rank}) AS severity_rank,
           BOOL_AND(sf.is_acknowledged) AS acknowledged
    FROM scan_findings_effective sf
    JOIN latest_scans ls ON ls.id = sf.scan_result_id
    {findings_filter}
    GROUP BY ls.repository_id, ls.oci_image, oci_checksum,
             CASE WHEN ls.oci_image IS NULL THEN sf.artifact_id END, {key}
)"#,
        filter = scope.filter(),
        findings_filter = scope.findings_filter(),
        key = ADVISORY_KEY_SQL,
        rank = SEVERITY_RANK_SQL,
    )
}

/// The full counting statement for `scope`.
pub fn severity_counts_sql(scope: FindingScope) -> String {
    format!(
        r#"{cte}
SELECT
    COUNT(*) FILTER (WHERE NOT acknowledged AND severity_rank = 4) AS critical,
    COUNT(*) FILTER (WHERE NOT acknowledged AND severity_rank = 3) AS high,
    COUNT(*) FILTER (WHERE NOT acknowledged AND severity_rank = 2) AS medium,
    COUNT(*) FILTER (WHERE NOT acknowledged AND severity_rank = 1) AS low,
    COUNT(*) FILTER (WHERE NOT acknowledged AND severity_rank = 0) AS info,
    COUNT(*) FILTER (WHERE NOT acknowledged) AS open,
    COUNT(*) FILTER (WHERE acknowledged) AS acknowledged
FROM vulnerabilities"#,
        cte = vulnerabilities_cte(scope)
    )
}

/// Open vulnerabilities by severity, plus the acknowledged ones, under the
/// shared definition (see the module docs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, FromRow, Serialize)]
pub struct SeverityCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub info: i64,
    /// Open vulnerabilities of every severity (`critical + .. + info`).
    pub open: i64,
    /// Vulnerabilities whose every finding row is acknowledged.
    pub acknowledged: i64,
}

impl SeverityCounts {
    /// Open plus acknowledged.
    pub fn total(&self) -> i64 {
        self.open + self.acknowledged
    }
}

/// Count open vulnerabilities by severity for `scope`. Runs on `executor`, so
/// a caller holding a transaction (the score recompute's REPEATABLE READ
/// snapshot) counts inside it.
pub async fn severity_counts<'e, E>(executor: E, scope: FindingScope) -> Result<SeverityCounts>
where
    E: sqlx::PgExecutor<'e>,
{
    let sql = severity_counts_sql(scope);
    let query = sqlx::query_as::<_, SeverityCounts>(sqlx::AssertSqlSafe(sql));
    let query = match scope.bind() {
        Some(id) => query.bind(id),
        None => query,
    };
    query
        .fetch_one(executor)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_come_from_the_latest_completed_scan_per_artifact_and_scan_type() {
        let sql = severity_counts_sql(FindingScope::All);
        assert!(sql.contains("DISTINCT ON (sr.artifact_id, sr.scan_type,"));
        assert!(sql.contains("sr.status = 'completed'"));
        assert!(sql.contains("NOT a.is_deleted"));
        assert!(sql.contains("sr.completed_at DESC NULLS LAST, sr.created_at DESC"));
        // Every external submission counts, as at the download gate: they share
        // one scan type and one vendor's cannot supersede another's (#5153).
        assert!(sql.contains("CASE WHEN sr.scan_type = 'external' THEN sr.id END"));
    }

    #[test]
    fn one_vulnerability_per_artifact_or_oci_manifest_and_advisory_at_its_highest_severity() {
        let sql = severity_counts_sql(FindingScope::All);
        assert!(sql.contains("GROUP BY ls.repository_id, ls.oci_image, oci_checksum,"));
        assert!(sql.contains(&format!(
            "CASE WHEN ls.oci_image IS NULL THEN sf.artifact_id END, {ADVISORY_KEY_SQL}"
        )));
        assert!(sql.contains(&format!("MAX({SEVERITY_RANK_SQL})")));
        assert!(sql.contains("BOOL_AND(sf.is_acknowledged)"));
        for (label, rank) in [("critical", 4), ("high", 3), ("medium", 2), ("low", 1)] {
            assert!(SEVERITY_RANK_SQL.contains(&format!("WHEN '{label}' THEN {rank}")));
        }
    }

    #[test]
    fn severity_buckets_count_open_vulnerabilities_only() {
        let sql = severity_counts_sql(FindingScope::All);
        for (rank, column) in [
            (4, "critical"),
            (3, "high"),
            (2, "medium"),
            (1, "low"),
            (0, "info"),
        ] {
            assert!(
                sql.contains(&format!(
                    "FILTER (WHERE NOT acknowledged AND severity_rank = {rank}) AS {column}"
                )),
                "{column}"
            );
        }
        assert!(sql.contains("FILTER (WHERE acknowledged) AS acknowledged"));
    }

    #[test]
    fn scope_binds_exactly_one_filter() {
        let all = severity_counts_sql(FindingScope::All);
        assert!(!all.contains("$1"));
        let repo = severity_counts_sql(FindingScope::Repository(Uuid::nil()));
        assert!(repo.contains("AND a.repository_id = $1"));
        let artifact = severity_counts_sql(FindingScope::Artifact(Uuid::nil()));
        assert!(artifact.contains("AND a.id = $1"));
        // Scoped counts read only their own findings (#7233); the dashboards
        // read every latest scan and keep the plain join.
        let restrict = "WHERE sf.scan_result_id = ANY (ARRAY(SELECT id FROM latest_scans))";
        assert!(repo.contains(restrict));
        assert!(artifact.contains(restrict));
        assert!(!all.contains(restrict));
        assert_eq!(FindingScope::All.bind(), None);
        assert_eq!(
            FindingScope::Repository(Uuid::nil()).bind(),
            Some(Uuid::nil())
        );
    }

    /// A scoped count restricts `scan_findings` itself to the scope's latest
    /// scans, and PostgreSQL applies that restriction at the scan of
    /// `scan_findings` (through `scan_findings_effective` and its
    /// acknowledgement join), so the scan is bounded by the repository and
    /// can use `idx_scan_findings_scan` (#7233). Before, the only link to the
    /// scope was the join to `latest_scans` after the acknowledgement join,
    /// and every repository score recalculation read the whole table.
    #[tokio::test]
    async fn scoped_counts_restrict_the_scan_of_scan_findings() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        for scope in [
            FindingScope::Repository(Uuid::new_v4()),
            FindingScope::Artifact(Uuid::new_v4()),
        ] {
            let sql = format!("EXPLAIN (FORMAT JSON) {}", severity_counts_sql(scope));
            let plan: serde_json::Value = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(scope.bind())
                .fetch_one(&pool)
                .await
                .expect("explain");
            let mut conditions = Vec::new();
            findings_scan_conditions(&plan, &mut conditions);
            assert!(
                !conditions.is_empty(),
                "{scope:?}: no scan of scan_findings in {plan}"
            );
            for scan in &conditions {
                assert!(
                    scan.iter().any(|c| c.contains("scan_result_id = ANY")),
                    "{scope:?}: a scan of scan_findings is not restricted to the \
                     scope's latest scans: {scan:?}"
                );
            }
        }
    }

    /// The conditions on each scan of `scan_findings` in a JSON plan.
    fn findings_scan_conditions(node: &serde_json::Value, out: &mut Vec<Vec<String>>) {
        match node {
            serde_json::Value::Array(items) => {
                for item in items {
                    findings_scan_conditions(item, out);
                }
            }
            serde_json::Value::Object(map) => {
                if map.get("Relation Name").and_then(|v| v.as_str()) == Some("scan_findings") {
                    out.push(
                        ["Index Cond", "Recheck Cond", "Filter"]
                            .iter()
                            .filter_map(|k| map.get(*k).and_then(|v| v.as_str()))
                            .map(str::to_owned)
                            .collect(),
                    );
                }
                for value in map.values() {
                    findings_scan_conditions(value, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn total_is_open_plus_acknowledged() {
        let c = SeverityCounts {
            open: 4,
            acknowledged: 2,
            ..Default::default()
        };
        assert_eq!(c.total(), 6);
    }
}
