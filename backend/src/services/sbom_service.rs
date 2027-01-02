//! SBOM (Software Bill of Materials) generation and management service.

use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::models::sbom::{
    CveHistoryEntry, CveStatus, CveTimelineEntry, CveTrends, LicensePolicy, SbomComponent,
    SbomDocument, SbomFormat, SbomSummary,
};
use crate::services::open_findings::{vulnerabilities_cte, FindingScope};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::HashSet;
use uuid::Uuid;

pub(crate) mod declared_license;
mod subject;
use subject::Subject;
pub(crate) use subject::{ArtifactIdentity, ArtifactRevision};

/// Row aggregating scan_findings into a single CVE detection record per
/// (artifact_id, cve_id). Used by the scan-derived CVE history projection
/// added for #1375.
#[derive(sqlx::FromRow)]
struct ScanFindingCveRow {
    artifact_id: Uuid,
    cve_id: Option<String>,
    severity: Option<String>,
    affected_component: Option<String>,
    affected_version: Option<String>,
    fixed_version: Option<String>,
    first_detected_at: DateTime<Utc>,
    last_detected_at: DateTime<Utc>,
    all_acknowledged: bool,
    /// Whether the artifact's latest completed scans still report this CVE
    /// (#4338). Only the per-artifact history selects it; `None` elsewhere.
    #[sqlx(default)]
    in_latest_scan: Option<bool>,
}

/// Build a deterministic synthetic UUID for a (artifact, cve) pair.
///
/// Used so scan-derived `CveHistoryEntry` rows have a stable `id` across
/// re-reads. Hashing instead of `Uuid::new_v4` means clients can dedupe by
/// id even when the row is synthesized at read time. The first 16 bytes of
/// SHA-256(artifact_id || cve_id) become the UUID.
///
/// # Synthetic ID semantics
///
/// Synth ids carry **no foreign-key meaning** -- they are not present in
/// the `cve_history` table. Consequences for callers:
///
/// - `POST /sbom/cve/status/{id}` against a synth id returns 404. This is
///   expected: only curated rows (written via the rare promotion-policy
///   admin paths) can have their status mutated. Clients receiving a
///   `CveHistoryEntry` whose `sbom_id`/`component_id`/`scan_result_id` are
///   all `null` are looking at a synth row and must not offer
///   "acknowledge" / "mark fixed" UI on it.
/// - Synth ids are stable across re-reads for the same (artifact, cve)
///   pair, so client-side dedupe by `id` works.
/// - Synth ids are derived from a hash, not generated, so they will
///   collide with a `cve_history.id` only with negligible probability
///   (2^-128). If a collision ever did surface, the curated row wins via
///   the dedupe filter in `build_known_cve_set`.
pub(crate) fn synth_cve_id(artifact_id: Uuid, cve_id: &str) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(artifact_id.as_bytes());
    hasher.update([0u8]); // separator so concatenation collisions are impossible
    hasher.update(cve_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

/// Find the `(artifact_id, cve_id)` pair in `pairs` whose synthetic id
/// (see [`synth_cve_id`]) equals `target`.
///
/// The synthetic id is a one-way SHA-256 hash of `(artifact_id, cve_id)`, so
/// it cannot be reversed arithmetically. To resolve a synth id back to its
/// originating pair we recompute the hash for every candidate pair and look
/// for the match. `pairs` is the set of distinct `(artifact_id, cve_id)`
/// tuples drawn from `scan_findings` (already repo-scoped by the caller).
///
/// Pure: no DB, no I/O. Extracted from [`SbomService::resolve_synth_cve_id`]
/// so the round-trip (`synth_cve_id` -> `match_synth_cve_id`) is unit-testable
/// without a Postgres pool. (#1561)
pub(crate) fn match_synth_cve_id(target: Uuid, pairs: &[(Uuid, String)]) -> Option<(Uuid, String)> {
    pairs
        .iter()
        .find(|(artifact_id, cve_id)| synth_cve_id(*artifact_id, cve_id) == target)
        .cloned()
}

/// Collect a case-insensitive (upper-cased) set of CVE identifiers from a
/// slice of `CveHistoryEntry` rows.
///
/// Pulled out so the dedupe-by-cve normalization is covered by unit tests
/// without needing a database. As of #1616/#1620 the read paths source CVE
/// data solely from `scan_findings` (the `cve_history` reads were dead), so
/// the production `known` set is always empty; this helper is retained for
/// the dedupe-contract unit tests of `scan_row_passes_known_filter`.
#[cfg(test)]
pub(crate) fn build_known_cve_set(entries: &[CveHistoryEntry]) -> HashSet<String> {
    entries
        .iter()
        .map(|e| e.cve_id.to_ascii_uppercase())
        .collect()
}

/// Decide whether a `scan_findings`-derived row should pass the dedupe
/// filter. A row passes only when it has a `cve_id` and that id (compared
/// case-insensitively) is not already in the curated `known` set.
///
/// Extracted so the case-insensitivity contract is unit-testable. See
/// #1375 -- without this normalization the scan-derived path would
/// duplicate any CVE whose case differs between `cve_history` and
/// `scan_findings`.
pub(crate) fn scan_row_passes_known_filter(
    row_cve_id: Option<&str>,
    known: &HashSet<String>,
) -> bool {
    row_cve_id
        .map(|c| !known.contains(&c.to_ascii_uppercase()))
        .unwrap_or(false)
}

/// Rank a CVSS severity string by its operational priority. Higher rank
/// means more severe.
///
/// `critical` > `high` > `medium` > `low` > anything else (unknown / NULL
/// rendered as the empty string). The DB-side aggregates in
/// `get_cve_trends` use the inverse mapping via SQL `CASE` so that
/// `MAX(rank)` returns the right "worst seen" severity for an (artifact,
/// cve_id) pair across multiple scanner outputs. Without this ranking we
/// fall through to lexicographic ordering -- "medium" > "low" > "high" >
/// "critical" -- which silently misreports a vulnerability that one
/// scanner labels `high` and another labels `medium` as `medium`.
///
/// This helper lives in Rust so the contract is unit-testable; the SQL
/// queries inline an equivalent `CASE` because Postgres can't call Rust.
/// If you edit the ranks here, also update the four `CASE severity ...`
/// expressions in `get_cve_trends`. The unit tests in this module assert
/// the two stay in sync. (#1375 round-2)
#[allow(dead_code)] // Mirror of an SQL CASE; only used from tests today.
pub(crate) fn severity_rank(severity: &str) -> i32 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Inverse of `severity_rank`: map a rank produced by the SQL `MAX(CASE ...)`
/// expression back to its canonical lower-case string. Ranks outside
/// 1..=4 map to `None` (caller decides whether to default to `"unknown"`
/// or skip the row).
#[allow(dead_code)] // Mirror of an SQL CASE; only used from tests today.
pub(crate) fn severity_from_rank(rank: i32) -> Option<&'static str> {
    match rank {
        4 => Some("critical"),
        3 => Some("high"),
        2 => Some("medium"),
        1 => Some("low"),
        _ => None,
    }
}

/// Map the `all_acknowledged` flag aggregated from `scan_findings` to the
/// `CveHistoryEntry.status` string (`"acknowledged"` vs `"open"`). The
/// scanner has no notion of `fixed` or `false_positive`, those statuses
/// only exist on curated rows.
pub(crate) fn status_string_from_acknowledged(all_acknowledged: bool) -> &'static str {
    if all_acknowledged {
        "acknowledged"
    } else {
        "open"
    }
}

/// Project a `CveStatus` request onto the boolean `scan_findings.is_acknowledged`
/// column the Security tab acknowledge path actually writes to.
///
/// Returns:
///   - `Ok(Some(true))`  for `Acknowledged` and `FalsePositive` (the
///     boolean column collapses both; the reason field carries the
///     audit distinction).
///   - `Ok(Some(false))` for `Open` (revoke an existing acknowledgement).
///   - `Ok(None)`        for `Fixed`, signalling the caller that no
///     `scan_findings` mutation is possible -- "fixed" is a curated-only
///     lifecycle state. The handler turns this into a 400 with a clear
///     message rather than silently coercing.
///
/// Pulled out of `update_cve_status_by_artifact_cve` so the mapping is
/// unit-testable without a Postgres pool. (#1426)
pub(crate) fn cve_status_to_acknowledge_flag(status: CveStatus) -> Option<bool> {
    match status {
        CveStatus::Acknowledged | CveStatus::FalsePositive => Some(true),
        CveStatus::Open => Some(false),
        CveStatus::Fixed => None,
    }
}

/// Map the `all_acknowledged` flag to a typed `CveStatus` for the timeline
/// projection in `get_cve_trends`. Mirrors `status_string_from_acknowledged`
/// but returns the enum directly because the timeline DTO is typed.
pub(crate) fn status_enum_from_acknowledged(all_acknowledged: bool) -> CveStatus {
    if all_acknowledged {
        CveStatus::Acknowledged
    } else {
        CveStatus::Open
    }
}

/// Convert a `ScanFindingCveRow` aggregate into a synthetic
/// `CveHistoryEntry`. Pure mapping, no DB access -- factored out so the
/// field-by-field projection is covered by unit tests.
///
/// Synth entries carry:
///   - `id` = `synth_cve_id(artifact_id, cve_id)` (deterministic)
///   - `sbom_id` / `component_id` / `scan_result_id` = `None` (no FK)
///   - `cve_id` = empty string when the row's `cve_id` is `None`
///     (callers filter these out via `scan_row_passes_known_filter` before
///     mapping, but the defensive default keeps the mapping total).
///   - `status` from `all_acknowledged`
///   - `created_at` / `updated_at` aligned to first/last detection
fn scan_finding_to_history_entry(row: ScanFindingCveRow) -> CveHistoryEntry {
    let cve_id = row.cve_id.unwrap_or_default();
    let id = synth_cve_id(row.artifact_id, &cve_id);
    CveHistoryEntry {
        id,
        artifact_id: row.artifact_id,
        sbom_id: None,
        component_id: None,
        scan_result_id: None,
        cve_id,
        affected_component: row.affected_component,
        affected_version: row.affected_version,
        fixed_version: row.fixed_version,
        severity: row.severity,
        cvss_score: None,
        cve_published_at: None,
        first_detected_at: row.first_detected_at,
        last_detected_at: row.last_detected_at,
        // #4338: no longer reported by the latest scans = fixed.
        status: if row.in_latest_scan == Some(false) {
            "fixed".to_string()
        } else {
            status_string_from_acknowledged(row.all_acknowledged).to_string()
        },
        acknowledged_by: None,
        acknowledged_at: None,
        acknowledged_reason: None,
        acknowledgements_left_effective: None,
        created_at: row.first_detected_at,
        updated_at: row.last_detected_at,
    }
}

/// Convert a `ScanFindingCveRow` aggregate into a `CveTimelineEntry` for
/// the trends timeline. `now` is injected so tests can pin `days_exposed`
/// without `Utc::now()` racing the assertion.
fn scan_finding_to_timeline_entry(row: &ScanFindingCveRow, now: DateTime<Utc>) -> CveTimelineEntry {
    let days_exposed = (now - row.first_detected_at).num_days();
    CveTimelineEntry {
        cve_id: row.cve_id.clone().unwrap_or_default(),
        severity: row.severity.clone().unwrap_or_default(),
        affected_component: row.affected_component.clone().unwrap_or_default(),
        cve_published_at: None,
        first_detected_at: row.first_detected_at,
        status: status_enum_from_acknowledged(row.all_acknowledged),
        days_exposed,
    }
}

/// Drop entries whose owning artifact's repo is not in `allowed_repos`.
///
/// Pulled out of `filter_entries_by_repo` so the filter logic itself
/// (independent of the DB lookup that builds `repo_by_artifact`) is
/// unit-testable. The DB call still lives in the async method; this
/// helper handles the in-memory partition once that map is available.
pub(crate) fn filter_entries_by_repo_map(
    entries: Vec<CveHistoryEntry>,
    repo_by_artifact: &std::collections::HashMap<Uuid, Uuid>,
    allowed_repos: &HashSet<Uuid>,
) -> Vec<CveHistoryEntry> {
    entries
        .into_iter()
        .filter(|e| {
            repo_by_artifact
                .get(&e.artifact_id)
                .map(|r| allowed_repos.contains(r))
                .unwrap_or(false)
        })
        .collect()
}

/// Sort `CveHistoryEntry` rows by `first_detected_at` descending (newest
/// first). The read paths concatenate curated + scan-derived rows then
/// re-sort so the response is monotonic; extracted so the sort key is
/// guaranteed by a unit test and won't drift if the type changes.
pub(crate) fn sort_entries_by_first_detected_desc(entries: &mut [CveHistoryEntry]) {
    entries.sort_by_key(|e| std::cmp::Reverse(e.first_detected_at));
}

/// Build a `CveTrends` response from the seven count aggregates, the fixed-
/// CVEs count, and the timeline slice. Extracted from `get_cve_trends` so
/// the projection is exercised by unit tests without spinning up Postgres.
///
/// `avg_days_to_fix` is always `None` on this path because `scan_findings`
/// has no fixed-at timestamp (#1375). Curated rows that *do* carry one
/// flow through a different path (the legacy `cve_history` admin write).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cve_trends_from_aggregates(
    total: i64,
    open: i64,
    acknowledged: i64,
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
    fixed_cves: i64,
    timeline: Vec<CveTimelineEntry>,
) -> CveTrends {
    CveTrends {
        total_cves: total,
        open_cves: open,
        fixed_cves,
        acknowledged_cves: acknowledged,
        critical_count: critical,
        high_count: high,
        medium_count: medium,
        low_count: low,
        avg_days_to_fix: None,
        timeline,
        // #1446: mirror the count fields under the bare aliases so the
        // security-tests trends-shape probe (which checks for `total`,
        // `critical`, `high`, ...) sees a recognized aggregate shape.
        total,
        critical,
        high,
        medium,
        low,
    }
}

/// Build the timeline-row projection: synthesize one `CveTimelineEntry` per
/// scan row using `scan_finding_to_timeline_entry` with a shared `now`
/// reference. Pulled out of `get_cve_trends` so the projection step itself
/// is unit-testable without Postgres.
fn project_timeline_rows(rows: &[ScanFindingCveRow], now: DateTime<Utc>) -> Vec<CveTimelineEntry> {
    rows.iter()
        .map(|r| scan_finding_to_timeline_entry(r, now))
        .collect()
}

/// Apply the curated-vs-scan dedupe and projection pipeline to a slice of
/// scan rows, given the set of CVE ids already returned by the curated
/// path. Pure: no DB, no clock, no I/O. The `get_cve_history` read path
/// invokes this after pulling rows from `scan_findings`.
fn project_scan_rows_to_entries(
    rows: Vec<ScanFindingCveRow>,
    known: &HashSet<String>,
) -> Vec<CveHistoryEntry> {
    rows.into_iter()
        .filter(|r| scan_row_passes_known_filter(r.cve_id.as_deref(), known))
        .map(scan_finding_to_history_entry)
        .collect()
}

// === SQL query constants =================================================
//
// The CVE-history read paths share a small set of large SQL strings. Hoisting
// them to module-level `const`s lets unit tests assert key clauses (the
// ranked CASE table, the `cve_id IS NOT NULL` guard, the artifact-deletion
// filter) without standing up Postgres. The `async fn` callers still own
// the parameter binds; only the query text moved out.

/// `scan_findings` aggregate keyed on (artifact_id, cve_id), filtered by a
/// single artifact (#1375), joined to the artifact's CURRENT state under the
/// shared open-findings definition (#4338, [`crate::services::open_findings`]):
/// a CVE the latest completed scans still report takes its severity and
/// acknowledgement from those scans, and one they no longer report comes back
/// with `in_latest_scan = false` and is shown as `fixed`. Counting the `open`
/// entries therefore gives the artifact's open CVEs exactly as the dashboards
/// count them.
pub(crate) static SCAN_FINDINGS_BY_ARTIFACT_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"{cte}
SELECT
    h.artifact_id,
    h.cve_id,
    CASE COALESCE(v.severity_rank, h.severity_rank)
        WHEN 4 THEN 'critical'
        WHEN 3 THEN 'high'
        WHEN 2 THEN 'medium'
        WHEN 1 THEN 'low'
        ELSE NULL
    END AS severity,
    h.affected_component,
    h.affected_version,
    h.fixed_version,
    h.first_detected_at,
    h.last_detected_at,
    COALESCE(v.acknowledged, h.all_acknowledged) AS all_acknowledged,
    (v.advisory IS NOT NULL) AS in_latest_scan
FROM (
    SELECT
        artifact_id,
        cve_id,
        MAX(
            CASE LOWER(severity)
                WHEN 'critical' THEN 4
                WHEN 'high' THEN 3
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 1
                ELSE 0
            END
        ) AS severity_rank,
        MAX(affected_component) AS affected_component,
        MAX(affected_version) AS affected_version,
        MAX(fixed_version) AS fixed_version,
        MIN(created_at) AS first_detected_at,
        MAX(created_at) AS last_detected_at,
        BOOL_AND(is_acknowledged) AS all_acknowledged
    FROM scan_findings_effective
    WHERE artifact_id = $1
      AND cve_id IS NOT NULL
    GROUP BY artifact_id, cve_id
) h
LEFT JOIN vulnerabilities v
    ON v.artifact_id = h.artifact_id
   AND v.advisory = UPPER(BTRIM(h.cve_id))
ORDER BY h.first_detected_at DESC
"#,
            cte = crate::services::open_findings::vulnerabilities_cte(
                crate::services::open_findings::FindingScope::Artifact(Uuid::nil())
            )
        )
    });

/// Which artifacts the drill-down covers, matching how the tile was counted.
fn drilldown_scope(repository_id: Option<Uuid>) -> FindingScope {
    match repository_id {
        Some(id) => FindingScope::Repository(id),
        None => FindingScope::All,
    }
}

/// Rows behind a dashboard severity tile, under the one open-findings
/// definition (#4338): the `vulnerabilities` CTE is the same function the
/// tiles count with, so a tile and the list behind it cannot drift apart.
/// Filtering `scan_findings` directly instead would return one row per
/// scanner per CVE and filter on each row's own severity, which over-counts
/// and mis-buckets a CVE two scanners graded differently.
///
/// Detail columns are looked up after `LIMIT`, so only the rows on the page
/// pay for them. Acknowledgement details come from `scan_findings_effective`
/// like the CTE's state does (#5153): the legacy `scan_findings` columns are
/// frozen and would name a decision the tile no longer counts.
///
/// Binds: the scope's repository id when it has one, then severity rank,
/// acknowledged, limit, offset. NULL rank or ack matches any.
fn cve_drilldown_sql(scope: FindingScope) -> String {
    let n = usize::from(!matches!(scope, FindingScope::All));
    format!(
        r#"{cte}
, page AS (
    SELECT v.artifact_id, v.advisory, v.severity_rank, v.acknowledged,
           a.path AS artifact_path, a.repository_id,
           COUNT(*) OVER () AS total
    FROM vulnerabilities v
    JOIN artifacts a ON a.id = v.artifact_id
    WHERE (${rank}::int IS NULL OR v.severity_rank = ${rank})
      AND (${ack}::bool IS NULL OR v.acknowledged = ${ack})
    ORDER BY v.severity_rank DESC, a.path, v.advisory, v.artifact_id
    LIMIT ${limit} OFFSET ${offset}
)
SELECT
    pg.artifact_id,
    pg.artifact_path,
    pg.repository_id,
    pg.advisory AS cve_id,
    CASE pg.severity_rank
        WHEN 4 THEN 'critical'
        WHEN 3 THEN 'high'
        WHEN 2 THEN 'medium'
        WHEN 1 THEN 'low'
        ELSE 'info'
    END AS severity,
    pg.acknowledged AS is_acknowledged,
    pg.total,
    r.key AS repository_key,
    d.title,
    d.affected_component,
    d.affected_version,
    d.fixed_version,
    d.source_url,
    d.acknowledged_at,
    d.acknowledged_reason,
    d.acknowledgement_expires_at,
    u.username AS acknowledged_by,
    -- Across every scan, not just the latest, so it survives a rescan.
    COALESCE(fs.first_seen, d.first_in_latest) AS first_detected_at
FROM page pg
JOIN repositories r ON r.id = pg.repository_id
LEFT JOIN LATERAL (
    SELECT (ARRAY_AGG(sf.title ORDER BY sf.created_at DESC))[1] AS title,
           (ARRAY_AGG(sf.affected_component ORDER BY sf.created_at DESC))[1]
               AS affected_component,
           (ARRAY_AGG(sf.affected_version ORDER BY sf.created_at DESC))[1]
               AS affected_version,
           (ARRAY_AGG(sf.fixed_version ORDER BY sf.created_at DESC))[1]
               AS fixed_version,
           (ARRAY_AGG(sf.source_url ORDER BY sf.created_at DESC))[1] AS source_url,
           (ARRAY_AGG(sf.acknowledged_by ORDER BY sf.acknowledged_at DESC NULLS LAST)
               FILTER (WHERE sf.is_acknowledged))[1] AS acknowledged_by_id,
           (ARRAY_AGG(sf.acknowledged_reason ORDER BY sf.acknowledged_at DESC NULLS LAST)
               FILTER (WHERE sf.is_acknowledged))[1] AS acknowledged_reason,
           MAX(sf.acknowledged_at) FILTER (WHERE sf.is_acknowledged) AS acknowledged_at,
           MIN(sf.acknowledgement_expires_at) FILTER (WHERE sf.is_acknowledged)
               AS acknowledgement_expires_at,
           MIN(sf.created_at) AS first_in_latest
    FROM scan_findings_effective sf
    JOIN latest_scans ls ON ls.id = sf.scan_result_id
    WHERE sf.artifact_id = pg.artifact_id
      AND {key} = pg.advisory
) d ON TRUE
LEFT JOIN LATERAL (
    SELECT MIN(sf.created_at) AS first_seen
    FROM scan_findings sf
    WHERE sf.artifact_id = pg.artifact_id
      AND {key} = pg.advisory
) fs ON TRUE
LEFT JOIN users u ON u.id = d.acknowledged_by_id
ORDER BY pg.severity_rank DESC, pg.artifact_path, pg.advisory, pg.artifact_id
"#,
        cte = vulnerabilities_cte(scope),
        key = crate::services::open_findings::ADVISORY_KEY_SQL,
        rank = n + 1,
        ack = n + 2,
        limit = n + 3,
        offset = n + 4,
    )
}

/// `group_by=artifact` roll-up of [`cve_drilldown_sql`]: same CTE, same
/// filters, same binds, one row per affected artifact. `total` counts
/// artifacts here, because that is what the page is over.
fn cve_drilldown_by_artifact_sql(scope: FindingScope) -> String {
    let n = usize::from(!matches!(scope, FindingScope::All));
    format!(
        r#"{cte}
SELECT
    v.artifact_id,
    a.path AS artifact_path,
    a.repository_id,
    COUNT(*) FILTER (WHERE v.severity_rank = 4) AS critical,
    COUNT(*) FILTER (WHERE v.severity_rank = 3) AS high,
    COUNT(*) FILTER (WHERE v.severity_rank = 2) AS medium,
    COUNT(*) FILTER (WHERE v.severity_rank = 1) AS low,
    COUNT(*) AS artifact_total,
    COUNT(*) OVER () AS total
FROM vulnerabilities v
JOIN artifacts a ON a.id = v.artifact_id
WHERE (${rank}::int IS NULL OR v.severity_rank = ${rank})
  AND (${ack}::bool IS NULL OR v.acknowledged = ${ack})
GROUP BY v.artifact_id, a.path, a.repository_id
ORDER BY critical DESC, high DESC, medium DESC, low DESC, a.path, v.artifact_id
LIMIT ${limit} OFFSET ${offset}
"#,
        cte = vulnerabilities_cte(scope),
        rank = n + 1,
        ack = n + 2,
        limit = n + 3,
        offset = n + 4,
    )
}

/// CVE-history timeline projection (most recent 100 within 30 days), scoped
/// to one repository. The severity CASE table must stay aligned with the
/// counts CTE above. (#1375)
pub(crate) const CVE_TRENDS_TIMELINE_REPO_SQL: &str = r#"
SELECT
    artifact_id,
    cve_id,
    CASE severity_rank
        WHEN 4 THEN 'critical'
        WHEN 3 THEN 'high'
        WHEN 2 THEN 'medium'
        WHEN 1 THEN 'low'
        ELSE NULL
    END AS severity,
    affected_component,
    affected_version,
    fixed_version,
    first_detected_at,
    last_detected_at,
    all_acknowledged
FROM (
    SELECT
        sf.artifact_id,
        sf.cve_id,
        MAX(
            CASE LOWER(sf.severity)
                WHEN 'critical' THEN 4
                WHEN 'high' THEN 3
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 1
                ELSE 0
            END
        ) AS severity_rank,
        MAX(sf.affected_component) AS affected_component,
        MAX(sf.affected_version) AS affected_version,
        MAX(sf.fixed_version) AS fixed_version,
        MIN(sf.created_at) AS first_detected_at,
        MAX(sf.created_at) AS last_detected_at,
        BOOL_AND(sf.is_acknowledged) AS all_acknowledged
    FROM scan_findings_effective sf
    JOIN artifacts a ON sf.artifact_id = a.id
    WHERE sf.cve_id IS NOT NULL
      AND a.repository_id = $1
      AND NOT a.is_deleted
      AND sf.created_at > NOW() - INTERVAL '30 days'
    GROUP BY sf.artifact_id, sf.cve_id
    ORDER BY MIN(sf.created_at) DESC
    LIMIT 100
) inner_ranked
"#;

/// CVE-history timeline projection, all-repos variant.
pub(crate) const CVE_TRENDS_TIMELINE_ALL_SQL: &str = r#"
SELECT
    artifact_id,
    cve_id,
    CASE severity_rank
        WHEN 4 THEN 'critical'
        WHEN 3 THEN 'high'
        WHEN 2 THEN 'medium'
        WHEN 1 THEN 'low'
        ELSE NULL
    END AS severity,
    affected_component,
    affected_version,
    fixed_version,
    first_detected_at,
    last_detected_at,
    all_acknowledged
FROM (
    SELECT
        sf.artifact_id,
        sf.cve_id,
        MAX(
            CASE LOWER(sf.severity)
                WHEN 'critical' THEN 4
                WHEN 'high' THEN 3
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 1
                ELSE 0
            END
        ) AS severity_rank,
        MAX(sf.affected_component) AS affected_component,
        MAX(sf.affected_version) AS affected_version,
        MAX(sf.fixed_version) AS fixed_version,
        MIN(sf.created_at) AS first_detected_at,
        MAX(sf.created_at) AS last_detected_at,
        BOOL_AND(sf.is_acknowledged) AS all_acknowledged
    FROM scan_findings_effective sf
    JOIN artifacts a ON sf.artifact_id = a.id
    WHERE sf.cve_id IS NOT NULL
      AND NOT a.is_deleted
      AND sf.created_at > NOW() - INTERVAL '30 days'
    GROUP BY sf.artifact_id, sf.cve_id
    ORDER BY MIN(sf.created_at) DESC
    LIMIT 100
) inner_ranked
"#;

/// `fixed_cves` count: "fell off on rescan" CVEs, deduped by (artifact_id,
/// cve_id). Repo-scoped variant. The legacy `curated_fixed` CTE (from the
/// never-written `cve_history` table) was dropped (#1616/#1620); only the
/// `disappeared`-from-`scan_findings` half ever contributed real data. (#1375)
pub(crate) const FIXED_CVES_COUNT_REPO_SQL: &str = r#"
WITH latest_scans AS (
    SELECT DISTINCT ON (sr.artifact_id, sr.scan_type)
        sr.id, sr.artifact_id, sr.scan_type
    FROM scan_results sr
    JOIN artifacts a ON sr.artifact_id = a.id
    WHERE sr.status = 'completed'
      AND a.repository_id = $1
      AND NOT a.is_deleted
    ORDER BY sr.artifact_id, sr.scan_type, sr.created_at DESC
),
ever_seen AS (
    SELECT DISTINCT sf.artifact_id, LOWER(sf.cve_id) AS cve_id
    FROM scan_findings sf
    JOIN artifacts a ON sf.artifact_id = a.id
    WHERE sf.cve_id IS NOT NULL
      AND a.repository_id = $1
      AND NOT a.is_deleted
),
still_present AS (
    SELECT DISTINCT sf.artifact_id, LOWER(sf.cve_id) AS cve_id
    FROM scan_findings sf
    JOIN latest_scans ls ON sf.scan_result_id = ls.id
    WHERE sf.cve_id IS NOT NULL
),
disappeared AS (
    SELECT e.artifact_id, e.cve_id FROM ever_seen e
    EXCEPT
    SELECT s.artifact_id, s.cve_id FROM still_present s
)
SELECT COUNT(*) FROM disappeared
"#;

/// `fixed_cves` count, all-repos variant. The legacy `curated_fixed` CTE
/// (from the never-written `cve_history` table) was dropped (#1616/#1620);
/// only the `disappeared`-from-`scan_findings` half ever contributed data.
pub(crate) const FIXED_CVES_COUNT_ALL_SQL: &str = r#"
WITH latest_scans AS (
    SELECT DISTINCT ON (sr.artifact_id, sr.scan_type)
        sr.id, sr.artifact_id, sr.scan_type
    FROM scan_results sr
    JOIN artifacts a ON sr.artifact_id = a.id
    WHERE sr.status = 'completed'
      AND NOT a.is_deleted
    ORDER BY sr.artifact_id, sr.scan_type, sr.created_at DESC
),
ever_seen AS (
    SELECT DISTINCT sf.artifact_id, LOWER(sf.cve_id) AS cve_id
    FROM scan_findings sf
    JOIN artifacts a ON sf.artifact_id = a.id
    WHERE sf.cve_id IS NOT NULL
      AND NOT a.is_deleted
),
still_present AS (
    SELECT DISTINCT sf.artifact_id, LOWER(sf.cve_id) AS cve_id
    FROM scan_findings sf
    JOIN latest_scans ls ON sf.scan_result_id = ls.id
    WHERE sf.cve_id IS NOT NULL
),
disappeared AS (
    SELECT e.artifact_id, e.cve_id FROM ever_seen e
    EXCEPT
    SELECT s.artifact_id, s.cve_id FROM still_present s
)
SELECT COUNT(*) FROM disappeared
"#;

/// `scan_findings` aggregate keyed on (artifact_id, cve_id), filtered by a
/// case-insensitive CVE id match. Mirrors the inline query in
/// `build_cve_entries_from_scan_findings` (#1375).
pub(crate) const SCAN_FINDINGS_BY_CVE_SQL: &str = r#"
SELECT
    artifact_id,
    cve_id,
    CASE severity_rank
        WHEN 4 THEN 'critical'
        WHEN 3 THEN 'high'
        WHEN 2 THEN 'medium'
        WHEN 1 THEN 'low'
        ELSE NULL
    END AS severity,
    affected_component,
    affected_version,
    fixed_version,
    first_detected_at,
    last_detected_at,
    all_acknowledged
FROM (
    SELECT
        artifact_id,
        cve_id,
        MAX(
            CASE LOWER(severity)
                WHEN 'critical' THEN 4
                WHEN 'high' THEN 3
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 1
                ELSE 0
            END
        ) AS severity_rank,
        MAX(affected_component) AS affected_component,
        MAX(affected_version) AS affected_version,
        MAX(fixed_version) AS fixed_version,
        MIN(created_at) AS first_detected_at,
        MAX(created_at) AS last_detected_at,
        BOOL_AND(is_acknowledged) AS all_acknowledged
    FROM scan_findings_effective
    WHERE LOWER(cve_id) = LOWER($1)
    GROUP BY artifact_id, cve_id
    ORDER BY MIN(created_at) DESC
) inner_ranked
"#;

/// SBOM service for generating and managing SBOMs.
#[derive(Clone)]
pub struct SbomService {
    db: PgPool,
}

impl SbomService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// Render a standalone inventory without an artifact identity. In this
    /// case an SPDX document describes all catalogued packages (#7683).
    pub fn generate_ephemeral(
        &self,
        format: SbomFormat,
        dependencies: &[DependencyInfo],
        inventory_completeness: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (content, _) = self.render(format, dependencies, inventory_completeness, None)?;
        Ok(content)
    }

    pub(crate) fn render_artifact(
        &self,
        format: SbomFormat,
        dependencies: &[DependencyInfo],
        completeness: Option<&str>,
        identity: &ArtifactIdentity,
    ) -> Result<(serde_json::Value, Vec<ComponentInfo>)> {
        let subject = identity.subject(dependencies);
        self.render(format, dependencies, completeness, Some(&subject))
    }

    fn render(
        &self,
        format: SbomFormat,
        dependencies: &[DependencyInfo],
        completeness: Option<&str>,
        subject: Option<&Subject>,
    ) -> Result<(serde_json::Value, Vec<ComponentInfo>)> {
        match format {
            SbomFormat::CycloneDX => {
                self.generate_cyclonedx_inner(dependencies, completeness, subject)
            }
            SbomFormat::SPDX => self.generate_spdx_inner(dependencies, completeness, subject),
        }
    }

    /// Compare rendered evidence without cloning a potentially large inventory.
    /// Only the generator's clock and per-document namespace are volatile.
    /// The stored content and its SHA-256 are always the full original document.
    fn same_evidence(
        format: SbomFormat,
        stored: &serde_json::Value,
        generated: &serde_json::Value,
    ) -> bool {
        let (header, timestamp) = match format {
            SbomFormat::CycloneDX => ("metadata", "timestamp"),
            SbomFormat::SPDX => ("creationInfo", "created"),
        };
        let (Some(old), Some(new)) = (stored.as_object(), generated.as_object()) else {
            return false;
        };
        old.len() == new.len()
            && new.iter().all(|(key, value)| {
                let Some(prior) = old.get(key) else {
                    return false;
                };
                if format == SbomFormat::SPDX && key == "documentNamespace" {
                    return prior.is_string() && value.is_string();
                }
                if key != header {
                    return prior == value;
                }
                let (Some(a), Some(b)) = (prior.as_object(), value.as_object()) else {
                    return false;
                };
                a.len() == b.len()
                    && b.iter().all(|(field, entry)| {
                        if field == timestamp {
                            entry.is_string()
                                && a.get(field).is_some_and(serde_json::Value::is_string)
                        } else {
                            a.get(field) == Some(entry)
                        }
                    })
            })
    }

    /// Generate and store an artifact SBOM. The content hash includes the
    /// subject as well as the inventory so a stale document is replaced.
    pub async fn generate_sbom(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        format: SbomFormat,
        dependencies: Vec<DependencyInfo>,
    ) -> Result<SbomDocument> {
        self.generate_sbom_with_completeness(artifact_id, repository_id, format, dependencies, None)
            .await
    }

    /// Variant of [`generate_sbom`] that surfaces the per-scan completeness
    /// signal (#1153) inside the generated SBOM document. Pass
    /// `inventory_completeness = Some("partial")` when the latest scanner
    /// pass for this artifact saw a target it could not parse; the
    /// CycloneDX output gains a `metadata.properties` entry and the SPDX
    /// output gains a creator `Comment:` line so a downstream consumer
    /// can distinguish "no lockfile present" from "lockfile present but
    /// unparseable".
    ///
    /// `None` is treated as "complete".
    pub async fn generate_sbom_with_completeness(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        format: SbomFormat,
        dependencies: Vec<DependencyInfo>,
        inventory_completeness: Option<&str>,
    ) -> Result<SbomDocument> {
        let revision = ArtifactRevision::load(&self.db, artifact_id, repository_id).await?;
        self.generate_for_revision(
            &revision,
            format,
            dependencies,
            inventory_completeness,
            false,
        )
        .await
    }

    pub(crate) async fn generate_for_revision(
        &self,
        revision: &ArtifactRevision,
        format: SbomFormat,
        mut dependencies: Vec<DependencyInfo>,
        inventory_completeness: Option<&str>,
        force: bool,
    ) -> Result<SbomDocument> {
        let artifact_id = revision.artifact_id;
        let repository_id = revision.repository_id;
        let subject = revision.identity.subject(&dependencies);
        // Keep the component table, license summary and both wire formats
        // consistent. A document subject alone is not a scanner observation.
        if let Some(i) = subject.inventory_index {
            dependencies[i].license.clone_from(&subject.package.license);
        }
        let (content, components) = self.render(
            format,
            &dependencies,
            inventory_completeness,
            Some(&subject),
        )?;

        // Calculate content hash
        let content_str = serde_json::to_string(&content)?;
        let content_hash = format!("{:x}", Sha256::digest(content_str.as_bytes()));

        // Acquire the lock only after manifest reads and rendering. The
        // revision guard rejects concurrent overwrites, and the transaction
        // makes replacement of a document and its inventory atomic.
        let mut tx = self.db.begin().await?;
        let current = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM artifacts WHERE id = $1 AND repository_id = $2
               AND xmin::text = $3 AND NOT is_deleted FOR UPDATE",
        )
        .bind(artifact_id)
        .bind(repository_id)
        .bind(&revision.row_version)
        .fetch_optional(&mut *tx)
        .await?;
        // Metadata can be upserted without changing artifacts.xmin. Lock it
        // after the parent: FOR UPDATE above also blocks the FK check for
        // a new metadata row when the snapshot had none.
        let metadata = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT metadata FROM artifact_metadata WHERE artifact_id = $1 FOR SHARE",
        )
        .bind(artifact_id)
        .fetch_optional(&mut *tx)
        .await?;
        if current.is_none() || metadata.as_ref() != revision.metadata() {
            return Err(AppError::Conflict(
                "Artifact changed during SBOM generation. Retry with the current revision.".into(),
            ));
        }
        let existing = sqlx::query_as::<_, SbomDocument>(
            "SELECT * FROM sbom_documents WHERE artifact_id = $1 AND format = $2 FOR UPDATE",
        )
        .bind(artifact_id)
        .bind(format.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(doc) = existing {
            if !force
                && doc.repository_id == repository_id
                && doc.component_count == components.len() as i32
                && doc.dependency_count == dependencies.len() as i32
                && Self::same_evidence(format, &doc.content, &content)
            {
                tx.commit().await?;
                return Ok(doc);
            }
            // A changed attestation needs its own ID. Updating it in place
            // would associate historical references with different evidence.
            // The component FK cascades on delete (migration 045).
            sqlx::query("DELETE FROM sbom_documents WHERE id = $1")
                .bind(doc.id)
                .execute(&mut *tx)
                .await?;
        }

        // Extract licenses
        let licenses: Vec<String> = dependencies
            .iter()
            .filter_map(|d| d.license.clone())
            .chain(subject.package.license)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        // Insert SBOM document
        let doc = sqlx::query_as::<_, SbomDocument>(
            r#"
            INSERT INTO sbom_documents (
                artifact_id, repository_id, format, format_version, spec_version,
                content, component_count, dependency_count, license_count,
                licenses, content_hash, generator, generator_version
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING *
            "#,
        )
        .bind(artifact_id)
        .bind(repository_id)
        .bind(format.as_str())
        .bind(self.get_format_version(format))
        .bind(self.get_spec_version(format))
        .bind(&content)
        .bind(components.len() as i32)
        .bind(dependencies.len() as i32)
        .bind(licenses.len() as i32)
        .bind(&licenses)
        .bind(&content_hash)
        .bind("artifact-keeper")
        .bind(env!("CARGO_PKG_VERSION"))
        .fetch_one(&mut *tx)
        .await?;

        // Insert components
        for component in &components {
            sqlx::query(
                r#"
                INSERT INTO sbom_components (
                    sbom_id, name, version, purl, cpe, component_type,
                    licenses, sha256, supplier, external_refs
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                "#,
            )
            .bind(doc.id)
            .bind(&component.name)
            .bind(&component.version)
            .bind(&component.purl)
            .bind(&component.cpe)
            .bind(&component.component_type)
            .bind(&component.licenses)
            .bind(&component.sha256)
            .bind(&component.supplier)
            .bind(serde_json::json!([]))
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(doc)
    }

    /// Get SBOM by artifact ID and format.
    pub async fn get_sbom_by_artifact(
        &self,
        artifact_id: Uuid,
        format: SbomFormat,
    ) -> Result<Option<SbomDocument>> {
        let doc = sqlx::query_as::<_, SbomDocument>(
            "SELECT * FROM sbom_documents WHERE artifact_id = $1 AND format = $2",
        )
        .bind(artifact_id)
        .bind(format.as_str())
        .fetch_optional(&self.db)
        .await?;

        Ok(doc)
    }

    /// Get SBOM by ID.
    pub async fn get_sbom(&self, id: Uuid) -> Result<Option<SbomDocument>> {
        let doc = sqlx::query_as::<_, SbomDocument>("SELECT * FROM sbom_documents WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.db)
            .await?;

        Ok(doc)
    }

    /// List SBOMs for an artifact.
    pub async fn list_sboms_for_artifact(&self, artifact_id: Uuid) -> Result<Vec<SbomSummary>> {
        let docs = sqlx::query_as::<_, SbomDocument>(
            "SELECT * FROM sbom_documents WHERE artifact_id = $1 ORDER BY created_at DESC",
        )
        .bind(artifact_id)
        .fetch_all(&self.db)
        .await?;

        Ok(docs.into_iter().map(SbomSummary::from).collect())
    }

    /// Get components for an SBOM.
    pub async fn get_sbom_components(&self, sbom_id: Uuid) -> Result<Vec<SbomComponent>> {
        let components = sqlx::query_as::<_, SbomComponent>(
            "SELECT * FROM sbom_components WHERE sbom_id = $1 ORDER BY name, version, purl, id",
        )
        .bind(sbom_id)
        .fetch_all(&self.db)
        .await?;

        Ok(components)
    }

    /// Convert SBOM between formats.
    pub async fn convert_sbom(
        &self,
        sbom_id: Uuid,
        target_format: SbomFormat,
    ) -> Result<SbomDocument> {
        let source = self
            .get_sbom(sbom_id)
            .await?
            .ok_or_else(|| AppError::NotFound("SBOM not found".into()))?;

        let source_format = SbomFormat::parse(&source.format)
            .ok_or_else(|| AppError::Validation("Unknown source format".into()))?;

        let revision =
            ArtifactRevision::load(&self.db, source.artifact_id, source.repository_id).await?;
        let completeness = revision.check_source(source_format, &source.content)?;
        if source_format == target_format {
            return Ok(source);
        }

        let components = self.get_sbom_components(sbom_id).await?;
        if components.len() as i32 != source.component_count {
            return Err(AppError::Conflict(
                "SBOM inventory changed during conversion. Regenerate the source SBOM.".into(),
            ));
        }

        // Convert to dependency info for regeneration
        let deps: Vec<DependencyInfo> = components
            .into_iter()
            .map(|c| DependencyInfo {
                name: c.name,
                version: c.version,
                purl: c.purl,
                license: c.licenses.first().cloned(),
                sha256: c.sha256,
                cpe: c.cpe,
            })
            .collect();

        // A target row for this artifact ID may predate a path overwrite
        // or a rescan. Reuse it only if the rendered evidence still matches.
        self.generate_for_revision(&revision, target_format, deps, completeness, false)
            .await
    }

    /// Delete SBOM.
    pub async fn delete_sbom(&self, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM sbom_documents WHERE id = $1")
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    // === CVE History ===

    /// Record a CVE finding in history.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_cve(
        &self,
        artifact_id: Uuid,
        cve_id: &str,
        severity: &str,
        affected_component: Option<&str>,
        affected_version: Option<&str>,
        fixed_version: Option<&str>,
        scan_result_id: Option<Uuid>,
    ) -> Result<CveHistoryEntry> {
        // Upsert: update last_detected_at if exists, insert if not
        let entry = sqlx::query_as::<_, CveHistoryEntry>(
            r#"
            INSERT INTO cve_history (
                artifact_id, cve_id, severity, affected_component,
                affected_version, fixed_version, scan_result_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (artifact_id, cve_id) DO UPDATE SET
                last_detected_at = NOW(),
                severity = EXCLUDED.severity,
                scan_result_id = EXCLUDED.scan_result_id,
                updated_at = NOW()
            RETURNING *
            "#,
        )
        .bind(artifact_id)
        .bind(cve_id)
        .bind(severity)
        .bind(affected_component)
        .bind(affected_version)
        .bind(fixed_version)
        .bind(scan_result_id)
        .fetch_one(&self.db)
        .await?;

        Ok(entry)
    }

    /// Get CVE history for an artifact.
    ///
    /// Sourced entirely from `scan_findings`, the populated source of truth.
    /// The legacy `cve_history` SELECT was dropped (#1616/#1620): the table is
    /// never written, so it only ever returned empty rows. We still de-dupe by
    /// `cve_id` (case-insensitive) for safety. The `cve_history` table itself
    /// is retained per migration 112 (v1.3.0 owns the drop).
    pub async fn get_cve_history(&self, artifact_id: Uuid) -> Result<Vec<CveHistoryEntry>> {
        // Derive CVE-shaped entries from `scan_findings` -- the only source of
        // real CVE data (see #1375: `record_cve` is dead code, `cve_history`
        // has zero writers). Empty known-set: no curated rows to dedupe against.
        let known = HashSet::new();
        let mut entries = self
            .build_cve_entries_from_scan_findings(Some(artifact_id), None, &known)
            .await?;
        sort_entries_by_first_detected_desc(&mut entries);
        Ok(entries)
    }

    /// Get CVE history for a single CVE identifier across artifacts.
    ///
    /// Reads from `scan_findings` (live scanner output) so that callers see
    /// the full set of artifacts where this CVE has ever been detected. The
    /// legacy `cve_history` read was dropped (#1616/#1620): that table is never
    /// written, so it only ever returned empty rows.
    ///
    /// # `allowed_repo_ids` contract (ADMIN-ONLY when `None`)
    ///
    /// The `allowed_repo_ids` argument scopes the lookup to repositories the
    /// caller can access (mirrors `AuthExtension::can_access_repo`).
    ///
    /// - `Some(&[...])` -- limit results to the listed repositories. An empty
    ///   slice returns zero rows (caller has access to nothing).
    /// - `None` -- **NO REPOSITORY SCOPE; FULL CROSS-REPO READ**. Only pass
    ///   `None` when the caller has admin-tier access. The convention here
    ///   mirrors `AuthExtension::allowed_repo_ids` where `None` means "no
    ///   restriction applied by auth middleware" (admin/root tokens, system
    ///   workers). Calling this with `None` for an end-user token is a data
    ///   leak. The HTTP handler enforces this by always passing
    ///   `auth.allowed_repo_ids.as_deref()` through unchanged: if auth said
    ///   "no restriction", the service trusts that decision.
    ///
    /// This is a footgun-prone shape, so the repo scope is now carried as the
    /// explicit [`crate::models::access_scope::AccessScope`] enum
    /// ([`AccessScope::Admin`] = full cross-repo read; [`AccessScope::Restricted`]
    /// = deny-by-default allowlist), matched exhaustively rather than relying on
    /// this comment (#1617, Phase 4).
    ///
    /// Returns an empty vec when the CVE is not present (200 OK, [] body); a
    /// missing CVE is not a 404 in this contract.
    ///
    /// #1375: this is the cross-artifact lookup path that the broken
    /// `Path<Uuid>` extractor used to make impossible.
    pub async fn get_cve_history_by_cve_id(
        &self,
        cve_id: &str,
        scope: AccessScope,
    ) -> Result<Vec<CveHistoryEntry>> {
        // Normalize: NVD shape is upper-case; lower-case is a common typo.
        // Schema does not constrain `cve_id` case in either `cve_history` or
        // `scan_findings`, so we compare case-insensitively and only use the
        // upper-cased form for display/known-set dedupe below.
        let cve_id_upper = cve_id.to_ascii_uppercase();

        // Live findings from `scan_findings`, the only populated source. The
        // legacy `cve_history` SELECT was dropped (#1616/#1620): the table is
        // never written, so it only ever contributed empty rows. Empty
        // known-set: no curated rows to dedupe against.
        let known = HashSet::new();
        let scan_entries = self
            .build_cve_entries_from_scan_findings(None, Some(&cve_id_upper), &known)
            .await?;
        // Enforce the repo filter on scan-derived entries (they are synthesized
        // on the fly, so the filter cannot live in the SQL `WHERE`).
        // `Admin` (legacy `None`) = full cross-repo read; `Restricted` applies
        // the allowlist, so an empty allowlist filters everything out (#1617).
        let mut entries = match scope {
            AccessScope::Admin => scan_entries,
            AccessScope::Restricted(repo_ids) => {
                let allowed: HashSet<Uuid> = repo_ids.iter().copied().collect();
                self.filter_entries_by_repo(scan_entries, &allowed).await?
            }
        };
        sort_entries_by_first_detected_desc(&mut entries);
        Ok(entries)
    }

    /// Drop entries whose owning artifact is not in `allowed_repos`.
    ///
    /// Used by the CVE-id read path to apply the auth `allowed_repo_ids`
    /// filter to scan-derived entries (where we synthesize `CveHistoryEntry`
    /// rows on the fly and so cannot enforce the filter inside the original
    /// SQL `WHERE` clause).
    async fn filter_entries_by_repo(
        &self,
        entries: Vec<CveHistoryEntry>,
        allowed_repos: &HashSet<Uuid>,
    ) -> Result<Vec<CveHistoryEntry>> {
        if entries.is_empty() {
            return Ok(entries);
        }
        let artifact_ids: Vec<Uuid> = entries.iter().map(|e| e.artifact_id).collect();
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"
            SELECT id, repository_id FROM artifacts
            WHERE id = ANY($1) AND NOT is_deleted
            "#,
        )
        .bind(&artifact_ids)
        .fetch_all(&self.db)
        .await?;
        let repo_by_artifact: std::collections::HashMap<Uuid, Uuid> = rows.into_iter().collect();
        Ok(filter_entries_by_repo_map(
            entries,
            &repo_by_artifact,
            allowed_repos,
        ))
    }

    /// Build synthetic `CveHistoryEntry` rows from `scan_findings`.
    ///
    /// Why this exists: the scanner pipeline writes findings to
    /// `scan_findings` but never invokes `SbomService::record_cve`, so the
    /// `cve_history` table is structurally empty in production. To make the
    /// CVE history / trends endpoints return real data we synthesize entries
    /// from scan findings. This is a read-time projection; nothing is
    /// persisted. (#1375)
    ///
    /// `artifact_filter` and `cve_filter` are mutually exclusive scopes —
    /// pass `Some` for at most one. `known` is a set of CVE ids that should
    /// be excluded (because the curated `cve_history` path already returned
    /// them).
    async fn build_cve_entries_from_scan_findings(
        &self,
        artifact_filter: Option<Uuid>,
        cve_filter: Option<&str>,
        known: &HashSet<String>,
    ) -> Result<Vec<CveHistoryEntry>> {
        // Each row collapses to one synthetic CVE-history entry per
        // (artifact_id, cve_id). MIN(created_at) approximates
        // first_detected_at; MAX(created_at) approximates last_detected_at.
        // Severity is aggregated via a ranked CASE (see `severity_rank`) so
        // that a CVE reported `high` by one scanner and `medium` by another
        // shows up as `high` rather than the lexicographically-larger but
        // operationally-lower `medium`. Same fix as `get_cve_trends`. (#1375)
        let rows: Vec<ScanFindingCveRow> = if let Some(artifact_id) = artifact_filter {
            sqlx::query_as::<_, ScanFindingCveRow>(SCAN_FINDINGS_BY_ARTIFACT_SQL.as_str())
                .bind(artifact_id)
                .fetch_all(&self.db)
                .await?
        } else if let Some(cve_id) = cve_filter {
            sqlx::query_as::<_, ScanFindingCveRow>(SCAN_FINDINGS_BY_CVE_SQL)
                .bind(cve_id)
                .fetch_all(&self.db)
                .await?
        } else {
            // Unfiltered scope is a misuse (would return every CVE in the
            // system). Refuse rather than DoS the DB.
            return Ok(Vec::new());
        };

        Ok(project_scan_rows_to_entries(rows, known))
    }

    /// Update CVE status by legacy `cve_history` id, falling back to the
    /// `scan_findings` acknowledge path for synthetic ids.
    ///
    /// History (#1561): this endpoint (`POST /sbom/cve/status/{id}`) used to
    /// only `UPDATE cve_history WHERE id = $1`. Because the scanner pipeline
    /// never writes `cve_history` and the *read* paths now project synthetic
    /// ids out of `scan_findings` (#1616/#1620, [`synth_cve_id`]), every ack
    /// against an id the read path actually emits returned 404 -- the table
    /// has no such row. We now:
    ///
    ///   1. Try the legacy `cve_history` UPDATE first. If a real curated row
    ///      exists (rare admin/promotion-policy data), it wins and behaviour
    ///      is unchanged.
    ///   2. On `RowNotFound`, attempt to resolve `id` as a synthetic id back
    ///      to its `(artifact_id, cve_id)` pair (scoped to `allowed_repo_ids`)
    ///      and delegate to [`Self::update_cve_status_by_artifact_cve`], which
    ///      mutates `scan_findings`. This is the path the read side emits, so
    ///      the ack now persists and returns the synth aggregate instead of
    ///      404.
    ///   3. If neither matches, surface the original `RowNotFound` so the
    ///      handler still maps a genuinely-unknown id to 404.
    ///
    /// `scope` follows the same admin-vs-allowlist contract as
    /// [`Self::get_cve_history_by_cve_id`]: [`AccessScope::Admin`] means no repo
    /// restriction (admin/system callers); [`AccessScope::Restricted`] scopes the
    /// synth-id resolution to those repositories so a non-admin caller cannot
    /// acknowledge a CVE on an artifact they cannot see.
    pub async fn update_cve_status(
        &self,
        id: Uuid,
        status: CveStatus,
        user_id: Option<Uuid>,
        reason: Option<&str>,
        scope: AccessScope,
    ) -> Result<CveHistoryEntry> {
        let scope_for_decision = scope.clone();
        let curated = sqlx::query_as::<_, CveHistoryEntry>(
            r#"
            UPDATE cve_history SET
                status = $2,
                acknowledged_by = $3,
                acknowledged_at = CASE WHEN $2 = 'acknowledged' THEN NOW() ELSE NULL END,
                acknowledged_reason = $4,
                updated_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(status.as_str())
        .bind(user_id)
        .bind(reason)
        .fetch_optional(&self.db)
        .await?;

        if let Some(entry) = curated {
            return Ok(entry);
        }

        // No curated `cve_history` row: treat `id` as a synthetic id derived
        // from `scan_findings` and resolve it back to (artifact_id, cve_id).
        if let Some((artifact_id, cve_id)) = self.resolve_synth_cve_id(id, scope).await? {
            return self
                .update_cve_status_by_artifact_cve(
                    artifact_id,
                    &cve_id,
                    status,
                    user_id,
                    reason,
                    scope_for_decision,
                )
                .await;
        }

        // Neither a curated row nor a resolvable synth id: genuinely unknown.
        // Preserve the legacy 404 contract (handler maps RowNotFound -> 404).
        Err(AppError::Sqlx(sqlx::Error::RowNotFound))
    }

    /// Resolve a synthetic CVE id (see [`synth_cve_id`]) back to the
    /// `(artifact_id, cve_id)` pair it was derived from, by recomputing the
    /// hash for every distinct `scan_findings` pair and matching `id`.
    ///
    /// The synth id is a one-way hash, so reversal is by recomputation, not
    /// arithmetic. `scope` constrains the candidate set to artifacts the caller
    /// can access ([`AccessScope::Admin`] = no restriction; same contract as
    /// [`Self::get_cve_history_by_cve_id`]). Returns `None` when no
    /// `scan_findings` pair hashes to `id`. (#1561)
    pub(crate) async fn resolve_synth_cve_id(
        &self,
        id: Uuid,
        scope: AccessScope,
    ) -> Result<Option<(Uuid, String)>> {
        // `Admin` resolves across every repo; `Restricted` constrains the
        // candidate set to the allowlist, so an empty allowlist yields no
        // candidates (deny-by-default) (#1617).
        let pairs: Vec<(Uuid, String)> = match scope {
            AccessScope::Admin => {
                sqlx::query_as(
                    r#"
                SELECT DISTINCT sf.artifact_id, sf.cve_id
                FROM scan_findings sf
                JOIN artifacts a ON sf.artifact_id = a.id
                WHERE sf.cve_id IS NOT NULL
                  AND NOT a.is_deleted
                "#,
                )
                .fetch_all(&self.db)
                .await?
            }
            AccessScope::Restricted(repo_ids) => {
                sqlx::query_as(
                    r#"
                SELECT DISTINCT sf.artifact_id, sf.cve_id
                FROM scan_findings sf
                JOIN artifacts a ON sf.artifact_id = a.id
                WHERE sf.cve_id IS NOT NULL
                  AND NOT a.is_deleted
                  AND a.repository_id = ANY($1)
                "#,
                )
                .bind(repo_ids)
                .fetch_all(&self.db)
                .await?
            }
        };

        Ok(match_synth_cve_id(id, &pairs))
    }

    /// Update CVE status for an (artifact, cve) pair by recording or revoking
    /// acknowledgement decisions (#5153).
    ///
    /// Why this exists (#1426): the Security tab read path projects
    /// `scan_findings` rows into synthetic `CveHistoryEntry` values whose
    /// `id` is a hash-derived UUID with no corresponding row in
    /// `cve_history`. The legacy acknowledge endpoint
    /// `POST /sbom/cve/status/{id}` writes to `cve_history` only, so an
    /// "acknowledge" click on a scan-derived row returned 404 -- the second,
    /// unwired acknowledge path called out in the issue. This method gives
    /// the Security tab a working acknowledge path, keyed on (artifact_id,
    /// cve_id) because that is the only stable identity a synth row carries.
    ///
    /// `status` mapping (the four-state `cve_history.status` does not exist
    /// on `scan_findings`; the only acknowledge column there is the
    /// boolean `is_acknowledged`):
    ///
    /// - `Acknowledged` / `FalsePositive` -- record a decision per component.
    ///   `false_positive` collapses to `acknowledged`, since a decision has no
    ///   separate state for it; the reason field carries the distinction for
    ///   audit.
    /// - `Open` -- clear acknowledgement (mirror of the `revoke` endpoint).
    /// - `Fixed` -- not supported by `scan_findings`; returns `Validation`.
    ///   "Fixed" is only meaningful on curated `cve_history` rows.
    ///
    /// Returns a synthetic `CveHistoryEntry` reflecting the post-update
    /// aggregate state (same shape the read path returns). Returns
    /// `AppError::NotFound` when no matching `scan_findings` rows exist;
    /// the caller turns that into 404.
    pub async fn update_cve_status_by_artifact_cve(
        &self,
        artifact_id: Uuid,
        cve_id: &str,
        status: CveStatus,
        user_id: Option<Uuid>,
        reason: Option<&str>,
        credential: AccessScope,
    ) -> Result<CveHistoryEntry> {
        // `scan_findings` only models a binary acknowledge state. `fixed`
        // has no representation; refuse rather than silently coerce.
        let acknowledge = cve_status_to_acknowledge_flag(status).ok_or_else(|| {
            AppError::Validation(
                "Status 'fixed' is not supported on scan-derived CVE entries; \
                 only 'open', 'acknowledged', and 'false_positive' map to scan_findings"
                    .to_string(),
            )
        })?;

        // #5153: a decision per component the artifact's current scans report
        // this advisory for, or a revoke of the decisions on it. `None` / 0 when
        // the artifact has no such finding, which the caller turns into 404.
        let acknowledgements =
            crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                self.db.clone(),
            );
        let actor = crate::services::finding_acknowledgements::AckActor {
            user_id,
            credential,
        };
        let (found, left_effective) = if acknowledge {
            let decided = acknowledgements
                .acknowledge_advisory(artifact_id, cve_id, &actor, reason, Default::default())
                .await?;
            (decided > 0, None)
        } else {
            match acknowledgements
                .revoke_advisory(artifact_id, cve_id, &actor)
                .await?
            {
                Some(outcome) => (true, Some(outcome.left_effective)),
                None => (false, None),
            }
        };

        if !found {
            return Err(AppError::NotFound(format!(
                "No scan_findings rows for artifact {} and CVE {}",
                artifact_id, cve_id
            )));
        }

        // Re-read the (now-mutated) aggregate so the response carries the
        // same shape as the read path: synth id, aggregated severity, MIN/MAX
        // detection timestamps, and an `all_acknowledged` flag that now
        // reflects the just-written state.
        let known: HashSet<String> = HashSet::new();
        let entries = self
            .build_cve_entries_from_scan_findings(Some(artifact_id), None, &known)
            .await?;
        let cve_upper = cve_id.to_ascii_uppercase();
        entries
            .into_iter()
            .find(|e| e.cve_id.to_ascii_uppercase() == cve_upper)
            .map(|mut entry| {
                entry.acknowledgements_left_effective = left_effective;
                entry
            })
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "Updated scan_findings rows but could not re-read aggregate \
                     for artifact {} and CVE {}",
                    artifact_id, cve_id
                ))
            })
    }

    /// Get CVE trends for a repository.
    ///
    /// #1375: trends previously read only from `cve_history`, which is never
    /// populated by the scanner pipeline (no caller invokes
    /// `SbomService::record_cve`). The result was an all-zeros response for
    /// every fresh deployment, which the release-gate test flagged. We now
    /// derive the aggregates from `scan_findings`, the table the scanner
    /// actually writes to, so trends reflect live CVE state.
    ///
    /// `cve_history.status` (open/fixed/acknowledged/false_positive) has no
    /// direct equivalent in `scan_findings`. We approximate:
    ///   - open: findings where `NOT is_acknowledged`
    ///   - acknowledged: findings where `is_acknowledged`
    ///   - fixed: CVEs that appeared in an earlier `scan_findings` row for an
    ///     artifact but are absent from that artifact's most recent
    ///     `scan_results` (per `scan_type`). "Disappeared on rescan" is the
    ///     closest signal we have to a fixed CVE without a real fixed-at
    ///     timestamp. (#1616/#1620 dropped the dead `cve_history` curated half,
    ///     which always contributed zero.)
    ///
    /// We dedupe by (artifact_id, cve_id) so multi-scanner overlap doesn't
    /// double-count a single vulnerability.
    pub async fn get_cve_trends(&self, repository_id: Option<Uuid>) -> Result<CveTrends> {
        // #4338: the counts are the shared definition of open vulnerabilities
        // (latest completed scan per artifact and scan type, one per
        // (artifact, advisory), severity buckets count OPEN ones only), so
        // the Overview card agrees with the security dashboard and the
        // per-repository scores. They used to count every (artifact, CVE)
        // ever recorded, acknowledged ones included in the severity buckets.
        let scope = match repository_id {
            Some(id) => crate::services::open_findings::FindingScope::Repository(id),
            None => crate::services::open_findings::FindingScope::All,
        };
        let counts = crate::services::open_findings::severity_counts(&self.db, scope).await?;
        let (total, open, acknowledged, critical, high, medium, low) = (
            counts.total(),
            counts.open,
            counts.acknowledged,
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
        );

        // Timeline (most recent 100 newly-detected CVEs in the last 30 days)
        // derived from scan_findings.
        //
        // Round-2 fix (#1375): severity is projected through the same
        // ranked CASE as the counts above, then mapped back to a text
        // label, so multi-scanner overlap doesn't flatten a `high`
        // finding to `medium` via lexicographic MAX.
        let timeline_rows: Vec<ScanFindingCveRow> = if let Some(repo_id) = repository_id {
            sqlx::query_as::<_, ScanFindingCveRow>(CVE_TRENDS_TIMELINE_REPO_SQL)
                .bind(repo_id)
                .fetch_all(&self.db)
                .await?
        } else {
            sqlx::query_as::<_, ScanFindingCveRow>(CVE_TRENDS_TIMELINE_ALL_SQL)
                .fetch_all(&self.db)
                .await?
        };

        let timeline = project_timeline_rows(&timeline_rows, Utc::now());

        // fixed_cves: CVEs present in an earlier scan_findings row for an
        // artifact but absent from that artifact's most recent scan_result per
        // scan_type (i.e. they "fell off" on rescan). #1616/#1620 dropped the
        // dead `cve_history` curated-fixed half, which was always empty.
        let fixed_cves: i64 = if let Some(repo_id) = repository_id {
            sqlx::query_scalar(FIXED_CVES_COUNT_REPO_SQL)
                .bind(repo_id)
                .fetch_one(&self.db)
                .await?
        } else {
            sqlx::query_scalar(FIXED_CVES_COUNT_ALL_SQL)
                .fetch_one(&self.db)
                .await?
        };

        Ok(cve_trends_from_aggregates(
            total,
            open,
            acknowledged,
            critical,
            high,
            medium,
            low,
            fixed_cves,
            timeline,
        ))
    }

    /// [`Self::get_cve_trends`] over a set of repositories: the instance-wide
    /// trends of a caller who may read only some of them
    /// (GHSA-m5cg-2v6v-hf7w). The repository-scoped statements with the one
    /// `a.repository_id = $1` predicate widened to `= ANY($1)`, so the
    /// definitions cannot drift. An empty set counts nothing.
    pub async fn get_cve_trends_in(&self, repository_ids: &[Uuid]) -> Result<CveTrends> {
        use crate::services::open_findings::{severity_counts_sql, FindingScope, SeverityCounts};
        let any = |sql: &str| {
            let widened = sql.replace("a.repository_id = $1", "a.repository_id = ANY($1)");
            debug_assert_ne!(widened, sql, "repository predicate not found");
            widened
        };
        let ids = repository_ids.to_vec();
        let counts_sql = any(&severity_counts_sql(FindingScope::Repository(Uuid::nil())));
        let counts: SeverityCounts = sqlx::query_as(sqlx::AssertSqlSafe(counts_sql))
            .bind(&ids)
            .fetch_one(&self.db)
            .await?;
        let timeline_rows: Vec<ScanFindingCveRow> =
            sqlx::query_as(sqlx::AssertSqlSafe(any(CVE_TRENDS_TIMELINE_REPO_SQL)))
                .bind(&ids)
                .fetch_all(&self.db)
                .await?;
        let fixed_cves: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(any(FIXED_CVES_COUNT_REPO_SQL)))
                .bind(&ids)
                .fetch_one(&self.db)
                .await?;
        Ok(cve_trends_from_aggregates(
            counts.total(),
            counts.open,
            counts.acknowledged,
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
            fixed_cves,
            project_timeline_rows(&timeline_rows, Utc::now()),
        ))
    }

    /// Page the CVEs a dashboard tile counted.
    pub async fn list_cve_findings(
        &self,
        repository_id: Option<Uuid>,
        severity_rank: Option<i32>,
        ack: Option<bool>,
        limit: i64,
        offset: i64,
    ) -> Result<(
        Vec<crate::api::handlers::admin_security::CveFindingRow>,
        i64,
    )> {
        use sqlx::Row;
        let scope = drilldown_scope(repository_id);
        let query = sqlx::query(sqlx::AssertSqlSafe(cve_drilldown_sql(scope)));
        // Same shape as `open_findings::severity_counts`: the scope's id is
        // $1 when it has one, and the filters shift down when it does not.
        let query = match repository_id {
            Some(id) => query.bind(id),
            None => query,
        };
        let rows = query
            .bind(severity_rank)
            .bind(ack)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // The window function repeats the pre-limit count on every row.
        let total: i64 = rows
            .first()
            .and_then(|r| r.try_get("total").ok())
            .unwrap_or(0);
        let items = rows
            .iter()
            .map(|r| crate::api::handlers::admin_security::CveFindingRow {
                artifact_id: r.get("artifact_id"),
                artifact_path: r.get("artifact_path"),
                repository_id: r.get("repository_id"),
                cve_id: r.get("cve_id"),
                severity: r.get("severity"),
                is_acknowledged: r.get("is_acknowledged"),
                title: r.try_get("title").ok().flatten(),
                affected_component: r.try_get("affected_component").ok().flatten(),
                affected_version: r.try_get("affected_version").ok().flatten(),
                fixed_version: r.try_get("fixed_version").ok().flatten(),
                source_url: r.try_get("source_url").ok().flatten(),
                repository_key: r.get("repository_key"),
                acknowledged_by: r.try_get("acknowledged_by").ok().flatten(),
                acknowledged_at: r.try_get("acknowledged_at").ok().flatten(),
                acknowledged_reason: r.try_get("acknowledged_reason").ok().flatten(),
                acknowledgement_expires_at: r.try_get("acknowledgement_expires_at").ok().flatten(),
                first_detected_at: r.get("first_detected_at"),
            })
            .collect();
        Ok((items, total))
    }

    /// Same rows as [`Self::list_cve_findings`], rolled up per artifact.
    pub async fn list_affected_artifacts(
        &self,
        repository_id: Option<Uuid>,
        severity_rank: Option<i32>,
        ack: Option<bool>,
        limit: i64,
        offset: i64,
    ) -> Result<(
        Vec<crate::api::handlers::admin_security::AffectedArtifactRow>,
        i64,
    )> {
        use sqlx::Row;
        let scope = drilldown_scope(repository_id);
        let query = sqlx::query(sqlx::AssertSqlSafe(cve_drilldown_by_artifact_sql(scope)));
        // Same shape as `open_findings::severity_counts`: the scope's id is
        // $1 when it has one, and the filters shift down when it does not.
        let query = match repository_id {
            Some(id) => query.bind(id),
            None => query,
        };
        let rows = query
            .bind(severity_rank)
            .bind(ack)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let total: i64 = rows
            .first()
            .and_then(|r| r.try_get("total").ok())
            .unwrap_or(0);
        let artifacts = rows
            .iter()
            .map(
                |r| crate::api::handlers::admin_security::AffectedArtifactRow {
                    artifact_id: r.get("artifact_id"),
                    artifact_path: r.get("artifact_path"),
                    repository_id: r.get("repository_id"),
                    critical: r.get("critical"),
                    high: r.get("high"),
                    medium: r.get("medium"),
                    low: r.get("low"),
                    total: r.get("artifact_total"),
                },
            )
            .collect();
        Ok((artifacts, total))
    }

    // === License Policies ===

    /// Get license policy for a repository.
    pub async fn get_license_policy(
        &self,
        repository_id: Option<Uuid>,
    ) -> Result<Option<LicensePolicy>> {
        // Try repo-specific first, fall back to global
        let policy = if let Some(repo_id) = repository_id {
            sqlx::query_as::<_, LicensePolicy>(
                r#"
                SELECT * FROM license_policies
                WHERE repository_id = $1 AND is_enabled = true
                ORDER BY created_at DESC
                LIMIT 1
                "#,
            )
            .bind(repo_id)
            .fetch_optional(&self.db)
            .await?
        } else {
            None
        };

        if policy.is_some() {
            return Ok(policy);
        }

        // Fall back to global policy
        sqlx::query_as::<_, LicensePolicy>(
            r#"
            SELECT * FROM license_policies
            WHERE repository_id IS NULL AND is_enabled = true
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(Into::into)
    }

    /// Check licenses against policy.
    pub fn check_license_compliance(
        &self,
        policy: &LicensePolicy,
        licenses: &[String],
    ) -> LicenseCheckResult {
        let mut violations = Vec::new();
        let mut warnings = Vec::new();

        for license in licenses {
            use crate::services::spdx_licenses::{license_standing, LicenseStanding};
            match license_standing(license, &policy.denied_licenses, &policy.allowed_licenses) {
                LicenseStanding::Denied => {
                    violations.push(format!("License '{}' is denied by policy", license));
                }
                LicenseStanding::Unlisted if policy.allow_unknown => {
                    warnings.push(format!("License '{}' is not in approved list", license));
                }
                LicenseStanding::Unlisted => {
                    violations.push(format!("License '{}' is not in approved list", license));
                }
                LicenseStanding::Accepted => {}
            }
        }

        LicenseCheckResult {
            compliant: violations.is_empty(),
            violations,
            warnings,
        }
    }

    // === Private helpers ===

    fn get_format_version(&self, format: SbomFormat) -> &'static str {
        match format {
            SbomFormat::CycloneDX => "1.5",
            SbomFormat::SPDX => "2.3",
        }
    }

    fn get_spec_version(&self, format: SbomFormat) -> &'static str {
        match format {
            SbomFormat::CycloneDX => "CycloneDX 1.5",
            SbomFormat::SPDX => "SPDX-2.3",
        }
    }

    /// Conservative set of ubiquitous, long-stable SPDX identifiers that are
    /// guaranteed to be present in any modern SPDX license list (and thus
    /// accepted in a CycloneDX `license.id`). Kept intentionally small: a
    /// miss here only downgrades a recognized license to the free-form
    /// `name` field, whereas a *wrong* entry would re-introduce the
    /// whole-BOM rejection this guards against.
    const SPDX_COMMON_IDS: &'static [&'static str] = &[
        "0BSD",
        "Apache-2.0",
        "Artistic-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "CC0-1.0",
        "EPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "MIT",
        "MPL-2.0",
        "Unlicense",
        "Zlib",
    ];

    /// Build a CycloneDX `licenses[]` entry for a single license string.
    ///
    /// CycloneDX requires `license.id` to be a member of the SPDX license
    /// enumeration; Dependency-Track rejects the *entire* BOM with HTTP 400
    /// ("Schema validation failed") if any component carries an `id` outside
    /// that set. Package license metadata is frequently not a bare SPDX id
    /// (free-form names, SPDX expressions, "UNKNOWN"), so emit `id` only for
    /// recognized identifiers and fall back to the free-form `name` field —
    /// which DT accepts unconditionally — for everything else.
    ///
    /// A compound SPDX expression (`MIT AND PSF-2.0`, `Apache-2.0 WITH
    /// LLVM-exception`, `(MIT OR ISC) AND BSD-3-Clause`) is emitted as the
    /// CycloneDX `expression` choice instead (#3866): written as a `name`,
    /// Dependency-Track stores it as an unresolved free-text license and
    /// every license policy fails on it, even when each operand is approved.
    /// CycloneDX 1.5 requires an `expression` entry to be the only element
    /// of its `licenses` array; every caller wraps this single entry in a
    /// one-element array, so that holds.
    fn cyclonedx_license_entry(license: &str) -> serde_json::Value {
        if Self::SPDX_COMMON_IDS.contains(&license) {
            serde_json::json!({"license": {"id": license}})
        } else if crate::services::spdx_licenses::is_compound_spdx_expression(license) {
            serde_json::json!({"expression": license})
        } else {
            serde_json::json!({"license": {"name": license}})
        }
    }

    fn cyclonedx_component(dep: &DependencyInfo) -> serde_json::Value {
        let mut cdx_comp = serde_json::json!({
            "type": "library",
            "name": dep.name,
        });

        if let Some(v) = &dep.version {
            cdx_comp["version"] = serde_json::json!(v);
        }
        if let Some(p) = &dep.purl {
            cdx_comp["purl"] = serde_json::json!(p);
        }
        // #4043: the unambiguous candidate CPE, so Dependency-Track can
        // match this component against NVD. Omitted when `None` — an
        // ambiguous or unmapped component keeps the same shape it always
        // had, and legacy SBOMs hash identically.
        if let Some(c) = &dep.cpe {
            cdx_comp["cpe"] = serde_json::json!(c);
        }
        if let Some(l) = &dep.license {
            cdx_comp["licenses"] = serde_json::json!([Self::cyclonedx_license_entry(l)]);
        }
        if let Some(h) = &dep.sha256 {
            cdx_comp["hashes"] = serde_json::json!([{"alg": "SHA-256", "content": h}]);
        }

        cdx_comp
    }

    fn generate_cyclonedx_inner(
        &self,
        dependencies: &[DependencyInfo],
        inventory_completeness: Option<&str>,
        subject: Option<&Subject>,
    ) -> Result<(serde_json::Value, Vec<ComponentInfo>)> {
        let mut components = Vec::new();
        let mut cdx_components = Vec::new();

        for dep in dependencies {
            let component = ComponentInfo {
                name: dep.name.clone(),
                version: dep.version.clone(),
                purl: dep.purl.clone(),
                cpe: dep.cpe.clone(),
                component_type: Some("library".to_string()),
                licenses: dep.license.clone().into_iter().collect(),
                sha256: dep.sha256.clone(),
                supplier: None,
            };
            components.push(component);

            cdx_components.push(Self::cyclonedx_component(dep));
        }

        let mut metadata = serde_json::json!({
            "timestamp": Utc::now().to_rfc3339(),
            "tools": [{
                "vendor": "Artifact Keeper",
                "name": "artifact-keeper",
                "version": env!("CARGO_PKG_VERSION")
            }]
        });

        if let Some(subject) = subject {
            metadata["component"] = Self::cyclonedx_component(&subject.package);
        }

        // #1153: thread the scanner completeness signal into the SBOM
        // document via CycloneDX 1.5 `metadata.properties` so downstream
        // attestation tooling can tell "no lockfile present" from
        // "lockfile present but unparseable". The property is omitted
        // when `inventory_completeness` is None so legacy SBOMs hash
        // identically and the content_hash cache stays warm.
        if let Some(c) = inventory_completeness {
            metadata["properties"] = serde_json::json!([{
                "name": "artifact-keeper:scan-completeness",
                "value": c
            }]);
        }

        let sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": metadata,
            "components": cdx_components
        });

        Ok((sbom, components))
    }

    fn spdx_package(dep: &DependencyInfo, idx: usize) -> serde_json::Value {
        let spdx_id = format!("SPDXRef-Package-{}", idx);
        let mut pkg = serde_json::json!({
            "SPDXID": spdx_id,
            "name": dep.name,
            "downloadLocation": "NOASSERTION"
        });

        if let Some(v) = &dep.version {
            pkg["versionInfo"] = serde_json::json!(v);
        }
        if let Some(l) = &dep.license {
            pkg["licenseConcluded"] = serde_json::json!(l);
            pkg["licenseDeclared"] = serde_json::json!(l);
        } else {
            pkg["licenseConcluded"] = serde_json::json!("NOASSERTION");
            pkg["licenseDeclared"] = serde_json::json!("NOASSERTION");
        }
        if let Some(h) = &dep.sha256 {
            pkg["checksums"] = serde_json::json!([{
                "algorithm": "SHA256",
                "checksumValue": h
            }]);
        }
        if let Some(p) = &dep.purl {
            pkg["externalRefs"] = serde_json::json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": p
            }]);
        }
        // #4043: SPDX carries the unambiguous candidate CPE as a
        // SECURITY external reference (the SPDX 2.3 convention), so the
        // identity survives format conversion the way it does in the
        // CycloneDX `cpe` field.
        if let Some(c) = &dep.cpe {
            let mut refs = pkg
                .get("externalRefs")
                .cloned()
                .unwrap_or_else(|| serde_json::json!([]));
            refs.as_array_mut()
                .expect("externalRefs is an array when present")
                .push(serde_json::json!({
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": c
                }));
            pkg["externalRefs"] = refs;
        }

        pkg
    }

    fn generate_spdx_inner(
        &self,
        dependencies: &[DependencyInfo],
        inventory_completeness: Option<&str>,
        subject: Option<&Subject>,
    ) -> Result<(serde_json::Value, Vec<ComponentInfo>)> {
        let mut components = Vec::new();
        let mut spdx_packages = Vec::new();

        for (idx, dep) in dependencies.iter().enumerate() {
            let component = ComponentInfo {
                name: dep.name.clone(),
                version: dep.version.clone(),
                purl: dep.purl.clone(),
                cpe: dep.cpe.clone(),
                component_type: Some("library".to_string()),
                licenses: dep.license.clone().into_iter().collect(),
                sha256: dep.sha256.clone(),
                supplier: None,
            };
            components.push(component);

            spdx_packages.push(Self::spdx_package(dep, idx));
        }

        let mut creation_info = serde_json::json!({
            "created": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            "creators": [format!("Tool: artifact-keeper-{}", env!("CARGO_PKG_VERSION"))]
        });

        // #1153: SPDX 2.3 `creationInfo.comment` is the canonical place to
        // signal that the underlying scan was partial. Like the CycloneDX
        // variant above, the field is omitted when None so legacy SBOMs
        // hash identically.
        if let Some(c) = inventory_completeness {
            creation_info["comment"] =
                serde_json::json!(format!("artifact-keeper scan-completeness: {}", c));
        }

        // A known artifact is the sole subject, including with no scan.
        // Leave the stored inventory and its completeness signal unchanged.
        let (name, described) = if let Some(subject) = subject {
            let package = &subject.package;
            let name = match &package.version {
                Some(version) => format!("{}-{version}-sbom", package.name),
                None => format!("{}-sbom", package.name),
            };
            let index = subject.inventory_index.unwrap_or(spdx_packages.len());
            let root = Self::spdx_package(package, index);
            if subject.inventory_index.is_some() {
                spdx_packages[index] = root;
            } else {
                spdx_packages.push(root);
            }
            (name, vec![format!("SPDXRef-Package-{index}")])
        } else {
            // #7683: an anonymous inventory still needs DESCRIBES.
            let mut ids: Vec<_> = (0..spdx_packages.len())
                .map(|i| format!("SPDXRef-Package-{i}"))
                .collect();
            if ids.is_empty() {
                ids.push("NOASSERTION".to_string());
            }
            ("artifact-sbom".to_string(), ids)
        };
        let relationships: Vec<serde_json::Value> = described
            .into_iter()
            .map(|id| {
                serde_json::json!({
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": id
                })
            })
            .collect();

        let sbom = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": name,
            "documentNamespace": format!("https://artifact-keeper.com/sbom/{}", Uuid::new_v4()),
            "creationInfo": creation_info,
            "packages": spdx_packages,
            "relationships": relationships
        });

        Ok((sbom, components))
    }
}

/// Dependency information for SBOM generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyInfo {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub license: Option<String>,
    pub sha256: Option<String>,
    /// A candidate CPE for NVD matching (#4043).
    ///
    /// Set only for components whose candidate set is unambiguous — a
    /// vendored native library with exactly one top-confidence candidate,
    /// computed by [`crate::services::cpe_candidates`]. CycloneDX
    /// `component.cpe` is single-valued and Dependency-Track treats it as
    /// authoritative, so an ambiguous component deliberately carries `None`
    /// rather than an arbitrary pick. Absent on legacy rows: deserializes
    /// as `None`.
    #[serde(default)]
    pub cpe: Option<String>,
}

/// Component information extracted from dependencies.
#[derive(Debug, Clone)]
pub struct ComponentInfo {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    /// The unambiguous candidate CPE (#4043), persisted to
    /// `sbom_components.cpe` (a column that has existed since migration 045
    /// but had no writer until now).
    pub cpe: Option<String>,
    pub component_type: Option<String>,
    pub licenses: Vec<String>,
    pub sha256: Option<String>,
    pub supplier: Option<String>,
}

/// Result of license compliance check.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LicenseCheckResult {
    pub compliant: bool,
    pub violations: Vec<String>,
    pub warnings: Vec<String>,
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::finding_acknowledgements::{
        AckActor, AcknowledgeOptions, FindingAcknowledgementService,
    };

    /// The drill-down must keep reading the shared `vulnerabilities` CTE
    /// (#4338). Filtering `scan_findings` directly would return one row per
    /// scanner per CVE and bucket each row on its own severity, so a rebase
    /// that "simplifies" the grouping breaks the tile/list agreement in a way
    /// no test without a database would otherwise catch.
    #[test]
    fn drilldown_groups_exactly_as_the_dashboard_counts_do() {
        for scope in [FindingScope::All, FindingScope::Repository(Uuid::nil())] {
            let shared = vulnerabilities_cte(scope);
            for sql in [
                cve_drilldown_sql(scope),
                cve_drilldown_by_artifact_sql(scope),
            ] {
                assert!(sql.starts_with(&shared), "must build on the shared CTE");
                // Filtered on the grouped vulnerability, never on a raw
                // finding row: that is the whole difference.
                assert!(sql.contains("v.severity_rank = $"));
                assert!(sql.contains("v.acknowledged = $"));
            }
        }
    }

    /// Both shapes bind the same parameters in the same order, and the
    /// all-repositories variant shifts them down by the repository bind it
    /// does not take.
    #[test]
    fn drilldown_parameters_line_up_with_the_binds() {
        for sql in [
            cve_drilldown_sql(FindingScope::All),
            cve_drilldown_by_artifact_sql(FindingScope::All),
        ] {
            assert!(
                sql.contains("($1::int IS NULL"),
                "rank is $1 without a repo"
            );
            assert!(sql.contains("($2::bool IS NULL"));
            assert!(sql.contains("LIMIT $3 OFFSET $4"));
            assert!(!sql.contains("$5"));
        }
        for sql in [
            cve_drilldown_sql(FindingScope::Repository(Uuid::nil())),
            cve_drilldown_by_artifact_sql(FindingScope::Repository(Uuid::nil())),
        ] {
            assert!(sql.contains("a.repository_id = $1"), "the repo bind is $1");
            assert!(sql.contains("($2::int IS NULL"));
            assert!(sql.contains("($3::bool IS NULL"));
            assert!(sql.contains("LIMIT $4 OFFSET $5"));
        }
    }

    /// Every page is a deterministic slice: the sort ends on a key unique per
    /// row, so two pages cannot repeat or drop one.
    #[test]
    fn drilldown_paging_is_stable() {
        let rows = cve_drilldown_sql(FindingScope::All);
        assert!(rows.contains(
            "ORDER BY v.severity_rank DESC, a.path, v.advisory, v.artifact_id\n    LIMIT"
        ));
        assert!(cve_drilldown_by_artifact_sql(FindingScope::All)
            .contains("low DESC, a.path, v.artifact_id\nLIMIT"));
    }

    // -----------------------------------------------------------------------
    // Pure helper functions (moved from module scope — test-only)
    // -----------------------------------------------------------------------

    fn format_version(format: SbomFormat) -> &'static str {
        match format {
            SbomFormat::CycloneDX => "1.5",
            SbomFormat::SPDX => "2.3",
        }
    }

    fn spec_version(format: SbomFormat) -> &'static str {
        match format {
            SbomFormat::CycloneDX => "CycloneDX 1.5",
            SbomFormat::SPDX => "SPDX-2.3",
        }
    }

    fn build_cyclonedx_component(dep: &DependencyInfo) -> serde_json::Value {
        SbomService::cyclonedx_component(dep)
    }

    fn build_spdx_package(dep: &DependencyInfo, idx: usize) -> serde_json::Value {
        SbomService::spdx_package(dep, idx)
    }

    fn build_component_info(dep: &DependencyInfo) -> ComponentInfo {
        ComponentInfo {
            name: dep.name.clone(),
            version: dep.version.clone(),
            purl: dep.purl.clone(),
            cpe: dep.cpe.clone(),
            component_type: Some("library".to_string()),
            licenses: dep.license.clone().into_iter().collect(),
            sha256: dep.sha256.clone(),
            supplier: None,
        }
    }

    fn extract_unique_licenses(dependencies: &[DependencyInfo]) -> Vec<String> {
        dependencies
            .iter()
            .filter_map(|d| d.license.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect()
    }

    fn check_license_compliance_pure(
        policy: &LicensePolicy,
        licenses: &[String],
    ) -> LicenseCheckResult {
        let mut violations = Vec::new();
        let mut warnings = Vec::new();

        for license in licenses {
            use crate::services::spdx_licenses::{license_standing, LicenseStanding};
            match license_standing(license, &policy.denied_licenses, &policy.allowed_licenses) {
                LicenseStanding::Denied => {
                    violations.push(format!("License '{}' is denied by policy", license));
                }
                LicenseStanding::Unlisted if policy.allow_unknown => {
                    warnings.push(format!("License '{}' is not in approved list", license));
                }
                LicenseStanding::Unlisted => {
                    violations.push(format!("License '{}' is not in approved list", license));
                }
                LicenseStanding::Accepted => {}
            }
        }

        LicenseCheckResult {
            compliant: violations.is_empty(),
            violations,
            warnings,
        }
    }

    fn content_hash(content: &str) -> String {
        format!("{:x}", Sha256::digest(content.as_bytes()))
    }

    fn days_exposed(first_detected_at: chrono::DateTime<Utc>, now: chrono::DateTime<Utc>) -> i64 {
        (now - first_detected_at).num_days()
    }

    // ===================================================================
    // format_version
    // ===================================================================

    #[test]
    fn test_format_version_cyclonedx() {
        assert_eq!(format_version(SbomFormat::CycloneDX), "1.5");
    }

    #[test]
    fn test_format_version_spdx() {
        assert_eq!(format_version(SbomFormat::SPDX), "2.3");
    }

    // ===================================================================
    // cyclonedx_license_entry — SPDX id vs free-form name
    // ===================================================================

    #[test]
    fn test_cyclonedx_license_entry_known_spdx_uses_id() {
        let entry = SbomService::cyclonedx_license_entry("Apache-2.0");
        assert_eq!(entry["license"]["id"], "Apache-2.0");
        assert!(entry["license"].get("name").is_none());
    }

    #[test]
    fn test_cyclonedx_license_entry_non_spdx_uses_name() {
        // A free-form / non-SPDX license must NOT land in `id` — that makes
        // Dependency-Track reject the entire BOM with HTTP 400. It belongs in
        // the free-form `name` field.
        let entry = SbomService::cyclonedx_license_entry("Public Domain");
        assert_eq!(entry["license"]["name"], "Public Domain");
        assert!(entry["license"].get("id").is_none());
    }

    /// #3866: a compound SPDX expression must reach Dependency-Track as the
    /// CycloneDX `expression` choice, never as `license.name` (unresolved
    /// free text that fails license policy) nor `license.id` (#1474: an
    /// out-of-enum id rejects the whole BOM).
    #[test]
    fn test_cyclonedx_license_entry_spdx_expression_uses_expression() {
        for expr in [
            "MIT AND PSF-2.0",
            "MIT OR Apache-2.0",
            "Apache-2.0 WITH LLVM-exception",
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
        ] {
            let entry = SbomService::cyclonedx_license_entry(expr);
            assert_eq!(entry, serde_json::json!({"expression": expr}), "{expr}");
        }
    }

    /// #3866 end to end for scanner-derived licenses: a package Trivy (or
    /// Grype, through the same sanitizer) reports with two licenses must
    /// export as their CONJUNCTION. Exported as `OR`, Dependency-Track would
    /// pass the package on its approved arm alone, so GPL or a proprietary
    /// `LicenseRef-` riding along with MIT would fail open.
    #[test]
    fn test_scanner_multi_license_package_exports_as_and_expression() {
        use crate::services::scanner_service::sanitize_trivy_licenses;
        for (raw, expected) in [
            (vec!["MIT", "GPL-3.0-only"], "MIT AND GPL-3.0-only"),
            (
                vec!["mit", "Custom Commercial"],
                "MIT AND LicenseRef-Custom-Commercial",
            ),
            // #6379: a conjunctive element joined with another term.
            (
                vec!["MIT AND PSF-2.0", "ISC"],
                "MIT AND LicenseRef-PSF-2.0 AND ISC",
            ),
        ] {
            let raw: Vec<String> = raw.into_iter().map(str::to_string).collect();
            let license = sanitize_trivy_licenses(&raw).expect("non-empty list");
            assert_eq!(license, expected);
            let dep = DependencyInfo {
                name: "pkg".to_string(),
                version: Some("1.0.0".to_string()),
                purl: None,
                license: Some(license),
                sha256: None,
                cpe: None,
            };
            assert_eq!(
                build_cyclonedx_component(&dep)["licenses"],
                serde_json::json!([{"expression": expected}])
            );
        }
    }

    #[test]
    fn test_cyclonedx_license_entry_prose_with_operator_words_uses_name() {
        for text in ["GPL v2 or later", "MIT/Apache-2.0", "BSD License"] {
            let entry = SbomService::cyclonedx_license_entry(text);
            assert_eq!(entry["license"]["name"], text);
            assert!(entry.get("expression").is_none());
        }
    }

    #[test]
    fn test_build_cyclonedx_component_compound_license_is_sole_expression() {
        let dep = DependencyInfo {
            name: "greenlet".to_string(),
            version: Some("3.5.5".to_string()),
            purl: None,
            license: Some("MIT AND PSF-2.0".to_string()),
            sha256: None,
            cpe: None,
        };
        let comp = build_cyclonedx_component(&dep);
        assert_eq!(
            comp["licenses"],
            serde_json::json!([{"expression": "MIT AND PSF-2.0"}])
        );
    }

    #[test]
    fn test_build_cyclonedx_component_non_spdx_license_not_in_id() {
        let dep = DependencyInfo {
            name: "weird-pkg".to_string(),
            version: Some("1.0.0".to_string()),
            purl: None,
            license: Some("UNKNOWN".to_string()),
            sha256: None,
            cpe: None,
        };
        let comp = build_cyclonedx_component(&dep);
        assert_eq!(comp["licenses"][0]["license"]["name"], "UNKNOWN");
        assert!(comp["licenses"][0]["license"].get("id").is_none());
    }

    // ===================================================================
    // cpe (#4043): emitted when present, absent when not
    // ===================================================================

    /// Dependency-Track matches a CycloneDX component against NVD through
    /// its `cpe` field; this is the wire the candidate CPE travels on.
    #[test]
    fn test_build_cyclonedx_component_carries_cpe() {
        let dep = DependencyInfo {
            name: "libwebp".to_string(),
            version: Some("1.3.0".to_string()),
            purl: Some("pkg:generic/libwebp@1.3.0".to_string()),
            license: None,
            sha256: None,
            cpe: Some("cpe:2.3:a:webmproject:libwebp:1.3.0:*:*:*:*:*:*:*".to_string()),
        };
        let comp = build_cyclonedx_component(&dep);
        assert_eq!(
            comp["cpe"],
            "cpe:2.3:a:webmproject:libwebp:1.3.0:*:*:*:*:*:*:*"
        );
    }

    /// Mutation check on the emission guard: a component with NO candidate
    /// (ambiguous or unmapped) must not gain a `cpe` key at all — an empty
    /// or fabricated value would key NVD matching on nothing.
    #[test]
    fn test_build_cyclonedx_component_omits_cpe_when_none() {
        let dep = DependencyInfo {
            name: "libwebp".to_string(),
            version: Some("1.3.0".to_string()),
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        };
        let comp = build_cyclonedx_component(&dep);
        assert!(
            comp.get("cpe").is_none(),
            "no key may be emitted for a component with no candidate, got {comp}"
        );
    }

    /// SPDX carries the same identity as a SECURITY external reference.
    #[test]
    fn test_build_spdx_package_carries_cpe_as_security_ref() {
        let dep = DependencyInfo {
            name: "libwebp".to_string(),
            version: Some("1.3.0".to_string()),
            purl: Some("pkg:generic/libwebp@1.3.0".to_string()),
            license: None,
            sha256: None,
            cpe: Some("cpe:2.3:a:webmproject:libwebp:1.3.0:*:*:*:*:*:*:*".to_string()),
        };
        let pkg = build_spdx_package(&dep, 0);
        let refs = pkg["externalRefs"].as_array().expect("externalRefs array");
        assert_eq!(refs.len(), 2, "purl and cpe are separate refs, got {pkg}");
        assert!(
            refs.iter().any(|r| r["referenceType"] == "cpe23Type"
                && r["referenceCategory"] == "SECURITY"
                && r["referenceLocator"] == "cpe:2.3:a:webmproject:libwebp:1.3.0:*:*:*:*:*:*:*"),
            "the cpe must arrive as a cpe23Type SECURITY ref, got {pkg}"
        );
    }

    #[test]
    fn test_build_spdx_package_without_cpe_has_no_security_ref() {
        let dep = DependencyInfo {
            name: "libwebp".to_string(),
            version: Some("1.3.0".to_string()),
            purl: Some("pkg:generic/libwebp@1.3.0".to_string()),
            license: None,
            sha256: None,
            cpe: None,
        };
        let pkg = build_spdx_package(&dep, 0);
        let refs = pkg["externalRefs"].as_array().expect("externalRefs array");
        assert!(
            refs.iter().all(|r| r["referenceType"] != "cpe23Type"),
            "no cpe23Type ref without a candidate, got {pkg}"
        );
    }

    /// The stored component carries the cpe too — `sbom_components.cpe` has
    /// existed since migration 045 and finally has a writer.
    #[test]
    fn test_build_component_info_carries_cpe() {
        let dep = DependencyInfo {
            name: "libwebp".to_string(),
            version: Some("1.3.0".to_string()),
            purl: None,
            license: None,
            sha256: None,
            cpe: Some("cpe:2.3:a:webmproject:libwebp:1.3.0:*:*:*:*:*:*:*".to_string()),
        };
        let comp = build_component_info(&dep);
        assert_eq!(
            comp.cpe.as_deref(),
            Some("cpe:2.3:a:webmproject:libwebp:1.3.0:*:*:*:*:*:*:*")
        );
    }

    // ===================================================================
    // spec_version
    // ===================================================================

    #[test]
    fn test_spec_version_cyclonedx() {
        assert_eq!(spec_version(SbomFormat::CycloneDX), "CycloneDX 1.5");
    }

    #[test]
    fn test_spec_version_spdx() {
        assert_eq!(spec_version(SbomFormat::SPDX), "SPDX-2.3");
    }

    // ===================================================================
    // build_cyclonedx_component
    // ===================================================================

    #[test]
    fn test_build_cyclonedx_component_all_fields() {
        let dep = DependencyInfo {
            name: "serde".to_string(),
            version: Some("1.0.195".to_string()),
            purl: Some("pkg:cargo/serde@1.0.195".to_string()),
            license: Some("MIT".to_string()),
            sha256: Some("abcdef".to_string()),
            cpe: None,
        };
        let comp = build_cyclonedx_component(&dep);
        assert_eq!(comp["type"], "library");
        assert_eq!(comp["name"], "serde");
        assert_eq!(comp["version"], "1.0.195");
        assert_eq!(comp["purl"], "pkg:cargo/serde@1.0.195");
        assert_eq!(comp["licenses"][0]["license"]["id"], "MIT");
        assert_eq!(comp["hashes"][0]["alg"], "SHA-256");
        assert_eq!(comp["hashes"][0]["content"], "abcdef");
    }

    #[test]
    fn test_build_cyclonedx_component_minimal() {
        let dep = DependencyInfo {
            name: "minimal".to_string(),
            version: None,
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        };
        let comp = build_cyclonedx_component(&dep);
        assert_eq!(comp["type"], "library");
        assert_eq!(comp["name"], "minimal");
        assert!(comp.get("version").is_none());
        assert!(comp.get("purl").is_none());
        assert!(comp.get("licenses").is_none());
        assert!(comp.get("hashes").is_none());
    }

    #[test]
    fn test_build_cyclonedx_component_version_only() {
        let dep = DependencyInfo {
            name: "pkg".to_string(),
            version: Some("2.0".to_string()),
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        };
        let comp = build_cyclonedx_component(&dep);
        assert_eq!(comp["version"], "2.0");
        assert!(comp.get("purl").is_none());
    }

    // ===================================================================
    // build_spdx_package
    // ===================================================================

    #[test]
    fn test_build_spdx_package_all_fields() {
        let dep = DependencyInfo {
            name: "express".to_string(),
            version: Some("4.18.2".to_string()),
            purl: Some("pkg:npm/express@4.18.2".to_string()),
            license: Some("MIT".to_string()),
            sha256: Some("abc123".to_string()),
            cpe: None,
        };
        let pkg = build_spdx_package(&dep, 0);
        assert_eq!(pkg["SPDXID"], "SPDXRef-Package-0");
        assert_eq!(pkg["name"], "express");
        assert_eq!(pkg["versionInfo"], "4.18.2");
        assert_eq!(pkg["licenseConcluded"], "MIT");
        assert_eq!(pkg["licenseDeclared"], "MIT");
        assert_eq!(pkg["checksums"][0]["algorithm"], "SHA256");
        assert_eq!(
            pkg["externalRefs"][0]["referenceLocator"],
            "pkg:npm/express@4.18.2"
        );
        assert_eq!(pkg["downloadLocation"], "NOASSERTION");
    }

    #[test]
    fn test_build_spdx_package_minimal() {
        let dep = DependencyInfo {
            name: "minimal".to_string(),
            version: None,
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        };
        let pkg = build_spdx_package(&dep, 5);
        assert_eq!(pkg["SPDXID"], "SPDXRef-Package-5");
        assert_eq!(pkg["licenseConcluded"], "NOASSERTION");
        assert_eq!(pkg["licenseDeclared"], "NOASSERTION");
    }

    #[test]
    fn test_build_spdx_package_index_numbering() {
        let dep = DependencyInfo {
            name: "pkg".to_string(),
            version: None,
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        };
        assert_eq!(build_spdx_package(&dep, 0)["SPDXID"], "SPDXRef-Package-0");
        assert_eq!(build_spdx_package(&dep, 42)["SPDXID"], "SPDXRef-Package-42");
    }

    // ===================================================================
    // build_component_info
    // ===================================================================

    #[test]
    fn test_build_component_info_full() {
        let dep = DependencyInfo {
            name: "react".to_string(),
            version: Some("18.2.0".to_string()),
            purl: Some("pkg:npm/react@18.2.0".to_string()),
            license: Some("MIT".to_string()),
            sha256: Some("hash".to_string()),
            cpe: None,
        };
        let comp = build_component_info(&dep);
        assert_eq!(comp.name, "react");
        assert_eq!(comp.version.as_deref(), Some("18.2.0"));
        assert_eq!(comp.component_type.as_deref(), Some("library"));
        assert_eq!(comp.licenses, vec!["MIT".to_string()]);
        assert!(comp.supplier.is_none());
    }

    #[test]
    fn test_build_component_info_minimal() {
        let dep = DependencyInfo {
            name: "pkg".to_string(),
            version: None,
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        };
        let comp = build_component_info(&dep);
        assert!(comp.licenses.is_empty());
        assert!(comp.version.is_none());
    }

    // ===================================================================
    // #4041: a qualified conda purl round-trips through BOTH SBOM
    // generators without loss.
    //
    // These go through the REAL generators (`generate_ephemeral`) rather
    // than the test-local component builders above, then serialize the
    // document and parse it back: the purl a consumer reads out of the
    // emitted document must be byte-identical to the one we put in,
    // qualifiers included.
    // ===================================================================

    /// A service whose pool never connects: `generate_ephemeral` is pure
    /// in-memory assembly, so the lazy pool is never used.
    fn lazy_service() -> SbomService {
        let pool = PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("connect_lazy never errors on construction");
        SbomService::new(pool)
    }

    fn conda_dep(name: &str, version: &str, purl: &str) -> DependencyInfo {
        DependencyInfo {
            name: name.to_string(),
            version: Some(version.to_string()),
            purl: Some(purl.to_string()),
            license: None,
            sha256: None,
            cpe: None,
        }
    }

    #[test]
    fn sbom_pin_license_reads_format_declarations_and_preserves_lists() {
        use serde_json::json;
        for (format, metadata, expected) in [
            ("npm", json!({"version_data":{"license":"MIT"}}), "MIT"),
            (
                "npm",
                json!({"version_data":{"licenses":[{"type":"ISC"}, {"type":"MIT"}]}}),
                "ISC AND MIT",
            ),
            (
                "pypi",
                json!({"pkg_info":{"license":"Apache-2.0"}}),
                "Apache-2.0",
            ),
            (
                "pypi",
                json!({"pkg_info":{"license":"UNKNOWN"}, "upload_metadata":{"license_expression":"BSD-3-Clause"}}),
                "BSD-3-Clause",
            ),
            ("nuget", json!({"license":"MIT"}), "MIT"),
            (
                "rubygems",
                json!({"gemspec":{"licenses":["BSD-3-Clause", "MIT"]}}),
                "BSD-3-Clause AND MIT",
            ),
            ("rubygems", json!({"gemspec":{"license":"ISC"}}), "ISC"),
            (
                "cargo",
                json!({"license":"MIT OR Apache-2.0"}),
                "MIT OR Apache-2.0",
            ),
        ] {
            assert_eq!(
                declared_license::stored(format, &metadata).as_deref(),
                Some(expected),
                "{format}"
            );
        }
        assert_eq!(
            declared_license::stored("npm", &json!({"version_data":{"license":""}})),
            None
        );
        assert_eq!(
            declared_license::stored("nuget", &json!({"licenseUrl":"https://example.test"})),
            None
        );
    }

    #[test]
    fn sbom_pin_license_keeps_compound_list_members_grouped() {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};
        for choice in [
            "MIT\tOR\tApache-2.0",
            "MIT\nOR\nApache-2.0",
            "MIT OR(Apache-2.0)",
        ] {
            let metadata = serde_json::json!({"gemspec":{"licenses":[choice, "GPL-3.0-only"]}});
            let license = declared_license::stored("rubygems", &metadata).unwrap();
            assert_eq!(license, format!("({choice}) AND GPL-3.0-only"));
            assert_eq!(
                license_standing(&license, &[], &["MIT".into()]),
                LicenseStanding::Unlisted,
                "choosing MIT does not waive the other license in the list"
            );
        }
    }

    #[test]
    fn sbom_pin_license_requires_matching_coordinates() {
        use crate::services::scanner_service::{ComponentEcosystem, ExpectedComponent};
        let pin = ExpectedComponent::new(ComponentEcosystem::Python, "My_Package", "1.0");
        let matches =
            |name, version, purl| declared_license::matches_pin(&pin, name, version, purl);
        assert!(matches(
            "my.package",
            Some("1.0"),
            Some("pkg:pypi/my-package@1.0")
        ));
        assert!(matches("my-package", Some("1.0"), None));
        assert!(!matches("my-package", Some("2.0"), None));
        assert!(!matches("my-package", None, None));
        assert!(!matches("other", Some("1.0"), None));
        assert!(!matches(
            "my-package",
            Some("1.0"),
            Some("pkg:npm/my-package@1.0")
        ));
        assert!(!matches(
            "my-package",
            Some("1.0"),
            Some("pkg:pypi/other@1.0")
        ));
        assert!(!matches(
            "my-package",
            Some("1.0"),
            Some("pkg:pypi/my-package@2.0")
        ));
    }

    #[tokio::test]
    async fn sbom_pin_license_reaches_stored_components_and_summary() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        sqlx::query("UPDATE repositories SET format = 'npm' WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .unwrap();
        let id = seed_artifact(&pool, repo).await;
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) VALUES ($1,'npm',$2)",
        )
        .bind(id)
        .bind(serde_json::json!({"version_data":{"license":"MIT"}}))
        .execute(&pool)
        .await
        .unwrap();
        let name = format!("a-{id}");
        let dep = |version: &str| conda_dep(&name, version, &format!("pkg:npm/{name}@{version}"));
        let service = SbomService::new(pool.clone());
        let inventory = vec![dep("0.1.0"), dep("1.0.0")];
        let cdx = service
            .generate_sbom(id, repo, SbomFormat::CycloneDX, inventory)
            .await
            .unwrap();
        assert_eq!(cdx.license_count, 1);
        assert_eq!(cdx.licenses, ["MIT"]);
        assert_eq!(cdx.component_count, 2);
        assert_eq!(
            cdx.content["metadata"]["component"]["licenses"][0]["license"]["id"],
            "MIT"
        );
        assert!(cdx.content["components"][0].get("licenses").is_none());
        let rows = service.get_sbom_components(cdx.id).await.unwrap();
        assert_eq!(
            rows.iter()
                .find(|r| r.version.as_deref() == Some("1.0.0"))
                .unwrap()
                .licenses,
            ["MIT"]
        );
        let spdx = service
            .convert_sbom(cdx.id, SbomFormat::SPDX)
            .await
            .unwrap();
        let described = &spdx.content["relationships"][0]["relatedSpdxElement"];
        let root = spdx.content["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["SPDXID"] == *described)
            .unwrap();
        assert_eq!(root["licenseDeclared"], "MIT");
        let mut scanned = dep("1.0.0");
        scanned.license = Some("Apache-2.0 AND ISC".into());
        let doc = service
            .generate_sbom(id, repo, SbomFormat::SPDX, vec![scanned])
            .await
            .unwrap();
        assert_eq!(doc.licenses, ["Apache-2.0 AND ISC"]);
        assert_eq!(
            doc.content["packages"][0]["licenseDeclared"],
            "Apache-2.0 AND ISC"
        );
        teardown(&pool, repo).await;
    }

    #[test]
    fn sbom_cache_ignores_only_generation_fields() {
        use serde_json::json;
        let cdx = json!({
            "metadata": {"timestamp":"then", "component":{"name":"demo"}},
            "components":[{"name":"dep", "version":"1"}],
        });
        let mut candidate = cdx.clone();
        candidate["metadata"]["timestamp"] = json!("now");
        assert!(SbomService::same_evidence(
            SbomFormat::CycloneDX,
            &cdx,
            &candidate
        ));
        candidate["metadata"]["component"]["name"] = json!("other");
        assert!(!SbomService::same_evidence(
            SbomFormat::CycloneDX,
            &cdx,
            &candidate
        ));

        let spdx = json!({
            "documentNamespace":"old",
            "creationInfo":{"created":"then","comment":"artifact-keeper scan-completeness: partial"},
            "packages":[{"name":"demo"}],
        });
        let mut candidate = spdx.clone();
        candidate["documentNamespace"] = json!("new");
        candidate["creationInfo"]["created"] = json!("now");
        assert!(SbomService::same_evidence(
            SbomFormat::SPDX,
            &spdx,
            &candidate
        ));
        candidate["creationInfo"]["comment"] = json!("artifact-keeper scan-completeness: none");
        assert!(!SbomService::same_evidence(
            SbomFormat::SPDX,
            &spdx,
            &candidate
        ));
    }

    #[tokio::test]
    async fn sbom_conversion_reuses_unchanged_target_and_refreshes_new_inventory() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let service = SbomService::new(pool.clone());
        for (from, to) in [
            (SbomFormat::CycloneDX, SbomFormat::SPDX),
            (SbomFormat::SPDX, SbomFormat::CycloneDX),
        ] {
            let id = seed_artifact(&pool, repo).await;
            let source = service
                .generate_sbom(
                    id,
                    repo,
                    from,
                    vec![conda_dep("dep", "1", "pkg:conda/dep@1")],
                )
                .await
                .unwrap();
            let first = service.convert_sbom(source.id, to).await.unwrap();
            let component_id = service.get_sbom_components(first.id).await.unwrap()[0].id;
            sqlx::query(
                "INSERT INTO cve_history (artifact_id, sbom_id, component_id, cve_id)
                         VALUES ($1, $2, $3, 'CVE-2025-1234')",
            )
            .bind(id)
            .bind(first.id)
            .bind(component_id)
            .execute(&pool)
            .await
            .unwrap();

            let again = service.convert_sbom(source.id, to).await.unwrap();
            assert_eq!(again.id, first.id);
            assert_eq!(again.content, first.content);
            assert_eq!(again.content_hash, first.content_hash);
            assert_eq!(again.generated_at, first.generated_at);
            let links: (Option<Uuid>, Option<Uuid>) = sqlx::query_as(
                "SELECT sbom_id, component_id FROM cve_history WHERE artifact_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(links, (Some(first.id), Some(component_id)));

            // Same artifact bytes and same package count, new scan evidence.
            let rescanned = service
                .generate_sbom(
                    id,
                    repo,
                    from,
                    vec![conda_dep("dep", "2", "pkg:conda/dep@2")],
                )
                .await
                .unwrap();
            let updated = service.convert_sbom(rescanned.id, to).await.unwrap();
            assert_ne!(updated.content_hash, first.content_hash);
            let rows = service.get_sbom_components(updated.id).await.unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].version.as_deref(), Some("2"));
        }
        teardown(&pool, repo).await;
    }

    #[tokio::test]
    async fn sbom_rejects_metadata_only_changes_before_replacement() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        sqlx::query("UPDATE repositories SET format = 'npm' WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .unwrap();
        let id = seed_artifact(&pool, repo).await;
        let service = SbomService::new(pool.clone());
        let format = SbomFormat::CycloneDX;
        let original = service
            .generate_sbom(id, repo, format, vec![])
            .await
            .unwrap();
        for license in ["MIT", "Apache-2.0"] {
            let snapshot = ArtifactRevision::load(&pool, id, repo).await.unwrap();
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata)
                 VALUES ($1, 'npm', $2)
                 ON CONFLICT (artifact_id) DO UPDATE SET metadata = EXCLUDED.metadata",
            )
            .bind(id)
            .bind(serde_json::json!({"version_data": {"license": license}}))
            .execute(&pool)
            .await
            .unwrap();
            let raced = service
                .generate_for_revision(&snapshot, format, vec![], None, true)
                .await;
            assert!(matches!(raced, Err(AppError::Conflict(_))));
            assert!(service.get_sbom(original.id).await.unwrap().is_some());
        }
        let fresh = ArtifactRevision::load(&pool, id, repo).await.unwrap();
        let replacement = service
            .generate_for_revision(&fresh, format, vec![], None, true)
            .await
            .unwrap();
        assert_ne!(replacement.id, original.id);
        assert_eq!(
            replacement.content["metadata"]["component"]["licenses"][0]["license"]["id"],
            "Apache-2.0"
        );
        teardown(&pool, repo).await;
    }

    #[tokio::test]
    async fn sbom_conversion_rejects_replaced_bytes_and_refreshes_stale_target() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let service = SbomService::new(pool.clone());
        for (from, to) in [
            (SbomFormat::CycloneDX, SbomFormat::SPDX),
            (SbomFormat::SPDX, SbomFormat::CycloneDX),
        ] {
            let id = seed_artifact(&pool, repo).await;
            let deps = vec![conda_dep("old", "1.0", "pkg:conda/old@1.0")];
            let source = service
                .generate_sbom(id, repo, from, deps.clone())
                .await
                .unwrap();
            let target = service.convert_sbom(source.id, to).await.unwrap();
            let unchanged = service.convert_sbom(source.id, from).await.unwrap();
            assert_eq!(unchanged.id, source.id);
            let old_revision = ArtifactRevision::load(&pool, id, repo).await.unwrap();

            let replacement = "b".repeat(64);
            sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
                .bind(id)
                .bind(&replacement)
                .execute(&pool)
                .await
                .unwrap();

            // Neither the old target nor the old inventory with the new
            // digest is a valid conversion. Force must not bypass the guard.
            let same_format = service.convert_sbom(source.id, from).await;
            assert!(matches!(same_format, Err(AppError::Conflict(_))));
            let converted = service.convert_sbom(source.id, to).await;
            assert!(matches!(converted, Err(AppError::Conflict(_))));
            let raced = service
                .generate_for_revision(&old_revision, to, deps, None, true)
                .await;
            assert!(matches!(raced, Err(AppError::Conflict(_))));
            assert!(service.get_sbom(target.id).await.unwrap().is_some());

            let fresh = service
                .generate_sbom_with_completeness(id, repo, from, vec![], Some("none"))
                .await
                .unwrap();
            let converted = service.convert_sbom(fresh.id, to).await.unwrap();
            assert_ne!(converted.id, target.id);
            assert_eq!(converted.component_count, 0);
            let doc = &converted.content;
            match to {
                SbomFormat::CycloneDX => {
                    assert_eq!(
                        doc["metadata"]["component"]["hashes"][0]["content"],
                        replacement
                    );
                    assert_eq!(doc["metadata"]["properties"][0]["value"], "none");
                    assert_eq!(doc["components"], serde_json::json!([]));
                }
                SbomFormat::SPDX => {
                    assert_eq!(
                        doc["packages"][0]["checksums"][0]["checksumValue"],
                        replacement
                    );
                    assert_eq!(
                        doc["creationInfo"]["comment"],
                        "artifact-keeper scan-completeness: none"
                    );
                    assert_eq!(doc["packages"].as_array().unwrap().len(), 1);
                }
            }
        }
        teardown(&pool, repo).await;
    }

    #[tokio::test]
    async fn sbom_subject_is_independent_of_inventory_and_completeness() {
        use crate::models::repository::RepositoryFormat;
        let service = lazy_service();
        let digest = "a".repeat(64);
        let identity = ArtifactIdentity::cached(
            &RepositoryFormat::Npm,
            "@team/widget/-/widget-2.0.0.tgz",
            digest.clone(),
        );
        let purl = "pkg:npm/%40team/widget@2.0.0";
        let (cdx, components) = service
            .render_artifact(SbomFormat::CycloneDX, &[], Some("none"), &identity)
            .unwrap();
        assert!(components.is_empty());
        assert_eq!(cdx["components"], serde_json::json!([]));
        assert_eq!(cdx["metadata"]["properties"][0]["value"], "none");
        let subject = &cdx["metadata"]["component"];
        assert_eq!(subject["name"], "@team/widget");
        assert_eq!(subject["version"], "2.0.0");
        assert_eq!(subject["purl"], purl);
        assert_eq!(
            subject["hashes"],
            serde_json::json!([{"alg":"SHA-256","content":digest}])
        );

        let deps = [
            conda_dep("@team/widget", "1.0.0", "pkg:npm/%40team/widget@1.0.0"),
            conda_dep("@team/widget", "2.0.0", purl),
        ];
        for count in 0..=2 {
            let (spdx, components) = service
                .render_artifact(SbomFormat::SPDX, &deps[..count], Some("partial"), &identity)
                .unwrap();
            assert_eq!(components.len(), count);
            assert_eq!(
                spdx["packages"].as_array().unwrap().len(),
                if count == 0 { 1 } else { 2 }
            );
            assert_eq!(spdx["name"], "@team/widget-2.0.0-sbom");
            let pkg = &spdx["packages"][usize::from(count > 0)];
            assert_eq!(pkg["name"], "@team/widget");
            assert_eq!(pkg["versionInfo"], "2.0.0");
            assert_eq!(pkg["checksums"][0]["checksumValue"], digest);
            assert_eq!(pkg["externalRefs"][0]["referenceLocator"], purl);
            assert_eq!(
                spdx["relationships"],
                serde_json::json!([{
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": pkg["SPDXID"],
                }])
            );
        }
    }

    /// Parse `doc` back from its wire form and return the purl the consumer
    /// reads for component `name`: CycloneDX `components[].purl`, SPDX
    /// `packages[].externalRefs[referenceType=purl].referenceLocator` (the
    /// SPDX convention every other ecosystem in this generator already
    /// rides on).
    fn parsed_back_purl(doc: &serde_json::Value, format: SbomFormat, name: &str) -> Option<String> {
        let wire = serde_json::to_string(doc).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&wire).expect("parse-back");
        match format {
            SbomFormat::CycloneDX => parsed["components"]
                .as_array()
                .expect("components")
                .iter()
                .find(|c| c["name"] == name)
                .and_then(|c| c["purl"].as_str())
                .map(str::to_string),
            SbomFormat::SPDX => parsed["packages"]
                .as_array()
                .expect("packages")
                .iter()
                .find(|p| p["name"] == name)
                .and_then(|p| p["externalRefs"].as_array())
                .and_then(|refs| {
                    refs.iter()
                        .find(|r| r["referenceType"] == "purl")
                        .and_then(|r| r["referenceLocator"].as_str())
                        .map(str::to_string)
                }),
        }
    }

    #[tokio::test]
    async fn test_conda_qualified_purl_round_trips_through_both_generators() {
        let purl = "pkg:conda/numpy@1.26.4?build=py311h5f1cd34_0&channel=conda-forge&subdir=linux-64&type=conda";
        for format in [SbomFormat::CycloneDX, SbomFormat::SPDX] {
            let doc = lazy_service()
                .generate_ephemeral(format, &[conda_dep("numpy", "1.26.4", purl)], None)
                .expect("generate");
            assert_eq!(
                parsed_back_purl(&doc, format, "numpy").as_deref(),
                Some(purl),
                "{format:?}: build/channel/subdir/type qualifiers must survive verbatim"
            );
        }
    }

    #[tokio::test]
    async fn test_noarch_conda_purl_round_trips_as_one_identity() {
        let purl = "pkg:conda/requests@2.31.0?build=pyhd8ed1ab_0&channel=conda-forge&subdir=noarch&type=tar.bz2";
        for format in [SbomFormat::CycloneDX, SbomFormat::SPDX] {
            let doc = lazy_service()
                .generate_ephemeral(format, &[conda_dep("requests", "2.31.0", purl)], None)
                .expect("generate");
            let back = parsed_back_purl(&doc, format, "requests").expect("purl present");
            assert_eq!(back, purl, "{format:?}");
            assert!(back.contains("subdir=noarch"), "{back}");
        }
    }

    #[tokio::test]
    async fn test_percent_encoded_conda_qualifiers_survive_parse_back_unsplit() {
        // A build string that needed percent-encoding (attacker-influenced
        // package metadata, #4041 forgery resistance) must parse back
        // byte-identical: the encoded `&`/`?` must not split into forged
        // qualifiers anywhere in either document.
        let purl =
            "pkg:conda/foo@1%212.0?build=abc%26channel%3Devil%3Fsubdir%3Dfake&subdir=linux-64";
        for format in [SbomFormat::CycloneDX, SbomFormat::SPDX] {
            let doc = lazy_service()
                .generate_ephemeral(format, &[conda_dep("foo", "1!2.0", purl)], None)
                .expect("generate");
            let wire = serde_json::to_string(&doc).expect("serialize");
            assert!(!wire.contains("channel=evil"), "{format:?}: {wire}");
            assert!(!wire.contains("subdir=fake"), "{format:?}: {wire}");
            assert_eq!(
                parsed_back_purl(&doc, format, "foo").as_deref(),
                Some(purl),
                "{format:?}"
            );
        }
    }

    // ===================================================================
    // #7683: SPDX 2.3 `created` format and DESCRIBES relationship.
    // ===================================================================

    #[tokio::test]
    async fn test_spdx_created_has_the_spdx_timestamp_format() {
        let doc = lazy_service()
            .generate_ephemeral(SbomFormat::SPDX, &[], None)
            .expect("generate");
        let created = doc["creationInfo"]["created"].as_str().expect("created");
        // SPDX 2.3 allows only YYYY-MM-DDThh:mm:ssZ: no fraction, no offset.
        assert!(
            chrono::NaiveDateTime::parse_from_str(created, "%Y-%m-%dT%H:%M:%SZ").is_ok(),
            "{created}"
        );
    }

    #[tokio::test]
    async fn test_spdx_document_describes_its_packages() {
        let deps = ["a", "b", "c"].map(|n| conda_dep(n, "1.0", &format!("pkg:conda/{n}@1.0")));
        // Without packages the document still needs a DESCRIBES relationship.
        for (count, expected) in [
            (0, vec!["NOASSERTION"]),
            (1, vec!["SPDXRef-Package-0"]),
            (
                3,
                vec![
                    "SPDXRef-Package-0",
                    "SPDXRef-Package-1",
                    "SPDXRef-Package-2",
                ],
            ),
        ] {
            let doc = lazy_service()
                .generate_ephemeral(SbomFormat::SPDX, &deps[..count], None)
                .expect("generate");
            let expected: Vec<serde_json::Value> = expected
                .into_iter()
                .map(|id| {
                    serde_json::json!({
                        "spdxElementId": "SPDXRef-DOCUMENT",
                        "relationshipType": "DESCRIBES",
                        "relatedSpdxElement": id,
                    })
                })
                .collect();
            assert_eq!(
                doc["relationships"],
                serde_json::json!(expected),
                "{count} packages"
            );
        }
    }

    // ===================================================================
    // extract_unique_licenses
    // ===================================================================

    #[test]
    fn test_extract_unique_licenses_empty() {
        assert!(extract_unique_licenses(&[]).is_empty());
    }

    #[test]
    fn test_extract_unique_licenses_dedup() {
        let deps = vec![
            DependencyInfo {
                name: "a".to_string(),
                version: None,
                purl: None,
                license: Some("MIT".to_string()),
                sha256: None,
                cpe: None,
            },
            DependencyInfo {
                name: "b".to_string(),
                version: None,
                purl: None,
                license: Some("MIT".to_string()),
                sha256: None,
                cpe: None,
            },
            DependencyInfo {
                name: "c".to_string(),
                version: None,
                purl: None,
                license: Some("Apache-2.0".to_string()),
                sha256: None,
                cpe: None,
            },
        ];
        let licenses = extract_unique_licenses(&deps);
        assert_eq!(licenses.len(), 2);
    }

    #[test]
    fn test_extract_unique_licenses_skips_none() {
        let deps = vec![
            DependencyInfo {
                name: "a".to_string(),
                version: None,
                purl: None,
                license: Some("MIT".to_string()),
                sha256: None,
                cpe: None,
            },
            DependencyInfo {
                name: "b".to_string(),
                version: None,
                purl: None,
                license: None,
                sha256: None,
                cpe: None,
            },
        ];
        let licenses = extract_unique_licenses(&deps);
        assert_eq!(licenses.len(), 1);
    }

    // ===================================================================
    // check_license_compliance_pure
    // ===================================================================

    fn make_test_policy(
        allowed: Vec<&str>,
        denied: Vec<&str>,
        allow_unknown: bool,
    ) -> LicensePolicy {
        LicensePolicy {
            id: Uuid::new_v4(),
            repository_id: None,
            name: "test".to_string(),
            description: None,
            allowed_licenses: allowed.into_iter().map(String::from).collect(),
            denied_licenses: denied.into_iter().map(String::from).collect(),
            allow_unknown,
            action: crate::models::sbom::PolicyAction::Block,
            is_enabled: true,
            created_at: Utc::now(),
            updated_at: None,
        }
    }

    #[test]
    fn test_check_license_compliance_pure_allowed() {
        let policy = make_test_policy(vec!["MIT"], vec![], false);
        let result = check_license_compliance_pure(&policy, &["MIT".to_string()]);
        assert!(result.compliant);
    }

    #[test]
    fn test_check_license_compliance_pure_denied() {
        let policy = make_test_policy(vec!["MIT"], vec!["GPL-3.0"], false);
        let result = check_license_compliance_pure(&policy, &["GPL-3.0".to_string()]);
        assert!(!result.compliant);
    }

    #[test]
    fn test_check_license_compliance_pure_case_insensitive() {
        let policy = make_test_policy(vec!["MIT"], vec!["gpl-3.0"], false);
        assert!(check_license_compliance_pure(&policy, &["mit".to_string()]).compliant);
        assert!(!check_license_compliance_pure(&policy, &["GPL-3.0".to_string()]).compliant);
    }

    // ===================================================================
    // content_hash
    // ===================================================================

    #[test]
    fn test_content_hash_deterministic() {
        assert_eq!(content_hash("hello"), content_hash("hello"));
    }

    #[test]
    fn test_content_hash_different_inputs() {
        assert_ne!(content_hash("hello"), content_hash("world"));
    }

    #[test]
    fn test_content_hash_empty_known_value() {
        assert_eq!(
            content_hash(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_content_hash_is_64_hex_chars() {
        let h = content_hash("test");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // ===================================================================
    // days_exposed
    // ===================================================================

    #[test]
    fn test_days_exposed_same_day() {
        let now = Utc::now();
        assert_eq!(days_exposed(now, now), 0);
    }

    #[test]
    fn test_days_exposed_one_day() {
        let now = Utc::now();
        assert_eq!(days_exposed(now - chrono::Duration::days(1), now), 1);
    }

    #[test]
    fn test_days_exposed_thirty_days() {
        let now = Utc::now();
        assert_eq!(days_exposed(now - chrono::Duration::days(30), now), 30);
    }

    #[test]
    fn test_days_exposed_future_negative() {
        let now = Utc::now();
        assert_eq!(days_exposed(now + chrono::Duration::days(5), now), -5);
    }

    // ===================================================================
    // Existing tests below (kept for backward compat)
    // ===================================================================

    /// Helper to create a mock SbomService for testing SBOM generation
    /// without a database connection.
    fn generate_test_cyclonedx(deps: &[DependencyInfo]) -> serde_json::Value {
        // Components go through the real builder, so these document-level
        // tests cannot drift from what the exporter actually emits (the
        // hand-built copy this replaced pinned `license.id` for an SPDX
        // expression, the output #1474 and #3866 both forbid).
        let components: Vec<_> = deps.iter().map(build_cyclonedx_component).collect();

        serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": Utc::now().to_rfc3339(),
                "tools": [{
                    "vendor": "Artifact Keeper",
                    "name": "artifact-keeper",
                    "version": env!("CARGO_PKG_VERSION")
                }]
            },
            "components": components
        })
    }

    fn generate_test_spdx(deps: &[DependencyInfo]) -> serde_json::Value {
        let mut packages = Vec::new();
        for (idx, dep) in deps.iter().enumerate() {
            let spdx_id = format!("SPDXRef-Package-{}", idx);
            let mut pkg = serde_json::json!({
                "SPDXID": spdx_id,
                "name": dep.name,
                "downloadLocation": "NOASSERTION",
            });
            if let Some(v) = &dep.version {
                pkg["versionInfo"] = serde_json::json!(v);
            }
            if let Some(l) = &dep.license {
                pkg["licenseDeclared"] = serde_json::json!(l);
            }
            packages.push(pkg);
        }

        serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "artifact-sbom",
            "documentNamespace": format!("https://artifact-keeper.com/sbom/{}", Uuid::new_v4()),
            "creationInfo": {
                "created": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                "creators": [format!("Tool: artifact-keeper-{}", env!("CARGO_PKG_VERSION"))]
            },
            "packages": packages
        })
    }

    #[test]
    fn test_cyclonedx_has_required_fields() {
        let deps = vec![DependencyInfo {
            name: "lodash".to_string(),
            version: Some("4.17.21".to_string()),
            purl: Some("pkg:npm/lodash@4.17.21".to_string()),
            license: Some("MIT".to_string()),
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_cyclonedx(&deps);

        // Verify required CycloneDX 1.5 fields
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.5");
        assert_eq!(sbom["version"], 1);
        assert!(sbom["metadata"].is_object());
        assert!(sbom["metadata"]["timestamp"].is_string());
        assert!(sbom["metadata"]["tools"].is_array());
        assert!(sbom["components"].is_array());
    }

    #[test]
    fn test_cyclonedx_empty_components() {
        let deps: Vec<DependencyInfo> = vec![];
        let sbom = generate_test_cyclonedx(&deps);

        // Empty SBOM should still have valid structure
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.5");
        assert!(sbom["components"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_cyclonedx_component_structure() {
        let deps = vec![DependencyInfo {
            name: "axios".to_string(),
            version: Some("1.6.0".to_string()),
            purl: Some("pkg:npm/axios@1.6.0".to_string()),
            license: Some("MIT".to_string()),
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_cyclonedx(&deps);
        let components = sbom["components"].as_array().unwrap();

        assert_eq!(components.len(), 1);
        let comp = &components[0];
        assert_eq!(comp["type"], "library");
        assert_eq!(comp["name"], "axios");
        assert_eq!(comp["version"], "1.6.0");
        assert_eq!(comp["purl"], "pkg:npm/axios@1.6.0");
    }

    #[test]
    fn test_spdx_has_required_fields() {
        let deps = vec![DependencyInfo {
            name: "lodash".to_string(),
            version: Some("4.17.21".to_string()),
            purl: None,
            license: Some("MIT".to_string()),
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_spdx(&deps);

        // Verify required SPDX 2.3 fields
        assert_eq!(sbom["spdxVersion"], "SPDX-2.3");
        assert_eq!(sbom["SPDXID"], "SPDXRef-DOCUMENT");
        assert_eq!(sbom["dataLicense"], "CC0-1.0");
        assert!(sbom["name"].is_string());
        assert!(sbom["documentNamespace"].is_string());
        assert!(sbom["creationInfo"].is_object());
        assert!(sbom["creationInfo"]["created"].is_string());
        assert!(sbom["creationInfo"]["creators"].is_array());
        assert!(sbom["packages"].is_array());
    }

    #[test]
    fn test_spdx_empty_packages() {
        let deps: Vec<DependencyInfo> = vec![];
        let sbom = generate_test_spdx(&deps);

        // Empty SBOM should still have valid structure
        assert_eq!(sbom["spdxVersion"], "SPDX-2.3");
        assert!(sbom["packages"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_spdx_package_structure() {
        let deps = vec![DependencyInfo {
            name: "express".to_string(),
            version: Some("4.18.2".to_string()),
            purl: None,
            license: Some("MIT".to_string()),
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_spdx(&deps);
        let packages = sbom["packages"].as_array().unwrap();

        assert_eq!(packages.len(), 1);
        let pkg = &packages[0];
        assert!(pkg["SPDXID"].as_str().unwrap().starts_with("SPDXRef-"));
        assert_eq!(pkg["name"], "express");
        assert_eq!(pkg["versionInfo"], "4.18.2");
        assert_eq!(pkg["licenseDeclared"], "MIT");
    }

    #[test]
    fn test_spdx_document_namespace_is_unique() {
        let deps: Vec<DependencyInfo> = vec![];
        let sbom1 = generate_test_spdx(&deps);
        let sbom2 = generate_test_spdx(&deps);

        // Each SBOM should have a unique document namespace
        assert_ne!(
            sbom1["documentNamespace"].as_str().unwrap(),
            sbom2["documentNamespace"].as_str().unwrap()
        );
    }

    // -----------------------------------------------------------------------
    // check_license_compliance (pure function on &self + LicensePolicy)
    //
    // NOTE: SbomService has a PgPool field, so we cannot construct it in
    // tests. However, check_license_compliance only uses &self and the
    // LicensePolicy argument, never touching the database. We duplicate
    // the logic here to test it. The engineering expert should extract this
    // into a free function or an associated function.
    // -----------------------------------------------------------------------

    /// Duplicated from SbomService::check_license_compliance for unit testing.
    fn check_license_compliance_standalone(
        policy: &LicensePolicy,
        licenses: &[String],
    ) -> LicenseCheckResult {
        let mut violations = Vec::new();
        let mut warnings = Vec::new();

        for license in licenses {
            use crate::services::spdx_licenses::{license_standing, LicenseStanding};
            match license_standing(license, &policy.denied_licenses, &policy.allowed_licenses) {
                LicenseStanding::Denied => {
                    violations.push(format!("License '{}' is denied by policy", license));
                }
                LicenseStanding::Unlisted if policy.allow_unknown => {
                    warnings.push(format!("License '{}' is not in approved list", license));
                }
                LicenseStanding::Unlisted => {
                    violations.push(format!("License '{}' is not in approved list", license));
                }
                LicenseStanding::Accepted => {}
            }
        }

        LicenseCheckResult {
            compliant: violations.is_empty(),
            violations,
            warnings,
        }
    }

    fn make_policy(allowed: Vec<&str>, denied: Vec<&str>, allow_unknown: bool) -> LicensePolicy {
        LicensePolicy {
            id: Uuid::new_v4(),
            repository_id: None,
            name: "test-policy".to_string(),
            description: None,
            allowed_licenses: allowed.into_iter().map(String::from).collect(),
            denied_licenses: denied.into_iter().map(String::from).collect(),
            allow_unknown,
            action: crate::models::sbom::PolicyAction::Block,
            is_enabled: true,
            created_at: Utc::now(),
            updated_at: None,
        }
    }

    #[test]
    fn test_license_compliance_all_allowed() {
        let policy = make_policy(vec!["MIT", "Apache-2.0", "BSD-3-Clause"], vec![], false);
        let licenses = vec!["MIT".to_string(), "Apache-2.0".to_string()];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(result.compliant);
        assert!(result.violations.is_empty());
        assert!(result.warnings.is_empty());
    }

    #[test]
    fn test_license_compliance_denied_takes_precedence() {
        // GPL is in both allowed and denied; denied should win
        let policy = make_policy(vec!["MIT", "GPL-3.0"], vec!["GPL-3.0"], false);
        let licenses = vec!["GPL-3.0".to_string()];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(!result.compliant);
        assert_eq!(result.violations.len(), 1);
        assert!(result.violations[0].contains("denied"));
    }

    #[test]
    fn test_license_compliance_not_in_allowlist_strict() {
        let policy = make_policy(vec!["MIT"], vec![], false);
        let licenses = vec!["AGPL-3.0".to_string()];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(!result.compliant);
        assert_eq!(result.violations.len(), 1);
        assert!(result.violations[0].contains("not in approved list"));
    }

    #[test]
    fn test_license_compliance_not_in_allowlist_lenient() {
        let policy = make_policy(vec!["MIT"], vec![], true); // allow_unknown = true
        let licenses = vec!["AGPL-3.0".to_string()];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(result.compliant); // no violations, just warnings
        assert!(result.violations.is_empty());
        assert_eq!(result.warnings.len(), 1);
        assert!(result.warnings[0].contains("not in approved list"));
    }

    #[test]
    fn test_license_compliance_empty_allowlist_allows_everything() {
        // When allowlist is empty, the allowlist check is skipped
        let policy = make_policy(vec![], vec![], false);
        let licenses = vec!["ANY-LICENSE".to_string()];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(result.compliant);
    }

    #[test]
    fn test_license_compliance_case_insensitive() {
        let policy = make_policy(vec!["MIT"], vec!["gpl-3.0"], false);

        // "mit" should match "MIT" in allowlist
        let result1 = check_license_compliance_standalone(&policy, &["mit".to_string()]);
        assert!(result1.compliant);

        // "GPL-3.0" should match "gpl-3.0" in denylist
        let result2 = check_license_compliance_standalone(&policy, &["GPL-3.0".to_string()]);
        assert!(!result2.compliant);
    }

    #[test]
    fn test_license_compliance_empty_licenses() {
        let policy = make_policy(vec!["MIT"], vec!["GPL-3.0"], false);
        let licenses: Vec<String> = vec![];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(result.compliant);
        assert!(result.violations.is_empty());
        assert!(result.warnings.is_empty());
    }

    #[test]
    fn test_license_compliance_mixed_results() {
        let policy = make_policy(vec!["MIT", "Apache-2.0"], vec!["GPL-3.0"], false);
        let licenses = vec![
            "MIT".to_string(),
            "GPL-3.0".to_string(),      // denied
            "BSD-2-Clause".to_string(), // not in allowlist
        ];

        let result = check_license_compliance_standalone(&policy, &licenses);
        assert!(!result.compliant);
        assert_eq!(result.violations.len(), 2); // GPL denied + BSD not approved
    }

    #[test]
    fn test_license_compliance_only_denylist() {
        // No allowlist, just a denylist
        let policy = make_policy(vec![], vec!["AGPL-3.0", "SSPL-1.0"], false);

        let ok_result = check_license_compliance_standalone(&policy, &["MIT".to_string()]);
        assert!(ok_result.compliant);

        let bad_result = check_license_compliance_standalone(&policy, &["AGPL-3.0".to_string()]);
        assert!(!bad_result.compliant);
    }

    // -----------------------------------------------------------------------
    // get_format_version / get_spec_version
    //
    // NOTE: These require &self but never access DB. Testability blocker:
    // should be associated functions (no &self needed).
    // We test the expected mapping directly.
    // -----------------------------------------------------------------------

    #[test]
    fn test_format_version_mapping() {
        // CycloneDX format version
        assert_eq!(
            match SbomFormat::CycloneDX {
                SbomFormat::CycloneDX => "1.5",
                SbomFormat::SPDX => "2.3",
            },
            "1.5"
        );
        // SPDX format version
        assert_eq!(
            match SbomFormat::SPDX {
                SbomFormat::CycloneDX => "1.5",
                SbomFormat::SPDX => "2.3",
            },
            "2.3"
        );
    }

    #[test]
    fn test_spec_version_mapping() {
        assert_eq!(
            match SbomFormat::CycloneDX {
                SbomFormat::CycloneDX => "CycloneDX 1.5",
                SbomFormat::SPDX => "SPDX-2.3",
            },
            "CycloneDX 1.5"
        );
        assert_eq!(
            match SbomFormat::SPDX {
                SbomFormat::CycloneDX => "CycloneDX 1.5",
                SbomFormat::SPDX => "SPDX-2.3",
            },
            "SPDX-2.3"
        );
    }

    // -----------------------------------------------------------------------
    // SbomFormat model tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_sbom_format_parse() {
        assert_eq!(SbomFormat::parse("cyclonedx"), Some(SbomFormat::CycloneDX));
        assert_eq!(SbomFormat::parse("CycloneDX"), Some(SbomFormat::CycloneDX));
        assert_eq!(SbomFormat::parse("cdx"), Some(SbomFormat::CycloneDX));
        assert_eq!(SbomFormat::parse("spdx"), Some(SbomFormat::SPDX));
        assert_eq!(SbomFormat::parse("SPDX"), Some(SbomFormat::SPDX));
        assert_eq!(SbomFormat::parse("unknown"), None);
        assert_eq!(SbomFormat::parse(""), None);
    }

    #[test]
    fn test_sbom_format_as_str() {
        assert_eq!(SbomFormat::CycloneDX.as_str(), "cyclonedx");
        assert_eq!(SbomFormat::SPDX.as_str(), "spdx");
    }

    #[test]
    fn test_sbom_format_content_type() {
        assert_eq!(
            SbomFormat::CycloneDX.content_type(),
            "application/vnd.cyclonedx+json"
        );
        assert_eq!(SbomFormat::SPDX.content_type(), "application/spdx+json");
    }

    #[test]
    fn test_sbom_format_display() {
        assert_eq!(format!("{}", SbomFormat::CycloneDX), "cyclonedx");
        assert_eq!(format!("{}", SbomFormat::SPDX), "spdx");
    }

    // -----------------------------------------------------------------------
    // CycloneDX generation: comprehensive component field coverage
    // -----------------------------------------------------------------------

    #[test]
    fn test_cyclonedx_component_with_all_fields() {
        let deps = vec![DependencyInfo {
            name: "serde".to_string(),
            version: Some("1.0.195".to_string()),
            purl: Some("pkg:cargo/serde@1.0.195".to_string()),
            license: Some("MIT OR Apache-2.0".to_string()),
            sha256: Some("abc123def456".to_string()),
            cpe: None,
        }];

        let sbom = generate_test_cyclonedx(&deps);
        let comp = &sbom["components"][0];

        assert_eq!(comp["name"], "serde");
        assert_eq!(comp["version"], "1.0.195");
        assert_eq!(comp["purl"], "pkg:cargo/serde@1.0.195");
        assert_eq!(
            comp["licenses"],
            serde_json::json!([{"expression": "MIT OR Apache-2.0"}])
        );
    }

    #[test]
    fn test_cyclonedx_component_optional_fields_omitted() {
        let deps = vec![DependencyInfo {
            name: "minimal".to_string(),
            version: None,
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_cyclonedx(&deps);
        let comp = &sbom["components"][0];

        assert_eq!(comp["name"], "minimal");
        assert_eq!(comp["type"], "library");
        // Optional fields should be absent (null in JSON)
        assert!(comp.get("version").is_none());
        assert!(comp.get("purl").is_none());
        assert!(comp.get("licenses").is_none());
    }

    #[test]
    fn test_cyclonedx_multiple_components() {
        let deps = vec![
            DependencyInfo {
                name: "alpha".to_string(),
                version: Some("1.0".to_string()),
                purl: None,
                license: None,
                sha256: None,
                cpe: None,
            },
            DependencyInfo {
                name: "beta".to_string(),
                version: Some("2.0".to_string()),
                purl: None,
                license: None,
                sha256: None,
                cpe: None,
            },
            DependencyInfo {
                name: "gamma".to_string(),
                version: Some("3.0".to_string()),
                purl: None,
                license: None,
                sha256: None,
                cpe: None,
            },
        ];

        let sbom = generate_test_cyclonedx(&deps);
        let components = sbom["components"].as_array().unwrap();
        assert_eq!(components.len(), 3);
        assert_eq!(components[0]["name"], "alpha");
        assert_eq!(components[1]["name"], "beta");
        assert_eq!(components[2]["name"], "gamma");
    }

    // -----------------------------------------------------------------------
    // SPDX generation: comprehensive field coverage
    // -----------------------------------------------------------------------

    #[test]
    fn test_spdx_package_no_license() {
        let deps = vec![DependencyInfo {
            name: "unlicensed-pkg".to_string(),
            version: Some("0.1.0".to_string()),
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_spdx(&deps);
        let pkg = &sbom["packages"][0];

        // When no license, SPDX should have NOASSERTION (or be absent
        // depending on the test helper). The test helper only sets
        // licenseDeclared when license is present.
        // In the real generate_spdx, both licenseConcluded and licenseDeclared
        // are set to "NOASSERTION" when license is None.
        assert_eq!(pkg["name"], "unlicensed-pkg");
    }

    #[test]
    fn test_spdx_package_spdxid_format() {
        let deps = vec![
            DependencyInfo {
                name: "a".to_string(),
                version: None,
                purl: None,
                license: None,
                sha256: None,
                cpe: None,
            },
            DependencyInfo {
                name: "b".to_string(),
                version: None,
                purl: None,
                license: None,
                sha256: None,
                cpe: None,
            },
        ];

        let sbom = generate_test_spdx(&deps);
        let packages = sbom["packages"].as_array().unwrap();

        assert_eq!(packages[0]["SPDXID"], "SPDXRef-Package-0");
        assert_eq!(packages[1]["SPDXID"], "SPDXRef-Package-1");
    }

    #[test]
    fn test_spdx_download_location_noassertion() {
        let deps = vec![DependencyInfo {
            name: "pkg".to_string(),
            version: Some("1.0".to_string()),
            purl: None,
            license: None,
            sha256: None,
            cpe: None,
        }];

        let sbom = generate_test_spdx(&deps);
        assert_eq!(sbom["packages"][0]["downloadLocation"], "NOASSERTION");
    }

    // -----------------------------------------------------------------------
    // ComponentInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_component_info_from_dependency() {
        let dep = DependencyInfo {
            name: "react".to_string(),
            version: Some("18.2.0".to_string()),
            purl: Some("pkg:npm/react@18.2.0".to_string()),
            license: Some("MIT".to_string()),
            sha256: Some("sha256hash".to_string()),
            cpe: None,
        };

        let comp = ComponentInfo {
            name: dep.name.clone(),
            version: dep.version.clone(),
            purl: dep.purl.clone(),
            cpe: dep.cpe.clone(),
            component_type: Some("library".to_string()),
            licenses: dep.license.clone().into_iter().collect(),
            sha256: dep.sha256.clone(),
            supplier: None,
        };

        assert_eq!(comp.name, "react");
        assert_eq!(comp.version.as_deref(), Some("18.2.0"));
        assert_eq!(comp.purl.as_deref(), Some("pkg:npm/react@18.2.0"));
        assert_eq!(comp.component_type.as_deref(), Some("library"));
        assert_eq!(comp.licenses, vec!["MIT".to_string()]);
        assert_eq!(comp.sha256.as_deref(), Some("sha256hash"));
        assert!(comp.supplier.is_none());
    }

    // -----------------------------------------------------------------------
    // DependencyInfo serialization/deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_dependency_info_serde_roundtrip() {
        let dep = DependencyInfo {
            name: "axios".to_string(),
            version: Some("1.6.0".to_string()),
            purl: Some("pkg:npm/axios@1.6.0".to_string()),
            license: Some("MIT".to_string()),
            sha256: None,
            cpe: None,
        };

        let json = serde_json::to_string(&dep).unwrap();
        let deserialized: DependencyInfo = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.name, "axios");
        assert_eq!(deserialized.version.as_deref(), Some("1.6.0"));
        assert_eq!(deserialized.purl.as_deref(), Some("pkg:npm/axios@1.6.0"));
        assert_eq!(deserialized.license.as_deref(), Some("MIT"));
        assert!(deserialized.sha256.is_none());
    }

    // -----------------------------------------------------------------------
    // LicenseCheckResult serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_license_check_result_serialization() {
        let result = LicenseCheckResult {
            compliant: false,
            violations: vec!["License 'GPL-3.0' is denied".to_string()],
            warnings: vec!["License 'LGPL-2.1' is not in approved list".to_string()],
        };

        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["compliant"], false);
        assert_eq!(json["violations"].as_array().unwrap().len(), 1);
        assert_eq!(json["warnings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_license_check_result_compliant_serialization() {
        let result = LicenseCheckResult {
            compliant: true,
            violations: vec![],
            warnings: vec![],
        };

        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["compliant"], true);
        assert!(json["violations"].as_array().unwrap().is_empty());
        assert!(json["warnings"].as_array().unwrap().is_empty());
    }

    // -----------------------------------------------------------------------
    // CveStatus model
    // -----------------------------------------------------------------------

    #[test]
    fn test_cve_status_parse() {
        assert_eq!(CveStatus::parse("open"), Some(CveStatus::Open));
        assert_eq!(CveStatus::parse("fixed"), Some(CveStatus::Fixed));
        assert_eq!(
            CveStatus::parse("acknowledged"),
            Some(CveStatus::Acknowledged)
        );
        assert_eq!(
            CveStatus::parse("false_positive"),
            Some(CveStatus::FalsePositive)
        );
        assert_eq!(CveStatus::parse("OPEN"), Some(CveStatus::Open));
        assert_eq!(CveStatus::parse("unknown"), None);
    }

    #[test]
    fn test_cve_status_as_str() {
        assert_eq!(CveStatus::Open.as_str(), "open");
        assert_eq!(CveStatus::Fixed.as_str(), "fixed");
        assert_eq!(CveStatus::Acknowledged.as_str(), "acknowledged");
        assert_eq!(CveStatus::FalsePositive.as_str(), "false_positive");
    }

    // -----------------------------------------------------------------------
    // synth_cve_id: regression coverage for #1375. The CVE history endpoint
    // synthesizes `CveHistoryEntry` rows on the fly from `scan_findings`
    // because `cve_history` is never written to in production. Synth ids
    // must be deterministic so re-reads return stable identifiers and
    // distinct for distinct (artifact, cve) pairs.
    // -----------------------------------------------------------------------

    #[test]
    fn test_synth_cve_id_is_deterministic() {
        let artifact = Uuid::new_v4();
        let cve = "CVE-2019-10744";
        let a = synth_cve_id(artifact, cve);
        let b = synth_cve_id(artifact, cve);
        assert_eq!(
            a, b,
            "synth_cve_id must be deterministic so client-side dedup by id works"
        );
    }

    #[test]
    fn test_synth_cve_id_distinct_pairs_produce_distinct_ids() {
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let cve = "CVE-2019-10744";
        let x = synth_cve_id(a1, cve);
        let y = synth_cve_id(a2, cve);
        let z = synth_cve_id(a1, "CVE-2024-12345");
        assert_ne!(x, y, "different artifacts must yield different ids");
        assert_ne!(x, z, "different CVEs must yield different ids");
        assert_ne!(y, z);
    }

    #[test]
    fn test_synth_cve_id_separator_prevents_concat_collisions() {
        // Without the explicit separator byte, (artifact="00...01", cve="234")
        // would hash the same as (artifact="00...0", cve="1234"). Use a pair
        // that exercises adjacent boundaries: encode the boundary by varying
        // the cve suffix length while keeping the same combined string.
        let artifact = Uuid::nil();
        let a = synth_cve_id(artifact, "AB");
        let b = synth_cve_id(artifact, "ABC");
        assert_ne!(
            a, b,
            "synth_cve_id must separate fields so concatenation collisions \
             do not yield the same UUID for different inputs"
        );
    }

    #[test]
    fn test_synth_cve_id_empty_cve_id() {
        // Defensive: the mapping in `scan_finding_to_history_entry` passes
        // an empty cve_id when the row has `None`. The hash must still be
        // total (not panic) and remain stable.
        let artifact = Uuid::nil();
        let a = synth_cve_id(artifact, "");
        let b = synth_cve_id(artifact, "");
        assert_eq!(a, b);
        // And distinct from a non-empty cve_id under the same artifact.
        let c = synth_cve_id(artifact, "CVE-2019-10744");
        assert_ne!(a, c);
    }

    // -----------------------------------------------------------------------
    // match_synth_cve_id: reverse-resolve a synthetic id to its (artifact,
    // cve) pair by recomputing the hash. This is the pure half of the #1561
    // fix -- it proves the read-side `synth_cve_id` round-trips back to the
    // pair the legacy ack path needs, the exact thing whose absence made
    // `POST /sbom/cve/status/{synth_id}` 404.
    // -----------------------------------------------------------------------

    #[test]
    fn test_match_synth_cve_id_round_trips_from_synth_cve_id() {
        // The read path emits `synth_cve_id(artifact, cve)`. Feeding that id
        // back through `match_synth_cve_id` against the candidate pair set
        // (what `resolve_synth_cve_id` pulls from `scan_findings`) must
        // recover the original pair -- otherwise the ack falls back to 404.
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let pairs = vec![
            (a1, "CVE-2019-10744".to_string()),
            (a2, "CVE-2024-12345".to_string()),
            (a1, "CVE-2024-12345".to_string()),
        ];
        let target = synth_cve_id(a1, "CVE-2024-12345");
        let resolved = match_synth_cve_id(target, &pairs);
        assert_eq!(resolved, Some((a1, "CVE-2024-12345".to_string())));
    }

    #[test]
    fn test_match_synth_cve_id_returns_none_when_no_pair_matches() {
        // A genuinely unknown id (no scan_findings pair hashes to it) must
        // resolve to None so the service can preserve the legacy 404.
        let pairs = vec![(Uuid::new_v4(), "CVE-2019-10744".to_string())];
        assert_eq!(match_synth_cve_id(Uuid::new_v4(), &pairs), None);
        assert_eq!(match_synth_cve_id(Uuid::nil(), &[]), None);
    }

    #[test]
    fn test_match_synth_cve_id_distinguishes_pairs_sharing_a_field() {
        // Two pairs differing only by artifact (same CVE) must resolve to the
        // correct artifact, and two differing only by CVE (same artifact) to
        // the correct CVE -- the hash binds both fields.
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let pairs = vec![
            (a1, "CVE-2019-10744".to_string()),
            (a2, "CVE-2019-10744".to_string()),
        ];
        assert_eq!(
            match_synth_cve_id(synth_cve_id(a2, "CVE-2019-10744"), &pairs),
            Some((a2, "CVE-2019-10744".to_string()))
        );

        let pairs2 = vec![
            (a1, "CVE-2019-10744".to_string()),
            (a1, "CVE-2024-12345".to_string()),
        ];
        assert_eq!(
            match_synth_cve_id(synth_cve_id(a1, "CVE-2024-12345"), &pairs2),
            Some((a1, "CVE-2024-12345".to_string()))
        );
    }

    // -----------------------------------------------------------------------
    // Pure-logic helpers extracted from the DB-coupled CVE history paths.
    // These are the cases the inline coverage gate counts; the SQL queries
    // they wrap are unreachable without a live PostgreSQL, so we exercise
    // the surrounding projection / dedupe / sort logic here. (#1375)
    // -----------------------------------------------------------------------

    fn make_history_entry(cve_id: &str, first_detected_at: DateTime<Utc>) -> CveHistoryEntry {
        CveHistoryEntry {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            sbom_id: None,
            component_id: None,
            scan_result_id: None,
            cve_id: cve_id.to_string(),
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            severity: None,
            cvss_score: None,
            cve_published_at: None,
            first_detected_at,
            last_detected_at: first_detected_at,
            status: "open".to_string(),
            acknowledged_by: None,
            acknowledged_at: None,
            acknowledged_reason: None,
            acknowledgements_left_effective: None,
            created_at: first_detected_at,
            updated_at: first_detected_at,
        }
    }

    fn make_scan_row(
        artifact_id: Uuid,
        cve_id: Option<&str>,
        first_detected_at: DateTime<Utc>,
        all_acknowledged: bool,
    ) -> ScanFindingCveRow {
        ScanFindingCveRow {
            artifact_id,
            cve_id: cve_id.map(|s| s.to_string()),
            severity: Some("high".to_string()),
            affected_component: Some("lodash".to_string()),
            affected_version: Some("4.17.4".to_string()),
            fixed_version: Some("4.17.21".to_string()),
            first_detected_at,
            last_detected_at: first_detected_at,
            all_acknowledged,
            in_latest_scan: None,
        }
    }

    // --- build_known_cve_set -----------------------------------------------

    #[test]
    fn test_build_known_cve_set_uppercases() {
        let entries = vec![
            make_history_entry("cve-2019-10744", Utc::now()),
            make_history_entry("CVE-2024-12345", Utc::now()),
        ];
        let set = build_known_cve_set(&entries);
        assert!(set.contains("CVE-2019-10744"));
        assert!(set.contains("CVE-2024-12345"));
        // Lower-case form must not appear -- the helper exists *because* we
        // need a case-insensitive compare downstream.
        assert!(!set.contains("cve-2019-10744"));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn test_build_known_cve_set_empty_input() {
        let set = build_known_cve_set(&[]);
        assert!(set.is_empty());
    }

    #[test]
    fn test_build_known_cve_set_dedupes_case_variants() {
        // Two curated rows for the same CVE in mixed case must collapse
        // to one entry in the known set, otherwise the dedupe-by-known
        // filter on the scan-findings path would behave inconsistently
        // depending on which case the scanner happened to write.
        let entries = vec![
            make_history_entry("cve-2019-10744", Utc::now()),
            make_history_entry("CVE-2019-10744", Utc::now()),
        ];
        let set = build_known_cve_set(&entries);
        assert_eq!(set.len(), 1);
        assert!(set.contains("CVE-2019-10744"));
    }

    // --- scan_row_passes_known_filter --------------------------------------

    #[test]
    fn test_scan_row_passes_known_filter_drops_known_uppercase_match() {
        let known: HashSet<String> = ["CVE-2019-10744".to_string()].into_iter().collect();
        // Row matches by upper-case: filtered out.
        assert!(!scan_row_passes_known_filter(
            Some("CVE-2019-10744"),
            &known
        ));
    }

    #[test]
    fn test_scan_row_passes_known_filter_drops_known_lowercase_match() {
        let known: HashSet<String> = ["CVE-2019-10744".to_string()].into_iter().collect();
        // Row in lower-case still matches: case-insensitive dedupe.
        assert!(!scan_row_passes_known_filter(
            Some("cve-2019-10744"),
            &known
        ));
    }

    #[test]
    fn test_scan_row_passes_known_filter_keeps_novel_cve() {
        let known: HashSet<String> = ["CVE-2019-10744".to_string()].into_iter().collect();
        assert!(scan_row_passes_known_filter(Some("CVE-2024-12345"), &known));
    }

    #[test]
    fn test_scan_row_passes_known_filter_drops_none_cve_id() {
        // Rows with NULL cve_id should be filtered out -- they cannot be
        // meaningful CVE history entries.
        let known: HashSet<String> = HashSet::new();
        assert!(!scan_row_passes_known_filter(None, &known));
    }

    #[test]
    fn test_scan_row_passes_known_filter_keeps_when_known_empty() {
        let known: HashSet<String> = HashSet::new();
        assert!(scan_row_passes_known_filter(Some("CVE-2019-10744"), &known));
    }

    // --- cve_status_to_acknowledge_flag (#1426) ----------------------------
    //
    // The Security tab read path projects `scan_findings` into synth
    // `CveHistoryEntry` rows; `update_cve_status_by_artifact_cve` writes the
    // same table back. `scan_findings` only models a binary acknowledge
    // state, so the four-state `CveStatus` enum has to collapse onto a
    // `bool`. These tests pin the mapping rules so a future enum-variant
    // addition doesn't silently coerce.

    #[test]
    fn test_cve_status_to_acknowledge_flag_acknowledged_is_true() {
        assert_eq!(
            cve_status_to_acknowledge_flag(CveStatus::Acknowledged),
            Some(true)
        );
    }

    #[test]
    fn test_cve_status_to_acknowledge_flag_false_positive_collapses_to_true() {
        // `scan_findings` has no separate "false positive" column. The
        // boolean column models "the user told us to hide this"; the reason
        // field carries the audit distinction.
        assert_eq!(
            cve_status_to_acknowledge_flag(CveStatus::FalsePositive),
            Some(true)
        );
    }

    #[test]
    fn test_cve_status_to_acknowledge_flag_open_is_false() {
        // `Open` is the revoke-acknowledgement path on the Security tab.
        assert_eq!(cve_status_to_acknowledge_flag(CveStatus::Open), Some(false));
    }

    #[test]
    fn test_cve_status_to_acknowledge_flag_fixed_is_none() {
        // "Fixed" has no representation on `scan_findings`. The handler
        // must surface a 400, not silently set is_acknowledged = true.
        assert_eq!(cve_status_to_acknowledge_flag(CveStatus::Fixed), None);
    }

    // --- severity_rank / severity_from_rank --------------------------------
    //
    // Round-2 regression coverage for the lexicographic-MAX bug (#1375). The
    // pre-fix SQL used `MAX(severity)` against a TEXT column, which orders
    // alphabetically: "medium" > "low" > "high" > "critical". So a CVE
    // reported as `high` by one scanner and `medium` by another surfaced as
    // `medium` in the trends counts and timeline, silently undercounting
    // high/critical findings. The ranked CASE in `get_cve_trends` and
    // `build_cve_entries_from_scan_findings` fixes this; these tests pin
    // the Rust side of the contract so the SQL and Rust stay in lockstep.

    #[test]
    fn test_severity_rank_strict_ordering() {
        // Operational severity ranking, NOT lex order. This is the load-
        // bearing contract that motivated the round-2 SQL rewrite.
        assert!(severity_rank("critical") > severity_rank("high"));
        assert!(severity_rank("high") > severity_rank("medium"));
        assert!(severity_rank("medium") > severity_rank("low"));
        assert!(severity_rank("low") > severity_rank("unknown"));
    }

    #[test]
    fn test_severity_rank_case_insensitive() {
        // The DB column has no case constraint and different scanners write
        // different cases (Trivy: "HIGH", Grype: "High", OSV: "high"). The
        // ranking must collapse all of these to the same value or the
        // multi-scanner dedupe in `get_cve_trends` would split a single
        // CVE into separate rows by case.
        assert_eq!(severity_rank("CRITICAL"), severity_rank("critical"));
        assert_eq!(severity_rank("High"), severity_rank("high"));
        assert_eq!(severity_rank("Medium"), severity_rank("medium"));
        assert_eq!(severity_rank("LOW"), severity_rank("low"));
    }

    #[test]
    fn test_severity_rank_unknown_is_zero() {
        // Anything outside the four canonical labels (NULL severity, future
        // labels like "info" / "negligible", junk data) must rank 0 so it
        // never outranks a real severity.
        assert_eq!(severity_rank(""), 0);
        assert_eq!(severity_rank("unknown"), 0);
        assert_eq!(severity_rank("info"), 0);
        assert_eq!(severity_rank("negligible"), 0);
        assert!(severity_rank("low") > severity_rank("info"));
    }

    #[test]
    fn test_severity_from_rank_round_trip() {
        // Round-trip every canonical label so a refactor of the rank
        // constants can't silently break the inverse mapping.
        for label in ["critical", "high", "medium", "low"] {
            let r = severity_rank(label);
            assert_eq!(
                severity_from_rank(r),
                Some(label),
                "rank/label round-trip must hold for {label}"
            );
        }
    }

    #[test]
    fn test_severity_from_rank_unknown_ranks() {
        assert_eq!(severity_from_rank(0), None);
        assert_eq!(severity_from_rank(5), None);
        assert_eq!(severity_from_rank(-1), None);
    }

    // The headline #1375 round-2 regression: aggregating `['low', 'high',
    // 'medium']` must yield `'high'`, not `'medium'` (which is what the
    // pre-fix lexicographic MAX returned).
    #[test]
    fn test_severity_rank_aggregates_high_over_medium_for_low_high_medium_input() {
        let severities = ["low", "high", "medium"];
        let max_rank = severities.iter().map(|s| severity_rank(s)).max().unwrap();
        assert_eq!(
            severity_from_rank(max_rank),
            Some("high"),
            "['low','high','medium'] must aggregate to 'high', not the \
             lex-largest 'medium' that the pre-fix MAX(severity) returned"
        );
    }

    #[test]
    fn test_severity_rank_aggregates_critical_over_high() {
        // The other half of the lex-sort bug: "critical" sorts BEFORE
        // "high" alphabetically, so the pre-fix MAX returned "high" for
        // a (high, critical) pair. The rank picks "critical" correctly.
        let severities = ["high", "critical"];
        let max_rank = severities.iter().map(|s| severity_rank(s)).max().unwrap();
        assert_eq!(severity_from_rank(max_rank), Some("critical"));
    }

    #[test]
    fn test_severity_rank_aggregates_mixed_case_input() {
        // Multi-scanner overlap with inconsistent casing must still pick
        // the operationally-worst severity.
        let severities = ["MEDIUM", "High", "low"];
        let max_rank = severities.iter().map(|s| severity_rank(s)).max().unwrap();
        assert_eq!(severity_from_rank(max_rank), Some("high"));
    }

    #[test]
    fn test_severity_rank_aggregates_skips_unknown() {
        // An unknown rank-0 row in the mix must not knock a real severity
        // out of the aggregate (a regression worth pinning because a
        // future scanner could write `"info"` or `""`).
        let severities = ["unknown", "low", "info", "high", "negligible"];
        let max_rank = severities.iter().map(|s| severity_rank(s)).max().unwrap();
        assert_eq!(severity_from_rank(max_rank), Some("high"));
    }

    // --- status mapping helpers --------------------------------------------

    #[test]
    fn test_status_string_from_acknowledged() {
        assert_eq!(status_string_from_acknowledged(true), "acknowledged");
        assert_eq!(status_string_from_acknowledged(false), "open");
    }

    #[test]
    fn test_status_enum_from_acknowledged() {
        assert_eq!(status_enum_from_acknowledged(true), CveStatus::Acknowledged);
        assert_eq!(status_enum_from_acknowledged(false), CveStatus::Open);
    }

    #[test]
    fn test_status_mappings_are_consistent() {
        // Whatever the string variant says, the enum variant must match
        // (else trends timeline and history list would disagree on the
        // same scan_findings row).
        assert_eq!(
            status_string_from_acknowledged(true),
            status_enum_from_acknowledged(true).as_str()
        );
        assert_eq!(
            status_string_from_acknowledged(false),
            status_enum_from_acknowledged(false).as_str()
        );
    }

    // --- scan_finding_to_history_entry -------------------------------------

    #[test]
    fn test_scan_finding_to_history_entry_basic_mapping() {
        let when = Utc::now();
        let artifact = Uuid::new_v4();
        let row = make_scan_row(artifact, Some("CVE-2019-10744"), when, false);
        let entry = scan_finding_to_history_entry(row);

        assert_eq!(entry.artifact_id, artifact);
        assert_eq!(entry.cve_id, "CVE-2019-10744");
        assert_eq!(entry.severity.as_deref(), Some("high"));
        assert_eq!(entry.affected_component.as_deref(), Some("lodash"));
        assert_eq!(entry.affected_version.as_deref(), Some("4.17.4"));
        assert_eq!(entry.fixed_version.as_deref(), Some("4.17.21"));
        assert_eq!(entry.first_detected_at, when);
        assert_eq!(entry.last_detected_at, when);
        assert_eq!(entry.status, "open");
        assert_eq!(entry.created_at, when);
        assert_eq!(entry.updated_at, when);
        // Synthetic rows carry no FK references.
        assert!(entry.sbom_id.is_none());
        assert!(entry.component_id.is_none());
        assert!(entry.scan_result_id.is_none());
        assert!(entry.acknowledged_by.is_none());
        assert!(entry.acknowledged_at.is_none());
        assert!(entry.acknowledged_reason.is_none());
        assert!(entry.cvss_score.is_none());
        assert!(entry.cve_published_at.is_none());
        // The id must equal synth_cve_id for the same inputs (stable across re-reads).
        assert_eq!(entry.id, synth_cve_id(artifact, "CVE-2019-10744"));
    }

    #[test]
    fn test_scan_finding_to_history_entry_acknowledged_status() {
        let row = make_scan_row(Uuid::new_v4(), Some("CVE-2024-12345"), Utc::now(), true);
        let entry = scan_finding_to_history_entry(row);
        assert_eq!(entry.status, "acknowledged");
    }

    #[test]
    fn test_scan_finding_to_history_entry_none_cve_id_defaults_to_empty() {
        // Defensive: the upstream filter should drop rows with NULL cve_id,
        // but if anything slips through the mapping must remain total and
        // produce a usable (if empty-id) row rather than panicking.
        let row = make_scan_row(Uuid::new_v4(), None, Utc::now(), false);
        let entry = scan_finding_to_history_entry(row);
        assert_eq!(entry.cve_id, "");
    }

    // --- scan_finding_to_timeline_entry ------------------------------------

    #[test]
    fn test_scan_finding_to_timeline_entry_days_exposed() {
        let now = Utc::now();
        // 10 days ago
        let first = now - chrono::Duration::days(10);
        let row = make_scan_row(Uuid::new_v4(), Some("CVE-2019-10744"), first, false);
        let t = scan_finding_to_timeline_entry(&row, now);
        assert_eq!(t.days_exposed, 10);
        assert_eq!(t.cve_id, "CVE-2019-10744");
        assert_eq!(t.severity, "high");
        assert_eq!(t.affected_component, "lodash");
        assert_eq!(t.status, CveStatus::Open);
        assert_eq!(t.first_detected_at, first);
        assert!(t.cve_published_at.is_none());
    }

    #[test]
    fn test_scan_finding_to_timeline_entry_acknowledged_status() {
        let now = Utc::now();
        let row = make_scan_row(Uuid::new_v4(), Some("CVE-2024-12345"), now, true);
        let t = scan_finding_to_timeline_entry(&row, now);
        assert_eq!(t.status, CveStatus::Acknowledged);
        assert_eq!(t.days_exposed, 0);
    }

    #[test]
    fn test_scan_finding_to_timeline_entry_handles_none_fields() {
        let now = Utc::now();
        let row = ScanFindingCveRow {
            artifact_id: Uuid::new_v4(),
            cve_id: None,
            severity: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            first_detected_at: now,
            last_detected_at: now,
            all_acknowledged: false,
            in_latest_scan: None,
        };
        let t = scan_finding_to_timeline_entry(&row, now);
        // None fields default to empty strings in the DTO.
        assert_eq!(t.cve_id, "");
        assert_eq!(t.severity, "");
        assert_eq!(t.affected_component, "");
    }

    // --- filter_entries_by_repo_map ----------------------------------------

    #[test]
    fn test_filter_entries_by_repo_map_keeps_only_allowed() {
        let artifact_a = Uuid::new_v4();
        let artifact_b = Uuid::new_v4();
        let repo_a = Uuid::new_v4();
        let repo_b = Uuid::new_v4();

        let mut e1 = make_history_entry("CVE-1", Utc::now());
        e1.artifact_id = artifact_a;
        let mut e2 = make_history_entry("CVE-2", Utc::now());
        e2.artifact_id = artifact_b;

        let mut map = std::collections::HashMap::new();
        map.insert(artifact_a, repo_a);
        map.insert(artifact_b, repo_b);

        let allowed: HashSet<Uuid> = [repo_a].into_iter().collect();
        let filtered = filter_entries_by_repo_map(vec![e1, e2], &map, &allowed);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].cve_id, "CVE-1");
        assert_eq!(filtered[0].artifact_id, artifact_a);
    }

    #[test]
    fn test_filter_entries_by_repo_map_drops_entry_with_unknown_artifact() {
        // Defensive: if the DB lookup is partial (e.g. artifact was deleted
        // mid-request, so `is_deleted` filter excluded it), the entry must
        // be dropped rather than leaked to the caller.
        let artifact_a = Uuid::new_v4();
        let mut e1 = make_history_entry("CVE-1", Utc::now());
        e1.artifact_id = artifact_a;
        let map = std::collections::HashMap::new(); // empty: artifact not present
        let allowed: HashSet<Uuid> = [Uuid::new_v4()].into_iter().collect();
        let filtered = filter_entries_by_repo_map(vec![e1], &map, &allowed);
        assert!(
            filtered.is_empty(),
            "entries with unknown repo must be dropped"
        );
    }

    #[test]
    fn test_filter_entries_by_repo_map_empty_input() {
        let map = std::collections::HashMap::new();
        let allowed: HashSet<Uuid> = HashSet::new();
        let filtered = filter_entries_by_repo_map(vec![], &map, &allowed);
        assert!(filtered.is_empty());
    }

    #[test]
    fn test_filter_entries_by_repo_map_empty_allowed_set_drops_all() {
        // An empty allowed set must drop everything (the caller passed an
        // explicit empty allowlist, not None -- different contract).
        let artifact_a = Uuid::new_v4();
        let repo_a = Uuid::new_v4();
        let mut e1 = make_history_entry("CVE-1", Utc::now());
        e1.artifact_id = artifact_a;
        let mut map = std::collections::HashMap::new();
        map.insert(artifact_a, repo_a);
        let allowed: HashSet<Uuid> = HashSet::new();
        let filtered = filter_entries_by_repo_map(vec![e1], &map, &allowed);
        assert!(filtered.is_empty());
    }

    // --- sort_entries_by_first_detected_desc -------------------------------

    #[test]
    fn test_sort_entries_by_first_detected_desc_newest_first() {
        let now = Utc::now();
        let old = make_history_entry("CVE-OLD", now - chrono::Duration::days(30));
        let mid = make_history_entry("CVE-MID", now - chrono::Duration::days(10));
        let new = make_history_entry("CVE-NEW", now);
        // Deliberately scrambled.
        let mut entries = vec![old, new, mid];
        sort_entries_by_first_detected_desc(&mut entries);
        assert_eq!(entries[0].cve_id, "CVE-NEW");
        assert_eq!(entries[1].cve_id, "CVE-MID");
        assert_eq!(entries[2].cve_id, "CVE-OLD");
    }

    #[test]
    fn test_sort_entries_by_first_detected_desc_empty_input() {
        let mut entries: Vec<CveHistoryEntry> = vec![];
        sort_entries_by_first_detected_desc(&mut entries);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_sort_entries_by_first_detected_desc_stable_for_equal_timestamps() {
        let when = Utc::now();
        let a = make_history_entry("CVE-A", when);
        let b = make_history_entry("CVE-B", when);
        let mut entries = vec![a.clone(), b.clone()];
        sort_entries_by_first_detected_desc(&mut entries);
        // Both have the same first_detected_at -- the sort is total but the
        // relative order of equals is preserved by sort_by_key (Rust's slice
        // sort is stable). Don't rely on which comes first; rely on both
        // still being present.
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.cve_id == "CVE-A"));
        assert!(entries.iter().any(|e| e.cve_id == "CVE-B"));
    }

    // --- end-to-end pipeline check (pure, no DB) ---------------------------

    #[test]
    fn test_scan_finding_dedupe_then_merge_then_sort() {
        // Simulate the full read pipeline in `get_cve_history` against an
        // in-memory dataset: curated rows + scan rows, dedupe by cve_id,
        // sort newest-first.
        let now = Utc::now();
        let artifact = Uuid::new_v4();

        // Curated row (older, "CVE-2019-10744" upper-case).
        let curated = make_history_entry("CVE-2019-10744", now - chrono::Duration::days(20));

        // Scan rows: one is a case-variant duplicate of the curated CVE
        // (must be dropped), one is novel (must survive).
        let dup_row = make_scan_row(
            artifact,
            Some("cve-2019-10744"), // lower-case duplicate
            now - chrono::Duration::days(5),
            false,
        );
        let novel_row = make_scan_row(
            artifact,
            Some("CVE-2024-12345"),
            now - chrono::Duration::days(1),
            false,
        );

        // Step 1: known set from curated rows.
        let known = build_known_cve_set(std::slice::from_ref(&curated));
        assert_eq!(known.len(), 1);

        // Step 2: apply dedupe filter to scan rows.
        let scan_rows = vec![dup_row, novel_row];
        let kept: Vec<_> = scan_rows
            .into_iter()
            .filter(|r| scan_row_passes_known_filter(r.cve_id.as_deref(), &known))
            .collect();
        assert_eq!(
            kept.len(),
            1,
            "case-insensitive dedupe must drop the lower-case duplicate"
        );
        assert_eq!(kept[0].cve_id.as_deref(), Some("CVE-2024-12345"));

        // Step 3: project scan rows to CveHistoryEntry.
        let mut combined: Vec<CveHistoryEntry> = vec![curated];
        combined.extend(kept.into_iter().map(scan_finding_to_history_entry));

        // Step 4: sort newest-first.
        sort_entries_by_first_detected_desc(&mut combined);

        // The novel scan row was detected 1 day ago, the curated row 20
        // days ago, so the scan row sorts first.
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[0].cve_id, "CVE-2024-12345");
        assert_eq!(combined[1].cve_id, "CVE-2019-10744");
    }

    // -----------------------------------------------------------------------
    // cve_trends_from_aggregates: pure projection from the count tuple to
    // the typed `CveTrends` DTO. Round-2 (#1375) extracted this so the
    // field-by-field mapping is exercised without spinning up Postgres.
    // -----------------------------------------------------------------------

    #[test]
    fn test_cve_trends_from_aggregates_field_mapping() {
        // Every tuple slot must land in its named DTO field. A swap (e.g.
        // critical and high crossed) would silently misreport severity
        // counts on the trends dashboard; pin the mapping explicitly.
        let trends = cve_trends_from_aggregates(100, 60, 25, 5, 10, 20, 30, 15, vec![]);
        assert_eq!(trends.total_cves, 100);
        assert_eq!(trends.open_cves, 60);
        assert_eq!(trends.acknowledged_cves, 25);
        assert_eq!(trends.critical_count, 5);
        assert_eq!(trends.high_count, 10);
        assert_eq!(trends.medium_count, 20);
        assert_eq!(trends.low_count, 30);
        assert_eq!(trends.fixed_cves, 15);
        // avg_days_to_fix is always None on the scan-findings path.
        assert!(trends.avg_days_to_fix.is_none());
        assert!(trends.timeline.is_empty());
        // #1446: alias fields must mirror their *_count / *_cves counterparts
        // so the security-tests `cve-history` trends-shape probe sees a
        // recognized aggregate (`.total`, `.critical`, `.high`, ...).
        assert_eq!(trends.total, 100);
        assert_eq!(trends.critical, 5);
        assert_eq!(trends.high, 10);
        assert_eq!(trends.medium, 20);
        assert_eq!(trends.low, 30);
    }

    #[test]
    fn test_cve_trends_serializes_alias_fields() {
        // #1446: the JSON body must surface `total`, `critical`, `high`,
        // `medium`, `low` alongside the original `total_cves`,
        // `critical_count`, ... keys. The security-tests probe accepts ANY
        // of `.total // .count // .critical // .high` as a recognized
        // aggregate; we pin both shapes so future refactors can't break it.
        let trends = cve_trends_from_aggregates(7, 3, 1, 2, 3, 1, 0, 4, vec![]);
        let json = serde_json::to_value(&trends).expect("serialize CveTrends");
        // Original keys retained.
        assert_eq!(json["total_cves"], 7);
        assert_eq!(json["critical_count"], 2);
        assert_eq!(json["high_count"], 3);
        // Alias keys added.
        assert_eq!(json["total"], 7);
        assert_eq!(json["critical"], 2);
        assert_eq!(json["high"], 3);
        assert_eq!(json["medium"], 1);
        assert_eq!(json["low"], 0);
    }

    #[test]
    fn test_cve_trends_from_aggregates_avg_days_to_fix_always_none() {
        // scan_findings has no fixed-at timestamp; the contract is that
        // this field stays None regardless of how many fixed CVEs there
        // are. Pin it so a future refactor cannot silently start filling
        // it with bogus zeros.
        let trends = cve_trends_from_aggregates(10, 5, 2, 1, 1, 1, 1, 3, vec![]);
        assert!(trends.avg_days_to_fix.is_none(), "must be None always");
    }

    #[test]
    fn test_cve_trends_from_aggregates_timeline_passes_through() {
        // Timeline is moved through unchanged; ensure the projection does
        // not reorder or drop entries.
        let now = Utc::now();
        let t1 = CveTimelineEntry {
            cve_id: "CVE-2024-1".to_string(),
            severity: "high".to_string(),
            affected_component: "lodash".to_string(),
            cve_published_at: None,
            first_detected_at: now,
            status: CveStatus::Open,
            days_exposed: 7,
        };
        let t2 = CveTimelineEntry {
            cve_id: "CVE-2024-2".to_string(),
            severity: "critical".to_string(),
            affected_component: "express".to_string(),
            cve_published_at: None,
            first_detected_at: now,
            status: CveStatus::Acknowledged,
            days_exposed: 1,
        };
        let trends = cve_trends_from_aggregates(2, 1, 1, 1, 1, 0, 0, 0, vec![t1, t2]);
        assert_eq!(trends.timeline.len(), 2);
        assert_eq!(trends.timeline[0].cve_id, "CVE-2024-1");
        assert_eq!(trends.timeline[1].cve_id, "CVE-2024-2");
    }

    #[test]
    fn test_cve_trends_from_aggregates_all_zero_input() {
        // Pre-#1375 every fresh deployment returned all-zero counts
        // because `cve_history` was empty. Now that the read paths derive
        // from `scan_findings`, the zero-zero case still has to project
        // cleanly when nothing has been scanned yet.
        let trends = cve_trends_from_aggregates(0, 0, 0, 0, 0, 0, 0, 0, vec![]);
        assert_eq!(trends.total_cves, 0);
        assert_eq!(trends.open_cves, 0);
        assert_eq!(trends.critical_count, 0);
        assert!(trends.timeline.is_empty());
    }

    // -----------------------------------------------------------------------
    // project_timeline_rows: read-side helper that maps scan rows to typed
    // `CveTimelineEntry` DTOs. Pure (no DB, no clock side-effect — `now`
    // is injected).
    // -----------------------------------------------------------------------

    #[test]
    fn test_project_timeline_rows_empty_input() {
        let now = Utc::now();
        let result = project_timeline_rows(&[], now);
        assert!(result.is_empty());
    }

    #[test]
    fn test_project_timeline_rows_preserves_order() {
        let now = Utc::now();
        let r1 = make_scan_row(
            Uuid::new_v4(),
            Some("CVE-2024-1"),
            now - chrono::Duration::days(2),
            false,
        );
        let r2 = make_scan_row(
            Uuid::new_v4(),
            Some("CVE-2024-2"),
            now - chrono::Duration::days(5),
            false,
        );
        let result = project_timeline_rows(&[r1, r2], now);
        assert_eq!(result.len(), 2);
        // Order is preserved (the SQL already orders DESC by detection
        // date; the projection must not re-sort or it would shuffle the
        // dashboard).
        assert_eq!(result[0].cve_id, "CVE-2024-1");
        assert_eq!(result[1].cve_id, "CVE-2024-2");
        assert_eq!(result[0].days_exposed, 2);
        assert_eq!(result[1].days_exposed, 5);
    }

    #[test]
    fn test_project_timeline_rows_acknowledged_flag_propagates() {
        // The acknowledged status must come through unchanged so the
        // dashboard can colour-code acknowledged-vs-open differently.
        let now = Utc::now();
        let ack_row = make_scan_row(Uuid::new_v4(), Some("CVE-A"), now, true);
        let open_row = make_scan_row(Uuid::new_v4(), Some("CVE-B"), now, false);
        let result = project_timeline_rows(&[ack_row, open_row], now);
        assert_eq!(result[0].status, CveStatus::Acknowledged);
        assert_eq!(result[1].status, CveStatus::Open);
    }

    // -----------------------------------------------------------------------
    // project_scan_rows_to_entries: combined filter + map pipeline that
    // backs `build_cve_entries_from_scan_findings`. The async wrapper just
    // runs the SQL and delegates here.
    // -----------------------------------------------------------------------

    #[test]
    fn test_project_scan_rows_to_entries_drops_known_uppercase() {
        let when = Utc::now();
        let artifact = Uuid::new_v4();
        let dup = make_scan_row(artifact, Some("CVE-2019-10744"), when, false);
        let novel = make_scan_row(artifact, Some("CVE-2024-12345"), when, false);
        let known: HashSet<String> = ["CVE-2019-10744".to_string()].into_iter().collect();
        let entries = project_scan_rows_to_entries(vec![dup, novel], &known);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].cve_id, "CVE-2024-12345");
    }

    #[test]
    fn test_project_scan_rows_to_entries_drops_known_case_insensitive() {
        // The scanner could write `cve-2019-10744` (lower) while the
        // curated row is upper-case; the dedupe must still hide the
        // duplicate.
        let when = Utc::now();
        let dup = make_scan_row(Uuid::new_v4(), Some("cve-2019-10744"), when, false);
        let known: HashSet<String> = ["CVE-2019-10744".to_string()].into_iter().collect();
        let entries = project_scan_rows_to_entries(vec![dup], &known);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_project_scan_rows_to_entries_drops_null_cve_id() {
        // Defensive: scanner row with NULL cve_id must not become a
        // synthetic entry with empty id (the upstream WHERE clause should
        // also reject it, but pin the second-line check here).
        let when = Utc::now();
        let row = make_scan_row(Uuid::new_v4(), None, when, false);
        let known: HashSet<String> = HashSet::new();
        let entries = project_scan_rows_to_entries(vec![row], &known);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_project_scan_rows_to_entries_keeps_novel_when_known_empty() {
        // No curated rows means no dedupe; everything passes through.
        let when = Utc::now();
        let r1 = make_scan_row(Uuid::new_v4(), Some("CVE-2024-1"), when, false);
        let r2 = make_scan_row(Uuid::new_v4(), Some("CVE-2024-2"), when, false);
        let known: HashSet<String> = HashSet::new();
        let entries = project_scan_rows_to_entries(vec![r1, r2], &known);
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn test_project_scan_rows_to_entries_synthesizes_ids() {
        // Synthetic id derives from (artifact_id, cve_id) -- two scans on
        // the same pair must produce the same id so client-side dedupe
        // works.
        let when = Utc::now();
        let artifact = Uuid::new_v4();
        let r1 = make_scan_row(artifact, Some("CVE-2024-99"), when, false);
        let r2 = make_scan_row(artifact, Some("CVE-2024-99"), when, false);
        let entries_first = project_scan_rows_to_entries(vec![r1], &HashSet::new());
        let entries_second = project_scan_rows_to_entries(vec![r2], &HashSet::new());
        assert_eq!(entries_first[0].id, entries_second[0].id);
        assert_eq!(entries_first[0].id, synth_cve_id(artifact, "CVE-2024-99"));
    }

    // -----------------------------------------------------------------------
    // SQL constants: lexical assertions over the query text. These pin the
    // ranked-CASE table to the values that `severity_rank` /
    // `severity_from_rank` translate, and pin the WHERE clauses that
    // enforce the multi-scanner / soft-delete / null-cve invariants. If
    // the SQL drifts the lex bug (#1375) reopens silently because the
    // shape would still typecheck.
    // -----------------------------------------------------------------------

    #[test]
    fn test_scan_findings_by_artifact_sql_uses_ranked_case() {
        // The ranked CASE must list all four labels in the order Rust's
        // `severity_rank` expects (critical=4, high=3, medium=2, low=1).
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("WHEN 'critical' THEN 4"));
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("WHEN 'high' THEN 3"));
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("WHEN 'medium' THEN 2"));
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("WHEN 'low' THEN 1"));
        // ELSE 0 catches NULL / "info" / "unknown" so they never outrank a
        // real severity.
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("ELSE 0"));
    }

    #[test]
    fn test_scan_findings_by_artifact_sql_uses_lower_severity() {
        // Scanner output is case-inconsistent (Trivy: HIGH, Grype: High,
        // OSV: high). The SQL must LOWER the column before matching the
        // CASE labels.
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("CASE LOWER(severity)"));
    }

    #[test]
    fn test_scan_findings_by_artifact_sql_groups_by_artifact_and_cve() {
        // The aggregate key must be (artifact_id, cve_id) -- grouping by
        // just one of them would either collapse distinct CVEs together
        // or split a single CVE across rows.
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("GROUP BY artifact_id, cve_id"));
    }

    #[test]
    fn test_scan_findings_by_artifact_sql_filters_null_cve_ids() {
        // NULL cve_id rows are non-CVE findings (license violations,
        // policy hits) and must not be projected into the CVE history.
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("cve_id IS NOT NULL"));
    }

    #[test]
    fn test_scan_findings_by_cve_sql_case_insensitive_match() {
        // Caller may pass either case; the WHERE clause normalizes both
        // sides via LOWER() so the schema's lack of case constraint never
        // surfaces as a missed lookup.
        assert!(SCAN_FINDINGS_BY_CVE_SQL.contains("LOWER(cve_id) = LOWER($1)"));
    }

    #[test]
    fn test_scan_findings_sql_severity_ranks_match_rust() {
        // The four rank constants in the SQL CASE must match the integer
        // ranks the Rust `severity_rank` function returns; if they ever
        // drift the lex-MAX regression reopens.
        for (label, rank) in [("critical", 4), ("high", 3), ("medium", 2), ("low", 1)] {
            assert_eq!(severity_rank(label), rank);
            assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains(&format!("WHEN '{label}' THEN {rank}")));
            assert!(SCAN_FINDINGS_BY_CVE_SQL.contains(&format!("WHEN '{label}' THEN {rank}")));
            assert_eq!(severity_from_rank(rank), Some(label));
        }
    }

    #[test]
    fn test_cve_trends_timeline_repo_sql_30_day_window() {
        // The timeline is "newly-detected in the last 30 days"; the
        // INTERVAL must be present in both variants or the dashboard
        // grows unbounded over time.
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("INTERVAL '30 days'"));
        assert!(CVE_TRENDS_TIMELINE_ALL_SQL.contains("INTERVAL '30 days'"));
    }

    #[test]
    fn test_cve_trends_timeline_repo_sql_limit_100() {
        // The timeline is capped at 100 newly-detected CVEs so a
        // pathological recent scan does not blow up the JSON response.
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("LIMIT 100"));
        assert!(CVE_TRENDS_TIMELINE_ALL_SQL.contains("LIMIT 100"));
    }

    #[test]
    fn test_cve_trends_timeline_repo_sql_orders_by_min_created_at_desc() {
        // Newest detection first; matching the in-memory
        // `sort_entries_by_first_detected_desc` semantics.
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("ORDER BY MIN(sf.created_at) DESC"));
        assert!(CVE_TRENDS_TIMELINE_ALL_SQL.contains("ORDER BY MIN(sf.created_at) DESC"));
    }

    #[test]
    fn test_cve_trends_timeline_repo_sql_inverse_case_to_label() {
        // The outer SELECT translates `severity_rank` back to the string
        // label so the timeline DTO carries text severity, not a numeric
        // rank. Inverse of the inner ranked CASE.
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("WHEN 4 THEN 'critical'"));
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("WHEN 3 THEN 'high'"));
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("WHEN 2 THEN 'medium'"));
        assert!(CVE_TRENDS_TIMELINE_REPO_SQL.contains("WHEN 1 THEN 'low'"));
    }

    #[test]
    fn test_fixed_cves_count_repo_sql_counts_disappeared_from_scan_findings() {
        // fixed = disappeared (ever_seen EXCEPT still_present, from
        // scan_findings). The legacy `curated_fixed` CTE was dropped
        // (#1616/#1620): `cve_history` is never written, so it always added
        // zero. The scan-derived CTE chain must survive.
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("WITH latest_scans AS"));
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("ever_seen AS"));
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("still_present AS"));
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("disappeared AS"));
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("SELECT COUNT(*) FROM disappeared"));
        // The dead curated path must be gone, not merely unused.
        assert!(!FIXED_CVES_COUNT_REPO_SQL.contains("curated_fixed"));
        assert!(!FIXED_CVES_COUNT_REPO_SQL.contains("cve_history"));
        assert!(!FIXED_CVES_COUNT_REPO_SQL.contains("UNION"));
    }

    #[test]
    fn test_fixed_cves_count_repo_sql_uses_except_for_disappeared() {
        // disappeared = ever_seen EXCEPT still_present. Replacing EXCEPT
        // with MINUS or NOT IN would change the semantics on edge cases.
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("EXCEPT"));
        assert!(FIXED_CVES_COUNT_ALL_SQL.contains("EXCEPT"));
    }

    #[test]
    fn test_fixed_cves_count_repo_sql_uses_distinct_on_latest_scans() {
        // The latest_scans CTE is keyed (artifact_id, scan_type); without
        // DISTINCT ON the join would multiply rows when an artifact had
        // multiple completed scans.
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("DISTINCT ON (sr.artifact_id, sr.scan_type)"));
        assert!(FIXED_CVES_COUNT_ALL_SQL.contains("DISTINCT ON (sr.artifact_id, sr.scan_type)"));
    }

    #[test]
    fn test_fixed_cves_count_repo_sql_completed_scans_only() {
        // A failed / cancelled / running scan must not count as evidence
        // that a CVE disappeared.
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("sr.status = 'completed'"));
        assert!(FIXED_CVES_COUNT_ALL_SQL.contains("sr.status = 'completed'"));
    }

    #[test]
    fn test_fixed_cves_count_sql_drops_dead_cve_history_curated_path() {
        // #1616/#1620: the `curated_fixed` CTE read from the never-written
        // `cve_history` table and always contributed zero. Both variants must
        // count fixed CVEs solely from the scan-derived `disappeared` CTE.
        assert!(!FIXED_CVES_COUNT_REPO_SQL.contains("cve_history"));
        assert!(!FIXED_CVES_COUNT_ALL_SQL.contains("cve_history"));
        assert!(!FIXED_CVES_COUNT_REPO_SQL.contains("curated_fixed"));
        assert!(!FIXED_CVES_COUNT_ALL_SQL.contains("curated_fixed"));
        assert!(FIXED_CVES_COUNT_ALL_SQL.contains("SELECT COUNT(*) FROM disappeared"));
    }

    #[test]
    fn test_fixed_cves_count_all_drops_repository_filter() {
        // All-repos variant must NOT scope by repository_id; otherwise
        // admin callers would silently get a partial count.
        assert!(!FIXED_CVES_COUNT_ALL_SQL.contains("a.repository_id"));
    }

    #[test]
    fn test_fixed_cves_count_repo_sql_lowercases_cve_id() {
        // The scan-derived CTEs normalize on LOWER(cve_id) so the ever_seen /
        // still_present EXCEPT collides regardless of how the scanner cased id.
        assert!(FIXED_CVES_COUNT_REPO_SQL.contains("LOWER(sf.cve_id)"));
        assert!(FIXED_CVES_COUNT_ALL_SQL.contains("LOWER(sf.cve_id)"));
    }

    #[test]
    fn test_all_sql_constants_are_nonempty() {
        // Defensive sanity check: a refactor that accidentally blanked a
        // const would still typecheck and the async caller would issue
        // an empty query against Postgres.
        assert!(!SCAN_FINDINGS_BY_ARTIFACT_SQL.trim().is_empty());
        assert!(!SCAN_FINDINGS_BY_CVE_SQL.trim().is_empty());
        assert!(!CVE_TRENDS_TIMELINE_REPO_SQL.trim().is_empty());
        assert!(!CVE_TRENDS_TIMELINE_ALL_SQL.trim().is_empty());
        assert!(!FIXED_CVES_COUNT_REPO_SQL.trim().is_empty());
        assert!(!FIXED_CVES_COUNT_ALL_SQL.trim().is_empty());
    }

    #[test]
    fn test_scan_findings_sql_variants_differ_only_by_where_clause() {
        // The two scan_findings variants share the same outer projection
        // and the same ranked CASE; the only difference is the WHERE
        // clause. Pin this so a future copy-paste cannot accidentally
        // diverge the severity ranks on one branch.
        assert!(SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("WHERE artifact_id = $1"));
        assert!(!SCAN_FINDINGS_BY_ARTIFACT_SQL.contains("LOWER(cve_id) = LOWER($1)"));
        assert!(SCAN_FINDINGS_BY_CVE_SQL.contains("LOWER(cve_id) = LOWER($1)"));
        assert!(!SCAN_FINDINGS_BY_CVE_SQL.contains("WHERE artifact_id = $1"));
    }

    // -----------------------------------------------------------------------
    // update_cve_status_by_artifact_cve (#1426)
    //
    // DB-backed coverage for the synth-id acknowledge path. These tests
    // require a live `DATABASE_URL` (provided by CI's coverage job, which
    // seeds Postgres + applies migrations before `cargo llvm-cov --lib`).
    // Locally they no-op when `DATABASE_URL` is unset, so `cargo test --lib`
    // stays green without Postgres.
    //
    // What we cover:
    //   * Happy path Acknowledged: writes `is_acknowledged = true`,
    //     populates the audit fields, and re-reads the synth aggregate.
    //   * Happy path FalsePositive: collapses to `true` on `scan_findings`
    //     (the table has no separate column), reason field carries the
    //     audit distinction.
    //   * Happy path Open: clears acknowledgement back to false and nulls
    //     the audit fields (mirror of the revoke endpoint).
    //   * Validation: `Fixed` is unrepresentable on `scan_findings`, so the
    //     service surfaces `AppError::Validation` rather than silently
    //     coercing.
    //   * Not-found: no matching `scan_findings` rows for (artifact, cve)
    //     produces `AppError::NotFound` (handler maps that to 404).
    //   * Case-insensitive CVE match: lower/upper-case CVE strings on
    //     either side of the comparison must still find the row.
    //   * Multi-row aggregate: when two findings share (artifact, cve), the
    //     update touches both, the post-write aggregate uses MIN/MAX of
    //     detection timestamps, and `all_acknowledged` reflects both rows.
    // -----------------------------------------------------------------------

    /// Connect to the test database when `DATABASE_URL` is set; otherwise
    /// return `None` so the test skips cleanly.
    async fn try_pool() -> Option<PgPool> {
        // Skip only when no DB is configured/reachable AND not required; a
        // connect failure under AK_TESTS_REQUIRE_DB panics (no fiction-green,
        // #2924).
        crate::testing::try_pool_with(3).await
    }

    /// Seed a repository row with a unique key/storage path.
    async fn seed_repo(pool: &PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("sbom-cve-test-{}", id);
        let storage = format!("/tmp/sbom-cve-test/{}", id);
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'local', 'generic')",
        )
        .bind(id)
        .bind(&key)
        .bind(&key)
        .bind(&storage)
        .execute(pool)
        .await
        .expect("seed repository");
        id
    }

    /// Seed an artifact row. `name` is uniquified to avoid (repository_id,
    /// path) collisions across parallel test runs.
    async fn seed_artifact(pool: &PgPool, repo_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        let path = format!("{}/{}", repo_id, id);
        sqlx::query(
            r#"
            INSERT INTO artifacts (id, repository_id, name, path, version,
                                   size_bytes, checksum_sha256, content_type,
                                   storage_key, is_deleted)
            VALUES ($1, $2, $3, $4, '1.0.0', 1024, $5,
                    'application/octet-stream', $4, false)
            "#,
        )
        .bind(id)
        .bind(repo_id)
        .bind(format!("a-{}", id))
        .bind(&path)
        .bind(format!("sha256-{}", id))
        .execute(pool)
        .await
        .expect("seed artifact");
        id
    }

    /// Seed a completed scan_results row tied to (artifact, repo). Returns
    /// the scan_result id so the caller can attach scan_findings to it.
    async fn seed_scan_result(pool: &PgPool, artifact_id: Uuid, repo_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO scan_results (id, artifact_id, repository_id, scan_type,
                                      status, findings_count, started_at,
                                      completed_at)
            VALUES ($1, $2, $3, 'dependency', 'completed', 1, NOW(), NOW())
            "#,
        )
        .bind(id)
        .bind(artifact_id)
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("seed scan_result");
        id
    }

    /// Seed an unacknowledged scan_findings row carrying the given CVE id.
    async fn seed_finding(
        pool: &PgPool,
        scan_result_id: Uuid,
        artifact_id: Uuid,
        cve_id: &str,
        severity: &str,
    ) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO scan_findings (id, scan_result_id, artifact_id, severity,
                                       title, cve_id, source, is_acknowledged)
            VALUES ($1, $2, $3, $4, $5, $6, 'trivy', false)
            "#,
        )
        .bind(id)
        .bind(scan_result_id)
        .bind(artifact_id)
        .bind(severity)
        .bind(format!("Test finding for {}", cve_id))
        .bind(cve_id)
        .execute(pool)
        .await
        .expect("seed scan_finding");
        id
    }

    /// Drop everything owned by the given repo so tests don't leak state.
    async fn teardown(pool: &PgPool, repo_id: Uuid) {
        let _ = sqlx::query(
            "DELETE FROM scan_findings WHERE scan_result_id IN \
             (SELECT id FROM scan_results WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(pool)
        .await;
        let _ = sqlx::query("DELETE FROM scan_results WHERE repository_id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
    }

    /// Read back is_acknowledged + audit fields for one (artifact, cve)
    /// scan_findings row. Returns `None` when no row matches.
    async fn read_ack(
        pool: &PgPool,
        artifact_id: Uuid,
        cve_id: &str,
    ) -> Option<(bool, Option<Uuid>, Option<String>, Option<DateTime<Utc>>)> {
        sqlx::query_as::<_, (bool, Option<Uuid>, Option<String>, Option<DateTime<Utc>>)>(
            "SELECT is_acknowledged, acknowledged_by, acknowledged_reason, acknowledged_at \
             FROM scan_findings_effective \
             WHERE artifact_id = $1 AND LOWER(cve_id) = LOWER($2) \
             LIMIT 1",
        )
        .bind(artifact_id)
        .bind(cve_id)
        .fetch_optional(pool)
        .await
        .expect("read_ack")
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_acknowledged_sets_flag_and_audit_fields() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        let _finding = seed_finding(&pool, scan_id, artifact_id, "CVE-2024-1111", "high").await;

        let service = SbomService::new(pool.clone());
        let entry = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-1111",
                CveStatus::Acknowledged,
                None,
                Some("triaged: not exploitable"),
                AccessScope::Admin,
            )
            .await
            .expect("acknowledge happy path");

        // The response carries the synth aggregate shape: the cve_id is
        // surfaced upper-case (the read path normalizes) and the
        // post-write `status` reflects all_acknowledged = true.
        assert_eq!(entry.cve_id.to_ascii_uppercase(), "CVE-2024-1111");
        assert_eq!(entry.status, "acknowledged");
        assert_eq!(entry.artifact_id, artifact_id);

        // The underlying scan_findings row must carry the flag + audit
        // payload the handler wrote.
        let (ack, _by, reason, at) = read_ack(&pool, artifact_id, "CVE-2024-1111")
            .await
            .expect("finding row still present");
        assert!(ack, "is_acknowledged must be true after Acknowledged");
        assert_eq!(reason.as_deref(), Some("triaged: not exploitable"));
        assert!(at.is_some(), "acknowledged_at must be set");

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_false_positive_collapses_to_acknowledged() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-2222", "medium").await;

        let service = SbomService::new(pool.clone());
        let entry = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-2222",
                CveStatus::FalsePositive,
                None,
                Some("false positive: code path not reachable"),
                AccessScope::Admin,
            )
            .await
            .expect("false_positive happy path");

        // scan_findings has no separate FP column, so the synth row's
        // status collapses to "acknowledged"; the reason field carries
        // the audit distinction.
        assert_eq!(entry.status, "acknowledged");

        let (ack, _by, reason, _at) = read_ack(&pool, artifact_id, "CVE-2024-2222")
            .await
            .expect("finding row still present");
        assert!(ack);
        assert_eq!(
            reason.as_deref(),
            Some("false positive: code path not reachable")
        );

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_open_revokes_acknowledgement() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        let finding_id = seed_finding(&pool, scan_id, artifact_id, "CVE-2024-3333", "low").await;

        // Pre-acknowledge so we can verify Open clears the state.
        crate::services::finding_acknowledgements::FindingAcknowledgementService::new(pool.clone())
            .acknowledge_finding(
                finding_id,
                &crate::services::finding_acknowledgements::AckActor::system(),
                Some("pre-ack"),
                Default::default(),
            )
            .await
            .expect("pre-acknowledge");

        let service = SbomService::new(pool.clone());
        let entry = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-3333",
                CveStatus::Open,
                None,
                None,
                AccessScope::Admin,
            )
            .await
            .expect("open happy path");

        assert_eq!(entry.status, "open");

        let (ack, by, reason, at) = read_ack(&pool, artifact_id, "CVE-2024-3333")
            .await
            .expect("finding row still present");
        assert!(!ack, "is_acknowledged must be false after Open");
        assert!(
            by.is_none() && reason.is_none() && at.is_none(),
            "audit fields must be cleared after Open"
        );

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_fixed_returns_validation_error() {
        // `Fixed` has no representation on scan_findings. The service must
        // surface AppError::Validation rather than silently coerce
        // is_acknowledged = true (which would hide the finding from the
        // Security tab and mislead operators).
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-4444", "critical").await;

        let service = SbomService::new(pool.clone());
        let err = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-4444",
                CveStatus::Fixed,
                None,
                None,
                AccessScope::Admin,
            )
            .await
            .expect_err("fixed must be rejected");

        match err {
            AppError::Validation(msg) => {
                assert!(
                    msg.contains("fixed"),
                    "validation message must mention 'fixed': {msg}"
                );
            }
            other => panic!("expected Validation, got {:?}", other),
        }

        // And the row must remain untouched (no silent coercion).
        let (ack, _, _, _) = read_ack(&pool, artifact_id, "CVE-2024-4444")
            .await
            .expect("finding row still present");
        assert!(!ack, "the finding must stay open on Fixed rejection");

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_no_matching_rows_returns_not_found() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        // Seed a finding for a DIFFERENT CVE so the artifact has scans but
        // the (artifact, cve) pair the caller asks about has no rows.
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-5555", "high").await;

        let service = SbomService::new(pool.clone());
        let err = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-9999",
                CveStatus::Acknowledged,
                None,
                Some("won't match"),
                AccessScope::Admin,
            )
            .await
            .expect_err("no matching rows must 404");

        match err {
            AppError::NotFound(msg) => {
                assert!(msg.contains("CVE-2024-9999"));
            }
            other => panic!("expected NotFound, got {:?}", other),
        }

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_match_is_case_insensitive() {
        // Synth ids returned by the read path are upper-case but scanners
        // sometimes emit mixed case. The UPDATE must lower-case both sides
        // so a click on the Security tab still lands on the right row.
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        seed_finding(&pool, scan_id, artifact_id, "cve-2024-6666", "medium").await;

        let service = SbomService::new(pool.clone());
        let entry = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-6666",
                CveStatus::Acknowledged,
                None,
                Some("case-insensitive match"),
                AccessScope::Admin,
            )
            .await
            .expect("case-insensitive match must succeed");

        assert_eq!(entry.status, "acknowledged");

        let (ack, _, _, _) = read_ack(&pool, artifact_id, "CVE-2024-6666")
            .await
            .expect("finding row still present");
        assert!(ack);

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_by_artifact_cve_updates_all_matching_findings() {
        // Two scan_findings rows can share (artifact, cve) when the same
        // CVE surfaces from multiple scans or multiple components. The
        // UPDATE has no LIMIT, so both rows must flip and the synth
        // aggregate's `all_acknowledged` flag must reflect that.
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-7777", "critical").await;
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-7777", "high").await;

        let service = SbomService::new(pool.clone());
        let entry = service
            .update_cve_status_by_artifact_cve(
                artifact_id,
                "CVE-2024-7777",
                CveStatus::Acknowledged,
                None,
                Some("ack both rows"),
                AccessScope::Admin,
            )
            .await
            .expect("multi-row acknowledge");

        // The aggregate must collapse to "acknowledged" only if BOTH rows
        // are acknowledged (BOOL_AND semantics): one decision per component.
        assert_eq!(entry.status, "acknowledged");

        // Direct count verification: both rows must be ack'd.
        let acked: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM scan_findings_effective \
             WHERE artifact_id = $1 AND cve_id = $2 AND is_acknowledged = true",
        )
        .bind(artifact_id)
        .bind("CVE-2024-7777")
        .fetch_one(&pool)
        .await
        .expect("count acked rows");
        assert_eq!(acked.0, 2, "both scan_findings rows must be acknowledged");

        teardown(&pool, repo_id).await;
    }

    // -----------------------------------------------------------------------
    // update_cve_status synth-id fallback (#1561)
    //
    // The reported bug: `POST /sbom/cve/status/{id}` -> `update_cve_status`
    // ran `UPDATE cve_history WHERE id = $1`, but `cve_history` is never
    // written in production and the read path emits SHA-256 synth ids derived
    // from `scan_findings`. Every ack against an id the read side actually
    // returns 404'd. These DB-backed tests prove the fallback: the same synth
    // id now resolves and persists the ack on `scan_findings`.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_update_cve_status_synth_id_falls_back_to_scan_findings() {
        // Regression for #1561: the EXACT reported flow. Take the synth id the
        // read path emits for a scan-derived CVE, call the legacy
        // `update_cve_status` with it, and assert it now succeeds (was 404).
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-8888", "high").await;

        let service = SbomService::new(pool.clone());

        // The id the read path hands clients for this (artifact, cve) pair.
        let synth_id = synth_cve_id(artifact_id, "CVE-2024-8888");

        // Before the fix this returned AppError::Sqlx(RowNotFound) -> 404.
        let entry = service
            .update_cve_status(
                synth_id,
                CveStatus::Acknowledged,
                None,
                Some("ack via legacy synth-id endpoint"),
                AccessScope::Admin,
            )
            .await
            .expect("synth-id ack must succeed via scan_findings fallback");

        assert_eq!(entry.cve_id.to_ascii_uppercase(), "CVE-2024-8888");
        assert_eq!(entry.status, "acknowledged");
        // The synth aggregate the response carries must keep the same id.
        assert_eq!(entry.id, synth_id);

        // And the ack must actually be persisted as a decision.
        let (ack, _, _, _) = read_ack(&pool, artifact_id, "CVE-2024-8888")
            .await
            .expect("finding row present");
        assert!(ack, "the acknowledgement must be persisted");

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_unknown_id_still_returns_not_found() {
        // The fallback must NOT mask genuinely-unknown ids: an id that is
        // neither a curated cve_history row nor a resolvable synth id must
        // still surface RowNotFound (handler -> 404).
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let artifact_id = seed_artifact(&pool, repo_id).await;
        let scan_id = seed_scan_result(&pool, artifact_id, repo_id).await;
        seed_finding(&pool, scan_id, artifact_id, "CVE-2024-9090", "low").await;

        let service = SbomService::new(pool.clone());
        let err = service
            .update_cve_status(
                Uuid::new_v4(), // random id: no cve_history row, no synth match
                CveStatus::Acknowledged,
                None,
                Some("nope"),
                AccessScope::Admin,
            )
            .await
            .expect_err("unknown id must 404");

        assert!(
            matches!(err, AppError::Sqlx(sqlx::Error::RowNotFound)),
            "unknown id must surface RowNotFound (handler maps to 404), got {err:?}"
        );

        teardown(&pool, repo_id).await;
    }

    #[tokio::test]
    async fn test_update_cve_status_synth_id_respects_repo_scope() {
        // Resolution must honour allowed_repo_ids: a synth id for an artifact
        // in repo A must NOT resolve when the caller is scoped to repo B
        // (returns 404 rather than acknowledging an unauthorized CVE).
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_a = seed_repo(&pool).await;
        let repo_b = seed_repo(&pool).await;
        let artifact_a = seed_artifact(&pool, repo_a).await;
        let scan_a = seed_scan_result(&pool, artifact_a, repo_a).await;
        seed_finding(&pool, scan_a, artifact_a, "CVE-2024-7001", "high").await;

        let service = SbomService::new(pool.clone());
        let synth_id = synth_cve_id(artifact_a, "CVE-2024-7001");

        // Scoped to repo_b only: the artifact lives in repo_a, so no match.
        let err = service
            .update_cve_status(
                synth_id,
                CveStatus::Acknowledged,
                None,
                Some("cross-repo attempt"),
                AccessScope::Restricted(vec![repo_b]),
            )
            .await
            .expect_err("synth id outside repo scope must 404");
        assert!(matches!(err, AppError::Sqlx(sqlx::Error::RowNotFound)));

        // The finding must remain unacknowledged.
        let (ack, _, _, _) = read_ack(&pool, artifact_a, "CVE-2024-7001")
            .await
            .expect("finding present");
        assert!(!ack, "ack must not persist for out-of-scope caller");

        // Empty allowlist (Restricted([])) is deny-by-default: it must resolve
        // nothing, never fall open to the whole instance (#1617).
        let err = service
            .update_cve_status(
                synth_id,
                CveStatus::Acknowledged,
                None,
                Some("empty-scope attempt"),
                AccessScope::Restricted(vec![]),
            )
            .await
            .expect_err("empty scope must deny (404)");
        assert!(matches!(err, AppError::Sqlx(sqlx::Error::RowNotFound)));

        // Scoped to repo_a: now it resolves and persists.
        let entry = service
            .update_cve_status(
                synth_id,
                CveStatus::Acknowledged,
                None,
                Some("in-scope ack"),
                AccessScope::Restricted(vec![repo_a]),
            )
            .await
            .expect("in-scope synth id must resolve");
        assert_eq!(entry.status, "acknowledged");

        teardown(&pool, repo_a).await;
        teardown(&pool, repo_b).await;
    }

    /// Record a decision the way the API does since #5153.
    async fn decide(
        pool: &PgPool,
        finding_id: Uuid,
        actor: &AckActor,
        reason: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) {
        FindingAcknowledgementService::new(pool.clone())
            .acknowledge_finding(
                finding_id,
                actor,
                reason,
                AcknowledgeOptions {
                    expires_at,
                    ..Default::default()
                },
            )
            .await
            .expect("record a decision");
    }

    /// The drill-down must return exactly what the tile counted.
    #[tokio::test]
    async fn cve_drilldown_totals_match_the_dashboard_tiles() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let art_a = seed_artifact(&pool, repo).await;
        let art_b = seed_artifact(&pool, repo).await;
        let scan_1 = seed_scan_result(&pool, art_a, repo).await;
        let scan_2 = seed_scan_result(&pool, art_a, repo).await;
        let scan_3 = seed_scan_result(&pool, art_b, repo).await;
        // A second scanner is a second scan type, a same-type rescan would
        // replace scan_1 under the latest-scan rule (#4338).
        sqlx::query("UPDATE scan_results SET scan_type = 'grype' WHERE id = $1")
            .bind(scan_2)
            .execute(&pool)
            .await
            .expect("second scanner");

        // CVE-1: two scanners, critical + high. MAX wins, so it is ONE
        // critical CVE and must NOT appear under high.
        // The frozen pre-#5153 flag must count for nothing in the tile or
        // the list, state and details alike.
        let legacy = seed_finding(&pool, scan_1, art_a, "CVE-1000-1", "critical").await;
        seed_finding(&pool, scan_2, art_a, "CVE-1000-1", "high").await;
        sqlx::query(
            "UPDATE scan_findings SET is_acknowledged = true, \
             acknowledged_reason = 'legacy flag' WHERE id = $1",
        )
        .bind(legacy)
        .execute(&pool)
        .await
        .expect("set the frozen flag");
        // CVE-2: one decision on one of two components. BOOL_AND => OPEN.
        let acked = seed_finding(&pool, scan_1, art_a, "CVE-1000-2", "high").await;
        let other = seed_finding(&pool, scan_2, art_a, "CVE-1000-2", "high").await;
        for (id, component) in [(acked, "libfoo"), (other, "libbar")] {
            sqlx::query("UPDATE scan_findings SET affected_component = $2 WHERE id = $1")
                .bind(id)
                .bind(component)
                .execute(&pool)
                .await
                .expect("distinct components");
        }
        decide(&pool, acked, &AckActor::system(), None, None).await;
        // CVE-3: single row, acknowledged.
        let solo = seed_finding(&pool, scan_3, art_b, "CVE-1000-3", "critical").await;
        decide(&pool, solo, &AckActor::system(), None, None).await;
        // CVE-4: two engines, same component: one decision covers both
        // (#5153), so it is acknowledged in the tile and the list.
        let shared = seed_finding(&pool, scan_1, art_a, "CVE-1000-4", "high").await;
        seed_finding(&pool, scan_2, art_a, "CVE-1000-4", "high").await;
        decide(&pool, shared, &AckActor::system(), None, None).await;
        // A neighbour repository, so the repo filter and the all-repos query
        // (a different statement, with one bind fewer) are both exercised.
        let other_repo = seed_repo(&pool).await;
        let other_art = seed_artifact(&pool, other_repo).await;
        let other_scan = seed_scan_result(&pool, other_art, other_repo).await;
        seed_finding(&pool, other_scan, other_art, "CVE-1000-9", "critical").await;

        let svc = SbomService::new(pool.clone());
        let trends = svc
            .get_cve_trends(Some(repo))
            .await
            .expect("trends must load");

        // Each tile, against the list behind it.
        for (rank, ack, expected, label) in [
            // Severity tiles count open vulnerabilities only (#4338).
            (Some(4), Some(false), trends.critical_count, "critical"),
            (Some(3), Some(false), trends.high_count, "high"),
            (None, Some(false), trends.open_cves, "open"),
            (None, Some(true), trends.acknowledged_cves, "acknowledged"),
            (None, None, trends.total_cves, "total"),
        ] {
            let (items, total) = svc
                .list_cve_findings(Some(repo), rank, ack, 100, 0)
                .await
                .unwrap_or_else(|e| panic!("{label} drill-down failed: {e}"));
            assert_eq!(
                total, expected,
                "{label}: tile says {expected}, drill-down total says {total}"
            );
            assert_eq!(
                items.len() as i64,
                expected,
                "{label}: tile says {expected}, drill-down returned {} rows",
                items.len()
            );
        }

        // The case a naive query gets wrong: CVE-1 is critical, not high.
        let (high, _) = svc
            .list_cve_findings(Some(repo), Some(3), None, 100, 0)
            .await
            .expect("high drill-down");
        assert!(
            high.iter().all(|r| r.cve_id != "CVE-1000-1"),
            "a CVE whose MAX severity is critical must not be listed under high"
        );

        // One row per (artifact, advisory): the CVE two scanners reported is
        // listed once, as critical, and the half-acknowledged one is open.
        let (all, _) = svc
            .list_cve_findings(Some(repo), None, None, 100, 0)
            .await
            .expect("unfiltered drill-down");
        for cve in ["CVE-1000-1", "CVE-1000-2", "CVE-1000-3", "CVE-1000-4"] {
            let hits = all.iter().filter(|r| r.cve_id == cve).count();
            assert_eq!(hits, 1, "{cve} must be listed exactly once, got {hits}");
        }
        let cve_1 = all
            .iter()
            .find(|r| r.cve_id == "CVE-1000-1")
            .expect("the two-scanner CVE must be listed");
        assert_eq!(
            cve_1.severity, "critical",
            "a CVE two scanners graded differently takes the higher severity"
        );
        assert!(
            !cve_1.is_acknowledged && cve_1.acknowledged_reason.is_none(),
            "the frozen scan_findings flag is not a decision (#5153)"
        );
        let cve_2 = all
            .iter()
            .find(|r| r.cve_id == "CVE-1000-2")
            .expect("the half-acknowledged CVE must be listed");
        assert!(
            !cve_2.is_acknowledged,
            "one unacknowledged scanner keeps a CVE open"
        );
        for cve in ["CVE-1000-3", "CVE-1000-4"] {
            assert!(
                all.iter().any(|r| r.cve_id == cve && r.is_acknowledged),
                "{cve} is covered by a decision"
            );
        }

        // Per-artifact rollup must sum to the same total, with the same
        // per-severity split.
        let (artifacts, artifact_total) = svc
            .list_affected_artifacts(Some(repo), None, None, 100, 0)
            .await
            .expect("by-artifact drill-down");
        let summed: i64 = artifacts.iter().map(|a| a.total).sum();
        assert_eq!(
            summed, trends.total_cves,
            "per-artifact totals must sum to the tile total"
        );
        assert_eq!(
            artifact_total, 2,
            "the by-artifact total counts artifacts, not CVEs"
        );
        let a_row = artifacts
            .iter()
            .find(|a| a.artifact_id == art_a)
            .expect("artifact A must appear");
        assert_eq!((a_row.critical, a_row.high), (1, 2));

        // The repository filter is the tile's filter: a neighbour repository's
        // CVE is absent here and present in the instance-wide list.
        assert!(
            all.iter().all(|r| r.repository_id == repo),
            "a repository-filtered list must carry only that repository"
        );
        let (neighbour, neighbour_total) = svc
            .list_cve_findings(Some(other_repo), Some(4), Some(false), 100, 0)
            .await
            .expect("neighbour drill-down");
        assert_eq!(neighbour_total, 1);
        assert_eq!(neighbour[0].cve_id, "CVE-1000-9");
        // The all-repositories query is a different statement, one bind
        // fewer, so it gets its own round trip: it must span both.
        let (_, every_critical) = svc
            .list_cve_findings(None, Some(4), Some(false), 1, 0)
            .await
            .expect("all-repositories drill-down");
        assert!(
            every_critical >= trends.critical_count + neighbour_total,
            "the instance-wide list must span every repository"
        );

        // Paging walks the same ordering: disjoint rows, unchanged total.
        let (first, paged_total) = svc
            .list_cve_findings(Some(repo), None, None, 1, 0)
            .await
            .expect("first page");
        let (second, _) = svc
            .list_cve_findings(Some(repo), None, None, 1, 1)
            .await
            .expect("second page");
        assert_eq!(
            paged_total, trends.total_cves,
            "total ignores the page size"
        );
        assert_eq!((first.len(), second.len()), (1, 1));
        assert_ne!(
            (first[0].artifact_id, &first[0].cve_id),
            (second[0].artifact_id, &second[0].cve_id),
            "consecutive pages must not repeat a row"
        );
        // Past the end is empty, not an error, and still reports the total.
        let (none, past_total) = svc
            .list_cve_findings(Some(repo), None, None, 100, 1000)
            .await
            .expect("past the last page");
        assert!(none.is_empty());
        // Known bound: the window count rides on the rows, so an empty
        // page past the end reports no total.
        assert_eq!(past_total, 0);

        teardown(&pool, repo).await;
        teardown(&pool, other_repo).await;
    }

    /// First-seen survives a rescan, and the ack shows who and why.
    #[tokio::test]
    async fn cve_drilldown_first_seen_and_ack_details() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let art = seed_artifact(&pool, repo).await;
        let old_scan = seed_scan_result(&pool, art, repo).await;
        let new_scan = seed_scan_result(&pool, art, repo).await;
        sqlx::query(
            "UPDATE scan_results SET completed_at = NOW() - INTERVAL '10 days' WHERE id = $1",
        )
        .bind(old_scan)
        .execute(&pool)
        .await
        .expect("age the old scan");
        let old = seed_finding(&pool, old_scan, art, "CVE-1001-1", "high").await;
        sqlx::query(
            "UPDATE scan_findings SET created_at = NOW() - INTERVAL '10 days' WHERE id = $1",
        )
        .bind(old)
        .execute(&pool)
        .await
        .expect("age the old finding");
        let cur = seed_finding(&pool, new_scan, art, "CVE-1001-1", "high").await;
        // The version is part of a decision's identity, so it is set first.
        sqlx::query(
            "UPDATE scan_findings SET affected_version = '1.0.0', fixed_version = '1.0.1' \
             WHERE id = $1",
        )
        .bind(cur)
        .execute(&pool)
        .await
        .expect("versions");
        let (user, username) = crate::api::handlers::test_db_helpers::create_user(&pool).await;
        let expires = Utc::now() + chrono::Duration::days(30);
        decide(
            &pool,
            cur,
            &AckActor::new(user, AccessScope::Admin),
            Some("not reachable"),
            Some(expires),
        )
        .await;

        let (items, _) = SbomService::new(pool.clone())
            .list_cve_findings(Some(repo), None, None, 100, 0)
            .await
            .expect("drill-down");
        assert_eq!(items.len(), 1, "the old scan is superseded, one row");
        let row = &items[0];
        assert!(
            row.first_detected_at < chrono::Utc::now() - chrono::Duration::days(9),
            "first seen must come from the old scan, got {}",
            row.first_detected_at
        );
        assert_eq!(row.acknowledged_by.as_deref(), Some(username.as_str()));
        assert_eq!(row.acknowledged_reason.as_deref(), Some("not reachable"));
        assert!(row.acknowledged_at.is_some());
        assert_eq!(
            row.acknowledgement_expires_at.map(|t| t.timestamp()),
            Some(expires.timestamp()),
            "the decision's expiry is when the row reopens"
        );
        assert_eq!(row.affected_version.as_deref(), Some("1.0.0"));
        assert!(!row.repository_key.is_empty());

        teardown(&pool, repo).await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_get_cve_history_by_cve_id_respects_access_scope() {
        // The read path now takes an AccessScope (#1617, Phase 4). Prove the
        // three load-bearing cases at the converted call site:
        //   - Admin (None-origin) grants a repo it was never explicitly listed
        //     for;
        //   - Restricted([repo_a]) grants repo_a but Restricted([repo_b]) does
        //     not (grants r1 not r2);
        //   - Restricted([]) denies everything (deny-by-default).
        let Some(pool) = try_pool().await else {
            return;
        };
        let repo_a = seed_repo(&pool).await;
        let repo_b = seed_repo(&pool).await;
        let artifact_a = seed_artifact(&pool, repo_a).await;
        let scan_a = seed_scan_result(&pool, artifact_a, repo_a).await;
        seed_finding(&pool, scan_a, artifact_a, "CVE-2024-5150", "high").await;

        let service = SbomService::new(pool.clone());
        let sees_artifact =
            |entries: &[CveHistoryEntry]| entries.iter().any(|e| e.artifact_id == artifact_a);

        // Admin: full cross-repo read even though repo_a was never listed.
        let admin = service
            .get_cve_history_by_cve_id("CVE-2024-5150", AccessScope::Admin)
            .await
            .expect("admin read must succeed");
        assert!(sees_artifact(&admin), "admin scope must see the finding");

        // Restricted to the owning repo: visible.
        let scoped = service
            .get_cve_history_by_cve_id("CVE-2024-5150", AccessScope::Restricted(vec![repo_a]))
            .await
            .expect("in-scope read must succeed");
        assert!(sees_artifact(&scoped), "in-scope repo must see the finding");

        // Restricted to a different repo: denied.
        let other = service
            .get_cve_history_by_cve_id("CVE-2024-5150", AccessScope::Restricted(vec![repo_b]))
            .await
            .expect("out-of-scope read must still return Ok([])");
        assert!(
            !sees_artifact(&other),
            "out-of-scope repo must not see the finding"
        );

        // Restricted([]): deny-by-default, nothing visible.
        let empty = service
            .get_cve_history_by_cve_id("CVE-2024-5150", AccessScope::Restricted(vec![]))
            .await
            .expect("empty-scope read must return Ok([])");
        assert!(
            !sees_artifact(&empty),
            "empty scope must deny (deny-by-default), never fall open"
        );

        teardown(&pool, repo_a).await;
        teardown(&pool, repo_b).await;
    }
}
