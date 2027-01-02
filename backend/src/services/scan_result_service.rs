//! Service for managing scan results and findings.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::security::{
    DashboardSummary, Grade, GradeStatus, RawFinding, RawPackage, RepoSecurityScore, ScanFinding,
    ScanResult, ScoreCoverage, Severity, UncatalogedPolicy, VulnDbProvenance,
};
use crate::services::audit_service::{AuditAction, AuditEntry, ResourceType};

/// Default cap on rows the stuck-scan janitor reaps in a single tick.
/// Bounds memory for the `UPDATE ... RETURNING` payload and the audit-
/// emission batch so a post-upgrade backlog drains across successive
/// ticks rather than in one large batch. A long-stuck backlog on a
/// normally-healthy install is small; this only matters for pathological
/// cases (deploy after a long outage). Operators with very large backlogs
/// can tune via the `STUCK_SCAN_REAP_LIMIT` env var
/// (see [`crate::config::Config::stuck_scan_reap_limit`]).
pub const STUCK_SCAN_REAP_LIMIT_DEFAULT: i64 = 1000;

/// Clamp bounds for `STUCK_SCAN_REAP_LIMIT`. Lower bound 1 keeps the
/// janitor functional (zero would always reap nothing and silently
/// disable it); upper bound 10_000 caps single-tick memory and audit
/// fan-out so a misconfigured value cannot lock the pool for minutes.
pub const STUCK_SCAN_REAP_LIMIT_MIN: i64 = 1;
pub const STUCK_SCAN_REAP_LIMIT_MAX: i64 = 10_000;

/// Clamp `STUCK_SCAN_REAP_LIMIT` to `[1, 10_000]`. Out-of-range values
/// log a warning and saturate at the nearest bound rather than being
/// rejected, so a typo in operator config does not crash startup.
pub fn clamp_stuck_scan_reap_limit(value: i64) -> i64 {
    if value < STUCK_SCAN_REAP_LIMIT_MIN {
        tracing::warn!(
            value,
            floor = STUCK_SCAN_REAP_LIMIT_MIN,
            "STUCK_SCAN_REAP_LIMIT below floor; clamping to floor"
        );
        STUCK_SCAN_REAP_LIMIT_MIN
    } else if value > STUCK_SCAN_REAP_LIMIT_MAX {
        tracing::warn!(
            value,
            ceiling = STUCK_SCAN_REAP_LIMIT_MAX,
            "STUCK_SCAN_REAP_LIMIT above ceiling; clamping to ceiling"
        );
        STUCK_SCAN_REAP_LIMIT_MAX
    } else {
        value
    }
}

/// System-actor label written to `audit_log.details.actor` for janitor-
/// initiated reap entries. Static so it goes through
/// [`crate::services::audit_service::AuditEntry::system_actor`] rather
/// than the user-input `details(...)` path.
const STUCK_SCAN_AUDIT_ACTOR: &str = "system:stuck_scan_janitor";

/// Stable 32-bit hash of a scan_type string, used as the second key of the
/// per-`(artifact_id, scan_type)` advisory lock in
/// [`ScanResultService::prepare_scan_placeholder`] (#1935). Deterministic
/// across processes (FNV-1a, not `DefaultHasher` which is randomized), so
/// concurrent backend replicas hash the same scan_type to the same key.
pub(crate) fn stable_lock_key(scan_type: &str) -> i32 {
    // 32-bit FNV-1a.
    let mut hash: u32 = 0x811c_9dc5;
    for byte in scan_type.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash as i32
}

/// Attempts [`ScanResultService::recalculate_score`] makes, while it holds
/// the repository's lock, before it returns a serialization failure (#5006).
/// Waiting for the lock is not an attempt (#5891).
const SCORE_RECALC_MAX_ATTEMPTS: u32 = 8;

/// A pooled connection that holds (or may hold) a repository's session-level
/// score lock (#5891). Dropped without [`Self::release`] (an error at unlock,
/// a panic, or the caller's future cancelled mid-recalculation), it closes the
/// connection instead of returning it to the pool, so the server releases the
/// lock and no later recalculation of the repository waits on it forever.
struct ScoreRecalcLock {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
}

impl ScoreRecalcLock {
    /// The lock is released; return the connection to the pool.
    fn release(&mut self) {
        self.conn.take();
    }
}

impl Drop for ScoreRecalcLock {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            conn.close_on_drop();
        }
    }
}

/// Advisory-lock key text serializing score recalculations per repository
/// (#5006). Hashed server-side with `hashtextextended(..., 0)`; the
/// `repo-security-score:` namespace keeps it apart from the other text-keyed
/// advisory locks.
fn score_recalc_lock_key(repository_id: Uuid) -> String {
    format!("repo-security-score:{repository_id}")
}

/// Per-repository turn for score recalculations inside this process (#6315).
/// Taken before a pool connection is acquired, so the waiters of one
/// repository queue here instead of each holding a pooled connection idle in
/// `pg_advisory_lock`. The advisory lock still orders recalculations across
/// replicas. An entry evicted while held only lets a second waiter through to
/// the advisory lock, which keeps the ordering
static SCORE_RECALC_TURNS: std::sync::LazyLock<
    moka::future::Cache<Uuid, std::sync::Arc<tokio::sync::Mutex<()>>>,
> = std::sync::LazyLock::new(|| {
    moka::future::Cache::builder()
        .max_capacity(10_000)
        .time_to_idle(Duration::from_secs(10 * 60))
        .build()
});

async fn score_recalc_turn(repository_id: Uuid) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    SCORE_RECALC_TURNS
        .get_with(repository_id, async { Default::default() })
        .await
}

/// Whether a failed score recalculation lost a race with a concurrent writer
/// and is safe to run again: a serialization failure (`40001`) or a deadlock
/// (`40P01`). The recalculation commits atomically, so a retry never leaves a
/// partial row. The stringified form is matched too, for statements whose
/// error is flattened to `AppError::Database`.
fn is_score_recalc_conflict(err: &AppError) -> bool {
    match err {
        AppError::Sqlx(e) => matches!(
            e.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("40001" | "40P01")
        ),
        AppError::Database(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("could not serialize access") || lower.contains("deadlock detected")
        }
        _ => false,
    }
}

/// Fold a 128-bit artifact UUID down to a single 32-bit key, used as the
/// first key of the per-`(artifact_id, scan_type)` advisory lock in
/// [`ScanResultService::prepare_scan_placeholder`] (#1935).
///
/// The two-argument Postgres advisory-lock functions
/// (`pg_advisory_xact_lock(key1 int4, key2 int4)`) take two 32-bit keys;
/// there is no `(int8, int8)` overload. We XOR-fold the UUID's four 32-bit
/// lanes so the whole identifier contributes to the key and the result is
/// deterministic across processes (so concurrent backend replicas lock the
/// same artifact to the same key).
pub(crate) fn fold_uuid_to_lock_key(id: Uuid) -> i32 {
    let bits = id.as_u128();
    let folded =
        (bits as u32) ^ ((bits >> 32) as u32) ^ ((bits >> 64) as u32) ^ ((bits >> 96) as u32);
    folded as i32
}

/// Postgres advisory-lock key for the stuck-scan janitor (PR #1212 audit,
/// finding H3). The janitor takes `pg_try_advisory_lock(STUCK_SCAN_LOCK_ID)`
/// for the duration of one sweep so only one replica fires per tick;
/// other replicas skip cleanly.
///
/// The integer is chosen from a project-internal block (9000-9099) so it
/// will not collide with application-level advisory locks. Document new
/// scheduler locks in this block. Lock IDs in use:
///
///   * 9001 — stuck-scan janitor (`cleanup_stuck_scans`)
///   * 9002 — lifecycle policy execution
///   * 9003 — storage garbage collection
///   * 9004 — webhook delivery retry sweep
///   * 9005 — chunked-upload session cleanup
///   * 9006 — download-ticket cleanup
///   * 9007 — refresh-token jti cleanup
///   * 9008 — sync policy re-evaluation
///   * 9009 — curation upstream sync
pub const STUCK_SCAN_LOCK_ID: i64 = 9001;

/// Inventory persistence outcome for a scan_result row (#1157, #1188-R1).
///
/// Values mirror the CHECK constraint on `scan_results.inventory_status`
/// (migration 087). Encoding the closed set as an enum at the boundary
/// prevents typos (e.g. `"Partial"` vs `"partial"`) from reaching the DB
/// and surfacing as a generic constraint-violation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryStatus {
    Complete,
    Partial,
    Failed,
}

impl InventoryStatus {
    pub fn as_db_str(self) -> &'static str {
        match self {
            InventoryStatus::Complete => "complete",
            InventoryStatus::Partial => "partial",
            InventoryStatus::Failed => "failed",
        }
    }
}

// ---------------------------------------------------------------------------
// Pure helper functions (no DB, testable in isolation)
// ---------------------------------------------------------------------------

/// A finding count as `i32`: one past `i32::MAX` stays there, so a very large
/// count is never scored as a small or negative one.
pub(crate) fn count_as_i32(count: i64) -> i32 {
    i32::try_from(count).unwrap_or(i32::MAX)
}

/// Compute a security score from severity counts using the penalty weight model.
///
/// Returns `(score, grade)` where score is clamped to `[0, 100]`.
pub(crate) fn compute_security_score(
    critical: i32,
    high: i32,
    medium: i32,
    low: i32,
) -> (i32, Grade) {
    // `ak_gates::bounds::security_score`: the weights of
    // `Severity::penalty_weight`, summed without overflow.
    let score = ak_gates::bounds::security_score(critical, high, medium, low);
    let grade = Grade::from_score(score);
    (score, grade)
}

/// Convert a `Severity` enum value into the string that gets stored in the DB.
pub(crate) fn severity_to_db_string(severity: Severity) -> String {
    serde_json::to_value(severity)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_else(|| "info".to_string())
}

/// Extract the six severity-count columns from a `ScanResult` in the order
/// they are bound to the `convert_to_reused` UPDATE statement.
///
/// Pulled out of `convert_to_reused` so the count-projection from the source
/// scan can be unit-tested without a live database. Order is
/// `(findings, critical, high, medium, low, info)` and matches the SQL
/// parameter binding `($2, $3, $4, $5, $6, $7)`.
pub(crate) fn target_counts_from_source(source: &ScanResult) -> (i32, i32, i32, i32, i32, i32) {
    (
        source.findings_count,
        source.critical_count,
        source.high_count,
        source.medium_count,
        source.low_count,
        source.info_count,
    )
}

/// Whether the no-op rollback branch of `convert_to_reused` should fire.
///
/// The UPDATE in `convert_to_reused` is guarded by `WHERE status = 'running'`.
/// When the row is already in a terminal state (or another caller raced
/// ahead), the UPDATE matches zero rows and `fetch_optional` returns `None`.
/// In that case the caller rolls back the (no-op) transaction and returns
/// the current row instead of inserting duplicate findings.
///
/// This helper exists so the branch decision can be unit-tested without a
/// live database; the caller maps the boolean to the actual rollback path.
pub(crate) fn convert_should_noop(updated_row_present: bool) -> bool {
    !updated_row_present
}

/// Dedupe a slice of `RawPackage` by `(name, version)` so a single UNNEST
/// INSERT does not land two rows that collide on the
/// `(scan_result_id, name, COALESCE(version, ''))` unique index (#1158).
///
/// Postgres rejects `ON CONFLICT DO UPDATE` if the same target row is
/// affected twice within one statement (`command cannot affect row a
/// second time`), and the per-row insert path used to paper over this by
/// running each INSERT in its own statement. With a batched UNNEST the
/// dedup has to happen Rust-side. The merge rule mirrors the SQL
/// `DO UPDATE ... COALESCE(scan_packages.col, EXCLUDED.col)`: the first
/// payload wins on every column, except where a later payload supplies a
/// non-null value for a column the first payload left as None. This
/// preserves the "more specific wins" behaviour without inventing an
/// ordering rule.
///
/// Pulled out of `create_packages` so the merge semantics can be
/// unit-tested without a live database.
pub(crate) fn merge_packages_for_batch(packages: &[RawPackage]) -> Vec<RawPackage> {
    use std::collections::HashMap;
    // (name, version_for_dedup) -> index into the output Vec. The
    // dedup key matches the SQL unique index: COALESCE(version, '').
    let mut index: HashMap<(&str, &str), usize> = HashMap::new();
    let mut out: Vec<RawPackage> = Vec::with_capacity(packages.len());
    for pkg in packages {
        let key = (pkg.name.as_str(), pkg.version.as_deref().unwrap_or(""));
        match index.get(&key) {
            Some(&idx) => {
                let existing = &mut out[idx];
                // COALESCE first non-null wins on each optional column.
                if existing.purl.is_none() {
                    existing.purl = pkg.purl.clone();
                }
                if existing.license.is_none() {
                    existing.license = pkg.license.clone();
                }
                if existing.source_target.is_none() {
                    existing.source_target = pkg.source_target.clone();
                }
            }
            None => {
                index.insert(key, out.len());
                out.push(pkg.clone());
            }
        }
    }
    out
}

/// One proxied `vulnerable` verdict paired with the scan settings of a
/// repository that serves it (#4380).
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ProxyBlockCandidate {
    pub checksum_sha256: String,
    /// The serving repository's `repository_format` label; only a format
    /// whose proxy path runs the gate can block (#4582).
    pub format: String,
    pub max_severity: Option<String>,
    pub proxy_scan_action: String,
    pub block_on_policy_violation: bool,
    pub severity_threshold: String,
}

/// Count the distinct digests that at least one repository's proxy scan gate
/// refuses (#4380). Uses the gate's own severity rule
/// ([`proxy_severity_gate_for_row`](crate::services::scan_config_service::proxy_severity_gate_for_row)),
/// so record-only repositories and verdicts below an opted-in threshold are
/// not counted as blocked, and the handlers' own format predicate
/// ([`format_key_enforces_scan_on_proxy`](crate::formats::format_key_enforces_scan_on_proxy)),
/// so a verdict on a format that stores `scan_on_proxy` but serves its
/// proxied bytes unscanned is not counted either (#4582).
pub(crate) fn count_blocked_proxy_digests(rows: &[ProxyBlockCandidate]) -> i64 {
    let blocked: std::collections::HashSet<&str> = rows
        .iter()
        .filter(|r| {
            proxy_gate_refuses(
                &r.format,
                r.block_on_policy_violation,
                &r.severity_threshold,
                &r.proxy_scan_action,
                r.max_severity.as_deref(),
            )
        })
        .map(|r| r.checksum_sha256.as_str())
        .collect();
    blocked.len() as i64
}

/// Whether a repository's proxy scan gate refuses a stored `vulnerable`
/// verdict: the format's proxy path runs the gate (#4582), and the
/// repository's severity gate blocks the verdict's highest severity
/// (record-only never does, a verdict below an opted-in threshold serves).
/// The one predicate the dashboard count and the blocked listings share
/// (#4380, #4510, #4777), so they cannot disagree with each other or with the
/// gate.
pub(crate) fn proxy_gate_refuses(
    format: &str,
    block_on_policy_violation: bool,
    severity_threshold: &str,
    proxy_scan_action: &str,
    max_severity: Option<&str>,
) -> bool {
    crate::formats::format_key_enforces_scan_on_proxy(format)
        && crate::services::scan_config_service::proxy_severity_gate_for_row(
            block_on_policy_violation,
            severity_threshold,
            proxy_scan_action,
        )
        .decide_stored(max_severity)
            == crate::services::proxy_scan_service::SeverityDecision::Blocks
}

/// Whether a repository's proxy scan gate would refuse a stored `vulnerable`
/// verdict if it enforced (#5232), whatever its current action:
/// [`proxy_gate_refuses`] itself, asked with an enforcing action, so a preview
/// and the gate cannot grade a verdict differently. `fail_open` and
/// `fail_closed` grade a stored `vulnerable` verdict alike; they differ only
/// where there is no verdict to grade ([`ProxyNoVerdictCounts`]).
pub(crate) fn proxy_gate_would_refuse(
    format: &str,
    block_on_policy_violation: bool,
    severity_threshold: &str,
    max_severity: Option<&str>,
) -> bool {
    proxy_gate_refuses(
        format,
        block_on_policy_violation,
        severity_threshold,
        crate::services::proxy_scan_service::ProxyScanAction::FailClosed.as_db_str(),
        max_severity,
    )
}

/// Count the distinct digests at least one repository's proxy scan gate would
/// refuse if it enforced (#5232): [`count_blocked_proxy_digests`] plus what
/// `record_only` repositories record and serve.
pub(crate) fn count_would_block_proxy_digests(rows: &[ProxyBlockCandidate]) -> i64 {
    let would_block: std::collections::HashSet<&str> = rows
        .iter()
        .filter(|r| {
            proxy_gate_would_refuse(
                &r.format,
                r.block_on_policy_violation,
                &r.severity_threshold,
                r.max_severity.as_deref(),
            )
        })
        .map(|r| r.checksum_sha256.as_str())
        .collect();
    would_block.len() as i64
}

/// Cached digests of gate-running repositories that a `would_block` preview
/// does not list, because the gate has no verdict it would act on (#5232):
/// `fail_closed` scans them inline on the next pull, then serves, refuses, or
/// answers `423` if the scan is inconclusive; `fail_open` and `record_only`
/// serve them. Same catalog as the `proxy-scans` summary, so cached metadata
/// is left out, and a cached file the format serves without gating it (a
/// Maven POM, a Debian `Release`) is counted there and here.
#[derive(Debug, Default, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ProxyNoVerdictCounts {
    /// No verdict row, or an `error` row, which no current code writes: the
    /// same reading as the `proxy-scans` summary's `not_scanned`.
    pub no_verdict: i64,
    /// A `clean` or `vulnerable` verdict older than the scan TTL.
    pub stale_verdict: i64,
    /// A current `clean` verdict for which
    /// [`clean_verdict_graded_nothing`](crate::services::proxy_scan_service::clean_verdict_graded_nothing)
    /// holds: `fail_closed` does not reuse it.
    pub clean_graded_nothing: i64,
}

/// The `repository_format` labels of the formats that run the proxy gate.
fn proxy_gated_format_labels() -> Vec<&'static str> {
    crate::models::repository::RepositoryFormat::ALL
        .iter()
        .filter(|f| crate::formats::format_enforces_scan_on_proxy(f))
        .map(|f| f.as_key())
        .collect()
}

/// One proxied path whose stored verdict its repository's proxy scan gate
/// currently refuses (#4510, #4777): a `proxy_cache_artifacts` row (or, for
/// OCI, an image manifest the repository references) whose digest has a
/// `vulnerable` verdict newer than the scan TTL that the repository's gate
/// blocks. Verdicts are shared by digest across repositories; a row is only
/// listed where THAT repository's settings refuse it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProxyBlockedEntry {
    pub repository_id: Uuid,
    pub repository_key: String,
    pub repository_format: String,
    /// The cached logical path; for an OCI manifest, `sha256:<digest>`.
    pub path: String,
    pub checksum_sha256: String,
    pub max_severity: Option<String>,
    pub findings_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub scanned_at: chrono::DateTime<chrono::Utc>,
    /// The serving repository's gate settings the row was judged under.
    pub block_on_policy_violation: bool,
    pub severity_threshold: String,
    pub proxy_scan_action: String,
}

/// Where a keyset-paged blocked-proxy listing resumes (#4987): the
/// `(repository key, path, digest)` of the last candidate a page examined,
/// in the listing's own order. The digest makes the key unique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyBlockedKey {
    pub repository_key: String,
    pub path: String,
    pub checksum_sha256: String,
}

impl ProxyBlockedKey {
    fn of(entry: &ProxyBlockedEntry) -> Self {
        Self {
            repository_key: entry.repository_key.clone(),
            path: entry.path.clone(),
            checksum_sha256: entry.checksum_sha256.clone(),
        }
    }
}

/// One keyset page of [`ScanResultService::list_blocked_proxy_entries_page`].
#[derive(Debug, Clone, Default)]
pub struct ProxyBlockedPage {
    pub entries: Vec<ProxyBlockedEntry>,
    /// Where the next page resumes; `None` once the candidates are exhausted.
    pub resume_after: Option<ProxyBlockedKey>,
}

/// Candidates one keyset read fetches (#4987).
const PROXY_BLOCKED_PAGE_BATCH: i64 = 500;

/// Candidates one keyset page examines at most before it returns short with
/// a resume key (#4987), so a page over many vulnerable verdicts the gate
/// does not refuse (record-only repositories, sub-threshold severities) stays
/// bounded.
const PROXY_BLOCKED_PAGE_EXAMINE_BUDGET: usize = 5_000;

/// Upper bound on the candidate rows one blocked-proxy listing reads. The
/// candidates are vulnerable verdicts on cached paths, a small set in
/// practice; the cap only bounds a pathological instance, and is logged.
pub(crate) const PROXY_BLOCKED_CANDIDATE_CAP: i64 = 50_000;

/// Build a DashboardSummary from raw count values.
pub(crate) fn build_dashboard_summary(
    repos_with_scanning: i64,
    total_scans: i64,
    total_findings: i64,
    critical_findings: i64,
    high_findings: i64,
    repos_grade_a: i64,
    repos_grade_f: i64,
) -> DashboardSummary {
    DashboardSummary {
        repos_with_scanning,
        total_scans,
        total_findings,
        critical_findings,
        high_findings,
        policy_violations_blocked: 0,
        proxy_blocked: 0,
        proxy_would_block: 0,
        repos_grade_a,
        repos_grade_f,
        repos_rated: 0,
        repos_incomplete: 0,
        repos_unrated: 0,
    }
}

/// Columns of `repo_security_scores` every [`RepoSecurityScore`] read selects,
/// as a literal for `concat!`. Runtime `query_as` (not the macro) so the
/// #4336 columns need no `.sqlx` regeneration.
macro_rules! score_columns {
    () => {
        "id, repository_id, score, grade, total_findings, \
         critical_count, high_count, medium_count, low_count, acknowledged_count, \
         last_scan_at, has_failed_scan, has_uncataloged_scan, calculated_at, \
         grade_status, rated_grade, artifact_count, scanned_count, cataloged_count, \
         partial_count, failed_count, uncataloged_count, status_calculated_at"
    };
}

/// The grade status and coverage of the repository `artifact_id` lives in
/// (#4994), as quality gates and promotion rules read them: `unrated` when
/// the repository has no score yet.
pub async fn repo_grade_state_of_artifact(
    db: &PgPool,
    artifact_id: Uuid,
) -> Result<crate::models::security::RepoGradeState> {
    const SQL: &str = concat!(
        "SELECT ",
        score_columns!(),
        " FROM repo_security_scores \
          WHERE repository_id = (SELECT repository_id FROM artifacts WHERE id = $1)"
    );
    let row = sqlx::query_as::<_, RepoSecurityScore>(SQL)
        .bind(artifact_id)
        .fetch_optional(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(crate::models::security::RepoGradeState::of(row.as_ref()))
}

/// Where one live artifact stands in its repository's coverage (#4994), by
/// the same per-artifact rule as the `coverage` counts of
/// [`ScanResultService::recalculate_score`]: `failed` if some latest scan
/// failed, else `uncataloged` if some latest completed scan cataloged
/// nothing, else `partial` / `cataloged` when a latest completed scan
/// assessed it, else `unscanned` (no finished scan: none yet, pending,
/// running, or every scanner not applicable; not counted in `scanned`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Failed,
    Uncataloged,
    Partial,
    Cataloged,
    Unscanned,
}

impl CoverageStatus {
    pub const ALL: [CoverageStatus; 5] = [
        CoverageStatus::Failed,
        CoverageStatus::Uncataloged,
        CoverageStatus::Partial,
        CoverageStatus::Cataloged,
        CoverageStatus::Unscanned,
    ];

    /// What the coverage listing returns when the caller names no status:
    /// the artifacts that keep a repository from `rated`.
    pub const NOT_FULLY_ASSESSED: [CoverageStatus; 3] = [
        CoverageStatus::Failed,
        CoverageStatus::Uncataloged,
        CoverageStatus::Partial,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CoverageStatus::Failed => "failed",
            CoverageStatus::Uncataloged => "uncataloged",
            CoverageStatus::Partial => "partial",
            CoverageStatus::Cataloged => "cataloged",
            CoverageStatus::Unscanned => "unscanned",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == value)
    }

    /// Parse a comma-separated `status` filter; `None` or empty gives
    /// [`Self::NOT_FULLY_ASSESSED`]. An unknown value is a 400.
    pub fn parse_filter(raw: Option<&str>) -> Result<Vec<Self>> {
        let mut out = Vec::new();
        for token in raw.unwrap_or("").split(',').map(str::trim) {
            if token.is_empty() {
                continue;
            }
            let status = Self::parse(token).ok_or_else(|| {
                AppError::Validation(format!(
                    "invalid status {token:?}: expected a comma-separated list of \
                     failed, uncataloged, partial, cataloged, unscanned"
                ))
            })?;
            if !out.contains(&status) {
                out.push(status);
            }
        }
        if out.is_empty() {
            out.extend(Self::NOT_FULLY_ASSESSED);
        }
        Ok(out)
    }
}

/// The latest scan of one scanner for one artifact, as the coverage listing
/// reports it (#4994).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CoverageScan {
    pub scan_id: Uuid,
    pub scan_type: String,
    pub status: String,
    pub scan_completeness: Option<String>,
    /// `scan_completeness_reason` for a completed scan, `error_message` for a
    /// failed one.
    pub reason: Option<String>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// One artifact behind a repository's coverage counts (#4994).
#[derive(Debug, Clone)]
pub struct CoverageArtifact {
    pub artifact_id: Uuid,
    pub name: String,
    pub version: Option<String>,
    pub path: String,
    pub coverage_status: CoverageStatus,
    pub scans: Vec<CoverageScan>,
}

/// One page of the coverage listing plus the live count of every status.
#[derive(Debug, Clone, Default)]
pub struct CoverageListing {
    pub counts: std::collections::BTreeMap<&'static str, i64>,
    pub total: i64,
    pub items: Vec<CoverageArtifact>,
}

/// The per-artifact classification of the coverage listing: every live
/// artifact of repository `$1` with its status and latest scans. The window
/// and the per-artifact rule are those of the coverage counts in
/// `recalculate_score_locked`.
macro_rules! coverage_classified_cte {
    () => {
        r#"
WITH latest AS (
    SELECT DISTINCT ON (sr.artifact_id, sr.scan_type)
           sr.artifact_id, sr.id, sr.scan_type, sr.status, sr.scan_completeness,
           sr.scan_completeness_reason, sr.error_message, sr.completed_at
    FROM scan_results sr
    JOIN artifacts a ON a.id = sr.artifact_id
    WHERE a.repository_id = $1
      AND NOT a.is_deleted
    ORDER BY sr.artifact_id, sr.scan_type,
             sr.completed_at DESC NULLS LAST, sr.created_at DESC
),
per_artifact AS (
    SELECT artifact_id,
           bool_or(status = 'failed') AS failed,
           bool_or(status = 'completed'
                   AND scan_completeness = 'not_cataloged') AS uncataloged,
           bool_or(status = 'completed'
                   AND scan_completeness IN ('complete', 'partial')) AS cataloged,
           bool_or(status = 'completed'
                   AND scan_completeness = 'partial') AS partial,
           jsonb_agg(jsonb_build_object(
               'scan_id', id,
               'scan_type', scan_type,
               'status', status,
               'scan_completeness', scan_completeness,
               'reason', CASE WHEN status = 'failed' THEN error_message
                              ELSE scan_completeness_reason END,
               'completed_at', completed_at
           ) ORDER BY scan_type) AS scans
    FROM latest
    GROUP BY artifact_id
),
classified AS (
    SELECT a.id AS artifact_id, a.name, a.version, a.path,
           CASE WHEN pa.failed THEN 'failed'
                WHEN pa.uncataloged THEN 'uncataloged'
                WHEN pa.cataloged AND pa.partial THEN 'partial'
                WHEN pa.cataloged THEN 'cataloged'
                ELSE 'unscanned' END AS coverage_status,
           COALESCE(pa.scans, '[]'::jsonb) AS scans
    FROM artifacts a
    LEFT JOIN per_artifact pa ON pa.artifact_id = a.id
    WHERE a.repository_id = $1
      AND NOT a.is_deleted
)
"#
    };
}

/// List the live artifacts of a repository whose coverage status is in
/// `statuses`, `limit` / `offset` paged by path, with the live count of
/// every status (#4994).
pub async fn list_coverage_artifacts(
    db: &PgPool,
    repository_id: Uuid,
    statuses: &[CoverageStatus],
    limit: i64,
    offset: i64,
) -> Result<CoverageListing> {
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
    const COUNTS_SQL: &str = concat!(
        coverage_classified_cte!(),
        " SELECT coverage_status, COUNT(*) FROM classified GROUP BY coverage_status"
    );
    let rows: Vec<(String, i64)> = sqlx::query_as(COUNTS_SQL)
        .bind(repository_id)
        .fetch_all(db)
        .await
        .map_err(db_err)?;
    let mut listing = CoverageListing::default();
    for status in CoverageStatus::ALL {
        listing.counts.insert(status.as_str(), 0);
    }
    for (status, n) in rows {
        if let Some(s) = CoverageStatus::parse(&status) {
            listing.counts.insert(s.as_str(), n);
            if statuses.contains(&s) {
                listing.total += n;
            }
        }
    }

    let wanted: Vec<&str> = statuses.iter().map(|s| s.as_str()).collect();
    const PAGE_SQL: &str = concat!(
        coverage_classified_cte!(),
        " SELECT artifact_id, name, version, path, coverage_status, scans \
         FROM classified WHERE coverage_status = ANY($2) \
         ORDER BY path, artifact_id LIMIT $3 OFFSET $4"
    );
    #[allow(clippy::type_complexity)]
    let page: Vec<(
        Uuid,
        String,
        Option<String>,
        String,
        String,
        serde_json::Value,
    )> = sqlx::query_as(PAGE_SQL)
        .bind(repository_id)
        .bind(&wanted)
        .bind(limit)
        .bind(offset)
        .fetch_all(db)
        .await
        .map_err(db_err)?;
    listing.items = page
        .into_iter()
        .map(
            |(artifact_id, name, version, path, status, scans)| CoverageArtifact {
                artifact_id,
                name,
                version,
                path,
                coverage_status: CoverageStatus::parse(&status)
                    .unwrap_or(CoverageStatus::Unscanned),
                scans: serde_json::from_value(scans).unwrap_or_default(),
            },
        )
        .collect();
    Ok(listing)
}

/// The grade letter 1.11 replicas read from `repo_security_scores.grade`
/// (#4336 keeps writing it unchanged): the score's letter, floored to F while
/// a failed scan (#2167) or a floor-qualifying uncataloged artifact (#4036,
/// #4154) is unsuperseded. 1.12 reads `grade_status` and `rated_grade`
/// instead and never shows the floor.
pub(crate) fn legacy_grade_letter(
    grade: Grade,
    has_failed_scan: bool,
    uncataloged_floors: bool,
) -> char {
    if has_failed_scan || uncataloged_floors {
        'F'
    } else {
        grade.as_char()
    }
}

/// The repository status stored in `grade_status` (#4336): the coverage's
/// status, except that a repository is never `unrated` (no letter) while
/// something in it was assessed. An artifact one scanner cataloged and another
/// failed on counts as failed in the coverage, and the findings of an earlier
/// completed scan stay counted after a failed rescan; either way the findings
/// are real, so the repository is `incomplete` and shows their letter.
///
/// `uncataloged_policy` is the repository's (#4994): under `warn` an artifact
/// no scanner could catalog counts as assessed
/// ([`ScoreCoverage::grade_status_under`]).
pub(crate) fn repository_grade_status(
    coverage: &ScoreCoverage,
    any_artifact_assessed: bool,
    has_findings: bool,
    uncataloged_policy: UncatalogedPolicy,
) -> GradeStatus {
    match coverage.grade_status_under(uncataloged_policy) {
        GradeStatus::Unrated if any_artifact_assessed || has_findings => GradeStatus::Incomplete,
        status => status,
    }
}

/// The letter stored in `rated_grade` (#4336): the score's letter over the
/// assessed artifacts, `None` when nothing was assessed.
pub(crate) fn rated_grade_letter(grade: Grade, status: GradeStatus) -> Option<char> {
    match status {
        GradeStatus::Unrated => None,
        GradeStatus::Rated | GradeStatus::Incomplete => Some(grade.as_char()),
    }
}

/// Dashboard counts over the score rows (#4336).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GradeTally {
    pub grade_a: i64,
    pub grade_f: i64,
    pub rated: i64,
    pub incomplete: i64,
    pub unrated: i64,
}

/// Count score rows by status and by displayed letter: the letter tiles count
/// only rows that have a letter ([`RepoSecurityScore::display_grade`]), so an
/// `unrated` repository is neither A nor F and an `incomplete` one counts
/// under its real letter.
pub(crate) fn tally_grade_rows(rows: impl IntoIterator<Item = RepoSecurityScore>) -> GradeTally {
    let mut t = GradeTally::default();
    for row in rows {
        match row.status() {
            GradeStatus::Rated => t.rated += 1,
            GradeStatus::Incomplete => t.incomplete += 1,
            GradeStatus::Unrated => t.unrated += 1,
        }
        match row.display_grade().as_deref() {
            Some("A") => t.grade_a += 1,
            Some("F") => t.grade_f += 1,
            _ => {}
        }
    }
    t
}

/// How long the score refresher collects `artifact.deleted` events before it
/// recalculates: a bulk delete of N artifacts in one repository costs one
/// recalculation, not N.
const SCORE_REFRESH_DEBOUNCE: Duration = Duration::from_secs(2);

/// Keep a repository's grade status and coverage current when an artifact
/// leaves it (#4336).
///
/// A score was only recalculated after a scan, so deleting the one artifact
/// that could not be cataloged left the repository `incomplete` until the
/// next scan. This subscribes to `artifact.deleted` on the in-process bus,
/// collects the repositories for [`SCORE_REFRESH_DEBOUNCE`], and recalculates
/// each one that already has a score row (a repository that was never scored
/// gets none from a delete). Best effort: the bus is at-most-once and
/// per-replica, so a missed event leaves the score as stale as it was before
/// this existed, and the next scan corrects it.
pub fn spawn_score_refresher(
    event_bus: std::sync::Arc<crate::services::event_bus::EventBus>,
    db: PgPool,
    shutdown_token: tokio_util::sync::CancellationToken,
) {
    use tokio::sync::broadcast::error::RecvError;

    let mut rx = event_bus.subscribe();
    tokio::spawn(async move {
        let mut pending: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
        let mut tick = tokio::time::interval(SCORE_REFRESH_DEBOUNCE);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_token.cancelled() => break,
                _ = tick.tick() => {
                    for repository_id in std::mem::take(&mut pending) {
                        refresh_existing_score(&db, repository_id).await;
                    }
                }
                recv = rx.recv() => match recv {
                    Ok(event) => {
                        if event.event_type == "artifact.deleted" {
                            if let Some(repository_id) = event.repository_id {
                                pending.insert(repository_id);
                            }
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "score refresher lagged; some deletes were not seen");
                    }
                    Err(RecvError::Closed) => break,
                },
            }
        }
    });
}

/// Recalculate `repository_id`'s score if it has one; log and move on if not
/// or on error. Also run when a sweep's fan-out completes, since the event bus
/// can drop `artifact.deleted` on a big sweep, after a Helm, Conan or Incus
/// delete (#5244), and after a trash restore (#6604)
pub(crate) async fn refresh_existing_score(db: &PgPool, repository_id: Uuid) {
    let exists: std::result::Result<bool, sqlx::Error> = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM repo_security_scores WHERE repository_id = $1)",
    )
    .bind(repository_id)
    .fetch_one(db)
    .await;
    match exists {
        Ok(true) => {
            if let Err(e) = ScanResultService::new(db.clone())
                .recalculate_score(repository_id)
                .await
            {
                tracing::warn!(%repository_id, error = %e, "score refresh failed");
            }
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(%repository_id, error = %e, "score refresh lookup failed"),
    }
}

/// Build the `details` JSON payload for a `SCAN_REAPED` audit entry (#1063).
///
/// Pure: takes the reaped row's identifiers and timestamps and returns the
/// `serde_json::Value` ready to attach to an `AuditEntry`. Kept separate
/// from `cleanup_stuck_scans` so the details schema (field names, JSON
/// shape) can be locked down by unit tests without needing a Postgres
/// connection. SIEM rules in production parse these fields, so accidental
/// renames are a silent regression we want a fast guard on.
///
/// The `actor` key is intentionally NOT emitted here (PR #1212 audit,
/// finding H1). `AuditEntry::details` strips user-controlled `actor`
/// values, so the janitor sets the system-actor label via
/// [`AuditEntry::system_actor`] after attaching this payload. Keeping
/// the actor out of the pure builder makes the trust boundary obvious:
/// the actor is set by the call site, not by a value the row carries.
pub(crate) fn build_scan_reaped_audit_details(
    scan_id: Uuid,
    artifact_id: Uuid,
    repository_id: Uuid,
    started_at: impl serde::Serialize,
    reaped_at: impl serde::Serialize,
    threshold_secs: i64,
) -> serde_json::Value {
    serde_json::json!({
        "scan_id": scan_id,
        "artifact_id": artifact_id,
        "repository_id": repository_id,
        "started_at": started_at,
        "reaped_at": reaped_at,
        "threshold_secs": threshold_secs,
        "reason": "stuck_running_janitor",
    })
}

/// Optional exact-match filters for [`ScanResultService::list_findings`]
/// (#3410, #3013). `None` leaves a column unfiltered; callers validate the
/// closed vocabularies (`severity`, `finding_class`, `match_basis`) before
/// building this.
#[derive(Debug, Clone, Copy, Default)]
pub struct FindingListFilter<'a> {
    pub severity: Option<&'a str>,
    pub source: Option<&'a str>,
    pub cve_id: Option<&'a str>,
    /// `vulnerability`, `malicious` or `policy` (#3013).
    pub finding_class: Option<&'a str>,
    /// How firmly the finding was matched (#5179).
    pub match_basis: Option<&'a str>,
}

pub struct ScanResultService {
    db: PgPool,
}

/// Columns of a [`ScanResult`] row, shared by the reusable-scan queries.
macro_rules! scan_result_columns {
    () => {
        "id, artifact_id, repository_id, scan_type, status, \
         findings_count, critical_count, high_count, medium_count, low_count, info_count, \
         scanner_version, error_message, started_at, completed_at, created_at, \
         is_reused, source_scan_id, scan_completeness, scan_completeness_reason, \
         vuln_db_version, vuln_db_published_at"
    };
}

/// The `pin_identity` of a hosted scan of a stored image: a manifest under
/// [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX),
/// read with its layers. The same bytes uploaded as a file are one JSON
/// document, and a scan of that says nothing about the image. Every reuse
/// lookup compares the pin, so this keeps the two apart. The scan records it,
/// so it still holds if the artifact row changes later. No coordinate looks
/// like this, they all contain `|`. An image scan from before this value
/// existed has no pin, may be a copy of a file scan, and is not reused.
pub(crate) const OCI_MANIFEST_SCAN_IDENTITY: &str = "oci-manifest";

/// [`OCI_MANIFEST_SCAN_IDENTITY`] for an artifact that is read as a manifest
/// but is not stored as one: an uploader can put any bytes at an image's path
/// in a container repository. Its result answers for no image.
pub(crate) const OCI_MANIFEST_FILE_SCAN_IDENTITY: &str = "oci-manifest-file";

/// Filters every reusable completed scan must pass: same bytes, scanner and
/// pin, a gradeable local verdict, inside the TTL. `$1::bpchar` because
/// `checksum_sha256` is `CHAR(64)` and sqlx binds `&str` as `text`: without
/// the cast Postgres compares `checksum_sha256::text = $1` and cannot use
/// the column as an index condition (#4426).
macro_rules! reusable_scan_filters {
    () => {
        "checksum_sha256 = $1::bpchar \
         AND scan_type = $2 \
         AND status = 'completed' \
         AND scan_completeness <> 'not_cataloged' \
         AND COALESCE(scan_completeness_reason, '') NOT LIKE 'the distribution release of this%' \
         AND COALESCE(scan_completeness_reason, '') NOT LIKE 'the archive could not be fully%' \
         AND origin = 'local_scan' \
         AND pin_identity IS NOT DISTINCT FROM $5 \
         AND completed_at > NOW() - (CASE WHEN findings_count = 0 THEN $4 ELSE $3 END || ' days')::interval"
    };
}

/// [`ScanResultService::find_reusable_scan`]: the newest ORIGINAL scan
/// (`source_scan_id IS NULL`, #4425). Served by `idx_scan_results_dedup_local`.
/// `NOT is_reused` as well, because `source_scan_id` is cleared when the source is
/// deleted (#5153) and a copy must not then pass as an original: its `completed_at`
/// can be the time it was copied, which would restart the age limit.
pub(crate) const FIND_REUSABLE_SCAN_SQL: &str = concat!(
    "SELECT ",
    scan_result_columns!(),
    " FROM scan_results WHERE ",
    reusable_scan_filters!(),
    " AND source_scan_id IS NULL AND NOT is_reused ORDER BY completed_at DESC LIMIT 1"
);

/// Whether one row of an artifact's own scans is a complete verdict a dedup could
/// reuse: the same filters, so a promotion cannot accept what a byte-identical
/// upload would refuse. `partial` is excluded on top of them, because a promoted
/// copy has no rescan coming and a partial verdict would read as a scanned artifact.
pub(crate) const FIND_CARRYABLE_SCAN_SQL: &str = concat!(
    "SELECT EXISTS (SELECT 1 FROM scan_results WHERE ",
    reusable_scan_filters!(),
    " AND scan_completeness = 'complete' AND artifact_id = $6 AND id = $7)"
);

/// [`ScanResultService::find_own_reusable_scan`]: the same filters on one
/// artifact's own rows, reused copies included.
pub(crate) const FIND_OWN_REUSABLE_SCAN_SQL: &str = concat!(
    "SELECT ",
    scan_result_columns!(),
    " FROM scan_results WHERE ",
    reusable_scan_filters!(),
    " AND artifact_id = $6 ORDER BY completed_at DESC LIMIT 1"
);

/// The columns of [`ScanFinding`] as `scan_findings_effective` (migration 312)
/// projects them.
const SCAN_FINDING_COLUMNS: &str =
    "id, scan_result_id, artifact_id, severity, title, description, \
     cve_id, affected_component, affected_version, fixed_version, source, source_url, \
     is_acknowledged, acknowledged_by, acknowledged_reason, acknowledged_at, \
     acknowledgement_id, acknowledgement_expires_at, created_at, finding_class, \
     match_basis";

impl ScanResultService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    // -----------------------------------------------------------------------
    // Stuck-scan janitor (#1015, #1061, #1063)
    // -----------------------------------------------------------------------

    /// Reap scan_results rows wedged in `status='running'` past the supplied
    /// threshold. Pre-allocated rows can get stuck if the scan worker crashes
    /// (OOM, pod evicted, panic, deploy mid-scan) before reaching its terminal
    /// UPDATE; those rows then accumulate forever and pollute dashboards
    /// (issue #1015).
    ///
    /// Transitions matching rows to `status='failed'`, sets `completed_at` to
    /// now, and writes a diagnostic `error_message`. Rows already in a terminal
    /// state (`completed`, `failed`) are not touched, so this is safe to run
    /// concurrently with an in-flight scan that completes mid-tick.
    ///
    /// Emits one `SCAN_REAPED` audit-log entry per reaped row (#1063) so a
    /// running -> failed transition is visible to operators investigating an
    /// incident. Audit-log writes are best-effort: a failure to record the
    /// event is logged at warn level but does not roll back the reap, since
    /// leaving the row wedged in `running` is the worse outcome. Within the
    /// audit retention window, operators should reconcile audit entries
    /// against `scan_results` rows whose `error_message` begins with
    /// `janitor:`. Together these are the in-DB evidence pair.
    ///
    /// Durability caveats: neither half of the pair is a long-term
    /// compliance store:
    ///   * `audit_log.action='SCAN_REAPED'` entries are deleted by the
    ///     `audit_retention_days` retention sweep once a period is saved
    ///     (off by default, see `services::audit_retention`).
    ///   * The `scan_results` row itself is `ON DELETE CASCADE` from
    ///     `artifacts` and `repositories`, so deleting a repo destroys
    ///     its reaped-row evidence independently of audit retention.
    ///
    /// For SOC 2 / FedRAMP / ISO 27001 long-term retention requirements,
    /// export `SCAN_REAPED` audit entries to durable SIEM storage.
    ///
    /// Each tick caps reap count at the configured `reap_limit` rows via
    /// `FOR UPDATE SKIP LOCKED` so a deploy-day backlog drains across
    /// successive ticks instead of in one large in-memory batch, and so
    /// concurrent janitor replicas do not block on each other.
    ///
    /// Backwards-compatible wrapper: defaults to [`STUCK_SCAN_REAP_LIMIT_DEFAULT`].
    /// Operators tune via the `STUCK_SCAN_REAP_LIMIT` env var
    /// (see [`crate::config::Config::stuck_scan_reap_limit`]) and the
    /// scheduler calls [`Self::cleanup_stuck_scans_with_limit`] directly.
    pub async fn cleanup_stuck_scans(&self, stuck_threshold: Duration) -> Result<u64> {
        self.cleanup_stuck_scans_with_limit(stuck_threshold, STUCK_SCAN_REAP_LIMIT_DEFAULT)
            .await
    }

    /// Reap-with-limit variant. See [`Self::cleanup_stuck_scans`].
    ///
    /// PR #1212 audit hardening (findings H2, H3, M1):
    ///
    ///   * **Transactional emission (H2)**: the `UPDATE ... RETURNING`
    ///     reap and the audit-log INSERTs run inside a single
    ///     `self.db.begin()` transaction. Previously the standalone UPDATE
    ///     auto-committed before any audit row was written; a SIGKILL or
    ///     OOM between commit and audit insert left reaped rows with no
    ///     audit trail. Now the transaction commits only after every
    ///     audit row is queued, so either both halves of the evidence
    ///     pair land or neither does.
    ///
    ///   * **Leader election (H3)**: takes `pg_try_advisory_lock(STUCK_SCAN_LOCK_ID)`
    ///     for the duration of the sweep. With `replicaCount > 1`, only
    ///     one replica holds the lock per tick; the rest skip and return
    ///     `Ok(0)`. `FOR UPDATE SKIP LOCKED` keeps correctness even
    ///     without the advisory lock, but the lock prevents audit fan-out
    ///     and metric triple-counting.
    ///
    ///   * **Batched audit INSERT (M1)**: a single
    ///     `INSERT ... SELECT ... FROM UNNEST(...)` writes all audit rows
    ///     in one round trip instead of N. At 1000 reaps per tick this
    ///     drops ~1 s of pure RTT to a single statement.
    pub async fn cleanup_stuck_scans_with_limit(
        &self,
        stuck_threshold: Duration,
        reap_limit: i64,
    ) -> Result<u64> {
        // Cap at i64::MAX seconds so the cast is well-defined for any sane
        // threshold; in practice operators configure minutes or hours here.
        let secs = stuck_threshold.as_secs().min(i64::MAX as u64) as i64;
        let error_message = format!(
            "janitor: scan worker did not complete within {}s (stuck in 'running')",
            secs
        );
        let reap_limit = clamp_stuck_scan_reap_limit(reap_limit);

        // Single-replica leader election (PR #1212 audit, H3). Advisory
        // locks are session-scoped; the lock is automatically released
        // when the transaction's connection is returned to the pool
        // (`tx.commit()` / `tx.rollback()` / drop). We take it on the
        // transaction connection so the lifetimes line up without a
        // manual unlock branch.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let lock_acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(STUCK_SCAN_LOCK_ID)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if !lock_acquired {
            tracing::debug!(
                "stuck-scan janitor: another replica holds the advisory lock (id={}); skipping tick",
                STUCK_SCAN_LOCK_ID
            );
            // Transaction-scoped lock will auto-release on rollback.
            let _ = tx.rollback().await;
            return Ok(0);
        }

        // Reap rows. SQL uses `sqlx::query` (runtime) instead of `sqlx::query!`
        // (macro) so the `.sqlx/` offline cache does not need to be
        // regenerated for this PR. The schema is unchanged; only the
        // bind path differs.
        #[derive(sqlx::FromRow)]
        struct ReapRow {
            id: Uuid,
            artifact_id: Uuid,
            repository_id: Uuid,
            started_at: Option<chrono::DateTime<chrono::Utc>>,
            completed_at: Option<chrono::DateTime<chrono::Utc>>,
        }

        let reaped: Vec<ReapRow> = sqlx::query_as::<_, ReapRow>(
            r#"
            WITH reap AS (
                SELECT id FROM scan_results
                WHERE status = 'running'
                  AND started_at IS NOT NULL
                  AND started_at < NOW() - make_interval(secs => $2::double precision)
                ORDER BY started_at
                LIMIT $3
                FOR UPDATE SKIP LOCKED
            )
            UPDATE scan_results
            SET status = 'failed',
                error_message = $1,
                completed_at = NOW()
            WHERE id IN (SELECT id FROM reap)
            RETURNING id, artifact_id, repository_id, started_at, completed_at
            "#,
        )
        .bind(&error_message)
        .bind(secs as f64)
        .bind(reap_limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if reaped.is_empty() {
            tx.commit()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            return Ok(0);
        }

        // Build the UNNEST arrays for a single batched audit INSERT
        // (PR #1212 audit, M1). One statement instead of N.
        //
        // One sweep is one logical operation, so every audit row it emits
        // shares one generated correlation ID (#2414): an operator can pull
        // the whole sweep out of the audit log with a single
        // `get_by_correlation` query. The janitor runs outside any request
        // scope, so the ID is generated here rather than inherited.
        let sweep_correlation = crate::api::middleware::tracing::CorrelationId::generate();
        let mut event_ids: Vec<Uuid> = Vec::with_capacity(reaped.len());
        let mut user_ids: Vec<Option<Uuid>> = Vec::with_capacity(reaped.len());
        let mut actions: Vec<String> = Vec::with_capacity(reaped.len());
        let mut resource_types: Vec<String> = Vec::with_capacity(reaped.len());
        let mut resource_ids: Vec<Option<Uuid>> = Vec::with_capacity(reaped.len());
        let mut details_blobs: Vec<serde_json::Value> = Vec::with_capacity(reaped.len());
        let mut correlation_ids: Vec<String> = Vec::with_capacity(reaped.len());
        // Structured export records (#2413): built from the same builders as
        // the DB rows so the emitted `event_id` matches the row id; emission
        // happens after the sweep commits (below). Skipped entirely when the
        // stream is off — no record construction on the default path.
        let stream_on = crate::services::audit_export::stream_enabled();
        let mut export_records: Vec<crate::services::audit_export::AuditEventRecord> =
            Vec::with_capacity(if stream_on { reaped.len() } else { 0 });
        for row in &reaped {
            let entry = AuditEntry::new(AuditAction::ScanReaped, ResourceType::ScanResult)
                .resource(row.id)
                .details(build_scan_reaped_audit_details(
                    row.id,
                    row.artifact_id,
                    row.repository_id,
                    row.started_at,
                    row.completed_at,
                    secs,
                ))
                .system_actor(STUCK_SCAN_AUDIT_ACTOR)
                .correlation(sweep_correlation.as_str());
            if stream_on {
                export_records.push(crate::services::audit_export::AuditEventRecord::from_entry(
                    &entry,
                ));
            }
            event_ids.push(entry.event_id());
            user_ids.push(entry.user_id());
            actions.push(entry.action().as_str().to_string());
            resource_types.push(entry.resource_type().as_str().to_string());
            resource_ids.push(entry.resource_id());
            details_blobs.push(
                entry
                    .details_ref()
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            );
            correlation_ids.push(entry.correlation_id().to_string());
        }

        // Per-row audit emission (#1063). A scan transitioning running -> failed
        // without operator action is security-relevant: an in-flight vulnerability
        // scan never completed, so the artifact may have undisclosed CVEs.
        // Operators looking at the audit log to investigate an incident need to
        // see this transition rather than only the prometheus counter.
        //
        // Wrapped in a SAVEPOINT so an audit-INSERT failure (e.g. a CHECK
        // constraint, a transient index error) does not poison the parent
        // transaction. PostgreSQL aborts the whole transaction on the first
        // statement error, after which `COMMIT` silently downgrades to
        // `ROLLBACK` — without the savepoint, a broken audit insert would
        // leave the reaped rows wedged in 'running', defeating the janitor.
        sqlx::query("SAVEPOINT audit_emit")
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let audit_result = sqlx::query(
            r#"
            INSERT INTO audit_log
                (id, user_id, action, resource_type, resource_id, details,
                 ip_address, correlation_id)
            SELECT * FROM UNNEST(
                $1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::uuid[],
                $6::jsonb[], $7::text[], $8::text[]
            )
            "#,
        )
        // id: client-minted per row (#2413) so the DB row and the exported
        // stream record share one id.
        .bind(&event_ids)
        .bind(&user_ids)
        .bind(&actions)
        .bind(&resource_types)
        .bind(&resource_ids)
        .bind(&details_blobs)
        // ip_address: per-row Option<String>, all None for system-initiated.
        .bind(vec![None::<String>; reaped.len()])
        .bind(&correlation_ids)
        .execute(&mut *tx)
        .await;

        match audit_result {
            Ok(_) => {
                sqlx::query("RELEASE SAVEPOINT audit_emit")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
            }
            Err(e) => {
                // Batched insert failed: log loudly so operators see the
                // gap, then unwind the savepoint so the parent transaction
                // is usable again and the reap UPDATE can still commit
                // (leaving rows wedged in 'running' is worse than a missing
                // audit row).
                tracing::warn!(
                    reaped = reaped.len(),
                    error = %e,
                    "stuck-scan janitor: batched audit-log INSERT failed; reap will still commit"
                );
                crate::services::metrics_service::record_cleanup("stuck_scans_audit_failed", 1);
                sqlx::query("ROLLBACK TO SAVEPOINT audit_emit")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Emit the structured export records (#2413) AFTER the sweep commits: a
        // failed commit means no reap happened, so nothing may be streamed (the
        // re-run re-reaps under fresh event ids). If only the batched audit
        // INSERT failed (savepoint rollback above), the records ARE still
        // emitted — the same emit-even-on-DB-write-failure semantics as
        // `AuditService::log()`: the stream is the SIEM-availability backstop
        // for exactly that gap. Empty (no-op) when the stream is off.
        for record in &export_records {
            crate::services::audit_export::emit_audit_event(record);
        }

        Ok(reaped.len() as u64)
    }

    // -----------------------------------------------------------------------
    // Scan results
    // -----------------------------------------------------------------------

    /// Create a new pending scan result.
    pub async fn create_scan_result(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        scan_type: &str,
    ) -> Result<ScanResult> {
        self.create_scan_result_with_checksum(artifact_id, repository_id, scan_type, None)
            .await
    }

    /// Create a new pending scan result with an optional checksum for dedup.
    pub async fn create_scan_result_with_checksum(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        scan_type: &str,
        checksum_sha256: Option<&str>,
    ) -> Result<ScanResult> {
        // #6232, #6423: a row a queued job creates records the job's claim in
        // the same INSERT, so if the worker dies the claim's recovery fails
        // this row instead of leaving it `running` for the janitor. Outside a
        // queued job the token is NULL. Runtime query (not `query!`) so the
        // `.sqlx/` offline cache needs no new entry.
        let result = sqlx::query_as::<_, ScanResult>(
            r#"
            INSERT INTO scan_results
                (artifact_id, repository_id, scan_type, status, started_at, checksum_sha256,
                 queue_claim_token)
            VALUES ($1, $2, $3, 'running', NOW(), $4, $5)
            RETURNING id, artifact_id, repository_id, scan_type, status,
                      findings_count, critical_count, high_count, medium_count, low_count, info_count,
                      scanner_version, error_message, started_at, completed_at, created_at,
                      is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            "#,
        )
        .bind(artifact_id)
        .bind(repository_id)
        .bind(scan_type)
        .bind(checksum_sha256)
        .bind(crate::services::scan_queue::current_claim())
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(result)
    }

    /// Insert a scan result that is `completed` on arrival (#3411).
    ///
    /// The external ingestion seam has no asynchronous phase: by the time the
    /// submission reaches us the scan is over, so the row is written in its
    /// terminal state in ONE statement rather than
    /// `create_scan_result` + `complete_scan`. That is not cosmetic — between
    /// those two writes the row is `running`, which `ScanState::InProgress`
    /// reads as a live scan and `block_unscanned` turns into a download block.
    /// A single insert has no such window.
    ///
    /// `counts` is `[critical, high, medium, low, info]`, as
    /// `security::tally_severities` produces it.
    ///
    /// `started_at` and `completed_at` are both `NOW()`: the row records when
    /// the verdict was received, which is the only instant this side of the
    /// seam can attest to. A scanner's own timing is its business and is not
    /// trusted into columns the janitor and the dedup window read.
    ///
    /// #4667: the row and its findings are written in ONE transaction. They
    /// used to be two autocommit statements, so a findings insert that failed
    /// (a NUL byte in a text field was the observed case) left a `completed`
    /// row behind with no findings under it: a clean verdict nobody issued,
    /// which every gate that reads the latest scan would honour.
    pub async fn create_completed_scan_with_findings(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        scan_type: &str,
        counts: [i32; 5],
        scanner_version: Option<&str>,
        findings: &[RawFinding],
    ) -> Result<ScanResult> {
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let result = sqlx::query_as!(
            ScanResult,
            r#"
            INSERT INTO scan_results (artifact_id, repository_id, scan_type, status,
                                      findings_count, critical_count, high_count,
                                      medium_count, low_count, info_count,
                                      scanner_version, started_at, completed_at)
            VALUES ($1, $2, $3, 'completed', $4, $5, $6, $7, $8, $9, $10, NOW(), NOW())
            RETURNING id, artifact_id, repository_id, scan_type, status,
                      findings_count, critical_count, high_count, medium_count, low_count, info_count,
                      scanner_version, error_message, started_at, completed_at, created_at,
                      is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            "#,
            artifact_id,
            repository_id,
            scan_type,
            findings.len() as i32,
            counts[0],
            counts[1],
            counts[2],
            counts[3],
            counts[4],
            scanner_version,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        insert_findings(&mut *tx, result.id, artifact_id, findings).await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(result)
    }

    /// Find a completed scan result for the same checksum + scan_type within a TTL window.
    /// Returns None if no reusable scan exists.
    ///
    /// Two TTLs are applied so a silently-broken prior scan does not mask a
    /// real re-scan for 30 days (#1469):
    ///
    /// * `ttl_days` is the standard window for rows with at least one
    ///   finding. Those rows are unambiguous: the scanner produced output
    ///   for the given bytes.
    /// * `zero_findings_ttl_days` is a shorter window applied to rows where
    ///   `findings_count = 0`. A zero-finding completed row can mean
    ///   "scanner ran and the artifact is clean" OR "scanner ran but the
    ///   extraction step walked an empty tree" (e.g. the incus backup-format
    ///   bug in #1427 / #1428). The shorter window bounds how long the
    ///   latter case can mask a re-scan after the underlying bug is fixed,
    ///   while still suppressing repeated full scans of genuinely clean
    ///   artifacts within the shorter window. Callers that want a single
    ///   uniform TTL can pass the same value for both arguments.
    ///
    /// #3604: `pin_identity` is the component-pin identity the CURRENT request
    /// would grade under (see [`ExpectedComponent::pin_identity`]). A reusable
    /// row must have graded the same pin, enforced with
    /// `pin_identity IS NOT DISTINCT FROM $5`. This is required because #3442
    /// made the npm verdict a function of the request coordinate, so identical
    /// bytes under different coordinates grade differently and must not share a
    /// cached verdict. `IS NOT DISTINCT FROM` (not `=`) is deliberate: a NULL
    /// pin — an unpinned format, or a legacy row graded before this column
    /// existed — matches ONLY another NULL pin, so a pinned npm verdict is never
    /// served for an unpinned generic request and vice versa. Callers that do
    /// not pin (every non-npm format today) pass `None`, which restores the
    /// pre-#3442 behavior exactly against other unpinned rows.
    ///
    /// #4154: a `not_cataloged` row is never reused. It graded nothing, and
    /// the orchestrator writes it provisionally while a scan set is still
    /// running, so it is not a verdict another artifact can inherit; the
    /// requester runs its own scan instead.
    ///
    /// #2464: only `origin = 'local_scan'` rows are reused. `scan_results` is
    /// keyed by content hash, not by artifact lifecycle, so a row whose
    /// verdict did not come from this instance's own scanner (scan evidence
    /// carried in an imported bundle) would otherwise become a permanent,
    /// instance-wide scan exemption for every future upload of those bytes.
    /// Imported evidence lives in `bundle_scan_evidence`; this filter holds
    /// even if a later change routes it here. The per-artifact short-circuits
    /// ([`Self::find_existing_scan_for_artifact`] and step 1 of
    /// [`Self::prepare_scan_placeholder`]) apply the same filter, so an
    /// imported row can never stand in for an artifact's own local scan.
    ///
    /// #4425: only an ORIGINAL scan is a dedup source (`source_scan_id IS
    /// NULL`). A reused row (`is_reused = true`) is a copy of some other
    /// row's verdict; handing it out as a source would chain copies of
    /// copies, and because `convert_to_reused` stamps `completed_at = NOW()`
    /// on the copy, each hop would also restart the TTL window so a verdict
    /// could outlive its real scan indefinitely. Requiring the original keeps
    /// every reused row exactly one hop from a scan that actually ran, and
    /// bounds reuse by that scan's age. This query does not know which
    /// artifact is asking, so an artifact whose own row is a reused copy now
    /// gets the original (another artifact's) row back; the scanner checks
    /// the artifact's own row before copying (see `scan_artifact_inner`).
    pub async fn find_reusable_scan(
        &self,
        checksum_sha256: &str,
        scan_type: &str,
        ttl_days: i32,
        zero_findings_ttl_days: i32,
        pin_identity: Option<&str>,
    ) -> Result<Option<ScanResult>> {
        self.fetch_reusable_scan(
            FIND_REUSABLE_SCAN_SQL,
            checksum_sha256,
            scan_type,
            ttl_days,
            zero_findings_ttl_days,
            pin_identity,
            None,
        )
        .await
    }

    /// [`Self::find_reusable_scan`]'s filters (TTLs, pin, `not_cataloged`,
    /// `origin`) applied to THIS artifact's own completed rows, reused copies
    /// included: "is this artifact already scanned for these bytes, under
    /// this pin, with a gradeable verdict?" The scanner asks it before
    /// copying another artifact's original into a new row (#4425), so a
    /// rescan of an artifact whose own row is a reused copy does not add a
    /// second completed row, while a stale-pin or `not_cataloged` own row
    /// still lets a gradeable verdict be copied in exactly as before.
    pub async fn find_own_reusable_scan(
        &self,
        artifact_id: Uuid,
        checksum_sha256: &str,
        scan_type: &str,
        ttl_days: i32,
        zero_findings_ttl_days: i32,
        pin_identity: Option<&str>,
    ) -> Result<Option<ScanResult>> {
        self.fetch_reusable_scan(
            FIND_OWN_REUSABLE_SCAN_SQL,
            checksum_sha256,
            scan_type,
            ttl_days,
            zero_findings_ttl_days,
            pin_identity,
            Some(artifact_id),
        )
        .await
    }

    /// Run one of the reusable-scan queries. Unchecked `query_as` because the
    /// SQL is a shared const (the EXPLAIN test runs the same text); the DB
    /// tests exercise both queries.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_reusable_scan(
        &self,
        sql: &'static str,
        checksum_sha256: &str,
        scan_type: &str,
        ttl_days: i32,
        zero_findings_ttl_days: i32,
        pin_identity: Option<&str>,
        artifact_id: Option<Uuid>,
    ) -> Result<Option<ScanResult>> {
        let mut query = sqlx::query_as::<_, ScanResult>(sql)
            .bind(checksum_sha256)
            .bind(scan_type)
            .bind(ttl_days.to_string())
            .bind(zero_findings_ttl_days.to_string())
            .bind(pin_identity);
        if let Some(artifact_id) = artifact_id {
            query = query.bind(artifact_id);
        }
        query
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Find an existing completed scan for THIS artifact_id with the given
    /// checksum + scan_type within a TTL window.
    ///
    /// This is the short-circuit path for issue #1373: when a caller triggers
    /// a scan on an artifact that already has a completed scan for the same
    /// bytes, we must return the existing scan id rather than create a new
    /// `running` placeholder row that goes on to run a redundant fresh scan
    /// (or, worse, gets converted into an `is_reused=true` row that points at
    /// the same artifact's own prior scan, leaving two completed rows for the
    /// same artifact+scan_type pair).
    ///
    /// The query is scoped to a single `artifact_id` so it cannot return a
    /// row belonging to a different artifact; cross-artifact dedup is the job
    /// of `find_reusable_scan` and the `copy_scan_results` / `convert_to_reused`
    /// path it feeds. This method only answers "has THIS artifact already been
    /// scanned for these bytes?", which is the question `prepare_artifact_scan`
    /// needs to answer before inserting a placeholder.
    pub async fn find_existing_scan_for_artifact(
        &self,
        artifact_id: Uuid,
        checksum_sha256: &str,
        scan_type: &str,
        ttl_days: i32,
        zero_findings_ttl_days: i32,
    ) -> Result<Option<ScanResult>> {
        let result = sqlx::query_as!(
            ScanResult,
            r#"
            SELECT id, artifact_id, repository_id, scan_type, status,
                   findings_count, critical_count, high_count, medium_count, low_count, info_count,
                   scanner_version, error_message, started_at, completed_at, created_at,
                   is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            FROM scan_results
            WHERE artifact_id = $1
              AND checksum_sha256 = $2::bpchar
              AND scan_type = $3
              AND status = 'completed'
              AND origin = 'local_scan'
              AND completed_at > NOW() - (
                  CASE WHEN findings_count = 0 THEN $5 ELSE $4 END || ' days'
              )::interval
            ORDER BY completed_at DESC
            LIMIT 1
            "#,
            artifact_id,
            checksum_sha256,
            scan_type,
            ttl_days.to_string(),
            zero_findings_ttl_days.to_string(),
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(result)
    }

    /// Atomically resolve the placeholder row for one scanner of one
    /// artifact, returning the scan_result id to surface to the caller and
    /// whether that id is a freshly-inserted placeholder.
    ///
    /// This closes the check-then-act race in the #1373 short-circuit
    /// (#1935): the old `prepare_artifact_scan` loop did a bare SELECT
    /// (`find_existing_scan_for_artifact`) followed by a separate INSERT
    /// (`create_scan_result_with_checksum`). With no lock, no constraint and
    /// no transaction, N concurrent triggers on the same fresh artifact all
    /// observed "no completed row" and each inserted its own `running`
    /// placeholder, so every trigger ran a full redundant scan and the
    /// artifact ended with N completed rows for one logical scan.
    ///
    /// Here the whole decide-then-insert is serialized per
    /// `(artifact_id, scan_type)` with a transaction-scoped advisory lock
    /// (`pg_advisory_xact_lock`, auto-released on commit/rollback) and run
    /// inside a single transaction. Holding the lock we:
    ///
    /// 1. Re-check for a reusable *completed* row (the #1373 happy path) —
    ///    short-circuit to its id with `inserted = false`.
    /// 2. Otherwise re-check for an in-flight (`running`) placeholder for the
    ///    same artifact + bytes + scan_type. The lock guarantees we now see
    ///    any placeholder a racing prepare already committed, so we reuse its
    ///    id (`inserted = false`) instead of adding a duplicate.
    /// 3. Otherwise insert a fresh `running` placeholder and return its id
    ///    with `inserted = true`.
    ///
    /// Uses unchecked `sqlx::query`/`query_as` (mirroring the advisory-lock
    /// pattern in `main.rs`) so no new compile-time-verified query is added
    /// and offline `cargo sqlx prepare` is not required.
    ///
    /// `oci_identity` is the pin of a scan that reads the artifact as an OCI
    /// manifest, `None` for a file. A completed row of another kind is not
    /// handed back: the scanner would not reuse it, and would run on that very
    /// row.
    ///
    /// Returns `(scan_result_id, inserted)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_scan_placeholder(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        checksum_sha256: &str,
        scan_type: &str,
        ttl_days: i32,
        zero_findings_ttl_days: i32,
        oci_identity: Option<&str>,
    ) -> Result<(Uuid, bool)> {
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let prepared = Self::prepare_scan_placeholder_on(
            &mut tx,
            artifact_id,
            repository_id,
            checksum_sha256,
            scan_type,
            ttl_days,
            zero_findings_ttl_days,
            oci_identity,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(prepared)
    }

    /// [`Self::prepare_scan_placeholder`] in the caller's transaction, which
    /// holds the advisory lock until it ends.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_scan_placeholder_on(
        conn: &mut sqlx::PgConnection,
        artifact_id: Uuid,
        repository_id: Uuid,
        checksum_sha256: &str,
        scan_type: &str,
        ttl_days: i32,
        zero_findings_ttl_days: i32,
        oci_identity: Option<&str>,
    ) -> Result<(Uuid, bool)> {
        // Serialize concurrent preparers for this (artifact_id, scan_type)
        // so the re-check below sees any placeholder a racing caller has
        // already committed. Transaction-scoped lock is released on commit
        // or rollback. The two-key advisory lock takes two `int4` (i32)
        // arguments (there is no `pg_advisory_xact_lock(int8, int8)`
        // overload), so both keys must be i32: fold the artifact UUID's 128
        // bits into an i32 for key A and use the 32-bit scan_type hash for
        // key B. Two keys keep the lock granular per (artifact_id, scan_type)
        // while avoiding collisions across scan_types for the same artifact.
        let lock_key_a = fold_uuid_to_lock_key(artifact_id);
        let lock_key_b = stable_lock_key(scan_type);
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(lock_key_a)
            .bind(lock_key_b)
            .execute(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // 1. Reusable completed scan for these exact bytes (the #1373 path).
        //    Not a scan that left an operating-system package ungraded or an
        //    archive not fully read: the scanner never reuses one, so it would
        //    run again on this very row, and a failure would then overwrite the
        //    row that says so. Such a rescan gets a row of its own.
        let completed: Option<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id
            FROM scan_results
            WHERE artifact_id = $1
              AND checksum_sha256 = $2::bpchar
              AND scan_type = $3
              AND status = 'completed'
              AND origin = 'local_scan'
              AND COALESCE(scan_completeness_reason, '') <> ALL($6)
              AND CASE WHEN $7::text IS NULL
                       THEN COALESCE(pin_identity, '') <> ALL($8)
                       ELSE pin_identity = $7 END
              AND completed_at > NOW() - (
                  CASE WHEN findings_count = 0 THEN $5 ELSE $4 END || ' days'
              )::interval
            ORDER BY completed_at DESC
            LIMIT 1
            "#,
        )
        .bind(artifact_id)
        .bind(checksum_sha256)
        .bind(scan_type)
        .bind(ttl_days.to_string())
        .bind(zero_findings_ttl_days.to_string())
        .bind(vec![
            crate::services::scan_state::OS_RELEASE_UNKNOWN_REASON,
            crate::services::scan_state::OS_RELEASE_DISAGREES_REASON,
            crate::services::scan_state::OS_PACKAGE_IN_GENERIC_REASON,
            crate::services::scan_state::ARCHIVE_UNREAD_REASON,
            crate::services::scan_state::ARCHIVE_UNREAD_IN_GENERIC_REASON,
        ])
        .bind(oci_identity)
        .bind(vec![
            OCI_MANIFEST_SCAN_IDENTITY,
            OCI_MANIFEST_FILE_SCAN_IDENTITY,
        ])
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if let Some((id,)) = completed {
            return Ok((id, false));
        }

        // 2. In-flight placeholder for the same artifact + bytes + scan_type
        //    committed by a racing prepare. Reuse it instead of inserting a
        //    duplicate; the worker that owns it will run the scan once.
        let running: Option<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id
            FROM scan_results
            WHERE artifact_id = $1
              AND checksum_sha256 = $2::bpchar
              AND scan_type = $3
              AND status = 'running'
            ORDER BY started_at DESC NULLS LAST, created_at DESC
            LIMIT 1
            "#,
        )
        .bind(artifact_id)
        .bind(checksum_sha256)
        .bind(scan_type)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if let Some((id,)) = running {
            return Ok((id, false));
        }

        // 3. No reusable or in-flight row: insert a fresh placeholder.
        let id = Self::insert_scan_placeholder_on(
            conn,
            artifact_id,
            repository_id,
            checksum_sha256,
            scan_type,
        )
        .await?;
        Ok((id, true))
    }

    /// Insert a `running` placeholder row in the caller's transaction.
    pub(crate) async fn insert_scan_placeholder_on(
        conn: &mut sqlx::PgConnection,
        artifact_id: Uuid,
        repository_id: Uuid,
        checksum_sha256: &str,
        scan_type: &str,
    ) -> Result<Uuid> {
        sqlx::query_scalar(
            r#"
            INSERT INTO scan_results
                (artifact_id, repository_id, scan_type, status, started_at, checksum_sha256)
            VALUES ($1, $2, $3, 'running', NOW(), $4)
            RETURNING id
            "#,
        )
        .bind(artifact_id)
        .bind(repository_id)
        .bind(scan_type)
        .bind(checksum_sha256)
        .fetch_one(conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Those of the rows `ids` of an artifact still waiting for their scan, as
    /// `(scan_type, id)`. A row a queue worker inserted for itself (it carries
    /// that worker's claim) is left out: its own job settles it.
    pub(crate) async fn waiting_placeholders_on(
        conn: &mut sqlx::PgConnection,
        artifact_id: Uuid,
        ids: &[Uuid],
    ) -> Result<Vec<(String, Uuid)>> {
        sqlx::query_as(
            "SELECT scan_type, id FROM scan_results \
             WHERE id = ANY($1) AND artifact_id = $2 AND status = 'running' \
               AND queue_claim_token IS NULL \
             ORDER BY scan_type",
        )
        .bind(ids)
        .bind(artifact_id)
        .fetch_all(conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Copy scan results from a source scan to a new artifact.
    /// Creates a new completed scan_result and duplicates all findings.
    pub async fn copy_scan_results(
        &self,
        source_scan_id: Uuid,
        artifact_id: Uuid,
        repository_id: Uuid,
        scan_type: &str,
        checksum_sha256: &str,
        pin_identity: Option<&str>,
    ) -> Result<ScanResult> {
        // Wrap the SELECT and both INSERTs in a single transaction:
        //
        // - The two INSERTs (scan_results, then scan_findings) must commit
        //   atomically; a failure of the second must roll back the first.
        //   See #1035/#1060.
        // - The source-scan SELECT runs inside the txn with `FOR SHARE` so
        //   a concurrent DELETE on the source row cannot land between the
        //   count read and the INSERT INTO scan_findings ... SELECT, which
        //   would otherwise leave the new row claiming N findings while the
        //   SELECT copied 0 rows. See #1058.
        //
        // Invariant relied upon: scan_findings rows are only ever deleted
        // via the `ON DELETE CASCADE` from scan_results(id) (migration 022),
        // or by `clear_retry_leftovers` (#5942, from `create_findings_for_row`
        // and `convert_to_reused`), which first locks the parent row FOR
        // UPDATE and so conflicts with the FOR SHARE taken here.
        // Any other direct `DELETE FROM scan_findings WHERE scan_result_id
        // = $X` would NOT be blocked by FOR SHARE on the parent row and would
        // re-open this race. Don't add one without locking the parent too.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let new_scan = Self::copy_scan_results_in_tx(
            &mut tx,
            source_scan_id,
            artifact_id,
            repository_id,
            scan_type,
            checksum_sha256,
            pin_identity,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        scan_completed();
        Ok(new_scan)
    }

    /// [`Self::copy_scan_results`] inside a caller's transaction, for a caller
    /// copying several scans that must land together.
    pub(crate) async fn copy_scan_results_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        source_scan_id: Uuid,
        artifact_id: Uuid,
        repository_id: Uuid,
        scan_type: &str,
        checksum_sha256: &str,
        pin_identity: Option<&str>,
    ) -> Result<ScanResult> {
        let source = sqlx::query_as!(
            ScanResult,
            r#"
            SELECT id, artifact_id, repository_id, scan_type, status,
                   findings_count, critical_count, high_count, medium_count, low_count, info_count,
                   scanner_version, error_message, started_at, completed_at, created_at,
                   is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            FROM scan_results
            WHERE id = $1
            FOR SHARE
            "#,
            source_scan_id,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Source scan result not found".to_string()))?;

        // Create new scan result marked as reused.
        //
        // Provenance fields propagate from the source scan so the dedup-copy
        // row honors the PR #1006 invariant ("every newly-completed scan has
        // scanner_version set going forward") and so migration 075's
        // `IS NULL` legacy criterion stays accurate. `started_at` and
        // `completed_at` are copied from the source for honest measurement:
        // the reused row reflects when the original scan actually executed,
        // which is more useful than NOW()/NOW() (the latter would suggest
        // an instantaneous scan that never really happened). The dedup
        // event itself is recoverable from `created_at`, which Postgres
        // sets at INSERT time, plus `is_reused` and `source_scan_id`.
        let new_scan = sqlx::query_as!(
            ScanResult,
            r#"
            INSERT INTO scan_results (
                artifact_id, repository_id, scan_type, status, started_at, completed_at,
                findings_count, critical_count, high_count, medium_count, low_count, info_count,
                scanner_version, checksum_sha256, source_scan_id, is_reused, pin_identity,
                scan_completeness, scan_completeness_reason, inventory_status,
                vuln_db_version, vuln_db_published_at
            )
            VALUES ($1, $2, $3, 'completed', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, true, $15,
                    $16, $17, (SELECT inventory_status FROM scan_results WHERE id = $14),
                    $18, $19)
            RETURNING id, artifact_id, repository_id, scan_type, status,
                      findings_count, critical_count, high_count, medium_count, low_count, info_count,
                      scanner_version, error_message, started_at, completed_at, created_at,
                      is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            "#,
            artifact_id,
            repository_id,
            scan_type,
            source.started_at,
            source.completed_at,
            source.findings_count,
            source.critical_count,
            source.high_count,
            source.medium_count,
            source.low_count,
            source.info_count,
            source.scanner_version,
            checksum_sha256,
            source_scan_id,
            // #3604: record the CURRENT request's pin on the reused row so it
            // cannot be handed to a byte-identical upload under a different pin.
            pin_identity,
            // #4154: the copy inherits the source's completeness verdict.
            source.scan_completeness,
            source.scan_completeness_reason,
            // #3014: a reused verdict is only as fresh as the database the
            // ORIGINAL scan ran against; record that vintage, not NULL.
            source.vuln_db_version,
            source.vuln_db_published_at,
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Copy all findings from source scan to new scan
        sqlx::query(
            r#"
            INSERT INTO scan_findings (
                scan_result_id, artifact_id, severity, title, description,
                cve_id, affected_component, affected_version, fixed_version,
                source, source_url, finding_class, match_basis
            )
            SELECT $1, $2, severity, title, description,
                   cve_id, affected_component, affected_version, fixed_version,
                   source, source_url, finding_class, match_basis
            FROM scan_findings
            WHERE scan_result_id = $3
            "#,
        )
        .bind(new_scan.id)
        .bind(artifact_id)
        .bind(source_scan_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Self::copy_packages_in_tx(tx, new_scan.id, artifact_id, source_scan_id).await?;

        Ok(new_scan)
    }

    /// Copy the source scan's package inventory (`scan_packages`) onto a
    /// reused scan row, in the caller's transaction (#6792).
    ///
    /// A reused row copies the source's findings and claims its
    /// `inventory_status`, and the SBOM and Dependency-Track readers take
    /// packages from an artifact's latest scans, which for a reused artifact
    /// are the reused rows. Without the inventory those readers fell back to
    /// the findings: only the vulnerable components, with purls synthesized
    /// from the repository format (`pkg:docker/...` for every package of an
    /// image pushed under a second tag), and the SBOM marked partial.
    async fn copy_packages_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        target_scan_id: Uuid,
        artifact_id: Uuid,
        source_scan_id: Uuid,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO scan_packages (
                scan_result_id, artifact_id, name, version, purl, license, source_target
            )
            SELECT $1, $2, name, version, purl, license, source_target
            FROM scan_packages
            WHERE scan_result_id = $3
            ON CONFLICT (scan_result_id, name, COALESCE(version, '')) DO NOTHING
            "#,
        )
        .bind(target_scan_id)
        .bind(artifact_id)
        .bind(source_scan_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    /// The reused rows pointing at `scan_id`, for a caller who can see a copy of
    /// a scan and not its source: the scan listing reports a copy under its
    /// source's id. Bounded: a caller who sees none of these gets a 404.
    pub async fn copies_of_scan(&self, scan_id: Uuid) -> Result<Vec<ScanResult>> {
        let sql = concat!(
            "SELECT ",
            scan_result_columns!(),
            " FROM scan_results WHERE source_scan_id = $1 ORDER BY created_at LIMIT 200"
        );
        sqlx::query_as::<_, ScanResult>(sql)
            .bind(scan_id)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// The one artifact's copy of `scan_id`, or `scan_id` itself if it is theirs.
    pub async fn scan_for_artifact(
        &self,
        scan_id: Uuid,
        artifact_id: Uuid,
    ) -> Result<Option<ScanResult>> {
        let sql = concat!(
            "SELECT ",
            scan_result_columns!(),
            " FROM scan_results WHERE artifact_id = $2 AND (id = $1 OR source_scan_id = $1) \
             ORDER BY created_at DESC LIMIT 1"
        );
        sqlx::query_as::<_, ScanResult>(sql)
            .bind(scan_id)
            .bind(artifact_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Convert a pre-allocated `running` scan_result row into a reused row
    /// whose counts and findings are copied from `source_scan_id`.
    ///
    /// Used by the trigger-scan path when scan_result rows are created
    /// synchronously (so their IDs can be returned in the trigger response)
    /// before the dedup decision is made. UPDATEs the target row in place
    /// rather than INSERTing a new one, so the IDs already returned to the
    /// client remain valid.
    ///
    /// Behavior:
    /// - The UPDATE is guarded by `status = 'running'` so a re-run on an
    ///   already-converted row is a no-op (returns the existing row without
    ///   inserting duplicate findings).
    /// - The UPDATE and the findings INSERT run in a single transaction so a
    ///   findings-INSERT failure does not leave the parent row marked
    ///   `is_reused = true` with zero finding rows.
    pub async fn convert_to_reused(
        &self,
        target_scan_id: Uuid,
        source_scan_id: Uuid,
        artifact_id: Uuid,
        pin_identity: Option<&str>,
    ) -> Result<ScanResult> {
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        // #6232: a queued job settles its rows only while it holds its claim;
        // taken before the row locks below, in the order recovery takes them.
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return self.get_scan(target_scan_id).await;
        }

        // Pull source counts so we can copy them onto the target. The SELECT
        // runs inside the txn with `FOR SHARE` to close the TOCTOU window
        // (#1058): without the lock, a concurrent DELETE on the source row
        // could land between the count read here and the findings INSERT
        // below, leaving the converted target row claiming N findings while
        // the INSERT ... SELECT copies 0 rows.
        let source = sqlx::query_as!(
            ScanResult,
            r#"
            SELECT id, artifact_id, repository_id, scan_type, status,
                   findings_count, critical_count, high_count, medium_count, low_count, info_count,
                   scanner_version, error_message, started_at, completed_at, created_at,
                   is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            FROM scan_results
            WHERE id = $1
            FOR SHARE
            "#,
            source_scan_id,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Source scan result not found".to_string()))?;
        let (findings, critical, high, medium, low, info) = target_counts_from_source(&source);

        // Status guard: only convert a row that is still 'running'. If another
        // caller already converted this row, the UPDATE matches zero rows and
        // we treat it as a no-op (idempotent).
        // #1019: propagate `scanner_version` from the source row alongside the
        // findings counts. Without this, dedup-via-prepare-then-convert rows
        // were left with scanner_version=NULL (the placeholder's value),
        // breaking the #1006 invariant that every completed scan records its
        // scanner version. Mirrors the analogous fix in copy_scan_results.
        let updated = sqlx::query_as!(
            ScanResult,
            r#"
            UPDATE scan_results
            SET status = 'completed',
                completed_at = NOW(),
                findings_count = $2,
                critical_count = $3,
                high_count = $4,
                medium_count = $5,
                low_count = $6,
                info_count = $7,
                is_reused = true,
                source_scan_id = $8,
                scanner_version = $9,
                pin_identity = $10,
                scan_completeness = $11,
                scan_completeness_reason = $12,
                inventory_status = (SELECT inventory_status FROM scan_results WHERE id = $8),
                vuln_db_version = $13,
                vuln_db_published_at = $14
            WHERE id = $1 AND status = 'running'
            RETURNING id, artifact_id, repository_id, scan_type, status,
                      findings_count, critical_count, high_count, medium_count, low_count, info_count,
                      scanner_version, error_message, started_at, completed_at, created_at,
                      is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            "#,
            target_scan_id,
            findings,
            critical,
            high,
            medium,
            low,
            info,
            source_scan_id,
            source.scanner_version,
            // #3604: stamp the CURRENT request's pin identity on the converted
            // row so a later byte-identical upload under a different pin cannot
            // reuse this verdict.
            pin_identity,
            // #4154: a reused row inherits the source's completeness verdict,
            // or a `partial` source would read as an authoritative `complete`.
            source.scan_completeness,
            source.scan_completeness_reason,
            // #3014: and the source's vulnerability-database vintage.
            source.vuln_db_version,
            source.vuln_db_published_at,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if convert_should_noop(updated.is_some()) {
            // Already converted (or in a non-running terminal state). Roll
            // back the (no-op) transaction and return the current row
            // without inserting duplicate findings.
            tx.rollback()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            return self.get_scan(target_scan_id).await;
        }
        // Safe: convert_should_noop returned false, so updated is Some.
        let updated = updated.expect("updated row present after no-op check");
        // #5942: a target a retry reopened still holds its failed attempt's
        // findings; the copy below replaces them in this transaction.
        Self::clear_retry_leftovers(&mut tx, target_scan_id, true).await?;

        // Copy findings from the source scan into the target scan id. This
        // runs inside the same transaction so a failure here rolls back the
        // status/counts UPDATE above.
        sqlx::query(
            r#"
            INSERT INTO scan_findings (
                scan_result_id, artifact_id, severity, title, description,
                cve_id, affected_component, affected_version, fixed_version,
                source, source_url, finding_class, match_basis
            )
            SELECT $1, $2, severity, title, description,
                   cve_id, affected_component, affected_version, fixed_version,
                   source, source_url, finding_class, match_basis
            FROM scan_findings
            WHERE scan_result_id = $3
            "#,
        )
        .bind(target_scan_id)
        .bind(artifact_id)
        .bind(source_scan_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Self::copy_packages_in_tx(&mut tx, target_scan_id, artifact_id, source_scan_id).await?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        scan_completed();
        Ok(updated)
    }

    /// Mark a scan as completed with severity counts and provenance.
    ///
    /// `scanner_version` is the binary version that produced the report
    /// (e.g. `trivy-0.62.1`). `started_at` is the wall-clock timestamp of
    /// when the scanner subprocess was kicked off (captured by the
    /// orchestrator just before invoking `Scanner::scan`). Both fields are
    /// persisted so consumers (E2E tests, operators) can verify a scan
    /// actually ran and reproduce its result against the same scanner
    /// version. See issue #902.
    ///
    /// `scan_completeness_reason` (#4036) is the human-readable why behind a
    /// non-`complete` `scan_completeness` (e.g. which scanner cataloged no
    /// components); `None` for ordinary completions.
    ///
    /// `vuln_db` (#3014) is the vulnerability database the scanner graded
    /// against; `None` (no database, or not reported) is stored as NULL in
    /// both `vuln_db_version` and `vuln_db_published_at`.
    ///
    /// Returns whether the row was settled: `false` when a queued job's claim
    /// was recovered for a rerun (see `scan_queue::claim_still_held`), and the
    /// caller must not act on these totals (#6423).
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_scan(
        &self,
        scan_id: Uuid,
        findings_count: i32,
        critical: i32,
        high: i32,
        medium: i32,
        low: i32,
        info: i32,
        scanner_version: Option<&str>,
        started_at: chrono::DateTime<chrono::Utc>,
        scan_completeness: &str,
        pin_identity: Option<&str>,
        scan_completeness_reason: Option<&str>,
        vuln_db: Option<&VulnDbProvenance>,
    ) -> Result<bool> {
        // #6232: a queued job settles its rows only while it holds its claim.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return Ok(false);
        }
        sqlx::query!(
            r#"
            UPDATE scan_results
            SET status = 'completed', findings_count = $2,
                critical_count = $3, high_count = $4, medium_count = $5,
                low_count = $6, info_count = $7, completed_at = NOW(),
                scanner_version = COALESCE($8, scanner_version),
                started_at = $9,
                scan_completeness = $10,
                pin_identity = $11,
                scan_completeness_reason = $12,
                vuln_db_version = $13,
                vuln_db_published_at = $14
            WHERE id = $1
            "#,
            scan_id,
            findings_count,
            critical,
            high,
            medium,
            low,
            info,
            scanner_version,
            started_at,
            scan_completeness,
            pin_identity,
            scan_completeness_reason,
            vuln_db.map(|p| p.version.as_str()),
            vuln_db.and_then(|p| p.published_at),
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // #5942: a row a retry reopened carried the recorded failure until
        // now; the completion supersedes it. So does a slow worker's verdict
        // on a row recovery failed on the job's last attempt (#6423).
        sqlx::query(
            "UPDATE scan_results SET error_message = NULL \
             WHERE id = $1 AND status = 'completed' \
               AND (starts_with(error_message, $2) OR error_message = $3)",
        )
        .bind(scan_id)
        .bind(crate::services::scan_state::RETRYING_AFTER_FAILURE_PREFIX)
        .bind(crate::services::scan_queue::RECOVERED_SCAN_REASON)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        scan_completed();
        Ok(true)
    }

    /// Mark a scan as failed with an error message and (when known) the
    /// scanner binary version + start timestamp. `scanner_version` is
    /// `None` when the scanner crashed before its version could be
    /// captured (e.g. binary missing); `started_at` is always set to when
    /// the orchestrator kicked off the scan attempt.
    pub async fn fail_scan(
        &self,
        scan_id: Uuid,
        error: &str,
        scanner_version: Option<&str>,
        started_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        // #6232: a queued job settles its rows only while it holds its claim.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return Ok(());
        }
        sqlx::query!(
            r#"
            UPDATE scan_results
            SET status = 'failed', error_message = $2, completed_at = NOW(),
                scanner_version = COALESCE($3, scanner_version),
                started_at = $4
            WHERE id = $1
            "#,
            scan_id,
            error,
            scanner_version,
            started_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        scan_completed();
        Ok(())
    }

    /// Fail `scan_id` with `error` only if it is still `running`, and return
    /// the checksum of the bytes it was prepared for (`Some(None)` when the
    /// row carries none), or `None` when the row is already terminal or gone
    /// (#5830).
    ///
    /// Used for a trigger's pre-allocated rows once the scan has returned:
    /// a row the scan finished is left alone, and one it never reached ends
    /// `failed` with its inventory `failed`, as a scanner that errored does,
    /// instead of sitting `running` until the stuck-scan janitor reaps it.
    /// `started_at` is kept, so the row still says when the scan was queued.
    pub async fn fail_scan_if_running(
        &self,
        scan_id: Uuid,
        error: &str,
    ) -> Result<Option<Option<String>>> {
        // #6232: a queued job settles its rows only while it holds its claim.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return Ok(None);
        }
        // Runtime query (not `query!`) so the `.sqlx/` offline cache needs
        // no new entry, as in `cleanup_stuck_scans_with_limit`.
        let row: Option<(Option<String>,)> = sqlx::query_as(
            r#"
            UPDATE scan_results
            SET status = 'failed', error_message = $2, completed_at = NOW(),
                inventory_status = 'failed'
            WHERE id = $1 AND status = 'running'
            RETURNING checksum_sha256::text
            "#,
        )
        .bind(scan_id)
        .bind(error)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if row.is_some() {
            scan_completed();
        }
        Ok(row.map(|(checksum,)| checksum))
    }

    /// Record on a `running` scan row the checksum of the bytes the worker is
    /// about to scan (GHSA-g5cx-gp8x-3whr). A row a trigger prepared carries
    /// the checksum the artifact held when the scan was requested; when the
    /// artifact was overwritten before the worker read it, the verdict the
    /// worker writes into that row is about other bytes, and filed under the
    /// requested checksum it would speak for those bytes if they came back.
    /// A terminal row is left as it is. Returns whether the row was stamped.
    pub async fn stamp_running_scan_checksum(&self, scan_id: Uuid, checksum: &str) -> Result<bool> {
        // As `reopen_failed_scan`: a queued job writes only while it holds
        // its claim.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return Ok(false);
        }
        let stamped = sqlx::query(
            "UPDATE scan_results SET checksum_sha256 = $2 \
             WHERE id = $1 AND status = 'running' \
               AND checksum_sha256 IS DISTINCT FROM $2::bpchar",
        )
        .bind(scan_id)
        .bind(checksum)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(stamped > 0)
    }

    /// Put a trigger's pre-allocated row that an earlier attempt of the same
    /// queued job left `failed` back to `running` before the retry uses it
    /// (#5942):
    ///
    /// - `started_at` moves to now, so the stuck-scan janitor (which reaps by
    ///   `started_at`) times the retry from its own start, not from the first
    ///   attempt or the queue time;
    /// - the `failed` inventory is cleared. The completion time is KEPT (the
    ///   failed attempt's): the per-scanner "latest row" readers
    ///   (`LATEST_PER_SCAN_TYPE_SQL`, the repository coverage windows) order
    ///   by `completed_at DESC NULLS LAST`, and a NULL would let an older
    ///   completed row of the same scanner outrank the reopened one, hiding
    ///   the failure below. The retry's own completion or failure sets it to
    ///   now;
    /// - the recorded failure is KEPT, under
    ///   [`RETRYING_AFTER_FAILURE_PREFIX`](crate::services::scan_state::RETRYING_AFTER_FAILURE_PREFIX):
    ///   the gates count the row as that failure until the retry completes it
    ///   or fails it again, so `block_on_fail` neither lets the artifact
    ///   through nor releases its hold while the retry runs;
    /// - the attempt's `scan_findings` and `scan_packages` stay until the
    ///   retry writes its own result ([`Self::create_findings_for_row`],
    ///   [`Self::convert_to_reused`]), which replaces them in one
    ///   transaction, so a `max_severity` policy keeps seeing them too.
    ///
    /// A row in any other state is left alone. Returns whether it was reopened.
    pub async fn reopen_failed_scan(&self, scan_id: Uuid) -> Result<bool> {
        // #6232: a queued job settles its rows only while it holds its claim.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return Ok(false);
        }
        // Runtime query, as in `fail_scan_if_running`.
        let reopened = sqlx::query(
            r#"
            UPDATE scan_results
            SET status = 'running',
                error_message = $2 || COALESCE(error_message, 'no error recorded'),
                inventory_status = 'complete', started_at = NOW()
            WHERE id = $1 AND status = 'failed'
            "#,
        )
        .bind(scan_id)
        .bind(crate::services::scan_state::RETRYING_AFTER_FAILURE_PREFIX)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(reopened > 0)
    }

    /// Inside `tx`, holding the row lock: when `scan_id` is a row reopened for
    /// a retry (#5942), delete the failed attempt's findings and packages, as
    /// the retry's own result is written in the same transaction. With
    /// `drop_marker` the retry marker goes too, for a caller that completes
    /// the row in that transaction; otherwise the marker stays until the
    /// completion ([`Self::complete_scan`]) or a new failure replaces it, so
    /// the row never reads as a plain first run in between. Returns whether
    /// it was such a row.
    async fn clear_retry_leftovers(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        scan_id: Uuid,
        drop_marker: bool,
    ) -> Result<bool> {
        let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
        let marker: Option<(Option<String>,)> =
            sqlx::query_as("SELECT error_message FROM scan_results WHERE id = $1 FOR UPDATE")
                .bind(scan_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?;
        let retrying = marker.and_then(|(m,)| m).is_some_and(|m| {
            m.starts_with(crate::services::scan_state::RETRYING_AFTER_FAILURE_PREFIX)
        });
        if !retrying {
            return Ok(false);
        }
        let drop = "UPDATE scan_results SET error_message = NULL WHERE id = $1";
        let statements = [
            "DELETE FROM scan_findings WHERE scan_result_id = $1",
            "DELETE FROM scan_packages WHERE scan_result_id = $1",
        ];
        for sql in statements.into_iter().chain(drop_marker.then_some(drop)) {
            sqlx::query(sql)
                .bind(scan_id)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
        }
        Ok(true)
    }

    /// [`Self::create_findings`] for a trigger's pre-allocated row: when an
    /// earlier attempt's retry reopened it (#5942), its leftover findings and
    /// packages are replaced, in one transaction, by this attempt's findings,
    /// so the row never holds both attempts' and never holds neither.
    pub async fn create_findings_for_row(
        &self,
        scan_result_id: Uuid,
        artifact_id: Uuid,
        findings: &[RawFinding],
    ) -> Result<()> {
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Self::clear_retry_leftovers(&mut tx, scan_result_id, false).await?;
        insert_findings(&mut *tx, scan_result_id, artifact_id, findings).await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Mark a scan as `not_applicable` (#1470): the scanner does not apply to
    /// this artifact's format, so it never ran. This is a distinct terminal
    /// status from `failed` (which is reserved for a scanner that started and
    /// crashed/errored). The human-readable `reason` is stored in
    /// `error_message` for display, but consumers must classify the row off the
    /// `not_applicable` status rather than the message text. No findings or
    /// counts are written; this row is benign and must not be treated as a
    /// failure or as a pass-with-findings.
    pub async fn mark_not_applicable(
        &self,
        scan_id: Uuid,
        reason: &str,
        started_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        // #6232: a queued job settles its rows only while it holds its claim.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if !crate::services::scan_queue::claim_still_held(&mut tx).await? {
            return Ok(());
        }
        sqlx::query!(
            r#"
            UPDATE scan_results
            SET status = 'not_applicable', error_message = $2, completed_at = NOW(),
                started_at = $3
            WHERE id = $1
            "#,
            scan_id,
            reason,
            started_at,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        scan_completed();
        Ok(())
    }

    /// Create a terminal `not_applicable` scan row for the InsertFresh path
    /// (#1470, #1648): the auto-scan-on-upload flow has no pre-allocated row, so
    /// a non-applicable scanner previously wrote nothing and the artifact
    /// classified as `NeverScanned` (falsely BLOCKED under `block_unscanned`).
    /// Recording the row here gives a deterministic, benign terminal record
    /// that promotion gating treats as scanned-OK rather than unscanned.
    pub async fn create_not_applicable_scan(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        scan_type: &str,
        reason: &str,
        checksum_sha256: Option<&str>,
    ) -> Result<ScanResult> {
        let result = sqlx::query_as!(
            ScanResult,
            r#"
            INSERT INTO scan_results
                (artifact_id, repository_id, scan_type, status, error_message,
                 started_at, completed_at, checksum_sha256)
            VALUES ($1, $2, $3, 'not_applicable', $4, NOW(), NOW(), $5)
            RETURNING id, artifact_id, repository_id, scan_type, status,
                      findings_count, critical_count, high_count, medium_count, low_count, info_count,
                      scanner_version, error_message, started_at, completed_at, created_at,
                      is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            "#,
            artifact_id,
            repository_id,
            scan_type,
            reason,
            checksum_sha256,
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        scan_completed();
        Ok(result)
    }

    /// Get a scan result by ID.
    pub async fn get_scan(&self, scan_id: Uuid) -> Result<ScanResult> {
        sqlx::query_as!(
            ScanResult,
            r#"
            SELECT id, artifact_id, repository_id, scan_type, status,
                   findings_count, critical_count, high_count, medium_count, low_count, info_count,
                   scanner_version, error_message, started_at, completed_at, created_at,
                   is_reused, source_scan_id, scan_completeness, scan_completeness_reason,
                      vuln_db_version, vuln_db_published_at
            FROM scan_results
            WHERE id = $1
            "#,
            scan_id,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Scan result not found".to_string()))
    }

    /// List scan rows, newest first, with the caller's optional filters.
    /// Scans of a soft-deleted artifact are left out (#5244), except when
    /// listing one artifact's scans, so an admin still sees them in the trash.
    ///
    /// `scan_type` (#3410) narrows the listing to one engine. It is validated
    /// against the CHECK-constraint vocabulary in the handler before it gets
    /// here, so an unknown engine is a `400` rather than an empty page. Every
    /// filter is applied in SQL alongside the existing `LIMIT`/`OFFSET`, so
    /// `total` counts the FILTERED set and pagination stays consistent with
    /// what the page returns.
    pub async fn list_scans(
        &self,
        repository_id: Option<Uuid>,
        artifact_id: Option<Uuid>,
        status: Option<&str>,
        scan_type: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<ScanResult>, i64)> {
        self.list_scans_served_only(
            repository_id,
            artifact_id,
            status,
            scan_type,
            &crate::services::search_service::McpServedOnly::default(),
            offset,
            limit,
        )
        .await
    }

    /// [`Self::list_scans`] showing a scan of one of `served_only.repos` (MCP
    /// registries the caller does not hold, #5253) only when its artifact is
    /// in `served_only.served`, so the scans of a version the caller is not
    /// served, and of a row the served set does not name, are left out in
    /// SQL (fail closed) and `total` and the page count only the rest.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_scans_served_only(
        &self,
        repository_id: Option<Uuid>,
        artifact_id: Option<Uuid>,
        status: Option<&str>,
        scan_type: Option<&str>,
        served_only: &crate::services::search_service::McpServedOnly,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<ScanResult>, i64)> {
        const FILTER: &str = "($1::uuid IS NULL OR repository_id = $1) \
              AND ($2::uuid IS NULL OR artifact_id = $2) \
              AND ($3::text IS NULL OR status = $3) \
              AND ($4::text IS NULL OR scan_type = $4) \
              AND (repository_id <> ALL($5) OR artifact_id = ANY($6)) \
              AND ($2::uuid IS NOT NULL OR NOT EXISTS (SELECT 1 FROM artifacts a \
                              WHERE a.id = scan_results.artifact_id AND a.is_deleted))";
        let page_sql = format!(
            "SELECT id, artifact_id, repository_id, scan_type, status, \
                    findings_count, critical_count, high_count, medium_count, low_count, \
                    info_count, scanner_version, error_message, started_at, completed_at, \
                    created_at, is_reused, source_scan_id, scan_completeness, \
                    scan_completeness_reason, vuln_db_version, vuln_db_published_at \
             FROM scan_results WHERE {FILTER} \
             ORDER BY created_at DESC, id DESC LIMIT $7 OFFSET $8"
        );
        let results = sqlx::query_as::<_, ScanResult>(sqlx::AssertSqlSafe(page_sql))
            .bind(repository_id)
            .bind(artifact_id)
            .bind(status)
            .bind(scan_type)
            .bind(&served_only.repos)
            .bind(&served_only.served)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let count_sql = format!("SELECT COUNT(*) FROM scan_results WHERE {FILTER}");
        // Planned per call: after five runs a cached statement can switch to
        // the generic plan, a nested-loop anti join that probes `artifacts`
        // once per scan row (2 s instead of 0.4 s for 1.5M scans, #5244)
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_sql))
            .persistent(false)
            .bind(repository_id)
            .bind(artifact_id)
            .bind(status)
            .bind(scan_type)
            .bind(&served_only.repos)
            .bind(&served_only.served)
            .fetch_one(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok((results, total))
    }

    // -----------------------------------------------------------------------
    // Findings
    // -----------------------------------------------------------------------

    /// Batch insert the full package inventory for a completed scan (#903).
    /// Each row is one package the scanner saw, vulnerable or not, so the
    /// SBOM read path can return the complete dep tree.
    ///
    /// Implementation (#1158): a single
    /// `INSERT ... SELECT * FROM UNNEST($1::text[], $2::text[], ...) ...`
    /// statement replaces the per-row loop. One round-trip regardless of
    /// package count (300+ for express-style lockfiles, 1000+ for Java
    /// multi-modules), and the statement is atomic: either all surviving
    /// rows (after ON CONFLICT dedup) commit or none do, which closes the
    /// "partial-write on row N" hole the original per-row implementation
    /// left open.
    ///
    /// Conflict handling: the unique index is
    /// `(scan_result_id, name, COALESCE(version, ''))`. When a scanner
    /// emits the same `(name, version)` twice within a single report (e.g.
    /// Trivy listing a Maven artifact both in its standalone Packages
    /// block AND inline on a vulnerability row, often with one PURL set
    /// and the other empty) the conflict resolution uses
    /// `DO UPDATE ... COALESCE(scan_packages.col, EXCLUDED.col)` so any
    /// newly-supplied `purl`, `license`, or `source_target` value promotes
    /// over a previously-NULL row. `ON CONFLICT DO NOTHING` would lose
    /// whichever value lost the race; this keeps the first non-null value,
    /// the closest thing to "more specific wins" without inventing an
    /// ordering rule.
    pub async fn create_packages(
        &self,
        scan_result_id: Uuid,
        artifact_id: Uuid,
        packages: &[RawPackage],
    ) -> Result<()> {
        if packages.is_empty() {
            return Ok(());
        }

        // Postgres rejects ON CONFLICT DO UPDATE that would touch the
        // same row twice in one statement, so dedupe the input before
        // building the UNNEST arrays. See `merge_packages_for_batch`
        // for the COALESCE-first-non-null-wins merge rule.
        let deduped = merge_packages_for_batch(packages);

        // Build parallel arrays for UNNEST. Postgres expects each unnest
        // column as its own array; `name` is NOT NULL but `version`,
        // `purl`, `license`, and `source_target` are nullable. UNNEST over
        // `text[]` propagates NULL elements correctly so Option<String>
        // values pass through unchanged.
        let names: Vec<&str> = deduped.iter().map(|p| p.name.as_str()).collect();
        let versions: Vec<Option<&str>> = deduped.iter().map(|p| p.version.as_deref()).collect();
        let purls: Vec<Option<&str>> = deduped.iter().map(|p| p.purl.as_deref()).collect();
        let licenses: Vec<Option<&str>> = deduped.iter().map(|p| p.license.as_deref()).collect();
        let source_targets: Vec<Option<&str>> =
            deduped.iter().map(|p| p.source_target.as_deref()).collect();

        sqlx::query!(
            r#"
            INSERT INTO scan_packages (scan_result_id, artifact_id, name,
                version, purl, license, source_target)
            SELECT $1, $2, name, version, purl, license, source_target
            FROM UNNEST(
                $3::text[],
                $4::text[],
                $5::text[],
                $6::text[],
                $7::text[]
            ) AS t(name, version, purl, license, source_target)
            ON CONFLICT (scan_result_id, name, COALESCE(version, ''))
                DO UPDATE SET
                    purl = COALESCE(scan_packages.purl, EXCLUDED.purl),
                    license = COALESCE(scan_packages.license, EXCLUDED.license),
                    source_target = COALESCE(scan_packages.source_target,
                                             EXCLUDED.source_target)
            "#,
            scan_result_id,
            artifact_id,
            &names as &[&str],
            &versions as &[Option<&str>],
            &purls as &[Option<&str>],
            &licenses as &[Option<&str>],
            &source_targets as &[Option<&str>],
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }

    /// Batch insert findings for a completed scan.
    ///
    /// Implementation (#1158): single-statement UNNEST insert, same shape
    /// as `create_packages`. Atomic: row N+1 cannot land while row N
    /// failed, so the `findings_count` written by `complete_scan` and the
    /// actual `scan_findings` row count stay in lockstep.
    pub async fn create_findings(
        &self,
        scan_result_id: Uuid,
        artifact_id: Uuid,
        findings: &[RawFinding],
    ) -> Result<()> {
        insert_findings(&self.db, scan_result_id, artifact_id, findings).await
    }

    /// Finding identities from the LATEST completed `dependency` scan of one
    /// artifact, for the #4044 cross-scan dedup.
    ///
    /// Returns `(cve_id, title, source, affected_component,
    /// affected_version)` rows. The caller normalizes them through
    /// [`crate::services::component_dedup::ArtifactComponentScope`], so this
    /// query deliberately returns raw rows: what counts as "the same
    /// component" is the alias graph's decision, and the graph lives in
    /// Rust, not in SQL.
    ///
    /// Windowed to the latest completed `dependency` scan (the same
    /// `latest_scans` shape the repo counts use) so a stale scan's findings
    /// never suppress a fresh catalog match. Runtime-checked (`query_as`,
    /// not the macro) so the query needs no `.sqlx` entry — it is read-only
    /// and any error fails OPEN at the caller (findings are kept, never
    /// wrongly suppressed).
    #[allow(clippy::type_complexity)]
    pub async fn latest_dependency_scan_finding_identities(
        &self,
        artifact_id: Uuid,
    ) -> Result<
        Vec<(
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        )>,
    > {
        sqlx::query_as(
            r#"
            WITH latest AS (
                SELECT DISTINCT ON (artifact_id, scan_type) id
                FROM scan_results
                WHERE artifact_id = $1
                  AND scan_type = 'dependency'
                  AND status = 'completed'
                ORDER BY artifact_id, scan_type,
                         completed_at DESC NULLS LAST, created_at DESC
            )
            SELECT sf.cve_id, sf.title, sf.source,
                   sf.affected_component, sf.affected_version
            FROM scan_findings sf
            JOIN latest l ON l.id = sf.scan_result_id
            "#,
        )
        .bind(artifact_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Put back the completeness a scan row would have had, after the
    /// orchestrator wrote it `not_cataloged` provisionally and the finished
    /// scan set turned out to have assessed the artifact (#4154). Resets the
    /// inventory status the provisional write marked partial. Runtime query
    /// (not the macro) so it needs no offline query metadata.
    pub async fn restore_completeness(
        &self,
        scan_id: Uuid,
        scan_completeness: &str,
        reason: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE scan_results \
             SET scan_completeness = $2, \
                 scan_completeness_reason = $3, \
                 inventory_status = 'complete' \
             WHERE id = $1 AND status = 'completed'",
        )
        .bind(scan_id)
        .bind(scan_completeness)
        .bind(reason)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    ///
    /// Called by the scanner orchestrator when `create_packages` returns
    /// an error: the scan itself succeeded, the SBOM is degraded, and the
    /// operator-visible state needs to reflect that without rewriting any
    /// of the count fields owned by `complete_scan`. Taking a typed
    /// `InventoryStatus` rather than `&str` rules out typo-class bugs at
    /// the call site; the CHECK constraint on the column remains the
    /// belt-and-suspenders defence against schema drift.
    pub async fn set_inventory_status(
        &self,
        scan_id: Uuid,
        inventory_status: InventoryStatus,
    ) -> Result<()> {
        let status_str = inventory_status.as_db_str();
        let result = sqlx::query!(
            r#"
            UPDATE scan_results
            SET inventory_status = $2
            WHERE id = $1
            "#,
            scan_id,
            status_str,
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Surface missing-row writes as an error rather than silent
        // success (#1188-R3): the orchestrator's failure-then-status
        // path depends on this UPDATE landing; a row deleted between
        // create_packages failure and set_inventory_status would
        // otherwise lose the partial state silently.
        if result.rows_affected() != 1 {
            return Err(AppError::NotFound(format!(
                "scan_result {scan_id} not found while setting inventory_status"
            )));
        }

        Ok(())
    }

    /// Find artifact IDs whose latest completed scan predates the
    /// `scan_packages` table creation (migration 085), so an admin caller
    /// can enqueue rescans to populate the inventory (#1155).
    ///
    /// Semantics: an artifact is "missing inventory" when its LATEST
    /// completed scan has no `scan_packages` rows tied to it (#1188-R3).
    /// Earlier versions of this query looked at `scan_packages` across
    /// all scans of the artifact, which incorrectly excluded artifacts
    /// whose old scan had rows but whose most recent rescan failed to
    /// persist packages -- exactly the degraded state the backfill is
    /// for.
    ///
    /// Legitimate empty-inventory scanners (e.g. OpenSCAP) will still
    /// surface here; that is acceptable because rescanning them is a
    /// no-op for the package list and runs cheap.
    ///
    /// The query is bounded by `limit` because operator endpoints are
    /// dispatch-and-return: a 100k-artifact backfill that streams every
    /// row inline would tie up an HTTP worker thread. The handler chunks
    /// the work by re-calling this method until it returns < limit.
    /// Results are ordered by `artifact_id` for stable iteration across
    /// polled calls.
    pub async fn list_artifacts_missing_inventory(&self, limit: i64) -> Result<Vec<Uuid>> {
        let rows = sqlx::query_scalar!(
            r#"
            WITH latest_scan AS (
                SELECT DISTINCT ON (sr.artifact_id)
                    sr.artifact_id, sr.id
                FROM scan_results sr
                JOIN artifacts a ON a.id = sr.artifact_id
                WHERE sr.status = 'completed' AND NOT a.is_deleted
                ORDER BY sr.artifact_id, sr.created_at DESC
            )
            SELECT artifact_id AS "artifact_id!"
            FROM latest_scan ls
            WHERE NOT EXISTS (
                SELECT 1 FROM scan_packages sp WHERE sp.scan_result_id = ls.id
            )
            ORDER BY artifact_id
            LIMIT $1
            "#,
            limit,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(rows)
    }

    /// Get findings for a scan result with pagination.
    /// List one scan's findings, severity-ordered, with the caller's optional
    /// filters (#3410).
    ///
    /// `severity` is validated against the canonical vocabulary in the handler;
    /// `source` and `cve_id` are bounded free text matched exactly. All three
    /// are applied in SQL, so `total` counts the FILTERED set and the existing
    /// `LIMIT`/`OFFSET` contract is unchanged.
    pub async fn list_findings(
        &self,
        scan_result_id: Uuid,
        filter: &FindingListFilter<'_>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<ScanFinding>, i64)> {
        let FindingListFilter {
            severity,
            source,
            cve_id,
            finding_class,
            match_basis,
        } = *filter;
        // #5153: acknowledged state comes from the decisions, through the view.
        let sql = format!(
            r#"
            SELECT {SCAN_FINDING_COLUMNS}
            FROM scan_findings_effective
            WHERE scan_result_id = $1
              AND ($2::text IS NULL OR severity = $2)
              AND ($3::text IS NULL OR source = $3)
              AND ($4::text IS NULL OR cve_id = $4)
              AND ($7::text IS NULL OR finding_class = $7)
              AND ($8::text IS NULL OR match_basis = $8)
            ORDER BY
                CASE severity
                    WHEN 'critical' THEN 0
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3
                    WHEN 'info' THEN 4
                END,
                created_at DESC,
                id
            LIMIT $5 OFFSET $6
            "#
        );
        let findings = sqlx::query_as::<_, ScanFinding>(sqlx::AssertSqlSafe(sql))
            .bind(scan_result_id)
            .bind(severity)
            .bind(source)
            .bind(cve_id)
            .bind(limit)
            .bind(offset)
            .bind(finding_class)
            .bind(match_basis)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM scan_findings
            WHERE scan_result_id = $1
              AND ($2::text IS NULL OR severity = $2)
              AND ($3::text IS NULL OR source = $3)
              AND ($4::text IS NULL OR cve_id = $4)
              AND ($5::text IS NULL OR finding_class = $5)
              AND ($6::text IS NULL OR match_basis = $6)
            "#,
        )
        .bind(scan_result_id)
        .bind(severity)
        .bind(source)
        .bind(cve_id)
        .bind(finding_class)
        .bind(match_basis)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((findings, total))
    }

    /// Acknowledge a finding (accept risk): record a decision about its identity
    /// (#5153, [`crate::services::finding_acknowledgements`]) and return the row
    /// with the state of the repository decided, which need not be the row's own.
    pub async fn acknowledge_finding(
        &self,
        finding_id: Uuid,
        actor: &crate::services::finding_acknowledgements::AckActor,
        reason: &str,
        options: crate::services::finding_acknowledgements::AcknowledgeOptions,
    ) -> Result<ScanFinding> {
        let decision =
            crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                self.db.clone(),
            )
            .acknowledge_finding(finding_id, actor, Some(reason), options)
            .await?;
        self.get_finding_as_decided(finding_id, decision.repository_id)
            .await
    }

    /// The row, with its acknowledged fields as they stand in `repository_id`.
    /// `None`, an every-repository decision, is the row's own state.
    async fn get_finding_as_decided(
        &self,
        finding_id: Uuid,
        repository_id: Option<Uuid>,
    ) -> Result<ScanFinding> {
        let mut finding = self.get_finding(finding_id).await?;
        if let Some(repository_id) = repository_id {
            let decision =
                crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                    self.db.clone(),
                )
                .decision_in_repository(finding_id, repository_id)
                .await?;
            finding.is_acknowledged = decision.is_some();
            finding.acknowledgement_id = decision.as_ref().map(|d| d.id);
            finding.acknowledged_by = decision.as_ref().and_then(|d| d.acknowledged_by);
            finding.acknowledged_reason = decision.as_ref().and_then(|d| d.reason.clone());
            finding.acknowledged_at = decision.as_ref().map(|d| d.acknowledged_at);
            finding.acknowledgement_expires_at = decision.as_ref().and_then(|d| d.expires_at);
        }
        Ok(finding)
    }

    /// One finding with its effective acknowledged state.
    async fn get_finding(&self, finding_id: Uuid) -> Result<ScanFinding> {
        let sql =
            format!("SELECT {SCAN_FINDING_COLUMNS} FROM scan_findings_effective WHERE id = $1");
        sqlx::query_as::<_, ScanFinding>(sqlx::AssertSqlSafe(sql))
            .bind(finding_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::NotFound("Finding not found".to_string()))
    }

    /// Recompute the security score of the repository holding `artifact_id`
    /// after its findings changed outside a scan (an acknowledgement or its
    /// revocation). Without it the per-repository row kept counting a finding
    /// the dashboard tiles had already dropped (#4338). Best-effort: the
    /// triage change is committed either way, so a failed recompute is
    /// logged, not returned, and the next scan of the repository repairs it.
    pub async fn refresh_score_for_artifact(&self, artifact_id: Uuid) {
        let repository_id: Option<Uuid> = match sqlx::query_scalar(
            "SELECT repository_id FROM artifacts WHERE id = $1",
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(%artifact_id, error = %e, "security score refresh: repository lookup failed");
                return;
            }
        };
        if let Some(repository_id) = repository_id {
            if let Err(e) = self.recalculate_score(repository_id).await {
                tracing::warn!(%repository_id, error = %e, "security score refresh failed");
            }
        }
    }

    /// Revoke the decision covering a finding, as far as the actor has authority
    /// (#5153), and return the row with the state of the repository asked about.
    /// `acknowledgements_left_effective` counts what stayed.
    pub async fn revoke_acknowledgment(
        &self,
        finding_id: Uuid,
        repository_id: Option<Uuid>,
        actor: &crate::services::finding_acknowledgements::AckActor,
    ) -> Result<ScanFinding> {
        let outcome =
            crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                self.db.clone(),
            )
            .revoke_finding(finding_id, repository_id, actor)
            .await?;
        let mut finding = self
            .get_finding_as_decided(finding_id, repository_id)
            .await?;
        finding.acknowledgements_left_effective = Some(outcome.left_effective);
        Ok(finding)
    }

    // -----------------------------------------------------------------------
    // Security scores
    // -----------------------------------------------------------------------

    /// Recalculate and materialize the security score for a repository.
    ///
    /// Recalculations of one repository are serialized (#5006). Every caller
    /// (scan completion, the delete refresher, triage changes, the ingest
    /// handler) goes through here, and two scans of one repository often
    /// finish together. A recalculation holds a per-repository advisory lock
    /// while it reads and writes, and an attempt that hits a serialization
    /// failure is retried under the same lock, so the stored score always
    /// comes from a snapshot that includes every recalculation committed
    /// before it. Before #5006 the loser of such a race returned 40001, and
    /// the winner's score, computed before the loser's scan had committed,
    /// stayed until the next scan or delete in the repository.
    ///
    /// The lock is taken on the connection (session level) before the
    /// REPEATABLE READ transaction begins, so the snapshot is always taken
    /// after the previous holder's commit, and waiters get the lock in the
    /// order they asked for it. #5007 took a transaction-level lock instead,
    /// which had to be the transaction's first statement and so came after
    /// its snapshot: an attempt that found the lock busy had to roll back
    /// and start over, it counted against the attempt cap, and the last
    /// attempt computed from the stale snapshot and failed with 40001. A burst
    /// of 6 or more recalculations of one repository answered 500 (#5891).
    ///
    /// Waiters in one process queue on [`score_recalc_turn`] before they take
    /// a pool connection, so a burst in one repository holds one connection
    /// per replica, not one per waiter (#6315)
    pub async fn recalculate_score(&self, repository_id: Uuid) -> Result<RepoSecurityScore> {
        let turn = score_recalc_turn(repository_id).await;
        let _turn = turn.lock().await;
        self.recalculate_score_under_advisory_lock(repository_id)
            .await
    }

    /// [`Self::recalculate_score`] without the in-process turn: what waiters
    /// on different replicas run against each other
    async fn recalculate_score_under_advisory_lock(
        &self,
        repository_id: Uuid,
    ) -> Result<RepoSecurityScore> {
        let lock_key = score_recalc_lock_key(repository_id);
        let mut guard = ScoreRecalcLock {
            conn: Some(
                self.db
                    .acquire()
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?,
            ),
        };
        let conn = guard.conn.as_mut().expect("set above");
        // Autocommit statement: no transaction, so no snapshot is held while
        // it waits.
        sqlx::query("SELECT pg_advisory_lock(hashtextextended($1, 0))")
            .bind(&lock_key)
            .execute(&mut **conn)
            .await?;

        let mut attempt = 1;
        let result = loop {
            match Self::recalculate_score_locked(conn, repository_id).await {
                Ok(score) => break Ok(score),
                Err(err)
                    if attempt < SCORE_RECALC_MAX_ATTEMPTS && is_score_recalc_conflict(&err) =>
                {
                    let jitter: f64 = rand::random();
                    let base_ms = 20 * u64::from(attempt);
                    let jitter_ms = (base_ms as f64 * jitter).round() as u64;
                    tokio::time::sleep(Duration::from_millis(base_ms + jitter_ms)).await;
                    tracing::debug!(
                        %repository_id,
                        attempt,
                        "security score recalculation hit a serialization conflict; retrying"
                    );
                }
                Err(err) => break Err(err),
            }
            attempt += 1;
        };

        // A failed attempt's transaction is rolled back before this runs
        // (sqlx flushes the queued ROLLBACK first).
        match sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
            .bind(&lock_key)
            .fetch_one(&mut **conn)
            .await
        {
            // Released: the connection can go back to the pool.
            Ok(true) => guard.release(),
            // The guard closes the connection, which releases the lock.
            Ok(false) => tracing::warn!(
                %repository_id,
                "security score lock was not held at unlock; closing the connection"
            ),
            Err(e) => tracing::warn!(
                %repository_id,
                error = %e,
                "could not release the security score lock; closing the connection"
            ),
        }
        result
    }

    /// One attempt of [`Self::recalculate_score`], run on `conn` while it
    /// holds the repository's score lock.
    async fn recalculate_score_locked(
        conn: &mut sqlx::PgConnection,
        repository_id: Uuid,
    ) -> Result<RepoSecurityScore> {
        // Wrap the three sequential queries (counts, last_scan_at, upsert)
        // in a single REPEATABLE READ transaction so all three statements
        // observe the same snapshot. The default sqlx transaction is
        // READ COMMITTED, where each statement re-evaluates the snapshot,
        // so a concurrent writer that commits between the first and second
        // SELECT remains visible to the second - the very interleaving
        // #1059 was filed to close. REPEATABLE READ pins the snapshot at
        // the first statement and forces the whole tx to read from there.
        // Same race pattern as #1035 (copy_scan_results); see #1059.
        let mut tx = sqlx::Connection::begin(conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        // Use runtime sqlx::query (not the compile-checked macro): the
        // statement has no parameters and returns no rows, so we don't
        // need a cached entry under SQLX_OFFLINE.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // #4338: the shared definition of open vulnerabilities by severity
        // (latest completed scan per (artifact, scan type), one per
        // (artifact, advisory) at its highest reported severity), the same
        // one the dashboard tiles and the Overview summary count, read inside
        // this transaction's snapshot. #962 / #1127 windowed this query to the
        // latest scans; the shared definition keeps that.
        let counts = crate::services::open_findings::severity_counts(
            &mut *tx,
            crate::services::open_findings::FindingScope::Repository(repository_id),
        )
        .await?;

        let critical = count_as_i32(counts.critical);
        let high = count_as_i32(counts.high);
        let medium = count_as_i32(counts.medium);
        let low = count_as_i32(counts.low);
        let acknowledged = count_as_i32(counts.acknowledged);
        // Open vulnerabilities of every severity: what the dashboard's
        // "Open Findings" tile counts across all repositories.
        let total = count_as_i32(counts.open);

        let (score, grade) = compute_security_score(critical, high, medium, low);

        // #2167 fail-closed: detect whether the LATEST scan for any artifact in
        // this repo is `status='failed'` (a scanner errored: trivy DB
        // UNAUTHORIZED, grype "unexpected EOF", etc.) with no newer terminal
        // row superseding it. Mirrors the latest_scans window shape but WITHOUT
        // the `status='completed'` filter so all statuses compete to be the
        // latest — a failed row (fail_scan sets completed_at=NOW()) is ordered
        // against completed rows correctly, and a later `completed` rescan wins
        // the DISTINCT ON and clears the flag.
        //
        // #4036 rides the same window: a latest COMPLETED row with
        // `scan_completeness='not_cataloged'` (a catalog-reporting scanner
        // enumerated no components from a package-archive artifact whose
        // format expects a catalog) also fails closed — its zero findings
        // mean "nothing was assessed", not "clean". A superseding row of any
        // status wins the DISTINCT ON and clears the flag, exactly as for
        // `has_failed_scan`.
        //
        // Scoping (regression guard): a repo with ZERO scan rows yields
        // `EXISTS = false` and is unchanged — absence of scans is NOT a
        // failure. Only an actual `failed` latest row flags the repo.
        let fail_closed = sqlx::query!(
            r#"
            WITH latest_status AS (
                SELECT DISTINCT ON (sr.artifact_id, sr.scan_type)
                       sr.status, sr.scan_completeness
                FROM scan_results sr
                JOIN artifacts a ON a.id = sr.artifact_id
                WHERE a.repository_id = $1
                  AND NOT a.is_deleted
                ORDER BY sr.artifact_id, sr.scan_type,
                         sr.completed_at DESC NULLS LAST, sr.created_at DESC
            )
            SELECT
                EXISTS (
                    SELECT 1 FROM latest_status WHERE status = 'failed'
                ) AS "has_failed!",
                EXISTS (
                    SELECT 1 FROM latest_status
                    WHERE status = 'completed'
                      AND scan_completeness = 'not_cataloged'
                ) AS "has_uncataloged!"
            "#,
            repository_id,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let has_failed_scan = fail_closed.has_failed;
        let has_uncataloged_scan = fail_closed.has_uncataloged;

        // #4154: only some uncataloged artifacts floor the grade (see
        // `uncataloged_floors_grade`): every one in a typed repository, and
        // package-shaped archives in a generic one. A plain generic archive
        // keeps `has_uncataloged_scan` (and its row's reason) without the
        // floor. Runtime query: it only runs when the flag is already set.
        let uncataloged_floors = if has_uncataloged_scan {
            let rows: Vec<(String, String)> = sqlx::query_as(
                r#"
                WITH latest_status AS (
                    SELECT DISTINCT ON (sr.artifact_id, sr.scan_type)
                           sr.artifact_id, sr.status, sr.scan_completeness
                    FROM scan_results sr
                    JOIN artifacts a ON a.id = sr.artifact_id
                    WHERE a.repository_id = $1
                      AND NOT a.is_deleted
                    ORDER BY sr.artifact_id, sr.scan_type,
                             sr.completed_at DESC NULLS LAST, sr.created_at DESC
                )
                SELECT DISTINCT r.format::text, a.path
                FROM latest_status ls
                JOIN artifacts a ON a.id = ls.artifact_id
                JOIN repositories r ON r.id = a.repository_id
                WHERE ls.status = 'completed'
                  AND ls.scan_completeness = 'not_cataloged'
                "#,
            )
            .bind(repository_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
            rows.iter().any(|(format, path)| {
                let filename = path.rsplit('/').next().unwrap_or(path);
                crate::services::scanner_service::uncataloged_floors_grade(format, filename)
            })
        } else {
            false
        };

        // The legacy letter: 1.11 replicas read `grade` and expect the floor
        // (#2167, #4036/#4154), so it is written exactly as before. 1.12 reads
        // the status and the unfloored letter below (#4336).
        let grade_char = legacy_grade_letter(grade, has_failed_scan, uncataloged_floors);

        // #4336: coverage, per live artifact, from the same latest-row window.
        // An artifact is failed if any latest scan failed, else uncataloged if
        // any latest completed scan cataloged nothing, else cataloged when a
        // latest completed scan assessed it (`partial` counted separately).
        let (
            artifact_count,
            failed_count,
            uncataloged_count,
            cataloged_count,
            partial_count,
            assessed_any_count,
        ): (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
            r#"
            WITH latest AS (
                SELECT DISTINCT ON (sr.artifact_id, sr.scan_type)
                       sr.artifact_id, sr.status, sr.scan_completeness
                FROM scan_results sr
                JOIN artifacts a ON a.id = sr.artifact_id
                WHERE a.repository_id = $1
                  AND NOT a.is_deleted
                ORDER BY sr.artifact_id, sr.scan_type,
                         sr.completed_at DESC NULLS LAST, sr.created_at DESC
            ),
            per_artifact AS (
                SELECT artifact_id,
                       bool_or(status = 'failed') AS failed,
                       bool_or(status = 'completed'
                               AND scan_completeness = 'not_cataloged') AS uncataloged,
                       bool_or(status = 'completed'
                               AND scan_completeness IN ('complete', 'partial')) AS cataloged,
                       bool_or(status = 'completed'
                               AND scan_completeness = 'partial') AS partial
                FROM latest
                GROUP BY artifact_id
            )
            SELECT
                (SELECT COUNT(*) FROM artifacts
                  WHERE repository_id = $1 AND NOT is_deleted),
                COUNT(*) FILTER (WHERE failed),
                COUNT(*) FILTER (WHERE NOT failed AND uncataloged),
                COUNT(*) FILTER (WHERE NOT failed AND NOT uncataloged AND cataloged),
                COUNT(*) FILTER (WHERE NOT failed AND NOT uncataloged AND cataloged AND partial),
                COUNT(*) FILTER (WHERE cataloged)
            FROM per_artifact
            "#,
        )
        .bind(repository_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let coverage = ScoreCoverage {
            artifacts: artifact_count,
            scanned: failed_count + uncataloged_count + cataloged_count,
            cataloged: cataloged_count,
            partial: partial_count,
            failed: failed_count,
            uncataloged: uncataloged_count,
        };
        // #4994: the repository's uncataloged policy, read in the same snapshot.
        let uncataloged_policy: Option<String> =
            sqlx::query_scalar("SELECT uncataloged_policy FROM repositories WHERE id = $1")
                .bind(repository_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        let uncataloged_policy = uncataloged_policy
            .as_deref()
            .map(UncatalogedPolicy::from_db)
            .unwrap_or_default();
        let status = repository_grade_status(
            &coverage,
            assessed_any_count > 0,
            critical + high + medium + low + acknowledged + total > 0,
            uncataloged_policy,
        );
        let rated = rated_grade_letter(grade, status);
        let as_i32 = |n: i64| i32::try_from(n).unwrap_or(i32::MAX);

        let last_scan_at = sqlx::query_scalar!(
            r#"
            SELECT MAX(completed_at) as "last_scan_at"
            FROM scan_results
            WHERE repository_id = $1 AND status = 'completed'
            "#,
            repository_id,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        const INSERT: &str = concat!(
            r#"
            INSERT INTO repo_security_scores (repository_id, score, grade, total_findings,
                critical_count, high_count, medium_count, low_count,
                acknowledged_count, last_scan_at, has_failed_scan,
                has_uncataloged_scan, calculated_at, grade_status, rated_grade,
                artifact_count, scanned_count, cataloged_count, partial_count,
                failed_count, uncataloged_count, status_calculated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW(),
                    $13, $14, $15, $16, $17, $18, $19, $20, NOW())
            ON CONFLICT (repository_id)
            DO UPDATE SET
                score = EXCLUDED.score,
                grade = EXCLUDED.grade,
                total_findings = EXCLUDED.total_findings,
                critical_count = EXCLUDED.critical_count,
                high_count = EXCLUDED.high_count,
                medium_count = EXCLUDED.medium_count,
                low_count = EXCLUDED.low_count,
                acknowledged_count = EXCLUDED.acknowledged_count,
                last_scan_at = EXCLUDED.last_scan_at,
                has_failed_scan = EXCLUDED.has_failed_scan,
                has_uncataloged_scan = EXCLUDED.has_uncataloged_scan,
                calculated_at = NOW(),
                grade_status = EXCLUDED.grade_status,
                rated_grade = EXCLUDED.rated_grade,
                artifact_count = EXCLUDED.artifact_count,
                scanned_count = EXCLUDED.scanned_count,
                cataloged_count = EXCLUDED.cataloged_count,
                partial_count = EXCLUDED.partial_count,
                failed_count = EXCLUDED.failed_count,
                uncataloged_count = EXCLUDED.uncataloged_count,
                status_calculated_at = NOW()
            RETURNING "#,
            score_columns!()
        );
        let result = sqlx::query_as::<_, RepoSecurityScore>(INSERT)
            .bind(repository_id)
            .bind(score)
            .bind(grade_char.to_string())
            .bind(total)
            .bind(critical)
            .bind(high)
            .bind(medium)
            .bind(low)
            .bind(acknowledged)
            .bind(last_scan_at)
            .bind(has_failed_scan)
            .bind(has_uncataloged_scan)
            .bind(status.as_str())
            .bind(rated.map(|c| c.to_string()))
            .bind(as_i32(coverage.artifacts))
            .bind(as_i32(coverage.scanned))
            .bind(as_i32(coverage.cataloged))
            .bind(as_i32(coverage.partial))
            .bind(as_i32(coverage.failed))
            .bind(as_i32(coverage.uncataloged))
            .fetch_one(&mut *tx)
            .await?;

        // The upsert and the commit keep the typed error so a serialization
        // failure is recognized and retried (#5006).
        tx.commit().await?;

        Ok(result)
    }

    /// Get the current security score for a repository.
    pub async fn get_score(&self, repository_id: Uuid) -> Result<Option<RepoSecurityScore>> {
        const SQL: &str = concat!(
            "SELECT ",
            score_columns!(),
            " FROM repo_security_scores WHERE repository_id = $1"
        );
        sqlx::query_as::<_, RepoSecurityScore>(SQL)
            .bind(repository_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Get all repository scores for the leaderboard.
    pub async fn get_all_scores(&self) -> Result<Vec<RepoSecurityScore>> {
        const SQL: &str = concat!(
            "SELECT ",
            score_columns!(),
            " FROM repo_security_scores ORDER BY score ASC, critical_count DESC"
        );
        sqlx::query_as::<_, RepoSecurityScore>(SQL)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Get aggregate dashboard summary across all repositories.
    ///
    /// The finding totals (`total_findings` = open vulnerabilities of every
    /// severity, `critical_findings`, `high_findings`) use the shared
    /// definition in [`crate::services::open_findings`] (#4338), which keeps
    /// #962's restriction to the latest completed scan per (artifact, scan
    /// type) and the exclusion of soft-deleted artifacts.
    pub async fn get_dashboard_summary(&self) -> Result<DashboardSummary> {
        // #4338: finding totals come from the shared definition, so the tiles
        // equal the sum of the per-repository rows and the Overview summary.
        let counts = crate::services::open_findings::severity_counts(
            &self.db,
            crate::services::open_findings::FindingScope::All,
        )
        .await?;
        // #4336: the letter tiles count the unfloored letter of repositories
        // that have one (`rated_grade`; never an F floor), and the status
        // tiles count by `grade_status`. A row a 1.11 replica wrote has
        // neither: its status is derived the way `RepoSecurityScore::status`
        // does (a floored letter or a fail-closed flag reads `incomplete`),
        // and its letter is the stored one unless it was floored.
        // #7701: scans of deleted artifacts are left out, as in `list_scans`,
        // so the tile equals that list's total. The condition has no parameter,
        // so a cached plan is no worse than a fresh one (unlike #5244).
        // Subtracting them is cheaper than testing every scan: few artifacts
        // are in the trash, and both counts see the same snapshot.
        let (repos_with_scanning, total_scans): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
                (SELECT COUNT(*) FROM scan_configs WHERE scan_enabled = true),
                (SELECT COUNT(*) FROM scan_results)
                - (SELECT COUNT(*) FROM scan_results s
                     JOIN artifacts a ON a.id = s.artifact_id
                    WHERE a.is_deleted)
            "#,
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        type Row = (
            String,
            i32,
            bool,
            bool,
            Option<String>,
            Option<String>,
            chrono::DateTime<Utc>,
            Option<chrono::DateTime<Utc>>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT grade, score, has_failed_scan, has_uncataloged_scan, grade_status, \
             rated_grade, calculated_at, status_calculated_at FROM repo_security_scores",
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let tally = tally_grade_rows(rows.into_iter().map(
            |(
                grade,
                score,
                has_failed_scan,
                has_uncataloged_scan,
                grade_status,
                rated_grade,
                calculated_at,
                status_calculated_at,
            )| {
                RepoSecurityScore {
                    id: Uuid::nil(),
                    repository_id: Uuid::nil(),
                    score,
                    grade,
                    total_findings: 0,
                    critical_count: 0,
                    high_count: 0,
                    medium_count: 0,
                    low_count: 0,
                    acknowledged_count: 0,
                    last_scan_at: None,
                    calculated_at,
                    has_failed_scan,
                    has_uncataloged_scan,
                    grade_status,
                    rated_grade,
                    artifact_count: None,
                    scanned_count: None,
                    cataloged_count: None,
                    partial_count: None,
                    failed_count: None,
                    uncataloged_count: None,
                    status_calculated_at,
                }
            },
        ));
        let (repos_grade_a, repos_grade_f) = (tally.grade_a, tally.grade_f);

        let mut out = build_dashboard_summary(
            repos_with_scanning,
            total_scans,
            counts.open,
            counts.critical,
            counts.high,
            repos_grade_a,
            repos_grade_f,
        );
        let hosted = self.count_hosted_rejected().await?;
        // One read: `proxy_would_block` grades the same candidates.
        let candidates = self.proxy_block_candidates().await?;
        let proxy = count_blocked_proxy_digests(&candidates);
        out.policy_violations_blocked = hosted + proxy;
        out.proxy_blocked = proxy;
        out.proxy_would_block = count_would_block_proxy_digests(&candidates);
        out.repos_rated = tally.rated;
        out.repos_incomplete = tally.incomplete;
        out.repos_unrated = tally.unrated;
        Ok(out)
    }

    /// What the dashboard's `policy_violations_blocked` counts (#4380).
    ///
    /// The field was hard-wired to 0, so a scan policy that blocked content
    /// left no trace on the dashboard. It now counts the items a scan policy
    /// is currently refusing:
    ///
    /// * **hosted** artifacts whose quarantine workflow ended `rejected`, and
    /// * **proxied** content (any format; for OCI, the image manifest) with a
    ///   `vulnerable` verdict that the owning repository's proxy scan gate
    ///   enforces: a format whose proxy path runs the gate (#4582),
    ///   scan-on-proxy enabled, not `record_only`, and the verdict at or
    ///   above the repository's severity threshold when one is opted into. Proxied bytes have no `artifacts` row (#1278), so they are found
    ///   through the repository's proxy cache catalog and its OCI manifest
    ///   edges, each distinct digest counted once.
    ///
    /// A verdict older than the scan TTL is not counted: the gate re-scans it
    /// on the next pull rather than trusting it.
    pub async fn count_policy_violations_blocked(&self) -> Result<i64> {
        Ok(self.count_hosted_rejected().await? + self.count_proxy_blocked().await?)
    }

    /// Hosted artifacts whose quarantine workflow ended `rejected`: the
    /// hosted half of `policy_violations_blocked` (#4380).
    async fn count_hosted_rejected(&self) -> Result<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts \
             WHERE quarantine_status = 'rejected' AND NOT is_deleted",
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// The dashboard's `proxy_blocked` (#4777): distinct proxied digests at
    /// least one repository's proxy scan gate refuses right now, the same
    /// set the cross-repository blocked listing pages through.
    pub async fn count_proxy_blocked(&self) -> Result<i64> {
        Ok(count_blocked_proxy_digests(
            &self.proxy_block_candidates().await?,
        ))
    }

    /// Every fresh `vulnerable` verdict on a digest a scanning repository
    /// caches, paired with that repository's settings and whatever its action:
    /// the gate's predicates decide from here.
    async fn proxy_block_candidates(&self) -> Result<Vec<ProxyBlockCandidate>> {
        sqlx::query_as(
            r#"
            SELECT DISTINCT psr.checksum_sha256, r.format::text AS format,
                   psr.max_severity,
                   sc.proxy_scan_action, sc.block_on_policy_violation,
                   sc.severity_threshold
            FROM scan_configs sc
            JOIN repositories r ON r.id = sc.repository_id
            JOIN LATERAL (
                SELECT pca.checksum_sha256 AS digest
                  FROM proxy_cache_artifacts pca
                 WHERE pca.repository_id = sc.repository_id
                   AND pca.checksum_sha256 IS NOT NULL
                UNION
                SELECT REPLACE(mbr.manifest_digest, 'sha256:', '')
                  FROM manifest_blob_refs mbr
                 WHERE mbr.repository_id = sc.repository_id
            ) cached ON true
            JOIN proxy_scan_results psr
              ON psr.checksum_sha256 = cached.digest
             AND psr.scan_type = $1
             AND psr.verdict = 'vulnerable'
             AND psr.scanned_at > NOW() - make_interval(days => $2)
            WHERE sc.scan_on_proxy
              AND r.repo_type IN ('remote', 'virtual')
            "#,
        )
        .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
        .bind(crate::services::scanner_service::DEDUP_TTL_DAYS)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// The CVE ids recorded for each of `digests` (#4777), most severe
    /// first, at most `per_digest` each: one statement for a whole page.
    pub async fn proxy_cve_ids(
        &self,
        digests: &[String],
        per_digest: i64,
    ) -> Result<std::collections::HashMap<String, Vec<String>>> {
        if digests.is_empty() {
            return Ok(Default::default());
        }
        let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
            r#"
            SELECT checksum_sha256,
                   (ARRAY_AGG(cve_id ORDER BY
                        CASE lower(severity)
                            WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                            WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                        cve_id))[1:$3::int] AS cve_ids
              FROM (SELECT DISTINCT checksum_sha256, cve_id, severity
                      FROM proxy_scan_findings
                     WHERE checksum_sha256 = ANY($1) AND scan_type = $2) f
             GROUP BY checksum_sha256
            "#,
        )
        .bind(digests)
        .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
        .bind(per_digest)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(rows.into_iter().collect())
    }

    /// Every proxied path a repository's proxy scan gate currently refuses
    /// (#4510, #4777), optionally for one repository, ordered by repository
    /// key then path. Same candidate set and TTL as
    /// [`Self::count_policy_violations_blocked`], filtered with
    /// [`proxy_gate_refuses`], so a listed row is one the gate would refuse.
    pub async fn list_blocked_proxy_entries(
        &self,
        repository_key: Option<&str>,
    ) -> Result<Vec<ProxyBlockedEntry>> {
        let mut rows = self
            .cached_vulnerable_proxy_entries(repository_key, None, PROXY_BLOCKED_CANDIDATE_CAP)
            .await?;
        rows.retain(|r| {
            proxy_gate_refuses(
                &r.repository_format,
                r.block_on_policy_violation,
                &r.severity_threshold,
                &r.proxy_scan_action,
                r.max_severity.as_deref(),
            )
        });
        Ok(rows)
    }

    /// One keyset page of [`Self::list_blocked_proxy_entries`] (#4987): up to
    /// `limit` refused entries after `after`, in the same order. Reads the
    /// candidates from the resume key on in batches, so a page costs what it
    /// examines, not a read of the whole list; a page examines at most
    /// [`PROXY_BLOCKED_PAGE_EXAMINE_BUDGET`] candidates and may come back short
    /// with a resume key. Rows that appear or disappear between pages never
    /// shift the next page, as an offset would.
    pub async fn list_blocked_proxy_entries_page(
        &self,
        repository_key: Option<&str>,
        after: Option<&ProxyBlockedKey>,
        limit: usize,
    ) -> Result<ProxyBlockedPage> {
        let limit = limit.max(1);
        let mut page = ProxyBlockedPage::default();
        let mut cursor = after.cloned();
        let mut examined = 0usize;
        loop {
            let batch = self
                .cached_vulnerable_proxy_entries(
                    repository_key,
                    cursor.as_ref(),
                    PROXY_BLOCKED_PAGE_BATCH,
                )
                .await?;
            let exhausted = (batch.len() as i64) < PROXY_BLOCKED_PAGE_BATCH;
            for entry in batch {
                examined += 1;
                cursor = Some(ProxyBlockedKey::of(&entry));
                if proxy_gate_refuses(
                    &entry.repository_format,
                    entry.block_on_policy_violation,
                    &entry.severity_threshold,
                    &entry.proxy_scan_action,
                    entry.max_severity.as_deref(),
                ) {
                    page.entries.push(entry);
                    if page.entries.len() >= limit {
                        page.resume_after = cursor;
                        return Ok(page);
                    }
                }
            }
            if exhausted {
                return Ok(page);
            }
            if examined >= PROXY_BLOCKED_PAGE_EXAMINE_BUDGET {
                page.resume_after = cursor;
                return Ok(page);
            }
        }
    }

    /// Every proxied path a repository's proxy scan gate would refuse if it
    /// enforced (#5232): [`Self::list_blocked_proxy_entries`] over the same
    /// candidates, filtered with [`proxy_gate_would_refuse`].
    pub async fn list_would_block_proxy_entries(
        &self,
        repository_key: Option<&str>,
    ) -> Result<Vec<ProxyBlockedEntry>> {
        let mut rows = self
            .cached_vulnerable_proxy_entries(repository_key, None, PROXY_BLOCKED_CANDIDATE_CAP)
            .await?;
        rows.retain(|r| {
            proxy_gate_would_refuse(
                &r.repository_format,
                r.block_on_policy_violation,
                &r.severity_threshold,
                r.max_severity.as_deref(),
            )
        });
        Ok(rows)
    }

    /// See [`ProxyNoVerdictCounts`]. One statement; the catalog is read once
    /// per repository, and each distinct digest is looked up once.
    pub async fn count_proxy_no_verdict(
        &self,
        repository_key: Option<&str>,
    ) -> Result<ProxyNoVerdictCounts> {
        let packument_formats: Vec<&str> =
            crate::services::proxy_catalog::packument_format_labels();
        let not_metadata = crate::services::proxy_catalog::not_cached_metadata_sql_by_format(
            "pca.path",
            "r.format::text",
            "$5",
        );
        sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
            r#"
            WITH scanning AS (
                SELECT r.id, r.format
                  FROM scan_configs sc
                  JOIN repositories r ON r.id = sc.repository_id
                 WHERE sc.scan_on_proxy
                   AND r.repo_type IN ('remote', 'virtual')
                   AND r.format::text = ANY($3)
                   AND ($4::text IS NULL OR r.key = $4)
            ), cached AS (
                SELECT pca.checksum_sha256 AS digest
                  FROM scanning r
                  JOIN proxy_cache_artifacts pca ON pca.repository_id = r.id
                 WHERE pca.checksum_sha256 IS NOT NULL
                   AND {not_metadata}
                UNION
                SELECT REPLACE(mbr.manifest_digest, 'sha256:', '')
                  FROM scanning r
                  JOIN manifest_blob_refs mbr ON mbr.repository_id = r.id
            )
            SELECT
                COUNT(*) FILTER (
                    WHERE psr.verdict IS NULL
                       OR psr.verdict NOT IN ('clean', 'vulnerable')
                ) AS no_verdict,
                COUNT(*) FILTER (
                    WHERE psr.verdict IN ('clean', 'vulnerable')
                      AND psr.scanned_at <= NOW() - make_interval(days => $2)
                ) AS stale_verdict,
                COUNT(*) FILTER (
                    WHERE psr.verdict = 'clean'
                      AND psr.scanned_at > NOW() - make_interval(days => $2)
                      AND psr.findings_count = 0
                      AND COALESCE(psr.components_cataloged, 0) <= 0
                      AND psr.pin_identity IS NULL
                ) AS clean_graded_nothing
              FROM cached
              LEFT JOIN proxy_scan_results psr
                     ON psr.checksum_sha256 = cached.digest
                    AND psr.scan_type = $1
            "#
        )))
        .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
        .bind(crate::services::scanner_service::DEDUP_TTL_DAYS)
        .bind(proxy_gated_format_labels())
        .bind(repository_key)
        .bind(packument_formats)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Fresh `vulnerable` verdicts on cached paths of scanning repositories,
    /// ordered by repository key, path and digest, before any gate decides:
    /// at most `limit`, after `after` when given (#4987).
    async fn cached_vulnerable_proxy_entries(
        &self,
        repository_key: Option<&str>,
        after: Option<&ProxyBlockedKey>,
        limit: i64,
    ) -> Result<Vec<ProxyBlockedEntry>> {
        let rows: Vec<ProxyBlockedEntry> = sqlx::query_as(
            r#"
            SELECT r.id AS repository_id, r.key AS repository_key,
                   r.format::text AS repository_format,
                   cached.path, psr.checksum_sha256, psr.max_severity,
                   psr.findings_count, psr.critical_count, psr.high_count,
                   psr.medium_count, psr.low_count, psr.scanned_at,
                   sc.block_on_policy_violation, sc.severity_threshold,
                   sc.proxy_scan_action
            FROM scan_configs sc
            JOIN repositories r ON r.id = sc.repository_id
            JOIN LATERAL (
                SELECT pca.path, pca.checksum_sha256 AS digest
                  FROM proxy_cache_artifacts pca
                 WHERE pca.repository_id = sc.repository_id
                   AND pca.checksum_sha256 IS NOT NULL
                UNION
                SELECT DISTINCT mbr.manifest_digest,
                       REPLACE(mbr.manifest_digest, 'sha256:', '')
                  FROM manifest_blob_refs mbr
                 WHERE mbr.repository_id = sc.repository_id
            ) cached ON true
            JOIN proxy_scan_results psr
              ON psr.checksum_sha256 = cached.digest
             AND psr.scan_type = $1
             AND psr.verdict = 'vulnerable'
             AND psr.scanned_at > NOW() - make_interval(days => $2)
            WHERE sc.scan_on_proxy
              AND r.repo_type IN ('remote', 'virtual')
              AND ($3::text IS NULL OR r.key = $3)
              AND ($5::text IS NULL
                   OR (r.key, cached.path, psr.checksum_sha256) > ($5, $6, $7))
            ORDER BY r.key, cached.path, psr.checksum_sha256
            LIMIT $4
            "#,
        )
        .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
        .bind(crate::services::scanner_service::DEDUP_TTL_DAYS)
        .bind(repository_key)
        .bind(limit)
        .bind(after.map(|k| k.repository_key.as_str()))
        .bind(after.map(|k| k.path.as_str()))
        .bind(after.map(|k| k.checksum_sha256.as_str()))
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        if after.is_none() && rows.len() as i64 >= PROXY_BLOCKED_CANDIDATE_CAP {
            tracing::warn!(
                cap = PROXY_BLOCKED_CANDIDATE_CAP,
                "blocked proxy listing reached its candidate cap; later repositories are not listed"
            );
        }
        Ok(rows)
    }
}

/// A scan reached a terminal state (completed, reused, failed, not
/// applicable), which can move a scan policy's decision on its artifact
/// (`block_unscanned`, `block_on_fail`, the severity thresholds): drop the
/// generated listings' cached decisions so they follow it at once instead of
/// within their TTL (#4987). Process-local; another replica's caches expire
/// on their TTL.
fn scan_completed() {
    crate::services::quarantine_service::invalidate_listing_decisions();
}

/// Longest `scan_findings.cve_id` the column holds, in characters
/// (`VARCHAR(30)`, migration 022). It is the one scanner-supplied text column
/// migration 339 did not widen to `TEXT` (#5534): a partial index sits on it,
/// and widening would rebuild that index under an exclusive lock.
pub(crate) const SCAN_FINDING_CVE_ID_MAX_CHARS: usize = 30;

/// Why `findings` cannot be stored, naming the finding and the column, or
/// `None` when every row fits the `scan_findings` schema (#5534).
///
/// The findings go in as ONE statement, so a single value the column rejects
/// fails the whole batch, and PostgreSQL's error names neither the row nor
/// (for an over-long value) the column. This check runs first and says which.
/// It refuses rather than truncates or drops: storing a finding other than
/// the one the scanner reported, or completing a scan without it, would hand
/// every gate that reads the scan a verdict nobody issued.
///
/// Covers what the schema still refuses: a NUL byte in any text column
/// (PostgreSQL cannot store one in `TEXT`) and an over-long `cve_id`.
fn unstorable_finding(findings: &[RawFinding]) -> Option<String> {
    let total = findings.len();
    findings.iter().enumerate().find_map(|(index, f)| {
        let text_columns = [
            ("title", Some(f.title.as_str())),
            ("description", f.description.as_deref()),
            ("cve_id", f.cve_id.as_deref()),
            ("affected_component", f.affected_component.as_deref()),
            ("affected_version", f.affected_version.as_deref()),
            ("fixed_version", f.fixed_version.as_deref()),
            ("source", f.source.as_deref()),
            ("source_url", f.source_url.as_deref()),
        ];
        let problem = text_columns.iter().find_map(|(column, value)| {
            let value = (*value)?;
            if value.contains('\0') {
                return Some(format!("`{column}` contains a NUL byte"));
            }
            let chars = value.chars().count();
            (*column == "cve_id" && chars > SCAN_FINDING_CVE_ID_MAX_CHARS).then(|| {
                format!(
                    "`cve_id` is {chars} characters, longer than the \
                     {SCAN_FINDING_CVE_ID_MAX_CHARS} the column holds"
                )
            })
        })?;
        let label: String = f
            .cve_id
            .as_deref()
            .unwrap_or(&f.title)
            .chars()
            .take(80)
            .collect();
        Some(format!(
            "finding {} of {total} ({label:?}) cannot be stored: {problem}",
            index + 1
        ))
    })
}

/// The single-statement UNNEST insert behind
/// [`ScanResultService::create_findings`], generic over the executor so
/// [`ScanResultService::create_completed_scan_with_findings`] can run it
/// inside the transaction that wrote the scan row (#4667).
///
/// #5534: a batch the schema would refuse is answered with a `Validation`
/// error naming the finding and the column (see [`unstorable_finding`]), and
/// any other database error says how many findings for which scan it lost.
pub(crate) async fn insert_findings<'e, E>(
    executor: E,
    scan_result_id: Uuid,
    artifact_id: Uuid,
    findings: &[RawFinding],
) -> Result<()>
where
    E: sqlx::PgExecutor<'e>,
{
    if findings.is_empty() {
        return Ok(());
    }
    if let Some(problem) = unstorable_finding(findings) {
        return Err(AppError::Validation(problem));
    }

    let severities: Vec<String> = findings
        .iter()
        .map(|f| severity_to_db_string(f.severity))
        .collect();
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    let descriptions: Vec<Option<&str>> =
        findings.iter().map(|f| f.description.as_deref()).collect();
    let cve_ids: Vec<Option<&str>> = findings.iter().map(|f| f.cve_id.as_deref()).collect();
    let affected_components: Vec<Option<&str>> = findings
        .iter()
        .map(|f| f.affected_component.as_deref())
        .collect();
    let affected_versions: Vec<Option<&str>> = findings
        .iter()
        .map(|f| f.affected_version.as_deref())
        .collect();
    let fixed_versions: Vec<Option<&str>> = findings
        .iter()
        .map(|f| f.fixed_version.as_deref())
        .collect();
    let sources: Vec<Option<&str>> = findings.iter().map(|f| f.source.as_deref()).collect();
    let source_urls: Vec<Option<&str>> = findings.iter().map(|f| f.source_url.as_deref()).collect();
    let finding_classes: Vec<&str> = findings.iter().map(|f| f.finding_class.as_str()).collect();
    let match_bases: Vec<&str> = findings.iter().map(|f| f.match_basis.as_str()).collect();

    sqlx::query(
        r#"
            INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title,
                description, cve_id, affected_component, affected_version, fixed_version,
                source, source_url, finding_class, match_basis)
            SELECT $1, $2, severity, title, description,
                   cve_id, affected_component, affected_version, fixed_version,
                   source, source_url, finding_class, match_basis
            FROM UNNEST(
                $3::text[],
                $4::text[],
                $5::text[],
                $6::text[],
                $7::text[],
                $8::text[],
                $9::text[],
                $10::text[],
                $11::text[],
                $12::text[],
                $13::text[]
            ) AS t(severity, title, description, cve_id, affected_component,
                   affected_version, fixed_version, source, source_url, finding_class,
                   match_basis)
            "#,
    )
    .bind(scan_result_id)
    .bind(artifact_id)
    .bind(&severities as &[String])
    .bind(&titles as &[&str])
    .bind(&descriptions as &[Option<&str>])
    .bind(&cve_ids as &[Option<&str>])
    .bind(&affected_components as &[Option<&str>])
    .bind(&affected_versions as &[Option<&str>])
    .bind(&fixed_versions as &[Option<&str>])
    .bind(&sources as &[Option<&str>])
    .bind(&source_urls as &[Option<&str>])
    .bind(&finding_classes as &[&str])
    .bind(&match_bases as &[&str])
    .execute(executor)
    .await
    .map_err(|e| {
        AppError::Database(format!(
            "storing {} findings for scan {scan_result_id}: {e}",
            findings.len()
        ))
    })?;

    Ok(())
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::security::{Grade, RawFinding, ScanFinding, ScanResult, Severity};

    // =======================================================================
    // stable_lock_key (#1935 advisory-lock key)
    // =======================================================================

    #[test]
    fn test_stable_lock_key_is_deterministic() {
        // Must be stable across calls/processes so concurrent replicas hash
        // the same scan_type to the same advisory-lock key.
        assert_eq!(stable_lock_key("dependency"), stable_lock_key("dependency"));
        assert_eq!(stable_lock_key("image"), stable_lock_key("image"));
    }

    #[test]
    fn test_stable_lock_key_differs_per_scan_type() {
        assert_ne!(stable_lock_key("dependency"), stable_lock_key("image"));
        assert_ne!(stable_lock_key("image"), stable_lock_key("openscap"));
    }

    #[test]
    fn test_fold_uuid_to_lock_key_is_deterministic() {
        // Must be stable across calls/processes so concurrent replicas lock
        // the same artifact to the same advisory-lock key.
        let id = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        assert_eq!(fold_uuid_to_lock_key(id), fold_uuid_to_lock_key(id));
    }

    #[test]
    fn test_fold_uuid_to_lock_key_mixes_all_lanes() {
        // Every 32-bit lane of the UUID must contribute to the key, so a
        // change confined to any single lane changes the key. (Advisory-lock
        // keys may still collide across distinct UUIDs -- that is safe, the
        // re-check filters by exact artifact_id -- but the key must not be
        // derived from only the low lane the way the old truncation was.)
        let base = Uuid::from_u128(0x0123_4567_89ab_cdef_0011_2233_4455_6677);
        let key = fold_uuid_to_lock_key(base);
        // Flip a bit in the high lane only; the folded key must change.
        let high_flip = Uuid::from_u128(0x0123_4567_89ab_cdee_0011_2233_4455_6677);
        assert_ne!(key, fold_uuid_to_lock_key(high_flip));
        // Flip a bit in the low lane only; the folded key must also change.
        let low_flip = Uuid::from_u128(0x0123_4567_89ab_cdef_0011_2233_4455_6676);
        assert_ne!(key, fold_uuid_to_lock_key(low_flip));
    }

    // =======================================================================
    // compute_security_score (extracted pure function)
    // =======================================================================

    #[test]
    fn test_compute_security_score_no_findings() {
        let (score, grade) = compute_security_score(0, 0, 0, 0);
        assert_eq!(score, 100);
        assert_eq!(grade, Grade::A);
    }

    #[test]
    fn test_count_past_i32_still_costs() {
        assert_eq!(count_as_i32(7), 7);
        assert_eq!(count_as_i32(i64::from(i32::MAX)), i32::MAX);
        for critical in [1i64 << 31, 1 << 32, i64::MAX] {
            let (score, grade) = compute_security_score(count_as_i32(critical), 0, 0, 0);
            assert_eq!((score, grade), (0, Grade::F), "{critical}");
        }
    }

    #[test]
    fn test_compute_security_score_one_critical() {
        let (score, grade) = compute_security_score(1, 0, 0, 0);
        assert_eq!(score, 75);
        assert_eq!(grade, Grade::B);
    }

    #[test]
    fn test_compute_security_score_mixed() {
        // critical=1 (25) + high=2 (20) + medium=5 (15) + low=10 (10) = 70
        let (score, grade) = compute_security_score(1, 2, 5, 10);
        assert_eq!(score, 30);
        assert_eq!(grade, Grade::D);
    }

    #[test]
    fn test_compute_security_score_overflow_clamped_to_zero() {
        let (score, grade) = compute_security_score(5, 0, 0, 0);
        assert_eq!(score, 0);
        assert_eq!(grade, Grade::F);
    }

    #[test]
    fn test_compute_security_score_grade_a_boundary() {
        // penalty = 10 (1 high) -> score = 90 -> A
        let (score, grade) = compute_security_score(0, 1, 0, 0);
        assert_eq!(score, 90);
        assert_eq!(grade, Grade::A);
    }

    #[test]
    fn test_compute_security_score_grade_b_boundary() {
        // penalty = 11 -> score = 89 -> B (just below A)
        // 1 high (10) + 1 low (1) = 11
        let (score, grade) = compute_security_score(0, 1, 0, 1);
        assert_eq!(score, 89);
        assert_eq!(grade, Grade::B);
    }

    #[test]
    fn test_compute_security_score_only_low() {
        // 50 low findings -> penalty = 50 -> score = 50 -> C
        let (score, grade) = compute_security_score(0, 0, 0, 50);
        assert_eq!(score, 50);
        assert_eq!(grade, Grade::C);
    }

    #[test]
    fn test_compute_security_score_only_medium() {
        // 10 medium findings -> penalty = 30 -> score = 70 -> C (C range is 50..=74)
        let (score, grade) = compute_security_score(0, 0, 10, 0);
        assert_eq!(score, 70);
        assert_eq!(grade, Grade::C);
    }

    #[test]
    fn test_compute_security_score_all_max() {
        // large values -> clamped at 0
        let (score, grade) = compute_security_score(100, 100, 100, 100);
        assert_eq!(score, 0);
        assert_eq!(grade, Grade::F);
    }

    // =======================================================================
    // severity_to_db_string (extracted pure function)
    // =======================================================================

    #[test]
    fn test_severity_to_db_string_critical() {
        assert_eq!(severity_to_db_string(Severity::Critical), "critical");
    }

    #[test]
    fn test_severity_to_db_string_high() {
        assert_eq!(severity_to_db_string(Severity::High), "high");
    }

    #[test]
    fn test_severity_to_db_string_medium() {
        assert_eq!(severity_to_db_string(Severity::Medium), "medium");
    }

    #[test]
    fn test_severity_to_db_string_low() {
        assert_eq!(severity_to_db_string(Severity::Low), "low");
    }

    #[test]
    fn test_severity_to_db_string_info() {
        assert_eq!(severity_to_db_string(Severity::Info), "info");
    }

    // =======================================================================
    // build_dashboard_summary (extracted pure function)
    // =======================================================================

    #[test]
    fn test_build_dashboard_summary_basic() {
        let summary = build_dashboard_summary(5, 100, 250, 3, 15, 3, 1);
        assert_eq!(summary.repos_with_scanning, 5);
        assert_eq!(summary.total_scans, 100);
        assert_eq!(summary.total_findings, 250);
        assert_eq!(summary.critical_findings, 3);
        assert_eq!(summary.high_findings, 15);
        assert_eq!(summary.repos_grade_a, 3);
        assert_eq!(summary.repos_grade_f, 1);
        assert_eq!(summary.policy_violations_blocked, 0);
    }

    fn block_candidate(
        digest: &str,
        max_severity: Option<&str>,
        action: &str,
        block_on_policy_violation: bool,
        threshold: &str,
    ) -> ProxyBlockCandidate {
        format_block_candidate(
            "pypi",
            digest,
            max_severity,
            action,
            block_on_policy_violation,
            threshold,
        )
    }

    fn format_block_candidate(
        format: &str,
        digest: &str,
        max_severity: Option<&str>,
        action: &str,
        block_on_policy_violation: bool,
        threshold: &str,
    ) -> ProxyBlockCandidate {
        ProxyBlockCandidate {
            format: format.to_string(),
            checksum_sha256: digest.to_string(),
            max_severity: max_severity.map(str::to_string),
            proxy_scan_action: action.to_string(),
            block_on_policy_violation,
            severity_threshold: threshold.to_string(),
        }
    }

    /// #4380: the dashboard counts a proxied verdict as blocked exactly when
    /// the proxy scan gate would refuse it, once per digest.
    #[test]
    fn test_count_blocked_proxy_digests_follows_the_gate() {
        let rows = vec![
            // Critical at a critical threshold: blocked.
            block_candidate("a", Some("critical"), "fail_open", true, "critical"),
            // The same digest cached by a second enforcing repo: still one.
            block_candidate("a", Some("critical"), "fail_closed", false, "high"),
            // High below a critical threshold: served, not blocked.
            block_candidate("b", Some("high"), "fail_open", true, "critical"),
            // No threshold opted in: any finding blocks.
            block_candidate("c", Some("low"), "fail_open", false, "critical"),
            // Record-only never blocks.
            block_candidate("d", Some("critical"), "record_only", true, "critical"),
            // Unknown severity fails closed: blocked.
            block_candidate("e", None, "fail_open", true, "critical"),
        ];
        assert_eq!(count_blocked_proxy_digests(&rows), 3);
        assert_eq!(count_blocked_proxy_digests(&[]), 0);
    }

    /// #5232: the preview is the gate's own predicate asked with an enforcing
    /// action, and agrees with every decision the serve paths take on a stored
    /// `vulnerable` verdict, for every format, opt-in, threshold and severity.
    #[test]
    fn test_would_refuse_is_the_gate_under_enforcement_5232() {
        use crate::api::handlers::proxy_helpers::stored_verdict_blocks_under_gate;
        use crate::services::proxy_scan_service::{
            decide_cache_scan_gate, decide_serve, CacheScanGate, ProxyScanAction, ProxyScanRow,
            ServeDecision, StoredProxyVerdict,
        };
        use crate::services::scan_config_service::proxy_severity_gate_for_row;
        let now = chrono::Utc::now();
        for format in [
            "npm", "pypi", "conda", "helm_oci", "helm", "generic", "no-such",
        ] {
            for block in [false, true] {
                for threshold in ["critical", "high", "medium", "low", "info", "garbage"] {
                    for severity in [
                        Some("critical"),
                        Some("high"),
                        Some("medium"),
                        Some("low"),
                        Some("info"),
                        Some("junk"),
                        Some("unread:critical"),
                        Some("unread:low"),
                        None,
                    ] {
                        let ctx = format!("{format} {block} {threshold} {severity:?}");
                        let would = proxy_gate_would_refuse(format, block, threshold, severity);
                        for action in ["fail_open", "fail_closed"] {
                            assert_eq!(
                                would,
                                proxy_gate_refuses(format, block, threshold, action, severity),
                                "{ctx}: an enforcing repository lists exactly the preview"
                            );
                        }
                        assert!(
                            !proxy_gate_refuses(format, block, threshold, "record_only", severity),
                            "{ctx}: record-only itself keeps refusing nothing"
                        );

                        // The decisions the real serve paths take.
                        let row = ProxyScanRow {
                            checksum_sha256: "d".repeat(64),
                            scan_type: "grype".to_string(),
                            verdict: "vulnerable".to_string(),
                            findings_count: 1,
                            critical_count: 0,
                            high_count: 0,
                            medium_count: 0,
                            low_count: 0,
                            max_severity: severity.map(str::to_string),
                            scanner_version: Some("v".to_string()),
                            scanned_at: now,
                        };
                        let gate = proxy_severity_gate_for_row(block, threshold, "fail_closed");
                        let enforced = crate::formats::format_key_enforces_scan_on_proxy(format);
                        for action in [ProxyScanAction::FailOpen, ProxyScanAction::FailClosed] {
                            assert_eq!(
                                decide_serve(Some(&row), Some("v"), action, 30, now),
                                ServeDecision::BlockCached,
                                "{ctx}"
                            );
                            assert_eq!(
                                would,
                                enforced && stored_verdict_blocks_under_gate(Some(&row), gate),
                                "{ctx}: the buffered gate"
                            );
                            let stored = StoredProxyVerdict {
                                row: row.clone(),
                                pin_identity: None,
                                components_cataloged: Some(1),
                            };
                            let fast = decide_cache_scan_gate(
                                Some(&stored),
                                Some("v"),
                                action,
                                gate,
                                30,
                                now,
                            );
                            assert_eq!(
                                would,
                                enforced && fast == CacheScanGate::Block,
                                "{ctx}: the redirect gate"
                            );
                        }
                    }
                }
            }
        }
    }

    /// #5232: the counter is `proxy_blocked` plus what `record_only` serves,
    /// once per digest, and a digest refused anywhere is not counted twice.
    #[test]
    fn test_count_would_block_proxy_digests_5232() {
        let rows = vec![
            // Enforcing: both counters.
            block_candidate("a", Some("critical"), "fail_open", true, "high"),
            // The same digest record-only elsewhere: still one.
            block_candidate("a", Some("critical"), "record_only", true, "high"),
            // Record-only at or above its threshold: the preview only.
            block_candidate("b", Some("high"), "record_only", true, "high"),
            // Record-only below its threshold: neither.
            block_candidate("c", Some("medium"), "record_only", true, "high"),
            // Record-only with no threshold opted in: any finding would block.
            block_candidate("d", Some("low"), "record_only", false, "critical"),
            // Record-only and ungraded: fails closed.
            block_candidate("e", None, "record_only", true, "critical"),
        ];
        assert_eq!(count_blocked_proxy_digests(&rows), 1);
        assert_eq!(count_would_block_proxy_digests(&rows), 4);
        assert_eq!(count_would_block_proxy_digests(&[]), 0);
    }

    /// #4582: a blocking verdict counts only where the format's proxy path
    /// runs the gate. The same high verdict under the same policy is counted
    /// on a conda remote (gated since #4585) and an OCI alias, and not on a
    /// helm or generic remote, which store `scan_on_proxy` but serve unscanned.
    #[test]
    fn test_count_blocked_proxy_digests_skips_ungated_formats_4582() {
        let blocking = |format: &str, digest: &str| {
            format_block_candidate(format, digest, Some("high"), "fail_open", true, "high")
        };
        assert_eq!(count_blocked_proxy_digests(&[blocking("helm", "a")]), 0);
        assert_eq!(count_blocked_proxy_digests(&[blocking("generic", "a")]), 0);
        assert_eq!(
            count_blocked_proxy_digests(&[blocking("no-such-format", "a")]),
            0
        );
        assert_eq!(count_blocked_proxy_digests(&[blocking("conda", "a")]), 1);
        assert_eq!(
            count_blocked_proxy_digests(&[blocking("conda_native", "a")]),
            1
        );
        assert_eq!(count_blocked_proxy_digests(&[blocking("helm_oci", "a")]), 1);
        // A digest an ungated repository also caches is still one blocked
        // digest when a gated repository refuses it.
        assert_eq!(
            count_blocked_proxy_digests(&[blocking("helm", "a"), blocking("conda", "a")]),
            1
        );
    }

    #[test]
    fn test_build_dashboard_summary_zeroes() {
        let summary = build_dashboard_summary(0, 0, 0, 0, 0, 0, 0);
        assert_eq!(summary.repos_with_scanning, 0);
        assert_eq!(summary.total_scans, 0);
        assert_eq!(summary.total_findings, 0);
    }

    #[test]
    fn test_build_dashboard_summary_large_values() {
        let summary = build_dashboard_summary(1000, 50000, 100000, 500, 2000, 800, 50);
        assert_eq!(summary.repos_with_scanning, 1000);
        assert_eq!(summary.total_scans, 50000);
        assert_eq!(summary.critical_findings, 500);
    }

    #[test]
    fn test_build_dashboard_summary_serialization() {
        let summary = build_dashboard_summary(10, 500, 1000, 5, 20, 7, 0);
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["repos_with_scanning"], 10);
        assert_eq!(json["total_scans"], 500);
        assert_eq!(json["repos_grade_a"], 7);
        assert_eq!(json["policy_violations_blocked"], 0);
    }

    // =======================================================================
    // ScanResult construction and serialization
    // =======================================================================

    #[test]
    fn test_scan_result_construction() {
        let result = ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "dependency".to_string(),
            status: "completed".to_string(),
            findings_count: 10,
            critical_count: 1,
            high_count: 2,
            medium_count: 3,
            low_count: 3,
            info_count: 1,
            scanner_version: Some("trivy-0.50.0".to_string()),
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        assert_eq!(result.scan_type, "dependency");
        assert_eq!(result.status, "completed");
        assert_eq!(result.findings_count, 10);
        assert_eq!(result.critical_count, 1);
        assert!(result.error_message.is_none());
        assert!(!result.is_reused);
        assert!(result.source_scan_id.is_none());
    }

    #[test]
    fn test_scan_result_serialization() {
        let result = ScanResult {
            id: Uuid::nil(),
            artifact_id: Uuid::nil(),
            repository_id: Uuid::nil(),
            scan_type: "image".to_string(),
            status: "running".to_string(),
            findings_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            scanner_version: None,
            error_message: None,
            started_at: None,
            completed_at: None,
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["scan_type"], "image");
        assert_eq!(json["status"], "running");
        assert_eq!(json["findings_count"], 0);
        assert_eq!(json["is_reused"], false);
        assert!(json["source_scan_id"].is_null());
    }

    #[test]
    fn test_scan_result_failed_with_error() {
        let result = ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "malware".to_string(),
            status: "failed".to_string(),
            findings_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            scanner_version: None,
            error_message: Some("Scanner timed out".to_string()),
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        assert_eq!(result.status, "failed");
        assert_eq!(result.error_message.as_deref(), Some("Scanner timed out"));
    }

    #[test]
    fn test_scan_result_reused_marks_source() {
        let source_id = Uuid::new_v4();
        let result = ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "trivy".to_string(),
            status: "completed".to_string(),
            findings_count: 5,
            critical_count: 0,
            high_count: 1,
            medium_count: 2,
            low_count: 2,
            info_count: 0,
            scanner_version: None,
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: true,
            source_scan_id: Some(source_id),
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        assert!(result.is_reused);
        assert_eq!(result.source_scan_id, Some(source_id));
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["is_reused"], true);
        assert_eq!(json["source_scan_id"], source_id.to_string());
    }

    // =======================================================================
    // Grade char and score boundary tests
    // =======================================================================

    #[test]
    fn test_grade_as_char_to_string() {
        assert_eq!(Grade::A.as_char().to_string(), "A");
        assert_eq!(Grade::B.as_char().to_string(), "B");
        assert_eq!(Grade::C.as_char().to_string(), "C");
        assert_eq!(Grade::D.as_char().to_string(), "D");
        assert_eq!(Grade::F.as_char().to_string(), "F");
    }

    #[test]
    fn test_grade_from_score_boundaries() {
        // A: 90..
        assert_eq!(Grade::from_score(100), Grade::A);
        assert_eq!(Grade::from_score(90), Grade::A);
        // B: 75..=89
        assert_eq!(Grade::from_score(89), Grade::B);
        assert_eq!(Grade::from_score(75), Grade::B);
        // C: 50..=74
        assert_eq!(Grade::from_score(74), Grade::C);
        assert_eq!(Grade::from_score(50), Grade::C);
        // D: 25..=49
        assert_eq!(Grade::from_score(49), Grade::D);
        assert_eq!(Grade::from_score(25), Grade::D);
        // F: ..25
        assert_eq!(Grade::from_score(24), Grade::F);
        assert_eq!(Grade::from_score(0), Grade::F);
    }

    // =======================================================================
    // ScanFinding construction
    // =======================================================================

    #[test]
    fn test_scan_finding_construction() {
        let finding = ScanFinding {
            id: Uuid::new_v4(),
            scan_result_id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            severity: "critical".to_string(),
            title: "SQL Injection".to_string(),
            description: Some("User input not sanitized".to_string()),
            cve_id: Some("CVE-2024-5678".to_string()),
            affected_component: Some("webapp".to_string()),
            affected_version: Some("2.0".to_string()),
            fixed_version: Some("2.1".to_string()),
            source: Some("scanner".to_string()),
            source_url: None,
            is_acknowledged: false,
            acknowledged_by: None,
            acknowledged_reason: None,
            acknowledged_at: None,
            acknowledgement_id: None,
            acknowledgement_expires_at: None,
            acknowledgements_left_effective: None,
            created_at: chrono::Utc::now(),
            finding_class: "vulnerability".to_string(),
            match_basis: "unknown".to_string(),
        };
        assert!(!finding.is_acknowledged);
        assert_eq!(finding.severity, "critical");
    }

    #[test]
    fn test_scan_finding_acknowledged() {
        let user_id = Uuid::new_v4();
        let finding = ScanFinding {
            id: Uuid::new_v4(),
            scan_result_id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            severity: "low".to_string(),
            title: "Deprecated function used".to_string(),
            description: None,
            cve_id: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
            is_acknowledged: true,
            acknowledged_by: Some(user_id),
            acknowledged_reason: Some("Accepted risk for legacy code".to_string()),
            acknowledged_at: Some(chrono::Utc::now()),
            acknowledgement_id: None,
            acknowledgement_expires_at: None,
            acknowledgements_left_effective: None,
            created_at: chrono::Utc::now(),
            finding_class: "vulnerability".to_string(),
            match_basis: "unknown".to_string(),
        };
        assert!(finding.is_acknowledged);
        assert_eq!(finding.acknowledged_by, Some(user_id));
    }

    // =======================================================================
    // RawFinding
    // =======================================================================

    #[test]
    fn test_raw_finding_construction() {
        let finding = RawFinding {
            severity: Severity::Critical,
            title: "CVE-2024-1234".to_string(),
            description: Some("Remote code execution".to_string()),
            cve_id: Some("CVE-2024-1234".to_string()),
            affected_component: Some("openssl".to_string()),
            affected_version: Some("1.0.2".to_string()),
            fixed_version: Some("1.0.3".to_string()),
            source: Some("trivy".to_string()),
            source_url: Some("https://nvd.nist.gov/vuln/detail/CVE-2024-1234".to_string()),
            finding_class: crate::models::security::FindingClass::Vulnerability,
            match_basis: crate::models::security::MatchBasis::Unknown,
        };
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.title, "CVE-2024-1234");
    }

    #[test]
    fn test_raw_finding_minimal() {
        let finding = RawFinding {
            severity: Severity::Info,
            title: "Informational finding".to_string(),
            description: None,
            cve_id: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
            finding_class: crate::models::security::FindingClass::Vulnerability,
            match_basis: crate::models::security::MatchBasis::Unknown,
        };
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.description.is_none());
    }

    // =======================================================================
    // unstorable_finding (#5534)
    // =======================================================================

    fn storable_finding(cve: &str) -> RawFinding {
        RawFinding {
            severity: Severity::High,
            title: format!("{cve} in libexpat"),
            description: None,
            cve_id: Some(cve.to_string()),
            affected_component: Some("libexpat".to_string()),
            affected_version: Some("2.5.0".to_string()),
            fixed_version: Some("2.6.0".to_string()),
            source: Some("trivy".to_string()),
            source_url: None,
            finding_class: crate::models::security::FindingClass::Vulnerability,
            match_basis: crate::models::security::MatchBasis::Unknown,
        }
    }

    /// Lengths the 022 schema refused are storable now that the columns are
    /// `TEXT` (339): nothing is refused, so nothing would be truncated.
    #[test]
    fn test_unstorable_finding_accepts_long_text_columns() {
        let mut long = storable_finding("CVE-2024-5534");
        long.title = "t".repeat(2000);
        long.affected_component = Some("c".repeat(600));
        long.affected_version = Some("a".repeat(300));
        long.fixed_version = Some("f".repeat(300));
        long.source = Some("s".repeat(300));
        long.source_url = Some("u".repeat(1000));
        long.cve_id = Some("C".repeat(SCAN_FINDING_CVE_ID_MAX_CHARS));
        assert_eq!(unstorable_finding(&[storable_finding("CVE-1"), long]), None);
        assert_eq!(unstorable_finding(&[]), None);
    }

    #[test]
    fn test_unstorable_finding_names_the_finding_and_column() {
        let mut overlong = storable_finding(&"X".repeat(SCAN_FINDING_CVE_ID_MAX_CHARS + 1));
        overlong.title = "ignored".to_string();
        let message = unstorable_finding(&[storable_finding("CVE-1"), overlong])
            .expect("a cve_id past VARCHAR(30) is refused");
        assert!(message.starts_with("finding 2 of 2 (\"XXXX"), "{message}");
        assert!(
            message.contains("`cve_id` is 31 characters, longer than the 30"),
            "{message}"
        );

        // Characters, not bytes: the column is VARCHAR(30) characters.
        let wide = storable_finding(&"é".repeat(SCAN_FINDING_CVE_ID_MAX_CHARS));
        assert_eq!(unstorable_finding(&[wide]), None);

        // A NUL in any text column, labelled by title when there is no id.
        let mut nul = storable_finding("CVE-2");
        nul.cve_id = None;
        nul.fixed_version = Some("1.0\u{0}".to_string());
        let message = unstorable_finding(&[nul]).expect("a NUL is refused");
        assert_eq!(
            message,
            "finding 1 of 1 (\"CVE-2 in libexpat\") cannot be stored: \
             `fixed_version` contains a NUL byte"
        );
    }

    // =======================================================================
    // target_counts_from_source / convert_should_noop
    //
    // These cover the pure projections lifted out of `convert_to_reused` so
    // the count-binding and no-op decision can be unit-tested without a
    // live database. The DB-roundtrip happy path and idempotency are covered
    // separately in tests/scan_convert_to_reused_tests.rs (#[ignore] +
    // requires Postgres).
    // =======================================================================

    fn fixture_scan(
        findings: i32,
        critical: i32,
        high: i32,
        medium: i32,
        low: i32,
        info: i32,
    ) -> ScanResult {
        ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "trivy".to_string(),
            status: "completed".to_string(),
            findings_count: findings,
            critical_count: critical,
            high_count: high,
            medium_count: medium,
            low_count: low,
            info_count: info,
            scanner_version: None,
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        }
    }

    #[test]
    fn test_target_counts_from_source_zero() {
        let s = fixture_scan(0, 0, 0, 0, 0, 0);
        assert_eq!(target_counts_from_source(&s), (0, 0, 0, 0, 0, 0));
    }

    #[test]
    fn test_target_counts_from_source_mixed() {
        let s = fixture_scan(15, 1, 2, 4, 5, 3);
        assert_eq!(target_counts_from_source(&s), (15, 1, 2, 4, 5, 3));
    }

    #[test]
    fn test_target_counts_from_source_preserves_order() {
        // Ensures the tuple ordering matches the SQL parameter binding
        // ($2..$7 = findings, critical, high, medium, low, info).
        // A swap would break the UPDATE silently.
        let s = fixture_scan(7, 1, 2, 3, 4, 5);
        let (findings, critical, high, medium, low, info) = target_counts_from_source(&s);
        assert_eq!(findings, 7);
        assert_eq!(critical, 1);
        assert_eq!(high, 2);
        assert_eq!(medium, 3);
        assert_eq!(low, 4);
        assert_eq!(info, 5);
    }

    #[test]
    fn test_target_counts_from_source_only_critical() {
        let s = fixture_scan(3, 3, 0, 0, 0, 0);
        let (findings, critical, high, medium, low, info) = target_counts_from_source(&s);
        assert_eq!(findings, 3);
        assert_eq!(critical, 3);
        assert_eq!(high, 0);
        assert_eq!(medium, 0);
        assert_eq!(low, 0);
        assert_eq!(info, 0);
    }

    #[test]
    fn test_target_counts_from_source_ignores_other_fields() {
        // Even with is_reused=true on the source (unusual but possible if the
        // dedup chain is two hops), we still copy the count fields.
        let mut s = fixture_scan(4, 0, 1, 1, 1, 1);
        s.is_reused = true;
        s.source_scan_id = Some(Uuid::new_v4());
        s.error_message = Some("ignored".into());
        assert_eq!(target_counts_from_source(&s), (4, 0, 1, 1, 1, 1));
    }

    // =======================================================================
    // merge_packages_for_batch (#1158)
    //
    // Pure dedup helper that prevents the UNNEST INSERT from violating the
    // Postgres "ON CONFLICT cannot affect a row twice" rule. The merge rule
    // mirrors the SQL `DO UPDATE ... COALESCE(scan_packages.col, EXCLUDED.col)`.
    // =======================================================================

    #[test]
    fn test_merge_packages_empty_input_returns_empty() {
        let out = merge_packages_for_batch(&[]);
        assert!(out.is_empty());
    }

    #[test]
    fn test_merge_packages_no_duplicates_preserves_order() {
        let pkgs = vec![
            RawPackage {
                name: "a".into(),
                version: Some("1".into()),
                purl: None,
                license: None,
                source_target: None,
            },
            RawPackage {
                name: "b".into(),
                version: Some("2".into()),
                purl: None,
                license: None,
                source_target: None,
            },
        ];
        let out = merge_packages_for_batch(&pkgs);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].name, "a");
        assert_eq!(out[1].name, "b");
    }

    #[test]
    fn test_merge_packages_dedupes_by_name_and_version() {
        let pkgs = vec![
            RawPackage {
                name: "express".into(),
                version: Some("4.18.2".into()),
                purl: None,
                license: Some("MIT".into()),
                source_target: None,
            },
            RawPackage {
                name: "express".into(),
                version: Some("4.18.2".into()),
                purl: Some("pkg:npm/express@4.18.2".into()),
                license: None,
                source_target: Some("package-lock.json".into()),
            },
        ];
        let out = merge_packages_for_batch(&pkgs);
        assert_eq!(out.len(), 1);
        // First payload supplied license; survives.
        assert_eq!(out[0].license.as_deref(), Some("MIT"));
        // First payload had None for purl/source_target; second payload
        // promotes those values via COALESCE-on-merge.
        assert_eq!(out[0].purl.as_deref(), Some("pkg:npm/express@4.18.2"));
        assert_eq!(out[0].source_target.as_deref(), Some("package-lock.json"));
    }

    #[test]
    fn test_merge_packages_null_version_dedupes_against_empty_string() {
        // SQL unique index is on COALESCE(version, ''). The Rust helper
        // must match: two rows with version=None collapse, just as two
        // rows with version=Some("") would have under the SQL constraint.
        let pkgs = vec![
            RawPackage {
                name: "noversion".into(),
                version: None,
                purl: None,
                license: Some("BSD".into()),
                source_target: None,
            },
            RawPackage {
                name: "noversion".into(),
                version: None,
                purl: Some("pkg:generic/noversion".into()),
                license: None,
                source_target: None,
            },
        ];
        let out = merge_packages_for_batch(&pkgs);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].license.as_deref(), Some("BSD"));
        assert_eq!(out[0].purl.as_deref(), Some("pkg:generic/noversion"));
    }

    #[test]
    fn test_merge_packages_first_non_null_wins_on_every_column() {
        // Three duplicate payloads, each supplying a different optional
        // column. Final merged row carries the first non-null seen for
        // every column.
        let pkgs = vec![
            RawPackage {
                name: "p".into(),
                version: Some("1".into()),
                purl: Some("first-purl".into()),
                license: None,
                source_target: None,
            },
            RawPackage {
                name: "p".into(),
                version: Some("1".into()),
                purl: Some("second-purl".into()),
                license: Some("first-license".into()),
                source_target: None,
            },
            RawPackage {
                name: "p".into(),
                version: Some("1".into()),
                purl: None,
                license: Some("second-license".into()),
                source_target: Some("first-source".into()),
            },
        ];
        let out = merge_packages_for_batch(&pkgs);
        assert_eq!(out.len(), 1);
        // First non-null per column from the input order.
        assert_eq!(out[0].purl.as_deref(), Some("first-purl"));
        assert_eq!(out[0].license.as_deref(), Some("first-license"));
        assert_eq!(out[0].source_target.as_deref(), Some("first-source"));
    }

    #[test]
    fn test_merge_packages_different_versions_kept_separate() {
        let pkgs = vec![
            RawPackage {
                name: "p".into(),
                version: Some("1".into()),
                purl: None,
                license: None,
                source_target: None,
            },
            RawPackage {
                name: "p".into(),
                version: Some("2".into()),
                purl: None,
                license: None,
                source_target: None,
            },
        ];
        let out = merge_packages_for_batch(&pkgs);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn test_convert_should_noop_returns_true_when_update_missed() {
        // updated.is_some() == false means the WHERE status='running' guard
        // matched zero rows: another caller already converted this row.
        assert!(convert_should_noop(false));
    }

    #[test]
    fn test_convert_should_noop_returns_false_when_update_matched() {
        // updated.is_some() == true means the row was in 'running' state and
        // the UPDATE fired; the caller proceeds with the findings INSERT.
        assert!(!convert_should_noop(true));
    }

    // =======================================================================
    // build_scan_reaped_audit_details (extracted pure function, #1063)
    //
    // SIEM rules in production parse the `details` JSON shape, so accidental
    // field renames are a silent regression. These tests lock the schema.
    // =======================================================================

    fn sample_reaped_details(threshold_secs: i64) -> (Uuid, Uuid, Uuid, serde_json::Value) {
        let scan_id = Uuid::new_v4();
        let artifact_id = Uuid::new_v4();
        let repository_id = Uuid::new_v4();
        let started_at = chrono::Utc::now() - chrono::Duration::minutes(45);
        let reaped_at = chrono::Utc::now();
        let details = build_scan_reaped_audit_details(
            scan_id,
            artifact_id,
            repository_id,
            Some(started_at),
            Some(reaped_at),
            threshold_secs,
        );
        (scan_id, artifact_id, repository_id, details)
    }

    #[test]
    fn test_build_scan_reaped_audit_details_carries_row_ids() {
        let (scan_id, artifact_id, repository_id, details) = sample_reaped_details(1800);
        assert_eq!(
            details["scan_id"].as_str(),
            Some(scan_id.to_string().as_str()),
            "scan_id must round-trip so operators can join back to scan_results"
        );
        assert_eq!(
            details["artifact_id"].as_str(),
            Some(artifact_id.to_string().as_str())
        );
        assert_eq!(
            details["repository_id"].as_str(),
            Some(repository_id.to_string().as_str())
        );
    }

    #[test]
    fn test_build_scan_reaped_audit_details_carries_timestamps() {
        let (_, _, _, details) = sample_reaped_details(1800);
        assert!(
            details.get("started_at").is_some() && !details["started_at"].is_null(),
            "details.started_at must be populated when the row had a started_at"
        );
        assert!(
            details.get("reaped_at").is_some() && !details["reaped_at"].is_null(),
            "details.reaped_at must be populated"
        );
        assert_eq!(details["threshold_secs"], 1800);
    }

    #[test]
    fn test_build_scan_reaped_audit_details_marks_reason() {
        // SIEM/SOAR rules distinguish janitor-initiated reaps from human-
        // initiated state changes by `details.reason`. The `actor` key is
        // no longer embedded by the pure builder (PR #1212 audit H1); it
        // is stamped on by `AuditEntry::system_actor` in the call site so
        // that user-input-controlled `details.actor` values are stripped
        // by `AuditEntry::details` instead of trusted.
        let (_, _, _, details) = sample_reaped_details(900);
        assert_eq!(details["reason"], "stuck_running_janitor");
        assert!(
            details.get("actor").is_none(),
            "actor must not be embedded by the pure builder; system_actor() owns it"
        );
    }

    #[test]
    fn test_build_scan_reaped_audit_details_null_timestamps_serialize() {
        // sqlx returns started_at / completed_at as Option<DateTime>; an
        // Option::None must serialize as JSON null rather than panic, so a
        // race where completed_at hasn't been set is recorded honestly.
        let details = build_scan_reaped_audit_details(
            Uuid::nil(),
            Uuid::nil(),
            Uuid::nil(),
            None::<chrono::DateTime<chrono::Utc>>,
            None::<chrono::DateTime<chrono::Utc>>,
            3600,
        );
        assert!(details["started_at"].is_null());
        assert!(details["reaped_at"].is_null());
        assert_eq!(details["threshold_secs"], 3600);
    }

    #[test]
    fn test_build_scan_reaped_audit_details_carries_threshold_value() {
        // threshold_secs roundtrips so an audit reader can correlate the
        // reaped row's started_at-vs-reaped_at gap against the threshold
        // that was in effect at the time of the reap.
        let details = build_scan_reaped_audit_details(
            Uuid::nil(),
            Uuid::nil(),
            Uuid::nil(),
            Some(chrono::Utc::now()),
            Some(chrono::Utc::now()),
            i64::MAX,
        );
        assert_eq!(details["threshold_secs"], i64::MAX);
    }

    #[test]
    fn test_build_scan_reaped_audit_details_has_exactly_expected_fields() {
        // Future field additions are fine, but they must come with explicit
        // test updates rather than slipping in unnoticed. Operators relying
        // on the audit schema (or downstream SIEM/SOAR rules that parse it)
        // need a single source of truth for the allowed shape.
        let (_, _, _, details) = sample_reaped_details(120);
        let obj = details.as_object().expect("details must be a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "artifact_id",
                "reaped_at",
                "reason",
                "repository_id",
                "scan_id",
                "started_at",
                "threshold_secs",
            ],
            "schema lock: future additions need an explicit test update; \
             `actor` lives on the AuditEntry (via system_actor), not in this payload"
        );
    }

    // =======================================================================
    // clamp_stuck_scan_reap_limit (#1212 audit M1 follow-up)
    //
    // Operators tune via `STUCK_SCAN_REAP_LIMIT`. Out-of-range values must
    // saturate at [1, 10_000] rather than disable the janitor (0) or run
    // unbounded (negative or huge positive).
    // =======================================================================

    #[test]
    fn test_clamp_stuck_scan_reap_limit_default_passes_through() {
        assert_eq!(
            clamp_stuck_scan_reap_limit(STUCK_SCAN_REAP_LIMIT_DEFAULT),
            STUCK_SCAN_REAP_LIMIT_DEFAULT
        );
    }

    #[test]
    fn test_clamp_stuck_scan_reap_limit_below_floor_saturates() {
        assert_eq!(clamp_stuck_scan_reap_limit(0), STUCK_SCAN_REAP_LIMIT_MIN);
        assert_eq!(
            clamp_stuck_scan_reap_limit(-1_000),
            STUCK_SCAN_REAP_LIMIT_MIN
        );
        assert_eq!(
            clamp_stuck_scan_reap_limit(i64::MIN),
            STUCK_SCAN_REAP_LIMIT_MIN
        );
    }

    #[test]
    fn test_clamp_stuck_scan_reap_limit_above_ceiling_saturates() {
        assert_eq!(
            clamp_stuck_scan_reap_limit(50_000),
            STUCK_SCAN_REAP_LIMIT_MAX
        );
        assert_eq!(
            clamp_stuck_scan_reap_limit(i64::MAX),
            STUCK_SCAN_REAP_LIMIT_MAX
        );
    }

    #[test]
    fn test_clamp_stuck_scan_reap_limit_boundary_values() {
        assert_eq!(
            clamp_stuck_scan_reap_limit(STUCK_SCAN_REAP_LIMIT_MIN),
            STUCK_SCAN_REAP_LIMIT_MIN
        );
        assert_eq!(
            clamp_stuck_scan_reap_limit(STUCK_SCAN_REAP_LIMIT_MAX),
            STUCK_SCAN_REAP_LIMIT_MAX
        );
    }

    // =======================================================================
    // cleanup_stuck_scans (#1015) — janitor entry point exercises function
    // body and the i64::MAX clamp on the seconds cast. Uses an unreachable
    // PgPool: pool exists but every SQL execute returns a connection error
    // which is mapped to AppError::Database. Gives lib-level coverage of
    // cast/clamp/format/sqlx::query!/map_err lines without standing up
    // Postgres in CI.
    // =======================================================================

    fn unreachable_pool() -> PgPool {
        // Every acquire is doomed by construction; a 1s deadline keeps the
        // connection-failure tests from waiting out sqlx's default 30s.
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy("postgres://fake:fake@127.0.0.1:1/none")
            .expect("connect_lazy never fails for a syntactically valid URL")
    }

    #[tokio::test]
    async fn test_cleanup_stuck_scans_returns_database_error_on_connection_failure() {
        let service = ScanResultService::new(unreachable_pool());
        let result = service.cleanup_stuck_scans(Duration::from_secs(1800)).await;
        assert!(matches!(result, Err(AppError::Database(_))));
    }

    #[tokio::test]
    async fn test_cleanup_stuck_scans_handles_zero_threshold() {
        let service = ScanResultService::new(unreachable_pool());
        let result = service.cleanup_stuck_scans(Duration::from_secs(0)).await;
        // Without a real database the SQL execute fails; what matters here is
        // that the zero-threshold path successfully constructs the query
        // (no panic in the cast/format) before hitting the connection error.
        assert!(matches!(result, Err(AppError::Database(_))));
    }

    #[tokio::test]
    async fn test_cleanup_stuck_scans_clamps_overflow_threshold() {
        // Duration::MAX would overflow an i64-seconds cast without the
        // explicit `.min(i64::MAX as u64)` clamp; this test exercises that
        // saturating branch.
        let service = ScanResultService::new(unreachable_pool());
        let result = service.cleanup_stuck_scans(Duration::MAX).await;
        assert!(matches!(result, Err(AppError::Database(_))));
    }

    // =======================================================================
    // DB-backed tests for the transaction-wrapping fixes in #1058 / #1059.
    //
    // These opt into a real Postgres via test_db_helpers::try_pool(): when
    // DATABASE_URL is unset they no-op so `cargo test --lib` stays usable
    // without a database. The coverage CI job provisions Postgres and runs
    // migrations, so these tests execute there and the new transaction
    // lines (`tx.begin`, `&mut *tx`, `tx.commit`) are exercised.
    // =======================================================================

    #[test]
    fn legacy_letter_keeps_the_floor_and_rated_letter_never_floors_4336() {
        assert_eq!(legacy_grade_letter(Grade::B, false, false), 'B');
        assert_eq!(legacy_grade_letter(Grade::B, true, false), 'F');
        assert_eq!(legacy_grade_letter(Grade::A, false, true), 'F');
        assert_eq!(rated_grade_letter(Grade::B, GradeStatus::Rated), Some('B'));
        assert_eq!(
            rated_grade_letter(Grade::B, GradeStatus::Incomplete),
            Some('B')
        );
        assert_eq!(rated_grade_letter(Grade::A, GradeStatus::Unrated), None);
    }

    #[test]
    fn score_recalc_retries_only_concurrency_conflicts_5006() {
        let msg = |m: &str| AppError::Database(m.to_string());
        assert!(is_score_recalc_conflict(&msg(
            "error returned from database: could not serialize access due to concurrent update"
        )));
        assert!(is_score_recalc_conflict(&msg(
            "error returned from database: deadlock detected"
        )));
        assert!(!is_score_recalc_conflict(&msg(
            "error returned from database: relation \"x\" does not exist"
        )));
        assert!(!is_score_recalc_conflict(&AppError::Sqlx(
            sqlx::Error::RowNotFound
        )));
        assert!(!is_score_recalc_conflict(&AppError::NotFound("x".into())));
        assert_eq!(
            score_recalc_lock_key(Uuid::nil()),
            "repo-security-score:00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn assessed_or_found_is_never_unrated_4336() {
        let failed_only = ScoreCoverage {
            artifacts: 1,
            scanned: 1,
            failed: 1,
            ..ScoreCoverage::default()
        };
        assert_eq!(
            repository_grade_status(&failed_only, false, false, UncatalogedPolicy::Fail),
            GradeStatus::Unrated
        );
        // One scanner cataloged the artifact, another failed on it.
        assert_eq!(
            repository_grade_status(&failed_only, true, false, UncatalogedPolicy::Fail),
            GradeStatus::Incomplete
        );
        // Findings of an earlier completed scan, latest rescan failed.
        assert_eq!(
            repository_grade_status(&failed_only, false, true, UncatalogedPolicy::Fail),
            GradeStatus::Incomplete
        );
        let rated = ScoreCoverage {
            artifacts: 1,
            scanned: 1,
            cataloged: 1,
            ..ScoreCoverage::default()
        };
        assert_eq!(
            repository_grade_status(&rated, true, true, UncatalogedPolicy::Fail),
            GradeStatus::Rated
        );
    }

    #[test]
    fn dashboard_tally_counts_status_and_shown_letter_4336() {
        let now = chrono::Utc::now();
        let row = |grade: &str, score: i32, status: Option<&str>, rated: Option<&str>| {
            RepoSecurityScore {
                id: Uuid::nil(),
                repository_id: Uuid::nil(),
                score,
                grade: grade.to_string(),
                total_findings: 0,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
                acknowledged_count: 0,
                last_scan_at: None,
                calculated_at: now,
                has_failed_scan: false,
                has_uncataloged_scan: false,
                grade_status: status.map(str::to_string),
                rated_grade: rated.map(str::to_string),
                artifact_count: None,
                scanned_count: None,
                cataloged_count: None,
                partial_count: None,
                failed_count: None,
                uncataloged_count: None,
                status_calculated_at: status.map(|_| now),
            }
        };
        let t = tally_grade_rows([
            row("A", 100, Some("rated"), Some("A")),
            // Floored for 1.11, shown as its real letter A.
            row("F", 95, Some("incomplete"), Some("A")),
            // Nothing assessed: neither A nor F.
            row("A", 100, Some("unrated"), None),
            row("F", 10, Some("rated"), Some("F")),
            // Written by 1.11: legacy floor read back as incomplete, letter B.
            row("F", 80, None, None),
        ]);
        assert_eq!(
            t,
            GradeTally {
                grade_a: 2,
                grade_f: 1,
                rated: 2,
                incomplete: 2,
                unrated: 1,
            }
        );
    }

    mod db {
        use super::*;
        use crate::api::handlers::test_db_helpers as db_helpers;
        use sqlx::PgPool;

        /// Serializes the `cleanup_stuck_scans_*` tests against each other.
        /// All four touch `pg_try_advisory_xact_lock(STUCK_SCAN_LOCK_ID)`,
        /// and `cleanup_stuck_scans_skips_when_advisory_lock_held` holds the
        /// lock for the duration of its assertions. Under `cargo llvm-cov`
        /// the instrumented binary is slow enough that parallel tests
        /// invoking the janitor see the held lock and silently return 0,
        /// breaking their reap-count assertions. The mutex below forces the
        /// four tests to run sequentially so only one of them interacts
        /// with the advisory lock at a time. Other unrelated tests in the
        /// suite are unaffected.
        static CLEANUP_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        async fn insert_test_repo(pool: &PgPool) -> Uuid {
            let id = Uuid::new_v4();
            let key = format!("scan-svc-{}", id.as_simple());
            let storage_path = format!("/tmp/test-artifacts/{}", id);
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
                 VALUES ($1, $2, $2, $3, 'local', 'generic')",
            )
            .bind(id)
            .bind(&key)
            .bind(&storage_path)
            .execute(pool)
            .await
            .expect("insert repo");
            id
        }

        async fn insert_test_artifact(
            pool: &PgPool,
            repo_id: Uuid,
            suffix: &str,
        ) -> (Uuid, String) {
            let id = Uuid::new_v4();
            let path = format!("{}/{}/pkg.tar.gz", id.as_simple(), suffix);
            let checksum = format!("{:0>56}{:0>8}", id.as_simple(), suffix)
                .chars()
                .take(64)
                .collect::<String>();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, \
                    checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'pkg.tar.gz', $3, 1024, $4, \
                    'application/octet-stream', $3, false)",
            )
            .bind(id)
            .bind(repo_id)
            .bind(&path)
            .bind(&checksum)
            .execute(pool)
            .await
            .expect("insert artifact");
            (id, checksum)
        }

        async fn cleanup_repo(pool: &PgPool, repo_id: Uuid) {
            // Order matters because of FK constraints. scan_findings ->
            // scan_results -> artifacts -> repositories, plus the
            // repo_security_scores side-table.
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
            let _ = sqlx::query("DELETE FROM repo_security_scores WHERE repository_id = $1")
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

        /// One completed scan of `scan_type` carrying `findings`
        /// (`(severity, cve_id, title, component)`), for the #4338 pin.
        async fn seed_scan_4338(
            svc: &ScanResultService,
            artifact_id: Uuid,
            repo_id: Uuid,
            scan_type: &str,
            findings: &[(Severity, Option<&str>, &str, &str)],
        ) -> Uuid {
            let scan = svc
                .create_scan_result(artifact_id, repo_id, scan_type)
                .await
                .expect("create scan");
            let raw: Vec<RawFinding> = findings
                .iter()
                .map(|(severity, cve, title, component)| RawFinding {
                    severity: *severity,
                    title: title.to_string(),
                    description: None,
                    cve_id: cve.map(str::to_string),
                    affected_component: Some(component.to_string()),
                    affected_version: Some("1.0".to_string()),
                    fixed_version: None,
                    source: Some(scan_type.to_string()),
                    source_url: None,
                    finding_class: crate::models::security::FindingClass::Vulnerability,
                    match_basis: crate::models::security::MatchBasis::Unknown,
                })
                .collect();
            svc.create_findings(scan.id, artifact_id, &raw)
                .await
                .expect("create findings");
            svc.complete_scan(
                scan.id,
                raw.len() as i32,
                0,
                0,
                0,
                0,
                0,
                Some("test"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete scan");
            scan.id
        }

        /// #4338: the security dashboard tiles, the per-repository score row
        /// and the Overview CVE summary report the same open counts for the
        /// same data, under the definition in `services::open_findings`.
        ///
        /// The data is the reported shape: one CVE found in two packages of
        /// an image (and, in a different case, by a second scanner at a lower
        /// severity), a second CVE, a GHSA-only advisory with no CVE id, an
        /// informational finding; then an acknowledgement, then a rescan that
        /// no longer reports some of them. Before #4338 the three views read
        /// 3 / 3 / 2 criticals on the first scan, 2 / 3 / 2 after the
        /// acknowledgement, and 1 / 1 / 2 after the rescan.
        ///
        /// Own database: the dashboard and the all-repository summary count
        /// every repository, so other tests' rows would move the totals.
        #[tokio::test]
        async fn severity_counts_agree_across_dashboard_repo_and_overview_4338() {
            let Some(iso) = crate::testing::try_isolated_pool().await else {
                return;
            };
            let pool = iso.pool.clone();
            let svc = ScanResultService::new(pool.clone());
            let sbom = crate::services::sbom_service::SbomService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (artifact_id, _) = insert_test_artifact(&pool, repo_id, "image").await;

            // (dashboard tiles, repository row as stored, Overview for all
            // repositories, Overview for the repository)
            let views = || async {
                let dash = svc.get_dashboard_summary().await.expect("dashboard");
                let repo = svc
                    .get_score(repo_id)
                    .await
                    .expect("score")
                    .expect("score row");
                let all = sbom.get_cve_trends(None).await.expect("trends");
                let one = sbom
                    .get_cve_trends(Some(repo_id))
                    .await
                    .expect("repo trends");
                (dash, repo, all, one)
            };
            let assert_agree = |label: &str,
                                v: &(
                DashboardSummary,
                RepoSecurityScore,
                crate::models::sbom::CveTrends,
                crate::models::sbom::CveTrends,
            ),
                                critical: i64,
                                high: i64,
                                open: i64,
                                acknowledged: i64| {
                let (dash, repo, all, one) = v;
                for (view, got) in [
                    ("dashboard tiles", dash.critical_findings),
                    ("repository row", repo.critical_count as i64),
                    ("overview (all)", all.critical_count),
                    ("overview (repo)", one.critical_count),
                ] {
                    assert_eq!(got, critical, "{label}: {view} critical");
                }
                for (view, got) in [
                    ("dashboard tiles", dash.high_findings),
                    ("repository row", repo.high_count as i64),
                    ("overview (all)", all.high_count),
                    ("overview (repo)", one.high_count),
                ] {
                    assert_eq!(got, high, "{label}: {view} high");
                }
                for (view, got) in [
                    ("dashboard tiles", dash.total_findings),
                    ("repository row", repo.total_findings as i64),
                    ("overview (all)", all.open_cves),
                    ("overview (repo)", one.open_cves),
                ] {
                    assert_eq!(got, open, "{label}: {view} open");
                }
                assert_eq!(
                    repo.acknowledged_count as i64, acknowledged,
                    "{label}: repo ack"
                );
                assert_eq!(all.acknowledged_cves, acknowledged, "{label}: overview ack");
            };

            seed_scan_4338(
                &svc,
                artifact_id,
                repo_id,
                "grype",
                &[
                    (
                        Severity::Critical,
                        Some("CVE-2026-0001"),
                        "CVE-2026-0001 in openssl",
                        "openssl",
                    ),
                    (
                        Severity::Critical,
                        Some("cve-2026-0001"),
                        "CVE-2026-0001 in libssl3",
                        "libssl3",
                    ),
                    (
                        Severity::Critical,
                        Some("CVE-2026-0002"),
                        "CVE-2026-0002 in zlib",
                        "zlib",
                    ),
                    (Severity::High, None, "GHSA-aaaa-bbbb-cccc", "left-pad"),
                    (Severity::Info, None, "informational note", "base"),
                ],
            )
            .await;
            seed_scan_4338(
                &svc,
                artifact_id,
                repo_id,
                "image",
                &[(
                    Severity::High,
                    Some("CVE-2026-0001"),
                    "CVE-2026-0001",
                    "openssl",
                )],
            )
            .await;
            svc.recalculate_score(repo_id)
                .await
                .expect("score after scans");
            // CVE-2026-0001 (two packages, two scanners: one, at critical),
            // CVE-2026-0002, the GHSA advisory, the info finding.
            assert_agree("after the scans", &views().await, 2, 1, 4, 0);

            // Acknowledge CVE-2026-0002. No rescan, no explicit recompute:
            // the repository row must follow the triage change on its own.
            let finding_id: Uuid = sqlx::query_scalar(
                "SELECT id FROM scan_findings WHERE artifact_id = $1 AND cve_id = 'CVE-2026-0002'",
            )
            .bind(artifact_id)
            .fetch_one(&pool)
            .await
            .expect("finding");
            let admin = crate::api::handlers::test_db_helpers::create_user(&pool)
                .await
                .0;
            crate::api::handlers::test_db_helpers::grant_repo_access(&pool, repo_id, admin).await;
            svc.acknowledge_finding(
                finding_id,
                &crate::services::finding_acknowledgements::AckActor::new(
                    admin,
                    crate::models::access_scope::AccessScope::Admin,
                ),
                "not reachable",
                Default::default(),
            )
            .await
            .expect("acknowledge");
            assert_agree(
                "after acknowledging CVE-2026-0002",
                &views().await,
                1,
                1,
                3,
                1,
            );

            // grype rescans and now reports only CVE-2026-0002. The new row is
            // covered by the decision (#5153), so it stays acknowledged.
            // CVE-2026-0001 is still reported by the image scanner, at high.
            seed_scan_4338(
                &svc,
                artifact_id,
                repo_id,
                "grype",
                &[(
                    Severity::Critical,
                    Some("CVE-2026-0002"),
                    "CVE-2026-0002 in zlib",
                    "zlib",
                )],
            )
            .await;
            svc.recalculate_score(repo_id)
                .await
                .expect("score after rescan");
            assert_agree("after the rescan", &views().await, 0, 1, 1, 1);
        }

        /// #7701: the dashboard's Total Scans is the total of the scan list,
        /// before and after a scanned artifact is deleted.
        ///
        /// Own database: both count every repository's scans.
        #[tokio::test]
        async fn total_scans_leaves_out_deleted_artifacts_7701() {
            let Some(iso) = crate::testing::try_isolated_pool().await else {
                return;
            };
            let pool = iso.pool.clone();
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (kept, _) = insert_test_artifact(&pool, repo_id, "kept").await;
            let (gone, _) = insert_test_artifact(&pool, repo_id, "gone").await;
            let scans = [(kept, "grype"), (gone, "grype"), (gone, "dependency")];
            for (artifact_id, scan_type) in scans {
                svc.create_scan_result(artifact_id, repo_id, scan_type)
                    .await
                    .expect("create scan");
            }
            let totals = || async {
                let dash = svc.get_dashboard_summary().await.expect("dashboard");
                let (_, listed) = svc
                    .list_scans(None, None, None, None, 0, 10)
                    .await
                    .expect("scan list");
                (dash.total_scans, listed)
            };

            assert_eq!(totals().await, (3, 3), "before the delete");
            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                .bind(gone)
                .execute(&pool)
                .await
                .expect("delete artifact");
            assert_eq!(totals().await, (1, 1), "after the delete");
        }

        /// Build a completed source scan with one High finding.
        async fn seed_completed_source_scan(
            svc: &ScanResultService,
            artifact_id: Uuid,
            repo_id: Uuid,
        ) -> Uuid {
            let scan = svc
                .create_scan_result(artifact_id, repo_id, "dependency")
                .await
                .expect("create source scan");
            svc.create_findings(
                scan.id,
                artifact_id,
                &[RawFinding {
                    severity: Severity::High,
                    title: "CVE-test".to_string(),
                    description: None,
                    cve_id: Some("CVE-2024-0000".to_string()),
                    affected_component: Some("libtest".to_string()),
                    affected_version: Some("1.0.0".to_string()),
                    fixed_version: Some("1.0.1".to_string()),
                    source: Some("test".to_string()),
                    source_url: None,
                    finding_class: crate::models::security::FindingClass::Vulnerability,
                    match_basis: crate::models::security::MatchBasis::Unknown,
                }],
            )
            .await
            .expect("create finding");
            svc.complete_scan(
                scan.id,
                1,
                0,
                1,
                0,
                0,
                0,
                Some("test-scanner-1.0"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete source scan");
            scan.id
        }

        /// #5179: match_basis persists on insert, survives copy, and is filterable.
        #[tokio::test]
        async fn match_basis_persists_copies_and_filters_db() {
            let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (artifact_id, checksum) = insert_test_artifact(&pool, repo_id, "1").await;

            let scan = svc
                .create_scan_result(artifact_id, repo_id, "dependency")
                .await
                .expect("create scan");
            svc.create_findings(
                scan.id,
                artifact_id,
                &[RawFinding {
                    severity: Severity::High,
                    title: "CVE-test".to_string(),
                    description: None,
                    cve_id: Some("CVE-2024-0001".to_string()),
                    affected_component: Some("lib".to_string()),
                    affected_version: Some("1.0.0".to_string()),
                    fixed_version: Some("1.1.0".to_string()),
                    source: Some("osv".to_string()),
                    source_url: None,
                    finding_class: crate::models::security::FindingClass::Vulnerability,
                    match_basis: crate::models::security::MatchBasis::VersionEvaluated,
                }],
            )
            .await
            .expect("create findings");
            svc.complete_scan(
                scan.id,
                1,
                0,
                1,
                0,
                0,
                0,
                Some("test"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete");

            let (findings, total) = svc
                .list_findings(
                    scan.id,
                    &FindingListFilter {
                        match_basis: Some("version_evaluated"),
                        ..Default::default()
                    },
                    0,
                    100,
                )
                .await
                .expect("list");
            assert_eq!(total, 1);
            assert_eq!(findings[0].match_basis, "version_evaluated");

            let (_none, total_none) = svc
                .list_findings(
                    scan.id,
                    &FindingListFilter {
                        match_basis: Some("no_version_bounds"),
                        ..Default::default()
                    },
                    0,
                    100,
                )
                .await
                .expect("list none");
            assert_eq!(total_none, 0);

            let (artifact2, _checksum2) = insert_test_artifact(&pool, repo_id, "2").await;
            let copied = svc
                .copy_scan_results(scan.id, artifact2, repo_id, "dependency", &checksum, None)
                .await
                .expect("copy");
            let (copied_findings, _) = svc
                .list_findings(copied.id, &FindingListFilter::default(), 0, 100)
                .await
                .expect("list copied");
            assert_eq!(copied_findings.len(), 1);
            assert_eq!(copied_findings[0].match_basis, "version_evaluated");

            cleanup_repo(&pool, repo_id).await;
        }

        /// #1058 coverage: copy_scan_results runs end-to-end inside the
        /// transaction wrap. Exercises tx.begin, the FOR SHARE SELECT on
        /// scan_results, both INSERTs against `&mut *tx`, and tx.commit.
        #[tokio::test]
        async fn copy_scan_results_commits_transaction() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (src_aid, _) = insert_test_artifact(&pool, repo_id, "src").await;
            let (dst_aid, dst_checksum) = insert_test_artifact(&pool, repo_id, "dst").await;
            let src_scan_id = seed_completed_source_scan(&svc, src_aid, repo_id).await;

            let copied = svc
                .copy_scan_results(
                    src_scan_id,
                    dst_aid,
                    repo_id,
                    "dependency",
                    &dst_checksum,
                    None,
                )
                .await
                .expect("copy_scan_results");

            assert_eq!(copied.artifact_id, dst_aid);
            assert!(copied.is_reused);
            assert_eq!(copied.source_scan_id, Some(src_scan_id));
            assert_eq!(copied.findings_count, 1);

            // Verify the second INSERT actually committed the finding row.
            let findings: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings WHERE scan_result_id = $1")
                    .bind(copied.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count findings");
            assert_eq!(findings, 1);

            cleanup_repo(&pool, repo_id).await;
        }

        /// #1058 coverage: convert_to_reused runs end-to-end with the
        /// source-scan SELECT moved inside the transaction. Exercises
        /// tx.begin, the FOR SHARE SELECT, the UPDATE, the findings
        /// INSERT, and tx.commit.
        #[tokio::test]
        async fn convert_to_reused_commits_transaction() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (src_aid, _) = insert_test_artifact(&pool, repo_id, "src").await;
            let (dst_aid, _) = insert_test_artifact(&pool, repo_id, "dst").await;

            let src_scan_id = seed_completed_source_scan(&svc, src_aid, repo_id).await;
            let target = svc
                .create_scan_result(dst_aid, repo_id, "dependency")
                .await
                .expect("create target running scan");

            let converted = svc
                .convert_to_reused(target.id, src_scan_id, dst_aid, None)
                .await
                .expect("convert_to_reused");

            assert_eq!(converted.id, target.id);
            assert!(converted.is_reused);
            assert_eq!(converted.source_scan_id, Some(src_scan_id));
            assert_eq!(converted.status, "completed");
            assert_eq!(converted.findings_count, 1);

            let findings: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings WHERE scan_result_id = $1")
                    .bind(target.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count findings");
            assert_eq!(findings, 1);

            cleanup_repo(&pool, repo_id).await;
        }

        /// The package inventory an artifact's latest scans hold, as the SBOM
        /// and Dependency-Track readers select it: `(name, purl)`, sorted.
        async fn latest_inventory(pool: &PgPool, artifact_id: Uuid) -> Vec<(String, String)> {
            let sql = format!(
                "{}
                SELECT DISTINCT sp.name, sp.purl
                FROM scan_packages sp
                WHERE sp.scan_result_id IN (SELECT id FROM latest_scans)
                ORDER BY sp.name",
                crate::services::scanner_service::LATEST_SCANS_FOR_ARTIFACT_CTE,
            );
            let rows: Vec<(String, Option<String>)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(artifact_id)
                .fetch_all(pool)
                .await
                .expect("read latest inventory");
            rows.into_iter()
                .map(|(n, p)| (n, p.unwrap_or_default()))
                .collect()
        }

        /// #6792: an image pushed under a second tag has the same bytes, so
        /// its scan reuses the first tag's. Both reuse paths must carry the
        /// package inventory, not just the findings: without it the SBOM and
        /// Dependency-Track readers fell back to the findings, with
        /// `pkg:<repo format>` purls and a partial completeness mark.
        #[tokio::test]
        async fn reused_scans_carry_the_package_inventory_6792() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (src_aid, _) = insert_test_artifact(&pool, repo_id, "src").await;
            let (copy_aid, copy_checksum) = insert_test_artifact(&pool, repo_id, "copy").await;
            let (conv_aid, _) = insert_test_artifact(&pool, repo_id, "conv").await;

            let src_scan_id = seed_completed_source_scan(&svc, src_aid, repo_id).await;
            let packages = [
                (
                    "libssl1.1",
                    "1.1.1d-0+deb10u3",
                    "pkg:deb/debian/libssl1.1@1.1.1d-0%2Bdeb10u3?arch=amd64&distro=debian-10.4",
                ),
                (
                    "libtest",
                    "1.0.0",
                    "pkg:deb/debian/libtest@1.0.0?arch=amd64&distro=debian-10.4",
                ),
                (
                    "zlib1g",
                    "1:1.2.11.dfsg-1",
                    "pkg:deb/debian/zlib1g@1%3A1.2.11.dfsg-1?arch=amd64&distro=debian-10.4",
                ),
            ];
            let raw: Vec<RawPackage> = packages
                .iter()
                .map(|(name, version, purl)| RawPackage {
                    name: name.to_string(),
                    version: Some(version.to_string()),
                    purl: Some(purl.to_string()),
                    license: None,
                    source_target: Some("debian 10.4".to_string()),
                })
                .collect();
            svc.create_packages(src_scan_id, src_aid, &raw)
                .await
                .expect("seed source inventory");
            let expected: Vec<(String, String)> = packages
                .iter()
                .map(|(name, _, purl)| (name.to_string(), purl.to_string()))
                .collect();
            assert_eq!(latest_inventory(&pool, src_aid).await, expected);

            // Auto-scan on upload: a new reused row.
            svc.copy_scan_results(
                src_scan_id,
                copy_aid,
                repo_id,
                "dependency",
                &copy_checksum,
                None,
            )
            .await
            .expect("copy_scan_results");
            assert_eq!(
                latest_inventory(&pool, copy_aid).await,
                expected,
                "copy_scan_results dropped the package inventory"
            );

            // Triggered scan: the pre-allocated row converted in place.
            let target = svc
                .create_scan_result(conv_aid, repo_id, "dependency")
                .await
                .expect("create target running scan");
            svc.convert_to_reused(target.id, src_scan_id, conv_aid, None)
                .await
                .expect("convert_to_reused");
            assert_eq!(
                latest_inventory(&pool, conv_aid).await,
                expected,
                "convert_to_reused dropped the package inventory"
            );

            cleanup_repo(&pool, repo_id).await;
        }

        fn raw_finding(cve: &str, class: crate::models::security::FindingClass) -> RawFinding {
            RawFinding {
                severity: Severity::Medium,
                title: cve.to_string(),
                description: None,
                cve_id: Some(cve.to_string()),
                affected_component: Some("pkg".to_string()),
                affected_version: Some("1.0.0".to_string()),
                fixed_version: None,
                source: Some("osv".to_string()),
                source_url: None,
                finding_class: class,
                match_basis: crate::models::security::MatchBasis::Unknown,
            }
        }

        /// #3014 + #3013: the vulnerability-DB provenance written by
        /// `complete_scan` and each finding's class survive the round trip,
        /// the `finding_class` filter narrows the listing, and BOTH reuse
        /// paths carry the source scan's DB vintage and finding classes onto
        /// the reused row (a reused verdict is only as fresh as its source).
        #[tokio::test]
        async fn vuln_db_and_finding_class_round_trip_and_survive_reuse() {
            use crate::models::security::{FindingClass, VulnDbProvenance};
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (src_aid, _) = insert_test_artifact(&pool, repo_id, "src").await;
            let (copy_aid, copy_checksum) = insert_test_artifact(&pool, repo_id, "copy").await;
            let (conv_aid, _) = insert_test_artifact(&pool, repo_id, "conv").await;

            let built = chrono::DateTime::parse_from_rfc3339("2026-10-04T08:11:47Z")
                .unwrap()
                .with_timezone(&chrono::Utc);
            let provenance = VulnDbProvenance::new("grype-db-v6.1.10", Some(built)).unwrap();

            let scan = svc
                .create_scan_result(src_aid, repo_id, "dependency")
                .await
                .expect("create scan");
            svc.create_findings(
                scan.id,
                src_aid,
                &[
                    raw_finding("CVE-2024-1111", FindingClass::Vulnerability),
                    raw_finding("MAL-2024-2222", FindingClass::Malicious),
                ],
            )
            .await
            .expect("create findings");
            svc.complete_scan(
                scan.id,
                2,
                0,
                0,
                2,
                0,
                0,
                Some("grype-0.118.0"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                Some(&provenance),
            )
            .await
            .expect("complete scan");

            let stored = svc.get_scan(scan.id).await.expect("get scan");
            assert_eq!(stored.vuln_db_version.as_deref(), Some("grype-db-v6.1.10"));
            assert_eq!(stored.vuln_db_published_at, Some(built));

            let malicious = FindingListFilter {
                finding_class: Some("malicious"),
                ..Default::default()
            };
            let (rows, total) = svc
                .list_findings(scan.id, &malicious, 0, 50)
                .await
                .expect("list malicious");
            assert_eq!(total, 1);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].cve_id.as_deref(), Some("MAL-2024-2222"));
            assert_eq!(rows[0].finding_class, "malicious");
            let (all, all_total) = svc
                .list_findings(scan.id, &FindingListFilter::default(), 0, 50)
                .await
                .expect("list all");
            assert_eq!(all_total, 2);
            assert!(all.iter().any(|f| f.finding_class == "vulnerability"
                && f.cve_id.as_deref() == Some("CVE-2024-1111")));

            let copied = svc
                .copy_scan_results(
                    scan.id,
                    copy_aid,
                    repo_id,
                    "dependency",
                    &copy_checksum,
                    None,
                )
                .await
                .expect("copy_scan_results");
            let target = svc
                .create_scan_result(conv_aid, repo_id, "dependency")
                .await
                .expect("create target");
            let converted = svc
                .convert_to_reused(target.id, scan.id, conv_aid, None)
                .await
                .expect("convert_to_reused");

            for reused in [&copied, &converted] {
                assert_eq!(reused.vuln_db_version.as_deref(), Some("grype-db-v6.1.10"));
                assert_eq!(reused.vuln_db_published_at, Some(built));
                let (rows, total) = svc
                    .list_findings(reused.id, &malicious, 0, 50)
                    .await
                    .expect("list reused malicious");
                assert_eq!(total, 1, "the reused copy must keep the malicious class");
                assert_eq!(rows[0].finding_class, "malicious");
            }

            cleanup_repo(&pool, repo_id).await;
        }

        /// Complete a fresh `grype` scan for `artifact_id` carrying `checksum`
        /// and `pin_identity`, returning the row id.
        async fn seed_completed_scan_with_pin(
            svc: &ScanResultService,
            artifact_id: Uuid,
            repo_id: Uuid,
            checksum: &str,
            pin_identity: Option<&str>,
        ) -> Uuid {
            let scan = svc
                .create_scan_result_with_checksum(artifact_id, repo_id, "grype", Some(checksum))
                .await
                .expect("create scan");
            svc.complete_scan(
                scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("grype-test"),
                chrono::Utc::now(),
                "complete",
                pin_identity,
                None,
                None,
            )
            .await
            .expect("complete scan");
            scan.id
        }

        /// #3604: `find_reusable_scan` must key on the component pin, not the
        /// bytes alone. A verdict graded for one coordinate must never be handed
        /// to a byte-identical scan under a DIFFERENT coordinate, and a NULL
        /// (unpinned) verdict must match ONLY another unpinned request — both
        /// directions, so `IS NOT DISTINCT FROM $pin` (not `=`) is required.
        #[tokio::test]
        async fn find_reusable_scan_matches_only_the_same_pin_identity() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;

            // A pinned completed row for `lodash@4.17.11`.
            let (pinned_aid, pinned_ck) = insert_test_artifact(&pool, repo_id, "pinned").await;
            let pinned_id = seed_completed_scan_with_pin(
                &svc,
                pinned_aid,
                repo_id,
                &pinned_ck,
                Some("npm|lodash|4.17.11"),
            )
            .await;

            // Same pin -> reused.
            let hit = svc
                .find_reusable_scan(&pinned_ck, "grype", 3650, 3650, Some("npm|lodash|4.17.11"))
                .await
                .expect("query ok");
            assert_eq!(
                hit.map(|r| r.id),
                Some(pinned_id),
                "an identical pin must reuse the pinned verdict"
            );

            // Different pin -> NOT reused (the false-clean / false-flag attack).
            let cross = svc
                .find_reusable_scan(&pinned_ck, "grype", 3650, 3650, Some("npm|evil|9.9.9"))
                .await
                .expect("query ok");
            assert!(
                cross.is_none(),
                "a different coordinate must not be served the pinned verdict"
            );

            // Unpinned request against a pinned row -> NOT reused.
            let unpinned_req = svc
                .find_reusable_scan(&pinned_ck, "grype", 3650, 3650, None)
                .await
                .expect("query ok");
            assert!(
                unpinned_req.is_none(),
                "a NULL pin must not match a pinned row (IS NOT DISTINCT FROM, not =)"
            );

            // A genuinely unpinned completed row.
            let (unpinned_aid, unpinned_ck) =
                insert_test_artifact(&pool, repo_id, "unpinned").await;
            let unpinned_id =
                seed_completed_scan_with_pin(&svc, unpinned_aid, repo_id, &unpinned_ck, None).await;

            // Unpinned request against an unpinned row -> reused (pre-#3442
            // behavior preserved for formats that never pin).
            let unpinned_hit = svc
                .find_reusable_scan(&unpinned_ck, "grype", 3650, 3650, None)
                .await
                .expect("query ok");
            assert_eq!(
                unpinned_hit.map(|r| r.id),
                Some(unpinned_id),
                "two unpinned requests still dedup, exactly as before"
            );

            // Pinned request against an unpinned row -> NOT reused.
            let pinned_req = svc
                .find_reusable_scan(
                    &unpinned_ck,
                    "grype",
                    3650,
                    3650,
                    Some("npm|lodash|4.17.11"),
                )
                .await
                .expect("query ok");
            assert!(
                pinned_req.is_none(),
                "a pinned request must not be served an unpinned (byte-only) verdict"
            );

            cleanup_repo(&pool, repo_id).await;
        }

        /// #2464 (adversarial constraint 1): a completed row whose verdict did
        /// not come from this instance's scanner (`origin = 'imported'`) must
        /// never be a dedup source, or a bundle-scoped trust decision becomes
        /// an instance-wide scan exemption for every future upload of the
        /// same bytes. The same row as `local_scan` is reused.
        #[tokio::test]
        async fn find_reusable_scan_never_reuses_an_imported_verdict() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, ck) = insert_test_artifact(&pool, repo_id, "imported").await;
            let scan_id = seed_completed_scan_with_pin(&svc, aid, repo_id, &ck, None).await;

            let origin: String =
                sqlx::query_scalar("SELECT origin FROM scan_results WHERE id = $1")
                    .bind(scan_id)
                    .fetch_one(&pool)
                    .await
                    .expect("origin");
            assert_eq!(origin, "local_scan", "scanner rows default to local_scan");
            let local = svc
                .find_reusable_scan(&ck, "grype", 3650, 3650, None)
                .await
                .expect("query ok");
            assert_eq!(local.map(|r| r.id), Some(scan_id));

            sqlx::query("UPDATE scan_results SET origin = 'imported' WHERE id = $1")
                .bind(scan_id)
                .execute(&pool)
                .await
                .expect("mark imported");
            let imported = svc
                .find_reusable_scan(&ck, "grype", 3650, 3650, None)
                .await
                .expect("query ok");
            assert!(
                imported.is_none(),
                "an imported verdict must never satisfy hash-based scan dedup"
            );
            let own = svc
                .find_existing_scan_for_artifact(aid, &ck, "grype", 3650, 3650)
                .await
                .expect("query ok");
            assert!(
                own.is_none(),
                "an imported row must not short-circuit the artifact's own scan"
            );
            let (placeholder, _) = svc
                .prepare_scan_placeholder(aid, repo_id, &ck, "grype", 3650, 3650, None)
                .await
                .expect("prepare");
            assert_ne!(
                placeholder, scan_id,
                "prepare must queue a local scan rather than reuse the imported row"
            );

            let bogus = sqlx::query("UPDATE scan_results SET origin = 'bundle' WHERE id = $1")
                .bind(scan_id)
                .execute(&pool)
                .await;
            assert!(bogus.is_err(), "origin is constrained to known values");

            cleanup_repo(&pool, repo_id).await;
        }

        /// A rescan of a package whose completed scan could not grade it gets
        /// a row of its own, so a failure cannot overwrite the row that says so:
        /// the completed row stays completed and keeps its reason. A completed
        /// scan with any other reason is still handed back.
        #[tokio::test]
        async fn a_rescan_of_an_ungraded_os_package_does_not_run_on_its_completed_row() {
            use crate::services::scan_state::{
                OS_PACKAGE_IN_GENERIC_REASON, OS_RELEASE_DISAGREES_REASON,
                OS_RELEASE_UNKNOWN_REASON,
            };
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let reasons = [
                (Some(OS_RELEASE_UNKNOWN_REASON), false),
                (Some(OS_RELEASE_DISAGREES_REASON), false),
                (Some(OS_PACKAGE_IN_GENERIC_REASON), false),
                (Some("partial rootfs extraction"), true),
                (None, true),
            ];
            let mut seen = Vec::new();
            for (i, (reason, handed_back)) in reasons.iter().enumerate() {
                let (aid, ck) = insert_test_artifact(&pool, repo_id, &format!("os-{i}")).await;
                let scan_id = seed_completed_scan_with_pin(&svc, aid, repo_id, &ck, None).await;
                sqlx::query("UPDATE scan_results SET scan_completeness_reason = $2 WHERE id = $1")
                    .bind(scan_id)
                    .bind(*reason)
                    .execute(&pool)
                    .await
                    .expect("reason");
                let (prepared, inserted) = svc
                    .prepare_scan_placeholder(aid, repo_id, &ck, "grype", 3650, 3650, None)
                    .await
                    .expect("prepare");
                // The rescan fails on whatever row it was given.
                svc.fail_scan(prepared, "scanner crashed", None, chrono::Utc::now())
                    .await
                    .expect("fail");
                let status: String =
                    sqlx::query_scalar("SELECT status FROM scan_results WHERE id = $1")
                        .bind(scan_id)
                        .fetch_one(&pool)
                        .await
                        .expect("status");
                seen.push((*handed_back, prepared == scan_id, inserted, status));
            }
            cleanup_repo(&pool, repo_id).await;
            for (handed_back, same_row, inserted, status) in seen {
                assert_eq!(same_row, handed_back);
                assert_eq!(inserted, !handed_back);
                let expected = if handed_back { "failed" } else { "completed" };
                assert_eq!(status, expected);
            }
        }

        /// A scan that could not establish an operating-system package's
        /// release is a verdict for nothing: a byte-identical upload does not
        /// reuse it, the artifact's own rescan does not, and a promotion does
        /// not carry it. The same row without the reason is all three.
        #[tokio::test]
        async fn a_scan_with_no_distribution_release_is_neither_reused_nor_carried() {
            use crate::services::scan_state::{
                OS_RELEASE_DISAGREES_REASON, OS_RELEASE_UNKNOWN_REASON,
            };
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let reasons = [
                (Some(OS_RELEASE_UNKNOWN_REASON), false),
                (Some(OS_RELEASE_DISAGREES_REASON), false),
                (None, true),
            ];
            let mut seen = Vec::new();
            for (i, (reason, usable)) in reasons.iter().enumerate() {
                let (aid, ck) = insert_test_artifact(&pool, repo_id, &format!("rel-{i}")).await;
                let scan_id = seed_completed_scan_with_pin(&svc, aid, repo_id, &ck, None).await;
                sqlx::query("UPDATE scan_results SET scan_completeness_reason = $2 WHERE id = $1")
                    .bind(scan_id)
                    .bind(*reason)
                    .execute(&pool)
                    .await
                    .expect("reason");
                let reused = svc
                    .find_reusable_scan(&ck, "grype", 3650, 3650, None)
                    .await
                    .expect("reusable")
                    .map(|scan| scan.id);
                let own = svc
                    .find_own_reusable_scan(aid, &ck, "grype", 3650, 3650, None)
                    .await
                    .expect("own")
                    .map(|scan| scan.id);
                let carried: bool = sqlx::query_scalar(FIND_CARRYABLE_SCAN_SQL)
                    .bind(&ck)
                    .bind("grype")
                    .bind("3650")
                    .bind("3650")
                    .bind(None::<&str>)
                    .bind(aid)
                    .bind(scan_id)
                    .fetch_one(&pool)
                    .await
                    .expect("carryable");
                let row = (
                    *usable,
                    reused == Some(scan_id),
                    own == Some(scan_id),
                    carried,
                );
                seen.push(row);
            }
            cleanup_repo(&pool, repo_id).await;
            for (usable, reused, own, carried) in seen {
                assert_eq!((reused, own, carried), (usable, usable, usable));
            }
        }

        /// #4425: a reused row (`source_scan_id` set) is never a dedup
        /// source. `convert_to_reused` stamps `completed_at = NOW()` on the
        /// copy, so before the fix the copy was the NEWEST matching row and
        /// `ORDER BY completed_at DESC` handed it out: copies chained onto
        /// copies, and the chain kept a verdict alive past its original
        /// scan's TTL. The artifact's own short-circuit still sees its copy.
        #[tokio::test]
        async fn find_reusable_scan_never_returns_a_reused_row() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (orig_aid, ck) = insert_test_artifact(&pool, repo_id, "orig").await;
            let original = seed_completed_scan_with_pin(&svc, orig_aid, repo_id, &ck, None).await;
            // The original ran ten days ago.
            sqlx::query(
                "UPDATE scan_results SET completed_at = NOW() - INTERVAL '10 days' WHERE id = $1",
            )
            .bind(original)
            .execute(&pool)
            .await
            .expect("age original");

            // A second artifact with the same bytes inherits it via the
            // prepare-then-convert path, which stamps completed_at = NOW().
            let (copy_aid, _) = insert_test_artifact(&pool, repo_id, "copy").await;
            let placeholder = svc
                .create_scan_result_with_checksum(copy_aid, repo_id, "grype", Some(&ck))
                .await
                .expect("placeholder");
            let reused = svc
                .convert_to_reused(placeholder.id, original, copy_aid, None)
                .await
                .expect("convert_to_reused");
            assert!(reused.is_reused);
            assert_eq!(reused.source_scan_id, Some(original));

            let hit = svc
                .find_reusable_scan(&ck, "grype", 3650, 3650, None)
                .await
                .expect("query ok")
                .expect("the original is reusable");
            assert_eq!(
                hit.id, original,
                "the newer reused copy must never be handed out as a dedup source"
            );
            assert_eq!(hit.source_scan_id, None);

            // Inside the copy's window but outside the original's: the copy
            // must not extend the verdict's life.
            let stale = svc
                .find_reusable_scan(&ck, "grype", 5, 5, None)
                .await
                .expect("query ok");
            assert!(
                stale.is_none(),
                "a reused copy must not keep an expired original's verdict reusable"
            );

            // The per-artifact short-circuit (#1373) is unchanged: the copy is
            // that artifact's own completed scan.
            let own = svc
                .find_existing_scan_for_artifact(copy_aid, &ck, "grype", 3650, 3650)
                .await
                .expect("query ok");
            assert_eq!(own.map(|r| r.id), Some(reused.id));

            cleanup_repo(&pool, repo_id).await;
        }

        /// #4426: the dedup partial index carries `origin = 'local_scan'`
        /// (migrations 273-275) and the old index without it is gone.
        #[tokio::test]
        async fn dedup_index_predicate_requires_local_scan_origin() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let defs: Vec<(String, String, bool)> = sqlx::query_as(
                "SELECT c.relname::text, pg_get_indexdef(i.indexrelid), i.indisvalid \
                   FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid \
                  WHERE i.indrelid = 'scan_results'::regclass \
                    AND c.relname IN ('idx_scan_results_dedup', 'idx_scan_results_dedup_local')",
            )
            .fetch_all(&pool)
            .await
            .expect("index catalog");
            assert_eq!(defs.len(), 1, "exactly one dedup index: {defs:?}");
            let (name, def, valid) = &defs[0];
            assert_eq!(name, "idx_scan_results_dedup_local");
            assert!(valid, "the concurrent build must leave a valid index");
            assert!(
                def.contains("origin = 'local_scan'"),
                "dedup index predicate must require local_scan: {def}"
            );
            assert!(def.contains("= 'completed'"), "{def}");
        }

        /// #4426: the planner serves the REAL `find_reusable_scan` SQL from
        /// the rebuilt index, with both leading columns as index conditions.
        /// The statement is PREPAREd with `text` parameters, as sqlx binds
        /// `&str`, and EXPLAINed as a generic plan, so a missing `::bpchar`
        /// cast (which demotes the CHAR(64) checksum to a filter) or a
        /// query/index predicate drift fails here. Sequential scan is off so
        /// the assertion is about the index being usable, not about row
        /// estimates on a test-sized table. The statement is planned against
        /// an empty temporary copy of `scan_results` with the same indexes
        /// (a temporary table shadows the real one in this session), so the
        /// choice does not depend on how far other tests' rows have grown one
        /// index or another: on an empty table every candidate index costs
        /// about the same and the size of an index decides.
        /// Migration 492 (GHSA-g5cx-gp8x-3whr) on a session's own copies of
        /// the three tables it reads, so no other test's rows are touched.
        /// The file is sent the way sqlx applies a `-- no-transaction`
        /// migration: one simple-protocol query, outside a transaction.
        ///
        /// It stamps a scan row that names no bytes with the artifact's
        /// checksum when the artifact row was not written after the scan, and
        /// also when the row carries findings (a finding attributed to the
        /// current bytes can only refuse them). A clean row older than the
        /// artifact's last write stays unstamped. Rows an interrupted earlier
        /// run stamped are left as they are, the walk crosses batches, and a
        /// second run changes nothing.
        #[tokio::test]
        async fn migration_492_stamps_only_rows_whose_bytes_are_known() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut conn = pool.acquire().await.expect("conn").detach();
            for stmt in [
                "CREATE TEMP TABLE artifacts (id uuid PRIMARY KEY, \
                     checksum_sha256 char(64) NOT NULL, updated_at timestamptz NOT NULL)",
                "CREATE TEMP TABLE scan_results (id uuid PRIMARY KEY, artifact_id uuid NOT NULL, \
                     checksum_sha256 char(64), created_at timestamptz NOT NULL, \
                     findings_count integer NOT NULL DEFAULT 0)",
                "CREATE TEMP TABLE scan_findings (scan_result_id uuid NOT NULL)",
            ] {
                sqlx::query(stmt)
                    .execute(&mut conn)
                    .await
                    .expect("temp table");
            }
            let sum = |n: u128| format!("{n:064x}");
            let (art, current, earlier) = (Uuid::new_v4(), sum(1), sum(2));
            sqlx::query(
                "INSERT INTO artifacts VALUES ($1, $2, TIMESTAMPTZ '2026-06-01 00:00:00+00')",
            )
            .bind(art)
            .bind(&current)
            .execute(&mut conn)
            .await
            .expect("artifact");
            // label, created_at relative to the artifact's write, findings,
            // a finding row, the checksum already on the row.
            let cases: [(&str, &str, i32, bool, Option<&str>); 6] = [
                ("after", "1 hour", 0, false, None),
                ("same", "0", 0, false, None),
                ("before_clean", "-1 hour", 0, false, None),
                ("before_counted", "-1 hour", 2, false, None),
                ("before_finding_row", "-1 hour", 0, true, None),
                (
                    "stamped_earlier",
                    "-1 hour",
                    0,
                    false,
                    Some(earlier.as_str()),
                ),
            ];
            let mut ids = std::collections::HashMap::new();
            for (label, offset, findings, finding_row, stamp) in cases {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO scan_results VALUES ($1, $2, $3, \
                         TIMESTAMPTZ '2026-06-01 00:00:00+00' + $4::interval, $5)",
                )
                .bind(id)
                .bind(art)
                .bind(stamp)
                .bind(offset)
                .bind(findings)
                .execute(&mut conn)
                .await
                .expect("scan row");
                if finding_row {
                    sqlx::query("INSERT INTO scan_findings VALUES ($1)")
                        .bind(id)
                        .execute(&mut conn)
                        .await
                        .expect("finding row");
                }
                ids.insert(label, id);
            }
            // Enough clean rows from after the write to need several batches.
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, created_at) \
                 SELECT gen_random_uuid(), $1, TIMESTAMPTZ '2026-06-02 00:00:00+00' \
                 FROM generate_series(1, 12000)",
            )
            .bind(art)
            .execute(&mut conn)
            .await
            .expect("bulk rows");

            const MIGRATION: &str =
                include_str!("../../migrations/492_scan_results_checksum_backfill.sql");
            async fn snapshot(conn: &mut sqlx::PgConnection) -> Vec<(Uuid, Option<String>)> {
                sqlx::query_as("SELECT id, checksum_sha256 FROM scan_results ORDER BY id")
                    .fetch_all(conn)
                    .await
                    .expect("snapshot")
            }
            sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
                .execute(&mut conn)
                .await
                .expect("492 runs as one simple query");
            let first = snapshot(&mut conn).await;
            sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
                .execute(&mut conn)
                .await
                .expect("492 runs again");
            let second = snapshot(&mut conn).await;
            let unstamped_bulk: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scan_results \
                 WHERE created_at = TIMESTAMPTZ '2026-06-02 00:00:00+00' \
                   AND checksum_sha256 IS NULL",
            )
            .fetch_one(&mut conn)
            .await
            .expect("bulk count");
            let stamp_of = |label: &str| {
                first
                    .iter()
                    .find(|(id, _)| id == &ids[label])
                    .and_then(|(_, sum)| sum.clone())
            };
            let got: Vec<(&str, Option<String>)> = [
                "after",
                "same",
                "before_clean",
                "before_counted",
                "before_finding_row",
                "stamped_earlier",
            ]
            .into_iter()
            .map(|label| (label, stamp_of(label)))
            .collect();
            drop(conn);

            assert_eq!(
                got,
                vec![
                    ("after", Some(current.clone())),
                    ("same", Some(current.clone())),
                    ("before_clean", None),
                    ("before_counted", Some(current.clone())),
                    ("before_finding_row", Some(current.clone())),
                    ("stamped_earlier", Some(earlier.clone())),
                ]
            );
            assert_eq!(unstamped_bulk, 0, "the walk stopped before the last batch");
            assert_eq!(first, second, "a second run changed rows");
        }

        /// GHSA-g5cx-gp8x-3whr: `artifact_current_scan_ids` keeps migration
        /// 316's definition until the backfill (492) has finished, so a
        /// replica of the previous release, which counts findings through it
        /// and still serves during a rolling upgrade, does not stop seeing
        /// rows the backfill has yet to stamp. 486 must not redefine it; 493,
        /// after 492, does.
        #[test]
        fn the_current_scan_ids_switch_waits_for_the_backfill() {
            const M486: &str =
                include_str!("../../migrations/486_scan_verdicts_bound_to_bytes.sql");
            const M493: &str = include_str!("../../migrations/493_scan_ids_bound_to_bytes.sql");
            let defines = |sql: &str| {
                sql.lines()
                    .filter(|l| !l.trim_start().starts_with("--"))
                    .any(|l| l.contains("FUNCTION artifact_current_scan_ids"))
            };
            assert!(!defines(M486), "486 redefines artifact_current_scan_ids");
            assert!(
                defines(M493),
                "493 does not switch artifact_current_scan_ids"
            );
            assert!(M493.contains("artifact_scan_ids_for(p_artifact_id, NULL)"));
        }

        #[tokio::test]
        async fn find_reusable_scan_can_use_the_dedup_index() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut conn = pool.acquire().await.expect("conn");
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("tx");
            for stmt in [
                "SET LOCAL enable_seqscan = off",
                "SET LOCAL plan_cache_mode = force_generic_plan",
                "CREATE TEMP TABLE scan_results \
                 (LIKE public.scan_results INCLUDING INDEXES) ON COMMIT DROP",
            ] {
                sqlx::query(stmt).execute(&mut *tx).await.expect("set");
            }
            let dedup_index: String = sqlx::query_scalar(
                "SELECT indexname FROM pg_indexes \
                 WHERE schemaname = pg_my_temp_schema()::regnamespace::text \
                   AND tablename = 'scan_results' \
                   AND indexdef LIKE '%(checksum_sha256, scan_type, pin_identity)%'",
            )
            .fetch_one(&mut *tx)
            .await
            .expect("the copy of idx_scan_results_dedup_local");
            sqlx::query(sqlx::AssertSqlSafe(&*format!(
                "PREPARE ak4426_reuse (text, text, text, text, text) AS {FIND_REUSABLE_SCAN_SQL}"
            )))
            .execute(&mut *tx)
            .await
            .expect("prepare");
            let plans: Vec<String> = sqlx::query_scalar(
                "EXPLAIN EXECUTE ak4426_reuse ('abc', 'grype', '30', '1', NULL)",
            )
            .fetch_all(&mut *tx)
            .await
            .expect("explain");
            tx.rollback().await.expect("rollback");
            sqlx::query("DEALLOCATE ak4426_reuse")
                .execute(&mut *conn)
                .await
                .expect("deallocate");
            let plan = plans.join("\n");
            assert!(
                plan.contains(&dedup_index),
                "find_reusable_scan must use the dedup index ({dedup_index}), got:\n{plan}"
            );
            let index_cond = plans
                .iter()
                .find(|l| l.contains("Index Cond"))
                .unwrap_or_else(|| panic!("no Index Cond in:\n{plan}"));
            assert!(
                index_cond.contains("checksum_sha256") && index_cond.contains("scan_type"),
                "checksum and scan_type must both be index conditions, got:\n{plan}"
            );
        }

        /// #4425: the own-row lookup applies `find_reusable_scan`'s filters
        /// to the artifact's own rows, reused copies included: a matching
        /// copy is found, a differently-pinned or `not_cataloged` own row is
        /// not, and another artifact's row never is.
        #[tokio::test]
        async fn find_own_reusable_scan_applies_the_reuse_filters() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (orig_aid, ck) = insert_test_artifact(&pool, repo_id, "own-orig").await;
            let original = seed_completed_scan_with_pin(&svc, orig_aid, repo_id, &ck, None).await;
            let (copy_aid, _) = insert_test_artifact(&pool, repo_id, "own-copy").await;
            let copy = svc
                .copy_scan_results(original, copy_aid, repo_id, "grype", &ck, None)
                .await
                .expect("copy");

            let own = |pin: Option<&'static str>| {
                let svc = &svc;
                let ck = ck.clone();
                async move {
                    svc.find_own_reusable_scan(copy_aid, &ck, "grype", 3650, 3650, pin)
                        .await
                        .expect("query ok")
                        .map(|r| r.id)
                }
            };
            assert_eq!(own(None).await, Some(copy.id), "the own reused copy counts");
            assert_eq!(own(Some("npm|x|1")).await, None, "a different pin does not");
            let other = svc
                .find_own_reusable_scan(Uuid::new_v4(), &ck, "grype", 3650, 3650, None)
                .await
                .expect("query ok");
            assert!(other.is_none(), "never another artifact's row");

            sqlx::query(
                "UPDATE scan_results SET scan_completeness = 'not_cataloged' WHERE id = $1",
            )
            .bind(copy.id)
            .execute(&pool)
            .await
            .expect("mark not_cataloged");
            assert_eq!(own(None).await, None, "a not_cataloged own row does not");

            cleanup_repo(&pool, repo_id).await;
        }

        /// #5244: the scan listings leave out the scans of a soft-deleted
        /// artifact (a lifecycle sweep, a delete), page and total alike. One
        /// artifact's own listing still shows them, for a restore from the trash
        #[tokio::test]
        async fn list_scans_leaves_out_deleted_artifacts_5244() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (live, _) = insert_test_artifact(&pool, repo_id, "live").await;
            let (gone, _) = insert_test_artifact(&pool, repo_id, "gone").await;
            for artifact_id in [live, gone] {
                sqlx::query(
                    "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                     completed_at) VALUES ($1, $2, 'dependency', 'completed', NOW())",
                )
                .bind(artifact_id)
                .bind(repo_id)
                .execute(&pool)
                .await
                .expect("scan");
            }
            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                .bind(gone)
                .execute(&pool)
                .await
                .expect("soft delete");

            let (scans, total) = svc
                .list_scans(Some(repo_id), None, None, None, 0, 50)
                .await
                .expect("list_scans");
            let listed: Vec<Uuid> = scans.iter().map(|s| s.artifact_id).collect();
            let (_, gone_total) = svc
                .list_scans(None, Some(gone), None, None, 0, 50)
                .await
                .expect("list_scans by artifact");
            let (served, served_total) = svc
                .list_scans_served_only(
                    Some(repo_id),
                    None,
                    None,
                    None,
                    &crate::services::search_service::McpServedOnly::default(),
                    0,
                    50,
                )
                .await
                .expect("list_scans_served_only");
            cleanup_repo(&pool, repo_id).await;

            assert_eq!((listed, total), (vec![live], 1));
            assert_eq!(gone_total, 1, "the artifact's own listing keeps its scans");
            assert_eq!(served.len() as i64, served_total);
            assert_eq!(served_total, 1);
        }

        /// #1059 coverage: recalculate_score runs end-to-end inside the
        /// transaction wrap. Exercises tx.begin, the three queries that
        /// each take `&mut *tx`, and tx.commit.
        #[tokio::test]
        async fn recalculate_score_commits_transaction() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;

            // Empty repo (no artifacts, no findings) is a valid input - the
            // counts query returns zeros, last_scan_at is None, and the
            // upsert lands a 100/A score row. That fully traverses the
            // transaction's three queries plus the commit.
            let score = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score");

            assert_eq!(score.repository_id, repo_id);
            assert_eq!(score.score, 100);
            assert_eq!(score.grade, "A");
            assert_eq!(score.total_findings, 0);
            assert_eq!(score.critical_count, 0);
            assert!(score.last_scan_at.is_none());

            // Calling a second time should hit the ON CONFLICT branch of the
            // upsert and still commit cleanly through the transaction.
            let score2 = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score idempotent");
            assert_eq!(score2.repository_id, repo_id);
            assert_eq!(score2.id, score.id);
            let repo_id = insert_test_repo(&pool).await;

            // Empty repo (no artifacts, no findings) is a valid input — the
            // counts query returns zeros, last_scan_at is None, and the
            // upsert lands a 100/A score row. That fully traverses the
            // transaction's three queries plus the commit.
            let score = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score");

            assert_eq!(score.repository_id, repo_id);
            assert_eq!(score.score, 100);
            assert_eq!(score.grade, "A");
            assert_eq!(score.total_findings, 0);
            assert_eq!(score.critical_count, 0);
            assert!(score.last_scan_at.is_none());

            // Calling a second time should hit the ON CONFLICT branch of the
            // upsert and still commit cleanly through the transaction.
            let score2 = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score idempotent");
            assert_eq!(score2.repository_id, repo_id);
            assert_eq!(score2.id, score.id);

            cleanup_repo(&pool, repo_id).await;
        }

        /// #2167 fail-closed: a repo whose LATEST applicable scan is
        /// `status='failed'` (the scanner errored — trivy DB UNAUTHORIZED,
        /// grype "unexpected EOF") must NEVER be graded clean. Historically it
        /// contributed 0 findings and was graded A, so a malicious image whose
        /// scanner failed passed as CLEAN. recalculate_score now sets
        /// `has_failed_scan=true` and floors the grade to F. A superseding
        /// `completed` rescan clears the flag; a repo with zero scans stays A.
        #[tokio::test]
        async fn recalculate_score_fails_closed_on_failed_latest_scan() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            // --- A single failed scan -> has_failed_scan + grade F (NOT A) ---
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "img").await;
            let started = chrono::Utc::now();
            let scan = svc
                .create_scan_result(aid, repo_id, "image")
                .await
                .expect("create scan");
            svc.fail_scan(
                scan.id,
                "trivy DB UNAUTHORIZED",
                Some("trivy-0.50"),
                started,
            )
            .await
            .expect("fail scan");

            let score = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score with failed scan");
            // THE load-bearing security assertion: a failed scan cannot be A.
            assert!(
                score.has_failed_scan,
                "a failed latest scan must set has_failed_scan=true"
            );
            assert_ne!(
                score.grade, "A",
                "a repo whose latest scan errored must never be graded clean (A)"
            );
            assert_eq!(score.grade, "F", "the grade must be floored to F");

            // --- A superseding completed rescan clears the flag -> grade A ---
            let started2 = chrono::Utc::now();
            let rescan = svc
                .create_scan_result(aid, repo_id, "image")
                .await
                .expect("create rescan");
            svc.complete_scan(
                rescan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("trivy-0.50"),
                started2,
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete rescan");

            let score2 = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score after rescan");
            assert!(
                !score2.has_failed_scan,
                "a superseding completed scan must clear has_failed_scan"
            );
            assert_eq!(
                score2.grade, "A",
                "a clean superseding scan recomputes to grade A"
            );

            cleanup_repo(&pool, repo_id).await;

            // --- Regression guard: a repo with ZERO scans stays grade A ------
            let empty_repo = insert_test_repo(&pool).await;
            let empty_score = svc
                .recalculate_score(empty_repo)
                .await
                .expect("recalculate_score empty repo");
            assert!(
                !empty_score.has_failed_scan,
                "absence of scans is NOT a failure; must not flag"
            );
            assert_eq!(
                empty_score.grade, "A",
                "a repo with no scan rows must stay grade A"
            );
            cleanup_repo(&pool, empty_repo).await;
        }

        /// Finish `scan_id` as `completed` with `completeness`.
        async fn complete_as_4336(svc: &ScanResultService, scan_id: Uuid, completeness: &str) {
            svc.complete_scan(
                scan_id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("test"),
                chrono::Utc::now(),
                completeness,
                (completeness != "complete").then_some("test reason"),
                None,
                None,
            )
            .await
            .expect("complete scan");
        }

        async fn soft_delete_4336(pool: &PgPool, artifact_id: Uuid) {
            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                .bind(artifact_id)
                .execute(pool)
                .await
                .expect("soft delete");
        }

        /// #4336: a failed scan or an uncataloged archive makes the repository
        /// `incomplete` (something assessed) or `unrated` (nothing assessed)
        /// with coverage counts, and the shown letter is the one over what was
        /// assessed, never an F floor. The legacy `grade` column keeps the
        /// floor for 1.11 replicas. Deleting what was not assessed makes the
        /// repository `rated` with its real letter; no scans is `unrated`.
        #[tokio::test]
        async fn grade_status_and_coverage_replace_the_f_floor_4336() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;

            // A scannable artifact with one medium finding: score 95, A.
            let (jar, _) = insert_test_artifact(&pool, repo_id, "jar").await;
            seed_scan_4338(
                &svc,
                jar,
                repo_id,
                "grype",
                &[(Severity::Medium, Some("CVE-2026-4336"), "t", "lib")],
            )
            .await;
            // An archive no scanner could catalog.
            let (archive, _) = insert_test_artifact(&pool, repo_id, "archive").await;
            let s = svc
                .create_scan_result(archive, repo_id, "grype")
                .await
                .expect("create");
            complete_as_4336(&svc, s.id, "not_cataloged").await;

            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Incomplete);
            let cov = score.coverage().expect("coverage written");
            assert_eq!(
                (
                    cov.artifacts,
                    cov.scanned,
                    cov.cataloged,
                    cov.uncataloged,
                    cov.failed
                ),
                (2, 2, 1, 1, 0),
                "coverage 1 of 2"
            );
            let real = Grade::from_score(score.score).as_char().to_string();
            assert_eq!(score.display_grade().as_deref(), Some(real.as_str()));
            assert_ne!(score.display_grade().as_deref(), Some("F"));

            // A failed scan on a third artifact: still incomplete, counted.
            let (img, _) = insert_test_artifact(&pool, repo_id, "img").await;
            let f = svc
                .create_scan_result(img, repo_id, "image")
                .await
                .expect("create");
            svc.fail_scan(f.id, "scanner error", Some("t"), chrono::Utc::now())
                .await
                .expect("fail");
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Incomplete);
            assert_eq!(score.coverage().unwrap().failed, 1);
            assert_eq!(score.grade, "F", "1.11 replicas still read the floor");
            assert_eq!(score.display_grade().as_deref(), Some(real.as_str()));

            // Remove what was not assessed: rated, with the real letter.
            soft_delete_4336(&pool, archive).await;
            soft_delete_4336(&pool, img).await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Rated);
            assert_eq!(
                score.grade, real,
                "rated: the legacy letter is the real one"
            );
            assert_eq!(score.display_grade().as_deref(), Some(real.as_str()));
            let cov = score.coverage().unwrap();
            assert_eq!((cov.artifacts, cov.scanned, cov.cataloged), (1, 1, 1));
            assert_eq!(cov.coverage_pct(), Some(100));

            // The same row read back through get_score and the leaderboard.
            let read = svc.get_score(repo_id).await.expect("get").expect("row");
            assert_eq!(read.status(), GradeStatus::Rated);
            assert_eq!(read.coverage(), Some(cov));
            assert!(svc
                .get_all_scores()
                .await
                .expect("all")
                .iter()
                .any(|r| r.repository_id == repo_id && r.status() == GradeStatus::Rated));
            cleanup_repo(&pool, repo_id).await;

            // Nothing assessed: no scans at all, and only a failed scan.
            let empty = insert_test_repo(&pool).await;
            let score = svc.recalculate_score(empty).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Unrated);
            assert_eq!(score.display_grade(), None);
            assert_eq!(score.grade, "A", "the legacy column is unchanged for 1.11");
            cleanup_repo(&pool, empty).await;

            let only_failed = insert_test_repo(&pool).await;
            let (a, _) = insert_test_artifact(&pool, only_failed, "a").await;
            let f = svc
                .create_scan_result(a, only_failed, "image")
                .await
                .expect("create");
            svc.fail_scan(f.id, "scanner error", Some("t"), chrono::Utc::now())
                .await
                .expect("fail");
            let score = svc
                .recalculate_score(only_failed)
                .await
                .expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Unrated);
            assert_eq!(score.display_grade(), None);
            assert_eq!(score.coverage().unwrap().failed, 1);
            cleanup_repo(&pool, only_failed).await;
        }

        async fn set_uncataloged_policy_4994(pool: &PgPool, repo_id: Uuid, policy: &str) {
            sqlx::query("UPDATE repositories SET uncataloged_policy = $2 WHERE id = $1")
                .bind(repo_id)
                .bind(policy)
                .execute(pool)
                .await
                .expect("set uncataloged_policy");
        }

        /// An artifact with one completed scan of `completeness`.
        async fn scanned_artifact_4994(
            pool: &PgPool,
            svc: &ScanResultService,
            repo_id: Uuid,
            suffix: &str,
            completeness: &str,
        ) -> Uuid {
            let (id, _) = insert_test_artifact(pool, repo_id, suffix).await;
            let s = svc
                .create_scan_result(id, repo_id, "dependency")
                .await
                .expect("create scan");
            complete_as_4336(svc, s.id, completeness).await;
            id
        }

        /// #4994 item 3: under `uncataloged_policy = warn` an archive no
        /// scanner could catalog counts as assessed, so a repository of plain
        /// archives is `rated`; it is still counted and flagged. `fail`, the
        /// default, keeps the #4336 status.
        #[tokio::test]
        async fn uncataloged_policy_warn_rates_plain_archives_4994() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            scanned_artifact_4994(&pool, &svc, repo_id, "docs", "not_cataloged").await;

            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Unrated, "fail is the default");

            set_uncataloged_policy_4994(&pool, repo_id, "warn").await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Rated);
            assert!(
                score.display_grade().is_some(),
                "a rated repository has a letter"
            );
            assert!(score.has_uncataloged_scan, "still flagged");
            assert_eq!(score.coverage().expect("coverage").uncataloged, 1);

            // With a cataloged artifact beside it: incomplete under fail,
            // rated under warn.
            scanned_artifact_4994(&pool, &svc, repo_id, "jar", "complete").await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Rated);
            set_uncataloged_policy_4994(&pool, repo_id, "fail").await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Incomplete);

            // A failed scan is never relaxed by warn.
            set_uncataloged_policy_4994(&pool, repo_id, "warn").await;
            let (img, _) = insert_test_artifact(&pool, repo_id, "img").await;
            let f = svc
                .create_scan_result(img, repo_id, "image")
                .await
                .expect("create");
            svc.fail_scan(f.id, "scanner error", Some("t"), chrono::Utc::now())
                .await
                .expect("fail");
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Incomplete);

            // The column refuses anything but fail and warn (no `ignore`).
            let ignore =
                sqlx::query("UPDATE repositories SET uncataloged_policy = 'ignore' WHERE id = $1")
                    .bind(repo_id)
                    .execute(&pool)
                    .await;
            assert!(ignore.is_err(), "ignore must be refused: {ignore:?}");
            cleanup_repo(&pool, repo_id).await;
        }

        /// #4994 item 4: one call lists the artifacts behind the coverage
        /// counts, by the same per-artifact rule, with each artifact's latest
        /// scans and why they did not assess it.
        #[tokio::test]
        async fn coverage_listing_names_the_artifacts_behind_the_counts_4994() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let docs = scanned_artifact_4994(&pool, &svc, repo_id, "docs", "not_cataloged").await;
            let jar = scanned_artifact_4994(&pool, &svc, repo_id, "jar", "complete").await;
            let iso = scanned_artifact_4994(&pool, &svc, repo_id, "iso", "partial").await;
            let (img, _) = insert_test_artifact(&pool, repo_id, "img").await;
            let f = svc
                .create_scan_result(img, repo_id, "image")
                .await
                .expect("create");
            svc.fail_scan(f.id, "scanner error", Some("t"), chrono::Utc::now())
                .await
                .expect("fail");
            let (fresh, _) = insert_test_artifact(&pool, repo_id, "fresh").await;

            let default = CoverageStatus::parse_filter(None).expect("default filter");
            let listing = list_coverage_artifacts(&pool, repo_id, &default, 100, 0)
                .await
                .expect("list");
            let by_id = |id: Uuid| {
                listing
                    .items
                    .iter()
                    .find(|a| a.artifact_id == id)
                    .map(|a| a.coverage_status)
            };
            assert_eq!(listing.total, 3);
            assert_eq!(by_id(docs), Some(CoverageStatus::Uncataloged));
            assert_eq!(by_id(iso), Some(CoverageStatus::Partial));
            assert_eq!(by_id(img), Some(CoverageStatus::Failed));
            assert_eq!(by_id(jar), None, "fully assessed is not listed by default");
            assert_eq!(by_id(fresh), None);
            let failed = listing.items.iter().find(|a| a.artifact_id == img).unwrap();
            assert_eq!(failed.scans.len(), 1);
            assert_eq!(failed.scans[0].status, "failed");
            assert_eq!(failed.scans[0].reason.as_deref(), Some("scanner error"));
            let uncataloged = listing
                .items
                .iter()
                .find(|a| a.artifact_id == docs)
                .unwrap();
            assert_eq!(
                uncataloged.scans[0].scan_completeness.as_deref(),
                Some("not_cataloged")
            );

            // The live counts agree with the stored coverage.
            let cov = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate")
                .coverage()
                .expect("coverage");
            let n = |s: CoverageStatus| listing.counts[s.as_str()];
            assert_eq!(n(CoverageStatus::Failed), cov.failed);
            assert_eq!(n(CoverageStatus::Uncataloged), cov.uncataloged);
            assert_eq!(n(CoverageStatus::Partial), cov.partial);
            assert_eq!(
                n(CoverageStatus::Cataloged) + n(CoverageStatus::Partial),
                cov.cataloged
            );
            assert_eq!(n(CoverageStatus::Unscanned), cov.artifacts - cov.scanned);

            // An explicit filter, and paging.
            let only = CoverageStatus::parse_filter(Some("cataloged,unscanned")).expect("filter");
            let listing = list_coverage_artifacts(&pool, repo_id, &only, 1, 0)
                .await
                .expect("list");
            assert_eq!((listing.total, listing.items.len()), (2, 1));
            assert!(CoverageStatus::parse_filter(Some("ignored")).is_err());
            cleanup_repo(&pool, repo_id).await;
        }

        /// Health score row the quality gate and the promotion rule read: a
        /// perfect score, so only the grade-status check can fail them.
        async fn perfect_health_4994(pool: &PgPool, artifact_id: Uuid) {
            sqlx::query(
                "INSERT INTO artifact_health_scores (artifact_id, health_score, health_grade, \
                    security_score, total_issues, critical_issues, checks_passed, checks_total) \
                 VALUES ($1, 100, 'A', 100, 0, 0, 0, 0)",
            )
            .bind(artifact_id)
            .execute(pool)
            .await
            .expect("insert health score");
        }

        /// #4994 item 1: a quality gate's `min_security_score` and a
        /// promotion rule's `min_health_score` pass a score of 100, which is
        /// what a repository whose scans cataloged nothing has. They now fail
        /// closed on `unrated` and `incomplete` by default, and
        /// `accepted_grade_status` relaxes them.
        #[tokio::test]
        async fn gates_and_rules_fail_closed_on_grade_status_4994() {
            use crate::models::security::AcceptedGradeStatus;
            use crate::services::promotion_rule_service::{
                CreatePromotionRuleInput, PromotionRuleService, UpdatePromotionRuleInput,
            };
            use crate::services::quality_check_service::{
                CreateQualityGateInput, QualityCheckService, UpdateQualityGateInput,
            };
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let target = insert_test_repo(&pool).await;
            let docs = scanned_artifact_4994(&pool, &svc, repo_id, "docs", "not_cataloged").await;
            perfect_health_4994(&pool, docs).await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!((score.score, score.status()), (100, GradeStatus::Unrated));

            let qc = QualityCheckService::new(pool.clone());
            let gate = qc
                .create_gate(CreateQualityGateInput {
                    repository_id: Some(repo_id),
                    name: format!("gate-4994-{}", repo_id.as_simple()),
                    description: None,
                    min_health_score: None,
                    min_security_score: Some(50),
                    min_quality_score: None,
                    min_metadata_score: None,
                    max_critical_issues: None,
                    max_high_issues: None,
                    max_medium_issues: None,
                    required_checks: vec![],
                    enforce_on_promotion: true,
                    enforce_on_download: false,
                    action: "block".to_string(),
                    accepted_grade_status: AcceptedGradeStatus::default(),
                })
                .await
                .expect("create gate");
            assert_eq!(
                gate.accepted_grade_status, "rated",
                "the default is explicit"
            );
            let relax = |to: AcceptedGradeStatus| UpdateQualityGateInput {
                name: None,
                description: None,
                min_health_score: None,
                min_security_score: None,
                min_quality_score: None,
                min_metadata_score: None,
                max_critical_issues: None,
                max_high_issues: None,
                max_medium_issues: None,
                required_checks: None,
                enforce_on_promotion: None,
                enforce_on_download: None,
                action: None,
                is_enabled: None,
                accepted_grade_status: Some(to),
            };
            let grade_violation = |eval: &crate::models::quality::QualityGateEvaluation| {
                eval.violations
                    .iter()
                    .find(|v| v.rule == "grade_status")
                    .cloned()
            };

            let eval = qc.evaluate_quality_gate(docs, repo_id).await.expect("eval");
            assert!(
                !eval.passed,
                "score 100 of an unrated repository must not pass"
            );
            let v = grade_violation(&eval).expect("grade_status violation");
            assert_eq!(
                (v.expected.as_str(), v.actual.as_str()),
                ("rated", "unrated")
            );
            assert!(
                v.message.contains("1 could not be cataloged"),
                "{}",
                v.message
            );

            qc.update_gate(gate.id, relax(AcceptedGradeStatus::Incomplete))
                .await
                .expect("relax");
            let eval = qc.evaluate_quality_gate(docs, repo_id).await.expect("eval");
            assert!(!eval.passed, "incomplete still refuses unrated");

            // Something assessed beside it: incomplete, which `incomplete` accepts
            // and `rated` does not.
            scanned_artifact_4994(&pool, &svc, repo_id, "jar", "complete").await;
            svc.recalculate_score(repo_id).await.expect("recalculate");
            let eval = qc.evaluate_quality_gate(docs, repo_id).await.expect("eval");
            assert!(
                eval.passed,
                "incomplete accepts incomplete: {:?}",
                eval.violations
            );
            qc.update_gate(gate.id, relax(AcceptedGradeStatus::Rated))
                .await
                .expect("tighten");
            let eval = qc.evaluate_quality_gate(docs, repo_id).await.expect("eval");
            assert!(!eval.passed, "rated refuses incomplete");
            qc.update_gate(gate.id, relax(AcceptedGradeStatus::Any))
                .await
                .expect("relax");
            let eval = qc.evaluate_quality_gate(docs, repo_id).await.expect("eval");
            assert!(eval.passed, "any: the score alone decides, as before 1.12");

            // The promotion rule's min_health_score, the same way.
            let rules = PromotionRuleService::new(pool.clone());
            let rule = rules
                .create(CreatePromotionRuleInput {
                    name: format!("rule-4994-{}", repo_id.as_simple()),
                    source_repo_id: repo_id,
                    target_repo_id: target,
                    is_enabled: true,
                    max_cve_severity: None,
                    allowed_licenses: None,
                    require_signature: false,
                    min_staging_hours: None,
                    max_artifact_age_days: None,
                    min_health_score: Some(50),
                    auto_promote: false,
                    accepted_grade_status: AcceptedGradeStatus::default(),
                })
                .await
                .expect("create rule");
            assert_eq!(rule.accepted_grade_status, "rated");
            let eval = rules
                .evaluate_artifact(docs, &rule, false)
                .await
                .expect("eval");
            assert!(!eval.passed, "rated refuses incomplete");
            assert!(
                eval.violations
                    .iter()
                    .any(|v| v.contains("grade status is incomplete")),
                "{:?}",
                eval.violations
            );
            let rule = rules
                .update(
                    rule.id,
                    UpdatePromotionRuleInput {
                        name: None,
                        is_enabled: None,
                        max_cve_severity: None,
                        allowed_licenses: None,
                        require_signature: None,
                        min_staging_hours: None,
                        max_artifact_age_days: None,
                        min_health_score: None,
                        auto_promote: None,
                        accepted_grade_status: Some(AcceptedGradeStatus::Incomplete),
                    },
                )
                .await
                .expect("relax rule");
            let eval = rules
                .evaluate_artifact(docs, &rule, false)
                .await
                .expect("eval");
            assert!(eval.passed, "{:?}", eval.violations);

            // A repository with no score at all is unrated.
            let empty = insert_test_repo(&pool).await;
            let (bare, _) = insert_test_artifact(&pool, empty, "bare").await;
            let state = repo_grade_state_of_artifact(&pool, bare)
                .await
                .expect("state");
            assert_eq!(state.status, GradeStatus::Unrated);
            assert!(state.violation(AcceptedGradeStatus::Incomplete).is_some());
            assert!(state.violation(AcceptedGradeStatus::Any).is_none());
            cleanup_repo(&pool, empty).await;
            cleanup_repo(&pool, repo_id).await;
            cleanup_repo(&pool, target).await;
        }

        /// #4994: migration 361 gives every gate and rule that exists at
        /// upgrade `accepted_grade_status = 'any'` (the 1.11 behaviour), and
        /// every row created afterwards without the field `rated`. The
        /// migration is replayed against pre-upgrade copies of the tables in
        /// a scratch schema, inside a transaction that is rolled back.
        #[tokio::test]
        async fn migration_361_existing_rows_any_new_rows_rated_4994() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            // The migrated schema: the column default for new rows.
            for table in ["quality_gates", "promotion_rules"] {
                let default: Option<String> = sqlx::query_scalar(
                    "SELECT column_default FROM information_schema.columns \
                     WHERE table_schema = current_schema() AND table_name = $1 \
                       AND column_name = 'accepted_grade_status'",
                )
                .bind(table)
                .fetch_one(&pool)
                .await
                .expect("column default");
                assert_eq!(default.as_deref(), Some("'rated'::text"), "{table}");
            }

            let schema = format!("m361_{}", Uuid::new_v4().simple());
            let mut tx = pool.begin().await.expect("begin");
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE SCHEMA {schema}; SET LOCAL search_path TO {schema}; \
                 CREATE TABLE quality_gates (id INT PRIMARY KEY); \
                 CREATE TABLE promotion_rules (id INT PRIMARY KEY); \
                 CREATE TABLE scan_policies (id INT PRIMARY KEY); \
                 CREATE TABLE repositories (id INT PRIMARY KEY); \
                 INSERT INTO quality_gates (id) VALUES (1); \
                 INSERT INTO promotion_rules (id) VALUES (1);"
            )))
            .execute(&mut *tx)
            .await
            .expect("pre-upgrade tables");
            sqlx::raw_sql(include_str!(
                "../../migrations/361_grade_status_enforcement.sql"
            ))
            .execute(&mut *tx)
            .await
            .expect("apply migration 361");
            sqlx::raw_sql(
                "INSERT INTO quality_gates (id) VALUES (2); \
                 INSERT INTO promotion_rules (id) VALUES (2);",
            )
            .execute(&mut *tx)
            .await
            .expect("post-upgrade rows");
            for table in ["quality_gates", "promotion_rules"] {
                let rows: Vec<(i32, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT id, accepted_grade_status FROM {schema}.{table} ORDER BY id"
                )))
                .fetch_all(&mut *tx)
                .await
                .expect("read back");
                assert_eq!(
                    rows,
                    vec![(1, "any".to_string()), (2, "rated".to_string())],
                    "{table}: existing row any, new row rated"
                );
            }
            tx.rollback().await.expect("rollback");
        }

        /// #4994 review: a promotion rule checks the grade status only when
        /// the artifact has a health score, like a quality gate, which skips
        /// an artifact with none (#4156). Before the fix a rule refused such
        /// an artifact in an unrated repository, which 1.11 passed.
        #[tokio::test]
        async fn rules_skip_grade_status_without_health_score_like_gates_4994() {
            use crate::models::security::AcceptedGradeStatus;
            use crate::services::promotion_rule_service::{
                CreatePromotionRuleInput, PromotionRuleService,
            };
            use crate::services::quality_check_service::{
                CreateQualityGateInput, QualityCheckService,
            };
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let target = insert_test_repo(&pool).await;
            // Unrated repository; the artifact has no health score yet.
            let docs = scanned_artifact_4994(&pool, &svc, repo_id, "docs", "not_cataloged").await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Unrated);

            // The gate skips it: no health score is NotFound (#4156).
            let qc = QualityCheckService::new(pool.clone());
            qc.create_gate(CreateQualityGateInput {
                repository_id: Some(repo_id),
                name: format!("gate-4994-nohs-{}", repo_id.as_simple()),
                description: None,
                min_health_score: Some(50),
                min_security_score: None,
                min_quality_score: None,
                min_metadata_score: None,
                max_critical_issues: None,
                max_high_issues: None,
                max_medium_issues: None,
                required_checks: vec![],
                enforce_on_promotion: true,
                enforce_on_download: false,
                action: "block".to_string(),
                accepted_grade_status: AcceptedGradeStatus::Rated,
            })
            .await
            .expect("create gate");
            assert!(matches!(
                qc.evaluate_quality_gate(docs, repo_id).await,
                Err(AppError::NotFound(_))
            ));

            // The rule passes it too.
            let rules = PromotionRuleService::new(pool.clone());
            let rule = rules
                .create(CreatePromotionRuleInput {
                    name: format!("rule-4994-nohs-{}", repo_id.as_simple()),
                    source_repo_id: repo_id,
                    target_repo_id: target,
                    is_enabled: true,
                    max_cve_severity: None,
                    allowed_licenses: None,
                    require_signature: false,
                    min_staging_hours: None,
                    max_artifact_age_days: None,
                    min_health_score: Some(50),
                    auto_promote: false,
                    accepted_grade_status: AcceptedGradeStatus::Rated,
                })
                .await
                .expect("create rule");
            let eval = rules
                .evaluate_artifact(docs, &rule, false)
                .await
                .expect("eval");
            assert!(
                eval.passed,
                "no health score: the rule skips the check, as the gate does: {:?}",
                eval.violations
            );

            // Once it has a health score, both refuse the unrated repository.
            perfect_health_4994(&pool, docs).await;
            let eval = rules
                .evaluate_artifact(docs, &rule, false)
                .await
                .expect("eval");
            assert!(
                !eval.passed
                    && eval
                        .violations
                        .iter()
                        .any(|v| v.contains("grade status is unrated")),
                "{:?}",
                eval.violations
            );
            let eval = qc.evaluate_quality_gate(docs, repo_id).await.expect("eval");
            assert!(eval.violations.iter().any(|v| v.rule == "grade_status"));
            cleanup_repo(&pool, repo_id).await;
            cleanup_repo(&pool, target).await;
        }

        /// #4994 item 2: a scan policy with `block_uncataloged` refuses, on
        /// the download gate and the promotion gate, an artifact whose latest
        /// completed scan cataloged nothing. Off by default.
        #[tokio::test]
        async fn block_uncataloged_refuses_uncataloged_artifacts_4994() {
            use crate::services::policy_service::PolicyService;
            use crate::services::promotion_policy_service::PromotionPolicyService;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let docs = scanned_artifact_4994(&pool, &svc, repo_id, "docs", "not_cataloged").await;
            let jar = scanned_artifact_4994(&pool, &svc, repo_id, "jar", "complete").await;

            let policies = PolicyService::new(pool.clone());
            let policy = policies
                .create_policy(
                    &format!("p-4994-{}", repo_id.as_simple()),
                    Some(repo_id),
                    "critical",
                    false,
                    false,
                    None,
                    None,
                    false,
                    None,
                )
                .await
                .expect("create policy");
            assert!(!policy.block_uncataloged, "off by default");
            let refused = |r: &crate::models::security::PolicyResult| {
                r.violations.iter().any(|v| v.contains("not_cataloged"))
            };
            let r = policies
                .evaluate_artifact(docs, repo_id)
                .await
                .expect("eval");
            assert!(!refused(&r), "off: not refused: {:?}", r.violations);

            let policy = policies
                .update_policy_with_uncataloged(
                    policy.id,
                    None,
                    None,
                    None,
                    None,
                    Some(true),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .expect("enable block_uncataloged");
            assert!(policy.block_uncataloged);
            assert!(
                policies
                    .get_policy(policy.id)
                    .await
                    .unwrap()
                    .block_uncataloged
            );
            let r = policies
                .evaluate_artifact(docs, repo_id)
                .await
                .expect("eval");
            assert!(!r.allowed && refused(&r), "{:?}", r.violations);
            let r = policies
                .evaluate_artifact(jar, repo_id)
                .await
                .expect("eval");
            assert!(
                !refused(&r),
                "a cataloged artifact passes: {:?}",
                r.violations
            );

            let promo = PromotionPolicyService::new(pool.clone());
            let e = promo.evaluate_artifact(docs, repo_id).await.expect("eval");
            assert!(!e.passed);
            assert!(
                e.violations.iter().any(|v| v.rule == "block-uncataloged"),
                "{:?}",
                e.violations
            );
            let e = promo.evaluate_artifact(jar, repo_id).await.expect("eval");
            assert!(
                !e.violations.iter().any(|v| v.rule == "block-uncataloged"),
                "{:?}",
                e.violations
            );

            // A rescan that catalogs the artifact clears it.
            let s = svc
                .create_scan_result(docs, repo_id, "dependency")
                .await
                .expect("create");
            complete_as_4336(&svc, s.id, "complete").await;
            let r = policies
                .evaluate_artifact(docs, repo_id)
                .await
                .expect("eval");
            assert!(!refused(&r), "{:?}", r.violations);
            cleanup_repo(&pool, repo_id).await;
        }

        /// Poll until a backend other than `exclude` is waiting on a lock held
        /// by one of `holders`, and return its pid (#5006).
        async fn wait_for_blocked_backend_5006(
            pool: &PgPool,
            holders: &[i32],
            exclude: &[i32],
        ) -> i32 {
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            loop {
                let pid: Option<i32> = sqlx::query_scalar(
                    "SELECT pid FROM pg_stat_activity \
                     WHERE pg_blocking_pids(pid) && $1::int4[] AND NOT (pid = ANY($2::int4[])) \
                     LIMIT 1",
                )
                .bind(holders)
                .bind(exclude)
                .fetch_optional(pool)
                .await
                .expect("poll pg_stat_activity");
                if let Some(pid) = pid {
                    return pid;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "no recalculation blocked behind {holders:?} within 15 s"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// #5006: two scans of one repository complete together, and the
        /// final score reflects both. The interleaving is the one the DTF
        /// tier hit: recalculation R1 takes its snapshot before the jar's scan
        /// has committed and is held at its upsert (a row lock on the score
        /// row stands in for the slow part of R1); the jar's scan then
        /// completes and its recalculation R2 starts. Before the fix R1
        /// committed the stale score and R2 failed with 40001, so the score
        /// kept counting the jar as unscanned. Now R2 waits for R1 and
        /// recomputes from a fresh snapshot. In one process R2 waits on the
        /// in-process turn (#6315), the snapshot rule is the same
        #[tokio::test]
        async fn concurrent_recalculations_keep_every_completed_scan_5006() {
            let Some(pool) = crate::testing::try_pool_with(8).await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;

            // First scan completion: an archive no scanner could catalog.
            let (archive, _) = insert_test_artifact(&pool, repo_id, "archive").await;
            let s = svc
                .create_scan_result(archive, repo_id, "grype")
                .await
                .expect("create");
            complete_as_4336(&svc, s.id, "not_cataloged").await;
            let (jar, _) = insert_test_artifact(&pool, repo_id, "jar").await;
            let before = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(before.status(), GradeStatus::Unrated, "jar not scanned yet");

            // Hold the score row so R1 stops at its upsert after its reads.
            let mut blocker = pool.begin().await.expect("begin blocker");
            let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *blocker)
                .await
                .expect("blocker pid");
            sqlx::query("SELECT 1 FROM repo_security_scores WHERE repository_id = $1 FOR UPDATE")
                .bind(repo_id)
                .execute(&mut *blocker)
                .await
                .expect("lock score row");

            let r1 = tokio::spawn({
                let svc = ScanResultService::new(pool.clone());
                async move { svc.recalculate_score(repo_id).await }
            });
            wait_for_blocked_backend_5006(&pool, &[blocker_pid], &[]).await;

            // Second scan completion: the jar, cataloged with one finding.
            seed_scan_4338(
                &svc,
                jar,
                repo_id,
                "grype",
                &[(Severity::Medium, Some("CVE-2026-5006"), "t", "lib")],
            )
            .await;
            let r2 = tokio::spawn({
                let svc = ScanResultService::new(pool.clone());
                async move { svc.recalculate_score(repo_id).await }
            });
            // R2 waits for R1 on the in-process turn (#6315)
            wait_for_turn_holders_6315(repo_id, 2).await;

            blocker.commit().await.expect("release score row");
            let r1 = r1.await.expect("join r1");
            let r2 = r2.await.expect("join r2");

            let score = svc.get_score(repo_id).await.expect("get").expect("row");
            let cov = score.coverage().expect("coverage written");
            assert_eq!(
                (
                    cov.artifacts,
                    cov.scanned,
                    cov.cataloged,
                    cov.uncataloged,
                    cov.failed
                ),
                (2, 2, 1, 1, 0),
                "the stored coverage must count the jar's completed scan"
            );
            assert_eq!(score.status(), GradeStatus::Incomplete);
            assert_eq!(score.medium_count, 1, "the jar's finding is counted");
            let real = Grade::from_score(score.score).as_char().to_string();
            assert_eq!(score.display_grade().as_deref(), Some(real.as_str()));
            assert!(r1.is_ok(), "first recalculation failed: {:?}", r1.err());
            assert!(r2.is_ok(), "second recalculation failed: {:?}", r2.err());
            cleanup_repo(&pool, repo_id).await;
        }

        /// #5891: a burst of scan completions in one repository, each followed
        /// by its own recalculation, as concurrent external ingests do. Before
        /// the fix an attempt that found the repository lock busy counted
        /// against the 8-attempt cap, and the last attempt waited for the
        /// lock inside its REPEATABLE READ snapshot, so with 6 or more at once
        /// some recalculations returned 40001 (a 500 from the ingest) even
        /// though the stored score ended up right. Every one must succeed, and
        /// the stored score must count every scan.
        #[tokio::test]
        async fn a_burst_of_concurrent_recalculations_all_succeed_5891() {
            const WIDTH: usize = 16;
            const ROUNDS: usize = 3;
            let Some(pool) = crate::testing::try_pool_with(WIDTH as u32 + 4).await else {
                return;
            };
            for round in 0..ROUNDS {
                let repo_id = insert_test_repo(&pool).await;
                let mut artifacts = Vec::with_capacity(WIDTH);
                for i in 0..WIDTH {
                    let (aid, _) =
                        insert_test_artifact(&pool, repo_id, &format!("burst-{round}-{i}")).await;
                    artifacts.push(aid);
                }
                let start = std::sync::Arc::new(tokio::sync::Barrier::new(WIDTH));
                let tasks: Vec<_> = artifacts
                    .into_iter()
                    .enumerate()
                    .map(|(i, aid)| {
                        let svc = ScanResultService::new(pool.clone());
                        let start = start.clone();
                        tokio::spawn(async move {
                            let cve = format!("CVE-2026-5891{round}{i:02}");
                            start.wait().await;
                            seed_scan_4338(
                                &svc,
                                aid,
                                repo_id,
                                "grype",
                                &[(Severity::High, Some(cve.as_str()), "t", "lib")],
                            )
                            .await;
                            // Every waiter meets on the advisory lock, as
                            // waiters on different replicas do (#6315)
                            svc.recalculate_score_under_advisory_lock(repo_id).await
                        })
                    })
                    .collect();
                let mut failures = Vec::new();
                for (i, task) in tasks.into_iter().enumerate() {
                    if let Err(e) = task.await.expect("join") {
                        failures.push(format!("recalculation {i}: {e}"));
                    }
                }
                assert!(
                    failures.is_empty(),
                    "round {round}: {} of {WIDTH} concurrent recalculations failed: {failures:#?}",
                    failures.len()
                );
                let score = svc_score(&pool, repo_id).await;
                assert_eq!(
                    score.high_count, WIDTH as i32,
                    "round {round}: every scan's finding is counted"
                );
                assert_eq!(
                    score.coverage().expect("coverage written").scanned,
                    WIDTH as i64,
                    "round {round}: every artifact is scanned"
                );
                cleanup_repo(&pool, repo_id).await;
            }
        }

        /// #5891: a recalculation cancelled while it holds the repository's
        /// session-level lock (a client that disconnects mid-ingest) does not
        /// leave the lock held: the next recalculation of the repository
        /// completes.
        #[tokio::test]
        async fn a_cancelled_recalculation_does_not_keep_the_lock_5891() {
            let Some(pool) = crate::testing::try_pool_with(6).await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            svc.recalculate_score(repo_id).await.expect("recalculate");

            // Hold the score row so the recalculation stops at its upsert,
            // with the lock held.
            let mut blocker = pool.begin().await.expect("begin blocker");
            let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *blocker)
                .await
                .expect("blocker pid");
            sqlx::query("SELECT 1 FROM repo_security_scores WHERE repository_id = $1 FOR UPDATE")
                .bind(repo_id)
                .execute(&mut *blocker)
                .await
                .expect("lock score row");
            let held = tokio::spawn({
                let svc = ScanResultService::new(pool.clone());
                async move { svc.recalculate_score(repo_id).await }
            });
            wait_for_blocked_backend_5006(&pool, &[blocker_pid], &[]).await;
            held.abort();
            let _ = held.await;
            blocker.commit().await.expect("release score row");

            let next =
                tokio::time::timeout(Duration::from_secs(15), svc.recalculate_score(repo_id))
                    .await
                    .expect("the next recalculation must not wait on a cancelled one's lock");
            next.expect("the next recalculation succeeds");
            cleanup_repo(&pool, repo_id).await;
        }

        /// Poll until `n` recalculations of `repo_id` hold its in-process turn
        /// handle, the one running and the ones queued behind it (#6315)
        async fn wait_for_turn_holders_6315(repo_id: Uuid, n: usize) {
            let turn = score_recalc_turn(repo_id).await;
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            // The cache and this function hold a handle each
            while std::sync::Arc::strong_count(&turn) < n + 2 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{n} recalculations did not queue on the in-process turn within 15 s"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// #6315: recalculations of one repository waiting for its score lock,
        /// held here by another replica, take one pool connection between them.
        /// Before the fix each waiter held a connection idle in
        /// `pg_advisory_lock` and a request on the same pool timed out
        #[tokio::test]
        async fn waiting_recalculations_leave_the_pool_free_6315() {
            const WAITERS: usize = 6;
            let Some(setup) = crate::testing::try_pool_with(2).await else {
                return;
            };
            let repo_id = insert_test_repo(&setup).await;
            let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(3)
                .acquire_timeout(Duration::from_secs(30))
                .connect(&url)
                .await
                .expect("pool of 3");

            let mut other_replica = crate::testing::bounded_connect(&url)
                .await
                .expect("connect");
            sqlx::query("SELECT pg_advisory_lock(hashtextextended($1, 0))")
                .bind(score_recalc_lock_key(repo_id))
                .execute(&mut other_replica)
                .await
                .expect("hold the score lock");
            let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut other_replica)
                .await
                .expect("holder pid");

            let tasks: Vec<_> = (0..WAITERS)
                .map(|_| {
                    let svc = ScanResultService::new(pool.clone());
                    tokio::spawn(async move { svc.recalculate_score(repo_id).await })
                })
                .collect();
            wait_for_blocked_backend_5006(&setup, &[holder_pid], &[]).await;
            wait_for_turn_holders_6315(repo_id, WAITERS).await;

            let in_use = pool.size() as usize - pool.num_idle();
            let fresh = tokio::time::timeout(Duration::from_secs(1), pool.acquire()).await;
            assert!(
                matches!(fresh, Ok(Ok(_))),
                "a request on the pool must get a connection while {WAITERS} recalculations wait"
            );
            drop(fresh);
            assert!(
                in_use <= 1,
                "{in_use} pool connections held by recalculations waiting for one lock"
            );

            sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
                .bind(score_recalc_lock_key(repo_id))
                .execute(&mut other_replica)
                .await
                .expect("release the score lock");
            for task in tasks {
                task.await.expect("join").expect("recalculation succeeds");
            }
            sqlx::Connection::close(other_replica).await.ok();
            pool.close().await;
            cleanup_repo(&setup, repo_id).await;
        }

        async fn svc_score(pool: &PgPool, repo_id: Uuid) -> RepoSecurityScore {
            ScanResultService::new(pool.clone())
                .get_score(repo_id)
                .await
                .expect("get")
                .expect("score row")
        }

        /// #5006: a recalculation whose upsert loses to a concurrent write of
        /// the score row (40001 under REPEATABLE READ) is retried with a fresh
        /// snapshot instead of returning the error.
        #[tokio::test]
        async fn recalculation_retries_a_serialization_failure_5006() {
            let Some(pool) = crate::testing::try_pool_with(6).await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (jar, _) = insert_test_artifact(&pool, repo_id, "jar").await;
            svc.recalculate_score(repo_id).await.expect("recalculate");

            // A concurrent writer updates the score row and holds it.
            let mut writer = pool.begin().await.expect("begin writer");
            let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *writer)
                .await
                .expect("writer pid");
            sqlx::query("UPDATE repo_security_scores SET score = 0 WHERE repository_id = $1")
                .bind(repo_id)
                .execute(&mut *writer)
                .await
                .expect("update score row");

            seed_scan_4338(
                &svc,
                jar,
                repo_id,
                "grype",
                &[(Severity::Medium, Some("CVE-2026-50061"), "t", "lib")],
            )
            .await;
            let recalc = tokio::spawn({
                let svc = ScanResultService::new(pool.clone());
                async move { svc.recalculate_score(repo_id).await }
            });
            wait_for_blocked_backend_5006(&pool, &[writer_pid], &[]).await;
            writer.commit().await.expect("commit writer");

            let score = recalc
                .await
                .expect("join")
                .expect("the serialization failure is retried");
            assert_eq!(score.medium_count, 1);
            assert_eq!(score.status(), GradeStatus::Rated);
            let stored = svc.get_score(repo_id).await.expect("get").expect("row");
            assert_eq!(stored.score, score.score, "the retried score is stored");
            assert_ne!(stored.score, 0);
            cleanup_repo(&pool, repo_id).await;
        }

        /// #4336: `incomplete` and `unrated` never hide a finding. A critical
        /// finding next to an uncataloged archive, a critical finding on an
        /// artifact another scanner failed on, and a critical finding whose
        /// rescan failed all show `incomplete` with the finding's letter.
        #[tokio::test]
        async fn a_vulnerable_artifact_is_never_hidden_by_the_status_4336() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let (_, want) = compute_security_score(1, 0, 0, 0);
            let want = want.as_char().to_string();
            let critical = [(Severity::Critical, Some("CVE-2026-43361"), "t", "lib")];

            // One critical finding and one archive no scanner could catalog.
            let repo_a = insert_test_repo(&pool).await;
            let (jar, _) = insert_test_artifact(&pool, repo_a, "jar").await;
            seed_scan_4338(&svc, jar, repo_a, "grype", &critical).await;
            let (archive, _) = insert_test_artifact(&pool, repo_a, "archive").await;
            let s = svc
                .create_scan_result(archive, repo_a, "grype")
                .await
                .expect("create");
            complete_as_4336(&svc, s.id, "not_cataloged").await;
            let score = svc.recalculate_score(repo_a).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Incomplete);
            assert_eq!(score.critical_count, 1);
            assert_eq!(score.display_grade().as_deref(), Some(want.as_str()));
            cleanup_repo(&pool, repo_a).await;

            // One artifact: grype found the critical, another scanner failed.
            let repo_b = insert_test_repo(&pool).await;
            let (img, _) = insert_test_artifact(&pool, repo_b, "img").await;
            seed_scan_4338(&svc, img, repo_b, "grype", &critical).await;
            let f = svc
                .create_scan_result(img, repo_b, "image")
                .await
                .expect("create");
            svc.fail_scan(f.id, "scanner error", Some("t"), chrono::Utc::now())
                .await
                .expect("fail");
            let score = svc.recalculate_score(repo_b).await.expect("recalculate");
            assert_eq!(score.critical_count, 1);
            assert_eq!(score.status(), GradeStatus::Incomplete);
            assert_eq!(score.display_grade().as_deref(), Some(want.as_str()));
            cleanup_repo(&pool, repo_b).await;

            // One artifact: grype found the critical, the grype rescan failed.
            let repo_c = insert_test_repo(&pool).await;
            let (lib, _) = insert_test_artifact(&pool, repo_c, "lib").await;
            seed_scan_4338(&svc, lib, repo_c, "grype", &critical).await;
            let f = svc
                .create_scan_result(lib, repo_c, "grype")
                .await
                .expect("create");
            svc.fail_scan(f.id, "scanner error", Some("t"), chrono::Utc::now())
                .await
                .expect("fail");
            let score = svc.recalculate_score(repo_c).await.expect("recalculate");
            assert_eq!(
                score.critical_count, 1,
                "the earlier completed scan still counts"
            );
            assert_eq!(score.status(), GradeStatus::Incomplete);
            assert_eq!(score.display_grade().as_deref(), Some(want.as_str()));
            cleanup_repo(&pool, repo_c).await;
        }

        /// #4336: for every repository that is `rated`, the letter shown is
        /// exactly the one the pre-#4336 code computed (the legacy `grade`,
        /// which carried no floor for these), over a fixture set of severity
        /// mixes covering every letter boundary.
        #[tokio::test]
        async fn rated_letters_match_the_pre_4336_grade_over_a_fixture_set() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            // (critical, high, medium, low)
            let fixtures: &[(usize, usize, usize, usize)] = &[
                (0, 0, 0, 0),
                (0, 0, 0, 1),
                (0, 1, 0, 0),
                (0, 1, 0, 1),
                (1, 0, 0, 0),
                (0, 0, 2, 3),
                (0, 2, 1, 0),
                (1, 2, 5, 10),
                (2, 0, 0, 0),
                (0, 0, 10, 0),
                (0, 0, 0, 50),
                (5, 0, 0, 0),
                (3, 4, 2, 1),
                // Letter boundaries the mixes above do not hit: 74 (C top),
                // 49 (D top), 25 (D bottom), 24 (F top), 91 (A).
                (1, 0, 0, 1),
                (2, 0, 0, 1),
                (3, 0, 0, 0),
                (3, 0, 0, 1),
                (0, 0, 3, 0),
            ];
            for (i, &(c, h, m, l)) in fixtures.iter().enumerate() {
                let repo_id = insert_test_repo(&pool).await;
                let (aid, _) = insert_test_artifact(&pool, repo_id, &format!("fx{i}")).await;
                let mut findings: Vec<(Severity, Option<&str>, &str, &str)> = Vec::new();
                let cves: Vec<String> = (0..c + h + m + l)
                    .map(|n| format!("CVE-2026-{i:02}{n:03}"))
                    .collect();
                let mut n = 0;
                for (sev, count) in [
                    (Severity::Critical, c),
                    (Severity::High, h),
                    (Severity::Medium, m),
                    (Severity::Low, l),
                ] {
                    for _ in 0..count {
                        findings.push((sev, Some(cves[n].as_str()), "t", "lib"));
                        n += 1;
                    }
                }
                seed_scan_4338(&svc, aid, repo_id, "grype", &findings).await;
                let score = svc.recalculate_score(repo_id).await.expect("recalculate");
                let (want_score, want_grade) =
                    compute_security_score(c as i32, h as i32, m as i32, l as i32);
                assert_eq!(score.score, want_score, "fixture {i}");
                assert_eq!(score.status(), GradeStatus::Rated, "fixture {i}");
                assert_eq!(score.grade, want_grade.as_char().to_string(), "fixture {i}");
                assert_eq!(
                    score.display_grade(),
                    Some(want_grade.as_char().to_string()),
                    "fixture {i}: the shown letter must equal the pre-#4336 letter"
                );
                cleanup_repo(&pool, repo_id).await;
            }
        }

        /// #4336: a row a 1.11 replica recalculated after 1.12 wrote its
        /// status (it moves `calculated_at` and floors `grade`, leaving the
        /// new columns stale) is read from the legacy flags, not the stale
        /// status.
        #[tokio::test]
        async fn a_score_a_1_11_replica_rewrote_is_not_read_as_stale_status_4336() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "a").await;
            seed_scan_4338(&svc, aid, repo_id, "grype", &[]).await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Rated);

            // What 1.11's upsert writes after a failed rescan.
            sqlx::query(
                "UPDATE repo_security_scores SET grade = 'F', has_failed_scan = true, \
                 calculated_at = NOW() + INTERVAL '1 second' WHERE repository_id = $1",
            )
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("legacy rewrite");
            let read = svc.get_score(repo_id).await.expect("get").expect("row");
            assert_eq!(read.status(), GradeStatus::Incomplete);
            assert!(read.coverage().is_none());
            assert_eq!(read.display_grade().as_deref(), Some("A"));
            cleanup_repo(&pool, repo_id).await;
        }

        /// #4336: deleting an artifact recalculates its repository's score
        /// (the refresher listens for `artifact.deleted`), so removing the
        /// one uncataloged archive makes the repository `rated` without
        /// waiting for the next scan. A repository with no score row gets
        /// none from a delete.
        #[tokio::test]
        async fn deleting_an_artifact_refreshes_the_score_4336() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (jar, _) = insert_test_artifact(&pool, repo_id, "jar").await;
            seed_scan_4338(&svc, jar, repo_id, "grype", &[]).await;
            let (archive, _) = insert_test_artifact(&pool, repo_id, "archive").await;
            let s = svc
                .create_scan_result(archive, repo_id, "grype")
                .await
                .expect("create");
            complete_as_4336(&svc, s.id, "not_cataloged").await;
            let score = svc.recalculate_score(repo_id).await.expect("recalculate");
            assert_eq!(score.status(), GradeStatus::Incomplete);

            let unscored = insert_test_repo(&pool).await;

            let bus = std::sync::Arc::new(crate::services::event_bus::EventBus::new(16));
            let token = tokio_util::sync::CancellationToken::new();
            spawn_score_refresher(bus.clone(), pool.clone(), token.clone());
            soft_delete_4336(&pool, archive).await;
            bus.emit_for_repo("artifact.deleted", archive, repo_id, None);
            bus.emit_for_repo("artifact.deleted", Uuid::new_v4(), unscored, None);

            let mut status = GradeStatus::Incomplete;
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                status = svc
                    .get_score(repo_id)
                    .await
                    .expect("get")
                    .expect("row")
                    .status();
                if status == GradeStatus::Rated {
                    break;
                }
            }
            token.cancel();
            assert_eq!(
                status,
                GradeStatus::Rated,
                "the delete must refresh the score"
            );
            assert!(
                svc.get_score(unscored).await.expect("get").is_none(),
                "a delete must not create a score row"
            );
            cleanup_repo(&pool, repo_id).await;
            cleanup_repo(&pool, unscored).await;
        }

        /// #4036 fail-closed: a repo whose LATEST completed scan is
        /// `scan_completeness='not_cataloged'` (a cataloging scanner enumerated
        /// NO components from a package-archive artifact whose format expects
        /// a catalog) must NEVER be graded clean — its zero findings mean
        /// "nothing was assessed", not "clean". recalculate_score sets
        /// `has_uncataloged_scan=true` and floors the grade to F, mirroring the
        /// #2167 `has_failed_scan` gate. A superseding completed scan clears
        /// the flag; a `partial` scan (#1153/#3604) is still gradeable and is
        /// NOT floored.
        #[tokio::test]
        async fn recalculate_score_fails_closed_on_not_cataloged_latest_scan() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            // --- A not-cataloged completed scan -> flag + grade F (NOT A) ---
            // The test repo is generic, so the artifact must be package-shaped
            // (#4154: a plain generic archive is flagged but not floored; see
            // `scanner_service::uncataloged_floors_grade`).
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "pkg.tar.bz2").await;
            sqlx::query("UPDATE artifacts SET path = $2 WHERE id = $1")
                .bind(aid)
                .bind(format!("{}/pkg-1.0-0.conda", aid.as_simple()))
                .execute(&pool)
                .await
                .expect("make the artifact package-shaped");
            let scan = svc
                .create_scan_result(aid, repo_id, "grype")
                .await
                .expect("create scan");
            svc.complete_scan(
                scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("grype-0.80"),
                chrono::Utc::now(),
                "not_cataloged",
                None,
                Some("grype cataloged no components; artifact contents were not recognized"),
                None,
            )
            .await
            .expect("complete scan as not_cataloged");

            // The why is persisted for operators alongside the completeness.
            let reason: Option<String> = sqlx::query_scalar(
                "SELECT scan_completeness_reason FROM scan_results WHERE id = $1",
            )
            .bind(scan.id)
            .fetch_one(&pool)
            .await
            .expect("read reason");
            assert!(
                reason.as_deref().unwrap_or_default().contains("grype"),
                "scan_completeness_reason must name the scanner, got: {reason:?}"
            );

            let score = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score with not_cataloged scan");
            // THE load-bearing security assertion: an artifact that cataloged
            // nothing is never grade A.
            assert!(
                score.has_uncataloged_scan,
                "a not-cataloged latest scan must set has_uncataloged_scan=true"
            );
            assert!(
                !score.has_failed_scan,
                "the scan completed; has_failed_scan must stay false"
            );
            assert_eq!(
                score.grade, "F",
                "an artifact whose contents were never cataloged must be floored to F"
            );

            // --- A superseding completed rescan clears the flag -> grade A ---
            let rescan = svc
                .create_scan_result(aid, repo_id, "grype")
                .await
                .expect("create rescan");
            svc.complete_scan(
                rescan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("grype-0.80"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete rescan");

            let score2 = svc
                .recalculate_score(repo_id)
                .await
                .expect("recalculate_score after rescan");
            assert!(
                !score2.has_uncataloged_scan,
                "a superseding completed scan must clear has_uncataloged_scan"
            );
            assert_eq!(
                score2.grade, "A",
                "a clean superseding scan recomputes to grade A"
            );

            cleanup_repo(&pool, repo_id).await;

            // --- Regression guard: a PARTIAL latest scan still gets graded ---
            let partial_repo = insert_test_repo(&pool).await;
            let (paid, _) = insert_test_artifact(&pool, partial_repo, "pkg.tgz").await;
            let partial_scan = svc
                .create_scan_result(paid, partial_repo, "grype")
                .await
                .expect("create partial scan");
            svc.complete_scan(
                partial_scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("grype-0.80"),
                chrono::Utc::now(),
                "partial",
                None,
                None,
                None,
            )
            .await
            .expect("complete scan as partial");

            let partial_score = svc
                .recalculate_score(partial_repo)
                .await
                .expect("recalculate_score with partial scan");
            assert!(
                !partial_score.has_uncataloged_scan,
                "partial is NOT not_cataloged; must not flag (#3442 scans stay gradeable)"
            );
            assert_eq!(
                partial_score.grade, "A",
                "a partial clean scan still grades on its findings"
            );
            cleanup_repo(&pool, partial_repo).await;
        }

        // ===================================================================
        // #1158: UNNEST batch insert correctness for create_packages and
        // create_findings. Each test seeds a scan, batch-inserts via the
        // new code path, and verifies the row count + dedup behaviour.
        // ===================================================================

        /// Inserting N packages in a single UNNEST call lands N rows.
        #[tokio::test]
        async fn create_packages_batch_inserts_all_rows() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "pkgs").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            // 250 packages is enough to be obviously batched, while staying
            // well under any Postgres parameter limits (UNNEST sends each
            // column as a single array param, so we use 5 params total
            // regardless of N).
            let pkgs: Vec<RawPackage> = (0..250)
                .map(|i| RawPackage {
                    name: format!("pkg-{i}"),
                    version: Some(format!("1.0.{i}")),
                    purl: Some(format!("pkg:generic/pkg-{i}@1.0.{i}")),
                    license: Some("MIT".to_string()),
                    source_target: Some("test".to_string()),
                })
                .collect();

            svc.create_packages(scan.id, aid, &pkgs)
                .await
                .expect("batch insert");

            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scan_packages WHERE scan_result_id = $1")
                    .bind(scan.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count packages");
            assert_eq!(count, 250);

            cleanup_repo(&pool, repo_id).await;
        }

        /// Calling create_packages with an empty slice is a no-op (no query
        /// executed, no error). Guards against UNNEST behaviour on
        /// zero-length arrays, which can otherwise insert a stray row.
        #[tokio::test]
        async fn create_packages_empty_slice_is_noop() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "empty").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            svc.create_packages(scan.id, aid, &[])
                .await
                .expect("empty insert");

            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scan_packages WHERE scan_result_id = $1")
                    .bind(scan.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count packages");
            assert_eq!(count, 0);

            cleanup_repo(&pool, repo_id).await;
        }

        /// ON CONFLICT DO UPDATE on (scan_result_id, name, COALESCE(version, ''))
        /// dedupes duplicates within the same batch. The COALESCE-on-update
        /// branch promotes the previously-NULL purl/license/source_target.
        #[tokio::test]
        async fn create_packages_dedupes_within_batch() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "dedup").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            // Three rows, all the same (name, version). Mimics Trivy
            // emitting the same package both in its Packages block and
            // inline on a vulnerability row.
            let pkgs = vec![
                RawPackage {
                    name: "express".into(),
                    version: Some("4.18.2".into()),
                    purl: None,
                    license: Some("MIT".into()),
                    source_target: None,
                },
                RawPackage {
                    name: "express".into(),
                    version: Some("4.18.2".into()),
                    purl: Some("pkg:npm/express@4.18.2".into()),
                    license: None,
                    source_target: Some("package-lock.json".into()),
                },
                RawPackage {
                    name: "express".into(),
                    version: Some("4.18.2".into()),
                    purl: None,
                    license: None,
                    source_target: None,
                },
            ];
            svc.create_packages(scan.id, aid, &pkgs)
                .await
                .expect("dedup insert");

            let row: (i64, Option<String>, Option<String>, Option<String>) = sqlx::query_as(
                "SELECT COUNT(*)::BIGINT, MAX(purl), MAX(license), MAX(source_target) \
                 FROM scan_packages WHERE scan_result_id = $1",
            )
            .bind(scan.id)
            .fetch_one(&pool)
            .await
            .expect("aggregate");
            // Exactly one row landed after dedup; the COALESCE merge
            // surfaces all three fields from whichever payload supplied them.
            assert_eq!(row.0, 1);
            assert_eq!(row.1.as_deref(), Some("pkg:npm/express@4.18.2"));
            assert_eq!(row.2.as_deref(), Some("MIT"));
            assert_eq!(row.3.as_deref(), Some("package-lock.json"));

            cleanup_repo(&pool, repo_id).await;
        }

        /// #4041: the qualified conda purl attached at scan time is what
        /// `scan_packages.purl` actually stores — the identity the SBOM read
        /// path and Dependency-Track forward verbatim.
        #[tokio::test]
        async fn create_packages_persists_the_attached_conda_purl() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "conda-purl").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "grype")
                .await
                .expect("create scan");

            // The metadata document conda ingest writes for this build,
            // identity block included.
            let identity = crate::services::conda_identity::CondaIdentity::resolve(
                crate::services::conda_identity::CondaIdentityInput {
                    name: "numpy",
                    version: "1.26.4",
                    build: "py311h5f1cd34_0",
                    subdir: "linux-64",
                    noarch: None,
                    channel: Some("conda-forge"),
                    archive_type: Some(crate::services::conda_identity::CondaArchiveType::CondaV2),
                },
                &crate::services::conda_identity::AliasMap::builtin_only(),
            );
            let metadata = serde_json::json!({
                "name": "numpy",
                "version": "1.26.4",
                "build": "py311h5f1cd34_0",
                "subdir": "linux-64",
                "package_format": "v2",
                crate::services::conda_identity::IDENTITY_METADATA_KEY: identity.to_document(),
            });

            // What a grype pass over the .conda archive reports: the conda
            // component itself with purl None (#4039), plus a vendored
            // library that is NOT this artifact.
            let mut pkgs = vec![
                RawPackage {
                    name: "numpy".into(),
                    version: Some("1.26.4".into()),
                    purl: None,
                    license: None,
                    source_target: None,
                },
                RawPackage {
                    name: "libzlib".into(),
                    version: Some("1.3".into()),
                    purl: None,
                    license: None,
                    source_target: None,
                },
            ];
            let stamped = crate::services::scanner_service::attach_conda_artifact_purl(
                "conda",
                "numpy",
                Some("1.26.4"),
                Some(&metadata),
                &mut pkgs,
            );
            assert_eq!(stamped, 1);

            svc.create_packages(scan.id, aid, &pkgs)
                .await
                .expect("batch insert");

            let rows: Vec<(String, Option<String>)> = sqlx::query_as(
                "SELECT name, purl FROM scan_packages WHERE scan_result_id = $1 ORDER BY name",
            )
            .bind(scan.id)
            .fetch_all(&pool)
            .await
            .expect("read back");
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].0, "libzlib");
            assert_eq!(
                rows[0].1, None,
                "a row naming different content keeps its absent purl"
            );
            assert_eq!(rows[1].0, "numpy");
            assert_eq!(
                rows[1].1.as_deref(),
                Some(
                    "pkg:conda/numpy@1.26.4?build=py311h5f1cd34_0&channel=conda-forge&subdir=linux-64&type=conda"
                ),
                "the artifact's own row stores the qualified identity"
            );

            cleanup_repo(&pool, repo_id).await;
        }

        /// Empty findings slice is a no-op. Same shape as the package
        /// guard; protects against accidentally inserting a phantom row.
        #[tokio::test]
        async fn create_findings_empty_slice_is_noop() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "no-finds").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            svc.create_findings(scan.id, aid, &[])
                .await
                .expect("empty insert");

            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings WHERE scan_result_id = $1")
                    .bind(scan.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count findings");
            assert_eq!(count, 0);

            cleanup_repo(&pool, repo_id).await;
        }

        /// 100 findings in one UNNEST call lands 100 rows. Verifies the
        /// batched path doesn't truncate or short-write.
        #[tokio::test]
        async fn create_findings_batch_inserts_all_rows() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "finds").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            let findings: Vec<RawFinding> = (0..100)
                .map(|i| RawFinding {
                    severity: Severity::Medium,
                    title: format!("CVE-{i}"),
                    description: Some(format!("desc {i}")),
                    cve_id: Some(format!("CVE-2024-{i:04}")),
                    affected_component: Some(format!("lib-{i}")),
                    affected_version: Some(format!("1.{i}")),
                    fixed_version: Some(format!("2.{i}")),
                    source: Some("trivy".into()),
                    source_url: None,
                    finding_class: crate::models::security::FindingClass::Vulnerability,
                    match_basis: crate::models::security::MatchBasis::Unknown,
                })
                .collect();

            svc.create_findings(scan.id, aid, &findings)
                .await
                .expect("batch insert");

            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings WHERE scan_result_id = $1")
                    .bind(scan.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count findings");
            assert_eq!(count, 100);

            cleanup_repo(&pool, repo_id).await;
        }

        // ===================================================================
        // #1154: composite FK enforcement.
        // ===================================================================

        /// Attempting to insert a scan_packages row whose artifact_id does
        /// not match the parent scan_results.artifact_id must fail with a
        /// FK violation. This is exactly the drift the composite FK closes.
        #[tokio::test]
        async fn scan_packages_composite_fk_rejects_mismatched_artifact() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (real_aid, _) = insert_test_artifact(&pool, repo_id, "owner").await;
            let (other_aid, _) = insert_test_artifact(&pool, repo_id, "drift").await;
            let scan = svc
                .create_scan_result(real_aid, repo_id, "dependency")
                .await
                .expect("create scan");

            // Direct INSERT bypassing the service so we drive the constraint
            // rather than the application-layer caller. Bound parameters
            // are (scan_result_id, artifact_id) where artifact_id is the
            // *wrong* artifact for this scan.
            let result = sqlx::query(
                "INSERT INTO scan_packages (scan_result_id, artifact_id, name) \
                 VALUES ($1, $2, 'drifted-pkg')",
            )
            .bind(scan.id)
            .bind(other_aid)
            .execute(&pool)
            .await;

            assert!(
                result.is_err(),
                "INSERT with mismatched artifact_id must fail FK check"
            );
            let err = result.unwrap_err().to_string().to_lowercase();
            assert!(
                err.contains("scan_packages_scan_result_artifact_fk")
                    || err.contains("foreign key")
                    || err.contains("violates"),
                "expected FK violation, got: {err}"
            );

            cleanup_repo(&pool, repo_id).await;
        }

        // ===================================================================
        // #1157: inventory_status column + set_inventory_status helper.
        // ===================================================================

        /// New scan rows default to inventory_status = 'complete'; the
        /// service helper flips it to 'partial' and the value persists.
        #[tokio::test]
        async fn set_inventory_status_partial_updates_row() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "inv").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            // Default value from migration 087.
            let initial: String =
                sqlx::query_scalar("SELECT inventory_status FROM scan_results WHERE id = $1")
                    .bind(scan.id)
                    .fetch_one(&pool)
                    .await
                    .expect("read inventory_status default");
            assert_eq!(initial, "complete");

            svc.set_inventory_status(scan.id, InventoryStatus::Partial)
                .await
                .expect("set partial");

            let after: String =
                sqlx::query_scalar("SELECT inventory_status FROM scan_results WHERE id = $1")
                    .bind(scan.id)
                    .fetch_one(&pool)
                    .await
                    .expect("read inventory_status after");
            assert_eq!(after, "partial");

            cleanup_repo(&pool, repo_id).await;
        }

        /// The CHECK constraint on inventory_status rejects unknown values
        /// even when the service helper is bypassed (defence in depth for
        /// any code path that writes the column via raw SQL).
        #[tokio::test]
        async fn inventory_status_check_constraint_rejects_unknown_value() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "bad-inv").await;
            let scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create scan");

            // The typed helper rules out the typo case at compile time
            // (see InventoryStatus), so this test goes around it to verify
            // the DB-level CHECK still catches direct writes.
            let result = sqlx::query("UPDATE scan_results SET inventory_status = $2 WHERE id = $1")
                .bind(scan.id)
                .bind("garbage")
                .execute(&pool)
                .await;
            assert!(result.is_err(), "CHECK must reject unknown value");

            cleanup_repo(&pool, repo_id).await;
        }

        // ===================================================================
        // #1155: list_artifacts_missing_inventory.
        // ===================================================================

        /// An artifact with a completed scan but no scan_packages rows is
        /// returned by the backfill query; an artifact with packages is not.
        #[tokio::test]
        async fn list_artifacts_missing_inventory_finds_only_empty_inventory() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (legacy_aid, _) = insert_test_artifact(&pool, repo_id, "legacy").await;
            let (modern_aid, _) = insert_test_artifact(&pool, repo_id, "modern").await;

            // Legacy scan: completed, no packages.
            let legacy_scan = svc
                .create_scan_result(legacy_aid, repo_id, "dependency")
                .await
                .expect("create legacy scan");
            svc.complete_scan(
                legacy_scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("v1"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete legacy");

            // Modern scan: completed AND has at least one package row.
            let modern_scan = svc
                .create_scan_result(modern_aid, repo_id, "dependency")
                .await
                .expect("create modern scan");
            svc.create_packages(
                modern_scan.id,
                modern_aid,
                &[RawPackage {
                    name: "express".into(),
                    version: Some("4.18.2".into()),
                    purl: None,
                    license: None,
                    source_target: None,
                }],
            )
            .await
            .expect("inventory");
            svc.complete_scan(
                modern_scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("v1"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete modern");

            let missing = svc
                .list_artifacts_missing_inventory(100)
                .await
                .expect("list missing");

            assert!(
                missing.contains(&legacy_aid),
                "legacy artifact should be in backfill candidates"
            );
            assert!(
                !missing.contains(&modern_aid),
                "modern artifact must not be flagged as missing inventory"
            );

            cleanup_repo(&pool, repo_id).await;
        }

        /// #1188-R3: an artifact whose older scan had packages but whose
        /// most recent rescan did not (e.g. inventory persistence failed)
        /// must still be flagged. The earlier implementation looked at
        /// scan_packages across all scans of the artifact and would
        /// incorrectly exclude this case.
        #[tokio::test]
        async fn list_artifacts_missing_inventory_uses_latest_scan_semantics() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());

            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "regressed").await;

            // Older scan: completed AND has a package row.
            let old_scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create old scan");
            svc.create_packages(
                old_scan.id,
                aid,
                &[RawPackage {
                    name: "lodash".into(),
                    version: Some("4.17.21".into()),
                    purl: None,
                    license: None,
                    source_target: None,
                }],
            )
            .await
            .expect("old inventory");
            svc.complete_scan(
                old_scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("v1"),
                chrono::Utc::now() - chrono::Duration::days(30),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete old scan");

            // Newer scan: completed but no scan_packages rows (simulates
            // a degraded post-#1157 rescan that flipped inventory_status
            // to 'partial' without persisting any package rows).
            let new_scan = svc
                .create_scan_result(aid, repo_id, "dependency")
                .await
                .expect("create new scan");
            svc.complete_scan(
                new_scan.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("v1"),
                chrono::Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete new scan");

            let missing = svc
                .list_artifacts_missing_inventory(100)
                .await
                .expect("list missing");

            assert!(
                missing.contains(&aid),
                "artifact with degraded latest scan must be flagged \
                 even though an older scan still has package rows"
            );

            cleanup_repo(&pool, repo_id).await;
        }

        // ===================================================================
        // PR #1212 audit follow-ups (H2, H3, M1, M2).
        //
        // These all need a real Postgres because the behavior under test
        // is the interaction between the reap transaction, the advisory
        // lock, and the batched audit INSERT. They no-op when `DATABASE_URL`
        // is unset, matching the surrounding suite.
        // ===================================================================

        /// Insert a `scan_results` row in `status='running'` whose
        /// `started_at` is `age_secs` seconds in the past. Returns the
        /// scan id so the caller can assert on its post-reap state.
        async fn insert_stuck_running_scan(
            pool: &PgPool,
            artifact_id: Uuid,
            repo_id: Uuid,
            age_secs: i64,
        ) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO scan_results \
                 (id, artifact_id, repository_id, scan_type, status, started_at) \
                 VALUES ($1, $2, $3, 'dependency', 'running', NOW() - make_interval(secs => $4::double precision))",
            )
            .bind(id)
            .bind(artifact_id)
            .bind(repo_id)
            .bind(age_secs as f64)
            .execute(pool)
            .await
            .expect("insert stuck running scan");
            id
        }

        /// H2 coverage: a successful reap commits both the row UPDATE and
        /// the batched audit INSERT in the same transaction.
        #[tokio::test]
        async fn cleanup_stuck_scans_writes_audit_row_in_same_transaction() {
            let _serial = CLEANUP_TEST_LOCK.lock().await;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "h2").await;
            let stuck_id = insert_stuck_running_scan(&pool, aid, repo_id, 3600).await;

            let reaped = svc
                .cleanup_stuck_scans(Duration::from_secs(60))
                .await
                .expect("janitor returned Ok");
            assert!(reaped >= 1, "expected at least one reap");

            // Row transitioned to failed.
            let status: String =
                sqlx::query_scalar("SELECT status FROM scan_results WHERE id = $1")
                    .bind(stuck_id)
                    .fetch_one(&pool)
                    .await
                    .expect("read status");
            assert_eq!(status, "failed");

            // Exactly one audit row landed for this scan, and it carries
            // the system-actor label set via `AuditEntry::system_actor`.
            // Postgres has no `max(jsonb)` aggregate, so we query count and
            // details separately rather than collapsing the two.
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM audit_log \
                 WHERE resource_id = $1 AND action = 'SCAN_REAPED'",
            )
            .bind(stuck_id)
            .fetch_one(&pool)
            .await
            .expect("count audit rows");
            assert_eq!(
                count, 1,
                "exactly one SCAN_REAPED audit row per reaped scan"
            );
            let details: serde_json::Value = sqlx::query_scalar(
                "SELECT details FROM audit_log \
                 WHERE resource_id = $1 AND action = 'SCAN_REAPED' LIMIT 1",
            )
            .bind(stuck_id)
            .fetch_one(&pool)
            .await
            .expect("read audit details");
            assert_eq!(
                details.get("actor").and_then(|v| v.as_str()),
                Some(STUCK_SCAN_AUDIT_ACTOR),
                "audit details.actor must be the system-actor label set by system_actor()"
            );
            assert_eq!(
                details.get("reason").and_then(|v| v.as_str()),
                Some("stuck_running_janitor"),
                "audit details.reason must match the pure-builder schema"
            );

            // Cleanup.
            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
                .bind(stuck_id)
                .execute(&pool)
                .await;
            cleanup_repo(&pool, repo_id).await;
        }

        /// #2413: a reap emits one structured export record per reaped row,
        /// each carrying the system actor and an `event_id` equal to the
        /// committed audit_log row id, and all sharing the sweep correlation.
        #[tokio::test]
        async fn cleanup_stuck_scans_emits_export_record_matching_row_id() {
            use crate::services::audit_export::test_sink;
            let _serial = CLEANUP_TEST_LOCK.lock().await;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let (buffer, _guard) = test_sink::install();
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "export").await;
            let stuck_id = insert_stuck_running_scan(&pool, aid, repo_id, 3600).await;

            let reaped = svc
                .cleanup_stuck_scans(Duration::from_secs(60))
                .await
                .expect("janitor returned Ok");
            assert!(reaped >= 1);

            // The committed row id for our scan.
            let row_id: Uuid = sqlx::query_scalar(
                "SELECT id FROM audit_log \
                 WHERE resource_id = $1 AND action = 'SCAN_REAPED' LIMIT 1",
            )
            .bind(stuck_id)
            .fetch_one(&pool)
            .await
            .expect("read audit row id");

            // Exactly one emitted record targets this scan; it matches the row
            // id, is a system actor, and shares the sweep correlation.
            let mine: Vec<_> = buffer
                .records()
                .into_iter()
                .filter(|r| r["resource"]["id"] == serde_json::json!(stuck_id.to_string()))
                .collect();
            assert_eq!(mine.len(), 1, "one export record per reaped row");
            assert_eq!(mine[0]["event_id"], row_id.to_string());
            assert_eq!(mine[0]["action"], "SCAN_REAPED");
            assert_eq!(mine[0]["actor"]["type"], "system");
            assert_eq!(mine[0]["actor"]["name"], STUCK_SCAN_AUDIT_ACTOR);
            assert_eq!(mine[0]["outcome"], "success");

            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
                .bind(stuck_id)
                .execute(&pool)
                .await;
            cleanup_repo(&pool, repo_id).await;
        }

        /// H3 coverage: when another transaction already holds the
        /// `STUCK_SCAN_LOCK_ID` advisory lock, the janitor skips cleanly
        /// (returns Ok(0)) instead of triple-counting on multi-replica
        /// deployments.
        #[tokio::test]
        async fn cleanup_stuck_scans_skips_when_advisory_lock_held() {
            let _serial = CLEANUP_TEST_LOCK.lock().await;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "h3").await;
            let stuck_id = insert_stuck_running_scan(&pool, aid, repo_id, 3600).await;

            // Hold the advisory lock in a separate transaction. This
            // mimics another replica running `cleanup_stuck_scans` in
            // parallel.
            let mut holder_tx = pool.begin().await.expect("begin holder tx");
            let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                .bind(STUCK_SCAN_LOCK_ID)
                .fetch_one(&mut *holder_tx)
                .await
                .expect("acquire advisory lock");
            assert!(acquired, "holder must acquire lock first");

            // Janitor runs while the lock is held; expect Ok(0).
            let reaped = svc
                .cleanup_stuck_scans(Duration::from_secs(60))
                .await
                .expect("janitor returned Ok");
            assert_eq!(reaped, 0, "lock-contended tick must reap nothing");

            // Row is still `running` because the janitor skipped.
            let status: String =
                sqlx::query_scalar("SELECT status FROM scan_results WHERE id = $1")
                    .bind(stuck_id)
                    .fetch_one(&pool)
                    .await
                    .expect("read status");
            assert_eq!(status, "running", "skipped tick must not transition rows");

            // No audit rows written.
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM audit_log \
                 WHERE resource_id = $1 AND action = 'SCAN_REAPED'",
            )
            .bind(stuck_id)
            .fetch_one(&pool)
            .await
            .expect("count audit rows");
            assert_eq!(count, 0);

            // Release holder.
            holder_tx.commit().await.expect("release advisory lock");

            // After release, a second sweep should reap the row.
            let reaped2 = svc
                .cleanup_stuck_scans(Duration::from_secs(60))
                .await
                .expect("janitor returned Ok");
            assert!(reaped2 >= 1, "post-release sweep must reap the row");

            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
                .bind(stuck_id)
                .execute(&pool)
                .await;
            cleanup_repo(&pool, repo_id).await;
        }

        /// M1 coverage: batched audit INSERT lands all rows in a single
        /// statement. Seed multiple stuck rows, run one sweep, assert
        /// every audit row exists and carries the system actor.
        #[tokio::test]
        async fn cleanup_stuck_scans_batched_audit_insert_lands_all_rows() {
            let _serial = CLEANUP_TEST_LOCK.lock().await;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "m1").await;
            let mut stuck_ids = Vec::with_capacity(5);
            for _ in 0..5 {
                stuck_ids.push(insert_stuck_running_scan(&pool, aid, repo_id, 3600).await);
            }

            let reaped = svc
                .cleanup_stuck_scans(Duration::from_secs(60))
                .await
                .expect("janitor returned Ok");
            assert!(reaped >= 5, "expected at least 5 reaps, got {}", reaped);

            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM audit_log \
                 WHERE resource_id = ANY($1) AND action = 'SCAN_REAPED' \
                   AND details->>'actor' = $2",
            )
            .bind(&stuck_ids)
            .bind(STUCK_SCAN_AUDIT_ACTOR)
            .fetch_one(&pool)
            .await
            .expect("count audit rows");
            assert_eq!(count, 5, "all 5 audit rows must land via the UNNEST INSERT");

            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = ANY($1)")
                .bind(&stuck_ids)
                .execute(&pool)
                .await;
            cleanup_repo(&pool, repo_id).await;
        }

        /// M1 coverage: configurable reap limit. With limit=2 and 5 stuck
        /// rows, one tick reaps at most 2.
        #[tokio::test]
        async fn cleanup_stuck_scans_respects_configured_reap_limit() {
            let _serial = CLEANUP_TEST_LOCK.lock().await;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "m1lim").await;
            let mut stuck_ids = Vec::with_capacity(5);
            for _ in 0..5 {
                stuck_ids.push(insert_stuck_running_scan(&pool, aid, repo_id, 3600).await);
            }

            let reaped = svc
                .cleanup_stuck_scans_with_limit(Duration::from_secs(60), 2)
                .await
                .expect("janitor returned Ok");
            assert_eq!(reaped, 2, "explicit limit must cap reaps");

            // Remaining 3 rows are still `running`.
            let still_running: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM scan_results \
                 WHERE id = ANY($1) AND status = 'running'",
            )
            .bind(&stuck_ids)
            .fetch_one(&pool)
            .await
            .expect("count still running");
            assert_eq!(
                still_running, 3,
                "exactly 3 rows must remain stuck for the next tick"
            );

            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = ANY($1)")
                .bind(&stuck_ids)
                .execute(&pool)
                .await;
            cleanup_repo(&pool, repo_id).await;
        }

        /// #2414: one janitor sweep is one logical operation, so every audit
        /// row it emits must share a single correlation ID — that is what
        /// lets an operator pull the whole sweep out of the audit log with
        /// one `get_by_correlation` query. The `::text` cast reads the value
        /// identically under the legacy UUID column and the #2414 TEXT
        /// column, so this pins the contract red before the fix (each row
        /// gets its own random UUID today) and green after.
        #[tokio::test]
        async fn cleanup_stuck_scans_stamps_one_correlation_id_per_sweep() {
            let _serial = CLEANUP_TEST_LOCK.lock().await;
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "cid").await;
            let mut stuck_ids = Vec::with_capacity(3);
            for _ in 0..3 {
                stuck_ids.push(insert_stuck_running_scan(&pool, aid, repo_id, 3600).await);
            }

            let reaped = svc
                .cleanup_stuck_scans(Duration::from_secs(60))
                .await
                .expect("janitor returned Ok");
            assert!(reaped >= 3, "expected at least 3 reaps, got {}", reaped);

            let distinct: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT correlation_id::text FROM audit_log \
                 WHERE resource_id = ANY($1) AND action = 'SCAN_REAPED'",
            )
            .bind(&stuck_ids)
            .fetch_all(&pool)
            .await
            .expect("read sweep correlation ids");
            assert_eq!(
                distinct.len(),
                1,
                "all audit rows from one sweep must share one correlation ID \
                 (#2414); got {distinct:?}"
            );

            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = ANY($1)")
                .bind(&stuck_ids)
                .execute(&pool)
                .await;
            cleanup_repo(&pool, repo_id).await;
        }

        // ===================================================================
        // #1470: not-applicable terminal status.
        // ===================================================================

        /// `mark_not_applicable` transitions a pre-allocated (Reuse-path) row
        /// to the dedicated `not_applicable` terminal status -- NOT `failed` --
        /// and records the reason in `error_message` for display. This is the
        /// regression test for "a scanner that does not apply no longer shows
        /// as failed."
        #[tokio::test]
        async fn mark_not_applicable_persists_not_applicable_status() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, _) = insert_test_artifact(&pool, repo_id, "na-reuse").await;

            // Pre-allocated `running` row, as the trigger handler would create.
            let prepared = svc
                .create_scan_result(aid, repo_id, "image")
                .await
                .expect("create pre-allocated scan");

            let reason = "Scanner ImageScanner does not apply to this artifact format";
            svc.mark_not_applicable(prepared.id, reason, chrono::Utc::now())
                .await
                .expect("mark not applicable");

            let row = svc.get_scan(prepared.id).await.expect("get scan");
            assert_eq!(
                row.status, "not_applicable",
                "not-applicable scan must persist the dedicated status, not 'failed'"
            );
            assert_ne!(row.status, "failed");
            assert_eq!(row.error_message.as_deref(), Some(reason));
            assert!(
                row.completed_at.is_some(),
                "a not-applicable scan is terminal and must be completed"
            );
            assert_eq!(row.findings_count, 0);

            cleanup_repo(&pool, repo_id).await;
        }

        /// `create_not_applicable_scan` is the InsertFresh-path counterpart:
        /// the auto-scan-on-upload flow has no pre-allocated row, so this
        /// INSERTs a terminal `not_applicable` row directly. Previously the
        /// scanner wrote nothing and the artifact classified as NeverScanned
        /// (falsely blocked under block_unscanned). The row must be terminal,
        /// benign (no findings), and serialize the status verbatim.
        #[tokio::test]
        async fn create_not_applicable_scan_inserts_terminal_row() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = ScanResultService::new(pool.clone());
            let repo_id = insert_test_repo(&pool).await;
            let (aid, checksum) = insert_test_artifact(&pool, repo_id, "na-fresh").await;

            let reason = "Scanner Grype does not apply to this artifact format";
            let created = svc
                .create_not_applicable_scan(aid, repo_id, "dependency", reason, Some(&checksum))
                .await
                .expect("create not-applicable scan");

            assert_eq!(created.status, "not_applicable");
            assert_eq!(created.artifact_id, aid);
            assert_eq!(created.error_message.as_deref(), Some(reason));
            assert!(created.completed_at.is_some());
            assert_eq!(created.findings_count, 0);
            assert!(!created.is_reused);

            cleanup_repo(&pool, repo_id).await;
        }
    }
}
