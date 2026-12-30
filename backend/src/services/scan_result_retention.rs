//! Retention for superseded scan results (#7233).
//!
//! Every scan writes a `scan_results` row and its `scan_findings` (a dedup
//! reuse copies the source's findings), and before this nothing ever deleted
//! either: on an install scanning every CI push, most of `scan_findings` was
//! findings of scans a newer scan of the same artifact had replaced.
//!
//! A pass deletes a scan result only when all of these hold:
//!
//! * it is older than the retention period;
//! * it is finished (`completed`, `failed` or `not_applicable`), so a queued or
//!   running scan and its placeholder row are never touched;
//! * it is not an `external` submission: those never supersede one another
//!   (one vendor's cannot be told from another's rescan), so every one counts;
//! * a complete scan of the same artifact and scan type is newer, of the same
//!   bytes when the row is a scan of the bytes the artifact holds now
//!   (GHSA-g5cx-gp8x-3whr: the gates read the scans of those bytes only, so
//!   bytes written back keep the scan they had), and the row is outside what
//!   both readers of "the current scans" use:
//!   the download gate's window (`artifact_current_scan_ids`, migration 316:
//!   the latest complete scan and every row created after it), the counts'
//!   `latest_scans` (`open_findings`: the latest completed scan) and the
//!   policy's latest row per scan type (`scan_state::LATEST_PER_SCAN_TYPE_SQL`),
//!   both ordered by `completed_at DESC NULLS LAST, created_at DESC`. The row
//!   is created before that baseline and ranks below it in that order, so it
//!   is in none of them.
//!
//! Its findings and package inventory go with it (`ON DELETE CASCADE`), and a
//! dedup copy or `cve_history` entry that names it keeps its own data and loses
//! only the link (`ON DELETE SET NULL`, indexed by migrations 484 and 485 so
//! each delete does not scan those tables).
//!
//! What the period costs: an artifact's CVE timeline (`first_detected_at`, and
//! CVEs a later scan no longer reports, shown as fixed) is built from every
//! scan on record, so detections only in scans past the period drop out of it.
//! Scores, dashboards, the download gate and policy evaluation read only the
//! current scans and do not change.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// Environment variable holding the retention period in days. Unset or not a
/// number keeps [`DEFAULT_SCAN_RESULT_RETENTION_DAYS`]; zero or negative keeps
/// every scan result (the job does not run).
pub const SCAN_RESULT_RETENTION_DAYS_ENV: &str = "SCAN_RESULT_RETENTION_DAYS";
/// The retention period used when none is configured.
pub const DEFAULT_SCAN_RESULT_RETENTION_DAYS: i32 = 365;
/// The longest period accepted; a larger value is lowered to it, keeping
/// `NOW() - make_interval(days => n)` inside the timestamp range.
pub const MAX_SCAN_RESULT_RETENTION_DAYS: i32 = 365_000;
/// Scheduler lease name; one replica runs a pass at a time.
pub const SCAN_RESULT_RETENTION_LEASE_NAME: &str = "scan_result_retention";
/// Lease TTL, renewed for as long as a pass runs.
pub const SCAN_RESULT_RETENTION_LEASE_TTL_SECS: f64 = 600.0;
/// Interval between passes.
pub const SCAN_RESULT_RETENTION_INTERVAL: Duration = Duration::from_secs(3600);
/// Scan results deleted per statement. Each takes its findings and packages
/// with it, so this is far below the row-only prunes' batch.
pub const SCAN_RESULT_RETENTION_BATCH_SIZE: i64 = 200;
/// Batches one pass deletes at most; the rest of a backlog waits for the next
/// pass, so the first passes after an upgrade spread their deletes (WAL,
/// vacuum, replica lag) over hours instead of one burst.
pub const SCAN_RESULT_RETENTION_MAX_BATCHES_PER_PASS: u32 = 50;

/// The retention period an environment value configures: `Some(days)` for a
/// positive number (at most [`MAX_SCAN_RESULT_RETENTION_DAYS`]), `None`
/// (keep everything) for zero or a negative number, and the default when the
/// value is unset or not a number.
pub fn scan_result_retention_days_from_value(value: Option<&str>) -> Option<i32> {
    match value.map(|v| v.trim().parse::<i64>()) {
        Some(Ok(days)) if days <= 0 => None,
        Some(Ok(days)) => Some(days.min(i64::from(MAX_SCAN_RESULT_RETENTION_DAYS)) as i32),
        _ => Some(DEFAULT_SCAN_RESULT_RETENTION_DAYS),
    }
}

/// The configured retention period (`None`: keep everything).
pub fn scan_result_retention_days_from_env() -> Option<i32> {
    scan_result_retention_days_from_value(
        std::env::var(SCAN_RESULT_RETENTION_DAYS_ENV)
            .ok()
            .as_deref(),
    )
}

/// One batch: delete up to `$2` superseded scan results older than `$1` days
/// whose `(created_at, id)` is after the cursor (`$3`, `$4`), oldest first.
/// The cursor lets a pass walk the old rows once: rows that are old but still
/// current (an artifact never rescanned) are read once per pass, not once per
/// batch. `RETURNING` gives the cursor for the next batch.
pub(crate) const PRUNE_SUPERSEDED_BATCH_SQL: &str = r#"
WITH doomed AS (
    SELECT sr.id
    FROM scan_results sr
    LEFT JOIN artifacts a ON a.id = sr.artifact_id
    CROSS JOIN LATERAL (
        SELECT b.id, b.created_at, b.completed_at
        FROM scan_results b
        WHERE b.artifact_id = sr.artifact_id
          AND b.scan_type = sr.scan_type
          AND b.status = 'completed'
          AND COALESCE(b.scan_completeness, 'complete') = 'complete'
          -- A scan of the bytes the row holds now is superseded only by a
          -- newer scan of those bytes, the window the gates read
          -- (`artifact_scan_ids_for`, GHSA-g5cx-gp8x-3whr): bytes written
          -- back after other bytes keep their own scan.
          AND (LOWER(sr.checksum_sha256) IS DISTINCT FROM LOWER(a.checksum_sha256)
               OR LOWER(b.checksum_sha256) = LOWER(sr.checksum_sha256))
        ORDER BY b.completed_at DESC NULLS LAST, b.created_at DESC
        LIMIT 1
    ) base
    WHERE sr.created_at < NOW() - make_interval(days => $1)
      AND (sr.created_at, sr.id) > ($3, $4)
      AND sr.status IN ('completed', 'failed', 'not_applicable')
      AND sr.scan_type <> 'external'
      AND sr.id <> base.id
      -- Outside the download gate's window: created before its baseline.
      AND sr.created_at < base.created_at
      -- Not the latest row of its scan type in any window ordered by
      -- completed_at DESC NULLS LAST, created_at DESC (the counts'
      -- latest_scans, scan_state's LATEST_PER_SCAN_TYPE_SQL): the baseline
      -- is in every such window and ranks above it.
      AND (sr.completed_at IS NULL
           OR (base.completed_at IS NOT NULL
               AND (base.completed_at, base.created_at) > (sr.completed_at, sr.created_at)))
    ORDER BY sr.created_at, sr.id
    LIMIT $2
)
DELETE FROM scan_results d
USING doomed
WHERE d.id = doomed.id
RETURNING d.created_at, d.id
"#;

/// Delete superseded scan results older than `keep_days` days (see the module
/// docs), in batches of `batch_size`, until none are left, the per-pass cap is
/// reached, or `lost` is cancelled. Returns the scan results deleted.
pub async fn prune_superseded_scan_results(
    db: &PgPool,
    keep_days: i32,
    batch_size: i64,
    lost: Option<&CancellationToken>,
) -> Result<u64> {
    let batch_size = batch_size.max(1);
    let mut deleted = 0u64;
    // Before any scan: chrono's MIN_UTC is outside PostgreSQL's range.
    let mut cursor: (DateTime<Utc>, Uuid) = (DateTime::<Utc>::UNIX_EPOCH, Uuid::nil());
    for _ in 0..SCAN_RESULT_RETENTION_MAX_BATCHES_PER_PASS {
        if lost.is_some_and(|t| t.is_cancelled()) {
            break;
        }
        let rows: Vec<(DateTime<Utc>, Uuid)> =
            sqlx::query_as(sqlx::AssertSqlSafe(PRUNE_SUPERSEDED_BATCH_SQL))
                .bind(keep_days)
                .bind(batch_size)
                .bind(cursor.0)
                .bind(cursor.1)
                .fetch_all(db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        deleted += rows.len() as u64;
        if let Some(last) = rows.iter().max() {
            cursor = *last;
        }
        if (rows.len() as i64) < batch_size {
            break;
        }
    }
    Ok(deleted)
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_days_default_off_switch_and_bounds() {
        assert_eq!(scan_result_retention_days_from_value(None), Some(365));
        assert_eq!(
            scan_result_retention_days_from_value(Some("soon")),
            Some(365)
        );
        assert_eq!(scan_result_retention_days_from_value(Some("0")), None);
        assert_eq!(scan_result_retention_days_from_value(Some("-3")), None);
        assert_eq!(
            scan_result_retention_days_from_value(Some(" 30 ")),
            Some(30)
        );
        assert_eq!(
            scan_result_retention_days_from_value(Some("99999999999")),
            Some(MAX_SCAN_RESULT_RETENTION_DAYS)
        );
    }

    #[test]
    fn prune_never_touches_running_or_external_scans() {
        let sql = PRUNE_SUPERSEDED_BATCH_SQL;
        assert!(sql.contains("sr.status IN ('completed', 'failed', 'not_applicable')"));
        assert!(sql.contains("sr.scan_type <> 'external'"));
        // The baseline is the download gate's: latest complete scan by
        // completed_at, then created_at.
        assert!(sql.contains("COALESCE(b.scan_completeness, 'complete') = 'complete'"));
        assert!(sql.contains("ORDER BY b.completed_at DESC NULLS LAST, b.created_at DESC"));
        assert!(sql.contains("sr.created_at < base.created_at"));
        // GHSA-g5cx-gp8x-3whr: the current bytes' baseline is their own.
        assert!(sql.contains("OR LOWER(b.checksum_sha256) = LOWER(sr.checksum_sha256)"));
    }

    // -------------------------------------------------------------------
    // Against a live database
    // -------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;

    /// A prune pass is global, so the database tests below take turns: one
    /// test's pass would otherwise delete another's fixture mid-test. nextest
    /// runs each test in its own process, so this is a session advisory lock
    /// on a connection of its own, released when the connection closes
    /// (including on panic).
    async fn serial(pool: &PgPool) -> sqlx::PgConnection {
        let mut conn = pool.acquire().await.expect("connection").detach();
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(0x5352_7233_i64)
            .execute(&mut conn)
            .await
            .expect("retention test lock");
        conn
    }

    struct Fixture {
        pool: PgPool,
        repo_id: Uuid,
        artifact_id: Uuid,
    }

    impl Fixture {
        async fn new(pool: PgPool) -> Self {
            let (repo_id, _, dir) = tdh::create_repo(&pool, "local", "docker").await;
            let _ = std::fs::remove_dir_all(dir);
            let artifact_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, path, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $3, 'img', 1, $4, 'application/octet-stream', $3)",
            )
            .bind(artifact_id)
            .bind(repo_id)
            .bind(format!("retention/{artifact_id}"))
            .bind(format!("{:064x}", artifact_id.as_u128()))
            .execute(&pool)
            .await
            .expect("insert artifact");
            Self {
                pool,
                repo_id,
                artifact_id,
            }
        }

        /// A scan created `days_ago` days ago (far older than any other
        /// test's rows, so the pass with a 10-year period sees only ours),
        /// completed one hour later, with one finding.
        async fn scan(
            &self,
            scan_type: &str,
            status: &str,
            completeness: &str,
            days_ago: i32,
        ) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                 scan_completeness, created_at, completed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, \
                         NOW() - make_interval(days => $7), \
                         CASE WHEN $5 = 'completed' \
                              THEN NOW() - make_interval(days => $7) + interval '1 hour' END)",
            )
            .bind(id)
            .bind(self.artifact_id)
            .bind(self.repo_id)
            .bind(scan_type)
            .bind(status)
            .bind(completeness)
            .bind(days_ago)
            .execute(&self.pool)
            .await
            .expect("insert scan");
            sqlx::query(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id) \
                 VALUES ($1, $2, 'high', 'f', 'CVE-2026-7233')",
            )
            .bind(id)
            .bind(self.artifact_id)
            .execute(&self.pool)
            .await
            .expect("insert finding");
            id
        }

        async fn left(&self) -> Vec<Uuid> {
            sqlx::query_scalar(
                "SELECT id FROM scan_results WHERE artifact_id = $1 ORDER BY created_at",
            )
            .bind(self.artifact_id)
            .fetch_all(&self.pool)
            .await
            .expect("scans left")
        }

        async fn findings_left(&self) -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM scan_findings WHERE artifact_id = $1")
                .bind(self.artifact_id)
                .fetch_one(&self.pool)
                .await
                .expect("findings left")
        }

        async fn cleanup(self) {
            let _ = sqlx::query("DELETE FROM scan_results WHERE artifact_id = $1")
                .bind(self.artifact_id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM artifacts WHERE id = $1")
                .bind(self.artifact_id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(self.repo_id)
                .execute(&self.pool)
                .await;
        }
    }

    /// A pass deletes the scans a newer complete scan replaced, with their
    /// findings, and keeps every scan the download gate or the counts still
    /// read: the baseline, a partial scan after it, a running scan, external
    /// submissions, and a scan type with no complete scan at all.
    #[tokio::test]
    async fn prune_deletes_superseded_scans_and_keeps_current_ones() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = serial(&pool).await;
        let f = Fixture::new(pool.clone()).await;
        // image: two superseded scans (one failed), the baseline, and a
        // partial rescan after it, which the gate still grades.
        let old1 = f.scan("image", "completed", "complete", 5000).await;
        let old2 = f.scan("image", "failed", "complete", 4900).await;
        let base = f.scan("image", "completed", "complete", 4800).await;
        let partial = f.scan("image", "completed", "partial", 4700).await;
        // A failed scan created before the baseline but finished after it is
        // the policy's latest row for the scan type (block_on_fail reads it).
        let late_fail = f.scan("image", "failed", "complete", 4850).await;
        sqlx::query(
            "UPDATE scan_results SET completed_at = NOW() - make_interval(days => 4750) \
             WHERE id = $1",
        )
        .bind(late_fail)
        .execute(&pool)
        .await
        .expect("finish late");
        // A failed scan created after the baseline is in the download gate's
        // window (every row after the baseline counts).
        let after_base = f.scan("image", "failed", "complete", 4790).await;
        // A queued scan older than the baseline is left for the queue.
        let running = f.scan("image", "running", "complete", 4950).await;
        // external: never superseded.
        let ext1 = f.scan("external", "completed", "complete", 5000).await;
        let ext2 = f.scan("external", "completed", "complete", 4800).await;
        // dependency: only partial scans, so no baseline and nothing goes.
        let dep1 = f.scan("dependency", "completed", "partial", 5000).await;
        let dep2 = f.scan("dependency", "completed", "partial", 4800).await;

        let deleted = prune_superseded_scan_results(&pool, 3650, 1, None)
            .await
            .expect("prune");
        let left = f.left().await;
        let findings = f.findings_left().await;
        f.cleanup().await;

        assert_eq!(deleted, 2, "the two superseded image scans");
        assert!(!left.contains(&old1) && !left.contains(&old2));
        for kept in [
            base, partial, late_fail, after_base, running, ext1, ext2, dep1, dep2,
        ] {
            assert!(left.contains(&kept), "{kept} must be kept");
        }
        assert_eq!(findings, 9, "the deleted scans' findings go with them");
    }

    /// GHSA-g5cx-gp8x-3whr: bytes X were scanned (a finding), overwritten by
    /// C (scanned clean) and written back. The same-artifact dedup writes no
    /// new row for X, so X's old scan is its only one, and it must survive a
    /// pass even though C's scan is newer: otherwise X reads as never
    /// scanned and a `max_severity` policy lets it through with its finding.
    /// The control: while the row holds C, X's scan is superseded and goes.
    #[tokio::test]
    async fn prune_keeps_the_baseline_of_bytes_written_back() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = serial(&pool).await;
        let back = Fixture::new(pool.clone()).await;
        let moved_on = Fixture::new(pool.clone()).await;
        let other = format!("{:064x}", Uuid::new_v4().as_u128());
        let mut ids = Vec::new();
        for f in [&back, &moved_on] {
            let x = f.scan("image", "completed", "complete", 5000).await;
            let c = f.scan("image", "completed", "complete", 4900).await;
            // X's scan names X's bytes (the artifact's checksum now).
            sqlx::query(
                "UPDATE scan_results sr SET checksum_sha256 = a.checksum_sha256 \
                 FROM artifacts a WHERE sr.id = $1 AND a.id = sr.artifact_id",
            )
            .bind(x)
            .execute(&pool)
            .await
            .expect("stamp X");
            // C's scan is clean and names C's bytes.
            sqlx::query(
                "UPDATE scan_results SET checksum_sha256 = $2, findings_count = 0 WHERE id = $1",
            )
            .bind(c)
            .bind(&other)
            .execute(&pool)
            .await
            .expect("stamp C");
            sqlx::query("DELETE FROM scan_findings WHERE scan_result_id = $1")
                .bind(c)
                .execute(&pool)
                .await
                .expect("C is clean");
            ids.push((x, c));
        }
        // `moved_on` still holds C; `back` holds X again.
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(moved_on.artifact_id)
            .bind(&other)
            .execute(&pool)
            .await
            .expect("moved_on holds C");
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'high', false, false, true)",
        )
        .bind(format!("retention-back-{}", back.repo_id))
        .bind(back.repo_id)
        .execute(&pool)
        .await
        .expect("policy");

        prune_superseded_scan_results(&pool, 3650, 100, None)
            .await
            .expect("prune");
        let back_left = back.left().await;
        let moved_on_left = moved_on.left().await;
        let x_allowed = crate::services::policy_service::PolicyService::new(pool.clone())
            .evaluate_artifact(back.artifact_id, back.repo_id)
            .await
            .expect("evaluate X")
            .allowed;
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(back.repo_id)
            .execute(&pool)
            .await;
        back.cleanup().await;
        moved_on.cleanup().await;

        let ((back_x, back_c), (moved_x, moved_c)) = (ids[0], ids[1]);
        eprintln!(
            "after the pass: written back kept X = {}, C = {}; X allowed = {x_allowed}; \
             moved on kept X = {}, C = {}",
            back_left.contains(&back_x),
            back_left.contains(&back_c),
            moved_on_left.contains(&moved_x),
            moved_on_left.contains(&moved_c)
        );
        assert!(
            !moved_on_left.contains(&moved_x) && moved_on_left.contains(&moved_c),
            "control: a scan of bytes the row no longer holds is superseded: {moved_on_left:?}"
        );
        let mut failures = Vec::new();
        if !(back_left.contains(&back_x) && back_left.contains(&back_c)) {
            failures.push(format!(
                "the scan of the bytes written back was deleted: {back_left:?}"
            ));
        }
        if x_allowed {
            failures.push("X is served with its finding after the pass".to_string());
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// Nothing younger than the period is deleted, superseded or not.
    #[tokio::test]
    async fn prune_keeps_scans_inside_the_retention_period() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = serial(&pool).await;
        let f = Fixture::new(pool.clone()).await;
        let old = f.scan("image", "completed", "complete", 3000).await;
        let base = f.scan("image", "completed", "complete", 2900).await;
        let deleted = prune_superseded_scan_results(&pool, 3650, 100, None)
            .await
            .expect("prune");
        let left = f.left().await;
        f.cleanup().await;
        assert_eq!(deleted, 0);
        assert_eq!(left, vec![old, base]);
    }

    /// A dedup copy of a pruned scan keeps its own findings and loses only
    /// the link to its source.
    #[tokio::test]
    async fn prune_keeps_a_dedup_copy_of_a_pruned_source() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = serial(&pool).await;
        let source = Fixture::new(pool.clone()).await;
        let copy = Fixture::new(pool.clone()).await;
        let old = source.scan("image", "completed", "complete", 5000).await;
        let _base = source.scan("image", "completed", "complete", 4800).await;
        let reused = copy.scan("image", "completed", "complete", 4900).await;
        sqlx::query("UPDATE scan_results SET source_scan_id = $1, is_reused = true WHERE id = $2")
            .bind(old)
            .bind(reused)
            .execute(&pool)
            .await
            .expect("link copy");
        let deleted = prune_superseded_scan_results(&pool, 3650, 100, None)
            .await
            .expect("prune");
        let link: Option<Uuid> =
            sqlx::query_scalar("SELECT source_scan_id FROM scan_results WHERE id = $1")
                .bind(reused)
                .fetch_one(&pool)
                .await
                .expect("copy row");
        let copy_findings = copy.findings_left().await;
        source.cleanup().await;
        copy.cleanup().await;
        assert_eq!(deleted, 1);
        assert_eq!(link, None);
        assert_eq!(copy_findings, 1);
    }
}
