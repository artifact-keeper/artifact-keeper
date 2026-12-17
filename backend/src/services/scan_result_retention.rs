//! Retention for superseded scan results (#7233).
//!
//! Every scan writes a `scan_results` row and its `scan_findings` (a dedup
//! reuse copies the source's findings), and before this nothing ever deleted
//! either: on an install scanning every CI push, most of `scan_findings` was
//! findings of scans a newer scan of the same artifact had replaced.
//!
//! On 1.11.x the job is opt-in: unset, zero or negative keeps every scan
//! result. The post-scan policy gate on this line asks whether the artifact
//! has any unacknowledged finding in ANY scan on record, superseded ones
//! included, so pruning old scans can let an artifact through that a finding
//! only an old scan reported still blocks today. Later lines grade only the
//! current scans (#5153); 1.14 runs the job by default.
//!
//! A pass deletes a scan result only when all of these hold:
//!
//! * it is older than the retention period;
//! * it is finished (`completed`, `failed` or `not_applicable`), so a queued or
//!   running scan and its placeholder row are never touched;
//! * it is not an `external` submission: one vendor's cannot be told from
//!   another's rescan, so none supersedes another;
//! * no dedup copy names it as its source: on this line that foreign key has
//!   no `ON DELETE` action, so deleting a source would fail;
//! * a complete scan of the same artifact and scan type is newer, the row was
//!   created before it, and the row ranks below it in the
//!   `completed_at DESC NULLS LAST, created_at DESC` order that the counts'
//!   `latest_scans` (`open_findings`) and the policy's latest row per scan
//!   type (`scan_state::LATEST_PER_SCAN_TYPE_SQL`) use, so it is in neither.
//!
//! Its findings and package inventory go with it (`ON DELETE CASCADE`), and a
//! `cve_history` entry that names it keeps its content and loses only the link
//! (`ON DELETE SET NULL`). Migrations 484 and 485 index both referencing
//! columns so each delete does not scan those tables.
//!
//! What the period costs: an artifact's CVE timeline is built from every scan
//! on record, so detections only in scans past the period drop out of it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// Environment variable holding the retention period in days. Opt-in on
/// 1.11.x: unset, not a number, zero or negative keeps every scan result (the
/// job does not run).
pub const SCAN_RESULT_RETENTION_DAYS_ENV: &str = "SCAN_RESULT_RETENTION_DAYS";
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
/// (keep everything) otherwise.
pub fn scan_result_retention_days_from_value(value: Option<&str>) -> Option<i32> {
    match value.map(|v| v.trim().parse::<i64>()) {
        Some(Ok(days)) if days > 0 => {
            Some(days.min(i64::from(MAX_SCAN_RESULT_RETENTION_DAYS)) as i32)
        }
        _ => None,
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
    CROSS JOIN LATERAL (
        SELECT b.id, b.created_at, b.completed_at
        FROM scan_results b
        WHERE b.artifact_id = sr.artifact_id
          AND b.scan_type = sr.scan_type
          AND b.status = 'completed'
          AND COALESCE(b.scan_completeness, 'complete') = 'complete'
        ORDER BY b.completed_at DESC NULLS LAST, b.created_at DESC
        LIMIT 1
    ) base
    WHERE sr.created_at < NOW() - make_interval(days => $1)
      AND (sr.created_at, sr.id) > ($3, $4)
      AND sr.status IN ('completed', 'failed', 'not_applicable')
      AND sr.scan_type <> 'external'
      AND NOT EXISTS (SELECT 1 FROM scan_results c WHERE c.source_scan_id = sr.id)
      AND sr.id <> base.id
      -- Created before the newest complete scan of its type.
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
        assert_eq!(scan_result_retention_days_from_value(None), None);
        assert_eq!(scan_result_retention_days_from_value(Some("soon")), None);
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
        assert!(sql.contains("c.source_scan_id = sr.id"));
        // The baseline is the download gate's: latest complete scan by
        // completed_at, then created_at.
        assert!(sql.contains("COALESCE(b.scan_completeness, 'complete') = 'complete'"));
        assert!(sql.contains("ORDER BY b.completed_at DESC NULLS LAST, b.created_at DESC"));
        assert!(sql.contains("sr.created_at < base.created_at"));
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

    /// A scan that a dedup copy names as its source is kept: the foreign key
    /// has no ON DELETE action on this line.
    #[tokio::test]
    async fn prune_keeps_the_source_of_a_dedup_copy() {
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
        let left = source.left().await;
        let _ = sqlx::query("DELETE FROM scan_results WHERE id = $1")
            .bind(reused)
            .execute(&pool)
            .await;
        copy.cleanup().await;
        source.cleanup().await;
        assert_eq!(deleted, 0);
        assert!(left.contains(&old));
    }
}
