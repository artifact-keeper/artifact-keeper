//! Storage analytics and reporting service.
//!
//! Provides time-series storage metrics, artifact aging reports,
//! per-repository breakdowns, and scheduled metric snapshots.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// Analytics service for storage and usage reporting.
pub struct AnalyticsService {
    db: PgPool,
}

/// A single day's storage metrics snapshot.
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct StorageSnapshot {
    pub snapshot_date: NaiveDate,
    pub total_repositories: i64,
    /// Rows in `artifacts` (for OCI repositories that is manifests only —
    /// layer/config blobs are content-addressed objects, not artifacts), the
    /// same deliberate decision as the dashboard's
    /// `SystemStats::total_artifacts` (#3134). Unlike the byte total, this
    /// count still includes legacy backfilled `proxy-cache/%` rows.
    pub total_artifacts: i64,
    /// All stored bytes at snapshot time, summed from
    /// `repository_usage_ledger` (`hosted_bytes + proxy_bytes + oci_bytes`) —
    /// the same source as the dashboard `total_storage_bytes` and quota
    /// admission (#3134/#3249), so the analytics series is consistent with
    /// both by construction. Includes OCI layer/config blob bytes
    /// (`oci_blobs`) and proxy-cached bytes (`proxy_cache_artifacts`);
    /// excludes legacy backfilled `proxy-cache/%` `artifacts` rows (their
    /// bytes are represented by the proxy-cache catalog instead). This is the
    /// LOGICAL figure: a blob cross-repo-mounted into N repositories counts
    /// once per repository, matching the per-repo storage column and quota.
    pub total_storage_bytes: i64,
    pub total_downloads: i64,
    /// People. Service accounts are not counted (#7603).
    pub total_users: i64,
    /// Proxy-cached objects at snapshot time (migration 210). They carry no
    /// `artifacts` row (#1280), so this is disjoint from `total_artifacts`.
    /// 0 for snapshots taken before migration 210 and on older payloads.
    #[serde(default)]
    pub proxy_artifact_count: i64,
    /// Bytes held by those objects — a *breakdown* of `total_storage_bytes`
    /// above, not a disjoint bucket: that total sums
    /// `repository_usage_ledger (hosted_bytes + proxy_bytes + oci_bytes)` and
    /// migration 182 defines `proxy_bytes` as exactly this sum, so the two
    /// must not be added. Same contract as the identically named
    /// `/admin/stats` field (#3134/#3249). (On `RepositoryStorageBreakdown`
    /// the same field name IS disjoint from that struct's `storage_bytes`,
    /// which is hosted-only.)
    #[serde(default)]
    pub proxy_storage_bytes: i64,
    /// Pull-through serves, recorded in `proxy_download_statistics` rather
    /// than `download_statistics`, so this is disjoint from `total_downloads`.
    #[serde(default)]
    pub proxy_download_count: i64,
}

/// Per-repository metrics snapshot.
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct RepositorySnapshot {
    pub repository_id: Uuid,
    pub repository_name: Option<String>,
    pub repository_key: Option<String>,
    pub snapshot_date: NaiveDate,
    pub artifact_count: i64,
    /// Stored bytes without the proxy cache, like
    /// `RepositoryStorageBreakdown::storage_bytes`. Snapshots of container
    /// repositories taken before #7602 counted each tag at its image size.
    pub storage_bytes: i64,
    pub download_count: i64,
}

/// Current per-repository storage breakdown.
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct RepositoryStorageBreakdown {
    pub repository_id: Uuid,
    pub repository_key: String,
    pub repository_name: String,
    pub format: String,
    /// Stored artifacts without the proxy cache. The manifests a Remote
    /// container repository caches also have `artifacts` rows; they count in
    /// `proxy_artifact_count` only (#7697).
    pub artifact_count: i64,
    /// Stored bytes without the proxy cache: `hosted_bytes + oci_bytes` of
    /// `repository_usage_ledger`, so that this and `proxy_storage_bytes` add up
    /// to the repository's share of the dashboard total. An image is counted by
    /// its stored layers, not once per tag (#7602).
    pub storage_bytes: i64,
    pub download_count: i64,
    /// The proxy-cache half of `artifact_count` / `storage_bytes`, read from
    /// `proxy_cache_artifacts` (those rows never appear in `artifacts`, #1280).
    /// Disjoint from the hosted figures above, which exclude the legacy
    /// backfilled `proxy-cache/%` `artifacts` rows the same way
    /// `repository_usage_ledger.hosted_bytes` does (migration 182) — unlike
    /// `StorageSnapshot::proxy_storage_bytes`, which is a breakdown of a total
    /// that already contains it. Defaults to 0 on older payloads.
    #[serde(default)]
    pub proxy_artifact_count: i64,
    #[serde(default)]
    pub proxy_storage_bytes: i64,
    /// Downloads served by this repository's remote pull-through proxy
    /// (`proxy_download_statistics`, #2537/#2704). Proxy-cached objects carry
    /// no `artifacts` row (#1280), so these serves are counted in a sibling
    /// table and were previously not readable through any API. Kept separate
    /// from `download_count` (hosted serves) so existing consumers are
    /// unaffected; defaults to 0 when deserializing older payloads.
    #[serde(default)]
    pub proxy_download_count: i64,
    pub last_upload_at: Option<DateTime<Utc>>,
}

/// Artifact aging report entry.
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct StaleArtifact {
    pub artifact_id: Uuid,
    pub repository_key: String,
    pub name: String,
    pub path: String,
    pub size_bytes: i64,
    pub created_at: DateTime<Utc>,
    pub last_downloaded_at: Option<DateTime<Utc>>,
    pub days_since_download: i64,
    pub download_count: i64,
}

/// Growth summary for a time range.
///
/// Computed from `storage_metrics` daily snapshots. **Accounting-basis note
/// (#3249):** snapshots taken before the #3134/#3249 fix summed
/// `artifacts.size_bytes` only, missing OCI layer/config blob bytes
/// (`oci_blobs`) and proxy-cached bytes (`proxy_cache_artifacts`) while
/// counting legacy backfilled `proxy-cache/%` rows. Those historical rows are
/// deliberately left as recorded — the source tables hold no history, so past
/// values cannot be recomputed, only fabricated. A growth series that spans
/// the fix date therefore shows a one-day upward step in
/// `storage_bytes_start/end` / `storage_growth_bytes` /
/// `storage_growth_percent` when the corrected accounting first lands; it is
/// a measurement correction, not real growth.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct GrowthSummary {
    /// Start of the requested range, or the date of the oldest snapshot in it
    /// when none is older: growth is then measured from that one (#7703).
    pub period_start: NaiveDate,
    pub period_end: NaiveDate,
    pub storage_bytes_start: i64,
    pub storage_bytes_end: i64,
    pub storage_growth_bytes: i64,
    pub storage_growth_percent: f64,
    pub artifacts_start: i64,
    pub artifacts_end: i64,
    pub artifacts_added: i64,
    pub downloads_in_period: i64,
}

/// Download trend data point.
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct DownloadTrend {
    pub date: NaiveDate,
    pub download_count: i64,
    /// Proxy-served (pull-through) downloads for the day, from the sibling
    /// `proxy_download_statistics` table (#2537/#2704). Additive: hosted
    /// serves stay in `download_count` unchanged; defaults to 0 when
    /// deserializing older payloads.
    #[serde(default)]
    pub proxy_download_count: i64,
}

impl AnalyticsService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// Capture a daily snapshot of system-wide metrics.
    /// Should be called once per day (via scheduled background task).
    pub async fn capture_daily_snapshot(&self) -> Result<StorageSnapshot> {
        let snapshot = sqlx::query_as::<_, StorageSnapshot>(
            r#"
            INSERT INTO storage_metrics (
                snapshot_date, total_repositories, total_artifacts,
                total_storage_bytes, total_downloads, total_users,
                proxy_artifact_count, proxy_storage_bytes, proxy_download_count
            )
            SELECT
                CURRENT_DATE,
                (SELECT COUNT(*) FROM repositories),
                (SELECT COUNT(*) FROM artifacts WHERE is_deleted = false),
                -- #3134/#3249: same source as `GET /api/v1/admin/stats`
                -- (`repository_usage_ledger`, trigger-maintained), so the
                -- snapshot trend does not diverge from the dashboard total
                -- by OCI blob and proxy-cached bytes.
                (SELECT COALESCE(SUM(hosted_bytes + proxy_bytes + oci_bytes), 0)
                 FROM repository_usage_ledger),
                (SELECT COUNT(*) FROM download_statistics),
                -- People only, as on the Users page (#7603).
                (SELECT COUNT(*) FROM users WHERE is_service_account = false),
                (SELECT COUNT(*) FROM proxy_cache_artifacts),
                (SELECT COALESCE(SUM(size_bytes), 0) FROM proxy_cache_artifacts),
                (SELECT COUNT(*) FROM proxy_download_statistics)
            ON CONFLICT (snapshot_date) DO UPDATE SET
                total_repositories = EXCLUDED.total_repositories,
                total_artifacts = EXCLUDED.total_artifacts,
                total_storage_bytes = EXCLUDED.total_storage_bytes,
                total_downloads = EXCLUDED.total_downloads,
                total_users = EXCLUDED.total_users,
                proxy_artifact_count = EXCLUDED.proxy_artifact_count,
                proxy_storage_bytes = EXCLUDED.proxy_storage_bytes,
                proxy_download_count = EXCLUDED.proxy_download_count
            RETURNING
                snapshot_date,
                total_repositories,
                total_artifacts,
                total_storage_bytes,
                total_downloads,
                total_users,
                proxy_artifact_count,
                proxy_storage_bytes,
                proxy_download_count
            "#,
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(snapshot)
    }

    /// Capture per-repository metrics for today.
    pub async fn capture_repository_snapshots(&self) -> Result<Vec<RepositorySnapshot>> {
        let snapshots = sqlx::query_as::<_, RepositorySnapshot>(
            r#"
            INSERT INTO repository_metrics (repository_id, snapshot_date, artifact_count, storage_bytes, download_count)
            SELECT
                r.id,
                CURRENT_DATE,
                COUNT(a.id),
                -- The ledger, not `artifacts.size_bytes`: see
                -- `get_storage_breakdown` (#7602).
                COALESCE(l.hosted_bytes + l.oci_bytes, 0),
                (SELECT COUNT(*) FROM download_statistics ds
                 JOIN artifacts a2 ON a2.id = ds.artifact_id
                 WHERE a2.repository_id = r.id)
            FROM repositories r
            LEFT JOIN repository_usage_ledger l ON l.repository_id = r.id
            -- Without a Remote's cached manifests: see `get_storage_breakdown`.
            LEFT JOIN artifacts a ON a.repository_id = r.id AND a.is_deleted = false
                AND NOT (r.repo_type = 'remote' AND a.storage_key LIKE 'oci-manifests/%')
            GROUP BY r.id, l.hosted_bytes, l.oci_bytes
            ON CONFLICT (repository_id, snapshot_date) DO UPDATE SET
                artifact_count = EXCLUDED.artifact_count,
                storage_bytes = EXCLUDED.storage_bytes,
                download_count = EXCLUDED.download_count
            RETURNING
                repository_id,
                NULL::TEXT as repository_name,
                NULL::TEXT as repository_key,
                snapshot_date,
                artifact_count,
                storage_bytes,
                download_count
            "#,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(snapshots)
    }

    /// Get storage trend over a date range.
    pub async fn get_storage_trend(
        &self,
        from: NaiveDate,
        to: NaiveDate,
    ) -> Result<Vec<StorageSnapshot>> {
        let snapshots = sqlx::query_as::<_, StorageSnapshot>(
            r#"
            SELECT
                snapshot_date,
                total_repositories,
                total_artifacts,
                total_storage_bytes,
                total_downloads,
                total_users,
                proxy_artifact_count,
                proxy_storage_bytes,
                proxy_download_count
            FROM storage_metrics
            WHERE snapshot_date BETWEEN $1 AND $2
            ORDER BY snapshot_date ASC
            "#,
        )
        .bind(from)
        .bind(to)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(snapshots)
    }

    /// Get per-repository storage trend.
    pub async fn get_repository_trend(
        &self,
        repository_id: Uuid,
        from: NaiveDate,
        to: NaiveDate,
    ) -> Result<Vec<RepositorySnapshot>> {
        let snapshots = sqlx::query_as::<_, RepositorySnapshot>(
            r#"
            SELECT
                rm.repository_id,
                r.name as repository_name,
                r.key as repository_key,
                rm.snapshot_date,
                rm.artifact_count,
                rm.storage_bytes,
                rm.download_count
            FROM repository_metrics rm
            JOIN repositories r ON r.id = rm.repository_id
            WHERE rm.repository_id = $1
              AND rm.snapshot_date BETWEEN $2 AND $3
            ORDER BY rm.snapshot_date ASC
            "#,
        )
        .bind(repository_id)
        .bind(from)
        .bind(to)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(snapshots)
    }

    /// Get current per-repository storage breakdown.
    pub async fn get_storage_breakdown(&self) -> Result<Vec<RepositoryStorageBreakdown>> {
        let breakdown = sqlx::query_as::<_, RepositoryStorageBreakdown>(
            r#"
            SELECT
                r.id as repository_id,
                r.key as repository_key,
                r.name as repository_name,
                r.format::TEXT as format,
                COUNT(a.id) as artifact_count,
                COALESCE(l.hosted_bytes + l.oci_bytes, 0)::BIGINT as storage_bytes,
                (SELECT COUNT(*) FROM download_statistics ds
                 JOIN artifacts a2 ON a2.id = ds.artifact_id
                 WHERE a2.repository_id = r.id)::BIGINT as download_count,
                pc.artifact_count as proxy_artifact_count,
                pc.storage_bytes as proxy_storage_bytes,
                (SELECT COUNT(*) FROM proxy_download_statistics pds
                 WHERE pds.repository_id = r.id)::BIGINT as proxy_download_count,
                MAX(a.created_at) as last_upload_at
            FROM repositories r
            -- One indexed pass over the proxy catalog per repository, feeding
            -- both proxy columns and the ordering below. Above the `artifacts`
            -- join so it runs once per repository rather than once per
            -- (repository, artifact) pair.
            LEFT JOIN LATERAL (
                SELECT COUNT(*)::BIGINT as artifact_count,
                       COALESCE(SUM(p.size_bytes), 0)::BIGINT as storage_bytes
                FROM proxy_cache_artifacts p
                WHERE p.repository_id = r.id
            ) pc ON TRUE
            -- Bytes come from the ledger that quota and the dashboard total
            -- read. `artifacts.size_bytes` is no basis for them: the row of a
            -- container manifest carries the whole image size, once per tag,
            -- and the layers are in `oci_blobs` (#4483, #7602).
            LEFT JOIN repository_usage_ledger l ON l.repository_id = r.id
            -- Legacy backfilled `proxy-cache/%` rows describe objects the
            -- proxy catalog above already counts (#1280). So do the
            -- `oci-manifests/%` rows of a Remote, two per pulled tag; nobody
            -- uploaded them (#7697).
            LEFT JOIN artifacts a ON a.repository_id = r.id AND a.is_deleted = false
                AND a.storage_key NOT LIKE 'proxy-cache/%'
                AND NOT (r.repo_type = 'remote' AND a.storage_key LIKE 'oci-manifests/%')
            GROUP BY r.id, r.key, r.name, r.format, pc.artifact_count, pc.storage_bytes,
                l.hosted_bytes, l.oci_bytes
            -- Order by the total the UI shows: a remote repository holds all of
            -- its bytes in proxy_cache_artifacts and would otherwise sort last.
            ORDER BY COALESCE(l.hosted_bytes + l.oci_bytes, 0) + pc.storage_bytes DESC
            "#,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(breakdown)
    }

    /// Get stale artifacts that haven't been downloaded in N days.
    ///
    /// In a Remote repository the pulls through the proxy count as well
    /// (#7671): they are recorded only in `proxy_download_statistics`, by
    /// digest, or by the upstream path alone when the serve was not cached.
    /// The path rule is the one of the `no_downloads_days` lifecycle policy
    /// (#7673). Each lookup is indexed, and other repositories skip both.
    ///
    /// Every artifact larger than the last one listed is looked at, so that
    /// step reads only its newest pulls, and skips the lookup by path when a
    /// pull by digest already is recent. Only the listed ones are counted.
    pub async fn get_stale_artifacts(
        &self,
        days_threshold: i32,
        limit: i64,
    ) -> Result<Vec<StaleArtifact>> {
        let stale = sqlx::query_as::<_, StaleArtifact>(
            r#"
            SELECT
                a.id as artifact_id,
                r.key as repository_key,
                a.name,
                a.path,
                a.size_bytes,
                a.created_at,
                dl.last_download as last_downloaded_at,
                COALESCE(
                    EXTRACT(DAY FROM NOW() - dl.last_download)::BIGINT,
                    EXTRACT(DAY FROM NOW() - a.created_at)::BIGINT
                ) as days_since_download,
                dl_count.cnt as download_count
            FROM artifacts a
            JOIN repositories r ON r.id = a.repository_id
            LEFT JOIN LATERAL (
                SELECT MAX(u.downloaded_at) as last_download
                FROM (
                    (SELECT ds.downloaded_at
                     FROM download_statistics ds
                     WHERE ds.artifact_id = a.id
                     ORDER BY ds.downloaded_at DESC
                     LIMIT 1)
                    UNION ALL
                    (SELECT pd.downloaded_at
                     FROM proxy_download_statistics pd
                     WHERE r.repo_type = 'remote'
                       AND pd.repository_id = r.id
                       AND pd.checksum_sha256 = a.checksum_sha256::TEXT
                     ORDER BY pd.downloaded_at DESC
                     LIMIT 1)
                    UNION ALL
                    SELECT pd.downloaded_at
                    FROM proxy_download_statistics pd
                    WHERE r.repo_type = 'remote'
                      AND pd.repository_id = r.id
                      AND pd.checksum_sha256 IS NULL
                      AND pd.path IN (a.path, 'v2/library/' || substr(a.path, 4))
                      AND NOT EXISTS (
                          SELECT 1
                          FROM proxy_download_statistics recent
                          WHERE recent.repository_id = r.id
                            AND recent.checksum_sha256 = a.checksum_sha256::TEXT
                            AND recent.downloaded_at >= NOW() - make_interval(days => $1)
                      )
                ) u
            ) dl ON true
            LEFT JOIN LATERAL (
                SELECT COUNT(*) as cnt
                FROM (
                    SELECT 1
                    FROM download_statistics ds
                    WHERE ds.artifact_id = a.id
                    UNION ALL
                    SELECT 1
                    FROM proxy_download_statistics pd
                    WHERE r.repo_type = 'remote'
                      AND pd.repository_id = r.id
                      AND pd.checksum_sha256 = a.checksum_sha256::TEXT
                    UNION ALL
                    SELECT 1
                    FROM proxy_download_statistics pd
                    WHERE r.repo_type = 'remote'
                      AND pd.repository_id = r.id
                      AND pd.checksum_sha256 IS NULL
                      AND pd.path IN (a.path, 'v2/library/' || substr(a.path, 4))
                ) u
            ) dl_count ON true
            WHERE a.is_deleted = false
              AND (
                  dl.last_download IS NULL AND a.created_at < NOW() - make_interval(days => $1)
                  OR dl.last_download < NOW() - make_interval(days => $1)
              )
            ORDER BY a.size_bytes DESC
            LIMIT $2
            "#,
        )
        .bind(days_threshold)
        .bind(limit)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(stale)
    }

    /// Get growth summary for a date range.
    pub async fn get_growth_summary(
        &self,
        from: NaiveDate,
        to: NaiveDate,
    ) -> Result<GrowthSummary> {
        let start = sqlx::query_as::<_, StorageSnapshot>(
            r#"
            SELECT snapshot_date, total_repositories, total_artifacts,
                   total_storage_bytes, total_downloads, total_users,
                   proxy_artifact_count, proxy_storage_bytes, proxy_download_count
            FROM storage_metrics
            WHERE snapshot_date <= $1
            ORDER BY snapshot_date DESC
            LIMIT 1
            "#,
        )
        .bind(from)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // #7703: an installation younger than the range has no snapshot that
        // old. A missing measurement is not zero bytes, so compare with the
        // oldest snapshot there is and report its date.
        let (start, period_start) = match start {
            Some(start) => (Some(start), from),
            None => {
                let oldest = sqlx::query_as::<_, StorageSnapshot>(
                    r#"
                    SELECT snapshot_date, total_repositories, total_artifacts,
                           total_storage_bytes, total_downloads, total_users,
                           proxy_artifact_count, proxy_storage_bytes, proxy_download_count
                    FROM storage_metrics
                    WHERE snapshot_date <= $1
                    ORDER BY snapshot_date ASC
                    LIMIT 1
                    "#,
                )
                .bind(to)
                .fetch_optional(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                let date = oldest.as_ref().map_or(from, |s| s.snapshot_date);
                (oldest, date)
            }
        };

        let end = sqlx::query_as::<_, StorageSnapshot>(
            r#"
            SELECT snapshot_date, total_repositories, total_artifacts,
                   total_storage_bytes, total_downloads, total_users,
                   proxy_artifact_count, proxy_storage_bytes, proxy_download_count
            FROM storage_metrics
            WHERE snapshot_date <= $1
            ORDER BY snapshot_date DESC
            LIMIT 1
            "#,
        )
        .bind(to)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let (start_bytes, start_artifacts) = start
            .as_ref()
            .map(|s| (s.total_storage_bytes, s.total_artifacts))
            .unwrap_or((0, 0));
        let (end_bytes, end_artifacts, end_downloads) = end
            .as_ref()
            .map(|s| (s.total_storage_bytes, s.total_artifacts, s.total_downloads))
            .unwrap_or((0, 0, 0));

        let growth_bytes = end_bytes - start_bytes;
        let growth_percent = if start_bytes > 0 {
            (growth_bytes as f64 / start_bytes as f64) * 100.0
        } else if end_bytes > 0 {
            100.0
        } else {
            0.0
        };

        Ok(GrowthSummary {
            period_start,
            period_end: to,
            storage_bytes_start: start_bytes,
            storage_bytes_end: end_bytes,
            storage_growth_bytes: growth_bytes,
            storage_growth_percent: growth_percent,
            artifacts_start: start_artifacts,
            artifacts_end: end_artifacts,
            artifacts_added: end_artifacts - start_artifacts,
            downloads_in_period: end_downloads - start.map(|s| s.total_downloads).unwrap_or(0),
        })
    }

    /// Get download trends (daily counts) for a date range.
    ///
    /// Hosted serves (`download_statistics`) and proxy pull-through serves
    /// (`proxy_download_statistics`, #2537/#2704) are UNIONed by day — the
    /// union `proxy_catalog::download_count_by_repo`'s docs anticipated —
    /// and reported as separate fields so existing consumers of
    /// `download_count` see unchanged values.
    pub async fn get_download_trends(
        &self,
        from: NaiveDate,
        to: NaiveDate,
    ) -> Result<Vec<DownloadTrend>> {
        let trends = sqlx::query_as::<_, DownloadTrend>(
            r#"
            SELECT
                u.date as date,
                COALESCE(SUM(u.hosted), 0)::BIGINT as download_count,
                COALESCE(SUM(u.proxied), 0)::BIGINT as proxy_download_count
            FROM (
                SELECT downloaded_at::DATE as date, 1 as hosted, 0 as proxied
                FROM download_statistics
                WHERE downloaded_at::DATE BETWEEN $1 AND $2
                UNION ALL
                SELECT downloaded_at::DATE as date, 0 as hosted, 1 as proxied
                FROM proxy_download_statistics
                WHERE downloaded_at::DATE BETWEEN $1 AND $2
            ) u
            GROUP BY u.date
            ORDER BY u.date ASC
            "#,
        )
        .bind(from)
        .bind(to)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(trends)
    }

    /// Delete daily metric snapshots (`storage_metrics`, then
    /// `repository_metrics`) dated more than `keep_days` days ago, oldest
    /// first, in batches of `batch_size` rows (one short statement each, so a
    /// large backlog never holds a long lock), until none are left or `lost`
    /// is cancelled. Returns the rows deleted (#6659).
    pub async fn cleanup_old_snapshots(
        &self,
        keep_days: i32,
        batch_size: i64,
        lost: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<u64> {
        // A batch of zero would delete nothing and stop at once.
        let batch_size = batch_size.max(1);
        // `id = ANY (ARRAY(...))` keeps each batch on the `snapshot_date`
        // index instead of a hash join against the whole table.
        const BATCHES: [&str; 2] = [
            "DELETE FROM storage_metrics WHERE id = ANY (ARRAY( \
                 SELECT id FROM storage_metrics \
                 WHERE snapshot_date < CURRENT_DATE - $1::int \
                 ORDER BY snapshot_date LIMIT $2))",
            "DELETE FROM repository_metrics WHERE id = ANY (ARRAY( \
                 SELECT id FROM repository_metrics \
                 WHERE snapshot_date < CURRENT_DATE - $1::int \
                 ORDER BY snapshot_date LIMIT $2))",
        ];
        let mut deleted = 0;
        for statement in BATCHES {
            while !lost.is_some_and(|t| t.is_cancelled()) {
                let batch = sqlx::query(statement)
                    .bind(keep_days)
                    .bind(batch_size)
                    .execute(&self.db)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?
                    .rows_affected();
                deleted += batch;
                if batch < batch_size as u64 {
                    break;
                }
            }
        }
        Ok(deleted)
    }
}

/// Environment variable holding the retention period, in days, of the daily
/// metric snapshots behind the analytics trend views (#6659). Unset keeps
/// [`DEFAULT_METRICS_SNAPSHOT_RETENTION_DAYS`]; zero, negative or not a
/// number keeps every snapshot.
pub const METRICS_SNAPSHOT_RETENTION_DAYS_ENV: &str = "METRICS_SNAPSHOT_RETENTION_DAYS";
/// The retention period used when none is configured: a year of trend
/// history plus a margin.
pub const DEFAULT_METRICS_SNAPSHOT_RETENTION_DAYS: i32 = 400;
/// The longest period accepted; a larger value is lowered to it, keeping
/// `CURRENT_DATE - n` inside the date range.
pub const MAX_METRICS_SNAPSHOT_RETENTION_DAYS: i32 = 365_000;
/// Scheduler lease name; one replica runs a pass at a time.
pub const METRICS_SNAPSHOT_RETENTION_LEASE_NAME: &str = "metrics_snapshot_retention";
/// Lease TTL, renewed for as long as a pass runs.
pub const METRICS_SNAPSHOT_RETENTION_LEASE_TTL_SECS: f64 = 600.0;
/// Interval between passes: snapshots are daily.
pub const METRICS_SNAPSHOT_RETENTION_INTERVAL_SECS: u64 = 24 * 3600;
/// Rows deleted per statement.
pub const METRICS_SNAPSHOT_RETENTION_BATCH_SIZE: i64 = 5000;

/// The retention period an environment value configures: the default when
/// unset, `Some(days)` for a positive number (at most
/// [`MAX_METRICS_SNAPSHOT_RETENTION_DAYS`]), and `None` (keep everything) for
/// zero, a negative number or a value that is not a number. A destructive job
/// fails safe: a typo such as `off` or `400d` keeps every snapshot, with a
/// warning naming the value, rather than turning deletion on.
pub fn metrics_snapshot_retention_days_from_value(value: Option<&str>) -> Option<i32> {
    let Some(raw) = value else {
        return Some(DEFAULT_METRICS_SNAPSHOT_RETENTION_DAYS);
    };
    match raw.trim().parse::<i64>() {
        Ok(days) if days <= 0 => None,
        Ok(days) => Some(days.min(i64::from(MAX_METRICS_SNAPSHOT_RETENTION_DAYS)) as i32),
        Err(_) => {
            tracing::warn!(
                "{METRICS_SNAPSHOT_RETENTION_DAYS_ENV}='{raw}' is not a number of days; \
                 keeping every metric snapshot"
            );
            None
        }
    }
}

/// The configured snapshot retention period (`None`: keep everything).
pub fn metrics_snapshot_retention_days_from_env() -> Option<i32> {
    metrics_snapshot_retention_days_from_value(
        std::env::var(METRICS_SNAPSHOT_RETENTION_DAYS_ENV)
            .ok()
            .as_deref(),
    )
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    // -----------------------------------------------------------------------
    // StorageSnapshot
    // -----------------------------------------------------------------------

    #[test]
    fn test_storage_snapshot_serialization() {
        let snapshot = StorageSnapshot {
            snapshot_date: NaiveDate::from_ymd_opt(2024, 6, 15).unwrap(),
            total_repositories: 10,
            total_artifacts: 500,
            total_storage_bytes: 1_073_741_824,
            total_downloads: 5000,
            total_users: 25,
            proxy_artifact_count: 40,
            proxy_storage_bytes: 4096,
            proxy_download_count: 9,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(json["snapshot_date"], "2024-06-15");
        assert_eq!(json["total_repositories"], 10);
        assert_eq!(json["total_artifacts"], 500);
        assert_eq!(json["total_storage_bytes"], 1_073_741_824);
        assert_eq!(json["total_downloads"], 5000);
        assert_eq!(json["total_users"], 25);
        // Migration 210: the proxy halves are ADDITIVE siblings; the hosted
        // `total_*` figures above are unchanged.
        assert_eq!(json["proxy_artifact_count"], 40);
        assert_eq!(json["proxy_storage_bytes"], 4096);
        assert_eq!(json["proxy_download_count"], 9);
    }

    #[test]
    fn test_storage_snapshot_deserialization() {
        let json = r#"{
            "snapshot_date": "2024-06-15",
            "total_repositories": 10,
            "total_artifacts": 500,
            "total_storage_bytes": 1073741824,
            "total_downloads": 5000,
            "total_users": 25
        }"#;
        let snapshot: StorageSnapshot = serde_json::from_str(json).unwrap();
        assert_eq!(
            snapshot.snapshot_date,
            NaiveDate::from_ymd_opt(2024, 6, 15).unwrap()
        );
        assert_eq!(snapshot.total_repositories, 10);
        // Payload predating migration 210 — proxy halves default to 0.
        assert_eq!(snapshot.proxy_artifact_count, 0);
        assert_eq!(snapshot.proxy_storage_bytes, 0);
        assert_eq!(snapshot.proxy_download_count, 0);
    }

    #[test]
    fn test_storage_snapshot_zero_values() {
        let snapshot = StorageSnapshot {
            snapshot_date: NaiveDate::from_ymd_opt(2024, 1, 1).unwrap(),
            total_repositories: 0,
            total_artifacts: 0,
            total_storage_bytes: 0,
            total_downloads: 0,
            total_users: 0,
            proxy_artifact_count: 0,
            proxy_storage_bytes: 0,
            proxy_download_count: 0,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(json["total_storage_bytes"], 0);
    }

    // -----------------------------------------------------------------------
    // RepositorySnapshot
    // -----------------------------------------------------------------------

    #[test]
    fn test_repository_snapshot_serialization() {
        let snapshot = RepositorySnapshot {
            repository_id: Uuid::nil(),
            repository_name: Some("my-repo".to_string()),
            repository_key: Some("my-repo-key".to_string()),
            snapshot_date: NaiveDate::from_ymd_opt(2024, 6, 15).unwrap(),
            artifact_count: 100,
            storage_bytes: 536_870_912,
            download_count: 1000,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(json["repository_name"], "my-repo");
        assert_eq!(json["artifact_count"], 100);
    }

    #[test]
    fn test_repository_snapshot_optional_fields_null() {
        let snapshot = RepositorySnapshot {
            repository_id: Uuid::nil(),
            repository_name: None,
            repository_key: None,
            snapshot_date: NaiveDate::from_ymd_opt(2024, 1, 1).unwrap(),
            artifact_count: 0,
            storage_bytes: 0,
            download_count: 0,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert!(json["repository_name"].is_null());
        assert!(json["repository_key"].is_null());
    }

    // -----------------------------------------------------------------------
    // RepositoryStorageBreakdown
    // -----------------------------------------------------------------------

    #[test]
    fn test_repository_storage_breakdown_serialization() {
        let breakdown = RepositoryStorageBreakdown {
            repository_id: Uuid::nil(),
            repository_key: "maven-central".to_string(),
            repository_name: "Maven Central".to_string(),
            format: "maven".to_string(),
            artifact_count: 200,
            storage_bytes: 2_147_483_648,
            download_count: 10000,
            proxy_artifact_count: 30,
            proxy_storage_bytes: 1024,
            proxy_download_count: 7,
            last_upload_at: Some(Utc::now()),
        };
        let json = serde_json::to_value(&breakdown).unwrap();
        assert_eq!(json["repository_key"], "maven-central");
        assert_eq!(json["format"], "maven");
        assert_eq!(json["artifact_count"], 200);
        // #2704: the proxy figures are ADDITIVE sibling fields; the hosted
        // `artifact_count` / `storage_bytes` / `download_count` are unchanged.
        assert_eq!(json["proxy_artifact_count"], 30);
        assert_eq!(json["proxy_storage_bytes"], 1024);
        assert_eq!(json["proxy_download_count"], 7);
        assert_eq!(json["download_count"], 10000);
    }

    #[test]
    fn test_repository_storage_breakdown_no_uploads() {
        let breakdown = RepositoryStorageBreakdown {
            repository_id: Uuid::nil(),
            repository_key: "empty-repo".to_string(),
            repository_name: "Empty Repo".to_string(),
            format: "generic".to_string(),
            artifact_count: 0,
            storage_bytes: 0,
            download_count: 0,
            proxy_artifact_count: 0,
            proxy_storage_bytes: 0,
            proxy_download_count: 0,
            last_upload_at: None,
        };
        let json = serde_json::to_value(&breakdown).unwrap();
        assert!(json["last_upload_at"].is_null());
        assert_eq!(json["artifact_count"], 0);
    }

    // -----------------------------------------------------------------------
    // StaleArtifact
    // -----------------------------------------------------------------------

    #[test]
    fn test_stale_artifact_serialization() {
        let stale = StaleArtifact {
            artifact_id: Uuid::nil(),
            repository_key: "old-repo".to_string(),
            name: "old-lib-1.0.jar".to_string(),
            path: "com/example/old-lib/1.0/old-lib-1.0.jar".to_string(),
            size_bytes: 1_048_576,
            created_at: Utc::now(),
            last_downloaded_at: None,
            days_since_download: 365,
            download_count: 0,
        };
        let json = serde_json::to_value(&stale).unwrap();
        assert_eq!(json["name"], "old-lib-1.0.jar");
        assert_eq!(json["days_since_download"], 365);
        assert_eq!(json["download_count"], 0);
        assert!(json["last_downloaded_at"].is_null());
    }

    #[test]
    fn test_stale_artifact_with_last_download() {
        let stale = StaleArtifact {
            artifact_id: Uuid::nil(),
            repository_key: "repo".to_string(),
            name: "lib.jar".to_string(),
            path: "lib.jar".to_string(),
            size_bytes: 512,
            created_at: Utc::now(),
            last_downloaded_at: Some(Utc::now()),
            days_since_download: 90,
            download_count: 5,
        };
        let json = serde_json::to_value(&stale).unwrap();
        assert!(!json["last_downloaded_at"].is_null());
    }

    // -----------------------------------------------------------------------
    // GrowthSummary
    // -----------------------------------------------------------------------

    #[test]
    fn test_growth_summary_serialization() {
        let summary = GrowthSummary {
            period_start: NaiveDate::from_ymd_opt(2024, 1, 1).unwrap(),
            period_end: NaiveDate::from_ymd_opt(2024, 6, 30).unwrap(),
            storage_bytes_start: 1_000_000_000,
            storage_bytes_end: 2_000_000_000,
            storage_growth_bytes: 1_000_000_000,
            storage_growth_percent: 100.0,
            artifacts_start: 100,
            artifacts_end: 250,
            artifacts_added: 150,
            downloads_in_period: 5000,
        };
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["storage_growth_percent"], 100.0);
        assert_eq!(json["artifacts_added"], 150);
    }

    #[test]
    fn test_growth_summary_zero_growth() {
        let summary = GrowthSummary {
            period_start: NaiveDate::from_ymd_opt(2024, 1, 1).unwrap(),
            period_end: NaiveDate::from_ymd_opt(2024, 1, 31).unwrap(),
            storage_bytes_start: 1_000_000,
            storage_bytes_end: 1_000_000,
            storage_growth_bytes: 0,
            storage_growth_percent: 0.0,
            artifacts_start: 10,
            artifacts_end: 10,
            artifacts_added: 0,
            downloads_in_period: 50,
        };
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["storage_growth_bytes"], 0);
        assert_eq!(json["storage_growth_percent"], 0.0);
    }

    // -----------------------------------------------------------------------
    // Growth percent calculation logic (from get_growth_summary)
    // -----------------------------------------------------------------------

    #[test]
    fn test_growth_percent_calculation_normal() {
        let start_bytes: i64 = 1_000_000;
        let end_bytes: i64 = 1_500_000;
        let growth_bytes = end_bytes - start_bytes;
        let growth_percent = if start_bytes > 0 {
            (growth_bytes as f64 / start_bytes as f64) * 100.0
        } else if end_bytes > 0 {
            100.0
        } else {
            0.0
        };
        assert!((growth_percent - 50.0).abs() < 0.001);
    }

    #[test]
    fn test_growth_percent_calculation_from_zero() {
        let start_bytes: i64 = 0;
        let end_bytes: i64 = 1_000_000;
        let growth_bytes = end_bytes - start_bytes;
        let growth_percent = if start_bytes > 0 {
            (growth_bytes as f64 / start_bytes as f64) * 100.0
        } else if end_bytes > 0 {
            100.0
        } else {
            0.0
        };
        assert_eq!(growth_percent, 100.0);
    }

    #[test]
    fn test_growth_percent_calculation_both_zero() {
        let start_bytes: i64 = 0;
        let end_bytes: i64 = 0;
        let _growth_bytes = end_bytes - start_bytes;
        let growth_percent = if start_bytes > 0 {
            (0.0_f64 / start_bytes as f64) * 100.0
        } else if end_bytes > 0 {
            100.0
        } else {
            0.0
        };
        assert_eq!(growth_percent, 0.0);
    }

    #[test]
    fn test_growth_percent_calculation_shrinkage() {
        let start_bytes: i64 = 2_000_000;
        let end_bytes: i64 = 1_000_000;
        let growth_bytes = end_bytes - start_bytes;
        let growth_percent = if start_bytes > 0 {
            (growth_bytes as f64 / start_bytes as f64) * 100.0
        } else if end_bytes > 0 {
            100.0
        } else {
            0.0
        };
        assert!((growth_percent - (-50.0)).abs() < 0.001);
    }

    // -----------------------------------------------------------------------
    // DownloadTrend
    // -----------------------------------------------------------------------

    #[test]
    fn test_download_trend_serialization() {
        let trend = DownloadTrend {
            date: NaiveDate::from_ymd_opt(2024, 6, 15).unwrap(),
            download_count: 42,
            proxy_download_count: 3,
        };
        let json = serde_json::to_value(&trend).unwrap();
        assert_eq!(json["date"], "2024-06-15");
        assert_eq!(json["download_count"], 42);
        // #2704: proxy serves surface as a separate additive field.
        assert_eq!(json["proxy_download_count"], 3);
    }

    #[test]
    fn test_download_trend_deserialization() {
        let json = r#"{"date": "2024-06-15", "download_count": 100}"#;
        let trend: DownloadTrend = serde_json::from_str(json).unwrap();
        assert_eq!(trend.date, NaiveDate::from_ymd_opt(2024, 6, 15).unwrap());
        assert_eq!(trend.download_count, 100);
        // Additive-compat: an older payload without the field defaults to 0.
        assert_eq!(trend.proxy_download_count, 0);
    }

    // -----------------------------------------------------------------------
    // #2704: proxy downloads are readable through the analytics read APIs
    // (DB-backed; skips cleanly when DATABASE_URL is unset)
    // -----------------------------------------------------------------------

    /// A recorded proxy serve must be visible via every analytics read
    /// surface: the per-repo `storage/breakdown` `proxy_download_count`
    /// (exactly 1 for a fresh repo), the `downloads/trend` daily point, and
    /// — with migration 210 — the cached object's count/bytes in both the
    /// breakdown and the daily `storage/trend` snapshot. Pre-#2704 none of
    /// these fields existed; the proxy tables had no HTTP-readable surface.
    #[tokio::test]
    async fn test_analytics_reads_surface_proxy_download_count_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "remote", "generic").await;

        // Record one proxy serve through the canonical recorder (the same
        // helper the serve paths call), which also ensures the catalog row.
        crate::services::proxy_catalog::record_proxy_download(
            &pool,
            repo_id,
            "files/obj.bin",
            "proxy-cache/k/files/obj.bin/__content__",
            "proxy-cache/k/files/obj.bin/__meta__",
            None,
            None,
            Some("analytics-test"),
        )
        .await
        .expect("record proxy download");

        // The recorder ensures the catalog row with size 0; give it a size so
        // the byte rollup is distinguishable from the count.
        sqlx::query("UPDATE proxy_cache_artifacts SET size_bytes = 4096 WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("size the cached object");

        // A hosted repository holding LESS than the cached object above: the
        // breakdown orders by hosted + proxy bytes, so the remote repo (all of
        // whose bytes live in the proxy catalog) must still come first.
        let (hosted_repo_id, _hosted_key, _hosted_dir) =
            tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query(
            "INSERT INTO artifacts \
               (id, repository_id, path, name, size_bytes, checksum_sha256, \
                content_type, storage_key, is_deleted) \
             VALUES ($1, $2, 'small.bin', 'small.bin', 1024, repeat('a', 64), \
                     'application/octet-stream', 'local/small.bin', false)",
        )
        .bind(Uuid::new_v4())
        .bind(hosted_repo_id)
        .execute(&pool)
        .await
        .expect("insert hosted artifact");

        let service = AnalyticsService::new(pool.clone());

        // Per-repo surface: the fresh repo reports exactly the one proxy
        // serve, with zero hosted downloads.
        let breakdown = service
            .get_storage_breakdown()
            .await
            .expect("storage breakdown");
        let row = breakdown
            .iter()
            .find(|b| b.repository_id == repo_id)
            .expect("fresh repo present in breakdown");
        let (proxy_count, hosted_count, row_key) = (
            row.proxy_download_count,
            row.download_count,
            row.repository_key.clone(),
        );
        let (proxy_artifacts, proxy_bytes, hosted_artifacts, hosted_bytes) = (
            row.proxy_artifact_count,
            row.proxy_storage_bytes,
            row.artifact_count,
            row.storage_bytes,
        );

        // Ordering: the proxy-only repo (4096 cached bytes) outranks the hosted
        // repo (1024 bytes). Pre-change the ORDER BY saw only hosted bytes and
        // put the remote repo last.
        let rank = |id: Uuid| breakdown.iter().position(|b| b.repository_id == id);
        let (remote_rank, hosted_rank) = (rank(repo_id), rank(hosted_repo_id));

        let today = chrono::Utc::now().date_naive();

        // Snapshot surface: today's capture carries the proxy halves too, so
        // the storage trend stops under-reporting pull-through caches
        // (migration 210).
        service
            .capture_daily_snapshot()
            .await
            .expect("capture snapshot");
        let snapshot = service
            .get_storage_trend(today, today)
            .await
            .expect("storage trend")
            .pop()
            .expect("today's snapshot");
        let (snap_proxy_artifacts, snap_proxy_bytes, snap_proxy_downloads) = (
            snapshot.proxy_artifact_count,
            snapshot.proxy_storage_bytes,
            snapshot.proxy_download_count,
        );

        // Instance trend surface: today's point includes the proxy serve.
        // (Shared test DB: other tests may add rows concurrently, so assert
        // presence via >= 1, not an exact count.)
        let trends = service
            .get_download_trends(today, today)
            .await
            .expect("download trends");
        let today_proxy = trends
            .iter()
            .find(|t| t.date == today)
            .map(|t| t.proxy_download_count)
            .unwrap_or(0);

        // Cleanup BEFORE asserting so a failure still leaves the DB clean
        // (repo delete cascades the catalog + proxy stat rows).
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![repo_id, hosted_repo_id])
            .execute(&pool)
            .await;

        assert_eq!(row_key, repo_key);
        assert_eq!(
            proxy_count, 1,
            "per-repo breakdown must surface the recorded proxy serve (#2704)"
        );
        assert_eq!(
            hosted_count, 0,
            "hosted download_count must be unchanged by proxy serves"
        );
        assert_eq!(
            (proxy_artifacts, proxy_bytes),
            (1, 4096),
            "per-repo breakdown must surface the cached object's count and bytes"
        );
        assert_eq!(
            (hosted_artifacts, hosted_bytes),
            (0, 0),
            "hosted artifact_count/storage_bytes must be unchanged by proxy caching"
        );
        assert!(
            today_proxy >= 1,
            "downloads/trend must include today's proxy serve in proxy_download_count (#2704), got {today_proxy}"
        );
        assert!(
            remote_rank < hosted_rank,
            "breakdown must order by hosted + proxy bytes: remote repo ranked \
             {remote_rank:?}, smaller hosted repo {hosted_rank:?}"
        );
        assert!(
            snap_proxy_artifacts >= 1 && snap_proxy_bytes >= 4096 && snap_proxy_downloads >= 1,
            "daily snapshot must carry the proxy halves (migration 210), got \
             {snap_proxy_artifacts} objects / {snap_proxy_bytes} bytes / {snap_proxy_downloads} serves"
        );
    }

    /// The breakdown's hosted half must EXCLUDE the legacy backfilled
    /// `proxy-cache/%` `artifacts` rows (#1280): the proxy catalog already
    /// counts those objects, so counting them on both sides reports a
    /// pull-through repository at twice its real size — and, because the
    /// ordering now sums the two halves, sorts it above repositories that
    /// genuinely hold more. `repository_usage_ledger.hosted_bytes` has
    /// excluded them since migration 182; this is the same predicate.
    #[tokio::test]
    async fn test_storage_breakdown_excludes_legacy_proxy_cache_artifact_rows_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // One cached object, carried BOTH ways: the catalog row every instance
        // has, and the legacy `artifacts` row an instance upgraded from
        // pre-#1280 still carries for it.
        const CACHED: i64 = 6_000_001;
        // A hosted repository holding genuinely more than that, but less than
        // the double count (2 * CACHED), so it outranks the remote repository
        // only once the legacy row stops being counted twice.
        const HOSTED: i64 = 6_000_002;

        let (remote_id, _rkey, _rdir) = tdh::create_repo(&pool, "remote", "generic").await;
        let (hosted_id, _hkey, _hdir) = tdh::create_repo(&pool, "local", "generic").await;

        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
               (id, repository_id, path, storage_key, metadata_key, size_bytes) \
             VALUES ($1, $2, 'files/legacy.bin', \
                     'proxy-cache/' || $2 || '/files/legacy.bin/__content__', \
                     'proxy-cache/' || $2 || '/files/legacy.bin/__meta__', $3)",
        )
        .bind(Uuid::new_v4())
        .bind(remote_id)
        .bind(CACHED)
        .execute(&pool)
        .await
        .expect("insert proxy catalog row");
        sqlx::query(
            "INSERT INTO artifacts \
               (id, repository_id, path, name, size_bytes, checksum_sha256, \
                content_type, storage_key, is_deleted) \
             VALUES ($1, $2, 'files/legacy.bin', 'legacy.bin', $3, repeat('b', 64), \
                     'application/octet-stream', \
                     'proxy-cache/' || $2 || '/files/legacy.bin/__content__', false)",
        )
        .bind(Uuid::new_v4())
        .bind(remote_id)
        .bind(CACHED)
        .execute(&pool)
        .await
        .expect("insert legacy proxy-cache artifacts row");
        sqlx::query(
            "INSERT INTO artifacts \
               (id, repository_id, path, name, size_bytes, checksum_sha256, \
                content_type, storage_key, is_deleted) \
             VALUES ($1, $2, 'files/hosted.bin', 'hosted.bin', $3, repeat('c', 64), \
                     'application/octet-stream', 'local/hosted.bin', false)",
        )
        .bind(Uuid::new_v4())
        .bind(hosted_id)
        .bind(HOSTED)
        .execute(&pool)
        .await
        .expect("insert hosted artifact");

        let breakdown = AnalyticsService::new(pool.clone())
            .get_storage_breakdown()
            .await
            .expect("storage breakdown");
        let row = |id: Uuid| {
            breakdown
                .iter()
                .find(|b| b.repository_id == id)
                .map(|b| {
                    (
                        b.artifact_count,
                        b.storage_bytes,
                        b.proxy_artifact_count,
                        b.proxy_storage_bytes,
                    )
                })
                .expect("repository present in breakdown")
        };
        let remote = row(remote_id);
        let hosted = row(hosted_id);
        let rank = |id: Uuid| breakdown.iter().position(|b| b.repository_id == id);
        let (remote_rank, hosted_rank) = (rank(remote_id), rank(hosted_id));

        // Cleanup BEFORE asserting so a failure still leaves the DB clean
        // (repo delete cascades the artifacts + catalog rows).
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![remote_id, hosted_id])
            .execute(&pool)
            .await;

        assert_eq!(
            remote,
            (0, 0, 1, CACHED),
            "the remote repository holds ONE object: hosted count/bytes must be 0 and \
             the legacy proxy-cache/% artifacts row must not be added to the catalog's"
        );
        assert_eq!(
            hosted,
            (1, HOSTED, 0, 0),
            "the hosted repository must be unaffected"
        );
        assert!(
            hosted_rank < remote_rank,
            "ordering must sum hosted + proxy bytes ONCE per object: hosted repo \
             ({HOSTED} bytes) ranked {hosted_rank:?}, remote repo ({CACHED} bytes) \
             {remote_rank:?}"
        );
    }

    /// #7602: an image pushed under two tags is stored once. Its bytes are the
    /// layers in `oci_blobs`; the manifest rows carry the whole image size and
    /// must not be added, neither in the breakdown nor in the daily snapshot.
    /// The breakdown must also add up to the dashboard total.
    /// #7603: the snapshot counts people, not service accounts.
    #[tokio::test]
    async fn container_images_and_service_accounts_are_not_overcounted_7602_7603() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let service = AnalyticsService::new(pool.clone());
        const LAYERS: i64 = 7_000_003;
        const IMAGE: i64 = LAYERS + 5;
        const CACHED: i64 = 3_000_001;
        const PLAIN: i64 = 8_000_009;

        let users_before = service
            .capture_daily_snapshot()
            .await
            .expect("baseline snapshot")
            .total_users;
        tdh::create_user(&pool).await;
        let (robot, _) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_service_account = true WHERE id = $1")
            .bind(robot)
            .execute(&pool)
            .await
            .expect("make a service account");

        let (hosted, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "docker").await;
        let (plain, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let manifest = |n: u8| format!("oci-manifests/sha256:{n:064}");
        for (repo, name, size, storage_key) in [
            (hosted, "v1", IMAGE, manifest(1)),
            (hosted, "latest", IMAGE, manifest(1)),
            (remote, "v1", IMAGE, manifest(2)),
            (
                plain,
                "plain.bin",
                PLAIN,
                "local/plain-7602.bin".to_string(),
            ),
        ] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $2, $3, repeat('d', 64), 'application/octet-stream', $4)",
            )
            .bind(repo)
            .bind(name)
            .bind(size)
            .bind(storage_key)
            .execute(&pool)
            .await
            .expect("insert artifact row");
        }
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
             VALUES ($1, 'sha256:' || repeat('e', 64), $2, 'oci-blobs/7602')",
        )
        .bind(hosted)
        .bind(LAYERS)
        .execute(&pool)
        .await
        .expect("insert layer");
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
             (repository_id, path, storage_key, metadata_key, size_bytes) \
             VALUES ($1, 'layer', 'proxy-cache/7602/__content__', \
                     'proxy-cache/7602/__meta__', $2)",
        )
        .bind(remote)
        .bind(CACHED)
        .execute(&pool)
        .await
        .expect("insert cached layer");

        let breakdown = service.get_storage_breakdown().await.expect("breakdown");
        let row = |id: Uuid| {
            let b = breakdown.iter().find(|b| b.repository_id == id).unwrap();
            (b.artifact_count, b.storage_bytes, b.proxy_storage_bytes)
        };
        assert_eq!(row(hosted), (2, LAYERS, 0), "two tags of one image");
        assert_eq!(row(remote), (0, 0, CACHED), "cached objects only");
        assert_eq!(row(plain), (1, PLAIN, 0), "other formats are unchanged");
        let order: Vec<Uuid> = breakdown.iter().map(|b| b.repository_id).collect();
        assert_eq!(order[..3], [plain, hosted, remote], "largest first");

        let daily = service.capture_daily_snapshot().await.expect("snapshot");
        let sum: i64 = breakdown
            .iter()
            .map(|b| b.storage_bytes + b.proxy_storage_bytes)
            .sum();
        assert_eq!(sum, daily.total_storage_bytes, "adds up to the total");
        assert_eq!(daily.total_users - users_before, 1, "one person was added");

        let snapshots = service
            .capture_repository_snapshots()
            .await
            .expect("repository snapshots");
        let snapshot = |id: Uuid| {
            let s = snapshots.iter().find(|s| s.repository_id == id).unwrap();
            (s.artifact_count, s.storage_bytes)
        };
        assert_eq!(snapshot(hosted), (2, LAYERS));
        assert_eq!(snapshot(remote), (0, 0), "no cached manifests (#7697)");
        assert_eq!(snapshot(plain), (1, PLAIN));
    }

    /// Migration 215 must fill the proxy halves of a snapshot captured before
    /// 210 landed, reconstructing them from the proxy tables' own timestamps.
    /// Without it the storage trend shows a wall of zeros with only today's
    /// row populated. Exercises the migration's statement scoped to one
    /// historic snapshot date, as `repository_service`'s ledger true-up test
    /// does for migration 183.
    #[tokio::test]
    async fn test_storage_metrics_proxy_backfill_fills_historic_rows_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "remote", "generic").await;

        // A cached object and a serve, both dated well before any snapshot a
        // concurrent test could write, so the cumulative figures are stable.
        let cache_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
               (id, repository_id, path, storage_key, metadata_key, size_bytes, cached_at) \
             VALUES ($1, $2, 'files/old.bin', 'proxy-cache/k/old/__content__', \
                     'proxy-cache/k/old/__meta__', 4096, '1990-06-01T00:00:00Z')",
        )
        .bind(cache_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("insert historic cache row");
        sqlx::query(
            "INSERT INTO proxy_download_statistics (proxy_cache_id, downloaded_at) \
             VALUES ($1, '1990-06-02T00:00:00Z')",
        )
        .bind(cache_id)
        .execute(&pool)
        .await
        .expect("insert historic proxy serve");

        // A pre-210 snapshot: hosted figures present, proxy halves at 0.
        let day = NaiveDate::from_ymd_opt(1990, 7, 1).unwrap();
        sqlx::query(
            "INSERT INTO storage_metrics \
               (snapshot_date, total_repositories, total_artifacts, total_storage_bytes, \
                total_downloads, total_users) \
             VALUES ($1, 1, 0, 0, 0, 1) \
             ON CONFLICT (snapshot_date) DO UPDATE SET \
                proxy_artifact_count = 0, proxy_storage_bytes = 0, proxy_download_count = 0",
        )
        .bind(day)
        .execute(&pool)
        .await
        .expect("insert historic snapshot");

        // What the proxy tables say as of that date — the figure the migration
        // must land in the row.
        let (want_objects, want_bytes): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*)::BIGINT, COALESCE(SUM(size_bytes), 0)::BIGINT \
             FROM proxy_cache_artifacts WHERE cached_at::date <= $1",
        )
        .bind(day)
        .fetch_one(&pool)
        .await
        .expect("expected cache totals");
        let want_serves: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM proxy_download_statistics \
             WHERE downloaded_at::date <= $1",
        )
        .bind(day)
        .fetch_one(&pool)
        .await
        .expect("expected serve total");

        // Migration 215's statement, scoped to this snapshot date so
        // concurrently running DB tests are untouched.
        sqlx::query(
            "WITH cache_daily AS MATERIALIZED ( \
                 SELECT cached_at::date AS day, COUNT(*)::BIGINT AS objects, \
                        COALESCE(SUM(size_bytes), 0)::BIGINT AS bytes \
                 FROM proxy_cache_artifacts GROUP BY 1 \
             ), serve_daily AS MATERIALIZED ( \
                 SELECT downloaded_at::date AS day, COUNT(*)::BIGINT AS serves \
                 FROM proxy_download_statistics GROUP BY 1 \
             ) \
             UPDATE storage_metrics sm \
             SET proxy_artifact_count = COALESCE( \
                     (SELECT SUM(objects) FROM cache_daily WHERE day <= sm.snapshot_date), 0)::BIGINT, \
                 proxy_storage_bytes = COALESCE( \
                     (SELECT SUM(bytes) FROM cache_daily WHERE day <= sm.snapshot_date), 0)::BIGINT, \
                 proxy_download_count = COALESCE( \
                     (SELECT SUM(serves) FROM serve_daily WHERE day <= sm.snapshot_date), 0)::BIGINT \
             WHERE sm.snapshot_date = $1 \
               AND sm.proxy_artifact_count = 0 \
               AND sm.proxy_storage_bytes = 0 \
               AND sm.proxy_download_count = 0",
        )
        .bind(day)
        .execute(&pool)
        .await
        .expect("run backfill");

        let got: (i64, i64, i64) = sqlx::query_as(
            "SELECT proxy_artifact_count, proxy_storage_bytes, proxy_download_count \
             FROM storage_metrics WHERE snapshot_date = $1",
        )
        .bind(day)
        .fetch_one(&pool)
        .await
        .expect("read back snapshot");

        // Cleanup BEFORE asserting so a failure still leaves the DB clean.
        let _ = sqlx::query("DELETE FROM storage_metrics WHERE snapshot_date = $1")
            .bind(day)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert!(
            got.0 > 0 && got.1 > 0 && got.2 > 0,
            "historic row must stop reporting zero remote usage, got {got:?}"
        );
        assert_eq!(
            got,
            (want_objects, want_bytes, want_serves),
            "backfill must reconstruct the cumulative proxy figures as of the snapshot date"
        );
    }

    /// DB-backed regression for #3249: the daily `storage_metrics` snapshot's
    /// `total_storage_bytes` must include OCI layer/config blob bytes
    /// (`oci_blobs` — only manifests land in `artifacts`) and proxy-cached
    /// bytes (`proxy_cache_artifacts`), and must NOT count legacy backfilled
    /// `proxy-cache/%` `artifacts` rows. Same accounting (and same fixture
    /// semantics) as the #3134 dashboard test
    /// (`admin::tests::test_system_stats_total_storage_includes_oci_blob_bytes`):
    ///  - LOGICAL counting: a blob digest cross-repo-mounted into two
    ///    repositories counts once per repository, and extra
    ///    `manifest_blob_refs` rows for the same blob do NOT multiply it;
    ///  - positive control: a non-OCI repository's hosted bytes are still
    ///    counted unchanged.
    ///
    /// The snapshot aggregates whole tables and upserts one row keyed on
    /// `CURRENT_DATE`, so on the shared test database any delta absorbs other
    /// tests' rows (#4256). This test owns a private database
    /// ([`crate::testing::try_isolated_pool`]) and calls
    /// `capture_daily_snapshot()` before and after seeding: nothing else can
    /// move the totals, so the deltas of the two RETURNING payloads are exact
    /// and there is no retry.
    #[tokio::test]
    async fn test_capture_daily_snapshot_includes_oci_blob_and_proxy_cache_bytes() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::repository_service::RepositoryService;

        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let service = AnalyticsService::new(pool.clone());
        let repo_service = RepositoryService::new(pool.clone());

        // Distinctive prime multiples of 1 TB so the expected delta cannot be
        // assembled by accident from a different combination of components.
        const TB: i64 = 1_000_000_000_000;
        const MANIFEST: i64 = 11 * TB; // artifacts row in the docker repo
        const BLOB_SHARED: i64 = 23 * TB; // digest mounted in BOTH docker repos
        const BLOB_SOLO: i64 = 37 * TB; // blob only in the first docker repo
        const HOSTED_PLAIN: i64 = 41 * TB; // artifacts row in the generic repo (positive control)
        const LEGACY: i64 = 53 * TB; // legacy `proxy-cache/%` artifacts row (must be excluded)
        const CACHED: i64 = 61 * TB; // proxy_cache_artifacts catalog row

        // Once per repo: BLOB_SHARED twice (two repos), refs don't multiply,
        // legacy row excluded.
        const EXPECTED_TOTAL_DELTA: i64 =
            MANIFEST + 2 * BLOB_SHARED + BLOB_SOLO + HOSTED_PLAIN + CACHED;

        let (oci_a, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let (oci_b, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let (plain, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "pypi").await;
        let repo_ids = [oci_a, oci_b, plain, remote];

        let before = service
            .capture_daily_snapshot()
            .await
            .expect("capture baseline snapshot");

        let digest_shared = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let digest_solo = format!("sha256:{:0>64}", Uuid::new_v4().simple());

        for (repo, name, size, storage_key) in [
            (
                oci_a,
                "manifest",
                MANIFEST,
                format!("oci/{oci_a}/manifests/m"),
            ),
            (
                plain,
                "plain",
                HOSTED_PLAIN,
                format!("generic/{plain}/plain.bin"),
            ),
            (
                remote,
                "legacy",
                LEGACY,
                format!("proxy-cache/{remote}/legacy.whl"),
            ),
        ] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $3, '1.0.0', $4, $5, 'application/octet-stream', $6)",
            )
            .bind(repo)
            .bind(format!("snapshot-3249/{name}/{}", Uuid::new_v4()))
            .bind(name)
            .bind(size)
            .bind(format!("{:0>64}", "3249"))
            .bind(storage_key)
            .execute(&pool)
            .await
            .expect("seed artifacts row");
        }

        for (repo, digest, size) in [
            (oci_a, &digest_shared, BLOB_SHARED),
            (oci_b, &digest_shared, BLOB_SHARED),
            (oci_a, &digest_solo, BLOB_SOLO),
        ] {
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(repo)
            .bind(digest)
            .bind(size)
            .bind(format!("oci-blobs/{digest}"))
            .execute(&pool)
            .await
            .expect("seed oci_blobs row");
        }

        // Two manifests referencing the shared blob in the same repo:
        // per-REFERENCE counting would inflate the figure; per-repo-row
        // counting (the ledger's) must not.
        for i in 0..2 {
            sqlx::query(
                "INSERT INTO manifest_blob_refs \
                 (manifest_digest, blob_digest, repository_id, kind) \
                 VALUES ($1, $2, $3, 'layer')",
            )
            .bind(format!("sha256:{:0>63}{i}", Uuid::new_v4().simple()))
            .bind(&digest_shared)
            .bind(oci_a)
            .execute(&pool)
            .await
            .expect("seed manifest_blob_refs row");
        }

        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
             (repository_id, path, storage_key, metadata_key, size_bytes) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(remote)
        .bind("snapshot-3249/legacy.whl")
        .bind(format!(
            "proxy-cache/{remote}/snapshot-3249/legacy.whl/__content__"
        ))
        .bind(format!(
            "proxy-cache/{remote}/snapshot-3249/legacy.whl/__cache_meta__.json"
        ))
        .bind(CACHED)
        .execute(&pool)
        .await
        .expect("seed proxy cache row");

        // The migration-182 triggers charge the ledger inline; reconcile
        // anyway so the assertion binds to the documented authoritative
        // per-repo sums rather than to trigger bookkeeping.
        for repo in repo_ids {
            repo_service
                .reconcile_usage_ledger(repo)
                .await
                .expect("reconcile usage ledger");
        }

        let after = service
            .capture_daily_snapshot()
            .await
            .expect("capture post-seed snapshot");

        assert_eq!(
            after.total_storage_bytes - before.total_storage_bytes,
            EXPECTED_TOTAL_DELTA,
            "total_storage_bytes must move by manifest {MANIFEST} + shared blob {BLOB_SHARED} \
             once per mounted repo + solo blob {BLOB_SOLO} + hosted {HOSTED_PLAIN} + cached \
             {CACHED}, with the legacy proxy-cache/% row {LEGACY} excluded"
        );
        // The proxy half is a BREAKDOWN of the total, not a disjoint bucket: the
        // same CACHED bytes must appear in both deltas (migration 182 defines
        // the ledger's proxy_bytes as exactly the proxy catalog's sum, and
        // EXPECTED_TOTAL_DELTA counts CACHED). Same contract as the identically
        // named /admin/stats field.
        assert_eq!(
            after.proxy_storage_bytes - before.proxy_storage_bytes,
            CACHED,
            "proxy_storage_bytes must move by the cached bytes INSIDE the total, not beside it"
        );
    }

    // -----------------------------------------------------------------------
    // Snapshot retention (#6659)
    // -----------------------------------------------------------------------

    #[test]
    fn metrics_snapshot_retention_days_default_off_switch_and_bounds() {
        assert_eq!(metrics_snapshot_retention_days_from_value(None), Some(400));
        for junk in ["x", "off", "never", "400d", ""] {
            assert_eq!(
                metrics_snapshot_retention_days_from_value(Some(junk)),
                None,
                "{junk}"
            );
        }
        assert_eq!(
            metrics_snapshot_retention_days_from_value(Some(" 90 ")),
            Some(90)
        );
        assert_eq!(metrics_snapshot_retention_days_from_value(Some("0")), None);
        assert_eq!(metrics_snapshot_retention_days_from_value(Some("-3")), None);
        assert_eq!(
            metrics_snapshot_retention_days_from_value(Some("99999999999")),
            Some(MAX_METRICS_SNAPSHOT_RETENTION_DAYS)
        );
    }

    /// Snapshots older than the period are deleted from both tables in
    /// batches, newer ones are kept, and a fired lease-loss token stops the
    /// pass before it deletes.
    #[tokio::test]
    async fn cleanup_old_snapshots_deletes_snapshots_older_than_the_period_in_batches() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        // Older than every other test's snapshot (the proxy-backfill test
        // seeds 1990-07-01, about 13,000 days ago): rows 20,000 days old and a
        // 15,000-day period, so the pass deletes only rows this test owns.
        for days_ago in [20000, 20001, 20002, 1] {
            sqlx::query(
                "INSERT INTO repository_metrics (repository_id, snapshot_date) \
                 VALUES ($1, CURRENT_DATE - $2::int)",
            )
            .bind(repo_id)
            .bind(days_ago)
            .execute(&pool)
            .await
            .expect("seed repository snapshot");
        }
        let storage_day: chrono::NaiveDate = sqlx::query_scalar("SELECT CURRENT_DATE - 20500")
            .fetch_one(&pool)
            .await
            .expect("date");
        sqlx::query(
            "INSERT INTO storage_metrics (snapshot_date) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(storage_day)
        .execute(&pool)
        .await
        .expect("seed storage snapshot");
        let left = || async {
            let repo: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM repository_metrics WHERE repository_id = $1",
            )
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("count");
            let storage: i64 =
                sqlx::query_scalar("SELECT count(*) FROM storage_metrics WHERE snapshot_date = $1")
                    .bind(storage_day)
                    .fetch_one(&pool)
                    .await
                    .expect("count");
            (repo, storage)
        };
        let service = AnalyticsService::new(pool.clone());

        let lost = tokio_util::sync::CancellationToken::new();
        lost.cancel();
        let none = service
            .cleanup_old_snapshots(15000, 2, Some(&lost))
            .await
            .expect("interrupted pass");
        assert_eq!(none, 0, "a lost lease deletes nothing");
        assert_eq!(left().await, (4, 1));

        let deleted = service
            .cleanup_old_snapshots(15000, 2, None)
            .await
            .expect("pass");
        assert!(deleted >= 4, "three repository rows and one storage row go");
        assert_eq!(left().await, (1, 0), "only the recent snapshot is kept");

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
    }
    /// #7671: pulls through a Remote are recorded in the proxy history only.
    /// They keep an image off the stale list, and give its count and age once
    /// it is stale. A hosted repository is judged by its own history alone.
    #[tokio::test]
    async fn stale_artifacts_count_pulls_through_a_remote_7671() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "docker").await;
        let (hosted, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        for (repo, image, digit) in [
            (remote, "today", "a"),
            (remote, "old", "b"),
            (remote, "uncached", "c"),
            (remote, "never", "d"),
            (hosted, "hosted", "e"),
        ] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                                        content_type, storage_key, created_at) \
                 VALUES ($1, 'v2/' || $2 || '/manifests/latest', $2, 1, repeat($3, 64), \
                         'application/octet-stream', 'oci-manifests/sha256:' || repeat($3, 64), \
                         NOW() - INTERVAL '400 days')",
            )
            .bind(repo)
            .bind(image)
            .bind(digit)
            .execute(&pool)
            .await
            .expect("insert manifest row");
        }
        for (repo, image, digit, days_ago) in [
            (remote, "today", Some("a"), 0),
            (remote, "old", Some("b"), 200),
            (remote, "old", Some("b"), 300),
            // A serve that was never cached has no digest: matched by path.
            (remote, "uncached", None, 1),
            (hosted, "hosted", Some("e"), 0),
        ] {
            sqlx::query(
                "INSERT INTO proxy_download_statistics \
                 (repository_id, path, checksum_sha256, downloaded_at) \
                 VALUES ($1, 'v2/library/' || $2 || '/manifests/latest', repeat($3, 64), \
                         NOW() - make_interval(days => $4::INT))",
            )
            .bind(repo)
            .bind(image)
            .bind(digit)
            .bind(days_ago)
            .execute(&pool)
            .await
            .expect("insert proxy pull");
        }

        let mut stale: Vec<_> = AnalyticsService::new(pool.clone())
            .get_stale_artifacts(90, 100)
            .await
            .expect("stale artifacts")
            .into_iter()
            .map(|a| (a.name, a.download_count, a.days_since_download))
            .collect();
        stale.sort();
        assert_eq!(
            stale,
            [
                ("hosted".to_string(), 0, 400),
                ("never".to_string(), 0, 400),
                ("old".to_string(), 2, 200),
            ]
        );
    }
    /// #7697: a tag pulled through a Remote has two `artifacts` rows (tag and
    /// digest) besides its cache entries. It is cached, not uploaded: it
    /// counts in the proxy column only and sets no last upload.
    #[tokio::test]
    async fn breakdown_counts_a_cached_manifest_once_7697() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "docker").await;
        let (hosted, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        for repo in [remote, hosted] {
            for reference in ["latest", "sha256:7697"] {
                sqlx::query(
                    "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                                            checksum_sha256, content_type, storage_key) \
                     VALUES ($1, 'v2/app/manifests/' || $2, 'app:' || $2, 10, repeat('a', 64), \
                             'application/octet-stream', 'oci-manifests/sha256:7697')",
                )
                .bind(repo)
                .bind(reference)
                .execute(&pool)
                .await
                .expect("insert manifest row");
            }
        }
        for object in ["manifests/latest", "manifests/sha256:1", "blobs/sha256:2"] {
            sqlx::query(
                "INSERT INTO proxy_cache_artifacts \
                 (repository_id, path, storage_key, metadata_key, size_bytes) \
                 VALUES ($1, 'v2/app/' || $2, \
                         'proxy-cache/' || $1::TEXT || '/' || $2 || '/__content__', \
                         'proxy-cache/' || $1::TEXT || '/' || $2 || '/__meta__', 10)",
            )
            .bind(remote)
            .bind(object)
            .execute(&pool)
            .await
            .expect("insert cached object");
        }

        let breakdown = AnalyticsService::new(pool.clone())
            .get_storage_breakdown()
            .await
            .expect("breakdown");
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![remote, hosted])
            .execute(&pool)
            .await;
        let row = |id: Uuid| {
            let b = breakdown.iter().find(|b| b.repository_id == id).unwrap();
            (
                b.artifact_count,
                b.proxy_artifact_count,
                b.last_upload_at.is_some(),
            )
        };
        assert_eq!(row(remote), (0, 3, false), "cached only, never uploaded");
        assert_eq!(row(hosted), (2, 0, true), "pushed manifests still count");
    }
    /// #7703: without a snapshot as old as the range, growth is measured from
    /// the oldest one in it, not from zero.
    #[tokio::test]
    async fn growth_is_measured_from_the_oldest_snapshot_7703() {
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let service = AnalyticsService::new(pool.clone());
        let to = NaiveDate::from_ymd_opt(2026, 6, 30).unwrap();
        let day = |days_ago: i64| to - chrono::Duration::days(days_ago);
        let from = day(30);
        let seed = |days_ago: i64, bytes: i64, artifacts: i64| {
            let (pool, date) = (pool.clone(), day(days_ago));
            async move {
                sqlx::query(
                    "INSERT INTO storage_metrics \
                     (snapshot_date, total_storage_bytes, total_artifacts, total_downloads) \
                     VALUES ($1, $2, $3, $3)",
                )
                .bind(date)
                .bind(bytes)
                .bind(artifacts)
                .execute(&pool)
                .await
                .expect("seed snapshot");
            }
        };
        let growth = || async {
            let g = service.get_growth_summary(from, to).await.expect("growth");
            assert_eq!(g.period_end, to);
            assert_eq!(g.downloads_in_period, g.artifacts_added);
            (
                g.period_start,
                g.storage_growth_bytes,
                g.storage_growth_percent,
                g.artifacts_added,
            )
        };
        sqlx::query("DELETE FROM storage_metrics")
            .execute(&pool)
            .await
            .expect("start without snapshots");

        assert_eq!(growth().await, (from, 0, 0.0, 0), "no snapshot");
        seed(0, 300, 30).await;
        assert_eq!(growth().await, (to, 0, 0.0, 0), "one snapshot");
        seed(5, 200, 20).await;
        assert_eq!(growth().await, (day(5), 100, 50.0, 10), "a young instance");
        seed(40, 100, 10).await;
        assert_eq!(growth().await, (from, 200, 200.0, 20), "an old baseline");
        sqlx::query("UPDATE storage_metrics SET total_storage_bytes = 0 WHERE snapshot_date = $1")
            .bind(day(40))
            .execute(&pool)
            .await
            .expect("empty baseline");
        assert_eq!(growth().await, (from, 300, 100.0, 20), "a real zero");
    }
}
