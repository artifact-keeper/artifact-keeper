//! Background task scheduler.
//!
//! Runs periodic tasks: daily metric snapshots, lifecycle policy execution,
//! health monitoring, backup schedule execution, and metric gauge updates.

use chrono::Utc;
use cron::Schedule;
use sqlx::PgPool;
use std::str::FromStr;
use std::sync::Arc;
use tokio::time::{interval, Duration, MissedTickBehavior};

use crate::config::Config;
use crate::services::age_gate_service::AgeGateService;
use crate::services::analytics_service::AnalyticsService;
use crate::services::backup_service::{BackupService, BackupType, CreateBackupRequest};
use crate::services::event_bus::EventBus;
use crate::services::health_monitor_service::{HealthMonitorService, MonitorConfig};
use crate::services::lifecycle_service::{LifecycleService, PolicyExecutionResult};
use crate::services::metrics_service;
use crate::services::scan_result_service::ScanResultService;
use crate::services::smtp_service::SmtpService;
use crate::services::storage_service::StorageService;
use crate::services::sync_policy_service::SyncPolicyService;
/// The one helper every scheduled upstream job consults (#5288).
pub use crate::services::upstream_pause::upstream_jobs_paused;
use crate::services::upstream_pause::{self, UpstreamPauseGate};

/// TTL for the lifecycle-cycle singleton lease. Bounds a crashed holder; a
/// live holder heartbeats it for as long as the cycle runs.
const LIFECYCLE_LEASE_TTL_SECS: f64 = 3600.0;
/// TTL for the curation-sync singleton lease (#2357 S11), kept slightly above
/// the 300s tick so the job stays pinned to its current holder between ticks.
const CURATION_SYNC_LEASE_TTL_SECS: f64 = 360.0;

/// Database gauge stats for Prometheus metrics.
#[derive(Debug, sqlx::FromRow)]
struct GaugeStats {
    pub repos: i64,
    pub artifacts: i64,
    pub storage: i64,
    pub users: i64,
}

/// Per-replica startup-delay jitter (PR #1212 audit, M2).
///
/// Returns a `Duration` equal to `base_secs + uniform(0, 30)` seconds.
/// Multiple replicas spawned by the same Helm release start within a
/// few milliseconds of each other and would otherwise fire their first
/// tick at the same instant; the jitter spreads them across a 30 s
/// window so audit-log writes and metric upticks de-synchronize, even
/// in the legitimate case where the advisory lock briefly contends.
fn jittered_startup_delay(base_secs: u64) -> Duration {
    let jitter = rand::random::<u64>() % 30;
    Duration::from_secs(base_secs.saturating_add(jitter))
}

/// Totals for one scheduled lifecycle cycle (#4451).
///
/// The summary line and the `lifecycle` cleanup metric used to count only
/// `artifacts_removed`, so a policy scoped to a Remote repository — whose
/// eviction is reported on `PolicyExecutionResult::proxy_cache` rather than the
/// artifact counters — logged nothing and recorded zero. A cache-only sweep is
/// exactly what the metric exists to make visible, so fold both counters in.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct LifecycleCycleTotals {
    /// Artifacts soft-deleted by the artifact policies this cycle.
    artifacts_removed: i64,
    /// Remote proxy-cache entries evicted by the cache arm (#3734).
    cache_entries_removed: i64,
    /// Storage reclaimed by both of the above, in bytes.
    bytes_freed: i64,
}

impl LifecycleCycleTotals {
    /// Sum every policy's artifact and proxy-cache counters.
    fn from_results(results: &[PolicyExecutionResult]) -> Self {
        results.iter().fold(Self::default(), |mut totals, result| {
            totals.artifacts_removed += result.artifacts_removed;
            totals.cache_entries_removed += result.proxy_cache.entries_removed;
            totals.bytes_freed += result.bytes_freed + result.proxy_cache.bytes_freed;
            totals
        })
    }

    /// Everything reclaimed this cycle, artifacts and cache entries alike.
    /// This is the increment recorded on the `lifecycle` cleanup metric.
    fn items_removed(&self) -> i64 {
        self.artifacts_removed + self.cache_entries_removed
    }

    /// Whether the cycle reclaimed nothing and so is not worth logging or
    /// recording. Bytes alone never decide this: a run can free zero bytes
    /// (empty entries, or rows that vanished mid-sweep) and still have evicted
    /// items.
    fn is_empty(&self) -> bool {
        self.items_removed() == 0
    }
}

/// Log the summary line and record the `lifecycle` cleanup metric for one
/// scheduled cycle (#4451).
///
/// Extracted from the scheduler loop so the wording and the counters are
/// unit-testable without a running scheduler. Both used to count only
/// `artifacts_removed`, so a Remote-cache-only sweep — whose eviction is
/// reported on `proxy_cache`, not the artifact counters — logged nothing and
/// recorded zero.
fn report_lifecycle_cycle(results: &[PolicyExecutionResult]) {
    let totals = LifecycleCycleTotals::from_results(results);
    if totals.is_empty() {
        return;
    }
    tracing::info!(
        "Lifecycle cleanup: removed {} artifacts and {} proxy-cache entries, freed {} bytes across {} policies",
        totals.artifacts_removed,
        totals.cache_entries_removed,
        totals.bytes_freed,
        results.len()
    );
    metrics_service::record_cleanup("lifecycle", totals.items_removed() as u64);
}

/// The blob-GC readiness gate (#1408): whether every live image manifest has
/// its `manifest_blob_refs`, so a live mark and sweep may run this tick.
///
/// While some manifest lacks refs, the refs backfill runs again before the
/// gate is re-checked (#6970). The startup pass runs once, so a transient
/// read failure there used to keep blob GC off until the next restart. The
/// backfill is additive and idempotent, and a pass still running elsewhere
/// in this process is not repeated.
pub(crate) async fn blob_gc_refs_ready(
    service: &crate::services::storage_gc_service::StorageGcService,
    gate_db: &PgPool,
) -> bool {
    use crate::services::manifest_blob_refs_backfill as backfill;
    match backfill::any_live_manifest_missing_refs(gate_db).await {
        Ok(false) => return true,
        Ok(true) => {}
        Err(e) => {
            tracing::warn!(
                "Blob GC: could not verify manifest_blob_refs readiness ({}); \
                 forcing dry-run this tick",
                e
            );
            return false;
        }
    }
    if let Some(stats) = backfill::run_backfill_exclusive(gate_db, service.storage_registry()).await
    {
        tracing::info!(
            candidates_scanned = stats.candidates_scanned,
            edges_inserted = stats.edges_inserted,
            candidates_failed = stats.candidates_failed,
            "Blob GC: retried the manifest_blob_refs backfill for the readiness gate"
        );
    }
    match backfill::any_live_manifest_missing_refs(gate_db).await {
        Ok(false) => true,
        Ok(true) => {
            // #3285: name the offending digests. Without this, diagnosing a
            // stuck gate meant reconstructing the gate query by hand against
            // the database.
            let blockers = backfill::list_live_manifests_missing_refs(
                gate_db,
                backfill::GATE_BLOCKER_SAMPLE_LIMIT,
            )
            .await
            .unwrap_or_default();
            tracing::warn!(
                blocking_manifests = %backfill::describe_gate_blockers(&blockers),
                "Blob GC: manifest_blob_refs is incomplete for one or more live \
                 image manifests (backfill unfinished or partially failed); \
                 forcing dry-run this tick and retrying next tick"
            );
            false
        }
        Err(e) => {
            tracing::warn!(
                "Blob GC: could not verify manifest_blob_refs readiness ({}); \
                 forcing dry-run this tick",
                e
            );
            false
        }
    }
}

/// The remainder of the scheduled storage-GC tick (#3503): the blob-GC
/// mark + sweep behind their dry-run/readiness gates, then the post-GC
/// storage-stats recompute.
///
/// Runs UNDER the tick's singleton lease — `spawn_all`'s GC loop passes this
/// as `run_scheduled_tick`'s follow-on, so exactly one replica per occurrence
/// executes it. Extracted as a free function so the leased tick body is
/// directly testable: the discriminating observable is that a call really
/// performs the work (stats `computed_at` advances; blob GC scans run), while
/// `blob_gc_enabled = false` (the shipped default) keeps both blob-GC phases
/// dry-run — reporting, never deleting or marking.
///
/// `abort` is the scheduler-lease loss token (#3502): the tick heartbeats the
/// storage-GC singleton lease while these workloads run, and the token fires
/// when a renewal reports the lease lost. Because #3503 put the destructive
/// blob sweep under the same lease, this is the call site where "kept running
/// after losing the lease" means "kept deleting blobs a second owner is about
/// to sweep itself". Each remaining workload is therefore abandoned at its
/// boundary. The direct test caller passes `None`: it is not lease-guarded,
/// so there is no lease to lose.
pub(crate) async fn run_storage_gc_tick_follow_on(
    service: &crate::services::storage_gc_service::StorageGcService,
    gate_db: &PgPool,
    stats_service: &crate::services::storage_stats_service::StorageStatsService,
    blob_gc_enabled: bool,
    blob_gc_sweep_grace_secs: i64,
    abort: Option<&tokio_util::sync::CancellationToken>,
) {
    // Cheap, and named once: every workload boundary below asks the same
    // question, and each answers it by returning rather than by breaking a
    // loop — these are distinct phases, not iterations.
    let lease_lost = |phase: &str| {
        let lost = abort.is_some_and(|t| t.is_cancelled());
        if lost {
            tracing::warn!(
                phase = %phase,
                "Storage GC tick aborted: scheduler lease lost (another replica \
                 may own the job); this and the remaining workloads were skipped"
            );
        }
        lost
    };
    // Blob deletion is opt-in (#1408): unset/false means every pass below is
    // dry-run. Bias to leaking storage over losing data.
    let blob_gc_dry_run = !blob_gc_enabled;
    // Blob layer GC runs in the same tick: the manifest GC pass
    // above frees `oci-manifests/...` storage keys, this pass
    // frees `oci-blobs/...` ones that no live manifest references
    // (via `manifest_blob_refs`). Both passes are independent —
    // blob GC reads its own snapshot from `oci_blobs` and does
    // not depend on the artifact-level GC having run first.
    //
    // SAFETY (#1408): blob deletion is irreversible, so two
    // safeguards gate the destructive path here, in addition to
    // the grace window and locked per-row re-check inside
    // `run_blob_gc`:
    //
    //  1. Readiness gate (design from #1409 review, finding 3):
    //     blob GC trusts `manifest_blob_refs` as the live blob
    //     set, so it must not delete until a successful backfill
    //     has populated refs for every live image manifest.
    //     Otherwise a partial or failed startup backfill (e.g.
    //     object storage briefly unreachable when bodies were
    //     read) would make live layers look orphaned and GC would
    //     delete them. We skip the *live* pass while refs are
    //     incomplete or the readiness query itself fails. Each
    //     live tick retries the backfill first (#6970), so GC
    //     resumes once refs are complete, without a restart.
    //
    //  2. Dry-run default: unless BLOB_GC_ENABLED is set, the
    //     pass runs in dry-run mode and never deletes. A dry-run
    //     pass is always safe to run, even when the readiness
    //     gate is not yet satisfied, so we only enforce the gate
    //     when about to delete for real.
    let blob_gc_dry_run_this_tick = blob_gc_dry_run || !blob_gc_refs_ready(service, gate_db).await;

    // Two-phase mark-and-sweep (#1660). Phase A marks aged orphan
    // candidates (`pending_delete_at`, a pure row update with no
    // storage I/O) every tick; Phase B sweeps blobs marked at
    // least `blob_gc_sweep_grace_secs` ago that are still orphan,
    // deleting storage then row under the same push-path row lock.
    // Splitting the phases keeps storage deletion out of the
    // commit-then-delete TOCTOU: a re-push in the mark->sweep
    // window resurrects the blob (clears the marker under the lock)
    // so the sweep skips it. Both phases honour the dry-run /
    // readiness gate above — in dry-run neither writes nor clears a
    // marker and nothing is deleted.
    if lease_lost("blob_gc_mark") {
        return;
    }
    match service.run_blob_gc_mark(blob_gc_dry_run_this_tick).await {
        Ok(result) => {
            if result.dry_run && result.storage_keys_deleted > 0 {
                tracing::info!(
                    "Blob GC (dry-run): would mark {} orphan blobs pending deletion \
                     (set BLOB_GC_ENABLED=true to enable mark-and-sweep)",
                    result.storage_keys_deleted,
                );
            } else if !result.dry_run && result.storage_keys_deleted > 0 {
                tracing::info!(
                    "Blob GC: marked {} orphan blobs pending deletion",
                    result.storage_keys_deleted,
                );
            }
            if !result.errors.is_empty() {
                tracing::warn!("Blob GC mark completed with {} errors", result.errors.len());
                for err in &result.errors {
                    tracing::warn!(gc_error = %err, "Blob GC mark error");
                }
            }
        }
        Err(e) => {
            tracing::warn!("Blob GC mark pass failed: {}", e);
        }
    }

    // The destructive phase: never begin a sweep another replica now owns.
    if lease_lost("blob_gc_sweep") {
        return;
    }
    match service
        .run_blob_gc_sweep(blob_gc_dry_run_this_tick, blob_gc_sweep_grace_secs)
        .await
    {
        Ok(result) => {
            if result.dry_run && result.storage_keys_deleted > 0 {
                tracing::info!(
                    "Blob GC (dry-run): would sweep {} marked blob objects, {} bytes \
                     (set BLOB_GC_ENABLED=true to delete)",
                    result.storage_keys_deleted,
                    result.bytes_freed
                );
            } else if !result.dry_run && result.storage_keys_deleted > 0 {
                tracing::info!(
                    "Blob GC: swept {} blob objects, freed {} bytes",
                    result.storage_keys_deleted,
                    result.bytes_freed
                );
                metrics_service::record_cleanup("blob_gc", result.storage_keys_deleted as u64);
            }
            if !result.errors.is_empty() {
                tracing::warn!(
                    "Blob GC sweep completed with {} errors",
                    result.errors.len()
                );
                for err in &result.errors {
                    tracing::warn!(gc_error = %err, "Blob GC sweep error");
                }
            }
        }
        Err(e) => {
            tracing::warn!("Blob GC sweep pass failed: {}", e);
        }
    }

    // Post-GC refresh (#2056): recompute deduplicated storage stats
    // now that this tick's reclaim has settled so the materialized
    // table reflects the post-GC footprint. Reporting-only.
    if lease_lost("storage_stats_recompute") {
        return;
    }
    if let Err(e) = stats_service.recompute_all().await {
        // `recompute_all` already retries a lock-order loss a bounded number
        // of times (#4004), so reaching here is not transient. Loud, and with
        // the SQLSTATE the rendered message omits: this is the last thing the
        // tick does and nothing downstream notices a stale snapshot.
        tracing::error!(
            sqlstate = %e.sqlstate().unwrap_or_else(|| "-".to_string()),
            "Post-GC storage-stats refresh failed: {}",
            e
        );
    }
}

// ---------------------------------------------------------------------------
// Periodic job plumbing
// ---------------------------------------------------------------------------
//
// Each background job below is a value with one `tick` (a single run of the
// job) and `spawn_all` only builds the jobs and hands them to a driver. The
// drivers own the timing: [`run_on_interval`] sleeps the startup delay and then
// ticks once per period, [`run_on_cron`] ticks at each occurrence of a cron
// schedule. Keeping the job bodies out of the `loop { ticker.tick() }` lets a
// test run one tick directly, and the timing with tokio's paused clock.

/// When a [`ScheduledJob`] runs next, asked after each of its ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextRun {
    /// At the next tick of the job's interval (every job but one).
    Interval,
    /// A full interval from now: the interval restarts.
    RestartInterval,
    /// After this delay, ahead of the interval.
    After(Duration),
}

/// One periodic background job started by [`spawn_all`].
trait ScheduledJob: Send + 'static {
    /// One run of the job. Failures are logged here, never returned: a failed
    /// run must not end the job's loop.
    fn tick(&mut self) -> impl std::future::Future<Output = ()> + Send;

    /// When to run next.
    fn next_run(&self) -> NextRun {
        NextRun::Interval
    }
}

/// Sleep `startup`, then run `job` once per `period` for ever, with `missed`
/// deciding how ticks that fell behind are caught up.
async fn run_on_interval<J: ScheduledJob>(
    startup: Duration,
    period: Duration,
    missed: MissedTickBehavior,
    mut job: J,
) {
    tokio::time::sleep(startup).await;
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(missed);
    let mut next = NextRun::Interval;
    loop {
        match next {
            NextRun::After(delay) => tokio::time::sleep(delay).await,
            NextRun::Interval | NextRun::RestartInterval => {
                ticker.tick().await;
            }
        }
        job.tick().await;
        next = job.next_run();
        if next == NextRun::RestartInterval {
            ticker.reset();
        }
    }
}

/// A cron-driven job's schedule: the configured expression, and what runs
/// when it does not parse.
struct CronSpec {
    /// The configured expression (5, 6 or 7 fields).
    expression: String,
    /// The setting it came from, named in the warning for an invalid one.
    setting: &'static str,
    /// The schedule used when `expression` is invalid.
    default_expression: &'static str,
    /// `default_expression` in words, for the same warning.
    default_description: &'static str,
    /// The delay used when the next occurrence is already in the past.
    fallback_delay: Duration,
}

impl CronSpec {
    /// The schedule to run on: the configured one, else the default.
    fn schedule(&self) -> Schedule {
        let normalized = normalize_cron_expression(&self.expression);
        match parse_cron_schedule(&normalized) {
            Some(s) => s,
            None => {
                tracing::warn!(
                    "Invalid {} '{}', falling back to {}",
                    self.setting,
                    self.expression,
                    self.default_description,
                );
                Schedule::from_str(self.default_expression).expect("default cron is valid")
            }
        }
    }
}

/// Sleep `startup`, then run `job` at every occurrence of `spec` for ever.
async fn run_on_cron<J: ScheduledJob>(startup: Duration, spec: CronSpec, mut job: J) {
    tokio::time::sleep(startup).await;
    let schedule = spec.schedule();
    loop {
        let next = schedule
            .upcoming(Utc)
            .next()
            .expect("cron schedule should always have a next occurrence");
        let delay = (next - Utc::now()).to_std().unwrap_or(spec.fallback_delay);
        tokio::time::sleep(delay).await;
        job.tick().await;
    }
}

/// Run `work` as the holder of the singleton lease `lease_name`, or skip it
/// (logging `skip_message`) when another replica holds the lease.
///
/// A pass can outlive the lease TTL, which would let a second replica start a
/// duplicate pass, so the lease is heartbeated for as long as `work` runs, and
/// `work` gets the lease-loss token so a lost lease stops it at its next
/// boundary instead of letting it finish concurrently with the new owner's
/// (#3502). The lease is released afterwards: the next occurrence goes to
/// whichever replica claims it first.
async fn with_renewed_lease<F, Fut>(
    db: &PgPool,
    lease_name: &str,
    ttl_secs: f64,
    skip_message: &str,
    work: F,
) where
    F: FnOnce(tokio_util::sync::CancellationToken) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let Some(lease) =
        crate::services::cluster_work::try_acquire_scheduler_lease_quiet(db, lease_name, ttl_secs)
            .await
    else {
        tracing::debug!("{}", skip_message);
        return;
    };
    let (renewal, lost) = lease.spawn_renewal_with_cancellation(db.clone(), ttl_secs);
    work(lost).await;
    drop(renewal);
    lease.release(db).await;
}

// ---------------------------------------------------------------------------
// The jobs
// ---------------------------------------------------------------------------

/// Daily metrics snapshot (runs every hour, captures once per day via UPSERT).
struct MetricsSnapshotJob {
    service: AnalyticsService,
}

impl ScheduledJob for MetricsSnapshotJob {
    async fn tick(&mut self) {
        tracing::debug!("Running daily metrics snapshot");

        if let Err(e) = self.service.capture_daily_snapshot().await {
            tracing::warn!("Failed to capture daily storage snapshot: {}", e);
        }
        if let Err(e) = self.service.capture_repository_snapshots().await {
            tracing::warn!("Failed to capture repository snapshots: {}", e);
        }
    }
}

/// Prometheus gauge metrics updater.
struct GaugeMetricsJob {
    db: PgPool,
}

impl ScheduledJob for GaugeMetricsJob {
    async fn tick(&mut self) {
        if let Err(e) = update_gauge_metrics(&self.db).await {
            tracing::warn!("Failed to update gauge metrics: {}", e);
        }
    }
}

/// Lapsed finding acknowledgements (#5153). Every gate reads `expires_at`
/// itself; this writes the audit row and refreshes stored scores.
struct LapsedAcknowledgementsJob {
    service: crate::services::finding_acknowledgements::FindingAcknowledgementService,
}

impl ScheduledJob for LapsedAcknowledgementsJob {
    async fn tick(&mut self) {
        if let Err(e) = self.service.record_expired().await {
            tracing::warn!("Failed to record lapsed acknowledgements: {}", e);
        }
    }
}

/// Migration jobs whose replica died (#6253): pause `running` jobs whose
/// worker claim lapsed so `/resume` takes them. DB-only and idempotent
/// (`IdempotentDbOnly`).
struct StaleMigrationJobsJob {
    service: crate::services::migration_service::MigrationService,
}

impl ScheduledJob for StaleMigrationJobsJob {
    async fn tick(&mut self) {
        if let Err(e) = self.service.pause_stale_running_jobs().await {
            tracing::warn!(
                "Failed to pause migration jobs whose worker was lost: {}",
                e
            );
        }
    }
}

/// MCP introspection queue (#5253): return expired worker claims and re-queue
/// remote probes that are due. DB-only and idempotent (`IdempotentDbOnly`):
/// one open job per target is a unique index.
struct McpIntrospectionJob {
    db: PgPool,
}

impl ScheduledJob for McpIntrospectionJob {
    async fn tick(&mut self) {
        crate::services::mcp_introspection::scheduler_tick(&self.db).await;
    }
}

/// Rules whose target row is gone (#7228): artifact rules after a hard
/// delete, any rule restored from an older backup. DB-only and idempotent
/// (`IdempotentDbOnly`).
struct PermissionTargetSweepJob {
    db: PgPool,
}

impl ScheduledJob for PermissionTargetSweepJob {
    async fn tick(&mut self) {
        match crate::services::permission_service::delete_rules_on_missing_targets(&self.db).await {
            Ok(removed) => {
                for rule in &removed {
                    tracing::info!(
                        rule_id = %rule.id,
                        target_type = %rule.target_type,
                        target_id = %rule.target_id,
                        "Removed permission rule {} on {} {}: its target is gone",
                        rule.id,
                        rule.target_type,
                        rule.target_id
                    );
                }
            }
            Err(e) => tracing::warn!("Permission rule target sweep failed: {}", e),
        }
    }
}

/// API-token cache invalidation map prune.
///
/// The invalidation map records when each user's API-token cache entries
/// were marked stale. Entries older than 2 * API_TOKEN_CACHE_TTL_SECS
/// (10 min) are no longer needed because any cache entry they would
/// reject has itself expired. Pruning during invalidate_user_token_cache_entries
/// covers the high-churn case; this periodic task keeps memory bounded
/// when deactivations are infrequent. Issue #931.
struct TokenInvalidationPruneJob;

impl ScheduledJob for TokenInvalidationPruneJob {
    async fn tick(&mut self) {
        let dropped = crate::services::auth_service::prune_stale_user_token_invalidations();
        if dropped > 0 {
            tracing::debug!(
                "Pruned {} stale API-token cache invalidation entries",
                dropped
            );
        }
    }
}

/// Refresh-token and TOTP-pending jti table cleanup. Drops rows whose
/// underlying JWT expired more than `grace` ago. The grace allows admins /
/// forensics to inspect recently-replayed tokens (their `revoked_at` row would
/// otherwise vanish the moment the JWT expired). Issue #1174.
struct JtiCleanupJob {
    db: PgPool,
    grace: chrono::Duration,
}

impl ScheduledJob for JtiCleanupJob {
    async fn tick(&mut self) {
        use crate::services::auth_service::AuthService;
        match AuthService::cleanup_expired_refresh_token_jti(&self.db, self.grace).await {
            Ok(0) => {}
            Ok(n) => {
                tracing::debug!("Pruned {} expired refresh_token_jti rows", n);
            }
            Err(e) => {
                tracing::warn!("refresh_token_jti cleanup failed: {}", e);
            }
        }
        match AuthService::cleanup_expired_totp_pending_jti(&self.db, self.grace).await {
            Ok(0) => {}
            Ok(n) => {
                tracing::debug!("Pruned {} expired totp_pending_jti rows", n);
            }
            Err(e) => {
                tracing::warn!("totp_pending_jti cleanup failed: {}", e);
            }
        }
    }
}

/// Finish API-token revocation cascades that stopped partway
/// (GHSA-756c-4f93-5cmr): a revoked token whose children are still live.
/// No lease: every pass is idempotent, and two replicas racing on the same
/// tree retry a deadlocked pass.
struct UnfinishedRevocationSweepJob {
    db: PgPool,
}

impl ScheduledJob for UnfinishedRevocationSweepJob {
    async fn tick(&mut self) {
        match crate::services::auth_service::sweep_unfinished_revocations(&self.db).await {
            Ok(0) => {}
            Ok(n) => {
                tracing::warn!(
                    revoked = n,
                    "Revoked API tokens minted with a token that was already revoked (a revocation cascade that had not finished)"
                );
            }
            Err(e) => {
                tracing::warn!("unfinished API token revocation sweep failed: {}", e);
            }
        }
    }
}

/// Health monitoring.
///
/// Singleton lease (cluster_work): without it every replica writes a
/// health-log row per interval and the alert_state upsert advances
/// consecutive_failures by replica count. Holding (not releasing) the
/// lease pins the job to one healthy replica — the same owner renews on
/// each 60s tick — while the 90s TTL hands the job over within ~30s of
/// that replica dying.
struct HealthMonitorJob {
    db: PgPool,
    lease_name: &'static str,
    monitor: HealthMonitorService,
    config: Config,
    storage: Arc<dyn crate::storage::StorageBackend>,
}

impl ScheduledJob for HealthMonitorJob {
    async fn tick(&mut self) {
        let Some(_lease) = crate::services::cluster_work::try_acquire_scheduler_lease_quiet(
            &self.db,
            self.lease_name,
            90.0,
        )
        .await
        else {
            tracing::debug!("Another replica owns the health monitor lease; skipping");
            return;
        };
        match self
            .monitor
            .check_all_services(&self.config, Some(&self.storage))
            .await
        {
            Ok(results) => {
                for entry in &results {
                    if entry.status != "healthy" {
                        tracing::warn!(
                            "Service '{}' is {}: {:?}",
                            entry.service_name,
                            entry.status,
                            entry.message
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!("Health monitoring cycle failed: {}", e);
            }
        }
    }
}

/// Expired SSO session cleanup (#6657): deletes the login state of SSO flows
/// that were started but never completed. Every unauthenticated visit to an
/// enabled provider's login URL writes one `sso_sessions` row, and only a
/// completed callback used to remove it. One replica at a time; the lease is
/// renewed for the whole pass and a lost lease stops it between batches.
struct SsoSessionCleanupJob {
    db: PgPool,
    lease_name: &'static str,
}

impl ScheduledJob for SsoSessionCleanupJob {
    async fn tick(&mut self) {
        use crate::services::auth_config_service::{self as auth_config, AuthConfigService};
        let db = &self.db;
        with_renewed_lease(
            db,
            self.lease_name,
            auth_config::SSO_SESSION_CLEANUP_LEASE_TTL_SECS,
            "Another replica owns the SSO session cleanup lease",
            |lost| async move {
                match AuthConfigService::cleanup_expired_sessions(
                    db,
                    auth_config::SSO_SESSION_CLEANUP_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(rows_deleted = n, "Removed expired SSO login sessions"),
                    Err(e) => tracing::warn!("Expired SSO session cleanup failed: {}", e),
                }
                // The SAML assertion replay cache (GHSA-rppm-2gv9-j7rr).
                match crate::services::saml_service::cleanup_expired_consumed_assertions(
                    db,
                    auth_config::SSO_SESSION_CLEANUP_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!(rows_deleted = n, "Removed expired used SAML assertions")
                    }
                    Err(e) => tracing::warn!("Used SAML assertion cleanup failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Expired SSO exchange code cleanup (#6658): deletes exchange codes that were
/// never redeemed, shortly after they expire. A code is removed when it is
/// redeemed, so only abandoned logins leave one behind. One replica at a time;
/// the lease is renewed for the whole pass and a lost lease stops it between
/// batches.
struct SsoExchangeCodeCleanupJob {
    db: PgPool,
    lease_name: &'static str,
}

impl ScheduledJob for SsoExchangeCodeCleanupJob {
    async fn tick(&mut self) {
        use crate::services::auth_config_service::{self as auth_config, AuthConfigService};
        let db = &self.db;
        with_renewed_lease(
            db,
            self.lease_name,
            auth_config::SSO_EXCHANGE_CODE_CLEANUP_LEASE_TTL_SECS,
            "Another replica owns the SSO exchange code cleanup lease",
            |lost| async move {
                match AuthConfigService::cleanup_expired_exchange_codes(
                    db,
                    auth_config::SSO_EXCHANGE_CODE_CLEANUP_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(rows_deleted = n, "Removed expired SSO exchange codes"),
                    Err(e) => tracing::warn!("Expired SSO exchange code cleanup failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Health log retention (#6656): deletes `service_health_log` rows older than
/// `HEALTH_LOG_RETENTION_DAYS` (default 30). The health monitor writes one row
/// per probed service every minute, so without this the table grows for as
/// long as the instance runs. One replica at a time; the lease is renewed for
/// the whole pass and a lost lease stops it between batches (#3502).
struct HealthLogRetentionJob {
    db: PgPool,
    lease_name: &'static str,
    monitor: HealthMonitorService,
    days: i32,
}

impl ScheduledJob for HealthLogRetentionJob {
    async fn tick(&mut self) {
        use crate::services::health_monitor_service as health;
        let (monitor, days) = (&self.monitor, self.days);
        with_renewed_lease(
            &self.db,
            self.lease_name,
            health::HEALTH_LOG_RETENTION_LEASE_TTL_SECS,
            "Another replica owns the health log retention lease",
            |lost| async move {
                match monitor
                    .cleanup_health_log(days, health::HEALTH_LOG_RETENTION_BATCH_SIZE, Some(&lost))
                    .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(
                        retention_days = days,
                        rows_deleted = n,
                        "Health log retention pass"
                    ),
                    Err(e) => tracing::warn!("Health log retention pass failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Metric snapshot retention (#6659): deletes daily `storage_metrics` and
/// `repository_metrics` snapshots older than `METRICS_SNAPSHOT_RETENTION_DAYS`
/// (default 400). The snapshot job adds one row a day, plus one per
/// repository, so without this both tables grow for as long as the instance
/// runs. One replica at a time; the lease is renewed for the whole pass and a
/// lost lease stops it between batches.
struct MetricsSnapshotRetentionJob {
    db: PgPool,
    lease_name: &'static str,
    service: AnalyticsService,
    days: i32,
}

impl ScheduledJob for MetricsSnapshotRetentionJob {
    async fn tick(&mut self) {
        use crate::services::analytics_service as analytics;
        let (service, days) = (&self.service, self.days);
        with_renewed_lease(
            &self.db,
            self.lease_name,
            analytics::METRICS_SNAPSHOT_RETENTION_LEASE_TTL_SECS,
            "Another replica owns the metric snapshot retention lease",
            |lost| async move {
                match service
                    .cleanup_old_snapshots(
                        days,
                        analytics::METRICS_SNAPSHOT_RETENTION_BATCH_SIZE,
                        Some(&lost),
                    )
                    .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(
                        retention_days = days,
                        rows_deleted = n,
                        "Metric snapshot retention pass"
                    ),
                    Err(e) => tracing::warn!("Metric snapshot retention pass failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Scan result retention (#7233): deletes scan results that a newer complete
/// scan of the same artifact and scan type replaced, once they are older than
/// `SCAN_RESULT_RETENTION_DAYS` (default 365), with their findings. Without it
/// `scan_results` and `scan_findings` grow with every scan for as long as the
/// instance runs. One replica at a time; the lease is renewed for the whole
/// pass and a lost lease stops it between batches (#3502).
struct ScanResultRetentionJob {
    db: PgPool,
    lease_name: &'static str,
    days: i32,
}

impl ScheduledJob for ScanResultRetentionJob {
    async fn tick(&mut self) {
        use crate::services::scan_result_retention as retention;
        let (db, days) = (&self.db, self.days);
        with_renewed_lease(
            &self.db,
            self.lease_name,
            retention::SCAN_RESULT_RETENTION_LEASE_TTL_SECS,
            "Another replica owns the scan result retention lease",
            |lost| async move {
                match retention::prune_superseded_scan_results(
                    db,
                    days,
                    retention::SCAN_RESULT_RETENTION_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(
                        retention_days = days,
                        scan_results_deleted = n,
                        "Scan result retention pass"
                    ),
                    Err(e) => tracing::warn!("Scan result retention pass failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Lifecycle policy execution.
///
/// Singleton lease (cluster_work): every replica evaluates the same due
/// policies from last_run_at, so without coordination each due policy
/// executes once per replica (duplicate soft-delete scans, metrics, and
/// last_run bookkeeping). The lease is released after the tick — the
/// fresh last_run_at then gates the next replica's is_policy_due check —
/// and the 1h TTL bounds a crashed mid-execution holder. A cycle over many
/// policies can outlive the TTL, so the lease is heartbeated and a lost lease
/// stops the destructive sweep (#3502).
struct LifecycleJob {
    db: PgPool,
    lease_name: &'static str,
    service: LifecycleService,
}

impl ScheduledJob for LifecycleJob {
    async fn tick(&mut self) {
        tracing::debug!("Checking for due lifecycle policies");
        let service = &self.service;
        with_renewed_lease(
            &self.db,
            self.lease_name,
            LIFECYCLE_LEASE_TTL_SECS,
            "Another replica owns the lifecycle lease; skipping tick",
            |lease_lost| async move {
                match service.execute_due_policies(&lease_lost).await {
                    Ok(results) => report_lifecycle_cycle(&results),
                    Err(e) => tracing::warn!("Lifecycle policy execution failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Stuck-scan janitor.
///
/// Pre-allocated `scan_results` rows can be left wedged in `status='running'`
/// when the scan worker crashes mid-flight (OOM, pod evicted, panic, deploy
/// mid-scan). Without this sweep they accumulate forever, polluting
/// dashboards and the dedup path. Reaps rows whose `started_at` predates
/// `stuck_scan_threshold_secs` (issue #1015).
///
/// Multi-replica safety (PR #1212 audit, H3): `cleanup_stuck_scans_with_limit`
/// takes `pg_try_advisory_xact_lock(STUCK_SCAN_LOCK_ID)` inside the
/// reap transaction so only one replica writes audit rows per tick.
struct StuckScanJob {
    service: ScanResultService,
    threshold_secs: u64,
    reap_limit: i64,
}

impl ScheduledJob for StuckScanJob {
    async fn tick(&mut self) {
        tracing::debug!("Sweeping for stuck 'running' scan_results rows");

        match self
            .service
            .cleanup_stuck_scans_with_limit(
                Duration::from_secs(self.threshold_secs),
                self.reap_limit,
            )
            .await
        {
            Ok(reaped) if reaped > 0 => {
                tracing::info!(
                    "Stuck-scan janitor: reaped {} orphaned scan_results rows (threshold: {}s)",
                    reaped,
                    self.threshold_secs,
                );
                metrics_service::record_cleanup("stuck_scans", reaped);
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("Stuck-scan janitor sweep failed: {}", e);
            }
        }
    }
}

/// Storage scrub (#3910): report-only, bounded per pass by `opts`, resuming
/// from the persisted cursor. The service's cluster-wide advisory lock keeps
/// replicas (and a concurrent admin-triggered run) from scrubbing at the same
/// time; a tick that loses the lock is skipped.
struct StorageScrubJob {
    service: crate::services::storage_scrub_service::StorageScrubService,
    opts: crate::services::storage_scrub_service::ScrubOptions,
}

impl ScheduledJob for StorageScrubJob {
    async fn tick(&mut self) {
        match self.service.run(&self.opts).await {
            Ok(r) if r.corrupt + r.missing > 0 => tracing::error!(
                corrupt = r.corrupt,
                missing = r.missing,
                checked = r.objects_checked,
                "Storage scrub found damaged objects; see GET /api/v1/admin/storage-scrub/findings"
            ),
            Ok(r) => tracing::debug!(checked = r.objects_checked, "Storage scrub pass clean"),
            Err(crate::error::AppError::Conflict(_)) => {
                tracing::debug!("Storage scrub already running elsewhere; skipping tick")
            }
            Err(e) => tracing::warn!("Storage scrub pass failed: {}", e),
        }
    }
}

/// LDAP directory reconcile (#3830): re-read each active LDAP user, re-sync
/// their LDAP group memberships and admin status, and -- only with
/// `LDAP_SYNC_DEACTIVATE=true` -- deactivate users the directory no longer
/// has. One replica runs a pass at a time (advisory lock); the pass logs its
/// own summary.
struct LdapSyncJob {
    db: PgPool,
    auth: Arc<crate::services::auth_service::AuthService>,
    settings: Arc<crate::services::ldap_sync_service::LdapSyncSettings>,
}

impl ScheduledJob for LdapSyncJob {
    async fn tick(&mut self) {
        // Each pass runs as its own task so a panic inside it is reported
        // here instead of ending the job's loop for good.
        let (db, auth, settings) = (self.db.clone(), self.auth.clone(), self.settings.clone());
        let pass = tokio::spawn(async move {
            crate::services::ldap_sync_service::run_ldap_sync(&db, &auth, &settings).await
        });
        match pass.await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!("LDAP directory reconcile pass failed: {}", e),
            Err(e) => tracing::error!("LDAP directory reconcile pass panicked: {}", e),
        }
    }
}

/// Storage garbage collection (cron-based, default: hourly).
///
/// Multi-replica safety (#3384/#3503): without a lease, every replica
/// computes the same `next` occurrence and fires this tick at the same
/// instant, running every workload in it concurrently on every replica. The
/// singleton lease covers the WHOLE tick — `run_gc` plus the blob-GC
/// mark/sweep and the post-GC storage-stats recompute in the follow-on — so a
/// replica either owns this occurrence outright or skips it entirely. (#3385
/// leased only `run_gc`; measured with two replicas the leased
/// `maven_flat_object_owner` scan dropped to 1/minute while the un-leased
/// `oci_blobs` scans stayed at 4-6/minute, and the losing replica fired the
/// un-leased half at the same instant as the winner. #3503 closes that
/// residual gap.)
///
/// Only the scheduled tick is gated — the on-demand admin/per-repo GC
/// endpoints call `run_gc`/`run_gc_for_repository` directly and must keep
/// working even while a scheduled tick holds this lease. See
/// `StorageGcService::run_scheduled_tick`.
///
/// #3502: the tick hands its lease-loss token to the follow-on so the blob
/// sweep and the stats recompute stop at their own boundaries if this replica
/// loses the job mid-tick.
struct StorageGcJob {
    service: crate::services::storage_gc_service::StorageGcService,
    /// Kept for the blob-GC readiness gate.
    gate_db: PgPool,
    /// Post-GC storage-stats refresher (#2056): recompute the deduplicated
    /// `repository_storage_stats` right after each GC pass so the
    /// materialized numbers settle once reclaim has run. This is read-only
    /// accounting and never touches the quota path.
    stats_service: crate::services::storage_stats_service::StorageStatsService,
    blob_gc_enabled: bool,
    blob_gc_sweep_grace_secs: i64,
}

impl ScheduledJob for StorageGcJob {
    async fn tick(&mut self) {
        let (gc_service, gate_db, stats_service) =
            (&self.service, &self.gate_db, &self.stats_service);
        let (blob_gc_enabled, grace_secs) = (self.blob_gc_enabled, self.blob_gc_sweep_grace_secs);
        let follow_on = move |lease_lost: tokio_util::sync::CancellationToken| async move {
            run_storage_gc_tick_follow_on(
                gc_service,
                gate_db,
                stats_service,
                blob_gc_enabled,
                grace_secs,
                Some(&lease_lost),
            )
            .await
        };
        self.service
            .run_scheduled_tick(
                crate::services::storage_gc_service::SCHEDULED_GC_JOB_NAME,
                follow_on,
            )
            .await;
    }
}

/// Deduplicated storage-stats refresher (cron-based, default: every 4h).
/// Materializes `repository_storage_stats` / `instance_storage_stats` so the
/// storage API reads are O(1). Independent of GC so stats stay fresh even
/// when nothing is reclaimed (#2056). Read-only: never affects quota.
struct StorageStatsJob {
    service: crate::services::storage_stats_service::StorageStatsService,
}

impl ScheduledJob for StorageStatsJob {
    async fn tick(&mut self) {
        tracing::debug!("Running scheduled deduplicated storage-stats refresh");
        // Cluster-leased (#3503): one replica per occurrence. The job name is
        // operator-visible in `scheduler_leases`.
        self.service
            .run_scheduled_refresh(
                crate::services::storage_stats_service::SCHEDULED_STORAGE_STATS_JOB_NAME,
            )
            .await;
    }
}

/// Usage-ledger reconciler (PF-007 #2523). Trues up
/// `repository_usage_ledger` against the authoritative live sums so drift
/// from any write path that did not maintain the ledger self-heals. Cheap
/// index-ranged aggregates off the request path; the mandatory safety net
/// behind the ledger-serialized quota admission.
struct UsageLedgerJob {
    service: crate::services::repository_service::RepositoryService,
}

impl ScheduledJob for UsageLedgerJob {
    async fn tick(&mut self) {
        match self.service.reconcile_all_usage_ledgers().await {
            Ok(report) if report.repositories_repaired > 0 => {
                tracing::warn!(
                    repositories_checked = report.repositories_checked,
                    repositories_repaired = report.repositories_repaired,
                    drift_bytes = report.total_drift_bytes,
                    "Repaired repository_usage_ledger drift"
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("Usage-ledger reconciliation failed: {}", e);
            }
        }
    }
}

/// Trigger-kept row counts behind `/admin/stats` (#3094, migration 414).
/// Seeds any table not seeded yet (the first run after the upgrade; until
/// then the endpoint keeps its live COUNT(*)), compacts the delta rows so a
/// read sums a handful of rows, and trues every table up once a day on one
/// replica (scheduler lease, skipped while fresh): the drift safety net for
/// writes made with triggers off.
struct RowCountsJob {
    db: PgPool,
}

impl ScheduledJob for RowCountsJob {
    async fn tick(&mut self) {
        match crate::services::row_counts::seed_missing(&self.db).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(tables = n, "Seeded trigger-kept row counts"),
            Err(e) => tracing::warn!("Row-count seeding failed: {}", e),
        }
        // Lease-gated and skipped while every table was trued up in the last
        // 23 h: one full COUNT(*) per table per day for the whole cluster, not
        // one per replica.
        match crate::services::row_counts::true_up_if_due(&self.db).await {
            Ok(done) => {
                for (table, drift) in done {
                    if let Some(drift) = drift.filter(|d| *d != 0) {
                        tracing::warn!(table, drift, "Repaired trigger-kept row-count drift");
                    }
                }
            }
            Err(e) => tracing::warn!("Row-count true-up failed: {}", e),
        }
        if let Err(e) = crate::services::row_counts::compact(&self.db).await {
            tracing::warn!("Row-count compaction failed: {}", e);
        }
    }
}

/// Backup schedule execution.
struct BackupSchedulesJob {
    db: PgPool,
    config: Config,
    storage_registry: Arc<crate::storage::StorageRegistry>,
}

impl ScheduledJob for BackupSchedulesJob {
    async fn tick(&mut self) {
        if let Err(e) =
            execute_due_backup_schedules(&self.db, &self.config, &self.storage_registry).await
        {
            tracing::warn!("Backup schedule check failed: {}", e);
        }
    }
}

/// Sync policy re-evaluation.
struct SyncPolicyJob {
    db: PgPool,
}

impl ScheduledJob for SyncPolicyJob {
    async fn tick(&mut self) {
        tracing::debug!("Running periodic sync policy evaluation");

        let svc = SyncPolicyService::new(self.db.clone());
        if let Err(e) = svc.evaluate_policies().await {
            tracing::warn!("Periodic sync policy evaluation failed: {}", e);
        }
    }
}

/// Webhook previous-secret cleanup. Clears the overlap-window ciphertext once
/// the rotation grace period expires.
struct WebhookSecretCleanupJob {
    db: PgPool,
}

impl ScheduledJob for WebhookSecretCleanupJob {
    async fn tick(&mut self) {
        match crate::api::handlers::webhooks::cleanup_expired_previous_secrets(&self.db).await {
            Ok(0) => {}
            Ok(n) => tracing::info!("Cleared {} expired webhook previous-secret entries", n),
            Err(e) => tracing::warn!("Webhook previous-secret cleanup failed: {}", e),
        }
    }
}

/// Curation upstream metadata sync (checks for repos due for sync).
///
/// Cluster-leased (#2357 S11): only one replica runs the scheduled curation
/// sync per tick. Without this every replica fans out N concurrent upstream
/// syncs. A TTL slightly above the 300s tick keeps the job pinned to its
/// current holder; if the lease table is unreachable the replica skips the
/// tick rather than crashing the loop. A sweep over many staging repos can
/// outlive the TTL (each repo is an upstream fetch + evaluate), so the lease
/// is heartbeated and a lost lease stops the sweep between repos (#3502).
struct CurationSyncJob {
    db: PgPool,
    lease_name: &'static str,
    pause: UpstreamPauseGate,
}

impl ScheduledJob for CurationSyncJob {
    async fn tick(&mut self) {
        // #5288: no upstream fetch (nor popularity lookup) while the instance
        // is disconnected; due repos sync on the first tick after the switch
        // is turned off.
        if self.pause.skip_tick(&self.db).await {
            return;
        }
        tracing::debug!("Checking for curation repos due for upstream sync");
        let db = &self.db;
        with_renewed_lease(
            db,
            self.lease_name,
            CURATION_SYNC_LEASE_TTL_SECS,
            "Curation sync: another replica holds the lease; skipping tick",
            |lost| async move {
                if let Err(e) = run_curation_sync_cycle(db, None, Some(&lost)).await {
                    tracing::warn!("Curation sync cycle failed: {}", e);
                }
            },
        )
        .await;
    }
}

/// RPM curated-version retention (#2359): one replica at a time; the lease is
/// renewed for the whole pass and a lost lease stops it between repositories
/// (#3502).
struct RpmVersionRetentionJob {
    db: PgPool,
    lease_name: &'static str,
    registry: Arc<crate::storage::StorageRegistry>,
    keep: u32,
}

impl ScheduledJob for RpmVersionRetentionJob {
    async fn tick(&mut self) {
        use crate::services::rpm_version_retention as retention;
        let (db, registry, keep) = (&self.db, &self.registry, self.keep);
        with_renewed_lease(
            db,
            self.lease_name,
            retention::RETENTION_LEASE_TTL_SECS,
            "Another replica owns the RPM version retention lease",
            |lost| async move {
                match retention::run_retention_pass(db, registry, keep, None, Some(&lost)).await {
                    Ok(r) if r.versions_pruned > 0 || r.delete_failures > 0 => tracing::info!(
                        keep,
                        versions_pruned = r.versions_pruned,
                        objects_deleted = r.objects_deleted,
                        delete_failures = r.delete_failures,
                        "RPM version retention pass"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("RPM version retention pass failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// audit_log retention (#4718): applies the `audit_retention_days` system
/// setting (read on every pass; absent, zero or negative turns it off). One
/// replica at a time; the lease is renewed for the whole pass and a lost lease
/// stops it between batches (#3502). Each pass logs one summary line.
struct AuditRetentionJob {
    db: PgPool,
    lease_name: &'static str,
}

impl AuditRetentionJob {
    /// Log the retention period in force, once at startup.
    async fn log_startup(&self) {
        use crate::services::audit_retention as retention;
        match retention::configured_retention_days(&self.db).await {
            Ok(days) => tracing::info!("{}", retention::startup_message(days)),
            Err(e) => tracing::warn!("Audit retention: could not read the setting: {}", e),
        }
    }
}

impl ScheduledJob for AuditRetentionJob {
    async fn tick(&mut self) {
        use crate::services::audit_retention as retention;
        let db = &self.db;
        let days = match retention::configured_retention_days(db).await {
            Ok(Some(days)) => days,
            Ok(None) => {
                tracing::debug!("Audit retention is off; skipping");
                return;
            }
            Err(e) => {
                tracing::warn!("Audit retention: could not read the setting: {}", e);
                return;
            }
        };
        with_renewed_lease(
            db,
            self.lease_name,
            retention::AUDIT_RETENTION_LEASE_TTL_SECS,
            "Another replica owns the audit retention lease",
            |lost| async move {
                match retention::apply_retention(
                    db,
                    Some(days),
                    retention::AUDIT_RETENTION_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(r) => tracing::info!(
                        retention_days = days,
                        rows_deleted = r.rows_deleted,
                        batches = r.batches,
                        interrupted = r.interrupted,
                        "Audit retention pass"
                    ),
                    Err(e) => tracing::warn!("Audit retention pass failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Build record retention (artifact-keeper-web#618): applies the
/// `build_retention_days` and `build_retention_keep_last` system settings
/// (read on every pass, both off by default).
struct BuildRetentionJob {
    db: PgPool,
}

impl BuildRetentionJob {
    /// Log the policy in force, once at startup.
    async fn log_startup(&self) {
        use crate::services::build_retention as retention;
        match retention::configured_policy(&self.db).await {
            Ok(policy) => tracing::info!("{}", retention::startup_message(policy)),
            Err(e) => tracing::warn!("Build retention: could not read the settings: {}", e),
        }
    }
}

impl ScheduledJob for BuildRetentionJob {
    async fn tick(&mut self) {
        use crate::services::build_retention as retention;
        match retention::configured_policy(&self.db).await {
            Ok(policy) if policy.is_off() => {
                tracing::debug!("Build retention is off, skipping")
            }
            Ok(policy) => {
                if let Err(e) = retention::run_pass(&self.db, policy).await {
                    tracing::warn!("Build retention pass failed: {}", e);
                }
            }
            Err(e) => tracing::warn!("Build retention: could not read the settings: {}", e),
        }
    }
}

/// Download statistics retention (#4541): trims download_statistics and
/// proxy_download_statistics on one replica at a time; the lease is renewed
/// for the whole pass and a lost lease stops it between batches (#3502).
struct DownloadStatsRetentionJob {
    db: PgPool,
    lease_name: &'static str,
    days: i32,
}

impl ScheduledJob for DownloadStatsRetentionJob {
    async fn tick(&mut self) {
        use crate::services::download_stats_retention as retention;
        let (db, days) = (&self.db, self.days);
        with_renewed_lease(
            db,
            self.lease_name,
            retention::DOWNLOAD_STATS_RETENTION_LEASE_TTL_SECS,
            "Another replica owns the download statistics retention lease",
            |lost| async move {
                match retention::apply_retention(
                    db,
                    Some(days),
                    retention::DOWNLOAD_STATS_RETENTION_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(r) => tracing::info!(
                        retention_days = days,
                        hosted_rows_deleted = r.hosted_rows_deleted,
                        proxy_rows_deleted = r.proxy_rows_deleted,
                        batches = r.batches,
                        interrupted = r.interrupted,
                        "Download statistics retention pass"
                    ),
                    Err(e) => tracing::warn!("Download statistics retention pass failed: {}", e),
                }
            },
        )
        .await;
    }
}

/// Proxy-cache re-catalog sweep (#6429): restores the catalog row of a cached
/// entry whose row was lost (the async catalog commit of #5635, or a failed
/// best-effort write). One replica at a time; the lease is renewed for the
/// whole pass and a lost lease stops it between pages.
///
/// A chunk that stopped mid-walk is continued after a short pause; the
/// interval separates complete walks, and the next walk starts a full
/// interval after a complete one ended, however long it took.
struct RecatalogJob {
    db: PgPool,
    lease_name: &'static str,
    sweep: crate::services::proxy_cache_recatalog::RecatalogSweep,
    /// The last pass stopped mid-walk and is continued soon.
    mid_walk: bool,
    /// The last pass completed a walk.
    completed: bool,
}

impl ScheduledJob for RecatalogJob {
    async fn tick(&mut self) {
        use crate::services::proxy_cache_recatalog as recatalog;
        self.mid_walk = false;
        self.completed = false;
        let Some(lease) = crate::services::cluster_work::try_acquire_scheduler_lease_quiet(
            &self.db,
            self.lease_name,
            recatalog::LEASE_TTL_SECS,
        )
        .await
        else {
            tracing::debug!("Another replica owns the proxy-cache re-catalog lease");
            return;
        };
        let (renewal, lost) =
            lease.spawn_renewal_with_cancellation(self.db.clone(), recatalog::LEASE_TTL_SECS);
        match self.sweep.run_pass(Some(&lost), Some(&lease)).await {
            Ok(report) => {
                recatalog::log_pass(&report);
                self.mid_walk = !report.complete && !report.interrupted;
                self.completed = report.complete;
            }
            Err(e) => tracing::warn!("Proxy-cache re-catalog pass failed: {}", e),
        }
        drop(renewal);
        lease.release(&self.db).await;
    }

    fn next_run(&self) -> NextRun {
        if self.mid_walk {
            NextRun::After(crate::services::proxy_cache_recatalog::CONTINUE_DELAY)
        } else if self.completed {
            NextRun::RestartInterval
        } else {
            NextRun::Interval
        }
    }
}

/// Proxy-cache placeholder sweep (#6648): deletes the catalog placeholders
/// older than the fill timeout, left by fills that never committed, then the
/// negative-cache renewals whose window has passed (#7443). One replica at a
/// time; the lease is renewed for the whole pass and a lost lease
/// stops it between batches.
struct PlaceholderSweepJob {
    db: PgPool,
    older_than: Duration,
}

/// Scheduler lease of [`PlaceholderSweepJob`].
const PLACEHOLDER_SWEEP_LEASE_NAME: &str = "proxy_cache_placeholder_sweep";

impl ScheduledJob for PlaceholderSweepJob {
    async fn tick(&mut self) {
        use crate::services::proxy_catalog;
        let (db, older_than) = (&self.db, self.older_than);
        with_renewed_lease(
            db,
            PLACEHOLDER_SWEEP_LEASE_NAME,
            300.0,
            "Another replica owns the proxy-cache placeholder and negative renewal sweep lease",
            |lost| async move {
                match proxy_catalog::sweep_unfilled_placeholders(
                    db,
                    older_than,
                    proxy_catalog::PLACEHOLDER_SWEEP_BATCH_SIZE,
                    Some(&lost),
                )
                .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(
                        removed = n,
                        "Removed proxy-cache placeholders of fills that never committed"
                    ),
                    Err(e) => tracing::warn!("Proxy-cache placeholder sweep failed: {}", e),
                }
                // #7443: expired negative-cache renewals are inert, drop them
                while !lost.is_cancelled() {
                    match proxy_catalog::sweep_expired_negative_renewals(
                        db,
                        proxy_catalog::PLACEHOLDER_SWEEP_BATCH_SIZE,
                    )
                    .await
                    {
                        Ok(n) if n == proxy_catalog::PLACEHOLDER_SWEEP_BATCH_SIZE as u64 => {}
                        Ok(_) => break,
                        Err(e) => {
                            tracing::warn!("Proxy-cache negative renewal sweep failed: {}", e);
                            break;
                        }
                    }
                }
            },
        )
        .await;
    }
}

/// Chunked upload session cleanup + orphaned staging sweeps.
///
/// #1654: the DB-tracked session reaper only covers uploads that inserted a
/// session row. A monolithic incus upload — or a chunked one killed before its
/// INSERT — stages bytes to a file with no DB row, so a receive cut short by
/// OOM / eviction / restart leaves an orphan that nothing reaps; the incus
/// sweep runs on the same cadence and 24h threshold as the session reaper.
/// #3922: the reaper also purges staged chunk objects of failed, cancelled
/// and expired sessions, which live in each repository's storage backend.
struct UploadCleanupJob {
    db: PgPool,
    storage_path: String,
    registry: Arc<crate::storage::StorageRegistry>,
}

impl ScheduledJob for UploadCleanupJob {
    async fn tick(&mut self) {
        tracing::debug!("Cleaning up expired upload sessions");

        match crate::services::upload_service::UploadService::cleanup_expired(
            &self.db,
            &self.registry,
        )
        .await
        {
            Ok(count) if count > 0 => {
                tracing::info!("Cleaned up {} expired upload sessions", count);
            }
            Err(e) => {
                tracing::warn!("Upload session cleanup failed: {}", e);
            }
            _ => {}
        }

        let scratch = std::path::Path::new(&self.storage_path).join(".uploads");
        let stale_scratch =
            crate::services::upload_service::sweep_stale_assembly_scratch(&scratch).await;
        if stale_scratch > 0 {
            tracing::info!(
                "Removed {} stale chunked-upload scratch file(s)",
                stale_scratch
            );
        }

        // #3916: generic uploads staged on object storage by a replica that
        // died before promoting or deleting them.
        let stale_staging =
            crate::api::handlers::proxy_helpers::sweep_stale_generic_upload_staging(
                &self.db,
                &self.registry,
                crate::api::handlers::proxy_helpers::GENERIC_UPLOAD_STAGING_MAX_AGE_HOURS,
            )
            .await;
        if stale_staging > 0 {
            tracing::info!(
                "Removed {} orphaned generic upload staging object(s)",
                stale_staging
            );
        }

        let swept =
            crate::api::handlers::incus::sweep_orphan_staging_files(&self.storage_path, 24).await;
        if swept > 0 {
            tracing::info!("Swept {} orphaned incus staging file(s)", swept);
        }
    }
}

/// Password expiry notifications.
struct PasswordExpiryJob {
    db: PgPool,
    smtp: Arc<SmtpService>,
    expiry_days: u32,
    warning_tiers: Vec<u32>,
}

impl ScheduledJob for PasswordExpiryJob {
    async fn tick(&mut self) {
        tracing::debug!("Checking for password expiry notifications");

        match crate::services::password_expiry_service::send_expiry_notifications(
            &self.db,
            &self.smtp,
            self.expiry_days,
            &self.warning_tiers,
        )
        .await
        {
            Ok(count) if count > 0 => {
                tracing::info!("Sent {} password expiry notification(s)", count,);
            }
            Err(e) => {
                tracing::warn!("Password expiry notification check failed: {}", e);
            }
            _ => {}
        }
    }
}

/// Download-ticket cleanup.
///
/// Tickets self-expire on use via `expires_at > NOW()` in
/// `validate_download_ticket`, so this is hygiene rather than correctness.
/// 30-second TTL plus high churn means rows accumulate quickly under load
/// even though each row is small. A 10-minute cadence keeps the table from
/// unbounded growth without spamming the database.
struct DownloadTicketCleanupJob {
    db: PgPool,
}

impl ScheduledJob for DownloadTicketCleanupJob {
    async fn tick(&mut self) {
        use crate::services::auth_config_service::AuthConfigService;
        tracing::debug!("Cleaning up expired download tickets");

        match AuthConfigService::cleanup_expired_download_tickets(&self.db).await {
            Ok(count) if count > 0 => {
                tracing::debug!("Cleaned up {} expired download tickets", count);
            }
            Err(e) => {
                tracing::warn!("Download ticket cleanup failed: {}", e);
            }
            _ => {}
        }
    }
}

/// Age-gate auto-approval sweep.
///
/// The npm packument / PyPI simple-index filters intentionally do NOT flip a
/// pending review to `approved` when its version crosses the age threshold —
/// that would be a write on a cacheable metadata GET. Instead this sweep does
/// the bookkeeping off the request path: one UPDATE per tick approves every
/// pending review whose version has aged past its repo's threshold. Serving is
/// unaffected in the interim (the filters decide directly from the publish
/// timestamp), so this only keeps the review queue's persisted status accurate.
/// The UPDATE is idempotent and row-locked, so running it on multiple replicas
/// is safe; startup jitter de-synchronizes replicas' first tick.
struct AgeGateJob {
    service: AgeGateService,
}

impl ScheduledJob for AgeGateJob {
    async fn tick(&mut self) {
        match self.service.auto_approve_aged_reviews().await {
            Ok(n) if n > 0 => {
                tracing::info!("Age-gate sweep: auto-approved {} aged review(s)", n);
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("Age-gate auto-approval sweep failed: {}", e);
            }
        }
    }
}

/// Environment advisory re-evaluation (#4055): drain detected advisory deltas
/// and re-evaluate stored environments against them.
///
/// The DELTA does the scoping — the advisory client's cache refresh detects
/// "the answer for (ecosystem, name) changed" and persists one row per
/// package; this tick only processes what changed, so there is no timer
/// walking every environment. Singleton lease (cluster_work): without it every
/// replica drains the same pending rows and replays the same transitions. The
/// lease is released after the tick — processed_at then gates what the next
/// occurrence picks up.
struct EnvironmentReevalJob {
    db: PgPool,
    lease_name: &'static str,
    service: crate::services::environment_reeval::EnvironmentReevalService,
    pause: UpstreamPauseGate,
}

impl ScheduledJob for EnvironmentReevalJob {
    async fn tick(&mut self) {
        // #5288: re-evaluation queries OSV; pending deltas wait.
        if self.pause.skip_tick(&self.db).await {
            return;
        }
        let Some(lease) = crate::services::cluster_work::try_acquire_scheduler_lease_quiet(
            &self.db,
            self.lease_name,
            120.0,
        )
        .await
        else {
            tracing::debug!(
                "Another replica owns the environment re-evaluation lease; skipping tick"
            );
            return;
        };
        match self.service.process_pending_deltas(100).await {
            Ok(n) if n > 0 => {
                tracing::info!("Environment re-evaluation: processed {n} advisory delta(s)");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("Environment re-evaluation tick failed: {}", e);
            }
        }
        lease.release(&self.db).await;
    }
}

/// Spawn all background scheduler tasks.
/// Returns join handles for graceful shutdown (not currently used, fire-and-forget).
///
/// `proxy_service` lets scheduled lifecycle runs evict Remote repositories'
/// proxy-cached objects (#3734); `None` when this instance has no proxy cache.
#[allow(clippy::too_many_arguments)]
pub fn spawn_all(
    db: PgPool,
    config: Config,
    primary_storage: Arc<dyn crate::storage::StorageBackend>,
    storage_registry: Arc<crate::storage::StorageRegistry>,
    smtp_service: Option<Arc<SmtpService>>,
    event_bus: Arc<EventBus>,
    advisory_client: Arc<crate::services::scanner_service::AdvisoryClient>,
    proxy_service: Option<Arc<crate::services::proxy_service::ProxyService>>,
    npm_packument_cache: Option<Arc<crate::services::npm_packument_cache::NpmPackumentCache>>,
    lifecycle_derived_state: crate::services::lifecycle_service::SweepDerivedState,
) {
    use MissedTickBehavior::{Burst, Delay, Skip};
    let secs = Duration::from_secs;

    tokio::spawn(run_on_interval(
        secs(30),
        secs(3600),
        Burst,
        MetricsSnapshotJob {
            service: AnalyticsService::new(db.clone()),
        },
    ));
    tokio::spawn(run_on_interval(
        secs(10),
        secs(300),
        Burst,
        GaugeMetricsJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        secs(30),
        secs(300),
        Burst,
        LapsedAcknowledgementsJob {
            service: crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                db.clone(),
            ),
        },
    ));
    // From startup, every minute.
    tokio::spawn(run_on_interval(
        Duration::ZERO,
        secs(60),
        Burst,
        StaleMigrationJobsJob {
            service: crate::services::migration_service::MigrationService::new(db.clone()),
        },
    ));
    tokio::spawn(run_on_interval(
        secs(120),
        secs(900),
        Burst,
        McpIntrospectionJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        secs(60),
        secs(3600),
        Burst,
        TokenInvalidationPruneJob,
    ));
    tokio::spawn(run_on_interval(
        secs(150),
        secs(3600),
        Skip,
        PermissionTargetSweepJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        secs(90),
        secs(3600),
        Burst,
        JtiCleanupJob {
            db: db.clone(),
            grace: chrono::Duration::hours(24),
        },
    ));
    // At startup (which also finishes cascades an older replica skipped during
    // a rolling upgrade), then hourly.
    tokio::spawn(run_on_interval(
        jittered_startup_delay(0),
        secs(3600),
        Delay,
        UnfinishedRevocationSweepJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        jittered_startup_delay(15),
        secs(60),
        Burst,
        HealthMonitorJob {
            db: db.clone(),
            lease_name: "health_monitor",
            monitor: HealthMonitorService::new(db.clone(), MonitorConfig::default()),
            config: config.clone(),
            storage: primary_storage.clone(),
        },
    ));
    // `SSO_SESSION_CLEANUP_INTERVAL_SECS` (default 600; `0` turns it off).
    if let Some(every) =
        crate::services::auth_config_service::sso_session_cleanup_interval_from_env()
    {
        tokio::spawn(run_on_interval(
            jittered_startup_delay(60),
            secs(every),
            Delay,
            SsoSessionCleanupJob {
                db: db.clone(),
                lease_name: crate::services::auth_config_service::SSO_SESSION_CLEANUP_LEASE_NAME,
            },
        ));
    }
    // `SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS` (default 60; `0` turns it off).
    if let Some(every) =
        crate::services::auth_config_service::sso_exchange_code_cleanup_interval_from_env()
    {
        tokio::spawn(run_on_interval(
            jittered_startup_delay(30),
            secs(every),
            Delay,
            SsoExchangeCodeCleanupJob {
                db: db.clone(),
                lease_name:
                    crate::services::auth_config_service::SSO_EXCHANGE_CODE_CLEANUP_LEASE_NAME,
            },
        ));
    } else {
        tracing::warn!(
            "SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS=0: expired SSO exchange codes are not deleted"
        );
    }
    // `HEALTH_LOG_RETENTION_DAYS` (default 30; zero or negative keeps every row).
    if let Some(days) =
        crate::services::health_monitor_service::health_log_retention_days_from_env()
    {
        use crate::services::health_monitor_service as health;
        tokio::spawn(run_on_interval(
            jittered_startup_delay(300),
            secs(health::HEALTH_LOG_RETENTION_INTERVAL_SECS),
            Delay,
            HealthLogRetentionJob {
                db: db.clone(),
                lease_name: health::HEALTH_LOG_RETENTION_LEASE_NAME,
                monitor: HealthMonitorService::new(db.clone(), MonitorConfig::default()),
                days,
            },
        ));
    }
    // `METRICS_SNAPSHOT_RETENTION_DAYS` (default 400; zero or negative keeps
    // every snapshot).
    if let Some(days) =
        crate::services::analytics_service::metrics_snapshot_retention_days_from_env()
    {
        use crate::services::analytics_service as analytics;
        tokio::spawn(run_on_interval(
            jittered_startup_delay(600),
            secs(analytics::METRICS_SNAPSHOT_RETENTION_INTERVAL_SECS),
            Delay,
            MetricsSnapshotRetentionJob {
                db: db.clone(),
                lease_name: analytics::METRICS_SNAPSHOT_RETENTION_LEASE_NAME,
                service: AnalyticsService::new(db.clone()),
                days,
            },
        ));
    }
    // `SCAN_RESULT_RETENTION_DAYS` (default 365; zero or negative keeps every
    // scan result).
    if let Some(days) =
        crate::services::scan_result_retention::scan_result_retention_days_from_env()
    {
        use crate::services::scan_result_retention as retention;
        tokio::spawn(run_on_interval(
            jittered_startup_delay(900),
            retention::SCAN_RESULT_RETENTION_INTERVAL,
            Delay,
            ScanResultRetentionJob {
                db: db.clone(),
                lease_name: retention::SCAN_RESULT_RETENTION_LEASE_NAME,
                days,
            },
        ));
    }
    tokio::spawn(run_on_interval(
        jittered_startup_delay(60),
        secs(config.lifecycle_check_interval_secs),
        Burst,
        LifecycleJob {
            db: db.clone(),
            lease_name: "lifecycle_policy_execution",
            service: LifecycleService::new(db.clone())
                .with_proxy_service(proxy_service.clone())
                .with_npm_packument_cache(npm_packument_cache)
                .with_derived_state(lifecycle_derived_state),
        },
    ));
    // `Delay` keeps the cadence honest when a tick takes longer than the
    // interval (large backlog); the jittered startup keeps replicas from
    // contending on the very first tick (PR #1212 audit, M2).
    tokio::spawn(run_on_interval(
        jittered_startup_delay(90),
        secs(config.stuck_scan_check_interval_secs),
        Delay,
        StuckScanJob {
            service: ScanResultService::new(db.clone()),
            threshold_secs: config.stuck_scan_threshold_secs,
            reap_limit: config.stuck_scan_reap_limit,
        },
    ));
    // Opt-in: `STORAGE_SCRUB_INTERVAL_SECS` > 0.
    if config.storage_scrub_interval_secs > 0 {
        tokio::spawn(run_on_interval(
            jittered_startup_delay(300),
            secs(config.storage_scrub_interval_secs.max(60)),
            Delay,
            StorageScrubJob {
                service: crate::services::storage_scrub_service::StorageScrubService::new(
                    db.clone(),
                    storage_registry.clone(),
                ),
                opts: crate::services::storage_scrub_service::ScrubOptions {
                    max_objects: config.storage_scrub_max_objects.max(1),
                    max_bytes: config.storage_scrub_max_bytes.max(1),
                    repair: false,
                    repository_id: None,
                },
            },
        ));
    }
    // Every `LDAP_SYNC_INTERVAL` seconds (default 3600, `0` disables). A pass
    // with no enabled LDAP provider costs two queries.
    if let Some(every) = crate::services::ldap_sync_service::sync_interval_from_env() {
        tokio::spawn(run_on_interval(
            jittered_startup_delay(600),
            every,
            Delay,
            LdapSyncJob {
                db: db.clone(),
                auth: Arc::new(crate::services::auth_service::AuthService::new(
                    db.clone(),
                    Arc::new(config.clone()),
                )),
                settings: Arc::new(crate::services::ldap_sync_service::settings_from_env()),
            },
        ));
    }
    // The orphaned row-less Maven flat-object sweep is opt-in for the same
    // reason blob deletion is (#3431): its candidates are keys the catalog
    // cannot see, which on a migrated instance is the expected state of
    // legitimate legacy data. Unset, that sweep reports what it would reclaim
    // and deletes nothing.
    tokio::spawn(run_on_cron(
        jittered_startup_delay(120),
        CronSpec {
            expression: config.gc_schedule.clone(),
            setting: "GC_SCHEDULE",
            default_expression: "0 0 * * * *",
            default_description: "hourly",
            fallback_delay: secs(3600),
        },
        StorageGcJob {
            service: crate::services::storage_gc_service::StorageGcService::new(
                db.clone(),
                storage_registry.clone(),
            )
            .with_trash_retention_days(config.gc_trash_retention_days)
            .with_maven_flat_gc_enabled(config.maven_flat_gc_enabled)
            .with_min_blob_age_secs(config.blob_gc_min_age_secs),
            gate_db: db.clone(),
            stats_service: crate::services::storage_stats_service::StorageStatsService::new(
                db.clone(),
                &config.storage_backend,
            ),
            blob_gc_enabled: config.blob_gc_enabled,
            blob_gc_sweep_grace_secs: config.blob_gc_sweep_grace_secs as i64,
        },
    ));
    tokio::spawn(run_on_cron(
        jittered_startup_delay(150),
        CronSpec {
            expression: config.storage_stats_schedule.clone(),
            setting: "STORAGE_STATS_SCHEDULE",
            default_expression: "0 0 */4 * * *",
            default_description: "every 4h",
            fallback_delay: secs(4 * 3600),
        },
        StorageStatsJob {
            service: crate::services::storage_stats_service::StorageStatsService::new(
                db.clone(),
                &config.storage_backend,
            ),
        },
    ));
    tokio::spawn(run_on_interval(
        jittered_startup_delay(200),
        secs(1800),
        Skip,
        UsageLedgerJob {
            service: crate::services::repository_service::RepositoryService::new(db.clone()),
        },
    ));
    tokio::spawn(run_on_interval(
        secs(5),
        secs(60),
        Skip,
        RowCountsJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        secs(45),
        secs(300),
        Burst,
        BackupSchedulesJob {
            db: db.clone(),
            config: config.clone(),
            storage_registry: storage_registry.clone(),
        },
    ));
    tokio::spawn(run_on_interval(
        secs(120),
        secs(300),
        Burst,
        SyncPolicyJob { db: db.clone() },
    ));

    // Webhook delivery worker (#5195): claims when a delivery is enqueued or a
    // lane finishes, and polls every few seconds for retries that came due.
    {
        let db = db.clone();
        tokio::spawn(async move {
            tokio::time::sleep(secs(15)).await;
            crate::api::handlers::webhooks::run_webhook_delivery_worker(db).await;
        });
    }

    tokio::spawn(run_on_interval(
        secs(60),
        secs(600),
        Burst,
        WebhookSecretCleanupJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        secs(45),
        secs(300),
        Burst,
        CurationSyncJob {
            db: db.clone(),
            lease_name: "curation_sync",
            pause: UpstreamPauseGate::new(upstream_pause::CURATION_SYNC_JOB),
        },
    ));
    // Opt-in via `RPM_VERSION_RETENTION_KEEP` (unset / 0 keeps every version).
    if let Some(keep) = crate::services::rpm_version_retention::keep_from_env() {
        use crate::services::rpm_version_retention as retention;
        tokio::spawn(run_on_interval(
            jittered_startup_delay(180),
            secs(retention::RETENTION_INTERVAL_SECS),
            Delay,
            RpmVersionRetentionJob {
                db: db.clone(),
                lease_name: retention::RETENTION_LEASE_NAME,
                registry: storage_registry.clone(),
                keep,
            },
        ));
    }
    // The audit retention period in force is logged once at startup.
    {
        use crate::services::audit_retention as retention;
        let job = AuditRetentionJob {
            db: db.clone(),
            lease_name: retention::AUDIT_RETENTION_LEASE_NAME,
        };
        tokio::spawn(async move {
            job.log_startup().await;
            run_on_interval(
                jittered_startup_delay(240),
                secs(retention::AUDIT_RETENTION_INTERVAL_SECS),
                Delay,
                job,
            )
            .await
        });
    }
    {
        use crate::services::build_retention as retention;
        let job = BuildRetentionJob { db: db.clone() };
        tokio::spawn(async move {
            job.log_startup().await;
            run_on_interval(
                jittered_startup_delay(240),
                secs(retention::BUILD_RETENTION_INTERVAL_SECS),
                Delay,
                job,
            )
            .await
        });
    }
    // Opt-in via DOWNLOAD_STATS_RETENTION_DAYS.
    {
        use crate::services::download_stats_retention as retention;
        let days = retention::retention_days_from_env();
        let every = retention::interval_secs_from_env();
        tracing::info!("{}", retention::startup_message(days, every));
        if let Some(days) = days {
            tokio::spawn(run_on_interval(
                jittered_startup_delay(every.min(240)),
                secs(every),
                Delay,
                DownloadStatsRetentionJob {
                    db: db.clone(),
                    lease_name: retention::DOWNLOAD_STATS_RETENTION_LEASE_NAME,
                    days,
                },
            ));
        }
    }
    tokio::spawn(run_on_interval(
        jittered_startup_delay(300),
        secs(3600),
        Delay,
        PlaceholderSweepJob {
            db: db.clone(),
            older_than: crate::services::proxy_service::fill_timeout(&config.proxy_upstream),
        },
    ));
    // Off with PROXY_CACHE_RECATALOG_INTERVAL_SECS=0.
    if let Some(proxy) = proxy_service.as_ref() {
        use crate::services::proxy_cache_recatalog as recatalog;
        let sweep_config = recatalog::SweepConfig::from_env();
        tracing::info!("{}", sweep_config.startup_message());
        if let Some(every) = sweep_config.interval {
            let startup = sweep_config.startup_delay_secs();
            tokio::spawn(run_on_interval(
                jittered_startup_delay(startup),
                every,
                Delay,
                RecatalogJob {
                    db: db.clone(),
                    lease_name: recatalog::LEASE_NAME,
                    sweep: recatalog::RecatalogSweep::new(
                        db.clone(),
                        proxy.cache_storage_backend(),
                        proxy.cache_scope().clone(),
                        sweep_config,
                    ),
                    mid_walk: false,
                    completed: false,
                },
            ));
        }
    }
    tokio::spawn(run_on_interval(
        secs(120),
        secs(3600),
        Burst,
        UploadCleanupJob {
            db: db.clone(),
            storage_path: config.storage_path.clone(),
            registry: storage_registry.clone(),
        },
    ));

    // Password expiry notifications (configurable interval, default: hourly).
    //
    // Named in the one "Background schedulers started" line below; it used
    // to log its own copy of that line as well (#5656).
    let password_expiry: &str;
    if config.password_expiry_days > 0 {
        if let Some(smtp) = smtp_service {
            tokio::spawn(run_on_interval(
                secs(60),
                secs(config.password_expiry_check_interval_secs),
                Burst,
                PasswordExpiryJob {
                    db: db.clone(),
                    smtp,
                    expiry_days: config.password_expiry_days,
                    warning_tiers: config.password_expiry_warning_days.clone(),
                },
            ));
            password_expiry = ", password expiry notifications";
        } else {
            password_expiry = " (password expiry notifications skipped: SMTP not configured)";
        }
    } else {
        password_expiry = "";
    }
    tokio::spawn(run_on_interval(
        secs(60),
        secs(600),
        Burst,
        DownloadTicketCleanupJob { db: db.clone() },
    ));
    tokio::spawn(run_on_interval(
        jittered_startup_delay(75),
        secs(300),
        Delay,
        AgeGateJob {
            service: AgeGateService::new(db.clone(), event_bus.clone()),
        },
    ));
    tokio::spawn(run_on_interval(
        jittered_startup_delay(45),
        secs(60),
        Delay,
        EnvironmentReevalJob {
            db: db.clone(),
            lease_name: "environment_reeval",
            service: crate::services::environment_reeval::EnvironmentReevalService::new(
                db.clone(),
                advisory_client,
                event_bus,
            ),
            pause: UpstreamPauseGate::new(upstream_pause::ENVIRONMENT_REEVAL_JOB),
        },
    ));

    tracing::info!(
        "Background schedulers started: metrics, health monitor, lifecycle, stuck-scan janitor, backup schedules, sync policies, webhook retries, curation sync, upload cleanup, download ticket cleanup, age-gate auto-approval, environment advisory re-evaluation, audit retention, build retention{password_expiry}"
    );
}

/// A due occurrence discovered by the scheduler's bounded candidate query.
#[derive(Debug, sqlx::FromRow)]
struct DueBackupSchedule {
    pub id: uuid::Uuid,
    pub due_at: chrono::DateTime<Utc>,
}

/// The current backup schedule payload returned by the claim statement.
#[derive(Debug, sqlx::FromRow)]
struct BackupScheduleRow {
    pub id: uuid::Uuid,
    pub name: String,
    pub backup_type: BackupType,
    pub include_repositories: Option<Vec<uuid::Uuid>>,
    pub last_run_at: Option<chrono::DateTime<Utc>>,
}

/// Raw row decoded from the atomic schedule claim statement.
#[derive(Debug, sqlx::FromRow)]
struct ClaimedBackupScheduleRow {
    pub run_id: uuid::Uuid,
    pub claim_token: uuid::Uuid,
    pub name: String,
    pub backup_type: BackupType,
    pub include_repositories: Option<Vec<uuid::Uuid>>,
    pub last_run_at: Option<chrono::DateTime<Utc>>,
    pub scheduled_for: chrono::DateTime<Utc>,
}

/// A short failover boundary kept alive by a token-guarded heartbeat while
/// archive creation/execution is active.
const BACKUP_RUN_CLAIM_TTL_SECS: f64 = 15.0 * 60.0;

/// Proof that this worker owns one durable backup occurrence.
#[derive(Clone, Copy)]
struct BackupRunClaim {
    run_id: uuid::Uuid,
    claim_token: uuid::Uuid,
    scheduled_for: chrono::DateTime<Utc>,
}

/// A due schedule payload and the proof that this worker claimed it from the
/// same database snapshot.
struct ClaimedBackupSchedule {
    schedule: BackupScheduleRow,
    claim: BackupRunClaim,
}

/// Claim `(schedule_id, scheduled_for)` before any backup side effect.
///
/// The candidate query is only a bounded discovery pass. This statement locks
/// and rechecks the schedule before inserting the run, so a schedule disabled
/// or rescheduled after discovery cannot launch a stale backup. The execution
/// payload also comes from this claim-time snapshot rather than the candidate
/// row.
async fn claim_backup_schedule_run(
    db: &PgPool,
    schedule_id: uuid::Uuid,
    scheduled_for: chrono::DateTime<Utc>,
    claimed_by: &str,
    claim_ttl_secs: f64,
) -> crate::error::Result<Option<ClaimedBackupSchedule>> {
    let row = sqlx::query_as::<_, ClaimedBackupScheduleRow>(
        r#"
        WITH eligible AS MATERIALIZED (
            SELECT id, name, backup_type, include_repositories, last_run_at,
                   COALESCE(next_run_at, 'epoch'::timestamptz) AS due_at
            FROM backup_schedules
            WHERE id = $1
              AND is_enabled = true
              AND (next_run_at IS NULL OR next_run_at <= NOW())
              AND COALESCE(next_run_at, 'epoch'::timestamptz) = $2
            FOR UPDATE
        ), claimed AS (
            INSERT INTO backup_schedule_runs
                (schedule_id, scheduled_for, claimed_by, claim_token, claim_expires_at)
            SELECT id, due_at, $3, gen_random_uuid(),
                   NOW() + make_interval(secs => $4)
            FROM eligible
            -- Disambiguate INSERT ... SELECT from the ON CONFLICT clause.
            WHERE true
            ON CONFLICT (schedule_id, scheduled_for) DO UPDATE
            SET claimed_by = EXCLUDED.claimed_by,
                claim_token = EXCLUDED.claim_token,
                claim_expires_at = EXCLUDED.claim_expires_at,
                status = 'running',
                backup_id = NULL,
                error_message = NULL,
                started_at = NOW(),
                completed_at = NULL
            WHERE backup_schedule_runs.status = 'running'
              AND backup_schedule_runs.claim_expires_at <= NOW()
            RETURNING id AS run_id, claim_token, schedule_id, scheduled_for
        )
        SELECT c.run_id, c.claim_token, e.name, e.backup_type,
               e.include_repositories, e.last_run_at, c.scheduled_for
        FROM claimed c
        JOIN eligible e
          ON e.id = c.schedule_id
         AND e.due_at = c.scheduled_for
        "#,
    )
    .bind(schedule_id)
    .bind(scheduled_for)
    .bind(claimed_by)
    .bind(claim_ttl_secs)
    .fetch_optional(db)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

    Ok(row.map(|row| ClaimedBackupSchedule {
        schedule: BackupScheduleRow {
            id: schedule_id,
            name: row.name,
            backup_type: row.backup_type,
            include_repositories: row.include_repositories,
            last_run_at: row.last_run_at,
        },
        claim: BackupRunClaim {
            run_id: row.run_id,
            claim_token: row.claim_token,
            scheduled_for: row.scheduled_for,
        },
    }))
}

/// Token-guarded claim extension for one `backup_schedule_runs` row; executed
/// through [`cluster_work::renew_row_claim`]'s shared `$1=id, $2=token,
/// $3=ttl` contract.
const RENEW_BACKUP_RUN_CLAIM_SQL: &str = r#"
    UPDATE backup_schedule_runs
    SET claim_expires_at = NOW() + make_interval(secs => $3)
    WHERE id = $1
      AND claim_token = $2
      AND status = 'running'
"#;

async fn renew_backup_schedule_run_claim(
    db: &PgPool,
    claim: &BackupRunClaim,
    claim_ttl_secs: f64,
) -> crate::error::Result<bool> {
    crate::services::cluster_work::renew_row_claim(
        db,
        RENEW_BACKUP_RUN_CLAIM_SQL,
        claim.run_id,
        claim.claim_token,
        claim_ttl_secs,
    )
    .await
}

/// Heartbeat the run claim and hand back the cancellation token the backup
/// worker observes between chunks: a lost claim means another replica may
/// already have reclaimed this occurrence, so the in-flight archive must be
/// aborted, not finished (#3084).
fn spawn_backup_run_renewal(
    db: PgPool,
    claim: BackupRunClaim,
    claim_ttl_secs: f64,
) -> (
    crate::services::cluster_work::RenewalGuard,
    tokio_util::sync::CancellationToken,
) {
    crate::services::cluster_work::spawn_renewal_loop_with_cancellation(
        format!("backup schedule run {}", claim.run_id),
        claim_ttl_secs,
        move || {
            let db = db.clone();
            async move {
                renew_backup_schedule_run_claim(&db, &claim, claim_ttl_secs)
                    .await
                    .map_err(|e| e.to_string())
            }
        },
    )
}

/// The `since` cutoff a *scheduled* backup runs with (#3011).
///
/// An incremental schedule captures the delta since its previous run; its
/// first run has no anchor, so it captures everything (a full snapshot is the
/// only honest "delta from nothing"). Full and metadata schedules never carry
/// a cutoff.
fn scheduled_backup_since(
    backup_type: BackupType,
    last_run_at: Option<chrono::DateTime<Utc>>,
) -> Option<chrono::DateTime<Utc>> {
    match backup_type {
        BackupType::Incremental => Some(last_run_at.unwrap_or(chrono::DateTime::UNIX_EPOCH)),
        BackupType::Full | BackupType::Metadata => None,
    }
}

/// Token-fence the run outcome and advance the schedule in one transaction.
///
/// Locking and reading the schedule at finalize time means a long-running
/// backup uses the administrator's current cron expression. The schedule is
/// advanced only if it still points at the occurrence this claim satisfied;
/// an explicit reschedule wins and is not overwritten.
async fn finalize_backup_schedule_run(
    db: &PgPool,
    schedule_id: uuid::Uuid,
    claim: &BackupRunClaim,
    succeeded: bool,
    backup_id: Option<uuid::Uuid>,
    error_message: Option<&str>,
) -> crate::error::Result<bool> {
    let mut tx = db
        .begin()
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

    let schedule: Option<(String, chrono::DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT cron_expression, COALESCE(next_run_at, 'epoch'::timestamptz)
        FROM backup_schedules
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(schedule_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

    let Some((current_cron, current_due_at)) = schedule else {
        tx.rollback()
            .await
            .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
        return Ok(false);
    };

    let run_update = sqlx::query(
        r#"
        UPDATE backup_schedule_runs
        SET status = $3,
            backup_id = $4,
            error_message = $5,
            completed_at = NOW()
        WHERE id = $1
          AND claim_token = $2
          AND status = 'running'
        "#,
    )
    .bind(claim.run_id)
    .bind(claim.claim_token)
    .bind(if succeeded { "completed" } else { "failed" })
    .bind(backup_id)
    .bind(error_message)
    .execute(&mut *tx)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

    if run_update.rows_affected() != 1 {
        tx.rollback()
            .await
            .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
        return Ok(false);
    }

    if current_due_at == claim.scheduled_for {
        let next_run = compute_next_run(&current_cron);
        if next_run.is_none() {
            tracing::warn!(
                schedule_id = %schedule_id,
                cron_expression = %current_cron,
                "Backup schedule has no further occurrence; disabling it"
            );
        }
        // A valid cron with no future occurrence (a year-qualified expression
        // whose window has passed) yields NULL here. Leaving such a schedule
        // enabled makes it permanently due at the 'epoch' sentinel, and once
        // its terminal `(schedule_id, 'epoch')` run row exists no claim can
        // ever succeed again — while it still occupies one of the five
        // candidate slots. Disabling it drops it out of the candidate query
        // instead of silently starving live schedules. `is_enabled` is
        // otherwise left untouched so an administrator who disabled the
        // schedule mid-run is not overridden.
        let schedule_update = sqlx::query(
            r#"
            UPDATE backup_schedules
            SET last_run_at = NOW(),
                next_run_at = $2,
                is_enabled = CASE WHEN $2::timestamptz IS NULL THEN false ELSE is_enabled END,
                updated_at = NOW()
            WHERE id = $1
              AND COALESCE(next_run_at, 'epoch'::timestamptz) = $3
            "#,
        )
        .bind(schedule_id)
        .bind(next_run)
        .bind(claim.scheduled_for)
        .execute(&mut *tx)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

        if schedule_update.rows_affected() != 1 {
            return Err(crate::error::AppError::Database(
                "backup schedule changed despite its finalize lock".to_string(),
            ));
        }
    } else {
        tracing::info!(
            schedule_id = %schedule_id,
            claimed_due_at = %claim.scheduled_for,
            current_due_at = %current_due_at,
            "Backup run finalized without overwriting a rescheduled occurrence"
        );
    }

    tx.commit()
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    Ok(true)
}

/// Check for due backup schedules and execute them.
async fn execute_due_backup_schedules(
    db: &PgPool,
    config: &Config,
    storage_registry: &Arc<crate::storage::StorageRegistry>,
) -> crate::error::Result<()> {
    execute_due_backup_schedules_for(db, config, storage_registry, None).await
}

/// [`execute_due_backup_schedules`] over an explicit set of schedules
/// (`Some(ids)`) or every due one (`None`, the scheduled path). The id-set
/// form lets a test run the executor without claiming schedules other tests
/// have seeded; a listed schedule must still be enabled and due.
async fn execute_due_backup_schedules_for(
    db: &PgPool,
    config: &Config,
    storage_registry: &Arc<crate::storage::StorageRegistry>,
    only_schedules: Option<&[uuid::Uuid]>,
) -> crate::error::Result<()> {
    // Find schedules where next_run_at <= now
    let due_schedules = sqlx::query_as::<_, DueBackupSchedule>(
        r#"
        SELECT id, COALESCE(next_run_at, 'epoch'::timestamptz) AS due_at
        FROM backup_schedules
        WHERE is_enabled = true
          AND (next_run_at IS NULL OR next_run_at <= NOW())
          AND ($1::uuid[] IS NULL OR id = ANY($1))
        ORDER BY next_run_at ASC NULLS FIRST
        LIMIT 5
        "#,
    )
    .bind(only_schedules)
    .fetch_all(db)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;

    if due_schedules.is_empty() {
        return Ok(());
    }

    // Handle that reads ARTIFACT BYTES: must carry the configured `S3_PREFIX`
    // so it resolves the keys primary storage wrote artifacts under (#3171).
    let storage = match StorageService::artifact_source_from_config(config).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!(
                "Failed to create storage service for scheduled backups: {}",
                e
            );
            return Err(e);
        }
    };

    // Handle that backup ARCHIVES live on. Kept prefix-less (the historical
    // layout) so archives written before #3171 stay reachable.
    let archive_root = match StorageService::from_config(config).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!(
                "Failed to create archive storage service for scheduled backups: {}",
                e
            );
            return Err(e);
        }
    };

    // Route backup archives to a dedicated bucket when BACKUP_S3_BUCKET is set
    // (#2507); otherwise this is a clone of the prefix-less archive handle.
    let archive_storage =
        match StorageService::backup_archive_from_config(config, &archive_root).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(
                    "Failed to create backup archive storage for scheduled backups: {}",
                    e
                );
                return Err(e);
            }
        };

    for due_schedule in &due_schedules {
        // #5921: a draining process starts no new backup run; another
        // replica claims the due run.
        if crate::services::shutdown_drain::is_draining() {
            tracing::info!(
                "draining for shutdown; leaving due scheduled backups to another replica"
            );
            break;
        }
        let claimed = match claim_backup_schedule_run(
            db,
            due_schedule.id,
            due_schedule.due_at,
            crate::services::cluster_work::WorkerIdentity::for_process().as_str(),
            BACKUP_RUN_CLAIM_TTL_SECS,
        )
        .await
        {
            Ok(Some(claim)) => claim,
            Ok(None) => {
                tracing::debug!(
                    schedule_id = %due_schedule.id,
                    due_at = %due_schedule.due_at,
                    "Backup occurrence changed, disabled, already claimed, or completed"
                );
                continue;
            }
            Err(e) => {
                tracing::warn!(
                    schedule_id = %due_schedule.id,
                    due_at = %due_schedule.due_at,
                    error = %e,
                    "Failed to claim due backup occurrence"
                );
                continue;
            }
        };
        let ClaimedBackupSchedule {
            schedule: schedule_row,
            claim,
        } = claimed;

        tracing::info!(
            "Executing scheduled backup '{}' (type: {:?})",
            schedule_row.name,
            schedule_row.backup_type
        );

        let service = BackupService::with_archive_storage(
            db.clone(),
            storage.clone(),
            archive_storage.clone(),
        )
        .with_storage_registry(storage_registry.clone());
        // The renewal loop heartbeats the claim; its cancellation token fires
        // if ownership is lost (DB partition, expired TTL reclaimed by another
        // replica) so the in-flight archive is aborted instead of producing a
        // second backup for the same occurrence (#3084).
        let (run_renewal, claim_lost) =
            spawn_backup_run_renewal(db.clone(), claim, BACKUP_RUN_CLAIM_TTL_SECS);

        // Create and execute the backup. Success/failure metrics and audit
        // events are recorded inside `execute_cancellable` (#3011), so only
        // the create-failure arm — where no run ever starts — records here.
        let create_result = service
            .create(CreateBackupRequest {
                backup_type: schedule_row.backup_type,
                repository_ids: schedule_row.include_repositories.clone(),
                exclude_repository_ids: None, // schedules use include-lists today
                since: scheduled_backup_since(schedule_row.backup_type, schedule_row.last_run_at),
                created_by: None, // system-initiated
                name: None,       // scheduled backups keep the default {uuid} name
            })
            .await;

        let (succeeded, backup_id, error_message) = match create_result {
            Ok(backup) => match service.execute_cancellable(backup.id, claim_lost).await {
                Ok(completed) => {
                    tracing::info!(
                        "Scheduled backup '{}' completed: {} bytes, {} artifacts",
                        schedule_row.name,
                        completed.size_bytes.unwrap_or(0),
                        completed.artifact_count.unwrap_or(0)
                    );
                    (true, Some(backup.id), None)
                }
                Err(e) => {
                    tracing::error!(
                        "Scheduled backup '{}' execution failed: {}",
                        schedule_row.name,
                        e
                    );
                    (false, Some(backup.id), Some(e.to_string()))
                }
            },
            Err(e) => {
                tracing::error!(
                    "Failed to create scheduled backup '{}': {}",
                    schedule_row.name,
                    e
                );
                metrics_service::record_backup(
                    &format!("{:?}", schedule_row.backup_type).to_lowercase(),
                    false,
                    0.0,
                );
                (false, None, Some(e.to_string()))
            }
        };

        let finalized = finalize_backup_schedule_run(
            db,
            schedule_row.id,
            &claim,
            succeeded,
            backup_id,
            error_message.as_deref(),
        )
        .await;
        drop(run_renewal);

        match finalized {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                run_id = %claim.run_id,
                "Backup completed after its run claim was lost; schedule was not advanced"
            ),
            Err(e) => tracing::warn!(
                run_id = %claim.run_id,
                error = %e,
                "Failed to atomically finalize backup run and schedule"
            ),
        }
    }

    Ok(())
}

/// Normalize a cron expression for the `cron` crate. A 5-field expression is
/// standard cron: prepend "0 " for the seconds field and spell the weekdays as
/// names, because the crate numbers weekdays 1-7 from Sunday while standard
/// cron numbers them 0-7 with 0 and 7 both Sunday. Other shapes pass through.
pub(crate) fn normalize_cron_expression(cron_expr: &str) -> String {
    let fields: Vec<&str> = cron_expr.split_whitespace().collect();
    if fields.len() != 5 {
        return cron_expr.to_string();
    }
    format!(
        "0 {} {}",
        fields[..4].join(" "),
        standard_cron_weekdays(fields[4])
    )
}

/// Rewrite a standard-cron day-of-week field as day names (`1-5` becomes
/// `MON,TUE,WED,THU,FRI`). A field it cannot read is returned unchanged, so the
/// `cron` crate still rejects it with its own error.
fn standard_cron_weekdays(field: &str) -> String {
    const NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    // Every day-name spelling the `cron` crate accepts, so a field that mixes
    // names and numbers is translated whole instead of passing through with
    // the crate's numbering for the numbers.
    const ALIASES: [(&str, usize); 16] = [
        ("sun", 0),
        ("sunday", 0),
        ("mon", 1),
        ("monday", 1),
        ("tue", 2),
        ("tues", 2),
        ("tuesday", 2),
        ("wed", 3),
        ("wednesday", 3),
        ("thu", 4),
        ("thurs", 4),
        ("thursday", 4),
        ("fri", 5),
        ("friday", 5),
        ("sat", 6),
        ("saturday", 6),
    ];
    let bound = |t: &str| -> Option<usize> {
        if let Ok(n) = t.parse::<usize>() {
            return (n <= 7).then_some(n);
        }
        ALIASES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(t))
            .map(|(_, day)| *day)
    };
    let mut days = [false; 7];
    for item in field.split(',') {
        let (range, step, stepped) = match item.split_once('/') {
            Some((range, step)) => match step.parse::<usize>() {
                Ok(step) if step > 0 => (range, step, true),
                _ => return field.to_string(),
            },
            None => (item, 1, false),
        };
        let (lo, hi) = match range {
            "*" | "?" => (0, 6),
            _ => match range.split_once('-') {
                Some((a, b_str)) => match (bound(a), bound(b_str)) {
                    // A Sunday name as the upper bound means 7, so `MON-SUN`
                    // runs Monday to Sunday while `SUN-SUN` stays Sunday.
                    (Some(a), Some(0)) if a > 0 && b_str.parse::<usize>().is_err() => (a, 7),
                    (Some(a), Some(b)) if a <= b => (a, b),
                    _ => return field.to_string(),
                },
                // `N/step` runs from N to the field maximum, 7 (Sunday).
                None => match bound(range) {
                    Some(a) if stepped => (a, 7),
                    Some(a) => (a, a),
                    None => return field.to_string(),
                },
            },
        };
        for day in (lo..=hi).step_by(step) {
            days[day % 7] = true;
        }
    }
    if days.iter().all(|d| *d) {
        return "*".to_string();
    }
    NAMES
        .iter()
        .zip(days)
        .filter_map(|(name, on)| on.then_some(*name))
        .collect::<Vec<_>>()
        .join(",")
}

/// Parse a (possibly already normalized) cron expression into a Schedule.
/// Returns None if the expression is invalid.
pub(crate) fn parse_cron_schedule(normalized: &str) -> Option<Schedule> {
    Schedule::from_str(normalized).ok()
}

/// Parse a cron expression and compute the next run time.
///
/// An *invalid* expression falls back to 24h from now, so a typo does not
/// silently stop a schedule. `None` means something different and narrower:
/// the expression parsed but has no future occurrence at all (the `cron`
/// crate accepts 7-field year-qualified expressions such as
/// `0 0 3 * * * 2020`). Callers must not treat that as "run again soon" —
/// see [`finalize_backup_schedule_run`], which disables the schedule.
fn compute_next_run(cron_expr: &str) -> Option<chrono::DateTime<Utc>> {
    let normalized = normalize_cron_expression(cron_expr);

    match parse_cron_schedule(&normalized) {
        Some(schedule) => schedule.upcoming(Utc).next(),
        None => {
            tracing::warn!(
                "Invalid cron expression '{}'. Falling back to 24h from now.",
                cron_expr,
            );
            Some(Utc::now() + chrono::Duration::hours(24))
        }
    }
}

/// Update Prometheus gauge metrics from database state.
/// The figures the dashboard shows: bytes from the ledger behind quotas, which
/// counts an image once however many tags it has (#7602), and people, not
/// service accounts (#7603). The storage quota refresh sets the same storage
/// gauge from the same ledger.
async fn gauge_stats(db: &PgPool) -> crate::error::Result<GaugeStats> {
    sqlx::query_as::<_, GaugeStats>(
        r#"
        SELECT
            (SELECT COUNT(*) FROM repositories) as repos,
            (SELECT COUNT(*) FROM artifacts WHERE is_deleted = false) as artifacts,
            (SELECT COALESCE(SUM(hosted_bytes + proxy_bytes + oci_bytes), 0)::BIGINT
                FROM repository_usage_ledger) as storage,
            (SELECT COUNT(*) FROM users WHERE is_service_account = false) as users
        "#,
    )
    .fetch_one(db)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))
}

async fn update_gauge_metrics(db: &PgPool) -> crate::error::Result<()> {
    let stats = gauge_stats(db).await?;

    metrics_service::set_storage_gauge(stats.storage, stats.artifacts, stats.repos);
    metrics_service::set_user_gauge(stats.users);
    metrics_service::set_db_pool_gauges(db);

    read_replication_gauges(db).await?.publish();
    Ok(())
}

/// Per-peer and per-subscription replication gauges (#6565, #6550), read from
/// the rows the sync worker already keeps, so every replica reports the same
/// values.
struct ReplicationGauges {
    peers: Vec<metrics_service::PeerGaugeRow>,
    tasks: Vec<metrics_service::ReplicationTaskGaugeRow>,
    subscriptions: Vec<metrics_service::ReplicationSubscriptionGaugeRow>,
    last_success: Vec<metrics_service::ReplicationSuccessGaugeRow>,
}

impl ReplicationGauges {
    fn publish(&self) {
        metrics_service::sync_peer_gauges(&self.peers);
        metrics_service::sync_replication_task_gauges(&self.tasks);
        metrics_service::sync_replication_last_success_gauges(
            &self.subscriptions,
            &self.last_success,
        );
    }
}

/// The task query reads only unfinished tasks, through
/// `idx_sync_tasks_priority` (leads on `status`).
async fn read_replication_gauges(db: &PgPool) -> crate::error::Result<ReplicationGauges> {
    let db_err = |e: sqlx::Error| crate::error::AppError::Database(e.to_string());
    let peers: Vec<metrics_service::PeerGaugeRow> = sqlx::query_as(
        r#"
        SELECT id, name, consecutive_failures,
               status::text IN ('online', 'syncing') AS up,
               EXTRACT(EPOCH FROM last_heartbeat_at)::FLOAT8 AS last_heartbeat_seconds
        FROM peer_instances
        "#,
    )
    .fetch_all(db)
    .await
    .map_err(db_err)?;

    let tasks: Vec<metrics_service::ReplicationTaskGaugeRow> = sqlx::query_as(
        r#"
        SELECT peer_instance_id AS peer_id, status::text AS status,
               COUNT(*)::BIGINT AS tasks,
               EXTRACT(EPOCH FROM NOW() - MIN(created_at))::FLOAT8 AS oldest_age_seconds
        FROM sync_tasks
        WHERE status IN ('pending', 'in_progress', 'failed')
        GROUP BY peer_instance_id, status
        "#,
    )
    .fetch_all(db)
    .await
    .map_err(db_err)?;

    let subscriptions: Vec<metrics_service::ReplicationSubscriptionGaugeRow> = sqlx::query_as(
        r#"
        SELECT s.peer_instance_id AS peer_id, r.key AS repository
        FROM peer_repo_subscriptions s
        JOIN repositories r ON r.id = s.repository_id
        WHERE r.key NOT LIKE '~deleting~%'
        "#,
    )
    .fetch_all(db)
    .await
    .map_err(db_err)?;

    // `last_replicated_at` moves on a delivered transfer, a run-now pass and
    // a scheduled mirror pass.
    let last_success: Vec<metrics_service::ReplicationSuccessGaugeRow> = sqlx::query_as(
        r#"
        SELECT s.peer_instance_id AS peer_id, r.key AS repository,
               EXTRACT(EPOCH FROM s.last_replicated_at)::FLOAT8 AS last_success_seconds
        FROM peer_repo_subscriptions s
        JOIN repositories r ON r.id = s.repository_id
        WHERE s.last_replicated_at IS NOT NULL
          AND r.key NOT LIKE '~deleting~%'
        "#,
    )
    .fetch_all(db)
    .await
    .map_err(db_err)?;

    Ok(ReplicationGauges {
        peers,
        tasks,
        subscriptions,
        last_success,
    })
}

/// One row of the curation-sync work query: `(staging_id, format,
/// remote_id, upstream_url, remote_key, default_action, sync_interval_secs,
/// trusted_gpg_key, allow_unverified)`. Named to keep the `query_as` type off
/// clippy's `type_complexity` radar (#2357 added the trusted-key column; #2569
/// added the fail-closed opt-out flag; #840 added the remote key the upstream
/// filter's refusal log names).
type CurationSyncRow = (
    uuid::Uuid,
    String,
    uuid::Uuid,
    String,
    String,
    String,
    i32,
    Option<String>,
    bool,
);

/// Outcome of the keyless RPM curation-sync gate (#2569). When no trusted GPG
/// key is configured, the sync no longer defaults open: it is fail-closed and
/// ingests nothing unless the repo has explicitly opted into unverified
/// upstream ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeylessSync {
    /// The repo opted into unverified upstream (`curation_allow_unverified =
    /// true`): proceed, but treat the batch as UNVERIFIED (no checksum-chain
    /// enforcement — the legacy pre-#2357 behavior, preserved for existing
    /// keyless repos that opt in).
    ProceedUnverified,
    /// No trusted key and no opt-in: refuse (fail-closed default). Skip this
    /// repo — zero packages ingested — rather than trusting unauthenticated
    /// upstream metadata.
    Refuse,
}

/// Decide the keyless-upstream outcome (#2569). Pure so the fail-closed default
/// is unit-testable without any DB or network I/O: `false` (no opt-in) must be
/// `Refuse`; only an explicit `curation_allow_unverified = true` opts back into
/// the legacy unverified-ingest behavior.
fn keyless_sync_decision(allow_unverified: bool) -> KeylessSync {
    if allow_unverified {
        KeylessSync::ProceedUnverified
    } else {
        KeylessSync::Refuse
    }
}

/// Find all staging repos with curation enabled, fetch upstream metadata, and evaluate new packages.
///
/// When `only_repo` is `Some(id)` the cycle is restricted to that single staging
/// repository — the code path the manual `POST /curation/repos/{key}/sync`
/// trigger (#2357) uses; when `None` it sweeps every due repo (the scheduled
/// path). The scheduled invocation is cluster-leased by its caller so only one
/// replica sweeps per tick.
/// `abort` is the scheduler-lease loss token (#3502): the scheduled caller
/// heartbeats the `curation_sync` singleton lease while the sweep runs, and
/// the token fires when a renewal reports the lease lost — another replica
/// may already be running its own sweep. The per-repo loop stops between
/// repos when it fires. The manual single-repo trigger passes `None`: it is
/// operator-invoked and not lease-guarded, so there is no lease to lose.
pub(crate) async fn run_curation_sync_cycle(
    db: &PgPool,
    only_repo: Option<uuid::Uuid>,
    abort: Option<&tokio_util::sync::CancellationToken>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let only: Option<Vec<uuid::Uuid>> = only_repo.map(|id| vec![id]);
    run_curation_sync_cycle_for(db, only.as_deref(), abort).await
}

/// [`run_curation_sync_cycle`] over an explicit set of staging repos
/// (`Some(ids)`, interval bypassed) or every due repo (`None`). Repos are
/// swept least-recently-synced first, so a repo that keeps failing (and so is
/// never stamped) cannot starve the others. The id-set form lets a test drive
/// a multi-repo sweep without touching repos other tests have seeded.
async fn run_curation_sync_cycle_for(
    db: &PgPool,
    only_repos: Option<&[uuid::Uuid]>,
    abort: Option<&tokio_util::sync::CancellationToken>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use crate::services::curation_service::CurationService;
    use crate::services::curation_sync;

    // Find repos due for sync. `trusted_gpg_key` (#2357) is read from the remote
    // so the RPM path can authenticate repomd.xml before ingest. The optional
    // `only_repo` filter scopes the sweep to one repo for the manual trigger.
    //
    // `curation_sync_interval_secs` is now honored via
    // `curation_last_synced_at`: the interval was previously read into the
    // row and never used, so every enabled staging repo re-fetched upstream
    // metadata on every 5-minute tick regardless of its configuration. The
    // 60s floor keeps a misconfigured interval from turning the tick into a
    // hot loop against the upstream. The manual single-repo trigger bypasses
    // the interval — an operator asking for a sync gets one.
    let repos: Vec<CurationSyncRow> = sqlx::query_as(
        r#"SELECT r.id, r.format::text, r.curation_source_repo_id, remote.upstream_url,
                      remote.key, r.curation_default_action, r.curation_sync_interval_secs,
                      remote.trusted_gpg_key, r.curation_allow_unverified
               FROM repositories r
               JOIN repositories remote ON remote.id = r.curation_source_repo_id
               WHERE r.curation_enabled = true
                 AND r.curation_source_repo_id IS NOT NULL
                 AND r.repo_type = 'staging'
                 AND remote.upstream_url IS NOT NULL
                 AND ($1::uuid[] IS NULL OR r.id = ANY($1))
                 AND (
                    $1::uuid[] IS NOT NULL
                    OR r.curation_last_synced_at IS NULL
                    OR r.curation_last_synced_at
                       + make_interval(secs => GREATEST(r.curation_sync_interval_secs, 60)::double precision)
                       <= NOW()
                 )
               ORDER BY r.curation_last_synced_at ASC NULLS FIRST, r.id"#,
    )
    .bind(only_repos)
    .fetch_all(db)
    .await?;

    if repos.is_empty() {
        return Ok(());
    }

    let curation = CurationService::new(db.clone());
    // One TTL-cached download-count source for the whole sweep, so `popularity`
    // rules (#2949) evaluated across many packages / staging repos share
    // lookups instead of hammering the public stats APIs.
    let popularity_source =
        crate::services::curation::popularity_source::HttpPopularitySource::from_env().cached();
    // Repo-level ingest failures that must surface as a failed sync (#4427)
    // without aborting the rest of the sweep.
    let mut failures: Vec<String> = Vec::new();

    for (
        staging_id,
        format,
        remote_id,
        upstream_url,
        remote_key,
        default_action,
        _interval,
        trusted_gpg_key,
        allow_unverified,
    ) in &repos
    {
        // Lease lost mid-sweep (#3502): stop before touching another repo's
        // upstream; whatever replica now holds the lease runs its own sweep.
        if abort.is_some_and(|lost| lost.is_cancelled()) {
            tracing::warn!(
                "Curation sync sweep aborted: scheduler lease lost (another \
                 replica may own the job); staging repo {} and any later due \
                 repos were not synced",
                staging_id
            );
            break;
        }

        // The client this Remote's fetches use, built the way the proxy reaches
        // that upstream: the stored URL passes the upstream URL validation and
        // the requests go out on the Remote's egress route.
        let (client, env_proxy) = match curation_client_for(db, *remote_id, upstream_url).await {
            Ok(CurationClient::Ready { client, env_proxy }) => (client, env_proxy),
            Ok(CurationClient::Refused(reason)) => {
                // Skipped without a request and left unstamped, so a URL or
                // allowlist fix takes effect on the next tick.
                tracing::info!(
                    staging_repo_id = %staging_id,
                    remote_key = %remote_key,
                    reason = %reason,
                    "curation sync: upstream URL is not allowed; skipping"
                );
                continue;
            }
            Err(reason) => {
                record_curation_failure(&mut failures, *staging_id, reason);
                continue;
            }
        };

        let upstream_auth = crate::services::upstream_auth::load_upstream_auth(db, *remote_id)
            .await
            .unwrap_or(None);

        // pypi/npm have no enumerable global upstream index — they are ingested
        // ON DEMAND by the proxy seam (#2955 Stage 2). There is nothing to walk
        // here; instead evaluate the pending rows the proxy enqueued, exactly as
        // rpm/debian rows are evaluated after upsert, running attestation
        // verification off this tick first (never on the hot download path).
        //
        // #3787: keyed on the package FAMILY, not the raw repository label. A
        // `poetry`/`jupyter` staging repo is served by the PyPI handler and a
        // `yarn`/`pnpm` one by the npm handler; the proxy seam enqueues their
        // rows under the family label (`"pypi"` / `"npm"`), so the family is
        // also what the pending-row lookup and the evaluator must be given.
        if let Some(family) = ondemand_curation_family(format) {
            evaluate_ondemand_curation(
                db,
                &curation,
                *staging_id,
                *remote_id,
                remote_key,
                default_action,
                family,
                upstream_url,
                &popularity_source,
                &client,
                &upstream_auth,
            )
            .await;
            let _ = sqlx::query(
                "UPDATE repositories SET curation_last_synced_at = NOW() WHERE id = $1",
            )
            .bind(staging_id)
            .execute(db)
            .await;
            continue;
        }

        let entries = match format.as_str() {
            "rpm" => {
                let base = upstream_url.trim_end_matches('/');
                let repomd_url = format!("{}/repodata/repomd.xml", base);
                // #840: the filter gates this sync's upstream contact exactly as
                // it gates the proxy. A refused index is skipped without a
                // request (and without stamping, so a filter change takes effect
                // on the next tick rather than after the sync interval).
                if !curation_upstream_allowed(db, *remote_id, remote_key, upstream_url, &repomd_url)
                    .await
                {
                    log_curation_filter_refusal(*staging_id, remote_key, "repomd.xml");
                    continue;
                }
                let mut repomd_req = client.get(&repomd_url);
                if let Some(ref auth) = upstream_auth {
                    repomd_req =
                        crate::services::upstream_auth::apply_upstream_auth(repomd_req, auth);
                }
                // Fetch repomd.xml as raw bytes so a detached signature can be
                // verified over the exact content before its checksums are trusted.
                let repomd_bytes = match crate::services::upstream_tracing::send_upstream_for(
                    repomd_req, env_proxy,
                )
                .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        #[allow(clippy::disallowed_methods)]
                        // STREAMING-EXEMPT: capped-metadata (upstream repomd.xml) buffered for signature verify + href parse; not an artifact blob (#1608)
                        match resp.bytes().await {
                            Ok(b) => b,
                            Err(e) => {
                                record_curation_failure(
                                    &mut failures,
                                    *staging_id,
                                    format_args!("repomd.xml read error: {}", e.without_url()),
                                );
                                continue;
                            }
                        }
                    }
                    Ok(resp) => {
                        record_curation_failure(
                            &mut failures,
                            *staging_id,
                            format_args!("repomd.xml fetch failed: {}", resp.status()),
                        );
                        continue;
                    }
                    Err(e) => {
                        record_curation_failure(
                            &mut failures,
                            *staging_id,
                            format_args!("repomd.xml fetch error: {}", e.without_url()),
                        );
                        continue;
                    }
                };

                // GPG-verify-before-ingest (#2357 S4): when a trusted key is
                // configured on the remote, fetch repomd.xml.asc and verify the
                // detached signature over repomd.xml. Fail-closed — any fetch,
                // parse, or verification failure skips this repo (zero packages
                // ingested) rather than trusting unauthenticated metadata. With
                // no trusted key the sync is now ALSO fail-closed by default
                // (#2569): it refuses to ingest unverified upstream metadata
                // unless the repo has explicitly opted in via
                // `curation_allow_unverified`, in which case the batch proceeds
                // as "unverified upstream" (the legacy behavior).
                // `verified` gates the primary.xml checksum-chain enforcement
                // below: a signature over repomd alone does NOT authenticate a
                // tampered primary — repomd's <checksum> must pin it.
                let verified = match trusted_gpg_key.as_deref().filter(|k| !k.trim().is_empty()) {
                    Some(trusted_key) => {
                        let asc_url = format!("{}/repodata/repomd.xml.asc", base);
                        if !curation_upstream_allowed(
                            db,
                            *remote_id,
                            remote_key,
                            upstream_url,
                            &asc_url,
                        )
                        .await
                        {
                            log_curation_filter_refusal(*staging_id, remote_key, "repomd.xml.asc");
                            continue;
                        }
                        let mut asc_req = client.get(&asc_url);
                        if let Some(ref auth) = upstream_auth {
                            asc_req =
                                crate::services::upstream_auth::apply_upstream_auth(asc_req, auth);
                        }
                        let asc = match crate::services::upstream_tracing::send_upstream_for(
                            asc_req, env_proxy,
                        )
                        .await
                        {
                            Ok(resp) if resp.status().is_success() => {
                                resp.text().await.unwrap_or_default()
                            }
                            _ => {
                                record_curation_failure(
                                    &mut failures,
                                    *staging_id,
                                    "trusted GPG key set but repomd.xml.asc unavailable; refusing unverified upstream",
                                );
                                continue;
                            }
                        };
                        match crate::services::signing_service::verify_detached(
                            trusted_key,
                            &repomd_bytes,
                            &asc,
                        ) {
                            Ok(()) => {
                                tracing::debug!(
                                    "RPM curation sync: verified repomd.xml signature for staging repo {}",
                                    staging_id
                                );
                                true
                            }
                            Err(e) => {
                                record_curation_failure(
                                    &mut failures,
                                    *staging_id,
                                    format_args!("repomd.xml signature verification FAILED: {e}; refusing upstream (0 packages ingested)"),
                                );
                                continue;
                            }
                        }
                    }
                    None => match keyless_sync_decision(*allow_unverified) {
                        // Fail-closed default (#2569): no trusted key and no
                        // explicit opt-in — refuse the upstream, ingest nothing.
                        KeylessSync::Refuse => {
                            record_curation_failure(
                                &mut failures,
                                *staging_id,
                                "no trusted GPG key configured and curation_allow_unverified is not set; refusing UNVERIFIED upstream (0 packages ingested). Set trusted_gpg_key to authenticate the upstream, or curation_allow_unverified=true to opt into unverified ingest.",
                            );
                            continue;
                        }
                        // Explicit opt-in: proceed as "unverified upstream"
                        // (legacy behavior; no checksum-chain enforcement).
                        KeylessSync::ProceedUnverified => {
                            tracing::warn!(
                                "RPM curation sync: no trusted GPG key configured for staging repo {}; curation_allow_unverified is set, ingesting UNVERIFIED upstream metadata (set trusted_gpg_key to enforce upstream signatures)",
                                staging_id
                            );
                            false
                        }
                    },
                };

                // Parse the primary reference (href + repomd-pinned checksums)
                // from repomd. When `verified`, this comes from the signed
                // repomd, so its <checksum> can be trusted to pin primary.xml.
                let repomd_str = String::from_utf8_lossy(&repomd_bytes);
                let primary_ref = crate::services::curation_sync::extract_primary_data(&repomd_str);
                let primary_path = primary_ref
                    .as_ref()
                    .map(|d| d.href.clone())
                    .unwrap_or_else(|| "repodata/primary.xml.gz".to_string());
                let primary_url = format!("{}/{}", base, primary_path);
                if !curation_upstream_allowed(
                    db,
                    *remote_id,
                    remote_key,
                    upstream_url,
                    &primary_url,
                )
                .await
                {
                    log_curation_filter_refusal(*staging_id, remote_key, "primary.xml");
                    continue;
                }
                let mut primary_req = client.get(&primary_url);
                if let Some(ref auth) = upstream_auth {
                    primary_req =
                        crate::services::upstream_auth::apply_upstream_auth(primary_req, auth);
                }
                match crate::services::upstream_tracing::send_upstream_for(primary_req, env_proxy)
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        #[allow(clippy::disallowed_methods)]
                        // STREAMING-EXEMPT: capped-metadata (upstream repo index) buffered for checksum-pin + decode; not an artifact blob (#1608)
                        let bytes = match resp.bytes().await {
                            Ok(b) => b,
                            Err(e) => {
                                record_curation_failure(
                                    &mut failures,
                                    *staging_id,
                                    format_args!("primary.xml read error: {}", e.without_url()),
                                );
                                continue;
                            }
                        };

                        // Chain-of-trust (#2357 HIGH): when the repo is
                        // signature-verified, the FETCHED primary.xml (any codec) must
                        // match the <checksum> pinned in the signed repomd.xml
                        // BEFORE it is parsed/ingested. Fail-closed on a
                        // missing / unsupported / mismatching checksum — this is
                        // what binds primary.xml to the signed repomd, defeating
                        // a tampered/replayed primary served at the signed href.
                        // (No enforcement on the unverified path: backward-compat
                        // for existing no-key RPM curation repos.)
                        if verified
                            && !crate::services::curation_sync::primary_pinned_by_repomd(
                                primary_ref.as_ref(),
                                &bytes,
                            )
                        {
                            record_curation_failure(
                                &mut failures,
                                *staging_id,
                                "primary.xml does NOT match the checksum pinned in the signed repomd.xml; refusing upstream (0 packages ingested)",
                            );
                            continue;
                        }

                        // Decode gz/zst/xz/bz2/plain by magic bytes (#4427),
                        // bounded by the ingest decompression budget (#2556) so a
                        // malicious/compromised upstream mirror cannot inflate the
                        // primary unbounded. #2561: the permit-scoped decode also
                        // caps CONCURRENT decodes.
                        //
                        // A per-repo decode error (corrupt or mislabelled stream,
                        // budget breach, non-UTF-8 text) fails THIS repo only and
                        // the sweep moves on. The outer `?` deliberately still
                        // aborts the cycle: it is the #2561 capacity shed (no
                        // extraction permit free), a server-wide signal, and the
                        // remaining repos would hit the same shed.
                        let decoded = crate::util::bounded_archive::with_ingest_extraction(|| {
                            curation_sync::decode_rpm_primary(&primary_path, &bytes)
                        })?;
                        let xml = match decoded {
                            Ok(xml) => xml,
                            Err(e) => {
                                record_curation_failure(
                                    &mut failures,
                                    *staging_id,
                                    format_args!("cannot decode {primary_path}: {e}"),
                                );
                                continue;
                            }
                        };

                        // Defense-in-depth: when the signed repomd also declares
                        // an <open-checksum> over the decompressed primary.xml,
                        // enforce it too (only when present — the compressed
                        // <checksum> above already binds the exact bytes).
                        if verified {
                            if let Some(d) = primary_ref.as_ref() {
                                if let (Some(ot), Some(ov)) =
                                    (d.open_checksum_type.as_deref(), d.open_checksum.as_deref())
                                {
                                    if !crate::services::curation_sync::repodata_checksum_matches(
                                        ot,
                                        ov,
                                        xml.as_bytes(),
                                    ) {
                                        record_curation_failure(
                                            &mut failures,
                                            *staging_id,
                                            "decompressed primary.xml open-checksum mismatch vs signed repomd; refusing upstream",
                                        );
                                        continue;
                                    }
                                }
                            }
                        }

                        // A primary that declares packages but yields none must
                        // fail the sync, not report success with 0 (#4427).
                        match curation_sync::parse_rpm_primary_xml_checked(&xml) {
                            Ok(entries) => entries,
                            Err(e) => {
                                record_curation_failure(&mut failures, *staging_id, e);
                                continue;
                            }
                        }
                    }
                    Ok(resp) => {
                        record_curation_failure(
                            &mut failures,
                            *staging_id,
                            format_args!("primary.xml fetch failed: {}", resp.status()),
                        );
                        continue;
                    }
                    Err(e) => {
                        record_curation_failure(
                            &mut failures,
                            *staging_id,
                            format_args!("primary.xml fetch error: {}", e.without_url()),
                        );
                        continue;
                    }
                }
            }
            "debian" => {
                let packages_url = format!("{}/Packages.gz", upstream_url.trim_end_matches('/'));
                if !curation_upstream_allowed(
                    db,
                    *remote_id,
                    remote_key,
                    upstream_url,
                    &packages_url,
                )
                .await
                {
                    log_curation_filter_refusal(*staging_id, remote_key, "Packages.gz");
                    continue;
                }
                let mut packages_req = client.get(&packages_url);
                if let Some(ref auth) = upstream_auth {
                    packages_req =
                        crate::services::upstream_auth::apply_upstream_auth(packages_req, auth);
                }
                match crate::services::upstream_tracing::send_upstream_for(packages_req, env_proxy)
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        #[allow(clippy::disallowed_methods)]
                        // STREAMING-EXEMPT: capped-metadata (upstream repo index) buffered for gz-decode; not an artifact blob (#1608)
                        // `without_url`: the error text reaches the sync
                        // failure, and the URL may carry upstream credentials.
                        let bytes = resp.bytes().await.map_err(|e| e.without_url())?;
                        // Bound the upstream-index decompression (#2556): a
                        // malicious/compromised upstream mirror cannot inflate
                        // Packages.gz unbounded during sync. #2561: the
                        // permit-scoped decode also caps CONCURRENT decodes.
                        let content =
                            crate::util::bounded_archive::with_ingest_extraction(|| {
                                decompress_upstream_index_gz(&bytes)
                            })??;
                        curation_sync::parse_deb_packages_index(&content, "main")
                    }
                    _ => {
                        // Fall back to uncompressed
                        let plain_url = format!("{}/Packages", upstream_url.trim_end_matches('/'));
                        if !curation_upstream_allowed(
                            db,
                            *remote_id,
                            remote_key,
                            upstream_url,
                            &plain_url,
                        )
                        .await
                        {
                            log_curation_filter_refusal(*staging_id, remote_key, "Packages");
                            continue;
                        }
                        let mut plain_req = client.get(&plain_url);
                        if let Some(ref auth) = upstream_auth {
                            plain_req = crate::services::upstream_auth::apply_upstream_auth(
                                plain_req, auth,
                            );
                        }
                        match crate::services::upstream_tracing::send_upstream_for(
                            plain_req, env_proxy,
                        )
                        .await
                        {
                            Ok(resp) if resp.status().is_success() => {
                                let content = resp.text().await.map_err(|e| e.without_url())?;
                                curation_sync::parse_deb_packages_index(&content, "main")
                            }
                            _ => {
                                tracing::warn!(
                                    "DEB Packages fetch failed for {}",
                                    crate::services::proxy_service::redact_url_for_diagnostics(
                                        upstream_url
                                    )
                                );
                                continue;
                            }
                        }
                    }
                }
            }
            _ => {
                tracing::debug!("Curation sync not yet implemented for format: {}", format);
                continue;
            }
        };

        tracing::info!(
            "Curation sync: {} entries parsed for staging repo {}",
            entries.len(),
            staging_id
        );

        // #840: an admitted index can still list packages the filter refuses.
        // Those must not enter the catalog, or they would be approved and
        // published but fail at download time. Loaded once per staging repo and
        // matched in memory; a read failure skips the repo, unstamped.
        let filter = match crate::services::upstream_filter::compiled_upstream_filter(
            db, *remote_id,
        )
        .await
        {
            Ok(filter) => filter,
            Err(e) => {
                tracing::warn!(
                    repository_id = %remote_id,
                    error = %e,
                    "curation sync: could not read the upstream filter; skipping the repo"
                );
                continue;
            }
        };
        let entries = retain_entries_admitted_by_filter(entries, filter.as_deref(), upstream_url);

        for entry in &entries {
            match curation
                .upsert_package(
                    *staging_id,
                    *remote_id,
                    &entry.format,
                    &entry.package_name,
                    &entry.version,
                    entry.release.as_deref(),
                    entry.architecture.as_deref(),
                    entry.checksum_sha256.as_deref(),
                    &entry.upstream_path,
                    &entry.metadata,
                    entry.primary_metadata.as_ref(),
                )
                .await
            {
                Ok(pkg) if pkg.status == "pending" => {
                    // Typed dispatch (#2947): pattern + publisher_trust +
                    // popularity rules all apply, with the upstream metadata
                    // blob as the evaluation context.
                    let version = crate::services::version_semantics::evaluated_version(
                        &entry.format,
                        &entry.version,
                        entry.release.as_deref(),
                        entry.primary_metadata.as_ref(),
                    );
                    let eval = curation
                        .evaluate_package_typed(
                            *staging_id,
                            default_action,
                            &entry.format,
                            &entry.package_name,
                            &version,
                            entry.architecture.as_deref(),
                            &entry.metadata,
                            &popularity_source,
                        )
                        .await;

                    if let Ok((decision, rule_id)) = eval {
                        let (status, reason) =
                            CurationService::decision_to_status_reason(&decision, rule_id);
                        let _ = curation
                            .set_package_status(pkg.id, status, &reason, None, rule_id)
                            .await;
                    }
                }
                Ok(_) => {} // Already processed
                Err(e) => {
                    tracing::warn!(
                        "Failed to upsert curation package {}: {}",
                        entry.package_name,
                        e
                    );
                }
            }
        }

        // Successful fetch+evaluate: stamp the bookkeeping so this repo is
        // not due again until its configured interval elapses. Failed
        // fetches `continue` above without stamping and retry next tick.
        let _ =
            sqlx::query("UPDATE repositories SET curation_last_synced_at = NOW() WHERE id = $1")
                .bind(staging_id)
                .execute(db)
                .await;
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("curation sync failed: {}", failures.join("; ")).into())
    }
}

/// Whether the upstream filter of the Remote a curation sync walks admits
/// `url` (#840). A filter read failure refuses the fetch (fail closed), exactly
/// as on the proxy path, and is logged instead of aborting the whole sweep.
async fn curation_upstream_allowed(
    db: &PgPool,
    remote_id: uuid::Uuid,
    remote_key: &str,
    upstream_url: &str,
    url: &str,
) -> bool {
    match crate::services::upstream_filter::upstream_allows(
        db,
        remote_id,
        remote_key,
        upstream_url,
        url,
    )
    .await
    {
        Ok(allowed) => allowed,
        Err(e) => {
            tracing::warn!(
                repository_id = %remote_id,
                error = %e,
                "curation sync: could not read the upstream filter; refusing the fetch"
            );
            false
        }
    }
}

/// Drop the parsed index entries whose package path the Remote's upstream
/// filter refuses (#840), matched against the same subject the staging serve
/// path uses. Logs how many were dropped, never the paths.
fn retain_entries_admitted_by_filter(
    mut entries: Vec<crate::services::curation_sync::CurationPackageEntry>,
    filter: Option<&crate::services::upstream_filter::CompiledUpstreamFilter>,
    upstream_url: &str,
) -> Vec<crate::services::curation_sync::CurationPackageEntry> {
    let Some(filter) = filter else {
        return entries;
    };
    let before = entries.len();
    entries.retain(|entry| {
        filter.allows(crate::services::upstream_filter::filter_subject(
            upstream_url,
            &entry.upstream_path,
        ))
    });
    let dropped = before - entries.len();
    if dropped > 0 {
        tracing::info!(
            dropped,
            "curation sync: upstream filter refuses {dropped} listed package(s); not ingested"
        );
    }
    entries
}

/// One info line for an upstream fetch the curation sync did not make because
/// the Remote's upstream filter refuses it. Names the artifact (not the URL,
/// which can carry upstream credentials) and the staging repo.
fn log_curation_filter_refusal(staging_id: uuid::Uuid, remote_key: &str, artifact: &str) {
    tracing::info!(
        staging_repo_id = %staging_id,
        remote_key = %remote_key,
        artifact = %artifact,
        "curation sync: upstream filter refuses the fetch; skipping"
    );
}

/// The client for one Remote's curation fetches, or why there is none.
enum CurationClient {
    /// `env_proxy`: the client follows the environment proxy (`inherit`), so
    /// its plain-HTTP requests are rechecked before each send (#5459).
    Ready {
        client: reqwest::Client,
        env_proxy: bool,
    },
    /// The stored upstream URL is refused by the upstream URL validation.
    Refused(String),
}

/// Build the curation client for the Remote `remote_id` the way the proxy
/// fetch path reaches its upstream (as the `test-upstream` probe does): the
/// stored `upstream_url` must pass the upstream URL validation, and the client
/// follows the Remote's egress configuration (`direct` / `explicit` proxy,
/// else the process default). `Err` is a configuration or client-build
/// failure, reported like a failed fetch.
async fn curation_client_for(
    db: &PgPool,
    remote_id: uuid::Uuid,
    upstream_url: &str,
) -> Result<CurationClient, String> {
    // Off the async worker: the validation may resolve the host.
    let url = upstream_url.to_string();
    let validation = tokio::task::spawn_blocking(move || {
        crate::api::validation::validate_outbound_url(&url, "Upstream URL")
    })
    .await
    .map_err(|e| format!("upstream URL validation task failed: {e}"))?;
    if let Err(e) = validation {
        return Ok(CurationClient::Refused(e.to_string()));
    }
    let egress = crate::services::egress_proxy::load_egress_proxy(db, remote_id)
        .await
        .map_err(|e| format!("could not load the egress configuration: {e}"))?;
    let client = crate::services::egress_proxy::repo_client_builder(&egress)
        .map_err(|e| format!("could not build the egress client: {e}"))?
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| format!("could not build the HTTP client: {e}"))?;
    Ok(CurationClient::Ready {
        client,
        env_proxy: !egress.overrides_default_routing(),
    })
}

/// Log one staging repo's RPM curation-sync failure and record it so the cycle
/// reports failure (manual trigger: `succeeded: false`) once the rest of the
/// sweep has run (#4427). The repo is left unstamped, so it retries next tick.
fn record_curation_failure(
    failures: &mut Vec<String>,
    staging_id: uuid::Uuid,
    reason: impl std::fmt::Display,
) {
    tracing::warn!(
        "RPM curation sync for staging repo {}: {}",
        staging_id,
        reason
    );
    failures.push(format!("staging repo {staging_id}: {reason}"));
}

/// Max distribution-file size the off-hot-path verifier will fetch to bind an
/// attestation subject (#2955). A wheel/sdist beyond this is treated as
/// unverifiable (fail-safe: the row stays unverified and Flags), never OOM.
const MAX_VERIFY_DIST_BYTES: usize = 128 * 1024 * 1024;

/// Evaluate the pending on-demand-ingested pypi/npm curation rows for one
/// staging repo (#2955 Stage 2/3). For each pending row: run attestation
/// verification off the hot path (pypi only; npm records the unsupported
/// reason), persist the result, inject a verified marker into the evaluation
/// context on success, then run the typed rule dispatch exactly as rpm/debian.
///
/// Every step is fail-SAFE: any error yields at most today's behavior (the row
/// stays unverified and the publisher-trust evaluator Flags it), never a false
/// `verified=true` and never a dead sync loop.
/// The on-demand curation family (`"pypi"` / `"npm"`) a staging repository's
/// format belongs to, or `None` for formats whose upstream is walked instead
/// (rpm, debian, ...) or that have no curation at all (#3787).
///
/// Alias formats collapse onto the family the proxy seam enqueues under:
/// `poetry` and `jupyter` are PyPI (`enqueue_curation_on_demand` in the PyPI
/// handler writes `format = "pypi"`), `yarn` and `pnpm` are npm. This is the
/// same mapping the popularity source uses, so the family passed down here is
/// consistent with every rule that keys on it. `conda` is deliberately not
/// PyPI: its packages are not on pypi.org.
pub(crate) fn ondemand_curation_family(format: &str) -> Option<&'static str> {
    crate::services::curation::popularity_source::ecosystem_for_format(format)
}

/// Whether [`run_curation_sync_cycle`] does anything for a staging repository
/// of this format (#5207): rpm and debian walk the upstream index, the
/// on-demand families evaluate what the proxy enqueued. Every other format
/// falls through the sync's `_ => continue` arm without a request.
pub(crate) fn curation_sync_supported(format: &str) -> bool {
    matches!(format, "rpm" | "debian") || ondemand_curation_family(format).is_some()
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_ondemand_curation(
    db: &PgPool,
    curation: &crate::services::curation_service::CurationService,
    staging_id: uuid::Uuid,
    remote_id: uuid::Uuid,
    remote_key: &str,
    default_action: &str,
    format: &str,
    upstream_url: &str,
    popularity_source: &dyn crate::services::curation::popularity_source::PopularitySource,
    client: &reqwest::Client,
    upstream_auth: &Option<crate::services::upstream_auth::UpstreamAuthType>,
) {
    use crate::services::curation::{attestation_verify, publisher_source};
    use crate::services::curation_service::CurationService;

    const MAX_PENDING_PER_TICK: i64 = 500;
    let pending = match curation
        .list_pending_packages_by_format(staging_id, format, MAX_PENDING_PER_TICK)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(
                staging_repo_id = %staging_id,
                format = %format,
                error = %e,
                "on-demand curation: failed to load pending packages"
            );
            return;
        }
    };
    if pending.is_empty() {
        return;
    }

    // Fail-safe trust root: if the vendored root is somehow unusable, we simply
    // never verify (rows stay unverified → Flag), never an outage.
    let trust = attestation_verify::TrustRoot::vendored().ok();
    let allowlist: Vec<String> = attestation_verify::DEFAULT_ISSUER_ALLOWLIST
        .iter()
        .map(|s| s.to_string())
        .collect();

    for pkg in pending {
        let mut eval_metadata = pkg.metadata.clone();
        // The marker below is a trusted server-side assertion: `extract_publisher`
        // short-circuits on it and returns `verified = true`. Clear whatever the
        // stored row carried BEFORE deciding whether to inject one, so the only
        // way to reach the verified arm is this tick's own `AttestationVerdict`.
        // Without this the loop inserts on success but never removes, so on the
        // failure and npm paths a stale or planted marker survives into the
        // evaluation untouched.
        if publisher_source::strip_verification_marker(&mut eval_metadata) {
            tracing::warn!(
                package = %pkg.package_name,
                version = %pkg.version,
                "curation eval: dropped a pre-existing attestation-verification marker from stored metadata"
            );
        }

        match format {
            "pypi" => {
                // #3230: the persisted record is the source of truth when it is
                // still usable. Re-verifying means re-downloading the whole
                // distribution from the upstream, and a verification is a
                // statement about an immutable digest — so a fresh record short-
                // circuits the network work AND, more importantly, survives the
                // tick that computed it. `reusable_verdict` fails safe: any
                // doubt returns None and we verify again.
                let cached = attestation_verify::reusable_verdict(
                    &attestation_verify::AttestationRecord::of(&pkg),
                    &allowlist,
                    chrono::Utc::now(),
                );
                let verdict = match cached {
                    Some(v) => v,
                    None => {
                        let verdict = match &trust {
                            Some(t) => {
                                verify_pypi_curation_row(
                                    db,
                                    remote_id,
                                    remote_key,
                                    client,
                                    upstream_auth,
                                    upstream_url,
                                    &pkg,
                                    &allowlist,
                                    t,
                                )
                                .await
                            }
                            None => attestation_verify::AttestationVerdict::unverified(),
                        };
                        let _ = curation
                            .record_attestation(
                                pkg.id,
                                verdict.state.as_str(),
                                verdict.identity.as_deref(),
                                verdict.issuer.as_deref(),
                                verdict.owner.as_deref(),
                                verdict.error.as_deref(),
                            )
                            .await;
                        verdict
                    }
                };
                attestation_verify::apply_verified_marker(&mut eval_metadata, Some(&verdict));
            }
            "npm" => {
                // npm is ingested but unsupported (sha512-only subject binding);
                // it never verifies and stays on the fail-safe Flag.
                let verdict = attestation_verify::verify_npm_unsupported();
                let _ = curation
                    .record_attestation(
                        pkg.id,
                        verdict.state.as_str(),
                        None,
                        None,
                        None,
                        verdict.error.as_deref(),
                    )
                    .await;
            }
            _ => {}
        }

        if let Ok((decision, rule_id)) = curation
            .evaluate_package_typed(
                staging_id,
                default_action,
                format,
                &pkg.package_name,
                &pkg.version,
                pkg.architecture.as_deref(),
                &eval_metadata,
                popularity_source,
            )
            .await
        {
            let (status, reason) = CurationService::decision_to_status_reason(&decision, rule_id);
            let _ = curation
                .set_package_status(pkg.id, status, &reason, None, rule_id)
                .await;
        }
    }
}

/// Verify one pending pypi curation row's attestation, off the hot path.
///
/// The on-demand proxy seam enqueues pypi rows with only name+version+filename
/// (it serves the simple index, not the JSON API), so this step best-effort
/// ENRICHES the row from the upstream — fetching `{base}/pypi/{n}/{v}/json` for
/// the distribution URL and the PEP 740 `{base}/integrity/.../provenance` — then
/// downloads the exact distribution bytes and verifies. Every miss (no upstream
/// JSON, no provenance, fetch/parse error, non-PyPI-shaped mirror) yields
/// `unverified`/`failed` (fail-safe), never a false `verified`.
#[allow(clippy::too_many_arguments)]
async fn verify_pypi_curation_row(
    db: &PgPool,
    remote_id: uuid::Uuid,
    remote_key: &str,
    client: &reqwest::Client,
    upstream_auth: &Option<crate::services::upstream_auth::UpstreamAuthType>,
    upstream_url: &str,
    pkg: &crate::models::curation::CurationPackage,
    allowlist: &[String],
    trust: &crate::services::curation::attestation_verify::TrustRoot,
) -> crate::services::curation::attestation_verify::AttestationVerdict {
    use crate::services::curation::attestation_verify::{
        verify_pypi_provenance, AttestationVerdict,
    };
    use crate::services::curation_sync::build_pypi_curation_entry;

    // Resolve the distribution filename we are gating.
    let filename = pkg
        .metadata
        .get("_ak_dist")
        .and_then(|d| d.get("filename"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| pkg.upstream_path.clone());
    if filename.is_empty() {
        return AttestationVerdict::unverified();
    }

    // The package name, version and filename on this row are parsed straight out
    // of a proxy request path (`normalize_pep503` / `version_from_pypi_filename`)
    // and are interpolated below into URLs fetched WITH the repository's upstream
    // credentials. `version_from_pypi_filename` returns whatever sits between the
    // dashes, so without this gate a distribution named `foo-1.0?x-py3-none-any.whl`
    // injects a query string and `foo-..-py3-none-any.whl` traverses a path
    // segment (`Url::parse` normalises `..` away), turning the enrichment fetch
    // into a credentialed request-forgery primitive against arbitrary paths on an
    // internal mirror. Reject rather than encode: every value that can legitimately
    // appear here is already within these character sets (PEP 503 §"Normalized
    // Names" for the name, PEP 440 §"Appendix: Parsing version strings" for the
    // version, PEP 427/625 for the distribution filename), so a value outside them
    // is not a package we can verify anyway.
    if !is_safe_upstream_path_segment(&pkg.package_name)
        || !is_safe_upstream_path_segment(&pkg.version)
        || !is_safe_upstream_path_segment(&filename)
    {
        return AttestationVerdict::failure(
            "attestation lookup skipped: package name, version or filename contains characters that are not valid in a PyPI path segment".to_string(),
        );
    }

    // The PyPI base (strip a trailing `/simple[/]` from a simple-index upstream).
    let base = pypi_base_url(upstream_url);

    // Enrich: fetch the PEP 740 provenance first — it is absent for the
    // overwhelming majority of distributions, and returning early on that miss
    // saves the JSON round-trip entirely.
    let prov_url = format!(
        "{base}/integrity/{}/{}/{}/provenance",
        pkg.package_name, pkg.version, filename
    );
    // #840: the enrichment fetches are upstream contact too, and the filter
    // gates them like any other. A refused provenance endpoint is treated like
    // an absent one (fail-safe: the row stays unverified, never falsely
    // verified) and is never requested.
    if !curation_upstream_allowed(db, remote_id, remote_key, upstream_url, &prov_url).await {
        log_curation_filter_refusal(pkg.staging_repo_id, remote_key, "provenance");
        return AttestationVerdict::unverified();
    }
    let provenance = bounded_get_json(client, upstream_auth, &prov_url).await;
    let Some(provenance) = provenance else {
        // No provenance published upstream: exactly today's behavior.
        return AttestationVerdict::unverified();
    };

    let json_url = format!("{base}/pypi/{}/{}/json", pkg.package_name, pkg.version);
    if !curation_upstream_allowed(db, remote_id, remote_key, upstream_url, &json_url).await {
        log_curation_filter_refusal(pkg.staging_repo_id, remote_key, "pypi JSON");
        return AttestationVerdict::failure(
            "attestation lookup skipped: the upstream filter refuses the PyPI JSON API".to_string(),
        );
    }
    let pypi_json = bounded_get_json(client, upstream_auth, &json_url).await;

    // Build a full entry (dist URL + merged provenance) from whatever we fetched.
    let entry = pypi_json.as_ref().and_then(|j| {
        build_pypi_curation_entry(&pkg.package_name, &pkg.version, j, Some(&provenance))
    });
    let dist_url = entry
        .as_ref()
        .and_then(|e| e.metadata.get("_ak_dist"))
        .and_then(|d| d.get("url"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let Some(dist_url) = dist_url else {
        return AttestationVerdict::failure(
            "could not resolve the distribution download URL for attestation verification"
                .to_string(),
        );
    };

    // `dist_url` is copied verbatim out of the upstream's own JSON document
    // (`urls[].url`), so a hostile or compromised mirror chooses it. Send the
    // repository's configured upstream credentials ONLY when it stays on the
    // configured upstream's origin — same rule as the NuGet remote-search fix
    // (#3130/#2925). This is specifically about not handing an operator's
    // Basic/token header to whatever public host the mirror names; the
    // destination itself is checked below.
    let dist_auth = if same_upstream_origin(upstream_url, &dist_url) {
        upstream_auth.clone()
    } else {
        None
    };
    // #840: a distribution the filter refuses is not downloaded for
    // verification (the row then records a failure and Flags, never verified).
    if !curation_upstream_allowed(db, remote_id, remote_key, upstream_url, &dist_url).await {
        log_curation_filter_refusal(pkg.staging_repo_id, remote_key, "distribution");
        return AttestationVerdict::failure(
            "attestation lookup skipped: the upstream filter refuses the distribution URL"
                .to_string(),
        );
    }
    // The mirror names this host, so it gets the same upstream URL validation
    // as the Remote's own URL before anything is sent: a client on an egress
    // proxy hands the name to the proxy and never resolves it locally.
    let check_url = dist_url.clone();
    let allowed = tokio::task::spawn_blocking(move || {
        crate::api::validation::validate_outbound_url(&check_url, "Distribution URL").is_ok()
    })
    .await
    .unwrap_or(false);
    if !allowed {
        tracing::info!(
            staging_repo_id = %pkg.staging_repo_id,
            remote_key = %remote_key,
            "curation sync: distribution URL is not allowed; attestation lookup skipped"
        );
        return AttestationVerdict::failure(
            "attestation lookup skipped: the distribution URL is not allowed".to_string(),
        );
    }
    let Some(bytes) = bounded_download(client, &dist_auth, &dist_url).await else {
        return AttestationVerdict::failure(format!(
            "could not fetch distribution `{filename}` for attestation verification"
        ));
    };

    verify_pypi_provenance(&provenance, &bytes, &filename, allowlist, trust).await
}

/// Characters permitted in a PyPI path segment we build a credentialed upstream
/// URL from. Covers PEP 503 normalized names (`[a-z0-9-]`), PEP 440 versions
/// (which add `.`, `_`, `+`, `!`) and PEP 427/625 distribution filenames (which
/// add nothing else). Everything that could change the shape of the request —
/// `/`, `?`, `#`, `%`, `:`, `@`, whitespace, control characters — is refused.
fn is_safe_upstream_path_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 512
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '+' | '!'))
}

/// True when `resource_url` is on the same host and port as `upstream_url`.
/// Anything unparseable is treated as a different origin (fail closed).
fn same_upstream_origin(upstream_url: &str, resource_url: &str) -> bool {
    match (
        reqwest::Url::parse(upstream_url),
        reqwest::Url::parse(resource_url),
    ) {
        (Ok(up), Ok(res)) => {
            up.host_str().map(str::to_ascii_lowercase)
                == res.host_str().map(str::to_ascii_lowercase)
                && up.port_or_known_default() == res.port_or_known_default()
        }
        _ => false,
    }
}

/// Normalize a pypi remote's upstream URL to the API base by trimming a trailing
/// `/simple` (PEP 503 index) and slashes: `https://pypi.org/simple/` →
/// `https://pypi.org`.
fn pypi_base_url(upstream_url: &str) -> String {
    let trimmed = upstream_url.trim_end_matches('/');
    trimmed
        .strip_suffix("/simple")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

/// Bounded GET of a small JSON body (metadata / provenance). Returns `None` on
/// any transport error, non-2xx, oversize body, or parse failure (fail-safe).
async fn bounded_get_json(
    client: &reqwest::Client,
    upstream_auth: &Option<crate::services::upstream_auth::UpstreamAuthType>,
    url: &str,
) -> Option<serde_json::Value> {
    const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
    let mut req = client.get(url);
    if let Some(auth) = upstream_auth {
        req = crate::services::upstream_auth::apply_upstream_auth(req, auth);
    }
    let resp = crate::services::upstream_tracing::send_upstream(req)
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    use futures::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if buf.len().saturating_add(chunk.len()) > MAX_JSON_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).ok()
}

/// Bounded, streaming download of a distribution file for attestation
/// verification. Returns `None` on any transport error, non-2xx status, or if
/// the body exceeds [`MAX_VERIFY_DIST_BYTES`] (so a hostile/huge artifact cannot
/// OOM the sync tick).
async fn bounded_download(
    client: &reqwest::Client,
    upstream_auth: &Option<crate::services::upstream_auth::UpstreamAuthType>,
    url: &str,
) -> Option<Vec<u8>> {
    use futures::StreamExt;

    let mut req = client.get(url);
    if let Some(auth) = upstream_auth {
        req = crate::services::upstream_auth::apply_upstream_auth(req, auth);
    }
    let resp = crate::services::upstream_tracing::send_upstream(req)
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if buf.len().saturating_add(chunk.len()) > MAX_VERIFY_DIST_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Decompress a gzip-compressed upstream repo index (RPM `primary.xml.gz`,
/// Debian `Packages.gz`) during proxy-sync, bounded by the shared total-byte
/// budget (#2556) so a malicious/compromised upstream mirror cannot inflate the
/// index unbounded. This is the egress analogue of the rubygems
/// `parse_upstream_specs` upload-side hardening. A budget breach surfaces as an
/// `io::Error`, which propagates up the sync path (the sync fails, bounded).
fn decompress_upstream_index_gz(bytes: &[u8]) -> std::io::Result<String> {
    decompress_upstream_index_gz_limited(
        bytes,
        crate::util::bounded_archive::max_ingest_decompressed_bytes(),
    )
}

/// `_limited` seam for [`decompress_upstream_index_gz`] — lets tests drive a
/// tiny budget against a tiny gzip-bomb fixture.
fn decompress_upstream_index_gz_limited(bytes: &[u8], budget: u64) -> std::io::Result<String> {
    use std::io::Read;
    let mut decoder =
        crate::util::bounded_archive::budgeted_to(flate2::read::GzDecoder::new(bytes), budget);
    let mut s = String::new();
    decoder.read_to_string(&mut s)?;
    Ok(s)
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    #[test]
    fn ondemand_curation_family_collapses_aliases_onto_the_seam_label() {
        // #3787: poetry/jupyter staging repos must curate exactly like pypi,
        // yarn/pnpm like npm; walked-upstream and non-curated formats are None.
        for f in ["pypi", "poetry", "jupyter", "PyPI", "Jupyter"] {
            assert_eq!(super::ondemand_curation_family(f), Some("pypi"), "{f}");
        }
        for f in ["npm", "yarn", "pnpm"] {
            assert_eq!(super::ondemand_curation_family(f), Some("npm"), "{f}");
        }
        for f in ["conda", "rpm", "debian", "maven", "docker", "generic", ""] {
            assert_eq!(super::ondemand_curation_family(f), None, "{f}");
        }
    }

    #[test]
    fn curation_sync_supported_matches_the_sync_dispatch() {
        // #5207: exactly the formats the sync loop has an arm for.
        for f in [
            "rpm", "debian", "pypi", "poetry", "jupyter", "npm", "yarn", "pnpm",
        ] {
            assert!(super::curation_sync_supported(f), "{f}");
        }
        for f in ["conda", "maven", "docker", "generic", "helm", ""] {
            assert!(!super::curation_sync_supported(f), "{f}");
        }
    }

    use super::*;

    // -----------------------------------------------------------------------
    // #3503 — the leased GC-tick follow-on really performs the work
    // -----------------------------------------------------------------------

    /// The follow-on is the half of the scheduled tick that used to run
    /// un-leased on every replica; after #3503 it runs exactly once, on the
    /// tick owner, via `run_scheduled_tick`'s closure. This pins that a call
    /// OBSERVABLY does the work (a scheduler that skipped it would leave the
    /// stats recompute and blob GC dormant cluster-wide):
    ///
    ///  * `instance_storage_stats.computed_at` advances — the post-GC
    ///    recompute really ran;
    ///  * with `blob_gc_enabled = false` (the shipped default) no blob is
    ///    marked `pending_delete_at` — both blob-GC phases stay dry-run.
    #[tokio::test]
    async fn storage_gc_tick_follow_on_recomputes_stats_and_keeps_blob_gc_dry_run_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::path_stats_serial_lock().await;

        // Filesystem locations are constructed lazily by the registry, so an
        // empty backend map with a "filesystem" default suffices here.
        let registry = std::sync::Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let gc = crate::services::storage_gc_service::StorageGcService::new(pool.clone(), registry);
        let stats = crate::services::storage_stats_service::StorageStatsService::new(
            pool.clone(),
            "filesystem",
        );

        let marked_before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oci_blobs WHERE pending_delete_at IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("count marked blobs");

        // Anchor on a recompute of our own rather than on wall-clock
        // freshness: a sibling DB test that recomputed moments ago would
        // otherwise satisfy a "younger than N seconds" assertion even if the
        // follow-on did nothing at all, which is exactly the regression this
        // test exists to catch.
        stats.recompute_all().await.expect("baseline recompute");
        let computed_at = || async {
            sqlx::query_scalar::<_, chrono::DateTime<Utc>>(
                "SELECT computed_at FROM instance_storage_stats WHERE id = true",
            )
            .fetch_one(&pool)
            .await
            .expect("instance_storage_stats row exists after a recompute")
        };
        let before = computed_at().await;

        run_storage_gc_tick_follow_on(&gc, &pool, &stats, false, 3600, None).await;

        assert!(
            computed_at().await > before,
            "the follow-on must have recomputed storage stats: computed_at must \
             advance past the baseline stamp {before}"
        );

        let marked_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oci_blobs WHERE pending_delete_at IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("count marked blobs");
        assert_eq!(
            marked_before, marked_after,
            "blob_gc_enabled=false must keep the mark phase dry-run: no new \
             pending_delete_at markers"
        );
    }

    /// #3502 boundary: the same follow-on, with the lease-loss token already
    /// fired, must abandon every workload it has not started.
    ///
    /// This is the case #3631 made matter. Before #3503 the storage-GC lease
    /// covered only `run_gc`, so a lost lease left a short window; #3503 put
    /// the WHOLE tick — including the destructive blob sweep — under one
    /// lease, so a tick that keeps going after losing the lease keeps
    /// deleting blobs while the replica that now legitimately owns the
    /// occurrence starts its own sweep.
    ///
    /// The discriminating observable is the same one its control uses, read
    /// the other way round: `instance_storage_stats.computed_at` must NOT
    /// advance, because the recompute is the tick's last workload and an
    /// aborted tick never reaches it. The control immediately above
    /// (`..._recomputes_stats_and_keeps_blob_gc_dry_run_db`) is the identical
    /// call with `None` for `abort`, and asserts `computed_at` DOES advance —
    /// so this pair cannot both pass unless the token is what decides.
    ///
    /// Reverting either the `abort` parameter or any of the three phase
    /// guards in `run_storage_gc_tick_follow_on` fails this test while the
    /// control stays green.
    #[tokio::test]
    async fn test_storage_gc_tick_follow_on_abandons_remaining_workloads_on_lease_loss_3502() {
        // The baseline rebuild scans every repository. Keep fixture teardown
        // in other tests from deleting rows while this test rebuilds stats.
        let Some(db) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = &db.pool;

        let registry = std::sync::Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let gc = crate::services::storage_gc_service::StorageGcService::new(pool.clone(), registry);
        let stats = crate::services::storage_stats_service::StorageStatsService::new(
            pool.clone(),
            "filesystem",
        );

        // Same baseline anchor as the control: recompute now, then require
        // that the follow-on does NOT move the stamp.
        stats.recompute_all().await.expect("baseline recompute");
        let computed_at = || async {
            sqlx::query_scalar::<_, chrono::DateTime<Utc>>(
                "SELECT computed_at FROM instance_storage_stats WHERE id = true",
            )
            .fetch_one(pool)
            .await
            .expect("instance_storage_stats row exists after a recompute")
        };
        let before = computed_at().await;

        // The lease is gone: another replica owns this occurrence.
        let lease_lost = tokio_util::sync::CancellationToken::new();
        lease_lost.cancel();

        run_storage_gc_tick_follow_on(&gc, pool, &stats, false, 3600, Some(&lease_lost)).await;

        assert_eq!(
            computed_at().await,
            before,
            "a tick that lost its lease must abandon its remaining workloads: \
             the post-GC storage-stats recompute must not have run"
        );
    }

    /// #6970 (OB1): the startup `manifest_blob_refs` backfill ran once, so a
    /// manifest it could not read then (a storage blip) kept the readiness
    /// gate closed, and blob GC off, until a restart. The gate now retries the
    /// backfill: a live tagged manifest without refs whose body is readable
    /// has its refs after one gate check. The global gate verdict depends on
    /// every other test's rows, so only this manifest's refs are asserted.
    #[tokio::test]
    async fn blob_gc_readiness_gate_retries_the_refs_backfill_6970() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::storage::StorageLocation;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let registry = std::sync::Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let seed = uuid::Uuid::new_v4().simple().to_string();
        let config = format!("sha256:{}{}", seed, seed);
        let layer = format!("sha256:{}{}", seed.chars().rev().collect::<String>(), seed);
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config,
                "size": 2
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer,
                "size": 3
            }]
        })
        .to_string();
        let digest = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body.as_bytes()))
        );
        registry
            .backend_for(&StorageLocation {
                backend: "filesystem".to_string(),
                path: fixture.storage_dir.to_string_lossy().into_owned(),
            })
            .expect("filesystem backend")
            .put(
                &format!("oci-manifests/{digest}"),
                bytes::Bytes::from(body.clone()),
            )
            .await
            .expect("store the manifest body");
        // Tagged with no refs: what a startup backfill that failed to read the
        // body leaves behind.
        sqlx::query(
            "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
             VALUES ($1, 'gate/retry', 'latest', $2, 'application/vnd.oci.image.manifest.v1+json')",
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .execute(&fixture.pool)
        .await
        .expect("insert tagged manifest");

        let gc = crate::services::storage_gc_service::StorageGcService::new(
            fixture.pool.clone(),
            registry,
        );
        let _ = blob_gc_refs_ready(&gc, &fixture.pool).await;

        let refs: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM manifest_blob_refs WHERE repository_id = $1 AND manifest_digest = $2",
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .fetch_one(&fixture.pool)
        .await
        .expect("count refs");
        let _ = sqlx::query("DELETE FROM manifest_blob_refs WHERE repository_id = $1")
            .bind(fixture.repo_id)
            .execute(&fixture.pool)
            .await;
        let _ = sqlx::query("DELETE FROM oci_tags WHERE repository_id = $1")
            .bind(fixture.repo_id)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;

        assert_eq!(
            refs, 2,
            "a closed readiness gate must retry the refs backfill, which records the \
             config and layer refs of a manifest it can read now"
        );
    }

    // -----------------------------------------------------------------------
    // #3011 — the `since` anchor scheduled backups run with
    // -----------------------------------------------------------------------

    #[test]
    fn scheduled_incremental_backup_anchors_on_the_previous_run() {
        let last = Utc::now() - chrono::Duration::hours(6);
        assert_eq!(
            scheduled_backup_since(BackupType::Incremental, Some(last)),
            Some(last),
            "an incremental schedule must capture the delta since its last run"
        );
    }

    #[test]
    fn scheduled_incremental_backup_first_run_captures_everything() {
        assert_eq!(
            scheduled_backup_since(BackupType::Incremental, None),
            Some(chrono::DateTime::UNIX_EPOCH),
            "the first incremental run has no anchor and must capture everything"
        );
    }

    #[test]
    fn scheduled_full_and_metadata_backups_carry_no_cutoff() {
        let last = Some(Utc::now());
        assert_eq!(scheduled_backup_since(BackupType::Full, last), None);
        assert_eq!(scheduled_backup_since(BackupType::Metadata, last), None);
        assert_eq!(scheduled_backup_since(BackupType::Full, None), None);
    }

    // -----------------------------------------------------------------------
    // #2955 — guards on the credentialed attestation-enrichment fetches
    // -----------------------------------------------------------------------

    #[test]
    fn safe_path_segment_admits_real_pypi_identifiers() {
        // Real PEP 503 names, PEP 440 versions and PEP 427/625 filenames must
        // pass, or the guard silently switches attestation verification off for
        // legitimate packages — a false negative is as bad as a false positive
        // here, it just fails quietly instead of loudly.
        for ok in [
            "sigstore",
            "zope-interface",
            "ruamel-yaml-clib",
            "4.5.0",
            "1.0.0rc1",
            "2!1.0.dev4",
            "1.0.0+local.1",
            "0.1.0.post1",
            "sigstore-4.5.0-py3-none-any.whl",
            "sigstore-4.5.0.tar.gz",
            "ruamel.yaml.clib-0.2.8-cp312-cp312-manylinux_2_17_x86_64.whl",
        ] {
            assert!(is_safe_upstream_path_segment(ok), "must admit {ok:?}");
        }
    }

    #[test]
    fn safe_path_segment_refuses_anything_that_reshapes_the_request() {
        // These are reachable: `version_from_pypi_filename` returns whatever sits
        // between the dashes of a request-path filename, with no charset check,
        // and the result is interpolated into a URL fetched with the repository's
        // upstream credentials.
        for bad in [
            "",                    // empty segment collapses the path
            ".",                   // no-op segment
            "..",                  // `Url::parse` normalises this away — traversal
            "1.0?x=y",             // query injection
            "1.0#frag",            // fragment truncation
            "1.0%2f..%2fadmin",    // encoded traversal
            "a/b",                 // literal path separator
            "user:pass@evil.test", // userinfo
            "1.0 0",               // whitespace
            "1.0\n",               // control character
            "1.0\u{0}",            // NUL
            "café",                // non-ASCII (IDNA/percent-encoding ambiguity)
        ] {
            assert!(!is_safe_upstream_path_segment(bad), "must refuse {bad:?}");
        }
        // Length bound.
        assert!(!is_safe_upstream_path_segment(&"a".repeat(513)));
        assert!(is_safe_upstream_path_segment(&"a".repeat(512)));
    }

    #[test]
    fn same_upstream_origin_gates_credentials_to_the_configured_host() {
        // On-origin: credentials travel (the common case — pypi.org serves its
        // distributions from files.pythonhosted.org, which is NOT the same origin,
        // so public PyPI simply gets an unauthenticated download; that is correct).
        assert!(same_upstream_origin(
            "https://mirror.internal/simple/",
            "https://mirror.internal/packages/sigstore-4.5.0-py3-none-any.whl"
        ));
        // Scheme-default ports count as equal.
        assert!(same_upstream_origin(
            "https://mirror.internal:443/simple/",
            "https://mirror.internal/x.whl"
        ));
        // Host case is not significant.
        assert!(same_upstream_origin(
            "https://Mirror.Internal/simple/",
            "https://mirror.internal/x.whl"
        ));

        // Off-origin: a hostile mirror naming any other host must not receive the
        // operator's configured upstream credentials.
        assert!(!same_upstream_origin(
            "https://mirror.internal/simple/",
            "https://attacker.example/x.whl"
        ));
        assert!(!same_upstream_origin(
            "https://mirror.internal/simple/",
            "https://mirror.internal.attacker.example/x.whl"
        ));
        assert!(!same_upstream_origin(
            "https://mirror.internal/simple/",
            "https://mirror.internal:8443/x.whl"
        ));
        assert!(!same_upstream_origin(
            "https://pypi.org/simple/",
            "https://files.pythonhosted.org/packages/x.whl"
        ));
        // Unparseable on either side fails closed.
        assert!(!same_upstream_origin(
            "not a url",
            "https://mirror.internal/x"
        ));
        assert!(!same_upstream_origin(
            "https://mirror.internal/",
            "not a url"
        ));
    }

    // -----------------------------------------------------------------------
    // #2556 — bounded upstream-index decompression
    // -----------------------------------------------------------------------

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn test_upstream_index_gz_normal_decompresses() {
        let index = b"Package: nginx\nVersion: 1.24.0-1\n\nPackage: curl\nVersion: 8.0\n";
        let gz = gzip(index);
        let out = decompress_upstream_index_gz(&gz).expect("legit index decompresses");
        assert_eq!(out.as_bytes(), index);
    }

    #[test]
    fn test_upstream_index_gz_bomb_is_bounded() {
        // A tiny gzip that inflates past a small budget → aborts mid-inflate
        // with an io error rather than ballooning (a compromised upstream
        // mirror serving primary.xml.gz / Packages.gz cannot exhaust memory).
        let bomb = gzip(&vec![0u8; 4 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024, "gzip of zeros compresses tiny");
        assert!(
            decompress_upstream_index_gz_limited(&bomb, 4096).is_err(),
            "upstream index bomb past budget must be bounded/rejected"
        );
    }

    // #2357 regression fence: the RPM GPG-verify/lease changes edit the SHARED
    // `run_curation_sync_cycle`, so the Debian curation path is in blast radius.
    // Assert the Debian branch's decompress -> parse still works end to end:
    // a gzip-encoded `Packages` index round-trips through the (now shared,
    // bounded) `decompress_upstream_index_gz` and yields the expected packages.
    #[test]
    fn test_debian_packages_index_still_decompresses_and_parses() {
        use crate::services::curation_sync;
        let packages = "Package: nginx\nVersion: 1.24.0-1\nArchitecture: amd64\nFilename: pool/main/n/nginx/nginx_1.24.0-1_amd64.deb\nSHA256: abc123\n\nPackage: curl\nVersion: 8.5.0-1\nArchitecture: amd64\nFilename: pool/main/c/curl/curl_8.5.0-1_amd64.deb\nSHA256: def456\n";
        let gz = gzip(packages.as_bytes());
        let content =
            decompress_upstream_index_gz(&gz).expect("debian Packages.gz must still decompress");
        let entries = curation_sync::parse_deb_packages_index(&content, "main");
        assert_eq!(entries.len(), 2, "both debian packages must parse");
        assert!(
            entries.iter().any(|e| e.package_name == "nginx"),
            "nginx must be present after debian decompress+parse"
        );
        assert!(entries.iter().all(|e| e.format == "debian"));
    }

    // -----------------------------------------------------------------------
    // #2569 — RPM curation keyless-sync fail-closed default
    // -----------------------------------------------------------------------

    /// The security-relevant guard: with NO trusted GPG key configured, a
    /// curation sync must be fail-closed by DEFAULT — it refuses to ingest
    /// unverified upstream metadata. Only an explicit opt-in
    /// (`curation_allow_unverified = true`) reverts to the legacy
    /// unverified-ingest behavior. Before #2569 the keyless path always
    /// ingested unverified (equivalent to `ProceedUnverified` for both inputs);
    /// this pins the flipped default.
    #[test]
    fn test_keyless_sync_defaults_fail_closed() {
        // Default (no opt-in) -> refuse (0 packages ingested).
        assert_eq!(
            keyless_sync_decision(false),
            KeylessSync::Refuse,
            "keyless sync with no opt-in must be fail-closed (refuse), not ingest unverified"
        );
        // Explicit opt-in -> proceed as unverified (legacy escape hatch).
        assert_eq!(
            keyless_sync_decision(true),
            KeylessSync::ProceedUnverified,
            "curation_allow_unverified=true must opt back into unverified ingest"
        );
    }

    // -----------------------------------------------------------------------
    // compute_next_run
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_next_run_valid_5_field_cron() {
        // Every day at midnight: "0 0 * * *"
        let result = compute_next_run("0 0 * * *");
        assert!(
            result.is_some(),
            "Should parse a valid 5-field cron expression"
        );
        let next = result.unwrap();
        assert!(next > Utc::now(), "Next run should be in the future");
    }

    #[test]
    fn test_compute_next_run_valid_6_field_cron() {
        // 6-field with seconds: "0 0 0 * * *"  (every day at midnight)
        let result = compute_next_run("0 0 0 * * *");
        assert!(
            result.is_some(),
            "Should parse a valid 6-field cron expression"
        );
        let next = result.unwrap();
        assert!(next > Utc::now());
    }

    #[test]
    fn test_compute_next_run_valid_7_field_cron() {
        // 7-field with seconds and year: "0 30 9 * * * *"
        let result = compute_next_run("0 30 9 * * * *");
        assert!(
            result.is_some(),
            "Should parse a valid 7-field cron expression"
        );
    }

    #[test]
    fn test_compute_next_run_every_minute() {
        // Every minute: "* * * * *"
        let result = compute_next_run("* * * * *");
        assert!(result.is_some());
        let next = result.unwrap();
        // Should be within 60 seconds from now
        let diff = next - Utc::now();
        assert!(diff.num_seconds() <= 60);
    }

    #[test]
    fn test_compute_next_run_invalid_cron_falls_back_to_24h() {
        let before = Utc::now();
        let result = compute_next_run("this is not valid cron");
        assert!(
            result.is_some(),
            "Invalid cron should fall back to 24h from now"
        );
        let next = result.unwrap();
        // Should be roughly 24 hours from now (allow some tolerance)
        let diff = next - before;
        assert!(
            diff.num_hours() >= 23 && diff.num_hours() <= 25,
            "Fallback should be ~24 hours from now, got {} hours",
            diff.num_hours()
        );
    }

    #[test]
    fn test_compute_next_run_empty_string_falls_back() {
        let result = compute_next_run("");
        assert!(result.is_some(), "Empty string should fall back to 24h");
        let diff = result.unwrap() - Utc::now();
        assert!(diff.num_hours() >= 23);
    }

    #[test]
    fn test_compute_next_run_5_field_prepends_seconds() {
        // The function should prepend "0 " for 5-field expressions
        // "30 2 * * *" -> "0 30 2 * * *" (2:30 AM daily)
        let result = compute_next_run("30 2 * * *");
        assert!(result.is_some());
    }

    #[test]
    fn test_compute_next_run_hourly() {
        // Every hour at minute 0: "0 * * * *"
        let result = compute_next_run("0 * * * *");
        assert!(result.is_some());
        let next = result.unwrap();
        let diff = next - Utc::now();
        assert!(diff.num_minutes() <= 60);
    }

    // -----------------------------------------------------------------------
    // GaugeStats struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_gauge_stats_construction() {
        let stats = GaugeStats {
            repos: 10,
            artifacts: 500,
            storage: 1_073_741_824, // 1 GB
            users: 25,
        };
        assert_eq!(stats.repos, 10);
        assert_eq!(stats.artifacts, 500);
        assert_eq!(stats.storage, 1_073_741_824);
        assert_eq!(stats.users, 25);
    }

    #[test]
    fn test_gauge_stats_debug() {
        let stats = GaugeStats {
            repos: 0,
            artifacts: 0,
            storage: 0,
            users: 0,
        };
        let debug_str = format!("{:?}", stats);
        assert!(debug_str.contains("GaugeStats"));
        assert!(debug_str.contains("repos: 0"));
    }

    // -----------------------------------------------------------------------
    // BackupScheduleRow struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_schedule_row_construction() {
        let row = BackupScheduleRow {
            id: uuid::Uuid::new_v4(),
            name: "nightly-backup".to_string(),
            backup_type: BackupType::Full,
            include_repositories: None,
            last_run_at: None,
        };
        assert_eq!(row.name, "nightly-backup");
        assert!(row.include_repositories.is_none());
    }

    #[test]
    fn test_backup_schedule_row_with_repositories() {
        let repo_ids = vec![uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
        let row = BackupScheduleRow {
            id: uuid::Uuid::new_v4(),
            name: "selective-backup".to_string(),
            backup_type: BackupType::Incremental,
            include_repositories: Some(repo_ids.clone()),
            last_run_at: None,
        };
        assert_eq!(row.include_repositories.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn test_backup_schedule_row_debug() {
        let row = BackupScheduleRow {
            id: uuid::Uuid::new_v4(),
            name: "test".to_string(),
            backup_type: BackupType::Metadata,
            include_repositories: None,
            last_run_at: None,
        };
        let debug_str = format!("{:?}", row);
        assert!(debug_str.contains("BackupScheduleRow"));
        assert!(debug_str.contains("test"));
    }

    // -----------------------------------------------------------------------
    // normalize_cron_expression (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_cron_5_field() {
        assert_eq!(normalize_cron_expression("0 0 * * *"), "0 0 0 * * *");
    }

    #[test]
    fn test_normalize_cron_standard_weekdays() {
        for (input, want) in [
            ("30 3 * * 0", "0 30 3 * * SUN"),
            ("30 3 * * 7", "0 30 3 * * SUN"),
            ("30 3 * * 1", "0 30 3 * * MON"),
            ("0 0 * * 1-5", "0 0 0 * * MON,TUE,WED,THU,FRI"),
            ("0 0 * * 1-7", "0 0 0 * * *"),
            ("0 0 * * 0,6", "0 0 0 * * SUN,SAT"),
            ("0 0 * * */2", "0 0 0 * * SUN,TUE,THU,SAT"),
            ("0 0 * * 1-5/2", "0 0 0 * * MON,WED,FRI"),
            ("0 0 * * MON-SUN", "0 0 0 * * *"),
            ("0 0 * * fri", "0 0 0 * * FRI"),
            ("0 0 * * 0-6", "0 0 0 * * *"),
            ("0 0 * * 1/2", "0 0 0 * * SUN,MON,WED,FRI"),
            ("0 0 * * 3/1", "0 0 0 * * SUN,WED,THU,FRI,SAT"),
            ("0 0 * * 7/2", "0 0 0 * * SUN"),
            ("0 0 * * SUN-SUN", "0 0 0 * * SUN"),
            ("0 0 * * 1,Monday", "0 0 0 * * MON"),
            ("0 0 * * Tues-THURSDAY", "0 0 0 * * TUE,WED,THU"),
            ("0 0 * * 8", "0 0 0 * * 8"),
            ("0 0 * * */0", "0 0 0 * * */0"),
            ("0 0 * * 1,5L", "0 0 0 * * 1,5L"),
        ] {
            assert_eq!(normalize_cron_expression(input), want, "{input}");
        }
    }

    /// The crate reads a bare `1` as Sunday. Standard cron means Monday, and
    /// every 5-field schedule goes through this normalization.
    #[test]
    fn test_standard_cron_monday_fires_on_monday() {
        use chrono::Datelike;
        let schedule = parse_cron_schedule(&normalize_cron_expression("0 3 * * 1"))
            .expect("a valid weekday schedule");
        for next in schedule.upcoming(chrono::Utc).take(3) {
            assert_eq!(next.weekday(), chrono::Weekday::Mon);
        }
        assert!(parse_cron_schedule(&normalize_cron_expression("0 3 * * 0")).is_some());
        // `7/2` is Sunday only; it must not become an empty, unparseable field.
        let sunday = parse_cron_schedule(&normalize_cron_expression("0 3 * * 7/2"))
            .expect("7/2 is a valid weekday schedule");
        for next in sunday.upcoming(chrono::Utc).take(3) {
            assert_eq!(next.weekday(), chrono::Weekday::Sun);
        }
    }

    #[test]
    fn test_normalize_cron_6_field_unchanged() {
        assert_eq!(normalize_cron_expression("0 0 0 * * *"), "0 0 0 * * *");
    }

    #[test]
    fn test_normalize_cron_7_field_unchanged() {
        assert_eq!(
            normalize_cron_expression("0 30 9 * * * *"),
            "0 30 9 * * * *"
        );
    }

    #[test]
    fn test_normalize_cron_1_field_unchanged() {
        // Less than 5 fields, not modified
        assert_eq!(normalize_cron_expression("invalid"), "invalid");
    }

    #[test]
    fn test_cron_5_field_detection() {
        let five = "0 0 * * *";
        assert_eq!(five.split_whitespace().count(), 5);

        let six = "0 0 0 * * *";
        assert_eq!(six.split_whitespace().count(), 6);

        let seven = "0 0 0 * * * *";
        assert_eq!(seven.split_whitespace().count(), 7);
    }

    // -----------------------------------------------------------------------
    // parse_cron_schedule (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_cron_schedule_valid() {
        let schedule = parse_cron_schedule("0 0 0 * * *");
        assert!(schedule.is_some());
    }

    #[test]
    fn test_parse_cron_schedule_invalid() {
        let schedule = parse_cron_schedule("not valid cron");
        assert!(schedule.is_none());
    }

    #[test]
    fn test_parse_cron_schedule_empty() {
        let schedule = parse_cron_schedule("");
        assert!(schedule.is_none());
    }

    #[test]
    fn test_parse_cron_schedule_every_minute() {
        // "0 * * * * *" = every minute (with seconds field)
        let schedule = parse_cron_schedule("0 * * * * *");
        assert!(schedule.is_some());
    }

    /// A year-qualified 7-field expression whose window has passed is VALID
    /// cron but has no future occurrence. `compute_next_run` must report that
    /// as `None` rather than reusing the invalid-expression 24h fallback,
    /// which would silently keep running an exhausted schedule forever.
    #[test]
    fn test_compute_next_run_is_none_for_exhausted_year_cron() {
        let exhausted = "0 0 3 * * * 2020";
        assert!(
            parse_cron_schedule(exhausted).is_some(),
            "the expression must parse; this is not the invalid-cron case"
        );
        assert!(
            compute_next_run(exhausted).is_none(),
            "a cron with no future occurrence must not fall back to 24h"
        );
    }

    #[test]
    fn test_parse_cron_schedule_yields_future_times() {
        let schedule = parse_cron_schedule("0 * * * * *").unwrap();
        let next = schedule.upcoming(Utc).next();
        assert!(next.is_some());
        assert!(next.unwrap() > Utc::now());
    }

    // -----------------------------------------------------------------------
    // Backup schedule run claims (Tier-2: no-op without DATABASE_URL)
    // -----------------------------------------------------------------------

    async fn insert_test_backup_schedule_with_cron(
        pool: &sqlx::PgPool,
        cron_expression: &str,
    ) -> (uuid::Uuid, chrono::DateTime<Utc>) {
        let id = uuid::Uuid::new_v4();
        let due_at: chrono::DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO backup_schedules \
                 (id, name, backup_type, cron_expression, storage_destination, \
                  is_enabled, next_run_at) \
             VALUES ($1, $2, 'full', $3, '/tmp/backup-claim-test', \
                     true, NOW() - INTERVAL '1 minute') \
             RETURNING next_run_at",
        )
        .bind(id)
        .bind(format!("claim-test-{}", &id.to_string()[..8]))
        .bind(cron_expression)
        .fetch_one(pool)
        .await
        .expect("insert backup schedule");
        (id, due_at)
    }

    async fn insert_test_backup_schedule(
        pool: &sqlx::PgPool,
    ) -> (uuid::Uuid, chrono::DateTime<Utc>) {
        insert_test_backup_schedule_with_cron(pool, "0 2 * * *").await
    }

    async fn cleanup_test_backup_schedule(pool: &sqlx::PgPool, schedule_id: uuid::Uuid) {
        let _ = sqlx::query("DELETE FROM backup_schedules WHERE id = $1")
            .bind(schedule_id)
            .execute(pool)
            .await;
    }

    async fn insert_test_backup(pool: &sqlx::PgPool) -> uuid::Uuid {
        sqlx::query_scalar(
            "INSERT INTO backups (backup_type, storage_path) \
             VALUES ('full', $1) RETURNING id",
        )
        .bind(format!("backups/test/{}.tar.gz", uuid::Uuid::new_v4()))
        .fetch_one(pool)
        .await
        .expect("insert backup")
    }

    async fn cleanup_test_backup(pool: &sqlx::PgPool, backup_id: uuid::Uuid) {
        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn backup_run_claim_is_exactly_once_and_advances_atomically() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (schedule_id, due_at) = insert_test_backup_schedule(&pool).await;

        let winner = claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
            .await
            .expect("claim query ok")
            .expect("first claim wins");
        let backup_id = insert_test_backup(&pool).await;

        assert!(
            claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-b", 3600.0)
                .await
                .expect("claim query ok")
                .is_none(),
            "a live run claim must block another replica"
        );

        assert!(
            finalize_backup_schedule_run(
                &pool,
                schedule_id,
                &winner.claim,
                true,
                Some(backup_id),
                None,
            )
            .await
            .expect("finalize transaction"),
            "the owner must finalize"
        );

        let (status, next_run_at, recorded_backup_id): (
            String,
            Option<chrono::DateTime<Utc>>,
            Option<uuid::Uuid>,
        ) = sqlx::query_as(
            "SELECT r.status, s.next_run_at, r.backup_id \
             FROM backup_schedule_runs r \
             JOIN backup_schedules s ON s.id = r.schedule_id \
             WHERE r.id = $1",
        )
        .bind(winner.claim.run_id)
        .fetch_one(&pool)
        .await
        .expect("fetch finalized run and schedule");
        assert_eq!(status, "completed");
        assert!(next_run_at.is_some_and(|next| next > due_at));
        assert_eq!(recorded_backup_id, Some(backup_id));

        assert!(
            claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-b", 3600.0)
                .await
                .expect("claim query ok")
                .is_none(),
            "a completed occurrence must never be reclaimed"
        );

        cleanup_test_backup_schedule(&pool, schedule_id).await;
        cleanup_test_backup(&pool, backup_id).await;
    }

    #[tokio::test]
    async fn backup_run_reclaim_renews_and_fences_stale_owner() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (schedule_id, due_at) = insert_test_backup_schedule(&pool).await;

        let stale = claim_backup_schedule_run(&pool, schedule_id, due_at, "dead", -1.0)
            .await
            .expect("claim query ok")
            .expect("claim");
        let fresh = claim_backup_schedule_run(&pool, schedule_id, due_at, "live", 3600.0)
            .await
            .expect("claim query ok")
            .expect("expired run must be reclaimed");
        assert_eq!(stale.claim.run_id, fresh.claim.run_id);

        assert!(
            !renew_backup_schedule_run_claim(&pool, &stale.claim, 3600.0)
                .await
                .expect("renew query"),
            "a stale token must not renew"
        );
        assert!(
            renew_backup_schedule_run_claim(&pool, &fresh.claim, 3600.0)
                .await
                .expect("renew query"),
            "the live owner must renew"
        );
        assert!(
            !finalize_backup_schedule_run(&pool, schedule_id, &stale.claim, true, None, None)
                .await
                .expect("stale finalize query"),
            "a stale token must not finalize"
        );
        assert!(finalize_backup_schedule_run(
            &pool,
            schedule_id,
            &fresh.claim,
            false,
            None,
            Some("boom"),
        )
        .await
        .expect("fresh finalize query"));

        cleanup_test_backup_schedule(&pool, schedule_id).await;
    }

    #[tokio::test]
    async fn backup_claim_revalidates_candidate_and_refreshes_payload() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (schedule_id, due_at) = insert_test_backup_schedule(&pool).await;

        sqlx::query("UPDATE backup_schedules SET is_enabled = false WHERE id = $1")
            .bind(schedule_id)
            .execute(&pool)
            .await
            .expect("disable schedule");
        assert!(
            claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
                .await
                .expect("claim query")
                .is_none(),
            "a schedule disabled after discovery must not be claimed"
        );

        sqlx::query(
            "UPDATE backup_schedules \
             SET is_enabled = true, next_run_at = NOW() + INTERVAL '2 days' \
             WHERE id = $1",
        )
        .bind(schedule_id)
        .execute(&pool)
        .await
        .expect("reschedule occurrence");
        assert!(
            claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
                .await
                .expect("claim query")
                .is_none(),
            "a changed due occurrence must not be claimed from a stale candidate"
        );

        let repository_id = uuid::Uuid::new_v4();
        let current_name = format!("updated-claim-test-{}", &schedule_id.to_string()[..8]);
        sqlx::query(
            "UPDATE backup_schedules \
             SET name = $2, backup_type = 'incremental', \
                 include_repositories = ARRAY[$3], next_run_at = $4 \
             WHERE id = $1",
        )
        .bind(schedule_id)
        .bind(&current_name)
        .bind(repository_id)
        .bind(due_at)
        .execute(&pool)
        .await
        .expect("refresh due schedule payload");

        let claimed = claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
            .await
            .expect("claim query")
            .expect("current occurrence is claimable");
        assert_eq!(claimed.schedule.name, current_name);
        assert_eq!(claimed.schedule.backup_type, BackupType::Incremental);
        assert_eq!(
            claimed.schedule.include_repositories,
            Some(vec![repository_id])
        );
        assert_eq!(claimed.claim.scheduled_for, due_at);

        cleanup_test_backup_schedule(&pool, schedule_id).await;
    }

    /// A schedule whose cron has no further occurrence must be disabled at
    /// finalize instead of being left with `next_run_at = NULL`. A NULL
    /// next run is permanently due at the `'epoch'` sentinel, and once this
    /// run's terminal `(schedule_id, 'epoch')` ledger row exists no claim can
    /// ever succeed again — while the schedule still occupies one of the five
    /// candidate slots the discovery query hands out.
    #[tokio::test]
    async fn exhausted_cron_disables_the_schedule_instead_of_wedging_it() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (schedule_id, due_at) =
            insert_test_backup_schedule_with_cron(&pool, "0 0 3 * * * 2020").await;

        let claimed = claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
            .await
            .expect("claim query ok")
            .expect("a due schedule is claimable");
        assert!(
            finalize_backup_schedule_run(&pool, schedule_id, &claimed.claim, true, None, None)
                .await
                .expect("finalize transaction")
        );

        let (is_enabled, next_run_at): (bool, Option<chrono::DateTime<Utc>>) =
            sqlx::query_as("SELECT is_enabled, next_run_at FROM backup_schedules WHERE id = $1")
                .bind(schedule_id)
                .fetch_one(&pool)
                .await
                .expect("fetch schedule");
        assert!(
            next_run_at.is_none(),
            "an exhausted cron has no next occurrence to record"
        );
        assert!(
            !is_enabled,
            "an exhausted schedule must be disabled, not left permanently due"
        );

        // The candidate query must no longer offer it, so it cannot occupy a
        // due-schedule slot forever.
        let candidates = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM backup_schedules \
             WHERE id = $1 AND is_enabled = true \
               AND (next_run_at IS NULL OR next_run_at <= NOW())",
        )
        .bind(schedule_id)
        .fetch_one(&pool)
        .await
        .expect("count candidates");
        assert_eq!(candidates, 0, "a disabled schedule must not be discovered");

        cleanup_test_backup_schedule(&pool, schedule_id).await;
    }

    /// The disable is scoped to the exhausted-cron case: a schedule an
    /// administrator disabled while the run was in flight must stay disabled,
    /// and a normal schedule keeps whatever `is_enabled` it has.
    #[tokio::test]
    async fn finalize_does_not_re_enable_a_schedule_disabled_mid_run() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (schedule_id, due_at) = insert_test_backup_schedule(&pool).await;

        let claimed = claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
            .await
            .expect("claim query ok")
            .expect("a due schedule is claimable");
        sqlx::query("UPDATE backup_schedules SET is_enabled = false WHERE id = $1")
            .bind(schedule_id)
            .execute(&pool)
            .await
            .expect("administrator disables the schedule mid-run");

        assert!(
            finalize_backup_schedule_run(&pool, schedule_id, &claimed.claim, true, None, None)
                .await
                .expect("finalize transaction")
        );

        let (is_enabled, next_run_at): (bool, Option<chrono::DateTime<Utc>>) =
            sqlx::query_as("SELECT is_enabled, next_run_at FROM backup_schedules WHERE id = $1")
                .bind(schedule_id)
                .fetch_one(&pool)
                .await
                .expect("fetch schedule");
        assert!(
            !is_enabled,
            "finalize must not re-enable a schedule the administrator disabled"
        );
        assert!(
            next_run_at.is_some_and(|next| next > due_at),
            "a live cron still advances its occurrence"
        );

        cleanup_test_backup_schedule(&pool, schedule_id).await;
    }

    #[tokio::test]
    async fn backup_finalize_does_not_overwrite_a_rescheduled_occurrence() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (schedule_id, due_at) = insert_test_backup_schedule(&pool).await;
        let claimed = claim_backup_schedule_run(&pool, schedule_id, due_at, "replica-a", 3600.0)
            .await
            .expect("claim query ok")
            .expect("claim");

        let rescheduled_for: chrono::DateTime<Utc> = sqlx::query_scalar(
            "UPDATE backup_schedules \
             SET cron_expression = '0 4 * * *', next_run_at = NOW() + INTERVAL '2 days' \
             WHERE id = $1 RETURNING next_run_at",
        )
        .bind(schedule_id)
        .fetch_one(&pool)
        .await
        .expect("reschedule");

        assert!(
            finalize_backup_schedule_run(&pool, schedule_id, &claimed.claim, true, None, None)
                .await
                .expect("finalize transaction")
        );
        let after: chrono::DateTime<Utc> =
            sqlx::query_scalar("SELECT next_run_at FROM backup_schedules WHERE id = $1")
                .bind(schedule_id)
                .fetch_one(&pool)
                .await
                .expect("fetch schedule");
        assert_eq!(after, rescheduled_for, "the administrator's schedule wins");

        cleanup_test_backup_schedule(&pool, schedule_id).await;
    }

    // -----------------------------------------------------------------------
    // #3502 — the curation sweep observes the scheduler-lease loss token
    // -----------------------------------------------------------------------

    /// Seed a remote + curation-enabled staging repo pair (npm: the on-demand
    /// arm, which touches no upstream when there are no pending packages) and
    /// return `(staging_id, remote_id)`.
    async fn seed_curation_pair(pool: &sqlx::PgPool, prefix: &str) -> (uuid::Uuid, uuid::Uuid) {
        let remote_id = uuid::Uuid::new_v4();
        let staging_id = uuid::Uuid::new_v4();
        let remote_key = format!("{prefix}-remote-{}", remote_id.simple());
        let staging_key = format!("{prefix}-staging-{}", staging_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
             VALUES ($1, $2, $2, $3, 'remote', 'npm'::repository_format, 'https://registry.npmjs.org')",
        )
        .bind(remote_id)
        .bind(&remote_key)
        .bind(format!("/tmp/{remote_key}"))
        .execute(pool)
        .await
        .expect("insert remote repo");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, \
                                       curation_enabled, curation_source_repo_id) \
             VALUES ($1, $2, $2, $3, 'staging', 'npm'::repository_format, true, $4)",
        )
        .bind(staging_id)
        .bind(&staging_key)
        .bind(format!("/tmp/{staging_key}"))
        .bind(remote_id)
        .execute(pool)
        .await
        .expect("insert staging repo");
        (staging_id, remote_id)
    }

    async fn curation_last_synced_at(
        pool: &sqlx::PgPool,
        id: uuid::Uuid,
    ) -> Option<chrono::DateTime<Utc>> {
        sqlx::query_scalar("SELECT curation_last_synced_at FROM repositories WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read curation_last_synced_at")
    }

    /// #3502 boundary: when the scheduler-lease loss token has fired, the
    /// sweep must stop before touching another staging repo. Before the fix
    /// the token was discarded, so the repo was processed and stamped
    /// `curation_last_synced_at` anyway — the assertion that fails on the
    /// parent commit.
    #[tokio::test]
    async fn test_curation_sync_cycle_stops_when_lease_loss_token_fired_3502() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging_id, remote_id) = seed_curation_pair(&pool, "lease-loss").await;

        let lost = tokio_util::sync::CancellationToken::new();
        lost.cancel();
        run_curation_sync_cycle(&pool, Some(staging_id), Some(&lost))
            .await
            .expect("aborted sweep still returns Ok");

        assert!(
            curation_last_synced_at(&pool, staging_id).await.is_none(),
            "a sweep whose lease is lost must not process (stamp) the staging repo"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id IN ($1, $2)")
            .bind(staging_id)
            .bind(remote_id)
            .execute(&pool)
            .await;
    }

    /// #3502 control: the same repo IS processed while the loss token is
    /// alive — what stops a "fix" that never syncs anything from passing the
    /// boundary test above. Scoped via `only_repo` so the test never sweeps
    /// repos other tests may have seeded.
    #[tokio::test]
    async fn test_curation_sync_cycle_processes_while_lease_held_3502() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging_id, remote_id) = seed_curation_pair(&pool, "lease-held").await;

        let lost = tokio_util::sync::CancellationToken::new();
        run_curation_sync_cycle(&pool, Some(staging_id), Some(&lost))
            .await
            .expect("sweep runs");

        assert!(
            curation_last_synced_at(&pool, staging_id).await.is_some(),
            "a swept staging repo must be stamped curation_last_synced_at while the lease is held"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id IN ($1, $2)")
            .bind(staging_id)
            .bind(remote_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #4427 — RPM curation sync reports per-repo failure without aborting
    // -----------------------------------------------------------------------

    /// Seed a Remote (upstream at `upstream_url`) + curation-enabled staging
    /// pair for `repo_format`, with the staging id given so the test controls
    /// the sweep. `allow_unverified` is the staging repo's fail-closed opt-out.
    async fn seed_curation_pair_for(
        pool: &sqlx::PgPool,
        staging_id: uuid::Uuid,
        upstream_url: &str,
        repo_format: &str,
        allow_unverified: bool,
    ) -> uuid::Uuid {
        let remote_id = uuid::Uuid::new_v4();
        let remote_key = format!("{repo_format}-remote-{}", remote_id.simple());
        let staging_key = format!("{repo_format}-staging-{}", staging_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
             VALUES ($1, $2, $2, $3, 'remote', $4::repository_format, $5)",
        )
        .bind(remote_id)
        .bind(&remote_key)
        .bind(format!("/tmp/{remote_key}"))
        .bind(repo_format)
        .bind(upstream_url)
        .execute(pool)
        .await
        .expect("insert remote repo");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, \
                                       curation_enabled, curation_source_repo_id, \
                                       curation_allow_unverified) \
             VALUES ($1, $2, $2, $3, 'staging', $4::repository_format, true, $5, $6)",
        )
        .bind(staging_id)
        .bind(&staging_key)
        .bind(format!("/tmp/{staging_key}"))
        .bind(repo_format)
        .bind(remote_id)
        .bind(allow_unverified)
        .execute(pool)
        .await
        .expect("insert staging repo");
        remote_id
    }

    /// RPM pair that opts into unverified ingest (no GPG key).
    async fn seed_rpm_curation_pair(
        pool: &sqlx::PgPool,
        staging_id: uuid::Uuid,
        upstream_url: &str,
    ) -> uuid::Uuid {
        seed_curation_pair_for(pool, staging_id, upstream_url, "rpm", true).await
    }

    /// Debian pair; the Debian index walk has no keyless gate.
    async fn seed_debian_curation_pair(
        pool: &sqlx::PgPool,
        staging_id: uuid::Uuid,
        upstream_url: &str,
    ) -> uuid::Uuid {
        seed_curation_pair_for(pool, staging_id, upstream_url, "debian", false).await
    }

    async fn mount_rpm_upstream(
        server: &wiremock::MockServer,
        prefix: &str,
        primary_href: &str,
        primary: Vec<u8>,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let repomd = format!(
            r#"<repomd><data type="primary"><location href="{primary_href}"/></data></repomd>"#
        );
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/repodata/repomd.xml")))
            .respond_with(ResponseTemplate::new(200).set_body_string(repomd))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/{primary_href}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(primary))
            .mount(server)
            .await;
    }

    /// #4427: one staging repo whose upstream serves an undecodable primary
    /// (a `.zst` href that is not zstd) must fail ITS sync without aborting the
    /// sweep. The sweep visits it first (lower id, never synced), yet the next
    /// repo still ingests its packages and is stamped, while the cycle returns
    /// `Err` (manual trigger: `succeeded: false`) naming the failed repo,
    /// which stays unstamped so it retries.
    #[tokio::test]
    async fn test_rpm_curation_decode_failure_fails_repo_without_aborting_sweep_4427() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="2">
<package type="rpm"><name>nginx</name><arch>x86_64</arch><version epoch="0" ver="1.24.0" rel="1.el9"/><checksum type="sha256" pkgid="YES">abc123</checksum><location href="Packages/nginx-1.24.0-1.el9.x86_64.rpm"/></package>
<package type="rpm"><name>curl</name><arch>x86_64</arch><version epoch="0" ver="8.5.0" rel="1.el9"/><checksum type="sha256" pkgid="YES">def456</checksum><location href="Packages/curl-8.5.0-1.el9.x86_64.rpm"/></package>
</metadata>"#;
        mount_rpm_upstream(
            &server,
            "/bad",
            "repodata/x-primary.xml.zst",
            b"definitely not a zstd frame".to_vec(),
        )
        .await;
        mount_rpm_upstream(
            &server,
            "/good",
            "repodata/y-primary.xml.gz",
            gzip(primary.as_bytes()),
        )
        .await;

        let mut ids = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
        ids.sort();
        let [bad_id, good_id] = ids;
        let bad_remote =
            seed_rpm_curation_pair(&pool, bad_id, &format!("{}/bad", server.uri())).await;
        let good_remote =
            seed_rpm_curation_pair(&pool, good_id, &format!("{}/good", server.uri())).await;

        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;

        let err = result.expect_err("a repo whose primary cannot be decoded fails the cycle");
        assert!(
            err.to_string().contains(&bad_id.to_string()),
            "the failure names the failed staging repo: {err}"
        );
        assert!(
            !err.to_string().contains(&good_id.to_string()),
            "the healthy repo is not reported as failed: {err}"
        );
        assert!(
            curation_last_synced_at(&pool, bad_id).await.is_none(),
            "the failed repo stays unstamped so it retries"
        );
        assert!(
            curation_last_synced_at(&pool, good_id).await.is_some(),
            "the repo after the failed one is still synced"
        );
        let mut names: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM curation_packages WHERE staging_repo_id = $1",
        )
        .bind(good_id)
        .fetch_all(&pool)
        .await
        .expect("read curation packages");
        names.sort();
        assert_eq!(names, vec!["curl".to_string(), "nginx".to_string()]);

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = ANY($1)")
            .bind(&ids[..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![bad_id, good_id, bad_remote, good_remote])
            .execute(&pool)
            .await;
    }

    /// #3954: the curation sync cycle's upstream index fetches go through
    /// `send_upstream`, so each exports a `CLIENT` span with an integer
    /// status. Before, they used a bare `.send()` and exported no span.
    #[tokio::test]
    async fn test_curation_sync_fetches_export_client_spans_3954() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::upstream_tracing::exported_upstream_client_spans;
        use crate::testing::otel::{otel_subscriber, ExportedSpans};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
<package type="rpm"><name>zlib</name><arch>x86_64</arch><version epoch="0" ver="1.3" rel="1.el9"/><checksum type="sha256" pkgid="YES">abc123</checksum><location href="Packages/zlib-1.3-1.el9.x86_64.rpm"/></package>
</metadata>"#;
        mount_rpm_upstream(
            &server,
            "/spans",
            "repodata/z-primary.xml.gz",
            gzip(primary.as_bytes()),
        )
        .await;
        let staging_id = uuid::Uuid::new_v4();
        let upstream = format!("{}/spans", server.uri());
        let remote_id = seed_rpm_curation_pair(&pool, staging_id, &upstream).await;

        let exported = ExportedSpans::default();
        let result = {
            let _guard = tracing::subscriber::set_default(otel_subscriber(&exported));
            run_curation_sync_cycle_for(&pool, Some(&[staging_id]), None).await
        };

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![staging_id, remote_id])
            .execute(&pool)
            .await;
        result.expect("the sync succeeds");

        let mut spans = exported_upstream_client_spans(&exported, "GET");
        spans.sort();
        assert_eq!(
            spans,
            vec![
                (
                    "GET".to_string(),
                    format!("{upstream}/repodata/repomd.xml"),
                    200
                ),
                (
                    "GET".to_string(),
                    format!("{upstream}/repodata/z-primary.xml.gz"),
                    200
                ),
            ],
            "one CLIENT span per index fetch, each with an integer status"
        );
    }

    /// A Remote whose stored upstream URL the upstream URL validation refuses
    /// (here loopback) is skipped without any request: no fetch reaches the
    /// address, the repo is left unstamped, and the sweep does not fail.
    #[tokio::test]
    async fn test_curation_sync_skips_a_disallowed_upstream_url_without_a_request() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // On loopback, which the upstream URL validation always refuses.
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let rpm_id = uuid::Uuid::new_v4();
        let deb_id = uuid::Uuid::new_v4();
        let rpm_remote =
            seed_rpm_curation_pair(&pool, rpm_id, &format!("{}/rpm", server.uri())).await;
        let deb_remote = seed_curation_pair_for(
            &pool,
            deb_id,
            &format!("{}/deb", server.uri()),
            "debian",
            true,
        )
        .await;
        let mut ids = [rpm_id, deb_id];
        ids.sort();
        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        let rpm_stamped = curation_last_synced_at(&pool, rpm_id).await;
        let deb_stamped = curation_last_synced_at(&pool, deb_id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![rpm_id, deb_id, rpm_remote, deb_remote])
            .execute(&pool)
            .await;

        let received = server.received_requests().await.unwrap_or_default();
        assert!(
            received.is_empty(),
            "a disallowed upstream URL was contacted: {:?}",
            received
                .iter()
                .map(|r| r.url.to_string())
                .collect::<Vec<_>>()
        );
        assert!(
            result.is_ok(),
            "a refused URL is skipped, not a failure: {result:?}"
        );
        assert!(
            rpm_stamped.is_none(),
            "the refused rpm repo stays unstamped"
        );
        assert!(
            deb_stamped.is_none(),
            "the refused debian repo stays unstamped"
        );
    }

    /// The sweep sends a Remote's index fetches on that Remote's egress
    /// route: with an explicit proxy configured, the repomd.xml request
    /// reaches the proxy (the upstream host itself does not resolve).
    #[tokio::test]
    async fn test_curation_sync_uses_the_remote_egress_proxy() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::egress_proxy::{
            save_egress_proxy, EgressProxyConfig, EgressProxyMode,
        };
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            return;
        }
        // The "proxy": absolute-form requests land on it by path.
        let proxy = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(503))
            .mount(&proxy)
            .await;

        let staging_id = uuid::Uuid::new_v4();
        let remote_id =
            seed_rpm_curation_pair(&pool, staging_id, "http://curation-upstream.invalid/rpm").await;
        save_egress_proxy(
            &pool,
            remote_id,
            &EgressProxyConfig {
                mode: EgressProxyMode::Explicit,
                proxy_url: Some(proxy.uri()),
                no_proxy: None,
            },
        )
        .await
        .expect("save explicit egress proxy");

        let result = run_curation_sync_cycle_for(&pool, Some(&[staging_id]), None).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![staging_id, remote_id])
            .execute(&pool)
            .await;

        let paths: Vec<String> = proxy
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert!(
            paths.iter().any(|p| p == "/rpm/repodata/repomd.xml"),
            "the repomd.xml fetch did not go through the configured proxy: {paths:?}"
        );
        let err = result.expect_err("the proxy answers 503").to_string();
        assert!(err.contains("repomd.xml fetch failed: 503"), "{err}");
    }

    /// A curation index fetch that fails at the transport records its error
    /// without the request URL, so credentials in the upstream URL's userinfo
    /// stay out of the cycle's failure text (and the log line built from it).
    #[tokio::test]
    async fn test_curation_sync_fetch_error_omits_upstream_url_credentials() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // Only for its allowlisted interface: the refused port is bound there.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let refused = {
            let listener = std::net::TcpListener::bind((server.address().ip(), 0)).expect("bind");
            format!(
                "http://user:secret@{}/gone",
                listener.local_addr().expect("addr")
            )
        };
        let staging_id = uuid::Uuid::new_v4();
        let remote = seed_rpm_curation_pair(&pool, staging_id, &refused).await;
        let result = run_curation_sync_cycle_for(&pool, Some(&[staging_id]), None).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![staging_id, remote])
            .execute(&pool)
            .await;

        let err = result
            .expect_err("a refused index fetch fails the cycle")
            .to_string();
        assert!(
            err.contains(&format!(
                "staging repo {staging_id}: repomd.xml fetch error"
            )),
            "{err}"
        );
        assert!(!err.contains("secret"), "credentials echoed: {err}");
        assert!(!err.contains("user:"), "userinfo echoed: {err}");
    }

    /// #3954: a curation index fetch that fails keeps its failure handling
    /// through `send_upstream`. An upstream answering 503 and an upstream that
    /// refuses the connection each fail their own repo (named in the cycle's
    /// error, left unstamped so the next tick retries), and each exports an
    /// error `CLIENT` span: `error.type` is the status for the 503 and
    /// `connect` for the refused connection.
    #[tokio::test]
    async fn test_curation_sync_fetch_failures_keep_retry_and_export_error_spans_3954() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::testing::otel::{attr, otel_subscriber, ExportedSpans};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/down/repodata/repomd.xml"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let refused = {
            let listener = std::net::TcpListener::bind((server.address().ip(), 0)).expect("bind");
            format!("http://{}/gone", listener.local_addr().expect("addr"))
        };

        let mut ids = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
        ids.sort();
        let [down_id, refused_id] = ids;
        let down_remote =
            seed_rpm_curation_pair(&pool, down_id, &format!("{}/down", server.uri())).await;
        let refused_remote = seed_rpm_curation_pair(&pool, refused_id, &refused).await;

        let exported = ExportedSpans::default();
        let result = {
            let _guard = tracing::subscriber::set_default(otel_subscriber(&exported));
            run_curation_sync_cycle_for(&pool, Some(&ids), None).await
        };
        let down_stamped = curation_last_synced_at(&pool, down_id).await;
        let refused_stamped = curation_last_synced_at(&pool, refused_id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![down_id, refused_id, down_remote, refused_remote])
            .execute(&pool)
            .await;

        let err = result
            .expect_err("failed index fetches fail the cycle")
            .to_string();
        assert!(
            err.contains(&format!(
                "staging repo {down_id}: repomd.xml fetch failed: 503"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "staging repo {refused_id}: repomd.xml fetch error"
            )),
            "{err}"
        );
        assert!(down_stamped.is_none(), "the 503 repo stays unstamped");
        assert!(
            refused_stamped.is_none(),
            "the refused repo stays unstamped"
        );

        let spans = exported.named("GET");
        assert_eq!(spans.len(), 2, "one CLIENT span per failed fetch");
        let error_type = |url: String| {
            let span = spans
                .iter()
                .find(|s| attr(s, "url.full") == Some(opentelemetry::Value::from(url.clone())))
                .unwrap_or_else(|| panic!("no span for {url}"));
            assert!(
                matches!(span.status, opentelemetry::trace::Status::Error { .. }),
                "{url}: {:?}",
                span.status
            );
            (
                attr(span, "http.response.status_code"),
                attr(span, "error.type"),
            )
        };
        assert_eq!(
            error_type(format!("{}/down/repodata/repomd.xml", server.uri())),
            (
                Some(opentelemetry::Value::I64(503)),
                Some(opentelemetry::Value::from("503"))
            )
        );
        assert_eq!(
            error_type(format!("{refused}/repodata/repomd.xml")),
            (None, Some(opentelemetry::Value::from("connect")))
        );
    }

    /// #840: the curation sync's upstream contact is gated by the Remote's
    /// upstream filter exactly as the proxy is. An RPM remote whose filter
    /// excludes `repodata/` is skipped without a request and ingests nothing,
    /// while the repo swept next to it (no filter) still syncs — the control
    /// that a sweep which contacted nothing at all would fail. The refused repo
    /// stays unstamped, so a filter change takes effect on the next tick rather
    /// than after its sync interval.
    #[tokio::test]
    async fn test_curation_sync_honours_the_upstream_filter_840() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::upstream_filter::{save_upstream_filter, UpstreamFilter};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
<package type="rpm"><name>zlib</name><arch>x86_64</arch><version epoch="0" ver="1.3" rel="1.el9"/><checksum type="sha256" pkgid="YES">abc123</checksum><location href="Packages/zlib-1.3-1.el9.x86_64.rpm"/></package>
</metadata>"#;
        mount_rpm_upstream(
            &server,
            "/filtered",
            "repodata/f-primary.xml.gz",
            gzip(primary.as_bytes()),
        )
        .await;
        mount_rpm_upstream(
            &server,
            "/open",
            "repodata/o-primary.xml.gz",
            gzip(primary.as_bytes()),
        )
        .await;

        let filtered_id = uuid::Uuid::new_v4();
        let open_id = uuid::Uuid::new_v4();
        let filtered_remote =
            seed_rpm_curation_pair(&pool, filtered_id, &format!("{}/filtered", server.uri())).await;
        let open_remote =
            seed_rpm_curation_pair(&pool, open_id, &format!("{}/open", server.uri())).await;

        save_upstream_filter(
            &pool,
            filtered_remote,
            &UpstreamFilter {
                include_patterns: vec![],
                exclude_patterns: vec!["^repodata/".to_string()],
            },
        )
        .await
        .expect("save filter");

        let ids = [filtered_id, open_id];
        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        let filtered_stamped = curation_last_synced_at(&pool, filtered_id).await;
        let open_stamped = curation_last_synced_at(&pool, open_id).await;
        let filtered_packages: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM curation_packages WHERE staging_repo_id = $1",
        )
        .bind(filtered_id)
        .fetch_all(&pool)
        .await
        .expect("read filtered curation packages");
        let open_packages: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM curation_packages WHERE staging_repo_id = $1",
        )
        .bind(open_id)
        .fetch_all(&pool)
        .await
        .expect("read open curation packages");
        let requests = server.received_requests().await.unwrap_or_default();

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = ANY($1)")
            .bind(&ids[..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![filtered_id, open_id, filtered_remote, open_remote])
            .execute(&pool)
            .await;

        result.expect("a filter refusal is not a sync failure");
        assert!(
            !requests
                .iter()
                .any(|r| r.url.path().starts_with("/filtered/")),
            "a repo whose filter refuses the index must not be contacted"
        );
        assert!(
            requests
                .iter()
                .any(|r| r.url.path() == "/open/repodata/repomd.xml"),
            "the unfiltered control repo must still be contacted"
        );
        assert!(
            filtered_packages.is_empty(),
            "a filtered repo ingests nothing, got {filtered_packages:?}"
        );
        assert_eq!(open_packages, vec!["zlib".to_string()]);
        assert!(
            filtered_stamped.is_none(),
            "the refused repo stays unstamped so a filter change applies next tick"
        );
        assert!(open_stamped.is_some(), "the control repo is stamped");
    }

    /// #840: the RPM sync's other index fetches are gated too, not just
    /// `repomd.xml`. A trusted-key repo whose filter refuses `repomd.xml.asc`
    /// never requests the signature, and one whose filter refuses the primary
    /// never requests it; both are skipped rather than failed, so neither is
    /// stamped (a filter change applies on the next tick).
    #[tokio::test]
    async fn test_curation_sync_filter_gates_each_rpm_index_fetch_840() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::upstream_filter::{save_upstream_filter, UpstreamFilter};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
<package type="rpm"><name>zlib</name><arch>x86_64</arch><version epoch="0" ver="1.3" rel="1.el9"/><checksum type="sha256" pkgid="YES">abc123</checksum><location href="Packages/zlib-1.3-1.el9.x86_64.rpm"/></package>
</metadata>"#;

        // `/signed` serves a repomd and the detached signature the filter will
        // refuse. `/primary` serves a repomd pointing at a primary the filter
        // will refuse.
        Mock::given(method("GET"))
            .and(path("/signed/repodata/repomd.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<repomd><data type="primary"><location href="repodata/s-primary.xml.gz"/></data></repomd>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/signed/repodata/repomd.xml.asc"))
            .respond_with(ResponseTemplate::new(200).set_body_string("signature"))
            .mount(&server)
            .await;
        mount_rpm_upstream(
            &server,
            "/primary",
            "repodata/p-primary.xml.gz",
            gzip(primary.as_bytes()),
        )
        .await;

        let signed_id = uuid::Uuid::new_v4();
        let primary_id = uuid::Uuid::new_v4();
        let signed_remote =
            seed_rpm_curation_pair(&pool, signed_id, &format!("{}/signed", server.uri())).await;
        let primary_remote =
            seed_rpm_curation_pair(&pool, primary_id, &format!("{}/primary", server.uri())).await;
        sqlx::query("UPDATE repositories SET trusted_gpg_key = 'test-key' WHERE id = $1")
            .bind(signed_remote)
            .execute(&pool)
            .await
            .expect("give the signed remote a trusted key");

        save_upstream_filter(
            &pool,
            signed_remote,
            &UpstreamFilter {
                include_patterns: vec![],
                exclude_patterns: vec![r"^repodata/repomd\.xml\.asc$".to_string()],
            },
        )
        .await
        .expect("save asc filter");
        save_upstream_filter(
            &pool,
            primary_remote,
            &UpstreamFilter {
                include_patterns: vec![],
                exclude_patterns: vec![r"^repodata/p-primary\.xml\.gz$".to_string()],
            },
        )
        .await
        .expect("save primary filter");

        let ids = [signed_id, primary_id];
        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        let signed_stamped = curation_last_synced_at(&pool, signed_id).await;
        let primary_stamped = curation_last_synced_at(&pool, primary_id).await;
        let requests = server.received_requests().await.unwrap_or_default();

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = ANY($1)")
            .bind(&ids[..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![signed_id, primary_id, signed_remote, primary_remote])
            .execute(&pool)
            .await;

        result.expect("a filter refusal is not a sync failure");
        assert!(
            requests
                .iter()
                .any(|r| r.url.path() == "/signed/repodata/repomd.xml"),
            "the repomd itself is admitted and must be fetched"
        );
        assert!(
            !requests
                .iter()
                .any(|r| r.url.path() == "/signed/repodata/repomd.xml.asc"),
            "a refused signature must not be requested"
        );
        assert!(
            requests
                .iter()
                .any(|r| r.url.path() == "/primary/repodata/repomd.xml"),
            "the repomd of the primary-refused repo is admitted"
        );
        assert!(
            !requests
                .iter()
                .any(|r| r.url.path() == "/primary/repodata/p-primary.xml.gz"),
            "a refused primary must not be requested"
        );
        assert!(
            signed_stamped.is_none(),
            "a repo whose signature fetch is refused stays unstamped"
        );
        assert!(
            primary_stamped.is_none(),
            "a repo whose primary fetch is refused stays unstamped"
        );
    }

    /// #840: the Debian sync's two index fetches (`Packages.gz`, and the plain
    /// `Packages` fallback when the gzip is unavailable) are gated as well. The
    /// open control proves the sweep does fetch and ingest when the filter
    /// admits the index — without it, a sync that contacted nothing at all
    /// would pass the refusal assertions.
    #[tokio::test]
    async fn test_curation_sync_filter_gates_each_debian_index_fetch_840() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::upstream_filter::{save_upstream_filter, UpstreamFilter};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let index = "Package: nginx\nVersion: 1.24.0-1\nArchitecture: amd64\nFilename: pool/main/n/nginx/nginx_1.24.0-1_amd64.deb\nSHA256: abc123\n";

        // `/open` and `/gz` serve a gzip index; `/plain` 404s the gzip so the
        // sync falls back to the uncompressed index.
        for prefix in ["/open", "/gz"] {
            Mock::given(method("GET"))
                .and(path(format!("{prefix}/Packages.gz")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(gzip(index.as_bytes())))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/plain/Packages.gz"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/plain/Packages"))
            .respond_with(ResponseTemplate::new(200).set_body_string(index))
            .mount(&server)
            .await;

        let open_id = uuid::Uuid::new_v4();
        let gz_id = uuid::Uuid::new_v4();
        let plain_id = uuid::Uuid::new_v4();
        let open_remote =
            seed_debian_curation_pair(&pool, open_id, &format!("{}/open", server.uri())).await;
        let gz_remote =
            seed_debian_curation_pair(&pool, gz_id, &format!("{}/gz", server.uri())).await;
        let plain_remote =
            seed_debian_curation_pair(&pool, plain_id, &format!("{}/plain", server.uri())).await;

        save_upstream_filter(
            &pool,
            gz_remote,
            &UpstreamFilter {
                include_patterns: vec![],
                exclude_patterns: vec![r"^Packages\.gz$".to_string()],
            },
        )
        .await
        .expect("save Packages.gz filter");
        save_upstream_filter(
            &pool,
            plain_remote,
            &UpstreamFilter {
                include_patterns: vec![],
                exclude_patterns: vec![r"^Packages$".to_string()],
            },
        )
        .await
        .expect("save plain Packages filter");

        let ids = [open_id, gz_id, plain_id];
        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        let open_stamped = curation_last_synced_at(&pool, open_id).await;
        let gz_stamped = curation_last_synced_at(&pool, gz_id).await;
        let plain_stamped = curation_last_synced_at(&pool, plain_id).await;
        let open_packages: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM curation_packages WHERE staging_repo_id = $1",
        )
        .bind(open_id)
        .fetch_all(&pool)
        .await
        .expect("read open debian curation packages");
        let requests = server.received_requests().await.unwrap_or_default();

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = ANY($1)")
            .bind(&ids[..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![
                open_id,
                gz_id,
                plain_id,
                open_remote,
                gz_remote,
                plain_remote,
            ])
            .execute(&pool)
            .await;

        result.expect("a filter refusal is not a sync failure");
        assert_eq!(open_packages, vec!["nginx".to_string()]);
        assert!(open_stamped.is_some(), "the open control is stamped");
        assert!(
            !requests.iter().any(|r| r.url.path().starts_with("/gz/")),
            "a refused Packages.gz must not be requested"
        );
        assert!(
            requests
                .iter()
                .any(|r| r.url.path() == "/plain/Packages.gz"),
            "the gzip fetch itself is admitted (and 404s into the fallback)"
        );
        assert!(
            !requests.iter().any(|r| r.url.path() == "/plain/Packages"),
            "a refused plain Packages fallback must not be requested"
        );
        assert!(
            gz_stamped.is_none(),
            "a repo whose Packages.gz is refused stays unstamped"
        );
        assert!(
            plain_stamped.is_none(),
            "a repo whose Packages fallback is refused stays unstamped"
        );
    }

    /// #840: an admitted index can still list packages the filter refuses; the
    /// sweep must not ingest those, or they would be approved and published but
    /// fail at download time. Each format's index lists two packages, one under
    /// an excluded path: only the admitted one lands in the catalog. The
    /// unfiltered control ingests both, so a sync that parsed nothing fails.
    #[tokio::test]
    async fn test_curation_sync_drops_packages_the_filter_refuses_840() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::upstream_filter::{save_upstream_filter, UpstreamFilter};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The sweep refuses loopback upstreams, so the mock listens on a
        // routable interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="2">
<package type="rpm"><name>zlib</name><arch>x86_64</arch><version epoch="0" ver="1.3" rel="1.el9"/><checksum type="sha256" pkgid="YES">abc123</checksum><location href="Packages/z/zlib-1.3-1.el9.x86_64.rpm"/></package>
<package type="rpm"><name>bash</name><arch>x86_64</arch><version epoch="0" ver="5.2" rel="1.el9"/><checksum type="sha256" pkgid="YES">def456</checksum><location href="Packages/b/bash-5.2-1.el9.x86_64.rpm"/></package>
</metadata>"#;
        let index = "Package: nginx\nVersion: 1.24.0-1\nArchitecture: amd64\nFilename: pool/main/n/nginx/nginx_1.24.0-1_amd64.deb\nSHA256: abc123\n\nPackage: curl\nVersion: 8.0-1\nArchitecture: amd64\nFilename: pool/main/c/curl/curl_8.0-1_amd64.deb\nSHA256: def456\n";
        for prefix in ["/rpm-open", "/rpm-filtered"] {
            mount_rpm_upstream(
                &server,
                prefix,
                "repodata/primary.xml.gz",
                gzip(primary.as_bytes()),
            )
            .await;
        }
        for prefix in ["/deb-open", "/deb-filtered"] {
            Mock::given(method("GET"))
                .and(path(format!("{prefix}/Packages.gz")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(gzip(index.as_bytes())))
                .mount(&server)
                .await;
        }

        let rpm_open = uuid::Uuid::new_v4();
        let rpm_filtered = uuid::Uuid::new_v4();
        let deb_open = uuid::Uuid::new_v4();
        let deb_filtered = uuid::Uuid::new_v4();
        let rpm_open_remote =
            seed_rpm_curation_pair(&pool, rpm_open, &format!("{}/rpm-open", server.uri())).await;
        let rpm_filtered_remote = seed_rpm_curation_pair(
            &pool,
            rpm_filtered,
            &format!("{}/rpm-filtered", server.uri()),
        )
        .await;
        let deb_open_remote =
            seed_debian_curation_pair(&pool, deb_open, &format!("{}/deb-open", server.uri())).await;
        let deb_filtered_remote = seed_debian_curation_pair(
            &pool,
            deb_filtered,
            &format!("{}/deb-filtered", server.uri()),
        )
        .await;

        for (remote, exclude) in [
            (rpm_filtered_remote, "^Packages/z/"),
            (deb_filtered_remote, "^pool/main/n/"),
        ] {
            save_upstream_filter(
                &pool,
                remote,
                &UpstreamFilter {
                    include_patterns: vec![],
                    exclude_patterns: vec![exclude.to_string()],
                },
            )
            .await
            .expect("save filter");
        }

        let ids = [rpm_open, rpm_filtered, deb_open, deb_filtered];
        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        let mut catalog = Vec::new();
        for id in ids {
            let mut names: Vec<String> = sqlx::query_scalar(
                "SELECT package_name FROM curation_packages WHERE staging_repo_id = $1",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .expect("read curation packages");
            names.sort();
            catalog.push(names);
        }
        let filtered_stamped = curation_last_synced_at(&pool, rpm_filtered).await;

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = ANY($1)")
            .bind(&ids[..])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![
                rpm_open,
                rpm_filtered,
                deb_open,
                deb_filtered,
                rpm_open_remote,
                rpm_filtered_remote,
                deb_open_remote,
                deb_filtered_remote,
            ])
            .execute(&pool)
            .await;

        result.expect("dropping filtered packages is not a sync failure");
        assert_eq!(catalog[0], ["bash", "zlib"], "rpm control ingests both");
        assert_eq!(catalog[1], ["bash"], "rpm drops the excluded package");
        assert_eq!(catalog[2], ["curl", "nginx"], "debian control ingests both");
        assert_eq!(catalog[3], ["curl"], "debian drops the excluded package");
        assert!(
            filtered_stamped.is_some(),
            "the index itself was admitted, so the repo is stamped"
        );
    }

    /// #840: the PyPI attestation enrichment is curation-sync upstream contact
    /// too, so the filter gates its provenance, JSON and distribution fetches.
    /// A refused provenance endpoint makes the verifier return `unverified`
    /// without a request, a refused JSON API or distribution URL fails the
    /// lookup with that reason and without the request — all fail-safe, never a
    /// false `verified`. The unfiltered control proves the mock is reachable.
    #[tokio::test]
    async fn test_pypi_curation_attestation_lookup_honours_the_upstream_filter_840() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::curation::attestation_verify::{
            AttestationState, TrustRoot, DEFAULT_ISSUER_ALLOWLIST,
        };
        use crate::services::curation_service::CurationService;
        use crate::services::upstream_filter::{save_upstream_filter, UpstreamFilter};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The distribution URL is validated, so the mock listens on a routable
        // interface the test allowlists.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let staging_id = uuid::Uuid::new_v4();
        let remote_id = uuid::Uuid::new_v4();
        let remote_key = format!("pypi840-remote-{}", remote_id.simple());
        let staging_key = format!("pypi840-staging-{}", staging_id.simple());
        let upstream = format!("{}/simple", server.uri());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
             VALUES ($1, $2, $2, $3, 'remote', 'pypi'::repository_format, $4)",
        )
        .bind(remote_id)
        .bind(&remote_key)
        .bind(format!("/tmp/{remote_key}"))
        .bind(&upstream)
        .execute(&pool)
        .await
        .expect("insert pypi remote");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, \
                                       curation_enabled, curation_source_repo_id) \
             VALUES ($1, $2, $2, $3, 'staging', 'pypi'::repository_format, true, $4)",
        )
        .bind(staging_id)
        .bind(&staging_key)
        .bind(format!("/tmp/{staging_key}"))
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("insert pypi staging repo");

        // The three endpoints the enrichment fetches, all served: only the
        // filter can stop a request, which is what each phase asserts.
        Mock::given(method("GET"))
            .and(path(
                "/integrity/demo/1.0.0/demo-1.0.0-py3-none-any.whl/provenance",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pypi/demo/1.0.0/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "urls": [{
                    "filename": "demo-1.0.0-py3-none-any.whl",
                    "packagetype": "bdist_wheel",
                    "digests": { "sha256": "abc123" },
                    "url": format!("{}/files/demo-1.0.0-py3-none-any.whl", server.uri()),
                }],
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/files/demo-1.0.0-py3-none-any.whl"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"wheel bytes".to_vec()))
            .mount(&server)
            .await;

        let curation = CurationService::new(pool.clone());
        let metadata = serde_json::json!({
            "_ak_dist": {
                "filename": "demo-1.0.0-py3-none-any.whl",
                "url": format!("{}/files/demo-1.0.0-py3-none-any.whl", server.uri()),
            }
        });
        curation
            .upsert_package(
                staging_id,
                remote_id,
                "pypi",
                "demo",
                "1.0.0",
                None,
                None,
                None,
                "demo-1.0.0-py3-none-any.whl",
                &metadata,
                None,
            )
            .await
            .expect("seed curation package");
        let pkg = curation
            .list_pending_packages_by_format(staging_id, "pypi", 10)
            .await
            .expect("load pending row")
            .into_iter()
            .next()
            .expect("the seeded row is pending");

        let client = crate::services::http_client::base_client_builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        let Some(trust) = TrustRoot::vendored().ok() else {
            return;
        };
        let allowlist: Vec<String> = DEFAULT_ISSUER_ALLOWLIST
            .iter()
            .map(|s| s.to_string())
            .collect();
        let verify = || {
            verify_pypi_curation_row(
                &pool,
                remote_id,
                &remote_key,
                &client,
                &None,
                &upstream,
                &pkg,
                &allowlist,
                &trust,
            )
        };
        let save_filter = |exclude: String| {
            let pool = pool.clone();
            async move {
                save_upstream_filter(
                    &pool,
                    remote_id,
                    &UpstreamFilter {
                        include_patterns: vec![],
                        exclude_patterns: vec![exclude],
                    },
                )
                .await
                .expect("save filter");
            }
        };

        // Collect every verdict first and clean up before asserting, so a
        // failing assertion cannot leak rows into the shared test DB.
        // Control: no filter, every endpoint is reachable and fetched.
        let _ = verify().await;
        let control = server.received_requests().await.unwrap_or_default();

        // Provenance refused: unverified, nothing sent.
        save_filter(format!("^{}/integrity/", regex::escape(&server.uri()))).await;
        let before = server.received_requests().await.unwrap_or_default().len();
        let provenance_refused = verify().await;
        let after = server.received_requests().await.unwrap_or_default().len();

        // JSON API refused: failed, provenance sent, JSON not.
        save_filter(format!("^{}/pypi/", regex::escape(&server.uri()))).await;
        let before_json = server.received_requests().await.unwrap_or_default().len();
        let json_refused = verify().await;
        let after_json = server.received_requests().await.unwrap_or_default();
        let json_requests = &after_json[before_json..];

        // Distribution refused: failed, JSON sent, dist not.
        save_filter(format!("^{}/files/", regex::escape(&server.uri()))).await;
        let before_dist = server.received_requests().await.unwrap_or_default().len();
        let dist_refused = verify().await;
        let after_dist = server.received_requests().await.unwrap_or_default();
        let dist_requests = &after_dist[before_dist..];

        // Distribution on a host the upstream URL validation refuses (the
        // mirror's JSON names a loopback URL): failed, nothing sent there.
        save_filter("^no-such-prefix/".to_string()).await;
        let loopback = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"wheel bytes".to_vec()))
            .mount(&loopback)
            .await;
        Mock::given(method("GET"))
            .and(path("/pypi/demo/1.0.0/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "urls": [{
                    "filename": "demo-1.0.0-py3-none-any.whl",
                    "packagetype": "bdist_wheel",
                    "digests": { "sha256": "abc123" },
                    "url": format!("{}/files/demo-1.0.0-py3-none-any.whl", loopback.uri()),
                }],
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        let dist_disallowed = verify().await;
        let loopback_requests = loopback.received_requests().await.unwrap_or_default();

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![staging_id, remote_id])
            .execute(&pool)
            .await;

        for endpoint in ["/integrity/", "/pypi/", "/files/"] {
            assert!(
                control.iter().any(|r| r.url.path().starts_with(endpoint)),
                "the unfiltered control must fetch {endpoint}"
            );
        }

        assert_eq!(
            provenance_refused.state,
            AttestationState::Unverified,
            "a refused provenance lookup must stay fail-safe: {:?}",
            provenance_refused.error
        );
        assert_eq!(
            after, before,
            "a refused provenance endpoint must not be contacted"
        );

        assert_eq!(
            json_refused.state,
            AttestationState::Failed,
            "a refused JSON lookup must not verify: {:?}",
            json_refused.error
        );
        assert!(
            json_refused
                .error
                .as_deref()
                .is_some_and(|e| e.contains("PyPI JSON API")),
            "the refusal reason names the refused JSON API: {:?}",
            json_refused.error
        );
        assert!(
            json_requests
                .iter()
                .any(|r| r.url.path().starts_with("/integrity/")),
            "the admitted provenance endpoint is still fetched"
        );
        assert!(
            !json_requests
                .iter()
                .any(|r| r.url.path().starts_with("/pypi/")),
            "a refused PyPI JSON API must not be requested"
        );

        assert_eq!(
            dist_refused.state,
            AttestationState::Failed,
            "a refused distribution must not verify: {:?}",
            dist_refused.error
        );
        assert!(
            dist_refused
                .error
                .as_deref()
                .is_some_and(|e| e.contains("distribution URL")),
            "the refusal reason names the refused distribution: {:?}",
            dist_refused.error
        );
        assert!(
            dist_requests
                .iter()
                .any(|r| r.url.path() == "/pypi/demo/1.0.0/json"),
            "the admitted JSON API is still fetched"
        );
        assert!(
            !dist_requests
                .iter()
                .any(|r| r.url.path().starts_with("/files/")),
            "a refused distribution must not be downloaded"
        );

        assert_eq!(
            dist_disallowed.state,
            AttestationState::Failed,
            "a distribution on a disallowed host must not verify: {:?}",
            dist_disallowed.error
        );
        assert!(
            dist_disallowed
                .error
                .as_deref()
                .is_some_and(|e| e.contains("distribution URL is not allowed")),
            "the reason names the refused distribution URL: {:?}",
            dist_disallowed.error
        );
        assert!(
            loopback_requests.is_empty(),
            "a disallowed distribution host must not be contacted: {:?}",
            loopback_requests
                .iter()
                .map(|r| r.url.to_string())
                .collect::<Vec<_>>()
        );
    }

    // -----------------------------------------------------------------------
    // #4451 — the scheduled summary and cleanup metric count proxy-cache
    // evictions, not just artifacts
    // -----------------------------------------------------------------------

    /// One policy's result, with only the fields the scheduler totals read set.
    fn lifecycle_result(
        artifacts_removed: i64,
        bytes_freed: i64,
        cache_entries_removed: i64,
        cache_bytes_freed: i64,
    ) -> PolicyExecutionResult {
        PolicyExecutionResult {
            policy_id: uuid::Uuid::new_v4(),
            policy_name: "p".to_string(),
            dry_run: false,
            artifacts_matched: 0,
            artifacts_removed,
            bytes_matched: 0,
            bytes_freed,
            errors: vec![],
            proxy_cache: crate::services::lifecycle_service::ProxyCacheExecutionResult {
                entries_removed: cache_entries_removed,
                bytes_freed: cache_bytes_freed,
                ..Default::default()
            },
        }
    }

    #[test]
    fn lifecycle_totals_fold_cache_evictions_into_items_and_bytes_4451() {
        let results = vec![
            lifecycle_result(3, 1000, 0, 0),
            // A Remote-only policy: `artifacts_removed` is zero and its
            // evictions live on `proxy_cache`. This is what the metric missed.
            lifecycle_result(0, 0, 2, 6586),
            lifecycle_result(1, 500, 4, 200),
        ];

        let totals = LifecycleCycleTotals::from_results(&results);

        assert_eq!(totals.artifacts_removed, 4);
        assert_eq!(totals.cache_entries_removed, 6);
        assert_eq!(totals.bytes_freed, 8286);
        assert_eq!(totals.items_removed(), 10);
        assert!(!totals.is_empty());
    }

    #[test]
    fn lifecycle_totals_treat_a_cache_only_sweep_as_non_empty_4451() {
        // Reproduces the reported gap: only proxy-cache entries removed, so the
        // old `artifacts_removed > 0` gate logged nothing and recorded zero.
        let totals = LifecycleCycleTotals::from_results(&[lifecycle_result(0, 0, 3, 10123)]);
        assert_eq!(totals.artifacts_removed, 0);
        assert_eq!(totals.items_removed(), 3);
        assert!(!totals.is_empty());
        // The summary path runs, and does not panic on a metrics recorder-less
        // test process; a cache-only cycle must not be silently dropped.
        report_lifecycle_cycle(&[lifecycle_result(0, 0, 3, 10123)]);
    }

    #[test]
    fn lifecycle_totals_of_an_empty_cycle_are_empty_4451() {
        assert!(LifecycleCycleTotals::default().is_empty());
        assert!(LifecycleCycleTotals::from_results(&[]).is_empty());
        // A no-op policy result (nothing matched, nothing removed) must not
        // emit a summary line or bump the metric.
        assert!(LifecycleCycleTotals::from_results(&[lifecycle_result(0, 0, 0, 0)]).is_empty());
        report_lifecycle_cycle(&[]);
        report_lifecycle_cycle(&[lifecycle_result(0, 0, 0, 0)]);
    }

    // -----------------------------------------------------------------------
    // Job drivers: timing under tokio's paused clock
    // -----------------------------------------------------------------------

    /// A job that counts its ticks and follows a script of `next_run` answers
    /// (one per tick, then `Interval`).
    struct CountingJob {
        ticks: Arc<std::sync::atomic::AtomicUsize>,
        script: std::collections::VecDeque<NextRun>,
        next: NextRun,
    }

    impl CountingJob {
        fn new(
            ticks: &Arc<std::sync::atomic::AtomicUsize>,
            script: impl IntoIterator<Item = NextRun>,
        ) -> Self {
            Self {
                ticks: ticks.clone(),
                script: script.into_iter().collect(),
                next: NextRun::Interval,
            }
        }
    }

    impl ScheduledJob for CountingJob {
        async fn tick(&mut self) {
            self.ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.next = self.script.pop_front().unwrap_or(NextRun::Interval);
        }

        fn next_run(&self) -> NextRun {
            self.next
        }
    }

    /// Let every task woken by the last clock move run to its next await.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    /// Move the paused clock forward by `secs` and return the tick count.
    async fn advance_secs(secs: u64, ticks: &std::sync::atomic::AtomicUsize) -> usize {
        tokio::time::advance(Duration::from_secs(secs)).await;
        settle().await;
        ticks.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test(start_paused = true)]
    async fn run_on_interval_waits_out_the_startup_delay_then_ticks_once_per_period() {
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let driver = tokio::spawn(run_on_interval(
            Duration::from_secs(30),
            Duration::from_secs(60),
            MissedTickBehavior::Delay,
            CountingJob::new(&ticks, []),
        ));
        settle().await;
        assert_eq!(advance_secs(0, &ticks).await, 0, "nothing before startup");
        assert_eq!(
            advance_secs(29, &ticks).await,
            0,
            "still in the startup delay"
        );
        assert_eq!(
            advance_secs(1, &ticks).await,
            1,
            "first tick right after it"
        );
        assert_eq!(advance_secs(59, &ticks).await, 1, "no tick inside a period");
        assert_eq!(advance_secs(1, &ticks).await, 2, "one tick per period");
        assert_eq!(advance_secs(60, &ticks).await, 3);
        driver.abort();
    }

    /// `After` runs the job again ahead of the interval; `RestartInterval`
    /// puts the next run a full period after the tick that asked for it.
    #[tokio::test(start_paused = true)]
    async fn run_on_interval_honours_the_jobs_next_run() {
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let driver = tokio::spawn(run_on_interval(
            Duration::ZERO,
            Duration::from_secs(60),
            MissedTickBehavior::Delay,
            CountingJob::new(
                &ticks,
                [
                    NextRun::After(Duration::from_secs(5)),
                    NextRun::RestartInterval,
                ],
            ),
        ));
        // t=0: first tick, asks to continue after 5s.
        assert_eq!(advance_secs(0, &ticks).await, 1);
        assert_eq!(advance_secs(4, &ticks).await, 1);
        // t=5: second tick, asks for a fresh interval from now.
        assert_eq!(advance_secs(1, &ticks).await, 2);
        // t=60 is where the original interval would have fired.
        assert_eq!(advance_secs(55, &ticks).await, 2, "the interval restarted");
        // t=65: a full period after the restart.
        assert_eq!(advance_secs(5, &ticks).await, 3);
        assert_eq!(advance_secs(60, &ticks).await, 4, "back on the interval");
        driver.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn run_on_cron_ticks_on_every_occurrence_after_startup() {
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let driver = tokio::spawn(run_on_cron(
            Duration::from_secs(10),
            CronSpec {
                expression: "* * * * * *".to_string(),
                setting: "TEST_SCHEDULE",
                default_expression: "0 0 * * * *",
                default_description: "hourly",
                fallback_delay: Duration::from_secs(1),
            },
            CountingJob::new(&ticks, []),
        ));
        settle().await;
        assert_eq!(
            advance_secs(9, &ticks).await,
            0,
            "still in the startup delay"
        );
        let mut seen = advance_secs(1, &ticks).await;
        for _ in 0..3 {
            seen = advance_secs(1, &ticks).await;
        }
        assert!(seen >= 2, "an every-second schedule must tick: {seen}");
        driver.abort();
    }

    #[test]
    fn cron_spec_falls_back_to_its_default_for_an_invalid_expression() {
        let spec = |expression: &str| CronSpec {
            expression: expression.to_string(),
            setting: "GC_SCHEDULE",
            default_expression: "0 0 */4 * * *",
            default_description: "every 4h",
            fallback_delay: Duration::from_secs(1),
        };
        let first = |s: Schedule| s.upcoming(Utc).next().expect("next occurrence");
        let default = Schedule::from_str("0 0 */4 * * *").expect("valid");
        assert_eq!(first(spec("not a cron").schedule()), first(default.clone()));
        // A valid 5-field expression is used as configured, not the default.
        let configured = spec("*/5 * * * *").schedule();
        assert_eq!(
            first(configured),
            first(Schedule::from_str("0 */5 * * * *").expect("valid"))
        );
    }

    // -----------------------------------------------------------------------
    // Jobs: every tick survives a database outage
    // -----------------------------------------------------------------------

    /// A pool whose every query fails at once, standing in for an unreachable
    /// database.
    async fn closed_pool() -> PgPool {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/none")
            .expect("lazy pool");
        pool.close().await;
        pool
    }

    fn empty_registry() -> Arc<crate::storage::StorageRegistry> {
        Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ))
    }

    fn filesystem_backend(dir: &std::path::Path) -> Arc<dyn crate::storage::StorageBackend> {
        Arc::new(crate::storage::filesystem::FilesystemStorage::new(dir))
    }

    fn recatalog_sweep(db: PgPool, dir: &std::path::Path) -> RecatalogJob {
        use crate::services::proxy_cache_recatalog as recatalog;
        RecatalogJob {
            db: db.clone(),
            lease_name: "test-recatalog-unused",
            sweep: recatalog::RecatalogSweep::new(
                db,
                Arc::new(crate::services::storage_service::FilesystemBackend::new(
                    dir.to_path_buf(),
                )),
                crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
                recatalog::SweepConfig::from_values(None, None, None),
            ),
            mid_walk: true,
            completed: true,
        }
    }

    /// Config whose SMTP transport is configured (never contacted: the
    /// notification query fails first).
    fn smtp_config() -> Config {
        let mut config = Config::test_config();
        config.smtp_host = Some("127.0.0.1".to_string());
        config
    }

    /// Every job's tick must log and return when the database is down: a run
    /// that panicked or returned early with an error would end the job's loop
    /// for good. Lease-gated jobs skip the tick, so their work never starts.
    #[tokio::test]
    async fn every_job_tick_returns_when_the_database_is_unreachable() {
        let db = closed_pool().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let config = Config::test_config();
        let event_bus = Arc::new(EventBus::new(16));
        let advisory = Arc::new(crate::services::scanner_service::AdvisoryClient::new(None));

        MetricsSnapshotJob {
            service: AnalyticsService::new(db.clone()),
        }
        .tick()
        .await;
        GaugeMetricsJob { db: db.clone() }.tick().await;
        LapsedAcknowledgementsJob {
            service: crate::services::finding_acknowledgements::FindingAcknowledgementService::new(
                db.clone(),
            ),
        }
        .tick()
        .await;
        StaleMigrationJobsJob {
            service: crate::services::migration_service::MigrationService::new(db.clone()),
        }
        .tick()
        .await;
        McpIntrospectionJob { db: db.clone() }.tick().await;
        TokenInvalidationPruneJob.tick().await;
        JtiCleanupJob {
            db: db.clone(),
            grace: chrono::Duration::hours(24),
        }
        .tick()
        .await;
        HealthMonitorJob {
            db: db.clone(),
            lease_name: "test-health-unused",
            monitor: HealthMonitorService::new(db.clone(), MonitorConfig::default()),
            config: config.clone(),
            storage: filesystem_backend(dir.path()),
        }
        .tick()
        .await;
        LifecycleJob {
            db: db.clone(),
            lease_name: "test-lifecycle-unused",
            service: LifecycleService::new(db.clone()),
        }
        .tick()
        .await;
        StuckScanJob {
            service: ScanResultService::new(db.clone()),
            threshold_secs: 3600,
            reap_limit: 10,
        }
        .tick()
        .await;
        StorageScrubJob {
            service: crate::services::storage_scrub_service::StorageScrubService::new(
                db.clone(),
                empty_registry(),
            ),
            opts: crate::services::storage_scrub_service::ScrubOptions {
                max_objects: 1,
                max_bytes: 1,
                repair: false,
                repository_id: None,
            },
        }
        .tick()
        .await;
        LdapSyncJob {
            db: db.clone(),
            auth: Arc::new(crate::services::auth_service::AuthService::new(
                db.clone(),
                Arc::new(config.clone()),
            )),
            settings: Arc::new(crate::services::ldap_sync_service::settings_from_env()),
        }
        .tick()
        .await;
        StorageGcJob {
            service: crate::services::storage_gc_service::StorageGcService::new(
                db.clone(),
                empty_registry(),
            ),
            gate_db: db.clone(),
            stats_service: crate::services::storage_stats_service::StorageStatsService::new(
                db.clone(),
                "filesystem",
            ),
            blob_gc_enabled: false,
            blob_gc_sweep_grace_secs: 3600,
        }
        .tick()
        .await;
        StorageStatsJob {
            service: crate::services::storage_stats_service::StorageStatsService::new(
                db.clone(),
                "filesystem",
            ),
        }
        .tick()
        .await;
        UsageLedgerJob {
            service: crate::services::repository_service::RepositoryService::new(db.clone()),
        }
        .tick()
        .await;
        RowCountsJob { db: db.clone() }.tick().await;
        BackupSchedulesJob {
            db: db.clone(),
            config: config.clone(),
            storage_registry: empty_registry(),
        }
        .tick()
        .await;
        SyncPolicyJob { db: db.clone() }.tick().await;
        WebhookSecretCleanupJob { db: db.clone() }.tick().await;
        CurationSyncJob {
            db: db.clone(),
            lease_name: "test-curation-unused",
            pause: UpstreamPauseGate::new(upstream_pause::CURATION_SYNC_JOB),
        }
        .tick()
        .await;
        RpmVersionRetentionJob {
            db: db.clone(),
            lease_name: "test-rpm-retention-unused",
            registry: empty_registry(),
            keep: 3,
        }
        .tick()
        .await;
        let mut audit = AuditRetentionJob {
            db: db.clone(),
            lease_name: "test-audit-retention-unused",
        };
        audit.log_startup().await;
        audit.tick().await;
        let mut build = BuildRetentionJob { db: db.clone() };
        build.log_startup().await;
        build.tick().await;
        DownloadStatsRetentionJob {
            db: db.clone(),
            lease_name: "test-download-stats-unused",
            days: 30,
        }
        .tick()
        .await;
        PasswordExpiryJob {
            db: db.clone(),
            smtp: Arc::new(SmtpService::new(&smtp_config()).expect("smtp transport")),
            expiry_days: 90,
            warning_tiers: vec![14, 7, 1],
        }
        .tick()
        .await;
        DownloadTicketCleanupJob { db: db.clone() }.tick().await;
        AgeGateJob {
            service: AgeGateService::new(db.clone(), event_bus.clone()),
        }
        .tick()
        .await;
        EnvironmentReevalJob {
            db: db.clone(),
            lease_name: "test-env-reeval-unused",
            service: crate::services::environment_reeval::EnvironmentReevalService::new(
                db.clone(),
                advisory,
                event_bus,
            ),
            pause: UpstreamPauseGate::new(upstream_pause::ENVIRONMENT_REEVAL_JOB),
        }
        .tick()
        .await;

        // With blob deletion enabled the readiness gate is consulted first; a
        // gate that cannot be read forces dry-run, and every phase logs its
        // own failure.
        let registry = empty_registry();
        run_storage_gc_tick_follow_on(
            &crate::services::storage_gc_service::StorageGcService::new(db.clone(), registry),
            &db,
            &crate::services::storage_stats_service::StorageStatsService::new(
                db.clone(),
                "filesystem",
            ),
            true,
            3600,
            None,
        )
        .await;

        // A re-catalog tick that could not take its lease leaves no walk in
        // progress: the next run is the ordinary interval tick.
        let mut recatalog = recatalog_sweep(db.clone(), dir.path());
        recatalog.tick().await;
        assert_eq!(recatalog.next_run(), NextRun::Interval);
    }

    #[tokio::test]
    async fn recatalog_job_continues_a_partial_walk_and_restarts_after_a_complete_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut job = recatalog_sweep(closed_pool().await, dir.path());
        for (mid_walk, completed, expected) in [
            (
                true,
                false,
                NextRun::After(crate::services::proxy_cache_recatalog::CONTINUE_DELAY),
            ),
            (false, true, NextRun::RestartInterval),
            (false, false, NextRun::Interval),
        ] {
            job.mid_walk = mid_walk;
            job.completed = completed;
            assert_eq!(
                job.next_run(),
                expected,
                "mid_walk={mid_walk} completed={completed}"
            );
        }
    }

    /// The upload-cleanup tick reaps what the database cannot see: stale
    /// chunked-upload assembly scratch and orphaned incus staging files, even
    /// when the session reaper itself fails.
    #[tokio::test]
    async fn upload_cleanup_tick_reaps_stale_scratch_and_staging_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let month_ago = std::time::SystemTime::now() - Duration::from_secs(30 * 24 * 3600);
        let stale_file = |path: std::path::PathBuf| {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            let file = std::fs::File::create(&path).expect("create");
            file.set_modified(month_ago).expect("age the file");
            path
        };
        let scratch = stale_file(dir.path().join(".uploads").join("assemble-stale"));
        let fresh = dir.path().join(".uploads").join("assemble-fresh");
        std::fs::write(&fresh, b"in flight").expect("fresh scratch");
        // `incus::STAGING_FILE_PREFIX`.
        let staging = stale_file(dir.path().join(".incoming").join("ak-incus-upload-stale"));

        UploadCleanupJob {
            db: closed_pool().await,
            storage_path: dir.path().to_string_lossy().into_owned(),
            registry: empty_registry(),
        }
        .tick()
        .await;

        assert!(!scratch.exists(), "stale assembly scratch is removed");
        assert!(!staging.exists(), "orphaned incus staging file is removed");
        assert!(fresh.exists(), "an in-flight assembly is left alone");
    }

    /// `spawn_all` starts every job and returns at once: the jobs wait out
    /// their own startup delays (none has fired yet under the paused clock).
    #[tokio::test(start_paused = true)]
    async fn spawn_all_starts_every_background_job() {
        let db = closed_pool().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = smtp_config();
        config.storage_path = dir.path().to_string_lossy().into_owned();
        config.storage_scrub_interval_secs = 3600;
        config.password_expiry_days = 90;
        let proxy = Arc::new(crate::services::proxy_service::ProxyService::new(
            db.clone(),
            Arc::new(StorageService::new(Arc::new(
                crate::services::storage_service::FilesystemBackend::new(dir.path().to_path_buf()),
            ))),
            crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
        ));
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        // The opt-in jobs configured from the environment.
        let opt_in = [
            (
                crate::services::rpm_version_retention::RPM_VERSION_RETENTION_KEEP_ENV,
                "3",
            ),
            (
                crate::services::download_stats_retention::RETENTION_DAYS_ENV,
                "30",
            ),
        ];
        for (name, value) in opt_in {
            std::env::set_var(name, value);
        }

        spawn_all(
            db,
            config.clone(),
            filesystem_backend(dir.path()),
            empty_registry(),
            Some(Arc::new(SmtpService::new(&config).expect("smtp transport"))),
            Arc::new(EventBus::new(16)),
            Arc::new(crate::services::scanner_service::AdvisoryClient::new(None)),
            Some(proxy),
            None,
            crate::services::lifecycle_service::SweepDerivedState::default(),
        );
        settle().await;
        for (name, _) in opt_in {
            std::env::remove_var(name);
        }

        // 26 unconditional jobs, plus scrub, password expiry and (unless the
        // environment turns them off) LDAP sync, the proxy re-catalog and the
        // SSO session and exchange-code cleanups, the health log retention and
        // the metric snapshot retention.
        let started = metrics.num_alive_tasks() - before;
        assert!(started >= 28, "only {started} background jobs are running");

        // Without SMTP the password-expiry job is not started.
        let before = metrics.num_alive_tasks();
        let mut no_smtp = Config::test_config();
        no_smtp.password_expiry_days = 90;
        spawn_all(
            closed_pool().await,
            no_smtp,
            filesystem_backend(dir.path()),
            empty_registry(),
            None,
            Arc::new(EventBus::new(16)),
            Arc::new(crate::services::scanner_service::AdvisoryClient::new(None)),
            None,
            None,
            crate::services::lifecycle_service::SweepDerivedState::default(),
        );
        settle().await;
        let started_without = metrics.num_alive_tasks() - before;
        assert!(
            started_without < started,
            "no scrub, password expiry or re-catalog job: {started_without} vs {started}"
        );

        // Password expiry off: the job is not started either way.
        let before = metrics.num_alive_tasks();
        spawn_all(
            closed_pool().await,
            Config::test_config(),
            filesystem_backend(dir.path()),
            empty_registry(),
            None,
            Arc::new(EventBus::new(16)),
            Arc::new(crate::services::scanner_service::AdvisoryClient::new(None)),
            None,
            None,
            crate::services::lifecycle_service::SweepDerivedState::default(),
        );
        settle().await;
        assert_eq!(metrics.num_alive_tasks() - before, started_without);
    }

    /// How many tasks one `spawn_all` call starts while `env` is applied
    /// (`Some` sets the variable, `None` removes it); the variables are
    /// restored afterwards.
    async fn tasks_started_by_spawn_all(env: &[(&str, Option<&str>)]) -> usize {
        let saved: Vec<_> = env
            .iter()
            .map(|(name, _)| (*name, std::env::var(name).ok()))
            .collect();
        let apply = |name: &str, value: Option<&str>| match value {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        };
        for (name, value) in env {
            apply(name, *value);
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        spawn_all(
            closed_pool().await,
            Config::test_config(),
            filesystem_backend(dir.path()),
            empty_registry(),
            None,
            Arc::new(EventBus::new(16)),
            Arc::new(crate::services::scanner_service::AdvisoryClient::new(None)),
            None,
            None,
            crate::services::lifecycle_service::SweepDerivedState::default(),
        );
        settle().await;
        let started = metrics.num_alive_tasks() - before;
        for (name, value) in saved {
            apply(name, value.as_deref());
        }
        started
    }

    /// The expired SSO session cleanup runs by default and not when its
    /// interval is set to `0` (#6657).
    #[tokio::test(start_paused = true)]
    async fn spawn_all_starts_the_sso_session_cleanup_unless_it_is_off() {
        use crate::services::auth_config_service::SSO_SESSION_CLEANUP_INTERVAL_ENV as ENV;
        let on = tasks_started_by_spawn_all(&[(ENV, None)]).await;
        let off = tasks_started_by_spawn_all(&[(ENV, Some("0"))]).await;
        assert_eq!(on, off + 1, "default: one more job ({on} vs {off})");
    }

    /// A pass as lease holder deletes expired sessions, keeps live ones, and
    /// releases the lease; a pass on an unreachable database skips.
    #[tokio::test]
    async fn sso_session_cleanup_job_deletes_expired_sessions_as_lease_holder() {
        use crate::api::handlers::test_db_helpers as tdh;
        SsoSessionCleanupJob {
            db: closed_pool().await,
            lease_name: "test-sso-session-unused",
        }
        .tick()
        .await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let prefix = format!("job-{}-", uuid::Uuid::new_v4().simple());
        for (n, offset_secs) in [(0, -60.0), (1, 600.0)] {
            sqlx::query(
                "INSERT INTO sso_sessions (provider_type, provider_id, state, expires_at) \
                 VALUES ('oidc', gen_random_uuid(), $1, NOW() + make_interval(secs => $2))",
            )
            .bind(format!("{prefix}{n}"))
            .bind(offset_secs)
            .execute(&pool)
            .await
            .expect("seed session");
        }
        let lease = unique_lease("sso-session");
        SsoSessionCleanupJob {
            db: pool.clone(),
            lease_name: lease,
        }
        .tick()
        .await;
        let left: Vec<String> =
            sqlx::query_scalar("SELECT state FROM sso_sessions WHERE state LIKE $1")
                .bind(format!("{prefix}%"))
                .fetch_all(&pool)
                .await
                .expect("read sessions");
        let lease_live = lease_row(&pool, lease).await.map(|(_, live)| live);
        let _ = sqlx::query("DELETE FROM sso_sessions WHERE state LIKE $1")
            .bind(format!("{prefix}%"))
            .execute(&pool)
            .await;
        delete_lease(&pool, lease).await;
        assert_eq!(
            left,
            vec![format!("{prefix}1")],
            "only the live session stays"
        );
        assert_eq!(
            lease_live,
            Some(false),
            "the lease is released after the pass"
        );
    }

    /// The expired SSO exchange code cleanup runs by default and not when its
    /// interval is set to `0` (#6658).
    #[tokio::test(start_paused = true)]
    async fn spawn_all_starts_the_sso_exchange_code_cleanup_unless_it_is_off() {
        use crate::services::auth_config_service::SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_ENV as ENV;
        let on = tasks_started_by_spawn_all(&[(ENV, None)]).await;
        let off = tasks_started_by_spawn_all(&[(ENV, Some("0"))]).await;
        assert_eq!(on, off + 1, "default: one more job ({on} vs {off})");
    }

    /// A pass as lease holder deletes expired codes, keeps live ones, and
    /// releases the lease; a pass on an unreachable database skips.
    #[tokio::test]
    async fn sso_exchange_code_cleanup_job_deletes_expired_codes_as_lease_holder() {
        use crate::api::handlers::test_db_helpers as tdh;
        SsoExchangeCodeCleanupJob {
            db: closed_pool().await,
            lease_name: "test-sso-exchange-code-unused",
        }
        .tick()
        .await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let prefix = format!("job{}", uuid::Uuid::new_v4().simple());
        for (n, offset_secs) in [(0, -60.0), (1, 600.0)] {
            sqlx::query(
                "INSERT INTO sso_exchange_codes (code, access_token, refresh_token, expires_at) \
                 VALUES ($1, 'a', 'r', NOW() + make_interval(secs => $2))",
            )
            .bind(format!("{prefix}{n}"))
            .bind(offset_secs)
            .execute(&pool)
            .await
            .expect("seed exchange code");
        }
        let lease = unique_lease("sso-exchange-code");
        SsoExchangeCodeCleanupJob {
            db: pool.clone(),
            lease_name: lease,
        }
        .tick()
        .await;
        let left: Vec<String> =
            sqlx::query_scalar("SELECT code FROM sso_exchange_codes WHERE code LIKE $1")
                .bind(format!("{prefix}%"))
                .fetch_all(&pool)
                .await
                .expect("read codes");
        let lease_live = lease_row(&pool, lease).await.map(|(_, live)| live);
        let _ = sqlx::query("DELETE FROM sso_exchange_codes WHERE code LIKE $1")
            .bind(format!("{prefix}%"))
            .execute(&pool)
            .await;
        delete_lease(&pool, lease).await;
        assert_eq!(left, vec![format!("{prefix}1")], "only the live code stays");
        assert_eq!(
            lease_live,
            Some(false),
            "the lease is released after the pass"
        );
    }

    /// The health log retention job runs by default and not when retention
    /// is turned off (#6656).
    #[tokio::test(start_paused = true)]
    async fn spawn_all_starts_the_health_log_retention_job_unless_it_is_off() {
        use crate::services::health_monitor_service::HEALTH_LOG_RETENTION_DAYS_ENV as ENV;
        let on = tasks_started_by_spawn_all(&[(ENV, None)]).await;
        let off = tasks_started_by_spawn_all(&[(ENV, Some("0"))]).await;
        assert_eq!(on, off + 1, "default: one more job ({on} vs {off})");
    }

    /// A pass as lease holder deletes rows older than the period, keeps the
    /// rest, and releases the lease; a pass on an unreachable database skips.
    #[tokio::test]
    async fn health_log_retention_job_deletes_expired_rows_as_lease_holder() {
        use crate::api::handlers::test_db_helpers as tdh;
        HealthLogRetentionJob {
            db: closed_pool().await,
            lease_name: "test-health-log-unused",
            monitor: HealthMonitorService::new(closed_pool().await, MonitorConfig::default()),
            days: 30,
        }
        .tick()
        .await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // Ages far beyond any other test's rows, so the pass deletes only ours.
        let service = format!("retention-job-{}", uuid::Uuid::new_v4().simple());
        for days_ago in [4000, 1] {
            sqlx::query(
                "INSERT INTO service_health_log (service_name, status, checked_at) \
                 VALUES ($1, 'healthy', NOW() - make_interval(days => $2))",
            )
            .bind(&service)
            .bind(days_ago)
            .execute(&pool)
            .await
            .expect("seed health log");
        }
        let lease = unique_lease("health-log");
        HealthLogRetentionJob {
            db: pool.clone(),
            lease_name: lease,
            monitor: HealthMonitorService::new(pool.clone(), MonitorConfig::default()),
            days: 3650,
        }
        .tick()
        .await;
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM service_health_log WHERE service_name = $1")
                .bind(&service)
                .fetch_one(&pool)
                .await
                .expect("count");
        let lease_live = lease_row(&pool, lease).await.map(|(_, live)| live);
        let _ = sqlx::query("DELETE FROM service_health_log WHERE service_name = $1")
            .bind(&service)
            .execute(&pool)
            .await;
        delete_lease(&pool, lease).await;
        assert_eq!(left, 1, "only the recent row is kept");
        assert_eq!(
            lease_live,
            Some(false),
            "the lease is released after the pass"
        );
    }

    /// The scan result retention job runs by default and not when retention
    /// is turned off (#7233).
    #[tokio::test(start_paused = true)]
    async fn spawn_all_starts_the_scan_result_retention_job_unless_it_is_off() {
        use crate::services::scan_result_retention::SCAN_RESULT_RETENTION_DAYS_ENV as ENV;
        let on = tasks_started_by_spawn_all(&[(ENV, None)]).await;
        let off = tasks_started_by_spawn_all(&[(ENV, Some("0"))]).await;
        assert_eq!(on, off + 1, "default: one more job ({on} vs {off})");
    }

    /// A pass on an unreachable database skips without panicking, and a pass
    /// as lease holder releases the lease afterwards.
    #[tokio::test]
    async fn scan_result_retention_job_runs_as_lease_holder() {
        use crate::api::handlers::test_db_helpers as tdh;
        ScanResultRetentionJob {
            db: closed_pool().await,
            lease_name: "test-scan-result-retention-unused",
            days: 3650,
        }
        .tick()
        .await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let lease = unique_lease("scan-result-retention");
        ScanResultRetentionJob {
            db: pool.clone(),
            lease_name: lease,
            days: 36500,
        }
        .tick()
        .await;
        let lease_live = lease_row(&pool, lease).await.map(|(_, live)| live);
        delete_lease(&pool, lease).await;
        assert_eq!(
            lease_live,
            Some(false),
            "the lease is released after the pass"
        );
    }

    /// The metric snapshot retention job runs by default and not when
    /// retention is turned off (#6659).
    #[tokio::test(start_paused = true)]
    async fn spawn_all_starts_the_metrics_snapshot_retention_job_unless_it_is_off() {
        use crate::services::analytics_service::METRICS_SNAPSHOT_RETENTION_DAYS_ENV as ENV;
        let on = tasks_started_by_spawn_all(&[(ENV, None)]).await;
        let off = tasks_started_by_spawn_all(&[(ENV, Some("0"))]).await;
        assert_eq!(on, off + 1, "default: one more job ({on} vs {off})");
    }

    /// A pass as lease holder deletes snapshots older than the period, keeps
    /// the rest, and releases the lease; a pass on an unreachable database
    /// skips.
    #[tokio::test]
    async fn metrics_snapshot_retention_job_deletes_old_snapshots_as_lease_holder() {
        use crate::api::handlers::test_db_helpers as tdh;
        MetricsSnapshotRetentionJob {
            db: closed_pool().await,
            lease_name: "test-metrics-snapshot-unused",
            service: AnalyticsService::new(closed_pool().await),
            days: 400,
        }
        .tick()
        .await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        // Older than every other test's snapshot (the proxy-backfill test
        // seeds 1990-07-01, about 13,000 days ago): rows 20,000 days old and a
        // 15,000-day period, so the pass deletes only rows this test owns.
        for days_ago in [20000, 1] {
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
        let lease = unique_lease("metrics-snapshot");
        MetricsSnapshotRetentionJob {
            db: pool.clone(),
            lease_name: lease,
            service: AnalyticsService::new(pool.clone()),
            days: 15000,
        }
        .tick()
        .await;
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM repository_metrics WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count");
        let lease_live = lease_row(&pool, lease).await.map(|(_, live)| live);
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        delete_lease(&pool, lease).await;
        assert_eq!(left, 1, "only the recent snapshot is kept");
        assert_eq!(
            lease_live,
            Some(false),
            "the lease is released after the pass"
        );
    }

    // -----------------------------------------------------------------------
    // Jobs against a live database
    // -----------------------------------------------------------------------

    /// A lease name no other test (or replica) uses.
    fn unique_lease(prefix: &str) -> &'static str {
        Box::leak(format!("test-{prefix}-{}", uuid::Uuid::new_v4().simple()).into_boxed_str())
    }

    async fn lease_row(pool: &PgPool, name: &str) -> Option<(String, bool)> {
        sqlx::query_as(
            "SELECT owner_id, lease_expires_at > NOW() FROM scheduler_leases WHERE job_name = $1",
        )
        .bind(name)
        .fetch_optional(pool)
        .await
        .expect("read lease")
    }

    async fn delete_lease(pool: &PgPool, name: &str) {
        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(name)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn with_renewed_lease_runs_the_work_only_as_the_lease_holder() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Free lease: the work runs with a live loss token, and the lease is
        // released (expired at once) afterwards.
        let free = unique_lease("lease-free");
        let ran = std::sync::atomic::AtomicBool::new(false);
        let (db, ran_flag) = (&pool, &ran);
        with_renewed_lease(&pool, free, 60.0, "skip", move |lost| async move {
            assert!(!lost.is_cancelled(), "a held lease is not lost");
            let row = lease_row(db, free).await.expect("lease row while held");
            assert!(row.1, "the lease is live while the work runs");
            ran_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        })
        .await;
        assert!(ran.load(std::sync::atomic::Ordering::SeqCst));
        let (_, live) = lease_row(&pool, free).await.expect("lease row");
        assert!(!live, "the lease is released after the work");

        // Held by another replica: the work is skipped.
        let held = unique_lease("lease-held");
        sqlx::query(
            "INSERT INTO scheduler_leases (job_name, owner_id, claim_token, lease_expires_at) \
             VALUES ($1, 'another-replica', gen_random_uuid(), NOW() + INTERVAL '1 hour')",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("seed foreign lease");
        with_renewed_lease(&pool, held, 60.0, "skip", |_| async {
            panic!("the work must not run while another replica holds the lease");
        })
        .await;
        assert_eq!(
            lease_row(&pool, held).await,
            Some(("another-replica".to_string(), true)),
            "the foreign lease is left alone"
        );

        delete_lease(&pool, free).await;
        delete_lease(&pool, held).await;
    }

    /// Lease-gated jobs that win their lease run their work (here against a
    /// failing database, so the error arm) and hand the lease on afterwards;
    /// the health monitor keeps its lease, pinning the job to this replica.
    #[tokio::test]
    async fn lease_gated_jobs_run_their_work_when_they_hold_the_lease() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let down = closed_pool().await;
        let dir = tempfile::tempdir().expect("tempdir");

        let health = unique_lease("health");
        HealthMonitorJob {
            db: pool.clone(),
            lease_name: health,
            monitor: HealthMonitorService::new(down.clone(), MonitorConfig::default()),
            config: Config::test_config(),
            storage: filesystem_backend(dir.path()),
        }
        .tick()
        .await;
        assert_eq!(
            lease_row(&pool, health).await.map(|(_, live)| live),
            Some(true),
            "the health monitor keeps its lease between ticks"
        );

        // A live monitor whose storage probe fails reports the unhealthy
        // service (its base path is a plain file).
        let blocked = dir.path().join("not-a-directory");
        std::fs::write(&blocked, b"file").expect("block storage path");
        let live_health = unique_lease("health-live");
        HealthMonitorJob {
            db: pool.clone(),
            lease_name: live_health,
            monitor: HealthMonitorService::new(pool.clone(), MonitorConfig::default()),
            config: Config::test_config(),
            storage: filesystem_backend(&blocked),
        }
        .tick()
        .await;

        // A live sweep over an empty cache completes its walk, so the next
        // walk waits a full interval.
        let live_recatalog = unique_lease("recatalog-live");
        let mut walk = recatalog_sweep(pool.clone(), dir.path());
        walk.lease_name = live_recatalog;
        walk.sweep = crate::services::proxy_cache_recatalog::RecatalogSweep::with_job_name(
            pool.clone(),
            Arc::new(crate::services::storage_service::FilesystemBackend::new(
                dir.path().join("empty-cache"),
            )),
            crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
            crate::services::proxy_cache_recatalog::SweepConfig::from_values(None, None, None),
            live_recatalog,
        );
        walk.tick().await;
        assert_eq!(walk.next_run(), NextRun::RestartInterval, "a complete walk");

        let lifecycle = unique_lease("lifecycle");
        LifecycleJob {
            db: pool.clone(),
            lease_name: lifecycle,
            service: LifecycleService::new(down.clone()),
        }
        .tick()
        .await;

        let reeval = unique_lease("reeval");
        EnvironmentReevalJob {
            db: pool.clone(),
            lease_name: reeval,
            service: crate::services::environment_reeval::EnvironmentReevalService::new(
                down.clone(),
                Arc::new(crate::services::scanner_service::AdvisoryClient::new(None)),
                Arc::new(EventBus::new(16)),
            ),
            pause: UpstreamPauseGate::new(upstream_pause::ENVIRONMENT_REEVAL_JOB),
        }
        .tick()
        .await;

        let recatalog = unique_lease("recatalog");
        let mut job = recatalog_sweep(down.clone(), dir.path());
        job.db = pool.clone();
        job.lease_name = recatalog;
        job.tick().await;
        assert_eq!(
            job.next_run(),
            NextRun::Interval,
            "a failed pass neither continues nor restarts the walk"
        );

        // A retention period no row can be older than: the pass runs and
        // deletes nothing.
        let download_stats = unique_lease("download-stats");
        DownloadStatsRetentionJob {
            db: pool.clone(),
            lease_name: download_stats,
            days: crate::services::download_stats_retention::MAX_RETENTION_DAYS,
        }
        .tick()
        .await;

        for name in [lifecycle, recatalog, download_stats] {
            assert_eq!(
                lease_row(&pool, name).await.map(|(_, live)| live),
                Some(false),
                "{name}: the lease is released after the pass"
            );
        }
        // The re-evaluation tick only runs while upstream jobs are not paused.
        if !upstream_jobs_paused(&pool).await {
            assert_eq!(
                lease_row(&pool, reeval).await.map(|(_, live)| live),
                Some(false),
                "the re-evaluation lease is released after the tick"
            );
        }
        for name in [
            health,
            live_health,
            live_recatalog,
            lifecycle,
            reeval,
            recatalog,
            download_stats,
        ] {
            delete_lease(&pool, name).await;
        }
    }

    /// Housekeeping jobs whose sweep only removes rows already past their
    /// expiry: each removes a seeded expired row and keeps a live one.
    #[tokio::test]
    async fn expiry_cleanup_jobs_remove_expired_rows_only() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let ticket = |suffix: &str| format!("sched-{}-{suffix}", user_id.simple());
        for (name, offset_secs) in [("old", -3600.0), ("live", 3600.0)] {
            sqlx::query(
                "INSERT INTO download_tickets (ticket, user_id, purpose, expires_at) \
                 VALUES ($1, $2, 'download', NOW() + make_interval(secs => $3))",
            )
            .bind(ticket(name))
            .bind(user_id)
            .bind(offset_secs)
            .execute(&pool)
            .await
            .expect("seed ticket");
        }
        let (refresh_jti, totp_jti) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        sqlx::query(
            "INSERT INTO refresh_token_jti (jti, user_id, family_id, issued_at, expires_at) \
             VALUES ($1, $2, gen_random_uuid(), NOW() - INTERVAL '10 days', NOW() - INTERVAL '2 days')",
        )
        .bind(refresh_jti)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed refresh jti");
        sqlx::query(
            "INSERT INTO totp_pending_jti (jti, user_id, expires_at) \
             VALUES ($1, $2, NOW() - INTERVAL '2 days')",
        )
        .bind(totp_jti)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed totp jti");

        // The second pass finds nothing left of what the first removed.
        for _ in 0..2 {
            DownloadTicketCleanupJob { db: pool.clone() }.tick().await;
            JtiCleanupJob {
                db: pool.clone(),
                grace: chrono::Duration::hours(24),
            }
            .tick()
            .await;
        }

        let tickets: Vec<String> =
            sqlx::query_scalar("SELECT ticket FROM download_tickets WHERE user_id = $1")
                .bind(user_id)
                .fetch_all(&pool)
                .await
                .expect("read tickets");
        assert_eq!(tickets, vec![ticket("live")]);
        let jti_left: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM refresh_token_jti WHERE jti = $1) \
                  + (SELECT count(*) FROM totp_pending_jti WHERE jti = $2)",
        )
        .bind(refresh_jti)
        .bind(totp_jti)
        .fetch_one(&pool)
        .await
        .expect("count jti rows");
        assert_eq!(jti_left, 0, "jti rows expired past the grace are pruned");

        let _ = sqlx::query("DELETE FROM download_tickets WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    /// #7602, #7603: an image under two tags counts once, and a service account
    /// is not a user.
    #[tokio::test]
    async fn gauges_count_an_image_once_and_people_only_7602_7603() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        const LAYERS: i64 = 7_000_003;
        let before = gauge_stats(&pool).await.expect("gauge figures");

        tdh::create_user(&pool).await;
        let (robot, _) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_service_account = true WHERE id = $1")
            .bind(robot)
            .execute(&pool)
            .await
            .expect("make a service account");
        let (repo, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        for tag in ["v1", "latest"] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $2, $3, repeat('d', 64), 'application/json', \
                         'oci-manifests/sha256:' || repeat('d', 64))",
            )
            .bind(repo)
            .bind(tag)
            .bind(LAYERS)
            .execute(&pool)
            .await
            .expect("insert manifest row");
        }
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
             VALUES ($1, 'sha256:' || repeat('e', 64), $2, 'oci-blobs/gauge-7602')",
        )
        .bind(repo)
        .bind(LAYERS)
        .execute(&pool)
        .await
        .expect("insert layer");

        let after = gauge_stats(&pool).await.expect("gauge figures");
        assert_eq!(after.storage - before.storage, LAYERS);
        assert_eq!(after.users - before.users, 1);
        assert_eq!(after.artifacts - before.artifacts, 2);
    }

    /// Read-only and settings-gated jobs complete against a live database:
    /// the gauge refresh reads its counts, and the retention jobs read their
    /// settings (off unless a peer test turned one on).
    #[tokio::test]
    async fn read_only_jobs_complete_against_a_live_database() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        update_gauge_metrics(&pool)
            .await
            .expect("gauge metrics read the live counts");
        GaugeMetricsJob { db: pool.clone() }.tick().await;
        let mut audit = AuditRetentionJob {
            db: pool.clone(),
            lease_name: unique_lease("audit"),
        };
        audit.log_startup().await;
        audit.tick().await;
        let mut build = BuildRetentionJob { db: pool.clone() };
        build.log_startup().await;
        build.tick().await;
    }

    /// #6550: the gauge refresh publishes each peer's state, its unfinished
    /// tasks by status, the age of its oldest pending task and each
    /// subscription's last completed replication.
    #[tokio::test]
    async fn replication_gauges_read_peers_tasks_and_subscriptions_6550() {
        use crate::api::handlers::proxy_helpers::{insert_artifact, NewArtifact};
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, _path) = tdh::create_repo(&pool, "local", "generic").await;
        let up = tdh::register_test_peer(&pool, "gauge-up", "6550").await;
        let down = tdh::register_test_peer(&pool, "gauge-down", "6550").await;
        sqlx::query(
            "UPDATE peer_instances SET status = 'online', last_heartbeat_at = to_timestamp(1767225600) \
             WHERE id = $1",
        )
        .bind(up)
        .execute(&pool)
        .await
        .expect("peer online");
        sqlx::query("UPDATE peer_instances SET status = 'offline' WHERE id = $1")
            .bind(down)
            .execute(&pool)
            .await
            .expect("peer offline");
        for (i, (status, age)) in [("pending", "10 minutes"), ("failed", "1 minute")]
            .into_iter()
            .enumerate()
        {
            let tag = uuid::Uuid::new_v4();
            let artifact = insert_artifact(
                &pool,
                NewArtifact {
                    repository_id: repo_id,
                    path: &format!("gauge-6550/{tag}/{i}.bin"),
                    name: &format!("gauge-6550-{tag}-{i}"),
                    version: "1.0.0",
                    size_bytes: 3,
                    checksum_sha256: "gauge-6550",
                    content_type: "application/octet-stream",
                    storage_key: &format!("gauge-6550/{tag}/{i}"),
                    uploaded_by: user_id,
                },
            )
            .await
            .expect("insert artifact");
            sqlx::query(
                "INSERT INTO sync_tasks (peer_instance_id, artifact_id, status, priority, created_at) \
                 VALUES ($1, $2, $3::sync_status, 0, NOW() - $4::interval)",
            )
            .bind(up)
            .bind(artifact)
            .bind(status)
            .bind(age)
            .execute(&pool)
            .await
            .expect("insert sync task");
        }
        sqlx::query(
            "INSERT INTO peer_repo_subscriptions \
                 (peer_instance_id, repository_id, sync_enabled, replication_mode, last_replicated_at) \
             VALUES ($1, $2, true, 'mirror', to_timestamp(1767225600))",
        )
        .bind(up)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("subscribe");

        let recorder = metrics_service::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let refreshed = {
            let _local = metrics::set_default_local_recorder(&recorder);
            update_gauge_metrics(&pool).await
        };
        let out = handle.render();
        for id in [up, down] {
            let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        refreshed.expect("gauge refresh");

        for line in [
            format!("ak_peer_up{{peer_id=\"{up}\"}} 1"),
            format!("ak_peer_up{{peer_id=\"{down}\"}} 0"),
            format!("ak_peer_last_heartbeat_timestamp_seconds{{peer_id=\"{up}\"}} 1767225600"),
            format!("ak_replication_tasks{{peer_id=\"{up}\",status=\"pending\"}} 1"),
            format!("ak_replication_tasks{{peer_id=\"{up}\",status=\"failed\"}} 1"),
            format!(
                "ak_replication_last_success_timestamp_seconds{{peer_id=\"{up}\",repository=\"{repo_key}\"}} 1767225600"
            ),
            format!(
                "ak_replication_subscription_info{{peer_id=\"{up}\",repository=\"{repo_key}\"}} 1"
            ),
        ] {
            assert!(out.contains(&line), "missing {line} in: {out}");
        }
        assert!(
            out.contains(&format!(
                "ak_peer_info{{peer_id=\"{up}\",peer=\"gauge-up-6550-"
            )),
            "missing ak_peer_info in: {out}"
        );
        let oldest = format!("ak_replication_oldest_pending_task_age_seconds{{peer_id=\"{up}\"}} ");
        let age: f64 = out
            .lines()
            .find_map(|l| l.strip_prefix(oldest.as_str()))
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("missing {oldest} in: {out}"));
        assert!((600.0..900.0).contains(&age), "oldest pending age {age}");
        assert!(
            !out.contains(&format!(
                "ak_replication_oldest_pending_task_age_seconds{{peer_id=\"{down}\"}}"
            )),
            "a peer without pending tasks has no oldest-pending series: {out}"
        );
    }

    /// Set the JSON `value` of system setting `key`, returning what was there.
    async fn swap_setting(
        pool: &PgPool,
        key: &str,
        value: Option<serde_json::Value>,
    ) -> Option<serde_json::Value> {
        let previous: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM system_settings WHERE key = $1")
                .bind(key)
                .fetch_optional(pool)
                .await
                .expect("read setting");
        match value {
            Some(value) => sqlx::query(
                "INSERT INTO system_settings (key, value) VALUES ($1, $2) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            )
            .bind(key)
            .bind(value)
            .execute(pool)
            .await
            .expect("write setting"),
            None => sqlx::query("DELETE FROM system_settings WHERE key = $1")
                .bind(key)
                .execute(pool)
                .await
                .expect("clear setting"),
        };
        previous
    }

    /// With retention turned on, the audit and build retention jobs run a
    /// pass. A century-long period keeps every row any test wrote.
    #[tokio::test]
    async fn retention_jobs_run_a_pass_when_retention_is_on() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::{audit_retention, build_retention};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let century = Some(serde_json::json!(36_500));
        let audit_before = swap_setting(
            &pool,
            audit_retention::AUDIT_RETENTION_SETTING,
            century.clone(),
        )
        .await;
        let build_before = swap_setting(
            &pool,
            build_retention::BUILD_RETENTION_DAYS_SETTING,
            century,
        )
        .await;

        let audit_lease = unique_lease("audit-on");
        AuditRetentionJob {
            db: pool.clone(),
            lease_name: audit_lease,
        }
        .tick()
        .await;
        BuildRetentionJob { db: pool.clone() }.tick().await;
        let audit_lease_live = lease_row(&pool, audit_lease).await.map(|(_, live)| live);

        swap_setting(
            &pool,
            audit_retention::AUDIT_RETENTION_SETTING,
            audit_before,
        )
        .await;
        swap_setting(
            &pool,
            build_retention::BUILD_RETENTION_DAYS_SETTING,
            build_before,
        )
        .await;
        delete_lease(&pool, audit_lease).await;
        assert_eq!(
            audit_lease_live,
            Some(false),
            "the audit pass ran under its lease and released it"
        );
    }

    // -----------------------------------------------------------------------
    // Backup schedule execution (scoped to the test's own schedules)
    // -----------------------------------------------------------------------

    /// Config whose filesystem storage lives in `dir`.
    fn backup_config(dir: &std::path::Path) -> Config {
        let mut config = Config::test_config();
        config.storage_backend = "filesystem".to_string();
        config.storage_path = dir.to_string_lossy().into_owned();
        config
    }

    /// Point schedule `id` at `repo_id` only, so its backup archives one repo.
    async fn scope_schedule_to_repo(pool: &PgPool, id: uuid::Uuid, repo_id: uuid::Uuid) {
        sqlx::query("UPDATE backup_schedules SET include_repositories = $2 WHERE id = $1")
            .bind(id)
            .bind(vec![repo_id])
            .execute(pool)
            .await
            .expect("scope schedule");
    }

    async fn schedule_runs(pool: &PgPool, id: uuid::Uuid) -> Vec<(String, Option<uuid::Uuid>)> {
        sqlx::query_as(
            "SELECT status, backup_id FROM backup_schedule_runs WHERE schedule_id = $1 ORDER BY started_at",
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .expect("read runs")
    }

    async fn next_run_at(pool: &PgPool, id: uuid::Uuid) -> Option<chrono::DateTime<Utc>> {
        sqlx::query_scalar("SELECT next_run_at FROM backup_schedules WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read schedule")
    }

    async fn delete_schedule_and_backups(pool: &PgPool, id: uuid::Uuid) {
        let backups: Vec<uuid::Uuid> = schedule_runs(pool, id)
            .await
            .into_iter()
            .filter_map(|(_, b)| b)
            .collect();
        cleanup_test_backup_schedule(pool, id).await;
        for backup in backups {
            cleanup_test_backup(pool, backup).await;
        }
    }

    /// A due schedule is claimed, its backup runs and completes, and the
    /// schedule advances to its next occurrence.
    #[tokio::test]
    async fn due_backup_schedule_runs_and_advances() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (id, due_at) = insert_test_backup_schedule(&pool).await;
        scope_schedule_to_repo(&pool, id, repo_id).await;

        execute_due_backup_schedules_for(
            &pool,
            &backup_config(dir.path()),
            &empty_registry(),
            Some(&[id]),
        )
        .await
        .expect("executor runs");

        let runs = schedule_runs(&pool, id).await;
        assert_eq!(
            runs.len(),
            1,
            "exactly one run for the occurrence: {runs:?}"
        );
        assert_eq!(runs[0].0, "completed");
        let backup_id = runs[0].1.expect("the run names its backup");
        let status: String = sqlx::query_scalar("SELECT status::text FROM backups WHERE id = $1")
            .bind(backup_id)
            .fetch_one(&pool)
            .await
            .expect("read backup");
        assert_eq!(status, "completed");
        let next = next_run_at(&pool, id).await.expect("next occurrence");
        assert!(next > due_at && next > Utc::now(), "advanced to {next}");

        delete_schedule_and_backups(&pool, id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
    }

    /// A backup that fails to write its archive is recorded as a failed run,
    /// and the schedule still advances: a broken target does not make the
    /// schedule fire every five minutes.
    #[tokio::test]
    async fn failed_scheduled_backup_is_recorded_and_the_schedule_advances() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        // Archives go under `backups/`; a plain file there makes every write fail.
        std::fs::write(dir.path().join("backups"), b"not a directory").expect("block archives");
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (id, due_at) = insert_test_backup_schedule(&pool).await;
        scope_schedule_to_repo(&pool, id, repo_id).await;

        execute_due_backup_schedules_for(
            &pool,
            &backup_config(dir.path()),
            &empty_registry(),
            Some(&[id]),
        )
        .await
        .expect("a failed backup is not an executor error");

        let runs = schedule_runs(&pool, id).await;
        assert_eq!(runs.len(), 1, "{runs:?}");
        assert_eq!(runs[0].0, "failed");
        assert!(runs[0].1.is_some(), "the failed run still names its backup");
        assert!(next_run_at(&pool, id).await.expect("next") > due_at);

        delete_schedule_and_backups(&pool, id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
    }

    /// An occurrence that already has a finished run cannot be claimed again,
    /// so the executor starts no second backup for it.
    #[tokio::test]
    async fn backup_occurrence_with_a_finished_run_is_not_run_again() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (id, due_at) = insert_test_backup_schedule(&pool).await;
        sqlx::query(
            "INSERT INTO backup_schedule_runs \
                 (schedule_id, scheduled_for, claimed_by, claim_token, claim_expires_at, \
                  status, completed_at) \
             VALUES ($1, $2, 'another-replica', gen_random_uuid(), NOW(), 'completed', NOW())",
        )
        .bind(id)
        .bind(due_at)
        .execute(&pool)
        .await
        .expect("seed finished run");

        execute_due_backup_schedules_for(
            &pool,
            &backup_config(dir.path()),
            &empty_registry(),
            Some(&[id]),
        )
        .await
        .expect("executor runs");

        assert_eq!(
            schedule_runs(&pool, id).await,
            vec![("completed".to_string(), None)]
        );
        assert_eq!(next_run_at(&pool, id).await, Some(due_at), "not advanced");
        cleanup_test_backup_schedule(&pool, id).await;
    }

    /// Storage that cannot be opened fails the check before any occurrence is
    /// claimed; with nothing due, storage is never opened at all.
    #[tokio::test]
    async fn backup_executor_claims_nothing_when_storage_is_unavailable() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut broken = Config::test_config();
        broken.storage_backend = "no-such-backend".to_string();

        execute_due_backup_schedules_for(
            &pool,
            &broken,
            &empty_registry(),
            Some(&[uuid::Uuid::new_v4()]),
        )
        .await
        .expect("nothing due: storage is never opened");

        let (id, due_at) = insert_test_backup_schedule(&pool).await;
        let err = execute_due_backup_schedules_for(&pool, &broken, &empty_registry(), Some(&[id]))
            .await
            .expect_err("an unknown storage backend fails the check");
        assert!(err.to_string().contains("no-such-backend"), "{err}");
        assert!(schedule_runs(&pool, id).await.is_empty(), "nothing claimed");
        assert_eq!(next_run_at(&pool, id).await, Some(due_at));
        cleanup_test_backup_schedule(&pool, id).await;
    }

    // -----------------------------------------------------------------------
    // RPM curation sync: signature and checksum chain of trust (#2357, #2569)
    // -----------------------------------------------------------------------

    /// A fresh Ed25519 OpenPGP key: its armored public half and the secret key.
    fn test_gpg_key() -> (String, pgp::SignedSecretKey) {
        use pgp::composed::key::{KeyType, SecretKeyParamsBuilder};
        use pgp::types::KeyVersion;
        let mut params = SecretKeyParamsBuilder::default();
        params
            .version(KeyVersion::V4)
            .key_type(KeyType::EdDSALegacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("curation sync test <ci@example.test>".to_string())
            .passphrase(None);
        let mut rng = rand08::rngs::OsRng;
        let secret = params
            .build()
            .expect("key params")
            .generate(rng)
            .expect("generate key")
            .sign(&mut rng, String::new)
            .expect("self-certify key");
        let public = pgp::composed::SignedPublicKey::from(secret.clone())
            .to_armored_string(pgp::ArmorOptions::default())
            .expect("armor public key");
        (public, secret)
    }

    /// An armored detached signature by `key` over `data`.
    fn detached_signature(key: &pgp::SignedSecretKey, data: &[u8]) -> String {
        use chrono::SubsecRound;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;
        let mut config = SignatureConfig::v4(
            SignatureType::Binary,
            key.algorithm(),
            pgp::crypto::hash::HashAlgorithm::SHA2_256,
        );
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())),
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                Utc::now().trunc_subsecs(0),
            )),
        ];
        config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(key.key_id()))];
        let signature = config.sign(key, String::new, data).expect("sign");
        let mut out = Vec::new();
        pgp::armor::write(
            &vec![pgp::composed::StandaloneSignature::new(signature)],
            pgp::armor::BlockType::Signature,
            &mut out,
            None,
            true,
        )
        .expect("armor signature");
        String::from_utf8(out).expect("armor is ASCII")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(bytes))
    }

    /// How a signed RPM upstream misbehaves.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum SignedUpstream {
        /// Everything verifies.
        Valid,
        /// No `repomd.xml.asc` is published.
        NoSignature,
        /// The signature is over other bytes.
        BadSignature,
        /// repomd pins a different compressed primary.
        WrongPin,
        /// repomd pins the compressed primary but a different decompressed one.
        WrongOpenChecksum,
    }

    /// Serve a signed RPM repository at `prefix` whose primary lists `primary`.
    async fn mount_signed_rpm_upstream(
        server: &wiremock::MockServer,
        prefix: &str,
        primary: &str,
        key: &pgp::SignedSecretKey,
        shape: SignedUpstream,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let primary_gz = gzip(primary.as_bytes());
        let pin = match shape {
            SignedUpstream::WrongPin => sha256_hex(b"another primary"),
            _ => sha256_hex(&primary_gz),
        };
        let open_pin = match shape {
            SignedUpstream::WrongOpenChecksum => sha256_hex(b"another primary"),
            _ => sha256_hex(primary.as_bytes()),
        };
        let repomd = format!(
            r#"<repomd><data type="primary"><checksum type="sha256">{pin}</checksum><open-checksum type="sha256">{open_pin}</open-checksum><location href="repodata/primary.xml.gz"/></data></repomd>"#
        );
        let signed = match shape {
            SignedUpstream::BadSignature => b"not the repomd".to_vec(),
            _ => repomd.clone().into_bytes(),
        };
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/repodata/repomd.xml")))
            .respond_with(ResponseTemplate::new(200).set_body_string(repomd))
            .mount(server)
            .await;
        if shape != SignedUpstream::NoSignature {
            Mock::given(method("GET"))
                .and(path(format!("{prefix}/repodata/repomd.xml.asc")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_string(detached_signature(key, &signed)),
                )
                .mount(server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/repodata/primary.xml.gz")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(primary_gz))
            .mount(server)
            .await;
    }

    const ONE_PACKAGE_PRIMARY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
<package type="rpm"><name>bash</name><arch>x86_64</arch><version epoch="0" ver="5.2" rel="1.el9"/><checksum type="sha256" pkgid="YES">abc123</checksum><location href="Packages/bash-5.2-1.el9.x86_64.rpm"/></package>
</metadata>"#;

    async fn trust_gpg_key(pool: &PgPool, remote_id: uuid::Uuid, public_key: &str) {
        sqlx::query("UPDATE repositories SET trusted_gpg_key = $2 WHERE id = $1")
            .bind(remote_id)
            .bind(public_key)
            .execute(pool)
            .await
            .expect("set trusted key");
    }

    async fn staged_package_names(pool: &PgPool, staging_id: uuid::Uuid) -> Vec<String> {
        let mut names: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM curation_packages WHERE staging_repo_id = $1",
        )
        .bind(staging_id)
        .fetch_all(pool)
        .await
        .expect("read curation packages");
        names.sort();
        names
    }

    async fn delete_curation_repos(pool: &PgPool, ids: &[uuid::Uuid]) {
        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = ANY($1)")
            .bind(ids)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(ids)
            .execute(pool)
            .await;
    }

    /// With a trusted key on the Remote, only an upstream whose repomd.xml
    /// signature verifies AND whose primary matches both checksums repomd pins
    /// is ingested; every other shape fails its own repo (named in the
    /// cycle's error, left unstamped) without stopping the sweep. The valid
    /// upstream also requires the Remote's credentials on every fetch.
    #[tokio::test]
    async fn test_signed_rpm_curation_sync_enforces_the_chain_of_trust() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let with_auth =
            std::env::var("JWT_SECRET").is_ok() || std::env::var("SSO_ENCRYPTION_KEY").is_ok();
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let (public_key, secret_key) = test_gpg_key();

        let shapes = [
            SignedUpstream::Valid,
            SignedUpstream::NoSignature,
            SignedUpstream::BadSignature,
            SignedUpstream::WrongPin,
            SignedUpstream::WrongOpenChecksum,
        ];
        let mut staging = Vec::new();
        let mut cleanup = Vec::new();
        for shape in shapes {
            let prefix = format!("/{shape:?}").to_lowercase();
            mount_signed_rpm_upstream(&server, &prefix, ONE_PACKAGE_PRIMARY, &secret_key, shape)
                .await;
            let staging_id = uuid::Uuid::new_v4();
            let remote_id = seed_curation_pair_for(
                &pool,
                staging_id,
                &format!("{}{prefix}", server.uri()),
                "rpm",
                false,
            )
            .await;
            trust_gpg_key(&pool, remote_id, &public_key).await;
            if shape == SignedUpstream::Valid && with_auth {
                crate::services::upstream_auth::save_upstream_auth(
                    &pool,
                    remote_id,
                    "basic",
                    r#"{"username":"curation","password":"not-a-real-secret"}"#,
                )
                .await
                .expect("save upstream credentials");
            }
            staging.push((shape, staging_id));
            cleanup.extend([staging_id, remote_id]);
        }
        let ids: Vec<uuid::Uuid> = staging.iter().map(|(_, id)| *id).collect();

        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;

        let mut outcomes = Vec::new();
        for (shape, id) in &staging {
            outcomes.push((
                *shape,
                curation_last_synced_at(&pool, *id).await.is_some(),
                staged_package_names(&pool, *id).await,
            ));
        }
        let received = server.received_requests().await.unwrap_or_default();
        delete_curation_repos(&pool, &cleanup).await;

        let err = result
            .expect_err("the untrusted upstreams fail the cycle")
            .to_string();
        for (shape, stamped, names) in outcomes {
            let id = staging.iter().find(|(s, _)| *s == shape).expect("shape").1;
            if shape == SignedUpstream::Valid {
                assert!(stamped, "the verified repo is synced");
                assert_eq!(names, vec!["bash".to_string()]);
                assert!(!err.contains(&id.to_string()), "valid repo reported: {err}");
            } else {
                assert!(!stamped, "{shape:?}: a refused repo stays unstamped");
                assert!(names.is_empty(), "{shape:?}: nothing ingested: {names:?}");
                assert!(
                    err.contains(&id.to_string()),
                    "{shape:?} not reported: {err}"
                );
            }
        }
        for reason in [
            "repomd.xml.asc unavailable",
            "signature verification FAILED",
            "does NOT match the checksum pinned",
            "open-checksum mismatch",
        ] {
            assert!(err.contains(reason), "missing {reason:?} in {err}");
        }
        if with_auth {
            let valid: Vec<_> = received
                .iter()
                .filter(|r| r.url.path().starts_with("/valid/"))
                .collect();
            assert_eq!(valid.len(), 3, "repomd, signature and primary fetched");
            assert!(
                valid
                    .iter()
                    .all(|r| r.headers.contains_key("authorization")),
                "every fetch carries the Remote's credentials"
            );
        }
    }

    /// Failure shapes of the unsigned RPM and Debian walks, and the repos the
    /// sweep skips without failing: each lands on its own repo only.
    #[tokio::test]
    async fn test_curation_sync_reports_each_unusable_upstream_on_its_own_repo() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let with_auth =
            std::env::var("JWT_SECRET").is_ok() || std::env::var("SSO_ENCRYPTION_KEY").is_ok();

        // Nothing due among the listed repos: an empty sweep succeeds.
        run_curation_sync_cycle_for(&pool, Some(&[uuid::Uuid::new_v4()]), None)
            .await
            .expect("an empty sweep is not a failure");

        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        // RPM upstreams whose repomd is served but whose primary is missing.
        for prefix in ["/noprimary", "/refused"] {
            Mock::given(method("GET"))
                .and(path(format!("{prefix}/repodata/repomd.xml")))
                .respond_with(ResponseTemplate::new(200).set_body_string(
                    r#"<repomd><data type="primary"><location href="repodata/primary.xml.gz"/></data></repomd>"#,
                ))
                .mount(&server)
                .await;
        }
        // RPM whose primary declares a package but lists none.
        mount_rpm_upstream(
            &server,
            "/hollow",
            "repodata/primary.xml.gz",
            gzip(br#"<metadata packages="1"></metadata>"#),
        )
        .await;
        // Debian upstream that only serves the uncompressed index.
        Mock::given(method("GET"))
            .and(path("/plain/Packages"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "Package: hello\nVersion: 2.10-3\nArchitecture: amd64\nFilename: pool/main/h/hello/hello_2.10-3_amd64.deb\nSHA256: abc123\n\n",
            ))
            .mount(&server)
            .await;

        let base = server.uri();
        let ids: Vec<uuid::Uuid> = (0..6).map(|_| uuid::Uuid::new_v4()).collect();
        let [noprimary, hollow, refused, plain, missing, unsupported] =
            <[uuid::Uuid; 6]>::try_from(ids.clone()).expect("six ids");
        let mut cleanup = ids.clone();
        cleanup.push(seed_rpm_curation_pair(&pool, noprimary, &format!("{base}/noprimary")).await);
        cleanup.push(seed_rpm_curation_pair(&pool, hollow, &format!("{base}/hollow")).await);
        // No trusted key and no opt-in: the fail-closed default refuses it.
        cleanup.push(
            seed_curation_pair_for(&pool, refused, &format!("{base}/refused"), "rpm", false).await,
        );
        let plain_remote = seed_debian_curation_pair(&pool, plain, &format!("{base}/plain")).await;
        cleanup.push(plain_remote);
        if with_auth {
            crate::services::upstream_auth::save_upstream_auth(
                &pool,
                plain_remote,
                "basic",
                r#"{"username":"curation","password":"not-a-real-secret"}"#,
            )
            .await
            .expect("save upstream credentials");
        }
        cleanup.push(seed_debian_curation_pair(&pool, missing, &format!("{base}/missing")).await);
        // A format the sync has no walker for.
        cleanup.push(
            seed_curation_pair_for(&pool, unsupported, &format!("{base}/maven"), "maven", true)
                .await,
        );

        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        // A second sweep over the synced Debian repo finds its package already
        // decided and leaves it alone.
        let resweep = run_curation_sync_cycle_for(&pool, Some(&[plain]), None).await;

        let stamped = |id| {
            let pool = pool.clone();
            async move { curation_last_synced_at(&pool, id).await.is_some() }
        };
        let outcome = (
            stamped(noprimary).await,
            stamped(hollow).await,
            stamped(refused).await,
            stamped(plain).await,
            stamped(missing).await,
            stamped(unsupported).await,
        );
        let plain_packages = staged_package_names(&pool, plain).await;
        let plain_status: Vec<String> =
            sqlx::query_scalar("SELECT status FROM curation_packages WHERE staging_repo_id = $1")
                .bind(plain)
                .fetch_all(&pool)
                .await
                .expect("read status");
        delete_curation_repos(&pool, &cleanup).await;

        let err = result
            .expect_err("the broken upstreams fail the cycle")
            .to_string();
        assert!(
            err.contains(&noprimary.to_string()) && err.contains("primary.xml fetch failed"),
            "{err}"
        );
        assert!(err.contains(&hollow.to_string()), "{err}");
        assert!(
            err.contains(&refused.to_string()) && err.contains("no trusted GPG key"),
            "{err}"
        );
        for skipped in [plain, missing, unsupported] {
            assert!(
                !err.contains(&skipped.to_string()),
                "{skipped} is not a failure: {err}"
            );
        }
        assert_eq!(
            outcome,
            (false, false, false, true, false, false),
            "only the Debian repo served by its plain index is synced"
        );
        assert_eq!(plain_packages, vec!["hello".to_string()]);
        assert!(
            plain_status.iter().all(|s| s != "pending"),
            "the ingested package is decided: {plain_status:?}"
        );
        resweep.expect("re-syncing a decided package succeeds");
    }

    // -----------------------------------------------------------------------
    // On-demand (pypi / npm) curation evaluation (#2955)
    // -----------------------------------------------------------------------

    /// Queue a pending on-demand row the way the proxy seam does.
    async fn enqueue_ondemand(
        pool: &PgPool,
        staging_id: uuid::Uuid,
        remote_id: uuid::Uuid,
        format: &str,
        name: &str,
        metadata: serde_json::Value,
    ) -> uuid::Uuid {
        crate::services::curation_service::CurationService::new(pool.clone())
            .upsert_package(
                staging_id,
                remote_id,
                format,
                name,
                "1.0.0",
                None,
                None,
                None,
                &format!("{name}/1.0.0"),
                &metadata,
                None,
            )
            .await
            .expect("enqueue pending package")
            .id
    }

    async fn package_state(pool: &PgPool, id: uuid::Uuid) -> (String, Option<String>) {
        sqlx::query_as("SELECT status, attestation_state FROM curation_packages WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read package")
    }

    /// The sync evaluates what the proxy enqueued for on-demand families: an
    /// npm row records the unsupported-attestation outcome (and a marker that
    /// claims verification is dropped before evaluation), a pypi row whose
    /// upstream has no attestation stays unverified, and both are decided.
    #[tokio::test]
    async fn test_curation_sync_evaluates_pending_ondemand_packages() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let (npm_staging, npm_remote) = seed_curation_pair(&pool, "ondemand-npm").await;
        let npm_pkg = enqueue_ondemand(
            &pool,
            npm_staging,
            npm_remote,
            "npm",
            "left-pad",
            serde_json::json!({}),
        )
        .await;
        // A stored row can only carry a marker by a direct write; evaluation
        // must still not trust it.
        sqlx::query(
            "UPDATE curation_packages SET metadata = jsonb_build_object($2::text, \
             jsonb_build_object('state', 'verified', 'owner', 'planted')) WHERE id = $1",
        )
        .bind(npm_pkg)
        .bind(crate::services::curation::publisher_source::VERIFICATION_MARKER)
        .execute(&pool)
        .await
        .expect("plant marker");

        let pypi_staging = uuid::Uuid::new_v4();
        let pypi_remote = seed_curation_pair_for(
            &pool,
            pypi_staging,
            &format!("{}/simple", server.uri()),
            "pypi",
            false,
        )
        .await;
        let pypi_pkg = enqueue_ondemand(
            &pool,
            pypi_staging,
            pypi_remote,
            "pypi",
            "demo",
            serde_json::json!({}),
        )
        .await;

        let mut ids = [npm_staging, pypi_staging];
        ids.sort();
        let result = run_curation_sync_cycle_for(&pool, Some(&ids), None).await;
        let npm = package_state(&pool, npm_pkg).await;
        let pypi = package_state(&pool, pypi_pkg).await;
        let stamped = (
            curation_last_synced_at(&pool, npm_staging).await.is_some(),
            curation_last_synced_at(&pool, pypi_staging).await.is_some(),
        );
        delete_curation_repos(&pool, &[npm_staging, npm_remote, pypi_staging, pypi_remote]).await;

        result.expect("on-demand evaluation never fails the sweep");
        assert_eq!(stamped, (true, true));
        assert_eq!(
            npm.1.as_deref(),
            Some("failed"),
            "npm attestation is unsupported"
        );
        assert_ne!(npm.0, "pending", "the npm row is decided");
        assert_ne!(
            pypi.1.as_deref(),
            Some("verified"),
            "no attestation, no verification"
        );
        assert!(pypi.1.is_some(), "the pypi verdict is recorded");
        assert_ne!(pypi.0, "pending", "the pypi row is decided");
    }

    /// GHSA-483p-hm66-v5qh: a version-bounded rule on a synced RPM or Debian
    /// catalog is decided by the distribution's own ordering, epoch and
    /// release included, by the sync and by a bulk re-evaluation alike.
    #[tokio::test]
    async fn test_curation_sync_orders_rpm_and_debian_versions_like_the_distribution() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        // (epoch, version, release), and the same versions as Debian writes them.
        let rpms = [
            ("1", "4.0.0~rc1", "3"),
            ("1", "3.9.0", "7"),
            ("1", "4.0.0", "1"),
            ("1", "4.1.0", "1"),
        ];
        let packages: String = rpms
            .iter()
            .map(|(e, v, r)| {
                format!(
                    r#"<package type="rpm"><name>tls</name><arch>x86_64</arch><version epoch="{e}" ver="{v}" rel="{r}"/><checksum type="sha256" pkgid="YES">{e}{v}{r}</checksum><location href="Packages/tls-{v}-{r}.x86_64.rpm"/></package>"#
                )
            })
            .collect();
        mount_rpm_upstream(
            &server,
            "/rpm",
            "repodata/primary.xml.gz",
            gzip(
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?><metadata xmlns="http://linux.duke.edu/metadata/common" packages="4">{packages}</metadata>"#
                )
                .as_bytes(),
            ),
        )
        .await;
        let index: String = ["3.5.4-1~deb13u1", "3.5.4~rc1-1", "3.5.4-1", "3.5.5-1"]
            .iter()
            .map(|v| {
                format!(
                    "Package: tls\nVersion: {v}\nArchitecture: amd64\nFilename: pool/main/t/tls/tls_{v}_amd64.deb\nSHA256: {v}\n\n"
                )
            })
            .collect();
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/deb/Packages.gz"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_bytes(gzip(index.as_bytes())),
            )
            .mount(&server)
            .await;

        let (user, _name) = tdh::create_user(&pool).await;
        let svc = crate::services::curation_service::CurationService::new(pool.clone());
        let mut wrong = Vec::new();
        for (format, constraint, blocked) in [
            ("rpm", "< 1:4.0.0-1", ["3.9.0", "4.0.0~rc1"]),
            // The version alone, as the catalog lists it.
            ("rpm", "< 4.0.0", ["3.9.0", "4.0.0~rc1"]),
            ("debian", "< 3.5.4-1", ["3.5.4-1~deb13u1", "3.5.4~rc1-1"]),
        ] {
            let staging = uuid::Uuid::new_v4();
            let upstream = format!("{}/{}", server.uri(), &format[..3]);
            let remote =
                seed_curation_pair_for(&pool, staging, &upstream, format, format == "rpm").await;
            svc.create_rule(
                Some(staging),
                "tls",
                constraint,
                "*",
                "block",
                10,
                "version bound",
                true,
                "pattern",
                &serde_json::json!({}),
                user,
            )
            .await
            .expect("create rule");

            let result = run_curation_sync_cycle_for(&pool, Some(&[staging]), None).await;
            let synced = blocked_versions(&pool, staging).await;
            sqlx::query(
                "UPDATE curation_packages SET status = 'pending' WHERE staging_repo_id = $1",
            )
            .bind(staging)
            .execute(&pool)
            .await
            .expect("reset the catalog");
            let updated = svc.re_evaluate_pending(staging, "review").await;
            let re_evaluated = blocked_versions(&pool, staging).await;
            delete_curation_repos(&pool, &[staging, remote]).await;

            result.expect("sync");
            assert_eq!(updated.expect("re-evaluate"), 4, "{format}: catalog size");
            for (path, got) in [("sync", synced), ("re-evaluation", re_evaluated)] {
                if got != blocked {
                    wrong.push(format!(
                        "{format} {path}: `{constraint}` blocked {got:?}, want {blocked:?}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    async fn blocked_versions(pool: &PgPool, staging_id: uuid::Uuid) -> Vec<String> {
        let mut versions: Vec<String> = sqlx::query_scalar(
            "SELECT version FROM curation_packages \
             WHERE staging_repo_id = $1 AND status = 'blocked'",
        )
        .bind(staging_id)
        .fetch_all(pool)
        .await
        .expect("read blocked versions");
        versions.sort();
        versions
    }
}
