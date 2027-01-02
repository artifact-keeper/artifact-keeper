//! Background sync worker.
//!
//! Processes the `sync_tasks` queue by transferring artifacts to remote peer
//! instances.  Runs on a 10-second tick, respects per-peer concurrency limits,
//! sync windows, and configurable backoff on failures.
//!
//! For artifacts larger than `SYNC_CHUNKED_THRESHOLD_BYTES`, the worker creates
//! a resumable upload session on the remote peer instead of sending the full
//! file in a single HTTP request. This prevents timeouts and memory exhaustion
//! when syncing large artifacts. OCI layers use their own streaming path.

use crate::services::cluster_work::{Claimed, WorkerIdentity};
use crate::services::peer_instance_service::RETRACT_TASK;
use crate::services::upstream_pause::{self, UpstreamPauseGate};
use crate::storage::{StorageLocation, StorageRegistry};
use chrono::{NaiveTime, Timelike, Utc};
use sqlx::PgPool;
use std::sync::Arc;
use tokio::time::{interval, Duration};
use uuid::Uuid;

/// Default stale peer threshold in minutes (peers with no heartbeat for this
/// long are marked offline).  Matches the admin settings default.
///
/// Override with `PEER_STALE_THRESHOLD_MINUTES` (positive integer).  In e2e
/// mesh tests this is typically lowered to 1 minute so failover fits within
/// a 90s test budget; production should keep the conservative default to
/// avoid flapping under transient heartbeat loss.
const STALE_PEER_THRESHOLD_MINUTES: i32 = 5;

/// Default interval between active peer liveness probes.
const PEER_HEARTBEAT_INTERVAL_SECS: u64 = 60;

/// Default timeout for one peer liveness probe request.
const PEER_HEARTBEAT_TIMEOUT_SECS: u64 = 10;

/// Maximum time an OCI request can spend without yielding more body bytes or
/// receiving its response headers. This applies per window, not per object.
const OCI_TRANSFER_PROGRESS_WINDOW: Duration = Duration::from_secs(300);

/// How many ticks (10s each) between stale peer detection runs.
/// 6 ticks = 60 seconds.
///
/// Override with `PEER_STALE_CHECK_INTERVAL_TICKS` (positive integer).  Each
/// tick is `TICK_INTERVAL_SECS` (10s); the failover detection latency is
/// `(stale_check_interval_ticks * 10s) + (stale_threshold_minutes * 60s)`.
const STALE_CHECK_INTERVAL_TICKS: u64 = 6;

/// Consecutive failed probes or transfers before an online or syncing peer
/// is marked `degraded`. Override with `PEER_DEGRADED_FAILURE_THRESHOLD`
const PEER_DEGRADED_FAILURE_THRESHOLD: i32 = 3;

pub(crate) fn peer_degraded_failure_threshold() -> i32 {
    env_i32_min(
        "PEER_DEGRADED_FAILURE_THRESHOLD",
        PEER_DEGRADED_FAILURE_THRESHOLD,
        1,
    )
}

/// Mark an online or syncing peer `degraded` once it has failed `threshold`
/// consecutive probes or transfers; `offline` stays with the stale-heartbeat
/// sweep, and a good probe brings any of them back. Returns whether the peer
/// was demoted.
///
/// One conditional UPDATE, so the failure count and status it acts on are
/// the ones current when the row is written: a probe on another replica that
/// has just reset the peer to online with 0 failures leaves it online, where
/// a read followed by a status-matched write would still demote it.
async fn demote_failing_peer(
    db: &PgPool,
    peer_id: Uuid,
    threshold: i32,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE peer_instances SET status = 'degraded', updated_at = NOW() \
         WHERE id = $1 AND status IN ('online', 'syncing') \
           AND consecutive_failures >= $2",
    )
    .bind(peer_id)
    .bind(threshold)
    .execute(db)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Read the configured stale-peer threshold (minutes) from
/// `PEER_STALE_THRESHOLD_MINUTES`, falling back to
/// `STALE_PEER_THRESHOLD_MINUTES`.  Non-positive values are rejected so we
/// never disable detection by accident.
#[cfg(test)]
pub(crate) fn stale_peer_threshold_minutes() -> i32 {
    stale_threshold_from_env().unwrap_or(STALE_PEER_THRESHOLD_MINUTES)
}

/// The `system_settings` key of the admin-settable stale-peer threshold
/// (`POST /api/v1/admin/settings`, `edge_stale_threshold_minutes`).
pub(crate) const STALE_THRESHOLD_SETTING: &str = "edge_stale_threshold_minutes";

/// A positive `PEER_STALE_THRESHOLD_MINUTES`, which pins the threshold.
pub(crate) fn stale_threshold_from_env() -> Option<i32> {
    std::env::var("PEER_STALE_THRESHOLD_MINUTES")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|&n| n > 0)
}

/// The stale-peer threshold in force (#5652): `PEER_STALE_THRESHOLD_MINUTES`
/// when set, else a positive stored `edge_stale_threshold_minutes`, else the
/// default. The background detector and `POST /api/v1/admin/cleanup` both use
/// it, so the admin setting is the one value an operator sees and changes.
pub(crate) fn resolve_stale_threshold(env: Option<i32>, stored: Option<&serde_json::Value>) -> i32 {
    env.or_else(|| {
        stored
            .and_then(serde_json::Value::as_i64)
            .filter(|n| *n > 0)
            .map(|n| i32::try_from(n).unwrap_or(i32::MAX))
    })
    .unwrap_or(STALE_PEER_THRESHOLD_MINUTES)
}

/// [`resolve_stale_threshold`] against the database. A read error keeps the
/// env/default value rather than skipping detection.
pub(crate) async fn effective_stale_threshold_minutes(db: &PgPool) -> i32 {
    let env = stale_threshold_from_env();
    if env.is_some() {
        return resolve_stale_threshold(env, None);
    }
    let stored: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = $1",
    )
    .bind(STALE_THRESHOLD_SETTING)
    .fetch_optional(db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "could not read {STALE_THRESHOLD_SETTING}; using the default");
        None
    });
    resolve_stale_threshold(None, stored.as_ref())
}

/// Read the configured stale-check tick interval from
/// `PEER_STALE_CHECK_INTERVAL_TICKS`, falling back to
/// `STALE_CHECK_INTERVAL_TICKS`.  Non-positive values are rejected.
pub(crate) fn stale_check_interval_ticks() -> u64 {
    std::env::var("PEER_STALE_CHECK_INTERVAL_TICKS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(STALE_CHECK_INTERVAL_TICKS)
}

/// Compute the worst-case failover-detection deadline (in seconds) for a
/// given configuration. The deadline is the sum of the polling cadence and
/// the heartbeat threshold: that is the latest point at which a healthy
/// peer can be expected to discover an offline originating peer.
pub(crate) fn failover_detection_deadline_secs(
    stale_check_interval_ticks: u64,
    stale_threshold_minutes: i32,
    tick_interval_secs: u64,
) -> u64 {
    let poll_secs = stale_check_interval_ticks.saturating_mul(tick_interval_secs);
    let threshold_secs = (stale_threshold_minutes.max(0) as u64).saturating_mul(60);
    poll_secs.saturating_add(threshold_secs)
}

/// Duration of each worker tick in seconds.
const TICK_INTERVAL_SECS: u64 = 10;

/// Default per-peer TCP connect timeout (seconds) for sync transfers.
///
/// Bounds how long a single transfer waits to establish a connection to a
/// peer. Without this, a peer whose endpoint black-holes connections (firewall
/// DROP, dead host) would hold a transfer slot for the full request timeout
/// (300s). In a fan-out to multiple peers, that unreachable peer would then
/// occupy one of its own concurrency slots for minutes. Capping the connect
/// phase lets the worker fail the broken leg quickly and retry under backoff,
/// while healthy peers (separate tasks) are unaffected.
///
/// Override with `SYNC_PEER_CONNECT_TIMEOUT_SECS` (positive integer).
const DEFAULT_PEER_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Read the configured per-peer connect timeout from
/// `SYNC_PEER_CONNECT_TIMEOUT_SECS`, falling back to
/// `DEFAULT_PEER_CONNECT_TIMEOUT_SECS`. Non-positive values are rejected.
pub(crate) fn peer_connect_timeout_secs() -> u64 {
    std::env::var("SYNC_PEER_CONNECT_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_PEER_CONNECT_TIMEOUT_SECS)
}

/// Default threshold (in bytes) above which chunked transfer is used instead
/// of a single-request upload.  100 MB.
/// Override with the `SYNC_CHUNKED_THRESHOLD_BYTES` env var.
const DEFAULT_CHUNKED_THRESHOLD_BYTES: i64 = 100 * 1024 * 1024;

/// Default chunk size (in bytes) for chunked transfers.  50 MB.
/// Override with the `SYNC_CHUNK_SIZE_BYTES` env var.
const DEFAULT_SYNC_CHUNK_SIZE_BYTES: i32 = 50 * 1024 * 1024;

const REPLICATION_REQUEST_HEADER: &str = "X-Artifact-Keeper-Replication";
const REPLICATION_REQUEST_VALUE: &str = "true";
const CHECKSUM_SHA256_HEADER: &str = "x-checksum-sha256";

/// Default retry backoff cap for sync tasks.
///
/// The default base backoff is the same value, so retries happen every five
/// minutes unless operators explicitly opt back into exponential backoff.
pub(crate) const DEFAULT_SYNC_TASK_RETRY_BACKOFF_MAX_SECS: u64 = 300;

/// Default maximum retries for sync tasks (matches migration default).
#[allow(dead_code)]
pub(crate) const DEFAULT_MAX_RETRIES: i32 = 3;

/// Second key (lock *class*) for the per-peer claim advisory lock, keeping it in
/// a distinct namespace from other two-key `pg_advisory_xact_lock` users such as
/// the scan-result preparer (`scan_result_service`). The first key is the peer
/// id folded to an `i32` (`fold_uuid_to_lock_key`), so the lock is granular
/// per peer: different peers' claim ticks never serialize against each other.
const SYNC_TASK_CLAIM_LOCK_CLASS: i32 = 0x5317;

/// Default TTL for a sync-task claim (`sync_tasks.claim_expires_at`).
///
/// A claim proves one replica owns a task's side effects. If the owner dies
/// mid-transfer, the task stays invisible to other replicas until the claim
/// expires, so the TTL bounds crash-recovery latency. Chunked transfers
/// extend the claim after every uploaded chunk, so the TTL only has to cover
/// the longest single chunk (50 MB default) plus the request timeout, not the
/// whole artifact.
///
/// Override with `SYNC_TASK_CLAIM_TTL_SECS` (positive integer).
const DEFAULT_SYNC_TASK_CLAIM_TTL_SECS: u64 = 1800;

/// Read the configured sync-task claim TTL from `SYNC_TASK_CLAIM_TTL_SECS`,
/// falling back to [`DEFAULT_SYNC_TASK_CLAIM_TTL_SECS`]. Non-positive values
/// are rejected so claims can never be born expired.
pub(crate) fn sync_task_claim_ttl_secs() -> u64 {
    std::env::var("SYNC_TASK_CLAIM_TTL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_SYNC_TASK_CLAIM_TTL_SECS)
}

/// Check whether the current tick should trigger a stale peer detection run.
///
/// Returns `true` every `interval_ticks` ticks (e.g. every 6th tick = 60s
/// when each tick is 10s).
pub(crate) fn should_run_stale_check(tick_count: u64, interval_ticks: u64) -> bool {
    interval_ticks > 0 && tick_count.is_multiple_of(interval_ticks)
}

/// What one sync-worker tick does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerTickPlan {
    pub heartbeat: bool,
    pub stale_check: bool,
    /// Dispatch pending peer transfers (push / mirror sync tasks).
    pub dispatch: bool,
    /// Run the scheduled `mirror` passes that are due (#5342).
    pub mirror_schedule: bool,
}

impl PeerTickPlan {
    /// `heartbeat_interval_ticks` is `None` when probes are disabled. While
    /// scheduled upstream jobs are paused (#5288) no transfer is dispatched:
    /// pending tasks stay queued and resume on the first tick after the
    /// switch is turned off. Heartbeat probes and stale-peer detection are
    /// liveness, unaffected (`PEER_HEARTBEAT_ENABLED=false` stops probes).
    /// The scheduled `mirror` passes (#5342) are peer replication too: they
    /// do not run while paused, so a due schedule neither queues work nor
    /// advances `last_replicated_at`, and fires on the first check after the
    /// switch is turned off.
    pub(crate) fn for_tick(
        tick_count: u64,
        heartbeat_interval_ticks: Option<u64>,
        stale_interval_ticks: u64,
        upstream_jobs_paused: bool,
    ) -> Self {
        Self {
            heartbeat: heartbeat_interval_ticks
                .is_some_and(|every| should_run_peer_heartbeat_probe(tick_count, every)),
            stale_check: should_run_stale_check(tick_count, stale_interval_ticks),
            dispatch: !upstream_jobs_paused,
            mirror_schedule: !upstream_jobs_paused && should_run_mirror_schedule(tick_count),
        }
    }
}

/// Ticks between checks of the `mirror` replication schedules (#5342): one
/// minute, the resolution of a 5-field cron expression.
const MIRROR_SCHEDULE_INTERVAL_TICKS: u64 = 6;

/// Whether this tick checks the `mirror` schedules: the first tick after
/// startup and every [`MIRROR_SCHEDULE_INTERVAL_TICKS`] after that.
pub(crate) fn should_run_mirror_schedule(tick_count: u64) -> bool {
    tick_count == 1 || (tick_count > 0 && tick_count.is_multiple_of(MIRROR_SCHEDULE_INTERVAL_TICKS))
}

/// The scheduled `mirror` step of one worker tick (#5342): when the plan says
/// so, queue a whole-repository pass for every `mirror` subscription whose
/// `replication_schedule` is due at `now`. Returns `None` when the step did
/// not run (not a schedule tick, or upstream jobs paused).
pub(crate) async fn run_mirror_schedule(
    db: &PgPool,
    plan: PeerTickPlan,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<crate::services::peer_instance_service::MirrorPassSummary> {
    if !plan.mirror_schedule {
        return None;
    }
    let service = crate::services::peer_instance_service::PeerInstanceService::new(db.clone());
    match service.run_due_mirror_passes(now).await {
        Ok(summary) => {
            if summary.passes > 0 || summary.failed > 0 {
                tracing::info!(
                    passes = summary.passes,
                    tasks_queued = summary.tasks_queued,
                    failed = summary.failed,
                    "Scheduled mirror replication"
                );
            }
            Some(summary)
        }
        Err(e) => {
            tracing::error!("Scheduled mirror replication failed: {e}");
            None
        }
    }
}

/// Check whether the current tick should trigger an active peer heartbeat probe.
pub(crate) fn should_run_peer_heartbeat_probe(tick_count: u64, interval_ticks: u64) -> bool {
    tick_count > 0
        && interval_ticks > 0
        && (tick_count == 1 || tick_count.is_multiple_of(interval_ticks))
}

/// Compute the effective stale check period in seconds.
///
/// Useful for operators to understand the actual detection delay.
#[allow(dead_code)]
pub(crate) fn stale_check_period_secs() -> u64 {
    TICK_INTERVAL_SECS * STALE_CHECK_INTERVAL_TICKS
}

/// Build a log message for a stale peer detection result.
///
/// Returns `Some(message)` when peers were marked offline, `None` when
/// no peers were stale.
pub(crate) fn format_stale_detection_log(
    marked_count: u64,
    threshold_minutes: i32,
) -> Option<String> {
    if marked_count > 0 {
        Some(format!(
            "Marked {} stale peer(s) as offline (no heartbeat for {}+ minutes)",
            marked_count, threshold_minutes
        ))
    } else {
        None
    }
}

/// Spawn the background sync worker.
///
/// The worker runs in an infinite loop on a 10-second interval, picking up
/// pending sync tasks and dispatching transfers to remote peers.  Every 60
/// seconds it also checks for stale peers and marks them offline.
pub async fn spawn_sync_worker(db: PgPool, storage_registry: Arc<StorageRegistry>) {
    tokio::spawn(async move {
        // Small startup delay so the server can finish initializing.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut tick = interval(Duration::from_secs(TICK_INTERVAL_SECS));
        let connect_timeout = peer_connect_timeout_secs();
        crate::services::env_proxy_guard::warn_if_connect_timeout_cuts_lookup(
            "SYNC_PEER_CONNECT_TIMEOUT_SECS",
            Duration::from_secs(connect_timeout),
        );
        // Heartbeat probes are GETs and may follow redirects; transfers use
        // the same settings without them (#6724).
        let client = crate::services::http_client::base_client_builder()
            .timeout(Duration::from_secs(300))
            // Bound the connect phase so an unreachable peer in a fan-out
            // fails fast instead of holding a transfer slot for the full
            // request timeout.
            .connect_timeout(Duration::from_secs(connect_timeout))
            .build()
            .expect("Failed to build HTTP client for sync worker");
        let transfer_client = replication_client_builder()
            .timeout(Duration::from_secs(300))
            .connect_timeout(Duration::from_secs(connect_timeout))
            .build()
            .expect("Failed to build the replication HTTP client for sync worker");
        let oci_client = replication_client_builder()
            .connect_timeout(Duration::from_secs(connect_timeout))
            .build()
            .expect("Failed to build the OCI replication HTTP client");

        let mut tick_count: u64 = 0;
        let stale_interval_ticks = stale_check_interval_ticks();
        let stale_threshold_min = effective_stale_threshold_minutes(&db).await;
        let peer_heartbeat_enabled = env_bool("PEER_HEARTBEAT_ENABLED", true);
        let peer_heartbeat_interval_secs = env_u64_min(
            "PEER_HEARTBEAT_INTERVAL_SECS",
            PEER_HEARTBEAT_INTERVAL_SECS,
            TICK_INTERVAL_SECS,
        );
        let peer_heartbeat_interval_ticks =
            interval_ticks_for_secs(peer_heartbeat_interval_secs, TICK_INTERVAL_SECS);
        let peer_heartbeat_timeout_secs = env_u64_min(
            "PEER_HEARTBEAT_TIMEOUT_SECS",
            PEER_HEARTBEAT_TIMEOUT_SECS,
            1,
        );
        let retry_policy = SyncRetryPolicy::from_env();
        tracing::info!(
            "Sync worker started: stale-check every {}s, threshold {}m, failover deadline ~{}s",
            stale_interval_ticks * TICK_INTERVAL_SECS,
            stale_threshold_min,
            failover_detection_deadline_secs(
                stale_interval_ticks,
                stale_threshold_min,
                TICK_INTERVAL_SECS,
            )
        );
        tracing::info!(
            "Peer heartbeat probes are {} (interval={}s, timeout={}s)",
            if peer_heartbeat_enabled {
                "enabled"
            } else {
                "disabled"
            },
            peer_heartbeat_interval_secs,
            peer_heartbeat_timeout_secs,
        );
        tracing::info!(
            "Sync task retry policy: max_retries={}, backoff_base={}s, backoff_max={}s",
            retry_policy.max_retries,
            retry_policy.backoff_base_secs,
            retry_policy.backoff_max_secs,
        );

        let mut pause = UpstreamPauseGate::new(upstream_pause::PEER_SYNC_JOB);

        loop {
            tick.tick().await;
            tick_count += 1;
            let plan = PeerTickPlan::for_tick(
                tick_count,
                peer_heartbeat_enabled.then_some(peer_heartbeat_interval_ticks),
                stale_interval_ticks,
                pause.skip_tick(&db).await,
            );

            if plan.heartbeat {
                run_peer_heartbeat_probes(
                    &db,
                    &client,
                    Duration::from_secs(peer_heartbeat_timeout_secs),
                )
                .await;
            }

            // Periodically check for stale peers and mark them offline.
            if plan.stale_check {
                // Re-read each check, so an admin change applies without a
                // restart (#5652).
                let threshold = effective_stale_threshold_minutes(&db).await;
                run_stale_peer_detection(&db, threshold).await;
                match sweep_orphaned_sync_tasks(&db).await {
                    Ok(0) => {}
                    Ok(n) => tracing::debug!("Swept {n} sync task(s) of removed artifacts"),
                    Err(e) => tracing::warn!("{e}"),
                }
                match cancel_rejected_unlisted_pushes(&db).await {
                    Ok(0) => {}
                    Ok(n) => tracing::debug!(
                        "Cancelled {n} push(es) of conda packages rejected before they were listed"
                    ),
                    Err(e) => tracing::warn!("{e}"),
                }
                queue_missed_retractions(&db).await;
            }

            // Queue due `mirror` passes before dispatch so their tasks go
            // out on this same tick (#5342).
            run_mirror_schedule(&db, plan, Utc::now()).await;

            if plan.dispatch {
                if let Err(e) = process_pending_tasks(
                    &db,
                    &transfer_client,
                    &oci_client,
                    storage_registry.clone(),
                    retry_policy,
                )
                .await
                {
                    tracing::error!("Sync worker error: {e}");
                }
            }
        }
    });
}

/// Rows one [`sweep_orphaned_sync_tasks`] pass removes at most.
const ORPHAN_SWEEP_BATCH: i64 = 1000;

/// Remove sync tasks whose artifact row is gone and that have nothing left to
/// deliver (#5624). `artifact_id` is `ON DELETE SET NULL` so a delete task
/// outlives a purged artifact; the cascade used to remove the push tasks with
/// it, and this does now: a push of a removed artifact is never claimed, and a
/// delete that finished, was cancelled or carries no peer address is done.
/// A push still being sent is kept until it finishes: a delete of a removed
/// artifact waits for it (`claim_pending_sync_tasks`).
/// Bounded per pass; the rest go on the next stale-check tick.
async fn sweep_orphaned_sync_tasks(db: &PgPool) -> Result<u64, String> {
    sqlx::query(
        r#"
        DELETE FROM sync_tasks
        WHERE id IN (
            SELECT id
            FROM sync_tasks
            WHERE artifact_id IS NULL
              AND NOT (task_type <> 'delete' AND status = 'in_progress')
              AND (
                  task_type <> 'delete'
                  OR status IN ('completed', 'cancelled')
                  OR target_path IS NULL
                  OR target_repository_key IS NULL
              )
            LIMIT $1
        )
        "#,
    )
    .bind(ORPHAN_SWEEP_BATCH)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| format!("Failed to sweep orphaned sync tasks: {e}"))
}

/// Cancel the pushes of hosted conda packages rejected before they were ever
/// listed (#6561). The claim never picks such a push (the peer would serve
/// a package the source refuses, #6527), and a rejection is final: no
/// release applies to it. So the task stayed `pending` for good, a small
/// backlog that only grew. A new upload to the path re-arms the push as for
/// any cancelled task. Rejections are written from many places (an
/// administrator, a scan policy, a scanner), so they are swept here rather
/// than at each. Bounded per pass, as [`sweep_orphaned_sync_tasks`] is.
async fn cancel_rejected_unlisted_pushes(db: &PgPool) -> Result<u64, String> {
    sqlx::query(
        r#"
        UPDATE sync_tasks
        SET status = 'cancelled',
            completed_at = NOW(),
            -- A failed task keeps the error of its last transfer attempt.
            error_message = CASE WHEN status = 'failed' THEN error_message
                                 ELSE 'artifact rejected before it was listed' END
        WHERE id IN (
            SELECT st.id
            FROM sync_tasks st
            JOIN artifacts a ON a.id = st.artifact_id
            WHERE st.task_type NOT IN ('delete', 'retract')
              AND st.status IN ('pending', 'failed')
              AND a.index_pending
              AND a.quarantine_status = 'rejected'
              AND a.quarantine_until IS NULL
            LIMIT $1
        )
        "#,
    )
    .bind(ORPHAN_SWEEP_BATCH)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| format!("Failed to cancel pushes of rejected conda packages: {e}"))
}

/// Queue the retractions of rejected artifacts that reached a peer without
/// one: the push was being sent while the rejection was written, or the
/// rejection was written by a release that retracted nothing. The rejection
/// queues the rest itself (`quarantine_service::reject_bound`). Bounded per
/// pass, as [`sweep_orphaned_sync_tasks`] is.
async fn queue_missed_retractions(db: &PgPool) {
    match crate::services::peer_instance_service::PeerInstanceService::new(db.clone())
        .queue_missed_retractions(ORPHAN_SWEEP_BATCH)
        .await
    {
        // An unattended removal on another server: name each one.
        Ok(queued) => {
            for retraction in queued {
                tracing::info!(
                    peer_instance_id = %retraction.peer_instance_id,
                    repository = retraction.target_repository_key.as_deref().unwrap_or_default(),
                    path = retraction.target_path.as_deref().unwrap_or_default(),
                    "Queued the retraction of a rejected artifact from a peer"
                );
            }
        }
        Err(e) => tracing::warn!("Failed to queue retractions of rejected artifacts: {e}"),
    }
}

/// Detect peers that have not sent a heartbeat within the threshold and
/// mark them offline.
async fn run_stale_peer_detection(db: &PgPool, threshold_minutes: i32) {
    let peer_service = crate::services::peer_instance_service::PeerInstanceService::new(db.clone());
    match peer_service.mark_stale_offline(threshold_minutes).await {
        Ok(count) => {
            if let Some(msg) = format_stale_detection_log(count, threshold_minutes) {
                tracing::info!("{}", msg);
            }
        }
        Err(e) => {
            tracing::error!("Failed to run stale peer detection: {e}");
        }
    }
}

async fn run_peer_heartbeat_probes(
    db: &PgPool,
    client: &reqwest::Client,
    request_timeout: Duration,
) {
    let peers: Vec<PeerHeartbeatRow> = match sqlx::query_as(
        r#"
        SELECT id, name, endpoint_url, api_key
        FROM peer_instances
        WHERE is_local = false
        "#,
    )
    .fetch_all(db)
    .await
    {
        Ok(peers) => peers,
        Err(e) => {
            tracing::warn!("Failed to load peers for heartbeat probe: {e}");
            return;
        }
    };

    for peer in peers {
        probe_and_record_peer(db, client, &peer, request_timeout).await;
    }
}

/// Probe one peer and record the outcome: online with its failure count
/// reset, or one more consecutive failure (and a demotion at the threshold).
async fn probe_and_record_peer(
    db: &PgPool,
    client: &reqwest::Client,
    peer: &PeerHeartbeatRow,
    request_timeout: Duration,
) {
    match probe_peer(client, peer, request_timeout).await {
        Ok(()) => {
            if let Err(e) = mark_peer_online(db, peer.id).await {
                tracing::warn!(
                    "Peer heartbeat probe succeeded for '{}', but status update failed: {e}",
                    peer.name
                );
            }
        }
        Err(e) => {
            tracing::warn!("Peer heartbeat probe failed for '{}': {e}", peer.name);
            if let Err(update_err) = mark_peer_probe_failed(db, peer.id).await {
                tracing::warn!(
                    "Failed to record heartbeat probe failure for '{}': {update_err}",
                    peer.name
                );
            }
        }
    }
}

async fn probe_peer(
    client: &reqwest::Client,
    peer: &PeerHeartbeatRow,
    request_timeout: Duration,
) -> Result<(), String> {
    let url = format!("{}/api/v1/peers", peer.endpoint_url.trim_end_matches('/'));
    let response = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", peer.api_key))
        .timeout(request_timeout)
        .send()
        .await
        .map_err(|e| format!("request to {url} failed: {e}"))?;

    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!(
            "request to {url} returned HTTP {}",
            response.status()
        ))
    }
}

async fn mark_peer_online(db: &PgPool, peer_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE peer_instances
        SET status = 'online',
            last_heartbeat_at = NOW(),
            consecutive_failures = 0,
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(peer_id)
    .execute(db)
    .await?;

    Ok(())
}

async fn mark_peer_probe_failed(db: &PgPool, peer_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE peer_instances
        SET consecutive_failures = CASE
                WHEN consecutive_failures < 2147483647 THEN consecutive_failures + 1
                ELSE consecutive_failures
            END,
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(peer_id)
    .execute(db)
    .await?;

    demote_failing_peer(db, peer_id, peer_degraded_failure_threshold()).await?;
    Ok(())
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(value) => match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

fn env_u64_min(key: &str, default: u64, min: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
        .max(min)
}

fn env_i32_min(key: &str, default: i32, min: i32) -> i32 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(default)
        .max(min)
}

#[derive(Debug, Clone, Copy)]
struct SyncRetryPolicy {
    max_retries: i32,
    backoff_base_secs: u64,
    backoff_max_secs: u64,
}

impl SyncRetryPolicy {
    fn from_env() -> Self {
        let backoff_max_secs = env_u64_min(
            "SYNC_TASK_RETRY_BACKOFF_MAX_SECS",
            DEFAULT_SYNC_TASK_RETRY_BACKOFF_MAX_SECS,
            1,
        );
        let backoff_base_secs =
            env_u64_min("SYNC_TASK_RETRY_BACKOFF_BASE_SECS", backoff_max_secs, 1);
        let max_retries = env_i32_min("SYNC_TASK_MAX_RETRIES", DEFAULT_MAX_RETRIES, 1);

        Self {
            max_retries,
            backoff_base_secs,
            backoff_max_secs,
        }
    }

    fn calculate_backoff(self, consecutive_failures: i32) -> Duration {
        calculate_configured_backoff(
            consecutive_failures,
            self.backoff_base_secs,
            self.backoff_max_secs,
        )
    }
}

fn interval_ticks_for_secs(interval_secs: u64, tick_secs: u64) -> u64 {
    interval_secs.div_ceil(tick_secs).max(1)
}

// ── Internal row types ──────────────────────────────────────────────────────

/// Lightweight projection of `peer_instances` used by the worker.
#[derive(Debug, sqlx::FromRow)]
struct PeerRow {
    id: Uuid,
    name: String,
    endpoint_url: String,
    api_key: String,
    sync_window_start: Option<NaiveTime>,
    sync_window_end: Option<NaiveTime>,
    sync_window_timezone: Option<String>,
    concurrent_transfers_limit: Option<i32>,
    active_transfers: i32,
}

/// Lightweight projection used by active peer heartbeat probes.
#[derive(Debug, sqlx::FromRow)]
struct PeerHeartbeatRow {
    id: Uuid,
    name: String,
    endpoint_url: String,
    api_key: String,
}

/// How long a push that is not sent yet waits before it is evaluated again:
/// a conda package its scan policy still refuses (#6527), or an artifact the
/// download gate refuses (GHSA-rphp-f8hv-jhq3).
const PENDING_PUSH_RETRY_SECS: f64 = 300.0;

/// Date a pending hosted conda package for its push (#6527): when it is
/// listable now (no active hold, no scan-policy refusal, evaluated without a
/// cache), stamp it as its first listing would and return the time. `None`
/// when it is still refused, or the stamp failed; the push then waits.
async fn date_pending_for_push(
    db: &PgPool,
    task: &Claimed<TaskRow>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let artifact_id = task.artifact_id?;
    let repository_id = task.repository_id?;
    let row: Option<(Option<String>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT quarantine_status, quarantine_until FROM artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    let (status, until) = row?;
    let candidate = crate::services::quarantine_service::ListingCandidate {
        artifact_id,
        quarantine_status: status.as_deref(),
        quarantine_until: until,
    };
    let refused = crate::services::quarantine_service::listing_refusals_fresh(
        db,
        repository_id,
        &[candidate],
    )
    .await
    .ok()?;
    if refused.contains(&artifact_id) {
        return None;
    }
    match crate::services::index_time::stamp_first_listed(db, &[artifact_id], true).await {
        Ok(stamped) => stamped.get(&artifact_id).copied(),
        Err(e) => {
            crate::services::index_time::record_stamp_failure("replication", &e);
            None
        }
    }
}

/// Hand a claimed push back for [`PENDING_PUSH_RETRY_SECS`] without spending
/// a retry: the artifact is not to be sent yet, which is not a transfer failure.
async fn defer_pending_push(db: &PgPool, task: &Claimed<TaskRow>) {
    let result = sqlx::query(
        "UPDATE sync_tasks SET status = 'pending', started_at = NULL, claimed_by = NULL, \
                claim_token = NULL, claim_expires_at = NOW() + make_interval(secs => $3) \
          WHERE id = $1 AND claim_token = $2",
    )
    .bind(task.id)
    .bind(task.claim_token())
    .bind(PENDING_PUSH_RETRY_SECS)
    .execute(db)
    .await;
    if let Err(e) = result {
        tracing::warn!(task_id = %task.id, error = %e, "could not defer a push that is not sent yet");
    }
}

/// Lightweight projection of a pending sync task joined with the artifact.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(dead_code)]
struct TaskRow {
    id: Uuid,
    peer_instance_id: Uuid,
    /// `None` for a delete whose artifact row is gone (#5624).
    artifact_id: Option<Uuid>,
    priority: i32,
    storage_key: String,
    artifact_size: i64,
    artifact_name: String,
    artifact_version: Option<String>,
    artifact_path: String,
    artifact_metadata_format: Option<String>,
    artifact_metadata: Option<serde_json::Value>,
    artifact_metadata_properties: Option<serde_json::Value>,
    package_description: Option<String>,
    package_metadata: Option<serde_json::Value>,
    repository_key: String,
    /// `None` only for a delete whose artifact row is gone and that carries no
    /// repository id (#5624).
    repository_id: Option<Uuid>,
    repository_storage_backend: String,
    repository_storage_path: String,
    content_type: String,
    checksum_sha256: String,
    /// When the source row entered its index (CEP 47 `indexed_timestamp`,
    /// #6527): `index_time::REPLICATED_INDEXED_AT_SQL`. `None` while the
    /// source has not listed it yet, or for a delete.
    artifact_indexed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The source row was never listed yet (#6527): a hosted conda package
    /// still held or refused. Its push waits until it is listable.
    artifact_index_pending: bool,
    task_type: String,
    replication_filter: Option<serde_json::Value>,
    retry_count: i32,
    max_retries: i32,
}

// ── Cluster-wide task claims (RowClaimedQueue) ──────────────────────────────

/// Atomically claim up to `available_slots` due pending tasks for one peer.
///
/// This is the reference `RowClaimedQueue` implementation described in
/// [`crate::services::cluster_work`]: candidates are selected with
/// `FOR UPDATE SKIP LOCKED` and flipped `pending -> in_progress` with a fresh
/// `claim_token` in the same statement, so two replicas ticking concurrently
/// drain disjoint rows instead of double-executing the same peer push/delete.
///
/// The effective batch size is additionally capped, inside the statement, by
/// `concurrent_limit` minus the number of live (unexpired) `in_progress`
/// claims for the peer. That derives per-peer concurrency from claimed rows
/// rather than trusting the racy `peer_instances.active_transfers` counter
/// alone, which each replica reads before the others increment it. To make that
/// cap hold even when two replicas' claim statements overlap exactly (where the
/// in-statement count alone is racy under READ COMMITTED), the whole claim runs
/// under a per-peer transaction-scoped advisory lock (see the body).
async fn claim_pending_sync_tasks(
    db: &PgPool,
    peer_id: Uuid,
    available_slots: i64,
    concurrent_limit: i64,
    max_retries: i32,
    claimed_by: &str,
    claim_ttl_secs: f64,
) -> Result<Vec<Claimed<TaskRow>>, String> {
    use crate::services::scan_result_service::fold_uuid_to_lock_key;
    use sqlx::{FromRow, Row};

    // Serialize the *claim step* per peer with a transaction-scoped advisory
    // lock. The in-statement live-claim count below caps a single claimer, but
    // under READ COMMITTED it is racy across replicas: two claim statements that
    // truly overlap each read a live count that excludes the other's not-yet-
    // committed claim, so each grabs up to `concurrent_limit` rows on disjoint
    // (SKIP LOCKED) candidates — collectively oversubscribing the peer by
    // replica count. Holding a per-peer lock across the claim forces the second
    // claimer to observe the first's committed claims before counting, making
    // the cap hard. The lock is released on commit/rollback; different peers use
    // different keys and never block one another.
    let mut tx = db
        .begin()
        .await
        .map_err(|e| format!("Failed to open claim transaction for peer {peer_id}: {e}"))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(fold_uuid_to_lock_key(peer_id))
        .bind(SYNC_TASK_CLAIM_LOCK_CLASS)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("Failed to take claim lock for peer {peer_id}: {e}"))?;

    // #5624/#5699: a delete whose artifact row is gone (purged, or its
    // repository deleted) is addressed by the repository key and path it
    // carries, and it is never superseded by a push of a later artifact at
    // that path: the peer still holds the removed bytes there and refuses a
    // push onto a live path with `409` (immutable), so the push cannot replace
    // them. The push waits for the delete instead (the candidate filter
    // below), and the peer ends with the new artifact.
    let rows = sqlx::query(concat!(
        r#"
        WITH candidate AS (
            SELECT st.id
            FROM sync_tasks st
            LEFT JOIN artifacts a ON a.id = st.artifact_id
            LEFT JOIN repositories ar ON ar.id = a.repository_id
            WHERE st.peer_instance_id = $1
              AND st.status = 'pending'
              AND (st.claim_expires_at IS NULL OR st.claim_expires_at <= NOW())
              AND (
                  (st.task_type = 'delete' AND (
                      a.id IS NOT NULL
                      OR (st.target_repository_key IS NOT NULL AND st.target_path IS NOT NULL)
                  ))
                  OR (st.task_type <> 'delete' AND a.is_deleted = false)
              )
              -- #6527: a hosted conda package not yet listed and still held
              -- (quarantine or rejection) is not pushed: the peer would serve
              -- it with its own receipt time while the source still holds it.
              -- It is claimed once the hold lapses or is released, and
              -- execute_transfer dates it on the source first. A status this
              -- build does not recognise counts as a hold (#6819).
              AND NOT (
                  st.task_type NOT IN ('delete', 'retract')
                  AND COALESCE(a.index_pending, false)
                  AND "#,
        crate::services::index_time::pending_row_held_sql!("a"),
        r#"
              )
              -- GHSA-rphp-f8hv-jhq3: no push is sent while this instance itself
              -- refuses the artifact (the status half of the download gate,
              -- `quarantine_service::download_gate`): the verdict does not
              -- travel with the bytes, so a peer would serve what the source
              -- withholds. Only NULL and the statuses with no hold pass, and a
              -- quarantine whose period has ended; a status this build does
              -- not recognise is a hold (#6819). The task stays pending and is
              -- claimed once a hold lapses or is released. The status column
              -- is unqualified because only `artifacts` (a) has one here.
              AND (
                  st.task_type IN ('delete', 'retract')
                  OR "#,
        crate::services::quarantine_service::carries_no_hold_sql!(),
        r#"
                  OR (
                      a.quarantine_status = 'quarantined'
                      AND a.quarantine_until IS NOT NULL
                      AND a.quarantine_until <= NOW()
                  )
              )
              AND (
                  st.task_type = 'delete'
                  OR NOT EXISTS (
                      SELECT 1
                      FROM sync_tasks d
                      WHERE d.peer_instance_id = st.peer_instance_id
                        AND d.artifact_id = st.artifact_id
                        AND (
                            d.task_type = 'delete'
                            OR (d.task_type = 'retract' AND st.task_type <> 'retract')
                        )
                        AND (
                            d.status IN ('pending', 'in_progress')
                            OR (d.status = 'failed' AND d.retry_count < GREATEST(d.max_retries, $4))
                        )
                  )
              )
              -- The retraction of a rejected artifact (GHSA-xw43-jwp7-mv8q)
              -- waits for a push of it that is still being sent. Sent beside
              -- it, the retraction can reach the peer first and find nothing
              -- to remove.
              AND (
                  st.task_type <> 'retract'
                  OR NOT EXISTS (
                      SELECT 1
                      FROM sync_tasks p
                      WHERE p.peer_instance_id = st.peer_instance_id
                        AND p.artifact_id = st.artifact_id
                        AND p.task_type = 'push'
                        AND p.status = 'in_progress'
                  )
              )
              -- A push waits for an undelivered delete of another artifact
              -- that held its path (trashed, or purged so its row is gone), so
              -- the peer applies them in order: the delete frees the path, and
              -- the push lands instead of meeting the old copy's 409 (#5699).
              AND (
                  st.task_type = 'delete'
                  OR NOT EXISTS (
                      SELECT 1
                      FROM sync_tasks d
                      WHERE d.peer_instance_id = st.peer_instance_id
                        AND d.artifact_id IS DISTINCT FROM st.artifact_id
                        AND d.task_type = 'delete'
                        AND d.target_repository_key = ar.key
                        AND d.target_path = a.path
                        AND (
                            d.status IN ('pending', 'in_progress')
                            OR (d.status = 'failed' AND d.retry_count < GREATEST(d.max_retries, $4))
                        )
                  )
              )
              -- A delete waits for a push of the same artifact that is still
              -- being sent. Sent beside it, the delete can reach the peer
              -- first and find nothing, and the push then leaves the peer
              -- with an artifact that is gone here and no task to remove it.
              -- Claims for one peer are serialized by the advisory lock
              -- above, so with the push rules before this one a push and a
              -- delete of one artifact are never in flight together. A push
              -- whose artifact row was removed meanwhile names no artifact
              -- any more; every delete of a removed artifact waits for it.
              AND (
                  st.task_type <> 'delete'
                  OR NOT EXISTS (
                      SELECT 1
                      FROM sync_tasks p
                      WHERE p.peer_instance_id = st.peer_instance_id
                        AND p.task_type <> 'delete'
                        AND p.status = 'in_progress'
                        AND p.artifact_id IS NOT DISTINCT FROM st.artifact_id
                  )
              )
            -- A push that was handed back without being sent
            -- (`defer_pending_push`: this instance does not serve its
            -- artifact, or a conda package is not listable yet) is the only
            -- pending task with a claim expiry. It is taken after everything
            -- else, whatever its priority or age: it is likely to be handed
            -- back again, and a backlog of such pushes coming due must not
            -- use up the slots that fresh pushes and deletes are waiting for.
            -- A re-driven retraction is one the peer refused before, and comes
            -- after the pushes for the same reason.
            ORDER BY (st.claim_expires_at IS NOT NULL) ASC,
                     (st.task_type = 'retract' AND st.redrive_count > 0) ASC,
                     st.priority DESC, st.created_at ASC
            LIMIT LEAST(
                $2,
                GREATEST(
                    $3 - (
                        SELECT COUNT(*)
                        FROM sync_tasks
                        WHERE peer_instance_id = $1
                          AND status = 'in_progress'
                          AND claim_token IS NOT NULL
                          AND claim_expires_at > NOW()
                    ),
                    0
                )
            )
            FOR UPDATE OF st SKIP LOCKED
        ),
        claimed AS (
            UPDATE sync_tasks st
            SET status = 'in_progress',
                started_at = NOW(),
                claimed_by = $5,
                claim_token = gen_random_uuid(),
                claim_expires_at = NOW() + make_interval(secs => $6)
            FROM candidate
            WHERE st.id = candidate.id
            RETURNING st.*
        )
        SELECT
            c.id,
            c.peer_instance_id,
            c.artifact_id,
            c.priority,
            -- #5624: a delete whose artifact row is gone is addressed by the
            -- repository key and path it carries; nothing else is read.
            COALESCE(a.storage_key, '') AS storage_key,
            COALESCE(a.size_bytes, 0) AS artifact_size,
            COALESCE(a.name, '') AS artifact_name,
            a.version AS artifact_version,
            COALESCE(c.target_path, a.path) AS artifact_path,
            am.format AS artifact_metadata_format,
            -- #4424: a pacman file list lives in pacman_file_lists; the
            -- payload carries it inside the document, where a peer of any
            -- version finds it (a current one moves it back out).
            CASE
                WHEN am.format = 'pacman' AND fl.files IS NOT NULL
                    THEN am.metadata || jsonb_build_object('files', to_jsonb(fl.files))
                ELSE am.metadata
            END AS artifact_metadata,
            am.properties AS artifact_metadata_properties,
            CASE
                WHEN p.version = a.version THEN p.description
                ELSE NULL
            END AS package_description,
            CASE
                WHEN p.version = a.version THEN p.metadata
                ELSE NULL
            END AS package_metadata,
            COALESCE(c.target_repository_key, r.key) AS repository_key,
            COALESCE(r.id, c.target_repository_id) AS repository_id,
            COALESCE(r.storage_backend, '') AS repository_storage_backend,
            COALESCE(r.storage_path, '') AS repository_storage_path,
            COALESCE(a.content_type, '') AS content_type,
            COALESCE(a.checksum_sha256, '') AS checksum_sha256,
            -- #6527: the source's indexing time, kept by the receiving peer
            -- (index_time::REPLICATED_INDEXED_AT_SQL).
            CASE WHEN a.index_pending THEN NULL
                 ELSE COALESCE(a.indexed_at, a.created_at) END AS artifact_indexed_at,
            COALESCE(a.index_pending, false) AS artifact_index_pending,
            c.task_type,
            prs.replication_filter,
            c.retry_count,
            GREATEST(c.max_retries, $4)::INT AS max_retries,
            c.claim_token,
            c.claimed_by,
            c.claim_expires_at
        FROM claimed c
        LEFT JOIN artifacts a ON a.id = c.artifact_id
        LEFT JOIN repositories r ON r.id = a.repository_id
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        LEFT JOIN pacman_file_lists fl ON fl.artifact_id = a.id
        LEFT JOIN packages p
            ON p.repository_id = r.id
           AND p.name = a.name
        LEFT JOIN peer_repo_subscriptions prs
            ON prs.peer_instance_id = c.peer_instance_id
           AND prs.repository_id = r.id
        ORDER BY c.priority DESC, c.created_at ASC
        "#,
    ))
    .bind(peer_id)
    .bind(available_slots)
    .bind(concurrent_limit)
    .bind(max_retries)
    .bind(claimed_by)
    .bind(claim_ttl_secs)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| format!("Failed to claim tasks for peer {peer_id}: {e}"))?;

    tx.commit()
        .await
        .map_err(|e| format!("Failed to commit claim for peer {peer_id}: {e}"))?;

    rows.into_iter()
        .map(|row| {
            let task =
                TaskRow::from_row(&row).map_err(|e| format!("Failed to decode task row: {e}"))?;
            let claim_token: Uuid = row
                .try_get("claim_token")
                .map_err(|e| format!("Failed to decode claim_token: {e}"))?;
            let claimed_by: String = row
                .try_get("claimed_by")
                .map_err(|e| format!("Failed to decode claimed_by: {e}"))?;
            let claim_expires_at: chrono::DateTime<Utc> = row
                .try_get("claim_expires_at")
                .map_err(|e| format!("Failed to decode claim_expires_at: {e}"))?;
            Ok(Claimed::from_claim_row(
                task,
                claim_token,
                claimed_by,
                claim_expires_at,
            ))
        })
        .collect()
}

/// Reset expired `in_progress` claims to `pending` so tasks abandoned by a
/// crashed replica become retryable, and walk back the per-peer
/// `active_transfers` counter the dead owner never decremented.
///
/// The counter compensation is best-effort bookkeeping (an owner that died
/// between claiming and incrementing walks the counter toward zero, which the
/// `GREATEST(..., 0)` clamp absorbs); correctness against double execution
/// rests on the claim token, not the counter.
async fn recover_expired_sync_task_claims(db: &PgPool) -> Result<u64, String> {
    let result = sqlx::query(
        r#"
        WITH recovered AS (
            UPDATE sync_tasks
            SET status = 'pending',
                started_at = NULL,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE status = 'in_progress'
              AND (
                  claim_token IS NULL
                  OR claimed_by IS NULL
                  OR claim_expires_at IS NULL
                  OR claim_expires_at <= NOW()
              )
            RETURNING peer_instance_id
        ),
        counts AS (
            SELECT peer_instance_id, COUNT(*)::INT AS n
            FROM recovered
            GROUP BY peer_instance_id
        )
        UPDATE peer_instances p
        SET active_transfers = GREATEST(p.active_transfers - counts.n, 0),
            updated_at = NOW()
        FROM counts
        WHERE p.id = counts.peer_instance_id
        RETURNING counts.n
        "#,
    )
    .fetch_all(db)
    .await
    .map_err(|e| format!("Failed to recover expired sync task claims: {e}"))?;

    use sqlx::Row;
    let recovered: i64 = result
        .iter()
        .map(|row| row.try_get::<i32, _>("n").unwrap_or(0) as i64)
        .sum();
    Ok(recovered.max(0) as u64)
}

const RENEW_SYNC_TASK_CLAIM: &str = r#"
    UPDATE sync_tasks
    SET claim_expires_at = NOW() + make_interval(secs => $3)
    WHERE id = $1 AND status = 'in_progress' AND claim_token = $2
"#;

/// Extend the claim right before the request that changes what the peer
/// serves, and refuse to send it when the claim is no longer held. Reading the
/// artifact from storage has no time limit, so a claim can expire before
/// anything is sent; the task then belongs to another worker, and a delete it
/// was ordered with may already have been delivered. The renewed claim outlives
/// the request as long as `SYNC_TASK_CLAIM_TTL_SECS` (30 minutes by default)
/// stays above the client's request timeout (5 minutes).
async fn confirm_claim_before_send(db: &PgPool, task: &Claimed<TaskRow>) -> Result<(), String> {
    match crate::services::cluster_work::renew_row_claim(
        db,
        RENEW_SYNC_TASK_CLAIM,
        task.id,
        task.claim_token(),
        sync_task_claim_ttl_secs() as f64,
    )
    .await
    {
        Ok(true) => Ok(()),
        // Recovery already gave the transfer slot back.
        Ok(false) => Err(format!(
            "Lost the claim on sync task {} before sending it",
            task.id
        )),
        Err(e) => {
            release_claim_uncharged(db, task).await;
            Err(format!(
                "Could not confirm the claim on sync task {}: {e}",
                task.id
            ))
        }
    }
}

/// Chunked transfers extend the claim after each uploaded chunk. The
/// token-guarded finalizer handles a lost claim on that path.
async fn extend_sync_task_claim(db: &PgPool, task: &Claimed<TaskRow>, claim_ttl_secs: f64) {
    let _ = crate::services::cluster_work::renew_row_claim(
        db,
        RENEW_SYNC_TASK_CLAIM,
        task.id,
        task.claim_token(),
        claim_ttl_secs,
    )
    .await;
}

// ── Core logic ──────────────────────────────────────────────────────────────

/// Process all eligible peers and their pending sync tasks.
async fn process_pending_tasks(
    db: &PgPool,
    client: &reqwest::Client,
    oci_client: &reqwest::Client,
    storage_registry: Arc<StorageRegistry>,
    retry_policy: SyncRetryPolicy,
) -> Result<(), String> {
    // Reset in_progress tasks whose claim lapsed (owner crashed or lost its
    // DB connection mid-transfer) so they become claimable again.
    match recover_expired_sync_task_claims(db).await {
        Ok(0) => {}
        Ok(n) => tracing::info!("Recovered {} sync task(s) with expired claims", n),
        Err(e) => tracing::warn!("{e}"),
    }

    // The worker does not wait for the transfers it spawns.
    dispatch_pending_tasks(db, client, oci_client, storage_registry, retry_policy, None)
        .await
        .map(|_transfers| ())
}

/// Claim and spawn the due transfers of every eligible peer. `only_peer`
/// limits the pass to one peer (tests on the shared database). Returns the
/// handles of the spawned transfers.
async fn dispatch_pending_tasks(
    db: &PgPool,
    client: &reqwest::Client,
    oci_client: &reqwest::Client,
    storage_registry: Arc<StorageRegistry>,
    retry_policy: SyncRetryPolicy,
    only_peer: Option<Uuid>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let mut transfers = Vec::new();

    // Fetch non-local peers that are online or syncing and not in backoff.
    let peers: Vec<PeerRow> = sqlx::query_as(
        r#"
        SELECT
            id, name, endpoint_url, api_key,
            sync_window_start, sync_window_end, sync_window_timezone,
            concurrent_transfers_limit, active_transfers
        FROM peer_instances
        WHERE is_local = false
          AND status IN ('online', 'syncing')
          AND (backoff_until IS NULL OR backoff_until <= NOW())
          AND ($1::UUID IS NULL OR id = $1)
        "#,
    )
    .bind(only_peer)
    .fetch_all(db)
    .await
    .map_err(|e| format!("Failed to fetch peers: {e}"))?;

    if peers.is_empty() {
        return Ok(transfers);
    }

    // Reset retriable failed tasks for peers that have recovered (backoff expired).
    // This runs once per tick for all recovered peers in a single query.
    let retried = rearm_retriable_failed_tasks(db, retry_policy.max_retries, only_peer).await?;
    if retried > 0 {
        tracing::info!(
            "Reset {} failed sync task(s) for retry after peer recovery",
            retried
        );
    }
    let redriven = redrive_exhausted_failed_tasks(db, only_peer).await?;
    if redriven > 0 {
        metrics::counter!("ak_sync_task_redrives_total").increment(redriven);
        tracing::info!(
            "Re-armed {} sync task(s) that a reachable peer refused until their attempts \
             ran out (#6457)",
            redriven
        );
    }

    let now = Utc::now();

    for peer in &peers {
        // ── Sync window check ───────────────────────────────────────────
        if let (Some(start), Some(end)) = (peer.sync_window_start, peer.sync_window_end) {
            let tz_name = peer.sync_window_timezone.as_deref().unwrap_or("UTC");
            let utc_offset_secs = parse_utc_offset_secs(tz_name);
            let peer_now_secs =
                (now.num_seconds_from_midnight() as i64 + utc_offset_secs).rem_euclid(86400);
            let peer_time = NaiveTime::from_num_seconds_from_midnight_opt(peer_now_secs as u32, 0)
                .unwrap_or(NaiveTime::from_hms_opt(0, 0, 0).unwrap());

            if !is_within_sync_window(start, end, peer_time) {
                tracing::debug!(
                    "Peer '{}' outside sync window ({} - {}), skipping",
                    peer.name,
                    start,
                    end
                );
                continue;
            }
        }

        // ── Concurrency check ───────────────────────────────────────────
        let available_slots =
            compute_available_slots(peer.concurrent_transfers_limit, peer.active_transfers);
        if available_slots <= 0 {
            tracing::debug!(
                "Peer '{}' at concurrency limit ({}/{}), skipping",
                peer.name,
                peer.active_transfers,
                peer.concurrent_transfers_limit.unwrap_or(5)
            );
            continue;
        }

        // #5921: a draining process claims no new transfers.
        if crate::services::shutdown_drain::is_draining() {
            tracing::debug!("draining for shutdown; not claiming sync tasks");
            break;
        }

        // ── Claim pending tasks (RowClaimedQueue) ───────────────────────
        // Claiming (not just selecting) is what stops a second replica from
        // executing the same task in this window; the in-statement live-claim
        // count additionally stops N replicas from collectively oversubscribing
        // the peer through the stale `active_transfers` snapshot above.
        let tasks = claim_pending_sync_tasks(
            db,
            peer.id,
            available_slots as i64,
            peer.concurrent_transfers_limit.unwrap_or(5) as i64,
            retry_policy.max_retries,
            WorkerIdentity::for_process().as_str(),
            sync_task_claim_ttl_secs() as f64,
        )
        .await
        .map_err(|e| format!("Failed to claim tasks for peer '{}': {e}", peer.name))?;

        if tasks.is_empty() {
            continue;
        }

        tracing::info!(
            "Dispatching {} sync task(s) to peer '{}'",
            tasks.len(),
            peer.name
        );

        // Spawn each transfer concurrently, skipping filtered artifacts.
        for task in tasks {
            // Build an identifier combining name + version for filter matching.
            let identifier = match &task.artifact_version {
                Some(v) if !v.is_empty() => format!("{}:{}", task.artifact_name, v),
                _ => task.artifact_name.clone(),
            };
            // A retraction is for a peer that has the artifact, whatever the
            // subscription's filter says today.
            if task.task_type != RETRACT_TASK
                && !matches_replication_filter(&identifier, task.replication_filter.as_ref())
            {
                tracing::debug!(
                    "Artifact '{}' filtered out by replication filter for peer '{}', marking completed",
                    identifier,
                    peer.name
                );
                let _ = sqlx::query(
                    "UPDATE sync_tasks \
                     SET status = 'completed', completed_at = NOW(), \
                         redrive_count = 0, redrive_after = NULL, \
                         claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
                     WHERE id = $1 AND status = 'in_progress' AND claim_token = $2",
                )
                .bind(task.id)
                .bind(task.claim_token())
                .execute(db)
                .await;
                continue;
            }

            // The claim skips artifacts whose status refuses a download. The
            // rest of the download gate (the repository's scan policy, and for
            // an OCI manifest every tag of the same digest) is decided here,
            // on the state at the moment of sending.
            if push_is_withheld(db, &task).await {
                defer_pending_push(db, &task).await;
                continue;
            }

            // A task is addressed to its own peer. Which other peers hold
            // chunks of the artifact (`PeerService::get_scored_peers_for_artifact`)
            // helps to choose a source to download from, never a destination.
            let peer_endpoint = peer.endpoint_url.clone();
            let peer_api_key = peer.api_key.clone();

            let db = db.clone();
            let client = client.clone();
            let oci_client = oci_client.clone();
            let peer_name = peer.name.clone();
            let storage_registry = storage_registry.clone();

            transfers.push(tokio::spawn(async move {
                if let Err(e) = execute_transfer(
                    &db,
                    &client,
                    &oci_client,
                    storage_registry,
                    &task,
                    &peer_endpoint,
                    &peer_api_key,
                    retry_policy,
                )
                .await
                {
                    tracing::error!(
                        "Transfer failed for task {} to peer '{}': {e}",
                        task.id,
                        peer_name
                    );
                }
            }));
        }
    }

    Ok(transfers)
}

/// Flip `failed` tasks that still have attempts left back to `pending` for
/// every peer that is online or syncing and out of backoff, when their
/// artifact is live (or, for an orphaned delete, its address is kept).
/// `only_peer` limits it to one peer (tests on the shared database).
async fn rearm_retriable_failed_tasks(
    db: &PgPool,
    max_retries: i32,
    only_peer: Option<Uuid>,
) -> Result<u64, String> {
    sqlx::query(
        r#"
        UPDATE sync_tasks
        SET status = 'pending', error_message = NULL, started_at = NULL, completed_at = NULL,
            claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL
        WHERE status = 'failed'
          AND retry_count < GREATEST(max_retries, $1)
          AND (
              EXISTS (
                  SELECT 1
                  FROM artifacts a
                  WHERE a.id = sync_tasks.artifact_id
                    AND (sync_tasks.task_type = 'delete' OR a.is_deleted = false)
              )
              -- #5624: a delete that outlived its artifact row.
              OR (
                  sync_tasks.task_type = 'delete'
                  AND sync_tasks.artifact_id IS NULL
                  AND sync_tasks.target_path IS NOT NULL
              )
          )
          AND ($2::UUID IS NULL OR peer_instance_id = $2)
          AND peer_instance_id = ANY(
              SELECT id FROM peer_instances
              WHERE is_local = false
                AND status IN ('online', 'syncing')
                AND (backoff_until IS NULL OR backoff_until <= NOW())
          )
        "#,
    )
    .bind(max_retries)
    .bind(only_peer)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| format!("Failed to reset retriable tasks: {e}"))
}

/// Re-arm `failed` tasks whose re-drive is due (#6457): a peer answered every
/// attempt with an error that was not an item rejection (a 5xx, an auth
/// failure, a timeout after the request was sent) until the retry budget was
/// spent. Each gets a fresh budget once `redrive_after` has passed, for a
/// peer that is online or syncing and out of backoff: a push while its
/// artifact is live, a delete only while its path is still gone here and no
/// push of that path to the peer has completed since the delete was queued
/// (an exhausted delete no longer orders later pushes, so re-driving it
/// after a re-publish would remove the live copy). `redrive_count` is kept,
/// so the next exhaustion waits twice as long (up to
/// `SYNC_TASK_REDRIVE_MAX_SECS`); a delivery resets it. One conditional
/// UPDATE, so concurrent replicas re-arm a task at most once.
async fn redrive_exhausted_failed_tasks(
    db: &PgPool,
    only_peer: Option<Uuid>,
) -> Result<u64, String> {
    sqlx::query(
        r#"
        UPDATE sync_tasks
        SET status = 'pending', retry_count = 0, redrive_after = NULL,
            redrive_count = redrive_count + 1,
            error_message = NULL, started_at = NULL, completed_at = NULL,
            claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL
        WHERE status = 'failed'
          AND redrive_after IS NOT NULL
          AND redrive_after <= NOW()
          AND (
              (
                  sync_tasks.task_type <> 'delete'
                  AND EXISTS (
                      SELECT 1
                      FROM artifacts a
                      WHERE a.id = sync_tasks.artifact_id
                        AND a.is_deleted = false
                  )
              )
              -- A delete is re-driven only while what it removes is still
              -- gone here. Unlike a retriable one, an exhausted delete does
              -- not hold back a later push of the same path, so re-driving it
              -- after the path was re-published and pushed would remove the
              -- live artifact from the peer with nothing left to re-push it.
              OR (
                  sync_tasks.task_type = 'delete'
                  AND sync_tasks.target_path IS NOT NULL
                  AND (
                      sync_tasks.artifact_id IS NULL
                      OR EXISTS (
                          SELECT 1
                          FROM artifacts a
                          WHERE a.id = sync_tasks.artifact_id
                            AND a.is_deleted = true
                      )
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM artifacts live
                      JOIN repositories lr ON lr.id = live.repository_id
                      WHERE live.is_deleted = false
                        AND lr.key = sync_tasks.target_repository_key
                        AND live.path = sync_tasks.target_path
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM sync_tasks pushed
                      JOIN artifacts pa ON pa.id = pushed.artifact_id
                      JOIN repositories pr ON pr.id = pa.repository_id
                      WHERE pushed.peer_instance_id = sync_tasks.peer_instance_id
                        AND pushed.task_type = 'push'
                        AND pushed.status = 'completed'
                        AND pushed.completed_at > sync_tasks.created_at
                        AND pr.key = sync_tasks.target_repository_key
                        AND pa.path = sync_tasks.target_path
                  )
              )
          )
          AND ($1::UUID IS NULL OR peer_instance_id = $1)
          AND peer_instance_id = ANY(
              SELECT id FROM peer_instances
              WHERE is_local = false
                AND status IN ('online', 'syncing')
                AND (backoff_until IS NULL OR backoff_until <= NOW())
          )
        "#,
    )
    .bind(only_peer)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| format!("Failed to re-drive exhausted tasks: {e}"))
}

/// Default of `SYNC_TASK_REDRIVE_BASE_SECS`: the wait before the first
/// re-drive of a task a reachable peer refused until its attempts ran out
/// (#6457). Each later re-drive of the same task waits twice as long.
pub(crate) const DEFAULT_SYNC_TASK_REDRIVE_BASE_SECS: u64 = 3_600;

/// Default of `SYNC_TASK_REDRIVE_MAX_SECS`: the longest wait between
/// re-drives of one task (#6457).
pub(crate) const DEFAULT_SYNC_TASK_REDRIVE_MAX_SECS: u64 = 86_400;

/// Ceiling for both re-drive settings: 30 days. A larger value would leave a
/// refused task waiting longer than anyone watches for it, and keeps the
/// interval arithmetic well inside PostgreSQL's range.
pub(crate) const SYNC_TASK_REDRIVE_CEILING_SECS: u64 = 30 * 86_400;

/// `SYNC_TASK_REDRIVE_BASE_SECS`, clamped to 60 s ..= 30 days.
pub(crate) fn sync_task_redrive_base_secs() -> u64 {
    env_u64_min(
        "SYNC_TASK_REDRIVE_BASE_SECS",
        DEFAULT_SYNC_TASK_REDRIVE_BASE_SECS,
        60,
    )
    .min(SYNC_TASK_REDRIVE_CEILING_SECS)
}

/// `SYNC_TASK_REDRIVE_MAX_SECS`, clamped to the base ..= 30 days.
pub(crate) fn sync_task_redrive_max_secs() -> u64 {
    env_u64_min(
        "SYNC_TASK_REDRIVE_MAX_SECS",
        DEFAULT_SYNC_TASK_REDRIVE_MAX_SECS,
        sync_task_redrive_base_secs(),
    )
    .min(SYNC_TASK_REDRIVE_CEILING_SECS)
}

/// Whether this instance would itself refuse to serve the artifact a push
/// carries (GHSA-rphp-f8hv-jhq3). A verdict does not travel with the bytes, so
/// a peer that received them would serve what the source withholds.
///
/// This is the download gate a client's request goes through: the quarantine
/// status, the repository's scan policy (an unscanned or failed scan, a
/// severity over the threshold), for an OCI manifest every row of the same
/// digest, and for an OCI index every child manifest the push would carry. A
/// gate that cannot be evaluated withholds the push too. A delete and a
/// retraction are never withheld.
async fn push_is_withheld(db: &PgPool, task: &TaskRow) -> bool {
    if task.task_type == "delete" || task.task_type == RETRACT_TASK {
        return false;
    }
    let Some(artifact_id) = task.artifact_id else {
        return false;
    };
    let gate = match crate::services::oci_manifests::enforce_path_download_gate(
        db,
        artifact_id,
        &task.artifact_path,
    )
    .await
    {
        // An index push carries its child manifests and their layers too.
        Ok(()) if is_oci_manifest_task(task) => oci_children_download_gate(db, task).await,
        other => other,
    };
    match gate {
        Ok(()) => false,
        Err(e) => {
            tracing::debug!(
                task_id = %task.id,
                %artifact_id,
                reason = %e,
                "Not pushing an artifact this instance does not serve; it will be looked at again"
            );
            true
        }
    }
}

/// The download gate of every manifest an OCI index push would carry besides
/// its own: the transfer plan ([`build_oci_transfer_plan`]) sends each child
/// manifest of the index with its blobs, so a child this instance refuses by
/// digest must hold the whole push back. Children are read from
/// `oci_manifest_refs`, to the depth the plan walks, and gated on every row
/// [`alias_rows`] reads for their digests, so a child whose held tag was deleted
/// is still refused (GHSA-x3pm-8w29-7whr).
///
/// [`alias_rows`]: crate::services::oci_manifests::alias_rows
async fn oci_children_download_gate(db: &PgPool, task: &TaskRow) -> crate::error::Result<()> {
    let Some(repo_id) = task.repository_id else {
        return Ok(());
    };
    let children: Vec<String> = sqlx::query_scalar(
        r#"
        WITH RECURSIVE kids(digest, depth) AS (
            SELECT child_digest, 1 FROM oci_manifest_refs
             WHERE repository_id = $1 AND parent_digest = $2
            UNION
            SELECT r.child_digest, k.depth + 1
              FROM oci_manifest_refs r
              JOIN kids k ON r.parent_digest = k.digest
             WHERE r.repository_id = $1 AND k.depth < 8
        )
        SELECT DISTINCT digest FROM kids
        "#,
    )
    .bind(repo_id)
    .bind(format!("sha256:{}", task.checksum_sha256.trim()))
    .fetch_all(db)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    let digests: Vec<&str> = children.iter().map(String::as_str).collect();
    let rows = crate::services::oci_manifests::alias_rows(db, repo_id, &digests)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    let gate: Vec<_> = rows
        .iter()
        .map(crate::services::oci_manifests::AliasRow::gate_row)
        .collect();
    crate::services::quarantine_service::enforce_download_gate_rows(db, &gate)
        .await
        .map_err(|(_, e)| e)
}

/// Execute a single claimed sync task (push, delete or retraction) to a
/// remote peer.
///
/// Takes [`Claimed<TaskRow>`], not a bare row: the caller must have won the
/// atomic claim (which already flipped the task `in_progress`), and every
/// finalizer below re-asserts the claim token before writing.
#[allow(clippy::too_many_arguments)]
async fn execute_transfer(
    db: &PgPool,
    client: &reqwest::Client,
    oci_client: &reqwest::Client,
    storage_registry: Arc<StorageRegistry>,
    task: &Claimed<TaskRow>,
    peer_endpoint: &str,
    peer_api_key: &str,
    retry_policy: SyncRetryPolicy,
) -> Result<(), String> {
    // #6527: a hosted conda package the source never listed is dated here,
    // by the same rule an index build uses, before it is pushed, so the peer
    // keeps the source's time. One still refused waits.
    let dated;
    let task: &Claimed<TaskRow> = if task.task_type != "delete"
        && task.task_type != RETRACT_TASK
        && task.artifact_index_pending
    {
        match date_pending_for_push(db, task).await {
            Some(at) => {
                dated = Claimed::from_claim_row(
                    TaskRow {
                        artifact_indexed_at: Some(at),
                        artifact_index_pending: false,
                        ..(**task).clone()
                    },
                    task.claim_token(),
                    task.claimed_by().to_string(),
                    task.claim_expires_at(),
                );
                &dated
            }
            None => {
                defer_pending_push(db, task).await;
                return Ok(());
            }
        }
    } else {
        task
    };

    // 1. Increment active_transfers (the claim already marked the task
    //    in_progress and stamped the claim columns).
    sqlx::query(
        r#"
        UPDATE peer_instances
        SET active_transfers = active_transfers + 1, updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(task.peer_instance_id)
    .execute(db)
    .await
    .map_err(|e| format!("Failed to increment active_transfers: {e}"))?;

    if task.task_type == "delete" {
        return execute_delete(db, client, task, peer_endpoint, peer_api_key, retry_policy).await;
    }
    if task.task_type == RETRACT_TASK {
        return execute_retract(db, client, task, peer_endpoint, peer_api_key, retry_policy).await;
    }

    // #4790: an OCI/Docker manifest task cannot be replicated as a single
    // artifact PUT — the manifest's config and layer blobs live in `oci_blobs`,
    // not `artifacts`, so a peer that received only the manifest bytes would
    // serve an image whose blobs 404. Transfer the manifest together with its
    // blob closure (config + layers, and child manifests for an index) through
    // the blob-aware receive path, blobs first and the manifest last.
    if is_oci_manifest_task(task) {
        // Healthy OCI requests can now span multiple claim TTLs. Stop the
        // transfer if this worker can no longer renew its claim.
        let (_renewal, lost) = crate::services::cluster_work::spawn_row_claim_renewal(
            db.clone(),
            format!("OCI replication task {}", task.id),
            RENEW_SYNC_TASK_CLAIM,
            task.id,
            task.claim_token(),
            sync_task_claim_ttl_secs() as f64,
        );
        return tokio::select! {
            biased;
            _ = lost.cancelled() => Err(format!("Lost claim on OCI replication task {}", task.id)),
            result = execute_oci_transfer(
                db, oci_client, &storage_registry, task, peer_endpoint, peer_api_key, retry_policy,
            ) => result,
        };
    }

    // #4916: a protobuf `_labels` row written before #4889 is an empty pointer
    // with no stored document. Rebuild it from the label map in its metadata
    // before deciding how to transfer it, otherwise the peer receives zero
    // bytes (or nothing) and the initial sync fails.
    let mut repaired_task: Option<Claimed<TaskRow>> = None;
    if let Some(repaired) = repair_legacy_protobuf_label_index(db, &storage_registry, task).await {
        repaired_task = Some(Claimed::from_claim_row(
            repaired,
            task.claim_token(),
            task.claimed_by().to_string(),
            task.claim_expires_at(),
        ));
    }
    // #4921: a protobuf commit row written before the fix carries the commit
    // digest in `checksum_sha256`, which the peer would reject as a checksum
    // mismatch. Repair it from the stored bytes and push the real sha256.
    if repaired_task.is_none() {
        if let Some(checksum) =
            repair_legacy_protobuf_commit_checksum(db, &storage_registry, task).await
        {
            repaired_task = Some(Claimed::from_claim_row(
                TaskRow {
                    checksum_sha256: checksum,
                    ..(**task).clone()
                },
                task.claim_token(),
                task.claimed_by().to_string(),
                task.claim_expires_at(),
            ));
        }
    }
    let task = repaired_task.as_ref().unwrap_or(task);

    // Push flow: decide between single-request upload and chunked transfer
    // based on the artifact size or the need to preserve metadata.
    let threshold = chunked_threshold_bytes();
    if should_use_chunked_transfer_for_task(task, threshold) {
        return execute_chunked_transfer(
            db,
            client,
            &storage_registry,
            task,
            peer_endpoint,
            peer_api_key,
            retry_policy,
        )
        .await;
    }

    // Fast path for small artifacts: read entire file and PUT it to the same
    // artifact path on the remote peer. POST /artifacts is the multipart upload
    // endpoint.

    // 2. Read the artifact bytes from local storage.
    let file_bytes = match read_artifact_from_storage(&storage_registry, task).await {
        Ok(bytes) => bytes,
        Err(e) => {
            handle_transfer_failure(db, task, &format!("Storage read error: {e}"), retry_policy)
                .await;
            return Err(format!("Storage read error: {e}"));
        }
    };

    let bytes_len = file_bytes.len() as i64;

    confirm_claim_before_send(db, task).await?;

    // 3. PUT the artifact to the remote peer.
    let url = build_transfer_url_for_task(peer_endpoint, task);

    let request = replication_put_headers(task, peer_api_key)
        .into_iter()
        .fold(client.put(&url), |req, (name, value)| {
            req.header(name, value)
        });
    let result = request.body(file_bytes).send().await;

    match result {
        Ok(response) if response.status().is_success() => {
            // 4a. Success path.
            handle_transfer_success(db, task, bytes_len).await;
            tracing::info!(
                "Synced artifact '{}' ({} bytes) to peer (task {})",
                task.artifact_name,
                bytes_len,
                task.id
            );
            Ok(())
        }
        Ok(response) => {
            let status = response.status();
            if let Some(msg) = peer_redirect_failure(&url, status, response.headers()) {
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
            let body = response
                .text()
                .await
                .unwrap_or_else(|_| unreadable_response_body());
            if peer_already_holds_pushed_bytes(
                client,
                peer_endpoint,
                peer_api_key,
                task,
                status.as_u16(),
                &body,
            )
            .await
            {
                handle_transfer_success(db, task, 0).await;
                return Ok(());
            }
            let msg = format_peer_response_failure("Remote peer returned", status.as_u16(), &body);
            let scope = failure_scope_for_peer_response(status.as_u16(), &body);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
        Err(e) => {
            let msg = format!("HTTP request failed: {e}");
            let scope = failure_scope_for_send_error(&e);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
    }
}

/// True when a 409 "already exists and is immutable" answer to a push means
/// the push is already applied: the peer holds the artifact at this path
/// with exactly the bytes being pushed (#5627).
///
/// That is what a re-armed push looks like when a restore cancelled a queued
/// delete the peer never applied (#5505): the peer still has the artifact,
/// refuses the overwrite of its immutable version, and the push would end a
/// permanently failed task for content the peer already serves correctly.
/// The 409 does not say what the peer stores, so this asks it for the
/// artifact's metadata (`GET /api/v1/repositories/{key}/artifacts/{path}`,
/// which every peer version serves) and compares its `checksum_sha256` with
/// the pushed one. Anything else — another status or body, a lookup that
/// fails, a different digest, a task with no checksum — is not applied, and
/// the caller keeps the failure.
async fn peer_already_holds_pushed_bytes(
    client: &reqwest::Client,
    peer_endpoint: &str,
    peer_api_key: &str,
    task: &TaskRow,
    status: u16,
    body: &str,
) -> bool {
    if status != 409
        || !body
            .to_ascii_lowercase()
            .contains("already exists and is immutable")
        || task.checksum_sha256.trim().is_empty()
    {
        return false;
    }
    let url = build_transfer_url(peer_endpoint, &task.repository_key, &task.artifact_path);
    let response = match client
        .get(&url)
        .header("Authorization", format!("Bearer {}", peer_api_key))
        .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response,
        _ => return false,
    };
    let held = match response.json::<serde_json::Value>().await {
        Ok(metadata) => metadata
            .get("checksum_sha256")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        Err(_) => None,
    };
    let applied = held.is_some_and(|held| {
        held.trim()
            .eq_ignore_ascii_case(task.checksum_sha256.trim())
    });
    if applied {
        tracing::info!(
            "Peer already holds artifact '{}' with the pushed sha256; sync task {} is \
             already applied",
            task.artifact_path,
            task.id
        );
    }
    applied
}

// ---------------------------------------------------------------------------
// OCI/Docker manifest replication (#4790)
// ---------------------------------------------------------------------------

/// Prefix of every final, content-addressed OCI blob key (mirrors
/// `oci_v2::OCI_BLOB_KEY_PREFIX`).
const OCI_BLOB_KEY_PREFIX: &str = "oci-blobs/";
/// Prefix of every OCI manifest storage key (mirrors
/// `oci_v2::manifest_storage_key`).
const OCI_MANIFEST_KEY_PREFIX: &str = "oci-manifests/";

/// True when a claimed push task is an OCI/Docker manifest rather than a plain
/// artifact. The OCI push path writes `artifacts.path =
/// v2/<image>/manifests/<reference>` (see `upsert_manifest_artifact`), which is
/// the marker the artifact-driven worker keys on.
fn is_oci_manifest_task(task: &TaskRow) -> bool {
    task.task_type != "delete" && parse_oci_manifest_path(&task.artifact_path).is_some()
}

/// Parse `v2/<image>/manifests/<reference>` into `(image, reference)`.
fn parse_oci_manifest_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("v2/")?;
    let (image, reference) = rest.split_once("/manifests/")?;
    if image.is_empty() || reference.is_empty() {
        return None;
    }
    Some((image, reference))
}

/// One content object to transfer for an OCI manifest task: a blob, or a
/// manifest (the image's own, a child of an index, or the index itself).
#[derive(Clone)]
pub(crate) struct OciTransferItem {
    /// `true` for a manifest (sent to the manifest route), `false` for a blob.
    pub(crate) is_manifest: bool,
    /// Canonical `sha256:<hex>` digest the receiver verifies bytes against.
    pub(crate) digest: String,
    /// Local storage key the bytes are read from.
    pub(crate) storage_key: String,
    /// Media type; only meaningful for a manifest.
    pub(crate) content_type: String,
}

/// Build the ordered transfer plan for a manifest: every blob BEFORE the
/// manifest that references it, a child manifest before its index, and the
/// top-level manifest LAST.
///
/// The closure is read from the OCI tables (`manifest_blob_refs` for an image's
/// config/layers, `oci_manifest_refs` for an index's children), so the plan is
/// exactly what a native push recorded. Bounded by `MAX_DEPTH` against a
/// pathological self-referential index; a cycle is impossible on the
/// content-addressed write path but the guard keeps the walk cheap and total.
pub(crate) async fn build_oci_transfer_plan(
    db: &PgPool,
    repo_id: Uuid,
    top: &OciTransferItem,
) -> Result<Vec<OciTransferItem>, String> {
    const MAX_DEPTH: usize = 8;
    let mut plan: Vec<OciTransferItem> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Walk a manifest: enqueue its blobs, then each index child's closure and
    // bytes (child manifest committed after its own blobs), then the child.
    // The top-level manifest is pushed by the caller AFTER the walk.
    fn walk<'a>(
        db: &'a PgPool,
        repo_id: Uuid,
        item: OciTransferItem,
        depth: usize,
        plan: &'a mut Vec<OciTransferItem>,
        seen: &'a mut std::collections::HashSet<String>,
    ) -> futures::future::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if depth > MAX_DEPTH || !seen.insert(item.digest.clone()) {
                return Ok(());
            }
            let mut blob_digests: Vec<String> = sqlx::query_scalar(
                "SELECT blob_digest FROM manifest_blob_refs \
                 WHERE repository_id = $1 AND manifest_digest = $2",
            )
            .bind(repo_id)
            .bind(&item.digest)
            .fetch_all(db)
            .await
            .map_err(|e| format!("Failed to read manifest blob refs: {e}"))?;
            blob_digests.sort();
            blob_digests.dedup();
            for blob_digest in blob_digests {
                if seen.insert(blob_digest.clone()) {
                    plan.push(OciTransferItem {
                        is_manifest: false,
                        storage_key: format!("{OCI_BLOB_KEY_PREFIX}{blob_digest}"),
                        digest: blob_digest,
                        content_type: "application/octet-stream".to_string(),
                    });
                }
            }

            let mut children: Vec<String> = sqlx::query_scalar(
                "SELECT child_digest FROM oci_manifest_refs \
                 WHERE repository_id = $1 AND parent_digest = $2",
            )
            .bind(repo_id)
            .bind(&item.digest)
            .fetch_all(db)
            .await
            .map_err(|e| format!("Failed to read index child refs: {e}"))?;
            children.sort();
            children.dedup();
            for child_digest in children {
                if seen.contains(&child_digest) {
                    continue;
                }
                let child_item = OciTransferItem {
                    is_manifest: true,
                    storage_key: format!("{OCI_MANIFEST_KEY_PREFIX}{child_digest}"),
                    digest: child_digest.clone(),
                    content_type: child_manifest_content_type(db, repo_id, &child_digest)
                        .await
                        .unwrap_or_else(|| {
                            "application/vnd.oci.image.manifest.v1+json".to_string()
                        }),
                };
                walk(db, repo_id, child_item.clone(), depth + 1, plan, seen).await?;
                // The child manifest is committed only after its own blobs.
                plan.push(child_item);
            }
            Ok(())
        })
    }

    walk(db, repo_id, top.clone(), 0, &mut plan, &mut seen).await?;
    // The top-level manifest LAST, so the peer never has a pullable manifest
    // whose referenced content is absent.
    plan.push(OciTransferItem {
        is_manifest: true,
        digest: top.digest.clone(),
        storage_key: top.storage_key.clone(),
        content_type: top.content_type.clone(),
    });
    Ok(plan)
}

/// The content type recorded for a by-digest child manifest, if any.
async fn child_manifest_content_type(db: &PgPool, repo_id: Uuid, digest: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT manifest_content_type FROM oci_tags \
         WHERE repository_id = $1 AND manifest_digest = $2 LIMIT 1",
    )
    .bind(repo_id)
    .bind(digest)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
}

/// Execute a blob-aware OCI manifest transfer to a remote peer (#4790).
///
/// The manifest's blob closure and any index children go through the peer's
/// replication content routes first; the top-level manifest is committed LAST
/// by the peer, so a partially transferred image never becomes pullable.
async fn execute_oci_transfer(
    db: &PgPool,
    client: &reqwest::Client,
    storage_registry: &StorageRegistry,
    task: &Claimed<TaskRow>,
    peer_endpoint: &str,
    peer_api_key: &str,
    retry_policy: SyncRetryPolicy,
) -> Result<(), String> {
    let (image, reference) = match parse_oci_manifest_path(&task.artifact_path) {
        Some(parts) => parts,
        None => {
            let msg = format!(
                "OCI manifest task has an unparseable path: {}",
                task.artifact_path
            );
            handle_transfer_failure(db, task, &msg, retry_policy).await;
            return Err(msg);
        }
    };
    let manifest_digest = format!(
        "sha256:{}",
        task.checksum_sha256.trim_start_matches("sha256:")
    );
    let storage = match storage_for_task(storage_registry, task) {
        Ok(s) => s,
        Err(e) => {
            handle_transfer_failure(db, task, &e, retry_policy).await;
            return Err(e);
        }
    };
    let top = OciTransferItem {
        is_manifest: true,
        digest: manifest_digest,
        storage_key: task.storage_key.clone(),
        content_type: task.content_type.clone(),
    };
    // A push is only claimed while its artifact row exists, so it always
    // carries the repository id; only an orphaned delete may lack one.
    let repository_id = task.repository_id.unwrap_or_default();
    let plan = match build_oci_transfer_plan(db, repository_id, &top).await {
        Ok(plan) => plan,
        Err(e) => {
            handle_transfer_failure(db, task, &e, retry_policy).await;
            return Err(e);
        }
    };

    let mut total_bytes: i64 = 0;
    for item in &plan {
        // Streamed from storage into the request body (#6637): a layer is
        // never held in memory whole, whatever its size. The receiver checks
        // the bytes against the digest as they arrive.
        // Opening it is bounded as every later step is: the claim is renewed
        // for as long as this push runs, and the delete of the same path waits
        // for the claim.
        let opened = tokio::time::timeout(OCI_TRANSFER_PROGRESS_WINDOW, async {
            storage.get_stream(&item.storage_key).await
        })
        .await
        .map_err(|_| {
            format!(
                "no answer within {}s",
                OCI_TRANSFER_PROGRESS_WINDOW.as_secs()
            )
        })
        .and_then(|opened| opened.map_err(|e| e.to_string()));
        let stream = match opened {
            Ok(stream) => stream,
            Err(e) => {
                let msg = format!(
                    "Storage read error for {} ({}): {e}",
                    item.digest, item.storage_key
                );
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
        };
        let body = OciStreamedBody::new(stream);
        let (url, headers) = if item.is_manifest {
            // Only the top-level manifest carries the client's tag; a child
            // manifest transferred by digest is sent with its digest as the
            // reference, mirroring a native by-digest push (which records a
            // digest-shaped tag) and never letting a child claim the top tag.
            let item_reference = if item.digest == top.digest {
                reference
            } else {
                item.digest.as_str()
            };
            (
                build_oci_manifest_replication_url(
                    peer_endpoint,
                    &task.repository_key,
                    &item.digest,
                ),
                oci_manifest_replication_headers(
                    task,
                    peer_api_key,
                    image,
                    item_reference,
                    &item.content_type,
                ),
            )
        } else {
            (
                build_oci_blob_replication_url(peer_endpoint, &task.repository_key, &item.digest),
                oci_blob_replication_headers(peer_api_key),
            )
        };
        let request = headers
            .into_iter()
            .fold(client.put(&url), |req, (name, value)| {
                req.header(name, value)
            });
        let sent = body.sent_bytes();
        let storage_error = body.storage_error();
        let response = request.body(body.into_body()).send();
        match wait_for_oci_response(response, &sent, OCI_TRANSFER_PROGRESS_WINDOW).await {
            Ok(Ok(response)) if response.status().is_success() => {
                // A success answered while the body was failing here covers
                // bytes the peer never received.
                if let Some(msg) = oci_storage_read_error(item, &storage_error) {
                    handle_transfer_failure(db, task, &msg, retry_policy).await;
                    return Err(msg);
                }
                total_bytes = total_bytes
                    .saturating_add(sent.load(std::sync::atomic::Ordering::Relaxed) as i64);
            }
            Ok(Ok(response)) => {
                let status = response.status();
                // Redirects are not followed (#6724): name one instead of
                // reporting it as an ordinary refusal.
                let redirect = peer_redirect_failure(&url, status, response.headers());
                let body = tokio::time::timeout(OCI_TRANSFER_PROGRESS_WINDOW, response.text())
                    .await
                    .ok()
                    .and_then(std::result::Result::ok)
                    .unwrap_or_else(unreadable_response_body);
                let mut scope = FailureScope::Peer;
                let msg = if let Some(read_error) = oci_storage_read_error(item, &storage_error) {
                    // The peer answered while the body was failing here.
                    read_error
                } else if let Some(redirect) = redirect {
                    redirect
                } else {
                    // A manifest over the peer's size limit or its storage
                    // quota: that is this image's failure, not the peer's.
                    if item.is_manifest && status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
                        scope = failure_scope_for_peer_response(status.as_u16(), &body);
                    }
                    format_peer_response_failure("Remote peer returned", status.as_u16(), &body)
                };
                handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
                return Err(msg);
            }
            Ok(Err(e)) => {
                // A read that failed part-way through the body surfaces as a
                // send error; name it as the storage failure it is.
                if let Some(msg) = oci_storage_read_error(item, &storage_error) {
                    handle_transfer_failure(db, task, &msg, retry_policy).await;
                    return Err(msg);
                }
                let msg = format!("HTTP request failed: {e}");
                let scope = failure_scope_for_send_error(&e);
                handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
                return Err(msg);
            }
            Err(_) => {
                let msg = format!("OCI replication made no progress for {}", item.digest);
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
        }
    }

    handle_transfer_success(db, task, total_bytes).await;
    tracing::info!(
        "Replicated OCI image '{}:{}' ({} objects, {} bytes) to peer (task {})",
        image,
        reference,
        plan.len(),
        total_bytes,
        task.id
    );
    Ok(())
}

/// The failure message for a peer that answered a replication request with
/// a redirect, or `None` for any other status (#6724). The replication
/// client follows no redirects (see [`replication_client_builder`]), so every
/// 3xx lands here instead of being replayed as a bodiless GET.
fn peer_redirect_failure(
    request_url: &str,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Option<String> {
    if !status.is_redirection() {
        return None;
    }
    let location = redirect_location_for_log(
        request_url,
        headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
    );
    Some(format!(
        "Peer endpoint redirects (HTTP {}, Location: {location}); configure the peer's final URL",
        status.as_u16()
    ))
}

/// The HTTP client the sync worker replicates with (#6724): the upstream
/// client (SSRF-checked connector, environment-proxy guard) with redirects
/// switched off. A 301, 302 or 303 would turn a PUT into a bodiless GET,
/// and a target answering that GET with 2xx would count as delivered with
/// nothing uploaded; a 307 or 308 cannot replay a streamed body. A peer is
/// registered with the URL it serves on, so any 3xx is reported instead.
pub(crate) fn replication_client_builder() -> reqwest::ClientBuilder {
    crate::services::http_client::base_client_builder().redirect(reqwest::redirect::Policy::none())
}

/// Longest `Location` kept in a stored failure message.
const MAX_LOGGED_LOCATION_CHARS: usize = 256;

/// A peer's redirect target as it may be stored in `sync_tasks.error_message`
/// (#6719): parsed as a URL with any user:password and query removed (a
/// signed or token-bearing target must not land in the database), capped at
/// 256 characters. A relative target is resolved against `request_url`.
/// `-` when the header is missing; a value that does not parse is reported
/// as unparseable rather than echoed.
fn redirect_location_for_log(request_url: &str, location: Option<&str>) -> String {
    let Some(raw) = location else {
        return "-".to_string();
    };
    let Ok(mut url) = url::Url::parse(request_url).and_then(|base| base.join(raw)) else {
        return "(unparseable)".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.as_str()
        .chars()
        .take(MAX_LOGGED_LOCATION_CHARS)
        .collect()
}

/// The failure message for `item` when its storage stream failed part-way
/// through the request body (#6637), or `None` when it did not.
fn oci_storage_read_error(
    item: &OciTransferItem,
    storage_error: &std::sync::Mutex<Option<String>>,
) -> Option<String> {
    let read_error = storage_error.lock().ok().and_then(|g| g.clone())?;
    Some(format!(
        "Storage read error for {} ({}): {read_error}",
        item.digest, item.storage_key
    ))
}

/// Wait for a response as long as each window sees bytes pulled by the HTTP
/// client. If the socket is blocked, the client eventually stops polling the
/// body and the next window expires. The same limit bounds the response wait
/// after the last bytes have been read.
async fn wait_for_oci_response<F: std::future::Future>(
    response: F,
    sent: &std::sync::atomic::AtomicU64,
    window: Duration,
) -> std::result::Result<F::Output, tokio::time::error::Elapsed> {
    use std::sync::atomic::Ordering;
    tokio::pin!(response);
    let mut previous = sent.load(Ordering::Relaxed);
    loop {
        let result = tokio::time::timeout(window, response.as_mut()).await;
        let current = sent.load(Ordering::Relaxed);
        if result.is_ok() || current == previous {
            return result;
        }
        previous = current;
    }
}

/// A storage stream as an OCI replication request body (#6637), counting the
/// bytes sent and keeping the first storage read error, so a failure
/// part-way through is reported as a storage failure, not a send error.
struct OciStreamedBody {
    stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
    sent: Arc<std::sync::atomic::AtomicU64>,
    storage_error: Arc<std::sync::Mutex<Option<String>>>,
}

impl OciStreamedBody {
    fn new(
        stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
    ) -> Self {
        Self {
            stream,
            sent: Arc::default(),
            storage_error: Arc::default(),
        }
    }

    fn sent_bytes(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.sent.clone()
    }

    fn storage_error(&self) -> Arc<std::sync::Mutex<Option<String>>> {
        self.storage_error.clone()
    }

    fn into_body(self) -> reqwest::Body {
        use futures::StreamExt;
        let Self {
            stream,
            sent,
            storage_error,
        } = self;
        reqwest::Body::wrap_stream(stream.map(move |chunk| match chunk {
            Ok(bytes) => {
                sent.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                Ok(bytes)
            }
            Err(e) => {
                let text = e.to_string();
                if let Ok(mut slot) = storage_error.lock() {
                    slot.get_or_insert_with(|| text.clone());
                }
                Err(std::io::Error::other(text))
            }
        }))
    }
}

/// Build the URL to replicate one blob to a peer.
pub(crate) fn build_oci_blob_replication_url(
    peer_endpoint: &str,
    repository_key: &str,
    digest: &str,
) -> String {
    format!(
        "{}/api/v1/repositories/{}/oci/blobs/{}",
        peer_endpoint.trim_end_matches('/'),
        encode_artifact_path(repository_key),
        encode_artifact_path(digest)
    )
}

/// Build the URL to replicate one manifest to a peer.
pub(crate) fn build_oci_manifest_replication_url(
    peer_endpoint: &str,
    repository_key: &str,
    digest: &str,
) -> String {
    format!(
        "{}/api/v1/repositories/{}/oci/manifests/{}",
        peer_endpoint.trim_end_matches('/'),
        encode_artifact_path(repository_key),
        encode_artifact_path(digest)
    )
}

fn oci_blob_replication_headers(peer_api_key: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Authorization", format!("Bearer {peer_api_key}")),
        (
            REPLICATION_REQUEST_HEADER,
            REPLICATION_REQUEST_VALUE.to_string(),
        ),
        ("Content-Type", "application/octet-stream".to_string()),
    ]
}

fn oci_manifest_replication_headers(
    task: &TaskRow,
    peer_api_key: &str,
    image: &str,
    reference: &str,
    content_type: &str,
) -> Vec<(&'static str, String)> {
    vec![
        ("Authorization", format!("Bearer {peer_api_key}")),
        (
            REPLICATION_REQUEST_HEADER,
            REPLICATION_REQUEST_VALUE.to_string(),
        ),
        ("Content-Type", content_type.to_string()),
        ("x-oci-image", image.to_string()),
        ("x-oci-reference", reference.to_string()),
        (CHECKSUM_SHA256_HEADER, task.checksum_sha256.clone()),
    ]
}

/// Execute a chunked upload for a large replicated artifact.
///
/// Instead of reading the entire artifact into memory and sending it in one
/// request, this creates a regular upload session on the remote peer, sends
/// each byte range as one PATCH request, then asks the peer to finalize the
/// upload into its repository storage. This is intentionally the same API used
/// by direct large uploads: it works when the target peer has never seen the
/// artifact before, verifies the final checksum, and materializes the target
/// artifact row + storage object on completion.
async fn execute_chunked_transfer(
    db: &PgPool,
    client: &reqwest::Client,
    storage_registry: &StorageRegistry,
    task: &Claimed<TaskRow>,
    peer_endpoint: &str,
    peer_api_key: &str,
    retry_policy: SyncRetryPolicy,
) -> Result<(), String> {
    let chunk_size = sync_chunk_size_bytes();

    tracing::info!(
        "Using chunked transfer for artifact '{}' ({} bytes, chunk_size={}) to peer (task {})",
        task.artifact_name,
        task.artifact_size,
        chunk_size,
        task.id
    );

    // 1. Initialize a resumable upload session on the remote peer.
    let init_url = build_chunked_upload_session_url(peer_endpoint);
    let init_body = build_chunked_upload_session_body(task, chunk_size);

    let init_response = match client
        .post(&init_url)
        .header("Authorization", format!("Bearer {}", peer_api_key))
        .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
        .header("Content-Type", "application/json")
        .json(&init_body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(e) => {
            // Charged like every other send error (#6134), instead of leaving
            // the task claimed until its claim lapses.
            let msg = format!("Failed to init chunked upload: {e}");
            let scope = failure_scope_for_send_error(&e);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            return Err(msg);
        }
    };

    if !init_response.status().is_success() {
        let status = init_response.status();
        if let Some(msg) = peer_redirect_failure(&init_url, status, init_response.headers()) {
            handle_transfer_failure(db, task, &msg, retry_policy).await;
            return Err(msg);
        }
        let body = init_response
            .text()
            .await
            .unwrap_or_else(|_| unreadable_response_body());
        let msg =
            format_peer_response_failure("Chunked upload init returned", status.as_u16(), &body);
        handle_transfer_failure(db, task, &msg, retry_policy).await;
        return Err(msg);
    }

    let session: serde_json::Value = match init_response.json().await {
        Ok(session) => session,
        Err(e) => {
            let msg = format!("Failed to parse upload session response: {e}");
            handle_transfer_failure(db, task, &msg, retry_policy).await;
            return Err(msg);
        }
    };

    let session_id = match parse_chunked_session_id(&session) {
        Some(session_id) => session_id,
        None => {
            let msg = "Missing session_id in chunked upload init response".to_string();
            handle_transfer_failure(db, task, &msg, retry_policy).await;
            return Err(msg);
        }
    };

    // 2. Upload chunks one at a time. Each chunk is read through the
    // repository's storage backend using `get_range`; for S3 this is a
    // true HTTP Range GET rather than a full-object re-download.
    let chunk_ranges = compute_chunk_ranges(task.artifact_size, chunk_size);
    let mut bytes_transferred: i64 = 0;

    for (chunk_index, byte_offset, byte_length) in &chunk_ranges {
        // Read just this chunk from storage.
        let chunk_data = match read_artifact_chunk_from_storage(
            storage_registry,
            task,
            *byte_offset as u64,
            *byte_length as usize,
        )
        .await
        {
            Ok(data) => data,
            Err(e) => {
                let msg = format!(
                    "Failed to read chunk {} (offset={}, len={}): {e}",
                    chunk_index, byte_offset, byte_length
                );
                cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id)
                    .await;
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
        };

        // Upload the chunk to the peer's resumable upload session. The
        // Content-Range header lets the receiver write it at the correct
        // offset in its temp file before final checksum verification.
        let chunk_upload_url = build_chunked_upload_chunk_url(peer_endpoint, &session_id);
        let content_range = build_content_range(*byte_offset, *byte_length, task.artifact_size);

        let upload_result = client
            .patch(&chunk_upload_url)
            .header("Authorization", format!("Bearer {}", peer_api_key))
            .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
            .header("Content-Type", "application/octet-stream")
            .header("Content-Range", content_range)
            .body(chunk_data)
            .send()
            .await;

        match upload_result {
            Ok(resp) if resp.status().is_success() => {
                bytes_transferred += *byte_length as i64;
                // Keep the claim alive: a healthy multi-chunk transfer must
                // not lapse mid-flight, while a crashed one expires within
                // one TTL of its last completed chunk.
                extend_sync_task_claim(db, task, sync_task_claim_ttl_secs() as f64).await;
                tracing::debug!(
                    "Chunk {}/{} uploaded for task {} ({} bytes)",
                    chunk_index + 1,
                    chunk_ranges.len(),
                    task.id,
                    byte_length
                );
            }
            Ok(resp) => {
                let status = resp.status();
                if let Some(msg) = peer_redirect_failure(&chunk_upload_url, status, resp.headers())
                {
                    cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id)
                        .await;
                    handle_transfer_failure(db, task, &msg, retry_policy).await;
                    return Err(msg);
                }
                let body = resp
                    .text()
                    .await
                    .unwrap_or_else(|_| unreadable_response_body());
                let msg = format!("Chunk {} upload returned {status}: {body}", chunk_index);
                cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id)
                    .await;
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
            Err(e) => {
                let msg = format!("Chunk {} upload failed: {e}", chunk_index);
                cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id)
                    .await;
                let scope = failure_scope_for_send_error(&e);
                handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
                return Err(msg);
            }
        }
    }

    // 3. Finalize the upload session. The remote peer verifies the complete
    // file SHA-256, writes to the repository's configured storage backend, and
    // creates/updates the target artifact row.
    if let Err(msg) = confirm_claim_before_send(db, task).await {
        cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id).await;
        return Err(msg);
    }
    let session_complete_url = build_chunked_upload_complete_url(peer_endpoint, &session_id);

    let complete_result = client
        .put(&session_complete_url)
        .header("Authorization", format!("Bearer {}", peer_api_key))
        .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
        .send()
        .await;

    match complete_result {
        Ok(resp) if resp.status().is_success() => {
            handle_transfer_success(db, task, bytes_transferred).await;
            tracing::info!(
                "Chunked transfer complete for artifact '{}' ({} bytes in {} chunks) to peer (task {})",
                task.artifact_name,
                bytes_transferred,
                chunk_ranges.len(),
                task.id
            );
            Ok(())
        }
        Ok(resp) => {
            let status = resp.status();
            if let Some(msg) = peer_redirect_failure(&session_complete_url, status, resp.headers())
            {
                cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id)
                    .await;
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
            let body = resp
                .text()
                .await
                .unwrap_or_else(|_| unreadable_response_body());
            cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id).await;
            if peer_already_holds_pushed_bytes(
                client,
                peer_endpoint,
                peer_api_key,
                task,
                status.as_u16(),
                &body,
            )
            .await
            {
                handle_transfer_success(db, task, 0).await;
                return Ok(());
            }
            let msg = format!("Chunked upload session complete returned {status}: {body}");
            let scope = failure_scope_for_peer_response(status.as_u16(), &body);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
        Err(e) => {
            let msg = format!("Chunked upload session complete failed: {e}");
            cancel_chunked_upload_session(client, peer_endpoint, peer_api_key, &session_id).await;
            let scope = failure_scope_for_send_error(&e);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
    }
}

/// Execute a delete task: tell the remote peer to remove an artifact.
async fn execute_delete(
    db: &PgPool,
    client: &reqwest::Client,
    task: &Claimed<TaskRow>,
    peer_endpoint: &str,
    peer_api_key: &str,
    retry_policy: SyncRetryPolicy,
) -> Result<(), String> {
    match delete_superseded_by_push(db, task).await {
        Ok(false) => {}
        Ok(true) => {
            complete_superseded_delete(db, task).await;
            return Ok(());
        }
        Err(e) => {
            // Not knowing is not a reason to delete. The fault is local, so
            // the peer is not charged: the task goes back to pending as it was.
            let msg = format!("Could not check whether the delete is superseded: {e}");
            release_claim_uncharged(db, task).await;
            return Err(msg);
        }
    }

    confirm_claim_before_send(db, task).await?;

    let url = build_delete_url(peer_endpoint, &task.repository_key, &task.artifact_path);

    let result = client
        .delete(&url)
        .header("Authorization", format!("Bearer {}", peer_api_key))
        .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
        .send()
        .await;

    match result {
        Ok(response) if delete_response_is_success(response.status().as_u16()) => {
            // 404 is acceptable: the artifact may already be gone.
            handle_transfer_success(db, task, 0).await;
            tracing::info!(
                "Deleted artifact '{}' from peer (task {})",
                task.artifact_path,
                task.id
            );
            Ok(())
        }
        Ok(response) => {
            let status = response.status();
            if let Some(msg) = peer_redirect_failure(&url, status, response.headers()) {
                handle_transfer_failure(db, task, &msg, retry_policy).await;
                return Err(msg);
            }
            let body = response
                .text()
                .await
                .unwrap_or_else(|_| unreadable_response_body());
            let msg = format!("Remote peer returned {status} for delete: {body}");
            let scope = failure_scope_for_peer_response(status.as_u16(), &body);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
        Err(e) => {
            let msg = format!("HTTP delete request failed: {e}");
            let scope = failure_scope_for_send_error(&e);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
    }
}

/// Execute a retraction (GHSA-xw43-jwp7-mv8q): ask the peer to remove its copy
/// of an artifact rejected here, if that copy has the rejected sha256. The peer
/// compares and deletes in one transaction (`delete_artifact_by_checksum`), so
/// an artifact of its own at the path, or one that replaces the copy meanwhile,
/// stays.
///
/// The sha256 is the one recorded when the retraction was queued, not the
/// artifact's of today: a moved OCI tag or a new upload to a versioned path has
/// other bytes, which nobody rejected, while the peer still has the old ones.
///
/// There is no fallback to the delete by path. A peer that does not know the
/// request, and a task without a usable sha256, leave the copy where it is and
/// the task failed with the reason.
async fn execute_retract(
    db: &PgPool,
    client: &reqwest::Client,
    task: &Claimed<TaskRow>,
    peer_endpoint: &str,
    peer_api_key: &str,
    retry_policy: SyncRetryPolicy,
) -> Result<(), String> {
    let checksum = match retraction_checksum(db, task).await {
        Ok(Some(checksum)) => checksum,
        Ok(None) => {
            complete_superseded_delete(db, task).await;
            return Ok(());
        }
        Err(e) => {
            // The fault is local, so the peer is not charged: the task goes
            // back to pending as it was.
            let msg = format!("Could not read the sha256 to retract: {e}");
            release_claim_uncharged(db, task).await;
            return Err(msg);
        }
    };
    if !crate::formats::agent_plugins::is_sha256_hex(&checksum) {
        let msg = format!(
            "The rejected artifact '{}' has no usable sha256 on record; its copy on the peer \
             was not removed",
            task.artifact_path
        );
        handle_transfer_failure_scoped(db, task, &msg, retry_policy, FailureScope::Item).await;
        return Err(msg);
    }

    let mut paths = match retraction_paths(db, task).await {
        Ok(paths) => paths,
        Err(e) => {
            let msg = format!("Could not read which copies to retract: {e}");
            release_claim_uncharged(db, task).await;
            return Err(msg);
        }
    };
    if paths.is_empty() {
        if task.artifact_path.contains("/manifests/")
            && !task.artifact_path.ends_with(&format!(":{checksum}"))
        {
            // Queued for the push of an index whose record is gone.
            let msg = format!(
                "The rejected image '{}' may still be on the peer by digest: the record of the \
                 index that delivered it is gone. Nothing was deleted; delete sha256:{checksum} \
                 there",
                task.artifact_path
            );
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, FailureScope::Item).await;
            return Err(msg);
        }
        paths.push(task.artifact_path.clone());
    }
    // The task is finished only when the peer has answered for every copy. A
    // failure stops here; the next attempt asks for all of them again, which
    // changes nothing for one that is gone.
    for path in &paths {
        let deleted = send_retraction(
            db,
            client,
            task,
            peer_endpoint,
            peer_api_key,
            retry_policy,
            &checksum,
            path,
        )
        .await?;
        let own = deleted && *path == task.artifact_path;
        if let Some(artifact_id) = task.artifact_id.filter(|_| own) {
            let rearmed =
                crate::services::peer_instance_service::PeerInstanceService::new(db.clone())
                    .rearm_push_after_retraction(task.peer_instance_id, artifact_id)
                    .await;
            if let Err(e) = rearmed {
                tracing::warn!("Could not queue '{path}' again after its retraction: {e}");
            }
        }
    }
    handle_transfer_success(db, task, 0).await;
    Ok(())
}

/// The paths a retraction names: the task's own if its push delivered anything,
/// then where the push of an index put the manifest by digest
/// ([`execute_oci_transfer`]). A path with a live row of its own here is left to
/// that row's task.
async fn retraction_paths(db: &PgPool, task: &TaskRow) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        r#"
        SELECT c.path
        FROM (
            SELECT $2::text AS path, 0 AS position, t.artifact_id
            FROM sync_tasks t
            JOIN sync_tasks p
              ON p.peer_instance_id = t.peer_instance_id
             AND p.artifact_id = t.artifact_id
             AND p.task_type = 'push'
             AND (p.content_sha256 IS NOT NULL OR p.bytes_transferred > 0)
            WHERE t.id = $1
            UNION ALL
            SELECT split_part(s.path, '/manifests/', 1) || '/manifests/' || omr.child_digest,
                   1, t.artifact_id
            FROM sync_tasks t
            JOIN artifacts a ON a.id = t.artifact_id
            JOIN oci_manifest_refs omr
              ON omr.repository_id = a.repository_id
             AND omr.child_digest = 'sha256:' || t.content_sha256
            JOIN sync_tasks p
              ON p.peer_instance_id = t.peer_instance_id
             AND p.task_type = 'push'
            JOIN artifacts s
              ON s.id = p.artifact_id
             AND s.repository_id = a.repository_id
             AND s.path LIKE 'v2/%/manifests/%'
            WHERE t.id = $1
              AND p.content_sha256 = SUBSTRING(omr.parent_digest FROM 8)::bpchar
        ) c
        WHERE c.position = 0
           OR NOT EXISTS (
               SELECT 1
               FROM artifacts other
               JOIN artifacts a ON a.id = c.artifact_id
               WHERE other.repository_id = a.repository_id
                 AND other.path = c.path
                 AND other.is_deleted = false
                 AND other.id <> a.id
           )
        GROUP BY c.path
        ORDER BY MIN(c.position), c.path
        "#,
    )
    .bind(task.id)
    .bind(&task.artifact_path)
    .fetch_all(db)
    .await
}

/// Ask the peer to delete `path` if it has the sha256 `checksum`, and return
/// whether it did. Any answer but a settled one fails the task.
#[allow(clippy::too_many_arguments)]
async fn send_retraction(
    db: &PgPool,
    client: &reqwest::Client,
    task: &Claimed<TaskRow>,
    peer_endpoint: &str,
    peer_api_key: &str,
    retry_policy: SyncRetryPolicy,
    checksum: &str,
    path: &str,
) -> Result<bool, String> {
    let url = build_retract_url(peer_endpoint, &task.repository_key, checksum, path);
    let response = match client
        .delete(&url)
        .header("Authorization", format!("Bearer {}", peer_api_key))
        .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
        .send()
        .await
    {
        Ok(response) => response,
        Err(e) => {
            let msg = format!("HTTP retraction request failed: {e}");
            let scope = failure_scope_for_send_error(&e);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            return Err(msg);
        }
    };
    let status = response.status();
    if let Some(msg) = peer_redirect_failure(&url, status, response.headers()) {
        handle_transfer_failure(db, task, &msg, retry_policy).await;
        return Err(msg);
    }
    let body = response
        .text()
        .await
        .unwrap_or_else(|_| unreadable_response_body());
    match retract_answer(status.as_u16(), &body) {
        RetractAnswer::Settled { deleted } => {
            tracing::info!(
                task_id = %task.id,
                peer_instance_id = %task.peer_instance_id,
                repository = %task.repository_key,
                path,
                deleted,
                "Retracted a rejected artifact from a peer; `deleted` is false when the peer \
                 does not hold the rejected bytes at that path"
            );
            Ok(deleted)
        }
        RetractAnswer::Unsupported => {
            let msg = format!(
                "The rejected artifact '{path}' may still be on the peer: it answered {status} to \
                 a delete bound to the sha256. It runs a release without that request, or its \
                 repository '{}' is missing or not visible to the peer API key. Nothing was \
                 deleted at that path; upgrade the peer or remove the copy there",
                task.repository_key
            );
            let scope = FailureScope::NotNow;
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
        RetractAnswer::Forbidden => {
            // A key that can only write is enough for pushes, so this must not
            // back the peer off: its pushes would stop.
            let msg = format!(
                "The rejected artifact '{path}' may still be on the peer: its API key is not \
                 allowed to delete there. The key needs the delete:artifacts scope and delete permission \
                 on repository '{}'; a promotion-only repository needs an administrator or a \
                 service account. Nothing was deleted at that path; give the key that right or \
                 remove the copy there. The peer answered {status}: {body}",
                task.repository_key
            );
            let scope = FailureScope::NotNow;
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
        RetractAnswer::Released => {
            let redrives: i32 =
                sqlx::query_scalar("SELECT redrive_count FROM sync_tasks WHERE id = $1")
                    .bind(task.id)
                    .fetch_one(db)
                    .await
                    .unwrap_or(0);
            let (scope, next) = if redrives < RELEASED_RETRACTION_REDRIVES {
                (FailureScope::NotNow, "It is tried again later")
            } else {
                (FailureScope::Item, "It is not tried again")
            };
            let msg = format!(
                "The rejected artifact '{path}' may still be on the peer: it is a released \
                 artifact, which only an administrator's API key may delete there. Nothing was \
                 deleted at that path; register the peer with such a key or remove the copy there. {next}. The peer \
                 answered {status}: {body}"
            );
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
        RetractAnswer::Refused => {
            let msg = format!("Remote peer returned {status} for a retraction: {body}");
            let scope = failure_scope_for_peer_response(status.as_u16(), &body);
            handle_transfer_failure_scoped(db, task, &msg, retry_policy, scope).await;
            Err(msg)
        }
    }
}

/// How often a retraction the peer refused for a released artifact is
/// re-driven, for an operator to install another API key: about four weeks with
/// the default waits.
const RELEASED_RETRACTION_REDRIVES: i32 = 30;

/// What a peer's answer to a retraction means.
#[derive(Debug, PartialEq, Eq)]
enum RetractAnswer {
    /// The peer compared the sha256, and removed its copy or did not hold it.
    Settled { deleted: bool },
    /// The peer does not know the request (or the repository).
    Unsupported,
    /// The peer API key may not delete there.
    Forbidden,
    /// The peer keeps a released artifact unless an administrator deletes it.
    Released,
    /// Any other answer: a failed attempt.
    Refused,
}

/// Classify the answer to a retraction. A peer that knows the request answers
/// 200 with `deleted` also when it holds nothing at the path, so a 404 or 405,
/// or a 2xx without that field (a proxy or a web UI answering for an unknown
/// path), is no evidence that the copy is gone.
fn retract_answer(status: u16, body: &str) -> RetractAnswer {
    match status {
        200..=299 => serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|answer| answer.get("deleted").and_then(serde_json::Value::as_bool))
            .map_or(RetractAnswer::Unsupported, |deleted| {
                RetractAnswer::Settled { deleted }
            }),
        403 => RetractAnswer::Forbidden,
        404 | 405 => RetractAnswer::Unsupported,
        409 if body
            .to_ascii_lowercase()
            .contains("cannot delete an immutable/released artifact") =>
        {
            RetractAnswer::Released
        }
        _ => RetractAnswer::Refused,
    }
}

/// The sha256 a retraction names, recorded when it was queued; empty when none
/// is. `None` when this instance serves those bytes at the path itself, so
/// there is nothing to take back any more.
async fn retraction_checksum(db: &PgPool, task: &TaskRow) -> Result<Option<String>, sqlx::Error> {
    let (checksum, served): (Option<String>, bool) = sqlx::query_as(concat!(
        "SELECT TRIM(st.content_sha256), EXISTS ( \
             SELECT 1 FROM artifacts a \
             WHERE a.id = st.artifact_id AND a.is_deleted = false \
               AND a.checksum_sha256 = st.content_sha256 AND NOT ",
        crate::services::oci_manifests::rejected_row_sql!("a"),
        ") FROM sync_tasks st WHERE st.id = $1",
    ))
    .bind(task.id)
    .fetch_one(db)
    .await?;
    Ok((!served).then(|| checksum.unwrap_or_default()))
}

/// Whether a RE-DRIVEN delete (`redrive_count > 0`) has been superseded by a
/// push of its path to the same peer that completed since the delete was
/// queued (#6723). Sending it then would remove the newer copy from the
/// peer, and nothing would re-push it. This closes the window between the
/// re-drive's checks and the send.
///
/// Only re-drives are checked. Every re-queue of a delete (a new trash, a
/// policy-scope removal, a purge) resets `redrive_count` to 0 and refreshes
/// `created_at`, so such a delete is always sent: a policy that drops a peer
/// from a live artifact's scope must still remove it there. A delete queued
/// ahead of a push of the same path (#5699) is sent too, since that push waits
/// for it.
async fn delete_superseded_by_push(db: &PgPool, task: &TaskRow) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM sync_tasks d
            JOIN sync_tasks pushed
              ON pushed.peer_instance_id = d.peer_instance_id
             AND pushed.task_type = 'push'
            JOIN artifacts pa ON pa.id = pushed.artifact_id
            JOIN repositories pr ON pr.id = pa.repository_id
            WHERE d.id = $1
              AND d.redrive_count > 0
              AND pr.key = $2
              AND pa.path = $3
              AND pa.is_deleted = false
              AND pushed.status = 'completed'
              AND pushed.completed_at > d.created_at
        )
        "#,
    )
    .bind(task.id)
    .bind(&task.repository_key)
    .bind(&task.artifact_path)
    .fetch_one(db)
    .await
}

/// Complete a delete that a newer push superseded, or a retraction of bytes
/// this instance serves again, without contacting the peer (owner
/// only), and release its transfer slot.
async fn complete_superseded_delete(db: &PgPool, task: &Claimed<TaskRow>) {
    let finalized = sqlx::query(
        "UPDATE sync_tasks \
         SET status = 'completed', completed_at = NOW(), \
             redrive_count = 0, redrive_after = NULL, unreachable_since = NULL, \
             claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
         WHERE id = $1 AND status = 'in_progress' AND claim_token = $2",
    )
    .bind(task.id)
    .bind(task.claim_token())
    .execute(db)
    .await;
    match finalized {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            tracing::warn!(
                "Superseded delete task {} finished but its claim was lost (expired and \
                 recovered); leaving it to the current owner",
                task.id
            );
            return;
        }
        Err(e) => {
            tracing::warn!(
                "Failed to mark superseded delete task {} completed: {e}",
                task.id
            );
            return;
        }
    }
    let _ = sqlx::query(
        "UPDATE peer_instances \
         SET active_transfers = GREATEST(active_transfers - 1, 0), updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(task.peer_instance_id)
    .execute(db)
    .await;
    tracing::info!(
        "Delete of '{}' not sent to the peer: a newer push of the path superseded it (task {})",
        task.artifact_path,
        task.id
    );
}

/// Put a claimed task back to `pending` as it was, without spending an
/// attempt or charging the peer, and release its transfer slot (owner only).
/// For a failure on this side before the peer was contacted.
async fn release_claim_uncharged(db: &PgPool, task: &Claimed<TaskRow>) {
    let released = sqlx::query(
        "UPDATE sync_tasks \
         SET status = 'pending', started_at = NULL, \
             claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
         WHERE id = $1 AND status = 'in_progress' AND claim_token = $2",
    )
    .bind(task.id)
    .bind(task.claim_token())
    .execute(db)
    .await;
    if !matches!(released, Ok(ref r) if r.rows_affected() == 1) {
        tracing::warn!("Could not release the claim on sync task {}", task.id);
        return;
    }
    let _ = sqlx::query(
        "UPDATE peer_instances \
         SET active_transfers = GREATEST(active_transfers - 1, 0), updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(task.peer_instance_id)
    .execute(db)
    .await;
}

fn storage_location_for_task(task: &TaskRow) -> StorageLocation {
    StorageLocation {
        backend: task.repository_storage_backend.clone(),
        path: task.repository_storage_path.clone(),
    }
}

fn storage_for_task(
    storage_registry: &StorageRegistry,
    task: &TaskRow,
) -> Result<Arc<dyn crate::storage::StorageBackend>, String> {
    let location = storage_location_for_task(task);
    storage_registry.backend_for(&location).map_err(|e| {
        format!(
            "Failed to resolve storage backend '{}': {e}",
            location.backend
        )
    })
}

/// Read artifact bytes through the repository's configured storage backend.
async fn read_artifact_from_storage(
    storage_registry: &StorageRegistry,
    task: &TaskRow,
) -> Result<Vec<u8>, String> {
    let storage = storage_for_task(storage_registry, task)?;

    storage
        .get(&task.storage_key)
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|e| {
            let location = storage_location_for_task(task);
            format!(
                "Failed to read '{}' from storage backend '{}': {e}",
                task.storage_key, location.backend
            )
        })
}

/// Read a specific byte range through the repository's configured storage backend.
async fn read_artifact_chunk_from_storage(
    storage_registry: &StorageRegistry,
    task: &TaskRow,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, String> {
    if length == 0 {
        return Ok(Vec::new());
    }

    let storage = storage_for_task(storage_registry, task)?;
    let bytes = storage
        .get_range(&task.storage_key, offset, length)
        .await
        .map_err(|e| {
            let location = storage_location_for_task(task);
            format!(
                "Failed to read range for '{}' from storage backend '{}' (offset={}, length={}): {e}",
                task.storage_key, location.backend, offset, length
            )
        })?;

    if bytes.len() == length {
        Ok(bytes.to_vec())
    } else {
        let location = storage_location_for_task(task);
        Err(format!(
            "Failed to read complete chunk for '{}' from storage backend '{}' (offset={}, length={}, got={})",
            task.storage_key,
            location.backend,
            offset,
            length,
            bytes.len()
        ))
    }
}

/// Handle a successful transfer: mark task completed, update peer counters.
///
/// The completion is token-guarded: if this worker's claim expired and the
/// task was recovered (and possibly re-claimed) elsewhere, the UPDATE matches
/// zero rows and the peer counters are left for the current owner to settle.
async fn handle_transfer_success(db: &PgPool, task: &Claimed<TaskRow>, bytes_transferred: i64) {
    // Mark task completed (owner only).
    let finalized = sqlx::query(
        r#"
        UPDATE sync_tasks
        SET status = 'completed', completed_at = NOW(),
            -- A later push the peer answered with "already present" sends
            -- nothing; the record that this instance sent the artifact stays
            -- (a retraction of a rejected artifact is queued on it).
            bytes_transferred = CASE WHEN $2::BIGINT > 0 THEN $2::BIGINT
                                     ELSE bytes_transferred END,
            -- Which bytes those were; the artifact can have others later.
            content_sha256 = CASE WHEN $2::BIGINT > 0 AND task_type = 'push'
                                  THEN $4::bpchar ELSE content_sha256 END,
            unreachable_since = NULL, redrive_count = 0, redrive_after = NULL,
            claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL
        WHERE id = $1
          AND status = 'in_progress'
          AND claim_token = $3
        "#,
    )
    .bind(task.id)
    .bind(bytes_transferred)
    .bind(task.claim_token())
    .bind(task.checksum_sha256.trim())
    .execute(db)
    .await;

    match finalized {
        Ok(result) if result.rows_affected() == 1 => {
            crate::services::metrics_service::record_replication_transfer(
                task.peer_instance_id,
                true,
                bytes_transferred,
            );
        }
        Ok(_) => {
            tracing::warn!(
                "Sync task {} finished but its claim was lost (expired and recovered); \
                 leaving task/peer state to the current owner",
                task.id
            );
            queue_delete_after_late_push(db, task).await;
            return;
        }
        Err(e) => {
            tracing::warn!("Failed to mark sync task {} completed: {e}", task.id);
            return;
        }
    }

    // Update peer instance counters.
    let _ = sqlx::query(
        r#"
        UPDATE peer_instances
        SET
            active_transfers = GREATEST(active_transfers - 1, 0),
            consecutive_failures = 0,
            bytes_transferred_total = bytes_transferred_total + $2,
            last_sync_at = NOW(),
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(task.peer_instance_id)
    .bind(bytes_transferred)
    .execute(db)
    .await;

    // Update the subscription's last_replicated_at.
    let _ = sqlx::query(
        r#"
        UPDATE peer_repo_subscriptions
        SET last_replicated_at = NOW()
        WHERE peer_instance_id = $1 AND repository_id = $2
        "#,
    )
    .bind(task.peer_instance_id)
    .bind(task.repository_id)
    .execute(db)
    .await;

    queue_delete_after_late_push(db, task).await;
    rearm_if_superseded(db, task).await;
}

/// A push that reached the peer after its artifact was trashed here must be
/// followed by a delete. Normally one is already waiting for this push to
/// finish. It is missing, or finished too early, when an older replica
/// delivered it beside the push, or when this worker's claim had expired.
async fn queue_delete_after_late_push(db: &PgPool, task: &Claimed<TaskRow>) {
    let Some(artifact_id) = task.artifact_id.filter(|_| task.task_type == "push") else {
        return;
    };
    match crate::services::peer_instance_service::PeerInstanceService::new(db.clone())
        .queue_delete_of_trashed_push(task.peer_instance_id, artifact_id)
        .await
    {
        Ok(true) => tracing::info!(
            "Artifact {artifact_id} was deleted while sync task {} pushed it; queued its delete",
            task.id
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!(
            "Could not queue the delete of artifact {artifact_id} after its push (task {}): {e}",
            task.id
        ),
    }
}

async fn rearm_if_superseded(db: &PgPool, task: &Claimed<TaskRow>) {
    if task.task_type != "push" {
        return;
    }
    let rearmed = crate::services::peer_instance_service::PeerInstanceService::new(db.clone())
        .rearm_superseded_push(
            task.id,
            Some(&task.checksum_sha256),
            // #4792: what the push carried, so a signature or attestation
            // attached while it was in flight is delivered again.
            Some(
                task.artifact_metadata
                    .as_ref()
                    .unwrap_or(&serde_json::Value::Null),
            ),
        )
        .await;
    if matches!(rearmed, Ok(true)) {
        tracing::info!(
            "Artifact {:?} changed while sync task {} was in flight; queued it again",
            task.artifact_id,
            task.id
        );
    }
}

/// Outcome of evaluating a sync task failure.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RetryDecision {
    /// Task will be retried once the peer recovers.
    WillRetry { attempt: i32, max_retries: i32 },
    /// Task has exhausted all retry attempts and is permanently failed.
    PermanentlyFailed { total_attempts: i32 },
}

impl RetryDecision {
    /// The updated retry count to persist after this failure.
    pub(crate) fn new_retry_count(&self) -> i32 {
        match self {
            RetryDecision::WillRetry { attempt, .. } => *attempt,
            RetryDecision::PermanentlyFailed { total_attempts } => *total_attempts,
        }
    }

    /// Whether the task can still be retried.
    pub(crate) fn is_retriable(&self) -> bool {
        matches!(self, RetryDecision::WillRetry { .. })
    }
}

/// Evaluate the outcome of a sync task failure.
///
/// Increments the retry counter and decides whether the task should be
/// retried or permanently marked as failed.
pub(crate) fn evaluate_task_failure(retry_count: i32, max_retries: i32) -> RetryDecision {
    let new_count = retry_count + 1;
    if new_count < max_retries {
        RetryDecision::WillRetry {
            attempt: new_count,
            max_retries,
        }
    } else {
        RetryDecision::PermanentlyFailed {
            total_attempts: new_count,
        }
    }
}

/// Build a human-readable log message describing the retry outcome.
pub(crate) fn format_retry_log(
    task_id: Uuid,
    decision: &RetryDecision,
    error_message: &str,
) -> String {
    match decision {
        RetryDecision::WillRetry {
            attempt,
            max_retries,
        } => {
            format!(
                "Sync task {} failed (attempt {}/{}), will retry after peer recovery",
                task_id, attempt, max_retries
            )
        }
        RetryDecision::PermanentlyFailed { total_attempts } => {
            format!(
                "Sync task {} permanently failed after {} attempts: {}",
                task_id, total_attempts, error_message
            )
        }
    }
}

/// Who a failed transfer is charged to (#4921).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureScope {
    /// The peer could not take the transfer (5xx, connection error, timeout,
    /// auth): count it against the peer and back the peer off.
    Peer,
    /// The peer is healthy but refuses this one artifact for a reason that a
    /// retry of the same row cannot change (checksum mismatch, immutable path
    /// already occupied). Fail the task without spending the peer's backoff.
    Item,
    /// The peer could not be reached at all: no connection was established
    /// (refused, connect timeout, name resolution), as during a network
    /// partition (#6134). Charged to the peer like [`FailureScope::Peer`]
    /// (backoff, failure counters, demotion), but the attempt does not use
    /// up the task's retry budget: a transfer that never reached the peer
    /// says nothing about the item, and a write made as the peer dropped
    /// off the network would otherwise spend all its attempts before the
    /// peer is marked down and never be delivered once it is back. The task
    /// waits like any retriable failure: it is re-armed when the peer is
    /// online again and out of backoff.
    Unreachable,
    /// The peer is healthy but cannot do what is asked until an operator
    /// changes something: it runs a release that does not know the request, or
    /// its API key lacks a right. Nothing is charged to the peer, and trying
    /// again soon is pointless, so the task fails with all attempts spent. It
    /// is re-driven later (`redrive_after`).
    NotNow,
}

/// Classify a transfer request that got no response (#6134): a connection
/// that was never established is [`FailureScope::Unreachable`]; anything
/// else (a timeout or a reset after the request was sent, a body error)
/// stays a [`FailureScope::Peer`] failure and counts as an attempt.
pub(crate) fn failure_scope_for_send_error(e: &reqwest::Error) -> FailureScope {
    if e.is_connect() {
        FailureScope::Unreachable
    } else {
        FailureScope::Peer
    }
}

/// Classify a non-success peer response (#4921).
///
/// Only a 400 or 409 whose body names a checksum mismatch, an occupied
/// immutable path, a refused delete of a released artifact, a deleted
/// release the receiver keeps reserved or a Go module file the receiver
/// refuses (#7409), and a 403, 413
/// or 507 whose body names a storage-quota refusal (a receiver answers 403
/// since 1.12, older ones 413 or 507), are item rejections, and so is a 413
/// for a manifest over the receiver's size limit (GHSA-pj79-h47g-hfv9). Every
/// other status, including a 409 for a chunk still in progress, stays a peer
/// failure so it backs off and retries as before.
///
/// The released-delete and quota refusals are what a receiver answers when
/// the peer key is not an administrator's token (#5455): it then replicates
/// as an ordinary writer. Counting them against the peer would back off
/// every other delivery to it.
///
/// A `403 DISK_THRESHOLD_EXCEEDED` (#5191) stays a peer failure: the
/// receiver's volume refuses every write until disk is freed, so the peer is
/// backed off and the task retried, never failed as an item.
pub(crate) fn failure_scope_for_peer_response(status: u16, body: &str) -> FailureScope {
    let body = body.to_ascii_lowercase();
    let item = match status {
        400 | 409 => {
            body.contains("checksum mismatch")
                || body.contains("already exists and is immutable")
                || body.contains("cannot delete an immutable/released artifact")
                || body.contains(
                    &crate::services::release_ledger::RESERVED_RELEASE_MESSAGE.to_ascii_lowercase(),
                )
                || body.contains("not a module zip for")
                || body.contains("not a go.mod for")
                || body.contains("not a module file for")
        }
        413 if body.contains("manifest exceeds the maximum size") => true,
        403 | 413 | 507 => {
            body.contains("storage quota exceeded")
                || body.contains("\"code\":\"quota_exceeded\"")
                || body.contains("\"code\":\"storage_quota_exceeded\"")
        }
        _ => false,
    };
    if item {
        FailureScope::Item
    } else {
        FailureScope::Peer
    }
}

/// True for a protobuf `_labels` row written before #4889: it has no stored
/// document, only an inline label map in `artifact_metadata`.
fn is_legacy_protobuf_label_index(task: &TaskRow) -> bool {
    task.task_type == "push"
        && task.artifact_metadata_format.as_deref() == Some("protobuf")
        && task
            .artifact_path
            .trim_end_matches('/')
            .ends_with("/_labels")
        && (task.artifact_size == 0
            || task.checksum_sha256.trim() == "none"
            || task.storage_key == task.artifact_path)
}

/// Rebuild and persist the label document for a pre-#4889 `_labels` row.
///
/// The old row stored only `{"labels": {...}}` in `artifact_metadata`. Render
/// it into content-addressed storage, stamp the #4916 revision if absent, and
/// point the row at the bytes so the normal transfer can send them. Returns
/// the repaired projection, or `None` when the row needs no repair or cannot
/// be reconstructed (the transfer then runs unchanged).
async fn repair_legacy_protobuf_label_index(
    db: &PgPool,
    storage_registry: &StorageRegistry,
    task: &TaskRow,
) -> Option<TaskRow> {
    use sha2::{Digest, Sha256};

    if !is_legacy_protobuf_label_index(task) {
        return None;
    }
    let mut metadata = task.artifact_metadata.clone()?;
    if metadata
        .get("labels")
        .and_then(serde_json::Value::as_object)
        .is_none()
    {
        tracing::warn!(
            "Cannot rebuild the label document of '{}' (task {}): metadata has no labels map",
            task.artifact_path,
            task.id
        );
        return None;
    }
    if metadata
        .get("revision")
        .and_then(serde_json::Value::as_i64)
        .is_none()
    {
        if let Some(object) = metadata.as_object_mut() {
            object.insert("revision".to_string(), serde_json::json!(1));
        }
    }
    let bytes = match serde_json::to_vec(&metadata) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(
                "Cannot serialize the label document of '{}' (task {}): {e}",
                task.artifact_path,
                task.id
            );
            return None;
        }
    };
    let size_bytes = bytes.len() as i64;
    let checksum_sha256 = format!("{:x}", Sha256::digest(&bytes));
    let storage_key = crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
        &checksum_sha256,
    );
    let storage = match storage_for_task(storage_registry, task) {
        Ok(storage) => storage,
        Err(e) => {
            tracing::warn!(
                "Cannot resolve storage for the label document of '{}' (task {}): {e}",
                task.artifact_path,
                task.id
            );
            return None;
        }
    };
    if let Err(e) = storage.put(&storage_key, bytes::Bytes::from(bytes)).await {
        tracing::warn!(
            "Cannot store the rebuilt label document of '{}' (task {}): {e}",
            task.artifact_path,
            task.id
        );
        return None;
    }

    let mut tx = match db.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(
                "Cannot start the label repair transaction for '{}' (task {}): {e}",
                task.artifact_path,
                task.id
            );
            return None;
        }
    };
    let row_repaired = match sqlx::query(
        "UPDATE artifacts \
         SET size_bytes = $2, checksum_sha256 = $3, storage_key = $4, \
             content_type = 'application/json' \
         WHERE id = $1 \
           AND (size_bytes = 0 OR checksum_sha256 = 'none' OR storage_key = path)",
    )
    .bind(task.artifact_id)
    .bind(size_bytes)
    .bind(&checksum_sha256)
    .bind(&storage_key)
    .execute(&mut *tx)
    .await
    {
        Ok(result) => result.rows_affected() == 1,
        Err(e) => {
            tracing::warn!(
                "Cannot point the label row '{}' at its rebuilt document (task {}): {e}",
                task.artifact_path,
                task.id
            );
            return None;
        }
    };
    if !row_repaired {
        // Another worker repaired or rewrote the row first; do not clobber its
        // metadata with this projection. The next pass re-reads the row. The
        // object is content-addressed and may already be the winner's, so it
        // is not deleted here.
        tracing::info!(
            "Label row '{}' changed before its repair committed; leaving it to the next pass",
            task.artifact_path
        );
        return None;
    }
    if let Err(e) = sqlx::query(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         VALUES ($1, 'protobuf', $2) \
         ON CONFLICT (artifact_id) DO UPDATE SET \
             format = EXCLUDED.format, metadata = EXCLUDED.metadata",
    )
    .bind(task.artifact_id)
    .bind(&metadata)
    .execute(&mut *tx)
    .await
    {
        tracing::warn!(
            "Cannot store the rebuilt label metadata for '{}' (task {}): {e}",
            task.artifact_path,
            task.id
        );
        return None;
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(
            "Cannot commit the label repair for '{}' (task {}): {e}",
            task.artifact_path,
            task.id
        );
        return None;
    }
    tracing::info!(
        "Rebuilt the empty protobuf label index '{}' before push",
        task.artifact_path
    );
    Some(TaskRow {
        storage_key,
        artifact_size: size_bytes,
        checksum_sha256,
        content_type: "application/json".to_string(),
        artifact_metadata: Some(metadata),
        ..task.clone()
    })
}

/// True for a protobuf commit row written before #4921: its `checksum_sha256`
/// holds the commit digest (also the row's `version`) instead of the sha256
/// of the stored bundle.
fn is_legacy_protobuf_commit_checksum(task: &TaskRow) -> bool {
    task.task_type == "push"
        && task.artifact_metadata_format.as_deref() == Some("protobuf")
        && task.artifact_path.contains("/commits/")
        && task
            .artifact_version
            .as_deref()
            .is_some_and(|v| !v.is_empty() && v == task.checksum_sha256.trim())
}

/// Recompute and persist the real sha256 of a pre-#4921 protobuf commit row.
///
/// Returns the sha256 of the stored bytes when the row was repaired (or a
/// concurrent worker already repaired it to the same value), `None` when the
/// row needs no repair or the bytes cannot be read (the transfer then fails
/// through its normal path). The UPDATE is guarded on the old value, so it is
/// idempotent and never overwrites a newer write.
async fn repair_legacy_protobuf_commit_checksum(
    db: &PgPool,
    storage_registry: &StorageRegistry,
    task: &TaskRow,
) -> Option<String> {
    use sha2::{Digest, Sha256};

    if !is_legacy_protobuf_commit_checksum(task) {
        return None;
    }
    let bytes = match read_artifact_from_storage(storage_registry, task).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(
                "Cannot repair the checksum of protobuf commit '{}' (task {}): {e}",
                task.artifact_path,
                task.id
            );
            return None;
        }
    };
    let checksum = format!("{:x}", Sha256::digest(&bytes));
    if let Err(e) = sqlx::query(
        "UPDATE artifacts SET checksum_sha256 = $2 \
         WHERE id = $1 AND checksum_sha256 = $3",
    )
    .bind(task.artifact_id)
    .bind(&checksum)
    .bind(task.checksum_sha256.trim())
    .execute(db)
    .await
    {
        tracing::warn!(
            "Failed to store the repaired checksum of protobuf commit '{}': {e}",
            task.artifact_path
        );
    } else {
        tracing::info!(
            "Repaired the checksum of protobuf commit '{}' from its stored bytes before push",
            task.artifact_path
        );
    }
    Some(checksum)
}

/// Handle a failed transfer: mark task, apply backoff, update peer counters.
///
/// If the task has remaining retries (`retry_count < max_retries`), it is
/// marked `failed` with an incremented `retry_count`. The peer-recovery
/// reset at the top of `process_pending_tasks` will flip it back to
/// `pending` once the peer's backoff expires.
async fn handle_transfer_failure(
    db: &PgPool,
    task: &Claimed<TaskRow>,
    error_message: &str,
    retry_policy: SyncRetryPolicy,
) {
    handle_transfer_failure_scoped(db, task, error_message, retry_policy, FailureScope::Peer).await
}

/// [`handle_transfer_failure`] with an explicit [`FailureScope`].
///
/// An [`FailureScope::Item`] failure marks the task permanently failed (the
/// peer-recovery reset skips it; a later change to the artifact row re-arms
/// it through `rearm_if_superseded` or a fresh queue) and leaves the peer's
/// `consecutive_failures` and `backoff_until` alone, so the peer's other
/// deliveries continue on the next tick. A [`FailureScope::NotNow`] failure is
/// treated the same, except that it is scheduled for a re-drive.
async fn handle_transfer_failure_scoped(
    db: &PgPool,
    task: &Claimed<TaskRow>,
    error_message: &str,
    retry_policy: SyncRetryPolicy,
    scope: FailureScope,
) {
    // Mark task as failed with updated retry count (owner only). If the claim
    // was lost, the current owner drives the task's fate; skip the peer
    // backoff/counter updates too so this stale worker cannot double-penalize
    // the peer for one logical attempt.
    let (decision, failed) = if scope == FailureScope::Unreachable {
        mark_unreachable_failure(db, task, error_message).await
    } else {
        let decision = match scope {
            FailureScope::Item | FailureScope::NotNow => RetryDecision::PermanentlyFailed {
                total_attempts: (task.retry_count + 1).max(task.max_retries),
            },
            _ => evaluate_task_failure(task.retry_count, task.max_retries),
        };
        // An answered attempt ends a run of unreachable ones (#6134). A peer
        // failure that spends the last attempt schedules a re-drive (#6457);
        // an item rejection never does, one the peer cannot do yet does.
        let redrive = match scope {
            FailureScope::NotNow => true,
            _ => scope == FailureScope::Peer && !decision.is_retriable(),
        };
        let failed = sqlx::query(
            r#"
            UPDATE sync_tasks
            SET status = 'failed',
                completed_at = NOW(),
                error_message = $2,
                retry_count = $3,
                unreachable_since = NULL,
                redrive_after = CASE WHEN $5 THEN NOW() + make_interval(
                    secs => LEAST($6::FLOAT8 * power(2, LEAST(redrive_count, 30)), $7::FLOAT8)
                ) END,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND status = 'in_progress'
              AND claim_token = $4
            "#,
        )
        .bind(task.id)
        .bind(error_message)
        .bind(decision.new_retry_count())
        .bind(task.claim_token())
        .bind(redrive)
        .bind(sync_task_redrive_base_secs() as f64)
        .bind(sync_task_redrive_max_secs() as f64)
        .execute(db)
        .await
        .map(|r| r.rows_affected() == 1);
        (decision, failed)
    };

    match failed {
        Ok(true) => {
            crate::services::metrics_service::record_replication_transfer(
                task.peer_instance_id,
                false,
                0,
            );
        }
        Ok(false) => {
            tracing::warn!(
                "Sync task {} failed here but its claim was lost (expired and recovered); \
                 skipping task/peer failure bookkeeping",
                task.id
            );
            return;
        }
        Err(e) => {
            tracing::warn!("Failed to mark sync task {} failed: {e}", task.id);
            return;
        }
    }

    if matches!(scope, FailureScope::Item | FailureScope::NotNow) {
        tracing::warn!(
            "Sync task {} rejected by the peer for artifact '{}'; {} and \
             not backing off the peer: {}",
            task.id,
            task.artifact_path,
            if scope == FailureScope::NotNow {
                "trying it again later"
            } else {
                "not retrying it"
            },
            error_message
        );
        let _ = sqlx::query(
            r#"
            UPDATE peer_instances
            SET
                active_transfers = GREATEST(active_transfers - 1, 0),
                transfer_failures_total = transfer_failures_total + 1,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(task.peer_instance_id)
        .execute(db)
        .await;
        rearm_if_superseded(db, task).await;
        return;
    }

    let log_msg = if scope == FailureScope::Unreachable && decision.is_retriable() {
        format!(
            "Sync task {} could not reach the peer (attempt not counted, {}/{} used), \
             will retry after peer recovery: {}",
            task.id, task.retry_count, task.max_retries, error_message
        )
    } else if scope == FailureScope::Unreachable {
        format!(
            "Sync task {} permanently failed: the peer has been unreachable for more than \
             {} s (SYNC_TASK_UNREACHABLE_MAX_SECS): {}",
            task.id,
            sync_task_unreachable_max_secs(),
            error_message
        )
    } else {
        format_retry_log(task.id, &decision, error_message)
    };
    if decision.is_retriable() {
        tracing::info!("{}", log_msg);
    } else {
        tracing::warn!("{}", log_msg);
    }

    // Fetch current consecutive_failures to compute backoff.
    let consecutive: i32 =
        sqlx::query_scalar("SELECT consecutive_failures FROM peer_instances WHERE id = $1")
            .bind(task.peer_instance_id)
            .fetch_one(db)
            .await
            .unwrap_or(0);

    let backoff = retry_policy.calculate_backoff(consecutive);

    // Update peer instance: decrement active_transfers, bump failure counters, set backoff.
    let _ = sqlx::query(
        r#"
        UPDATE peer_instances
        SET
            active_transfers = GREATEST(active_transfers - 1, 0),
            consecutive_failures = consecutive_failures + 1,
            transfer_failures_total = transfer_failures_total + 1,
            backoff_until = NOW() + $2::INTERVAL,
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(task.peer_instance_id)
    .bind(format!("{} seconds", backoff.as_secs()))
    .execute(db)
    .await;

    // Without probes a demoted peer waits for its own heartbeat to come back
    if env_bool("PEER_HEARTBEAT_ENABLED", true) {
        if let Err(e) =
            demote_failing_peer(db, task.peer_instance_id, peer_degraded_failure_threshold()).await
        {
            tracing::warn!("Failed to demote peer {}: {e}", task.peer_instance_id);
        }
    }

    rearm_if_superseded(db, task).await;
}

/// Default of `SYNC_TASK_UNREACHABLE_MAX_SECS`: how long a task may keep
/// failing to reach its peer before it is failed for good (#6134).
pub(crate) const DEFAULT_SYNC_TASK_UNREACHABLE_MAX_SECS: u64 = 86_400;

/// `SYNC_TASK_UNREACHABLE_MAX_SECS` (at least 60): a task whose transfers
/// have not reached the peer for this long, counted from the first such
/// failure in an unbroken run of them, is failed for good on the next one.
pub(crate) fn sync_task_unreachable_max_secs() -> u64 {
    env_u64_min(
        "SYNC_TASK_UNREACHABLE_MAX_SECS",
        DEFAULT_SYNC_TASK_UNREACHABLE_MAX_SECS,
        60,
    )
}

/// Record a [`FailureScope::Unreachable`] failure (#6134). The attempt does
/// not use up the task's retry budget, but the run of unreachable failures
/// is bounded: `unreachable_since` stamps the first, and a failure after
/// [`sync_task_unreachable_max_secs`] makes the task permanently failed
/// (visible as `failed` with an error naming the limit), so a peer that
/// stays online but never accepts a connection from here (a one-way
/// firewall, a TLS certificate this side refuses, a dead scored endpoint)
/// does not keep a task retrying forever. One statement, claim-guarded like
/// the other failure write; `Ok(false)` when the claim was lost.
async fn mark_unreachable_failure(
    db: &PgPool,
    task: &Claimed<TaskRow>,
    error_message: &str,
) -> (RetryDecision, Result<bool, sqlx::Error>) {
    let limit = sync_task_unreachable_max_secs();
    let row: Result<Option<(bool, i32)>, sqlx::Error> = sqlx::query_as(
        r#"
        UPDATE sync_tasks st
        SET status = 'failed',
            completed_at = NOW(),
            error_message = CASE WHEN o.expired
                THEN 'peer unreachable for more than ' || $3::BIGINT || ' s: ' || $2
                ELSE $2 END,
            retry_count = CASE WHEN o.expired
                THEN GREATEST(st.retry_count + 1, st.max_retries)
                ELSE st.retry_count END,
            unreachable_since = COALESCE(st.unreachable_since, NOW()),
            redrive_after = NULL,
            claimed_by = NULL,
            claim_token = NULL,
            claim_expires_at = NULL
        FROM (
            SELECT id,
                   (unreachable_since IS NOT NULL
                    AND unreachable_since <= NOW() - make_interval(secs => $3::BIGINT::FLOAT8))
                       AS expired
            FROM sync_tasks
            WHERE id = $1
        ) o
        WHERE st.id = o.id
          AND st.status = 'in_progress'
          AND st.claim_token = $4
        RETURNING o.expired, st.retry_count
        "#,
    )
    .bind(task.id)
    .bind(error_message)
    .bind(limit as i64)
    .bind(task.claim_token())
    .fetch_optional(db)
    .await;
    match row {
        Ok(Some((true, total_attempts))) => {
            metrics::counter!("ak_sync_task_unreachable_failures_total", "outcome" => "exhausted")
                .increment(1);
            (
                RetryDecision::PermanentlyFailed { total_attempts },
                Ok(true),
            )
        }
        Ok(Some((false, attempt))) => {
            metrics::counter!("ak_sync_task_unreachable_failures_total", "outcome" => "retrying")
                .increment(1);
            (
                RetryDecision::WillRetry {
                    attempt,
                    max_retries: task.max_retries,
                },
                Ok(true),
            )
        }
        Ok(None) => (
            RetryDecision::PermanentlyFailed { total_attempts: 0 },
            Ok(false),
        ),
        Err(e) => (
            RetryDecision::PermanentlyFailed { total_attempts: 0 },
            Err(e),
        ),
    }
}

/// Build the full URL for uploading an artifact to a remote peer.
pub(crate) fn build_transfer_url(
    peer_endpoint: &str,
    repository_key: &str,
    artifact_path: &str,
) -> String {
    format!(
        "{}/api/v1/repositories/{}/artifacts/{}",
        peer_endpoint.trim_end_matches('/'),
        repository_key,
        encode_artifact_path(artifact_path)
    )
}

/// Transfer URL for one task (#4916). A Maven plugin-prefix mapping must go
/// through the Maven upload route, not the generic artifact route: only the
/// Maven route recognises the `<plugins>` document and stores it at the
/// path-based key the Maven download handler reads.
fn build_transfer_url_for_task(peer_endpoint: &str, task: &TaskRow) -> String {
    if is_maven_plugin_prefix_metadata_task(task) {
        format!(
            "{}/maven/{}/{}",
            peer_endpoint.trim_end_matches('/'),
            task.repository_key,
            encode_artifact_path(&task.artifact_path)
        )
    } else {
        build_transfer_url(peer_endpoint, &task.repository_key, &task.artifact_path)
    }
}

/// Build the full URL for deleting an artifact from a remote peer.
pub(crate) fn build_delete_url(
    peer_endpoint: &str,
    repository_key: &str,
    artifact_path: &str,
) -> String {
    format!(
        "{}/api/v1/repositories/{}/artifacts/{}",
        peer_endpoint.trim_end_matches('/'),
        repository_key,
        encode_artifact_path(artifact_path)
    )
}

/// Build the URL of a retraction: a delete the peer carries out only while the
/// artifact at the path has the sha256 `checksum`. A route of its own, not a
/// parameter of [`build_delete_url`]'s, which a peer that does not know it
/// would ignore and delete by path.
fn build_retract_url(
    peer_endpoint: &str,
    repository_key: &str,
    checksum: &str,
    artifact_path: &str,
) -> String {
    format!(
        "{}/api/v1/repositories/{}/artifacts-by-sha256/{}/{}",
        peer_endpoint.trim_end_matches('/'),
        repository_key,
        checksum.trim().to_ascii_lowercase(),
        encode_artifact_path(artifact_path)
    )
}

fn encode_artifact_path(path: &str) -> String {
    path.split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_path_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());

    for byte in segment.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(*byte as char)
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }

    encoded
}

/// Build the URL to initialize a resumable upload session on a peer.
pub(crate) fn build_chunked_upload_session_url(peer_endpoint: &str) -> String {
    format!("{}/api/v1/uploads", peer_endpoint.trim_end_matches('/'))
}

fn build_chunked_upload_session_body(task: &TaskRow, chunk_size: i32) -> serde_json::Value {
    serde_json::json!({
        "repository_key": task.repository_key,
        "artifact_path": task.artifact_path,
        "artifact_name": task.artifact_name,
        "artifact_version": task.artifact_version,
        "artifact_metadata_format": task.artifact_metadata_format,
        "artifact_metadata": task.artifact_metadata,
        "artifact_metadata_properties": task.artifact_metadata_properties,
        "package_description": task.package_description,
        "package_metadata": task.package_metadata,
        "total_size": task.artifact_size,
        "checksum_sha256": task.checksum_sha256,
        "chunk_size": chunk_size,
        "content_type": task.content_type,
        // #6527: optional; a receiver that does not know it ignores it.
        "indexed_at": task
            .artifact_indexed_at
            .map(crate::services::index_time::format_replicated),
    })
}

/// Build the ordered header set for a single-request replication PUT.
///
/// Returns `(name, value)` pairs in the exact order the receiving peer's upload
/// handler expects: bearer auth, the replication marker, content type, the
/// artifact name/version/path metadata, and finally the source SHA-256 the peer
/// re-verifies against the streamed bytes. A missing artifact version is sent as
/// an empty string, matching the direct-upload contract.
fn replication_put_headers(task: &TaskRow, peer_api_key: &str) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("Authorization", format!("Bearer {}", peer_api_key)),
        (
            REPLICATION_REQUEST_HEADER,
            REPLICATION_REQUEST_VALUE.to_string(),
        ),
        ("Content-Type", task.content_type.clone()),
        ("X-Artifact-Name", task.artifact_name.clone()),
        (
            "X-Artifact-Version",
            task.artifact_version.clone().unwrap_or_default(),
        ),
        ("X-Artifact-Path", task.artifact_path.clone()),
        (CHECKSUM_SHA256_HEADER, task.checksum_sha256.clone()),
    ];
    // #6527: optional, so a receiver of any version accepts the PUT.
    if let Some(at) = task.artifact_indexed_at {
        headers.push((
            crate::services::index_time::INDEXED_AT_HEADER,
            crate::services::index_time::format_replicated(at),
        ));
    }
    headers
}

/// Extract the resumable upload session id from a peer's init response body.
///
/// The peer returns a JSON object containing a `session_id` string field. This
/// returns `None` when the field is absent, not a string, or not a valid UUID —
/// in every one of those cases the caller treats the init as failed.
pub(crate) fn parse_chunked_session_id(session: &serde_json::Value) -> Option<Uuid> {
    session["session_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Decide whether a peer's response to a replicated delete counts as success.
///
/// Any 2xx status is success. `404 Not Found` is also treated as success because
/// the artifact may already be absent on the peer (idempotent delete); retrying
/// would never make it "more deleted".
pub(crate) fn delete_response_is_success(status: u16) -> bool {
    (200..300).contains(&status) || status == 404
}

/// Placeholder used when a peer's HTTP error response body cannot be read.
///
/// Shared by every transfer path so a network error while reading the body of
/// an already-failed response never masks the original status code.
pub(crate) fn unreadable_response_body() -> String {
    "<unreadable>".to_string()
}

/// Build the error message for a peer that returned a non-success status during
/// replication, in the form `"<action> <status>: <body>"`.
///
/// `action` describes the replication step that failed (e.g.
/// `"Remote peer returned"` or `"Chunked upload init returned"`).
pub(crate) fn format_peer_response_failure(action: &str, status: u16, body: &str) -> String {
    format!("{action} {status}: {body}")
}

/// Build the URL to upload one chunk to a resumable upload session.
pub(crate) fn build_chunked_upload_chunk_url(peer_endpoint: &str, session_id: &Uuid) -> String {
    format!(
        "{}/api/v1/uploads/{}",
        peer_endpoint.trim_end_matches('/'),
        session_id
    )
}

/// Build the URL to finalize a resumable upload session.
pub(crate) fn build_chunked_upload_complete_url(peer_endpoint: &str, session_id: &Uuid) -> String {
    format!(
        "{}/api/v1/uploads/{}/complete",
        peer_endpoint.trim_end_matches('/'),
        session_id
    )
}

/// Build the RFC 9110 byte range header for one chunk.
pub(crate) fn build_content_range(byte_offset: i64, byte_length: i32, total_size: i64) -> String {
    let end = byte_offset + byte_length as i64 - 1;
    format!("bytes {}-{}/{}", byte_offset, end, total_size)
}

async fn cancel_chunked_upload_session(
    client: &reqwest::Client,
    peer_endpoint: &str,
    peer_api_key: &str,
    session_id: &Uuid,
) {
    let url = build_chunked_upload_chunk_url(peer_endpoint, session_id);
    if let Err(e) = client
        .delete(&url)
        .header("Authorization", format!("Bearer {}", peer_api_key))
        .header(REPLICATION_REQUEST_HEADER, REPLICATION_REQUEST_VALUE)
        .send()
        .await
    {
        tracing::warn!(
            session_id = %session_id,
            error = %e,
            "Failed to cancel remote chunked upload session after transfer error"
        );
    }
}

/// Read the configured chunked transfer threshold from `SYNC_CHUNKED_THRESHOLD_BYTES`,
/// falling back to `DEFAULT_CHUNKED_THRESHOLD_BYTES` (100 MB).
pub(crate) fn chunked_threshold_bytes() -> i64 {
    std::env::var("SYNC_CHUNKED_THRESHOLD_BYTES")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_CHUNKED_THRESHOLD_BYTES)
}

/// Read the configured chunk size from `SYNC_CHUNK_SIZE_BYTES`,
/// falling back to `DEFAULT_SYNC_CHUNK_SIZE_BYTES` (50 MB).
pub(crate) fn sync_chunk_size_bytes() -> i32 {
    std::env::var("SYNC_CHUNK_SIZE_BYTES")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(DEFAULT_SYNC_CHUNK_SIZE_BYTES)
}

/// Decide whether a given artifact size should use chunked transfer.
pub(crate) fn should_use_chunked_transfer(artifact_size: i64, threshold: i64) -> bool {
    artifact_size >= threshold
}

fn task_has_replication_metadata(task: &TaskRow) -> bool {
    (task.artifact_metadata_format.is_some() && task.artifact_metadata.is_some())
        || task.package_description.is_some()
        || task.package_metadata.is_some()
}

/// True for a Maven group-level plugin-prefix document (#4916). Unlike other
/// metadata-carrying tasks it must travel through the receiver's Maven upload
/// route as a single PUT: that route recognises the `<plugins>` document and
/// stores it at the path-based key with a row, which the generic chunked
/// completion cannot do.
fn is_maven_plugin_prefix_metadata_task(task: &TaskRow) -> bool {
    task.artifact_metadata_format.as_deref() == Some("maven")
        && task
            .artifact_metadata
            .as_ref()
            .and_then(|metadata| metadata.get("pluginPrefixMetadata"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
}

fn should_use_chunked_transfer_for_task(task: &TaskRow, threshold: i64) -> bool {
    if is_maven_plugin_prefix_metadata_task(task) {
        return false;
    }
    should_use_chunked_transfer(task.artifact_size, threshold)
        || task_has_replication_metadata(task)
}

/// Compute the list of (chunk_index, byte_offset, byte_length) for a given
/// total size and chunk size.
pub(crate) fn compute_chunk_ranges(total_size: i64, chunk_size: i32) -> Vec<(i32, i64, i32)> {
    if total_size <= 0 || chunk_size <= 0 {
        return vec![];
    }
    let total_chunks = ((total_size as f64) / (chunk_size as f64)).ceil() as i32;
    (0..total_chunks)
        .map(|i| {
            let byte_offset = (i as i64) * (chunk_size as i64);
            let byte_length = if i == total_chunks - 1 {
                (total_size - byte_offset) as i32
            } else {
                chunk_size
            };
            (i, byte_offset, byte_length)
        })
        .collect()
}

/// Compute the number of available transfer slots for a peer.
/// Returns 0 or negative if the peer is at or over capacity.
pub(crate) fn compute_available_slots(
    concurrent_transfers_limit: Option<i32>,
    active_transfers: i32,
) -> i32 {
    let max_concurrent = concurrent_transfers_limit.unwrap_or(5);
    max_concurrent - active_transfers
}

// ── Pure helper functions ───────────────────────────────────────────────────

/// Check if an artifact name/version matches the replication filter.
/// Returns true if the artifact should be replicated.
///
/// The filter is a JSON object with optional `include_patterns` and
/// `exclude_patterns` arrays.  When `include_patterns` is non-empty, at least
/// one pattern must match.  Any matching `exclude_patterns` entry rejects the
/// artifact.  A `None` filter (or null JSON) means replicate everything.
fn matches_replication_filter(
    artifact_identifier: &str,
    filter: Option<&serde_json::Value>,
) -> bool {
    let filter = match filter {
        Some(f) => f,
        None => return true, // No filter = replicate everything
    };

    // Check include patterns (if specified, at least one must match).
    if let Some(includes) = filter.get("include_patterns").and_then(|v| v.as_array()) {
        if !includes.is_empty() {
            let mut any_match = false;
            for pattern in includes {
                if let Some(pat_str) = pattern.as_str() {
                    match regex::Regex::new(pat_str) {
                        Ok(re) => {
                            if re.is_match(artifact_identifier) {
                                any_match = true;
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::warn!("Invalid replication filter regex '{}': {}", pat_str, e);
                            return false;
                        }
                    }
                }
            }
            if !any_match {
                return false;
            }
        }
    }

    // Check exclude patterns (if any match, exclude).
    if let Some(excludes) = filter.get("exclude_patterns").and_then(|v| v.as_array()) {
        for pattern in excludes {
            if let Some(pat_str) = pattern.as_str() {
                match regex::Regex::new(pat_str) {
                    Ok(re) => {
                        if re.is_match(artifact_identifier) {
                            return false;
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Invalid replication filter regex '{}': {}", pat_str, e);
                    }
                }
            }
        }
    }

    true
}

/// Calculate backoff duration from consecutive failure count using the default
/// retry policy.
pub fn calculate_backoff(consecutive_failures: i32) -> Duration {
    SyncRetryPolicy::from_env().calculate_backoff(consecutive_failures)
}

pub(crate) fn calculate_configured_backoff(
    consecutive_failures: i32,
    base_secs: u64,
    max_secs: u64,
) -> Duration {
    let failures = consecutive_failures.max(0) as u32;
    let capped_base = base_secs.max(1);
    let capped_max = max_secs.max(1);
    let secs = std::cmp::min(
        capped_max,
        capped_base.saturating_mul(2u64.saturating_pow(failures)),
    );
    Duration::from_secs(secs)
}

/// Check whether a given time falls within a sync window.
///
/// Handles windows that wrap past midnight (e.g. 22:00 - 06:00).
pub fn is_within_sync_window(start: NaiveTime, end: NaiveTime, now: NaiveTime) -> bool {
    if start <= end {
        // Same-day window: e.g. 02:00 - 06:00
        now >= start && now < end
    } else {
        // Overnight window: e.g. 22:00 - 06:00
        now >= start || now < end
    }
}

/// Parse a timezone string into a UTC offset in seconds.
///
/// Supports:
///   - `"UTC"` → 0
///   - Fixed offsets: `"+05:30"`, `"-08:00"`, `"+0530"`, `"-0800"`
///   - IANA-style common abbreviations as best-effort:
///     `"EST"` → -5h, `"PST"` → -8h, `"CET"` → +1h, etc.
///
/// Falls back to 0 (UTC) for unrecognized values.
fn parse_utc_offset_secs(tz: &str) -> i64 {
    let tz = tz.trim();

    if tz.eq_ignore_ascii_case("UTC") || tz.eq_ignore_ascii_case("GMT") {
        return 0;
    }

    // Try parsing fixed offset like "+05:30", "-08:00", "+0530", "-0800"
    if tz.starts_with('+') || tz.starts_with('-') {
        let sign: i64 = if tz.starts_with('-') { -1 } else { 1 };
        let digits = &tz[1..];
        let (hours, minutes) = if digits.contains(':') {
            let parts: Vec<&str> = digits.split(':').collect();
            if parts.len() == 2 {
                (
                    parts[0].parse::<i64>().unwrap_or(0),
                    parts[1].parse::<i64>().unwrap_or(0),
                )
            } else {
                return 0;
            }
        } else if digits.len() == 4 {
            (
                digits[..2].parse::<i64>().unwrap_or(0),
                digits[2..].parse::<i64>().unwrap_or(0),
            )
        } else {
            return 0;
        };
        return sign * (hours * 3600 + minutes * 60);
    }

    // Common abbreviations (best-effort).
    match tz.to_uppercase().as_str() {
        "EST" => -5 * 3600,
        "EDT" => -4 * 3600,
        "CST" => -6 * 3600,
        "CDT" => -5 * 3600,
        "MST" => -7 * 3600,
        "MDT" => -6 * 3600,
        "PST" => -8 * 3600,
        "PDT" => -7 * 3600,
        "CET" => 3600,
        "CEST" => 2 * 3600,
        "EET" => 2 * 3600,
        "EEST" => 3 * 3600,
        "IST" => 5 * 3600 + 1800,
        "JST" => 9 * 3600,
        "AEST" => 10 * 3600,
        "AEDT" => 11 * 3600,
        "NZST" => 12 * 3600,
        "NZDT" => 13 * 3600,
        _ => {
            tracing::warn!(
                "Unrecognized timezone '{}', defaulting to UTC for sync window",
                tz
            );
            0
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    #[tokio::test(start_paused = true)]
    async fn oci_transfer_can_exceed_one_window_when_progressing_7034() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let bytes = AtomicU64::new(0);
        let window = Duration::from_secs(4);
        let upload = async {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                bytes.fetch_add(4096, Ordering::Relaxed);
            }
            "response"
        };
        let start = tokio::time::Instant::now();
        assert_eq!(
            super::wait_for_oci_response(upload, &bytes, window)
                .await
                .unwrap(),
            "response"
        );
        assert!(start.elapsed() > window);
    }

    #[tokio::test(start_paused = true)]
    async fn oci_transfer_times_out_after_progress_stops_7034() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let bytes = AtomicU64::new(0);
        let window = Duration::from_secs(4);
        let upload = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            bytes.fetch_add(4096, Ordering::Relaxed);
            std::future::pending::<()>().await;
        };
        assert!(super::wait_for_oci_response(upload, &bytes, window)
            .await
            .is_err());
    }

    use super::*;
    use crate::services::repo_selector_service::RepoSelector;
    use crate::services::sync_policy_service::{
        ArtifactFilter, CreateSyncPolicyRequest, PeerSelector, SyncPolicyService,
    };
    use bytes::Bytes;
    use chrono::NaiveTime;
    use futures::stream::BoxStream;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::time::Duration;

    struct RangeRecordingBackend {
        data: Bytes,
        range_calls: Mutex<Vec<(String, u64, usize)>>,
        stream_calls: AtomicUsize,
    }

    impl RangeRecordingBackend {
        fn new(data: &'static [u8]) -> Self {
            Self {
                data: Bytes::from_static(data),
                range_calls: Mutex::new(Vec::new()),
                stream_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for RangeRecordingBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }

        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(self.data.clone())
        }

        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }

        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }

        async fn get_stream(
            &self,
            _key: &str,
        ) -> crate::error::Result<BoxStream<'static, crate::error::Result<Bytes>>> {
            self.stream_calls.fetch_add(1, Ordering::SeqCst);
            Err(crate::error::AppError::Storage(
                "get_stream should not be used for chunk reads".to_string(),
            ))
        }

        async fn get_range(
            &self,
            key: &str,
            offset: u64,
            length: usize,
        ) -> crate::error::Result<Bytes> {
            self.range_calls
                .lock()
                .unwrap()
                .push((key.to_string(), offset, length));

            let start = offset as usize;
            if start >= self.data.len() {
                return Ok(Bytes::new());
            }

            let end = start.saturating_add(length).min(self.data.len());
            Ok(self.data.slice(start..end))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    fn test_task(storage_backend: &str) -> TaskRow {
        TaskRow {
            id: Uuid::new_v4(),
            peer_instance_id: Uuid::new_v4(),
            artifact_id: Some(Uuid::new_v4()),
            priority: 0,
            storage_key: "object-key".to_string(),
            artifact_size: 26,
            artifact_name: "artifact.bin".to_string(),
            artifact_version: None,
            artifact_path: "path/artifact.bin".to_string(),
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            repository_key: "repo".to_string(),
            repository_id: Some(Uuid::new_v4()),
            repository_storage_backend: storage_backend.to_string(),
            repository_storage_path: String::new(),
            content_type: "application/octet-stream".to_string(),
            checksum_sha256: "source-sha256".to_string(),
            artifact_indexed_at: None,
            artifact_index_pending: false,
            task_type: "push".to_string(),
            replication_filter: None,
            retry_count: 0,
            max_retries: DEFAULT_MAX_RETRIES,
        }
    }

    #[tokio::test]
    async fn test_read_artifact_chunk_uses_storage_range_read() {
        let backend = Arc::new(RangeRecordingBackend::new(b"abcdefghijklmnopqrstuvwxyz"));
        let mut backends: HashMap<String, Arc<dyn crate::storage::StorageBackend>> = HashMap::new();
        backends.insert("s3-peer".to_string(), backend.clone());
        let registry = StorageRegistry::new(backends, "s3-peer".to_string());
        let task = test_task("s3-peer");

        let chunk = read_artifact_chunk_from_storage(&registry, &task, 5, 8)
            .await
            .unwrap();

        assert_eq!(chunk, b"fghijklm");
        assert_eq!(
            *backend.range_calls.lock().unwrap(),
            vec![("object-key".to_string(), 5, 8)]
        );
        assert_eq!(backend.stream_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_read_artifact_chunk_rejects_short_range_read() {
        let backend = Arc::new(RangeRecordingBackend::new(b"abcdefghijklmnopqrstuvwxyz"));
        let mut backends: HashMap<String, Arc<dyn crate::storage::StorageBackend>> = HashMap::new();
        backends.insert("s3-peer".to_string(), backend);
        let registry = StorageRegistry::new(backends, "s3-peer".to_string());
        let task = test_task("s3-peer");

        let err = read_artifact_chunk_from_storage(&registry, &task, 24, 4)
            .await
            .unwrap_err();

        assert!(err.contains("Failed to read complete chunk"));
        assert!(err.contains("got=2"));
    }

    #[test]
    fn test_replication_upload_checksum_header_matches_put_handler() {
        assert_eq!(CHECKSUM_SHA256_HEADER, "x-checksum-sha256");
    }

    /// Storage backend whose reads always fail, used to exercise the storage
    /// error-handling branches in the transfer path without a real backend.
    struct FailingReadBackend;

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for FailingReadBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }

        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Err(crate::error::AppError::Storage("boom-get".to_string()))
        }

        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }

        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }

        async fn get_stream(
            &self,
            _key: &str,
        ) -> crate::error::Result<BoxStream<'static, crate::error::Result<Bytes>>> {
            Err(crate::error::AppError::Storage("boom-stream".to_string()))
        }

        async fn get_range(
            &self,
            _key: &str,
            _offset: u64,
            _length: usize,
        ) -> crate::error::Result<Bytes> {
            Err(crate::error::AppError::Storage("boom-range".to_string()))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    fn registry_with(
        name: &str,
        backend: Arc<dyn crate::storage::StorageBackend>,
    ) -> StorageRegistry {
        let mut backends: HashMap<String, Arc<dyn crate::storage::StorageBackend>> = HashMap::new();
        backends.insert(name.to_string(), backend);
        StorageRegistry::new(backends, name.to_string())
    }

    #[test]
    fn test_storage_for_task_resolves_registered_backend() {
        let registry = registry_with("s3-peer", Arc::new(FailingReadBackend));
        let task = test_task("s3-peer");
        assert!(storage_for_task(&registry, &task).is_ok());
    }

    #[test]
    fn test_storage_for_task_reports_unresolvable_backend() {
        let registry = registry_with("s3-peer", Arc::new(FailingReadBackend));
        let task = test_task("does-not-exist");
        let err = match storage_for_task(&registry, &task) {
            Ok(_) => panic!("expected unresolvable backend to error"),
            Err(e) => e,
        };
        assert!(err.contains("Failed to resolve storage backend"));
        assert!(err.contains("does-not-exist"));
    }

    #[tokio::test]
    async fn test_read_artifact_from_storage_success() {
        let backend = Arc::new(RangeRecordingBackend::new(b"hello-world"));
        let registry = registry_with("s3-peer", backend);
        let task = test_task("s3-peer");

        let bytes = read_artifact_from_storage(&registry, &task).await.unwrap();
        assert_eq!(bytes, b"hello-world");
    }

    #[tokio::test]
    async fn test_read_artifact_from_storage_reports_backend_error() {
        let registry = registry_with("s3-peer", Arc::new(FailingReadBackend));
        let task = test_task("s3-peer");

        let err = read_artifact_from_storage(&registry, &task)
            .await
            .unwrap_err();
        assert!(err.contains("Failed to read"));
        assert!(err.contains("boom-get"));
    }

    #[tokio::test]
    async fn test_read_artifact_chunk_zero_length_short_circuits_without_backend_call() {
        let registry = registry_with("s3-peer", Arc::new(FailingReadBackend));
        let task = test_task("s3-peer");

        // A zero-length chunk must return empty bytes without ever touching the
        // backend (which would otherwise error).
        let chunk = read_artifact_chunk_from_storage(&registry, &task, 0, 0)
            .await
            .unwrap();
        assert!(chunk.is_empty());
    }

    #[tokio::test]
    async fn test_read_artifact_chunk_reports_backend_range_error() {
        let registry = registry_with("s3-peer", Arc::new(FailingReadBackend));
        let task = test_task("s3-peer");

        let err = read_artifact_chunk_from_storage(&registry, &task, 5, 8)
            .await
            .unwrap_err();
        assert!(err.contains("Failed to read range"));
        assert!(err.contains("boom-range"));
    }

    #[test]
    fn test_delete_response_is_success_status_boundaries() {
        // 199 is below the 2xx range; 300 is above it; both must be failures.
        assert!(!delete_response_is_success(199));
        assert!(!delete_response_is_success(300));
        // 299 is the inclusive top of the 2xx range.
        assert!(delete_response_is_success(299));
        // 403/410 are ordinary failures even though they are "not present"-ish.
        assert!(!delete_response_is_success(410));
    }

    #[test]
    fn test_format_peer_response_failure_preserves_multiline_body() {
        let body = "line1\nline2";
        let msg = format_peer_response_failure("Remote peer returned", 422, body);
        assert!(msg.starts_with("Remote peer returned 422: "));
        assert!(msg.ends_with("line1\nline2"));
    }

    // ── replication_put_headers ──────────────────────────────────────────

    #[test]
    fn test_replication_put_headers_order_and_values() {
        let mut task = test_task("s3-peer");
        task.content_type = "application/zip".to_string();
        task.artifact_name = "pkg.bin".to_string();
        task.artifact_version = Some("1.2.3".to_string());
        task.artifact_path = "a/b/pkg.bin".to_string();
        task.checksum_sha256 = "deadbeef".to_string();

        let headers = replication_put_headers(&task, "secret-key");

        assert_eq!(
            headers,
            vec![
                ("Authorization", "Bearer secret-key".to_string()),
                (REPLICATION_REQUEST_HEADER, "true".to_string()),
                ("Content-Type", "application/zip".to_string()),
                ("X-Artifact-Name", "pkg.bin".to_string()),
                ("X-Artifact-Version", "1.2.3".to_string()),
                ("X-Artifact-Path", "a/b/pkg.bin".to_string()),
                (CHECKSUM_SHA256_HEADER, "deadbeef".to_string()),
            ]
        );
    }

    #[test]
    fn test_replication_put_headers_missing_version_sends_empty_string() {
        let mut task = test_task("s3-peer");
        task.artifact_version = None;

        let headers = replication_put_headers(&task, "k");
        let version = headers
            .iter()
            .find(|(name, _)| *name == "X-Artifact-Version")
            .map(|(_, value)| value.clone());
        assert_eq!(version, Some(String::new()));
    }

    // ── parse_chunked_session_id ─────────────────────────────────────────

    #[test]
    fn test_parse_chunked_session_id_accepts_valid_uuid() {
        let id = Uuid::new_v4();
        let body = serde_json::json!({ "session_id": id.to_string() });
        assert_eq!(parse_chunked_session_id(&body), Some(id));
    }

    #[test]
    fn test_parse_chunked_session_id_rejects_missing_field() {
        let body = serde_json::json!({ "other": "value" });
        assert_eq!(parse_chunked_session_id(&body), None);
    }

    #[test]
    fn test_parse_chunked_session_id_rejects_non_string_field() {
        let body = serde_json::json!({ "session_id": 1234 });
        assert_eq!(parse_chunked_session_id(&body), None);
    }

    #[test]
    fn test_parse_chunked_session_id_rejects_malformed_uuid() {
        let body = serde_json::json!({ "session_id": "not-a-uuid" });
        assert_eq!(parse_chunked_session_id(&body), None);
    }

    #[test]
    fn test_parse_chunked_session_id_rejects_null_and_non_object() {
        let null_field = serde_json::json!({ "session_id": serde_json::Value::Null });
        assert_eq!(parse_chunked_session_id(&null_field), None);

        let array_body = serde_json::json!(["session_id"]);
        assert_eq!(parse_chunked_session_id(&array_body), None);
    }

    #[test]
    fn test_parse_chunked_session_id_accepts_hyphenated_uuid_roundtrip() {
        let id = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap();
        let body = serde_json::json!({ "session_id": "123e4567-e89b-12d3-a456-426614174000" });
        assert_eq!(parse_chunked_session_id(&body), Some(id));
    }

    // ── chunk reads at multiple offsets ──────────────────────────────────

    #[tokio::test]
    async fn test_read_artifact_chunk_reads_distinct_offsets() {
        let backend = Arc::new(RangeRecordingBackend::new(b"0123456789"));
        let registry = registry_with("s3-peer", backend.clone());
        let task = test_task("s3-peer");

        let head = read_artifact_chunk_from_storage(&registry, &task, 0, 4)
            .await
            .unwrap();
        assert_eq!(head, b"0123");

        let tail = read_artifact_chunk_from_storage(&registry, &task, 6, 4)
            .await
            .unwrap();
        assert_eq!(tail, b"6789");

        let calls = backend.range_calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                ("object-key".to_string(), 0, 4),
                ("object-key".to_string(), 6, 4),
            ]
        );
    }

    #[test]
    fn test_build_chunked_upload_session_body_serializes_absent_version_as_null() {
        let mut task = test_task("filesystem");
        task.artifact_version = None;

        let body = build_chunked_upload_session_body(&task, 1_024);
        assert!(body["artifact_version"].is_null());
        assert_eq!(body["chunk_size"], 1_024);
        assert_eq!(body["total_size"], task.artifact_size);
        assert_eq!(body["checksum_sha256"], task.checksum_sha256);
    }

    // ── delete_response_is_success ───────────────────────────────────────

    #[test]
    fn test_delete_response_is_success_for_2xx() {
        assert!(delete_response_is_success(200));
        assert!(delete_response_is_success(202));
        assert!(delete_response_is_success(299));
    }

    #[test]
    fn test_delete_response_is_success_treats_404_as_idempotent() {
        assert!(delete_response_is_success(404));
    }

    #[test]
    fn test_delete_response_is_success_rejects_other_errors() {
        assert!(!delete_response_is_success(400));
        assert!(!delete_response_is_success(403));
        assert!(!delete_response_is_success(409));
        assert!(!delete_response_is_success(500));
        assert!(!delete_response_is_success(503));
    }

    // ── peer failure message helpers ─────────────────────────────────────

    #[test]
    fn test_unreadable_response_body_placeholder() {
        assert_eq!(unreadable_response_body(), "<unreadable>");
    }

    #[test]
    fn test_format_peer_response_failure_includes_status_and_body() {
        assert_eq!(
            format_peer_response_failure("Remote peer returned", 500, "boom"),
            "Remote peer returned 500: boom"
        );
    }

    #[test]
    fn test_format_peer_response_failure_supports_dynamic_action() {
        assert_eq!(
            format_peer_response_failure("Chunk 3 upload returned", 409, "conflict"),
            "Chunk 3 upload returned 409: conflict"
        );
    }

    #[test]
    fn test_format_peer_response_failure_with_empty_body() {
        assert_eq!(
            format_peer_response_failure("Chunked upload init returned", 502, ""),
            "Chunked upload init returned 502: "
        );
    }

    // ── calculate_backoff ───────────────────────────────────────────────

    #[test]
    fn test_backoff_zero_failures() {
        // Default policy retries every five minutes.
        let d = calculate_backoff(0);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_one_failure() {
        // Default base and max are both 300s, so there is no ramp-up.
        let d = calculate_backoff(1);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_two_failures() {
        let d = calculate_backoff(2);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_three_failures() {
        let d = calculate_backoff(3);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_four_failures() {
        let d = calculate_backoff(4);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_five_failures_capped() {
        let d = calculate_backoff(5);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_large_failures_capped() {
        // Should never exceed 300s regardless of failure count.
        let d = calculate_backoff(100);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_backoff_negative_failures_treated_as_zero() {
        // Negative shouldn't happen but handle gracefully.
        let d = calculate_backoff(-1);
        assert_eq!(d, Duration::from_secs(300));
    }

    #[test]
    fn test_configured_backoff_can_use_old_exponential_shape() {
        assert_eq!(
            calculate_configured_backoff(0, 10, 300),
            Duration::from_secs(10)
        );
        assert_eq!(
            calculate_configured_backoff(1, 10, 300),
            Duration::from_secs(20)
        );
        assert_eq!(
            calculate_configured_backoff(4, 10, 300),
            Duration::from_secs(160)
        );
        assert_eq!(
            calculate_configured_backoff(5, 10, 300),
            Duration::from_secs(300)
        );
    }

    // ── env parsing helpers ─────────────────────────────────────────────

    #[test]
    fn test_env_bool_parses_truthy_and_falsey() {
        let key = "SYNC_TEST_ENV_BOOL_TRUTHY";
        for v in ["1", "true", "TRUE", "yes", "on"] {
            std::env::set_var(key, v);
            assert!(env_bool(key, false), "{v} should be true");
        }
        for v in ["0", "false", "no", "off"] {
            std::env::set_var(key, v);
            assert!(!env_bool(key, true), "{v} should be false");
        }
        std::env::remove_var(key);
    }

    #[test]
    fn test_env_bool_falls_back_on_unset_and_garbage() {
        let key = "SYNC_TEST_ENV_BOOL_FALLBACK";
        std::env::remove_var(key);
        assert!(env_bool(key, true));
        assert!(!env_bool(key, false));
        std::env::set_var(key, "maybe");
        assert!(env_bool(key, true));
        std::env::remove_var(key);
    }

    #[test]
    fn test_env_u64_min_clamps_and_defaults() {
        let key = "SYNC_TEST_ENV_U64";
        std::env::remove_var(key);
        // Unset -> default, but never below min.
        assert_eq!(env_u64_min(key, 5, 10), 10);
        assert_eq!(env_u64_min(key, 50, 10), 50);
        std::env::set_var(key, "3");
        assert_eq!(env_u64_min(key, 50, 10), 10); // parsed value clamped up to min
        std::env::set_var(key, "100");
        assert_eq!(env_u64_min(key, 50, 10), 100);
        std::env::set_var(key, "notanumber");
        assert_eq!(env_u64_min(key, 50, 10), 50); // garbage -> default
        std::env::remove_var(key);
    }

    #[test]
    fn test_env_i32_min_clamps_and_defaults() {
        let key = "SYNC_TEST_ENV_I32";
        std::env::remove_var(key);
        assert_eq!(env_i32_min(key, 3, 1), 3);
        std::env::set_var(key, "0");
        assert_eq!(env_i32_min(key, 3, 1), 1); // clamped up to min
        std::env::set_var(key, "9");
        assert_eq!(env_i32_min(key, 3, 1), 9);
        std::env::set_var(key, "nope");
        assert_eq!(env_i32_min(key, 3, 1), 3);
        std::env::remove_var(key);
    }

    // ── SyncRetryPolicy ─────────────────────────────────────────────────

    #[test]
    fn test_sync_retry_policy_default_is_flat_300s() {
        // The default backoff is flat 300s: base == max == 300, so every
        // attempt waits the full window (the changelog-flagged behavior
        // change from exponential to flat).
        for var in [
            "SYNC_TASK_RETRY_BACKOFF_MAX_SECS",
            "SYNC_TASK_RETRY_BACKOFF_BASE_SECS",
            "SYNC_TASK_MAX_RETRIES",
        ] {
            std::env::remove_var(var);
        }
        let policy = SyncRetryPolicy::from_env();
        assert_eq!(policy.max_retries, DEFAULT_MAX_RETRIES);
        assert_eq!(
            policy.backoff_max_secs,
            DEFAULT_SYNC_TASK_RETRY_BACKOFF_MAX_SECS
        );
        // base defaults to max, so backoff is flat at the max for every attempt.
        assert_eq!(policy.backoff_base_secs, policy.backoff_max_secs);
        assert_eq!(policy.calculate_backoff(0), Duration::from_secs(300));
        assert_eq!(policy.calculate_backoff(5), Duration::from_secs(300));
    }

    // ── interval_ticks_for_secs ─────────────────────────────────────────

    #[test]
    fn test_interval_ticks_for_secs_rounds_up_and_floors_at_one() {
        assert_eq!(interval_ticks_for_secs(60, 10), 6);
        assert_eq!(interval_ticks_for_secs(61, 10), 7); // rounds up
        assert_eq!(interval_ticks_for_secs(5, 10), 1); // never below 1 tick
        assert_eq!(interval_ticks_for_secs(0, 10), 1);
    }

    // ── storage_location_for_task ───────────────────────────────────────

    #[test]
    fn test_storage_location_for_task_uses_repository_columns() {
        let mut task = test_task("s3-peer");
        task.repository_storage_backend = "gcs-east".to_string();
        task.repository_storage_path = "repos/generic".to_string();
        let location = storage_location_for_task(&task);
        assert_eq!(location.backend, "gcs-east");
        assert_eq!(location.path, "repos/generic");
    }

    // ── build_transfer_url / path encoding ──────────────────────────────

    #[test]
    fn test_build_transfer_url_encodes_path_and_trims_slash() {
        let url = build_transfer_url("https://peer.example/", "my-repo", "a b/c+d/e.bin");
        assert_eq!(
            url,
            "https://peer.example/api/v1/repositories/my-repo/artifacts/a%20b/c%2Bd/e.bin"
        );
    }

    #[test]
    fn test_encode_artifact_path_preserves_separators_and_unreserved() {
        assert_eq!(
            encode_artifact_path("foo/bar.baz_1-2~3"),
            "foo/bar.baz_1-2~3"
        );
        assert_eq!(encode_artifact_path("a/b c"), "a/b%20c");
    }

    #[test]
    fn test_percent_encode_path_segment_escapes_reserved_bytes() {
        assert_eq!(percent_encode_path_segment("a b"), "a%20b");
        assert_eq!(percent_encode_path_segment("100%"), "100%25");
        assert_eq!(percent_encode_path_segment("ok-._~"), "ok-._~");
    }

    // ── is_within_sync_window ───────────────────────────────────────────

    #[test]
    fn test_sync_window_same_day_inside() {
        let start = NaiveTime::from_hms_opt(2, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(3, 30, 0).unwrap();
        assert!(is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_same_day_outside_before() {
        let start = NaiveTime::from_hms_opt(2, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(1, 0, 0).unwrap();
        assert!(!is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_same_day_outside_after() {
        let start = NaiveTime::from_hms_opt(2, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        // end is exclusive
        assert!(!is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_same_day_at_start() {
        let start = NaiveTime::from_hms_opt(2, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(2, 0, 0).unwrap();
        // start is inclusive
        assert!(is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_overnight_inside_after_start() {
        let start = NaiveTime::from_hms_opt(22, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(23, 0, 0).unwrap();
        assert!(is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_overnight_inside_before_end() {
        let start = NaiveTime::from_hms_opt(22, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(3, 0, 0).unwrap();
        assert!(is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_overnight_outside() {
        let start = NaiveTime::from_hms_opt(22, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(12, 0, 0).unwrap();
        assert!(!is_within_sync_window(start, end, now));
    }

    #[test]
    fn test_sync_window_full_day() {
        // start == end means empty window (never true).
        let start = NaiveTime::from_hms_opt(0, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(0, 0, 0).unwrap();
        let now = NaiveTime::from_hms_opt(12, 0, 0).unwrap();
        // start <= end, now >= start but now >= end → false
        assert!(!is_within_sync_window(start, end, now));
    }

    // ── parse_utc_offset_secs ───────────────────────────────────────────

    #[test]
    fn test_parse_utc() {
        assert_eq!(parse_utc_offset_secs("UTC"), 0);
        assert_eq!(parse_utc_offset_secs("utc"), 0);
        assert_eq!(parse_utc_offset_secs("GMT"), 0);
    }

    #[test]
    fn test_parse_fixed_offset_colon() {
        assert_eq!(parse_utc_offset_secs("+05:30"), 5 * 3600 + 30 * 60);
        assert_eq!(parse_utc_offset_secs("-08:00"), -8 * 3600);
        assert_eq!(parse_utc_offset_secs("+00:00"), 0);
    }

    #[test]
    fn test_parse_fixed_offset_no_colon() {
        assert_eq!(parse_utc_offset_secs("+0530"), 5 * 3600 + 30 * 60);
        assert_eq!(parse_utc_offset_secs("-0800"), -8 * 3600);
    }

    #[test]
    fn test_parse_common_abbreviations() {
        assert_eq!(parse_utc_offset_secs("EST"), -5 * 3600);
        assert_eq!(parse_utc_offset_secs("PST"), -8 * 3600);
        assert_eq!(parse_utc_offset_secs("CET"), 3600);
        assert_eq!(parse_utc_offset_secs("JST"), 9 * 3600);
        assert_eq!(parse_utc_offset_secs("IST"), 5 * 3600 + 1800);
    }

    #[test]
    fn test_parse_unknown_timezone_defaults_to_utc() {
        assert_eq!(parse_utc_offset_secs("Mars/Olympus"), 0);
        assert_eq!(parse_utc_offset_secs("INVALID"), 0);
    }

    // ── build_transfer_url (extracted pure function) ─────────────────────

    #[test]
    fn test_build_transfer_url_basic() {
        assert_eq!(
            build_transfer_url("https://peer.example.com", "maven-releases", "org/acme/app.jar"),
            "https://peer.example.com/api/v1/repositories/maven-releases/artifacts/org/acme/app.jar"
        );
    }

    #[test]
    fn test_build_transfer_url_trailing_slash() {
        assert_eq!(
            build_transfer_url("https://peer.example.com/", "npm-proxy", "@scope/pkg.tgz"),
            "https://peer.example.com/api/v1/repositories/npm-proxy/artifacts/%40scope/pkg.tgz"
        );
    }

    #[test]
    fn test_build_transfer_url_multiple_trailing_slashes() {
        assert_eq!(
            build_transfer_url(
                "https://peer.example.com///",
                "cargo-local",
                "crates/foo crate"
            ),
            "https://peer.example.com/api/v1/repositories/cargo-local/artifacts/crates/foo%20crate"
        );
    }

    #[test]
    fn test_build_transfer_url_with_port() {
        assert_eq!(
            build_transfer_url("http://localhost:8080", "docker-hub", "v2/name/manifests/latest"),
            "http://localhost:8080/api/v1/repositories/docker-hub/artifacts/v2/name/manifests/latest"
        );
    }

    #[test]
    fn test_build_transfer_url_with_path_prefix() {
        assert_eq!(
            build_transfer_url("https://peer.example.com/v2", "pypi-local", "pkg/file?x=1"),
            "https://peer.example.com/v2/api/v1/repositories/pypi-local/artifacts/pkg/file%3Fx%3D1"
        );
    }

    #[test]
    fn test_build_delete_url_encodes_artifact_path() {
        assert_eq!(
            build_delete_url("https://peer.example.com", "raw", "dir/file name.txt"),
            "https://peer.example.com/api/v1/repositories/raw/artifacts/dir/file%20name.txt"
        );
    }

    // ── compute_available_slots (extracted pure function) ─────────────────

    #[test]
    fn test_compute_available_slots_basic() {
        assert_eq!(compute_available_slots(Some(3), 2), 1);
    }

    #[test]
    fn test_compute_available_slots_at_limit() {
        assert_eq!(compute_available_slots(Some(3), 3), 0);
    }

    #[test]
    fn test_compute_available_slots_over_limit() {
        assert_eq!(compute_available_slots(Some(3), 5), -2);
    }

    #[test]
    fn test_compute_available_slots_default_limit() {
        // None defaults to 5
        assert_eq!(compute_available_slots(None, 2), 3);
    }

    #[test]
    fn test_compute_available_slots_default_limit_at_capacity() {
        assert_eq!(compute_available_slots(None, 5), 0);
    }

    #[test]
    fn test_compute_available_slots_zero_active() {
        assert_eq!(compute_available_slots(Some(10), 0), 10);
    }

    // ── Edge cases: no peers, no tasks ──────────────────────────────────

    #[test]
    fn test_empty_peers_no_panic() {
        let peers: Vec<PeerRow> = vec![];
        assert!(peers.is_empty());
    }

    #[test]
    fn test_empty_tasks_no_dispatch() {
        let tasks: Vec<TaskRow> = vec![];
        assert!(tasks.is_empty());
    }

    // ── Sync window with timezone offset ────────────────────────────────

    #[test]
    fn test_sync_window_with_positive_offset() {
        // Peer timezone is +05:30 (IST).
        // sync_window: 02:00 - 06:00 IST
        // UTC time: 00:00 → IST time: 05:30 → inside window
        let start = NaiveTime::from_hms_opt(2, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();

        let offset_secs = parse_utc_offset_secs("+05:30");
        // Simulate UTC 00:00
        let utc_secs: i64 = 0;
        let local_secs = (utc_secs + offset_secs).rem_euclid(86400);
        let local_time =
            NaiveTime::from_num_seconds_from_midnight_opt(local_secs as u32, 0).unwrap();

        assert_eq!(local_time, NaiveTime::from_hms_opt(5, 30, 0).unwrap());
        assert!(is_within_sync_window(start, end, local_time));
    }

    #[test]
    fn test_sync_window_with_negative_offset() {
        // Peer timezone is -08:00 (PST).
        // sync_window: 22:00 - 06:00 PST (overnight)
        // UTC time: 07:00 → PST time: 23:00 → inside window
        let start = NaiveTime::from_hms_opt(22, 0, 0).unwrap();
        let end = NaiveTime::from_hms_opt(6, 0, 0).unwrap();

        let offset_secs = parse_utc_offset_secs("-08:00");
        // Simulate UTC 07:00
        let utc_secs: i64 = 7 * 3600;
        let local_secs = (utc_secs + offset_secs).rem_euclid(86400);
        let local_time =
            NaiveTime::from_num_seconds_from_midnight_opt(local_secs as u32, 0).unwrap();

        assert_eq!(local_time, NaiveTime::from_hms_opt(23, 0, 0).unwrap());
        assert!(is_within_sync_window(start, end, local_time));
    }

    // ── matches_replication_filter ─────────────────────────────────────

    #[test]
    fn test_matches_replication_filter_no_filter() {
        assert!(matches_replication_filter("anything", None));
    }

    #[test]
    fn test_matches_replication_filter_include_match() {
        let filter = serde_json::json!({
            "include_patterns": ["^v\\d+\\."]
        });
        assert!(matches_replication_filter("v1.2.3", Some(&filter)));
        assert!(!matches_replication_filter("snapshot-1.0", Some(&filter)));
    }

    #[test]
    fn test_matches_replication_filter_exclude_match() {
        let filter = serde_json::json!({
            "exclude_patterns": [".*-SNAPSHOT$"]
        });
        assert!(matches_replication_filter("v1.0.0", Some(&filter)));
        assert!(!matches_replication_filter(
            "v1.0.0-SNAPSHOT",
            Some(&filter)
        ));
    }

    #[test]
    fn test_matches_replication_filter_include_and_exclude() {
        let filter = serde_json::json!({
            "include_patterns": ["^v\\d+\\."],
            "exclude_patterns": [".*-SNAPSHOT$"]
        });
        assert!(matches_replication_filter("v1.0.0", Some(&filter)));
        assert!(!matches_replication_filter(
            "v1.0.0-SNAPSHOT",
            Some(&filter)
        ));
        assert!(!matches_replication_filter("snapshot-1.0", Some(&filter)));
    }

    #[test]
    fn test_matches_replication_filter_invalid_regex() {
        let filter = serde_json::json!({
            "include_patterns": ["[invalid"]
        });
        assert!(!matches_replication_filter("anything", Some(&filter)));
    }

    #[test]
    fn test_matches_replication_filter_empty_patterns() {
        let filter = serde_json::json!({
            "include_patterns": [],
            "exclude_patterns": []
        });
        assert!(matches_replication_filter("anything", Some(&filter)));
    }

    // ── evaluate_task_failure / RetryDecision ───────────────────────────

    #[test]
    fn test_evaluate_first_failure_will_retry() {
        let decision = evaluate_task_failure(0, 3);
        assert_eq!(
            decision,
            RetryDecision::WillRetry {
                attempt: 1,
                max_retries: 3
            }
        );
    }

    #[test]
    fn test_evaluate_second_failure_will_retry() {
        let decision = evaluate_task_failure(1, 3);
        assert_eq!(
            decision,
            RetryDecision::WillRetry {
                attempt: 2,
                max_retries: 3
            }
        );
    }

    #[test]
    fn test_evaluate_at_max_permanently_failed() {
        let decision = evaluate_task_failure(2, 3);
        // retry_count=2, after increment=3, matches max_retries=3 → permanently failed
        assert_eq!(
            decision,
            RetryDecision::PermanentlyFailed { total_attempts: 3 }
        );
    }

    #[test]
    fn test_evaluate_over_max_permanently_failed() {
        let decision = evaluate_task_failure(5, 3);
        assert_eq!(
            decision,
            RetryDecision::PermanentlyFailed { total_attempts: 6 }
        );
    }

    #[test]
    fn test_evaluate_zero_max_retries() {
        // No retries allowed at all.
        let decision = evaluate_task_failure(0, 0);
        assert_eq!(
            decision,
            RetryDecision::PermanentlyFailed { total_attempts: 1 }
        );
    }

    #[test]
    fn test_evaluate_single_retry_allowed() {
        // max_retries=1: first failure (0→1) already exhausts the single retry
        assert_eq!(
            evaluate_task_failure(0, 1),
            RetryDecision::PermanentlyFailed { total_attempts: 1 }
        );
    }

    #[test]
    fn test_evaluate_two_retries_allowed() {
        // max_retries=2: first failure (0→1) is retriable
        assert_eq!(
            evaluate_task_failure(0, 2),
            RetryDecision::WillRetry {
                attempt: 1,
                max_retries: 2
            }
        );
        // second failure (1→2) exhausts retries
        assert_eq!(
            evaluate_task_failure(1, 2),
            RetryDecision::PermanentlyFailed { total_attempts: 2 }
        );
    }

    #[test]
    fn test_evaluate_high_max_retries() {
        assert_eq!(
            evaluate_task_failure(0, 100),
            RetryDecision::WillRetry {
                attempt: 1,
                max_retries: 100
            }
        );
        assert_eq!(
            evaluate_task_failure(98, 100),
            RetryDecision::WillRetry {
                attempt: 99,
                max_retries: 100
            }
        );
        assert_eq!(
            evaluate_task_failure(99, 100),
            RetryDecision::PermanentlyFailed {
                total_attempts: 100
            }
        );
    }

    #[test]
    fn test_evaluate_extracts_correct_attempt_number() {
        // Verify the attempt number is always retry_count + 1
        for i in 0..5 {
            let decision = evaluate_task_failure(i, 10);
            match decision {
                RetryDecision::WillRetry { attempt, .. } => assert_eq!(attempt, i + 1),
                RetryDecision::PermanentlyFailed { total_attempts } => {
                    assert_eq!(total_attempts, i + 1)
                }
            }
        }
    }

    // ── RetryDecision methods ──────────────────────────────────────────────

    #[test]
    fn test_retry_decision_new_retry_count_will_retry() {
        let d = evaluate_task_failure(0, 3);
        assert_eq!(d.new_retry_count(), 1);
    }

    #[test]
    fn test_retry_decision_new_retry_count_permanently_failed() {
        let d = evaluate_task_failure(2, 3);
        assert_eq!(d.new_retry_count(), 3);
    }

    #[test]
    fn test_retry_decision_is_retriable_true() {
        let d = evaluate_task_failure(0, 3);
        assert!(d.is_retriable());
    }

    #[test]
    fn test_retry_decision_is_retriable_false() {
        let d = evaluate_task_failure(2, 3);
        assert!(!d.is_retriable());
    }

    #[test]
    fn test_retry_decision_is_retriable_zero_max() {
        let d = evaluate_task_failure(0, 0);
        assert!(!d.is_retriable());
    }

    #[test]
    fn test_retry_decision_clone_eq() {
        let d1 = evaluate_task_failure(0, 3);
        let d2 = d1.clone();
        assert_eq!(d1, d2);
    }

    // ── format_retry_log ────────────────────────────────────────────────

    #[test]
    fn test_format_retry_log_will_retry() {
        let task_id = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let decision = RetryDecision::WillRetry {
            attempt: 1,
            max_retries: 3,
        };
        let msg = format_retry_log(task_id, &decision, "connection refused");
        assert!(msg.contains("attempt 1/3"));
        assert!(msg.contains("will retry"));
        assert!(msg.contains(&task_id.to_string()));
    }

    #[test]
    fn test_format_retry_log_permanently_failed() {
        let task_id = Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let decision = RetryDecision::PermanentlyFailed { total_attempts: 3 };
        let msg = format_retry_log(task_id, &decision, "timeout");
        assert!(msg.contains("permanently failed"));
        assert!(msg.contains("3 attempts"));
        assert!(msg.contains("timeout"));
        assert!(msg.contains(&task_id.to_string()));
    }

    #[test]
    fn test_format_retry_log_includes_error_for_permanent() {
        let task_id = Uuid::parse_str("00000000-0000-0000-0000-000000000003").unwrap();
        let decision = RetryDecision::PermanentlyFailed { total_attempts: 5 };
        let msg = format_retry_log(task_id, &decision, "remote returned 503");
        assert!(msg.contains("remote returned 503"));
    }

    #[test]
    fn test_format_retry_log_will_retry_no_error_in_message() {
        let task_id = Uuid::parse_str("00000000-0000-0000-0000-000000000004").unwrap();
        let decision = RetryDecision::WillRetry {
            attempt: 2,
            max_retries: 5,
        };
        let msg = format_retry_log(task_id, &decision, "some error");
        // Will retry messages don't include the error text
        assert!(!msg.contains("some error"));
        assert!(msg.contains("attempt 2/5"));
    }

    // ── DEFAULT_MAX_RETRIES ───────────────────────────────────────────────

    #[test]
    fn test_default_max_retries() {
        assert_eq!(DEFAULT_MAX_RETRIES, 3);
        // First two failures are retriable with default max.
        assert!(evaluate_task_failure(0, DEFAULT_MAX_RETRIES).is_retriable());
        assert!(evaluate_task_failure(1, DEFAULT_MAX_RETRIES).is_retriable());
        // Third failure exhausts retries.
        assert!(!evaluate_task_failure(2, DEFAULT_MAX_RETRIES).is_retriable());
    }

    // ── should_run_stale_check ────────────────────────────────────────────

    #[test]
    fn test_stale_check_fires_on_interval() {
        // With interval=6, ticks 6, 12, 18 should trigger.
        assert!(should_run_stale_check(6, 6));
        assert!(should_run_stale_check(12, 6));
        assert!(should_run_stale_check(18, 6));
    }

    #[test]
    fn test_stale_check_skips_between_intervals() {
        // Ticks 1-5, 7-11 should not trigger.
        for tick in 1..6 {
            assert!(!should_run_stale_check(tick, 6));
        }
        for tick in 7..12 {
            assert!(!should_run_stale_check(tick, 6));
        }
    }

    #[test]
    fn test_stale_check_tick_zero_fires() {
        // Tick 0 is divisible by any interval, so it triggers.
        assert!(should_run_stale_check(0, 6));
    }

    #[test]
    fn test_stale_check_interval_one_always_fires() {
        // With interval=1, every tick triggers.
        assert!(should_run_stale_check(1, 1));
        assert!(should_run_stale_check(2, 1));
        assert!(should_run_stale_check(100, 1));
    }

    #[test]
    fn test_stale_check_interval_zero_never_fires() {
        // Interval of 0 should never trigger (division by zero guard).
        assert!(!should_run_stale_check(0, 0));
        assert!(!should_run_stale_check(6, 0));
    }

    #[test]
    fn test_stale_check_large_tick() {
        // Large tick counts still work correctly.
        assert!(should_run_stale_check(600, 6));
        assert!(!should_run_stale_check(601, 6));
    }

    #[test]
    fn test_stale_check_default_interval() {
        // Verify the actual constant value works as expected.
        assert_eq!(STALE_CHECK_INTERVAL_TICKS, 6);
        assert!(should_run_stale_check(6, STALE_CHECK_INTERVAL_TICKS));
        assert!(!should_run_stale_check(5, STALE_CHECK_INTERVAL_TICKS));
    }

    #[test]
    fn test_peer_heartbeat_probe_fires_on_first_tick_and_interval() {
        assert!(should_run_peer_heartbeat_probe(1, 6));
        assert!(should_run_peer_heartbeat_probe(6, 6));
        assert!(should_run_peer_heartbeat_probe(12, 6));
        assert!(!should_run_peer_heartbeat_probe(2, 6));
        assert!(!should_run_peer_heartbeat_probe(0, 6));
    }

    /// #5288: a paused tick dispatches no peer transfer, and only that changes.
    #[test]
    fn test_peer_tick_plan_dispatches_nothing_while_upstream_jobs_paused() {
        for tick in 1..=12 {
            for heartbeat in [None, Some(6)] {
                let running = PeerTickPlan::for_tick(tick, heartbeat, 6, false);
                let paused = PeerTickPlan::for_tick(tick, heartbeat, 6, true);
                assert!(running.dispatch && !paused.dispatch, "tick {tick}");
                assert!(
                    !paused.mirror_schedule,
                    "tick {tick}: paused runs no mirror pass"
                );
                assert_eq!(running.mirror_schedule, should_run_mirror_schedule(tick));
                assert_eq!(
                    (running.heartbeat, running.stale_check),
                    (paused.heartbeat, paused.stale_check),
                    "tick {tick}: liveness must not depend on the switch"
                );
                assert_eq!(
                    running.heartbeat,
                    heartbeat.is_some() && (tick == 1 || tick.is_multiple_of(6))
                );
                assert_eq!(running.stale_check, tick.is_multiple_of(6));
            }
        }
    }

    #[test]
    fn test_peer_heartbeat_probe_interval_zero_never_fires() {
        assert!(!should_run_peer_heartbeat_probe(1, 0));
        assert!(!should_run_peer_heartbeat_probe(6, 0));
    }

    #[test]
    fn test_stale_threshold_default() {
        // Verify the threshold matches the admin default of 5 minutes.
        assert_eq!(STALE_PEER_THRESHOLD_MINUTES, 5);
    }

    #[test]
    fn test_stale_check_period_secs() {
        // 10s tick * 6 ticks = 60s check period.
        assert_eq!(stale_check_period_secs(), 60);
    }

    #[test]
    fn test_tick_interval_constant() {
        assert_eq!(TICK_INTERVAL_SECS, 10);
    }

    // ── format_stale_detection_log ──────────────────────────────────────

    #[test]
    fn test_format_stale_log_some_peers() {
        let msg = format_stale_detection_log(3, 5);
        assert!(msg.is_some());
        let text = msg.unwrap();
        assert!(text.contains("3 stale peer(s)"));
        assert!(text.contains("5+ minutes"));
    }

    #[test]
    fn test_format_stale_log_one_peer() {
        let msg = format_stale_detection_log(1, 5);
        assert!(msg.is_some());
        assert!(msg.unwrap().contains("1 stale peer(s)"));
    }

    #[test]
    fn test_format_stale_log_zero_peers() {
        let msg = format_stale_detection_log(0, 5);
        assert!(msg.is_none());
    }

    #[test]
    fn test_format_stale_log_custom_threshold() {
        let msg = format_stale_detection_log(2, 10);
        assert!(msg.is_some());
        assert!(msg.unwrap().contains("10+ minutes"));
    }

    #[test]
    fn test_format_stale_log_large_count() {
        let msg = format_stale_detection_log(100, 5);
        assert!(msg.is_some());
        assert!(msg.unwrap().contains("100 stale peer(s)"));
    }

    // ── failover deadline / env override (Bug #1440 A) ────────────────────

    #[test]
    fn test_failover_deadline_production_defaults() {
        // 6 ticks * 10s + 5min * 60s = 60 + 300 = 360s.
        // This is the absolute floor for failover detection with stock config,
        // which is why a 90s mesh-test budget cannot pass without overrides.
        let d = failover_detection_deadline_secs(6, 5, 10);
        assert_eq!(d, 360);
    }

    #[test]
    fn test_failover_deadline_e2e_overrides_fit_90s_budget() {
        // With PEER_STALE_CHECK_INTERVAL_TICKS=2 and
        // PEER_STALE_THRESHOLD_MINUTES=1, the deadline is
        // (2*10) + (1*60) = 80s, which fits the 90s test budget.
        let d = failover_detection_deadline_secs(2, 1, 10);
        assert_eq!(d, 80);
        assert!(d < 90, "e2e override must leave room before 90s budget");
    }

    #[test]
    fn test_failover_deadline_zero_threshold() {
        // Threshold of 0 means "detect immediately after the next poll".
        // We never enable this in code (the parser filters out 0), but the
        // deadline math must not panic.
        assert_eq!(failover_detection_deadline_secs(6, 0, 10), 60);
        assert_eq!(failover_detection_deadline_secs(0, 0, 10), 0);
    }

    #[test]
    fn test_failover_deadline_saturating_overflow() {
        // u64 saturating math must not panic on absurd inputs.
        let d = failover_detection_deadline_secs(u64::MAX, i32::MAX, u64::MAX);
        assert_eq!(d, u64::MAX);
    }

    // Env-var tests share process state with the rest of the test binary;
    // serialise them with a local mutex so parallel test runs don't race.
    static ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_stale_peer_threshold_env_override() {
        let _g = ENV_GUARD.lock().unwrap();
        std::env::set_var("PEER_STALE_THRESHOLD_MINUTES", "1");
        let observed = stale_peer_threshold_minutes();
        std::env::remove_var("PEER_STALE_THRESHOLD_MINUTES");
        assert_eq!(observed, 1);
        assert_eq!(stale_peer_threshold_minutes(), STALE_PEER_THRESHOLD_MINUTES);
    }

    /// #5652: the admin setting drives the detector unless the env pins it.
    #[test]
    fn test_resolve_stale_threshold_env_then_setting_then_default_5652() {
        let stored = serde_json::json!(12);
        assert_eq!(resolve_stale_threshold(Some(2), Some(&stored)), 2);
        assert_eq!(resolve_stale_threshold(None, Some(&stored)), 12);
        assert_eq!(
            resolve_stale_threshold(None, None),
            STALE_PEER_THRESHOLD_MINUTES
        );
        for bad in [
            serde_json::json!(0),
            serde_json::json!(-3),
            serde_json::json!("x"),
        ] {
            assert_eq!(
                resolve_stale_threshold(None, Some(&bad)),
                STALE_PEER_THRESHOLD_MINUTES,
                "{bad}"
            );
        }
    }

    #[test]
    fn test_stale_peer_threshold_rejects_non_positive() {
        let _g = ENV_GUARD.lock().unwrap();
        for bad in ["0", "-1", "garbage"] {
            std::env::set_var("PEER_STALE_THRESHOLD_MINUTES", bad);
            let observed = stale_peer_threshold_minutes();
            std::env::remove_var("PEER_STALE_THRESHOLD_MINUTES");
            assert_eq!(
                observed, STALE_PEER_THRESHOLD_MINUTES,
                "rejected value {bad:?} should fall back to default"
            );
        }
    }

    #[test]
    fn test_stale_check_interval_ticks_env_override() {
        let _g = ENV_GUARD.lock().unwrap();
        std::env::set_var("PEER_STALE_CHECK_INTERVAL_TICKS", "2");
        let observed = stale_check_interval_ticks();
        std::env::remove_var("PEER_STALE_CHECK_INTERVAL_TICKS");
        assert_eq!(observed, 2);

        std::env::set_var("PEER_STALE_CHECK_INTERVAL_TICKS", "0");
        let observed_zero = stale_check_interval_ticks();
        std::env::remove_var("PEER_STALE_CHECK_INTERVAL_TICKS");
        assert_eq!(observed_zero, STALE_CHECK_INTERVAL_TICKS);
    }

    // ── constants ────────────────────────────────────────────────────────

    #[test]
    fn test_default_max_retries_constant() {
        assert_eq!(DEFAULT_MAX_RETRIES, 3);
    }

    // ── Chunked transfer threshold ─────────────────────────────────────

    #[test]
    fn test_default_chunked_threshold() {
        // 100 MB
        assert_eq!(DEFAULT_CHUNKED_THRESHOLD_BYTES, 100 * 1024 * 1024);
    }

    #[test]
    fn test_default_sync_chunk_size() {
        // 50 MB
        assert_eq!(DEFAULT_SYNC_CHUNK_SIZE_BYTES, 50 * 1024 * 1024);
    }

    #[test]
    fn test_should_use_chunked_transfer_above_threshold() {
        let threshold: i64 = 100 * 1024 * 1024;
        assert!(should_use_chunked_transfer(threshold, threshold));
        assert!(should_use_chunked_transfer(threshold + 1, threshold));
        assert!(should_use_chunked_transfer(500 * 1024 * 1024, threshold));
    }

    #[test]
    fn test_should_use_chunked_transfer_below_threshold() {
        let threshold: i64 = 100 * 1024 * 1024;
        assert!(!should_use_chunked_transfer(threshold - 1, threshold));
        assert!(!should_use_chunked_transfer(0, threshold));
        assert!(!should_use_chunked_transfer(1024, threshold));
    }

    #[test]
    fn test_should_use_chunked_transfer_zero_threshold() {
        // A threshold of 0 means all artifacts use chunked transfer.
        assert!(should_use_chunked_transfer(0, 0));
        assert!(should_use_chunked_transfer(1, 0));
    }

    #[test]
    fn test_should_use_chunked_transfer_for_task_uses_size_threshold() {
        let mut task = test_task("filesystem");
        task.artifact_size = 100 * 1024 * 1024;

        assert!(should_use_chunked_transfer_for_task(
            &task,
            100 * 1024 * 1024
        ));
    }

    #[test]
    fn test_should_use_chunked_transfer_for_task_forces_metadata_tasks() {
        let mut task = test_task("filesystem");
        task.artifact_size = 1024;
        task.artifact_metadata_format = Some("debian".to_string());
        task.artifact_metadata = Some(serde_json::json!({"format": "debian"}));

        assert!(should_use_chunked_transfer_for_task(
            &task,
            100 * 1024 * 1024
        ));
    }

    /// #4916: a Maven plugin-prefix mapping must reach the receiver's Maven
    /// upload route (single PUT), which recognises the document and gives it a
    /// path-based row; the generic chunked completion cannot.
    #[test]
    fn test_plugin_prefix_metadata_uses_the_maven_single_put_4916() {
        let mut task = test_task("filesystem");
        task.artifact_size = 1024;
        task.artifact_path = "org/example/plugins/maven-metadata.xml".to_string();
        task.artifact_metadata_format = Some("maven".to_string());
        task.artifact_metadata = Some(serde_json::json!({
            "groupId": "org.example",
            "pluginPrefixMetadata": true,
        }));

        assert!(!should_use_chunked_transfer_for_task(
            &task,
            100 * 1024 * 1024
        ));
        assert_eq!(
            build_transfer_url_for_task("https://peer.example/", &task),
            "https://peer.example/maven/repo/org/example/plugins/maven-metadata.xml",
            "the plugin mapping must reach the Maven upload route"
        );

        task.artifact_metadata = Some(serde_json::json!({"groupId": "org.example"}));
        assert!(
            should_use_chunked_transfer_for_task(&task, 100 * 1024 * 1024),
            "an artifact-level metadata document keeps the chunked metadata path"
        );
    }

    #[test]
    fn test_should_use_chunked_transfer_for_task_keeps_plain_small_fast_path() {
        let mut task = test_task("filesystem");
        task.artifact_size = 1024;

        assert!(!should_use_chunked_transfer_for_task(
            &task,
            100 * 1024 * 1024
        ));
    }

    // ── compute_chunk_ranges ───────────────────────────────────────────

    #[test]
    fn test_compute_chunk_ranges_exact_division() {
        let ranges = compute_chunk_ranges(4 * 1024 * 1024, 1024 * 1024);
        assert_eq!(ranges.len(), 4);
        for (i, (idx, offset, length)) in ranges.iter().enumerate() {
            assert_eq!(*idx, i as i32);
            assert_eq!(*offset, (i as i64) * 1024 * 1024);
            assert_eq!(*length, 1024 * 1024);
        }
    }

    #[test]
    fn test_compute_chunk_ranges_non_exact_division() {
        // 2.5 MB split into 1 MB chunks: [1MB, 1MB, 0.5MB]
        let total_size: i64 = 2_500_000;
        let chunk_size: i32 = 1_000_000;
        let ranges = compute_chunk_ranges(total_size, chunk_size);
        assert_eq!(ranges.len(), 3);

        assert_eq!(ranges[0], (0, 0, 1_000_000));
        assert_eq!(ranges[1], (1, 1_000_000, 1_000_000));
        assert_eq!(ranges[2], (2, 2_000_000, 500_000));
    }

    #[test]
    fn test_compute_chunk_ranges_single_chunk() {
        let ranges = compute_chunk_ranges(500, 1024 * 1024);
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], (0, 0, 500));
    }

    #[test]
    fn test_compute_chunk_ranges_empty_file() {
        let ranges = compute_chunk_ranges(0, 1024 * 1024);
        assert!(ranges.is_empty());
    }

    #[test]
    fn test_compute_chunk_ranges_zero_chunk_size() {
        let ranges = compute_chunk_ranges(1000, 0);
        assert!(ranges.is_empty());
    }

    #[test]
    fn test_compute_chunk_ranges_negative_inputs() {
        assert!(compute_chunk_ranges(-1, 1024).is_empty());
        assert!(compute_chunk_ranges(1024, -1).is_empty());
    }

    #[test]
    fn test_compute_chunk_ranges_one_byte_file() {
        let ranges = compute_chunk_ranges(1, 1024 * 1024);
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], (0, 0, 1));
    }

    #[test]
    fn test_compute_chunk_ranges_sum_equals_total() {
        let total_size: i64 = 123_456_789;
        let chunk_size: i32 = 10_000_000;
        let ranges = compute_chunk_ranges(total_size, chunk_size);

        let sum: i64 = ranges.iter().map(|(_, _, len)| *len as i64).sum();
        assert_eq!(sum, total_size);
    }

    #[test]
    fn test_compute_chunk_ranges_contiguous() {
        let total_size: i64 = 77_777_777;
        let chunk_size: i32 = 25_000_000;
        let ranges = compute_chunk_ranges(total_size, chunk_size);

        // Each chunk starts where the previous one ended.
        for i in 1..ranges.len() {
            let prev_end = ranges[i - 1].1 + ranges[i - 1].2 as i64;
            assert_eq!(ranges[i].1, prev_end);
        }
    }

    // ── chunked upload URL helpers ─────────────────────────────────────

    #[test]
    fn test_build_chunked_upload_session_url() {
        assert_eq!(
            build_chunked_upload_session_url("https://peer.example.com"),
            "https://peer.example.com/api/v1/uploads"
        );
    }

    #[test]
    fn test_build_chunked_upload_session_url_trailing_slash() {
        assert_eq!(
            build_chunked_upload_session_url("https://peer.example.com/"),
            "https://peer.example.com/api/v1/uploads"
        );
    }

    #[test]
    fn test_build_chunked_upload_session_body_preserves_artifact_metadata() {
        let mut task = test_task("filesystem");
        task.artifact_name = "name-check".to_string();
        task.artifact_version = Some("20260603T072902Z".to_string());
        task.artifact_path = "name-check/20260603T072902Z/large-160m.bin".to_string();

        let body = build_chunked_upload_session_body(&task, 52_428_800);

        assert_eq!(body["repository_key"], "repo");
        assert_eq!(
            body["artifact_path"],
            "name-check/20260603T072902Z/large-160m.bin"
        );
        assert_eq!(body["artifact_name"], "name-check");
        assert_eq!(body["artifact_version"], "20260603T072902Z");
        assert_eq!(body["chunk_size"], 52_428_800);
    }

    #[test]
    fn test_build_chunked_upload_session_body_preserves_replication_metadata() {
        let mut task = test_task("filesystem");
        task.artifact_metadata_format = Some("debian".to_string());
        task.artifact_metadata = Some(serde_json::json!({
            "format": "debian",
            "architecture": "amd64",
            "component": "main"
        }));
        task.artifact_metadata_properties = Some(serde_json::json!({"source": "lux"}));
        task.package_description = Some("replicated Debian package".to_string());
        task.package_metadata = Some(serde_json::json!({
            "format": "debian",
            "component": "main"
        }));

        let body = build_chunked_upload_session_body(&task, 52_428_800);

        assert_eq!(body["artifact_metadata_format"], "debian");
        assert_eq!(body["artifact_metadata"]["architecture"], "amd64");
        assert_eq!(body["artifact_metadata_properties"]["source"], "lux");
        assert_eq!(body["package_description"], "replicated Debian package");
        assert_eq!(body["package_metadata"]["component"], "main");
    }

    #[test]
    fn test_build_chunked_upload_chunk_url() {
        let session_id = Uuid::parse_str("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap();
        assert_eq!(
            build_chunked_upload_chunk_url("https://peer.example.com", &session_id),
            "https://peer.example.com/api/v1/uploads/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        );
    }

    #[test]
    fn test_build_chunked_upload_chunk_url_trailing_slash() {
        let session_id = Uuid::parse_str("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap();
        assert_eq!(
            build_chunked_upload_chunk_url("https://peer.example.com/", &session_id),
            "https://peer.example.com/api/v1/uploads/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        );
    }

    #[test]
    fn test_build_chunked_upload_complete_url() {
        let session_id = Uuid::parse_str("cccccccc-cccc-cccc-cccc-cccccccccccc").unwrap();
        assert_eq!(
            build_chunked_upload_complete_url("https://peer.example.com", &session_id),
            "https://peer.example.com/api/v1/uploads/cccccccc-cccc-cccc-cccc-cccccccccccc/complete"
        );
    }

    #[test]
    fn test_build_chunked_upload_complete_url_trailing_slash() {
        let session_id = Uuid::parse_str("dddddddd-dddd-dddd-dddd-dddddddddddd").unwrap();
        assert_eq!(
            build_chunked_upload_complete_url("https://peer.example.com/", &session_id),
            "https://peer.example.com/api/v1/uploads/dddddddd-dddd-dddd-dddd-dddddddddddd/complete"
        );
    }

    #[test]
    fn test_build_content_range_first_chunk() {
        assert_eq!(build_content_range(0, 1024, 4096), "bytes 0-1023/4096");
    }

    #[test]
    fn test_build_content_range_middle_chunk() {
        assert_eq!(
            build_content_range(1_048_576, 1_048_576, 3_145_728),
            "bytes 1048576-2097151/3145728"
        );
    }

    #[test]
    fn test_build_content_range_last_short_chunk() {
        assert_eq!(
            build_content_range(104_857_600, 10, 104_857_610),
            "bytes 104857600-104857609/104857610"
        );
    }

    // ── chunked_threshold_bytes / sync_chunk_size_bytes ─────────────────

    #[test]
    fn test_chunked_threshold_bytes_default() {
        // Clear env var to test default. This test may be affected by env
        // state but the default should be 100MB when the var is unset.
        let val = DEFAULT_CHUNKED_THRESHOLD_BYTES;
        assert_eq!(val, 104_857_600);
    }

    #[test]
    fn test_sync_chunk_size_bytes_default() {
        let val = DEFAULT_SYNC_CHUNK_SIZE_BYTES;
        assert_eq!(val, 52_428_800);
    }

    // ── peer_connect_timeout_secs ───────────────────────────────────────

    #[test]
    fn test_peer_connect_timeout_default_is_bounded() {
        // The default must be small relative to the 300s request timeout so a
        // black-holed peer in a fan-out cannot hold a transfer slot for long.
        // Pins the exact default; 10 is well under the 300s request timeout.
        assert_eq!(DEFAULT_PEER_CONNECT_TIMEOUT_SECS, 10);
    }

    #[test]
    fn test_peer_connect_timeout_env_override() {
        // Guarded against parallel env mutation by using a unique read path:
        // set, read, clear. Other tests don't touch this var.
        std::env::set_var("SYNC_PEER_CONNECT_TIMEOUT_SECS", "3");
        assert_eq!(peer_connect_timeout_secs(), 3);
        std::env::set_var("SYNC_PEER_CONNECT_TIMEOUT_SECS", "0");
        // Non-positive is rejected, falls back to default.
        assert_eq!(
            peer_connect_timeout_secs(),
            DEFAULT_PEER_CONNECT_TIMEOUT_SECS
        );
        std::env::set_var("SYNC_PEER_CONNECT_TIMEOUT_SECS", "notanumber");
        assert_eq!(
            peer_connect_timeout_secs(),
            DEFAULT_PEER_CONNECT_TIMEOUT_SECS
        );
        std::env::remove_var("SYNC_PEER_CONNECT_TIMEOUT_SECS");
    }

    #[test]
    fn test_peer_degraded_failure_threshold_env_6030() {
        std::env::remove_var("PEER_DEGRADED_FAILURE_THRESHOLD");
        assert_eq!(
            peer_degraded_failure_threshold(),
            PEER_DEGRADED_FAILURE_THRESHOLD
        );
        std::env::set_var("PEER_DEGRADED_FAILURE_THRESHOLD", "5");
        assert_eq!(peer_degraded_failure_threshold(), 5);
        std::env::set_var("PEER_DEGRADED_FAILURE_THRESHOLD", "0");
        assert_eq!(peer_degraded_failure_threshold(), 1);
        std::env::remove_var("PEER_DEGRADED_FAILURE_THRESHOLD");
    }

    async fn demotion_peer(status: &str) -> Option<(sqlx::PgPool, Uuid)> {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = tdh::try_pool().await?;
        let peer_id = tdh::register_test_peer(&pool, "demote-6030", "t").await;
        sqlx::query(
            "UPDATE peer_instances SET status = $2::instance_status, \
             last_heartbeat_at = NOW() WHERE id = $1",
        )
        .bind(peer_id)
        .bind(status)
        .execute(&pool)
        .await
        .expect("set status");
        Some((pool, peer_id))
    }

    async fn peer_state(pool: &sqlx::PgPool, peer_id: Uuid) -> (String, i32) {
        sqlx::query_as(
            "SELECT status::TEXT, consecutive_failures FROM peer_instances WHERE id = $1",
        )
        .bind(peer_id)
        .fetch_one(pool)
        .await
        .expect("peer")
    }

    async fn drop_peer(pool: &sqlx::PgPool, peer_id: Uuid) {
        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn stale_syncing_peer_goes_offline_6030() {
        let Some((pool, peer_id)) = demotion_peer("syncing").await else {
            return;
        };
        sqlx::query(
            "UPDATE peer_instances SET last_heartbeat_at = NOW() - INTERVAL '10 minutes' \
             WHERE id = $1",
        )
        .bind(peer_id)
        .execute(&pool)
        .await
        .expect("age heartbeat");

        run_stale_peer_detection(&pool, 5).await;
        let (status, _) = peer_state(&pool, peer_id).await;
        drop_peer(&pool, peer_id).await;

        assert_eq!(status, "offline");
    }

    #[tokio::test]
    async fn failed_probes_demote_a_syncing_peer_until_one_succeeds_6030() {
        let Some((pool, peer_id)) = demotion_peer("syncing").await else {
            return;
        };
        let mut seen = Vec::new();
        for _ in 0..PEER_DEGRADED_FAILURE_THRESHOLD {
            mark_peer_probe_failed(&pool, peer_id)
                .await
                .expect("probe failed");
            seen.push(peer_state(&pool, peer_id).await.0);
        }
        mark_peer_online(&pool, peer_id).await.expect("probe ok");
        let after = peer_state(&pool, peer_id).await;
        drop_peer(&pool, peer_id).await;

        assert_eq!(seen, ["syncing", "syncing", "degraded"]);
        assert_eq!(after, ("online".to_string(), 0));
    }

    #[tokio::test]
    async fn demotion_only_needs_the_threshold_on_online_or_syncing_6030() {
        let Some((pool, peer_id)) = demotion_peer("online").await else {
            return;
        };
        let set = |status: &'static str, failures: i32| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "UPDATE peer_instances SET status = $2::instance_status, \
                     consecutive_failures = $3 WHERE id = $1",
                )
                .bind(peer_id)
                .bind(status)
                .bind(failures)
                .execute(&pool)
                .await
                .expect("seed peer");
            }
        };
        let mut got = Vec::new();
        for (status, failures) in [
            ("online", 3),
            ("syncing", 4),
            ("syncing", 2),
            ("degraded", 9),
            ("offline", 9),
        ] {
            set(status, failures).await;
            let demoted = demote_failing_peer(&pool, peer_id, 3)
                .await
                .expect("demote");
            got.push((demoted, peer_state(&pool, peer_id).await.0));
        }
        drop_peer(&pool, peer_id).await;

        let want: Vec<(bool, String)> = [
            (true, "degraded"),
            (true, "degraded"),
            (false, "syncing"),
            (false, "degraded"),
            (false, "offline"),
        ]
        .into_iter()
        .map(|(d, s)| (d, s.to_string()))
        .collect();
        assert_eq!(got, want);
    }

    /// A probe on another replica resets the peer to online with 0 failures
    /// while this replica is demoting it on the count it saw a moment ago.
    /// The reset holds the row lock until it commits, so the demotion runs
    /// against the reset row and must leave the recovered peer online. A
    /// demotion that read `(online, 3)` first and then matched only on
    /// `status = 'online'` wrote `degraded` over it.
    #[tokio::test]
    async fn demotion_skips_a_peer_reset_meanwhile_6030() {
        let Some((pool, peer_id)) = demotion_peer("online").await else {
            return;
        };
        sqlx::query("UPDATE peer_instances SET consecutive_failures = 3 WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await
            .expect("seed failures");

        let mut reset = pool.begin().await.expect("begin");
        sqlx::query(
            "UPDATE peer_instances SET status = 'online', consecutive_failures = 0 \
             WHERE id = $1",
        )
        .bind(peer_id)
        .execute(&mut *reset)
        .await
        .expect("reset");
        let reset_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *reset)
            .await
            .expect("reset backend pid");

        let demotion = tokio::spawn({
            let pool = pool.clone();
            async move { demote_failing_peer(&pool, peer_id, 3).await }
        });
        // Let the demotion reach the locked row before the reset commits.
        // Only a session blocked by THIS reset counts, so a parallel test's
        // peer update cannot stand in for it (#6252).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let blocked = loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_stat_activity \
                 WHERE $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(reset_pid)
            .fetch_one(&pool)
            .await
            .expect("pg_stat_activity");
            if waiting > 0 {
                break true;
            }
            if std::time::Instant::now() > deadline {
                break false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        // #6252: without this the test passed after 5 s without exercising
        // the race when the demotion never waited on the reset's row lock.
        let finished_early = demotion.is_finished();
        reset.commit().await.expect("commit reset");
        assert!(
            blocked && !finished_early,
            "the demotion must wait on the reset's row lock (blocked={blocked}, \
             finished before the commit={finished_early})"
        );

        let demoted = demotion.await.expect("join").expect("demote");
        let after = peer_state(&pool, peer_id).await;
        drop_peer(&pool, peer_id).await;

        assert!(!demoted, "a peer reset to 0 failures must not be demoted");
        assert_eq!(after, ("online".to_string(), 0));
    }

    #[tokio::test]
    async fn failed_probes_leave_an_offline_peer_offline_6030() {
        let Some((pool, peer_id)) = demotion_peer("offline").await else {
            return;
        };
        for _ in 0..PEER_DEGRADED_FAILURE_THRESHOLD {
            mark_peer_probe_failed(&pool, peer_id)
                .await
                .expect("probe failed");
        }
        let (status, _) = peer_state(&pool, peer_id).await;
        drop_peer(&pool, peer_id).await;

        assert_eq!(status, "offline");
    }

    // -----------------------------------------------------------------------
    // Cluster-wide task claims (Tier-2: no-op without DATABASE_URL)
    // -----------------------------------------------------------------------

    /// Peer + repo + N artifacts + N pending sync tasks, torn down by
    /// [`teardown_claim_fixture`].
    struct ClaimFixture {
        pool: sqlx::PgPool,
        peer_id: Uuid,
        repo_id: Uuid,
        user_id: Uuid,
        task_ids: Vec<Uuid>,
    }

    async fn setup_claim_fixture(tasks: usize) -> Option<ClaimFixture> {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = tdh::try_pool().await?;
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _path) = tdh::create_repo(&pool, "local", "generic").await;
        let peer_id = tdh::register_test_peer(&pool, "sync-claim", "t").await;

        let mut task_ids = Vec::with_capacity(tasks);
        for i in 0..tasks {
            let tag = Uuid::new_v4();
            let Ok(artifact_id) = crate::api::handlers::proxy_helpers::insert_artifact(
                &pool,
                crate::api::handlers::proxy_helpers::NewArtifact {
                    repository_id: repo_id,
                    path: &format!("claim-test/{tag}/{i}.bin"),
                    name: &format!("claim-test-{tag}-{i}"),
                    version: "1.0.0",
                    size_bytes: 3,
                    checksum_sha256: "claim-test",
                    content_type: "application/octet-stream",
                    storage_key: &format!("claim-test/{tag}/{i}"),
                    uploaded_by: user_id,
                },
            )
            .await
            else {
                panic!("insert artifact");
            };

            let task_id: Uuid = sqlx::query_scalar(
                "INSERT INTO sync_tasks (peer_instance_id, artifact_id, status, priority) \
                 VALUES ($1, $2, 'pending', 0) RETURNING id",
            )
            .bind(peer_id)
            .bind(artifact_id)
            .fetch_one(&pool)
            .await
            .expect("insert sync task");
            task_ids.push(task_id);
        }

        Some(ClaimFixture {
            pool,
            peer_id,
            repo_id,
            user_id,
            task_ids,
        })
    }

    async fn teardown_claim_fixture(f: &ClaimFixture) {
        use crate::api::handlers::test_db_helpers as tdh;
        let _ = sqlx::query("DELETE FROM sync_tasks WHERE peer_instance_id = $1")
            .bind(f.peer_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(f.peer_id)
            .execute(&f.pool)
            .await;
        tdh::cleanup(&f.pool, f.repo_id, f.user_id).await;
    }

    async fn claim_all(
        f: &ClaimFixture,
        slots: i64,
        limit: i64,
        worker: &str,
        ttl: f64,
    ) -> Vec<Claimed<TaskRow>> {
        claim_pending_sync_tasks(&f.pool, f.peer_id, slots, limit, 3, worker, ttl)
            .await
            .expect("claim query ok")
    }

    /// Two claimers drain disjoint rows; a claimed row is never handed out
    /// twice while its claim is live — the exactly-once core of the fix.
    #[tokio::test]
    async fn claim_pending_sync_tasks_is_exactly_once() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };

        let first = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        assert_eq!(first.len(), 1, "single pending task must be claimable");
        assert_eq!(first[0].id, f.task_ids[0]);
        assert_eq!(first[0].claimed_by(), "worker-a");

        // Second claimer sees nothing: the row is in_progress with a live claim.
        let second = claim_all(&f, 5, 5, "worker-b", 60.0).await;
        assert!(
            second.is_empty(),
            "a claimed task must not be claimable again while the claim is live"
        );

        // Owner completes; the terminal state is visible and claim columns clear.
        handle_transfer_success(&f.pool, &first[0], 3).await;
        let (status, token): (String, Option<Uuid>) =
            sqlx::query_as("SELECT status::TEXT, claim_token FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("fetch task");
        assert_eq!(status, "completed");
        assert!(token.is_none(), "completion must clear the claim");

        teardown_claim_fixture(&f).await;
    }

    /// An artifact this instance refuses to serve is not pushed to a peer:
    /// a rejection never is, a hold is not until it lapses or is released,
    /// and a delete of a refused artifact still goes out.
    #[tokio::test]
    async fn refused_artifacts_are_not_claimed_for_push() {
        let Some(f) = setup_claim_fixture(5).await else {
            return;
        };
        let set = |task: Uuid, sql: &'static str| {
            let pool = f.pool.clone();
            async move {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE artifacts SET {sql} \
                     WHERE id = (SELECT artifact_id FROM sync_tasks WHERE id = $1)"
                )))
                .bind(task)
                .execute(&pool)
                .await
                .expect("set quarantine state");
            }
        };
        let (rejected, held, timed, lapsed, rejected_delete) = (
            f.task_ids[0],
            f.task_ids[1],
            f.task_ids[2],
            f.task_ids[3],
            f.task_ids[4],
        );
        set(rejected, "quarantine_status = 'rejected'").await;
        set(
            held,
            "quarantine_status = 'quarantined', quarantine_until = NULL",
        )
        .await;
        set(
            timed,
            "quarantine_status = 'quarantined', quarantine_until = NOW() + INTERVAL '1 day'",
        )
        .await;
        set(
            lapsed,
            "quarantine_status = 'quarantined', quarantine_until = NOW() - INTERVAL '1 minute'",
        )
        .await;
        set(rejected_delete, "quarantine_status = 'rejected'").await;
        sqlx::query("UPDATE sync_tasks SET task_type = 'delete' WHERE id = $1")
            .bind(rejected_delete)
            .execute(&f.pool)
            .await
            .expect("make it a delete");

        let ids = |claimed: Vec<Claimed<TaskRow>>| {
            let mut ids: Vec<Uuid> = claimed.iter().map(|c| c.id).collect();
            ids.sort();
            ids
        };
        let mut expected = vec![lapsed, rejected_delete];
        expected.sort();
        let first = ids(claim_all(&f, 10, 10, "worker-a", 60.0).await);

        // Releasing the hold makes the waiting push claimable.
        set(held, "quarantine_status = 'released'").await;
        let second = ids(claim_all(&f, 10, 10, "worker-a", 60.0).await);
        teardown_claim_fixture(&f).await;

        assert_eq!(
            first, expected,
            "only the lapsed hold and the delete may be claimed"
        );
        assert_eq!(second, vec![held], "a released artifact is then pushed");
    }

    /// The claim only knows the quarantine status. A repository whose scan
    /// policy blocks unscanned artifacts refuses the download while the status
    /// is still empty, so the push is withheld at the point of sending and the
    /// task waits; once the policy no longer applies it is claimable again.
    #[tokio::test]
    async fn a_push_the_scan_policy_refuses_is_deferred() {
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'high', true, true, true)",
        )
        .bind(format!("block-unscanned-{}", f.repo_id))
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("insert scan policy");
        sqlx::query("UPDATE sync_tasks SET task_type = 'delete' WHERE id = $1")
            .bind(f.task_ids[1])
            .execute(&f.pool)
            .await
            .expect("make it a delete");

        let claimed = claim_all(&f, 10, 10, "worker-a", 60.0).await;
        assert_eq!(claimed.len(), 2, "an empty status does not stop the claim");
        let mut withheld = Vec::new();
        for task in &claimed {
            if push_is_withheld(&f.pool, task).await {
                withheld.push(task.id);
                defer_pending_push(&f.pool, task).await;
            }
        }
        let state: (String, Option<String>, bool, i32) = sqlx::query_as(
            "SELECT status::text, claimed_by, claim_expires_at > NOW(), retry_count \
             FROM sync_tasks WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("deferred task");
        let again = claim_all(&f, 10, 10, "worker-a", 60.0).await;

        // The policy goes away: the same artifact is served, and pushed.
        sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("drop policy");
        sqlx::query("UPDATE sync_tasks SET claim_expires_at = NOW() WHERE id = $1")
            .bind(f.task_ids[0])
            .execute(&f.pool)
            .await
            .expect("let the wait pass");
        let later = claim_all(&f, 10, 10, "worker-a", 60.0).await;
        let later_withheld = match later.first() {
            Some(task) => push_is_withheld(&f.pool, task).await,
            None => true,
        };
        teardown_claim_fixture(&f).await;

        assert_eq!(
            withheld,
            vec![f.task_ids[0]],
            "the push is withheld, the delete is not"
        );
        assert_eq!(
            state,
            ("pending".to_string(), None, true, 0),
            "deferred: pending, unclaimed, waiting, no failure counted"
        );
        assert!(again.is_empty(), "not claimable while it waits");
        assert_eq!(later.len(), 1);
        assert!(!later_withheld, "served again, so pushed");
    }

    /// Pushes handed back as withheld come due again every few minutes. They
    /// are claimed after everything else, so a backlog of them cannot take
    /// the slots that fresh work is waiting for, whatever its priority or age.
    #[tokio::test]
    async fn deferred_pushes_do_not_take_slots_from_fresh_work() {
        let Some(f) = setup_claim_fixture(4).await else {
            return;
        };
        let (deferred_a, deferred_b, fresh_a, fresh_b) =
            (f.task_ids[0], f.task_ids[1], f.task_ids[2], f.task_ids[3]);
        // The two oldest, highest-priority tasks were deferred and are due.
        sqlx::query(
            "UPDATE sync_tasks SET priority = 100, created_at = NOW() - INTERVAL '1 day', \
                    claim_expires_at = NOW() - INTERVAL '1 second' \
             WHERE id = ANY($1)",
        )
        .bind(vec![deferred_a, deferred_b])
        .execute(&f.pool)
        .await
        .expect("mark deferred");
        let ids = |claimed: Vec<Claimed<TaskRow>>| {
            let mut ids: Vec<Uuid> = claimed.iter().map(|c| c.id).collect();
            ids.sort();
            ids
        };
        // Two slots: the fresh tasks get them.
        let first = ids(claim_all(&f, 2, 2, "worker-a", 60.0).await);
        // With slots to spare the deferred ones are looked at again.
        let second = ids(claim_all(&f, 10, 10, "worker-a", 60.0).await);
        teardown_claim_fixture(&f).await;

        let mut fresh = vec![fresh_a, fresh_b];
        fresh.sort();
        let mut deferred = vec![deferred_a, deferred_b];
        deferred.sort();
        assert_eq!(first, fresh, "fresh work is claimed before deferred pushes");
        assert_eq!(second, deferred, "deferred pushes use the slots left over");
    }

    /// An OCI index push carries its child manifests. A child this instance
    /// refuses by digest holds the index push back, and no longer does once
    /// the child is released.
    #[tokio::test]
    async fn an_index_push_is_withheld_while_a_child_manifest_is_refused() {
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        let artifact_of = |task: Uuid| {
            sqlx::query_scalar::<_, Uuid>("SELECT artifact_id FROM sync_tasks WHERE id = $1")
                .bind(task)
                .fetch_one(&f.pool)
        };
        let (index, child) = (
            artifact_of(f.task_ids[0]).await.unwrap(),
            artifact_of(f.task_ids[1]).await.unwrap(),
        );
        let index_sum = format!("{:0>64}", Uuid::new_v4().simple());
        let child_sum = format!("{:0>64}", Uuid::new_v4().simple());
        for (id, path, sum, status) in [
            (
                index,
                "v2/app/manifests/latest".to_string(),
                &index_sum,
                None,
            ),
            (
                child,
                format!("v2/app/manifests/sha256:{child_sum}"),
                &child_sum,
                Some("rejected"),
            ),
        ] {
            sqlx::query(
                "UPDATE artifacts SET path = $2, checksum_sha256 = $3, quarantine_status = $4 \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(path)
            .bind(sum)
            .bind(status)
            .execute(&f.pool)
            .await
            .expect("shape the manifest rows");
        }
        sqlx::query(
            "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(format!("sha256:{index_sum}"))
        .bind(format!("sha256:{child_sum}"))
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("index child ref");

        let claimed = claim_all(&f, 10, 10, "worker-a", 60.0).await;
        let index_task = claimed
            .iter()
            .find(|t| t.id == f.task_ids[0])
            .expect("the index row itself is not held, so it is claimed");
        let while_refused = push_is_withheld(&f.pool, index_task).await;
        // GHSA-x3pm-8w29-7whr: deleting the child's rejected row changes nothing.
        for (sql, id) in [
            (
                "UPDATE repositories SET format = 'docker' WHERE id = $1",
                f.repo_id,
            ),
            (
                "UPDATE artifacts SET is_deleted = true WHERE id = $1",
                child,
            ),
        ] {
            sqlx::query(sql)
                .bind(id)
                .execute(&f.pool)
                .await
                .expect("delete the child's row");
        }
        let while_deleted = push_is_withheld(&f.pool, index_task).await;
        sqlx::query("UPDATE artifacts SET quarantine_status = 'released' WHERE id = $1")
            .bind(child)
            .execute(&f.pool)
            .await
            .expect("release the child");
        let after_release = push_is_withheld(&f.pool, index_task).await;
        teardown_claim_fixture(&f).await;

        assert!(
            while_refused,
            "a refused child manifest withholds the index push"
        );
        assert!(while_deleted, "also after its held row was deleted");
        assert!(!after_release, "and no longer once it is served");
    }

    /// #4424: a claimed pacman task carries its file list inside the
    /// replicated metadata document, so the receiving peer's `.files` is
    /// complete; other formats' documents are sent unchanged.
    #[tokio::test]
    async fn claimed_pacman_task_carries_its_file_list() {
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        let artifact_of = |task: Uuid| {
            sqlx::query_scalar::<_, Uuid>("SELECT artifact_id FROM sync_tasks WHERE id = $1")
                .bind(task)
                .fetch_one(&f.pool)
        };
        let (pacman, generic) = (
            artifact_of(f.task_ids[0]).await.unwrap(),
            artifact_of(f.task_ids[1]).await.unwrap(),
        );
        for (id, format, metadata) in [
            (
                pacman,
                "pacman",
                serde_json::json!({"filename": "p.pkg.tar"}),
            ),
            (
                generic,
                "maven",
                serde_json::json!({"files": ["kept.class"]}),
            ),
        ] {
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(format)
            .bind(metadata)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO pacman_file_lists (artifact_id, files) VALUES ($1, $2)")
            .bind(pacman)
            .bind(vec!["usr/".to_string(), "usr/bin/p".to_string()])
            .execute(&f.pool)
            .await
            .unwrap();

        let claimed = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        let metadata_of = |id: Uuid| {
            claimed
                .iter()
                .find(|t| t.artifact_id == Some(id))
                .and_then(|t| t.artifact_metadata.clone())
                .unwrap()
        };
        assert_eq!(
            metadata_of(pacman),
            serde_json::json!({"filename": "p.pkg.tar", "files": ["usr/", "usr/bin/p"]})
        );
        assert_eq!(
            metadata_of(generic),
            serde_json::json!({"files": ["kept.class"]})
        );
        teardown_claim_fixture(&f).await;
    }

    #[tokio::test]
    async fn push_is_not_claimed_while_delete_for_same_artifact_is_undelivered() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let push_id = f.task_ids[0];
        let delete_id: Uuid = sqlx::query_scalar(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, priority) \
             SELECT peer_instance_id, artifact_id, 'delete', 'pending', 0 FROM sync_tasks \
             WHERE id = $1 RETURNING id",
        )
        .bind(push_id)
        .fetch_one(&f.pool)
        .await
        .expect("insert delete task");

        let first = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        assert_eq!(
            first.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![delete_id]
        );

        handle_transfer_success(&f.pool, &first[0], 0).await;

        let second = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        assert_eq!(
            second.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![push_id]
        );

        teardown_claim_fixture(&f).await;
    }

    #[tokio::test]
    async fn push_finished_after_concurrent_reupload_is_queued_again() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("enable versioning");

        let claimed = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        let task = &claimed[0];
        sqlx::query("UPDATE peer_instances SET active_transfers = 1 WHERE id = $1")
            .bind(f.peer_id)
            .execute(&f.pool)
            .await
            .expect("seed active transfers");

        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(task.artifact_id)
            .bind(format!("{:064x}", 2))
            .execute(&f.pool)
            .await
            .expect("re-upload");
        crate::services::peer_instance_service::PeerInstanceService::new(f.pool.clone())
            .queue_sync_task(f.peer_id, task.artifact_id.expect("push artifact"), 0)
            .await
            .expect("enqueue re-upload");

        let (status, token): (String, Option<Uuid>) =
            sqlx::query_as("SELECT status::TEXT, claim_token FROM sync_tasks WHERE id = $1")
                .bind(task.id)
                .fetch_one(&f.pool)
                .await
                .expect("fetch claimed task");
        assert_eq!(status, "in_progress");
        assert_eq!(token, Some(task.claim_token()));

        handle_transfer_success(&f.pool, task, 3).await;

        let (status, token, retry_count): (String, Option<Uuid>, i32) = sqlx::query_as(
            "SELECT status::TEXT, claim_token, retry_count FROM sync_tasks WHERE id = $1",
        )
        .bind(task.id)
        .fetch_one(&f.pool)
        .await
        .expect("fetch finalized task");
        assert_eq!(status, "pending");
        assert!(token.is_none());
        assert_eq!(retry_count, 0);
        let active: i32 =
            sqlx::query_scalar("SELECT active_transfers FROM peer_instances WHERE id = $1")
                .bind(f.peer_id)
                .fetch_one(&f.pool)
                .await
                .expect("fetch peer");
        assert_eq!(active, 0);

        let again = claim_all(&f, 5, 5, "worker-b", 60.0).await;
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].checksum_sha256.trim(), format!("{:064x}", 2));

        teardown_claim_fixture(&f).await;
    }

    #[tokio::test]
    async fn failed_push_of_a_superseded_revision_keeps_a_retry_budget() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("enable versioning");
        sqlx::query("UPDATE sync_tasks SET retry_count = 2 WHERE id = $1")
            .bind(f.task_ids[0])
            .execute(&f.pool)
            .await
            .expect("seed retries");

        let claimed = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        let task = &claimed[0];
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(task.artifact_id)
            .bind(format!("{:064x}", 2))
            .execute(&f.pool)
            .await
            .expect("re-upload");

        handle_transfer_failure(
            &f.pool,
            task,
            "peer unavailable",
            SyncRetryPolicy {
                max_retries: 3,
                backoff_base_secs: 1,
                backoff_max_secs: 1,
            },
        )
        .await;

        let (status, retry_count, token): (String, i32, Option<Uuid>) = sqlx::query_as(
            "SELECT status::TEXT, retry_count, claim_token FROM sync_tasks WHERE id = $1",
        )
        .bind(task.id)
        .fetch_one(&f.pool)
        .await
        .expect("fetch task");
        assert_eq!((status.as_str(), retry_count, token), ("pending", 0, None));

        teardown_claim_fixture(&f).await;
    }

    /// #6550: a delivered transfer and a failed one each count once per peer,
    /// and the delivered bytes are summed.
    #[tokio::test]
    async fn transfer_outcomes_are_counted_per_peer_6550() {
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        let claimed = claim_all(&f, 5, 5, "worker-6550", 60.0).await;
        assert_eq!(claimed.len(), 2);

        let recorder = crate::services::metrics_service::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        {
            let _local = metrics::set_default_local_recorder(&recorder);
            handle_transfer_success(&f.pool, &claimed[0], 3).await;
            handle_transfer_failure(&f.pool, &claimed[1], "boom", fast_retry_policy()).await;
        }
        let out = handle.render();
        teardown_claim_fixture(&f).await;

        let peer = f.peer_id;
        for line in [
            format!("ak_replication_transfers_total{{peer_id=\"{peer}\",result=\"success\"}} 1"),
            format!("ak_replication_transfers_total{{peer_id=\"{peer}\",result=\"failure\"}} 1"),
            format!("ak_replication_transferred_bytes_total{{peer_id=\"{peer}\"}} 3"),
        ] {
            assert!(out.contains(&line), "missing {line} in: {out}");
        }
    }

    // -----------------------------------------------------------------------
    // #4921: protobuf commit pushes and item-scoped failures
    // -----------------------------------------------------------------------

    /// #7409: a receiver that refuses a Go module file refuses that file
    /// only, so a peer replicating an older bad zip is not backed off.
    #[test]
    fn a_refused_go_module_file_is_an_item_failure_7409() {
        for body in [
            r#"{"error":"not a module zip for example.com/demo@v1.0.0: not a readable module zip"}"#,
            r#"{"error":"not a go.mod for example.com/demo@v1.0.0: it declares no module path"}"#,
            r#"{"error":"not a module file for example.com/demo@v1.0.0: 600000000 bytes is over Go's 524288000 byte limit"}"#,
        ] {
            assert_eq!(
                failure_scope_for_peer_response(400, body),
                FailureScope::Item,
                "{body}"
            );
        }
        assert_eq!(
            failure_scope_for_peer_response(400, r#"{"error":"bad request"}"#),
            FailureScope::Peer
        );
    }

    #[test]
    fn peer_response_scope_separates_item_rejections_4921() {
        assert_eq!(
            failure_scope_for_peer_response(
                409,
                r#"{"error":"checksum mismatch: expected aa, got bb"}"#
            ),
            FailureScope::Item
        );
        assert_eq!(
            failure_scope_for_peer_response(
                400,
                r#"{"message":"SHA-256 checksum mismatch: declared aa but actual content hashes to bb"}"#
            ),
            FailureScope::Item
        );
        assert_eq!(
            failure_scope_for_peer_response(
                409,
                r#"{"code":"CONFLICT","message":"Artifact version already exists and is immutable"}"#
            ),
            FailureScope::Item
        );
        // GHSA-2f3m-rx6c-qp6f: the receiver keeps a deleted release reserved for
        // its own bytes, whatever is sent next; an admin there has to free it.
        assert_eq!(
            failure_scope_for_peer_response(
                409,
                &serde_json::json!({
                    "code": "CONFLICT",
                    "message": crate::services::release_ledger::reserved_release_message(
                        "app/1.0.0/app-1.0.0.bin"
                    ),
                })
                .to_string()
            ),
            FailureScope::Item
        );
        // #5455: a receiver that replicates the peer as an ordinary writer
        // refuses a released delete and a quota overrun for this item only.
        assert_eq!(
            failure_scope_for_peer_response(
                409,
                r#"{"code":"CONFLICT","message":"Cannot delete an immutable/released artifact"}"#
            ),
            FailureScope::Item
        );
        for status in [403, 413, 507] {
            assert_eq!(
                failure_scope_for_peer_response(
                    status,
                    r#"{"code":"QUOTA_EXCEEDED","message":"Repository storage quota exceeded"}"#
                ),
                FailureScope::Item,
                "{status}"
            );
            assert_eq!(
                failure_scope_for_peer_response(status, "No space left on device"),
                FailureScope::Peer,
                "{status}: a full disk is the peer's problem"
            );
        }
        // A manifest over the receiver's limit is refused every time it is sent.
        assert_eq!(
            failure_scope_for_peer_response(
                413,
                r#"{"errors":[{"code":"MANIFEST_INVALID","message":"manifest exceeds the maximum size of 4194304 bytes"}]}"#
            ),
            FailureScope::Item
        );
        // An instance at its storage quota refuses with its own code.
        assert_eq!(
            failure_scope_for_peer_response(
                403,
                r#"{"code":"STORAGE_QUOTA_EXCEEDED","message":"Storage quota reached: 1.0 GiB of 1.0 GiB used.","scope":"instance"}"#
            ),
            FailureScope::Item
        );
        // #5191: a receiver whose storage volume is at its disk block
        // threshold refuses every write until disk is freed. That is the
        // peer's condition, not this item's, and it clears on its own: back
        // the peer off and keep the task for a retry, never fail the item.
        assert_eq!(
            failure_scope_for_peer_response(
                403,
                r#"{"code":"DISK_THRESHOLD_EXCEEDED","message":"server storage nearly full: free disk or add storage (the storage volume is 98.4% full, 98.4 GiB of 100.0 GiB; writes are refused from 98%). Downloads are not affected.","limit_bytes":105226698752,"used_bytes":105656795136,"threshold_percent":98,"used_percent":98.4}"#
            ),
            FailureScope::Peer
        );
        // A chunk still in progress is a transient 409.
        assert_eq!(
            failure_scope_for_peer_response(409, "Chunk 0 is already being uploaded"),
            FailureScope::Peer
        );
        for status in [401, 403, 404, 429, 500, 502, 503] {
            assert_eq!(
                failure_scope_for_peer_response(status, "checksum mismatch"),
                FailureScope::Peer,
                "{status}"
            );
        }
    }

    /// Turn the fixture's single artifact into a stored protobuf commit
    /// bundle. `legacy` writes the pre-#4921 row shape (commit digest in
    /// `checksum_sha256`). Returns the bundle bytes and their sha256.
    async fn make_protobuf_commit_row(f: &ClaimFixture, legacy: bool) -> (Vec<u8>, String) {
        use sha2::{Digest, Sha256};
        let bundle = format!("protobuf bundle {}", Uuid::new_v4()).into_bytes();
        let sha = format!("{:x}", Sha256::digest(&bundle));
        let digest = format!("{:x}", Sha256::digest(format!("digest-{sha}")));
        let (artifact_id, storage_key): (Uuid, String) = sqlx::query_as(
            "SELECT a.id, a.storage_key FROM sync_tasks st \
             JOIN artifacts a ON a.id = st.artifact_id WHERE st.id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("fixture artifact");
        let (backend, path): (String, String) =
            sqlx::query_as("SELECT storage_backend, storage_path FROM repositories WHERE id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("repo storage");
        assert_eq!(backend, "filesystem");
        let fs = crate::storage::filesystem::FilesystemStorage::new(&path);
        crate::storage::StorageBackend::put(&fs, &storage_key, Bytes::from(bundle.clone()))
            .await
            .expect("store bundle");
        sqlx::query(
            "UPDATE artifacts SET path = $2, name = 'acme/pushed', version = $3, \
                 size_bytes = $4, checksum_sha256 = $5, content_type = 'application/gzip' \
             WHERE id = $1",
        )
        .bind(artifact_id)
        .bind(format!("modules/acme/pushed/commits/{digest}"))
        .bind(&digest)
        .bind(bundle.len() as i64)
        .bind(if legacy { &digest } else { &sha })
        .execute(&f.pool)
        .await
        .expect("protobuf commit row");
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'protobuf', $2)",
        )
        .bind(artifact_id)
        .bind(serde_json::json!({ "moduleName": "acme/pushed", "commitDigest": digest }))
        .execute(&f.pool)
        .await
        .expect("protobuf metadata");
        (bundle, sha)
    }

    /// A peer that accepts upload sessions; the session complete answers
    /// `complete_status` with `complete_body`.
    async fn mock_upload_peer(complete_status: u16, complete_body: &str) -> wiremock::MockServer {
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        let session_id = Uuid::new_v4();
        Mock::given(method("POST"))
            .and(path("/api/v1/uploads"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({ "session_id": session_id })),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/uploads/{session_id}")))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path_regex(r"^/api/v1/uploads/[^/]+/complete$"))
            .respond_with(ResponseTemplate::new(complete_status).set_body_string(complete_body))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        server
    }

    fn fast_retry_policy() -> SyncRetryPolicy {
        SyncRetryPolicy {
            max_retries: 3,
            backoff_base_secs: 300,
            backoff_max_secs: 300,
        }
    }

    async fn run_claimed_transfer(
        f: &ClaimFixture,
        server: &wiremock::MockServer,
    ) -> Result<(), String> {
        let claimed = claim_all(f, 5, 5, "worker-4921", 60.0).await;
        assert_eq!(claimed.len(), 1);
        let registry = Arc::new(StorageRegistry::new(
            HashMap::new(),
            "filesystem".to_string(),
        ));
        execute_transfer(
            &f.pool,
            &reqwest::Client::new(),
            &reqwest::Client::new(),
            registry,
            &claimed[0],
            &server.uri(),
            "peer-key",
            fast_retry_policy(),
        )
        .await
    }

    /// The checksum the worker declared when it opened the peer session, and
    /// the bytes it sent.
    async fn sent_session(server: &wiremock::MockServer) -> (String, Vec<u8>) {
        let requests = server.received_requests().await.expect("recorded requests");
        let init = requests
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .expect("session init");
        let body: serde_json::Value = serde_json::from_slice(&init.body).unwrap();
        let sent: Vec<u8> = requests
            .iter()
            .filter(|r| r.method.as_str() == "PATCH")
            .flat_map(|r| r.body.clone())
            .collect();
        (body["checksum_sha256"].as_str().unwrap().to_string(), sent)
    }

    const IMMUTABLE_409: &str =
        r#"{"code":"CONFLICT","message":"Artifact version already exists and is immutable"}"#;

    /// Store fresh bytes as the fixture's single artifact and return its
    /// `(path, repository key, sha256)`. `chunked` adds a metadata document,
    /// which sends the push through the upload-session path.
    async fn store_fixture_artifact_5627(
        f: &ClaimFixture,
        chunked: bool,
    ) -> (String, String, String) {
        use sha2::{Digest, Sha256};
        let bytes = format!("restored bytes {}", Uuid::new_v4()).into_bytes();
        let sha = format!("{:x}", Sha256::digest(&bytes));
        let (artifact_id, storage_key): (Uuid, String) = sqlx::query_as(
            "SELECT a.id, a.storage_key FROM sync_tasks st \
             JOIN artifacts a ON a.id = st.artifact_id WHERE st.id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("fixture artifact");
        let storage_path: String =
            sqlx::query_scalar("SELECT storage_path FROM repositories WHERE id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("repo storage");
        let fs = crate::storage::filesystem::FilesystemStorage::new(&storage_path);
        crate::storage::StorageBackend::put(&fs, &storage_key, Bytes::from(bytes.clone()))
            .await
            .expect("store bytes");
        sqlx::query("UPDATE artifacts SET size_bytes = $2, checksum_sha256 = $3 WHERE id = $1")
            .bind(artifact_id)
            .bind(bytes.len() as i64)
            .bind(&sha)
            .execute(&f.pool)
            .await
            .expect("artifact row");
        if chunked {
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                 VALUES ($1, 'generic', $2)",
            )
            .bind(artifact_id)
            .bind(serde_json::json!({ "note": "5627" }))
            .execute(&f.pool)
            .await
            .expect("metadata");
        }
        let (path, _, key) = task_address(f, f.task_ids[0]).await;
        (path, key, sha)
    }

    /// The peer's artifact metadata route answers `checksum_sha256 = held`.
    async fn mount_peer_metadata_5627(
        server: &wiremock::MockServer,
        key: &str,
        path: &str,
        held: &str,
    ) {
        use wiremock::matchers::{method, path as url_path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(url_path(format!(
                "/api/v1/repositories/{key}/artifacts/{path}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "path": path,
                "checksum_sha256": held,
            })))
            .mount(server)
            .await;
    }

    /// `(status, retry_count, error_message, peer consecutive_failures,
    /// peer transfer_failures_total)` after the transfer.
    async fn push_outcome_5627(f: &ClaimFixture) -> (String, i32, Option<String>, i32, i64) {
        let (status, retries, error): (String, i32, Option<String>) = sqlx::query_as(
            "SELECT status::TEXT, retry_count, error_message FROM sync_tasks WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("task");
        let (consecutive, failures): (i32, i64) = sqlx::query_as(
            "SELECT consecutive_failures, transfer_failures_total::BIGINT \
             FROM peer_instances WHERE id = $1",
        )
        .bind(f.peer_id)
        .fetch_one(&f.pool)
        .await
        .expect("peer");
        (status, retries, error, consecutive, failures)
    }

    /// A peer whose single-request PUT of the artifact answers the 409
    /// immutable refusal, and whose metadata route reports `held`.
    async fn immutable_put_peer_5627(key: &str, path: &str, held: &str) -> wiremock::MockServer {
        use wiremock::matchers::{method, path as url_path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("PUT"))
            .and(url_path(format!(
                "/api/v1/repositories/{key}/artifacts/{path}"
            )))
            .respond_with(ResponseTemplate::new(409).set_body_string(IMMUTABLE_409))
            .expect(1)
            .mount(&server)
            .await;
        mount_peer_metadata_5627(&server, key, path, held).await;
        server
    }

    /// #5627: a restore re-arms the push to a peer that never applied the
    /// delete, so the peer still holds the same bytes and refuses the
    /// overwrite with 409 immutable. That push is already applied: the task
    /// completes on the first attempt, with no failure charged to the task or
    /// the peer.
    #[tokio::test]
    async fn push_refused_as_immutable_for_identical_bytes_is_applied_5627() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (path, key, sha) = store_fixture_artifact_5627(&f, false).await;
        let server = immutable_put_peer_5627(&key, &path, &sha.to_ascii_uppercase()).await;

        let result = run_claimed_transfer(&f, &server).await;
        let outcome = push_outcome_5627(&f).await;
        teardown_claim_fixture(&f).await;

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            outcome,
            ("completed".to_string(), 0, None, 0, 0),
            "an identical-bytes 409 is an applied push, not a failed task"
        );
        server.verify().await;
    }

    /// An `http://` address on loopback that refuses connections: a port
    /// bound and released.
    fn refusing_endpoint_6134() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        format!("http://{addr}")
    }

    /// #6134: a send that never connected is `Unreachable`; one that
    /// connected and then timed out waiting for the answer is a `Peer`
    /// failure that counts as an attempt.
    #[tokio::test]
    async fn send_error_scope_separates_unreachable_from_timeouts_6134() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        let refused = client
            .get(refusing_endpoint_6134())
            .send()
            .await
            .expect_err("nothing listens");
        assert_eq!(
            failure_scope_for_send_error(&refused),
            FailureScope::Unreachable,
            "{refused:?}"
        );
        // Accepts the connection, never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = silent.accept().await {
                held.push(sock);
            }
        });
        let timed_out = client.get(&url).send().await.expect_err("no answer");
        hold.abort();
        assert!(timed_out.is_timeout(), "{timed_out:?}");
        assert_eq!(failure_scope_for_send_error(&timed_out), FailureScope::Peer);
    }

    /// Mark the fixture peer as the worker would see it while its heartbeat
    /// still looks fresh: online, out of backoff.
    async fn peer_looks_up_6134(f: &ClaimFixture) {
        sqlx::query(
            "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW(), \
             backoff_until = NULL WHERE id = $1",
        )
        .bind(f.peer_id)
        .execute(&f.pool)
        .await
        .expect("peer up");
    }

    /// One worker round for the fixture peer: re-arm its retriable failed
    /// tasks and its due re-drives (#6457), as `dispatch_pending_tasks` does,
    /// claim, and run the claimed push against `endpoint`. `None` when
    /// nothing was claimable.
    async fn worker_round_6134(
        f: &ClaimFixture,
        endpoint: &str,
        policy: SyncRetryPolicy,
    ) -> Option<Result<(), String>> {
        rearm_retriable_failed_tasks(&f.pool, policy.max_retries, Some(f.peer_id))
            .await
            .expect("rearm");
        redrive_exhausted_failed_tasks(&f.pool, Some(f.peer_id))
            .await
            .expect("redrive");
        let claimed = claim_all(f, 5, 5, "worker-6134", 60.0).await;
        let task = claimed.first()?;
        let registry = Arc::new(StorageRegistry::new(
            HashMap::new(),
            "filesystem".to_string(),
        ));
        Some(
            execute_transfer(
                &f.pool,
                &reqwest::Client::new(),
                &reqwest::Client::new(),
                registry,
                task,
                endpoint,
                "peer-key",
                policy,
            )
            .await,
        )
    }

    /// #6134: a push written as its peer drops off the network is retried
    /// while the peer still looks online (its heartbeat is not stale yet).
    /// Every attempt fails to connect. Those attempts must not use up the
    /// task's 3 retries, or the push is terminal before the peer is marked
    /// down and is never delivered after the partition heals. The worker is
    /// driven round by round (re-arm, claim, transfer) so the window is
    /// deterministic: four attempts inside it, then the heal.
    #[tokio::test]
    async fn push_during_a_partition_is_delivered_after_the_heal_6134() {
        use wiremock::matchers::{method, path as url_path};
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (path, key, _sha) = store_fixture_artifact_5627(&f, false).await;
        let policy = SyncRetryPolicy {
            max_retries: 3,
            backoff_base_secs: 1,
            backoff_max_secs: 1,
        };
        let partitioned = refusing_endpoint_6134();
        let mut attempts = 0;
        for _ in 0..4 {
            peer_looks_up_6134(&f).await;
            match worker_round_6134(&f, &partitioned, policy).await {
                Some(result) => {
                    assert!(result.is_err(), "{result:?}");
                    attempts += 1;
                }
                None => break,
            }
        }
        let during = push_outcome_5627(&f).await;
        let since_during = unreachable_since_6134(&f).await;

        // The heal: the peer accepts the push again.
        let server = wiremock::MockServer::start().await;
        Mock::given(method("PUT"))
            .and(url_path(format!(
                "/api/v1/repositories/{key}/artifacts/{path}"
            )))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;
        peer_looks_up_6134(&f).await;
        let healed = worker_round_6134(&f, &server.uri(), policy).await;
        let after = push_outcome_5627(&f).await;
        let since_after = unreachable_since_6134(&f).await;
        teardown_claim_fixture(&f).await;

        assert!(since_during.is_some(), "the unreachable run is stamped");
        assert!(
            since_after.is_none(),
            "a delivery clears the unreachable run"
        );

        assert_eq!(
            attempts, 4,
            "the push stopped being retried during the partition: {during:?}"
        );
        assert_eq!(during.0, "failed", "{during:?}");
        assert_eq!(
            during.1, 0,
            "attempts that never reached the peer used up the task's retries: {during:?}"
        );
        assert!(
            during
                .2
                .as_deref()
                .is_some_and(|e| e.contains("HTTP request failed")),
            "{during:?}"
        );
        assert_eq!(
            (during.3, during.4),
            (4, 4),
            "each attempt is still charged to the peer: {during:?}"
        );
        assert!(
            matches!(healed, Some(Ok(()))),
            "the push was not delivered after the heal: {healed:?}, {after:?}"
        );
        assert_eq!(after.0, "completed", "{after:?}");
        server.verify().await;
    }

    async fn unreachable_since_6134(f: &ClaimFixture) -> Option<chrono::DateTime<Utc>> {
        sqlx::query_scalar("SELECT unreachable_since FROM sync_tasks WHERE id = $1")
            .bind(f.task_ids[0])
            .fetch_one(&f.pool)
            .await
            .expect("task")
    }

    /// #6134 review: unreachable attempts are bounded. Once the run of them
    /// is older than `SYNC_TASK_UNREACHABLE_MAX_SECS` (default 24 h), the
    /// next one fails the task for good, with an error naming the limit, and
    /// it is not claimed again. An answered failure ends the run.
    #[tokio::test]
    async fn unreachable_run_past_the_limit_fails_the_task_6134() {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, false).await;
        let policy = SyncRetryPolicy {
            max_retries: 3,
            backoff_base_secs: 1,
            backoff_max_secs: 1,
        };
        let partitioned = refusing_endpoint_6134();

        // An answered failure clears a run in progress.
        peer_looks_up_6134(&f).await;
        let first = worker_round_6134(&f, &partitioned, policy).await;
        let stamped = unreachable_since_6134(&f).await;
        let server = wiremock::MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        peer_looks_up_6134(&f).await;
        let answered = worker_round_6134(&f, &server.uri(), policy).await;
        let cleared = unreachable_since_6134(&f).await;

        // A run that began two days ago: the next unreachable attempt is
        // terminal.
        peer_looks_up_6134(&f).await;
        let _ = worker_round_6134(&f, &partitioned, policy).await;
        sqlx::query(
            "UPDATE sync_tasks SET unreachable_since = NOW() - INTERVAL '2 days' WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("age the run");
        peer_looks_up_6134(&f).await;
        let last = worker_round_6134(&f, &partitioned, policy).await;
        let outcome = push_outcome_5627(&f).await;
        peer_looks_up_6134(&f).await;
        let again = worker_round_6134(&f, &partitioned, policy).await;
        teardown_claim_fixture(&f).await;

        assert!(matches!(first, Some(Err(_))), "{first:?}");
        assert!(stamped.is_some());
        assert!(matches!(answered, Some(Err(_))), "{answered:?}");
        assert!(
            cleared.is_none(),
            "an answered failure ends the unreachable run"
        );
        assert!(matches!(last, Some(Err(_))), "{last:?}");
        assert_eq!(outcome.0, "failed", "{outcome:?}");
        assert_eq!(
            outcome.1, 3,
            "terminal: the retry budget is spent: {outcome:?}"
        );
        assert!(
            outcome
                .2
                .as_deref()
                .is_some_and(|e| e.starts_with("peer unreachable for more than 86400 s: ")),
            "{outcome:?}"
        );
        assert!(
            again.is_none(),
            "a task past the limit is not retried: {again:?}"
        );
    }

    /// `(redrive_count, seconds until redrive_after)` of the fixture's task.
    async fn redrive_state_6457(f: &ClaimFixture) -> (i32, Option<f64>) {
        sqlx::query_as(
            "SELECT redrive_count, \
                    EXTRACT(EPOCH FROM redrive_after - NOW())::FLOAT8 \
             FROM sync_tasks WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("redrive state")
    }

    /// #6457 (was the #6134 control): a peer that answers (here 503) spends
    /// one of the task's attempts per failure, so a push it keeps refusing is
    /// failed after 3, as before. Before this fix nothing re-queued it once
    /// the cause cleared, though the peer's heartbeat stayed healthy
    /// throughout. Now the exhausted task is scheduled for a re-drive after
    /// `SYNC_TASK_REDRIVE_BASE_SECS`, is not retried before then (no retry
    /// storm), gets a fresh budget once due, and is delivered.
    #[tokio::test]
    async fn peer_that_answers_5xx_is_redriven_once_the_cause_clears_6457() {
        use wiremock::matchers::{method, path as url_path};
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (path, key, _sha) = store_fixture_artifact_5627(&f, false).await;
        let policy = SyncRetryPolicy {
            max_retries: 3,
            backoff_base_secs: 1,
            backoff_max_secs: 1,
        };
        let refusing = wiremock::MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
            .expect(3)
            .mount(&refusing)
            .await;
        let mut attempts = 0;
        for _ in 0..4 {
            peer_looks_up_6134(&f).await;
            match worker_round_6134(&f, &refusing.uri(), policy).await {
                Some(_) => attempts += 1,
                None => break,
            }
        }
        let exhausted = push_outcome_5627(&f).await;
        let scheduled = redrive_state_6457(&f).await;

        // The cause clears. The re-drive is due (moved into the past here
        // instead of waiting an hour) and the peer accepts the push.
        sqlx::query(
            "UPDATE sync_tasks SET redrive_after = NOW() - INTERVAL '1 second' WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("make the re-drive due");
        let healed = wiremock::MockServer::start().await;
        Mock::given(method("PUT"))
            .and(url_path(format!(
                "/api/v1/repositories/{key}/artifacts/{path}"
            )))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&healed)
            .await;
        peer_looks_up_6134(&f).await;
        let redriven = worker_round_6134(&f, &healed.uri(), policy).await;
        let delivered = push_outcome_5627(&f).await;
        let reset = redrive_state_6457(&f).await;
        teardown_claim_fixture(&f).await;

        assert_eq!(attempts, 3, "{exhausted:?}");
        assert_eq!(
            (exhausted.0.as_str(), exhausted.1),
            ("failed", 3),
            "{exhausted:?}"
        );
        let (count, due_in) = scheduled;
        assert_eq!(count, 0, "not re-driven yet");
        let due_in = due_in.expect("an exhausted peer failure schedules a re-drive");
        assert!(
            (DEFAULT_SYNC_TASK_REDRIVE_BASE_SECS as f64 - 60.0
                ..=DEFAULT_SYNC_TASK_REDRIVE_BASE_SECS as f64)
                .contains(&due_in),
            "the first re-drive waits the base delay: {due_in}"
        );
        assert!(matches!(redriven, Some(Ok(()))), "{redriven:?}");
        assert_eq!(delivered.0, "completed", "{delivered:?}");
        assert_eq!(reset, (0, None), "a delivery resets the re-drive state");
    }

    /// #6457 review: an exhausted delete no longer holds back a later push of
    /// its path, so it may be re-driven only while what it removes is still
    /// gone here. The sequence: the artifact is deleted, its delete to the
    /// peer runs out of attempts, the path is re-published and the push of it
    /// completes. The delete then comes due. Re-arming it would remove the
    /// live artifact from the peer with nothing left to re-push it. Checked
    /// for the same artifact row re-published, a new row at the path of a
    /// purged one, and a path-only delete. A delete whose artifact is still gone, with
    /// no later push, is re-driven.
    #[tokio::test]
    async fn exhausted_delete_is_not_redriven_after_the_path_is_republished_6457() {
        for case in ["same row", "new row", "path only", "still deleted"] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let (artifact_id, path, repo_key): (Uuid, String, String) = sqlx::query_as(
                "SELECT a.id, a.path, r.key FROM sync_tasks t \
                 JOIN artifacts a ON a.id = t.artifact_id \
                 JOIN repositories r ON r.id = a.repository_id WHERE t.id = $1",
            )
            .bind(f.task_ids[0])
            .fetch_one(&f.pool)
            .await
            .expect("fixture artifact");
            // The delete: queued two hours ago, out of attempts, due now.
            let delete_id: Uuid = sqlx::query_scalar(
                "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
                     retry_count, max_retries, target_repository_id, target_repository_key, \
                     target_path, created_at, completed_at, redrive_after) \
                 VALUES ($1, $2, 'delete', 'failed', 3, 3, $3, $4, $5, \
                         NOW() - INTERVAL '2 hours', NOW() - INTERVAL '90 minutes', \
                         NOW() - INTERVAL '1 second') RETURNING id",
            )
            .bind(f.peer_id)
            .bind((case != "path only").then_some(artifact_id))
            .bind(f.repo_id)
            .bind(&repo_key)
            .bind(&path)
            .fetch_one(&f.pool)
            .await
            .expect("exhausted delete");
            match case {
                // The same row came back and its push completed after the delete.
                "same row" | "path only" => {
                    sqlx::query(
                        "UPDATE sync_tasks SET status = 'completed', \
                             completed_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
                    )
                    .bind(f.task_ids[0])
                    .execute(&f.pool)
                    .await
                    .expect("push completed");
                }
                // The old row was purged (the delete keeps its path); a new
                // row holds the path and its push completed.
                "new row" => {
                    sqlx::query("DELETE FROM artifacts WHERE id = $1")
                        .bind(artifact_id)
                        .execute(&f.pool)
                        .await
                        .expect("purge the old row");
                    let fresh = crate::api::handlers::proxy_helpers::insert_artifact(
                        &f.pool,
                        crate::api::handlers::proxy_helpers::NewArtifact {
                            repository_id: f.repo_id,
                            path: &path,
                            name: "republished-6457",
                            version: "1.0.1",
                            size_bytes: 3,
                            checksum_sha256: "republished-6457",
                            content_type: "application/octet-stream",
                            storage_key: "republished-6457",
                            uploaded_by: f.user_id,
                        },
                    )
                    .await
                    .expect("re-published row");
                    sqlx::query(
                        "INSERT INTO sync_tasks (peer_instance_id, artifact_id, status, \
                             completed_at) VALUES ($1, $2, 'completed', NOW() - INTERVAL '1 hour')",
                    )
                    .bind(f.peer_id)
                    .bind(fresh)
                    .execute(&f.pool)
                    .await
                    .expect("push of the new row completed");
                }
                // Control: the artifact is still gone and nothing was pushed since.
                _ => {
                    sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                        .bind(artifact_id)
                        .execute(&f.pool)
                        .await
                        .expect("still deleted");
                }
            }
            peer_looks_up_6134(&f).await;
            let rearmed = redrive_exhausted_failed_tasks(&f.pool, Some(f.peer_id))
                .await
                .expect("redrive");
            let status: String =
                sqlx::query_scalar("SELECT status::TEXT FROM sync_tasks WHERE id = $1")
                    .bind(delete_id)
                    .fetch_one(&f.pool)
                    .await
                    .expect("delete state");
            let _ = sqlx::query(
                "DELETE FROM artifacts WHERE repository_id = $1 AND name = 'republished-6457'",
            )
            .bind(f.repo_id)
            .execute(&f.pool)
            .await;
            teardown_claim_fixture(&f).await;

            if case == "still deleted" {
                assert_eq!((rearmed, status.as_str()), (1, "pending"), "{case}");
            } else {
                assert_eq!(
                    (rearmed, status.as_str()),
                    (0, "failed"),
                    "{case}: the delete must not remove the re-published artifact"
                );
            }
        }
    }

    /// #6457 follow-up: a re-drive is a single conditional UPDATE, so a second
    /// call finds nothing to do, and nothing is re-armed for a peer that is
    /// offline or still in backoff.
    #[tokio::test]
    async fn redrive_is_idempotent_and_waits_for_a_healthy_peer_6457() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        sqlx::query(
            "UPDATE sync_tasks SET status = 'failed', retry_count = 3, \
                 redrive_after = NOW() - INTERVAL '1 second' WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("exhausted push, due");
        let redrive = || redrive_exhausted_failed_tasks(&f.pool, Some(f.peer_id));
        let set_peer = |sql: &'static str| {
            let pool = f.pool.clone();
            let peer = f.peer_id;
            async move {
                sqlx::query(sql)
                    .bind(peer)
                    .execute(&pool)
                    .await
                    .expect("peer state");
            }
        };
        set_peer(
            "UPDATE peer_instances SET status = 'offline', backoff_until = NULL WHERE id = $1",
        )
        .await;
        let offline = redrive().await.expect("redrive");
        set_peer(
            "UPDATE peer_instances SET status = 'online', \
                 backoff_until = NOW() + INTERVAL '1 hour' WHERE id = $1",
        )
        .await;
        let backing_off = redrive().await.expect("redrive");
        peer_looks_up_6134(&f).await;
        let first = redrive().await.expect("redrive");
        let second = redrive().await.expect("redrive");
        teardown_claim_fixture(&f).await;

        assert_eq!(offline, 0, "an offline peer gets no re-drive");
        assert_eq!(backing_off, 0, "a peer in backoff gets no re-drive");
        assert_eq!(first, 1);
        assert_eq!(second, 0, "a second call re-arms nothing");
    }

    /// #6723: a RE-DRIVEN delete is not sent when a push of its path to the
    /// same peer completed after the delete was queued: that push holds the
    /// newer copy, and the delete would remove it. Every other delete is
    /// sent, which covers three cases:
    /// - a re-queued delete (`redrive_count` 0), even with a newer push of a
    ///   live artifact, as when a policy drops the peer from a live
    ///   artifact's scope after a trash, restore and push;
    /// - a delete whose push of the path is still held behind it (#5699);
    /// - a re-driven delete whose newer push was of an artifact deleted again.
    #[tokio::test]
    async fn delete_superseded_by_a_later_push_is_not_sent_6457() {
        // (case, delete redrive_count, push status, artifact deleted, sent)
        for (case, redrives, push, deleted, expect_sent) in [
            ("re-driven, newer push", 1, "completed", false, false),
            (
                "re-queued, newer push of a live artifact",
                0,
                "completed",
                false,
                true,
            ),
            ("re-driven, push held behind it", 1, "pending", false, true),
            (
                "re-driven, newer push, deleted again",
                1,
                "completed",
                true,
                true,
            ),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let (artifact_id, path, repo_key): (Uuid, String, String) = sqlx::query_as(
                "SELECT a.id, a.path, r.key FROM sync_tasks t \
                 JOIN artifacts a ON a.id = t.artifact_id \
                 JOIN repositories r ON r.id = a.repository_id WHERE t.id = $1",
            )
            .bind(f.task_ids[0])
            .fetch_one(&f.pool)
            .await
            .expect("fixture artifact");
            sqlx::query(
                "UPDATE sync_tasks SET status = $2::text::sync_status, \
                     completed_at = CASE WHEN $2 = 'completed' THEN NOW() END WHERE id = $1",
            )
            .bind(f.task_ids[0])
            .bind(push)
            .execute(&f.pool)
            .await
            .expect("push state");
            sqlx::query("UPDATE artifacts SET is_deleted = $2 WHERE id = $1")
                .bind(artifact_id)
                .bind(deleted)
                .execute(&f.pool)
                .await
                .expect("artifact state");
            sqlx::query(
                "INSERT INTO sync_tasks (peer_instance_id, task_type, status, redrive_count, \
                     target_repository_id, target_repository_key, target_path, created_at) \
                 VALUES ($1, 'delete', 'pending', $2, $3, $4, $5, NOW() - INTERVAL '1 hour')",
            )
            .bind(f.peer_id)
            .bind(redrives)
            .bind(f.repo_id)
            .bind(&repo_key)
            .bind(&path)
            .execute(&f.pool)
            .await
            .expect("queued delete");
            let server = accepting_peer("DELETE").await;
            peer_looks_up_6134(&f).await;
            let task = claim_one(&f).await;
            let is_delete = task.task_type == "delete";
            let result = transfer_with(&f, &reqwest::Client::new(), &task, &server.uri()).await;
            let status: String =
                sqlx::query_scalar("SELECT status::TEXT FROM sync_tasks WHERE id = $1")
                    .bind(task.id)
                    .fetch_one(&f.pool)
                    .await
                    .expect("delete state");
            let sent = methods_received(&server).await;
            teardown_claim_fixture(&f).await;

            assert!(is_delete, "{case}: the delete is the claimable task");
            assert!(result.is_ok(), "{case}: {result:?}");
            assert_eq!(status, "completed", "{case}");
            if expect_sent {
                assert_eq!(sent, ["DELETE"], "{case}: the delete is sent");
            } else {
                assert!(sent.is_empty(), "{case}: not sent: {sent:?}");
            }
        }
    }

    /// #6723: a fault on this side while checking whether a delete is
    /// superseded puts the task back to pending without spending an attempt
    /// or backing off the peer, which was never contacted.
    #[tokio::test]
    async fn supersede_check_failure_releases_the_delete_uncharged_6723() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        // A push completed after the delete was queued, so the check has to
        // read its artifact.
        sqlx::query(
            "UPDATE sync_tasks SET status = 'completed', completed_at = NOW() WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("push done");
        // A re-drive, so the supersede check runs.
        sqlx::query(
            "INSERT INTO sync_tasks (peer_instance_id, task_type, status, redrive_count, \
                 target_repository_id, target_repository_key, target_path, created_at) \
             VALUES ($1, 'delete', 'pending', 1, $2, 'k', 'p', NOW() - INTERVAL '1 hour')",
        )
        .bind(f.peer_id)
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("queued delete");
        peer_looks_up_6134(&f).await;
        let task = claim_one(&f).await;
        // Reads of `artifacts` time out on this pool. The check reaches them
        // through the fixture's completed push, so it fails.
        let outage = crate::api::handlers::test_db_helpers::TableQueryOutage::start(
            &f.pool,
            &["artifacts", "repositories"],
        )
        .await
        .expect("outage pool");
        let server = accepting_peer("DELETE").await;
        let result = execute_transfer(
            &outage.pool,
            &reqwest::Client::new(),
            &reqwest::Client::new(),
            fs_registry(),
            &task,
            &server.uri(),
            "peer-key",
            fast_retry_policy(),
        )
        .await;
        outage.end().await;
        let state = task_state(&f, task.id).await;
        let (consecutive, backoff): (i32, bool) = sqlx::query_as(
            "SELECT consecutive_failures, backoff_until IS NOT NULL FROM peer_instances \
             WHERE id = $1",
        )
        .bind(f.peer_id)
        .fetch_one(&f.pool)
        .await
        .expect("peer");
        let sent = methods_received(&server).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("an unknown answer is not a delete");
        assert!(err.starts_with("Could not check"), "{err}");
        assert_eq!((state.0.as_str(), state.1), ("pending", 0), "{state:?}");
        assert_eq!(
            (consecutive, backoff),
            (0, false),
            "the peer is not charged"
        );
        assert!(sent.is_empty(), "{sent:?}");
    }

    /// #6723: a transfer that cannot reach its peer clears a scheduled
    /// re-drive; the unreachable run has its own time bound.
    #[tokio::test]
    async fn unreachable_failure_clears_a_scheduled_redrive_6723() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, false).await;
        sqlx::query(
            "UPDATE sync_tasks SET redrive_count = 1, \
                 redrive_after = NOW() + INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("scheduled re-drive");
        peer_looks_up_6134(&f).await;
        let policy = SyncRetryPolicy {
            max_retries: 3,
            backoff_base_secs: 1,
            backoff_max_secs: 1,
        };
        let result = worker_round_6134(&f, &refusing_endpoint_6134(), policy).await;
        let state = redrive_state_6457(&f).await;
        teardown_claim_fixture(&f).await;

        assert!(matches!(result, Some(Err(_))), "{result:?}");
        assert_eq!(state.1, None, "the scheduled re-drive is cleared");
    }

    /// #6723: both re-drive settings are capped at 30 days.
    #[test]
    fn redrive_settings_are_capped_at_30_days_6723() {
        let _g = ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SYNC_TASK_REDRIVE_BASE_SECS", "999999999");
        std::env::set_var("SYNC_TASK_REDRIVE_MAX_SECS", "999999999");
        let (base, max) = (sync_task_redrive_base_secs(), sync_task_redrive_max_secs());
        std::env::set_var("SYNC_TASK_REDRIVE_BASE_SECS", "5");
        let floor = sync_task_redrive_base_secs();
        std::env::remove_var("SYNC_TASK_REDRIVE_BASE_SECS");
        std::env::remove_var("SYNC_TASK_REDRIVE_MAX_SECS");
        assert_eq!(base, SYNC_TASK_REDRIVE_CEILING_SECS);
        assert_eq!(max, SYNC_TASK_REDRIVE_CEILING_SECS);
        assert_eq!(floor, 60);
        assert_eq!(SYNC_TASK_REDRIVE_CEILING_SECS, 2_592_000);
    }

    /// #6457: re-drives back off. A task re-driven once that is refused
    /// until its attempts run out again waits twice the base, and the wait
    /// is capped at `SYNC_TASK_REDRIVE_MAX_SECS`. An item rejection is never
    /// re-driven.
    #[tokio::test]
    async fn redrive_backs_off_and_skips_item_rejections_6457() {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};
        let policy = SyncRetryPolicy {
            max_retries: 3,
            backoff_base_secs: 1,
            backoff_max_secs: 1,
        };
        let base = DEFAULT_SYNC_TASK_REDRIVE_BASE_SECS as f64;
        for (prior_redrives, expected) in [
            (1, 2.0 * base),
            (40, DEFAULT_SYNC_TASK_REDRIVE_MAX_SECS as f64),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let _ = store_fixture_artifact_5627(&f, false).await;
            // Two of the three attempts already spent: one more refusal exhausts it.
            sqlx::query("UPDATE sync_tasks SET redrive_count = $2, retry_count = 2 WHERE id = $1")
                .bind(f.task_ids[0])
                .bind(prior_redrives)
                .execute(&f.pool)
                .await
                .expect("prior re-drives");
            let server = wiremock::MockServer::start().await;
            Mock::given(method("PUT"))
                .respond_with(ResponseTemplate::new(502))
                .mount(&server)
                .await;
            peer_looks_up_6134(&f).await;
            let _ = worker_round_6134(&f, &server.uri(), policy).await;
            peer_looks_up_6134(&f).await;
            let again = worker_round_6134(&f, &server.uri(), policy).await;
            let (count, due_in) = redrive_state_6457(&f).await;
            teardown_claim_fixture(&f).await;

            assert!(again.is_none(), "not re-armed before it is due");
            assert_eq!(count, prior_redrives);
            let due_in = due_in.expect("scheduled");
            assert!(
                (expected - 60.0..=expected).contains(&due_in),
                "after {prior_redrives} re-drives: {due_in} vs {expected}"
            );
        }

        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, false).await;
        let server = wiremock::MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(409).set_body_string(IMMUTABLE_409))
            .mount(&server)
            .await;
        peer_looks_up_6134(&f).await;
        let _ = worker_round_6134(&f, &server.uri(), policy).await;
        let outcome = push_outcome_5627(&f).await;
        let state = redrive_state_6457(&f).await;
        teardown_claim_fixture(&f).await;
        assert_eq!(outcome.0, "failed", "{outcome:?}");
        assert_eq!(state, (0, None), "an item rejection is not re-driven");
    }

    /// #5627 control: a 409 immutable for DIFFERENT bytes is still a failed
    /// push (an item rejection, #4921), and so is one the peer's metadata
    /// cannot confirm.
    #[tokio::test]
    async fn push_refused_as_immutable_for_other_bytes_still_fails_5627() {
        for held in [Some("0".repeat(64)), None] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let (path, key, _sha) = store_fixture_artifact_5627(&f, false).await;
            let server = match &held {
                Some(held) => immutable_put_peer_5627(&key, &path, held).await,
                // No metadata route: the lookup 404s.
                None => {
                    use wiremock::matchers::method;
                    use wiremock::{Mock, ResponseTemplate};
                    let server = wiremock::MockServer::start().await;
                    Mock::given(method("PUT"))
                        .respond_with(ResponseTemplate::new(409).set_body_string(IMMUTABLE_409))
                        .mount(&server)
                        .await;
                    server
                }
            };

            let result = run_claimed_transfer(&f, &server).await;
            let (status, _, error, consecutive, failures) = push_outcome_5627(&f).await;
            teardown_claim_fixture(&f).await;

            assert!(result.is_err(), "{held:?}: {result:?}");
            assert_eq!(status, "failed", "{held:?}");
            assert!(
                error.as_deref().is_some_and(|e| e.contains("immutable")),
                "{held:?}: {error:?}"
            );
            assert_eq!(
                (consecutive, failures),
                (0, 1),
                "{held:?}: an item rejection"
            );
        }
    }

    /// #5627 on the upload-session path: the session complete answers the
    /// 409 immutable refusal for bytes the peer already holds.
    #[tokio::test]
    async fn chunked_push_refused_as_immutable_for_identical_bytes_is_applied_5627() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (path, key, sha) = store_fixture_artifact_5627(&f, true).await;
        let server = mock_upload_peer(409, IMMUTABLE_409).await;
        mount_peer_metadata_5627(&server, &key, &path, &sha).await;

        let result = run_claimed_transfer(&f, &server).await;
        let outcome = push_outcome_5627(&f).await;
        let sessions = server
            .received_requests()
            .await
            .expect("recorded requests")
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .count();
        teardown_claim_fixture(&f).await;

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(sessions, 1, "the push took the upload-session path once");
        assert_eq!(outcome, ("completed".to_string(), 0, None, 0, 0));
    }

    /// #4921: a protobuf commit row written before the fix still pushes. The
    /// worker sends the sha256 of the stored bundle (what the peer verifies),
    /// not the commit digest held in the row, and repairs the row.
    #[tokio::test]
    async fn legacy_protobuf_commit_row_pushes_with_bundle_sha256_4921() {
        use sha2::{Digest, Sha256};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (bundle, sha) = make_protobuf_commit_row(&f, true).await;
        let server = mock_upload_peer(200, "{}").await;

        let result = run_claimed_transfer(&f, &server).await;
        let (declared, sent) = sent_session(&server).await;
        let (status, row_checksum): (String, String) = sqlx::query_as(
            "SELECT st.status::TEXT, a.checksum_sha256 FROM sync_tasks st \
             JOIN artifacts a ON a.id = st.artifact_id WHERE st.id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("task");
        teardown_claim_fixture(&f).await;

        assert_eq!(sent, bundle);
        assert_eq!(
            declared,
            format!("{:x}", Sha256::digest(&sent)),
            "the declared checksum must be the sha256 of the pushed bytes"
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(status, "completed");
        assert_eq!(row_checksum.trim(), sha, "the legacy row is repaired");
    }

    /// #4916: a `_labels` row written before #4889 has no stored document.
    /// The worker rebuilds it from the inline label map before pushing, so a
    /// peer's initial sync does not fail on a zero-byte object.
    #[tokio::test]
    async fn legacy_protobuf_label_row_is_rebuilt_before_push_4916() {
        use sha2::{Digest, Sha256};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let artifact_id: Uuid =
            sqlx::query_scalar("SELECT artifact_id FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("fixture artifact id");
        let legacy_path = "modules/acme/legacy/_labels";
        sqlx::query(
            "UPDATE artifacts SET path = $2, name = 'acme/legacy', version = '_labels', \
                 size_bytes = 0, checksum_sha256 = 'none', \
                 content_type = 'application/json', storage_key = $2 \
             WHERE id = $1",
        )
        .bind(artifact_id)
        .bind(legacy_path)
        .execute(&f.pool)
        .await
        .expect("legacy label row");
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'protobuf', $2) \
             ON CONFLICT (artifact_id) DO UPDATE SET metadata = EXCLUDED.metadata",
        )
        .bind(artifact_id)
        .bind(serde_json::json!({"labels": {"main": "commit-a"}}))
        .execute(&f.pool)
        .await
        .expect("legacy label metadata");
        let server = mock_upload_peer(200, "{}").await;

        let result = run_claimed_transfer(&f, &server).await;
        let (declared, sent) = sent_session(&server).await;
        let (status, size, checksum, storage_key, metadata): (
            String,
            i64,
            String,
            String,
            serde_json::Value,
        ) = sqlx::query_as(
            "SELECT st.status::TEXT, a.size_bytes, a.checksum_sha256, a.storage_key, am.metadata \
             FROM sync_tasks st JOIN artifacts a ON a.id = st.artifact_id \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE st.id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("repaired label row");
        teardown_claim_fixture(&f).await;

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(status, "completed");
        let sent_json: serde_json::Value = serde_json::from_slice(&sent).expect("label JSON");
        assert_eq!(sent_json["labels"]["main"], "commit-a");
        assert_eq!(sent_json["revision"], 1);
        assert_eq!(
            declared,
            format!("{:x}", Sha256::digest(&sent)),
            "the declared checksum must be the sha256 of the rebuilt bytes"
        );
        assert!(size > 0, "the rebuilt label row must have bytes");
        assert_eq!(checksum.trim(), declared);
        assert_ne!(
            storage_key, legacy_path,
            "the row must point at a content-addressed object"
        );
        assert_eq!(metadata["revision"], 1);
    }

    #[tokio::test]
    async fn failed_transfers_demote_the_peer_6030() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        make_protobuf_commit_row(&f, false).await;
        sqlx::query(
            "UPDATE peer_instances SET status = 'syncing', consecutive_failures = $2 \
             WHERE id = $1",
        )
        .bind(f.peer_id)
        .bind(PEER_DEGRADED_FAILURE_THRESHOLD - 1)
        .execute(&f.pool)
        .await
        .expect("seed failures");
        let flaky = mock_upload_peer(503, "unavailable").await;

        let result = run_claimed_transfer(&f, &flaky).await;
        let (status, _) = peer_state(&f.pool, f.peer_id).await;
        teardown_claim_fixture(&f).await;

        assert!(result.is_err());
        assert_eq!(status, "degraded");
    }

    /// #4921: a permanent rejection of one artifact (409 checksum mismatch)
    /// fails that task for good but must not back off the whole peer; a
    /// transient 5xx still does.
    #[tokio::test]
    async fn item_rejection_does_not_back_off_the_peer_4921() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        make_protobuf_commit_row(&f, false).await;
        let server =
            mock_upload_peer(409, r#"{"error":"checksum mismatch: expected aa, got bb"}"#).await;

        let result = run_claimed_transfer(&f, &server).await;
        let (backoff_set, consecutive, active): (bool, i32, i32) = sqlx::query_as(
            "SELECT backoff_until IS NOT NULL AND backoff_until > NOW(), \
                    consecutive_failures, active_transfers \
             FROM peer_instances WHERE id = $1",
        )
        .bind(f.peer_id)
        .fetch_one(&f.pool)
        .await
        .expect("peer");
        let (status, retry_count, max_retries): (String, i32, i32) = sqlx::query_as(
            "SELECT status::TEXT, retry_count, max_retries FROM sync_tasks WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("task");

        // Control: a transient failure of the same task backs the peer off.
        sqlx::query(
            "UPDATE sync_tasks SET status = 'pending', retry_count = 0, \
                 completed_at = NULL, error_message = NULL WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("reset task");
        let flaky = mock_upload_peer(503, "unavailable").await;
        let transient = run_claimed_transfer(&f, &flaky).await;
        let transient_backoff: bool = sqlx::query_scalar(
            "SELECT backoff_until IS NOT NULL AND backoff_until > NOW() \
             FROM peer_instances WHERE id = $1",
        )
        .bind(f.peer_id)
        .fetch_one(&f.pool)
        .await
        .expect("peer");
        teardown_claim_fixture(&f).await;

        assert!(result.is_err());
        assert!(
            !backoff_set,
            "a per-artifact rejection must not put the peer into backoff"
        );
        assert_eq!(consecutive, 0);
        assert_eq!(active, 0);
        assert_eq!(status, "failed");
        assert!(
            retry_count >= max_retries.max(fast_retry_policy().max_retries),
            "the rejected task must not be reset for retry ({retry_count}/{max_retries})"
        );
        assert!(transient.is_err());
        assert!(transient_backoff, "a 503 still backs the peer off");
    }

    /// `(artifact path, repository id, repository key)` of the fixture's task.
    async fn task_address(f: &ClaimFixture, task_id: Uuid) -> (String, Uuid, String) {
        sqlx::query_as(
            "SELECT a.path, r.id, r.key FROM sync_tasks st \
             JOIN artifacts a ON a.id = st.artifact_id \
             JOIN repositories r ON r.id = a.repository_id WHERE st.id = $1",
        )
        .bind(task_id)
        .fetch_one(&f.pool)
        .await
        .expect("task address")
    }

    /// #5624: a delete task outlives its artifact row (purge, `?permanent`,
    /// repository delete): the row's removal nulls `artifact_id` instead of
    /// cascading, and the worker still claims the task and sends the delete
    /// to the peer by the repository key and path the task carries.
    #[tokio::test]
    async fn delete_of_a_removed_artifact_reaches_the_peer_by_path_5624() {
        use wiremock::matchers::{method, path as url_path};
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let task_id = f.task_ids[0];
        let (path, repo_id, repo_key) = task_address(&f, task_id).await;
        sqlx::query(
            "UPDATE sync_tasks SET task_type = 'delete', target_repository_id = $2, \
                 target_repository_key = $3, target_path = $4 \
             WHERE id = $1",
        )
        .bind(task_id)
        .bind(repo_id)
        .bind(&repo_key)
        .bind(&path)
        .execute(&f.pool)
        .await
        .expect("address the delete");
        sqlx::query(
            "DELETE FROM artifacts WHERE id = (SELECT artifact_id FROM sync_tasks WHERE id = $1)",
        )
        .bind(task_id)
        .execute(&f.pool)
        .await
        .expect("hard-delete the artifact");
        let survived: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT artifact_id FROM sync_tasks WHERE id = $1")
                .bind(task_id)
                .fetch_optional(&f.pool)
                .await
                .expect("read task");

        let server = wiremock::MockServer::start().await;
        let expected = format!("/api/v1/repositories/{repo_key}/artifacts/{path}");
        Mock::given(method("DELETE"))
            .and(url_path(expected.as_str()))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let result = run_claimed_transfer(&f, &server).await;
        // `None` once finished: the sweep (run concurrently by another test)
        // removes a completed delete whose artifact row is gone.
        let status: Option<String> =
            sqlx::query_scalar("SELECT status::TEXT FROM sync_tasks WHERE id = $1")
                .bind(task_id)
                .fetch_optional(&f.pool)
                .await
                .expect("task");
        teardown_claim_fixture(&f).await;

        assert_eq!(
            survived,
            Some(None),
            "removing the artifact must keep its delete task, with artifact_id NULL"
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(
            matches!(status.as_deref(), Some("completed") | None),
            "the delete must finish: {status:?}"
        );
        server.verify().await;
    }

    /// #5624/#5699: after a purge, a re-upload to the same path is pushed
    /// only once the removed artifact's delete has been delivered. The delete
    /// is never superseded by the push: the peer still holds the removed
    /// bytes at that path and refuses the push with `409` (immutable) until
    /// they are gone. The delete is matched by repository KEY and path: here
    /// it names a different repository id, as it does when the repository was
    /// deleted and re-created under the same key.
    #[tokio::test]
    async fn push_after_a_purge_waits_for_the_old_delete_5624() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let push_id = f.task_ids[0];
        let (path, _repo_id, repo_key) = task_address(&f, push_id).await;
        let recreated_from = Uuid::new_v4();
        // In flight under a live claim of another worker, so crash recovery
        // (`recover_expired_sync_task_claims`, run by other tests) leaves it.
        let delete_id: Uuid = sqlx::query_scalar(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
                 started_at, claimed_by, claim_token, claim_expires_at, \
                 target_repository_id, target_repository_key, target_path) \
             VALUES ($1, NULL, 'delete', 'in_progress', NOW(), 'worker-other', \
                     gen_random_uuid(), NOW() + INTERVAL '10 minutes', $2, $3, $4) \
             RETURNING id",
        )
        .bind(f.peer_id)
        .bind(recreated_from)
        .bind(&repo_key)
        .bind(&path)
        .fetch_one(&f.pool)
        .await
        .expect("insert removed artifact's delete");

        let while_in_flight = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        sqlx::query(
            "UPDATE sync_tasks SET status = 'pending', started_at = NULL, claimed_by = NULL, \
                 claim_token = NULL, claim_expires_at = NULL WHERE id = $1",
        )
        .bind(delete_id)
        .execute(&f.pool)
        .await
        .expect("delete back to pending");
        let while_pending = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        sqlx::query(
            "UPDATE sync_tasks SET status = 'completed', completed_at = NOW(), \
                 claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL WHERE id = $1",
        )
        .bind(delete_id)
        .execute(&f.pool)
        .await
        .expect("delete delivered");
        let after = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        teardown_claim_fixture(&f).await;

        assert!(
            while_in_flight.is_empty(),
            "a push must not race an in-flight delete of the same key and path"
        );
        assert_eq!(
            while_pending.iter().map(|t| t.id).collect::<Vec<_>>(),
            [delete_id],
            "#5699: a pending delete at the same key and path goes out first; \
             the push must neither cancel it nor run beside it"
        );
        assert_eq!(after.iter().map(|t| t.id).collect::<Vec<_>>(), [push_id]);
    }

    /// #5624/#5699: a delete of a removed artifact runs for every peer it was
    /// queued for, whether or not the re-uploaded artifact at its path is
    /// pushed there. The peer the re-upload goes to gets the delete first
    /// (its push waits); a peer whose subscription is disabled, or whose sync
    /// policy excludes the new artifact, gets no push and loses the removed
    /// bytes.
    #[tokio::test]
    async fn delete_of_a_removed_artifact_runs_for_every_peer_5624() {
        use crate::services::peer_instance_service::{PeerInstanceService, PublishedArtifact};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (path, repo_id, repo_key) = task_address(&f, f.task_ids[0]).await;
        let artifact_id: Uuid =
            sqlx::query_scalar("SELECT artifact_id FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("artifact");
        sqlx::query("DELETE FROM sync_tasks WHERE id = $1")
            .bind(f.task_ids[0])
            .execute(&f.pool)
            .await
            .expect("drop the fixture push");
        let tag = Uuid::new_v4().simple().to_string();
        let policy_id: Uuid = sqlx::query_scalar(
            "INSERT INTO sync_policies \
                 (name, repo_selector, peer_selector, artifact_filter, precedence) \
             VALUES ($1, $2, '{}'::jsonb, $3, 0) RETURNING id",
        )
        .bind(format!("purge-reupload-exclude-{tag}"))
        .bind(serde_json::json!({ "match_repos": [repo_id] }))
        .bind(serde_json::json!({ "exclude_paths": [path.clone()] }))
        .fetch_one(&f.pool)
        .await
        .expect("policy");
        let mut peers = Vec::new();
        for (label, enabled, policy) in [
            ("pushed", true, None),
            ("disabled", false, None),
            ("excluded", true, Some(policy_id)),
        ] {
            let peer = if label == "pushed" {
                f.peer_id
            } else {
                crate::api::handlers::test_db_helpers::register_test_peer(&f.pool, label, &tag)
                    .await
            };
            sqlx::query(
                "INSERT INTO peer_repo_subscriptions \
                     (peer_instance_id, repository_id, sync_enabled, replication_mode, policy_id) \
                 VALUES ($1, $2, $3, 'push', $4)",
            )
            .bind(peer)
            .bind(repo_id)
            .bind(enabled)
            .bind(policy)
            .execute(&f.pool)
            .await
            .expect("subscribe");
            let delete_id: Uuid = sqlx::query_scalar(
                "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
                     target_repository_id, target_repository_key, target_path) \
                 VALUES ($1, NULL, 'delete', 'pending', $2, $3, $4) RETURNING id",
            )
            .bind(peer)
            .bind(repo_id)
            .bind(&repo_key)
            .bind(&path)
            .fetch_one(&f.pool)
            .await
            .expect("removed artifact's delete");
            peers.push((label, peer, delete_id));
        }
        // The re-upload's push fan-out, as upload does it.
        let queued = PeerInstanceService::new(f.pool.clone())
            .queue_push_sync_tasks(&PublishedArtifact {
                id: artifact_id,
                repository_id: repo_id,
                path: &path,
                size_bytes: 3,
                created_at: Utc::now(),
            })
            .await;

        let mut outcomes = Vec::new();
        for (label, peer, delete_id) in &peers {
            let claimed = claim_pending_sync_tasks(&f.pool, *peer, 5, 5, 3, "worker-a", 60.0)
                .await
                .expect("claim");
            let status: String =
                sqlx::query_scalar("SELECT status::TEXT FROM sync_tasks WHERE id = $1")
                    .bind(delete_id)
                    .fetch_one(&f.pool)
                    .await
                    .expect("delete status");
            let kinds: Vec<String> = claimed.iter().map(|t| t.task_type.clone()).collect();
            outcomes.push((*label, status, kinds));
        }
        for (label, peer, _) in &peers {
            if *label != "pushed" {
                let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
                    .bind(peer)
                    .execute(&f.pool)
                    .await;
            }
        }
        teardown_claim_fixture(&f).await;
        let _ = sqlx::query("DELETE FROM sync_policies WHERE id = $1")
            .bind(policy_id)
            .execute(&f.pool)
            .await;

        assert_eq!(queued, 1, "only the enabled, unfiltered peer gets the push");
        assert_eq!(
            outcomes,
            vec![
                (
                    "pushed",
                    "in_progress".to_string(),
                    vec!["delete".to_string()]
                ),
                (
                    "disabled",
                    "in_progress".to_string(),
                    vec!["delete".to_string()]
                ),
                (
                    "excluded",
                    "in_progress".to_string(),
                    vec!["delete".to_string()]
                ),
            ],
            "the delete runs everywhere; the pushed peer's push waits for it"
        );
    }

    /// #6561: a push of a package rejected before it was ever listed is never
    /// claimed, so the sweep cancels it; a push of a held (not rejected) row,
    /// and of a rejected row that was listed before, is left alone.
    #[tokio::test]
    async fn pushes_of_rejected_unlisted_rows_are_cancelled_6561() {
        let Some(f) = setup_claim_fixture(3).await else {
            return;
        };
        let artifact_of = |task: Uuid| {
            sqlx::query_scalar::<_, Uuid>("SELECT artifact_id FROM sync_tasks WHERE id = $1")
                .bind(task)
                .fetch_one(&f.pool)
        };
        let (rejected, held, listed) = (
            artifact_of(f.task_ids[0]).await.unwrap(),
            artifact_of(f.task_ids[1]).await.unwrap(),
            artifact_of(f.task_ids[2]).await.unwrap(),
        );
        // A failed push of the rejected row keeps its transfer error.
        let failed: Uuid = sqlx::query_scalar(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id, status, priority, task_type, \
                                     error_message) \
             VALUES ($1, $2, 'failed', 0, 'replicate', 'peer answered 500') RETURNING id",
        )
        .bind(f.peer_id)
        .bind(rejected)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        for (id, status, pending) in [
            (rejected, "rejected", true),
            (held, "quarantined", true),
            (listed, "rejected", false),
        ] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2, quarantine_until = NULL, \
                        index_pending = $3 WHERE id = $1",
            )
            .bind(id)
            .bind(status)
            .bind(pending)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        while cancel_rejected_unlisted_pushes(&f.pool)
            .await
            .expect("sweep")
            > 0
        {}
        let mut statuses = Vec::new();
        for task in &f.task_ids {
            let status: String =
                sqlx::query_scalar("SELECT status::text FROM sync_tasks WHERE id = $1")
                    .bind(task)
                    .fetch_one(&f.pool)
                    .await
                    .unwrap();
            statuses.push(status);
        }
        let failed_row: (String, Option<String>) =
            sqlx::query_as("SELECT status::text, error_message FROM sync_tasks WHERE id = $1")
                .bind(failed)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        teardown_claim_fixture(&f).await;
        assert_eq!(statuses, ["cancelled", "pending", "pending"]);
        assert_eq!(
            failed_row,
            (
                "cancelled".to_string(),
                Some("peer answered 500".to_string())
            )
        );
    }

    /// #5624: with `ON DELETE SET NULL` the rows the cascade used to remove
    /// stay behind; the sweep removes the ones with nothing to deliver and
    /// keeps a delete still on its way to the peer.
    #[tokio::test]
    async fn sweep_removes_finished_tasks_of_removed_artifacts_5624() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let insert = |task_type: &'static str, status: &'static str, addressed: bool| {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
                     target_repository_key, target_path) \
                 VALUES ($1, NULL, $2, $3::text::sync_status, \
                         CASE WHEN $4 THEN 'repo' END, CASE WHEN $4 THEN 'gone.bin' END) \
                 RETURNING id",
            )
            .bind(f.peer_id)
            .bind(task_type)
            .bind(status)
            .bind(addressed)
            .fetch_one(&f.pool)
        };
        let push = insert("push", "completed", false).await.unwrap();
        let done = insert("delete", "completed", true).await.unwrap();
        let unaddressed = insert("delete", "pending", false).await.unwrap();
        let pending = insert("delete", "pending", true).await.unwrap();
        let failed = insert("delete", "failed", true).await.unwrap();

        // Other tests' rows may be swept too; loop until this fixture's are.
        while sweep_orphaned_sync_tasks(&f.pool).await.expect("sweep") > 0 {}
        let left: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM sync_tasks WHERE peer_instance_id = $1 AND artifact_id IS NULL \
             ORDER BY id",
        )
        .bind(f.peer_id)
        .fetch_all(&f.pool)
        .await
        .expect("left");
        let live_push_kept: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sync_tasks WHERE id = $1)")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("live push");
        teardown_claim_fixture(&f).await;

        let mut kept = vec![pending, failed];
        kept.sort();
        assert_eq!(left, kept, "swept {push}, {done} and {unaddressed}");
        assert!(live_push_kept, "a task of a live artifact is never swept");
    }

    /// #5455: a receiver that refuses a mirrored delete of a released
    /// artifact (the peer key is not an administrator's token there, so the
    /// delete is an ordinary writer's) fails that delete task only; the peer
    /// is not backed off, so its other deliveries continue.
    #[tokio::test]
    async fn refused_released_delete_does_not_back_off_the_peer_5455() {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        sqlx::query("UPDATE sync_tasks SET task_type = 'delete' WHERE id = $1")
            .bind(f.task_ids[0])
            .execute(&f.pool)
            .await
            .expect("delete task");
        let server = wiremock::MockServer::start().await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(409).set_body_string(
                r#"{"code":"CONFLICT","message":"Cannot delete an immutable/released artifact"}"#,
            ))
            .mount(&server)
            .await;

        let result = run_claimed_transfer(&f, &server).await;
        let (backoff_set, consecutive): (bool, i32) = sqlx::query_as(
            "SELECT backoff_until IS NOT NULL AND backoff_until > NOW(), consecutive_failures \
             FROM peer_instances WHERE id = $1",
        )
        .bind(f.peer_id)
        .fetch_one(&f.pool)
        .await
        .expect("peer");
        let status: String =
            sqlx::query_scalar("SELECT status::TEXT FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("task");
        teardown_claim_fixture(&f).await;

        assert!(result.is_err());
        assert!(
            !backoff_set,
            "a refused released delete must not back off the peer"
        );
        assert_eq!(consecutive, 0);
        assert_eq!(status, "failed");
    }

    /// The in-statement live-claim count caps the batch at the peer's
    /// concurrency limit even when the stale active_transfers snapshot
    /// suggests more slots are free.
    #[tokio::test]
    async fn claim_pending_sync_tasks_caps_at_live_concurrency() {
        let Some(f) = setup_claim_fixture(3).await else {
            return;
        };

        // available_slots (from the stale counter) says 5, but the true peer
        // limit is 2: the claim must hand out at most 2.
        let batch = claim_all(&f, 5, 2, "worker-a", 60.0).await;
        assert_eq!(batch.len(), 2, "claim must honor the concurrency limit");

        // With 2 live claims outstanding the peer is saturated.
        let extra = claim_all(&f, 5, 2, "worker-b", 60.0).await;
        assert!(extra.is_empty(), "saturated peer must yield no more claims");

        // Completing one frees a slot for the remaining task.
        handle_transfer_success(&f.pool, &batch[0], 3).await;
        let refill = claim_all(&f, 5, 2, "worker-b", 60.0).await;
        assert_eq!(refill.len(), 1, "finished claim must free one slot");

        teardown_claim_fixture(&f).await;
    }

    /// Expired claims are recovered to pending (crash recovery), and a stale
    /// owner's token can no longer finalize the row afterwards.
    #[tokio::test]
    async fn expired_sync_task_claims_recover_and_fence_stale_owner() {
        let _serial =
            crate::api::handlers::test_db_helpers::sync_claim_recovery_serial_lock().await;
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };

        // Claim with an already-expired TTL to simulate a dead owner.
        let stale = claim_all(&f, 5, 5, "worker-dead", -1.0).await;
        assert_eq!(stale.len(), 1);

        // The recovery is instance-wide: its count includes expired claims
        // other tests leave on the shared database, and a concurrent test's
        // recovery may take this row first. Assert on this task's row only
        // (#5818).
        recover_expired_sync_task_claims(&f.pool)
            .await
            .expect("recovery query ok");

        let (status, token): (String, Option<Uuid>) =
            sqlx::query_as("SELECT status::TEXT, claim_token FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("fetch task");
        assert_eq!(status, "pending", "recovered task must be pending again");
        assert!(token.is_none(), "recovery must clear the claim");

        // A new owner claims the recovered task...
        let fresh = claim_all(&f, 5, 5, "worker-new", 60.0).await;
        assert_eq!(fresh.len(), 1);

        // ...and the dead owner's finalizers are fenced by the token check.
        handle_transfer_success(&f.pool, &stale[0], 999).await;
        let (status, bytes): (String, i64) =
            sqlx::query_as("SELECT status::TEXT, bytes_transferred FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[0])
                .fetch_one(&f.pool)
                .await
                .expect("fetch task");
        assert_eq!(
            status, "in_progress",
            "stale owner must not complete a re-claimed task"
        );
        assert_eq!(bytes, 0, "stale owner must not write bytes_transferred");

        teardown_claim_fixture(&f).await;
    }

    /// Rows left `in_progress` by pre-claim code have no claim token or expiry.
    /// They must not occupy peer capacity forever after the claim columns land.
    #[tokio::test]
    async fn legacy_in_progress_sync_task_without_claim_metadata_recovers() {
        let _serial =
            crate::api::handlers::test_db_helpers::sync_claim_recovery_serial_lock().await;
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };

        // The row and its peer's counter change together, as a transfer's
        // claim changes them: a sweep between two separate statements would
        // reset the row before the counter it compensates was set (#5671).
        let mut seed = f.pool.begin().await.expect("begin seed");
        sqlx::query(
            r#"
            UPDATE sync_tasks
            SET status = 'in_progress',
                started_at = NOW(),
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
            "#,
        )
        .bind(f.task_ids[0])
        .execute(&mut *seed)
        .await
        .expect("seed legacy in_progress task");
        sqlx::query("UPDATE peer_instances SET active_transfers = 1 WHERE id = $1")
            .bind(f.peer_id)
            .execute(&mut *seed)
            .await
            .expect("seed active transfer counter");
        seed.commit().await.expect("commit seed");

        // Instance-wide, like the test above: the row and its peer's counter
        // are what this test owns, not the returned count (#5818).
        recover_expired_sync_task_claims(&f.pool)
            .await
            .expect("recovery query ok");

        let (status, token, claim_expires_at, active_transfers): (
            String,
            Option<Uuid>,
            Option<chrono::DateTime<Utc>>,
            i32,
        ) = sqlx::query_as(
            r#"
            SELECT st.status::TEXT, st.claim_token, st.claim_expires_at, p.active_transfers
            FROM sync_tasks st
            JOIN peer_instances p ON p.id = st.peer_instance_id
            WHERE st.id = $1
            "#,
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("fetch recovered task");

        assert_eq!(status, "pending");
        assert!(token.is_none(), "recovery must clear claim_token");
        assert!(
            claim_expires_at.is_none(),
            "recovery must clear claim_expires_at"
        );
        assert_eq!(
            active_transfers, 0,
            "recovery must compensate the peer transfer counter"
        );

        teardown_claim_fixture(&f).await;
    }

    /// Policy re-evaluation must not reset a live claimed row back to
    /// `pending`; otherwise the owner later loses its token-fenced finalizer
    /// and leaks the peer's active transfer counter.
    #[tokio::test]
    async fn sync_policy_reevaluation_preserves_live_claim_and_finalizes() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };

        let svc = SyncPolicyService::new(f.pool.clone());
        let policy = svc
            .create_policy(CreateSyncPolicyRequest {
                name: format!("sync-claim-policy-{}", Uuid::new_v4()),
                description: "preserve live sync task claims".to_string(),
                enabled: true,
                repo_selector: RepoSelector {
                    match_repos: vec![f.repo_id],
                    ..Default::default()
                },
                peer_selector: PeerSelector {
                    match_peers: vec![f.peer_id],
                    ..Default::default()
                },
                replication_mode: "push".to_string(),
                priority: 0,
                artifact_filter: ArtifactFilter::default(),
                precedence: 100,
            })
            .await
            .expect("create sync policy");

        let claimed = claim_all(&f, 5, 5, "worker-a", 60.0).await;
        assert_eq!(claimed.len(), 1, "task must be claimable");
        let task = &claimed[0];
        let claim_token = task.claim_token();

        sqlx::query("UPDATE peer_instances SET active_transfers = 1 WHERE id = $1")
            .bind(f.peer_id)
            .execute(&f.pool)
            .await
            .expect("seed active transfer counter");

        svc.evaluate_for_artifact(task.artifact_id.expect("push artifact"))
            .await
            .expect("re-evaluate artifact policy");

        let (status, token, claimed_by): (String, Option<Uuid>, Option<String>) = sqlx::query_as(
            "SELECT status::TEXT, claim_token, claimed_by FROM sync_tasks WHERE id = $1",
        )
        .bind(task.id)
        .fetch_one(&f.pool)
        .await
        .expect("fetch task after policy re-evaluation");
        assert_eq!(status, "in_progress");
        assert_eq!(token, Some(claim_token), "policy must preserve claim token");
        assert_eq!(
            claimed_by.as_deref(),
            Some("worker-a"),
            "policy must preserve claimed_by"
        );

        handle_transfer_success(&f.pool, task, 3).await;

        let (status, token, active_transfers, bytes_transferred): (String, Option<Uuid>, i32, i64) =
            sqlx::query_as(
                r#"
            SELECT st.status::TEXT, st.claim_token, p.active_transfers, st.bytes_transferred
            FROM sync_tasks st
            JOIN peer_instances p ON p.id = st.peer_instance_id
            WHERE st.id = $1
            "#,
            )
            .bind(task.id)
            .fetch_one(&f.pool)
            .await
            .expect("fetch finalized task");
        assert_eq!(status, "completed");
        assert!(
            token.is_none(),
            "successful finalize must clear claim token"
        );
        assert_eq!(
            active_transfers, 0,
            "successful finalize must decrement active_transfers"
        );
        assert_eq!(bytes_transferred, 3);

        let _ = sqlx::query("DELETE FROM sync_policies WHERE id = $1")
            .bind(policy.id)
            .execute(&f.pool)
            .await;
        teardown_claim_fixture(&f).await;
    }

    /// Fire `workers` claimers at one peer as concurrently as the runtime
    /// allows — a [`tokio::sync::Barrier`] releases them together — and return
    /// how many tasks each one claimed. Every claimer uses `available_slots`
    /// and `concurrent_limit`, mirroring N replicas ticking at the same instant
    /// off the same stale `active_transfers` snapshot.
    async fn claim_counts_concurrently(
        f: &ClaimFixture,
        workers: usize,
        slots: i64,
        limit: i64,
        ttl: f64,
    ) -> Vec<usize> {
        let barrier = Arc::new(tokio::sync::Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for i in 0..workers {
            let pool = f.pool.clone();
            let peer_id = f.peer_id;
            let barrier = barrier.clone();
            let worker = format!("worker-{i}");
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                claim_pending_sync_tasks(&pool, peer_id, slots, limit, 3, &worker, ttl)
                    .await
                    .expect("claim query ok")
                    .len()
            }));
        }
        let mut counts = Vec::with_capacity(workers);
        for h in handles {
            counts.push(h.await.expect("claim task join"));
        }
        counts
    }

    /// Two replicas racing for the same single pending task: exactly one wins
    /// it, never both. The sequential `claim_pending_sync_tasks_is_exactly_once`
    /// cannot exercise this — there the first claim commits (flipping the row
    /// `in_progress`) before the second even selects candidates, so the race
    /// window never opens.
    #[tokio::test]
    async fn claim_pending_sync_tasks_exactly_once_under_concurrency() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };

        let counts = claim_counts_concurrently(&f, 2, 5, 5, 60.0).await;
        let total: usize = counts.iter().sum();
        assert_eq!(
            total, 1,
            "one pending task must be claimed by exactly one of two concurrent \
             replicas, never both (per-worker claims: {counts:?})"
        );

        teardown_claim_fixture(&f).await;
    }

    /// Two replicas ticking together, each believing from the stale
    /// `active_transfers` snapshot that all 5 slots are free, must not
    /// collectively exceed the peer's true concurrency limit of 2. The per-peer
    /// claim advisory lock makes the live-claim cap hold even when the two claim
    /// statements overlap exactly (where the in-statement `COUNT(*)` alone is
    /// racy under READ COMMITTED and would let each grab 2 on disjoint rows).
    #[tokio::test]
    async fn claim_pending_sync_tasks_caps_peer_under_concurrency() {
        let Some(f) = setup_claim_fixture(4).await else {
            return;
        };

        // available_slots = 5 (stale/over-optimistic), true peer limit = 2.
        let counts = claim_counts_concurrently(&f, 2, 5, 2, 60.0).await;
        let total: usize = counts.iter().sum();
        assert_eq!(
            total, 2,
            "two concurrent replicas must claim exactly the 2 available slots \
             and never oversubscribe the peer (per-worker claims: {counts:?})"
        );

        teardown_claim_fixture(&f).await;
    }

    // -----------------------------------------------------------------------
    // Scheduled `mirror` passes (#5342; Tier-2: no-op without DATABASE_URL)
    // -----------------------------------------------------------------------

    fn utc(s: &str) -> chrono::DateTime<Utc> {
        chrono::DateTime::parse_from_rfc3339(s)
            .expect("rfc3339")
            .with_timezone(&Utc)
    }

    /// #5342: the worker tick, driven directly, queues a `mirror`
    /// subscription's missing artifacts when its cron schedule is due, with
    /// no call to the run-now `sync` route; does nothing when it is not due,
    /// on a non-schedule tick or while upstream jobs are paused; and
    /// advances `last_replicated_at` exactly when a pass completes.
    #[tokio::test]
    async fn mirror_schedule_tick_queues_due_passes_and_stamps_completion() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::peer_instance_service::{PeerInstanceService, ReplicationMode};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _path) = tdh::create_repo(&pool, "local", "generic").await;
        let peer_id = tdh::register_test_peer(&pool, "mirror-sched", "t").await;
        let svc = PeerInstanceService::new(pool.clone());
        let tag = Uuid::new_v4();
        let add_artifact = |i: usize| {
            let pool = pool.clone();
            async move {
                crate::api::handlers::proxy_helpers::insert_artifact(
                    &pool,
                    crate::api::handlers::proxy_helpers::NewArtifact {
                        repository_id: repo_id,
                        path: &format!("mirror-sched/{tag}/{i}.bin"),
                        name: &format!("mirror-sched-{tag}-{i}"),
                        version: "1.0.0",
                        size_bytes: 3,
                        checksum_sha256: "mirror-sched",
                        content_type: "application/octet-stream",
                        storage_key: &format!("mirror-sched/{tag}/{i}"),
                        uploaded_by: user_id,
                    },
                )
                .await
                .unwrap_or_else(|_| panic!("insert artifact {i}"))
            }
        };
        let a1 = add_artifact(1).await;
        let a2 = add_artifact(2).await;

        // Daily at 03:00 UTC; the last pass ran at 03:00 on Jan 1.
        svc.assign_repository(
            peer_id,
            repo_id,
            true,
            Some(ReplicationMode::Mirror),
            Some("0 3 * * *".to_string()),
            None,
        )
        .await
        .expect("assign mirror subscription");
        let t0 = utc("2026-01-01T03:00:00Z");
        sqlx::query(
            "UPDATE peer_repo_subscriptions SET last_replicated_at = $3 \
             WHERE peer_instance_id = $1 AND repository_id = $2",
        )
        .bind(peer_id)
        .bind(repo_id)
        .bind(t0)
        .execute(&pool)
        .await
        .unwrap();

        let queued = || {
            let pool = pool.clone();
            async move {
                let mut ids: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT artifact_id FROM sync_tasks WHERE peer_instance_id = $1 \
                     AND task_type = 'push' AND status = 'pending'",
                )
                .bind(peer_id)
                .fetch_all(&pool)
                .await
                .unwrap();
                ids.sort();
                ids
            }
        };
        let last = || {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
                    "SELECT last_replicated_at FROM peer_repo_subscriptions \
                     WHERE peer_instance_id = $1 AND repository_id = $2",
                )
                .bind(peer_id)
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let schedule_tick = PeerTickPlan::for_tick(6, None, 6, false);
        assert!(schedule_tick.mirror_schedule);

        // Not due: the next occurrence (Jan 2 03:00) is still ahead.
        let ran = run_mirror_schedule(&pool, schedule_tick, utc("2026-01-01T12:00:00Z")).await;
        assert!(ran.is_some(), "a schedule tick runs the mirror step");
        assert!(
            queued().await.is_empty(),
            "a not-due schedule queues nothing"
        );
        assert_eq!(
            last().await,
            Some(t0),
            "a not-due schedule leaves the stamp"
        );

        // Due, but upstream jobs are paused (#5288): nothing, stamp kept.
        let due_at = utc("2026-01-02T04:00:00Z");
        let paused = PeerTickPlan::for_tick(6, None, 6, true);
        assert!(run_mirror_schedule(&pool, paused, due_at).await.is_none());
        // Due, but not a schedule tick: nothing either.
        let off_tick = PeerTickPlan::for_tick(2, None, 6, false);
        assert!(run_mirror_schedule(&pool, off_tick, due_at).await.is_none());
        assert!(queued().await.is_empty());
        assert_eq!(last().await, Some(t0));

        // Due on a schedule tick: every artifact is queued, no `sync` call,
        // and the stamp moves to the tick's instant.
        let ran = run_mirror_schedule(&pool, schedule_tick, due_at)
            .await
            .expect("mirror step ran");
        assert!(ran.passes >= 1 && ran.tasks_queued >= 2, "{ran:?}");
        let mut both = vec![a1, a2];
        both.sort();
        assert_eq!(queued().await, both, "a due schedule queues the repository");
        assert_eq!(
            last().await,
            Some(due_at),
            "a completed pass stamps its time"
        );

        // A new artifact lands (and is not queued by an upload hook here).
        // Later the same day the schedule is not due again: no new task.
        let a3 = add_artifact(3).await;
        run_mirror_schedule(&pool, schedule_tick, utc("2026-01-02T23:59:00Z")).await;
        assert_eq!(queued().await, both);
        assert_eq!(last().await, Some(due_at));

        // A pass decided on a stale read (another replica or run-now got
        // there first) neither queues nor moves the stamp.
        let stale = svc
            .run_mirror_pass(peer_id, repo_id, Some(t0), utc("2026-01-03T03:00:00Z"))
            .await
            .expect("stale pass");
        assert_eq!(stale, None);
        assert_eq!(queued().await, both);
        assert_eq!(last().await, Some(due_at));

        // The next occurrence queues only what the peer is missing.
        let next = utc("2026-01-03T03:00:30Z");
        run_mirror_schedule(&pool, schedule_tick, next).await;
        let mut all = vec![a1, a2, a3];
        all.sort();
        assert_eq!(queued().await, all);
        assert_eq!(last().await, Some(next));

        // A disabled mirror subscription is never scheduled.
        svc.assign_repository(
            peer_id,
            repo_id,
            false,
            Some(ReplicationMode::Mirror),
            Some("0 3 * * *".to_string()),
            None,
        )
        .await
        .unwrap();
        run_mirror_schedule(&pool, schedule_tick, utc("2026-01-09T03:00:00Z")).await;
        assert_eq!(
            last().await,
            Some(next),
            "a disabled subscription is skipped"
        );

        let _ = sqlx::query("DELETE FROM sync_tasks WHERE peer_instance_id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
    }

    #[test]
    fn mirror_schedule_runs_on_the_first_tick_and_every_minute() {
        let fired: Vec<u64> = (0..=13)
            .filter(|t| should_run_mirror_schedule(*t))
            .collect();
        assert_eq!(fired, vec![1, 6, 12]);
    }

    /// A push peer modelled on the receive side's immutability: a `PUT` onto
    /// a path that holds a live artifact is refused with the `409` a real
    /// peer answers; a `DELETE` frees the path. Holds the sha256 the peer
    /// serves at its one path.
    #[derive(Clone, Default)]
    struct ImmutablePeer {
        served: Arc<std::sync::Mutex<Option<String>>>,
    }

    impl wiremock::Respond for ImmutablePeer {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            use sha2::Digest;
            let mut served = self.served.lock().expect("peer state");
            match request.method.as_str() {
                "PUT" if served.is_some() => wiremock::ResponseTemplate::new(409).set_body_string(
                    r#"{"code":"CONFLICT","message":"Artifact version already exists and is immutable"}"#,
                ),
                "PUT" => {
                    *served = Some(hex::encode(sha2::Sha256::digest(&request.body)));
                    wiremock::ResponseTemplate::new(201)
                }
                "DELETE" => match served.take() {
                    Some(_) => wiremock::ResponseTemplate::new(200),
                    None => wiremock::ResponseTemplate::new(404),
                },
                _ => wiremock::ResponseTemplate::new(405),
            }
        }
    }

    /// One worker tick for one peer, as `process_pending_tasks` runs it: claim
    /// what is claimable and run those transfers concurrently. Returns the
    /// task types it ran.
    async fn run_peer_tick(
        pool: &PgPool,
        registry: Arc<StorageRegistry>,
        peer_id: Uuid,
        endpoint: &str,
    ) -> Vec<String> {
        let claimed = claim_pending_sync_tasks(pool, peer_id, 5, 5, 3, "worker-5699", 60.0)
            .await
            .expect("claim");
        let client = reqwest::Client::new();
        let runs = claimed.iter().map(|task| {
            execute_transfer(
                pool,
                &client,
                &client,
                registry.clone(),
                task,
                endpoint,
                "peer-key",
                fast_retry_policy(),
            )
        });
        let _ = futures::future::join_all(runs).await;
        claimed.iter().map(|t| t.task_type.clone()).collect()
    }

    /// #5699 regression, the recut-verify R1 sequence end to end: X1 at path
    /// P is replicated, deleted and purged (its peer delete is queued,
    /// addressed by path); a different X2 is uploaded at P, deleted and
    /// restored before the worker ticks. The restore cancelled the purged
    /// X1's delete as well as X2's own, then X2's push met the peer's live
    /// X1 and failed with `409` immutable: the hub served X2 while the peer
    /// served the purged X1 for good. Now the X1 delete survives the
    /// restore, the next tick sends it, and the tick after that pushes X2.
    #[tokio::test]
    async fn restore_after_purge_leaves_the_peer_with_the_restored_bytes_5699() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifact_service::ArtifactService;
        use crate::services::peer_instance_service::{PeerInstanceService, PublishedArtifact};
        use crate::services::trash_service::TrashService;
        use sha2::Digest;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let peer = ImmutablePeer::default();
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(peer.clone())
            .mount(&server)
            .await;
        let tag = Uuid::new_v4().simple().to_string();
        let peer_id = tdh::register_test_peer(&fx.pool, "purge-restore-5699", &tag).await;
        sqlx::query(
            "INSERT INTO peer_repo_subscriptions \
                 (peer_instance_id, repository_id, sync_enabled, replication_mode) \
             VALUES ($1, $2, true, 'push')",
        )
        .bind(peer_id)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("subscribe");
        let repo = fx.repo_info("local", None);
        let storage = fx
            .state
            .storage_for_repo(&repo.storage_location())
            .expect("storage");
        let artifacts = ArtifactService::new(fx.pool.clone(), storage);
        let trash = TrashService::new(fx.pool.clone(), fx.state.storage_registry.clone(), 30);
        let registry = fx.state.storage_registry.clone();
        let path = format!("files/{tag}/P");
        let upload = |key: &'static str, bytes: &'static [u8]| {
            let (fx, repo, path) = (&fx, &repo, &path);
            async move {
                let id = tdh::seed_artifact_with_checksum(
                    &fx.state,
                    &fx.pool,
                    repo,
                    &format!("{path}-{key}"),
                    path,
                    "P",
                    "1.0.0",
                    "application/octet-stream",
                    Bytes::from_static(bytes),
                    fx.user_id,
                    &hex::encode(sha2::Sha256::digest(bytes)),
                )
                .await;
                let queued = PeerInstanceService::new(fx.pool.clone())
                    .queue_push_sync_tasks(&PublishedArtifact {
                        id,
                        repository_id: fx.repo_id,
                        path,
                        size_bytes: bytes.len() as i64,
                        created_at: Utc::now(),
                    })
                    .await;
                (id, queued)
            }
        };

        // 1. X1 is replicated.
        let (x1, x1_queued) = upload("x1", b"purged secret bytes").await;
        let first_tick = run_peer_tick(&fx.pool, registry.clone(), peer_id, &server.uri()).await;
        let replicated = peer.served.lock().unwrap().clone();
        // 2-5 inside one worker tick: delete + purge X1, upload X2, delete +
        // restore X2.
        artifacts.delete(x1).await.expect("delete X1");
        let purged = trash.purge(x1).await;
        let (x2, _) = upload("x2", b"the restored artifact").await;
        artifacts.delete(x2).await.expect("delete X2");
        let restored = trash.restore(x2).await;
        let mut ticks = Vec::new();
        for _ in 0..4 {
            ticks.push(run_peer_tick(&fx.pool, registry.clone(), peer_id, &server.uri()).await);
        }
        let served = peer.served.lock().unwrap().clone();
        let push_state: (String, Option<String>) = sqlx::query_as(
            "SELECT status::TEXT, error_message FROM sync_tasks \
             WHERE peer_instance_id = $1 AND artifact_id = $2 AND task_type = 'push'",
        )
        .bind(peer_id)
        .bind(x2)
        .fetch_one(&fx.pool)
        .await
        .expect("X2 push");
        let _ = sqlx::query("DELETE FROM sync_tasks WHERE peer_instance_id = $1")
            .bind(peer_id)
            .execute(&fx.pool)
            .await;
        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        let sha = |bytes: &[u8]| Some(hex::encode(sha2::Sha256::digest(bytes)));
        assert_eq!((x1_queued, first_tick), (1, vec!["push".to_string()]));
        assert_eq!(
            replicated,
            sha(b"purged secret bytes"),
            "X1 reached the peer"
        );
        assert!(purged.is_ok(), "{purged:?}");
        assert!(restored.is_ok(), "{restored:?}");
        assert_eq!(
            served,
            sha(b"the restored artifact"),
            "#5699: after the purge the peer must serve the restored X2, never the \
             purged X1 (ticks: {ticks:?}, X2 push: {push_state:?})"
        );
        assert_eq!(
            ticks[..2],
            [vec!["delete".to_string()], vec!["push".to_string()]],
            "the purged X1's delete goes out first, then X2's push"
        );
        assert_eq!(push_state.0, "completed");
    }

    // ── Dispatch, failure and retry paths against a wiremock peer ─────────

    fn fs_registry() -> Arc<StorageRegistry> {
        Arc::new(StorageRegistry::new(
            HashMap::new(),
            "filesystem".to_string(),
        ))
    }

    /// `claimed` with its row edited and the same claim.
    fn with_row(claimed: &Claimed<TaskRow>, edit: impl FnOnce(&mut TaskRow)) -> Claimed<TaskRow> {
        let mut row = (**claimed).clone();
        edit(&mut row);
        Claimed::from_claim_row(
            row,
            claimed.claim_token(),
            claimed.claimed_by().to_string(),
            claimed.claim_expires_at(),
        )
    }

    async fn claim_one(f: &ClaimFixture) -> Claimed<TaskRow> {
        let mut claimed = claim_all(f, 5, 5, "worker-cov", 60.0).await;
        assert_eq!(claimed.len(), 1, "exactly one claimable task");
        claimed.remove(0)
    }

    async fn transfer_with(
        f: &ClaimFixture,
        client: &reqwest::Client,
        task: &Claimed<TaskRow>,
        endpoint: &str,
    ) -> Result<(), String> {
        execute_transfer(
            &f.pool,
            client,
            client,
            fs_registry(),
            task,
            endpoint,
            "peer-key",
            fast_retry_policy(),
        )
        .await
    }

    /// `(status, retry_count, error_message, unreachable_since is set)`.
    async fn task_state(f: &ClaimFixture, task_id: Uuid) -> (String, i32, String, bool) {
        let (status, retries, error, unreachable): (String, i32, Option<String>, bool) =
            sqlx::query_as(
                "SELECT status::TEXT, retry_count, error_message, unreachable_since IS NOT NULL \
                 FROM sync_tasks WHERE id = $1",
            )
            .bind(task_id)
            .fetch_one(&f.pool)
            .await
            .expect("task state");
        (status, retries, error.unwrap_or_default(), unreachable)
    }

    async fn methods_received(server: &wiremock::MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .iter()
            .map(|r| r.method.to_string())
            .collect()
    }

    /// Point the fixture peer at `endpoint`, online and out of backoff.
    async fn point_peer_at(f: &ClaimFixture, endpoint: &str) {
        sqlx::query(
            "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW(), \
                 backoff_until = NULL, endpoint_url = $2 WHERE id = $1",
        )
        .bind(f.peer_id)
        .bind(endpoint)
        .execute(&f.pool)
        .await
        .expect("point peer");
    }

    /// One dispatch pass for the fixture peer; waits for every transfer it
    /// spawned and returns how many there were.
    async fn dispatch_fixture_peer(f: &ClaimFixture) -> usize {
        let transfers = dispatch_pending_tasks(
            &f.pool,
            &reqwest::Client::new(),
            &reqwest::Client::new(),
            fs_registry(),
            fast_retry_policy(),
            Some(f.peer_id),
        )
        .await
        .expect("dispatch");
        let spawned = transfers.len();
        for transfer in transfers {
            transfer.await.expect("transfer task");
        }
        spawned
    }

    async fn accepting_peer(verb: &str) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method(verb))
            .respond_with(wiremock::ResponseTemplate::new(201))
            .mount(&server)
            .await;
        server
    }

    /// A peer that knows the retraction and answers it with `deleted`. Any other
    /// request gets a 404.
    async fn retracting_peer(deleted: bool) -> wiremock::MockServer {
        peer_answering_retractions(200, &format!("{{\"deleted\":{deleted}}}")).await
    }

    async fn peer_answering_retractions(status: u16, body: &str) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path_regex(
                "^/api/v1/repositories/[^/]+/artifacts-by-sha256/[0-9a-f]{64}/.+$",
            ))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        server
    }

    /// The deletes `server` received that are addressed by path alone.
    async fn deletes_by_path(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .iter()
            .filter(|r| r.method.as_str() == "DELETE" && r.url.path().contains("/artifacts/"))
            .count()
    }

    /// Subscribe the fixture peer to the fixture repository in push mode.
    async fn subscribe_fixture_peer(f: &ClaimFixture) {
        sqlx::query(
            "INSERT INTO peer_repo_subscriptions \
                 (peer_instance_id, repository_id, sync_enabled, replication_mode) \
             VALUES ($1, $2, true, 'push')",
        )
        .bind(f.peer_id)
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("subscribe");
    }

    /// Record the push `task_id` as finished a minute ago with `bytes` sent (0:
    /// the peer had the artifact already), and return its artifact, which gets
    /// the sha256 `checksum`.
    async fn delivered(f: &ClaimFixture, task_id: Uuid, bytes: i64, checksum: &str) -> Uuid {
        let artifact: Uuid = sqlx::query_scalar(
            "UPDATE sync_tasks SET status = 'completed', bytes_transferred = $2, \
                 content_sha256 = CASE WHEN $2::BIGINT > 0 THEN $3::bpchar END, \
                 completed_at = NOW() - INTERVAL '1 minute' \
             WHERE id = $1 RETURNING artifact_id",
        )
        .bind(task_id)
        .bind(bytes)
        .bind(checksum)
        .fetch_one(&f.pool)
        .await
        .expect("delivered push");
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(artifact)
            .bind(checksum)
            .execute(&f.pool)
            .await
            .expect("checksum");
        artifact
    }

    /// Hold the fixture artifact for review and reject it, as an administrator
    /// does.
    async fn hold_and_reject(f: &ClaimFixture, artifact_id: Uuid) {
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NULL \
             WHERE id = $1",
        )
        .bind(artifact_id)
        .execute(&f.pool)
        .await
        .expect("hold");
        crate::services::quarantine_service::reject_bound(
            &f.pool,
            artifact_id,
            Some("malicious"),
            None,
        )
        .await
        .expect("reject");
    }

    /// The fixture peer's retractions as `(artifact, status)`.
    async fn retractions(f: &ClaimFixture) -> Vec<(Option<Uuid>, String)> {
        sqlx::query_as(
            "SELECT artifact_id, status::TEXT FROM sync_tasks \
             WHERE peer_instance_id = $1 AND task_type = 'retract' ORDER BY target_path",
        )
        .bind(f.peer_id)
        .fetch_all(&f.pool)
        .await
        .expect("retractions")
    }

    /// Rejecting an artifact takes it back from a peer it was sent to, with a
    /// request that names the rejected sha256. An artifact the peer had already
    /// (nothing was sent), one that was never pushed, and another artifact with
    /// the same bytes at a path of its own are left alone.
    #[tokio::test]
    async fn rejecting_a_delivered_artifact_retracts_it_from_the_peer() {
        let Some(f) = setup_claim_fixture(4).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        let checksum = "a".repeat(64);
        let sent_to_peer = delivered(&f, f.task_ids[0], 3, &checksum).await;
        let held_by_peer = delivered(&f, f.task_ids[1], 0, &checksum).await;
        let never_pushed = delivered(&f, f.task_ids[2], 0, &checksum).await;
        sqlx::query("DELETE FROM sync_tasks WHERE id = $1")
            .bind(f.task_ids[2])
            .execute(&f.pool)
            .await
            .expect("no push");
        delivered(&f, f.task_ids[3], 3, &checksum).await;
        for artifact in [sent_to_peer, held_by_peer, never_pushed] {
            hold_and_reject(&f, artifact).await;
        }
        queue_missed_retractions(&f.pool).await;

        let queued = retractions(&f).await;
        let server = retracting_peer(true).await;
        point_peer_at(&f, &server.uri()).await;
        let spawned = dispatch_fixture_peer(&f).await;
        let requests = server.received_requests().await.expect("requests");
        let after = retractions(&f).await;
        teardown_claim_fixture(&f).await;

        assert_eq!(queued, vec![(Some(sent_to_peer), "pending".to_string())]);
        assert_eq!(spawned, 1);
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .url
                .path()
                .contains(&format!("/artifacts-by-sha256/{checksum}/claim-test/")),
            "{}",
            requests[0].url
        );
        assert_eq!(after, vec![(Some(sent_to_peer), "completed".to_string())]);
    }

    /// Rejecting one file of a held Maven version rejects the other files under
    /// that hold, and each is taken back from the peer with the rejection
    /// itself, before any sweep. A file under a hold of its own is not
    /// rejected, so it stays there.
    #[tokio::test]
    async fn rejecting_a_maven_version_retracts_all_of_its_files() {
        let Some(f) = setup_claim_fixture(3).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        sqlx::query("UPDATE repositories SET format = 'maven' WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("maven repository");
        let mut files = Vec::new();
        for (i, (name, digit)) in [
            ("lib-1.0.jar", "a"),
            ("lib-1.0.pom", "b"),
            ("lib-1.0-sources.jar", "c"),
        ]
        .into_iter()
        .enumerate()
        {
            let id = delivered(&f, f.task_ids[i], 3, &digit.repeat(64)).await;
            sqlx::query("UPDATE artifacts SET path = $2 WHERE id = $1")
                .bind(id)
                .bind(format!("com/example/lib/1.0/{name}"))
                .execute(&f.pool)
                .await
                .expect("maven path");
            files.push(id);
        }
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NULL, \
                 quarantine_source = 'admin', quarantine_reason = 'another review' \
             WHERE id = $1",
        )
        .bind(files[2])
        .execute(&f.pool)
        .await
        .expect("a hold of its own");

        crate::services::quarantine_service::quarantine_now(
            &f.pool,
            files[0],
            Some("incident".to_string()),
        )
        .await
        .expect("hold the version");
        let while_held = retractions(&f).await;
        crate::services::quarantine_service::reject_bound(
            &f.pool,
            files[0],
            Some("malicious"),
            None,
        )
        .await
        .expect("reject the jar");
        let mut queued = retractions(&f).await;
        let statuses: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT a.quarantine_status::text FROM unnest($1::uuid[]) WITH ORDINALITY AS w(id, n) \
             JOIN artifacts a ON a.id = w.id ORDER BY w.n",
        )
        .bind(&files)
        .fetch_all(&f.pool)
        .await
        .expect("statuses");
        teardown_claim_fixture(&f).await;

        assert!(while_held.is_empty(), "{while_held:?}");
        assert_eq!(
            statuses,
            ["rejected", "rejected", "quarantined"].map(|s| Some(s.to_string())),
            "jar, pom, sources"
        );
        let mut expected = [files[0], files[1]]
            .map(|id| (Some(id), "pending".to_string()))
            .to_vec();
        queued.sort();
        expected.sort();
        assert_eq!(
            queued, expected,
            "one retraction for the jar and one for the pom"
        );
    }

    /// No answer of the peer leads to a delete by path. Only a peer that says
    /// it compared the checksum finishes the task. One that does not know the
    /// request (an older release) fails it with a reason, is not charged for
    /// it, and is asked again later.
    #[tokio::test]
    async fn a_retraction_never_falls_back_to_a_delete_by_path() {
        for (status, body, expected, redriven) in [
            (200, "{\"deleted\":true}", "completed", false),
            (200, "{\"deleted\":false}", "completed", false),
            (200, "<html></html>", "failed", true),
            (404, "", "failed", true),
            (405, "", "failed", true),
            (
                403,
                "Token does not have required scope: delete:artifacts",
                "failed",
                true,
            ),
            (
                409,
                "Cannot delete an immutable/released artifact",
                "failed",
                true,
            ),
            (503, "", "failed", false),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let artifact = delivered(&f, f.task_ids[0], 3, &"b".repeat(64)).await;
            hold_and_reject(&f, artifact).await;
            let server = peer_answering_retractions(status, body).await;
            point_peer_at(&f, &server.uri()).await;
            dispatch_fixture_peer(&f).await;
            let by_path = deletes_by_path(&server).await;
            let after = retractions(&f).await;
            let (error, due): (Option<String>, bool) = sqlx::query_as(
                "SELECT error_message, redrive_after IS NOT NULL FROM sync_tasks \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .fetch_one(&f.pool)
            .await
            .expect("retraction");
            let charged: bool = sqlx::query_scalar(
                "SELECT COALESCE(consecutive_failures, 0) > 0 OR backoff_until IS NOT NULL \
                 FROM peer_instances WHERE id = $1",
            )
            .bind(f.peer_id)
            .fetch_one(&f.pool)
            .await
            .expect("peer");
            teardown_claim_fixture(&f).await;

            let case = format!("peer answers {status} {body:?}");
            assert_eq!(by_path, 0, "{case}");
            assert_eq!(
                after,
                vec![(Some(artifact), expected.to_string())],
                "{case}"
            );
            assert_eq!(due, redriven, "{case}");
            if redriven {
                assert!(!charged, "{case}: the peer's pushes would wait");
                assert!(
                    error
                        .as_deref()
                        .is_some_and(|e| e.contains("Nothing was deleted")),
                    "{case}: {error:?}"
                );
            }
        }
    }

    /// A retraction refused for a released artifact is not tried for ever; one
    /// refused for a missing right is. Neither is charged to the peer.
    #[tokio::test]
    async fn a_refused_released_artifact_is_retried_a_limited_number_of_times() {
        for (status, body, redriven) in [
            (409, "Cannot delete an immutable/released artifact", false),
            (403, "", true),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let artifact = delivered(&f, f.task_ids[0], 3, &"b".repeat(64)).await;
            hold_and_reject(&f, artifact).await;
            sqlx::query(
                "UPDATE sync_tasks SET redrive_count = $2 \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .bind(super::RELEASED_RETRACTION_REDRIVES)
            .execute(&f.pool)
            .await
            .expect("re-driven before");
            let server = peer_answering_retractions(status, body).await;
            point_peer_at(&f, &server.uri()).await;
            dispatch_fixture_peer(&f).await;
            queue_missed_retractions(&f.pool).await;
            let (state, due, failures): (String, bool, i32) = sqlx::query_as(
                "SELECT st.status::TEXT, st.redrive_after IS NOT NULL, \
                        COALESCE(pi.consecutive_failures, 0) \
                 FROM sync_tasks st JOIN peer_instances pi ON pi.id = st.peer_instance_id \
                 WHERE st.peer_instance_id = $1 AND st.task_type = 'retract'",
            )
            .bind(f.peer_id)
            .fetch_one(&f.pool)
            .await
            .expect("retraction");
            teardown_claim_fixture(&f).await;
            assert_eq!(
                (state.as_str(), due, failures),
                ("failed", redriven, 0),
                "peer answers {status}"
            );
        }
    }

    /// A child manifest reaches the peer with the push of its index too. That
    /// push counts when the child has none of its own, and when it finished
    /// after a retraction of the child it was running beside.
    #[tokio::test]
    async fn a_child_delivered_by_its_index_is_retracted() {
        for (recorded, retracted_before) in [(true, false), (true, true), (false, false)] {
            let Some(f) = setup_claim_fixture(3).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let digest = |a: Uuid, b: Uuid| format!("{}{}", a.simple(), b.simple());
            let index_sha = digest(f.repo_id, f.peer_id);
            let child_sha = digest(f.peer_id, f.repo_id);
            let index = delivered(&f, f.task_ids[0], 3, &index_sha).await;
            // Its own push is still waiting: it delivered nothing.
            let child = delivered(&f, f.task_ids[1], 0, &child_sha).await;
            // Control: the same digest under an image without that index.
            let elsewhere = delivered(&f, f.task_ids[2], 0, &child_sha).await;
            for (artifact, path) in [
                (index, "v2/img/manifests/latest".to_string()),
                (child, format!("v2/img/manifests/sha256:{child_sha}")),
                (elsewhere, format!("v2/other/manifests/sha256:{child_sha}")),
            ] {
                sqlx::query("UPDATE artifacts SET path = $2 WHERE id = $1")
                    .bind(artifact)
                    .bind(path)
                    .execute(&f.pool)
                    .await
                    .expect("manifest row");
            }
            sqlx::query(
                "INSERT INTO oci_manifest_refs (repository_id, parent_digest, child_digest) \
                 VALUES ($1, 'sha256:' || $2, 'sha256:' || $3)",
            )
            .bind(f.repo_id)
            .bind(&index_sha)
            .bind(&child_sha)
            .execute(&f.pool)
            .await
            .expect("index edge");
            if !recorded {
                // As a release from before the column left it: 1.11 sent the
                // index without its children.
                sqlx::query("UPDATE sync_tasks SET content_sha256 = NULL WHERE id = $1")
                    .bind(f.task_ids[0])
                    .execute(&f.pool)
                    .await
                    .expect("older push");
                sqlx::query(
                    "UPDATE artifacts SET updated_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
                )
                .bind(index)
                .execute(&f.pool)
                .await
                .expect("older index");
            }
            hold_and_reject(&f, child).await;
            if retracted_before {
                // The retraction finished while the index was still on its way.
                sqlx::query(
                    "UPDATE sync_tasks SET status = 'completed', \
                         completed_at = NOW() - INTERVAL '2 minutes' \
                     WHERE peer_instance_id = $1 AND task_type = 'retract'",
                )
                .bind(f.peer_id)
                .execute(&f.pool)
                .await
                .expect("finished retraction");
                queue_missed_retractions(&f.pool).await;
            }
            let queued = retractions(&f).await;
            sqlx::query(
                "UPDATE sync_tasks SET status = 'completed', completed_at = NOW() \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .execute(&f.pool)
            .await
            .expect("finish");
            queue_missed_retractions(&f.pool).await;
            let after = retractions(&f).await;
            teardown_claim_fixture(&f).await;

            let case = format!("recorded: {recorded}, retracted before: {retracted_before}");
            if !recorded {
                assert!(queued.is_empty() && after.is_empty(), "{case}: {queued:?}");
                continue;
            }
            assert_eq!(queued, vec![(Some(child), "pending".to_string())], "{case}");
            assert_eq!(
                after,
                vec![(Some(child), "completed".to_string())],
                "{case}: no loop"
            );
        }
    }

    async fn manifest_at(f: &ClaimFixture, artifact: Uuid, reference: &str) {
        sqlx::query("UPDATE artifacts SET path = 'v2/img/manifests/' || $2 WHERE id = $1")
            .bind(artifact)
            .bind(reference)
            .execute(&f.pool)
            .await
            .expect("manifest row");
    }

    /// The index with the sha256 `index` lists the manifest `child`.
    async fn list_child(f: &ClaimFixture, index: &str, child: &str) {
        sqlx::query(
            "INSERT INTO oci_manifest_refs (repository_id, parent_digest, child_digest) \
             VALUES ($1, 'sha256:' || $2, 'sha256:' || $3)",
        )
        .bind(f.repo_id)
        .bind(index)
        .bind(child)
        .execute(&f.pool)
        .await
        .expect("index edge");
    }

    /// A child pushed here only under a tag has no by-digest row, but the push of
    /// its index gave the peer one. Both copies are asked for with the rejected
    /// sha256, the tag only if it was sent, and the task is not finished before
    /// the peer has answered for both. An index push without a recorded sha256
    /// delivered no children.
    #[tokio::test]
    async fn a_child_with_only_a_tag_is_retracted_by_digest_too() {
        let gone = "{\"deleted\":true}";
        for (recorded, tag_bytes, answer, body, expected, redriven) in [
            (true, 3, 200, gone, "completed", false),
            (true, 0, 200, gone, "completed", false),
            (true, 3, 200, "{\"deleted\":false}", "completed", false),
            (true, 3, 403, "", "failed", true),
            (true, 3, 404, "", "failed", true),
            (false, 3, 200, gone, "completed", false),
        ] {
            let Some(f) = setup_claim_fixture(2).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let index_sha = format!("{}{}", f.repo_id.simple(), f.peer_id.simple());
            let child_sha = format!("{}{}", f.peer_id.simple(), f.repo_id.simple());
            let index = delivered(&f, f.task_ids[0], 3, &index_sha).await;
            let child = delivered(&f, f.task_ids[1], tag_bytes, &child_sha).await;
            manifest_at(&f, index, "1.0").await;
            manifest_at(&f, child, "1.0-amd64").await;
            list_child(&f, &index_sha, &child_sha).await;
            if !recorded {
                sqlx::query("UPDATE sync_tasks SET content_sha256 = NULL WHERE id = $1")
                    .bind(f.task_ids[0])
                    .execute(&f.pool)
                    .await
                    .expect("older push");
                // Not rewritten since, so only the missing record rules it out.
                sqlx::query(
                    "UPDATE artifacts SET updated_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
                )
                .bind(index)
                .execute(&f.pool)
                .await
                .expect("older index");
            }
            hold_and_reject(&f, child).await;
            let server = wiremock::MockServer::start().await;
            for (path, status, body) in [
                ("/manifests/sha256", answer, body),
                ("/manifests/1.0-amd64$", 200, gone),
            ] {
                wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                    .and(wiremock::matchers::path_regex(path))
                    .respond_with(wiremock::ResponseTemplate::new(status).set_body_string(body))
                    .mount(&server)
                    .await;
            }
            point_peer_at(&f, &server.uri()).await;
            dispatch_fixture_peer(&f).await;
            queue_missed_retractions(&f.pool).await;
            let named = retracted(&server, &child_sha).await;
            let after = retractions(&f).await;
            let due: bool = sqlx::query_scalar(
                "SELECT redrive_after IS NOT NULL FROM sync_tasks \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .fetch_one(&f.pool)
            .await
            .expect("retraction");
            teardown_claim_fixture(&f).await;

            let case = format!("{recorded}, tag bytes {tag_bytes}, by digest {answer} {body}");
            let requests = usize::from(tag_bytes > 0) + usize::from(recorded);
            assert_eq!(named, (true, requests), "{case}");
            assert_eq!(after, vec![(Some(child), expected.to_string())], "{case}");
            assert_eq!(due, redriven, "{case}");
        }
    }

    /// A tag that was sent with one rejected image and moved to another, which
    /// an index delivered: its one task keeps the sha256 its own push recorded.
    /// Otherwise each pass of the sweep would swap the two for ever.
    #[tokio::test]
    async fn two_rejected_images_of_one_tag_do_not_take_turns() {
        let Some(f) = setup_claim_fixture(3).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        let (repo, peer) = (f.repo_id.simple(), f.peer_id.simple());
        let (old, new) = (format!("{repo}{peer}"), format!("{peer}{repo}"));
        let index_sha = format!("{repo}{repo}");
        let tag = delivered(&f, f.task_ids[0], 3, &old).await;
        let index = delivered(&f, f.task_ids[1], 3, &index_sha).await;
        let by_digest = delivered(&f, f.task_ids[2], 0, &old).await;
        manifest_at(&f, tag, "1.0-amd64").await;
        manifest_at(&f, index, "1.0").await;
        manifest_at(&f, by_digest, &format!("sha256:{old}")).await;
        list_child(&f, &index_sha, &new).await;
        rewrite_artifact(&f, tag, &new, true).await;
        hold_and_reject(&f, by_digest).await;
        hold_and_reject(&f, tag).await;
        let mut seen = Vec::new();
        for _ in 0..3 {
            let task: (Uuid, String, String) = sqlx::query_as(
                "SELECT artifact_id, status::TEXT, content_sha256::TEXT FROM sync_tasks \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .fetch_one(&f.pool)
            .await
            .expect("one retraction");
            seen.push(task);
            sqlx::query(
                "UPDATE sync_tasks SET status = 'completed', completed_at = NOW() \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .execute(&f.pool)
            .await
            .expect("finish");
            queue_missed_retractions(&f.pool).await;
        }
        teardown_claim_fixture(&f).await;

        let task = |status: &str| (tag, status.to_string(), old.clone());
        assert_eq!(
            seen,
            [task("pending"), task("completed"), task("completed")]
        );
    }

    /// Without a usable sha256 on record nothing is sent, and neither when this
    /// instance serves the same bytes at the path itself again.
    #[tokio::test]
    async fn a_retraction_without_rejected_bytes_is_not_sent() {
        for (table, update, expected) in [
            ("sync_tasks", "content_sha256 = 'unknown'", "failed"),
            ("sync_tasks", "content_sha256 = NULL", "failed"),
            ("artifacts", "quarantine_status = NULL", "completed"),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let artifact = delivered(&f, f.task_ids[0], 3, &"c".repeat(64)).await;
            hold_and_reject(&f, artifact).await;
            // Without the record of the push the sweep has nothing to restore
            // the sha256 from. It covers every peer, so one of a test beside
            // this one would do that as well.
            sqlx::query("DELETE FROM sync_tasks WHERE artifact_id = $1 AND task_type = 'push'")
                .bind(artifact)
                .execute(&f.pool)
                .await
                .expect("drop the push");
            let row = if table == "artifacts" {
                "id = $1"
            } else {
                "artifact_id = $1 AND task_type = 'retract'"
            };
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET {update} WHERE {row}"
            )))
            .bind(artifact)
            .execute(&f.pool)
            .await
            .expect("change the row");
            let server = retracting_peer(true).await;
            point_peer_at(&f, &server.uri()).await;
            queue_missed_retractions(&f.pool).await;
            dispatch_fixture_peer(&f).await;
            let sent = methods_received(&server).await;
            let after = retractions(&f).await;
            teardown_claim_fixture(&f).await;

            assert!(sent.is_empty(), "{update}: {sent:?}");
            assert_eq!(
                after,
                vec![(Some(artifact), expected.to_string())],
                "{update}"
            );
        }
    }

    /// One slot: a fresh rejection goes before the pushes, whichever way it was
    /// queued. A rejection from before the upgrade goes after them, unless the
    /// artifact is rejected again, and so does a retraction the peer refused.
    #[tokio::test]
    async fn a_fresh_retraction_goes_first_and_the_backlog_last() {
        // (sha256 recorded, queued by the sweep, rejected again, re-driven,
        //  priority of the waiting push, claimed first)
        for (recorded, swept, again, redriven, push_priority, first) in [
            (false, true, false, false, 0, "push"),
            (true, false, false, false, 100, "retract"),
            (true, true, false, false, 100, "retract"),
            (false, true, true, false, 100, "retract"),
            (true, false, false, true, 0, "push"),
        ] {
            let Some(f) = setup_claim_fixture(2).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let artifact = delivered(&f, f.task_ids[0], 3, &"e5".repeat(32)).await;
            sqlx::query(
                "UPDATE sync_tasks SET content_sha256 = CASE WHEN $2 THEN content_sha256 END, \
                     priority = CASE WHEN id = $1 THEN priority ELSE $3 END \
                 WHERE id = $1 OR id = $4",
            )
            .bind(f.task_ids[0])
            .bind(recorded)
            .bind(push_priority)
            .bind(f.task_ids[1])
            .execute(&f.pool)
            .await
            .expect("pushes");
            sqlx::query(
                "UPDATE artifacts SET updated_at = NOW() - INTERVAL '1 hour', \
                     quarantine_status = CASE WHEN $2 THEN 'rejected' END \
                 WHERE id = $1",
            )
            .bind(artifact)
            .bind(swept)
            .execute(&f.pool)
            .await
            .expect("artifact");
            if swept {
                queue_missed_retractions(&f.pool).await;
            }
            if again || !swept {
                hold_and_reject(&f, artifact).await;
            }
            if redriven {
                sqlx::query(
                    "UPDATE sync_tasks SET redrive_count = 1 \
                     WHERE peer_instance_id = $1 AND task_type = 'retract'",
                )
                .bind(f.peer_id)
                .execute(&f.pool)
                .await
                .expect("re-driven");
            }
            let queued = retractions(&f).await.len();
            let claimed: Vec<String> = claim_all(&f, 1, 1, "one-slot", 60.0)
                .await
                .iter()
                .map(|t| t.task_type.clone())
                .collect();
            teardown_claim_fixture(&f).await;

            let case =
                format!("recorded {recorded}, swept {swept}, again {again}, re-driven {redriven}");
            assert_eq!(queued, 1, "{case}");
            assert_eq!(claimed, [first], "{case}");
        }
    }

    /// Give the artifact other bytes, as a new push of its tag or an upload to
    /// a versioned path does. A moved tag also loses its rejection.
    async fn rewrite_artifact(f: &ClaimFixture, artifact: Uuid, checksum: &str, clears: bool) {
        sqlx::query(
            "UPDATE artifacts SET checksum_sha256 = $2, updated_at = NOW(), \
                 quarantine_status = CASE WHEN $3 THEN NULL ELSE quarantine_status END \
             WHERE id = $1",
        )
        .bind(artifact)
        .bind(checksum)
        .bind(clears)
        .execute(&f.pool)
        .await
        .expect("rewrite");
    }

    async fn task_artifact_id(f: &ClaimFixture, task_id: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT artifact_id FROM sync_tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&f.pool)
            .await
            .expect("artifact")
    }

    async fn push_status(f: &ClaimFixture, task_id: Uuid) -> String {
        sqlx::query_scalar("SELECT status::TEXT FROM sync_tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&f.pool)
            .await
            .expect("push")
    }

    /// Whether every retraction request `server` got names `checksum`, and how
    /// many there were.
    async fn retracted(server: &wiremock::MockServer, checksum: &str) -> (bool, usize) {
        let requests = server.received_requests().await.expect("requests");
        let paths: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(|r| r.url.path().to_string())
            .collect();
        let wanted = format!("/artifacts-by-sha256/{checksum}/");
        (paths.iter().all(|p| p.contains(&wanted)), paths.len())
    }

    /// A tag sent to the peer moves to another image, before or after the old
    /// one is rejected. The peer is asked to remove the old image from the tag,
    /// and the tag is pushed again.
    #[tokio::test]
    async fn a_moved_tag_retracts_the_rejected_image_and_is_pushed_again() {
        for moved_first in [true, false] {
            let Some(f) = setup_claim_fixture(2).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let old = format!("{}{}", f.repo_id.simple(), f.peer_id.simple());
            let new = format!("{}{}", f.peer_id.simple(), f.repo_id.simple());
            let tag = delivered(&f, f.task_ids[0], 3, &old).await;
            // The digest row was never pushed on its own.
            let by_digest = delivered(&f, f.task_ids[1], 0, &old).await;
            sqlx::query("DELETE FROM sync_tasks WHERE id = $1")
                .bind(f.task_ids[1])
                .execute(&f.pool)
                .await
                .expect("no push");
            for (artifact, reference) in [
                (tag, "latest".to_string()),
                (by_digest, format!("sha256:{old}")),
            ] {
                sqlx::query("UPDATE artifacts SET path = $2 WHERE id = $1")
                    .bind(artifact)
                    .bind(format!("v2/img/manifests/{reference}"))
                    .execute(&f.pool)
                    .await
                    .expect("manifest row");
            }
            if moved_first {
                rewrite_artifact(&f, tag, &new, true).await;
                hold_and_reject(&f, by_digest).await;
            } else {
                hold_and_reject(&f, by_digest).await;
                rewrite_artifact(&f, tag, &new, true).await;
            }
            let queued = retractions(&f).await;
            let server = retracting_peer(true).await;
            point_peer_at(&f, &server.uri()).await;
            dispatch_fixture_peer(&f).await;
            let asked = retracted(&server, &old).await;
            let push = push_status(&f, f.task_ids[0]).await;
            teardown_claim_fixture(&f).await;

            let case = format!("moved first: {moved_first}");
            assert_eq!(queued, vec![(Some(tag), "pending".to_string())], "{case}");
            assert_eq!(asked, (true, 1), "{case}");
            assert_eq!(push, "pending", "{case}");
        }
    }

    /// An upload to a rejected versioned path keeps the rejection and changes
    /// the bytes. The waiting retraction still names the bytes that were
    /// rejected and sent, and the sweep does not name the new ones.
    #[tokio::test]
    async fn a_new_upload_to_the_path_does_not_change_what_is_retracted() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        let (old, new) = ("a1".repeat(32), "b2".repeat(32));
        let artifact = delivered(&f, f.task_ids[0], 3, &old).await;
        hold_and_reject(&f, artifact).await;
        rewrite_artifact(&f, artifact, &new, false).await;
        queue_missed_retractions(&f.pool).await;
        let server = retracting_peer(true).await;
        point_peer_at(&f, &server.uri()).await;
        dispatch_fixture_peer(&f).await;
        queue_missed_retractions(&f.pool).await;
        let asked = retracted(&server, &old).await;
        let after = retractions(&f).await;
        let push = push_status(&f, f.task_ids[0]).await;
        teardown_claim_fixture(&f).await;

        assert_eq!(asked, (true, 1));
        assert_eq!(after, vec![(Some(artifact), "completed".to_string())]);
        assert_eq!(push, "completed", "the path is still rejected here");
    }

    /// A push from before `content_sha256` counts by its sent bytes, but not
    /// when the artifact was rewritten after it: its checksum is then not known
    /// to be what the peer got.
    #[tokio::test]
    async fn a_push_without_a_recorded_checksum_counts_unless_rewritten() {
        for (path, rewritten, expected) in [
            ("com/example/lib/maven-metadata.xml", false, 1),
            ("com/example/lib/maven-metadata.xml", true, 0),
            ("tools/lib-1.0-1.noarch.rpm", true, 0),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let artifact = delivered(&f, f.task_ids[0], 3, &"c3".repeat(32)).await;
            sqlx::query("UPDATE sync_tasks SET content_sha256 = NULL WHERE id = $1")
                .bind(f.task_ids[0])
                .execute(&f.pool)
                .await
                .expect("older push");
            sqlx::query(
                "UPDATE artifacts SET path = $2, updated_at = NOW() - INTERVAL '1 hour' \
                 WHERE id = $1",
            )
            .bind(artifact)
            .bind(path)
            .execute(&f.pool)
            .await
            .expect("older artifact");
            if rewritten {
                rewrite_artifact(&f, artifact, &"d4".repeat(32), false).await;
            }
            hold_and_reject(&f, artifact).await;
            queue_missed_retractions(&f.pool).await;
            let queued = retractions(&f).await.len();
            teardown_claim_fixture(&f).await;
            assert_eq!(queued, expected, "{path}, rewritten: {rewritten}");
        }
    }

    /// In an RPM repository with a `repodata_depth` every update moves
    /// `updated_at`, the rejection included, so a later write says nothing.
    #[tokio::test]
    async fn an_rpm_row_stamped_by_its_layout_still_counts() {
        let Some(mut f) = setup_claim_fixture(0).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        // The depth is only accepted while the repository is empty.
        sqlx::query("UPDATE repositories SET format = 'rpm' WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("rpm repository");
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'repodata_depth', '1')",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("depth");
        let checksum = "c3".repeat(32);
        let artifact = crate::api::handlers::proxy_helpers::insert_artifact(
            &f.pool,
            crate::api::handlers::proxy_helpers::NewArtifact {
                repository_id: f.repo_id,
                path: "el9/lib-1.0-1.noarch.rpm",
                name: "lib",
                version: "1.0-1",
                size_bytes: 3,
                checksum_sha256: &checksum,
                content_type: "application/x-rpm",
                storage_key: &format!("c3/c3/{checksum}"),
                uploaded_by: f.user_id,
            },
        )
        .await
        .unwrap_or_else(|_| panic!("insert rpm"));
        let push: Uuid = sqlx::query_scalar(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id) VALUES ($1, $2) RETURNING id",
        )
        .bind(f.peer_id)
        .bind(artifact)
        .fetch_one(&f.pool)
        .await
        .expect("push");
        f.task_ids.push(push);
        delivered(&f, push, 3, &checksum).await;
        sqlx::query("UPDATE sync_tasks SET content_sha256 = NULL WHERE id = $1")
            .bind(push)
            .execute(&f.pool)
            .await
            .expect("older push");
        hold_and_reject(&f, artifact).await;
        let queued = retractions(&f).await;
        teardown_claim_fixture(&f).await;
        assert_eq!(queued, vec![(Some(artifact), "pending".to_string())]);
    }

    /// The download gate refuses every alias of a rejected OCI digest, so every
    /// alias that was sent is taken back: the tag path and the digest path.
    #[tokio::test]
    async fn rejecting_an_oci_manifest_retracts_every_alias_from_the_peer() {
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        let hex = format!("{}{}", f.repo_id.simple(), f.peer_id.simple());
        let mut aliases = Vec::new();
        for (task, reference) in f
            .task_ids
            .iter()
            .zip(["1.0".to_string(), format!("sha256:{hex}")])
        {
            let artifact = delivered(&f, *task, 3, &hex).await;
            sqlx::query("UPDATE artifacts SET path = $2 WHERE id = $1")
                .bind(artifact)
                .bind(format!("v2/img/manifests/{reference}"))
                .execute(&f.pool)
                .await
                .expect("manifest row");
            aliases.push(artifact);
        }
        hold_and_reject(&f, aliases[0]).await;
        let queued = retractions(&f).await;
        teardown_claim_fixture(&f).await;

        assert_eq!(
            queued,
            vec![
                (Some(aliases[0]), "pending".to_string()),
                (Some(aliases[1]), "pending".to_string()),
            ]
        );
    }

    /// A rejection counts for the image after its tag is deleted
    /// (GHSA-x3pm-8w29-7whr), so the other tag is still taken back from the
    /// peer: by the task the rejection queued, and by the sweep when there is
    /// none. Controls: a quarantine that nobody rejected, and a repository of
    /// another format, where a deleted file says nothing about its copies.
    #[tokio::test]
    async fn deleting_the_rejected_tag_does_not_stop_the_retraction_of_the_others() {
        for (format, rejected, only_sweep, expected) in [
            ("docker", true, false, 1),
            ("docker", true, true, 1),
            ("docker", false, true, 0),
            ("generic", true, false, 0),
            ("generic", true, true, 0),
        ] {
            let Some(f) = setup_claim_fixture(2).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            sqlx::query("UPDATE repositories SET format = $2::repository_format WHERE id = $1")
                .bind(f.repo_id)
                .bind(format)
                .execute(&f.pool)
                .await
                .expect("format");
            let hex = format!("{}{}", f.repo_id.simple(), f.peer_id.simple());
            let mut tags = Vec::new();
            for (task, tag) in f.task_ids.iter().zip(["latest", "v1"]) {
                let artifact = delivered(&f, *task, 3, &hex).await;
                // Tags of one digest share its storage key, as pushed images
                // do. With a key of its own, storage GC in another test
                // removes the deleted tag's row, and the rejection with it.
                sqlx::query("UPDATE artifacts SET path = $2, storage_key = $3 WHERE id = $1")
                    .bind(artifact)
                    .bind(format!("v2/img/manifests/{tag}"))
                    .bind(format!("oci-manifests/sha256:{hex}"))
                    .execute(&f.pool)
                    .await
                    .expect("manifest row");
                tags.push(artifact);
            }
            if rejected {
                hold_and_reject(&f, tags[0]).await;
            } else {
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = 'quarantined', \
                         quarantine_until = NULL WHERE id = $1",
                )
                .bind(tags[0])
                .execute(&f.pool)
                .await
                .expect("hold");
            }
            let queued = retractions(&f).await.len();
            if only_sweep {
                sqlx::query(
                    "DELETE FROM sync_tasks WHERE peer_instance_id = $1 AND task_type = 'retract'",
                )
                .bind(f.peer_id)
                .execute(&f.pool)
                .await
                .expect("rejected by a release that retracted nothing");
            }
            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                .bind(tags[0])
                .execute(&f.pool)
                .await
                .expect("delete the tag");
            if only_sweep {
                queue_missed_retractions(&f.pool).await;
            }

            let server = retracting_peer(true).await;
            point_peer_at(&f, &server.uri()).await;
            dispatch_fixture_peer(&f).await;
            let asked: Vec<String> = server
                .received_requests()
                .await
                .expect("requests")
                .iter()
                .map(|r| r.url.path().to_string())
                .collect();
            teardown_claim_fixture(&f).await;

            let case = format!("{format}, rejected: {rejected}, only the sweep: {only_sweep}");
            assert_eq!(queued, if rejected { 2 } else { 0 }, "{case}");
            assert_eq!(asked.len(), expected, "{case}: {asked:?}");
            assert!(
                asked.iter().all(|path| path
                    .ends_with(&format!("/artifacts-by-sha256/{hex}/v2/img/manifests/v1"))),
                "{case}: {asked:?}"
            );
        }
    }

    /// A push that was being sent when the rejection was written, or a
    /// rejection by a release that retracted nothing, leaves a completed push
    /// newer than any retraction. The sweep queues the retraction once; the
    /// finished one is newer than the push, so a second pass leaves it alone.
    #[tokio::test]
    async fn a_push_that_lands_after_the_rejection_is_swept() {
        for earlier in [false, true] {
            let Some(f) = setup_claim_fixture(2).await else {
                return;
            };
            subscribe_fixture_peer(&f).await;
            let rejected = delivered(&f, f.task_ids[0], 3, &"d".repeat(64)).await;
            delivered(&f, f.task_ids[1], 3, &"e".repeat(64)).await;
            sqlx::query("UPDATE artifacts SET quarantine_status = 'rejected' WHERE id = $1")
                .bind(rejected)
                .execute(&f.pool)
                .await
                .expect("reject without a retraction");
            if earlier {
                sqlx::query(
                    "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
                                             content_sha256, completed_at) \
                     VALUES ($1, $2, 'retract', 'completed', $3, NOW() - INTERVAL '2 minutes')",
                )
                .bind(f.peer_id)
                .bind(rejected)
                .bind("d".repeat(64))
                .execute(&f.pool)
                .await
                .expect("retraction that overtook the push");
            }

            queue_missed_retractions(&f.pool).await;
            let first = retractions(&f).await;
            sqlx::query(
                "UPDATE sync_tasks SET status = 'completed', completed_at = NOW() \
                 WHERE peer_instance_id = $1 AND task_type = 'retract'",
            )
            .bind(f.peer_id)
            .execute(&f.pool)
            .await
            .expect("retraction delivered");
            queue_missed_retractions(&f.pool).await;
            let second = retractions(&f).await;
            teardown_claim_fixture(&f).await;

            assert_eq!(
                first,
                vec![(Some(rejected), "pending".to_string())],
                "earlier retraction: {earlier}"
            );
            assert_eq!(
                second,
                vec![(Some(rejected), "completed".to_string())],
                "earlier retraction: {earlier}"
            );
        }
    }

    /// A retraction waits while a push of the same artifact is being sent, and
    /// a push waits for a retraction that is still to be delivered.
    #[tokio::test]
    async fn a_push_and_a_retraction_of_one_artifact_are_not_sent_together() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        subscribe_fixture_peer(&f).await;
        let artifact = delivered(&f, f.task_ids[0], 3, &"f".repeat(64)).await;
        hold_and_reject(&f, artifact).await;
        let set_push = |status: &'static str| {
            sqlx::query("UPDATE sync_tasks SET status = $2::sync_status WHERE id = $1")
                .bind(f.task_ids[0])
                .bind(status)
                .execute(&f.pool)
        };
        let claim =
            || claim_pending_sync_tasks(&f.pool, f.peer_id, 5, 5, DEFAULT_MAX_RETRIES, "t", 60.0);

        set_push("in_progress").await.expect("push being sent");
        let beside_push = claim().await.expect("claim").len();
        // Not rejected any more, so only the ordering holds the push back.
        sqlx::query("UPDATE artifacts SET quarantine_status = NULL WHERE id = $1")
            .bind(artifact)
            .execute(&f.pool)
            .await
            .expect("not rejected");
        set_push("pending").await.expect("push queued");
        let types: Vec<String> = claim()
            .await
            .expect("claim")
            .iter()
            .map(|task| task.task_type.clone())
            .collect();
        teardown_claim_fixture(&f).await;

        assert_eq!(beside_push, 0, "the retraction waits for the push");
        assert_eq!(types, [RETRACT_TASK], "the push waits for the retraction");
    }

    /// A later push the peer answers with "already present" sends nothing and
    /// does not erase the record that the artifact was sent.
    #[tokio::test]
    async fn an_already_present_answer_keeps_the_record_of_sent_bytes() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let artifact = task_artifact_id(&f, f.task_ids[0]).await;
        let mut recorded = Vec::new();
        for (sent, checksum) in [(3, "a5".repeat(32)), (0, "b6".repeat(32))] {
            rewrite_artifact(&f, artifact, &checksum, false).await;
            sqlx::query("UPDATE sync_tasks SET status = 'pending' WHERE id = $1")
                .bind(f.task_ids[0])
                .execute(&f.pool)
                .await
                .expect("queue");
            let claimed =
                claim_pending_sync_tasks(&f.pool, f.peer_id, 1, 5, DEFAULT_MAX_RETRIES, "t", 60.0)
                    .await
                    .expect("claim");
            handle_transfer_success(&f.pool, &claimed[0], sent).await;
            let record: (i64, Option<String>) = sqlx::query_as(
                "SELECT bytes_transferred, content_sha256::TEXT FROM sync_tasks WHERE id = $1",
            )
            .bind(f.task_ids[0])
            .fetch_one(&f.pool)
            .await
            .expect("record");
            recorded.push(record);
        }
        teardown_claim_fixture(&f).await;
        let first = (3, Some("a5".repeat(32)));
        assert_eq!(recorded, [first.clone(), first]);
    }

    /// Trash the artifact of `push` and queue its delete to the fixture peer
    /// with `status`. A finished delete was delivered a minute ago.
    async fn trash_with_delete(f: &ClaimFixture, push: Uuid, status: &str) -> Uuid {
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true \
             WHERE id = (SELECT artifact_id FROM sync_tasks WHERE id = $1)",
        )
        .bind(push)
        .execute(&f.pool)
        .await
        .expect("trash");
        sqlx::query_scalar(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
                 target_repository_id, target_repository_key, target_path, completed_at) \
             SELECT st.peer_instance_id, a.id, 'delete', $2::text::sync_status, r.id, r.key, \
                    a.path, CASE WHEN $2::text = 'completed' \
                                 THEN NOW() - INTERVAL '1 minute' END \
             FROM sync_tasks st \
             JOIN artifacts a ON a.id = st.artifact_id \
             JOIN repositories r ON r.id = a.repository_id WHERE st.id = $1 \
             RETURNING id",
        )
        .bind(push)
        .bind(status)
        .fetch_one(&f.pool)
        .await
        .expect("queue delete")
    }

    /// A delete is not claimed while a push of the same artifact is still
    /// being sent, also once the artifact row is gone, and is claimed as soon
    /// as that push has finished. A delete of another artifact does not wait.
    #[tokio::test]
    async fn a_delete_waits_for_the_push_of_its_artifact_in_flight() {
        for purged in [false, true] {
            let Some(f) = setup_claim_fixture(2).await else {
                return;
            };
            let (pushed, other) = (f.task_ids[0], f.task_ids[1]);
            // The other artifact's push is not in flight: it was cancelled.
            sqlx::query("UPDATE sync_tasks SET status = 'cancelled' WHERE id = $1")
                .bind(other)
                .execute(&f.pool)
                .await
                .expect("cancel");
            let in_flight = claim_one(&f).await;
            let waiting = trash_with_delete(&f, pushed, "pending").await;
            let unrelated = trash_with_delete(&f, other, "pending").await;
            if purged {
                sqlx::query("DELETE FROM artifacts WHERE id = $1")
                    .bind(in_flight.artifact_id)
                    .execute(&f.pool)
                    .await
                    .expect("purge");
                // The sweep keeps a push that is still being sent.
                while sweep_orphaned_sync_tasks(&f.pool).await.expect("sweep") > 0 {}
            }

            let ids = |claimed: Vec<Claimed<TaskRow>>| {
                claimed.iter().map(|c| c.id).collect::<Vec<Uuid>>()
            };
            let during = ids(claim_all(&f, 5, 5, "worker-b", 60.0).await);
            handle_transfer_success(&f.pool, &in_flight, 3).await;
            let after = ids(claim_all(&f, 5, 5, "worker-b", 60.0).await);
            teardown_claim_fixture(&f).await;

            assert_eq!(in_flight.id, pushed);
            assert_eq!(during, [unrelated], "purged: {purged}");
            assert_eq!(after, [waiting], "purged: {purged}");
        }
    }

    /// A push that finishes on an artifact trashed meanwhile sends a delete
    /// behind it when the delete already ran (an older replica sent the two
    /// side by side), also when the sender had lost its claim. A push of a
    /// live artifact queues none.
    #[tokio::test]
    async fn a_push_landing_after_the_delete_sends_the_delete_again() {
        for (trashed, claim_lost, expected) in [
            (true, false, "pending"),
            (true, true, "pending"),
            (false, false, "completed"),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let push = claim_one(&f).await;
            let delete = trash_with_delete(&f, push.id, "completed").await;
            if !trashed {
                sqlx::query("UPDATE artifacts SET is_deleted = false WHERE id = $1")
                    .bind(push.artifact_id)
                    .execute(&f.pool)
                    .await
                    .expect("live again");
            }
            if claim_lost {
                sqlx::query("UPDATE sync_tasks SET claim_token = gen_random_uuid() WHERE id = $1")
                    .bind(push.id)
                    .execute(&f.pool)
                    .await
                    .expect("claim taken over");
            }
            handle_transfer_success(&f.pool, &push, 3).await;
            let (status, _, _, _) = task_state(&f, delete).await;
            teardown_claim_fixture(&f).await;

            assert_eq!(
                status, expected,
                "trashed {trashed}, claim lost {claim_lost}"
            );
        }
    }

    /// A worker whose claim was taken over sends nothing, for a push, an
    /// upload session's completion and a delete alike.
    #[tokio::test]
    async fn a_lost_claim_sends_nothing_that_changes_the_peer() {
        for case in ["push", "session", "delete"] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let _ = store_fixture_artifact_5627(&f, case == "session").await;
            if case == "delete" {
                sqlx::query("UPDATE sync_tasks SET task_type = 'delete' WHERE id = $1")
                    .bind(f.task_ids[0])
                    .execute(&f.pool)
                    .await
                    .expect("make it a delete");
            }
            let task = claim_one(&f).await;
            sqlx::query("UPDATE sync_tasks SET claim_token = gen_random_uuid() WHERE id = $1")
                .bind(task.id)
                .execute(&f.pool)
                .await
                .expect("claim taken over");
            let server = mock_upload_peer(200, "{}").await;
            let result = transfer_with(&f, &reqwest::Client::new(), &task, &server.uri()).await;
            let sent: Vec<String> = server
                .received_requests()
                .await
                .expect("recorded requests")
                .iter()
                .map(|r| format!("{} {}", r.method, r.url.path()))
                .collect();
            let (status, _, _, _) = task_state(&f, task.id).await;
            teardown_claim_fixture(&f).await;

            let err = result.expect_err("the claim is gone");
            assert!(err.contains("Lost the claim"), "{case}: {err}");
            assert_eq!(status, "in_progress", "{case}: left to its new owner");
            if case == "session" {
                assert!(
                    !sent.iter().any(|r| r.starts_with("PUT ")),
                    "the session is not completed: {sent:?}"
                );
            } else {
                assert!(sent.is_empty(), "{case}: {sent:?}");
            }
        }
    }

    /// A dispatch pass re-arms the peer's retriable failed push, delivers it
    /// inside an open sync window, and completes a task the subscription's
    /// replication filter excludes without contacting the peer for it.
    #[tokio::test]
    async fn dispatch_delivers_due_pushes_and_completes_filtered_ones() {
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, false).await;
        sqlx::query("UPDATE sync_tasks SET status = 'failed', retry_count = 1 WHERE id = $1")
            .bind(f.task_ids[0])
            .execute(&f.pool)
            .await
            .expect("fail the first push");
        sqlx::query(
            "INSERT INTO peer_repo_subscriptions \
                 (peer_instance_id, repository_id, sync_enabled, replication_mode, \
                  replication_filter) \
             VALUES ($1, $2, true, 'push', $3)",
        )
        .bind(f.peer_id)
        .bind(f.repo_id)
        .bind(serde_json::json!({ "exclude_patterns": ["-1:1\\.0\\.0$"] }))
        .execute(&f.pool)
        .await
        .expect("subscribe with a filter");
        let server = accepting_peer("PUT").await;
        point_peer_at(&f, &server.uri()).await;
        let now = Utc::now().time();
        sqlx::query(
            "UPDATE peer_instances SET sync_window_start = $2, sync_window_end = $3, \
                 sync_window_timezone = '+00:00' WHERE id = $1",
        )
        .bind(f.peer_id)
        .bind(now - chrono::Duration::hours(1))
        .bind(now + chrono::Duration::hours(1))
        .execute(&f.pool)
        .await
        .expect("open window");

        // #6723: a stale re-drive on the filtered task is cleared with it.
        sqlx::query(
            "UPDATE sync_tasks SET redrive_count = 2, \
                 redrive_after = NOW() + INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(f.task_ids[1])
        .execute(&f.pool)
        .await
        .expect("stale re-drive");

        let spawned = dispatch_fixture_peer(&f).await;
        let delivered = task_state(&f, f.task_ids[0]).await;
        let filtered = task_state(&f, f.task_ids[1]).await;
        let filtered_redrive: (i32, bool) = sqlx::query_as(
            "SELECT redrive_count, redrive_after IS NOT NULL FROM sync_tasks WHERE id = $1",
        )
        .bind(f.task_ids[1])
        .fetch_one(&f.pool)
        .await
        .expect("filtered re-drive state");
        let puts = methods_received(&server).await;
        teardown_claim_fixture(&f).await;

        assert_eq!(spawned, 1, "only the unfiltered push is spawned");
        assert_eq!(delivered.0, "completed", "{delivered:?}");
        assert_eq!(filtered.0, "completed", "{filtered:?}");
        assert_eq!(
            filtered_redrive,
            (0, false),
            "the filter skip clears the re-drive"
        );
        assert_eq!(puts, ["PUT"]);
    }

    /// A peer outside its sync window, at its concurrency limit, or not
    /// online gets nothing claimed: its task stays queued.
    #[tokio::test]
    async fn dispatch_leaves_tasks_of_an_ineligible_peer_queued() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let now = Utc::now().time();
        let closed = Some((
            now + chrono::Duration::hours(2),
            now + chrono::Duration::hours(3),
        ));
        // (case, sync window, transfer limit, active transfers, status)
        let cases = [
            ("closed window", closed, None, 0, "online"),
            ("full peer", None, Some(1), 1, "online"),
            ("offline peer", None, None, 0, "offline"),
        ];
        let mut outcomes = Vec::new();
        for (case, window, limit, active, status) in cases {
            sqlx::query(
                "UPDATE peer_instances SET sync_window_start = $2, sync_window_end = $3, \
                     concurrent_transfers_limit = $4, active_transfers = $5, \
                     status = $6::instance_status, backoff_until = NULL WHERE id = $1",
            )
            .bind(f.peer_id)
            .bind(window.map(|w| w.0))
            .bind(window.map(|w| w.1))
            .bind(limit)
            .bind(active)
            .bind(status)
            .execute(&f.pool)
            .await
            .expect(case);
            let spawned = dispatch_fixture_peer(&f).await;
            outcomes.push((case, spawned, task_state(&f, f.task_ids[0]).await.0));
        }
        teardown_claim_fixture(&f).await;

        for (case, spawned, status) in outcomes {
            assert_eq!((spawned, status.as_str()), (0, "pending"), "{case}");
        }
    }

    /// A push whose bytes are missing from storage fails before any request
    /// and is charged as an attempt.
    #[tokio::test]
    async fn push_with_unreadable_bytes_fails_without_contacting_the_peer() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let server = wiremock::MockServer::start().await;
        let task = claim_one(&f).await;
        let result = transfer_with(&f, &reqwest::Client::new(), &task, &server.uri()).await;
        let state = task_state(&f, f.task_ids[0]).await;
        let requests = methods_received(&server).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("storage read must fail");
        assert!(err.starts_with("Storage read error"), "{err}");
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        assert!(requests.is_empty(), "{requests:?}");
    }

    /// #6527: a push of a never-listed package is dated on the source first
    /// and then sent; one the source still refuses is handed back to the
    /// queue without a request and without spending a retry.
    #[tokio::test]
    async fn unlisted_push_is_dated_before_it_goes_out_or_deferred_6527() {
        for refused in [false, true] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let _ = store_fixture_artifact_5627(&f, false).await;
            let claimed = claim_one(&f).await;
            sqlx::query(
                "UPDATE artifacts SET index_pending = true, indexed_at = NULL, \
                     quarantine_status = CASE WHEN $2 THEN 'rejected' END, \
                     quarantine_until = NULL WHERE id = $1",
            )
            .bind(claimed.artifact_id)
            .bind(refused)
            .execute(&f.pool)
            .await
            .expect("unlisted artifact");
            let task = with_row(&claimed, |row| row.artifact_index_pending = true);
            let server = accepting_peer("PUT").await;
            let result = transfer_with(&f, &reqwest::Client::new(), &task, &server.uri()).await;
            let state = task_state(&f, f.task_ids[0]).await;
            let (index_pending, indexed): (bool, bool) = sqlx::query_as(
                "SELECT index_pending, indexed_at IS NOT NULL FROM artifacts WHERE id = $1",
            )
            .bind(claimed.artifact_id)
            .fetch_one(&f.pool)
            .await
            .expect("artifact");
            let requests = methods_received(&server).await;
            teardown_claim_fixture(&f).await;

            assert!(result.is_ok(), "refused={refused}: {result:?}");
            if refused {
                assert_eq!((state.0.as_str(), state.1), ("pending", 0), "{state:?}");
                assert!(requests.is_empty(), "{requests:?}");
                assert!(index_pending && !indexed);
            } else {
                assert_eq!(state.0, "completed", "{state:?}");
                assert_eq!(requests, ["PUT"]);
                assert!(!index_pending && indexed);
            }
        }
    }

    struct OciImage {
        top: String,
        child: String,
        blob: String,
    }

    fn sha256_digest(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    /// Turn the fixture's artifact into an OCI index `v1` with one child
    /// manifest and one layer blob, recorded and stored as a native push
    /// would. `store_blob = false` leaves the layer's bytes out of storage.
    async fn oci_fixture(f: &ClaimFixture, store_blob: bool) -> OciImage {
        let tag = Uuid::new_v4();
        let blob_bytes = format!("layer {tag}").into_bytes();
        let child_bytes = format!("{{\"child\":\"{tag}\"}}").into_bytes();
        let top_bytes = format!("{{\"index\":\"{tag}\"}}").into_bytes();
        let image = OciImage {
            top: sha256_digest(&top_bytes),
            child: sha256_digest(&child_bytes),
            blob: sha256_digest(&blob_bytes),
        };
        let storage_path: String =
            sqlx::query_scalar("SELECT storage_path FROM repositories WHERE id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("repo storage");
        let fs = crate::storage::filesystem::FilesystemStorage::new(&storage_path);
        let mut objects = vec![
            (format!("{OCI_MANIFEST_KEY_PREFIX}{}", image.top), top_bytes),
            (
                format!("{OCI_MANIFEST_KEY_PREFIX}{}", image.child),
                child_bytes,
            ),
        ];
        if store_blob {
            objects.push((format!("{OCI_BLOB_KEY_PREFIX}{}", image.blob), blob_bytes));
        }
        for (key, bytes) in objects {
            crate::storage::StorageBackend::put(&fs, &key, Bytes::from(bytes))
                .await
                .expect("store oci object");
        }
        sqlx::query(
            "UPDATE artifacts SET path = $2, storage_key = $3, checksum_sha256 = $4, \
                 content_type = 'application/vnd.oci.image.index.v1+json' \
             WHERE id = (SELECT artifact_id FROM sync_tasks WHERE id = $1)",
        )
        .bind(f.task_ids[0])
        .bind(format!("v2/img-{tag}/manifests/v1"))
        .bind(format!("{OCI_MANIFEST_KEY_PREFIX}{}", image.top))
        .bind(image.top.trim_start_matches("sha256:"))
        .execute(&f.pool)
        .await
        .expect("manifest artifact");
        // One transaction, as a push records them: between two statements the
        // blob GC of a parallel test prunes the refs of an untagged manifest.
        let mut tx = f.pool.begin().await.expect("begin oci refs");
        for (sql, a, b) in [
            (
                "INSERT INTO manifest_blob_refs (repository_id, manifest_digest, blob_digest, kind) \
                 VALUES ($1, $2, $3, 'layer')",
                &image.child,
                &image.blob,
            ),
            (
                "INSERT INTO oci_manifest_refs (repository_id, parent_digest, child_digest) \
                 VALUES ($1, $2, $3)",
                &image.top,
                &image.child,
            ),
            (
                "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, \
                     manifest_content_type) \
                 VALUES ($1, 'img', $2, $3, 'application/vnd.docker.distribution.manifest.v2+json')",
                &image.child,
                &image.child,
            ),
        ] {
            sqlx::query(sql)
                .bind(f.repo_id)
                .bind(a)
                .bind(b)
                .execute(&mut *tx)
                .await
                .expect("oci refs");
        }
        tx.commit().await.expect("commit oci refs");
        image
    }

    /// #4790: an OCI index goes out blob first, then its child manifest (by
    /// digest, with the media type recorded for it), then the index itself
    /// under its tag.
    #[tokio::test]
    async fn oci_index_is_replicated_blobs_then_children_then_the_index() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let image = oci_fixture(&f, true).await;
        let server = accepting_peer("PUT").await;
        let task = claim_one(&f).await;
        let result = transfer_with(&f, &reqwest::Client::new(), &task, &server.uri()).await;
        let state = task_state(&f, f.task_ids[0]).await;
        let requests = server.received_requests().await.expect("requests");
        teardown_claim_fixture(&f).await;

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(state.0, "completed", "{state:?}");
        let sent: Vec<(String, Option<String>, Option<String>)> = requests
            .iter()
            .map(|r| {
                let header = |name: &str| {
                    r.headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                };
                (
                    r.url
                        .path()
                        .rsplit('/')
                        .nth(1)
                        .unwrap_or_default()
                        .to_string(),
                    header("x-oci-reference"),
                    header("content-type"),
                )
            })
            .collect();
        assert_eq!(
            sent,
            [
                (
                    "blobs".to_string(),
                    None,
                    Some("application/octet-stream".to_string())
                ),
                (
                    "manifests".to_string(),
                    Some(image.child.clone()),
                    Some("application/vnd.docker.distribution.manifest.v2+json".to_string())
                ),
                (
                    "manifests".to_string(),
                    Some("v1".to_string()),
                    Some("application/vnd.oci.image.index.v1+json".to_string())
                ),
            ]
        );
        assert!(
            requests[2]
                .url
                .path()
                .ends_with(image.top.trim_start_matches("sha256:")),
            "{:?}",
            requests[2].url
        );
    }

    /// #6637: a layer is streamed from storage into the replication request,
    /// never read into memory whole. The blob here is 4 MiB, sixteen times
    /// the filesystem backend's 256 KiB read chunk. The peer must receive
    /// every byte. No storage call may return the whole object, and the
    /// largest buffer read must stay at the chunk size. Before, the sender
    /// called `get` (one 4 MiB `Bytes`) and copied it into a `Vec`.
    #[tokio::test]
    async fn oci_blob_is_streamed_to_the_peer_in_bounded_chunks_6637() {
        const BLOB_BYTES: usize = 4 * 1024 * 1024;
        const CHUNK_BYTES: usize = 256 * 1024;
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let image = oci_fixture(&f, true).await;
        let storage_path: String =
            sqlx::query_scalar("SELECT storage_path FROM repositories WHERE id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("repo storage");
        // A large layer under the blob's key (the sender does not re-hash).
        let layer: Vec<u8> = (0..BLOB_BYTES).map(|i| (i % 251) as u8).collect();
        let fs: Arc<dyn crate::storage::StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(&storage_path),
        );
        fs.put(
            &format!("{OCI_BLOB_KEY_PREFIX}{}", image.blob),
            Bytes::from(layer.clone()),
        )
        .await
        .expect("store the large layer");
        let recording = Arc::new(crate::storage::recording::RecordingStorage::new(fs));
        let registry = StorageRegistry::new(
            HashMap::from([(
                "recording".to_string(),
                recording.clone() as Arc<dyn crate::storage::StorageBackend>,
            )]),
            "filesystem".to_string(),
        );
        let server = accepting_peer("PUT").await;
        let claimed = claim_one(&f).await;
        let task = with_row(&claimed, |row| {
            row.repository_storage_backend = "recording".into()
        });
        let result = execute_oci_transfer(
            &f.pool,
            &reqwest::Client::new(),
            &registry,
            &task,
            &server.uri(),
            "peer-key",
            fast_retry_policy(),
        )
        .await;
        let state = task_state(&f, f.task_ids[0]).await;
        let requests = server.received_requests().await.expect("requests");
        teardown_claim_fixture(&f).await;

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(state.0, "completed", "{state:?}");
        let blob_put = requests
            .iter()
            .find(|r| r.url.path().contains("/blobs/"))
            .expect("the layer was sent");
        assert_eq!(blob_put.body.len(), BLOB_BYTES);
        assert!(blob_put.body == layer, "the peer received the layer intact");
        assert_eq!(recording.whole_object_calls(), 0, "no object is read whole");
        assert!(
            recording.largest_buffer() <= CHUNK_BYTES,
            "largest buffer {} for a {BLOB_BYTES}-byte layer",
            recording.largest_buffer()
        );
    }

    /// Filesystem storage whose stream of `fail_key` yields one chunk and
    /// then an error, as a disk or object store failing mid-read does.
    struct FailingStreamStorage {
        inner: crate::storage::filesystem::FilesystemStorage,
        fail_key: String,
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for FailingStreamStorage {
        async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
            self.inner.put(key, content).await
        }
        async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
            self.inner.get(key).await
        }
        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            self.inner.exists(key).await
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            self.inner.delete(key).await
        }
        async fn get_stream(
            &self,
            key: &str,
        ) -> crate::error::Result<BoxStream<'static, crate::error::Result<Bytes>>> {
            if key != self.fail_key {
                return self.inner.get_stream(key).await;
            }
            Ok(Box::pin(futures::stream::iter(vec![
                Ok(Bytes::from_static(b"first chunk")),
                Err(crate::error::AppError::Storage(
                    "disk read failed".to_string(),
                )),
            ])))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: BoxStream<'static, crate::error::Result<Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            self.inner.put_stream(key, stream).await
        }
    }

    /// Run the fixture's OCI task with its repository on `storage`, against
    /// `endpoint`; returns the result and the task's `(status, retries, error)`.
    async fn oci_transfer_on(
        f: &ClaimFixture,
        storage: Arc<dyn crate::storage::StorageBackend>,
        endpoint: &str,
    ) -> (Result<(), String>, (String, i32, String, bool)) {
        let registry = StorageRegistry::new(
            HashMap::from([("double".to_string(), storage)]),
            "filesystem".to_string(),
        );
        let claimed = claim_one(f).await;
        let task = with_row(&claimed, |row| {
            row.repository_storage_backend = "double".into()
        });
        let result = execute_oci_transfer(
            &f.pool,
            &reqwest::Client::new(),
            &registry,
            &task,
            endpoint,
            "peer-key",
            fast_retry_policy(),
        )
        .await;
        (result, task_state(f, f.task_ids[0]).await)
    }

    async fn fixture_storage_path(f: &ClaimFixture) -> String {
        sqlx::query_scalar("SELECT storage_path FROM repositories WHERE id = $1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .expect("repo storage")
    }

    /// #6637 follow-up: a layer whose storage read fails part-way through
    /// the streamed body fails the task as a storage read error for that
    /// digest, charged as one attempt, not as a peer send error.
    #[tokio::test]
    async fn oci_blob_read_failing_mid_stream_is_a_storage_error_6637() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let image = oci_fixture(&f, true).await;
        let storage = Arc::new(FailingStreamStorage {
            inner: crate::storage::filesystem::FilesystemStorage::new(
                &fixture_storage_path(&f).await,
            ),
            fail_key: format!("{OCI_BLOB_KEY_PREFIX}{}", image.blob),
        });
        let server = accepting_peer("PUT").await;
        let (result, state) = oci_transfer_on(&f, storage, &server.uri()).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("a failed read fails the transfer");
        assert!(
            err.starts_with(&format!("Storage read error for {}", image.blob))
                && err.contains("disk read failed"),
            "{err}"
        );
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        assert_eq!(state.2, err);
    }

    /// #6637 follow-up: a streamed body cannot be replayed, so a peer that
    /// redirects the PUT is not followed; the failure names the redirect and
    /// its target instead of reporting an ordinary refusal.
    #[tokio::test]
    async fn oci_push_to_a_redirecting_peer_names_the_redirect_6637() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = oci_fixture(&f, true).await;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(
                wiremock::ResponseTemplate::new(307)
                    .insert_header("location", "https://peer.example.com/api/v1/x"),
            )
            .mount(&server)
            .await;
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(&fixture_storage_path(&f).await),
        );
        let (result, state) = oci_transfer_on(&f, storage, &server.uri()).await;
        let puts = server.received_requests().await.expect("requests").len();
        teardown_claim_fixture(&f).await;

        assert_eq!(
            result.expect_err("a redirect fails the transfer"),
            "Peer endpoint redirects (HTTP 307, Location: https://peer.example.com/api/v1/x); \
             configure the peer's final URL"
        );
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        assert_eq!(puts, 1, "the redirect is not followed");
    }

    /// #6719: a redirect target is stored without credentials or query, and
    /// bounded in length.
    #[test]
    fn redirect_location_is_stored_without_secrets_and_bounded_6719() {
        let request = "http://hub-peer:8080/api/v1/repositories/r/oci/blobs/sha256:a";
        assert_eq!(redirect_location_for_log(request, None), "-");
        assert_eq!(
            redirect_location_for_log(
                request,
                Some("https://user:secret@peer.example.com/api/v1/x?sig=abc&token=t#frag")
            ),
            "https://peer.example.com/api/v1/x"
        );
        assert_eq!(
            redirect_location_for_log(request, Some("/elsewhere?token=t")),
            "http://hub-peer:8080/elsewhere"
        );
        assert_eq!(
            redirect_location_for_log("not a url", Some("/x")),
            "(unparseable)"
        );
        let long = format!("https://peer.example.com/{}", "a".repeat(1000));
        assert_eq!(
            redirect_location_for_log(request, Some(&long))
                .chars()
                .count(),
            MAX_LOGGED_LOCATION_CHARS
        );
    }

    /// #6724: a 301/302/303 from the peer would turn the push into a bodiless
    /// GET, and a target answering that GET with 2xx would count the push as
    /// delivered with nothing uploaded. The replication client follows no
    /// redirect, so both a single-request push and an OCI push fail, name
    /// the redirect, are charged one attempt, and never reach the target.
    /// #6789: also covers 307.
    #[tokio::test]
    async fn push_redirected_with_302_or_303_fails_and_is_not_delivered_6724() {
        use wiremock::matchers::{method, path as url_path};
        use wiremock::{Mock, ResponseTemplate};
        let client = replication_client_builder().build().expect("client");
        for oci in [false, true] {
            for status in [302u16, 303, 307] {
                let Some(f) = setup_claim_fixture(1).await else {
                    return;
                };
                if oci {
                    let _ = oci_fixture(&f, true).await;
                } else {
                    let _ = store_fixture_artifact_5627(&f, false).await;
                }
                let server = wiremock::MockServer::start().await;
                let landing = format!("{}/landing?token=t", server.uri());
                Mock::given(method("PUT"))
                    .respond_with(
                        ResponseTemplate::new(status).insert_header("location", landing.as_str()),
                    )
                    .mount(&server)
                    .await;
                Mock::given(method("GET"))
                    .and(url_path("/landing"))
                    .respond_with(ResponseTemplate::new(200))
                    .expect(0)
                    .mount(&server)
                    .await;
                let task = claim_one(&f).await;
                let result = transfer_with(&f, &client, &task, &server.uri()).await;
                let state = task_state(&f, f.task_ids[0]).await;
                teardown_claim_fixture(&f).await;

                let case = format!("oci={oci} status={status}");
                let err = result.expect_err(&case);
                assert_eq!(
                    err,
                    format!(
                        "Peer endpoint redirects (HTTP {status}, Location: {}/landing); \
                         configure the peer's final URL",
                        server.uri()
                    ),
                    "{case}"
                );
                assert_eq!(
                    (state.0.as_str(), state.1),
                    ("failed", 1),
                    "{case}: not delivered, one attempt: {state:?}"
                );
                server.verify().await;
            }
        }
    }

    /// #6724: a delete answered with a redirect fails the same way instead
    /// of being replayed as a GET.
    #[tokio::test]
    async fn delete_redirected_by_the_peer_names_the_redirect_6724() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let (path, repo_key): (String, String) = sqlx::query_as(
            "SELECT a.path, r.key FROM sync_tasks t \
             JOIN artifacts a ON a.id = t.artifact_id \
             JOIN repositories r ON r.id = a.repository_id WHERE t.id = $1",
        )
        .bind(f.task_ids[0])
        .fetch_one(&f.pool)
        .await
        .expect("fixture artifact");
        // Delivered before the delete was queued, so the delete is not superseded.
        sqlx::query(
            "UPDATE sync_tasks SET status = 'completed', \
                 completed_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(f.task_ids[0])
        .execute(&f.pool)
        .await
        .expect("push done");
        sqlx::query(
            "INSERT INTO sync_tasks (peer_instance_id, task_type, status, \
                 target_repository_id, target_repository_key, target_path) \
             VALUES ($1, 'delete', 'pending', $2, $3, $4)",
        )
        .bind(f.peer_id)
        .bind(f.repo_id)
        .bind(&repo_key)
        .bind(&path)
        .execute(&f.pool)
        .await
        .expect("queued delete");
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .respond_with(wiremock::ResponseTemplate::new(302).insert_header("location", "/gone"))
            .mount(&server)
            .await;
        let client = replication_client_builder().build().expect("client");
        let task = claim_one(&f).await;
        let result = transfer_with(&f, &client, &task, &server.uri()).await;
        let methods = methods_received(&server).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("a redirected delete fails");
        assert!(
            err.starts_with("Peer endpoint redirects (HTTP 302"),
            "{err}"
        );
        assert_eq!(methods, ["DELETE"], "the redirect is not followed");
    }

    /// #6789: a redirect on the chunked-upload init is named, not reported as
    /// a generic init failure, and the landing GET is never followed.
    #[tokio::test]
    async fn chunked_init_redirected_by_the_peer_names_the_redirect_6789() {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, true).await;
        let server = wiremock::MockServer::start().await;
        let landing = format!("{}/landing?token=t", server.uri());
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", landing.as_str()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = replication_client_builder().build().expect("client");
        let task = claim_one(&f).await;
        let result = transfer_with(&f, &client, &task, &server.uri()).await;
        let state = task_state(&f, f.task_ids[0]).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("a redirected chunked init fails");
        assert_eq!(
            err,
            format!(
                "Peer endpoint redirects (HTTP 302, Location: {}/landing); \
                 configure the peer's final URL",
                server.uri()
            )
        );
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        server.verify().await;
    }

    /// #6789: a redirect on a chunked-upload PATCH is named, the session is
    /// cancelled, and the landing GET is never followed.
    #[tokio::test]
    async fn chunked_patch_redirected_by_the_peer_names_the_redirect_6789() {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, true).await;
        let server = wiremock::MockServer::start().await;
        let landing = format!("{}/landing?token=t", server.uri());
        let session_id = Uuid::new_v4();
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({ "session_id": session_id })),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", landing.as_str()))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = replication_client_builder().build().expect("client");
        let task = claim_one(&f).await;
        let result = transfer_with(&f, &client, &task, &server.uri()).await;
        let state = task_state(&f, f.task_ids[0]).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("a redirected chunked PATCH fails");
        assert_eq!(
            err,
            format!(
                "Peer endpoint redirects (HTTP 302, Location: {}/landing); \
                 configure the peer's final URL",
                server.uri()
            )
        );
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        server.verify().await;
    }

    /// #6789: a redirect on the chunked session-complete PUT is named, the
    /// session is cancelled, and the landing GET is never followed.
    #[tokio::test]
    async fn chunked_complete_redirected_by_the_peer_names_the_redirect_6789() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, ResponseTemplate};
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, true).await;
        let server = wiremock::MockServer::start().await;
        let landing = format!("{}/landing?token=t", server.uri());
        let session_id = Uuid::new_v4();
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({ "session_id": session_id })),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path_regex(r"^/api/v1/uploads/[^/]+/complete$"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", landing.as_str()))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = replication_client_builder().build().expect("client");
        let task = claim_one(&f).await;
        let result = transfer_with(&f, &client, &task, &server.uri()).await;
        let state = task_state(&f, f.task_ids[0]).await;
        teardown_claim_fixture(&f).await;

        let err = result.expect_err("a redirected chunked complete fails");
        assert_eq!(
            err,
            format!(
                "Peer endpoint redirects (HTTP 307, Location: {}/landing); \
                 configure the peer's final URL",
                server.uri()
            )
        );
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        server.verify().await;
    }

    /// #6637 follow-up: the storage read error wins over whatever the peer
    /// answered, so a peer that rejects a body cut short by a failing read
    /// is not blamed for it.
    #[test]
    fn oci_storage_read_error_is_reported_only_when_the_read_failed_6637() {
        let item = OciTransferItem {
            is_manifest: false,
            digest: "sha256:abc".into(),
            storage_key: "oci-blobs/sha256:abc".into(),
            content_type: String::new(),
        };
        let slot = std::sync::Mutex::new(None);
        assert_eq!(oci_storage_read_error(&item, &slot), None);
        *slot.lock().unwrap() = Some("disk read failed".to_string());
        assert_eq!(
            oci_storage_read_error(&item, &slot).as_deref(),
            Some("Storage read error for sha256:abc (oci-blobs/sha256:abc): disk read failed")
        );
    }

    /// #4790 failure paths: a refused blob, a blob missing from storage, and
    /// an unreachable peer each fail the task; only the unreachable one is
    /// not charged as an attempt (#6134).
    #[tokio::test]
    async fn oci_transfer_failures_fail_the_task() {
        for (case, store_blob, answer) in [
            ("refused blob", true, Some(500)),
            ("missing blob", false, Some(201)),
            ("unreachable", true, None),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let _ = oci_fixture(&f, store_blob).await;
            let server = wiremock::MockServer::start().await;
            let endpoint = match answer {
                Some(status) => {
                    wiremock::Mock::given(wiremock::matchers::method("PUT"))
                        .respond_with(wiremock::ResponseTemplate::new(status))
                        .mount(&server)
                        .await;
                    server.uri()
                }
                None => refusing_endpoint_6134(),
            };
            let task = claim_one(&f).await;
            let err = transfer_with(&f, &reqwest::Client::new(), &task, &endpoint)
                .await
                .expect_err(case);
            let state = task_state(&f, f.task_ids[0]).await;
            teardown_claim_fixture(&f).await;

            let (prefix, retries) = match case {
                "refused blob" => ("Remote peer returned 500", 1),
                "missing blob" => ("Storage read error for sha256:", 1),
                _ => ("HTTP request failed", 0),
            };
            assert!(err.starts_with(prefix), "{case}: {err}");
            assert_eq!(
                (state.0.as_str(), state.1),
                ("failed", retries),
                "{case}: {state:?}"
            );
        }
    }

    /// GHSA-pj79-h47g-hfv9: a peer that refuses a manifest for its size fails
    /// that image for good and is not backed off. Another refusal of the same
    /// request still counts against the peer.
    #[tokio::test]
    async fn an_oversized_manifest_fails_the_image_and_not_the_peer() {
        let too_large = r#"{"errors":[{"code":"MANIFEST_INVALID","message":"manifest exceeds the maximum size of 4194304 bytes"}]}"#;
        for (status, body, peer_failures) in [(413, too_large, 0), (503, "unavailable", 1)] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let _ = oci_fixture(&f, true).await;
            let server = wiremock::MockServer::start().await;
            for (route, answer) in [
                ("/blobs/", wiremock::ResponseTemplate::new(201)),
                (
                    "/manifests/",
                    wiremock::ResponseTemplate::new(status).set_body_string(body),
                ),
            ] {
                wiremock::Mock::given(wiremock::matchers::path_regex(route))
                    .respond_with(answer)
                    .mount(&server)
                    .await;
            }
            let task = claim_one(&f).await;
            let result = transfer_with(&f, &reqwest::Client::new(), &task, &server.uri()).await;
            let state = task_state(&f, f.task_ids[0]).await;
            let peer: (i32, bool) = sqlx::query_as(
                "SELECT consecutive_failures, backoff_until IS NOT NULL \
                 FROM peer_instances WHERE id = $1",
            )
            .bind(f.peer_id)
            .fetch_one(&f.pool)
            .await
            .expect("peer state");
            teardown_claim_fixture(&f).await;

            assert!(result.is_err(), "{status}");
            assert_eq!(state.0, "failed", "{status}: {state:?}");
            // The retry budget is spent at once for the image's own failure
            // only, so nothing sends it again.
            assert_eq!(
                state.1 >= task.max_retries,
                peer_failures == 0,
                "{status}: {state:?}"
            );
            assert_eq!(peer, (peer_failures, peer_failures > 0), "{status}");
        }
    }

    /// An OCI task whose path does not parse, or whose storage backend does
    /// not resolve, fails before any request. The second failure finds the
    /// claim already released by the first and leaves the task alone.
    #[tokio::test]
    async fn oci_transfer_rejects_unparseable_paths_and_unknown_storage() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let _ = oci_fixture(&f, true).await;
        let claimed = claim_one(&f).await;
        let unparseable = with_row(&claimed, |row| row.artifact_path = "v2//manifests/".into());
        let no_storage = with_row(&claimed, |row| {
            row.repository_storage_backend = "no-such-backend".into()
        });
        let registry = fs_registry();
        let client = reqwest::Client::new();
        let mut errors = Vec::new();
        for task in [&unparseable, &no_storage] {
            errors.push(
                execute_oci_transfer(
                    &f.pool,
                    &client,
                    &registry,
                    task,
                    "http://peer.invalid",
                    "peer-key",
                    fast_retry_policy(),
                )
                .await
                .expect_err("must fail"),
            );
        }
        let state = task_state(&f, f.task_ids[0]).await;
        teardown_claim_fixture(&f).await;

        assert!(errors[0].contains("unparseable path"), "{errors:?}");
        assert!(errors[1].contains("no-such-backend"), "{errors:?}");
        assert_eq!((state.0.as_str(), state.1), ("failed", 1), "{state:?}");
        assert!(state.2.contains("unparseable path"), "{state:?}");
    }

    /// An upload-session peer whose init, chunk and complete routes answer
    /// as given.
    async fn session_peer(
        init: wiremock::ResponseTemplate,
        chunk: wiremock::ResponseTemplate,
        complete: wiremock::ResponseTemplate,
    ) -> wiremock::MockServer {
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::Mock;
        let server = wiremock::MockServer::start().await;
        for (verb, route, answer) in [
            ("POST", None, init),
            ("PATCH", Some(r"^/api/v1/uploads/[^/]+$"), chunk),
            ("PUT", Some(r"^/api/v1/uploads/[^/]+/complete$"), complete),
            ("DELETE", None, wiremock::ResponseTemplate::new(204)),
        ] {
            match route {
                Some(route) => Mock::given(method(verb)).and(path_regex(route)),
                None if verb == "POST" => Mock::given(method(verb)).and(path("/api/v1/uploads")),
                None => Mock::given(method(verb)),
            }
            .respond_with(answer)
            .mount(&server)
            .await;
        }
        server
    }

    /// Chunked transfer failures at each step: what the task records, and
    /// whether the worker cancelled the peer's upload session. Timeouts are
    /// `Peer` failures (an attempt); a refused connection is not (#6134).
    #[tokio::test]
    async fn chunked_transfer_failures_record_the_step_and_cancel_the_session() {
        use wiremock::ResponseTemplate;
        let session = || {
            ResponseTemplate::new(201)
                .set_body_json(serde_json::json!({ "session_id": Uuid::new_v4() }))
        };
        let ok = || ResponseTemplate::new(200);
        let stall = || ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30));
        struct Case {
            name: &'static str,
            peer: Option<(ResponseTemplate, ResponseTemplate, ResponseTemplate)>,
            drop_bytes: bool,
            error: &'static str,
            retries: i32,
            cancelled: bool,
        }
        let cases = [
            Case {
                name: "init refused",
                peer: Some((
                    ResponseTemplate::new(503).set_body_string("busy"),
                    ok(),
                    ok(),
                )),
                drop_bytes: false,
                error: "Chunked upload init returned 503",
                retries: 1,
                cancelled: false,
            },
            Case {
                name: "init not json",
                peer: Some((
                    ResponseTemplate::new(201).set_body_string("nope"),
                    ok(),
                    ok(),
                )),
                drop_bytes: false,
                error: "Failed to parse upload session response",
                retries: 1,
                cancelled: false,
            },
            Case {
                name: "init without session",
                peer: Some((
                    ResponseTemplate::new(201).set_body_json(serde_json::json!({})),
                    ok(),
                    ok(),
                )),
                drop_bytes: false,
                error: "Missing session_id",
                retries: 1,
                cancelled: false,
            },
            Case {
                name: "init unreachable",
                peer: None,
                drop_bytes: false,
                error: "Failed to init chunked upload",
                retries: 0,
                cancelled: false,
            },
            Case {
                name: "chunk unreadable",
                peer: Some((session(), ok(), ok())),
                drop_bytes: true,
                error: "Failed to read chunk 0",
                retries: 1,
                cancelled: true,
            },
            Case {
                name: "chunk refused",
                peer: Some((session(), ResponseTemplate::new(500), ok())),
                drop_bytes: false,
                error: "Chunk 0 upload returned 500",
                retries: 1,
                cancelled: true,
            },
            Case {
                name: "chunk timed out",
                peer: Some((session(), stall(), ok())),
                drop_bytes: false,
                error: "Chunk 0 upload failed",
                retries: 1,
                cancelled: true,
            },
            Case {
                name: "complete refused",
                peer: Some((
                    session(),
                    ok(),
                    ResponseTemplate::new(500).set_body_string("boom"),
                )),
                drop_bytes: false,
                error: "Chunked upload session complete returned 500",
                retries: 1,
                cancelled: true,
            },
            Case {
                name: "complete timed out",
                peer: Some((session(), ok(), stall())),
                drop_bytes: false,
                error: "Chunked upload session complete failed",
                retries: 1,
                cancelled: true,
            },
        ];
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        for case in cases {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            let _ = store_fixture_artifact_5627(&f, true).await;
            let task = claim_one(&f).await;
            if case.drop_bytes {
                let storage = storage_for_task(&fs_registry(), &task).expect("storage");
                storage.delete(&task.storage_key).await.expect("drop bytes");
            }
            let server = match case.peer {
                Some((init, chunk, complete)) => Some(session_peer(init, chunk, complete).await),
                None => None,
            };
            let endpoint = server
                .as_ref()
                .map_or_else(refusing_endpoint_6134, wiremock::MockServer::uri);
            let result = transfer_with(&f, &client, &task, &endpoint).await;
            let state = task_state(&f, f.task_ids[0]).await;
            let methods = match &server {
                Some(server) => methods_received(server).await,
                None => Vec::new(),
            };
            teardown_claim_fixture(&f).await;

            let err = result.expect_err(case.name);
            assert!(err.starts_with(case.error), "{}: {err}", case.name);
            assert_eq!(
                (state.0.as_str(), state.1),
                ("failed", case.retries),
                "{}: {state:?}",
                case.name
            );
            assert_eq!(
                methods.iter().any(|m| m == "DELETE"),
                case.cancelled,
                "{}: {methods:?}",
                case.name
            );
        }
    }

    /// A delete the peer refuses is charged as an attempt; one that cannot
    /// reach the peer is not (#6134).
    #[tokio::test]
    async fn delete_failures_fail_the_task() {
        for (case, answer, retries, unreachable) in [
            ("refused", Some(500), 1, false),
            ("unreachable", None, 0, true),
        ] {
            let Some(f) = setup_claim_fixture(1).await else {
                return;
            };
            sqlx::query("UPDATE sync_tasks SET task_type = 'delete' WHERE id = $1")
                .bind(f.task_ids[0])
                .execute(&f.pool)
                .await
                .expect("delete task");
            let server = wiremock::MockServer::start().await;
            let endpoint = match answer {
                Some(status) => {
                    wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                        .respond_with(
                            wiremock::ResponseTemplate::new(status).set_body_string("nope"),
                        )
                        .mount(&server)
                        .await;
                    server.uri()
                }
                None => refusing_endpoint_6134(),
            };
            let task = claim_one(&f).await;
            let err = transfer_with(&f, &reqwest::Client::new(), &task, &endpoint)
                .await
                .expect_err(case);
            let state = task_state(&f, f.task_ids[0]).await;
            teardown_claim_fixture(&f).await;

            let expected = match answer {
                Some(_) => "Remote peer returned 500 Internal Server Error for delete: nope",
                None => "HTTP delete request failed",
            };
            assert!(err.starts_with(expected), "{case}: {err}");
            assert_eq!(
                (state.0.as_str(), state.1, state.3),
                ("failed", retries, unreachable),
                "{case}: {state:?}"
            );
        }
    }

    /// A heartbeat probe that succeeds brings the peer online and resets
    /// its failure count; a refused or unanswered probe adds one failure.
    #[tokio::test]
    async fn heartbeat_probe_records_the_outcome_per_peer() {
        for (case, answer, expected) in [
            ("answered", Some(200), ("online", 0)),
            ("refused", Some(503), ("offline", 3)),
            ("unreachable", None, ("offline", 3)),
        ] {
            let Some((pool, peer_id)) = demotion_peer("offline").await else {
                return;
            };
            sqlx::query("UPDATE peer_instances SET consecutive_failures = 2 WHERE id = $1")
                .bind(peer_id)
                .execute(&pool)
                .await
                .expect("failures");
            let server = wiremock::MockServer::start().await;
            let endpoint = match answer {
                Some(status) => {
                    wiremock::Mock::given(wiremock::matchers::method("GET"))
                        .and(wiremock::matchers::path("/api/v1/peers"))
                        .and(wiremock::matchers::header(
                            "authorization",
                            "Bearer probe-key",
                        ))
                        .respond_with(wiremock::ResponseTemplate::new(status))
                        .expect(1)
                        .mount(&server)
                        .await;
                    format!("{}/", server.uri())
                }
                None => refusing_endpoint_6134(),
            };
            let peer = PeerHeartbeatRow {
                id: peer_id,
                name: format!("probe-{case}"),
                endpoint_url: endpoint,
                api_key: "probe-key".to_string(),
            };
            probe_and_record_peer(
                &pool,
                &reqwest::Client::new(),
                &peer,
                Duration::from_secs(5),
            )
            .await;
            let (status, failures) = peer_state(&pool, peer_id).await;
            drop_peer(&pool, peer_id).await;

            assert_eq!((status.as_str(), failures), expected, "{case}");
            server.verify().await;
        }
    }

    /// A task goes to the peer it was queued for, a push as well as a delete.
    /// Another connected peer that reported chunks of the artifact is no
    /// destination for it: a delete sent there is answered 404, which counts
    /// as delivered, and the task's own peer keeps the artifact.
    #[tokio::test]
    async fn a_task_is_sent_to_its_own_peer_not_to_one_that_reported_chunks() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(f) = setup_claim_fixture(2).await else {
            return;
        };
        let _ = store_fixture_artifact_5627(&f, false).await;
        sqlx::query("UPDATE sync_tasks SET task_type = 'delete' WHERE id = $1")
            .bind(f.task_ids[1])
            .execute(&f.pool)
            .await
            .expect("make the second task a delete");

        let own = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&own)
            .await;
        point_peer_at(&f, &own.uri()).await;
        let other = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&other)
            .await;
        let other_peer = tdh::register_test_peer(&f.pool, "chunk-holder", "t").await;
        sqlx::query("UPDATE peer_instances SET status = 'online', endpoint_url = $2 WHERE id = $1")
            .bind(other_peer)
            .bind(other.uri())
            .execute(&f.pool)
            .await
            .expect("other peer online");

        // This instance's own row, which another test may already have made.
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM peer_instances WHERE is_local = true LIMIT 1")
                .fetch_optional(&f.pool)
                .await
                .expect("local peer");
        let created = match existing {
            Some(_) => None,
            None => {
                let id = tdh::register_test_peer(&f.pool, "chunk-local", "t").await;
                sqlx::query("UPDATE peer_instances SET is_local = true WHERE id = $1")
                    .bind(id)
                    .execute(&f.pool)
                    .await
                    .expect("mark local");
                Some(id)
            }
        };
        let local = existing.or(created).expect("a local peer");
        sqlx::query(
            "INSERT INTO peer_connections (source_peer_id, target_peer_id, status, latency_ms, \
                 bandwidth_estimate_bps) VALUES ($1, $2, 'active', 10, 1000000)",
        )
        .bind(local)
        .bind(other_peer)
        .execute(&f.pool)
        .await
        .expect("connection");
        sqlx::query(
            "INSERT INTO chunk_availability (peer_instance_id, artifact_id, chunk_bitmap, \
                 total_chunks, available_chunks) \
             SELECT $1, artifact_id, '\\x01'::BYTEA, 1, 1 FROM sync_tasks WHERE id = ANY($2)",
        )
        .bind(other_peer)
        .bind(&f.task_ids)
        .execute(&f.pool)
        .await
        .expect("chunk reports");

        let spawned = dispatch_fixture_peer(&f).await;
        let mut at_own = methods_received(&own).await;
        at_own.sort();
        let at_other = methods_received(&other).await;
        for id in [Some(other_peer), created].into_iter().flatten() {
            sqlx::query("DELETE FROM peer_instances WHERE id = $1")
                .bind(id)
                .execute(&f.pool)
                .await
                .expect("drop peer");
        }
        teardown_claim_fixture(&f).await;

        assert_eq!(spawned, 2, "both tasks were claimed");
        assert_eq!(at_own, ["DELETE", "PUT"], "the task's peer gets both");
        assert!(at_other.is_empty(), "{at_other:?}");
    }

    /// A finalizer whose claim token no longer matches leaves the task to
    /// the current owner, for success and failure alike.
    #[tokio::test]
    async fn finalizers_with_a_lost_claim_leave_the_task_alone() {
        let Some(f) = setup_claim_fixture(1).await else {
            return;
        };
        let claimed = claim_one(&f).await;
        let stale = Claimed::from_claim_row(
            (*claimed).clone(),
            Uuid::new_v4(),
            "stale-worker".to_string(),
            claimed.claim_expires_at(),
        );
        handle_transfer_success(&f.pool, &stale, 3).await;
        handle_transfer_failure(&f.pool, &stale, "stale", fast_retry_policy()).await;
        let state = task_state(&f, f.task_ids[0]).await;
        teardown_claim_fixture(&f).await;

        assert_eq!((state.0.as_str(), state.1), ("in_progress", 0), "{state:?}");
    }

    /// A pool that never connects: every query fails after a short wait.
    fn unreachable_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(300))
            .connect_lazy(&format!(
                "postgres://ak@{}/ak",
                &refusing_endpoint_6134()[7..]
            ))
            .expect("lazy pool")
    }

    /// Database errors in the finalizers and the pending-push dating are
    /// logged and swallowed; the transfer path decides what happens next.
    #[tokio::test]
    async fn finalizers_survive_database_errors() {
        let db = unreachable_pool();
        let mut row = test_task("filesystem");
        row.artifact_index_pending = true;
        let task = Claimed::from_claim_row(row, Uuid::new_v4(), "w".to_string(), Utc::now());
        handle_transfer_success(&db, &task, 1).await;
        handle_transfer_failure(&db, &task, "boom", fast_retry_policy()).await;
        defer_pending_push(&db, &task).await;
        assert_eq!(date_pending_for_push(&db, &task).await, None);
        let err = execute_transfer(
            &db,
            &reqwest::Client::new(),
            &reqwest::Client::new(),
            fs_registry(),
            &with_row(&task, |row| row.artifact_index_pending = false),
            "http://peer.invalid",
            "k",
            fast_retry_policy(),
        )
        .await
        .expect_err("no database");
        assert!(
            err.starts_with("Failed to increment active_transfers"),
            "{err}"
        );
    }

    /// The legacy protobuf repairs give up (and the transfer runs unchanged)
    /// when the row cannot be rebuilt: no label map, no storage backend, no
    /// database, or commit bytes that cannot be read.
    #[tokio::test]
    async fn legacy_protobuf_repairs_give_up_when_the_row_cannot_be_rebuilt() {
        let db = unreachable_pool();
        let label_row = |backend: &str, metadata: serde_json::Value| TaskRow {
            artifact_metadata_format: Some("protobuf".to_string()),
            artifact_path: "buf/mod/_labels".to_string(),
            artifact_size: 0,
            artifact_metadata: Some(metadata),
            ..test_task(backend)
        };
        let failing = registry_with("failing", Arc::new(FailingReadBackend));
        let labels = serde_json::json!({ "labels": { "main": "abc" } });
        for (case, task) in [
            (
                "no label map",
                label_row("failing", serde_json::json!({ "x": 1 })),
            ),
            ("no backend", label_row("missing", labels.clone())),
            ("no database", label_row("failing", labels)),
        ] {
            assert!(is_legacy_protobuf_label_index(&task), "{case}");
            assert!(
                repair_legacy_protobuf_label_index(&db, &failing, &task)
                    .await
                    .is_none(),
                "{case}"
            );
        }
        let commit = TaskRow {
            artifact_metadata_format: Some("protobuf".to_string()),
            artifact_path: "buf/mod/commits/abc".to_string(),
            artifact_version: Some("abc".to_string()),
            checksum_sha256: "abc".to_string(),
            ..test_task("failing")
        };
        assert!(is_legacy_protobuf_commit_checksum(&commit));
        assert_eq!(
            repair_legacy_protobuf_commit_checksum(&db, &failing, &commit).await,
            None
        );
    }

    #[test]
    fn replication_filter_edge_cases() {
        let id = "pkg:1.0.0";
        for (filter, expected) in [
            (serde_json::json!({ "include_patterns": [42] }), false),
            (serde_json::json!({ "exclude_patterns": ["(", 7] }), true),
            (serde_json::json!({ "exclude_patterns": ["^pkg:"] }), false),
            (serde_json::json!({ "include_patterns": [] }), true),
        ] {
            assert_eq!(
                matches_replication_filter(id, Some(&filter)),
                expected,
                "{filter}"
            );
        }
    }

    #[test]
    fn malformed_fixed_offsets_fall_back_to_utc() {
        for tz in ["+01:02:03", "+123", "-12345", "GMT", "+aa:bb"] {
            assert_eq!(parse_utc_offset_secs(tz), 0, "{tz}");
        }
    }
}
