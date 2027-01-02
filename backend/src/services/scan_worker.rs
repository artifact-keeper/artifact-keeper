//! Drains [`crate::services::scan_queue`], so no request waits on grype.
//!
//! Runs only with `SCAN_QUEUE_ENABLED`. `SCAN_WORKER_ENABLED` is opt-out, so a
//! single node drains its own queue and a fleet turns it off on the API pods.
//!
//! Jobs run under a heartbeaten claim, so a pod dying mid-scan releases its work
//! to the recovery sweep instead of orphaning it.

use chrono::Utc;
use futures::TryFutureExt;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::api::SharedState;
use crate::services::cluster_work::{spawn_row_claim_renewal, Claimed, WorkerIdentity};
use crate::services::scan_queue::{
    ScanJob, ScanJobKind, ScanQueue, CLAIM_TTL_SECS, RENEW_CLAIM_SQL,
};

/// Poll floor. 1s, not the webhook processor's 30s: a parked fail-closed client
/// feels this. An enqueue in this process wakes us sooner.
const DEFAULT_TICK: Duration = Duration::from_millis(1000);

/// Unset `SCAN_WORKER_CONCURRENCY` keeps the pre-1.12.2 default of 4.
const DEFAULT_WORKER_CONCURRENCY: usize = 4;

/// Jobs in flight per pod: `SCAN_WORKER_CONCURRENCY` when set, otherwise the
/// default of 4 capped at the extraction semaphore's size
/// (`MAX_CONCURRENT_SCAN_EXTRACTIONS`), so a worker does not claim more jobs
/// than it can extract at once (#6033). Capped, not equal: a pod that raised the
/// permits for in-process scans must not also get more queued jobs by default,
/// a memory jump in a patch release. A claimed job waiting on an extraction
/// permit holds its lease and shows as `running`.
fn resolve_concurrency(configured: Option<usize>, extraction_permits: usize) -> usize {
    configured
        .unwrap_or_else(|| DEFAULT_WORKER_CONCURRENCY.min(extraction_permits))
        .max(1)
}

/// Ceiling for one queued scan: well above the inline budgets it replaces, since
/// nobody holds a socket, but bounded so a wedged grype releases its permit.
const DEFAULT_JOB_BUDGET: Duration = Duration::from_secs(600);

/// Time after [`DEFAULT_JOB_BUDGET`] for a job to record what its scanners
/// did (#5942). Each scanner stops at the budget's deadline
/// ([`crate::services::scan_queue::within_job_deadline`]) and its row is
/// recorded `failed`; this is the backstop past which the whole job is dropped,
/// as it was at the budget itself before.
const JOB_FINALIZE_GRACE: Duration = Duration::from_secs(60);

// A backstop for recording, not a second budget for scanners.
const _: () = assert!(JOB_FINALIZE_GRACE.as_secs() * 5 < DEFAULT_JOB_BUDGET.as_secs());

/// Backoff before a failed job becomes due again.
const RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// Longer than [`RETRY_BACKOFF`]: the usual cause is a pod that died running
/// this job, so re-claiming instantly risks killing the next one too.
const RECOVERY_BACKOFF: Duration = Duration::from_secs(120);

/// Housekeeping cadence. Wall-clock, NOT loop iterations: enqueues wake the loop,
/// so a tick counter ran these dozens of times a second under a burst.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// How long a terminal job is kept for an operator to read `last_error` off.
const FAILED_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Why a job produced no verdict. Terminal must not return to the queue.
enum JobFailure {
    /// Worth retrying: object not cached yet, storage blip, DB blip.
    Retryable(String),
    /// Will never succeed for this job. Consumes all remaining attempts.
    Terminal(String),
    /// The scanner engine was unreachable or not ready (#5994). Retried on a
    /// longer, growing backoff, since the engine may take minutes to return.
    EngineUnavailable(String),
}

/// First backoff after the scanner engine was unavailable (#5994), doubling
/// with each attempt and capped at [`ENGINE_RETRY_BACKOFF_MAX`].
const ENGINE_RETRY_BACKOFF: Duration = Duration::from_secs(60);
const ENGINE_RETRY_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

/// Backoff before the next try of a job whose engine was unavailable, given
/// the attempts already charged.
fn engine_retry_backoff(attempts: i32) -> Duration {
    let doublings = u32::try_from(attempts.clamp(0, 16)).unwrap_or(0);
    ENGINE_RETRY_BACKOFF
        .saturating_mul(1u32 << doublings)
        .min(ENGINE_RETRY_BACKOFF_MAX)
}

/// Start the worker when the queue is on and `SCAN_WORKER_ENABLED` is not off,
/// until `shutdown`.
pub fn spawn_scan_worker(state: SharedState, shutdown: CancellationToken) {
    if !state.config.scan_queue_enabled {
        return;
    }
    spawn_queue_gauges(ScanQueue::new(state.db.clone()), shutdown.clone());
    if !state.config.scan_worker_enabled {
        tracing::info!(
            "Scan worker disabled (SCAN_WORKER_ENABLED=false); this instance serves requests \
             only and queued scans are drained by a worker deployment"
        );
        return;
    }
    if state.scanner_service.is_none() {
        tracing::warn!(
            "Scan worker enabled but no scanner service is configured; queued scans will not \
             drain on this instance"
        );
        return;
    }

    let concurrency = resolve_concurrency(
        state.config.scan_worker_concurrency,
        crate::services::scanner_service::max_concurrent_scan_extractions(),
    );
    // #6032: how long a fail-open proxy scan waits before it competes with
    // hosted scans on age alone. Read once, like the extraction limit.
    let backfill_aging = crate::services::scan_queue::backfill_aging();
    let queue = ScanQueue::new(state.db.clone()).with_backfill_aging(backfill_aging);
    let permits = Arc::new(Semaphore::new(concurrency));
    // #5947: rescans take at most half the slots (one on a single-slot
    // worker), so on two or more slots a hosted or waiting job always finds
    // one free. A single-slot worker can be busy with a rescan.
    let rescan_permits = Arc::new(Semaphore::new(rescan_slots(concurrency)));
    let identity = WorkerIdentity::for_process().as_str().to_string();

    tracing::info!(
        concurrency,
        backfill_aging_secs = backfill_aging.as_secs(),
        worker = %identity,
        "Scan worker started (SCAN_WORKER_ENABLED)"
    );

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DEFAULT_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Start due, so a pod that comes up after a crash recovers the dead
        // pod's claims on its first pass instead of 30s in.
        let mut next_sweep = tokio::time::Instant::now();
        let mut next_rescan = tokio::time::Instant::now();
        let rescan_tick_running = Arc::new(std::sync::atomic::AtomicBool::new(false));

        loop {
            // The tick is a floor: a same-process enqueue wakes us immediately.
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("Scan worker shutting down");
                    return;
                }
                _ = ticker.tick() => {}
                _ = crate::services::scan_queue::enqueue_signal().notified() => {}
            }

            let now = tokio::time::Instant::now();
            if now >= next_sweep {
                next_sweep = now + SWEEP_INTERVAL;

                // Return work abandoned by a dead replica. Safe from every pod.
                match queue
                    .recover_expired_claims(RECOVERY_BACKOFF.as_secs_f64())
                    .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::warn!(
                        jobs = n,
                        "recovered scan jobs whose claim lapsed; a worker vanished mid-scan"
                    ),
                    Err(e) => tracing::warn!(error = %e, "scan-job claim recovery failed"),
                }

                // #6300: how far behind the re-grades after a DB update are,
                // against the grace window they have to finish in.
                match queue.oldest_pending_regrade_secs().await {
                    Ok(secs) => {
                        crate::services::metrics_service::record_proxy_scan_regrade_backlog_oldest(
                            "queue", secs,
                        );
                        let windows = crate::services::proxy_scan_service::db_grace_windows();
                        let window = windows.serving.max(windows.fail_closed).num_seconds() as f64;
                        static LAST_WARN: std::sync::Mutex<Option<tokio::time::Instant>> =
                            std::sync::Mutex::new(None);
                        let behind = window > 0.0 && secs > window / 2.0;
                        let due = behind
                            && LAST_WARN.lock().is_ok_and(|mut last| {
                                let due =
                                    last.is_none_or(|at| at.elapsed() > Duration::from_secs(300));
                                if due {
                                    *last = Some(tokio::time::Instant::now());
                                }
                                due
                            });
                        if due {
                            tracing::warn!(
                                oldest_secs = secs,
                                window_secs = window,
                                "proxy re-grades after a vulnerability-DB update are not keeping \
                                 up with the grace window; add scan workers (#6300)"
                            );
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "failed to read the re-grade backlog"),
                }

                // This pod's own slot occupancy, next to the cluster-wide
                // consumers ([`publish_queue_gauges`]). Together they answer
                // "is the queue backed up because nothing is consuming it, or
                // because everything is consuming it flat out", which have
                // opposite remedies.
                crate::services::metrics_service::record_scan_worker_slots(
                    (concurrency - permits.available_permits()) as f64,
                    concurrency as f64,
                );

                // API pods without grype compare stored verdicts against the
                // versions of the live workers, so this is the heartbeat too.
                if let Some(scanner) = state.scanner_service.as_deref() {
                    if let Some(version) = scanner.local_cve_scanner_version().await {
                        if let Err(e) =
                            crate::services::scanner_service::publish_cve_scanner_version(
                                &state.db, &identity, &version,
                            )
                            .await
                        {
                            tracing::warn!(error = %e, "failed to publish the CVE scanner version");
                        }
                    }
                }

                // Terminal rows are read by operators, not by code, so nothing
                // else would ever remove them.
                match queue.purge_failed(FAILED_RETENTION.as_secs_f64()).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(jobs = n, "purged terminal scan jobs past retention"),
                    Err(e) => tracing::warn!(error = %e, "scan-job retention purge failed"),
                }
            }

            // Its own task: the selection and the `grype db status` probe
            // must never hold up claiming a job a client is waiting on.
            if state.config.scan_rescan_max_per_day > 0
                && now >= next_rescan
                && !rescan_tick_running.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                next_rescan = now + crate::services::scan_rescan::RESCAN_TICK;
                let state = state.clone();
                // Cleared on drop, so a panicking tick cannot wedge the flag.
                let running = TickRunning(Arc::clone(&rescan_tick_running));
                tokio::spawn(async move {
                    let _running = running;
                    rescan_tick(&state).await;
                });
            }

            // A claimed job is invisible to other replicas, so over-claiming
            // parks work here while an idle pod polls an empty queue.
            let available = permits.available_permits();
            if available == 0 {
                continue;
            }

            // No more rescans than free rescan slots: the rest stay pending
            // rather than being claimed only to be handed back (which also
            // skews their wait).
            let free_rescan_slots = rescan_permits.available_permits() as i64;
            let claimed = match queue
                .claim_filtered(
                    available as i64,
                    &identity,
                    CLAIM_TTL_SECS,
                    free_rescan_slots,
                )
                .await
            {
                Ok(jobs) => jobs,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to claim scan jobs");
                    continue;
                }
            };

            for job in claimed {
                // Time this job actually spent waiting, measured at the moment
                // it stopped waiting. Recorded before the permit check so a
                // job released back for saturation still reports the wait it
                // really incurred.
                // A rescan beyond the free rescan slots (more claimed in one
                // batch than are free) goes straight back, before its wait is
                // recorded: it has not stopped waiting.
                let rescan_permit = if job.in_rescan_band() {
                    match Arc::clone(&rescan_permits).try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => {
                            let _ = queue.release(job.id, job.claim_token()).await;
                            continue;
                        }
                    }
                } else {
                    None
                };
                let waited = (Utc::now() - job.created_at).num_milliseconds();
                crate::services::metrics_service::record_scan_queue_wait(
                    &job.kind,
                    crate::services::scan_queue::priority_band(&job.kind, job.priority),
                    waited as f64 / 1000.0,
                );
                let permit = match Arc::clone(&permits).try_acquire_owned() {
                    Ok(p) => p,
                    // `release`, not `fail`: saturation is about this pod, not the job.
                    Err(_) => {
                        let _ = queue.release(job.id, job.claim_token()).await;
                        continue;
                    }
                };
                let state = state.clone();
                let queue = queue.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _rescan_permit = rescan_permit;
                    run_claimed_job(state, queue, job).await;
                });
            }
        }
    });
}

/// `state` with the worker's own scanner set (`SCAN_WORKER_TRIVY_ADAPTER_URL`,
/// #5946), for [`spawn_scan_worker`]. Request handlers keep the original.
pub fn state_with_worker_scanner(
    state: &SharedState,
    scanner: Arc<crate::services::scanner_service::ScannerService>,
) -> SharedState {
    let mut worker_state = (**state).clone();
    worker_state.set_scanner_service(scanner);
    Arc::new(worker_state)
}

/// Clears the rescan-tick overlap flag when dropped, panic included.
struct TickRunning(Arc<std::sync::atomic::AtomicBool>);

impl Drop for TickRunning {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Slots rescans may hold at once: half of `concurrency`, at least one.
fn rescan_slots(concurrency: usize) -> usize {
    (concurrency / 2).max(1)
}

/// Run one claimed job under a heartbeat, then finalize token-guarded.
async fn run_claimed_job(state: SharedState, queue: ScanQueue, job: Claimed<ScanJob>) {
    let job_id = job.id;
    let claim_token = job.claim_token();
    let kind = job.kind.clone();
    let attempts = job.attempts;

    // Heartbeat, so a long scan is not reclaimed underneath us.
    let (_renewal, lost_ownership) = spawn_row_claim_renewal(
        state.db.clone(),
        format!("scan_queue:{job_id}"),
        RENEW_CLAIM_SQL,
        job_id,
        claim_token,
        CLAIM_TTL_SECS,
    );

    let started = tokio::time::Instant::now();
    let outcome = tokio::select! {
        biased;
        _ = lost_ownership.cancelled() => {
            tracing::warn!(
                job_id = %job_id, kind = %kind,
                "abandoning scan job: its claim lapsed and was recovered; the requeued job \
                 reruns the scan"
            );
            return;
        }
        // #6232: rows the scan creates carry this claim, so recovery can close
        // them if the claim lapses, and a late finish cannot overwrite them.
        result = tokio::time::timeout(
            DEFAULT_JOB_BUDGET + JOB_FINALIZE_GRACE,
            // Boxed: the scan future is large, and these wrappers would
            // otherwise each carry it on the polling thread's stack.
            retry_when_scanner_timed_out(
                started + DEFAULT_JOB_BUDGET,
                Box::pin(crate::services::scan_queue::under_claim(
                    job_id,
                    claim_token,
                    execute(&state, &job),
                )),
            ),
        ) => match result {
            Ok(r) => r,
            Err(_) => Err(JobFailure::Retryable(format!(
                "scan exceeded the {}s queued-job budget and its {}s grace",
                DEFAULT_JOB_BUDGET.as_secs(),
                JOB_FINALIZE_GRACE.as_secs()
            ))),
        }
    };

    let elapsed = started.elapsed().as_secs_f64();
    crate::services::metrics_service::record_scan_job(
        &kind,
        if outcome.is_ok() {
            "success"
        } else {
            "failure"
        },
        elapsed,
    );

    match outcome {
        Ok(()) => {
            if let Err(e) = queue.complete(job_id, claim_token).await {
                tracing::warn!(job_id = %job_id, error = %e, "failed to retire completed scan job");
            }
        }
        Err(failure) => {
            let (message, backoff) = match failure {
                JobFailure::Retryable(m) => (m, RETRY_BACKOFF.as_secs_f64()),
                JobFailure::EngineUnavailable(m) => {
                    (m, engine_retry_backoff(attempts).as_secs_f64())
                }
                // A job that cannot succeed must not come back.
                JobFailure::Terminal(m) => {
                    if let Err(e) = queue.mark_terminal(job_id, claim_token, &m).await {
                        tracing::warn!(job_id = %job_id, error = %e, "failed to retire dead scan job");
                    }
                    tracing::warn!(job_id = %job_id, kind = %kind, reason = %m, "scan job is not runnable; dropped");
                    return;
                }
            };
            tracing::warn!(job_id = %job_id, kind = %kind, error = %message, "scan job failed");
            if let Err(e) = queue.fail(job_id, claim_token, &message, backoff).await {
                tracing::warn!(job_id = %job_id, error = %e, "failed to record scan job failure");
            }
        }
    }
}

/// Turn a scan the orchestrator finished but recorded `failed` because the
/// scanner engine was unavailable into a retry (#5994). The `failed` row stays
/// as the record of that attempt; the next attempt adds its own row once the
/// engine answers, and when attempts run out the job ends `failed` as before.
async fn retry_when_engine_unavailable(
    scan: impl std::future::Future<Output = Result<(), JobFailure>>,
) -> Result<(), JobFailure> {
    let (result, unavailable) =
        crate::services::scan_queue::tracking_engine_unavailable(scan).await;
    match result {
        Ok(()) if unavailable => Err(JobFailure::EngineUnavailable(
            "the scanner engine was unreachable or not ready; retrying once it is back".to_string(),
        )),
        other => other,
    }
}

/// Run a job whose scanners stop at `deadline` (#5942), and turn a scan that
/// finished with a scanner stopped by a time limit (the deadline, or
/// `SCANNER_PROCESS_TIMEOUT_SECS` on a local grype or trivy) into a retry. The
/// stopped scanner's `failed` row stays as the record of that attempt, like an
/// unavailable engine's (#5994); when attempts run out the job ends `failed`.
async fn retry_when_scanner_timed_out(
    deadline: tokio::time::Instant,
    scan: impl std::future::Future<Output = Result<(), JobFailure>>,
) -> Result<(), JobFailure> {
    let (result, timed_out) =
        crate::services::scan_queue::with_job_deadline(deadline, DEFAULT_JOB_BUDGET, scan).await;
    match result {
        Ok(()) if timed_out => Err(JobFailure::Retryable(
            "a scanner was stopped by its time limit; retrying the scan".to_string(),
        )),
        other => other,
    }
}

/// Dispatch to the branch for this job's kind.
async fn execute(state: &SharedState, job: &ScanJob) -> Result<(), JobFailure> {
    match job.job_kind() {
        // #6300: a re-grade nobody waits on asks the adapter for the
        // background band, as a rescan does.
        Some(ScanJobKind::ProxyFile) if job.in_rescan_band() => {
            crate::services::scan_queue::in_background(scan_proxy_file(state, job)).await
        }
        Some(ScanJobKind::ProxyFile) => scan_proxy_file(state, job).await,
        Some(ScanJobKind::HostedArtifact) => scan_hosted_artifact(state, job).await,
        Some(ScanJobKind::HostedUpload) => {
            retry_when_engine_unavailable(scan_hosted_upload(state, job)).await
        }
        Some(ScanJobKind::HostedImage) => {
            retry_when_engine_unavailable(scan_hosted_image(state, job)).await
        }
        Some(ScanJobKind::Rescan) => {
            crate::services::scan_queue::in_background(retry_when_engine_unavailable(
                rescan_digest(state, job),
            ))
            .await
        }
        // A kind written by a newer replica. Not `failed`: that would discard
        // work the other half of the fleet can run.
        None => Err(JobFailure::Retryable(format!(
            "unknown scan job kind {:?}; leaving it for a replica that understands it",
            job.kind
        ))),
    }
}

/// [`scan_proxy_file`] for a job held in memory rather than claimed from the
/// queue: the in-process re-grade after a vulnerability-DB update when the
/// queue is off (#6300). The error is the reason no verdict was recorded.
pub(crate) async fn scan_proxy_file_in_process(
    state: &SharedState,
    job: &ScanJob,
) -> std::result::Result<(), String> {
    scan_proxy_file(state, job)
        .await
        .map_err(|failure| match failure {
            JobFailure::Retryable(m)
            | JobFailure::Terminal(m)
            | JobFailure::EngineUnavailable(m) => m,
        })
}

/// Scan a proxy-cached file by reference: the body the rescan endpoint already
/// proved. The request path enqueues this instead of running it.
async fn scan_proxy_file(state: &SharedState, job: &ScanJob) -> Result<(), JobFailure> {
    use crate::api::handlers::proxy_helpers;

    let repo_id = job
        .repository_id
        .ok_or_else(|| JobFailure::Terminal("proxy_file job has no repository_id".to_string()))?;
    let cache_path = job
        .cache_path
        .as_deref()
        .ok_or_else(|| JobFailure::Terminal("proxy_file job has no cache_path".to_string()))?;

    // The cache write is best-effort and is skipped when the checksum or quota
    // guard trips, so a missing row is ordinary, not a fault.
    let entry = crate::services::proxy_catalog::find_cached_entry(&state.db, repo_id, cache_path)
        .await
        .map_err(|e| JobFailure::Retryable(format!("catalog lookup failed: {e}")))?
        .ok_or_else(|| JobFailure::Retryable(format!("no cached object at {cache_path} yet")))?;

    // Refuse over-cap before reading a byte: the download gate skips these too,
    // and buffering one here would be the only unbounded read in the product.
    if !(0..=crate::services::scanner_service::PROXY_SCAN_MAX_BYTES as i64)
        .contains(&entry.size_bytes)
    {
        return Err(JobFailure::Terminal(format!(
            "cached object is {} bytes, above the {} byte scan cap",
            entry.size_bytes,
            crate::services::scanner_service::PROXY_SCAN_MAX_BYTES
        )));
    }

    let dir = std::path::PathBuf::from(&state.config.scan_workspace_path);
    let size = entry.size_bytes as u64;
    let bytes = state
        .storage
        .get_stream(&entry.storage_key)
        .and_then(|body| crate::services::proxy_service::buffer_stream(body, size, dir))
        .await
        .map_err(|e| JobFailure::Retryable(format!("cached bytes are not readable: {e}")))?;

    // Recompute, never trust the queued digest: if the cache was overwritten
    // between enqueue and claim, we would attach a verdict to bytes nobody
    // scanned.
    let digest = proxy_helpers::sha256_hex(&bytes);
    if job.digest.as_deref() != Some(digest.as_str()) {
        tracing::info!(
            repo_id = %repo_id, path = %cache_path,
            queued_digest = ?job.digest, actual_digest = %digest,
            "cached bytes changed since this scan was queued; recording the verdict against \
             the bytes actually scanned"
        );
    }

    let synthetic = proxy_helpers::proxy_rescan_synthetic_artifact(
        repo_id,
        cache_path,
        &digest,
        bytes.len() as i64,
        entry.content_type.as_deref(),
    );

    // Not optional bookkeeping: this pins the coordinate into the workspace and
    // turns on the assessment gate (#3003). Unpinned, grype catalogs nothing
    // from an sdist's PKG-INFO and `clean` means "nothing was looked at".
    let expected = job
        .expected_component()
        .map_err(|e| JobFailure::Retryable(format!("cannot assert the queued identity: {e}")))?;

    proxy_helpers::proxy_scan_and_record(
        state,
        repo_id,
        &digest,
        &synthetic,
        &bytes,
        expected.as_ref(),
        &proxy_helpers::ProxyScanMode::File,
        DEFAULT_JOB_BUDGET,
    )
    .await
    .map(|_| ())
    .or_else(classify_inconclusive)
}

/// Run a hosted-artifact scan against placeholders the API already committed.
async fn scan_hosted_artifact(state: &SharedState, job: &ScanJob) -> Result<(), JobFailure> {
    let artifact_id = job.artifact_id.ok_or_else(|| {
        JobFailure::Terminal("hosted_artifact job has no artifact_id".to_string())
    })?;
    let prepared_json = job.prepared.as_ref().ok_or_else(|| {
        JobFailure::Terminal("hosted_artifact job has no prepared map".to_string())
    })?;

    // Terminal on decode failure: retrying cannot repair a malformed payload,
    // and the janitor reaps the placeholder rows it names.
    let prepared: std::collections::HashMap<String, uuid::Uuid> =
        serde_json::from_value(prepared_json.clone()).map_err(|e| {
            JobFailure::Terminal(format!("prepared scan map is not decodable: {e}"))
        })?;

    let scanner = state
        .scanner_service
        .as_ref()
        .ok_or_else(|| JobFailure::Retryable("no scanner service configured".to_string()))?;

    scanner
        .scan_artifact_with_prepared(artifact_id, prepared, true, job.bypass_dedup)
        .await
        .map_err(|e| JobFailure::Retryable(format!("hosted scan failed: {e}")))
}

/// Run a queued `scan_on_upload` (#5946) exactly as the in-process trigger
/// does: [`ScannerService::scan_artifact`], which honours the repository's
/// scan config at run time.
///
/// [`ScannerService::scan_artifact`]: crate::services::scanner_service::ScannerService::scan_artifact
async fn scan_hosted_upload(state: &SharedState, job: &ScanJob) -> Result<(), JobFailure> {
    let artifact_id = job
        .artifact_id
        .ok_or_else(|| JobFailure::Terminal("hosted_upload job has no artifact_id".to_string()))?;
    let scanner = state
        .scanner_service
        .as_ref()
        .ok_or_else(|| JobFailure::Retryable("no scanner service configured".to_string()))?;
    match scanner.scan_artifact(artifact_id).await {
        // Deleted since the upload: nothing is left to grade.
        Ok(()) | Err(crate::error::AppError::NotFound(_)) => Ok(()),
        Err(e) => Err(JobFailure::Retryable(format!("upload scan failed: {e}"))),
    }
}

/// Scan a pushed OCI manifest (#5946): each manifest row in the repository
/// with the job's digest, through [`ScannerService::scan_artifact`] as the
/// in-process trigger does, so the adapter image scan and grype run as today.
///
/// That is every tag of the manifest in the repository, not only the one whose
/// push queued the job (the job is keyed by digest, so pushes of several tags
/// share it). A tag already scanned for these bytes is a no-op or a reuse
/// through the scan dedup, so only the first row needs a scan.
///
/// [`ScannerService::scan_artifact`]: crate::services::scanner_service::ScannerService::scan_artifact
async fn scan_hosted_image(state: &SharedState, job: &ScanJob) -> Result<(), JobFailure> {
    let repo_id = job
        .repository_id
        .ok_or_else(|| JobFailure::Terminal("hosted_image job has no repository_id".to_string()))?;
    let digest = job
        .digest
        .as_deref()
        .ok_or_else(|| JobFailure::Terminal("hosted_image job has no digest".to_string()))?;
    let scanner = state
        .scanner_service
        .as_ref()
        .ok_or_else(|| JobFailure::Retryable("no scanner service configured".to_string()))?;

    let rows: Vec<uuid::Uuid> =
        sqlx::query_scalar(crate::services::scan_queue::HOSTED_IMAGE_ROWS_SQL)
            .bind(repo_id)
            .bind(digest)
            .fetch_all(&state.db)
            .await
            .map_err(|e| JobFailure::Retryable(format!("manifest lookup failed: {e}")))?;

    // No row: the image was deleted since the push, nothing to grade.
    let mut first_error = None;
    for artifact_id in rows {
        match scanner.scan_artifact(artifact_id).await {
            Ok(()) | Err(crate::error::AppError::NotFound(_)) => {}
            Err(e) => {
                tracing::warn!(
                    artifact_id = %artifact_id, repo_id = %repo_id, digest = %digest, error = %e,
                    "queued image scan failed for one manifest row"
                );
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        None => Ok(()),
        Some(e) => Err(JobFailure::Retryable(format!("image scan failed: {e}"))),
    }
}

/// Rescan one digest after a vulnerability-database update (#5947): every live
/// artifact row holding it, oldest first. The first scans fresh and the rest
/// reuse that result, since each only takes a verdict graded after the job
/// started. Earlier `scan_results` rows stay as they are.
async fn rescan_digest(state: &SharedState, job: &ScanJob) -> Result<(), JobFailure> {
    use crate::services::scan_rescan;
    let digest = job
        .digest
        .as_deref()
        .ok_or_else(|| JobFailure::Terminal("rescan job has no digest".to_string()))?;
    let scanner = state
        .scanner_service
        .as_ref()
        .ok_or_else(|| JobFailure::Retryable("no scanner service configured".to_string()))?;
    let since = scan_rescan::db_now(&state.db)
        .await
        .map_err(|e| JobFailure::Retryable(format!("clock read failed: {e}")))?;
    let rows = scan_rescan::artifacts_with_digest(&state.db, digest)
        .await
        .map_err(|e| JobFailure::Retryable(format!("artifact lookup failed: {e}")))?;
    let scan_types = scan_rescan::rescan_scan_types(&state.db)
        .await
        .map_err(|e| JobFailure::Retryable(format!("build lookup failed: {e}")))?;
    let mut first_error = None;
    for artifact_id in rows {
        match scanner
            .rescan_artifact_graded_since(artifact_id, since, &scan_types)
            .await
        {
            Ok(()) | Err(crate::error::AppError::NotFound(_)) => {}
            Err(e) => {
                tracing::warn!(
                    artifact_id = %artifact_id, digest = %digest, error = %e,
                    "rescan failed for one artifact row"
                );
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        None => Ok(()),
        Some(e) => Err(JobFailure::Retryable(format!("rescan failed: {e}"))),
    }
}

/// One rescan selection pass (#5947), on the worker's sweep. Off with
/// `SCAN_RESCAN_MAX_PER_DAY=0`, the default.
async fn rescan_tick(state: &SharedState) {
    use crate::services::scan_rescan;
    let max = state.config.scan_rescan_max_per_day;
    let Some(scanner) = state.scanner_service.as_ref() else {
        return;
    };
    if max == 0 {
        return;
    }
    let observed = match scan_rescan::observed_builds(&state.db).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "could not read recent vulnerability-database builds");
            Vec::new()
        }
    };
    let seen = scan_rescan::merge_builds(scanner.current_vuln_db_builds().await, observed);
    let builds = match scan_rescan::refresh_builds(&state.db, &seen).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "could not record vulnerability-database builds");
            return;
        }
    };
    match scan_rescan::enqueue_rescans(&state.db, &builds, max).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            digests = n,
            "queued rescans after a vulnerability-database update"
        ),
        Err(e) => tracing::warn!(error = %e, "rescan selection failed"),
    }
}

/// `NoScanner` is instance-level and the next two per-attempt, so those retry.
/// `RequestPinned` names a coordinate a job cannot carry, retrying can't help.
/// `Superseded` is a finished job: a verdict is stored, and a retry would
/// replace it.
fn classify_inconclusive(
    reason: crate::api::handlers::proxy_helpers::ProxyScanInconclusive,
) -> Result<(), JobFailure> {
    use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
    Err(match reason {
        ProxyScanInconclusive::Superseded => return Ok(()),
        ProxyScanInconclusive::NoScanner => {
            JobFailure::Retryable("no scanner configured on this instance".to_string())
        }
        ProxyScanInconclusive::ScanFailed => {
            JobFailure::Retryable("scanner returned an error".to_string())
        }
        ProxyScanInconclusive::BudgetExceeded => {
            JobFailure::Retryable("scan did not finish inside the queued-job budget".to_string())
        }
        ProxyScanInconclusive::RequestPinned => JobFailure::Terminal(
            "verdict is pinned to the requested coordinate, a pull re-grades it".to_string(),
        ),
    })
}

const QUEUE_KINDS: [ScanJobKind; 5] = ScanJobKind::ALL;
const QUEUE_STATES: [&str; 3] = ["pending", "running", "failed"];

/// `(kind, band, state, jobs)` depths and `(kind, band, seconds)`
/// oldest-pending ages
type QueueGauges = (
    Vec<(&'static str, &'static str, &'static str, f64)>,
    Vec<(&'static str, &'static str, f64)>,
);

/// Publish the cluster-wide queue gauges from every replica with the queue
/// on, worker or not (#6634): with the workers scaled to zero they are what
/// an autoscaler wakes them on. Every replica reads the same rows, so
/// dashboards aggregate them with `max()`.
fn spawn_queue_gauges(queue: ScanQueue, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {}
            }
            publish_queue_gauges(&queue).await;
        }
    });
}

/// Depth and oldest-pending age per kind and priority band, and the live
/// consumers.
async fn publish_queue_gauges(queue: &ScanQueue) {
    match queue.depth_by_priority().await {
        Ok(rows) => {
            let (depths, oldest) = queue_gauges(&rows);
            for (kind, band, state, jobs) in depths {
                crate::services::metrics_service::record_scan_queue_depth(kind, band, state, jobs);
            }
            for (kind, band, age) in oldest {
                crate::services::metrics_service::record_scan_queue_oldest_pending(kind, band, age);
            }
        }
        Err(e) => tracing::warn!(error = %e, "failed to publish scan queue depth"),
    }
    match queue.consumers().await {
        Ok(n) => crate::services::metrics_service::record_scan_queue_consumers(n as f64),
        Err(e) => tracing::warn!(error = %e, "failed to publish scan queue consumers"),
    }
}

/// Every depth and oldest-pending gauge for one sweep, zero where the depth
/// query returned no row. It only returns groups that have rows, and a gauge
/// nobody sets keeps its last value, so an emptied queue used to keep
/// reporting its last backlog. A `rescan` job is only ever in the rescan band,
/// so its other bands are not published.
fn queue_gauges(rows: &[crate::services::scan_queue::ScanQueuePriorityDepth]) -> QueueGauges {
    use crate::services::scan_queue::{priority_band, PRIORITY_BANDS};
    let mut depths = Vec::new();
    let mut oldest = Vec::new();
    for kind in QUEUE_KINDS.map(ScanJobKind::as_str) {
        for band in PRIORITY_BANDS {
            if kind == ScanJobKind::Rescan.as_str() && band != "rescan" {
                continue;
            }
            let of_band = || {
                rows.iter()
                    .filter(move |r| r.kind == kind && priority_band(kind, r.priority) == band)
            };
            for state in QUEUE_STATES {
                let jobs: i64 = of_band().filter(|r| r.state == state).map(|r| r.jobs).sum();
                depths.push((kind, band, state, jobs as f64));
            }
            let age = of_band()
                .filter_map(|r| r.oldest_pending_secs)
                .fold(0.0, f64::max);
            oldest.push((kind, band, age));
        }
    }
    (depths, oldest)
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn depth_row(
        kind: &str,
        state: &str,
        priority: i16,
        jobs: i64,
        oldest: Option<f64>,
    ) -> crate::services::scan_queue::ScanQueuePriorityDepth {
        crate::services::scan_queue::ScanQueuePriorityDepth {
            kind: kind.to_string(),
            state: state.to_string(),
            priority,
            jobs,
            oldest_pending_secs: oldest,
        }
    }

    #[test]
    fn queue_gauges_zero_the_groups_the_query_did_not_return() {
        let (depths, oldest) =
            queue_gauges(&[depth_row("proxy_file", "pending", 50, 442, Some(49.0))]);
        // 4 kinds x 5 bands x 3 states, plus `rescan` in its own band only.
        assert_eq!(depths.len(), 63);
        assert_eq!(oldest.len(), 21);
        assert!(depths.contains(&("proxy_file", "backfill", "pending", 442.0)));
        assert!(depths.contains(&("proxy_file", "client_waiting", "pending", 0.0)));
        assert!(depths.contains(&("proxy_file", "backfill", "running", 0.0)));
        assert!(depths.contains(&("hosted_artifact", "hosted", "pending", 0.0)));
        assert!(depths.contains(&("hosted_image", "legacy", "failed", 0.0)));
        assert!(depths.contains(&("rescan", "rescan", "pending", 0.0)));
        assert!(!depths
            .iter()
            .any(|(k, b, ..)| *k == "rescan" && *b != "rescan"));
        assert!(oldest.contains(&("proxy_file", "backfill", 49.0)));
        assert!(oldest
            .iter()
            .all(|(k, b, age)| (*k, *b) == ("proxy_file", "backfill") || *age == 0.0));

        let (depths, oldest) = queue_gauges(&[]);
        assert!(depths.iter().all(|(.., jobs)| *jobs == 0.0), "{depths:?}");
        assert!(oldest.iter().all(|(.., age)| *age == 0.0), "{oldest:?}");
    }

    /// #6634: hosted scans waiting behind a proxy backfill are told apart, and
    /// priorities that share a band add up.
    #[test]
    fn queue_gauges_split_proxy_jobs_by_priority_band() {
        let (depths, oldest) = queue_gauges(&[
            depth_row("proxy_file", "pending", 100, 2, Some(3.0)),
            depth_row("proxy_file", "pending", 50, 400, Some(900.0)),
            depth_row("proxy_file", "pending", 5, 7, Some(60.0)),
            depth_row("hosted_upload", "pending", 75, 3, Some(120.0)),
            depth_row("hosted_upload", "pending", 90, 1, Some(10.0)),
            depth_row("hosted_upload", "pending", 10, 4, Some(4000.0)),
        ]);
        let depth = |k, b| {
            depths
                .iter()
                .find(|(dk, db, ds, _)| (*dk, *db, *ds) == (k, b, "pending"))
                .map(|d| d.3)
        };
        assert_eq!(depth("proxy_file", "client_waiting"), Some(2.0));
        assert_eq!(depth("proxy_file", "backfill"), Some(400.0));
        assert_eq!(depth("proxy_file", "rescan"), Some(7.0));
        assert_eq!(depth("hosted_upload", "hosted"), Some(4.0));
        assert_eq!(depth("hosted_upload", "legacy"), Some(4.0));
        assert!(oldest.contains(&("hosted_upload", "hosted", 120.0)));
        assert!(oldest.contains(&("hosted_upload", "legacy", 4000.0)));
        assert!(oldest.contains(&("proxy_file", "backfill", 900.0)));
    }

    /// #5942: a scan that finished with a scanner stopped by a time limit is
    /// a retry, not a completed job; a scan with no timeout keeps its own
    /// outcome, and an unavailable engine keeps its own backoff.
    #[tokio::test(start_paused = true)]
    async fn a_timed_out_scanner_makes_the_job_retryable() {
        let deadline = tokio::time::Instant::now() + DEFAULT_JOB_BUDGET;
        let hung = retry_when_scanner_timed_out(deadline, async {
            let _ = crate::services::scan_queue::within_job_deadline(
                "grype",
                std::future::pending::<crate::error::Result<()>>(),
            )
            .await;
            Ok(())
        })
        .await;
        assert!(
            matches!(&hung, Err(JobFailure::Retryable(m)) if m.contains("time limit")),
            "a scan whose scanner was stopped must be retried"
        );

        let process_limit = retry_when_scanner_timed_out(deadline, async {
            crate::services::scan_queue::note_scanner_timed_out();
            Ok(())
        })
        .await;
        assert!(matches!(process_limit, Err(JobFailure::Retryable(_))));

        let deadline = tokio::time::Instant::now() + DEFAULT_JOB_BUDGET;
        assert!(retry_when_scanner_timed_out(deadline, async { Ok(()) })
            .await
            .is_ok());
        let engine = retry_when_scanner_timed_out(deadline, async {
            crate::services::scan_queue::note_scanner_timed_out();
            Err(JobFailure::EngineUnavailable("down".to_string()))
        })
        .await;
        assert!(matches!(engine, Err(JobFailure::EngineUnavailable(_))));
    }

    /// #5947 review: rescans never hold more than half the slots, so a hosted
    /// or waiting job can always start; a single-slot worker still drains them.
    #[test]
    fn rescans_hold_at_most_half_the_slots() {
        assert_eq!(rescan_slots(1), 1);
        assert_eq!(rescan_slots(2), 1);
        assert_eq!(rescan_slots(4), 2);
        assert_eq!(rescan_slots(9), 4);
    }

    /// #5947 review: a rescan tick that panics must not leave the overlap
    /// flag set, or no later tick would ever run.
    #[tokio::test]
    async fn a_panicking_rescan_tick_clears_its_flag() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let guard = TickRunning(Arc::clone(&flag));
        let task = tokio::spawn(async move {
            let _running = guard;
            panic!("tick failed");
        });
        assert!(task.await.is_err(), "the tick panicked");
        assert!(!flag.load(std::sync::atomic::Ordering::Acquire));
    }

    #[test]
    fn engine_retry_backoff_grows_and_is_capped() {
        assert_eq!(engine_retry_backoff(0), Duration::from_secs(60));
        assert_eq!(engine_retry_backoff(1), Duration::from_secs(120));
        assert_eq!(engine_retry_backoff(2), Duration::from_secs(240));
        assert_eq!(engine_retry_backoff(30), ENGINE_RETRY_BACKOFF_MAX);
        assert!(ENGINE_RETRY_BACKOFF > RETRY_BACKOFF);
    }

    // ── #5994: a queued scan whose engine is unavailable is retried ─────────

    /// A leaf scanner standing in for an unreachable adapter: for its first
    /// `down` calls it reports the engine unavailable (as `ImageScanner`'s
    /// readiness gate does) and fails the scan, then it answers.
    struct FlakyEngine {
        down: std::sync::atomic::AtomicUsize,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::services::scanner_service::Scanner for FlakyEngine {
        fn name(&self) -> &str {
            "flaky-engine"
        }
        fn scan_type(&self) -> &str {
            "malware"
        }
        async fn scan(
            &self,
            _artifact: &crate::models::artifact::Artifact,
            _metadata: Option<&crate::models::artifact::ArtifactMetadata>,
            _content: &bytes::Bytes,
        ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
            use std::sync::atomic::Ordering;
            self.calls.fetch_add(1, Ordering::SeqCst);
            let still_down = self
                .down
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if still_down {
                crate::services::scan_queue::note_engine_unavailable();
                return Err(crate::error::AppError::BadGateway(
                    "Scanner adapter at http://adapter is unreachable".to_string(),
                ));
            }
            Ok(crate::services::scanner_service::ScanOutput::default())
        }
    }

    struct EngineFixture {
        fx: crate::api::handlers::test_db_helpers::Fixture,
        artifact_id: uuid::Uuid,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        state: SharedState,
    }

    async fn engine_fixture(down: usize) -> Option<EngineFixture> {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let engine = Arc::new(FlakyEngine {
            down: std::sync::atomic::AtomicUsize::new(down),
            calls: Arc::clone(&calls),
        });
        let mut fixture = engine_fixture_with(engine).await?;
        fixture.calls = calls;
        Some(fixture)
    }

    async fn engine_fixture_with(
        scanner: Arc<dyn crate::services::scanner_service::Scanner>,
    ) -> Option<EngineFixture> {
        use crate::api::handlers::test_db_helpers as tdh;
        let fx = tdh::Fixture::setup("local", "generic").await?;
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
                 scan_on_proxy, block_on_policy_violation, severity_threshold) \
             VALUES ($1, true, true, false, false, 'high')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("scan config");
        let content = bytes::Bytes::from(format!("engine-5994-{}", uuid::Uuid::new_v4()));
        let digest = {
            use sha2::Digest as _;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let repo = fx.repo_info("local", None);
        let artifact_id = tdh::seed_artifact_with_checksum(
            &fx.state,
            &fx.pool,
            &repo,
            "engine/a.bin",
            "engine/a.bin",
            "a.bin",
            "1.0",
            "application/octet-stream",
            content,
            fx.user_id,
            &digest,
        )
        .await;
        let storage_path = fx.storage_dir.to_string_lossy().into_owned();
        let state = tdh::build_scan_state_with_leaf_scanners(&fx, &storage_path, vec![scanner]);
        Some(EngineFixture {
            fx,
            artifact_id,
            calls: Arc::default(),
            state,
        })
    }

    /// #6634: a hosted scan run in-process (`POST /security/scan`, an admin
    /// rescan, the fallback when an enqueue fails) counts its scanner in
    /// `ak_scans_in_flight` while it runs, back to zero after success and
    /// failure.
    #[tokio::test]
    async fn an_in_process_scan_counts_scans_in_flight_6634() {
        use crate::services::metrics_service::scans_in_flight_probe::*;
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let probe = InFlightProbe::new(recorder.snapshotter());
        let _guard = metrics::set_default_local_recorder(&recorder);

        for outcome in [Outcome::Clean, Outcome::Error] {
            let scanner = ProbeScanner::new(&probe, outcome);
            let Some(f) = engine_fixture_with(scanner.clone()).await else {
                return;
            };
            let _ = f
                .state
                .scanner_service
                .as_ref()
                .expect("scanner service")
                .scan_artifact(f.artifact_id)
                .await;
            f.fx.teardown().await;
            assert_eq!(scanner.seen(), vec![1.0], "{outcome:?}");
            assert_eq!(probe.read("malware"), 0.0, "{outcome:?}");
        }
    }

    /// #6634: queue gauges come from an instance whose worker is off, so an
    /// autoscaler sees them with the workers at zero, and a hosted upload is
    /// told apart from the proxy backfill. Other tests may queue jobs at the
    /// same time, so the counts are lower bounds.
    #[tokio::test]
    async fn queue_gauges_are_published_with_the_worker_off_by_band_queued() {
        use crate::services::scan_queue::*;
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        let Some(mut f) = engine_fixture(0).await else {
            return;
        };
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let (repo, artifact) = (f.fx.repo_id, f.artifact_id);
        let q = ScanQueue::new(f.fx.pool.clone());
        q.enqueue_hosted_upload(artifact, PRIORITY_HOSTED)
            .await
            .expect("hosted upload");
        q.enqueue_hosted_image(repo, "band6634legacy", PRIORITY_HOSTED_1_12_0)
            .await
            .expect("1.12.0 hosted");
        for (i, priority) in [
            PRIORITY_BACKFILL,
            PRIORITY_BACKFILL,
            PRIORITY_CLIENT_WAITING,
        ]
        .into_iter()
        .enumerate()
        {
            q.enqueue_proxy_file(
                repo,
                &format!("p{i}"),
                &format!("band6634proxy{i}"),
                None,
                1,
                None,
                priority,
            )
            .await
            .expect("proxy");
        }

        let config = &mut Arc::get_mut(&mut f.state).expect("unshared").config;
        config.scan_queue_enabled = true;
        config.scan_worker_enabled = false;
        let shutdown = CancellationToken::new();
        spawn_scan_worker(f.state.clone(), shutdown.clone());

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let gauges = loop {
            let snapshot = snapshotter.snapshot().into_vec();
            let gauges: Vec<(String, String, String, f64)> = snapshot
                .into_iter()
                .filter(|(k, ..)| k.key().name() == "ak_scan_queue_depth")
                .filter_map(|(k, _, _, v)| {
                    let label = |n: &str| {
                        k.key()
                            .labels()
                            .find(|l| l.key() == n)
                            .map(|l| l.value().to_string())
                            .unwrap_or_default()
                    };
                    match v {
                        DebugValue::Gauge(g) => Some((
                            label("kind"),
                            label("priority_band"),
                            label("state"),
                            g.into_inner(),
                        )),
                        _ => None,
                    }
                })
                .collect();
            if !gauges.is_empty() {
                break gauges;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "an instance with the worker off published no queue depth"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        shutdown.cancel();
        sqlx::query("DELETE FROM scan_queue WHERE repository_id = $1 OR artifact_id = $2")
            .bind(repo)
            .bind(artifact)
            .execute(&f.fx.pool)
            .await
            .expect("clear own jobs");
        f.fx.teardown().await;

        let pending = |kind: &str, band: &str| {
            gauges
                .iter()
                .find(|(k, b, s, _)| {
                    (k.as_str(), b.as_str(), s.as_str()) == (kind, band, "pending")
                })
                .map_or(0.0, |g| g.3)
        };
        assert!(pending("hosted_upload", "hosted") >= 1.0, "{gauges:?}");
        assert!(pending("hosted_image", "legacy") >= 1.0, "{gauges:?}");
        assert!(pending("proxy_file", "backfill") >= 2.0, "{gauges:?}");
        assert!(pending("proxy_file", "client_waiting") >= 1.0, "{gauges:?}");
    }

    async fn scan_statuses(pool: &sqlx::PgPool, artifact_id: uuid::Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT status FROM scan_results WHERE artifact_id = $1 AND scan_type = 'malware' \
             ORDER BY created_at",
        )
        .bind(artifact_id)
        .fetch_all(pool)
        .await
        .expect("scan rows")
    }

    async fn job_row(pool: &sqlx::PgPool, artifact_id: uuid::Uuid) -> Option<(String, i32)> {
        sqlx::query_as("SELECT state, attempts FROM scan_queue WHERE artifact_id = $1")
            .bind(artifact_id)
            .fetch_optional(pool)
            .await
            .expect("job row")
    }

    /// Wait until `cond` holds for the artifact's job row, then make a pending
    /// job due now instead of after its backoff.
    async fn wait_job(
        pool: &sqlx::PgPool,
        artifact_id: uuid::Uuid,
        cond: impl Fn(&Option<(String, i32)>) -> bool,
    ) -> Option<(String, i32)> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let row = job_row(pool, artifact_id).await;
            if cond(&row) {
                sqlx::query(
                    "UPDATE scan_queue SET next_attempt_at = NOW() \
                     WHERE artifact_id = $1 AND state = 'pending'",
                )
                .bind(artifact_id)
                .execute(pool)
                .await
                .expect("make due");
                return row;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "job never reached the expected state: {row:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// With the adapter unreachable, a queued upload scan is not completed on
    /// its first attempt: the job goes back to `pending` with the attempt
    /// charged and a backoff, and once the engine answers the next attempt
    /// completes the scan and retires the job.
    #[tokio::test]
    async fn an_unavailable_engine_is_retried_until_it_answers_queued() {
        let Some(e) = engine_fixture(1).await else {
            return;
        };
        let (state, _worker) = crate::api::handlers::test_db_helpers::with_scan_worker(e.state);
        crate::services::scan_queue::ScanQueue::new(state.db.clone())
            .enqueue_hosted_upload(e.artifact_id, crate::services::scan_queue::PRIORITY_HOSTED)
            .await
            .expect("enqueue");

        let first = wait_job(
            &e.fx.pool,
            e.artifact_id,
            |r| matches!(r, Some((s, 1)) if s == "pending"),
        )
        .await;
        assert_eq!(first, Some(("pending".to_string(), 1)));
        assert_eq!(
            scan_statuses(&e.fx.pool, e.artifact_id).await,
            vec!["failed"]
        );

        wait_job(&e.fx.pool, e.artifact_id, |r| r.is_none()).await;
        assert_eq!(
            scan_statuses(&e.fx.pool, e.artifact_id).await,
            vec!["failed", "completed"],
            "the retry scans once the engine is back; the failed attempt stays recorded"
        );
        assert_eq!(e.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        e.fx.teardown().await;
    }

    /// An engine that never comes back still ends the job after its bounded
    /// attempts, `failed`, with every attempt's scan recorded `failed`.
    #[tokio::test]
    async fn an_engine_that_stays_down_ends_after_max_attempts_queued() {
        let Some(e) = engine_fixture(usize::MAX).await else {
            return;
        };
        let (state, _worker) = crate::api::handlers::test_db_helpers::with_scan_worker(e.state);
        crate::services::scan_queue::ScanQueue::new(state.db.clone())
            .enqueue_hosted_upload(e.artifact_id, crate::services::scan_queue::PRIORITY_HOSTED)
            .await
            .expect("enqueue");
        for attempt in 1..=2 {
            wait_job(
                &e.fx.pool,
                e.artifact_id,
                |r| matches!(r, Some((s, a)) if s == "pending" && *a == attempt),
            )
            .await;
        }
        let last = wait_job(
            &e.fx.pool,
            e.artifact_id,
            |r| matches!(r, Some((s, _)) if s == "failed"),
        )
        .await;
        assert_eq!(last, Some(("failed".to_string(), 3)));
        assert_eq!(
            scan_statuses(&e.fx.pool, e.artifact_id).await,
            vec!["failed", "failed", "failed"]
        );
        e.fx.teardown().await;
    }

    /// Queue off: the in-process scan_on_upload is unchanged. It runs once,
    /// records `failed`, and nothing is queued or retried.
    #[tokio::test]
    async fn with_the_queue_off_an_unavailable_engine_is_not_retried() {
        let Some(e) = engine_fixture(1).await else {
            return;
        };
        assert!(
            crate::services::scanner_service::trigger_scan_on_upload(
                &e.state.db,
                e.state.scanner_service.clone(),
                e.fx.repo_id,
                e.artifact_id,
            )
            .await,
            "the in-process scan was spawned"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while scan_statuses(&e.fx.pool, e.artifact_id).await != vec!["failed"] {
            assert!(std::time::Instant::now() < deadline, "no failed scan row");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            scan_statuses(&e.fx.pool, e.artifact_id).await,
            vec!["failed"]
        );
        assert_eq!(
            job_row(&e.fx.pool, e.artifact_id).await,
            None,
            "nothing queued"
        );
        assert_eq!(e.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        e.fx.teardown().await;
    }

    /// Never claim more than we hold permits for.
    #[test]
    fn claim_batch_is_bounded_by_available_permits() {
        let concurrency = resolve_concurrency(None, 4);
        let permits = Semaphore::new(concurrency);
        assert_eq!(permits.available_permits(), concurrency);
        let held = permits.try_acquire().expect("permit");
        assert_eq!(permits.available_permits(), concurrency - 1);
        drop(held);
        assert_eq!(permits.available_permits(), concurrency);
    }

    /// #6033: unset, the worker runs at most as many jobs as the extraction
    /// semaphore has permits, so lowering `MAX_CONCURRENT_SCAN_EXTRACTIONS`
    /// lowers the claims too; raising it does not raise them past the default
    /// of 4. A set value wins either way.
    #[test]
    fn unset_concurrency_follows_the_extraction_permits() {
        assert_eq!(resolve_concurrency(None, 1), 1);
        assert_eq!(resolve_concurrency(None, 4), 4);
        assert_eq!(resolve_concurrency(None, 9), 4);
        assert_eq!(resolve_concurrency(None, 16), 4);
        assert_eq!(resolve_concurrency(Some(2), 1), 2);
        assert_eq!(resolve_concurrency(Some(8), 4), 8);
        // Never zero slots, whatever the inputs.
        assert_eq!(resolve_concurrency(None, 0), 1);
        assert_eq!(resolve_concurrency(Some(0), 4), 1);
    }

    /// Above the inline budgets, or the queue reproduces the timeout it
    /// exists to remove.
    #[test]
    fn queued_budget_exceeds_the_inline_budgets_it_replaces() {
        assert!(DEFAULT_JOB_BUDGET > crate::services::scanner_service::PROXY_SCAN_INLINE_BUDGET);
        assert!(
            DEFAULT_JOB_BUDGET > crate::services::scanner_service::OCI_PROXY_SCAN_INLINE_BUDGET
        );
    }

    /// A recovered job waits longer than an ordinary retry.
    #[test]
    fn recovery_backoff_is_longer_than_retry_backoff() {
        assert!(RECOVERY_BACKOFF > RETRY_BACKOFF);
    }

    /// Enqueues wake the loop, so a per-iteration gate ran the sweeps dozens of
    /// times a second under a burst. Anything near the tick reintroduces that.
    #[test]
    fn sweeps_are_far_rarer_than_the_poll_tick() {
        assert!(
            SWEEP_INTERVAL >= DEFAULT_TICK * 10,
            "SWEEP_INTERVAL {:?} is too close to the {:?} tick; the sweeps would \
             run on essentially every wake-up",
            SWEEP_INTERVAL,
            DEFAULT_TICK
        );
    }

    /// A transient scanner problem must not strand a digest with no verdict.
    #[test]
    fn transient_inconclusive_reasons_are_retryable() {
        use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
        for reason in [
            ProxyScanInconclusive::NoScanner,
            ProxyScanInconclusive::ScanFailed,
            ProxyScanInconclusive::BudgetExceeded,
        ] {
            assert!(matches!(
                classify_inconclusive(reason),
                Err(JobFailure::Retryable(_))
            ));
        }
        assert!(matches!(
            classify_inconclusive(ProxyScanInconclusive::RequestPinned),
            Err(JobFailure::Terminal(_))
        ));
        assert!(classify_inconclusive(ProxyScanInconclusive::Superseded).is_ok());
    }
}
