//! Cluster-wide background-work claim primitives.
//!
//! Multiple backend replicas share one Postgres database. Any background job
//! that (a) selects work because it is due/pending/stale and (b) performs a
//! non-idempotent side effect (peer HTTP, SMTP, storage delete, archive write)
//! must claim that work durably in Postgres *before* the side effect, or every
//! replica performs it once per tick.
//!
//! This module holds the shared vocabulary for those claims:
//!
//! * [`WorkerIdentity`] — stable per-process owner id, for diagnostics.
//! * [`Claimed<T>`] — a row payload plus proof of ownership (`claim_token`).
//!   Side-effecting workers should accept `Claimed<Row>`, not a bare id, so
//!   an unclaimed call site does not typecheck.
//! * [`SchedulerLease`] / [`try_acquire_scheduler_lease`] — a durable lease
//!   for singleton periodic jobs, backed by the `scheduler_leases` table
//!   (migration 147).
//!
//! Coordination patterns (declare one when adding recurring work):
//!
//! | Pattern            | Use for                                            |
//! |--------------------|----------------------------------------------------|
//! | `RowClaimedQueue`  | Independent rows drained concurrently across replicas (claim CTE with `FOR UPDATE SKIP LOCKED`). |
//! | `SingletonLease`   | Exactly one replica runs a coarse periodic job ([`try_acquire_scheduler_lease`]). |
//! | `DueRun`           | A schedule produces one durable run per due time (unique `(schedule_id, scheduled_for)` row). |
//! | `StateMachineLease`| A request/finalizer owns a row through states (`state` + `state_token`, like OCI upload completion). |
//! | `IdempotentDbOnly` | Duplicate execution is acceptable; side effects are DB-only/idempotent. |
//!
//! Row-level claim SQL stays per-table (typed, reviewable) rather than
//! string-built here; see `sync_worker::claim_pending_sync_tasks` for the
//! reference `RowClaimedQueue` implementation. The random `claim_token` is
//! the correctness guard everywhere; `owner_id`/`claimed_by` is diagnostic.
//!
//! The cross-replica *advisory lock* seam (in-flight, auto-released on
//! connection death, no durable state) lives in
//! [`crate::services::cluster_lock`]; leases here are durable and survive the
//! claiming process, which is what queue-like retryable work needs.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::future::Future;
use std::ops::Deref;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{AppError, Result};

// ---------------------------------------------------------------------------
// WorkerIdentity
// ---------------------------------------------------------------------------

/// Stable identity for this backend process, recorded as `claimed_by` /
/// `owner_id` on claims.
///
/// The identity is diagnostic ("which pod grabbed this row?") and enables
/// cheap lease self-renewal; it is deliberately NOT the correctness guard.
/// Two processes can never share an identity because it includes a random
/// per-boot uuid, but even a spoofed identity cannot steal work: finalize /
/// release paths match on the random `claim_token`.
pub struct WorkerIdentity {
    id: String,
}

impl WorkerIdentity {
    /// The process-wide identity: `<host>:<pid>:<boot-uuid>`.
    ///
    /// `<host>` prefers `POD_NAME` (set by the Helm chart's downward API),
    /// then `HOSTNAME`, then a literal fallback.
    pub fn for_process() -> &'static WorkerIdentity {
        static IDENTITY: OnceLock<WorkerIdentity> = OnceLock::new();
        IDENTITY.get_or_init(|| WorkerIdentity {
            id: Self::compose(
                std::env::var("POD_NAME")
                    .or_else(|_| std::env::var("HOSTNAME"))
                    .ok()
                    .as_deref(),
                std::process::id(),
                Uuid::new_v4(),
            ),
        })
    }

    /// Pure composition helper, split out so unit tests can pin the format
    /// without touching process globals.
    fn compose(host: Option<&str>, pid: u32, boot: Uuid) -> String {
        let host = match host {
            Some(h) if !h.is_empty() => h,
            _ => "unknown-host",
        };
        format!("{host}:{pid}:{boot}")
    }

    pub fn as_str(&self) -> &str {
        &self.id
    }
}

// ---------------------------------------------------------------------------
// Claimed<T>
// ---------------------------------------------------------------------------

/// A work row this process owns, carrying the proof of ownership.
///
/// Constructed only by table-specific claim statements (`UPDATE ... RETURNING`
/// over `FOR UPDATE SKIP LOCKED` candidates, or `INSERT ... ON CONFLICT ...
/// RETURNING`). Workers that perform external side effects should take
/// `Claimed<Row>` instead of a row/id so unclaimed call sites fail to compile.
///
/// Every success/failure finalizer for a claimed row must predicate on the
/// token (`... AND claim_token = $n AND status = 'in_progress'`) so a worker
/// whose claim expired and was re-claimed elsewhere cannot clobber the new
/// owner's state.
#[derive(Debug)]
pub struct Claimed<T> {
    row: T,
    claim_token: Uuid,
    claimed_by: String,
    claim_expires_at: DateTime<Utc>,
}

impl<T> Claimed<T> {
    /// Wrap a row returned by a claim statement. Callers must pass the token
    /// RETURNED by that statement, never a token they minted separately.
    pub fn from_claim_row(
        row: T,
        claim_token: Uuid,
        claimed_by: String,
        claim_expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            row,
            claim_token,
            claimed_by,
            claim_expires_at,
        }
    }

    /// The random per-claim token; bind this in every finalizer predicate.
    pub fn claim_token(&self) -> Uuid {
        self.claim_token
    }

    /// Diagnostic owner identity recorded on the claim.
    pub fn claimed_by(&self) -> &str {
        &self.claimed_by
    }

    /// When the claim lapses and the row becomes reclaimable by other
    /// replicas. Long-running workers should extend this before it passes.
    pub fn claim_expires_at(&self) -> DateTime<Utc> {
        self.claim_expires_at
    }

    pub fn into_row(self) -> T {
        self.row
    }
}

impl<T> Deref for Claimed<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.row
    }
}

// ---------------------------------------------------------------------------
// Durable claim renewal
// ---------------------------------------------------------------------------

/// Background heartbeat for a durable claim.
///
/// Dropping the guard aborts the heartbeat. It does not release the claim;
/// the owning service must still finalize through its token-guarded path.
#[derive(Debug)]
pub struct RenewalGuard {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for RenewalGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn renewal_interval(ttl_secs: f64) -> Duration {
    let ttl_secs = if ttl_secs.is_finite() && ttl_secs > 0.0 {
        ttl_secs
    } else {
        1.0
    };
    Duration::from_secs_f64((ttl_secs / 3.0).clamp(5.0, 300.0))
}

/// How long after its last successful renewal a claim is still safely held
/// (#6973): the TTL less a safety margin of one renewal interval (at most a
/// third of the TTL), so the job is told to stop before the lease lapses and
/// another replica may reclaim the work.
fn renewal_deadline_after(ttl_secs: f64, every: Duration) -> Duration {
    let ttl = if ttl_secs.is_finite() && ttl_secs > 0.0 {
        Duration::from_secs_f64(ttl_secs)
    } else {
        Duration::from_secs(1)
    };
    ttl.saturating_sub(every.min(ttl / 3))
}

/// Spawn a best-effort token-guarded heartbeat for a durable claim.
///
/// `Ok(false)` means ownership was lost and stops the loop. Transient errors
/// are logged and retried until the lease deadline (the last successful
/// renewal plus the TTL, less a safety margin); past it the loop stops as if
/// ownership were lost, because another replica may reclaim the work (#6973).
pub fn spawn_renewal_loop<F, Fut>(label: impl Into<String>, ttl_secs: f64, renew: F) -> RenewalGuard
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = std::result::Result<bool, String>> + Send + 'static,
{
    spawn_renewal_loop_with_cancellation(label, ttl_secs, renew).0
}

/// Like [`spawn_renewal_loop`], but also hands back a [`CancellationToken`]
/// that is cancelled the moment a renewal attempt reports ownership loss
/// (`Ok(false)`).
///
/// Renewal loss means another replica may already have legitimately reclaimed
/// the work, so a long-running worker performing external side effects
/// (archive writes, peer HTTP, SMTP) must observe this token between chunks
/// and abort rather than finish the side effect a second owner is about to
/// redo (#3084). Transient renewal errors cancel the token only once renewal
/// has not succeeded before the lease deadline (#6973): until then the claim
/// is still held. Dropping the [`RenewalGuard`]
/// only stops the heartbeat, it never cancels the token.
pub fn spawn_renewal_loop_with_cancellation<F, Fut>(
    label: impl Into<String>,
    ttl_secs: f64,
    renew: F,
) -> (RenewalGuard, CancellationToken)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = std::result::Result<bool, String>> + Send + 'static,
{
    renewal_loop(label, ttl_secs, renew, None)
}

/// The renewal loop behind [`spawn_renewal_loop_with_cancellation`]. With
/// `stop`, the returned token is also cancelled when `stop` is, while the
/// heartbeat keeps running until the guard is dropped: a scheduler job told
/// to stop for shutdown still owns its lease until it has stopped (#5921).
fn renewal_loop<F, Fut>(
    label: impl Into<String>,
    ttl_secs: f64,
    mut renew: F,
    mut stop: Option<CancellationToken>,
) -> (RenewalGuard, CancellationToken)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = std::result::Result<bool, String>> + Send + 'static,
{
    let label = label.into();
    let every = renewal_interval(ttl_secs);
    let held_for = renewal_deadline_after(ttl_secs, every);
    let token = CancellationToken::new();
    let on_loss = token.clone();
    let handle = tokio::spawn(async move {
        // The claim was taken (or last renewed) no later than now.
        let mut deadline = tokio::time::Instant::now() + held_for;
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            let stopped = match stop.clone() {
                Some(stop) => tokio::select! {
                    _ = ticker.tick() => false,
                    _ = stop.cancelled() => true,
                },
                None => {
                    ticker.tick().await;
                    false
                }
            };
            if stopped {
                tracing::info!(claim = %label, "shutdown: telling the job under this claim to stop");
                on_loss.cancel();
                stop = None;
                continue;
            }
            // A renewal that hangs (an unreachable database) must not hold
            // the job past the deadline either.
            let attempted_at = tokio::time::Instant::now();
            let outcome = match tokio::time::timeout_at(deadline, renew()).await {
                Ok(outcome) => outcome,
                Err(_) => Err("renewal did not complete before the lease deadline".to_string()),
            };
            match outcome {
                Ok(true) => deadline = attempted_at + held_for,
                Ok(false) => {
                    tracing::warn!(claim = %label, "claim renewal stopped because ownership was lost");
                    on_loss.cancel();
                    break;
                }
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    tracing::warn!(
                        claim = %label, error = %e,
                        "claim renewal has not succeeded before the lease deadline; stopping \
                         the job, another replica may reclaim the work"
                    );
                    on_loss.cancel();
                    break;
                }
                Err(e) => {
                    tracing::warn!(claim = %label, error = %e, "claim renewal failed; will retry");
                }
            }
        }
    });

    (RenewalGuard { handle }, token)
}

/// Execute a token-guarded claim-extension statement for one claimed row.
///
/// `sql` stays per-table (typed, reviewable — see the module docs) and must
/// bind `$1 = row id`, `$2 = claim token`, `$3 = TTL seconds`, extending the
/// row's claim expiry only while the row is still owned (token + status
/// predicate). Returns whether the claim is still held; `Ok(false)` means the
/// row was reclaimed elsewhere and the caller must stop side effects.
pub async fn renew_row_claim(
    db: &PgPool,
    sql: &str,
    row_id: Uuid,
    claim_token: Uuid,
    ttl_secs: f64,
) -> Result<bool> {
    let result = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(row_id)
        .bind(claim_token)
        .bind(ttl_secs)
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(result.rows_affected() == 1)
}

/// [`spawn_renewal_loop_with_cancellation`] over [`renew_row_claim`]: keep the
/// claim on `row_id` (held under `claim_token`) alive with the per-table
/// extension statement `sql`, and cancel the returned token when it is lost.
pub fn spawn_row_claim_renewal(
    db: PgPool,
    label: impl Into<String>,
    sql: &'static str,
    row_id: Uuid,
    claim_token: Uuid,
    ttl_secs: f64,
) -> (RenewalGuard, CancellationToken) {
    spawn_renewal_loop_with_cancellation(label, ttl_secs, move || {
        let db = db.clone();
        async move {
            renew_row_claim(&db, sql, row_id, claim_token, ttl_secs)
                .await
                .map_err(|e| e.to_string())
        }
    })
}

// ---------------------------------------------------------------------------
// Singleton scheduler leases
// ---------------------------------------------------------------------------

/// The claim tokens of the [`SchedulerLease`]s alive in this process. A
/// lease is alive while its job runs under it; shutdown waits for these
/// before releasing the leases (#5921).
fn live_scheduler_leases() -> &'static std::sync::Mutex<std::collections::HashSet<Uuid>> {
    static LIVE: OnceLock<std::sync::Mutex<std::collections::HashSet<Uuid>>> = OnceLock::new();
    LIVE.get_or_init(Default::default)
}

/// Woken whenever a [`SchedulerLease`] is dropped.
fn live_scheduler_leases_changed() -> &'static tokio::sync::Notify {
    static CHANGED: OnceLock<tokio::sync::Notify> = OnceLock::new();
    CHANGED.get_or_init(tokio::sync::Notify::new)
}

/// Cancelled when shutdown begins: every job running under a scheduler lease
/// with [`SchedulerLease::spawn_renewal_with_cancellation`] is told to stop.
fn scheduler_jobs_stop() -> &'static CancellationToken {
    static STOP: OnceLock<CancellationToken> = OnceLock::new();
    STOP.get_or_init(CancellationToken::new)
}

/// Tell every job running under a scheduler lease in this process to stop
/// (#5921): their lease-loss tokens are cancelled, their heartbeats go on
/// until they have stopped. Called when shutdown begins.
pub fn stop_scheduler_jobs() {
    scheduler_jobs_stop().cancel();
}

/// Wait until no job runs under a scheduler lease in this process, or until
/// `deadline`. Returns the claim tokens of the leases still held by a running
/// job.
pub async fn wait_for_scheduler_jobs(deadline: tokio::time::Instant) -> Vec<Uuid> {
    let live = || -> Vec<Uuid> {
        live_scheduler_leases()
            .lock()
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    };
    loop {
        let changed = live_scheduler_leases_changed().notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let running = live();
        if running.is_empty() {
            return running;
        }
        if tokio::time::timeout_at(deadline, changed).await.is_err() {
            return live();
        }
    }
}

/// A held (or renewed) singleton job lease from `scheduler_leases`.
///
/// Unlike [`crate::services::cluster_lock::ClusterLease`] this is durable
/// state: it survives the claiming process and expires by wall clock, so a
/// crashed holder blocks the job for at most `ttl_secs`. Dropping the struct
/// releases nothing — call [`release`](Self::release) on the happy path or
/// let the TTL lapse.
#[derive(Debug)]
pub struct SchedulerLease {
    job_name: String,
    claim_token: Uuid,
    lease_expires_at: DateTime<Utc>,
}

impl Drop for SchedulerLease {
    /// The job is no longer running under this lease (#5921). Releases
    /// nothing in the database.
    fn drop(&mut self) {
        if let Ok(mut live) = live_scheduler_leases().lock() {
            live.remove(&self.claim_token);
        }
        live_scheduler_leases_changed().notify_waiters();
    }
}

impl SchedulerLease {
    pub fn lease_expires_at(&self) -> DateTime<Utc> {
        self.lease_expires_at
    }

    /// The job this lease is for.
    pub fn job_name(&self) -> &str {
        &self.job_name
    }

    /// This holder's claim on the lease row; a write tied to the lease
    /// checks it is still the row's (#6429).
    pub fn lease_claim_token(&self) -> Uuid {
        self.claim_token
    }

    /// Keep this scheduler lease alive until the returned guard is dropped.
    ///
    /// This is for singleton jobs whose side effects may run longer than one
    /// fixed TTL (large lifecycle cycles, curation syncs, bootstrap
    /// reindexes). The guard aborts the heartbeat on drop; the caller still
    /// releases (or lets the TTL lapse) through its own path.
    ///
    /// A caller that uses this variant deliberately ignores lease-loss
    /// cancellation; prefer [`Self::spawn_renewal_with_cancellation`] and
    /// document at the call site why ignoring the token is acceptable
    /// (#3502).
    pub fn spawn_renewal(&self, db: PgPool, ttl_secs: f64) -> RenewalGuard {
        self.spawn_renewal_with_cancellation(db, ttl_secs).0
    }

    /// Like [`Self::spawn_renewal`], but also hands back the lease-loss
    /// [`CancellationToken`] from
    /// [`spawn_renewal_loop_with_cancellation`]: it is cancelled the moment a
    /// heartbeat reports the lease was lost (`Ok(false)`), meaning another
    /// replica may already own the job and be doing the same work. The
    /// long-running worker must observe the token between items and abort
    /// rather than finish a cycle a second owner is redoing (#3084, #3502).
    /// It is also cancelled when shutdown begins ([`stop_scheduler_jobs`]),
    /// while the heartbeat goes on until the guard is dropped (#5921).
    pub fn spawn_renewal_with_cancellation(
        &self,
        db: PgPool,
        ttl_secs: f64,
    ) -> (RenewalGuard, CancellationToken) {
        let job_name = self.job_name.clone();
        let claim_token = self.claim_token;
        renewal_loop(
            format!("scheduler lease {job_name}"),
            ttl_secs,
            move || {
                let db = db.clone();
                let job_name = job_name.clone();
                async move {
                    renew_scheduler_lease_by_token(&db, &job_name, claim_token, ttl_secs)
                        .await
                        .map(|expires| expires.is_some())
                        .map_err(|e| e.to_string())
                }
            },
            // Shutdown tells the job to stop through the same token (#5921).
            Some(scheduler_jobs_stop().clone()),
        )
    }

    /// Extend the lease by `ttl_secs` from now. Returns `false` (and stops
    /// being the holder) if the lease was lost — expired and re-claimed by
    /// another replica — in which case the caller should stop side effects.
    pub async fn renew(&mut self, db: &PgPool, ttl_secs: f64) -> Result<bool> {
        let renewed =
            renew_scheduler_lease_by_token(db, &self.job_name, self.claim_token, ttl_secs).await?;

        match renewed {
            Some(expires) => {
                self.lease_expires_at = expires;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Release the lease early so another replica can claim the job without
    /// waiting out the TTL. Token-guarded: releasing a lease that was already
    /// lost is a no-op.
    pub async fn release(self, db: &PgPool) {
        let result = sqlx::query(
            r#"
            UPDATE scheduler_leases
            SET lease_expires_at = NOW(), updated_at = NOW()
            WHERE job_name = $1
              AND claim_token = $2
            "#,
        )
        .bind(&self.job_name)
        .bind(self.claim_token)
        .execute(db)
        .await;
        if let Err(e) = result {
            // Harmless: the lease still lapses at its TTL.
            tracing::debug!(job = %self.job_name, error = %e, "scheduler lease release failed");
        }
    }
}

/// Set by [`release_scheduler_leases_held_by`] before it releases anything:
/// from then on every scheduler-lease heartbeat of this process reports the
/// lease lost, which cancels the job running under it (#5921).
static SCHEDULER_HEARTBEATS_STOPPED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

async fn renew_scheduler_lease_by_token(
    db: &PgPool,
    job_name: &str,
    claim_token: Uuid,
    ttl_secs: f64,
) -> Result<Option<DateTime<Utc>>> {
    if SCHEDULER_HEARTBEATS_STOPPED.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(None);
    }
    sqlx::query_scalar(
        r#"
        UPDATE scheduler_leases
        SET lease_expires_at = NOW() + make_interval(secs => $3),
            updated_at = NOW()
        WHERE job_name = $1
          AND claim_token = $2
        RETURNING lease_expires_at
        "#,
    )
    .bind(job_name)
    .bind(claim_token)
    .bind(ttl_secs)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Try to claim the named singleton job lease for `ttl_secs`.
///
/// Returns `Ok(Some(lease))` when this process is the holder — either the
/// lease was absent/expired, or this same `owner_id` already held it (renewal,
/// which keeps a periodic job pinned to its current healthy holder). Returns
/// `Ok(None)` when another live owner holds it; the caller should skip the
/// tick, not error.
///
/// While the process is draining for shutdown (#5921) it claims no new
/// lease and answers `Ok(None)`, so every singleton job skips its tick and
/// another replica takes it over.
pub async fn try_acquire_scheduler_lease(
    db: &PgPool,
    job_name: &str,
    owner_id: &str,
    ttl_secs: f64,
) -> Result<Option<SchedulerLease>> {
    if crate::services::shutdown_drain::is_draining() {
        tracing::debug!(job = %job_name, "draining for shutdown; not claiming the scheduler lease");
        return Ok(None);
    }
    let row: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        r#"
        INSERT INTO scheduler_leases (job_name, owner_id, claim_token, lease_expires_at)
        VALUES ($1, $2, gen_random_uuid(), NOW() + make_interval(secs => $3))
        ON CONFLICT (job_name) DO UPDATE
        SET owner_id = EXCLUDED.owner_id,
            claim_token = EXCLUDED.claim_token,
            lease_expires_at = EXCLUDED.lease_expires_at,
            updated_at = NOW()
        WHERE scheduler_leases.lease_expires_at <= NOW()
           OR scheduler_leases.owner_id = EXCLUDED.owner_id
        RETURNING claim_token, lease_expires_at
        "#,
    )
    .bind(job_name)
    .bind(owner_id)
    .bind(ttl_secs)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(|(claim_token, lease_expires_at)| {
        if let Ok(mut live) = live_scheduler_leases().lock() {
            live.insert(claim_token);
        }
        SchedulerLease {
            job_name: job_name.to_string(),
            claim_token,
            lease_expires_at,
        }
    }))
}

/// Convenience wrapper: claim with the process identity, mapping infra errors
/// to "not the holder" with a warning. Periodic jobs should degrade to
/// skipping a tick when the lease table is unreachable, not crash the loop.
pub async fn try_acquire_scheduler_lease_quiet(
    db: &PgPool,
    job_name: &str,
    ttl_secs: f64,
) -> Option<SchedulerLease> {
    match try_acquire_scheduler_lease(
        db,
        job_name,
        WorkerIdentity::for_process().as_str(),
        ttl_secs,
    )
    .await
    {
        Ok(lease) => lease,
        Err(e) => {
            tracing::warn!(job = %job_name, error = %e, "scheduler lease acquire failed; skipping tick");
            None
        }
    }
}

/// Release the scheduler leases `owner_id` still holds, at the end of a
/// graceful shutdown (#5921), so the next replica claims those jobs on its
/// next tick instead of waiting out each lease's TTL. The leases in
/// `still_running` (claim tokens of jobs still running, from
/// [`wait_for_scheduler_jobs`]) are left to lapse at their TTL, so no other
/// replica starts a job while this one may still be doing it. Returns how
/// many were released; a failure is logged and the leases simply lapse.
///
/// Heartbeats are stopped first, so no renewal by this process can extend a
/// lease after the release: from this call on every renewal reports the
/// lease lost and fires the job's lease-loss token (#3502). A renewal does
/// not itself check the expiry: a job whose lease lapsed during a database
/// stall keeps it as long as no other replica has claimed it.
pub async fn release_scheduler_leases_held_by(
    db: &PgPool,
    owner_id: &str,
    still_running: &[Uuid],
) -> u64 {
    SCHEDULER_HEARTBEATS_STOPPED.store(true, std::sync::atomic::Ordering::Release);
    let result = sqlx::query(
        r#"
        UPDATE scheduler_leases
        SET lease_expires_at = NOW(), updated_at = NOW()
        WHERE owner_id = $1
          AND lease_expires_at > NOW()
          AND claim_token <> ALL($2)
        "#,
    )
    .bind(owner_id)
    .bind(still_running)
    .execute(db)
    .await;
    match result {
        Ok(done) => done.rows_affected(),
        Err(e) => {
            tracing::warn!(error = %e, "could not release this process's scheduler leases; they lapse at their TTL");
            0
        }
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_identity_compose_includes_host_pid_and_boot() {
        let boot = Uuid::new_v4();
        let id = WorkerIdentity::compose(Some("pod-a"), 42, boot);
        assert_eq!(id, format!("pod-a:42:{boot}"));
    }

    #[test]
    fn worker_identity_compose_falls_back_without_host() {
        let boot = Uuid::new_v4();
        assert!(WorkerIdentity::compose(None, 1, boot).starts_with("unknown-host:1:"));
        assert!(WorkerIdentity::compose(Some(""), 1, boot).starts_with("unknown-host:1:"));
    }

    #[test]
    fn worker_identity_for_process_is_stable() {
        let a = WorkerIdentity::for_process().as_str().to_string();
        let b = WorkerIdentity::for_process().as_str().to_string();
        assert_eq!(a, b, "identity must be stable for the process lifetime");
    }

    #[test]
    fn renewal_interval_is_bounded() {
        assert_eq!(renewal_interval(0.0), Duration::from_secs(5));
        assert_eq!(renewal_interval(f64::NAN), Duration::from_secs(5));
        assert_eq!(renewal_interval(f64::INFINITY), Duration::from_secs(5));
        assert_eq!(renewal_interval(90.0), Duration::from_secs(30));
        assert_eq!(renewal_interval(6.0 * 3600.0), Duration::from_secs(300));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_loop_retries_errors_and_stops_after_ownership_loss() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let guard = spawn_renewal_loop("test claim", 15.0, move || {
            let attempt = observed.fetch_add(1, Ordering::SeqCst);
            async move {
                match attempt {
                    0 => Err("temporary database error".to_string()),
                    1 => Ok(true),
                    _ => Ok(false),
                }
            }
        });

        // Let the spawned task create its delayed interval before advancing
        // paused time. The first immediate tick is intentionally consumed by
        // spawn_renewal_loop, so renewal begins one interval later.
        tokio::task::yield_now().await;
        for expected in 1..=3 {
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
            assert_eq!(attempts.load(Ordering::SeqCst), expected);
        }

        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            3,
            "ownership loss must terminate the renewal task"
        );
        drop(guard);
    }

    #[tokio::test(start_paused = true)]
    async fn ownership_loss_cancels_the_cancellation_token() {
        let (guard, cancel) = spawn_renewal_loop_with_cancellation(
            "lost claim",
            15.0,
            move || async move { Ok(false) },
        );

        assert!(
            !cancel.is_cancelled(),
            "token must start uncancelled while the claim is held"
        );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(
            cancel.is_cancelled(),
            "renewal reporting Ok(false) must cancel the in-flight work token"
        );
        drop(guard);
    }

    #[test]
    fn renewal_deadline_keeps_a_margin_before_the_ttl() {
        assert_eq!(
            renewal_deadline_after(15.0, renewal_interval(15.0)),
            Duration::from_secs(10)
        );
        assert_eq!(
            renewal_deadline_after(6.0 * 3600.0, renewal_interval(6.0 * 3600.0)),
            Duration::from_secs(6 * 3600 - 300)
        );
        // A TTL shorter than the minimum interval keeps two thirds of it.
        assert_eq!(
            renewal_deadline_after(3.0, renewal_interval(3.0)),
            Duration::from_secs(2)
        );
        assert_eq!(
            renewal_deadline_after(f64::NAN, renewal_interval(f64::NAN)),
            Duration::from_secs(1) - Duration::from_secs(1) / 3
        );
    }

    /// #6973: a transient error that is followed by a successful renewal
    /// before the lease deadline leaves the job running.
    #[tokio::test(start_paused = true)]
    async fn a_transient_renewal_error_then_success_does_not_cancel_the_token() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let (guard, cancel) =
            spawn_renewal_loop_with_cancellation("flaky claim", 15.0, move || {
                let attempt = observed.fetch_add(1, Ordering::SeqCst);
                async move {
                    if attempt.is_multiple_of(2) {
                        Err("temporary database error".to_string())
                    } else {
                        Ok(true)
                    }
                }
            });

        tokio::task::yield_now().await;
        for _ in 0..8 {
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 8);
        assert!(
            !cancel.is_cancelled(),
            "an error followed by a renewal inside the deadline keeps the claim held"
        );
        drop(guard);
    }

    /// #6973 (RL1): renewal that keeps failing (an owner partitioned from
    /// the database) must stop the job before its lease lapses, as ownership
    /// loss does, rather than retry forever while another replica reclaims.
    #[tokio::test(start_paused = true)]
    async fn renewal_errors_past_the_lease_deadline_cancel_the_token() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let (guard, cancel) =
            spawn_renewal_loop_with_cancellation("partitioned claim", 15.0, move || {
                observed.fetch_add(1, Ordering::SeqCst);
                async { Err("database unreachable".to_string()) }
            });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(
            !cancel.is_cancelled(),
            "one error inside the deadline is retried"
        );

        // Deadline: 15 s TTL less a 5 s margin.
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(
            cancel.is_cancelled(),
            "renewal failing past the lease deadline must stop the job"
        );

        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "the heartbeat stops too"
        );
        drop(guard);
    }

    /// #6973: a renewal that hangs (the database never answers) is cut off
    /// at the lease deadline and stops the job.
    #[tokio::test(start_paused = true)]
    async fn a_hung_renewal_cancels_the_token_at_the_lease_deadline() {
        let (guard, cancel) = spawn_renewal_loop_with_cancellation("hung claim", 15.0, move || {
            std::future::pending::<std::result::Result<bool, String>>()
        });

        tokio::time::sleep(Duration::from_millis(9_900)).await;
        assert!(!cancel.is_cancelled());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            cancel.is_cancelled(),
            "a renewal that never completes must not outlive the lease deadline"
        );
        drop(guard);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_guard_does_not_cancel_the_token() {
        let (guard, cancel) =
            spawn_renewal_loop_with_cancellation("dropped claim", 15.0, move || async move {
                Err("temporary database error".to_string())
            });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(!cancel.is_cancelled());

        // Dropping the guard stops the heartbeat but must not cancel work.
        drop(guard);
        tokio::task::yield_now().await;
        assert!(
            !cancel.is_cancelled(),
            "dropping the guard aborts the heartbeat, never the worker"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_renewal_guard_aborts_before_the_next_heartbeat() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = attempts.clone();
        let guard = spawn_renewal_loop("aborted claim", 15.0, move || {
            observed.fetch_add(1, Ordering::SeqCst);
            async { Ok(true) }
        });

        tokio::task::yield_now().await;
        drop(guard);
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn claimed_exposes_row_and_proof() {
        let expires = Utc::now() + chrono::Duration::seconds(60);
        let token = Uuid::new_v4();
        let claimed = Claimed::from_claim_row(7_i64, token, "w1".to_string(), expires);
        assert_eq!(*claimed, 7);
        assert_eq!(claimed.claim_token(), token);
        assert_eq!(claimed.claimed_by(), "w1");
        assert_eq!(claimed.claim_expires_at(), expires);
        assert_eq!(claimed.into_row(), 7);
    }

    /// Tier-2 (needs DATABASE_URL): full lease lifecycle — claim, contend,
    /// self-renew, token-guarded renew-after-loss, release, reclaim.
    #[tokio::test]
    async fn scheduler_lease_lifecycle() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let job = format!("test-lease-{}", Uuid::new_v4());

        // First claimant wins.
        let lease = try_acquire_scheduler_lease(&pool, &job, "owner-a", 60.0)
            .await
            .expect("query ok")
            .expect("first claim wins");

        // A different owner is refused while the lease is live.
        assert!(
            try_acquire_scheduler_lease(&pool, &job, "owner-b", 60.0)
                .await
                .expect("query ok")
                .is_none(),
            "live lease must not be claimable by another owner"
        );

        // The same owner re-claims (renewal path for periodic ticks).
        let renewed = try_acquire_scheduler_lease(&pool, &job, "owner-a", 60.0)
            .await
            .expect("query ok")
            .expect("same owner must be able to renew");

        // The original lease object lost its token to the renewal above:
        // token-guarded renew must now report the loss.
        let mut stale = lease;
        assert!(
            !stale.renew(&pool, 60.0).await.expect("query ok"),
            "renew with a superseded token must fail"
        );

        // Release frees the job for a different owner immediately.
        renewed.release(&pool).await;
        let taken_over = try_acquire_scheduler_lease(&pool, &job, "owner-b", 60.0)
            .await
            .expect("query ok");
        assert!(
            taken_over.is_some(),
            "released lease must be claimable by another owner"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await;
    }

    /// Tier-2 (#5921): a draining process claims no lease, and at the end of
    /// shutdown it releases only the leases it holds.
    #[tokio::test]
    async fn draining_claims_nothing_and_shutdown_releases_only_our_leases() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::shutdown_drain;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let ours = format!("owner-drain-{}", Uuid::new_v4());
        let theirs = format!("owner-live-{}", Uuid::new_v4());
        let jobs: Vec<String> = (0..3)
            .map(|i| format!("test-drain-{i}-{}", Uuid::new_v4()))
            .collect();
        let mut held = Vec::new();
        for job in &jobs[..2] {
            held.push(
                try_acquire_scheduler_lease(&pool, job, &ours, 600.0)
                    .await
                    .unwrap()
                    .expect("claim"),
            );
        }
        assert!(try_acquire_scheduler_lease(&pool, &jobs[2], &theirs, 600.0)
            .await
            .unwrap()
            .is_some());

        shutdown_drain::begin();
        let fresh = format!("test-drain-fresh-{}", Uuid::new_v4());
        let refused = try_acquire_scheduler_lease(&pool, &fresh, &ours, 600.0).await;
        shutdown_drain::reset_for_test();
        assert!(
            refused.unwrap().is_none(),
            "a draining process must not claim a new scheduler lease"
        );

        assert_eq!(release_scheduler_leases_held_by(&pool, &ours, &[]).await, 2);
        assert_eq!(
            release_scheduler_leases_held_by(&pool, &ours, &[]).await,
            0,
            "releasing again is a no-op"
        );
        for lease in &mut held {
            assert!(
                !lease.renew(&pool, 600.0).await.unwrap(),
                "a heartbeat after the release reports the lease lost, stopping the job"
            );
        }
        // The rest of this test acts as another replica, whose heartbeats run.
        SCHEDULER_HEARTBEATS_STOPPED.store(false, std::sync::atomic::Ordering::Release);
        for job in &jobs[..2] {
            assert!(
                try_acquire_scheduler_lease(&pool, job, &theirs, 600.0)
                    .await
                    .unwrap()
                    .is_some(),
                "a released lease is claimable by another replica at once"
            );
        }
        assert!(
            try_acquire_scheduler_lease(&pool, &jobs[2], &ours, 600.0)
                .await
                .unwrap()
                .is_none(),
            "another replica's lease is untouched"
        );

        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name LIKE 'test-drain-%'")
            .execute(&pool)
            .await;
    }

    /// Tier-2 (#5921, review): a heartbeat renews a lease that lapsed while
    /// the database was unreachable, as long as no other replica claimed it,
    /// so a long stall does not abort a job nobody took over. Once another
    /// replica has claimed it, the heartbeat reports it lost.
    #[tokio::test]
    async fn a_lapsed_lease_nobody_claimed_is_renewed_and_a_reclaimed_one_is_lost() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let job = format!("test-lapse-{}", Uuid::new_v4());
        let mut lease = try_acquire_scheduler_lease(&pool, &job, "owner-stalled", 600.0)
            .await
            .unwrap()
            .expect("claim");
        sqlx::query("UPDATE scheduler_leases SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            lease.renew(&pool, 600.0).await.unwrap(),
            "a lapsed lease that no one claimed is renewed"
        );
        assert!(lease.lease_expires_at() > Utc::now());

        sqlx::query("UPDATE scheduler_leases SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await
            .unwrap();
        let _theirs = try_acquire_scheduler_lease(&pool, &job, "owner-next", 600.0)
            .await
            .unwrap()
            .expect("another replica claims the lapsed lease");
        assert!(
            !lease.renew(&pool, 600.0).await.unwrap(),
            "a lease another replica claimed is lost"
        );
        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await;
    }

    /// Tier-2 (#5921, review): shutdown waits for a job still running under
    /// its lease, up to the deadline, and leaves that lease to lapse rather
    /// than hand the job to another replica while it may still run. A lease
    /// whose job finished during the wait is released.
    #[tokio::test]
    async fn shutdown_waits_for_running_jobs_and_keeps_their_leases() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let owner = format!("owner-jobs-{}", Uuid::new_v4());
        let finishing = format!("test-jobs-finishing-{}", Uuid::new_v4());
        let stuck = format!("test-jobs-stuck-{}", Uuid::new_v4());
        let finishing_lease = try_acquire_scheduler_lease(&pool, &finishing, &owner, 600.0)
            .await
            .unwrap()
            .expect("claim");
        let stuck_lease = try_acquire_scheduler_lease(&pool, &stuck, &owner, 600.0)
            .await
            .unwrap()
            .expect("claim");
        let stuck_token = stuck_lease.lease_claim_token();
        let finishing_token = finishing_lease.lease_claim_token();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(finishing_lease);
        });
        let started = tokio::time::Instant::now();
        let running = wait_for_scheduler_jobs(started + Duration::from_millis(800)).await;
        assert!(
            started.elapsed() >= Duration::from_millis(800),
            "the wait lasts until the deadline while a job still runs"
        );
        assert!(running.contains(&stuck_token), "{running:?}");
        assert!(
            !running.contains(&finishing_token),
            "the job that finished is not still running"
        );

        assert_eq!(
            release_scheduler_leases_held_by(&pool, &owner, &running).await,
            1,
            "only the finished job's lease is released"
        );
        SCHEDULER_HEARTBEATS_STOPPED.store(false, std::sync::atomic::Ordering::Release);
        assert!(
            try_acquire_scheduler_lease(&pool, &finishing, "owner-next", 600.0)
                .await
                .unwrap()
                .is_some(),
            "the finished job is handed over at once"
        );
        assert!(
            try_acquire_scheduler_lease(&pool, &stuck, "owner-next", 600.0)
                .await
                .unwrap()
                .is_none(),
            "the job still running keeps its lease until the TTL"
        );
        drop(stuck_lease);
        let started = tokio::time::Instant::now();
        let leftover: Vec<Uuid> = wait_for_scheduler_jobs(started + Duration::from_secs(5))
            .await
            .into_iter()
            .filter(|t| *t == stuck_token)
            .collect();
        assert!(
            leftover.is_empty(),
            "a dropped lease no longer counts as running"
        );
        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name LIKE 'test-jobs-%'")
            .execute(&pool)
            .await;
    }

    /// #5921 (review): the stop token cancels the job's lease-loss token at
    /// once, and the heartbeat goes on until the guard is dropped, so the
    /// job keeps its lease while it winds down.
    #[tokio::test(start_paused = true)]
    async fn the_shutdown_stop_cancels_the_job_and_the_heartbeat_continues() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let renewals = Arc::new(AtomicUsize::new(0));
        let counted = renewals.clone();
        let stop = CancellationToken::new();
        let (guard, job) = renewal_loop(
            "test",
            15.0,
            move || {
                let counted = counted.clone();
                async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    Ok(true)
                }
            },
            Some(stop.clone()),
        );
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        assert_eq!(renewals.load(Ordering::SeqCst), 1);
        assert!(!job.is_cancelled());
        stop.cancel();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(job.is_cancelled(), "the job is told to stop at once");
        tokio::time::sleep(Duration::from_millis(10_000)).await;
        assert_eq!(
            renewals.load(Ordering::SeqCst),
            3,
            "the heartbeat keeps the lease while the job winds down"
        );
        drop(guard);
    }

    /// Tier-2: an expired lease is reclaimed in place by a new owner.
    #[tokio::test]
    async fn scheduler_lease_expired_is_reclaimable() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let job = format!("test-lease-{}", Uuid::new_v4());

        // Claim with a TTL that is already in the past.
        let _expired = try_acquire_scheduler_lease(&pool, &job, "owner-a", -1.0)
            .await
            .expect("query ok")
            .expect("claim");

        let reclaimed = try_acquire_scheduler_lease(&pool, &job, "owner-b", 60.0)
            .await
            .expect("query ok");
        assert!(
            reclaimed.is_some(),
            "expired lease must be reclaimable by a new owner"
        );

        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await;
    }

    /// #3502: a `SchedulerLease` heartbeat that discovers the lease was
    /// stolen (another replica reclaimed the job) must fire the lease-loss
    /// token so the guarded worker can stop its side effects. Before the
    /// fix, `SchedulerLease::spawn_renewal` discarded the token, so no
    /// consumer could observe the loss.
    ///
    /// Real-time (not `start_paused`): the renewal closure performs real
    /// database I/O, and the pre-steal negative control below depends on a
    /// renewal actually succeeding against the row. TTL 15s puts the
    /// heartbeat at its 5s floor, so the test runs ~6s + one poll window.
    #[tokio::test]
    async fn scheduler_lease_stolen_mid_work_cancels_the_loss_token() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let job = format!("test-lease-loss-{}", Uuid::new_v4());

        let lease = try_acquire_scheduler_lease(&pool, &job, "owner-a", 15.0)
            .await
            .expect("query ok")
            .expect("claim");
        let (guard, lost) = lease.spawn_renewal_with_cancellation(pool.clone(), 15.0);

        // Negative control: while the lease is still ours, a successful
        // renewal (first heartbeat at ~5s) must NOT cancel the token.
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(
            !lost.is_cancelled(),
            "a held lease that renews successfully must leave the loss token alive"
        );

        // Another replica takes the job: overwrite the claim token, exactly
        // what an expired-and-reclaimed row looks like to the old holder.
        sqlx::query(
            "UPDATE scheduler_leases SET claim_token = gen_random_uuid() WHERE job_name = $1",
        )
        .bind(&job)
        .execute(&pool)
        .await
        .expect("steal lease");

        // The next heartbeat (<=5s away, plus DB latency slack) must observe
        // Ok(false) and cancel the token.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !lost.is_cancelled() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            lost.is_cancelled(),
            "losing the scheduler lease to another replica must cancel the loss token"
        );
        drop(guard);

        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await;
    }
}
