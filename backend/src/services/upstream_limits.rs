//! Per-Remote accounting of the bytes read from upstream (#6400).
//!
//! Every upstream body a Remote reads goes through an [`UpstreamMeter`]: the
//! buffered metadata read counts each chunk as it is accumulated, and a
//! streamed body is wrapped in a [`MeteredBody`]. The count is taken where
//! the bytes come off the upstream connection, not where they reach a
//! client, so the detached fills of #5220 and the drains of #5509 are
//! counted like any other read. `ak_proxy_upstream_bytes_total{repository}`
//! carries it.
//!
//! The meter also enforces a Remote's `upstream_max_object_bytes`: an upstream
//! response that advertises a larger `Content-Length` is refused before its
//! body is read, and a body without one is cut off once it passes the limit,
//! with `502 UPSTREAM_OBJECT_TOO_LARGE` (before #6400 an object over the
//! cache ceiling was only left uncached, and fetched again on every request).
//! The limit is stored as one `repository_config` row, like
//! `on_upstream_not_found`, and set through
//! `PUT /api/v1/repositories/{key}/upstream-limits`. It applies to every
//! upstream body, metadata documents included. A refused object is remembered
//! for [`TOO_LARGE_MARK_TTL`] per upstream URL, so the requests waiting on
//! the refused fill and the ones right after it get the same answer without
//! a second upstream request.
//!
//! The same endpoint sets `upstream_bytes_per_day`, a daily budget of bytes
//! read from upstream (UTC days). Once a Remote has read its budget, a fetch
//! that would contact the upstream is refused with `429
//! UPSTREAM_BUDGET_EXCEEDED` and `Retry-After` until the next UTC midnight;
//! cached content keeps serving, and a stale copy within the stale-if-error
//! grace is served in place of the refusal. A fetch already under way when
//! the budget runs out finishes, so a budget can be overshot by the objects
//! in flight (bound them with `upstream_max_object_bytes`). Bytes are counted
//! in memory and added to `remote_upstream_usage` (one row per Remote) by one
//! flush task per Remote at a time, at most every [`FLUSH_INTERVAL`], started
//! once [`FLUSH_BYTES`] are pending or a read ends; every replica sees the
//! others' reads within [`USAGE_REFRESH`] (one re-read per Remote at a time).
//!
//! A streamed body can also carry an overall deadline
//! (`PROXY_UPSTREAM_STREAM_DEADLINE_SECS`, off by default): the read timeout
//! restarts on every chunk, so without it an upstream that trickles bytes
//! holds the stream for as long as its socket stays open. A body still
//! streaming at the deadline is cut off with an error, logged at WARN and
//! counted as `ak_proxy_upstream_refusals_total{reason="stream_deadline"}`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{DateTime, NaiveDate, Utc};
use futures::stream::BoxStream;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// The `repository_config.key` of a Remote's largest upstream object.
pub const MAX_OBJECT_BYTES_KEY: &str = "upstream_max_object_bytes";

/// The `repository_config.key` of a Remote's daily upstream byte budget.
pub const BYTES_PER_DAY_KEY: &str = "upstream_bytes_per_day";

/// Unflushed bytes after which a read starts a flush of the usage row.
pub const FLUSH_BYTES: u64 = 1024 * 1024;

/// Least time between two writes of one Remote's usage row: one flush runs
/// per Remote at a time, and it writes what accumulated meanwhile at most
/// this often.
pub const FLUSH_INTERVAL: Duration = Duration::from_millis(250);

/// Wait after a failed write of the usage row before the next try.
const FLUSH_RETRY: Duration = Duration::from_secs(5);

/// How long an upstream object found over a Remote's `max_object_bytes` is
/// refused without contacting the upstream again.
pub const TOO_LARGE_MARK_TTL: Duration = Duration::from_secs(60);

/// How old this replica's copy of the usage row may be when a fetch is
/// admitted against the budget.
pub const USAGE_REFRESH: Duration = Duration::from_secs(5);

/// The `code` of the `502` for an upstream object over the limit.
pub const OBJECT_TOO_LARGE_CODE: &str = "UPSTREAM_OBJECT_TOO_LARGE";

/// Whether `err` is a refusal by a Remote's own upstream limits (#6400): the
/// spent daily budget or an object over `max_object_bytes`. Such a refusal is
/// a decision of this server, not an upstream failure: it does not count
/// against a virtual member's breaker, and a virtual answers with it when no
/// other member serves.
pub fn is_limit_refusal(err: &AppError) -> bool {
    match err {
        AppError::QuotaRefused(refusal) => {
            refusal.kind == crate::services::quota::RefusalKind::UpstreamBudget
        }
        AppError::CodedBadGateway { code, .. } => *code == OBJECT_TOO_LARGE_CODE,
        _ => false,
    }
}

/// A copy of a limit refusal ([`is_limit_refusal`]), to answer with later.
pub fn copy_limit_refusal(err: &AppError) -> Option<AppError> {
    match err {
        AppError::QuotaRefused(refusal) if is_limit_refusal(err) => {
            Some(AppError::QuotaRefused(refusal.clone()))
        }
        AppError::CodedBadGateway { code, message } if is_limit_refusal(err) => {
            Some(AppError::CodedBadGateway {
                code,
                message: message.clone(),
            })
        }
        _ => None,
    }
}

/// The upstream transfer limits of one Remote. `None` is no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteUpstreamLimits {
    /// Largest object the Remote reads from upstream, in bytes.
    pub max_object_bytes: Option<u64>,
    /// Bytes the Remote may read from upstream per UTC day.
    pub bytes_per_day: Option<u64>,
}

/// Parse a stored limit: a positive integer, anything else is no limit.
pub fn parse_limit(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
}

/// Read the stored limits of `repo_id`.
pub async fn load_limits(db: &PgPool, repo_id: Uuid) -> Result<RemoteUpstreamLimits> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM repository_config WHERE repository_id = $1 AND key IN ($2, $3)",
    )
    .bind(repo_id)
    .bind(MAX_OBJECT_BYTES_KEY)
    .bind(BYTES_PER_DAY_KEY)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let value = |k: &str| {
        rows.iter()
            .find(|(key, _)| key == k)
            .and_then(|(_, v)| parse_limit(Some(v)))
    };
    Ok(RemoteUpstreamLimits {
        max_object_bytes: value(MAX_OBJECT_BYTES_KEY),
        bytes_per_day: value(BYTES_PER_DAY_KEY),
    })
}

/// The bytes `repo_id` read from upstream today (UTC), as recorded in
/// `remote_upstream_usage`. Reads not yet flushed (at most [`FLUSH_BYTES`]
/// per read in flight) are not included.
pub async fn usage_today(db: &PgPool, repo_id: Uuid) -> Result<u64> {
    let row = read_usage(db, repo_id)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(row
        .filter(|(day, _)| *day == today())
        .map(|(_, bytes)| bytes)
        .unwrap_or(0))
}

/// The current UTC day.
fn today() -> NaiveDate {
    Utc::now().date_naive()
}

/// The next UTC midnight, when a spent budget is renewed.
pub fn next_reset(now: DateTime<Utc>) -> DateTime<Utc> {
    let tomorrow = now.date_naive().succ_opt().unwrap_or(now.date_naive());
    tomorrow
        .and_hms_opt(0, 0, 0)
        .map(|t| t.and_utc())
        .unwrap_or(now)
}

async fn read_usage(
    db: &PgPool,
    repo_id: Uuid,
) -> std::result::Result<Option<(NaiveDate, u64)>, sqlx::Error> {
    let row: Option<(NaiveDate, i64)> =
        sqlx::query_as("SELECT day, bytes FROM remote_upstream_usage WHERE repository_id = $1")
            .bind(repo_id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(day, bytes)| (day, u64::try_from(bytes).unwrap_or(0))))
}

/// Add `bytes` read on `day` to the usage row of `repo_id`; returns the row
/// after the write. A row for an earlier day starts over; a flush for an
/// earlier day than the row's (a read that crossed midnight) adds nothing.
async fn add_usage(
    db: &PgPool,
    repo_id: Uuid,
    day: NaiveDate,
    bytes: u64,
) -> std::result::Result<(NaiveDate, u64), sqlx::Error> {
    let (day, total): (NaiveDate, i64) = sqlx::query_as(
        "INSERT INTO remote_upstream_usage (repository_id, day, bytes) VALUES ($1, $2, $3) \
         ON CONFLICT (repository_id) DO UPDATE SET \
           bytes = CASE \
             WHEN remote_upstream_usage.day = EXCLUDED.day \
               THEN remote_upstream_usage.bytes + EXCLUDED.bytes \
             WHEN remote_upstream_usage.day > EXCLUDED.day THEN remote_upstream_usage.bytes \
             ELSE EXCLUDED.bytes END, \
           day = GREATEST(remote_upstream_usage.day, EXCLUDED.day), \
           updated_at = NOW() \
         RETURNING day, bytes",
    )
    .bind(repo_id)
    .bind(day)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .fetch_one(db)
    .await?;
    Ok((day, u64::try_from(total).unwrap_or(0)))
}

/// Store `limits` for `repo_id`: a set limit is upserted, an unset one is
/// deleted, so no row is left that means "off".
pub async fn save_limits(db: &PgPool, repo_id: Uuid, limits: RemoteUpstreamLimits) -> Result<()> {
    save_one(db, repo_id, MAX_OBJECT_BYTES_KEY, limits.max_object_bytes).await?;
    save_one(db, repo_id, BYTES_PER_DAY_KEY, limits.bytes_per_day).await
}

async fn save_one(db: &PgPool, repo_id: Uuid, key: &str, value: Option<u64>) -> Result<()> {
    let result =
        match value.filter(|v| *v > 0) {
            Some(v) => sqlx::query(
                "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3) \
                 ON CONFLICT (repository_id, key) DO UPDATE SET value = $3, updated_at = NOW()",
            )
            .bind(repo_id)
            .bind(key)
            .bind(v.to_string())
            .execute(db)
            .await,
            None => {
                sqlx::query("DELETE FROM repository_config WHERE repository_id = $1 AND key = $2")
                    .bind(repo_id)
                    .bind(key)
                    .execute(db)
                    .await
            }
        };
    result
        .map(|_| ())
        .map_err(|e| AppError::Database(e.to_string()))
}

/// How long a Remote's key is kept before it is read again.
const ENTRY_TTL: Duration = Duration::from_secs(60);

/// How long a failed read of a Remote's row is remembered, so a database
/// outage does not add a query to every upstream fetch.
const FAILED_ENTRY_TTL: Duration = Duration::from_secs(5);

/// Most Remotes [`UpstreamLedger`] remembers at once.
const MAX_ENTRIES: usize = 4096;

/// What the ledger knows about one Remote.
struct RepoEntry {
    repo_id: Uuid,
    key: String,
    limits: RemoteUpstreamLimits,
    loaded_at: Instant,
    ttl: Duration,
    /// `ak_proxy_upstream_bytes_total{repository=<key>}`.
    bytes: metrics::Counter,
    /// The Remote's budget usage, when it has a budget.
    usage: Option<Arc<UsageCell>>,
    /// The ledger's too-large marks.
    marks: Arc<TooLargeMarks>,
}

/// This replica's view of one Remote's usage row.
#[derive(Debug, Default)]
struct Usage {
    /// The UTC day the figures below are for.
    day: Option<NaiveDate>,
    /// The row's bytes for `day`, as last read or written.
    committed: u64,
    /// Bytes handed to a flush that has not answered yet.
    in_flight: u64,
    /// Bytes read here and not yet handed to a flush.
    pending: u64,
    /// When `committed` was last read from the row.
    refreshed_at: Option<Instant>,
    /// A flush task is running for this Remote.
    flushing: bool,
}

impl Usage {
    /// Start `today` over when the figures are for an earlier day. Bytes not
    /// yet flushed are counted to `today`.
    fn roll(&mut self, today: NaiveDate) {
        if self.day != Some(today) {
            self.day = Some(today);
            self.committed = 0;
            self.refreshed_at = None;
        }
    }

    /// Everything this replica knows was read today.
    fn spent(&self) -> u64 {
        self.committed
            .saturating_add(self.in_flight)
            .saturating_add(self.pending)
    }

    /// Hand the pending bytes to a flush: `(day, bytes)`, or `None` when
    /// there are none.
    fn take_pending(&mut self, today: NaiveDate) -> Option<(NaiveDate, u64)> {
        self.roll(today);
        if self.pending == 0 {
            return None;
        }
        let bytes = std::mem::take(&mut self.pending);
        self.in_flight += bytes;
        Some((today, bytes))
    }

    /// A flush of `bytes` for `day` answered: with the row (`Ok`), or failed,
    /// in which case the bytes go back to pending for the next flush.
    fn flushed(&mut self, day: NaiveDate, bytes: u64, row: Option<(NaiveDate, u64)>) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        match row {
            Some((row_day, total)) => {
                if row_day > day {
                    self.roll(row_day);
                }
                if self.day == Some(row_day) {
                    self.committed = self.committed.max(total);
                }
            }
            None => self.pending = self.pending.saturating_add(bytes),
        }
    }

    /// The row as read: another replica may have added to it.
    fn refreshed(&mut self, today: NaiveDate, row: Option<(NaiveDate, u64)>) {
        self.roll(today);
        if let Some((day, total)) = row {
            if day == today {
                self.committed = self.committed.max(total);
            }
        }
        self.refreshed_at = Some(Instant::now());
    }
}

/// One Remote's budget usage, shared by every read of it in this process.
struct UsageCell {
    repo_id: Uuid,
    db: PgPool,
    state: std::sync::Mutex<Usage>,
    /// Held while the usage row is re-read: one re-read per Remote at a time.
    refresh_lock: tokio::sync::Mutex<()>,
    /// Flush tasks started, for the tests.
    #[cfg(test)]
    flushers_started: std::sync::atomic::AtomicUsize,
}

impl UsageCell {
    fn lock(&self) -> std::sync::MutexGuard<'_, Usage> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Count `n` bytes; start a flush once enough are pending.
    fn add(self: &Arc<Self>, n: u64) {
        let flush = {
            let mut usage = self.lock();
            usage.roll(today());
            usage.pending = usage.pending.saturating_add(n);
            usage.pending >= FLUSH_BYTES && !usage.flushing
        };
        if flush {
            self.flush();
        }
    }

    /// Make sure the pending bytes reach the usage row: start this Remote's
    /// flush task unless one is running (it writes whatever is pending when
    /// it next wakes).
    fn flush(self: &Arc<Self>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        {
            let mut usage = self.lock();
            if usage.flushing || usage.pending == 0 {
                return;
            }
            usage.flushing = true;
        }
        #[cfg(test)]
        self.flushers_started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let cell = Arc::clone(self);
        runtime.spawn(async move { cell.run_flusher().await });
    }

    /// The flush task: write what is pending, wait [`FLUSH_INTERVAL`], and go
    /// on until nothing is pending. One per Remote at a time.
    async fn run_flusher(self: Arc<Self>) {
        loop {
            let taken = {
                let mut usage = self.lock();
                let taken = usage.take_pending(today());
                if taken.is_none() {
                    usage.flushing = false;
                }
                taken
            };
            let Some((day, bytes)) = taken else {
                return;
            };
            let row = match add_usage(&self.db, self.repo_id, day, bytes).await {
                Ok(row) => Some(row),
                Err(err) => {
                    tracing::debug!(
                        repository_id = %self.repo_id,
                        error = %err,
                        "could not record upstream bytes against the Remote's budget; retrying"
                    );
                    None
                }
            };
            let failed = row.is_none();
            self.lock().flushed(day, bytes, row);
            tokio::time::sleep(if failed { FLUSH_RETRY } else { FLUSH_INTERVAL }).await;
        }
    }

    /// The bytes read today, with the row read again when this replica's copy
    /// is older than [`USAGE_REFRESH`]. One re-read per Remote at a time.
    /// While this replica has not read the row yet today (a cold start, a new
    /// day) every caller waits for that first read, so a burst after a
    /// restart cannot be admitted against a budget another replica already
    /// spent; a later re-read lets the others admit on the count already
    /// held.
    async fn spent_today(&self) -> u64 {
        let now = today();
        let (stale, never) = {
            let mut usage = self.lock();
            usage.roll(now);
            (
                usage
                    .refreshed_at
                    .is_none_or(|at| at.elapsed() >= USAGE_REFRESH),
                usage.refreshed_at.is_none(),
            )
        };
        if stale {
            let refresh = if never {
                Some(self.refresh_lock.lock().await)
            } else {
                self.refresh_lock.try_lock().ok()
            };
            if let Some(_refresh) = refresh {
                // Another caller may have read the row while this one waited.
                let still_stale = {
                    let mut usage = self.lock();
                    usage.roll(now);
                    usage
                        .refreshed_at
                        .is_none_or(|at| at.elapsed() >= USAGE_REFRESH)
                };
                if still_stale {
                    match read_usage(&self.db, self.repo_id).await {
                        Ok(row) => self.lock().refreshed(now, row),
                        Err(err) => {
                            tracing::debug!(
                                repository_id = %self.repo_id,
                                error = %err,
                                "could not read the Remote's upstream usage; admitting on this \
                                 replica's count"
                            );
                            self.lock().refreshed_at = Some(Instant::now());
                        }
                    }
                }
            }
        }
        self.lock().spent()
    }
}

/// Upstream URLs found over their Remote's `max_object_bytes`, by Remote and
/// URL: the size that was over, and when.
#[derive(Default)]
struct TooLargeMarks {
    marks: std::sync::Mutex<HashMap<(Uuid, String), (u64, Instant)>>,
}

impl TooLargeMarks {
    fn note(&self, repo_id: Uuid, url: &str, over: u64) {
        let mut marks = self.marks.lock().unwrap_or_else(|p| p.into_inner());
        if marks.len() >= MAX_ENTRIES {
            marks.retain(|_, (_, at)| at.elapsed() < TOO_LARGE_MARK_TTL);
            if marks.len() >= MAX_ENTRIES {
                marks.clear();
            }
        }
        marks.insert((repo_id, url.to_owned()), (over, Instant::now()));
    }

    /// The size `url` was found over the limit at, while the mark is fresh.
    fn get(&self, repo_id: Uuid, url: &str) -> Option<u64> {
        let marks = self.marks.lock().unwrap_or_else(|p| p.into_inner());
        marks
            .get(&(repo_id, url.to_owned()))
            .filter(|(_, at)| at.elapsed() < TOO_LARGE_MARK_TTL)
            .map(|(over, _)| *over)
    }
}

/// The process-wide upstream byte ledger of a proxy service. Shared by the
/// upstream clients that replace one another (`with_upstream_settings`).
pub(crate) struct UpstreamLedger {
    db: PgPool,
    entries: RwLock<HashMap<Uuid, Arc<RepoEntry>>>,
    /// Budget usage per Remote. Kept apart from `entries` so a reload of the
    /// limits keeps the count.
    usage: std::sync::Mutex<HashMap<Uuid, Arc<UsageCell>>>,
    marks: Arc<TooLargeMarks>,
}

impl UpstreamLedger {
    pub(crate) fn new(db: PgPool) -> Self {
        Self {
            db,
            entries: RwLock::new(HashMap::new()),
            usage: std::sync::Mutex::new(HashMap::new()),
            marks: Arc::new(TooLargeMarks::default()),
        }
    }

    fn usage_cell(&self, repo_id: Uuid) -> Arc<UsageCell> {
        let mut usage = self.usage.lock().unwrap_or_else(|p| p.into_inner());
        if usage.len() >= MAX_ENTRIES && !usage.contains_key(&repo_id) {
            // Only cells nobody holds can go; a dropped cell's pending bytes
            // were flushed when its last read ended.
            usage.retain(|_, cell| Arc::strong_count(cell) > 1);
        }
        Arc::clone(usage.entry(repo_id).or_insert_with(|| {
            Arc::new(UsageCell {
                repo_id,
                db: self.db.clone(),
                state: std::sync::Mutex::new(Usage::default()),
                refresh_lock: tokio::sync::Mutex::new(()),
                #[cfg(test)]
                flushers_started: std::sync::atomic::AtomicUsize::new(0),
            })
        }))
    }

    fn cached(&self, repo_id: Uuid) -> Option<Arc<RepoEntry>> {
        let entries = self.entries.read().unwrap_or_else(|p| p.into_inner());
        entries
            .get(&repo_id)
            .filter(|e| e.loaded_at.elapsed() < e.ttl)
            .cloned()
    }

    /// The meter for the upstream reads of Remote `repo_id`.
    pub(crate) async fn meter(&self, repo_id: Uuid) -> UpstreamMeter {
        if let Some(entry) = self.cached(repo_id) {
            return UpstreamMeter::of(entry);
        }
        type Row = (String, Option<String>, Option<String>);
        let row: std::result::Result<Option<Row>, sqlx::Error> = sqlx::query_as(
            "SELECT r.key, \
                    (SELECT c.value FROM repository_config c \
                      WHERE c.repository_id = r.id AND c.key = $2), \
                    (SELECT c.value FROM repository_config c \
                      WHERE c.repository_id = r.id AND c.key = $3) \
               FROM repositories r WHERE r.id = $1",
        )
        .bind(repo_id)
        .bind(MAX_OBJECT_BYTES_KEY)
        .bind(BYTES_PER_DAY_KEY)
        .fetch_optional(&self.db)
        .await;
        let (key, limits, ttl) = match row {
            Ok(Some((key, max, per_day))) => (
                key,
                RemoteUpstreamLimits {
                    max_object_bytes: parse_limit(max.as_deref()),
                    bytes_per_day: parse_limit(per_day.as_deref()),
                },
                ENTRY_TTL,
            ),
            // A repository that is not (or no longer) there is labelled by
            // its id and has no limits.
            Ok(None) => (
                repo_id.to_string(),
                RemoteUpstreamLimits::default(),
                ENTRY_TTL,
            ),
            // An unreadable row fails open (no limits) for a few seconds: the
            // fetch the limit would bound still has its timeouts.
            Err(err) => {
                tracing::debug!(
                    repository_id = %repo_id,
                    error = %err,
                    "could not read the Remote's upstream limits; fetching without them"
                );
                (
                    repo_id.to_string(),
                    RemoteUpstreamLimits::default(),
                    FAILED_ENTRY_TTL,
                )
            }
        };
        let usage = limits.bytes_per_day.map(|_| self.usage_cell(repo_id));
        let entry = Arc::new(RepoEntry {
            repo_id,
            marks: Arc::clone(&self.marks),
            key: key.clone(),
            limits,
            loaded_at: Instant::now(),
            ttl,
            bytes: crate::services::metrics_service::proxy_upstream_bytes_counter(&key),
            usage,
        });
        let mut entries = self.entries.write().unwrap_or_else(|p| p.into_inner());
        if entries.len() >= MAX_ENTRIES {
            entries.retain(|_, e| e.loaded_at.elapsed() < e.ttl);
            if entries.len() >= MAX_ENTRIES {
                entries.clear();
            }
        }
        entries.insert(repo_id, Arc::clone(&entry));
        drop(entries);
        UpstreamMeter::of(entry)
    }

    /// Forget what is cached for `repo_id`, so the next fetch reads it again.
    pub(crate) fn invalidate(&self, repo_id: Uuid) {
        self.entries
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&repo_id);
    }
}

/// Counts the bytes of one upstream read against its Remote and holds the
/// read to the Remote's limits. One meter per response.
#[derive(Default)]
pub(crate) struct UpstreamMeter {
    entry: Option<Arc<RepoEntry>>,
    /// Bytes this read took so far.
    read: u64,
    /// When a streamed body is cut off, and the deadline it stands for.
    deadline: Option<(tokio::time::Instant, Duration)>,
    /// The upstream URL read, for the too-large marks.
    url: Option<String>,
}

impl UpstreamMeter {
    fn of(entry: Arc<RepoEntry>) -> Self {
        Self {
            entry: Some(entry),
            read: 0,
            deadline: None,
            url: None,
        }
    }

    /// The upstream URL this meter reads: a refusal for its size is
    /// remembered under it ([`TOO_LARGE_MARK_TTL`]).
    pub(crate) fn for_url(mut self, url: &str) -> Self {
        if self.max_object_bytes().is_some() {
            self.url = Some(url.to_owned());
        }
        self
    }

    /// Refuse, without contacting the upstream, a URL that was found over the
    /// Remote's `max_object_bytes` within [`TOO_LARGE_MARK_TTL`] and is still
    /// over it: the requests that waited on that fill and the ones right
    /// after it take the same verdict.
    pub(crate) fn check_marked(&self) -> Result<()> {
        let (Some(entry), Some(url), Some(limit)) =
            (&self.entry, &self.url, self.max_object_bytes())
        else {
            return Ok(());
        };
        match entry.marks.get(entry.repo_id, url) {
            Some(over) if over > limit => Err(self.too_large(
                format!("it was found to be over {} bytes moments ago", over - 1),
                limit,
                None,
            )),
            _ => Ok(()),
        }
    }

    /// Cut a streamed body off `deadline` from now (#6400); `None` keeps it
    /// unbounded.
    pub(crate) fn with_deadline(mut self, deadline: Option<Duration>) -> Self {
        self.deadline = deadline.map(|d| (tokio::time::Instant::now() + d, d));
        self
    }

    fn key(&self) -> &str {
        self.entry.as_ref().map(|e| e.key.as_str()).unwrap_or("")
    }

    /// A meter that counts nothing, for a read that belongs to no Remote.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::default()
    }

    fn max_object_bytes(&self) -> Option<u64> {
        self.entry.as_ref().and_then(|e| e.limits.max_object_bytes)
    }

    /// The refusal of an object over `limit`; `over` (a size known to be over
    /// it) is remembered for the URL.
    fn too_large(&self, what: String, limit: u64, over: Option<u64>) -> AppError {
        if let (Some(entry), Some(url), Some(over)) = (&self.entry, &self.url, over) {
            entry.marks.note(entry.repo_id, url, over);
        }
        let key = self.key();
        crate::services::metrics_service::record_proxy_upstream_refusal(key, "max_object_size");
        tracing::warn!(
            repository = %key,
            limit_bytes = limit,
            "upstream object refused: {what} is over the Remote's upstream_max_object_bytes (#6400)"
        );
        AppError::CodedBadGateway {
            code: OBJECT_TOO_LARGE_CODE,
            message: format!(
                "The upstream object is larger than repository '{key}' allows: {what}, \
                 over the {limit}-byte upstream_max_object_bytes"
            ),
        }
    }

    /// Refuse a fetch that would contact the upstream once the Remote has
    /// read its daily budget: `429 UPSTREAM_BUDGET_EXCEEDED` with
    /// `Retry-After` until the next UTC midnight.
    pub(crate) async fn admit(&self) -> Result<()> {
        let Some(entry) = &self.entry else {
            return Ok(());
        };
        let (Some(budget), Some(usage)) = (entry.limits.bytes_per_day, entry.usage.as_ref()) else {
            return Ok(());
        };
        let spent = usage.spent_today().await;
        if spent < budget {
            return Ok(());
        }
        crate::services::metrics_service::record_proxy_upstream_refusal(&entry.key, "budget");
        let now = Utc::now();
        let reset = next_reset(now);
        let retry_after = u64::try_from((reset - now).num_seconds())
            .unwrap_or(0)
            .max(1);
        Err(AppError::QuotaRefused(Box::new(
            crate::services::quota::QuotaRefusal::upstream_budget(
                &entry.key,
                budget,
                spent,
                reset,
                retry_after,
            ),
        )))
    }

    /// Refuse a response whose advertised `Content-Length` is over the
    /// Remote's largest object, before any of its body is read.
    pub(crate) fn check_length(&self, content_length: Option<u64>) -> Result<()> {
        match (self.max_object_bytes(), content_length) {
            (Some(limit), Some(len)) if len > limit => {
                Err(self.too_large(format!("it advertises {len} bytes"), limit, Some(len)))
            }
            _ => Ok(()),
        }
    }

    /// Count `n` bytes read from upstream. `Err` once the read has passed the
    /// Remote's largest object, so the caller stops reading.
    pub(crate) fn record(&mut self, n: usize) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let Some(entry) = &self.entry else {
            return Ok(());
        };
        entry.bytes.increment(n as u64);
        if let Some(usage) = &entry.usage {
            usage.add(n as u64);
        }
        self.read = self.read.saturating_add(n as u64);
        match entry.limits.max_object_bytes {
            Some(limit) if self.read > limit => Err(self.too_large(
                format!("its body passed {} bytes", self.read),
                limit,
                Some(self.read),
            )),
            _ => Ok(()),
        }
    }

    /// Wrap a streamed upstream body so every chunk it yields is counted.
    pub(crate) fn wrap(
        self,
        body: BoxStream<'static, Result<Bytes>>,
    ) -> BoxStream<'static, Result<Bytes>> {
        if self.entry.is_none() && self.deadline.is_none() {
            return body;
        }
        let deadline = self
            .deadline
            .map(|(at, _)| Box::pin(tokio::time::sleep_until(at)));
        Box::pin(MeteredBody {
            body,
            meter: self,
            ended: false,
            deadline,
        })
    }
}

impl Drop for UpstreamMeter {
    /// The read is over: add what it counted to the usage row.
    fn drop(&mut self) {
        if self.read == 0 {
            return;
        }
        if let Some(usage) = self.entry.as_ref().and_then(|e| e.usage.as_ref()) {
            usage.flush();
        }
    }
}

/// A streamed upstream body whose chunks an [`UpstreamMeter`] counts as they
/// are read, whoever reads them: the client, the cache tee or a drain.
struct MeteredBody {
    body: BoxStream<'static, Result<Bytes>>,
    meter: UpstreamMeter,
    /// The body was cut off at a limit; nothing more is read.
    ended: bool,
    /// Fires at the stream deadline.
    deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl MeteredBody {
    fn deadline_passed(&self) -> AppError {
        let key = self.meter.key();
        let secs = self.meter.deadline.map(|(_, d)| d.as_secs()).unwrap_or(0);
        crate::services::metrics_service::record_proxy_upstream_refusal(key, "stream_deadline");
        tracing::warn!(
            repository = %key,
            deadline_secs = secs,
            bytes_read = self.meter.read,
            "a streamed upstream body was still being read at \
             PROXY_UPSTREAM_STREAM_DEADLINE_SECS; aborted (#6400)"
        );
        AppError::BadGateway(format!(
            "Upstream stream aborted: still streaming after the {secs}-second \
             PROXY_UPSTREAM_STREAM_DEADLINE_SECS"
        ))
    }
}

impl futures::Stream for MeteredBody {
    type Item = Result<Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.ended {
            return std::task::Poll::Ready(None);
        }
        if let Some(deadline) = this.deadline.as_mut() {
            if std::future::Future::poll(deadline.as_mut(), cx).is_ready() {
                this.ended = true;
                return std::task::Poll::Ready(Some(Err(this.deadline_passed())));
            }
        }
        let item = futures::ready!(this.body.as_mut().poll_next(cx));
        if let Some(Ok(chunk)) = &item {
            if let Err(err) = this.meter.record(chunk.len()) {
                // Cut off at the limit: the chunk that passed it is not
                // handed on, and the upstream body is dropped with the stream.
                this.ended = true;
                return std::task::Poll::Ready(Some(Err(err)));
            }
        }
        std::task::Poll::Ready(item)
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    fn test_entry(key: &str) -> Arc<RepoEntry> {
        limited_entry(key, RemoteUpstreamLimits::default())
    }

    fn limited_entry(key: &str, limits: RemoteUpstreamLimits) -> Arc<RepoEntry> {
        marked_entry(key, limits, Arc::new(TooLargeMarks::default()))
    }

    fn marked_entry(
        key: &str,
        limits: RemoteUpstreamLimits,
        marks: Arc<TooLargeMarks>,
    ) -> Arc<RepoEntry> {
        Arc::new(RepoEntry {
            repo_id: Uuid::nil(),
            marks,
            usage: None,
            key: key.to_owned(),
            limits,
            loaded_at: Instant::now(),
            ttl: ENTRY_TTL,
            bytes: crate::services::metrics_service::proxy_upstream_bytes_counter(key),
        })
    }

    #[tokio::test]
    async fn a_wrapped_body_yields_every_chunk_unchanged() {
        let chunks: Vec<Result<Bytes>> = vec![
            Ok(Bytes::from_static(b"abc")),
            Ok(Bytes::from_static(b"")),
            Ok(Bytes::from_static(b"defg")),
        ];
        let meter = UpstreamMeter::of(test_entry("meter-unit-6400"));
        let body = meter.wrap(Box::pin(futures::stream::iter(chunks)));
        let out: Vec<Bytes> = body.map(|c| c.unwrap()).collect().await;
        assert_eq!(out.concat(), b"abcdefg");
    }

    #[test]
    fn the_none_meter_leaves_a_body_unwrapped_and_counts_nothing() {
        let mut meter = UpstreamMeter::none();
        assert!(meter.record(10).is_ok());
        assert!(meter.check_length(Some(u64::MAX)).is_ok());
        assert!(meter.entry.is_none());
    }

    fn day(d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 11, d).unwrap()
    }

    #[test]
    fn usage_counts_pending_in_flight_and_committed_bytes() {
        let mut u = Usage::default();
        u.roll(day(29));
        u.pending = 300;
        let (d, taken) = u.take_pending(day(29)).unwrap();
        assert_eq!((d, taken, u.pending, u.in_flight), (day(29), 300, 0, 300));
        u.pending = 50;
        assert_eq!(u.spent(), 350, "in-flight bytes still count");
        // The row answers with this flush and another replica's 1000 bytes.
        u.flushed(day(29), 300, Some((day(29), 1300)));
        assert_eq!((u.committed, u.in_flight, u.spent()), (1300, 0, 1350));
        // A failed flush puts its bytes back.
        let (_, taken) = u.take_pending(day(29)).unwrap();
        u.flushed(day(29), taken, None);
        assert_eq!((u.pending, u.in_flight, u.spent()), (50, 0, 1350));
        assert!(u.take_pending(day(29)).is_some());
        assert!(u.take_pending(day(29)).is_none(), "nothing left to flush");
    }

    #[test]
    fn usage_starts_over_on_a_new_day() {
        let mut u = Usage::default();
        u.refreshed(day(28), Some((day(28), 5000)));
        assert_eq!(u.spent(), 5000);
        // A row read today that is still yesterday's counts nothing.
        u.refreshed(day(29), Some((day(28), 5000)));
        assert_eq!(u.spent(), 0);
        // A refresh never lowers what this replica already counted.
        u.committed = 700;
        u.refreshed(day(29), Some((day(29), 600)));
        assert_eq!(u.spent(), 700);
        // A flush answered by a row already on the next day rolls over.
        u.in_flight = 10;
        u.flushed(day(29), 10, Some((day(30), 10)));
        assert_eq!((u.day, u.committed), (Some(day(30)), 10));
    }

    #[test]
    fn next_reset_is_the_next_utc_midnight() {
        use chrono::TimeZone;
        let now = Utc.with_ymd_and_hms(2026, 11, 29, 22, 30, 0).unwrap();
        assert_eq!(
            next_reset(now),
            Utc.with_ymd_and_hms(2026, 11, 30, 0, 0, 0).unwrap()
        );
        let midnight = Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap();
        assert_eq!(
            next_reset(midnight),
            Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap()
        );
    }

    #[tokio::test]
    async fn a_meter_without_a_budget_admits_everything() {
        let meter = UpstreamMeter::of(limited_entry("nobudget-unit-6400", max(10)));
        assert!(meter.admit().await.is_ok());
        assert!(UpstreamMeter::none().admit().await.is_ok());
    }

    /// The budget end to end against the database: bytes one replica reads
    /// are flushed to the usage row, and another replica refuses the next
    /// fetch with the 429 once the budget is spent.
    #[tokio::test]
    async fn a_spent_budget_refuses_the_next_fetch_on_every_replica_db_6400() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "remote", "generic").await;
        let limits = RemoteUpstreamLimits {
            max_object_bytes: None,
            bytes_per_day: Some(100),
        };
        save_limits(&pool, repo_id, limits).await.expect("save");
        assert_eq!(load_limits(&pool, repo_id).await.expect("load"), limits);

        let ledger = UpstreamLedger::new(pool.clone());
        let mut meter = ledger.meter(repo_id).await;
        meter.admit().await.expect("an unspent budget admits");
        meter.record(150).expect("no object limit");
        drop(meter);
        let mut recorded = 0;
        for _ in 0..100 {
            recorded = usage_today(&pool, repo_id).await.expect("usage");
            if recorded >= 150 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(recorded, 150, "the read is flushed when it ends");

        for (who, l) in [
            ("this replica", &ledger),
            ("another replica", &UpstreamLedger::new(pool.clone())),
        ] {
            match l.meter(repo_id).await.admit().await {
                Err(AppError::QuotaRefused(r)) => {
                    assert_eq!(r.code(), "UPSTREAM_BUDGET_EXCEEDED", "{who}");
                    assert_eq!(r.repository.as_deref(), Some(key.as_str()), "{who}");
                    assert_eq!(r.used_bytes, Some(150), "{who}");
                    assert!(r.retry_after_seconds.unwrap_or(0) >= 1, "{who}");
                }
                other => panic!("{who}: expected the budget refusal, got {other:?}"),
            }
        }

        // A burst on a replica that has not read the row yet (a restart) waits
        // for the first read instead of admitting on a count of zero.
        let cold = UpstreamLedger::new(pool.clone());
        let burst = futures::future::join_all((0..16).map(|_| {
            let cold = &cold;
            async move { cold.meter(repo_id).await.admit().await }
        }))
        .await;
        let admitted = burst.iter().filter(|r| r.is_ok()).count();
        assert_eq!(
            admitted, 0,
            "{admitted} of 16 cold-replica requests overshot the spent budget"
        );

        // Many reads in a burst share one flush task, which writes them all.
        let cell = ledger.usage_cell(repo_id);
        let started = cell
            .flushers_started
            .load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..40 {
            let mut m = ledger.meter(repo_id).await;
            m.record(FLUSH_BYTES as usize).expect("no object limit");
        }
        let mut total = 0;
        for _ in 0..200 {
            total = usage_today(&pool, repo_id).await.expect("usage");
            if total >= 150 + 40 * FLUSH_BYTES {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(total, 150 + 40 * FLUSH_BYTES, "every byte reaches the row");
        let flushers = cell
            .flushers_started
            .load(std::sync::atomic::Ordering::SeqCst)
            - started;
        assert!(
            flushers <= 2,
            "40 reads of a MiB each started {flushers} flush tasks, expected one or two"
        );

        // Raising the budget applies at once after an invalidation.
        save_limits(
            &pool,
            repo_id,
            RemoteUpstreamLimits {
                bytes_per_day: Some(1 << 40),
                ..limits
            },
        )
        .await
        .expect("raise");
        ledger.invalidate(repo_id);
        ledger
            .meter(repo_id)
            .await
            .admit()
            .await
            .expect("a raised budget admits again");

        // Clearing both limits deletes the rows.
        save_limits(&pool, repo_id, RemoteUpstreamLimits::default())
            .await
            .expect("clear");
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM repository_config WHERE repository_id = $1 AND key IN ($2, $3)",
        )
        .bind(repo_id)
        .bind(MAX_OBJECT_BYTES_KEY)
        .bind(BYTES_PER_DAY_KEY)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(left, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_trickling_body_is_cut_off_at_the_stream_deadline() {
        // One chunk a second, for ever.
        let trickle = futures::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Some((Ok(Bytes::from_static(b"x")), ()))
        });
        let meter = UpstreamMeter::none().with_deadline(Some(Duration::from_secs(5)));
        let mut body = meter.wrap(Box::pin(trickle));
        let mut ok = 0;
        let err = loop {
            match body.next().await {
                Some(Ok(_)) => ok += 1,
                Some(Err(e)) => break e,
                None => panic!("the body ended without the deadline error"),
            }
        };
        assert!(
            matches!(err, AppError::BadGateway(ref m) if m.contains("STREAM_DEADLINE")),
            "{err:?}"
        );
        assert!((4..=5).contains(&ok), "chunks before the deadline: {ok}");
        assert!(body.next().await.is_none(), "nothing after the abort");
    }

    #[tokio::test]
    async fn without_a_deadline_or_a_remote_the_body_is_not_wrapped() {
        let body: BoxStream<'static, Result<Bytes>> =
            Box::pin(futures::stream::iter(vec![Ok(Bytes::from_static(b"a"))]));
        let out: Vec<_> = UpstreamMeter::none()
            .with_deadline(None)
            .wrap(body)
            .collect()
            .await;
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_url_found_too_large_is_refused_again_without_a_fetch_while_still_over() {
        let marks = Arc::new(TooLargeMarks::default());
        let at = |limit| marked_entry("marks-unit-6400", max(limit), Arc::clone(&marks));
        let first = UpstreamMeter::of(at(1000)).for_url("http://up/big");
        assert!(first.check_marked().is_ok(), "nothing marked yet");
        assert!(first.check_length(Some(4096)).is_err());
        // The next request for the URL is refused before it is sent.
        match UpstreamMeter::of(at(1000))
            .for_url("http://up/big")
            .check_marked()
        {
            Err(AppError::CodedBadGateway { code, .. }) => assert_eq!(code, OBJECT_TOO_LARGE_CODE),
            other => panic!("expected the remembered refusal, got {other:?}"),
        }
        assert!(
            UpstreamMeter::of(at(1000))
                .for_url("http://up/small")
                .check_marked()
                .is_ok(),
            "another URL is not affected"
        );
        assert!(
            UpstreamMeter::of(at(8192))
                .for_url("http://up/big")
                .check_marked()
                .is_ok(),
            "a raised limit lets it through"
        );
        // A chunked body cut off marks the bytes it passed.
        let mut chunked = UpstreamMeter::of(at(1000)).for_url("http://up/chunked");
        assert!(chunked.record(1500).is_err());
        assert!(UpstreamMeter::of(at(1000))
            .for_url("http://up/chunked")
            .check_marked()
            .is_err());
        assert!(UpstreamMeter::of(at(1500))
            .for_url("http://up/chunked")
            .check_marked()
            .is_ok());
    }

    #[test]
    fn limit_refusals_are_told_apart_from_upstream_failures() {
        let budget = AppError::QuotaRefused(Box::new(
            crate::services::quota::QuotaRefusal::upstream_budget("r", 1, 2, Utc::now(), 1),
        ));
        let large = AppError::CodedBadGateway {
            code: OBJECT_TOO_LARGE_CODE,
            message: "m".into(),
        };
        let short = AppError::CodedBadGateway {
            code: "UPSTREAM_SHORT_BODY",
            message: "m".into(),
        };
        assert!(is_limit_refusal(&budget) && is_limit_refusal(&large));
        assert!(!is_limit_refusal(&short));
        assert!(!is_limit_refusal(&AppError::BadGateway("x".into())));
        assert!(matches!(
            copy_limit_refusal(&budget),
            Some(AppError::QuotaRefused(_))
        ));
        assert!(copy_limit_refusal(&short).is_none());
    }

    #[test]
    fn parse_limit_takes_positive_integers_only() {
        assert_eq!(parse_limit(Some("1048576")), Some(1_048_576));
        assert_eq!(parse_limit(Some(" 7 ")), Some(7));
        assert_eq!(parse_limit(Some("0")), None);
        assert_eq!(parse_limit(Some("-1")), None);
        assert_eq!(parse_limit(Some("lots")), None);
        assert_eq!(parse_limit(None), None);
    }

    fn max(limit: u64) -> RemoteUpstreamLimits {
        RemoteUpstreamLimits {
            max_object_bytes: Some(limit),
            bytes_per_day: None,
        }
    }

    #[test]
    fn an_advertised_length_over_the_limit_is_refused_before_the_body() {
        let meter = UpstreamMeter::of(limited_entry("max-unit-6400", max(100)));
        assert!(meter.check_length(Some(100)).is_ok());
        assert!(meter.check_length(None).is_ok());
        match meter.check_length(Some(101)) {
            Err(AppError::CodedBadGateway { code, message }) => {
                assert_eq!(code, OBJECT_TOO_LARGE_CODE);
                assert!(message.contains("max-unit-6400"), "{message}");
            }
            other => panic!("expected UPSTREAM_OBJECT_TOO_LARGE, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_body_without_a_length_is_cut_off_past_the_limit() {
        let chunks: Vec<Result<Bytes>> = (0..10)
            .map(|_| Ok(Bytes::from_static(&[7u8; 40])))
            .collect();
        let polled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&polled);
        let inner = futures::stream::iter(chunks).inspect(move |_| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let meter = UpstreamMeter::of(limited_entry("chunked-unit-6400", max(100)));
        let mut body = meter.wrap(Box::pin(inner));
        let mut ok = 0;
        let mut errors = 0;
        while let Some(item) = body.next().await {
            match item {
                Ok(chunk) => ok += chunk.len(),
                Err(AppError::CodedBadGateway { code, .. }) => {
                    assert_eq!(code, OBJECT_TOO_LARGE_CODE);
                    errors += 1;
                }
                Err(other) => panic!("unexpected error {other:?}"),
            }
        }
        assert_eq!(ok, 80, "two 40-byte chunks fit under 100 bytes");
        assert_eq!(errors, 1, "the body ends with one error");
        assert_eq!(
            polled.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "no chunk is read after the one that passed the limit"
        );
    }
}
