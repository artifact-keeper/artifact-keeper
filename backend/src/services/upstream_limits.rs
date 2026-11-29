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
//! `PUT /api/v1/repositories/{key}/upstream-limits`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::stream::BoxStream;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// The `repository_config.key` of a Remote's largest upstream object.
pub const MAX_OBJECT_BYTES_KEY: &str = "upstream_max_object_bytes";

/// The `code` of the `502` for an upstream object over the limit.
pub const OBJECT_TOO_LARGE_CODE: &str = "UPSTREAM_OBJECT_TOO_LARGE";

/// The upstream transfer limits of one Remote. `None` is no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteUpstreamLimits {
    /// Largest object the Remote reads from upstream, in bytes.
    pub max_object_bytes: Option<u64>,
}

/// Parse a stored limit: a positive integer, anything else is no limit.
pub fn parse_limit(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
}

/// Read the stored limits of `repo_id`.
pub async fn load_limits(db: &PgPool, repo_id: Uuid) -> Result<RemoteUpstreamLimits> {
    let max: Option<String> = sqlx::query_scalar(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = $2",
    )
    .bind(repo_id)
    .bind(MAX_OBJECT_BYTES_KEY)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(RemoteUpstreamLimits {
        max_object_bytes: parse_limit(max.as_deref()),
    })
}

/// Store `limits` for `repo_id`: a set limit is upserted, an unset one is
/// deleted, so no row is left that means "off".
pub async fn save_limits(db: &PgPool, repo_id: Uuid, limits: RemoteUpstreamLimits) -> Result<()> {
    save_one(db, repo_id, MAX_OBJECT_BYTES_KEY, limits.max_object_bytes).await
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
    key: String,
    limits: RemoteUpstreamLimits,
    loaded_at: Instant,
    ttl: Duration,
    /// `ak_proxy_upstream_bytes_total{repository=<key>}`.
    bytes: metrics::Counter,
}

/// The process-wide upstream byte ledger of a proxy service. Shared by the
/// upstream clients that replace one another (`with_upstream_settings`).
pub(crate) struct UpstreamLedger {
    db: PgPool,
    entries: RwLock<HashMap<Uuid, Arc<RepoEntry>>>,
}

impl UpstreamLedger {
    pub(crate) fn new(db: PgPool) -> Self {
        Self {
            db,
            entries: RwLock::new(HashMap::new()),
        }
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
        let row: std::result::Result<Option<(String, Option<String>)>, sqlx::Error> =
            sqlx::query_as(
                "SELECT r.key, \
                        (SELECT c.value FROM repository_config c \
                          WHERE c.repository_id = r.id AND c.key = $2) \
                   FROM repositories r WHERE r.id = $1",
            )
            .bind(repo_id)
            .bind(MAX_OBJECT_BYTES_KEY)
            .fetch_optional(&self.db)
            .await;
        let (key, limits, ttl) = match row {
            Ok(Some((key, max))) => (
                key,
                RemoteUpstreamLimits {
                    max_object_bytes: parse_limit(max.as_deref()),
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
        let entry = Arc::new(RepoEntry {
            key: key.clone(),
            limits,
            loaded_at: Instant::now(),
            ttl,
            bytes: crate::services::metrics_service::proxy_upstream_bytes_counter(&key),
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
}

impl UpstreamMeter {
    fn of(entry: Arc<RepoEntry>) -> Self {
        Self {
            entry: Some(entry),
            read: 0,
        }
    }

    /// A meter that counts nothing, for a read that belongs to no Remote.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::default()
    }

    fn max_object_bytes(&self) -> Option<u64> {
        self.entry.as_ref().and_then(|e| e.limits.max_object_bytes)
    }

    fn too_large(&self, what: String, limit: u64) -> AppError {
        let key = self.entry.as_ref().map(|e| e.key.as_str()).unwrap_or("");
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

    /// Refuse a response whose advertised `Content-Length` is over the
    /// Remote's largest object, before any of its body is read.
    pub(crate) fn check_length(&self, content_length: Option<u64>) -> Result<()> {
        match (self.max_object_bytes(), content_length) {
            (Some(limit), Some(len)) if len > limit => {
                Err(self.too_large(format!("it advertises {len} bytes"), limit))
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
        self.read = self.read.saturating_add(n as u64);
        match entry.limits.max_object_bytes {
            Some(limit) if self.read > limit => {
                Err(self.too_large(format!("its body passed {} bytes", self.read), limit))
            }
            _ => Ok(()),
        }
    }

    /// Wrap a streamed upstream body so every chunk it yields is counted.
    pub(crate) fn wrap(
        self,
        body: BoxStream<'static, Result<Bytes>>,
    ) -> BoxStream<'static, Result<Bytes>> {
        if self.entry.is_none() {
            return body;
        }
        Box::pin(MeteredBody {
            body,
            meter: self,
            ended: false,
        })
    }
}

/// A streamed upstream body whose chunks an [`UpstreamMeter`] counts as they
/// are read, whoever reads them: the client, the cache tee or a drain.
struct MeteredBody {
    body: BoxStream<'static, Result<Bytes>>,
    meter: UpstreamMeter,
    /// The body was cut off at a limit; nothing more is read.
    ended: bool,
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
        Arc::new(RepoEntry {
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
