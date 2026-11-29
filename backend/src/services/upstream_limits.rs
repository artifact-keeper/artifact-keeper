//! Per-Remote accounting of the bytes read from upstream (#6400).
//!
//! Every upstream body a Remote reads goes through an [`UpstreamMeter`]: the
//! buffered metadata read counts each chunk as it is accumulated, and a
//! streamed body is wrapped in a [`MeteredBody`]. The count is taken where
//! the bytes come off the upstream connection, not where they reach a
//! client, so the detached fills of #5220 and the drains of #5509 are
//! counted like any other read. `ak_proxy_upstream_bytes_total{repository}`
//! carries it.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::stream::BoxStream;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::Result;

/// How long a Remote's key is kept before it is read again.
const ENTRY_TTL: Duration = Duration::from_secs(60);

/// How long a failed read of a Remote's row is remembered, so a database
/// outage does not add a query to every upstream fetch.
const FAILED_ENTRY_TTL: Duration = Duration::from_secs(5);

/// Most Remotes [`UpstreamLedger`] remembers at once.
const MAX_ENTRIES: usize = 4096;

/// What the ledger knows about one Remote.
struct RepoEntry {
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
            return UpstreamMeter { entry: Some(entry) };
        }
        let row: std::result::Result<Option<String>, sqlx::Error> =
            sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
                .bind(repo_id)
                .fetch_optional(&self.db)
                .await;
        let (key, ttl) = match row {
            Ok(Some(key)) => (key, ENTRY_TTL),
            // A repository that is not (or no longer) there is labelled by
            // its id; nothing else reads the entry.
            Ok(None) => (repo_id.to_string(), ENTRY_TTL),
            Err(err) => {
                tracing::debug!(
                    repository_id = %repo_id,
                    error = %err,
                    "could not read the Remote for upstream byte accounting; labelling by id"
                );
                (repo_id.to_string(), FAILED_ENTRY_TTL)
            }
        };
        let entry = Arc::new(RepoEntry {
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
        UpstreamMeter { entry: Some(entry) }
    }
}

/// Counts the bytes of one upstream read against its Remote.
#[derive(Clone, Default)]
pub(crate) struct UpstreamMeter {
    entry: Option<Arc<RepoEntry>>,
}

impl UpstreamMeter {
    /// A meter that counts nothing, for a read that belongs to no Remote.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// Count `n` bytes read from upstream.
    pub(crate) fn record(&self, n: usize) {
        if n == 0 {
            return;
        }
        if let Some(entry) = &self.entry {
            entry.bytes.increment(n as u64);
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
        Box::pin(MeteredBody { body, meter: self })
    }
}

/// A streamed upstream body whose chunks an [`UpstreamMeter`] counts as they
/// are read, whoever reads them: the client, the cache tee or a drain.
struct MeteredBody {
    body: BoxStream<'static, Result<Bytes>>,
    meter: UpstreamMeter,
}

impl futures::Stream for MeteredBody {
    type Item = Result<Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let item = futures::ready!(self.body.as_mut().poll_next(cx));
        if let Some(Ok(chunk)) = &item {
            self.meter.record(chunk.len());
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
        Arc::new(RepoEntry {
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
        let meter = UpstreamMeter {
            entry: Some(test_entry("meter-unit-6400")),
        };
        let body = meter.wrap(Box::pin(futures::stream::iter(chunks)));
        let out: Vec<Bytes> = body.map(|c| c.unwrap()).collect().await;
        assert_eq!(out.concat(), b"abcdefg");
    }

    #[test]
    fn the_none_meter_leaves_a_body_unwrapped_and_counts_nothing() {
        let meter = UpstreamMeter::none();
        meter.record(10);
        assert!(meter.entry.is_none());
    }
}
