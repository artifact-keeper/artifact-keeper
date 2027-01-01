//! A test double that forwards to another backend and records the largest
//! single buffer that passed through it (#6637), so a test can prove that a
//! large object moved in bounded chunks instead of as one `Bytes`.

use super::{PutStreamResult, StorageBackend};
use crate::error::Result;
use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use futures::StreamExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Forwards the required calls and `get_stream` to `inner`. `get` and `put`
/// (the whole-object calls) are counted; every buffer read or written, whole
/// or streamed, updates the high-water mark [`Self::largest_buffer`].
///
/// `put_file` is deliberately NOT forwarded: the trait default streams the
/// file through [`StorageBackend::put_stream`] in 256 KiB chunks, which is
/// what gets recorded. An `inner` backend's own `put_file` override (the
/// filesystem copy, Azure's block upload) is therefore not exercised through
/// this wrapper, and every other provided method runs its trait default too.
pub(crate) struct RecordingStorage {
    inner: Arc<dyn StorageBackend>,
    whole_object_calls: AtomicUsize,
    stream_reads: AtomicUsize,
    largest_buffer: Arc<AtomicUsize>,
}

impl RecordingStorage {
    pub(crate) fn new(inner: Arc<dyn StorageBackend>) -> Self {
        Self {
            inner,
            whole_object_calls: AtomicUsize::new(0),
            stream_reads: AtomicUsize::new(0),
            largest_buffer: Arc::default(),
        }
    }

    /// Calls to `get` or `put`, which move an object as one buffer.
    pub(crate) fn whole_object_calls(&self) -> usize {
        self.whole_object_calls.load(Ordering::SeqCst)
    }

    /// Number of attempts to open a storage read stream.
    pub(crate) fn stream_reads(&self) -> usize {
        self.stream_reads.load(Ordering::SeqCst)
    }

    /// The largest single buffer read or written so far.
    pub(crate) fn largest_buffer(&self) -> usize {
        self.largest_buffer.load(Ordering::SeqCst)
    }

    fn record(&self, len: usize) {
        self.largest_buffer.fetch_max(len, Ordering::SeqCst);
    }

    fn recording(
        &self,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> BoxStream<'static, Result<Bytes>> {
        let high_water = self.largest_buffer.clone();
        Box::pin(stream.inspect(move |chunk| {
            if let Ok(bytes) = chunk {
                high_water.fetch_max(bytes.len(), Ordering::SeqCst);
            }
        }))
    }
}

#[async_trait]
impl StorageBackend for RecordingStorage {
    async fn put(&self, key: &str, content: Bytes) -> Result<()> {
        self.whole_object_calls.fetch_add(1, Ordering::SeqCst);
        self.record(content.len());
        self.inner.put(key, content).await
    }

    async fn get(&self, key: &str) -> Result<Bytes> {
        self.whole_object_calls.fetch_add(1, Ordering::SeqCst);
        let bytes = self.inner.get(key).await?;
        self.record(bytes.len());
        Ok(bytes)
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }

    async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        self.stream_reads.fetch_add(1, Ordering::SeqCst);
        let stream = self.inner.get_stream(key).await?;
        Ok(self.recording(stream))
    }

    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        self.inner.put_stream(key, self.recording(stream)).await
    }
}
