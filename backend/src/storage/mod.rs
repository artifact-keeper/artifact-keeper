//! Storage backends.

pub mod azure;
pub mod filesystem;
pub mod gcs;
pub mod keys;
pub mod path_format;
pub(crate) mod public_endpoint;
#[cfg(test)]
pub(crate) mod recording;
pub mod registry;
pub mod s3;
pub mod upload_staging;
pub mod verify;

pub use crate::error::storage_failure::{self as failure, StorageFailure};
pub use keys::StorageKeyScheme;
pub use path_format::StoragePathFormat;
pub use registry::{backend_is_repo_isolated, StorageLocation, StorageRegistry};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use std::time::Duration;

use crate::error::Result;

/// Default for `STORAGE_CONNECT_TIMEOUT_SECS`: how long one connection
/// attempt to the object store may take (#5649).
pub const DEFAULT_STORAGE_CONNECT_TIMEOUT_SECS: u64 = 3;

/// Default for `STORAGE_OPERATION_TIMEOUT_SECS`: how long one control-plane
/// storage request (head, exists, list, delete) keeps retrying before it
/// gives up (#5649).
pub const DEFAULT_STORAGE_OPERATION_TIMEOUT_SECS: u64 = 15;

/// Default for `STORAGE_BULK_RETRY_TIMEOUT_SECS`: the retry budget of one
/// payload request (get/put, multipart part, copy). `object_store` counts it
/// from the start of the request, so it has to outlast a long transfer;
/// 180s is `object_store`'s own default (#5649).
pub const DEFAULT_STORAGE_BULK_RETRY_TIMEOUT_SECS: u64 = 180;

/// Longest pause between two retries of one storage request. The retry budget
/// is checked before each pause, so the pause is what a request can overrun
/// its budget by; `object_store`'s default lets it grow to 15s.
pub const STORAGE_MAX_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// Connect and retry bounds for object-store requests (#5649).
///
/// Without them a stopped MinIO made every upload and download hang: each
/// attempt to reach the gone host waited out `object_store`'s 5s connect
/// timeout, backoff grew to 15s, and failed attempts were retried for up to
/// three minutes, so a client gave up on its own timeout long before the
/// server answered. With them a request against an unreachable store answers
/// `503 STORAGE_UNAVAILABLE` with `Retry-After` within about 15-30s: the
/// connect timeout and the [`STORAGE_MAX_RETRY_BACKOFF`] cap bound each
/// attempt, `operation` bounds the retries of a control-plane request, and a
/// fixed retry count bounds a payload request (see `s3_retry_config`).
///
/// `bulk_retry` is deliberately long: `object_store` measures it from the
/// start of the request and checks it only after a failure, so a shorter
/// budget would take every retry away from a transfer that has been running
/// longer than it. A transfer that is making progress is governed by
/// `S3_BULK_TIMEOUT_SECS`, and a single control-plane request by
/// `S3_CONTROL_TIMEOUT_SECS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageTimeouts {
    /// `STORAGE_CONNECT_TIMEOUT_SECS`: one TCP/TLS connection attempt.
    pub connect: Duration,
    /// `STORAGE_OPERATION_TIMEOUT_SECS`: no retry of a failed control-plane
    /// request is started once it has been running this long.
    pub operation: Duration,
    /// `STORAGE_BULK_RETRY_TIMEOUT_SECS`: the same for a payload request.
    pub bulk_retry: Duration,
}

impl Default for StorageTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(DEFAULT_STORAGE_CONNECT_TIMEOUT_SECS),
            operation: Duration::from_secs(DEFAULT_STORAGE_OPERATION_TIMEOUT_SECS),
            bulk_retry: Duration::from_secs(DEFAULT_STORAGE_BULK_RETRY_TIMEOUT_SECS),
        }
    }
}

impl StorageTimeouts {
    /// Read `STORAGE_CONNECT_TIMEOUT_SECS`, `STORAGE_OPERATION_TIMEOUT_SECS`
    /// and `STORAGE_BULK_RETRY_TIMEOUT_SECS`.
    pub fn from_env() -> Self {
        let var = |name| std::env::var(name).ok();
        Self::from_values(
            var("STORAGE_CONNECT_TIMEOUT_SECS").as_deref(),
            var("STORAGE_OPERATION_TIMEOUT_SECS").as_deref(),
            var("STORAGE_BULK_RETRY_TIMEOUT_SECS").as_deref(),
        )
    }

    /// Parse the three settings. A missing, zero or unparsable value keeps
    /// its default: an unbounded wait is exactly what #5649 removed, so it
    /// cannot be configured back in by accident.
    pub fn from_values(
        connect: Option<&str>,
        operation: Option<&str>,
        bulk_retry: Option<&str>,
    ) -> Self {
        fn secs(name: &str, raw: Option<&str>, default: u64) -> Duration {
            match raw.map(str::trim) {
                None | Some("") => Duration::from_secs(default),
                Some(v) => match v.parse::<u64>() {
                    Ok(n) if n > 0 => Duration::from_secs(n),
                    _ => {
                        tracing::warn!(
                            setting = name,
                            value = v,
                            default,
                            "ignoring invalid storage timeout; it must be a whole number of \
                             seconds above zero"
                        );
                        Duration::from_secs(default)
                    }
                },
            }
        }
        Self {
            connect: secs(
                "STORAGE_CONNECT_TIMEOUT_SECS",
                connect,
                DEFAULT_STORAGE_CONNECT_TIMEOUT_SECS,
            ),
            operation: secs(
                "STORAGE_OPERATION_TIMEOUT_SECS",
                operation,
                DEFAULT_STORAGE_OPERATION_TIMEOUT_SECS,
            ),
            bulk_retry: secs(
                "STORAGE_BULK_RETRY_TIMEOUT_SECS",
                bulk_retry,
                DEFAULT_STORAGE_BULK_RETRY_TIMEOUT_SECS,
            ),
        }
    }
}

/// Key namespaces that are anchored at the **bucket root**, never under the
/// configured `S3_PREFIX`.
///
/// One bucket holds two kinds of object and they do NOT share a key layout:
///
/// * **Artifact bytes** — written under `S3_PREFIX` by primary storage, so a
///   deployment can share a bucket with other applications (#3171); on the
///   filesystem backend the equivalent scope is the repository's own
///   directory, `<STORAGE_PATH>/<repo_key>`.
/// * **Proxy-cache content** — `proxy-cache/<repo_key>/<path>/__content__`
///   plus its `__cache_meta__.json` sidecar, and the per-write staging objects
///   under `proxy-cache-staging/` — written at the bucket root (#1555).
///
/// Which layout applied used to depend on *which handle a caller happened to
/// hold*: a `StorageRole::ProxyCache` handle forced the prefix off while a
/// `StorageRole::ArtifactSource` handle kept it. Every reader of a proxy-cache
/// key therefore had to guess, and the ones that guessed wrong addressed
/// `<S3_PREFIX>/proxy-cache/...` — a key nothing ever writes. On a prefixed
/// deployment those reads missed every time while the object sat untouched at
/// the root (#3368), and the miss-recovery write-back then deposited a second,
/// permanently unread copy under the prefix.
///
/// Anchoring the layout to the **key** instead of to the handle makes that
/// class of mistake unrepresentable: both handles resolve a proxy-cache key to
/// the same physical object, whatever `S3_PREFIX` is set to.
///
/// These are reserved namespaces. No repository format writes artifact bytes
/// here — hosted keys are `<format>/...` — and the storage-accounting queries
/// already treat `proxy-cache/%` as "not a hosted artifact".
pub const BUCKET_ROOT_KEY_NAMESPACES: &[&str] = &["proxy-cache/", "proxy-cache-staging/"];

/// Whether `key` lives in a [`BUCKET_ROOT_KEY_NAMESPACES`] namespace and must
/// therefore be resolved at the shared root rather than under whatever scope
/// the calling handle was built for.
///
/// Two backends have such a scope, and both are affected:
///
/// * **S3** — the scope is the `S3_PREFIX` key prefix, applied by
///   `make_full_key`.
/// * **Filesystem** — the scope is the ROOT DIRECTORY. The proxy cache writes
///   through a handle rooted at `STORAGE_PATH`, while an `artifacts` row is
///   read through one rooted at `<STORAGE_PATH>/<repo_key>`
///   (`StorageRegistry::backend_for`), so the same key named two different
///   files. Same defect, different spelling, and on the DEFAULT backend.
///
/// GCS and Azure register one shared instance with no per-repository or
/// per-prefix scope, so they resolve every key identically and are unaffected.
pub fn key_is_bucket_root_anchored(key: &str) -> bool {
    BUCKET_ROOT_KEY_NAMESPACES
        .iter()
        .any(|ns| key.starts_with(ns))
}

/// Build an inclusive HTTP `Range` header (`bytes=START-END`) for a download
/// window, validating that the requested length is non-zero and that
/// `offset + length` does not overflow `u64`.
///
/// Shared by the GCS and Azure backends, both of which issue ranged GETs with
/// the same inclusive byte-range semantics.
pub(crate) fn download_range_header(offset: u64, length: usize) -> Result<String> {
    use crate::error::AppError;

    if length == 0 {
        return Err(AppError::Storage(
            "Requested range length must be greater than zero".to_string(),
        ));
    }

    let length = u64::try_from(length).map_err(|_| {
        AppError::Storage(format!(
            "Requested range length {} does not fit in u64",
            length
        ))
    })?;
    let end_exclusive = offset.checked_add(length).ok_or_else(|| {
        AppError::Storage(format!(
            "Requested range offset {} length {} overflows u64",
            offset, length
        ))
    })?;
    let end_inclusive = end_exclusive - 1;

    Ok(format!("bytes={offset}-{end_inclusive}"))
}

/// Result of a streaming put operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutStreamResult {
    /// SHA-256 checksum computed incrementally during the write.
    pub checksum_sha256: String,
    /// Total bytes written.
    pub bytes_written: u64,
}

/// Result of a presigned URL request
#[derive(Debug, Clone)]
pub struct PresignedUrl {
    /// The presigned URL for direct access
    pub url: String,
    /// When the URL expires
    pub expires_in: Duration,
    /// Source type (s3, cloudfront, azure, gcs)
    pub source: PresignedUrlSource,
}

/// Source of the presigned URL
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresignedUrlSource {
    /// Direct S3 presigned URL
    S3,
    /// CloudFront signed URL
    CloudFront,
    /// Azure Blob Storage SAS URL
    Azure,
    /// Google Cloud Storage signed URL
    Gcs,
}

/// One object returned by [`StorageBackend::list_keys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedKey {
    pub key: String,
    /// Last-modified time when the listing reports it.
    pub last_modified: Option<chrono::DateTime<chrono::Utc>>,
}

/// Storage backend trait
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// Store content with the given key (CAS pattern - key is typically SHA-256)
    async fn put(&self, key: &str, content: Bytes) -> Result<()>;

    /// Retrieve content by key
    async fn get(&self, key: &str) -> Result<Bytes>;

    /// Check if key exists.
    ///
    /// `Ok(false)` means the backend definitely answered "not found".
    /// Authorization, throttling, transport and service failures are errors,
    /// NOT a miss (#3517): a caller that treats an unverified object as
    /// absent would either serve it or skip writing over it. Callers that use
    /// this only as a write-deduplication hint should therefore fall back to
    /// writing on an error rather than failing, since a content-addressed
    /// write is idempotent.
    async fn exists(&self, key: &str) -> Result<bool>;

    /// Whether `exists` can report `true` for an object stored under a key
    /// other than the one asked about.
    ///
    /// True only for the cloud backends in Artifactory `Migration` path mode,
    /// where `exists` also probes the legacy 1-level-sharded fallback key. A
    /// caller skipping a write on an `exists` hit must not do so when this is
    /// true: the canonical key would stay unwritten and the object would be
    /// readable only for as long as migration mode remains enabled. Upload
    /// paths must not consult this directly — [`Self::content_already_stored`]
    /// already folds it in.
    fn exists_may_match_fallback_key(&self) -> bool {
        false
    }

    /// Whether `key` itself already holds the content an upload is about to
    /// write — the ONE question a write-deduplication decision may be taken
    /// from. Upload paths must call this instead of [`Self::exists`].
    ///
    /// On a cloud backend in Artifactory `Migration` path mode, "exists" is
    /// not "the canonical key exists": `exists` also probes the legacy
    /// 1-level-sharded fallback key, so a hit can be an object that lives
    /// only under the fallback key. Skipping the write on such a hit leaves
    /// the canonical key permanently unwritten, and the artifact stays
    /// readable only for as long as migration mode is enabled — the hazard
    /// #3530 fixed for the chunked-completion path and #3837 for the two
    /// direct upload paths. Routing every path through one helper is what
    /// keeps a future upload path from re-introducing it.
    ///
    /// Backends with no fallback key (filesystem, and the cloud backends
    /// outside migration mode) answer exactly as `exists` does, so their
    /// deduplication behaviour is unchanged.
    ///
    /// Errors carry [`Self::exists`]'s contract: a failure is "unknown", not
    /// "absent". Callers using this purely as a deduplication hint should
    /// write on an error rather than fail, since a content-addressed write is
    /// idempotent.
    async fn content_already_stored(&self, key: &str) -> Result<bool> {
        if self.exists_may_match_fallback_key() {
            return Ok(false);
        }
        self.exists(key).await
    }

    /// Whether an object is stored under exactly `key`, never resolving a
    /// fallback key.
    ///
    /// [`Self::content_already_stored`] answers `false` whenever `exists`
    /// could match the legacy fallback key, which is the safe answer for a
    /// write-deduplication hint but not for a presence check that has to be
    /// exact: the upload commit guard asks this to learn whether a storage GC
    /// delete removed the canonical object after the upload wrote or
    /// deduplicated it, and treating "unknown" as "absent" there would rewrite
    /// every object twice in Artifactory `Migration` path mode (the cost #4893
    /// removed from the Maven path). Backends whose `exists` never consults
    /// another key answer exactly as `exists`; the cloud backends override it
    /// with a HEAD of the canonical key only. Errors carry `exists`'s
    /// contract: a failure is "unknown", not "absent".
    async fn exists_at_exact_key(&self, key: &str) -> Result<bool> {
        self.exists(key).await
    }

    /// Return the storage backend's opaque ETag for `key` if the backend
    /// supports per-object ETags (S3, GCS, Azure). Returns `Ok(None)` when
    /// the backend has no concept of an ETag (filesystem) or when the
    /// object exists but the backend did not surface an ETag header.
    /// Returns an error only on transport/auth failures; a missing object
    /// is reported as `Ok(None)` so callers can distinguish "no ETag to
    /// revalidate against" from "backend is broken".
    ///
    /// Used by the proxy cache fast path (#1051) to detect cache-entry
    /// tampering or backend-side replacement before signing a presigned
    /// URL: we pin the storage ETag at cache-write time into the metadata
    /// sidecar, then re-HEAD on each fast-path hit and compare. A mismatch
    /// forces a fall-through to the slow path which recomputes the SHA-256
    /// and self-heals the cache.
    async fn head_etag(&self, key: &str) -> Result<Option<String>> {
        let _ = key; // Suppress unused warning for default impl
        Ok(None)
    }

    /// Delete content by key
    async fn delete(&self, key: &str) -> Result<()>;

    /// Copy content between keys within the same backend.
    ///
    /// Backends with server-side copy support should override this. The
    /// default routes through `get_stream()` + `put_stream()` so backends that
    /// implement streaming but not native copy do not need to buffer the source
    /// object in memory. Large-object backends must override `put_stream()`;
    /// the default `put_stream()` remains a compatibility fallback for simple
    /// in-memory implementations.
    async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        let stream = self.get_stream(source).await?;
        self.put_stream(dest, stream).await.map(|_| ())
    }

    /// Make `dest` hold the bytes of `source` when `source` is a staging object
    /// nothing else will read again.
    ///
    /// This is [`Self::copy`] for a caller that gives the source up: a backend
    /// may move it, so afterwards `source` may or may not exist, and the caller
    /// must not read it and must accept `NotFound` when deleting it. Never pass
    /// an object a retry may need again, such as a registered upload-session
    /// part.
    ///
    /// `Err` does not mean `dest` is untouched: the filesystem backend can fail
    /// on its directory sync after the rename, with the bytes already at `dest`
    /// and `source` gone. Callers must therefore journal `dest` first and publish
    /// nothing naming it on `Err`, leaving the object for the journal sweep. That
    /// is safe because `source` holds verified bytes under a content-addressed
    /// `dest`, so a live object there is only ever replaced by identical bytes.
    ///
    /// The default is `copy`, whose own default streams through `get_stream()`
    /// and `put_stream()`, so any backend gets a working promote and object
    /// stores keep their server-side copy.
    async fn promote(&self, source: &str, dest: &str) -> Result<()> {
        self.copy(source, dest).await
    }

    /// The stored size of `key` from object metadata, without reading its bytes.
    ///
    /// `Ok(None)` means this backend cannot say cheaply, which is the default, so
    /// a caller skips any check it would use this for. `NotFound` when absent.
    async fn stored_size(&self, _key: &str) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Check if this backend supports redirect downloads via presigned URLs
    fn supports_redirect(&self) -> bool {
        false
    }

    /// Get a presigned URL for direct download (if supported)
    ///
    /// Returns `Ok(Some(url))` if presigned URLs are supported and enabled,
    /// `Ok(None)` if not supported or disabled, or an error if generation fails.
    async fn get_presigned_url(
        &self,
        key: &str,
        expires_in: Duration,
    ) -> Result<Option<PresignedUrl>> {
        let _ = (key, expires_in); // Suppress unused warnings
        Ok(None)
    }

    /// [`Self::get_presigned_url`] for a download a browser saves: the signed
    /// URL makes the object store answer `Content-Disposition` with
    /// `content_disposition`, so the file keeps its name instead of the storage
    /// key's (#6495). A backend that cannot sign it serves the plain URL
    async fn get_presigned_download_url(
        &self,
        key: &str,
        expires_in: Duration,
        content_disposition: &str,
    ) -> Result<Option<PresignedUrl>> {
        let _ = content_disposition;
        self.get_presigned_url(key, expires_in).await
    }

    /// Store content from a file.
    ///
    /// Default implementation opens the file and delegates to `put_stream`,
    /// so backends that override `put_stream` (filesystem, S3, GCS) get
    /// memory-bounded `put_file` for free. The buffer reader uses a
    /// fixed-size chunk (256 KiB) so peak memory stays O(chunk_size)
    /// regardless of file size. This is the path the migration worker
    /// (#1422) uses to upload artifacts that have been spilled to disk,
    /// where loading the whole file (10 GB+ Maven JARs) into memory would
    /// OOM the host.
    async fn put_file(&self, key: &str, path: &std::path::Path) -> Result<()> {
        use tokio::io::BufReader;
        use tokio_util::io::ReaderStream;

        let file = tokio::fs::File::open(path).await?;
        // 256 KiB matches `STREAM_CHUNK_SIZE` in the filesystem backend so the
        // chunk granularity is consistent across read/write paths.
        let reader = BufReader::with_capacity(256 * 1024, file);
        let stream = ReaderStream::with_capacity(reader, 256 * 1024);
        let mapped = futures::StreamExt::map(stream, |r| {
            r.map_err(|e| crate::error::AppError::Storage(format!("Read error: {}", e)))
        });
        self.put_stream(key, Box::pin(mapped)).await.map(|_| ())
    }

    /// Retrieve content as a byte stream instead of loading the full object
    /// into memory. The default implementation wraps `get()` in a single-item
    /// stream.
    async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        let content = self.get(key).await?;
        Ok(Box::pin(futures::stream::once(async { Ok(content) })))
    }

    /// Retrieve a byte range from an object.
    ///
    /// Backends with native random/ranged reads should override this method
    /// so large-object consumers do not have to re-download and discard bytes
    /// for every chunk. The default implementation remains correct for
    /// backends without native ranges by streaming once and collecting only
    /// the requested window.
    async fn get_range(&self, key: &str, offset: u64, length: usize) -> Result<Bytes> {
        use futures::StreamExt;

        if length == 0 {
            return Ok(Bytes::new());
        }

        let mut stream = self.get_stream(key).await?;
        let mut consumed = 0u64;
        let mut remaining = length;
        let mut out = Vec::with_capacity(length);

        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            let chunk_len = chunk.len() as u64;
            let chunk_end = consumed.saturating_add(chunk_len);

            if chunk_end <= offset {
                consumed = chunk_end;
                continue;
            }

            let start = offset.saturating_sub(consumed) as usize;
            let available = &chunk[start..];
            let take = available.len().min(remaining);
            out.extend_from_slice(&available[..take]);
            remaining -= take;

            if remaining == 0 {
                break;
            }

            consumed = chunk_end;
        }

        Ok(Bytes::from(out))
    }

    /// Store content from a byte stream, computing a SHA-256 checksum
    /// incrementally as data arrives.
    ///
    /// This is a **required** method: it deliberately has no default body so
    /// that a new backend (or a wrapper that forgets to forward the call)
    /// cannot silently inherit in-memory buffering of a full artifact body —
    /// the exact multi-GB OOM hazard Phase-4 removed (#1608). Every backend
    /// must explicitly choose real streaming or opt into the named buffered
    /// fallback via [`buffered_put_stream_fallback`]. This turns "accidentally
    /// buffers a whole body" into a compile error.
    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult>;

    /// Whether [`Self::put_stream`] uploads through the backend's native
    /// streaming protocol (S3 multipart, GCS resumable, Azure block blob) and
    /// therefore needs no local scratch file at any point.
    ///
    /// A chunked-upload completion uses this to decide whether it can
    /// reassemble a session's staged chunks **on the backend** — streaming
    /// them into one staging object, then `copy`ing it to the content-addressed
    /// key — instead of writing one full-size local file first (#3916).
    ///
    /// Filesystem is deliberately `false`: its `put_stream` stages a temp file
    /// on the same disk before renaming, so routing through it would not
    /// remove the scratch requirement. Test doubles and backends that buffer
    /// in memory also stay `false` unless they explicitly opt in.
    fn supports_streamed_assembly(&self) -> bool {
        false
    }

    /// Enumerate the keys stored under `prefix` (a key prefix such as
    /// `maven/`), for the admin storage reindex (#1570).
    ///
    /// `Ok(None)` means the backend cannot enumerate its objects; callers must
    /// report that instead of treating it as an empty namespace. Keys are
    /// returned in the same form `get`/`put` accept.
    async fn list_keys(&self, _prefix: &str) -> Result<Option<Vec<ListedKey>>> {
        Ok(None)
    }

    /// Perform a lightweight connectivity probe against the storage backend.
    ///
    /// Returns `Ok(())` if the backend is reachable and authenticated.
    /// The default implementation always succeeds; cloud backends (S3, GCS,
    /// Azure) override this with a real API call.
    async fn health_check(&self) -> Result<()> {
        Ok(())
    }
}

/// Buffered `put_stream` implementation of last resort.
///
/// This carries the body that used to be the `StorageBackend::put_stream`
/// trait default (removed in #1608 Phase-6 so no backend can inherit it by
/// omission). It collects the whole stream into memory, computes a SHA-256
/// checksum incrementally, and delegates to [`StorageBackend::put`]. Because
/// it buffers the entire body, it is only appropriate for small/in-memory
/// backends (test doubles, tiny fixtures) that explicitly opt in — production
/// backends stream to disk/object storage in their own `put_stream` override.
///
/// Currently every non-test `StorageBackend` streams, so the only callers are
/// in-memory test doubles (compiled under `#[cfg(test)]`); the `allow` keeps
/// this named opt-in available to a future small backend without tripping
/// `dead_code` in production builds.
#[allow(dead_code)]
pub(crate) async fn buffered_put_stream_fallback<B: StorageBackend + ?Sized>(
    backend: &B,
    key: &str,
    stream: BoxStream<'static, Result<Bytes>>,
) -> Result<PutStreamResult> {
    use futures::StreamExt;
    use sha2::{Digest, Sha256};

    tracing::debug!(key, "put_stream falling back to in-memory buffering");

    let mut hasher = Sha256::new();
    let mut buf = Vec::new();
    let mut total: u64 = 0;

    tokio::pin!(stream);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        hasher.update(&chunk);
        total += chunk.len() as u64;
        buf.extend_from_slice(&chunk);
    }

    backend.put(key, Bytes::from(buf)).await?;
    Ok(PutStreamResult {
        checksum_sha256: format!("{:x}", hasher.finalize()),
        bytes_written: total,
    })
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_timeouts_default_and_reject_unbounded_values_5649() {
        assert_eq!(
            StorageTimeouts::from_values(None, None, None),
            StorageTimeouts::default()
        );
        let set = StorageTimeouts::from_values(Some("1"), Some(" 7 "), Some("90"));
        assert_eq!(set.connect, Duration::from_secs(1));
        assert_eq!(set.operation, Duration::from_secs(7));
        assert_eq!(set.bulk_retry, Duration::from_secs(90));
        for bad in ["0", "-3", "soon", ""] {
            assert_eq!(
                StorageTimeouts::from_values(Some(bad), Some(bad), Some(bad)),
                StorageTimeouts::default(),
                "{bad:?} must keep the bounded default"
            );
        }
    }

    #[test]
    fn test_presigned_url_source_s3() {
        let source = PresignedUrlSource::S3;
        assert_eq!(source, PresignedUrlSource::S3);
        assert_ne!(source, PresignedUrlSource::CloudFront);
    }

    #[test]
    fn test_presigned_url_source_cloudfront() {
        let source = PresignedUrlSource::CloudFront;
        assert_eq!(source, PresignedUrlSource::CloudFront);
    }

    #[test]
    fn test_presigned_url_source_azure() {
        let source = PresignedUrlSource::Azure;
        assert_eq!(source, PresignedUrlSource::Azure);
    }

    #[test]
    fn test_presigned_url_source_gcs() {
        let source = PresignedUrlSource::Gcs;
        assert_eq!(source, PresignedUrlSource::Gcs);
    }

    #[test]
    fn test_presigned_url_source_equality() {
        assert_ne!(PresignedUrlSource::S3, PresignedUrlSource::Azure);
        assert_ne!(PresignedUrlSource::CloudFront, PresignedUrlSource::Gcs);
        assert_ne!(PresignedUrlSource::Azure, PresignedUrlSource::Gcs);
    }

    #[test]
    fn test_presigned_url_source_copy() {
        let source = PresignedUrlSource::S3;
        let copied = source;
        assert_eq!(source, copied);
    }

    #[test]
    fn test_presigned_url_construction() {
        let url = PresignedUrl {
            url: "https://s3.amazonaws.com/bucket/key?signature=abc".to_string(),
            expires_in: Duration::from_secs(3600),
            source: PresignedUrlSource::S3,
        };

        assert_eq!(url.url, "https://s3.amazonaws.com/bucket/key?signature=abc");
        assert_eq!(url.expires_in, Duration::from_secs(3600));
        assert_eq!(url.source, PresignedUrlSource::S3);
    }

    #[test]
    fn test_presigned_url_clone() {
        let url = PresignedUrl {
            url: "https://example.com/artifact".to_string(),
            expires_in: Duration::from_secs(600),
            source: PresignedUrlSource::Azure,
        };
        let cloned = url.clone();
        assert_eq!(url.url, cloned.url);
        assert_eq!(url.expires_in, cloned.expires_in);
        assert_eq!(url.source, cloned.source);
    }

    #[test]
    fn test_presigned_url_debug() {
        let url = PresignedUrl {
            url: "https://example.com".to_string(),
            expires_in: Duration::from_secs(60),
            source: PresignedUrlSource::Gcs,
        };
        let debug_str = format!("{:?}", url);
        assert!(debug_str.contains("PresignedUrl"));
        assert!(debug_str.contains("Gcs"));
    }

    /// A minimal StorageBackend implementation for testing default methods
    struct TestBackend;

    #[async_trait]
    impl StorageBackend for TestBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> Result<Bytes> {
            Ok(Bytes::from_static(b"test"))
        }
        async fn exists(&self, _key: &str) -> Result<bool> {
            Ok(true)
        }
        async fn delete(&self, _key: &str) -> Result<()> {
            Ok(())
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<PutStreamResult> {
            buffered_put_stream_fallback(self, key, stream).await
        }
    }

    #[test]
    fn test_default_supports_redirect() {
        let backend = TestBackend;
        assert!(!backend.supports_redirect());
    }

    /// #3530/#3837: `content_already_stored` is the single question upload
    /// paths take a dedup decision from. Without a fallback key it must answer
    /// exactly as `exists` does, so filesystem (and non-migration cloud)
    /// deduplication is unchanged.
    #[tokio::test]
    async fn test_content_already_stored_matches_exists_without_a_fallback_key() {
        let backend = TestBackend;
        assert!(!backend.exists_may_match_fallback_key());
        assert!(backend.exists("test-key").await.unwrap());
        assert!(
            backend.content_already_stored("test-key").await.unwrap(),
            "an exists hit on a backend with no fallback key means the canonical key is stored"
        );
    }

    /// The migration-mode half: `exists` also answers for the legacy
    /// 1-level-sharded fallback key there, so a hit is not proof the canonical
    /// key holds the bytes and the upload must write it anyway.
    #[tokio::test]
    async fn test_content_already_stored_is_false_when_exists_may_match_a_fallback_key() {
        /// `exists` always hits, as a migration-mode backend does for an
        /// object that lives only under the fallback key.
        struct FallbackBackend;

        #[async_trait]
        impl StorageBackend for FallbackBackend {
            async fn put(&self, _key: &str, _content: Bytes) -> Result<()> {
                Ok(())
            }
            async fn get(&self, _key: &str) -> Result<Bytes> {
                Ok(Bytes::from_static(b"test"))
            }
            async fn exists(&self, _key: &str) -> Result<bool> {
                Ok(true)
            }
            async fn delete(&self, _key: &str) -> Result<()> {
                Ok(())
            }
            async fn put_stream(
                &self,
                key: &str,
                stream: BoxStream<'static, Result<Bytes>>,
            ) -> Result<PutStreamResult> {
                buffered_put_stream_fallback(self, key, stream).await
            }
            fn exists_may_match_fallback_key(&self) -> bool {
                true
            }
        }

        let backend = FallbackBackend;
        assert!(backend.exists("test-key").await.unwrap());
        assert!(
            !backend.content_already_stored("test-key").await.unwrap(),
            "an exists hit that may be a migration fallback must not skip the canonical write"
        );
    }

    #[tokio::test]
    async fn test_default_get_presigned_url() {
        let backend = TestBackend;
        let result = backend
            .get_presigned_url("test-key", Duration::from_secs(3600))
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_presigned_url_source_debug() {
        let debug_str = format!("{:?}", PresignedUrlSource::S3);
        assert_eq!(debug_str, "S3");
        let debug_str = format!("{:?}", PresignedUrlSource::CloudFront);
        assert_eq!(debug_str, "CloudFront");
    }

    #[test]
    fn test_put_stream_result_construction() {
        let result = PutStreamResult {
            checksum_sha256: "abc123".to_string(),
            bytes_written: 1024,
        };
        assert_eq!(result.checksum_sha256, "abc123");
        assert_eq!(result.bytes_written, 1024);
    }

    #[test]
    fn test_put_stream_result_clone() {
        let result = PutStreamResult {
            checksum_sha256: "def456".to_string(),
            bytes_written: 512,
        };
        let cloned = result.clone();
        assert_eq!(result, cloned);
    }

    #[test]
    fn test_put_stream_result_debug() {
        let result = PutStreamResult {
            checksum_sha256: "abc".to_string(),
            bytes_written: 0,
        };
        let debug_str = format!("{:?}", result);
        assert!(debug_str.contains("PutStreamResult"));
        assert!(debug_str.contains("abc"));
    }

    /// #5133: a backend with no promote of its own still works: it goes through
    /// the copy path and leaves the source for the caller to delete.
    #[tokio::test]
    async fn default_promote_routes_through_copy_5133() {
        let backend = CopyBackend {
            writes: Default::default(),
        };
        backend.promote("source-key", "dest-key").await.unwrap();
        let writes = backend.writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, "dest-key");
        assert_eq!(writes[0].1.as_ref(), b"copied bytes");
    }

    /// #5133: a backend with no metadata lookup answers "unknown", not a size.
    #[tokio::test]
    async fn default_stored_size_is_unknown_5133() {
        assert_eq!(TestBackend.stored_size("any-key").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_default_get_stream() {
        use futures::StreamExt;

        let backend = TestBackend;
        let mut stream = backend.get_stream("any-key").await.unwrap();

        let mut collected = Vec::new();
        while let Some(chunk) = stream.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(collected, b"test");
    }

    /// Records every `put` so tests can assert what content/key reached the
    /// backend. `get` returns a fixed body for the `copy` default-path test.
    /// `put_stream` delegates to the shared buffered fallback (#1608 Phase-6),
    /// so this double also exercises `buffered_put_stream_fallback` end to end.
    struct CopyBackend {
        writes: std::sync::Arc<std::sync::Mutex<Vec<(String, Bytes)>>>,
    }

    #[async_trait]
    impl StorageBackend for CopyBackend {
        async fn put(&self, key: &str, content: Bytes) -> Result<()> {
            self.writes.lock().unwrap().push((key.to_string(), content));
            Ok(())
        }

        async fn get(&self, key: &str) -> Result<Bytes> {
            assert_eq!(key, "source-key");
            Ok(Bytes::from_static(b"copied bytes"))
        }

        // `copy` routes through get_stream/put_stream and the fallback only
        // touches `put`; these are never called on either path, so fail loudly
        // if that ever changes.
        async fn exists(&self, _key: &str) -> Result<bool> {
            unreachable!("copy/put_stream fallback path must not call exists")
        }

        async fn delete(&self, _key: &str) -> Result<()> {
            unreachable!("copy/put_stream fallback path must not call delete")
        }

        async fn put_stream(
            &self,
            key: &str,
            stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<PutStreamResult> {
            buffered_put_stream_fallback(self, key, stream).await
        }
    }

    #[tokio::test]
    async fn test_default_copy_reads_source_and_writes_dest() {
        use std::sync::{Arc, Mutex};

        let writes = Arc::new(Mutex::new(Vec::new()));
        let backend = CopyBackend {
            writes: writes.clone(),
        };

        backend.copy("source-key", "dest-key").await.unwrap();

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, "dest-key");
        assert_eq!(writes[0].1, Bytes::from_static(b"copied bytes"));
    }

    #[tokio::test]
    async fn test_default_get_range_slices_streamed_bytes() {
        let backend = TestBackend;

        let range = backend.get_range("any-key", 1, 2).await.unwrap();

        assert_eq!(range, Bytes::from_static(b"es"));
    }

    #[tokio::test]
    async fn test_default_get_range_zero_length() {
        let backend = TestBackend;

        let range = backend.get_range("any-key", 2, 0).await.unwrap();

        assert!(range.is_empty());
    }

    #[test]
    fn test_download_range_header_is_inclusive() {
        // offset 1024, length 4096 -> bytes=1024-5119 (inclusive end).
        assert_eq!(
            download_range_header(1_024, 4_096).unwrap(),
            "bytes=1024-5119"
        );
        assert_eq!(download_range_header(0, 1).unwrap(), "bytes=0-0");
    }

    #[test]
    fn test_download_range_header_rejects_zero_length() {
        let err = download_range_header(0, 0).unwrap_err();
        assert!(
            err.to_string().contains("greater than zero"),
            "error should explain zero length: {err}"
        );
    }

    #[test]
    fn test_download_range_header_rejects_overflow() {
        let err = download_range_header(u64::MAX - 1, 4).unwrap_err();
        assert!(
            err.to_string().contains("overflows u64"),
            "error should explain overflow: {err}"
        );
    }

    #[tokio::test]
    async fn test_default_put_stream() {
        let backend = TestBackend;
        let data = Bytes::from_static(b"hello world");
        let stream = Box::pin(futures::stream::once(async { Ok(data) }))
            as BoxStream<'static, Result<Bytes>>;

        let result = backend.put_stream("test-key", stream).await.unwrap();
        assert_eq!(result.bytes_written, 11);
        // SHA-256 of "hello world"
        assert_eq!(
            result.checksum_sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[tokio::test]
    async fn test_default_put_stream_multi_chunk() {
        let backend = TestBackend;
        let chunks: Vec<Result<Bytes>> = vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ];
        let stream = Box::pin(futures::stream::iter(chunks)) as BoxStream<'static, Result<Bytes>>;

        let result = backend.put_stream("test-key", stream).await.unwrap();
        assert_eq!(result.bytes_written, 11);
        // Same content as above, so same hash
        assert_eq!(
            result.checksum_sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[tokio::test]
    async fn test_default_put_stream_empty() {
        let backend = TestBackend;
        let stream = Box::pin(futures::stream::empty()) as BoxStream<'static, Result<Bytes>>;

        let result = backend.put_stream("test-key", stream).await.unwrap();
        assert_eq!(result.bytes_written, 0);
        // SHA-256 of empty input
        assert_eq!(
            result.checksum_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// #1608 Phase-6: `put_stream` is now a required trait method and the old
    /// buffering default lives in `buffered_put_stream_fallback`. Prove the
    /// named fallback still round-trips the exact bytes to `put` (behavior
    /// preserved) and reports the correct digest + length. `CopyBackend` from
    /// `test_default_copy_reads_source_and_writes_dest` records writes and now
    /// delegates `put_stream` to the fallback exactly like every in-memory
    /// test double, so we drive it directly here.
    #[tokio::test]
    async fn test_buffered_put_stream_fallback_round_trips_bytes_to_put() {
        use std::sync::{Arc, Mutex};

        let writes = Arc::new(Mutex::new(Vec::new()));
        let backend = CopyBackend {
            writes: writes.clone(),
        };

        let chunks: Vec<Result<Bytes>> = vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ];
        let stream = Box::pin(futures::stream::iter(chunks)) as BoxStream<'static, Result<Bytes>>;

        let result = buffered_put_stream_fallback(&backend, "cas-key", stream)
            .await
            .unwrap();

        assert_eq!(result.bytes_written, 11);
        assert_eq!(
            result.checksum_sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, "cas-key");
        assert_eq!(writes[0].1, Bytes::from_static(b"hello world"));
    }

    // -------------------------------------------------------------------
    // PR #1512 review fix: `put_file` default impl must not buffer the
    // whole file into memory. Previously it called
    // `tokio::fs::read(path).await?` which loaded 10 GB Maven artifacts
    // into a single `Bytes` on cloud backends inheriting the default,
    // OOM'ing the host even though the upstream download had been
    // streamed to disk.
    // -------------------------------------------------------------------

    /// Records the maximum single chunk size delivered to `put_stream` so
    /// callers can assert peak memory is bounded to O(chunk_size).
    struct ChunkRecordingBackend {
        max_chunk: std::sync::Mutex<usize>,
        total_bytes: std::sync::Mutex<u64>,
    }

    #[async_trait]
    impl StorageBackend for ChunkRecordingBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> Result<Bytes> {
            Ok(Bytes::new())
        }
        async fn exists(&self, _key: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete(&self, _key: &str) -> Result<()> {
            Ok(())
        }
        // Note: we deliberately do NOT override `put_file`. The whole
        // point of this test is to exercise the trait default and prove
        // it doesn't buffer.
        async fn put_stream(
            &self,
            _key: &str,
            stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<PutStreamResult> {
            use futures::StreamExt;
            use sha2::{Digest, Sha256};

            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            tokio::pin!(stream);
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                let len = chunk.len();
                {
                    let mut max = self.max_chunk.lock().unwrap();
                    if len > *max {
                        *max = len;
                    }
                }
                hasher.update(&chunk);
                total += len as u64;
            }
            *self.total_bytes.lock().unwrap() = total;
            Ok(PutStreamResult {
                checksum_sha256: format!("{:x}", hasher.finalize()),
                bytes_written: total,
            })
        }
    }

    /// Regression test for the #1512 review blocker. A 4 MiB temp file
    /// must be uploaded via `put_file` -> `put_stream` (the new default)
    /// without any single chunk exceeding the 256 KiB streaming size.
    /// Pre-fix, the default `put_file` did `tokio::fs::read(path)` and
    /// passed a single 4 MiB chunk through `put`, scaling linearly with
    /// file size and OOMing on multi-GB artifacts.
    #[tokio::test]
    async fn test_default_put_file_chunks_through_put_stream() {
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncWriteExt;

        // Write 4 MiB of pseudo-random bytes to a temp file. We hash the
        // same buffer locally so we can cross-check the streaming digest.
        const FILE_SIZE: usize = 4 * 1024 * 1024;
        const CHUNK_SIZE: usize = 256 * 1024;

        let temp = tempfile::NamedTempFile::new().unwrap();
        let temp_path = temp.path().to_path_buf();

        // Deterministic non-zero payload so a "all zeroes" mock doesn't
        // hide a bug; LCG is fine here.
        let mut data = Vec::with_capacity(FILE_SIZE);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..FILE_SIZE {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((x >> 24) as u8);
        }

        {
            let mut file = tokio::fs::File::create(&temp_path).await.unwrap();
            file.write_all(&data).await.unwrap();
            file.flush().await.unwrap();
        }

        let backend = ChunkRecordingBackend {
            max_chunk: std::sync::Mutex::new(0),
            total_bytes: std::sync::Mutex::new(0),
        };

        backend.put_file("any-key", &temp_path).await.unwrap();

        let max = *backend.max_chunk.lock().unwrap();
        let total = *backend.total_bytes.lock().unwrap();

        // The whole file made it through.
        assert_eq!(total as usize, FILE_SIZE);
        // Critically: no single chunk handed to `put_stream` exceeded the
        // configured streaming chunk size. This is the memory-bound
        // invariant the PR claims; before the fix this would equal
        // FILE_SIZE (the whole body in one `Bytes`).
        assert!(
            max <= CHUNK_SIZE,
            "max chunk {} exceeded streaming chunk size {} -- default put_file is not chunking",
            max,
            CHUNK_SIZE
        );

        // And the streaming digest matches a one-shot hash of the same
        // bytes. This is the chunked-vs-buffered parity guarantee.
        let expected_sha256 = format!("{:x}", Sha256::digest(&data));
        // (no public way to recover the digest from `put_file`'s ()-return,
        // so re-call put_stream over the same data to compare.)
        let stream = Box::pin(futures::stream::iter(
            data.chunks(CHUNK_SIZE)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect::<Vec<_>>(),
        )) as BoxStream<'static, Result<Bytes>>;
        let direct = backend.put_stream("any-key", stream).await.unwrap();
        assert_eq!(direct.checksum_sha256, expected_sha256);
    }

    /// Sanity check: when a backend DOES override `put_file` (filesystem
    /// does this for performance), the override wins over the default and
    /// `put_stream` is not invoked. The chunk recorder above would not
    /// observe any traffic in that case.
    #[tokio::test]
    async fn test_put_file_override_skips_put_stream() {
        struct OverridingBackend {
            put_file_called: std::sync::Mutex<bool>,
            put_stream_called: std::sync::Mutex<bool>,
        }

        #[async_trait]
        impl StorageBackend for OverridingBackend {
            // Only put_file/put_stream are relevant to this test; the basic CRUD
            // methods must never be hit on the put_file override path.
            async fn put(&self, _key: &str, _content: Bytes) -> Result<()> {
                unreachable!("put_file override path must not call put")
            }
            async fn get(&self, _key: &str) -> Result<Bytes> {
                unreachable!("put_file override path must not call get")
            }
            async fn exists(&self, _key: &str) -> Result<bool> {
                unreachable!("put_file override path must not call exists")
            }
            async fn delete(&self, _key: &str) -> Result<()> {
                unreachable!("put_file override path must not call delete")
            }
            async fn put_file(&self, _key: &str, _path: &std::path::Path) -> Result<()> {
                *self.put_file_called.lock().unwrap() = true;
                Ok(())
            }
            async fn put_stream(
                &self,
                _key: &str,
                _stream: BoxStream<'static, Result<Bytes>>,
            ) -> Result<PutStreamResult> {
                *self.put_stream_called.lock().unwrap() = true;
                Ok(PutStreamResult {
                    checksum_sha256: String::new(),
                    bytes_written: 0,
                })
            }
        }

        let backend = OverridingBackend {
            put_file_called: std::sync::Mutex::new(false),
            put_stream_called: std::sync::Mutex::new(false),
        };
        let temp = tempfile::NamedTempFile::new().unwrap();
        backend.put_file("k", temp.path()).await.unwrap();

        assert!(*backend.put_file_called.lock().unwrap());
        assert!(!*backend.put_stream_called.lock().unwrap());
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod bucket_root_namespace_tests {
    use super::*;

    /// The reserved namespaces, and only those, are anchored at the bucket
    /// root (#3368).
    #[test]
    fn test_reserved_namespaces_are_bucket_root_anchored() {
        assert!(key_is_bucket_root_anchored(
            "proxy-cache/repo/simple/six/six.whl/__content__"
        ));
        assert!(key_is_bucket_root_anchored(
            "proxy-cache/repo/simple/six/six.whl/__cache_meta__.json"
        ));
        assert!(key_is_bucket_root_anchored(
            "proxy-cache-staging/0f8fad5b-d9cb-469f-a165-70867728950e"
        ));
    }

    /// Hosted artifact keys are `<format>/...` and must never be mistaken for
    /// cache content, or #3171 (artifact bytes read without their prefix)
    /// comes back. A `proxy-cache`-ish name that is not the reserved ROOT is
    /// an ordinary key.
    #[test]
    fn test_artifact_keys_are_not_bucket_root_anchored() {
        for key in [
            "pypi/six/1.17.0/six-1.17.0-py2.py3-none-any.whl",
            "maven/org/example/demo/1.0/demo-1.0.jar",
            "npm/proxy-cache-notes/-/proxy-cache-notes-1.0.0.tgz",
            "generic/proxy-cache",
            "",
        ] {
            assert!(
                !key_is_bucket_root_anchored(key),
                "{key} must keep S3_PREFIX (#3171)"
            );
        }
    }
}
