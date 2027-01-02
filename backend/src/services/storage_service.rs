//! Storage service - facade over storage backends.
//!
//! Supports filesystem and S3-compatible storage with CAS pattern.

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::config::Config;
use crate::error::{AppError, Result};

/// Result of a streaming put operation. Returned by [`StorageBackend::put_stream`]
/// / [`StorageService::put_stream`] so callers can verify the bytes-written count
/// and the SHA-256 the storage layer observed (used by proxy caching to set the
/// cache metadata sidecar without buffering the full body first; #895).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutStreamResult {
    /// Hex-encoded SHA-256 over the streamed bytes.
    pub checksum_sha256: String,
    /// Total number of bytes the stream produced.
    pub bytes_written: u64,
}

/// One page of a bounded key listing ([`StorageBackend::list_page`], #6429).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPage {
    /// The keys of this page, in the backend's listing order.
    pub keys: Vec<String>,
    /// The cursor of the next page, or `None` when this page is the last.
    pub next: Option<String>,
}

impl KeyPage {
    /// The page of `sorted` (byte order) that follows `cursor`: the first
    /// `limit` keys greater than it. `next` is the last key returned when more
    /// keys may follow.
    pub fn from_sorted(sorted: Vec<String>, cursor: Option<&str>, limit: usize) -> Self {
        let limit = limit.max(1);
        let mut keys: Vec<String> = sorted
            .into_iter()
            .filter(|k| cursor.is_none_or(|c| k.as_str() > c))
            .take(limit + 1)
            .collect();
        let more = keys.len() > limit;
        keys.truncate(limit);
        let next = if more { keys.last().cloned() } else { None };
        Self { keys, next }
    }
}

/// Storage backend trait
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// Store content and return the storage key
    async fn put(&self, key: &str, content: Bytes) -> Result<()>;

    /// Retrieve content by key
    async fn get(&self, key: &str) -> Result<Bytes>;

    /// Check if content exists
    async fn exists(&self, key: &str) -> Result<bool>;

    /// Return the storage backend's opaque ETag for `key`, or `Ok(None)`
    /// when the backend has no ETag concept (filesystem) or the object is
    /// missing. Used by the proxy cache fast-path revalidation (#1051) to
    /// detect tampering before signing a presigned URL. Default
    /// implementation returns `Ok(None)` so legacy mock backends keep
    /// compiling and the fast path simply skips revalidation, matching
    /// pre-#1051 behavior for filesystem and test backends.
    async fn head_etag(&self, key: &str) -> Result<Option<String>> {
        let _ = key;
        Ok(None)
    }

    /// Delete content by key
    async fn delete(&self, key: &str) -> Result<()>;

    /// Whether this backend can issue presigned download URLs. Default `false`
    /// so filesystem and test backends opt out. The S3/GCS wrappers forward
    /// to the inner backend, making presign capability type-enforced on the
    /// single backend handle (#1555) instead of a side-channel field.
    fn supports_redirect(&self) -> bool {
        false
    }

    /// Get a presigned URL for direct download, or `Ok(None)` when the backend
    /// does not support presigning. Default returns `None`; the S3/GCS wrappers
    /// forward to the inner backend. Proxy-cache presigns go through this so the
    /// signed key matches the no-prefix cache layout (#1555).
    async fn get_presigned_url(
        &self,
        key: &str,
        expires_in: std::time::Duration,
    ) -> Result<Option<crate::storage::PresignedUrl>> {
        let _ = (key, expires_in);
        Ok(None)
    }

    /// List keys with optional prefix
    async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>>;

    /// One bounded page of the keys under `prefix`: at most `limit` keys
    /// after `cursor`, and the cursor of the next page (#6429).
    ///
    /// `cursor` is opaque: pass `None` for the first page and then the
    /// previous page's [`KeyPage::next`] unchanged. A page ends the listing
    /// when its `next` is `None`. Keys come back in the backend's listing
    /// order, which is stable between pages but not necessarily byte order.
    ///
    /// The default lists the whole prefix and slices it, so a caller paging
    /// a large prefix through a backend without its own implementation pays
    /// a full listing per page. The filesystem, S3, GCS and Azure backends
    /// override it and read only about one page per call.
    async fn list_page(&self, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<KeyPage> {
        let mut keys = self.list(Some(prefix)).await?;
        keys.sort_unstable();
        Ok(KeyPage::from_sorted(keys, cursor, limit))
    }

    /// Copy content from one key to another
    async fn copy(&self, source: &str, dest: &str) -> Result<()>;

    /// Make `dest` hold the bytes of `source`, leaving `source` in place, as
    /// cheaply as the backend allows. Used to move a proxy-cache tree to a
    /// repository's new key: the source must stay readable until the rename
    /// commits, so this is a copy, not a move.
    ///
    /// The default is [`Self::copy`], which the S3, GCS and Azure backends
    /// run server-side (no bytes pass through this process). The filesystem
    /// backend hard-links, which costs one directory entry whatever the size,
    /// and falls back to a copy where the filesystem refuses links. That is
    /// safe because every filesystem write replaces a file by renaming a new
    /// one over it, never by writing into it, so a later write to either name
    /// leaves the other one's bytes alone.
    async fn duplicate(&self, source: &str, dest: &str) -> Result<()> {
        self.copy(source, dest).await
    }

    /// Get content size without fetching full content
    async fn size(&self, key: &str) -> Result<u64>;

    /// Retrieve content as a byte stream instead of buffering the full
    /// object in memory. Default implementation wraps `get()` in a
    /// single-item stream; backends should override to actually stream
    /// from the underlying store (filesystem `read_buf` loop, S3 ranged
    /// GET, etc.). Used by the proxy cache fast path to serve large
    /// cached artifacts without OOM on 1 GiB-limited pods (#895 / #737).
    async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        let content = self.get(key).await?;
        Ok(Box::pin(futures::stream::once(async move { Ok(content) })))
    }

    /// The object as an open file, on a backend that keeps it as one, so that
    /// the kernel can copy it (#7495). `None` on any other.
    async fn open_file(&self, _key: &str) -> Result<Option<std::fs::File>> {
        Ok(None)
    }

    /// Store content from a byte stream and return the observed SHA-256
    /// plus byte count. Default implementation buffers into memory and
    /// delegates to `put()`; backends should override to actually stream
    /// into the underlying store. Used by the proxy cache slow path to
    /// tee an upstream response simultaneously to client + storage
    /// without buffering the full body (#895 / #737).
    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        use futures::StreamExt;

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

        self.put(key, Bytes::from(buf)).await?;
        Ok(PutStreamResult {
            checksum_sha256: format!("{:x}", hasher.finalize()),
            bytes_written: total,
        })
    }
}

/// Filesystem storage backend
pub struct FilesystemBackend {
    base_path: PathBuf,
}

impl FilesystemBackend {
    pub fn new(base_path: PathBuf) -> Self {
        Self { base_path }
    }

    fn key_to_path(&self, key: &str) -> PathBuf {
        // Sanitize the key to prevent path traversal.
        // Remove any ".." components and leading "/" to ensure the
        // resolved path stays under self.base_path.
        let sanitized: PathBuf = std::path::Path::new(key)
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .collect();
        self.base_path.join(sanitized)
    }

    fn temp_write_path(&self, path: &std::path::Path) -> Result<PathBuf> {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                AppError::Storage(format!(
                    "Cannot derive temporary storage path for {}",
                    path.display()
                ))
            })?;

        Ok(path.with_file_name(format!(".{}.{}.tmp", file_name, Uuid::new_v4().simple())))
    }
}

/// The page walk behind [`FilesystemBackend::list_page`]: the files under
/// `dir` (whose key segments are `rel`) that sort after `after`, in name order
/// per segment, until `limit` keys are collected. Sets `more` when a key past
/// the page exists. A directory that vanishes mid-walk is skipped.
fn walk_page<'a>(
    dir: PathBuf,
    rel: Vec<String>,
    after: &'a [String],
    limit: usize,
    keys: &'a mut Vec<String>,
    more: &'a mut bool,
) -> futures::future::BoxFuture<'a, Result<()>> {
    Box::pin(async move {
        let mut entries = match fs::read_dir(&dir).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut names = Vec::new();
        while let Some(entry) = entries.next_entry().await? {
            let is_dir = entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
            names.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
        }
        names.sort_unstable();
        // The cursor's segment at this depth, while `dir` is on the cursor's
        // path; below or beside it every entry already sorts after the cursor.
        let depth = rel.len();
        let bound = (after.len() > depth && after[..depth] == rel[..]).then(|| &after[depth]);
        for (name, is_dir) in names {
            if *more {
                return Ok(());
            }
            let on_cursor = match bound {
                Some(b) if name.as_str() < b.as_str() => continue,
                Some(b) => name == *b,
                None => false,
            };
            let mut child = rel.clone();
            child.push(name.clone());
            if is_dir {
                walk_page(dir.join(&name), child, after, limit, keys, more).await?;
            } else if !on_cursor {
                if keys.len() == limit {
                    *more = true;
                    return Ok(());
                }
                keys.push(child.join("/"));
            }
        }
        Ok(())
    })
}

#[async_trait]
impl StorageBackend for FilesystemBackend {
    async fn put(&self, key: &str, content: Bytes) -> Result<()> {
        let path = self.key_to_path(key);

        // Create parent directories
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }

        // Write atomically via a unique temp file so concurrent same-key writes
        // do not stomp each other's staging path before rename.
        let temp_path = self.temp_write_path(&path)?;
        let mut file = fs::File::create(&temp_path).await?;
        if let Err(e) = file.write_all(&content).await {
            let _ = fs::remove_file(&temp_path).await;
            return Err(AppError::Storage(e.to_string()));
        }
        file.sync_all().await?;
        drop(file);

        // Rename to final location
        if let Err(e) = fs::rename(&temp_path, &path).await {
            let _ = fs::remove_file(&temp_path).await;
            return Err(AppError::Storage(e.to_string()));
        }

        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Bytes> {
        let path = self.key_to_path(key);
        let content = fs::read(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound(format!("Storage key not found: {}", key))
            } else {
                AppError::Storage(e.to_string())
            }
        })?;
        Ok(Bytes::from(content))
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        let path = self.key_to_path(key);
        Ok(path.exists())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let path = self.key_to_path(key);
        if path.exists() {
            fs::remove_file(&path).await?;
        }
        Ok(())
    }

    async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
        let search_path = match prefix {
            Some(p) => self.key_to_path(p),
            None => self.base_path.clone(),
        };

        let mut keys = Vec::new();
        let mut stack = vec![search_path];

        while let Some(current) = stack.pop() {
            if !current.exists() {
                continue;
            }

            let mut entries = fs::read_dir(&current).await?;
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(relative) = path.strip_prefix(&self.base_path) {
                    keys.push(relative.to_string_lossy().to_string());
                }
            }
        }

        Ok(keys)
    }

    /// Walks only the directories on the way to `cursor` and after it, in
    /// name order, and stops once the page is full (#6429), so a page costs
    /// about one page of directory reads however large the tree is. The
    /// listing order is name order per path segment, which the cursor (the
    /// last key returned) is compared in.
    async fn list_page(&self, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<KeyPage> {
        let limit = limit.max(1);
        let root = self.key_to_path(prefix);
        let root_rel: Vec<String> = match root.strip_prefix(&self.base_path) {
            Ok(rel) => rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect(),
            Err(_) => return Ok(KeyPage::default()),
        };
        let after: Vec<String> = cursor
            .map(|c| {
                c.split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let mut keys = Vec::new();
        let mut more = false;
        walk_page(root, root_rel, &after, limit, &mut keys, &mut more).await?;
        let next = if more { keys.last().cloned() } else { None };
        Ok(KeyPage { keys, next })
    }

    async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        let source_path = self.key_to_path(source);
        let dest_path = self.key_to_path(dest);

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent).await?;
        }

        // Copy to a temp file then rename, same as `put` above — a bare
        // fs::copy truncates dest in place, so a reader mid-copy could see a
        // torn file.
        let temp_path = self.temp_write_path(&dest_path)?;
        if let Err(e) = fs::copy(&source_path, &temp_path).await {
            let _ = fs::remove_file(&temp_path).await;
            return Err(if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound(format!("Storage key not found: {}", source))
            } else {
                AppError::Storage(e.to_string())
            });
        }
        let file = match fs::File::open(&temp_path).await {
            Ok(file) => file,
            Err(e) => {
                let _ = fs::remove_file(&temp_path).await;
                return Err(AppError::Storage(e.to_string()));
            }
        };
        if let Err(e) = file.sync_all().await {
            let _ = fs::remove_file(&temp_path).await;
            return Err(AppError::Storage(e.to_string()));
        }
        drop(file);

        if let Err(e) = fs::rename(&temp_path, &dest_path).await {
            let _ = fs::remove_file(&temp_path).await;
            return Err(AppError::Storage(e.to_string()));
        }

        Ok(())
    }

    async fn duplicate(&self, source: &str, dest: &str) -> Result<()> {
        let source_path = self.key_to_path(source);
        let dest_path = self.key_to_path(dest);
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent).await?;
        }
        // A link cannot replace an existing name; whatever is there is
        // replaced, as `copy` would.
        let _ = fs::remove_file(&dest_path).await;
        match fs::hard_link(&source_path, &dest_path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !source_path.exists() => Err(
                AppError::NotFound(format!("Storage key not found: {}", source)),
            ),
            Err(e) => {
                tracing::debug!(source, dest, error = %e, "hard link refused; duplicating by copy");
                self.copy(source, dest).await
            }
        }
    }

    async fn size(&self, key: &str) -> Result<u64> {
        let path = self.key_to_path(key);
        let metadata = fs::metadata(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound(format!("Storage key not found: {}", key))
            } else {
                AppError::Storage(e.to_string())
            }
        })?;
        Ok(metadata.len())
    }

    async fn open_file(&self, key: &str) -> Result<Option<std::fs::File>> {
        let file = fs::File::open(self.key_to_path(key)).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound(format!("Storage key not found: {}", key))
            } else {
                AppError::Storage(e.to_string())
            }
        })?;
        Ok(Some(file.into_std().await))
    }

    /// Stream file contents in 64 KiB chunks instead of buffering the whole
    /// file into memory. Used by the proxy cache fast path on large
    /// artifacts (`.deb`, container blobs) so a 1 GiB pod can serve
    /// 800 MiB cached objects without OOM (#895).
    async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        use tokio::io::AsyncReadExt;

        let path = self.key_to_path(key);
        let file = fs::File::open(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound(format!("Storage key not found: {}", key))
            } else {
                AppError::Storage(e.to_string())
            }
        })?;

        // 64 KiB matches the page-aligned chunk size most HTTP clients
        // and S3 SDKs use on the read side; tuning higher risks doubling
        // the working set when many concurrent streams are in flight,
        // tuning lower defeats kernel readahead.
        const CHUNK: usize = 64 * 1024;
        let stream = async_stream::try_stream! {
            let mut file = file;
            loop {
                let mut buf = vec![0u8; CHUNK];
                let n = file
                    .read(&mut buf)
                    .await
                    .map_err(|e| AppError::Storage(format!("filesystem stream read: {}", e)))?;
                if n == 0 {
                    break;
                }
                buf.truncate(n);
                yield Bytes::from(buf);
            }
        };
        Ok(Box::pin(stream))
    }

    /// Write a stream to the filesystem atomically via a temp file +
    /// rename, hashing chunks as they arrive. Used by the proxy cache
    /// slow path so an upstream response can be tee'd to the client
    /// AND to the local cache without buffering the full body (#895).
    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        use futures::StreamExt;

        let path = self.key_to_path(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let temp_path = self.temp_write_path(&path)?;
        let mut file = fs::File::create(&temp_path).await?;

        let mut hasher = Sha256::new();
        let mut total: u64 = 0;

        tokio::pin!(stream);
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(b) => b,
                Err(e) => {
                    // Best-effort temp-file cleanup. If the rename has not
                    // happened the partial bytes never reach the final
                    // path; we just drop the tmp file. Ignore the cleanup
                    // result since the original stream error is the one
                    // the caller cares about.
                    let _ = fs::remove_file(&temp_path).await;
                    return Err(e);
                }
            };
            hasher.update(&chunk);
            total += chunk.len() as u64;
            if let Err(e) = file.write_all(&chunk).await {
                let _ = fs::remove_file(&temp_path).await;
                return Err(AppError::Storage(format!("filesystem stream write: {}", e)));
            }
        }
        file.sync_all().await?;
        drop(file);
        if let Err(e) = fs::rename(&temp_path, &path).await {
            let _ = fs::remove_file(&temp_path).await;
            return Err(AppError::Storage(e.to_string()));
        }

        Ok(PutStreamResult {
            checksum_sha256: format!("{:x}", hasher.finalize()),
            bytes_written: total,
        })
    }
}

/// Generate a StorageBackend wrapper that delegates to an inner backend.
///
/// Forwards the core `crate::storage::StorageBackend` methods
/// (put/get/exists/delete), the extended methods (list/copy/size), and the
/// presign capability (supports_redirect/get_presigned_url, #1555) to the
/// inner type — so the facade handle is presign-capable when the inner is.
macro_rules! impl_storage_wrapper {
    ($wrapper:ident, $inner_ty:ty) => {
        #[async_trait]
        impl StorageBackend for $wrapper {
            async fn put(&self, key: &str, content: Bytes) -> Result<()> {
                crate::storage::StorageBackend::put(self.inner.as_ref(), key, content).await
            }
            async fn get(&self, key: &str) -> Result<Bytes> {
                crate::storage::StorageBackend::get(self.inner.as_ref(), key).await
            }
            async fn exists(&self, key: &str) -> Result<bool> {
                crate::storage::StorageBackend::exists(self.inner.as_ref(), key).await
            }
            async fn head_etag(&self, key: &str) -> Result<Option<String>> {
                crate::storage::StorageBackend::head_etag(self.inner.as_ref(), key).await
            }
            async fn delete(&self, key: &str) -> Result<()> {
                crate::storage::StorageBackend::delete(self.inner.as_ref(), key).await
            }
            // Presign capability forwarded from the inner backend (#1555) so a
            // single facade handle carries it — no parallel side-channel field.
            fn supports_redirect(&self) -> bool {
                crate::storage::StorageBackend::supports_redirect(self.inner.as_ref())
            }
            async fn get_presigned_url(
                &self,
                key: &str,
                expires_in: std::time::Duration,
            ) -> Result<Option<crate::storage::PresignedUrl>> {
                crate::storage::StorageBackend::get_presigned_url(
                    self.inner.as_ref(),
                    key,
                    expires_in,
                )
                .await
            }
            async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
                self.inner.list(prefix).await
            }
            async fn list_page(
                &self,
                prefix: &str,
                cursor: Option<&str>,
                limit: usize,
            ) -> Result<KeyPage> {
                self.inner.list_page(prefix, cursor, limit).await
            }
            async fn copy(&self, source: &str, dest: &str) -> Result<()> {
                self.inner.copy(source, dest).await
            }
            async fn size(&self, key: &str) -> Result<u64> {
                self.inner.size(key).await
            }
            // Streaming methods (#895): forward to the inner backend's
            // streaming impls so we pick up S3 ranged GETs, GCS chunked
            // reads, etc., without buffering through this wrapper.
            async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
                crate::storage::StorageBackend::get_stream(self.inner.as_ref(), key).await
            }
            async fn put_stream(
                &self,
                key: &str,
                stream: BoxStream<'static, Result<Bytes>>,
            ) -> Result<PutStreamResult> {
                let inner_result =
                    crate::storage::StorageBackend::put_stream(self.inner.as_ref(), key, stream)
                        .await?;
                // The two PutStreamResult types are structurally identical
                // (sha256 hex + byte count); translate at the boundary.
                Ok(PutStreamResult {
                    checksum_sha256: inner_result.checksum_sha256,
                    bytes_written: inner_result.bytes_written,
                })
            }
        }
    };
}

/// S3 storage backend (wrapper for integration with StorageService).
///
/// Forwards the facade `StorageBackend` trait — including `supports_redirect`
/// and `get_presigned_url` — to the inner S3 backend, so the single facade
/// handle carries presign capability. The inner backend's key prefix is set by
/// the [`StorageRole`] the handle was built for (`prefix = None` for the proxy
/// cache, #1555; the configured `S3_PREFIX` for artifact bytes, #3171).
pub struct S3BackendWrapper {
    inner: Arc<crate::storage::s3::S3Backend>,
}

impl_storage_wrapper!(S3BackendWrapper, crate::storage::s3::S3Backend);

/// GCS storage backend (wrapper for integration with StorageService).
///
/// Thin wrapper that delegates the `StorageBackend` trait to the inner
/// `crate::storage` trait and the extra `list`/`copy`/`size` methods to
/// `GcsBackend`'s inherent methods.
pub struct GcsBackendWrapper {
    inner: Arc<crate::storage::gcs::GcsBackend>,
}

impl_storage_wrapper!(GcsBackendWrapper, crate::storage::gcs::GcsBackend);

/// Azure Blob storage backend (wrapper for the proxy-cache facade, #4320).
///
/// Forwards like the S3 and GCS wrappers: `list` is List Blobs, `copy` the
/// server-side Put Blob From URL, `size` a HEAD, and presigning the client SAS.
pub struct AzureBackendWrapper {
    inner: Arc<crate::storage::azure::AzureBackend>,
}

impl_storage_wrapper!(AzureBackendWrapper, crate::storage::azure::AzureBackend);

/// Environment switch that puts the proxy cache of an Azure deployment on
/// Azure Blob storage (#4320). Off by default: an Azure deployment keeps the
/// #3923 filesystem proxy cache under `STORAGE_PATH` unless it opts in.
pub const AZURE_PROXY_CACHE_ENV: &str = "AZURE_PROXY_CACHE_ENABLED";

/// Whether [`AZURE_PROXY_CACHE_ENV`] is set to `true` or `1`.
pub fn azure_proxy_cache_enabled() -> bool {
    azure_proxy_cache_enabled_from(std::env::var(AZURE_PROXY_CACHE_ENV).ok().as_deref())
}

/// [`azure_proxy_cache_enabled`] for a given value of the variable.
pub fn azure_proxy_cache_enabled_from(value: Option<&str>) -> bool {
    value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// Storage service facade
pub struct StorageService {
    /// Single backend handle. Presign capability is type-enforced on this
    /// facade trait (`supports_redirect` / `get_presigned_url`), forwarded by
    /// `impl_storage_wrapper!` from the inner S3/GCS backend (#1555). No
    /// parallel side-channel field, so no call site can silently get a
    /// non-presigning handle.
    ///
    /// For S3 the inner backend's key prefix depends on the [`StorageRole`]
    /// the handle was built for: `ProxyCache` forces `prefix = None` so the
    /// signed key matches the no-prefix layout the proxy cache writes (#1555),
    /// while `ArtifactSource` keeps the configured `S3_PREFIX` so artifact
    /// bytes are read at the key primary storage wrote them under (#3171).
    backend: Arc<dyn StorageBackend>,
    /// The `STORAGE_BACKEND` value this handle was built for (`filesystem`,
    /// `s3`, `gcs`, `azure`), or `custom` for a handle built around an arbitrary
    /// backend with [`StorageService::new`]. A metrics label (#4319), so it is
    /// a fixed string and never operator-supplied text.
    backend_kind: &'static str,
}

/// Whether the given `STORAGE_BACKEND` value can back the proxy-cache
/// [`StorageService`] facade used for remote/proxy repositories.
///
/// `filesystem`, `s3`, and `gcs` each have an arm in
/// [`StorageService::from_config`]. Azure has one since #4320
/// ([`AzureBackendWrapper`]), used only when the deployment opts in with
/// [`AZURE_PROXY_CACHE_ENV`]; otherwise [`proxy_cache_backend_for`] keeps the
/// #3923 filesystem fallback facade and [`remote_repository_backend_error`]
/// the per-repository create-time check. Kept in lockstep with the arms in
/// `from_config`.
pub fn backend_supports_proxy_cache(storage_backend: &str) -> bool {
    match storage_backend {
        "filesystem" | "s3" | "gcs" => true,
        "azure" => azure_proxy_cache_enabled(),
        _ => false,
    }
}

/// The backend the proxy-cache facade is built on for a deployment whose
/// default is `default_backend` (#3923).
///
/// A default with its own proxy-cache arm keeps it. A default without one
/// (Azure) falls back to `filesystem`, rooted at `STORAGE_PATH`, so remote
/// repositories pinned to `storage_backend: "filesystem"` are served instead of
/// the whole deployment being unable to proxy (and, before #3923, refusing to
/// start once any remote repository existed).
pub fn proxy_cache_backend_for(default_backend: &str) -> &str {
    if backend_supports_proxy_cache(default_backend) {
        default_backend
    } else {
        "filesystem"
    }
}

/// Why a remote/proxy repository on `repo_backend` cannot be served by a
/// deployment whose default backend is `default_backend`, or `None` when it
/// can (#3923).
///
/// The proxy cache is one deployment-wide facade (see
/// [`proxy_cache_backend_for`]). When the default backend has a proxy-cache arm
/// every remote repository is served through it, as before. When it does not,
/// the facade is the filesystem fallback, which only matches a remote
/// repository whose own backend is `filesystem`: a remote repository pinned to
/// the object-storage default would have its cached bytes written somewhere its
/// artifact rows are never read from. Repository creation rejects that up front
/// (400) rather than accepting a repository the deployment cannot serve.
pub fn remote_repository_backend_error(
    default_backend: &str,
    repo_backend: &str,
) -> Option<String> {
    let proxy_backend = proxy_cache_backend_for(default_backend);
    if proxy_backend == default_backend || repo_backend == proxy_backend {
        return None;
    }
    Some(format!(
        "Remote (proxy) repositories cannot use storage backend '{repo_backend}' on this \
         deployment: the proxy cache has no '{default_backend}' support (STORAGE_BACKEND={default_backend}), \
         so it is kept on the local filesystem under STORAGE_PATH. Create the remote repository \
         with \"storage_backend\": \"{proxy_backend}\"."
    ))
}

/// What a [`StorageService`] handle is being built to address.
///
/// The two roles differ in exactly one thing — S3 key-prefix policy — and that
/// difference is load-bearing in both directions, which is why it is named
/// here instead of being an unlabelled line inside one constructor (#3171):
///
/// * [`StorageRole::ProxyCache`] must force `prefix = None`. Proxy-cache
///   content lives at the bucket root (`proxy-cache/...`), not under
///   `S3_PREFIX`, so a presigned key must carry no prefix (#1555).
/// * [`StorageRole::ArtifactSource`] must keep the configured `S3_PREFIX`,
///   because that is where primary storage actually wrote the artifact bytes.
///
/// Reusing the prefix-less proxy-cache handle to read artifact bytes was the
/// #3171 bug: backup looked for `<storage_key>` while the bytes lived at
/// `<S3_PREFIX>/<storage_key>`, so it missed every object.
///
/// The mirror-image mistake — reading proxy-cache content through the
/// ArtifactSource handle, which composed `<S3_PREFIX>/proxy-cache/...` — was
/// #3368. It is no longer expressible: the reserved `proxy-cache/` and
/// `proxy-cache-staging/` namespaces are anchored at the shared root for both
/// roles — by `make_full_key` on S3, and by `StorageRegistry::backend_for`
/// handing the filesystem handle the global root — so the key, not the handle,
/// decides where an object lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRole {
    /// Cache facade for remote/proxy repositories. Content is anchored at the
    /// bucket root, so the key prefix is deliberately forced off (#1555).
    ProxyCache,
    /// Artifact bytes for hosted repositories, laid out exactly as primary
    /// storage writes them — including `S3_PREFIX` (#3171).
    ArtifactSource,
}

impl StorageRole {
    /// Apply this role's S3 key-prefix policy to an env-derived config.
    ///
    /// Only the S3 backend has a key *prefix*, so this is the whole of the
    /// divergence **for S3**. It is not the whole of the divergence overall:
    /// on the filesystem backend the two roles differ by ROOT DIRECTORY
    /// instead (`STORAGE_PATH` vs `<STORAGE_PATH>/<repo_key>`), which is
    /// handled where that root is chosen — `StorageRegistry::backend_for`
    /// (#3368). GCS and Azure have neither and are unaffected.
    ///
    /// Since #3368 this is belt-and-braces rather than the sole guarantee: the
    /// S3 backend anchors every key in a
    /// [`crate::storage::BUCKET_ROOT_KEY_NAMESPACES`] namespace at the bucket
    /// root regardless of which role built the handle, so a proxy-cache key
    /// resolves to the same object through either handle. The role policy is
    /// retained because it keeps the ProxyCache handle's *whole* key space
    /// prefix-free and documents intent at construction time.
    pub fn apply_s3_prefix_policy(self, config: &mut crate::storage::s3::S3Config) {
        match self {
            // Proxy-cache content is anchored at the bucket root (#1555).
            StorageRole::ProxyCache => config.prefix = None,
            // Artifact bytes keep the prefix primary storage wrote them under
            // (#3171); leaving `from_env`'s value untouched is the fix.
            StorageRole::ArtifactSource => {}
        }
    }
}

impl StorageService {
    /// Create the proxy-cache storage service from config.
    ///
    /// Equivalent to [`StorageService::from_config_for_role`] with
    /// [`StorageRole::ProxyCache`]. Every historical caller of this function
    /// wants the prefix-less proxy-cache handle, so its behavior is unchanged.
    /// Callers that need to read or write **artifact bytes** must use
    /// [`StorageService::artifact_source_from_config`] instead (#3171).
    pub async fn from_config(config: &Config) -> Result<Self> {
        Self::from_config_for_role(config, StorageRole::ProxyCache).await
    }

    /// Build the proxy-cache facade the deployment actually runs with (#3923).
    ///
    /// Same as [`StorageService::from_config`] when the default backend has a
    /// proxy-cache arm; otherwise the facade is built on the backend
    /// [`proxy_cache_backend_for`] picks (the filesystem under
    /// `STORAGE_PATH`), so an object-storage default without a proxy arm no
    /// longer leaves every remote repository unserved.
    pub async fn proxy_cache_from_config(config: &Config) -> Result<Self> {
        let backend = proxy_cache_backend_for(&config.storage_backend);
        if backend == config.storage_backend {
            return Self::from_config(config).await;
        }
        let mut proxy_config = config.clone();
        proxy_config.storage_backend = backend.to_string();
        Self::from_config(&proxy_config).await
    }

    /// Build the storage handle used to read and write **artifact bytes**,
    /// laid out exactly as primary storage wrote them (#3171).
    ///
    /// This is what the backup source path and the artifact-restore path must
    /// use. It differs from [`StorageService::from_config`] only on S3, where
    /// it preserves the configured `S3_PREFIX` rather than forcing it off.
    pub async fn artifact_source_from_config(config: &Config) -> Result<Self> {
        Self::from_config_for_role(config, StorageRole::ArtifactSource).await
    }

    /// Create storage service from config for an explicit [`StorageRole`].
    pub async fn from_config_for_role(config: &Config, role: StorageRole) -> Result<Self> {
        let (backend_kind, backend): (&'static str, Arc<dyn StorageBackend>) =
            match config.storage_backend.as_str() {
                "filesystem" => {
                    let path = PathBuf::from(&config.storage_path);
                    fs::create_dir_all(&path).await?;
                    ("filesystem", Arc::new(FilesystemBackend::new(path)))
                }
                "s3" => {
                    // Build the S3 backend from the SAME env-derived config the
                    // primary storage uses (redirect_downloads, presign creds,
                    // CloudFront, path_format, TLS, pool tuning). Reusing
                    // from_env() (instead of S3Config::new, which hardcodes
                    // redirect_downloads=false and no presign creds) is what makes
                    // presigning actually fire on this handle (#1555).
                    //
                    // The key-prefix policy is the one thing that depends on what
                    // the handle is for, so it is delegated to the role (#3171):
                    // ProxyCache forces the prefix off, ArtifactSource keeps it.
                    let mut s3_config = crate::storage::s3::S3Config::from_env()?;
                    role.apply_s3_prefix_policy(&mut s3_config);
                    let inner = Arc::new(crate::storage::s3::S3Backend::new(s3_config).await?);
                    ("s3", Arc::new(S3BackendWrapper { inner }))
                }
                "gcs" => {
                    let gcs_config = crate::storage::gcs::GcsConfig::from_env()?;
                    let inner = Arc::new(crate::storage::gcs::GcsBackend::new(gcs_config).await?);
                    ("gcs", Arc::new(GcsBackendWrapper { inner }))
                }
                // #4320: the proxy cache on Azure Blob storage, when the
                // deployment opts in. Only for the proxy-cache role: artifact
                // bytes on Azure are read through the primary backend main.rs
                // builds, unchanged. Azure has no key prefix, so the role's
                // prefix policy has nothing to apply.
                "azure" if role == StorageRole::ProxyCache && azure_proxy_cache_enabled() => {
                    let azure_config = crate::storage::azure::AzureConfig::from_env()?;
                    let inner =
                        Arc::new(crate::storage::azure::AzureBackend::new(azure_config).await?);
                    ("azure", Arc::new(AzureBackendWrapper { inner }))
                }
                other => {
                    return Err(AppError::Config(format!(
                        "Unknown storage backend: {}",
                        other
                    )))
                }
            };

        Ok(Self {
            backend,
            backend_kind,
        })
    }

    /// Resolve the dedicated S3 bucket that backup archives should be routed
    /// to, or `None` to reuse the primary storage bucket (#2507).
    ///
    /// Only applies to the S3 backend — `BACKUP_S3_BUCKET` is meaningless for
    /// filesystem/GCS/Azure, so those always fall back to primary storage. An
    /// empty/whitespace value behaves like unset, keeping the default (unset)
    /// behavior byte-identical to before this feature.
    pub fn resolve_backup_bucket(config: &Config) -> Option<String> {
        if config.storage_backend != "s3" {
            return None;
        }
        config
            .backup_s3_bucket
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty())
            .map(str::to_string)
    }

    /// Build the [`StorageService`] used for backup **archives** (#2507).
    ///
    /// When `BACKUP_S3_BUCKET` is configured (S3 backend only) this returns a
    /// handle pointing at that separate bucket, built from the same env-derived
    /// S3 config as primary storage with only the bucket overridden. Otherwise
    /// it returns a clone of the primary handle, so the default (unset) path is
    /// byte-identical and never opens a second S3 client.
    ///
    /// Only the backup **archive** read/write path is routed here; source
    /// artifact reads (and artifact restores) continue to use primary storage,
    /// so a separate backup bucket never changes where artifacts live.
    pub async fn backup_archive_from_config(
        config: &Config,
        primary: &Arc<StorageService>,
    ) -> Result<Arc<StorageService>> {
        match Self::resolve_backup_bucket(config) {
            Some(bucket) => {
                let mut s3_config = crate::storage::s3::S3Config::from_env()?;
                s3_config.prefix = None;
                s3_config.bucket = bucket;
                let inner = Arc::new(crate::storage::s3::S3Backend::new(s3_config).await?);
                Ok(Arc::new(
                    StorageService::new(Arc::new(S3BackendWrapper { inner })).with_kind("s3"),
                ))
            }
            None => Ok(primary.clone()),
        }
    }

    /// Create with a specific backend (for testing)
    pub fn new(backend: Arc<dyn StorageBackend>) -> Self {
        Self {
            backend,
            backend_kind: "custom",
        }
    }

    /// Name the backend this handle runs on (see
    /// [`StorageService::backend_kind`]).
    pub fn with_kind(mut self, backend_kind: &'static str) -> Self {
        self.backend_kind = backend_kind;
        self
    }

    /// The `STORAGE_BACKEND` value this handle was built for, or `custom`
    /// (#4319: the `backend` label of the proxy-cache publish failure count).
    pub fn backend_kind(&self) -> &'static str {
        self.backend_kind
    }

    /// Calculate SHA-256 hash of content
    pub fn calculate_hash(content: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content);
        format!("{:x}", hasher.finalize())
    }

    /// Generate CAS key from hash
    pub fn cas_key(hash: &str) -> String {
        // Split hash into directories for better filesystem performance
        // e.g., "abc123..." -> "cas/ab/c1/abc123..."
        format!("cas/{}/{}/{}", &hash[0..2], &hash[2..4], hash)
    }

    /// Store content with CAS (content-addressable storage)
    pub async fn put_cas(&self, content: Bytes) -> Result<String> {
        let hash = Self::calculate_hash(&content);
        let key = Self::cas_key(&hash);

        // Only write if doesn't exist (deduplication)
        if !self.backend.exists(&key).await? {
            self.backend.put(&key, content).await?;
        }

        Ok(hash)
    }

    /// Get content by CAS hash
    pub async fn get_cas(&self, hash: &str) -> Result<Bytes> {
        let key = Self::cas_key(hash);
        self.backend.get(&key).await
    }

    /// Check if CAS content exists
    pub async fn exists_cas(&self, hash: &str) -> Result<bool> {
        let key = Self::cas_key(hash);
        self.backend.exists(&key).await
    }

    /// Store content at arbitrary path (for non-CAS use)
    pub async fn put(&self, key: &str, content: Bytes) -> Result<()> {
        self.backend.put(key, content).await
    }

    /// Get content from arbitrary path
    pub async fn get(&self, key: &str) -> Result<Bytes> {
        self.backend.get(key).await
    }

    /// Check if key exists
    pub async fn exists(&self, key: &str) -> Result<bool> {
        self.backend.exists(key).await
    }

    /// Return the backend's opaque ETag for `key`. Used by the proxy
    /// cache fast-path revalidation (#1051). See
    /// [`StorageBackend::head_etag`] for the per-backend contract.
    pub async fn head_etag(&self, key: &str) -> Result<Option<String>> {
        self.backend.head_etag(key).await
    }

    /// Delete content
    pub async fn delete(&self, key: &str) -> Result<()> {
        self.backend.delete(key).await
    }

    /// List keys with optional prefix
    pub async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
        self.backend.list(prefix).await
    }

    /// Copy content
    pub async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        self.backend.copy(source, dest).await
    }

    /// Duplicate content, leaving the source in place (see
    /// [`StorageBackend::duplicate`]).
    pub async fn duplicate(&self, source: &str, dest: &str) -> Result<()> {
        self.backend.duplicate(source, dest).await
    }

    /// Stream content out instead of buffering the full body. Used by
    /// proxy cache fast-path serves of large artifacts (#895).
    pub async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        self.backend.get_stream(key).await
    }

    /// The object as an open file; see [`StorageBackend::open_file`].
    pub async fn open_file(&self, key: &str) -> Result<Option<std::fs::File>> {
        self.backend.open_file(key).await
    }

    /// Write a stream into the backend, returning the SHA-256 and byte count
    /// observed without buffering the body. Used by the proxy cache slow
    /// path to tee an upstream response simultaneously to the client and
    /// to the local cache (#895).
    pub async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        self.backend.put_stream(key, stream).await
    }

    /// Get content size
    pub async fn size(&self, key: &str) -> Result<u64> {
        self.backend.size(key).await
    }

    /// Get underlying backend for direct access
    pub fn backend(&self) -> Arc<dyn StorageBackend> {
        self.backend.clone()
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_azure_proxy_cache_is_opt_in_4320() {
        assert!(!azure_proxy_cache_enabled_from(None));
        assert!(!azure_proxy_cache_enabled_from(Some("false")));
        assert!(!azure_proxy_cache_enabled_from(Some("yes")));
        assert!(azure_proxy_cache_enabled_from(Some("true")));
        assert!(azure_proxy_cache_enabled_from(Some(" TRUE ")));
        assert!(azure_proxy_cache_enabled_from(Some("1")));
    }

    fn create_test_storage() -> (StorageService, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let backend: Arc<dyn StorageBackend> =
            Arc::new(FilesystemBackend::new(temp_dir.path().to_path_buf()));
        (StorageService::new(backend), temp_dir)
    }

    #[tokio::test]
    async fn test_put_get() {
        let (storage, _temp) = create_test_storage();

        let content = Bytes::from("test content");
        storage.put("test/file.txt", content.clone()).await.unwrap();

        let retrieved = storage.get("test/file.txt").await.unwrap();
        assert_eq!(retrieved, content);
    }

    #[tokio::test]
    async fn test_cas_deduplication() {
        let (storage, _temp) = create_test_storage();

        let content = Bytes::from("duplicate content");
        let hash1 = storage.put_cas(content.clone()).await.unwrap();
        let hash2 = storage.put_cas(content.clone()).await.unwrap();

        // Same content should produce same hash
        assert_eq!(hash1, hash2);

        // Should be able to retrieve by hash
        let retrieved = storage.get_cas(&hash1).await.unwrap();
        assert_eq!(retrieved, content);
    }

    #[tokio::test]
    async fn test_exists() {
        let (storage, _temp) = create_test_storage();

        assert!(!storage.exists("nonexistent").await.unwrap());

        storage
            .put("exists.txt", Bytes::from("data"))
            .await
            .unwrap();
        assert!(storage.exists("exists.txt").await.unwrap());
    }

    #[tokio::test]
    async fn test_delete() {
        let (storage, _temp) = create_test_storage();

        storage
            .put("to_delete.txt", Bytes::from("data"))
            .await
            .unwrap();
        assert!(storage.exists("to_delete.txt").await.unwrap());

        storage.delete("to_delete.txt").await.unwrap();
        assert!(!storage.exists("to_delete.txt").await.unwrap());
    }

    #[tokio::test]
    async fn test_list() {
        let (storage, _temp) = create_test_storage();

        storage
            .put("dir/file1.txt", Bytes::from("1"))
            .await
            .unwrap();
        storage
            .put("dir/file2.txt", Bytes::from("2"))
            .await
            .unwrap();
        storage
            .put("other/file3.txt", Bytes::from("3"))
            .await
            .unwrap();

        let all_keys = storage.list(None).await.unwrap();
        assert_eq!(all_keys.len(), 3);

        let dir_keys = storage.list(Some("dir")).await.unwrap();
        assert_eq!(dir_keys.len(), 2);
    }

    #[test]
    fn test_calculate_hash_empty() {
        let hash = StorageService::calculate_hash(b"");
        // SHA-256 of empty string
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_calculate_hash_deterministic() {
        let content = b"hello world";
        let hash1 = StorageService::calculate_hash(content);
        let hash2 = StorageService::calculate_hash(content);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_calculate_hash_different_content() {
        let hash1 = StorageService::calculate_hash(b"foo");
        let hash2 = StorageService::calculate_hash(b"bar");
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_calculate_hash_known_value() {
        // SHA-256 of "test" is well-known
        let hash = StorageService::calculate_hash(b"test");
        assert_eq!(
            hash,
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        );
    }

    #[test]
    fn test_cas_key_format() {
        let hash = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let key = StorageService::cas_key(hash);
        assert_eq!(
            key,
            "cas/ab/cd/abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        );
    }

    #[test]
    fn test_cas_key_splits_first_four_chars() {
        let hash = "1234abcdef567890";
        let key = StorageService::cas_key(hash);
        assert!(key.starts_with("cas/12/34/"));
        assert!(key.ends_with(hash));
    }

    #[test]
    fn test_cas_key_different_hashes_different_keys() {
        let key1 = StorageService::cas_key(
            "aabbccddee112233445566778899aabbccddee112233445566778899aabbccdd",
        );
        let key2 = StorageService::cas_key(
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
        );
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_filesystem_backend_key_to_path() {
        let backend = FilesystemBackend::new(PathBuf::from("/data/storage"));
        let path = backend.key_to_path("repos/maven/artifact.jar");
        assert_eq!(
            path,
            PathBuf::from("/data/storage/repos/maven/artifact.jar")
        );
    }

    #[test]
    fn test_filesystem_backend_key_to_path_nested() {
        let backend = FilesystemBackend::new(PathBuf::from("/tmp/test"));
        let path = backend.key_to_path("a/b/c/d/e.txt");
        assert_eq!(path, PathBuf::from("/tmp/test/a/b/c/d/e.txt"));
    }

    #[test]
    fn test_filesystem_backend_key_to_path_simple() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("file.bin");
        assert_eq!(path, PathBuf::from("/storage/file.bin"));
    }

    #[test]
    fn test_filesystem_backend_temp_write_path_is_unique() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("proxy-cache/repo/pkg/__content__");

        let first = backend.temp_write_path(&path).expect("temp path");
        let second = backend.temp_write_path(&path).expect("temp path");

        assert_ne!(first, second);
        assert_eq!(first.parent(), path.parent());
        assert_eq!(second.parent(), path.parent());
    }

    #[tokio::test]
    async fn test_copy() {
        let (storage, _temp) = create_test_storage();

        let content = Bytes::from("copy me");
        storage.put("source.txt", content.clone()).await.unwrap();
        storage.copy("source.txt", "dest.txt").await.unwrap();

        let retrieved = storage.get("dest.txt").await.unwrap();
        assert_eq!(retrieved, content);
    }

    #[tokio::test]
    async fn test_size() {
        let (storage, _temp) = create_test_storage();

        let content = Bytes::from("12345");
        storage.put("sized.txt", content).await.unwrap();

        let size = storage.size("sized.txt").await.unwrap();
        assert_eq!(size, 5);
    }

    #[tokio::test]
    async fn test_get_nonexistent_returns_error() {
        let (storage, _temp) = create_test_storage();

        let result = storage.get("does_not_exist.txt").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_delete_nonexistent_succeeds() {
        let (storage, _temp) = create_test_storage();

        // Deleting a non-existent key should succeed silently
        let result = storage.delete("nonexistent.txt").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_cas_roundtrip() {
        let (storage, _temp) = create_test_storage();

        let content = Bytes::from("cas roundtrip test");
        let hash = storage.put_cas(content.clone()).await.unwrap();

        // Verify hash matches expected
        let expected_hash = StorageService::calculate_hash(&content);
        assert_eq!(hash, expected_hash);

        // Verify existence
        assert!(storage.exists_cas(&hash).await.unwrap());

        // Verify retrieval
        let retrieved = storage.get_cas(&hash).await.unwrap();
        assert_eq!(retrieved, content);
    }

    #[tokio::test]
    async fn test_cas_nonexistent_hash() {
        let (storage, _temp) = create_test_storage();

        let fake_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(!storage.exists_cas(fake_hash).await.unwrap());
    }

    #[tokio::test]
    async fn test_overwrite_key() {
        let (storage, _temp) = create_test_storage();

        storage
            .put("overwrite.txt", Bytes::from("first"))
            .await
            .unwrap();
        storage
            .put("overwrite.txt", Bytes::from("second"))
            .await
            .unwrap();

        let content = storage.get("overwrite.txt").await.unwrap();
        assert_eq!(content, Bytes::from("second"));
    }

    #[tokio::test]
    async fn test_list_empty_dir() {
        let (storage, _temp) = create_test_storage();

        let keys = storage.list(None).await.unwrap();
        assert!(keys.is_empty());
    }

    #[tokio::test]
    async fn test_list_nonexistent_prefix() {
        let (storage, _temp) = create_test_storage();

        let keys = storage.list(Some("nonexistent_prefix")).await.unwrap();
        assert!(keys.is_empty());
    }

    #[test]
    fn test_storage_service_backend_accessor() {
        let temp_dir = TempDir::new().unwrap();
        let backend: Arc<dyn StorageBackend> =
            Arc::new(FilesystemBackend::new(temp_dir.path().to_path_buf()));
        let storage = StorageService::new(backend);

        // Ensure backend() returns a clone of the backend arc
        let _backend_ref = storage.backend();
    }

    // -----------------------------------------------------------------------
    // Path traversal protection in key_to_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_key_to_path_normal_key() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("maven/com/example/artifact.jar");
        assert_eq!(
            path,
            PathBuf::from("/storage/maven/com/example/artifact.jar")
        );
    }

    #[test]
    fn test_key_to_path_strips_dotdot() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("maven/../../etc/passwd");
        // ".." components are filtered out, only normal components remain
        assert_eq!(path, PathBuf::from("/storage/maven/etc/passwd"));
    }

    #[test]
    fn test_key_to_path_strips_leading_slash() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("/etc/shadow");
        // Leading "/" (RootDir component) is filtered out
        assert_eq!(path, PathBuf::from("/storage/etc/shadow"));
    }

    #[test]
    fn test_key_to_path_strips_pure_traversal() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("../../../etc/passwd");
        assert_eq!(path, PathBuf::from("/storage/etc/passwd"));
    }

    #[test]
    fn test_key_to_path_preserves_nested_dirs() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("npm/@scope/package/-/package-1.0.0.tgz");
        assert_eq!(
            path,
            PathBuf::from("/storage/npm/@scope/package/-/package-1.0.0.tgz")
        );
    }

    #[test]
    fn test_key_to_path_empty_key() {
        let backend = FilesystemBackend::new(PathBuf::from("/storage"));
        let path = backend.key_to_path("");
        assert_eq!(path, PathBuf::from("/storage"));
    }

    #[tokio::test]
    async fn test_put_get_with_traversal_key_stays_inside_storage() {
        let temp_dir = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(temp_dir.path().to_path_buf());

        // Attempt to write with a traversal key
        backend
            .put("../../escape.txt", Bytes::from("should stay inside"))
            .await
            .unwrap();

        // The file should be stored inside the temp dir, not outside
        let path = backend.key_to_path("../../escape.txt");
        assert!(path.starts_with(temp_dir.path()));

        // And we can read it back via the same key
        let content = backend.get("../../escape.txt").await.unwrap();
        assert_eq!(content, Bytes::from("should stay inside"));
    }

    // -----------------------------------------------------------------------
    // StorageService::from_config() backend selection
    // -----------------------------------------------------------------------

    // Serialize env-var tests to avoid cross-test interference.
    // Uses tokio::sync::Mutex so the guard can be held across .await points
    // without triggering clippy::await_holding_lock.
    static GCS_ENV_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

    fn gcs_env_lock() -> &'static tokio::sync::Mutex<()> {
        GCS_ENV_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn minimal_config(storage_backend: &str) -> crate::config::Config {
        crate::config::Config {
            storage_backend: storage_backend.to_string(),
            ..crate::config::Config::test_config()
        }
    }

    #[tokio::test]
    async fn test_storage_service_from_config_rejects_unknown_backend() {
        let config = minimal_config("bogus");
        let result = StorageService::from_config(&config).await;
        assert!(result.is_err());
        let err_msg = result.err().unwrap().to_string();
        assert!(
            err_msg.contains("bogus"),
            "Error should mention the unknown backend name, got: {}",
            err_msg
        );
    }

    // -- Azure proxy-cache gap (#2670) ---------------------------------------

    #[test]
    fn backend_supports_proxy_cache_matches_from_config_arms() {
        // The backends that have an arm in from_config can back the proxy facade.
        assert!(backend_supports_proxy_cache("filesystem"));
        assert!(backend_supports_proxy_cache("s3"));
        assert!(backend_supports_proxy_cache("gcs"));
        // Azure has no arm (#1555): remote/proxy repositories cannot be served,
        // so this must report false. Booting with azure + proxy repos must be
        // made loud/fatal by the caller rather than silently disabled.
        assert!(!backend_supports_proxy_cache("azure"));
    }

    #[tokio::test]
    async fn test_storage_service_from_config_azure_is_unsupported() {
        // Regression for #2670: with STORAGE_BACKEND=azure the proxy StorageService
        // cannot be built (no azure arm, #1555), so from_config returns Err. The
        // boot path must treat this as an explicit, loud failure rather than a
        // silent warn-and-continue that black-holes proxy traffic — and
        // backend_supports_proxy_cache is the decision function it keys off.
        assert!(!backend_supports_proxy_cache("azure"));
        let config = minimal_config("azure");
        let result = StorageService::from_config(&config).await;
        assert!(
            result.is_err(),
            "from_config must fail for azure until #1555 wires an Azure proxy arm"
        );
    }

    // -- Remote repositories on a default without a proxy arm (#3923) -------

    #[test]
    fn proxy_cache_backend_for_keeps_supported_defaults_and_falls_back_for_azure_3923() {
        for backend in ["filesystem", "s3", "gcs"] {
            assert_eq!(proxy_cache_backend_for(backend), backend);
        }
        assert_eq!(proxy_cache_backend_for("azure"), "filesystem");
    }

    #[test]
    fn remote_repository_backend_error_is_per_repository_3923() {
        // Defaults with a proxy arm serve every remote repository, as before.
        for default in ["filesystem", "s3", "gcs"] {
            for repo in ["filesystem", "s3", "gcs", "azure"] {
                assert_eq!(remote_repository_backend_error(default, repo), None);
            }
        }
        // On Azure the check is on the REPOSITORY's backend, not the default:
        // a filesystem-pinned remote repository is servable...
        assert_eq!(remote_repository_backend_error("azure", "filesystem"), None);
        // ...one on the Azure default is rejected with an actionable message
        // that does not cite the unrelated #1555.
        let message = remote_repository_backend_error("azure", "azure")
            .expect("an azure-pinned remote repository cannot be served");
        assert!(
            message.contains("\"storage_backend\": \"filesystem\""),
            "{message}"
        );
        assert!(!message.contains("1555"), "{message}");
    }

    #[tokio::test]
    async fn proxy_cache_from_config_serves_azure_default_from_storage_path_3923() {
        let dir = std::env::temp_dir().join(format!("ak-3923-{}", uuid::Uuid::new_v4()));
        let mut config = minimal_config("azure");
        config.storage_path = dir.to_string_lossy().into_owned();

        let service = StorageService::proxy_cache_from_config(&config)
            .await
            .expect("an Azure default must still yield a proxy-cache facade (#3923)");
        let key = "proxy-cache/scope/pypi-remote/simple/six/__content__";
        service
            .put(key, Bytes::from_static(b"cached"))
            .await
            .expect("write through the fallback facade");
        assert_eq!(
            std::fs::read(dir.join(key)).expect("the cached object lives under STORAGE_PATH"),
            b"cached"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- Separate backup S3 bucket (#2507) -----------------------------------

    #[test]
    fn resolve_backup_bucket_unset_falls_back_to_primary() {
        // No BACKUP_S3_BUCKET => backups stay in the primary storage bucket.
        let mut config = minimal_config("s3");
        config.backup_s3_bucket = None;
        assert_eq!(StorageService::resolve_backup_bucket(&config), None);
    }

    #[test]
    fn resolve_backup_bucket_set_on_s3_routes_to_separate_bucket() {
        // With BACKUP_S3_BUCKET set on an S3 deployment, archives target the
        // dedicated bucket.
        let mut config = minimal_config("s3");
        config.backup_s3_bucket = Some("ak-backups-cold".to_string());
        assert_eq!(
            StorageService::resolve_backup_bucket(&config),
            Some("ak-backups-cold".to_string())
        );
    }

    #[test]
    fn resolve_backup_bucket_ignored_for_non_s3_backends() {
        // BACKUP_S3_BUCKET is an S3-only concept; filesystem/gcs ignore it.
        for backend in ["filesystem", "gcs", "azure"] {
            let mut config = minimal_config(backend);
            config.backup_s3_bucket = Some("ak-backups-cold".to_string());
            assert_eq!(
                StorageService::resolve_backup_bucket(&config),
                None,
                "backend {backend} must ignore BACKUP_S3_BUCKET"
            );
        }
    }

    #[test]
    fn resolve_backup_bucket_empty_value_behaves_like_unset() {
        for raw in ["", "   ", "\t"] {
            let mut config = minimal_config("s3");
            config.backup_s3_bucket = Some(raw.to_string());
            assert_eq!(
                StorageService::resolve_backup_bucket(&config),
                None,
                "raw = {raw:?} must behave like unset"
            );
        }
    }

    #[tokio::test]
    async fn backup_archive_from_config_reuses_primary_when_unset() {
        // Default (unset) path must be byte-identical: the archive handle is
        // the very same Arc as primary storage, so no second client is built.
        let temp_dir = TempDir::new().unwrap();
        let primary: Arc<StorageService> = Arc::new(StorageService::new(Arc::new(
            FilesystemBackend::new(temp_dir.path().to_path_buf()),
        )));

        let mut config = minimal_config("s3");
        config.backup_s3_bucket = None;
        let archive = StorageService::backup_archive_from_config(&config, &primary)
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&primary, &archive),
            "unset BACKUP_S3_BUCKET must reuse the primary storage handle"
        );
    }

    #[tokio::test]
    async fn backup_archive_from_config_reuses_primary_on_non_s3() {
        // Even with BACKUP_S3_BUCKET set, a non-S3 backend keeps archives on
        // primary storage (the var only applies to S3).
        let temp_dir = TempDir::new().unwrap();
        let primary: Arc<StorageService> = Arc::new(StorageService::new(Arc::new(
            FilesystemBackend::new(temp_dir.path().to_path_buf()),
        )));

        let mut config = minimal_config("filesystem");
        config.backup_s3_bucket = Some("ak-backups-cold".to_string());
        let archive = StorageService::backup_archive_from_config(&config, &primary)
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&primary, &archive),
            "non-S3 backend must ignore BACKUP_S3_BUCKET and reuse primary"
        );
    }

    #[tokio::test]
    async fn test_gcs_backend_wrapper_from_config_fields() {
        let _guard = gcs_env_lock().lock().await;
        std::env::set_var("GCS_BUCKET", "wrapper-test-bucket");
        std::env::remove_var("GCS_PRIVATE_KEY");
        std::env::remove_var("GCS_PRIVATE_KEY_PATH");
        std::env::remove_var("GCS_PROJECT_ID");
        std::env::remove_var("GCS_SERVICE_ACCOUNT_EMAIL");

        let gcs_config = crate::storage::gcs::GcsConfig::from_env();
        let result = match gcs_config {
            Ok(cfg) => crate::storage::gcs::GcsBackend::new(cfg).await,
            Err(e) => Err(e),
        };
        std::env::remove_var("GCS_BUCKET");

        assert!(
            result.is_ok(),
            "GcsBackend should construct without error in ADC mode"
        );
        let inner = Arc::new(result.unwrap());
        let wrapper = GcsBackendWrapper {
            inner: Arc::clone(&inner),
        };
        assert_eq!(wrapper.inner.bucket(), "wrapper-test-bucket");
    }

    #[tokio::test]
    async fn test_storage_service_from_config_gcs_arm_reached() {
        let _guard = gcs_env_lock().lock().await;
        std::env::set_var("GCS_BUCKET", "service-test-bucket");
        std::env::remove_var("GCS_PRIVATE_KEY");
        std::env::remove_var("GCS_PRIVATE_KEY_PATH");
        std::env::remove_var("GCS_PROJECT_ID");
        std::env::remove_var("GCS_SERVICE_ACCOUNT_EMAIL");

        let config = minimal_config("gcs");
        let result = StorageService::from_config(&config).await;
        std::env::remove_var("GCS_BUCKET");

        assert!(
            result.is_ok(),
            "StorageService::from_config should succeed with storage_backend=gcs"
        );
    }

    // ── presigned URL support tests (via crate::storage::StorageBackend) ──

    use crate::storage::{PresignedUrl, PresignedUrlSource};

    /// A mock backend implementing `crate::storage::StorageBackend` with
    /// presigned URL support.
    struct MockPresignedInner;

    #[async_trait]
    impl crate::storage::StorageBackend for MockPresignedInner {
        async fn put(&self, _key: &str, _content: Bytes) -> Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> Result<Bytes> {
            Ok(Bytes::from_static(b"mock"))
        }
        async fn exists(&self, _key: &str) -> Result<bool> {
            Ok(true)
        }
        async fn delete(&self, _key: &str) -> Result<()> {
            Ok(())
        }
        fn supports_redirect(&self) -> bool {
            true
        }
        async fn get_presigned_url(
            &self,
            key: &str,
            expires_in: std::time::Duration,
        ) -> Result<Option<PresignedUrl>> {
            Ok(Some(PresignedUrl {
                url: format!("https://mock.example.com/{}", key),
                expires_in,
                source: PresignedUrlSource::S3,
            }))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    #[test]
    fn test_filesystem_storage_does_not_support_redirect() {
        let backend = crate::storage::filesystem::FilesystemStorage::new("/tmp/test-artifacts");
        assert!(!crate::storage::StorageBackend::supports_redirect(&backend));
    }

    #[tokio::test]
    async fn test_filesystem_storage_presigned_url_returns_none() {
        let backend = crate::storage::filesystem::FilesystemStorage::new("/tmp/test-artifacts");
        let result = crate::storage::StorageBackend::get_presigned_url(
            &backend,
            "test-key",
            std::time::Duration::from_secs(300),
        )
        .await
        .unwrap();
        assert!(result.is_none());
    }

    // ── facade-trait presign defaults (#1555) ──────────────────────────────
    // The redirect fast path is gated on the FACADE trait
    // (`storage_service::StorageBackend`) methods, not the inner
    // `crate::storage::StorageBackend`. The facade `FilesystemBackend` does
    // NOT override `supports_redirect`/`get_presigned_url`, so it inherits the
    // `false`/`None` defaults — which is exactly what makes a filesystem (or
    // any non-presigning) deployment fall through to streaming instead of
    // emitting a 302. These tests pin that default on the facade handle.

    #[test]
    fn test_facade_filesystem_does_not_support_redirect() {
        let backend = FilesystemBackend::new(std::path::PathBuf::from("/tmp/test-artifacts"));
        // Through the FACADE trait specifically (the one the redirect path uses).
        assert!(
            !StorageBackend::supports_redirect(&backend),
            "filesystem facade must report no redirect support so the proxy \
             cache path falls through to streaming (#1555)"
        );
    }

    #[tokio::test]
    async fn test_facade_filesystem_presigned_url_returns_none() {
        let backend = FilesystemBackend::new(std::path::PathBuf::from("/tmp/test-artifacts"));
        let result = StorageBackend::get_presigned_url(
            &backend,
            "proxy-cache/repo/pkg/__content__",
            std::time::Duration::from_secs(300),
        )
        .await
        .unwrap();
        assert!(
            result.is_none(),
            "filesystem facade must never presign — forces the streaming fallback (#1555)"
        );
    }

    #[tokio::test]
    async fn test_storage_service_backend_handle_is_non_presigning_on_filesystem() {
        // `cache_storage_backend()` returns `StorageService::backend()`. On a
        // filesystem-backed service that handle must report no redirect support
        // and yield no presigned URL, so `try_proxy_cache_redirect` returns
        // None and the caller streams. This is the core non-regression
        // guarantee for non-S3 deployments (the rig) (#1555).
        let (storage, _temp) = create_test_storage();
        let handle = storage.backend();
        assert!(
            !handle.supports_redirect(),
            "filesystem StorageService backend handle must not support redirect"
        );
        let presigned = handle
            .get_presigned_url(
                "proxy-cache/repo/pkg/__content__",
                std::time::Duration::from_secs(300),
            )
            .await
            .unwrap();
        assert!(
            presigned.is_none(),
            "filesystem StorageService backend handle must not presign"
        );
    }

    #[test]
    fn test_mock_presigned_inner_supports_redirect() {
        let backend = MockPresignedInner;
        assert!(crate::storage::StorageBackend::supports_redirect(&backend));
    }

    #[tokio::test]
    async fn test_mock_presigned_inner_returns_url() {
        let backend = MockPresignedInner;
        let result = crate::storage::StorageBackend::get_presigned_url(
            &backend,
            "test-key",
            std::time::Duration::from_secs(300),
        )
        .await
        .unwrap();
        assert!(result.is_some());
        let presigned = result.unwrap();
        assert!(presigned.url.contains("test-key"));
        assert_eq!(presigned.source, PresignedUrlSource::S3);
    }

    // -----------------------------------------------------------------------
    // #895 streaming primitives — FilesystemBackend put_stream / get_stream
    //
    // The trait defaults buffer the body; the real OOM relief only kicks in
    // when the FilesystemBackend overrides actually stream from disk + write
    // in chunks. These tests exercise that override.
    // -----------------------------------------------------------------------

    use futures::stream::StreamExt as _StreamExt;

    #[tokio::test]
    async fn test_filesystem_put_stream_round_trip_through_get_stream() {
        let tmp = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(tmp.path().to_path_buf());

        let payload = Bytes::from_static(b"streaming hello world");
        let upload_stream: BoxStream<'static, Result<Bytes>> =
            Box::pin(futures::stream::iter(vec![Ok(payload.clone())]));

        let put_result = backend
            .put_stream("k1", upload_stream)
            .await
            .expect("put_stream must succeed");
        assert_eq!(put_result.bytes_written, payload.len() as u64);
        // SHA-256 is a 64-char lowercase hex string; verify shape rather
        // than the literal value to keep the test independent of payload
        // changes. Empty + known values are covered by other tests.
        assert_eq!(put_result.checksum_sha256.len(), 64);
        assert!(put_result
            .checksum_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        // Round-trip read via streaming
        let mut read_stream = backend
            .get_stream("k1")
            .await
            .expect("get_stream must succeed");
        let mut received: Vec<u8> = Vec::new();
        while let Some(chunk) = read_stream.next().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received, payload.as_ref());
    }

    #[tokio::test]
    async fn test_filesystem_put_stream_multi_chunk_streams_to_disk() {
        let tmp = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(tmp.path().to_path_buf());

        let chunks: Vec<&[u8]> = vec![b"alpha-", b"beta-", b"gamma"];
        let total: u64 = chunks.iter().map(|c| c.len() as u64).sum();
        let upload: BoxStream<'static, Result<Bytes>> = Box::pin(futures::stream::iter(
            chunks
                .iter()
                .map(|c| Ok(Bytes::from_static(c)))
                .collect::<Vec<_>>(),
        ));

        let result = backend.put_stream("k-multi", upload).await.unwrap();
        assert_eq!(result.bytes_written, total);

        // Read back end-to-end and confirm reassembled content.
        let mut stream = backend.get_stream("k-multi").await.unwrap();
        let mut got = Vec::new();
        while let Some(chunk) = stream.next().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, b"alpha-beta-gamma");
    }

    #[tokio::test]
    async fn test_filesystem_put_stream_cleans_temp_on_stream_error() {
        let tmp = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(tmp.path().to_path_buf());

        // A stream that yields one chunk then an error.
        let upload: BoxStream<'static, Result<Bytes>> = Box::pin(futures::stream::iter(vec![
            Ok(Bytes::from_static(b"partial")),
            Err(AppError::Storage(
                "simulated mid-stream failure".to_string(),
            )),
        ]));

        let err = backend
            .put_stream("k-fail", upload)
            .await
            .expect_err("stream error must propagate from put_stream");
        match err {
            AppError::Storage(_) => {}
            other => panic!("expected Storage error, got {:?}", other),
        }

        // The final key must not exist (atomic rename never ran).
        let exists = backend.exists("k-fail").await.unwrap();
        assert!(
            !exists,
            "atomic temp file must NOT promote to final key on stream error"
        );
    }

    #[tokio::test]
    async fn test_filesystem_get_stream_missing_key_returns_not_found() {
        let tmp = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(tmp.path().to_path_buf());

        match backend.get_stream("nope").await {
            Ok(_) => panic!("missing key must error, not yield empty stream"),
            Err(AppError::NotFound(_)) => {}
            Err(other) => panic!(
                "missing key must map to AppError::NotFound (cache-miss \
                 contract from #1016 / #1089); got {:?}",
                other
            ),
        }
    }

    #[tokio::test]
    async fn test_filesystem_put_stream_empty_stream_writes_empty_file() {
        let tmp = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(tmp.path().to_path_buf());

        let empty: BoxStream<'static, Result<Bytes>> = Box::pin(futures::stream::iter(vec![]));
        let result = backend.put_stream("k-empty", empty).await.unwrap();
        assert_eq!(result.bytes_written, 0);
        // SHA-256 of empty input is well-known:
        assert_eq!(
            result.checksum_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        // The key exists and reads back as 0 bytes via streaming.
        let mut stream = backend.get_stream("k-empty").await.unwrap();
        let mut bytes_seen: u64 = 0;
        while let Some(chunk) = stream.next().await {
            bytes_seen += chunk.unwrap().len() as u64;
        }
        assert_eq!(bytes_seen, 0);
    }

    #[tokio::test]
    async fn test_storage_service_put_stream_get_stream_delegate_to_backend() {
        // StorageService is the facade ProxyService uses; verify the
        // pub get_stream / put_stream methods round-trip through the
        // underlying backend rather than silently no-op'ing.
        let tmp = TempDir::new().unwrap();
        let backend: Arc<dyn StorageBackend> =
            Arc::new(FilesystemBackend::new(tmp.path().to_path_buf()));
        let service = StorageService::new(backend);

        let upload: BoxStream<'static, Result<Bytes>> = Box::pin(futures::stream::iter(vec![Ok(
            Bytes::from_static(b"via facade"),
        )]));
        let put_result = service.put_stream("facade-key", upload).await.unwrap();
        assert_eq!(put_result.bytes_written, 10);

        let mut stream = service.get_stream("facade-key").await.unwrap();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(buf, b"via facade");
    }

    #[tokio::test]
    async fn test_put_stream_result_equality_and_clone() {
        let r1 = PutStreamResult {
            checksum_sha256: "abc".to_string(),
            bytes_written: 42,
        };
        let r2 = r1.clone();
        assert_eq!(r1, r2);
        let r3 = PutStreamResult {
            checksum_sha256: "def".to_string(),
            bytes_written: 42,
        };
        assert_ne!(r1, r3);
    }

    // -----------------------------------------------------------------------
    // #3171: the handle a backup reads artifact bytes through must resolve the
    // SAME object key the artifact was written under.
    //
    // Primary storage (main.rs) builds its S3 backend from `S3Config::from_env`
    // and keeps `S3_PREFIX`, so hosted artifacts live at
    // `<S3_PREFIX>/<storage_key>`. `StorageService::from_config` deliberately
    // forces `prefix = None` because the proxy cache it was written for keeps
    // content at the bucket root (#1555) — correct for that role. The bug was
    // reusing that prefix-less handle for backup, which then looked for
    // `<storage_key>`, missed every object, and (because of #3170) still
    // reported `completed`.
    // -----------------------------------------------------------------------

    static S3_ENV_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();

    fn s3_env_lock() -> &'static std::sync::Mutex<()> {
        S3_ENV_LOCK.get_or_init(|| std::sync::Mutex::new(()))
    }

    #[test]
    fn artifact_source_role_reads_the_prefix_artifacts_were_written_under() {
        let _guard = s3_env_lock().lock().unwrap_or_else(|e| e.into_inner());

        let orig_bucket = std::env::var("S3_BUCKET").ok();
        let orig_prefix = std::env::var("S3_PREFIX").ok();
        std::env::set_var("S3_BUCKET", "ak-artifacts");
        std::env::set_var("S3_PREFIX", "team-a/registry");

        // What primary storage (main.rs) writes artifact bytes through.
        let primary = crate::storage::s3::S3Config::from_env().expect("primary config");
        assert_eq!(
            primary.prefix.as_deref(),
            Some("team-a/registry"),
            "sanity: primary storage keeps S3_PREFIX"
        );

        // What the backup source handle reads through: must match primary.
        let mut source = crate::storage::s3::S3Config::from_env().expect("source config");
        StorageRole::ArtifactSource.apply_s3_prefix_policy(&mut source);
        assert_eq!(
            source.prefix, primary.prefix,
            "backup must read artifact bytes at the key they were written under; \
             a prefix-less handle looks at <storage_key> while the bytes live at \
             <S3_PREFIX>/<storage_key> and every object is missed (#3171)"
        );

        // ...while the proxy-cache role keeps forcing the prefix off (#1555).
        let mut proxy = crate::storage::s3::S3Config::from_env().expect("proxy config");
        StorageRole::ProxyCache.apply_s3_prefix_policy(&mut proxy);
        assert_eq!(
            proxy.prefix, None,
            "#1555 regression guard: proxy-cache content stays at the bucket root"
        );
        assert_ne!(
            proxy.prefix, source.prefix,
            "the two roles must genuinely differ when S3_PREFIX is set"
        );

        let restore = |name: &str, val: Option<String>| match val {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        };
        restore("S3_BUCKET", orig_bucket);
        restore("S3_PREFIX", orig_prefix);
    }

    /// #3368: whichever role a caller holds, a proxy-cache key must resolve to
    /// the SAME physical object.
    ///
    /// The role prefix policy alone does not give that: it only decides what
    /// the handle's own key space looks like, and an `artifacts` row carrying a
    /// `proxy-cache/...` key is read through the ArtifactSource handle by every
    /// format's local-artifact path. The layout has to follow the KEY. Composes
    /// the physical key through both roles' configs and asserts they agree.
    ///
    /// FAILS ON MAIN: the ArtifactSource composition was
    /// `<S3_PREFIX>/proxy-cache/...`, which nothing ever writes.
    #[test]
    fn storage_roles_resolve_proxy_cache_keys_to_the_same_object_3368() {
        let _guard = s3_env_lock().lock().unwrap_or_else(|e| e.into_inner());

        let orig_bucket = std::env::var("S3_BUCKET").ok();
        let orig_prefix = std::env::var("S3_PREFIX").ok();
        std::env::set_var("S3_BUCKET", "ak-artifacts");
        // The variable under test. Without a prefix the two layouts coincide
        // and the bug is invisible, which is why it went unnoticed.
        std::env::set_var("S3_PREFIX", "team-a/registry");

        let mut source = crate::storage::s3::S3Config::from_env().expect("source config");
        StorageRole::ArtifactSource.apply_s3_prefix_policy(&mut source);
        let mut proxy = crate::storage::s3::S3Config::from_env().expect("proxy config");
        StorageRole::ProxyCache.apply_s3_prefix_policy(&mut proxy);

        let cache_key = "proxy-cache/pypi-remote/simple/six/six-1.17.0.whl/__content__";
        let written = crate::storage::s3::make_full_key(proxy.prefix.as_deref(), cache_key);
        let read = crate::storage::s3::make_full_key(source.prefix.as_deref(), cache_key);
        assert_eq!(
            read, written,
            "an artifacts row whose storage_key is proxy-cache content is read through \
             the ArtifactSource handle; it must address the object the ProxyCache handle \
             wrote (#3368)"
        );
        assert_eq!(written, cache_key, "and that object is at the bucket root");

        // Negative control: artifact bytes must still diverge from the
        // prefix-less handle, or #3171 is back.
        let artifact_key = "pypi/six/1.17.0/six-1.17.0.whl";
        assert_ne!(
            crate::storage::s3::make_full_key(source.prefix.as_deref(), artifact_key),
            crate::storage::s3::make_full_key(proxy.prefix.as_deref(), artifact_key),
            "artifact bytes still live under S3_PREFIX; a prefix-less read misses them (#3171)"
        );

        let restore = |name: &str, val: Option<String>| match val {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        };
        restore("S3_BUCKET", orig_bucket);
        restore("S3_PREFIX", orig_prefix);
    }

    #[test]
    fn storage_roles_agree_when_no_s3_prefix_is_configured() {
        // Deployments without S3_PREFIX are explicitly listed as unaffected in
        // #3171: both roles resolve identical keys, so the fix is a no-op there.
        let _guard = s3_env_lock().lock().unwrap_or_else(|e| e.into_inner());

        let orig_bucket = std::env::var("S3_BUCKET").ok();
        let orig_prefix = std::env::var("S3_PREFIX").ok();
        std::env::set_var("S3_BUCKET", "ak-artifacts");
        std::env::remove_var("S3_PREFIX");

        let mut source = crate::storage::s3::S3Config::from_env().expect("source config");
        StorageRole::ArtifactSource.apply_s3_prefix_policy(&mut source);
        let mut proxy = crate::storage::s3::S3Config::from_env().expect("proxy config");
        StorageRole::ProxyCache.apply_s3_prefix_policy(&mut proxy);

        assert_eq!(source.prefix, None);
        assert_eq!(proxy.prefix, None);

        let restore = |name: &str, val: Option<String>| match val {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        };
        restore("S3_BUCKET", orig_bucket);
        restore("S3_PREFIX", orig_prefix);
    }

    #[test]
    fn key_page_from_sorted_slices_after_the_cursor_6429() {
        let keys = |v: &[&str]| v.iter().map(|k| k.to_string()).collect::<Vec<_>>();
        let all = keys(&["a", "b", "c", "d", "e"]);
        let first = KeyPage::from_sorted(all.clone(), None, 2);
        assert_eq!(first.keys, keys(&["a", "b"]));
        assert_eq!(first.next.as_deref(), Some("b"));
        let second = KeyPage::from_sorted(all.clone(), first.next.as_deref(), 2);
        assert_eq!(second.keys, keys(&["c", "d"]));
        let last = KeyPage::from_sorted(all.clone(), second.next.as_deref(), 2);
        assert_eq!(last.keys, keys(&["e"]));
        assert_eq!(last.next, None);
        // Exactly a full page at the end: no further page.
        let exact = KeyPage::from_sorted(keys(&["a", "b"]), None, 2);
        assert_eq!(exact.next, None);
        assert_eq!(KeyPage::from_sorted(all, Some("z"), 0), KeyPage::default());
    }

    /// Pages through a filesystem tree cover every key under the prefix once,
    /// in name order per segment, and nothing outside it (#6429).
    #[tokio::test]
    async fn filesystem_list_page_walks_the_tree_in_bounded_pages_6429() {
        let temp = TempDir::new().unwrap();
        let backend = FilesystemBackend::new(temp.path().to_path_buf());
        let expected = [
            "proxy-cache/r/a/__cache_meta__.json",
            "proxy-cache/r/a/__content__",
            "proxy-cache/r/a.b/x",
            "proxy-cache/r/a/b/__content__",
            "proxy-cache/r/z/deep/er/f",
        ];
        for key in expected
            .iter()
            .chain(["proxy-cache/rr/other", "proxy-cache/s"].iter())
        {
            backend.put(key, Bytes::from_static(b"x")).await.unwrap();
        }
        for limit in 1..=6 {
            let mut seen = Vec::new();
            let mut cursor: Option<String> = None;
            let mut calls = 0;
            loop {
                let page = backend
                    .list_page("proxy-cache/r/", cursor.as_deref(), limit)
                    .await
                    .unwrap();
                assert!(page.keys.len() <= limit);
                seen.extend(page.keys);
                calls += 1;
                match page.next {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            let mut sorted_seen = seen.clone();
            sorted_seen.sort();
            let mut sorted_expected: Vec<String> = expected.iter().map(|k| k.to_string()).collect();
            sorted_expected.sort();
            assert_eq!(sorted_seen, sorted_expected, "limit {limit}");
            assert_eq!(
                seen.len(),
                expected.len(),
                "limit {limit}: a key listed twice"
            );
            assert!(
                calls <= expected.len().div_ceil(limit) + 1,
                "limit {limit}: {calls} calls"
            );
        }
        // A prefix with nothing under it is one empty page.
        let empty = backend
            .list_page("proxy-cache/none/", None, 10)
            .await
            .unwrap();
        assert_eq!(empty, KeyPage::default());
    }

    /// A backend without its own `list_page` pages through its full listing.
    #[tokio::test]
    async fn default_list_page_slices_the_full_listing_6429() {
        struct Listed;
        #[async_trait]
        impl StorageBackend for Listed {
            async fn put(&self, _: &str, _: Bytes) -> Result<()> {
                Ok(())
            }
            async fn get(&self, _: &str) -> Result<Bytes> {
                Ok(Bytes::new())
            }
            async fn exists(&self, _: &str) -> Result<bool> {
                Ok(false)
            }
            async fn delete(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn list(&self, _: Option<&str>) -> Result<Vec<String>> {
                Ok(vec!["p/c".into(), "p/a".into(), "p/b".into()])
            }
            async fn copy(&self, _: &str, _: &str) -> Result<()> {
                Ok(())
            }
            async fn size(&self, _: &str) -> Result<u64> {
                Ok(0)
            }
        }
        let page = Listed.list_page("p/", Some("p/a"), 1).await.unwrap();
        assert_eq!(page.keys, vec!["p/b".to_string()]);
        assert_eq!(page.next.as_deref(), Some("p/b"));
    }
}
