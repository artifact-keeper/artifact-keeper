//! The proxy cache when a repository key changes hands.
//!
//! Proxy-cache content is stored under `proxy-cache/<scope>/<repo_key>/`
//! (see [`crate::services::proxy_cache_scope`]), a layout that names the
//! repository by its key. A key is reusable: a rename frees the old key and a
//! delete frees the deleted repository's key at once. Whatever is stored under
//! a freed key would be served by the next repository to take it as its own
//! upstream content, and immutable files (package archives, OCI blobs) are
//! never revalidated, so indefinitely.
//!
//! Three rules close that:
//!
//! * **A claim purges first.** Before a repository takes a key, by create or
//!   by rename into it, everything stored under the key is deleted, with the
//!   key's lock held and before the repository row exists. Nothing stored
//!   there can belong to the claimant, so it is an orphan: the leftover of a
//!   delete whose purge failed or had not run yet, of a fill that committed
//!   after its repository was renamed or deleted, or of a move that failed
//!   part way. A purge that fails refuses the claim. This is the rule the
//!   other two rely on, so a failure anywhere else costs storage, never
//!   isolation.
//! * **A rename moves the tree.** The renamed repository keeps its cache,
//!   which for a cache-only Remote can be the only copy. The tree is
//!   duplicated to the new key before the rename commits (server-side copies
//!   on object stores, hard links on the filesystem) and the old tree is
//!   purged after it commits. A failed duplication fails the rename and
//!   removes what it wrote; a failed purge of the old tree after the commit
//!   is logged and left to the next claim of the old key.
//! * **One key, one writer of its tree.** Claims and moves of a key hold a
//!   cluster-wide advisory lock on it, so a create of the old key waits for a
//!   rename's purge of it instead of racing it.
//!
//! Fills that were already running when their repository lost its key do not
//! commit (`CachePersister::still_holds_key`). One that passed that check
//! just before the key changed can still land under the old key; the next
//! claim's purge removes it.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::stream::{self, StreamExt};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::services::cluster_lock::{lease_object_id, ClusterLease, ClusterLock, PgAdvisoryLock};
use crate::services::proxy_service::{forget_repository_keys, ProxyService};
use crate::services::storage_service::StorageService;

/// Advisory-lock class (`classid`) of a repository key's proxy-cache tree.
pub const PROXY_CACHE_KEY_LOCK_CLASS: i32 = 0x5043_4b59; // "PCKY"

/// How long a claim or a rename waits for another one holding the same key,
/// typically a rename still moving a large tree.
const KEY_LOCK_WAIT: Duration = Duration::from_secs(120);

/// Objects duplicated or deleted at once while a tree moves or is purged.
const OBJECT_CONCURRENCY: usize = 16;

const SIDECAR_SUFFIX: &str = "__cache_meta__.json";
const CONTENT_SUFFIX: &str = "__content__";

/// The advisory-lock object of `repo_key`'s tree.
fn key_lock_object(repo_key: &str) -> i32 {
    lease_object_id(&format!("proxy-cache-key:{repo_key}"))
}

/// A filesystem write's temporary file (`.<name>.<uuid>.tmp`), renamed over
/// its final name when complete. Never moved: the write it belongs to either
/// lands under the old key, where the purge removes it, or fails.
fn is_temporary_write(key: &str) -> bool {
    let name = key.rsplit('/').next().unwrap_or(key);
    name.starts_with('.') && name.ends_with(".tmp")
}

/// The cluster-wide locks on one or more repository keys' trees.
pub struct KeyLocks {
    leases: Vec<ClusterLease>,
}

impl KeyLocks {
    /// Take the locks on `keys`, in a fixed order so two renames that swap
    /// keys cannot deadlock. Waits up to [`KEY_LOCK_WAIT`] per key.
    pub async fn acquire(db: &PgPool, keys: &[&str]) -> Result<Self> {
        let mut objects: Vec<i32> = keys.iter().map(|k| key_lock_object(k)).collect();
        objects.sort_unstable();
        objects.dedup();
        let lock = PgAdvisoryLock::new(db.clone());
        let mut leases = Vec::with_capacity(objects.len());
        for object in objects {
            let acquired = lock
                .acquire_blocking(PROXY_CACHE_KEY_LOCK_CLASS, object, KEY_LOCK_WAIT)
                .await;
            match acquired {
                Ok(Some(lease)) => leases.push(lease),
                Ok(None) | Err(_) => {
                    for lease in leases {
                        lease.release().await;
                    }
                    return Err(AppError::ServiceUnavailable(
                        "another change to this repository key is in progress; retry shortly"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(Self { leases })
    }

    /// Release the locks (dropping them releases them too).
    pub async fn release(self) {
        for lease in self.leases.into_iter().rev() {
            lease.release().await;
        }
    }
}

/// Whether a repository other than `except` holds `repo_key`.
async fn key_is_held(db: &PgPool, repo_key: &str, except: Option<Uuid>) -> Result<bool> {
    let holder: Option<Uuid> = sqlx::query_scalar("SELECT id FROM repositories WHERE key = $1")
        .bind(repo_key)
        .fetch_optional(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(holder.is_some_and(|id| Some(id) != except))
}

/// Delete every object under `repo_key`'s roots (this deployment's scoped
/// root and the pre-#3454 unscoped one), failing if any delete fails.
///
/// Unlike [`ProxyService::purge_repo_cache`], which logs a failed delete and
/// carries on, this is the purge a claim depends on: an object it could not
/// delete would be served by the claimant.
async fn purge_strict(proxy: &ProxyService, repo_key: &str) -> Result<usize> {
    let storage = proxy.cache_storage();
    let mut keys = Vec::new();
    for root in proxy.cache_scope().repo_roots(repo_key) {
        keys.extend(storage.list(Some(&root)).await?);
    }
    let results: Vec<Result<bool>> = stream::iter(keys)
        .map(|key| async move {
            match storage.delete(&key).await {
                Ok(()) => Ok(true),
                Err(AppError::NotFound(_)) => Ok(false),
                Err(e) => Err(e),
            }
        })
        .buffer_unordered(OBJECT_CONCURRENCY)
        .collect()
        .await;
    let mut purged = 0;
    for result in results {
        if result? {
            purged += 1;
        }
    }
    Ok(purged)
}

/// Purge what is stored under `repo_key` before a repository takes it. Call
/// with the key's lock held. A key another repository already holds is left
/// alone: the create or rename asking for it is refused as a conflict, and
/// the content is that repository's own.
async fn purge_before_claim(proxy: &ProxyService, repo_key: &str) -> Result<()> {
    if key_is_held(proxy.db(), repo_key, None).await? {
        return Ok(());
    }
    match purge_strict(proxy, repo_key).await {
        Ok(0) => Ok(()),
        Ok(purged) => {
            tracing::info!(
                repo_key,
                purged,
                "purged proxy-cache content left under a repository key before it was claimed"
            );
            Ok(())
        }
        Err(e) => {
            tracing::warn!(
                repo_key,
                error = %e,
                "could not purge proxy-cache content left under a repository key; refusing the claim"
            );
            Err(AppError::ServiceUnavailable(format!(
                "cached content left under the key '{repo_key}' could not be removed; retry shortly"
            )))
        }
    }
}

/// A repository create's hold on its key. Taken before the repository row is
/// inserted, released after.
pub struct Claim {
    locks: Option<KeyLocks>,
    key: String,
}

impl Claim {
    /// Release the key's lock and forget what this replica memoized about it.
    pub async fn release(self) {
        if let Some(locks) = self.locks {
            locks.release().await;
        }
        forget_repository_keys(&[&self.key]).await;
    }
}

/// Lock `repo_key` and purge what is stored under it, before a repository is
/// created with it. With no proxy service there is no cache to purge.
pub async fn claim_for_create(proxy: Option<&Arc<ProxyService>>, repo_key: &str) -> Result<Claim> {
    let Some(proxy) = proxy else {
        return Ok(Claim {
            locks: None,
            key: repo_key.to_string(),
        });
    };
    let locks = KeyLocks::acquire(proxy.db(), &[repo_key]).await?;
    if let Err(e) = purge_before_claim(proxy, repo_key).await {
        locks.release().await;
        return Err(e);
    }
    Ok(Claim {
        locks: Some(locks),
        key: repo_key.to_string(),
    })
}

/// A rename whose cache tree has been duplicated under the new key and which
/// now waits for the repository row to be renamed. Exactly one of
/// [`Self::commit`] and [`Self::abort`] must follow; dropping it releases the
/// locks and leaves the duplicate for the next claim of the new key to purge.
pub struct PendingRename {
    proxy: Arc<ProxyService>,
    locks: KeyLocks,
    repo_id: Uuid,
    old_key: String,
    new_key: String,
    /// Every object written under the new key, so an abort removes exactly
    /// those (and never content of a repository that holds the new key).
    written: Vec<String>,
    /// Content keys under the old key that were duplicated, for the catalog.
    moved_content: Vec<String>,
}

/// Lock both keys, purge leftovers under the new key and duplicate the
/// repository's tree under it. Any failure releases the locks, removes what
/// was written and is returned, so the caller refuses the rename with the
/// repository and its cache unchanged.
pub async fn prepare_rename(
    proxy: &Arc<ProxyService>,
    repo_id: Uuid,
    old_key: &str,
    new_key: &str,
) -> Result<PendingRename> {
    let locks = KeyLocks::acquire(proxy.db(), &[old_key, new_key]).await?;
    let mut pending = PendingRename {
        proxy: Arc::clone(proxy),
        locks,
        repo_id,
        old_key: old_key.to_string(),
        new_key: new_key.to_string(),
        written: Vec::new(),
        moved_content: Vec::new(),
    };
    let prepared = async {
        // A held key refuses the rename at the update; nothing is written
        // under it in the meantime.
        if key_is_held(proxy.db(), new_key, Some(repo_id)).await? {
            return Ok(());
        }
        purge_before_claim(proxy, new_key).await?;
        duplicate_tree(&mut pending).await
    }
    .await;
    match prepared {
        Ok(()) => Ok(pending),
        Err(e) => {
            tracing::warn!(
                repo_id = %repo_id,
                old_key,
                new_key,
                error = %e,
                "could not move the proxy cache to the new repository key; refusing the rename"
            );
            pending.abort().await;
            Err(match e {
                AppError::ServiceUnavailable(_) => e,
                _ => AppError::ServiceUnavailable(
                    "the repository's cached content could not be moved to the new key; \
                     the repository was not renamed, retry shortly"
                        .to_string(),
                ),
            })
        }
    }
}

/// Duplicate everything under the old key's scoped root to the new key's,
/// bodies before sidecars, recording what was written as it goes. Objects
/// under the pre-#3454 unscoped root are never served, so they are not moved;
/// the purge of the old key removes them.
async fn duplicate_tree(pending: &mut PendingRename) -> Result<()> {
    let proxy = Arc::clone(&pending.proxy);
    let storage = proxy.cache_storage();
    let old_root = proxy.cache_scope().repo_root(&pending.old_key);
    let new_root = proxy.cache_scope().repo_root(&pending.new_key);
    let listed = storage.list(Some(&old_root)).await?;
    let (sidecars, bodies): (Vec<String>, Vec<String>) = listed
        .into_iter()
        .filter(|k| !is_temporary_write(k) && k.starts_with(&old_root))
        .partition(|k| k.ends_with(SIDECAR_SUFFIX));
    let dest = |key: &str| format!("{new_root}{}", &key[old_root.len()..]);

    let results: Vec<(String, String, Result<bool>)> = stream::iter(bodies)
        .map(|source| {
            let target = dest(&source);
            async move {
                let result = match storage.duplicate(&source, &target).await {
                    Ok(()) => Ok(true),
                    // Evicted since the listing: nothing to keep.
                    Err(AppError::NotFound(_)) => Ok(false),
                    Err(e) => Err(e),
                };
                (source, target, result)
            }
        })
        .buffer_unordered(OBJECT_CONCURRENCY)
        .collect()
        .await;
    let mut failure = None;
    for (source, target, result) in results {
        match result {
            Ok(true) => {
                if source.ends_with(CONTENT_SUFFIX) {
                    pending.moved_content.push(source);
                }
                pending.written.push(target);
            }
            Ok(false) => {}
            Err(e) => {
                // A failed copy may have left a partial object.
                pending.written.push(target);
                failure.get_or_insert(e);
            }
        }
    }
    if let Some(e) = failure {
        return Err(e);
    }

    let results: Vec<(String, Result<bool>)> = stream::iter(sidecars)
        .map(|source| {
            let target = dest(&source);
            async move {
                let result = duplicate_sidecar(storage, &source, &target).await;
                (target, result)
            }
        })
        .buffer_unordered(OBJECT_CONCURRENCY)
        .collect()
        .await;
    for (target, result) in results {
        match result {
            Ok(true) => pending.written.push(target),
            Ok(false) => {}
            Err(e) => {
                pending.written.push(target);
                failure.get_or_insert(e);
            }
        }
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Write the sidecar at `source` to `target`. A sidecar that pins its body's
/// storage ETag (#1051) is re-pinned to the duplicated body's: object stores
/// may give a copy a new ETag, and a pin that no longer matches would make
/// every read of the entry treat it as replaced.
async fn duplicate_sidecar(storage: &StorageService, source: &str, target: &str) -> Result<bool> {
    let raw = match storage.get(source).await {
        Ok(raw) => raw,
        Err(AppError::NotFound(_)) => return Ok(false),
        Err(e) => return Err(e),
    };
    let body = format!(
        "{}{CONTENT_SUFFIX}",
        target.strip_suffix(SIDECAR_SUFFIX).unwrap_or(target)
    );
    let repinned = repin_storage_etag(storage, raw, &body).await;
    storage.put(target, repinned).await?;
    Ok(true)
}

/// `raw` with its `storage_etag` replaced by `body`'s current one, when it
/// pins one. Anything that does not parse is kept as it is.
async fn repin_storage_etag(storage: &StorageService, raw: Bytes, body: &str) -> Bytes {
    let Ok(mut sidecar) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return raw;
    };
    let Some(fields) = sidecar.as_object_mut() else {
        return raw;
    };
    if fields
        .get("storage_etag")
        .is_none_or(serde_json::Value::is_null)
    {
        return raw;
    }
    let etag = storage.head_etag(body).await.ok().flatten();
    fields.insert(
        "storage_etag".to_string(),
        etag.map_or(serde_json::Value::Null, serde_json::Value::String),
    );
    serde_json::to_vec(&sidecar).map_or(raw, Bytes::from)
}

impl PendingRename {
    /// The rename failed: remove what was written under the new key and
    /// release the locks. Anything a failed delete leaves is purged by the
    /// next claim of the new key.
    pub async fn abort(self) {
        let storage = self.proxy.cache_storage();
        stream::iter(&self.written)
            .for_each_concurrent(OBJECT_CONCURRENCY, |key| async move {
                match storage.delete(key).await {
                    Ok(()) | Err(AppError::NotFound(_)) => {}
                    Err(e) => tracing::warn!(
                        storage_key = %key,
                        error = %e,
                        "could not remove a proxy-cache object copied for a refused rename; \
                         the next claim of the key purges it"
                    ),
                }
            })
            .await;
        forget_repository_keys(&[&self.old_key, &self.new_key]).await;
        self.locks.release().await;
    }

    /// The repository row now carries the new key: point the catalog at the
    /// moved objects, purge the old key's tree and release the locks. Runs to
    /// completion on its own task, so a client that disconnects does not stop
    /// it half way. Failures are logged; whatever stays under the old key is
    /// purged by its next claim, before anything can serve it.
    pub async fn commit(self) {
        let task = tokio::spawn(async move {
            if let Err(e) = self.rewrite_catalog().await {
                tracing::warn!(
                    repo_id = %self.repo_id,
                    old_key = %self.old_key,
                    new_key = %self.new_key,
                    error = %e,
                    "could not point the proxy-cache catalog at the renamed repository's key; \
                     accounting may be off until the entries are rewritten"
                );
            }
            match self.proxy.purge_repo_cache(&self.old_key).await {
                Ok(purged) => tracing::info!(
                    repo_id = %self.repo_id,
                    old_key = %self.old_key,
                    new_key = %self.new_key,
                    moved = self.moved_content.len(),
                    purged,
                    "moved the proxy cache to the renamed repository's key"
                ),
                Err(e) => tracing::warn!(
                    repo_id = %self.repo_id,
                    old_key = %self.old_key,
                    error = %e,
                    "could not purge the proxy cache under a renamed repository's old key; \
                     the next claim of the key purges it"
                ),
            }
            forget_repository_keys(&[&self.old_key, &self.new_key]).await;
            self.locks.release().await;
        });
        if let Err(e) = task.await {
            tracing::warn!(error = %e, "proxy-cache move after a rename did not finish");
        }
    }

    /// Rewrite the catalog rows of the moved bodies to their new keys, and
    /// drop the rows of whatever else sits under the old key (the purge
    /// removes those objects).
    async fn rewrite_catalog(&self) -> Result<()> {
        let scope = self.proxy.cache_scope();
        let old_root = scope.repo_root(&self.old_key);
        let new_root = scope.repo_root(&self.new_key);
        let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
        let mut tx = self.proxy.db().begin().await.map_err(db_err)?;
        sqlx::query(
            "UPDATE proxy_cache_artifacts \
                SET storage_key = $3 || substr(storage_key, length($2) + 1), \
                    metadata_key = CASE WHEN left(metadata_key, length($2)) = $2 \
                        THEN $3 || substr(metadata_key, length($2) + 1) ELSE metadata_key END \
              WHERE repository_id = $1 AND storage_key = ANY($4)",
        )
        .bind(self.repo_id)
        .bind(&old_root)
        .bind(&new_root)
        .bind(&self.moved_content)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        for root in scope.repo_roots(&self.old_key) {
            sqlx::query(
                "DELETE FROM proxy_cache_artifacts \
                  WHERE repository_id = $1 AND left(storage_key, length($2)) = $2",
            )
            .bind(self.repo_id)
            .bind(&root)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests;
