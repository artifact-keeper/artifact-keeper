//! The in-process cache of Cargo sparse-index files, held in `AppState`.
//!
//! To drop a crate's entries on every replica, use
//! [`invalidate_crate_index_caches`](crate::services::cache_invalidation::invalidate_crate_index_caches).

use std::time::Instant;

use bytes::Bytes;

use crate::services::app_state::IndexCache;

pub(crate) const INDEX_CACHE_TTL_SECS: u64 = 300;

/// The index cache key for one crate of one repository.
///
/// Keyed by repository ID, not by repository key: a key is reusable (rename,
/// or delete and create), and an entry cached for a private repository must
/// not be served for a different repository that later takes the same key.
pub(crate) fn index_cache_key(repo_id: uuid::Uuid, name_lower: &str) -> String {
    format!("{repo_id}:{name_lower}")
}

pub(crate) async fn index_cache_get(cache: &IndexCache, key: &str) -> Option<Bytes> {
    let c = cache.read().await;
    let (bytes, at) = c.get(key)?;
    if at.elapsed().as_secs() < INDEX_CACHE_TTL_SECS {
        Some(bytes.clone())
    } else {
        None
    }
}

pub(crate) async fn index_cache_set(cache: &IndexCache, key: String, bytes: Bytes) {
    let mut c = cache.write().await;
    c.retain(|_, (_, at)| at.elapsed().as_secs() < INDEX_CACHE_TTL_SECS);
    c.insert(key, (bytes, Instant::now()));
}

#[cfg(test)]
pub(crate) async fn index_cache_invalidate(cache: &IndexCache, key: &str) {
    cache.write().await.remove(key);
}

/// Drop the cached sparse-index files of `crates` (lowercased) under each of
/// `repo_scopes` (repository ids, as [`index_cache_key`] writes them). Shared
/// by the local invalidation and the cross-replica listener (#6606), so the
/// two cannot drift apart.
pub(crate) async fn remove_crate_index_entries(
    cache: &IndexCache,
    repo_scopes: &[String],
    crates: &[String],
) {
    let mut c = cache.write().await;
    for name in crates {
        for scope in repo_scopes {
            c.remove(&format!("{scope}:{name}"));
        }
    }
}
