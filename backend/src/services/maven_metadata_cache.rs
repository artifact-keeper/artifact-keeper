//! This process's Maven metadata caches: generated `maven-metadata.xml` version
//! lists (#2079), generated `.meta/prefixes.txt` files, and merged documents of
//! Virtual repositories (#2302).
//!
//! `api::handlers::maven` fills and reads them. Whatever changes a version set
//! drops them here; to drop them on every replica after a delete, use
//! [`invalidate_maven_caches_after_delete`](crate::services::cache_invalidation::invalidate_maven_caches_after_delete).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use moka::future::Cache as MokaCache;
use once_cell::sync::Lazy;
use uuid::Uuid;

const MAVEN_METADATA_CACHE_TTL: Duration = Duration::from_secs(60);

const MAVEN_METADATA_CACHE_CAPACITY: u64 = 10_000;

#[derive(Clone)]
pub(crate) struct MavenMetadataCacheEntry {
    /// Every version, those on hold included.
    pub(crate) versions: Vec<String>,
    /// The ones a hosted index leaves out for a hold.
    pub(crate) held: Vec<String>,
    pub(crate) last_updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

pub(crate) type MavenMetadataCacheKey = (Uuid, String, String);

pub(crate) static MAVEN_METADATA_CACHE: Lazy<
    MokaCache<MavenMetadataCacheKey, Arc<MavenMetadataCacheEntry>>,
> = Lazy::new(|| {
    MokaCache::builder()
        .max_capacity(MAVEN_METADATA_CACHE_CAPACITY)
        .time_to_live(MAVEN_METADATA_CACHE_TTL)
        .build()
});

/// Invalidate the cached `maven-metadata.xml` for one `(repo, group, artifact)`
/// tuple. Called whenever the version set for a GAV changes — i.e. on artifact
/// upload and delete — so a GET within the 60s TTL window immediately reflects
/// the new version list (and emits a fresh ETag) instead of serving a stale
/// aggregate. The TTL only bounds staleness for changes we don't observe
/// directly (e.g. bulk lifecycle sweeps).
pub async fn invalidate_maven_metadata_cache(repo_id: Uuid, group_id: &str, artifact_id: &str) {
    MAVEN_METADATA_CACHE
        .invalidate(&(repo_id, group_id.to_string(), artifact_id.to_string()))
        .await;
}

/// The subset of `PrefixesError` outcomes that ARE safe to share
/// process-wide through [`MAVEN_PREFIXES_CACHE`] — excludes `Proxied` and
/// `Db`, both because a transient upstream/auth/pool failure should be
/// retried on the very next request rather than pinned into the 60s window,
/// and (for `Proxied`) because a `Response` isn't `Clone`.
#[derive(Clone)]
pub(crate) enum CachedPrefixes {
    Ok(Bytes),
    NotFound(String),
}

const MAVEN_PREFIXES_CACHE_TTL: Duration = Duration::from_secs(60);

const MAVEN_PREFIXES_CACHE_CAPACITY: u64 = 4_000;

/// Cache for a repository's generated/merged `.meta/prefixes.txt` (#3382
/// review finding 6). Keyed by repo id alone (not GA like
/// `MAVEN_METADATA_CACHE`): the file enumerates the WHOLE repo, so any new
/// groupId invalidates the one entry regardless of which artifact introduced
/// it. Without this, every GET re-runs `collect_local_group_prefixes` (or,
/// for a virtual, fans that out across every member) even though the
/// resolver-side consumer fetches this file at most once per build.
pub(crate) static MAVEN_PREFIXES_CACHE: Lazy<MokaCache<Uuid, Arc<CachedPrefixes>>> =
    Lazy::new(|| {
        MokaCache::builder()
            .max_capacity(MAVEN_PREFIXES_CACHE_CAPACITY)
            .time_to_live(MAVEN_PREFIXES_CACHE_TTL)
            .build()
    });

/// Invalidate the cached `.meta/prefixes.txt` for one repository. Called
/// alongside `invalidate_maven_metadata_cache` at both its call sites (deploy
/// and stored-metadata clear), since either can introduce or remove a
/// groupId.
pub async fn invalidate_maven_prefixes_cache(repo_id: Uuid) {
    MAVEN_PREFIXES_CACHE.invalidate(&repo_id).await;
}

// Virtual-repo GA-level metadata merge cache (#2302)
//
// A GET of `maven-metadata.xml` on a *virtual* repository fans out across every
// member (proxying upstream metadata and generating local metadata) then merges
// the version sets. That fan-out is the expensive part of a Maven resolve; for a
// multi-thousand-dependency build the same GA tuple is requested repeatedly in a
// short window. This LRU memoizes the merged result so those repeats skip the
// member iteration entirely.
//
// KNOWN GAP: invalidation is TTL-only (60 s). Unlike the #2079 per-GAV cache
// above, this merge cache is NOT actively invalidated when a member repo
// receives an upload — a freshly published version can therefore be masked for
// up to the TTL. This is acceptable under Maven's own release semantics (release
// coordinates are immutable and clients already tolerate metadata propagation
// delay), so the bounded staleness is the intended trade-off rather than active
// cross-member invalidation.
//
// Age-gate review decisions and policy writes are the exception (#6345): they
// change which versions a gated Remote member lists, so they drop the merges of
// every Virtual that reaches that member, on every replica
// (`forget_virtual_metadata_merges`).
const VIRTUAL_MAVEN_METADATA_CACHE_CAPACITY: u64 = 4_000;

const VIRTUAL_MAVEN_METADATA_CACHE_TTL: Duration = Duration::from_secs(60);

pub(crate) type VirtualMetadataCacheKey = (Uuid, String, String);

pub(crate) static VIRTUAL_MAVEN_METADATA_CACHE: Lazy<
    MokaCache<VirtualMetadataCacheKey, Option<Bytes>>,
> = Lazy::new(|| {
    MokaCache::builder()
        .max_capacity(VIRTUAL_MAVEN_METADATA_CACHE_CAPACITY)
        .time_to_live(VIRTUAL_MAVEN_METADATA_CACHE_TTL)
        .support_invalidation_closures()
        .build()
});

/// Bumped by every [`forget_virtual_metadata_merges`] (#6345). A merge reads
/// the members' gate state while it fans out, so one that started before a
/// review decision can finish after the decision dropped the cache. It notes
/// the epoch before the fan-out and drops its own entry again if the epoch
/// moved, so it cannot put the pre-decision document back for the TTL.
static VIRTUAL_MAVEN_METADATA_EPOCH: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(crate) fn virtual_metadata_epoch() -> u64 {
    VIRTUAL_MAVEN_METADATA_EPOCH.load(std::sync::atomic::Ordering::SeqCst)
}

/// Keep a finished Virtual GA merge, unless a gate decision landed since
/// `epoch` was read before its fan-out (#6345). Re-checked after the insert:
/// a decision before the re-check is caught here, one after it bumped the
/// epoch only after the insert, so its invalidation already covers the entry.
pub(crate) async fn keep_virtual_metadata_merge(
    key: VirtualMetadataCacheKey,
    merged: Option<Bytes>,
    epoch: u64,
) {
    VIRTUAL_MAVEN_METADATA_CACHE
        .insert(key.clone(), merged)
        .await;
    if virtual_metadata_epoch() != epoch {
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key).await;
    }
}

/// Move the merge epoch, so no merge whose fan-out is in flight is kept
/// (#6345). Synchronous: a review decision calls it before its next await,
/// ahead of the targeted drop in [`forget_virtual_metadata_merges`].
pub fn begin_virtual_metadata_invalidation() {
    VIRTUAL_MAVEN_METADATA_EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Drop the cached Virtual GA merges of `virtual_ids`, or every cached merge
/// when `None` (the reaching Virtuals could not be listed). Called on each
/// age-gate policy write and review decision for a member, locally and on
/// every other replica through the cache-invalidation channel (#6345).
pub fn forget_virtual_metadata_merges(virtual_ids: Option<&[Uuid]>) {
    // Bump first: a merge that inserts after this point sees the new epoch
    // and drops its entry; one that inserted before it is matched below.
    begin_virtual_metadata_invalidation();
    match virtual_ids {
        None => {
            metrics::counter!("ak_maven_virtual_metadata_merge_flushes_total").increment(1);
            tracing::debug!("dropping every Virtual Maven metadata merge");
            VIRTUAL_MAVEN_METADATA_CACHE.invalidate_all();
        }
        Some([]) => {}
        Some(ids) => {
            let ids: std::collections::HashSet<Uuid> = ids.iter().copied().collect();
            // Only fails when the cache was built without closure support.
            let _ = VIRTUAL_MAVEN_METADATA_CACHE
                .invalidate_entries_if(move |key, _| ids.contains(&key.0));
        }
    }
}

/// Drop this process's Maven caches for the `gas` (group, artifact) of
/// `repo_id` after a delete: the generation cache of each GA, the repository's
/// prefixes file, and the Virtual GA merges of every Virtual that reaches the
/// repository. Shared by the local delete paths and the cross-replica
/// listener (#6606). `virtual_ids` of `None` drops every Virtual merge.
pub async fn forget_maven_caches_after_delete(
    repo_id: Uuid,
    gas: &[(String, String)],
    virtual_ids: Option<&[Uuid]>,
) {
    for (group_id, artifact_id) in gas {
        invalidate_maven_metadata_cache(repo_id, group_id, artifact_id).await;
    }
    invalidate_maven_prefixes_cache(repo_id).await;
    forget_virtual_metadata_merges(virtual_ids);
}
