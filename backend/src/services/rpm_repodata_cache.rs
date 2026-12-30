//! Revision-validated cache for rendered RPM repodata (#2521, PF-004).
//!
//! Every hosted/virtual RPM repodata request used to fetch **every** live
//! `.rpm` row (plus its metadata JSON) and rebuild the full document set in
//! the request path: `repomd.xml` alone generated primary, filelists, other
//! and updateinfo XML, gzipped all four and hashed all eight variants — then
//! threw everything but the manifest away. A single `dnf makecache` issues
//! `repomd.xml` + `primary.xml.gz` + `filelists.xml.gz` + `other.xml.gz`
//! (and `repomd.xml.asc` when `repo_gpgcheck=1`), so one client refresh cost
//! O(repo) work five times over, and N concurrent CI jobs multiplied it.
//!
//! This cache stores the *complete rendered set* for a repository, keyed by a
//! [`RepodataFingerprint`] of the repository state the render was built from.
//! A request now:
//!
//! 1. computes the fingerprint with one cheap aggregate query
//!    (`COUNT(*)` + `MAX(updated_at)` over the repo's live `.rpm` rows —
//!    no row transfer, no metadata join);
//! 2. serves the cached bytes when the fingerprint matches (warm path:
//!    zero full-catalog queries, zero XML/gzip/hash work);
//! 3. otherwise renders once under a per-repository/root single-flight lock, so
//!    100 concurrent cold refreshes of the same state cause one render, and
//!    stores the set under the new fingerprint.
//!
//! Correctness / staleness model: the fingerprint is revalidated against the
//! database on **every** request, so a change is visible on the very next
//! read (no TTL window, and read-your-writes holds per replica even in
//! multi-replica deployments — each replica revalidates independently).
//! Publish adds a live row (count and max both move), delete removes one
//! (count moves), promotion inserts into the target repo (count moves), and
//! there is no un-delete path in the artifact service. The fingerprint is
//! captured *before* the rows are fetched, so a write racing a render can
//! only make the stored entry look older than it is — the next request
//! observes a fingerprint mismatch and re-renders. Over-invalidation is
//! possible; serving stale bytes as fresh is not.
//!
//! Determinism (#2636 contract): a cached set is by construction a pure
//! function of repository state, and `repomd.xml.asc` signs the *same cached
//! bytes* `repomd.xml` serves. Sibling documents (`primary.xml.gz`, …) come
//! from the same render as the `repomd.xml` that advertises their checksums,
//! so a client that fetches the set against unchanged state always sees
//! coherent checksums.
//!
//! Caller visibility (#4346): a virtual repository's document describes only
//! the members the CALLER may read, so two callers can be owed different
//! documents for one virtual/root. The cache key therefore carries the sorted
//! authorized member-id set (the fingerprint's `repo_ids`) next to the
//! repository id and root: callers with different visibility never share an
//! entry, while callers with the same visibility (every anonymous client, the
//! authenticated baseline, holders of the same grants) share one render. The
//! rendered bytes are a pure function of that member set's state, so the
//! #2636 reproducibility contract holds per set, and `repomd.xml.asc` signs the
//! bytes of exactly the document the same caller is served.
//!
//! Bounds: entry count and total byte budget are both capped; eviction is
//! oldest-render-first. Each repository/root keeps at most
//! [`RPM_REPODATA_CACHE_MAX_MEMBER_SETS`] member sets (a hosted repository has
//! exactly one), so the worst case is still `MAX_ENTRIES` rendered sets and one
//! virtual cannot crowd every other root out of the cache. The mechanism
//! (fingerprint check, single-flight, bounds, metrics) lives in the
//! format-agnostic [`super::repo_metadata_revision_cache`] (#4174); this
//! module keeps the RPM types and limits.
//!
//! Precomputed revisions (#4544): a hosted repository in the default
//! `repodata_mode` (`precomputed`) does not render on request once a root has
//! been built. The background builder
//! ([`super::rpm_repodata_builder`]) renders each changed root once, stores
//! the documents in the repository's storage under
//! [`revision_prefix`], and records the revision in `rpm_repodata_roots`; a
//! request then serves a [`StoredRepodata`] (`repomd.xml` from the database
//! row, the compressed documents streamed from storage) on every replica,
//! with no fingerprint query and no render. That trades read-your-writes for
//! a bounded delay (the builder's debounce) and is why this in-process cache
//! now only serves virtual repositories, `repodata_mode: on_request`
//! repositories and roots that have not been built yet. The same treatment
//! for the PyPI/Helm/Composer root indexes is tracked on #2521.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[cfg(test)]
use std::sync::atomic::Ordering;

use super::repo_metadata_revision_cache::{
    CachedRender, Fingerprint, RepoMetadataRevisionCache, RevisionCacheConfig,
};

/// Soft cap on cached roots. Each repository/root holds exactly one entry
/// (its current revision), so this bounds the number of distinct RPM roots
/// kept warm per process.
pub const RPM_REPODATA_CACHE_MAX_ENTRIES: usize = 32;

/// Total byte budget across all cached entries. Large repositories produce
/// multi-MiB compressed indexes; the budget keeps the worst case bounded
/// regardless of entry count. Oldest entries are evicted first when the
/// budget is exceeded (the newest entry is always retained, so a single
/// over-budget repository still gets warm-request behaviour).
pub const RPM_REPODATA_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Most distinct authorized member sets cached for one repository/root
/// (#4346). A virtual's callers fall into few visibility classes (anonymous,
/// the authenticated baseline, a handful of grant sets); beyond this the
/// oldest set for that root is evicted first, so a virtual with many grant
/// sets re-renders rather than evicting other repositories.
pub const RPM_REPODATA_CACHE_MAX_MEMBER_SETS: usize = 4;

/// Identity of the repository state a rendered set was built from.
///
/// * `repo_ids`: the sorted set of repositories the render covers (one id
///   for hosted repos, the member ids for virtual repos), so a virtual
///   membership change rotates the fingerprint even when counts collide.
///   It is also the cache partition (#4346).
/// * `live_rpm_count`: live `.rpm` rows across `repo_ids`; moves on upload,
///   delete and promotion.
/// * `latest_update`: `MAX(updated_at)` over those rows; moves on upload
///   and on any row-touching mutation. `None` for an empty repository.
/// * `row_digest`: a sum of per-row hashes of id and checksum. `updated_at`
///   is the writing transaction's start time, so an overwrite that commits
///   after a later-started write moves neither the count nor the maximum
///   (#6975 FC1). Its checksum moves this sum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepodataFingerprint {
    pub repo_ids: Vec<Uuid>,
    pub live_rpm_count: i64,
    pub latest_update: Option<DateTime<Utc>>,
    pub row_digest: i64,
}

impl Fingerprint for RepodataFingerprint {
    fn partition(&self) -> Vec<Uuid> {
        self.repo_ids.clone()
    }
}

/// One immutable rendered repodata set: the manifest plus the compressed
/// index documents its checksums describe. `Bytes` so a warm hit clones a
/// refcount, not the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedRepodata {
    pub repomd_xml: Bytes,
    pub primary_gz: Bytes,
    pub filelists_gz: Bytes,
    pub other_gz: Bytes,
    /// False when the render is known to be incomplete for a transient
    /// reason (an RPM header could not be read back, #3801): it is cached
    /// only for [`INCOMPLETE_RENDER_TTL`], so coalesced waiters and the
    /// requests of the next minute share it, and a later request retries.
    pub cacheable: bool,
    /// When set, the render is not served after this instant even though the
    /// repository has not changed: it describes a package whose repodata is
    /// due for a retry at that time (#3801), and a stable repository would
    /// otherwise never re-render to pick it up.
    pub valid_until: Option<Instant>,
}

impl RenderedRepodata {
    fn total_bytes(&self) -> usize {
        self.repomd_xml.len()
            + self.primary_gz.len()
            + self.filelists_gz.len()
            + self.other_gz.len()
    }
}

impl CachedRender for RenderedRepodata {
    fn weight_bytes(&self) -> usize {
        self.total_bytes()
    }

    fn cacheable(&self) -> bool {
        self.cacheable
    }

    fn valid_until(&self) -> Option<Instant> {
        self.valid_until
    }

    fn same_documents(&self, other: &Self) -> bool {
        self.repomd_xml == other.repomd_xml
    }
}

/// File names of a stored revision, as served under `repodata/`.
/// `updateinfo.xml.gz` is constant and rendered per request.
pub const STORED_REPODATA_FILES: [&str; 4] = [
    "repomd.xml",
    "primary.xml.gz",
    "filelists.xml.gz",
    "other.xml.gz",
];

/// Storage key prefix of revision `revision` of `root` in `repo_id`:
/// `repodata/<repo>/<root>/<rev>`, or `repodata/<repo>/<rev>` for the
/// depth-zero root. The file name is always the last segment and the
/// revision the one before it, so no root can alias another root's revision.
pub fn revision_prefix(repo_id: Uuid, root: &str, revision: i64) -> String {
    if root.is_empty() {
        format!("repodata/{repo_id}/{revision}")
    } else {
        format!("repodata/{repo_id}/{root}/{revision}")
    }
}

/// The revision a precomputed root currently serves (#4544).
#[derive(Clone, Debug)]
pub struct StoredRepodata {
    pub revision: i64,
    /// The revision's `repomd.xml`, kept on the database row so the most
    /// polled document (and its detached signature) needs no storage read.
    pub repomd_xml: Bytes,
    /// Where the documents live: the repository's storage at build time.
    pub location: crate::storage::StorageLocation,
    /// [`revision_prefix`] of this revision.
    pub key_prefix: String,
    /// Byte sizes of the stored documents, by file name.
    pub sizes: std::collections::HashMap<String, u64>,
}

impl StoredRepodata {
    /// Storage key of `file` (one of [`STORED_REPODATA_FILES`]).
    pub fn key(&self, file: &str) -> String {
        format!("{}/{file}", self.key_prefix)
    }
}

/// How long an incomplete (non-`cacheable`) render is served before the
/// next request renders again (#3801). Long enough that a burst of clients
/// (or waiters queued on the render lock) costs one render, short enough
/// that a transient storage failure heals within a minute.
pub const INCOMPLETE_RENDER_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Fingerprint-validated, single-flight cache of rendered RPM repodata sets,
/// keyed by the serving repository's id, relative metadata root (the scope)
/// and the caller-authorized member set (the partition, #4346). The
/// mechanism is the shared [`RepoMetadataRevisionCache`] (#4174).
pub type RpmRepodataCache = RepoMetadataRevisionCache<RepodataFingerprint, RenderedRepodata>;

impl Default for RpmRepodataCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RpmRepodataCache {
    pub fn new() -> Self {
        Self::with_limits(RPM_REPODATA_CACHE_MAX_ENTRIES, RPM_REPODATA_CACHE_MAX_BYTES)
    }

    pub fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self::with_config(RevisionCacheConfig {
            format: "rpm",
            scope_kind: "root",
            max_entries,
            max_bytes,
            max_partitions_per_scope: RPM_REPODATA_CACHE_MAX_MEMBER_SETS,
            lock_stripes: RPM_REPODATA_CACHE_MAX_ENTRIES,
            incomplete_ttl: INCOMPLETE_RENDER_TTL,
            // `repomd.xml` names its documents by checksum (#6975): a client
            // holding the previous one still fetches the documents it names.
            keep_previous: true,
        })
    }

    /// The renders held for `root` of `repo_id` and the member set
    /// `repo_ids` (the fingerprint's), current first, then the one it
    /// replaced. For content-addressed documents only (#6975).
    pub async fn retained_at(
        &self,
        repo_id: Uuid,
        root: &str,
        repo_ids: Vec<Uuid>,
    ) -> Vec<Arc<RenderedRepodata>> {
        self.retained_scoped(repo_id, root, repo_ids).await
    }

    /// The cached set for `repo_id`, but only when it was rendered from
    /// exactly the state `fingerprint` describes.
    pub async fn lookup(
        &self,
        repo_id: Uuid,
        fingerprint: &RepodataFingerprint,
    ) -> Option<Arc<RenderedRepodata>> {
        self.lookup_at(repo_id, "", fingerprint).await
    }

    pub async fn lookup_at(
        &self,
        repo_id: Uuid,
        root: &str,
        fingerprint: &RepodataFingerprint,
    ) -> Option<Arc<RenderedRepodata>> {
        self.lookup_scoped(repo_id, root, fingerprint).await
    }

    /// Serve the set for `(repo_id, fingerprint)`, rendering at most once per
    /// state change: a fingerprint hit returns the cached bytes; concurrent
    /// misses for one repository coalesce behind a per-repo lock, and every
    /// waiter re-checks the cache before rendering so exactly one of them
    /// pays the O(repo) build.
    ///
    /// A render failure is returned to the caller and caches nothing, so the
    /// next request retries.
    pub async fn get_or_render<E, F, Fut>(
        &self,
        repo_id: Uuid,
        fingerprint: RepodataFingerprint,
        render: F,
    ) -> Result<Arc<RenderedRepodata>, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<RenderedRepodata, E>>,
    {
        self.get_or_render_at(repo_id, "", fingerprint, render)
            .await
    }

    pub async fn get_or_render_at<E, F, Fut>(
        &self,
        repo_id: Uuid,
        root: &str,
        fingerprint: RepodataFingerprint,
        render: F,
    ) -> Result<Arc<RenderedRepodata>, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<RenderedRepodata, E>>,
    {
        self.get_or_render_scoped(repo_id, root, fingerprint, render)
            .await
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn roots_have_independent_bounded_entries_and_single_flight_4216() {
        let cache = Arc::new(RpmRepodataCache::with_limits(2, usize::MAX));
        let repo = Uuid::new_v4();
        let mut tasks = Vec::new();
        for root in ["a", "b"].into_iter().cycle().take(20) {
            let cache = cache.clone();
            tasks.push(tokio::spawn(async move {
                let result = cache
                    .get_or_render_at::<(), _, _>(repo, root, fp(1, 100, vec![repo]), || async {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        Ok(rendered(root))
                    })
                    .await
                    .unwrap();
                assert_eq!(result.repomd_xml, format!("repomd-{root}"));
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(cache.renders(), 2);
        assert_eq!(cache.entries.read().await.len(), 2);
        cache
            .get_or_render_at::<(), _, _>(repo, "c", fp(1, 100, vec![repo]), || async {
                Ok(rendered("c"))
            })
            .await
            .unwrap();
        assert_eq!(cache.entries.read().await.len(), 2);
        assert_eq!(cache.render_locks.len(), RPM_REPODATA_CACHE_MAX_ENTRIES);
        assert!(cache
            .lookup_at(repo, "c", &fp(1, 100, vec![repo]))
            .await
            .is_some());
    }

    fn fp(count: i64, secs: i64, repo_ids: Vec<Uuid>) -> RepodataFingerprint {
        RepodataFingerprint {
            repo_ids,
            live_rpm_count: count,
            latest_update: chrono::DateTime::from_timestamp(secs, 0),
            row_digest: 0,
        }
    }

    #[test]
    fn revision_keys_never_alias_across_roots_4544() {
        let repo = Uuid::nil();
        assert_eq!(revision_prefix(repo, "", 7), format!("repodata/{repo}/7"));
        assert_eq!(
            revision_prefix(repo, "el9/x86_64", 7),
            format!("repodata/{repo}/el9/x86_64/7")
        );
        // A depth-one root named like a revision: the file name is always the
        // last segment and the revision the one before it, so the keys differ.
        for file in STORED_REPODATA_FILES {
            assert_ne!(
                format!("{}/{file}", revision_prefix(repo, "7", 1)),
                format!("{}/{file}", revision_prefix(repo, "", 7))
            );
        }
    }

    fn rendered(tag: &str) -> RenderedRepodata {
        RenderedRepodata {
            repomd_xml: Bytes::copy_from_slice(format!("repomd-{tag}").as_bytes()),
            primary_gz: Bytes::copy_from_slice(format!("primary-{tag}").as_bytes()),
            filelists_gz: Bytes::copy_from_slice(format!("filelists-{tag}").as_bytes()),
            other_gz: Bytes::copy_from_slice(format!("other-{tag}").as_bytes()),
            cacheable: true,
            valid_until: None,
        }
    }

    async fn retained_tags(cache: &RpmRepodataCache, repo: Uuid) -> Vec<String> {
        cache
            .retained_at(repo, "", vec![repo])
            .await
            .iter()
            .map(|r| String::from_utf8_lossy(&r.repomd_xml).into_owned())
            .collect()
    }

    /// #6975: the render a state change replaced is kept, and a re-render
    /// of the same documents (an incomplete render retried) does not push
    /// it out.
    #[tokio::test]
    async fn the_replaced_render_is_kept_across_a_same_document_rerender_6975() {
        let cache = RpmRepodataCache::new();
        let repo = Uuid::new_v4();
        for (count, tag, cacheable) in [(1, "a", true), (2, "b", false), (2, "b", true)] {
            let mut r = rendered(tag);
            r.cacheable = cacheable;
            cache
                .insert(
                    (repo, String::new(), vec![repo]),
                    fp(count, 1, vec![repo]),
                    Arc::new(r),
                )
                .await;
        }
        assert_eq!(retained_tags(&cache, repo).await, ["repomd-b", "repomd-a"]);
    }

    /// #6975: over the byte budget, previous renders go before another
    /// repository's current one.
    #[tokio::test]
    async fn previous_renders_are_dropped_before_current_ones_6975() {
        let one = rendered("a").total_bytes();
        // Three renders of equal size, one byte over the budget.
        let cache = RpmRepodataCache::with_limits(8, 3 * one - 1);
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        for (count, tag) in [(1, "a"), (2, "b")] {
            cache
                .insert(
                    (first, String::new(), vec![first]),
                    fp(count, 1, vec![first]),
                    Arc::new(rendered(tag)),
                )
                .await;
        }
        cache
            .insert(
                (second, String::new(), vec![second]),
                fp(1, 1, vec![second]),
                Arc::new(rendered("c")),
            )
            .await;
        assert_eq!(retained_tags(&cache, first).await, ["repomd-b"]);
        assert_eq!(retained_tags(&cache, second).await, ["repomd-c"]);
    }

    /// A render carrying a retry deadline is re-rendered once it passes,
    /// even though the fingerprint never moved (#3801).
    #[tokio::test]
    async fn render_is_not_served_past_its_valid_until() {
        let cache = RpmRepodataCache::new();
        let repo = Uuid::new_v4();
        let calls = AtomicUsize::new(0);
        let render = |until: Option<Instant>| {
            let calls = &calls;
            move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut r = rendered("r");
                r.valid_until = until;
                Ok::<_, ()>(r)
            }
        };
        let future = Instant::now() + std::time::Duration::from_secs(3600);
        for _ in 0..2 {
            cache
                .get_or_render(repo, fp(1, 1, vec![repo]), render(Some(future)))
                .await
                .unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "served until the deadline");
        cache
            .entries
            .write()
            .await
            .get_mut(&(repo, String::new(), vec![repo]))
            .unwrap()
            .rendered = Arc::new({
            let mut r = rendered("r");
            r.valid_until = Some(Instant::now());
            r
        });
        cache
            .get_or_render(repo, fp(1, 1, vec![repo]), render(None))
            .await
            .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "re-rendered past the deadline"
        );
    }

    /// A render flagged incomplete (#3801: a package's header could not be
    /// read back) is shared with the requests that follow — no render per
    /// request — but only until [`INCOMPLETE_RENDER_TTL`] runs out; then the
    /// next request renders again instead of pinning the gap.
    #[tokio::test]
    async fn incomplete_render_is_shared_until_its_ttl() {
        let cache = RpmRepodataCache::new();
        let repo = Uuid::new_v4();
        let calls = AtomicUsize::new(0);
        let render = |tag: &'static str, cacheable: bool| {
            let calls = &calls;
            move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut r = rendered(tag);
                r.cacheable = cacheable;
                Ok::<_, ()>(r)
            }
        };

        for _ in 0..3 {
            let out = cache
                .get_or_render(repo, fp(3, 100, vec![repo]), render("partial", false))
                .await
                .unwrap();
            assert_eq!(out.repomd_xml, Bytes::from_static(b"repomd-partial"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "shared within the TTL");

        // Age the entry past the TTL: the next request renders again.
        {
            let mut entries = cache.entries.write().await;
            let e = entries.get_mut(&(repo, String::new(), vec![repo])).unwrap();
            e.rendered_at = Instant::now()
                .checked_sub(INCOMPLETE_RENDER_TTL + std::time::Duration::from_secs(1))
                .expect("monotonic clock past the TTL");
        }
        let out = cache
            .get_or_render(repo, fp(3, 100, vec![repo]), render("full", true))
            .await
            .unwrap();
        assert_eq!(out.repomd_xml, Bytes::from_static(b"repomd-full"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // A complete render never expires by age.
        {
            let mut entries = cache.entries.write().await;
            let e = entries.get_mut(&(repo, String::new(), vec![repo])).unwrap();
            e.rendered_at = Instant::now()
                .checked_sub(INCOMPLETE_RENDER_TTL * 2)
                .expect("monotonic clock past the TTL");
        }
        cache
            .get_or_render(repo, fp(3, 100, vec![repo]), render("again", true))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn matching_fingerprint_serves_cached_set_without_rerender() {
        let cache = RpmRepodataCache::new();
        let repo = Uuid::new_v4();
        let calls = AtomicUsize::new(0);

        for _ in 0..5 {
            let out = cache
                .get_or_render::<(), _, _>(repo, fp(3, 100, vec![repo]), || async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(rendered("v1"))
                })
                .await
                .unwrap();
            assert_eq!(out.repomd_xml, Bytes::from_static(b"repomd-v1"));
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "five warm requests must cost exactly one render"
        );
        assert_eq!(cache.renders(), 1);
    }

    #[tokio::test]
    async fn changed_fingerprint_rerenders_and_replaces_entry() {
        let cache = RpmRepodataCache::new();
        let repo = Uuid::new_v4();

        cache
            .get_or_render::<(), _, _>(repo, fp(3, 100, vec![repo]), || async {
                Ok(rendered("v1"))
            })
            .await
            .unwrap();
        // One-artifact mutation: count and latest_update both move.
        let out = cache
            .get_or_render::<(), _, _>(repo, fp(4, 200, vec![repo]), || async {
                Ok(rendered("v2"))
            })
            .await
            .unwrap();
        assert_eq!(out.repomd_xml, Bytes::from_static(b"repomd-v2"));
        assert_eq!(
            cache.renders(),
            2,
            "one mutation causes exactly one re-render"
        );

        // The old revision is gone; the new one is served.
        assert!(cache.lookup(repo, &fp(3, 100, vec![repo])).await.is_none());
        assert!(cache.lookup(repo, &fp(4, 200, vec![repo])).await.is_some());
    }

    #[tokio::test]
    async fn virtual_member_set_change_rotates_fingerprint() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        // Same counts and timestamps, different member sets: must not match.
        assert_ne!(fp(3, 100, vec![a]), fp(3, 100, vec![a, b]));
        assert_eq!(fp(3, 100, vec![a, b]), fp(3, 100, vec![a, b]));
    }

    #[tokio::test]
    async fn concurrent_cold_requests_coalesce_to_one_render() {
        let cache = Arc::new(RpmRepodataCache::new());
        let repo = Uuid::new_v4();
        let calls = Arc::new(AtomicUsize::new(0));

        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let cache = cache.clone();
                let calls = calls.clone();
                tokio::spawn(async move {
                    cache
                        .get_or_render::<(), _, _>(repo, fp(3, 100, vec![repo]), || async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                            Ok(rendered("v1"))
                        })
                        .await
                        .unwrap()
                })
            })
            .collect();
        for task in tasks {
            let out = task.await.unwrap();
            assert_eq!(out.repomd_xml, Bytes::from_static(b"repomd-v1"));
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "50 concurrent cold refreshes of one state must cause exactly one render"
        );
    }

    #[tokio::test]
    async fn render_failure_caches_nothing_and_next_request_retries() {
        let cache = RpmRepodataCache::new();
        let repo = Uuid::new_v4();

        let err = cache
            .get_or_render::<&str, _, _>(repo, fp(3, 100, vec![repo]), || async { Err("db down") })
            .await
            .unwrap_err();
        assert_eq!(err, "db down");
        assert_eq!(cache.renders(), 0);

        // The lock was released and nothing was cached: the retry renders.
        let out = cache
            .get_or_render::<&str, _, _>(repo, fp(3, 100, vec![repo]), || async {
                Ok(rendered("v1"))
            })
            .await
            .unwrap();
        assert_eq!(out.repomd_xml, Bytes::from_static(b"repomd-v1"));
        assert_eq!(cache.renders(), 1);
    }

    #[tokio::test]
    async fn entry_cap_evicts_oldest_repository() {
        let cache = RpmRepodataCache::with_limits(2, usize::MAX);
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let third = Uuid::new_v4();

        for (i, repo) in [first, second, third].into_iter().enumerate() {
            cache
                .get_or_render::<(), _, _>(repo, fp(1, 100, vec![repo]), || async move {
                    Ok(rendered(&format!("v{i}")))
                })
                .await
                .unwrap();
            // Distinct rendered_at ordering even on coarse clocks.
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        assert!(
            cache
                .lookup(first, &fp(1, 100, vec![first]))
                .await
                .is_none(),
            "oldest entry must be evicted at the cap"
        );
        assert!(cache
            .lookup(second, &fp(1, 100, vec![second]))
            .await
            .is_some());
        assert!(cache
            .lookup(third, &fp(1, 100, vec![third]))
            .await
            .is_some());
    }

    #[tokio::test]
    async fn byte_budget_evicts_oldest_but_keeps_newest() {
        // Each rendered set from `rendered()` is ~40 bytes; budget of 100
        // holds two sets but not three.
        let cache = RpmRepodataCache::with_limits(usize::MAX, 100);
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let third = Uuid::new_v4();

        for repo in [first, second, third] {
            cache
                .get_or_render::<(), _, _>(repo, fp(1, 100, vec![repo]), || async move {
                    Ok(rendered("vv"))
                })
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        assert!(
            cache
                .lookup(first, &fp(1, 100, vec![first]))
                .await
                .is_none(),
            "oldest entry must be evicted when over the byte budget"
        );
        assert!(
            cache
                .lookup(third, &fp(1, 100, vec![third]))
                .await
                .is_some(),
            "the newest entry must always survive"
        );
    }

    /// Two callers of one virtual with different authorized member sets get
    /// separate entries and never each other's render (#4346).
    #[tokio::test]
    async fn member_sets_of_one_root_never_share_an_entry_4346() {
        let cache = RpmRepodataCache::new();
        let virt = Uuid::new_v4();
        let public = Uuid::new_v4();
        let private = Uuid::new_v4();
        let mut both = vec![public, private];
        both.sort_unstable();

        let anon = cache
            .get_or_render::<(), _, _>(virt, fp(1, 100, vec![public]), || async {
                Ok(rendered("anon"))
            })
            .await
            .unwrap();
        let admin = cache
            .get_or_render::<(), _, _>(virt, fp(1, 100, both.clone()), || async {
                Ok(rendered("admin"))
            })
            .await
            .unwrap();
        assert_eq!(anon.repomd_xml, Bytes::from_static(b"repomd-anon"));
        assert_eq!(admin.repomd_xml, Bytes::from_static(b"repomd-admin"));
        assert_eq!(cache.renders(), 2);
        // Both stay warm side by side: neither render replaced the other.
        let again = cache
            .get_or_render::<(), _, _>(virt, fp(1, 100, vec![public]), || async {
                Ok(rendered("wrong"))
            })
            .await
            .unwrap();
        assert_eq!(again.repomd_xml, Bytes::from_static(b"repomd-anon"));
        assert!(cache.lookup(virt, &fp(1, 100, both)).await.is_some());
        assert_eq!(cache.renders(), 2);
    }

    /// One repository/root keeps at most `RPM_REPODATA_CACHE_MAX_MEMBER_SETS`
    /// member sets, evicting its own oldest set rather than other roots.
    #[tokio::test]
    async fn member_sets_per_root_are_capped_4346() {
        let cache = RpmRepodataCache::new();
        let other = Uuid::new_v4();
        cache
            .get_or_render::<(), _, _>(other, fp(1, 100, vec![other]), || async {
                Ok(rendered("other"))
            })
            .await
            .unwrap();
        let virt = Uuid::new_v4();
        let sets: Vec<Vec<Uuid>> = (0..RPM_REPODATA_CACHE_MAX_MEMBER_SETS + 2)
            .map(|_| vec![Uuid::new_v4()])
            .collect();
        for set in &sets {
            cache
                .get_or_render::<(), _, _>(virt, fp(1, 100, set.clone()), || async {
                    Ok(rendered("set"))
                })
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let entries = cache.entries.read().await;
        let virt_sets = entries.keys().filter(|k| k.0 == virt).count();
        assert_eq!(virt_sets, RPM_REPODATA_CACHE_MAX_MEMBER_SETS);
        assert!(entries.contains_key(&(other, String::new(), vec![other])));
        assert!(!entries.contains_key(&(virt, String::new(), sets[0].clone())));
        assert!(entries.contains_key(&(virt, String::new(), sets.last().unwrap().clone())));
    }

    /// Renders of different member sets of ONE root never run in parallel
    /// (#4346): the single-flight lock is per repository/root, so a caller
    /// rotating its authorized set cannot fan out concurrent full renders.
    #[tokio::test]
    async fn member_sets_of_one_root_render_serially_4346() {
        let cache = Arc::new(RpmRepodataCache::new());
        let virt = Uuid::new_v4();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let cache = cache.clone();
            let in_flight = in_flight.clone();
            let max_in_flight = max_in_flight.clone();
            let set = vec![Uuid::new_v4()];
            tasks.push(tokio::spawn(async move {
                cache
                    .get_or_render::<(), _, _>(virt, fp(1, 100, set), || async move {
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(now, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        Ok(rendered("set"))
                    })
                    .await
                    .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(cache.renders(), 6, "each member set renders once");
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            1,
            "renders of one root must not overlap across member sets"
        );
    }

    /// The RPM cache reports through the shared revision-cache metrics
    /// (#4174): a burst of cold requests for one root state is one
    /// `ak_repo_metadata_regenerations_total{format="rpm",scope="root"}`
    /// sample, and the repeat request is a hit.
    #[tokio::test]
    async fn rpm_renders_report_shared_regeneration_metric_4174() {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let cache = Arc::new(RpmRepodataCache::new());
        let repo = Uuid::new_v4();
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let cache = cache.clone();
                tokio::spawn(async move {
                    cache
                        .get_or_render_at::<(), _, _>(
                            repo,
                            "el9",
                            fp(3, 100, vec![repo]),
                            || async {
                                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                                Ok(rendered("v1"))
                            },
                        )
                        .await
                        .unwrap()
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        cache
            .get_or_render_at::<(), _, _>(repo, "el9", fp(3, 100, vec![repo]), || async {
                Ok(rendered("v2"))
            })
            .await
            .unwrap();

        // One snapshot: a `DebuggingRecorder` snapshot resets counters.
        let snapshot = snapshotter.snapshot().into_vec();
        let counter = |name: &str, label: (&str, &str)| -> u64 {
            snapshot
                .iter()
                .filter(|(key, ..)| {
                    key.key().name() == name
                        && key
                            .key()
                            .labels()
                            .any(|l| l.key() == "format" && l.value() == "rpm")
                        && key
                            .key()
                            .labels()
                            .any(|l| l.key() == label.0 && l.value() == label.1)
                })
                .map(|(.., value)| match value {
                    DebugValue::Counter(n) => *n,
                    other => panic!("expected a counter, got {other:?}"),
                })
                .sum()
        };
        assert_eq!(
            counter("ak_repo_metadata_regenerations_total", ("scope", "root")),
            1,
            "20 cold requests for one state are one regeneration"
        );
        assert_eq!(
            counter("ak_repo_metadata_cache_requests_total", ("result", "hit")),
            1
        );
    }
}
