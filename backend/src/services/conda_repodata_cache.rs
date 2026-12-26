//! The kept documents of hosted Conda channels, by metadata revision (#4174).
//!
//! `api::handlers::conda` renders the documents and decides when they are
//! current. The caches are here so that the cross-replica invalidation can drop
//! entries without going through a request handler.

use std::io::Write as _;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use crate::services::repo_metadata_revision_cache::{
    CachedRender, Fingerprint, RepoMetadataRevisionCache, RevisionCacheConfig,
};

/// Gzip-compress data using flate2.
pub(crate) fn gzip_compress(data: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Subdirs kept warm per process.
const SUBDIR_CACHE_MAX_ENTRIES: usize = 64;

/// Byte budget of the subdir cache. A 30,000-record subdir renders about
/// 25 MiB of pretty `repodata.json` plus a few MiB of compressed encodings.
const SUBDIR_CACHE_MAX_BYTES: usize = 512 * 1024 * 1024;

/// Shard indexes and channeldata documents kept per process.
const SMALL_CACHE_MAX_ENTRIES: usize = 256;

const SMALL_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;

/// The fingerprint of a hosted conda scope: its revision, and the
/// scan-policy listing epoch of its repository (#4978 item 6,
/// `listing_policy_epoch` in `api::handlers::conda`): `None` when no scan policy applies, so
/// the documents move with the revision alone; otherwise they are rendered
/// again when the epoch moves, since a scan or a policy edit can block or
/// release a package with no catalog write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Revision(pub i64, pub Option<u64>);

impl Fingerprint for Revision {}

/// One served document: bytes, their ETag, and a gzip rendering made on the
/// first request that asks for one.
pub(crate) struct Prepared {
    pub body: Bytes,
    pub etag: String,
    gzip: tokio::sync::OnceCell<Bytes>,
}

impl Prepared {
    pub fn new(body: impl Into<Bytes>) -> Self {
        let body: Bytes = body.into();
        let etag = crate::util::etag::compute_etag(&body);
        Self {
            body,
            etag,
            gzip: tokio::sync::OnceCell::new(),
        }
    }

    fn weight(&self) -> usize {
        self.body.len() + self.gzip.get().map_or(0, Bytes::len)
    }

    /// The gzip rendering, compressed once on the blocking pool. `None` when
    /// the blocking task failed; the caller serves the identity body.
    pub async fn gzip(&self) -> Option<Bytes> {
        let body = self.body.clone();
        self.gzip
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || Bytes::from(gzip_compress(&body))).await
            })
            .await
            .ok()
            .cloned()
    }
}

impl CachedRender for Prepared {
    fn weight_bytes(&self) -> usize {
        self.weight()
    }
}

/// Every document of one hosted subdir at one revision.
pub(crate) struct SubdirDocs {
    /// `repodata.json` as served (pretty-printed); what `.sig` signs and the
    /// JLAP footer hashes. `zst` and `bz2` hold these same bytes.
    pub json: Prepared,
    pub zst: Prepared,
    /// Rendered from `zst` by the first `.bz2` request of the revision and
    /// kept with it (#4882): bzip2 is the slowest encoding by far and the
    /// one modern clients ask for least. Already filled for a subdir no row
    /// has ever named, whose document is tiny (#5167).
    pub bz2: tokio::sync::OnceCell<Prepared>,
    pub current: Prepared,
    pub run_exports: Prepared,
    /// The stored JLAP, whose footer names `json`'s hash (#4175) unless
    /// another render of this revision was recorded first (#5167).
    pub jlap: Prepared,
}

impl CachedRender for SubdirDocs {
    fn weight_bytes(&self) -> usize {
        self.json.weight()
            + self.zst.weight()
            + self.bz2.get().map_or(0, Prepared::weight)
            + self.current.weight()
            + self.run_exports.weight()
            + self.jlap.weight()
    }
}

/// The CEP-16 shards of a hosted subdir a scan policy applies to, built from
/// the policy-filtered listing (#4978 item 6): the stored shards carry no
/// policy decision, so such a subdir serves these instead.
pub(crate) struct WalkedShards {
    pub index: Arc<Prepared>,
    /// Shard bytes by address.
    pub shards: std::collections::HashMap<Vec<u8>, Bytes>,
}

impl CachedRender for WalkedShards {
    fn weight_bytes(&self) -> usize {
        self.index.weight() + self.shards.values().map(Bytes::len).sum::<usize>()
    }
}

pub(crate) type SubdirCache = RepoMetadataRevisionCache<Revision, SubdirDocs>;

pub(crate) type DocCache = RepoMetadataRevisionCache<Revision, Prepared>;

pub(crate) type WalkedShardCache = RepoMetadataRevisionCache<Revision, WalkedShards>;

fn config(scope_kind: &'static str, max_entries: usize, max_bytes: usize) -> RevisionCacheConfig {
    RevisionCacheConfig {
        format: "conda",
        scope_kind,
        max_entries,
        max_bytes,
        // A hosted document does not depend on the caller.
        max_partitions_per_scope: 1,
        lock_stripes: max_entries,
        incomplete_ttl: Duration::from_secs(60),
    }
}

pub(crate) fn subdir_cache() -> &'static SubdirCache {
    static CACHE: OnceLock<SubdirCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        SubdirCache::with_config(config(
            "subdir",
            SUBDIR_CACHE_MAX_ENTRIES,
            SUBDIR_CACHE_MAX_BYTES,
        ))
    })
}

pub(crate) fn shard_index_cache() -> &'static DocCache {
    static CACHE: OnceLock<DocCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        DocCache::with_config(config(
            "shard_index",
            SMALL_CACHE_MAX_ENTRIES,
            SMALL_CACHE_MAX_BYTES,
        ))
    })
}

pub(crate) fn walked_shard_cache() -> &'static WalkedShardCache {
    static CACHE: OnceLock<WalkedShardCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        WalkedShardCache::with_config(config(
            "walked_shards",
            SMALL_CACHE_MAX_ENTRIES,
            SMALL_CACHE_MAX_BYTES,
        ))
    })
}

pub(crate) fn channel_cache() -> &'static DocCache {
    static CACHE: OnceLock<DocCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        DocCache::with_config(config(
            "channel",
            SMALL_CACHE_MAX_ENTRIES,
            SMALL_CACHE_MAX_BYTES,
        ))
    })
}

/// Scope of a repository's `channeldata.json` entry.
pub(crate) const CHANNEL_SCOPE: &str = "";

/// Drop this process's entries for `subdirs` of `repo_id` (and its
/// channel-wide document). Called by the rebuild that moved them and by the
/// invalidation listener for rebuilds on other replicas.
/// An empty `subdirs` drops every entry of the repository.
pub(crate) async fn invalidate_local(repo_id: Uuid, subdirs: &[String]) {
    if subdirs.is_empty() {
        subdir_cache().invalidate_repo(repo_id).await;
        shard_index_cache().invalidate_repo(repo_id).await;
        walked_shard_cache().invalidate_repo(repo_id).await;
        channel_cache().invalidate_repo(repo_id).await;
        return;
    }
    for subdir in subdirs {
        subdir_cache().invalidate_scope(repo_id, subdir).await;
        shard_index_cache().invalidate_scope(repo_id, subdir).await;
        walked_shard_cache().invalidate_scope(repo_id, subdir).await;
    }
    channel_cache()
        .invalidate_scope(repo_id, CHANNEL_SCOPE)
        .await;
}
