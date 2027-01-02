//! Computed-packument response cache with stale-while-revalidate for the npm
//! metadata path (#2162).
//!
//! Every npm packument request against a remote or virtual repository pays an
//! upstream round-trip plus the full transform pipeline (parse, rewrite
//! `dist.tarball` URLs, abbreviate, serialize, compress). This module caches
//! the *final response bytes* (identity and gzip variants) so a warm hit
//! serves pre-encoded bytes with no upstream fetch and no recompute — the
//! computed analogue of the cargo `IndexCache` / APT `SignedReleaseCache`.
//!
//! Scope: the handler only engages this cache for **remote and virtual**
//! repositories, where the cost being removed is the upstream round-trip.
//! Local (hosted) packuments are a cheap indexed DB read, and caching them
//! would break read-your-writes across replicas with the in-process backend
//! (a publish on pod A would leave pod B serving the pre-publish entry as
//! fresh for the whole fresh window).
//!
//! Freshness model (stale-while-revalidate):
//! * age < fresh TTL — served directly.
//! * fresh TTL <= age < stale max — served immediately while a background
//!   task refreshes the entry; a per-key claim keeps a burst of stale hits
//!   from spawning more than one refresh.
//! * age >= stale max — the entry is gone (backends expire it) and the
//!   request recomputes inline, deduplicated through the same buffered
//!   single-flight primitive the proxy hydration path uses.
//!
//! Backends: the in-process map (default) or, when
//! `NPM_PACKUMENT_CACHE_REDIS_URL` is configured, a layered backend that
//! reads Redis first (shared across replicas) and falls back to an
//! always-warm in-process layer whenever Redis errors. Every operation
//! retries Redis, so recovery is automatic once it returns; a cache outage
//! never fails a request. Redis invalidation is driven by a per-package key
//! index (a small `SET` maintained on write), so it never scans the keyspace.
//!
//! Write-after-invalidate: stores run under a [`StoreGuard`] carrying a
//! per-package generation captured before the compute starts; an invalidation
//! bumps the generation, so a compute that raced a local write cannot
//! re-install pre-write data (checked before AND after the backend write).
//! The guard is process-local: a compute on replica A racing an invalidation
//! issued on replica B can still land pre-write data in Redis. That window is
//! bounded — the entry ages out of the fresh window after the fresh TTL and a
//! background refresh then replaces it — and is inherent to any shared cache
//! without a coordination primitive; a Redis-side tombstone is the known
//! follow-up if the bounded window ever matters in practice.

use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::config::Config;
use crate::services::proxy_hydration::coordinate_proxy_hydration;

/// Default fresh window. Aligned with the packument mutability policy in
/// [`crate::services::cache_classifier`]: a packument is a mutable pointer,
/// so 5 minutes bounds how long a warm hit can serve slightly-stale metadata
/// without any revalidation at all.
pub const NPM_PACKUMENT_FRESH_TTL_DEFAULT_SECS: u64 =
    crate::services::cache_classifier::MUTABLE_DEFAULT_TTL_SECS as u64;

/// Default stale window. Past the fresh TTL an entry is still served (a
/// background refresh brings it up to date); past this bound it is dropped
/// and the next request recomputes inline. For proxied packages there is no
/// upstream invalidation signal, so this is the worst-case metadata staleness
/// when the background refresh keeps failing.
pub const NPM_PACKUMENT_STALE_MAX_DEFAULT_SECS: u64 = 86_400;

/// Fresh window of an entry computed from a body served under the
/// `stale-if-error` grace (#7399), when the configured one is longer. A
/// cache-only Remote serves every expired body that way, so the window also
/// bounds its refreshes to one per entry per window.
pub const STALE_BUILT_FRESH_TTL: Duration = Duration::from_secs(30);

/// Soft cap on in-process cache entries, mirroring
/// [`crate::api::SIGNED_RELEASE_CACHE_MAX_ENTRIES`]. A large install
/// re-resolve touches ~1k packuments; four variants each (full/corgi x
/// identity/gzip) fit comfortably, while the cap bounds worst-case memory.
pub const NPM_PACKUMENT_CACHE_MAX_ENTRIES: usize = 8_192;

/// Versioned namespace for encoded entries and their invalidation indexes.
/// Keep this in sync with [`REDIS_ENTRY_VERSION`] so mixed-version replicas
/// never reject and overwrite each other's values during rolling deploys.
const REDIS_ENTRY_NAMESPACE: &str = "ak:npm-packument:v4:";

/// Stable namespace for cross-replica coordination keys.
const REDIS_COORDINATION_NAMESPACE: &str = "ak:npm-packument:";

/// Namespace for single-flight lease keys on the shared proxy-hydration map
/// (sibling of the proxy path's `proxy-cache:` / `proxy-stream:` prefixes).
const FLIGHT_LEASE_NAMESPACE: &str = "npm-packument:";

/// Key prefix (under [`REDIS_COORDINATION_NAMESPACE`]) for cross-replica background
/// refresh leases (#2248).
const REFRESH_LEASE_KEY_PREFIX: &str = "refresh-lease:";

/// TTL on the cross-replica refresh lease (#2248). A live holder always
/// completes (and releases) inside this: [`NpmPackumentCache::refresh_under_lease`]
/// bounds the refresh with [`REFRESH_LEASE_COMPUTE_TIMEOUT`], which sits
/// under this TTL by a margin. A holder that dies without releasing (panic,
/// runtime teardown) only delays the next cross-replica refresh until
/// expiry — it can never block refreshes permanently.
const REFRESH_LEASE_TTL: Duration = Duration::from_secs(90);

/// Bound on a leased background refresh. Keeping the compute strictly under
/// [`REFRESH_LEASE_TTL`] guarantees a lease can never expire mid-refresh, so
/// a slow holder cannot race a successor and overwrite its newer entry with
/// an older upstream snapshot.
const REFRESH_LEASE_COMPUTE_TIMEOUT: Duration = Duration::from_secs(80);

/// How long a replica that lost the lease race keeps holding its local
/// refresh claim before re-arming. Without this, every stale hit on a
/// non-holder replica would spawn a task and pay a shared-backend probe for
/// the whole duration of the holder's refresh; with it, a stale burst costs
/// at most one probe per package per replica per window.
const REFRESH_LEASE_DENIED_CLAIM_HOLD: Duration = Duration::from_secs(1);

/// Delay before the single release retry. Slightly above
/// [`REDIS_UNAVAILABLE_COOLDOWN`] so the retry is not swallowed by the gate
/// the failed first attempt armed; a release that fails twice is abandoned
/// to TTL expiry (bounded, best-effort).
const REFRESH_LEASE_RELEASE_RETRY_DELAY: Duration = Duration::from_secs(6);

/// Bound on each Redis connection attempt, so a request never stalls behind
/// an unreachable Redis host (the in-process layer answers instead).
const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// Bound on each Redis command, so a hung Redis degrades to the in-process
/// layer instead of adding seconds to every packument request.
const REDIS_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long operations skip Redis entirely after any Redis failure — a
/// failed initial connection OR a command error on an established manager
/// (e.g. a black-holed host where every command would otherwise pay the full
/// response timeout). In between, operations degrade to the in-process layer
/// immediately; the next operation after the window re-probes Redis, so at
/// most one request per window pays a bounded probe during an outage.
const REDIS_UNAVAILABLE_COOLDOWN: Duration = Duration::from_secs(5);

/// A fully-computed npm packument response body, ready to serve verbatim.
///
/// Holds already-encoded bytes (identity or gzip) plus the headers needed to
/// reproduce the response. `content_encoding` is set (`gzip`) only when the
/// bytes are gzip-compressed; the metadata compression layer passes through
/// responses that already carry a `Content-Encoding` header.
///
/// `etag` is always computed from the *identity* (uncompressed) body, so the
/// identity and gzip variants of one packument share a single ETag. A client's
/// `If-None-Match` therefore revalidates successfully no matter which variant
/// it holds, and no matter whether the response came from this cache or from
/// the uncached per-request path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPackument {
    pub bytes: Bytes,
    pub content_type: String,
    pub content_encoding: Option<String>,
    pub etag: String,
    /// When the packument was computed from a body served under the
    /// `stale-if-error` grace (#4581), the instant that body stopped being
    /// fresh. Every hit on the entry carries `Warning: 110` and
    /// `X-AK-Stale-Since` until a fresh compute replaces it (#7399).
    pub stale_since: Option<chrono::DateTime<chrono::Utc>>,
}

/// A successful cache read: the entry plus its age, so freshness is always
/// classified by the caller regardless of which backend stored the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheHit {
    pub entry: CachedPackument,
    pub age: Duration,
}

/// Freshness of a cache hit. Entries older than the stale bound are dropped
/// by the backends and surface as misses, so only two states exist here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    /// Younger than the fresh TTL: serve directly.
    Fresh,
    /// Past the fresh TTL but within the stale window: serve immediately and
    /// refresh in the background.
    Stale,
}

/// Classify a hit's age against the fresh TTL.
fn classify_freshness(age: Duration, fresh_ttl: Duration) -> Freshness {
    if age < fresh_ttl {
        Freshness::Fresh
    } else {
        Freshness::Stale
    }
}

/// True when an entry of this age must no longer be served at all.
fn is_expired(age: Duration, stale_max: Duration) -> bool {
    age >= stale_max
}

// ---------------------------------------------------------------------------
// Cache keys
// ---------------------------------------------------------------------------

/// The Accept-dimension of the cache key: `npm install` requests the
/// abbreviated ("corgi") document, which produces a different body from the
/// full packument, so they cache separately.
pub fn accept_variant(want_abbreviated: bool) -> &'static str {
    if want_abbreviated {
        "corgi"
    } else {
        "full"
    }
}

/// The encoding dimension of the cache key.
pub fn encoding_label(gzip: bool) -> &'static str {
    if gzip {
        "gzip"
    } else {
        "identity"
    }
}

/// Short digest of the request base URL. The rewritten `dist.tarball` URLs
/// are absolute (`{base_url}/npm/...`), so the computed body differs per
/// external host; folding the base URL into the key keeps a client reaching
/// the server via one host from being served another host's tarball URLs.
fn base_url_hash(base_url: &str) -> String {
    hex::encode(Sha256::digest(base_url.as_bytes()))[..16].to_string()
}

/// Digest of a virtual repository's authorized member list, in merge order
/// (#4240). The leading `m` makes the key segment self-describing and keeps it
/// disjoint from the Accept segment (`full` / `corgi`) that follows the package
/// in a Remote key.
///
/// ORDER, not set: the npm virtual merge is order-sensitive —
/// the higher-priority member wins a version or dist-tag — so two orders of the
/// same members can produce different documents and must not share an entry.
/// Member ids are fixed-width, so concatenating them is unambiguous.
pub fn member_list_digest(member_ids: &[uuid::Uuid]) -> String {
    let mut hasher = Sha256::new();
    for id in member_ids {
        hasher.update(id.as_bytes());
    }
    format!("m{}", &hex::encode(hasher.finalize())[..16])
}

/// Digest of the age-gate policies a packument is filtered under (#7400), one
/// line per gated Remote, in a stable order. The leading `g` makes the key
/// segment self-describing.
pub fn gate_policy_digest(policies: &[String]) -> String {
    let mut hasher = Sha256::new();
    for policy in policies {
        hasher.update(policy.as_bytes());
        hasher.update(b"\n");
    }
    format!("g{}", &hex::encode(hasher.finalize())[..16])
}

/// Whether `key` holds a document the age gate filtered (its last segment is a
/// [`gate_policy_digest`]), of `package` or of any package when `None`.
fn is_gated_key(key: &str, package: Option<&str>) -> bool {
    let gated = key.rsplit(':').next().is_some_and(|last| {
        last.len() == 17
            && last.starts_with('g')
            && last[1..].bytes().all(|b| b.is_ascii_hexdigit())
    });
    gated && package.is_none_or(|package| key.split(':').nth(1) == Some(package))
}

tokio::task_local! {
    static GATE_RELEASE: std::cell::Cell<Option<chrono::DateTime<chrono::Utc>>>;
}

/// Run a packument compute and return its output with the first instant the
/// age gate releases a version it withheld from the document, as each filter
/// that ran inside it reported through [`note_gate_release`] (#7400). The
/// filters run in this task (the member fan-out is `join_all`), so the report
/// needs no plumbing through the merge.
pub async fn with_gate_release<F: Future>(
    compute: F,
) -> (F::Output, Option<chrono::DateTime<chrono::Utc>>) {
    GATE_RELEASE
        .scope(std::cell::Cell::new(None), async {
            let output = compute.await;
            (output, GATE_RELEASE.with(std::cell::Cell::get))
        })
        .await
}

/// Report the instant a filter will release a version it withheld. Outside
/// [`with_gate_release`] (an uncached request) this does nothing.
pub fn note_gate_release(release: Option<chrono::DateTime<chrono::Utc>>) {
    let Some(release) = release else {
        return;
    };
    let _ = GATE_RELEASE.try_with(|first| {
        first.set(Some(first.get().map_or(release, |at| at.min(release))));
    });
}

/// The `{repo_id}:{package}:` head of every key, followed by the member-list
/// segment when there is one. Shared by every key constructor so the cache key,
/// the flight key and the eviction prefixes cannot disagree on layout.
///
/// Scoped by repository ID, not by repository key: a key is reusable (rename,
/// or delete and create), and a packument cached for one repository must not
/// be served for a different repository that later takes the same key.
fn key_head(repo_id: uuid::Uuid, package: &str, member_list: Option<&str>) -> String {
    match member_list {
        Some(digest) => format!("{}:{}:{}:", repo_id, package, digest),
        None => format!("{}:{}:", repo_id, package),
    }
}

/// Cache key: `"{repo_id}:{package}:{accept_variant}:{encoding}:{base_hash}"`.
///
/// `repo_id` and `package` lead so [`invalidation_prefix`] can drop every
/// variant of one package with a single prefix match.
pub fn cache_key(
    repo_id: uuid::Uuid,
    package: &str,
    want_abbreviated: bool,
    gzip: bool,
    base_url: &str,
) -> String {
    member_scoped_cache_key(repo_id, package, None, want_abbreviated, gzip, base_url)
}

/// [`cache_key`] for a document computed from one authorized member list
/// (#4240): `"{repo_id}:{package}:{member_list}:{accept_variant}:..."`.
///
/// The member-list segment sits third, so [`invalidation_prefix`] still matches
/// every list's entries (a publish drops them all) while
/// [`member_list_prefix`] selects exactly one list's.
pub fn member_scoped_cache_key(
    repo_id: uuid::Uuid,
    package: &str,
    member_list: Option<&str>,
    want_abbreviated: bool,
    gzip: bool,
    base_url: &str,
) -> String {
    format!(
        "{}{}:{}:{}",
        key_head(repo_id, package, member_list),
        accept_variant(want_abbreviated),
        encoding_label(gzip),
        base_url_hash(base_url)
    )
}

/// Single-flight key for one refresh unit. A refresh recomputes and stores
/// *both* encodings of one `(repo, package, variant, base URL)`, so the
/// encoding dimension is deliberately absent: gzip and identity requests for
/// the same packument share one upstream fetch.
pub fn flight_key(
    repo_id: uuid::Uuid,
    package: &str,
    want_abbreviated: bool,
    base_url: &str,
) -> String {
    member_scoped_flight_key(repo_id, package, None, want_abbreviated, base_url)
}

/// [`flight_key`] for one authorized member list. Different lists compute
/// different documents, so they must never coalesce onto one refresh.
pub fn member_scoped_flight_key(
    repo_id: uuid::Uuid,
    package: &str,
    member_list: Option<&str>,
    want_abbreviated: bool,
    base_url: &str,
) -> String {
    format!(
        "{}{}:{}",
        key_head(repo_id, package, member_list),
        accept_variant(want_abbreviated),
        base_url_hash(base_url)
    )
}

/// Prefix matching every cached variant of one package computed from ONE
/// authorized member list (#4240), and nothing computed from any other list.
pub fn member_list_prefix(repo_id: uuid::Uuid, package: &str, member_list: &str) -> String {
    key_head(repo_id, package, Some(member_list))
}

/// Prefix matching every cached variant (full/corgi x identity/gzip x any
/// base URL x any member list) of one package in one repo.
pub fn invalidation_prefix(repo_id: uuid::Uuid, package: &str) -> String {
    key_head(repo_id, package, None)
}

/// Recover the [`invalidation_prefix`] from a full cache key. Repository ids
/// and npm package names cannot contain `:`, so the prefix is everything up to
/// and including the second separator.
fn key_invalidation_prefix(key: &str) -> String {
    let mut end = 0;
    let mut separators = 0;
    for (idx, ch) in key.char_indices() {
        if ch == ':' {
            separators += 1;
            if separators == 2 {
                end = idx + 1;
                break;
            }
        }
    }
    key[..end].to_string()
}

/// The index-set prefix an eviction for `prefix` must read: its two-segment
/// package prefix, or `prefix` itself when it has fewer than two segments (the
/// historical behaviour, kept for any caller passing something unusual).
fn index_prefix_for(prefix: &str) -> String {
    let package_prefix = key_invalidation_prefix(prefix);
    if package_prefix.is_empty() {
        prefix.to_string()
    } else {
        package_prefix
    }
}

/// What one prefix eviction removes from a package's key-index set.
#[derive(Debug, PartialEq, Eq)]
struct IndexEviction {
    /// Namespaced entry keys to unlink.
    keys: Vec<Vec<u8>>,
    /// Whether the index set itself goes too — only when the whole package is.
    drop_index: bool,
}

/// Decide what the shared backend evicts for `prefix`, given the namespaced
/// keys indexed under its `package_prefix` (#4240).
///
/// [`PackumentCacheBackend::invalidate_prefix`] promises to drop every entry
/// whose key starts with `prefix`. The in-process backend always did; the
/// Redis backend read `prefix` as the NAME of an index set, which only exists
/// for a two-segment package prefix, so any narrower prefix was silently a
/// no-op there. Filtering the package's index by `starts_with` makes the two
/// agree. A package prefix still matches every member, so every pre-existing
/// caller — all of which pass package prefixes — gets exactly the eviction it
/// got before.
fn plan_index_eviction(prefix: &str, package_prefix: &str, members: Vec<Vec<u8>>) -> IndexEviction {
    if prefix == package_prefix {
        return IndexEviction {
            keys: members,
            drop_index: true,
        };
    }
    let wanted = format!("{}{}", REDIS_ENTRY_NAMESPACE, prefix);
    IndexEviction {
        keys: members
            .into_iter()
            .filter(|key| key.starts_with(wanted.as_bytes()))
            .collect(),
        drop_index: false,
    }
}

// ---------------------------------------------------------------------------
// Backend traits
// ---------------------------------------------------------------------------

/// Cross-replica claim on one background refresh (#2248). Complements the
/// process-local [`RefreshClaim`]: the claim dedups a stale burst within one
/// process, this lease dedups the same burst across replicas that share a
/// cache backend.
///
/// Deliberately NOT the [`crate::services::cluster_lock::ClusterLock`]
/// advisory-lock seam: refreshes are frequent, short and fire-and-forget, so
/// a single `SET NX` on the already-configured shared cache backend beats
/// holding a Postgres session lock (detached connection per lease) for each
/// one — and when no shared backend is configured there is nothing to
/// coordinate at all. The trade-off is TTL-expiry (not session-death) as the
/// crash-recovery mechanism, which is exactly the bounded best-effort
/// behavior a background refresh wants.
#[derive(Debug)]
pub enum RefreshLease {
    /// No shared lease is held: either no shared backend is configured, or it
    /// was unreachable and refresh dedup degraded to per-process only.
    Local,
    /// Held in the shared backend; the unique `token` proves ownership, so a
    /// release can never drop a lease acquired later by another replica.
    Shared { flight_key: String, token: String },
}

/// Selects cache keys for [`PackumentCacheBackend::invalidate_local_where`].
pub type KeyMatch<'a> = dyn Fn(&str) -> bool + Send + Sync + 'a;

/// Storage backend for computed packument responses.
///
/// Implementations must degrade gracefully: a backend problem surfaces as a
/// miss (`get`) or a no-op (`set` / `invalidate_prefix`), never as a failure
/// the request path has to handle.
#[async_trait]
pub trait PackumentCacheBackend: Send + Sync {
    /// Look up a non-expired entry and report its age.
    async fn get(&self, key: &str) -> Option<CacheHit>;
    /// Store an entry, timestamped now. `prefix` is the key's
    /// [`invalidation_prefix`]; shared backends index the key under it so
    /// invalidation never has to scan the keyspace. `expires_in`, when
    /// shorter than the stale window, ends the entry's life sooner.
    async fn set(
        &self,
        key: &str,
        prefix: &str,
        entry: CachedPackument,
        expires_in: Option<Duration>,
    );
    /// Drop every entry whose key starts with `prefix`.
    async fn invalidate_prefix(&self, prefix: &str);
    /// Drop every process-local entry whose key `matches` selects. A shared
    /// backend is not scanned: its entries are only reachable by prefix.
    async fn invalidate_local_where(&self, _matches: &KeyMatch<'_>) {}
    /// Try to acquire the cross-replica background-refresh lease for
    /// `flight_key` (#2248). `None` means another replica is already
    /// refreshing this packument and the caller must skip. Backends without
    /// shared state grant a [`RefreshLease::Local`]: the per-process claim
    /// set is the only dedup needed there.
    async fn try_acquire_refresh_lease(
        &self,
        flight_key: &str,
        ttl: Duration,
    ) -> Option<RefreshLease> {
        let _ = (flight_key, ttl);
        Some(RefreshLease::Local)
    }
    /// Release a lease returned by [`Self::try_acquire_refresh_lease`]. An
    /// unreleased lease (holder crash, task cancellation) expires on its own
    /// after the TTL.
    async fn release_refresh_lease(&self, lease: RefreshLease) {
        let _ = lease;
    }
}

/// The shared cache is unreachable or misbehaving; the caller should use the
/// in-process layer for this operation and retry the shared cache next time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SharedCacheUnavailable;

/// A shared (cross-replica) cache that can fail, unlike
/// [`PackumentCacheBackend`] which must not. [`LayeredPackumentCache`]
/// composes one of these over the in-process backend so an error here
/// degrades to the local layer instead of losing caching entirely.
#[async_trait]
trait SharedCacheBackend: Send + Sync {
    async fn try_get(&self, key: &str) -> Result<Option<CacheHit>, SharedCacheUnavailable>;
    async fn try_set(
        &self,
        key: &str,
        prefix: &str,
        entry: CachedPackument,
        expires_in: Option<Duration>,
    ) -> Result<(), SharedCacheUnavailable>;
    async fn try_invalidate_prefix(&self, prefix: &str) -> Result<(), SharedCacheUnavailable>;
    /// Acquire the cross-replica refresh lease (#2248). `Ok(Some(token))` —
    /// acquired; `Ok(None)` — held by another replica; `Err` — shared store
    /// unreachable (the caller decides the degraded behavior).
    async fn try_acquire_refresh_lease(
        &self,
        flight_key: &str,
        ttl: Duration,
    ) -> Result<Option<String>, SharedCacheUnavailable>;
    /// Release a held lease. Implementations must be compare-and-delete on
    /// `token` so an expired holder cannot free a successor's lease.
    async fn try_release_refresh_lease(
        &self,
        flight_key: &str,
        token: &str,
    ) -> Result<(), SharedCacheUnavailable>;
}

// ---------------------------------------------------------------------------
// In-process backend
// ---------------------------------------------------------------------------

/// Default backend: a process-local map in the same style as the cargo
/// `IndexCache`, with expiry sweeps on write and a soft entry cap.
pub struct InProcessPackumentCache {
    /// Entry, write time and lifetime (the stale window or a shorter
    /// `expires_in`).
    entries: RwLock<HashMap<String, (CachedPackument, Instant, Duration)>>,
    stale_max: Duration,
    max_entries: usize,
}

impl InProcessPackumentCache {
    pub fn new(stale_max: Duration) -> Self {
        Self::with_max_entries(stale_max, NPM_PACKUMENT_CACHE_MAX_ENTRIES)
    }

    pub fn with_max_entries(stale_max: Duration, max_entries: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            stale_max,
            max_entries: max_entries.max(1),
        }
    }

    /// Test hook: insert an entry with a back-dated timestamp so expiry and
    /// staleness paths are exercised without sleeping.
    #[cfg(test)]
    async fn set_with_stored_at(&self, key: &str, entry: CachedPackument, stored_at: Instant) {
        self.entries
            .write()
            .await
            .insert(key.to_string(), (entry, stored_at, self.stale_max));
    }

    fn lifetime(&self, expires_in: Option<Duration>) -> Duration {
        expires_in.map_or(self.stale_max, |cap| cap.min(self.stale_max))
    }
}

#[async_trait]
impl PackumentCacheBackend for InProcessPackumentCache {
    async fn get(&self, key: &str) -> Option<CacheHit> {
        let entries = self.entries.read().await;
        let (entry, stored_at, lifetime) = entries.get(key)?;
        let age = stored_at.elapsed();
        if is_expired(age, *lifetime) {
            return None;
        }
        Some(CacheHit {
            entry: entry.clone(),
            age,
        })
    }

    async fn set(
        &self,
        key: &str,
        _prefix: &str,
        entry: CachedPackument,
        expires_in: Option<Duration>,
    ) {
        let mut entries = self.entries.write().await;
        entries.retain(|_, (_, at, lifetime)| !is_expired(at.elapsed(), *lifetime));
        if entries.len() >= self.max_entries && !entries.contains_key(key) {
            // At cap with only live entries left: evict the oldest so the
            // map never exceeds the cap.
            if let Some(oldest) = entries
                .iter()
                .max_by_key(|(_, (_, at, _))| at.elapsed())
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest);
            }
        }
        let lifetime = self.lifetime(expires_in);
        entries.insert(key.to_string(), (entry, Instant::now(), lifetime));
    }

    async fn invalidate_prefix(&self, prefix: &str) {
        self.entries
            .write()
            .await
            .retain(|k, _| !k.starts_with(prefix));
    }

    async fn invalidate_local_where(&self, matches: &KeyMatch<'_>) {
        self.entries.write().await.retain(|k, _| !matches(k));
    }
}

// ---------------------------------------------------------------------------
// Redis (shared) backend
// ---------------------------------------------------------------------------

/// Version tag leading every encoded Redis value, so a future layout change
/// can never be misparsed as the current one.
///
/// Bumped to 2 when `etag` joined [`CachedPackument`]: a v1 value carries no
/// ETag, so it is rejected by [`decode_redis_entry`] and surfaces as a miss
/// that recomputes. That is the intended upgrade path — serving a v1 entry
/// with a fabricated ETag would hand clients a tag that never revalidates.
///
/// Bumped to 3 when entries became keyed by repository id instead of
/// repository key. The encoding is unchanged; the bump moves
/// [`REDIS_ENTRY_NAMESPACE`] so the new keyspace holds only id-keyed entries.
/// A repository key may itself look like a UUID, so a key-scoped v2 entry
/// left in Redis by an earlier release must never be readable as an id-scoped
/// one: in the new namespace it is simply absent, and it expires by its TTL.
///
/// v4 carries [`CachedPackument::stale_since`] (#7399). A v3 value cannot say
/// whether it was computed from a stale body, so it is a miss that recomputes
/// rather than an entry served without its markers.
const REDIS_ENTRY_VERSION: u8 = 4;

/// Milliseconds since the Unix epoch. Redis entries store their write time so
/// freshness is computed client-side; wall-clock time (not `Instant`) because
/// the reader may be a different process than the writer.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Serialize an entry for Redis:
/// `version(1) | stored_at_ms(8 BE) | ct_len(2 BE) | content_type |
///  enc_len(1) | content_encoding | etag_len(1) | etag |
///  stale_flag(1) | [stale_since_ms(8 BE)] | body`.
///
/// `etag` precedes the body for the same reason the other headers do: every
/// field but the body is length-prefixed, so the body is whatever remains.
fn encode_redis_entry(entry: &CachedPackument, stored_at_ms: u64) -> Vec<u8> {
    let ct = entry.content_type.as_bytes();
    let enc = entry
        .content_encoding
        .as_deref()
        .unwrap_or_default()
        .as_bytes();
    let etag = entry.etag.as_bytes();
    let mut out = Vec::with_capacity(13 + ct.len() + enc.len() + etag.len() + entry.bytes.len());
    out.push(REDIS_ENTRY_VERSION);
    out.extend_from_slice(&stored_at_ms.to_be_bytes());
    out.extend_from_slice(&(ct.len().min(u16::MAX as usize) as u16).to_be_bytes());
    out.extend_from_slice(&ct[..ct.len().min(u16::MAX as usize)]);
    out.push(enc.len().min(u8::MAX as usize) as u8);
    out.extend_from_slice(&enc[..enc.len().min(u8::MAX as usize)]);
    out.push(etag.len().min(u8::MAX as usize) as u8);
    out.extend_from_slice(&etag[..etag.len().min(u8::MAX as usize)]);
    match entry.stale_since {
        Some(since) => {
            out.push(1);
            out.extend_from_slice(&since.timestamp_millis().to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&entry.bytes);
    out
}

/// Parse a value produced by [`encode_redis_entry`]. Any structural problem
/// yields `None` (treated as a cache miss), never an error.
fn decode_redis_entry(raw: &[u8]) -> Option<(CachedPackument, u64)> {
    if raw.len() < 11 || raw[0] != REDIS_ENTRY_VERSION {
        return None;
    }
    let stored_at_ms = u64::from_be_bytes(raw[1..9].try_into().ok()?);
    let ct_len = u16::from_be_bytes(raw[9..11].try_into().ok()?) as usize;
    let ct_end = 11usize.checked_add(ct_len)?;
    let content_type = String::from_utf8(raw.get(11..ct_end)?.to_vec()).ok()?;
    let enc_len = *raw.get(ct_end)? as usize;
    let enc_end = ct_end.checked_add(1)?.checked_add(enc_len)?;
    let encoding = raw.get(ct_end + 1..enc_end)?;
    let content_encoding = if encoding.is_empty() {
        None
    } else {
        Some(String::from_utf8(encoding.to_vec()).ok()?)
    };
    let etag_len = *raw.get(enc_end)? as usize;
    let etag_end = enc_end.checked_add(1)?.checked_add(etag_len)?;
    let etag = String::from_utf8(raw.get(enc_end + 1..etag_end)?.to_vec()).ok()?;
    // An entry without an ETag could not be revalidated, so reject it rather
    // than serve a response whose `If-None-Match` can never match.
    if etag.is_empty() {
        return None;
    }
    let (stale_since, body_start) = match *raw.get(etag_end)? {
        0 => (None, etag_end + 1),
        1 => {
            let end = etag_end.checked_add(9)?;
            let ms = i64::from_be_bytes(raw.get(etag_end + 1..end)?.try_into().ok()?);
            (Some(chrono::DateTime::from_timestamp_millis(ms)?), end)
        }
        _ => return None,
    };
    let body = raw.get(body_start..)?;
    Some((
        CachedPackument {
            bytes: Bytes::copy_from_slice(body),
            content_type,
            content_encoding,
            etag,
            stale_since,
        },
        stored_at_ms,
    ))
}

/// First-of-burst check for degraded-backend logging: `true` exactly once
/// per error burst; [`burst_reset`] re-arms it on the next success.
fn burst_should_warn(flag: &AtomicBool) -> bool {
    !flag.swap(true, Ordering::Relaxed)
}

fn burst_reset(flag: &AtomicBool) {
    flag.store(false, Ordering::Relaxed)
}

/// Whether the server refused a command because it does not have it.
fn is_unknown_command(err: &redis::RedisError) -> bool {
    err.clone().into_server_errors().is_some_and(|errors| {
        errors.iter().any(|(_, e)| {
            e.details()
                .is_some_and(|d| d.to_ascii_lowercase().starts_with("unknown command"))
        })
    })
}

/// Shared backend for multi-replica deployments. Entries are written with
/// `PX` of the stale window (or the entry's shorter `expires_in`), so Redis
/// expires what this process would classify as expired anyway. Freshness is
/// still computed client-side from the stored timestamp.
///
/// Every write also indexes its key in a per-package `SET` (same TTL), so
/// invalidation is `SMEMBERS` + `UNLINK` of exactly the affected keys —
/// never a keyspace scan, and non-blocking on the Redis side. A server that
/// speaks the Redis protocol without `UNLINK`, such as Infinispan, gets `DEL`
/// instead (#7546).
///
/// Failures are reported as [`SharedCacheUnavailable`] (logged warn once per
/// burst, debug thereafter) and arm a short cooldown during which operations
/// skip Redis entirely, so a black-holed host costs at most one bounded probe
/// per cooldown window instead of a response-timeout per request. Every
/// operation after the window retries, so recovery needs no restart.
pub struct RedisPackumentCache {
    client: redis::Client,
    manager: tokio::sync::OnceCell<redis::aio::ConnectionManager>,
    /// While set to a future instant, every operation degrades to the
    /// fallback layer without touching Redis. Armed on any Redis failure
    /// (connect or command), cleared on the next success.
    unavailable_until: Mutex<Option<Instant>>,
    stale_max: Duration,
    error_active: AtomicBool,
    /// Set once the server has answered that it does not know `UNLINK`.
    unlink_unknown: AtomicBool,
}

impl RedisPackumentCache {
    /// Validate the URL and build the backend. Connection establishment is
    /// deferred to first use so a Redis outage cannot block startup.
    pub fn new(url: &str, stale_max: Duration) -> Result<Self, redis::RedisError> {
        Ok(Self {
            client: redis::Client::open(url)?,
            manager: tokio::sync::OnceCell::new(),
            unavailable_until: Mutex::new(None),
            stale_max,
            error_active: AtomicBool::new(false),
            unlink_unknown: AtomicBool::new(false),
        })
    }

    fn gate_armed(&self) -> bool {
        self.unavailable_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some_and(|until| Instant::now() < until)
    }

    fn arm_gate(&self) {
        *self
            .unavailable_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Instant::now() + REDIS_UNAVAILABLE_COOLDOWN);
    }

    fn clear_gate(&self) {
        *self
            .unavailable_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    async fn connection(&self) -> Result<redis::aio::ConnectionManager, SharedCacheUnavailable> {
        if self.gate_armed() {
            return Err(SharedCacheUnavailable);
        }
        if let Some(manager) = self.manager.get() {
            return Ok(manager.clone());
        }
        // A single initial-connect retry: the cooldown gate paces re-attempts
        // instead, so a down Redis costs one bounded stall per cooldown window
        // rather than the manager's default six-attempt backoff inside a
        // request. Reconnects after a successful first connect are handled
        // internally by the manager.
        let config = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(REDIS_CONNECT_TIMEOUT))
            .set_response_timeout(Some(REDIS_RESPONSE_TIMEOUT))
            .set_number_of_retries(1);
        let init = self
            .manager
            .get_or_try_init(|| async {
                // Waiters queued behind a failed leader re-run this closure
                // serially; the leader arms the gate before releasing the
                // init slot, so they fail fast here instead of each paying
                // their own connect attempt.
                if self.gate_armed() {
                    return Err(redis::RedisError::from((
                        redis::ErrorKind::Io,
                        "npm packument cache Redis in cooldown",
                    )));
                }
                match self.client.get_connection_manager_with_config(config).await {
                    Ok(manager) => Ok(manager),
                    Err(e) => {
                        self.arm_gate();
                        Err(e)
                    }
                }
            })
            .await;
        match init {
            Ok(manager) => Ok(manager.clone()),
            Err(e) => {
                self.note_error("connect", &e);
                Err(SharedCacheUnavailable)
            }
        }
    }

    /// Record a command failure: arm the cooldown gate and log (warn once per
    /// burst). Returns [`SharedCacheUnavailable`] for `map_err` ergonomics.
    fn command_error(&self, op: &str, err: &dyn Display) -> SharedCacheUnavailable {
        self.note_error(op, err);
        SharedCacheUnavailable
    }

    fn note_error(&self, op: &str, err: &dyn Display) {
        self.arm_gate();
        if burst_should_warn(&self.error_active) {
            tracing::warn!(
                op,
                error = %err,
                "npm packument cache: Redis unavailable, serving from the in-process \
                 layer until it recovers"
            );
        } else {
            tracing::debug!(op, error = %err, "npm packument cache: Redis error");
        }
    }

    fn note_success(&self) {
        self.clear_gate();
        burst_reset(&self.error_active);
    }

    fn namespaced(key: &str) -> String {
        format!("{}{}", REDIS_ENTRY_NAMESPACE, key)
    }

    /// The per-package key-index `SET` used for scan-free invalidation.
    fn index_key(prefix: &str) -> String {
        format!("{}idx:{}", REDIS_ENTRY_NAMESPACE, prefix)
    }

    /// Remove the planned entries with `command` (`UNLINK` or `DEL`), and
    /// either the whole package index or just their members of it.
    async fn evict(
        command: &str,
        plan: &IndexEviction,
        index_key: &str,
        conn: &mut redis::aio::ConnectionManager,
    ) -> redis::RedisResult<()> {
        let mut pipe = redis::pipe();
        let remove = pipe.cmd(command);
        for key in &plan.keys {
            remove.arg(key);
        }
        if plan.drop_index {
            remove.arg(index_key);
        } else {
            // A narrower eviction leaves the rest of the package indexed.
            let srem = pipe.cmd("SREM").arg(index_key);
            for key in &plan.keys {
                srem.arg(key);
            }
        }
        pipe.query_async(conn).await
    }

    /// The cross-replica refresh-lease key for one flight (#2248).
    fn lease_key(flight_key: &str) -> String {
        format!(
            "{}{}{}",
            REDIS_COORDINATION_NAMESPACE, REFRESH_LEASE_KEY_PREFIX, flight_key
        )
    }
}

#[async_trait]
impl SharedCacheBackend for RedisPackumentCache {
    async fn try_get(&self, key: &str) -> Result<Option<CacheHit>, SharedCacheUnavailable> {
        let mut conn = self.connection().await?;
        let raw: Option<Vec<u8>> = redis::cmd("GET")
            .arg(Self::namespaced(key))
            .query_async(&mut conn)
            .await
            .map_err(|e| self.command_error("get", &e))?;
        self.note_success();
        let Some((entry, stored_at_ms)) = raw.as_deref().and_then(decode_redis_entry) else {
            return Ok(None);
        };
        let age = Duration::from_millis(now_unix_ms().saturating_sub(stored_at_ms));
        if is_expired(age, self.stale_max) {
            return Ok(None);
        }
        Ok(Some(CacheHit { entry, age }))
    }

    async fn try_set(
        &self,
        key: &str,
        prefix: &str,
        entry: CachedPackument,
        expires_in: Option<Duration>,
    ) -> Result<(), SharedCacheUnavailable> {
        let mut conn = self.connection().await?;
        let value = encode_redis_entry(&entry, now_unix_ms());
        let namespaced_key = Self::namespaced(key);
        let index_key = Self::index_key(prefix);
        let ttl = self.stale_max.as_secs().max(1);
        let entry_ttl_ms = u64::try_from(
            expires_in
                .map_or(self.stale_max, |cap| cap.min(self.stale_max))
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
        .max(1);
        // Entry + index maintained together: the index makes invalidation a
        // member lookup instead of a keyspace scan. The index carries the
        // same TTL (refreshed on every write), so it can hold at most a few
        // already-expired members, which UNLINK tolerates.
        redis::pipe()
            .cmd("SET")
            .arg(&namespaced_key)
            .arg(value)
            .arg("PX")
            .arg(entry_ttl_ms)
            .ignore()
            .cmd("SADD")
            .arg(&index_key)
            .arg(&namespaced_key)
            .ignore()
            .cmd("EXPIRE")
            .arg(&index_key)
            .arg(ttl)
            .ignore()
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| self.command_error("set", &e))?;
        self.note_success();
        Ok(())
    }

    async fn try_invalidate_prefix(&self, prefix: &str) -> Result<(), SharedCacheUnavailable> {
        let mut conn = self.connection().await?;
        // Entries are only ever indexed under their two-segment package
        // prefix, so that is the set to read even when `prefix` is longer.
        let package_prefix = index_prefix_for(prefix);
        let index_key = Self::index_key(&package_prefix);
        let members: Vec<Vec<u8>> = redis::cmd("SMEMBERS")
            .arg(&index_key)
            .query_async(&mut conn)
            .await
            // A failed invalidation means other replicas may serve this
            // package stale for up to the stale window.
            .map_err(|e| self.command_error("invalidate-index", &e))?;
        let plan = plan_index_eviction(prefix, &package_prefix, members);
        if plan.keys.is_empty() && !plan.drop_index {
            self.note_success();
            return Ok(());
        }
        let mut result = if self.unlink_unknown.load(Ordering::Relaxed) {
            Self::evict("DEL", &plan, &index_key, &mut conn).await
        } else {
            Self::evict("UNLINK", &plan, &index_key, &mut conn).await
        };
        // Reported as a failure, this would leave the entries in place and
        // every replica would read them again after the cooldown (#7546).
        if result.as_ref().is_err_and(is_unknown_command) {
            if !self.unlink_unknown.swap(true, Ordering::Relaxed) {
                tracing::info!("npm packument cache: the server has no UNLINK, using DEL");
            }
            result = Self::evict("DEL", &plan, &index_key, &mut conn).await;
        }
        result.map_err(|e| self.command_error("invalidate-unlink", &e))?;
        self.note_success();
        Ok(())
    }

    async fn try_acquire_refresh_lease(
        &self,
        flight_key: &str,
        ttl: Duration,
    ) -> Result<Option<String>, SharedCacheUnavailable> {
        let mut conn = self.connection().await?;
        let token = uuid::Uuid::new_v4().simple().to_string();
        // NX: the first replica in wins the refresh; EX: a crashed holder
        // frees the lease by expiry instead of blocking refreshes forever.
        let acquired: Option<String> = redis::cmd("SET")
            .arg(Self::lease_key(flight_key))
            .arg(&token)
            .arg("NX")
            .arg("EX")
            .arg(ttl.as_secs().max(1))
            .query_async(&mut conn)
            .await
            .map_err(|e| self.command_error("refresh-lease-acquire", &e))?;
        self.note_success();
        Ok(acquired.map(|_| token))
    }

    async fn try_release_refresh_lease(
        &self,
        flight_key: &str,
        token: &str,
    ) -> Result<(), SharedCacheUnavailable> {
        let mut conn = self.connection().await?;
        // GET-then-DEL rather than a Lua compare-and-delete: EVAL is refused
        // on scripting-restricted deployments (ACLs without @scripting), and
        // a systemically failing release would arm the cooldown gate after
        // every refresh. The non-atomic window (lease expires and a successor
        // acquires between the GET and the DEL) is sub-millisecond and its
        // worst case is one duplicate refresh — strictly better than that.
        let lease_key = Self::lease_key(flight_key);
        let holder: Option<String> = redis::cmd("GET")
            .arg(&lease_key)
            .query_async(&mut conn)
            .await
            .map_err(|e| self.command_error("refresh-lease-release", &e))?;
        if holder.as_deref() == Some(token) {
            let _: i64 = redis::cmd("DEL")
                .arg(&lease_key)
                .query_async(&mut conn)
                .await
                .map_err(|e| self.command_error("refresh-lease-release", &e))?;
        }
        self.note_success();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Layered backend: shared cache over the in-process layer
// ---------------------------------------------------------------------------

/// Composes a fallible shared cache (Redis) over the in-process backend.
///
/// * Reads hit the shared cache first — it is authoritative while healthy
///   (its misses are misses, so a cross-replica invalidation is respected
///   even when this replica's local layer still holds the entry). Only a
///   shared-cache *error* falls back to the local layer.
/// * Writes go to both layers, so the local layer is already warm when a
///   Redis outage starts.
/// * Invalidations always clear the local layer and attempt the shared one.
///
/// Every operation retries the shared cache, so recovery needs no restart.
struct LayeredPackumentCache {
    shared: Arc<dyn SharedCacheBackend>,
    local: InProcessPackumentCache,
}

impl LayeredPackumentCache {
    fn new(shared: Arc<dyn SharedCacheBackend>, local: InProcessPackumentCache) -> Self {
        Self { shared, local }
    }
}

#[async_trait]
impl PackumentCacheBackend for LayeredPackumentCache {
    async fn get(&self, key: &str) -> Option<CacheHit> {
        match self.shared.try_get(key).await {
            Ok(hit) => hit,
            Err(SharedCacheUnavailable) => self.local.get(key).await,
        }
    }

    async fn set(
        &self,
        key: &str,
        prefix: &str,
        entry: CachedPackument,
        expires_in: Option<Duration>,
    ) {
        self.local.set(key, prefix, entry.clone(), expires_in).await;
        let _ = self.shared.try_set(key, prefix, entry, expires_in).await;
    }

    async fn invalidate_prefix(&self, prefix: &str) {
        self.local.invalidate_prefix(prefix).await;
        let _ = self.shared.try_invalidate_prefix(prefix).await;
    }

    async fn invalidate_local_where(&self, matches: &KeyMatch<'_>) {
        self.local.invalidate_local_where(matches).await;
    }

    async fn try_acquire_refresh_lease(
        &self,
        flight_key: &str,
        ttl: Duration,
    ) -> Option<RefreshLease> {
        match self.shared.try_acquire_refresh_lease(flight_key, ttl).await {
            Ok(Some(token)) => Some(RefreshLease::Shared {
                flight_key: flight_key.to_string(),
                token,
            }),
            Ok(None) => None,
            // Same failure posture as reads and writes: an unreachable shared
            // store degrades to per-process dedup, it never drops refreshes.
            Err(SharedCacheUnavailable) => Some(RefreshLease::Local),
        }
    }

    async fn release_refresh_lease(&self, lease: RefreshLease) {
        if let RefreshLease::Shared { flight_key, token } = lease {
            if self
                .shared
                .try_release_refresh_lease(&flight_key, &token)
                .await
                .is_ok()
            {
                return;
            }
            // One retry after the cooldown window: a release lost to a Redis
            // blip would otherwise orphan the lease and block every
            // replica's refresh of this packument until TTL expiry.
            tokio::time::sleep(REFRESH_LEASE_RELEASE_RETRY_DELAY).await;
            let _ = self
                .shared
                .try_release_refresh_lease(&flight_key, &token)
                .await;
        }
    }
}

// ---------------------------------------------------------------------------
// Facade
// ---------------------------------------------------------------------------

/// RAII claim on a background refresh for one flight key. Dropping it (task
/// finished, failed, or was cancelled) releases the key so a later stale hit
/// can refresh again.
pub struct RefreshClaim {
    flights: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl RefreshClaim {
    /// The flight key this claim covers; the cross-replica lease is keyed on
    /// it too, so the pair can never diverge.
    pub fn flight_key(&self) -> &str {
        &self.key
    }
}

impl Drop for RefreshClaim {
    fn drop(&mut self) {
        self.flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.key);
    }
}

/// Soft cap on the per-package invalidation-generation map. Entries only
/// matter while a compute for that package is in flight (seconds); when the
/// map is cleared at cap, in-flight guards observe a generation change and
/// skip their store — a spurious cache miss, never a stale entry.
const INVALIDATION_GENERATIONS_MAX: usize = 1_024;

/// Snapshot of a package's invalidation generation, captured *before* a
/// compute starts. [`NpmPackumentCache::store_guarded`] refuses the store if
/// the package was invalidated in the meantime, so a compute racing a local
/// write cannot re-install pre-write data.
pub struct StoreGuard {
    prefix: String,
    epoch: u64,
    generation: u64,
}

/// Per-package invalidation generations plus a map-wide epoch. The epoch
/// bumps whenever the map is cleared at cap, so a guard captured before the
/// clear can never match the post-clear default generation — without it, a
/// package invalidated and then swept out of the map would report
/// generation 0 again, letting an in-flight pre-invalidation compute
/// re-install the very data the invalidation dropped.
#[derive(Default)]
struct InvalidationGenerations {
    epoch: u64,
    generations: HashMap<String, u64>,
}

/// The computed-packument cache: freshness policy and refresh deduplication
/// over a pluggable [`PackumentCacheBackend`].
pub struct NpmPackumentCache {
    backend: Arc<dyn PackumentCacheBackend>,
    fresh_ttl: Duration,
    refresh_flights: Arc<Mutex<HashSet<String>>>,
    /// Per-package invalidation generation, bumped by
    /// [`Self::invalidate_package`] and checked by [`Self::store_guarded`].
    invalidation_generations: Mutex<InvalidationGenerations>,
}

impl NpmPackumentCache {
    pub fn new(backend: Arc<dyn PackumentCacheBackend>, fresh_ttl: Duration) -> Self {
        Self {
            backend,
            fresh_ttl,
            refresh_flights: Arc::new(Mutex::new(HashSet::new())),
            invalidation_generations: Mutex::new(InvalidationGenerations::default()),
        }
    }

    /// The (epoch, per-package generation) pair a store guard must match.
    fn generation_of(&self, prefix: &str) -> (u64, u64) {
        let state = self
            .invalidation_generations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (
            state.epoch,
            state.generations.get(prefix).copied().unwrap_or(0),
        )
    }

    /// Build the cache described by the configuration, or `None` when the
    /// feature is disabled.
    ///
    /// With no Redis URL configured this is the in-process backend — caching
    /// works out of the box with zero configuration. A configured Redis URL
    /// selects the layered backend (shared cache over the in-process layer);
    /// an invalid URL falls back to in-process with a warning rather than
    /// failing startup.
    pub fn from_config(config: &Config) -> Option<Arc<Self>> {
        if !config.npm_packument_cache_enabled {
            return None;
        }
        let fresh_ttl = Duration::from_secs(config.npm_packument_cache_fresh_ttl_secs);
        // The stale window contains the fresh window by definition.
        let stale_max = Duration::from_secs(
            config
                .npm_packument_cache_stale_max_secs
                .max(config.npm_packument_cache_fresh_ttl_secs),
        );
        let backend: Arc<dyn PackumentCacheBackend> =
            match config.npm_packument_cache_redis_url.as_deref() {
                Some(url) => match RedisPackumentCache::new(url, stale_max) {
                    Ok(redis_backend) => Arc::new(LayeredPackumentCache::new(
                        Arc::new(redis_backend),
                        InProcessPackumentCache::new(stale_max),
                    )),
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "NPM_PACKUMENT_CACHE_REDIS_URL is not a valid Redis URL; \
                             falling back to the in-process packument cache"
                        );
                        Arc::new(InProcessPackumentCache::new(stale_max))
                    }
                },
                None => Arc::new(InProcessPackumentCache::new(stale_max)),
            };
        Some(Arc::new(Self::new(backend, fresh_ttl)))
    }

    /// Look up an entry and classify its freshness. An entry computed from a
    /// body served under the `stale-if-error` grace is fresh for at most
    /// [`STALE_BUILT_FRESH_TTL`], so its marker clears soon after the upstream
    /// answers again without a refresh on every hit.
    pub async fn lookup(&self, key: &str) -> Option<(CachedPackument, Freshness)> {
        let hit = self.backend.get(key).await?;
        let fresh_ttl = if hit.entry.stale_since.is_some() {
            self.fresh_ttl.min(STALE_BUILT_FRESH_TTL)
        } else {
            self.fresh_ttl
        };
        Some((hit.entry, classify_freshness(hit.age, fresh_ttl)))
    }

    /// Store a computed entry without an invalidation-race guard. Only for
    /// callers that cannot race a local write (tests, warm-up); the request
    /// path uses [`Self::begin_store`] + [`Self::store_guarded`].
    pub async fn store(&self, key: &str, entry: CachedPackument) {
        self.backend
            .set(key, &key_invalidation_prefix(key), entry, None)
            .await;
    }

    /// Capture the package's invalidation generation before a compute starts.
    pub fn begin_store(&self, repo_id: uuid::Uuid, package: &str) -> StoreGuard {
        let prefix = invalidation_prefix(repo_id, package);
        let (epoch, generation) = self.generation_of(&prefix);
        StoreGuard {
            epoch,
            generation,
            prefix,
        }
    }

    /// Store a computed entry unless its package was invalidated after the
    /// guard was taken. Re-checked after the backend write too: if an
    /// invalidation raced the write itself, the just-written entry is dropped
    /// again, so a stale compute can never outlive a newer local write. (The
    /// guard is process-local — see the module docs for the bounded
    /// cross-replica window on the shared backend.)
    pub async fn store_guarded(&self, guard: &StoreGuard, key: &str, entry: CachedPackument) {
        self.store_guarded_until(guard, key, entry, None).await;
    }

    /// [`Self::store_guarded`] for an entry that must not be served at all
    /// past `expires_in`, even as a stale answer: a packument the age gate
    /// filtered, up to the moment it would release a version it withheld
    /// (#7400).
    pub async fn store_guarded_until(
        &self,
        guard: &StoreGuard,
        key: &str,
        entry: CachedPackument,
        expires_in: Option<Duration>,
    ) {
        if self.generation_of(&guard.prefix) != (guard.epoch, guard.generation) {
            return;
        }
        self.backend
            .set(key, &guard.prefix, entry, expires_in)
            .await;
        if self.generation_of(&guard.prefix) != (guard.epoch, guard.generation) {
            self.backend.invalidate_prefix(&guard.prefix).await;
        }
    }

    /// Drop every cached variant of `package` in repository `repo_id` (all Accept
    /// variants, encodings and base URLs) and bump the package's generation
    /// so in-flight computes started before this write cannot re-install
    /// pre-write data.
    pub async fn invalidate_package(&self, repo_id: uuid::Uuid, package: &str) {
        let prefix = invalidation_prefix(repo_id, package);
        {
            let mut state = self
                .invalidation_generations
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.generations.len() >= INVALIDATION_GENERATIONS_MAX
                && !state.generations.contains_key(&prefix)
            {
                // Clearing is safe-conservative ONLY together with the epoch
                // bump: a swept package would otherwise report generation 0
                // again and in-flight guards captured at 0 would pass.
                state.generations.clear();
                state.epoch += 1;
            }
            *state.generations.entry(prefix.clone()).or_insert(0) += 1;
        }
        self.backend.invalidate_prefix(&prefix).await;
    }

    /// Drop this process's entries the age gate filtered, of `package` or of
    /// every package when `None`, and fail every store guard taken before
    /// (#7400). For when a review decision may have been missed or its
    /// Virtuals are unknown. Entries in the shared tier are not reached.
    pub async fn invalidate_gated(&self, package: Option<&str>) {
        self.invalidation_generations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .epoch += 1;
        self.backend
            .invalidate_local_where(&|key| is_gated_key(key, package))
            .await;
    }

    /// Drop every cached variant of `package` computed from ONE authorized
    /// member list (#4240), leaving every other list's entries in place.
    ///
    /// This is what a definitive 404 for that list evicts. A 404 computed from
    /// list `L` says nothing about a larger list that includes a member still
    /// carrying the package, and evicting the whole package on it would let
    /// any caller flush every other caller's entries on demand. Each list
    /// still evicts on its own next refresh, so a takedown reaches all of them.
    ///
    /// Deliberately does NOT bump the package's invalidation generation. That
    /// counter exists so a publish beats in-flight computes; bumping it here
    /// would let one list's 404 discard other lists' in-flight stores. The cost
    /// is that a compute for this same list that started before the 404 can
    /// re-store its pre-404 document, which that list's next refresh evicts
    /// again.
    pub async fn invalidate_member_list(
        &self,
        repo_id: uuid::Uuid,
        package: &str,
        member_list: &str,
    ) {
        self.backend
            .invalidate_prefix(&member_list_prefix(repo_id, package, member_list))
            .await;
    }

    /// Claim the background refresh for `flight_key`. Returns `None` when a
    /// refresh is already in flight, so a burst of stale hits spawns exactly
    /// one refresh task.
    pub fn try_claim_refresh(&self, flight_key: &str) -> Option<RefreshClaim> {
        let mut flights = self
            .refresh_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !flights.insert(flight_key.to_string()) {
            return None;
        }
        Some(RefreshClaim {
            flights: self.refresh_flights.clone(),
            key: flight_key.to_string(),
        })
    }

    /// Run one background refresh under both dedup layers (#2248): `claim` is
    /// the process-local guard (held for the task's lifetime), and the
    /// backend's cross-replica lease — keyed on the claim's flight key —
    /// gates the actual work. When another replica already holds the lease
    /// the refresh is skipped (that replica's result reaches everyone through
    /// the shared cache) and the claim is parked briefly so a stale burst
    /// costs one shared-backend probe per window, not one per request.
    ///
    /// The refresh is bounded by [`REFRESH_LEASE_COMPUTE_TIMEOUT`], so a
    /// holder can never outlive its lease and race a successor's newer
    /// entry. A failed refresh still releases the lease, so any replica
    /// (including a healthy one, when the holder's upstream path is broken)
    /// can retry on the next stale hit. Only a crash mid-refresh leaves the
    /// lease to TTL expiry — bounded, and the stale window keeps serving.
    ///
    /// Returns `None` when skipped or timed out, `Some(refresh result)`
    /// otherwise.
    pub async fn refresh_under_lease<T, E, F, Fut>(
        &self,
        claim: RefreshClaim,
        refresh: F,
    ) -> Option<Result<T, E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let Some(lease) = self
            .backend
            .try_acquire_refresh_lease(claim.flight_key(), REFRESH_LEASE_TTL)
            .await
        else {
            tracing::debug!(
                flight_key = claim.flight_key(),
                "npm packument refresh skipped; another replica holds the refresh lease"
            );
            tokio::time::sleep(REFRESH_LEASE_DENIED_CLAIM_HOLD).await;
            return None;
        };
        let result = tokio::time::timeout(REFRESH_LEASE_COMPUTE_TIMEOUT, refresh()).await;
        // Free the lease on completion (success, failure, or timeout) so the
        // next stale hit can refresh; an abandoned lease expires via TTL.
        self.backend.release_refresh_lease(lease).await;
        match result {
            Ok(result) => Some(result),
            Err(_elapsed) => {
                tracing::debug!(
                    flight_key = claim.flight_key(),
                    "npm packument refresh abandoned; compute exceeded the lease-bounded timeout"
                );
                None
            }
        }
    }

    /// Serve one packument request through the cache.
    ///
    /// * Fresh hit — returned directly; `compute` never runs.
    /// * Stale hit — returned directly; `spawn_refresh` is invoked with the
    ///   refresh claim when this caller wins it (the callee is expected to
    ///   spawn a task that recomputes, stores, and drops the claim).
    /// * Miss — `compute` runs under buffered single-flight: one leader
    ///   computes (and stores) while concurrent callers wait and then serve
    ///   the leader's entry from the cache; `timeout_error` is returned if
    ///   the wait deadline elapses.
    pub async fn serve<E, Fut, Compute, Spawn, TimeoutErr>(
        &self,
        key: &str,
        flight_key: &str,
        compute: Compute,
        spawn_refresh: Spawn,
        timeout_error: TimeoutErr,
    ) -> Result<CachedPackument, E>
    where
        Compute: FnOnce() -> Fut,
        Fut: Future<Output = Result<CachedPackument, E>>,
        Spawn: FnOnce(RefreshClaim),
        TimeoutErr: Fn() -> E,
    {
        match self.lookup(key).await {
            Some((entry, Freshness::Fresh)) => Ok(entry),
            Some((entry, Freshness::Stale)) => {
                if let Some(claim) = self.try_claim_refresh(flight_key) {
                    spawn_refresh(claim);
                }
                Ok(entry)
            }
            None => {
                let lease_key = format!("{}{}", FLIGHT_LEASE_NAMESPACE, flight_key);
                coordinate_proxy_hydration(
                    &lease_key,
                    || async { Ok(self.lookup(key).await.map(|(entry, _)| entry)) },
                    compute,
                    timeout_error,
                )
                .await
            }
        }
    }
}

/// Drop every cached variant of `package` in the repository AND in every
/// virtual repository containing it, then fan the invalidation out to every
/// other replica over the Postgres `LISTEN`/`NOTIFY` channel (#2490).
///
/// Without the fanout, a hosted publish handled by one replica leaves the
/// other replicas' process-local entries serving the pre-publish packument
/// as *fresh* for the whole fresh window, and each (replica × Accept variant
/// × encoding × base URL) entry only converges when its own SWR refresh is
/// triggered by a read — so successive reads through a load balancer can
/// disagree about the same dist-tag for hours. The fanout also bumps the
/// receiving replicas' invalidation generations, so their in-flight computes
/// started before this write cannot re-install pre-write data.
pub async fn invalidate_package_and_virtuals(
    db: &sqlx::PgPool,
    cache: &NpmPackumentCache,
    repo_id: uuid::Uuid,
    package: &str,
) {
    let mut repo_ids = vec![repo_id];
    repo_ids.extend(virtual_repo_ids(db, repo_id).await);
    invalidate_package_in(db, cache, &repo_ids, package).await;
}

/// [`invalidate_package_and_virtuals`] for an age-gate review decision on
/// `package` in `repo_id` (#7400), with the Virtuals reaching it already
/// listed. When that lookup failed (`None`), this replica drops the gated
/// entries of `package` in every repository, and the other replicas drop all
/// of theirs on the decision's own notification (`AgeGateDecisionChanged`
/// without Virtuals).
pub async fn invalidate_gate_decision(
    db: &sqlx::PgPool,
    cache: &NpmPackumentCache,
    repo_id: uuid::Uuid,
    virtual_ids: Option<&[uuid::Uuid]>,
    package: &str,
) {
    let mut repo_ids = vec![repo_id];
    match virtual_ids {
        Some(ids) => repo_ids.extend_from_slice(ids),
        None => cache.invalidate_gated(Some(package)).await,
    }
    invalidate_package_in(db, cache, &repo_ids, package).await;
}

async fn invalidate_package_in(
    db: &sqlx::PgPool,
    cache: &NpmPackumentCache,
    repo_ids: &[uuid::Uuid],
    package: &str,
) {
    // Entries are keyed by repository id ([`key_head`]), so the scopes named
    // here, locally and to the other replicas, are ids too.
    for id in repo_ids {
        cache.invalidate_package(*id, package).await;
    }
    // After the local invalidation, so the emitting replica's own delivery is
    // an idempotent no-op and receiving replicas recompute from the already
    // committed write.
    let scopes: Vec<String> = repo_ids.iter().map(uuid::Uuid::to_string).collect();
    crate::services::cache_invalidation::notify_npm_packument_invalidated(db, &scopes, package)
        .await;
}

/// Ids of every virtual repository containing `repo_id` as a member,
/// recursively, so a write to a leaf invalidates the packuments of every
/// ANCESTOR virtual, not only its direct parents (#3840). Failures degrade
/// to an empty list: the member repo itself is still invalidated, and
/// virtual entries age out through the TTL floor.
pub async fn virtual_repo_ids(db: &sqlx::PgPool, repo_id: uuid::Uuid) -> Vec<uuid::Uuid> {
    crate::services::repository_service::RepositoryService::new(db.clone())
        .virtual_ancestor_ids(repo_id)
        .await
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    // Repository ids standing in for the repositories the tests name: every
    // key is scoped by repository id, since a repository key can be reused.
    const NPM_REMOTE: uuid::Uuid = uuid::Uuid::from_u128(0x1001);
    const NPM_VIRTUAL: uuid::Uuid = uuid::Uuid::from_u128(0x1002);
    const NPM_MAIN: uuid::Uuid = uuid::Uuid::from_u128(0x1003);
    const REPO: uuid::Uuid = uuid::Uuid::from_u128(0x1004);
    const R: uuid::Uuid = uuid::Uuid::from_u128(0x1005);
    const NPM_ALL: uuid::Uuid = uuid::Uuid::from_u128(0x1006);

    fn entry(body: &'static [u8]) -> CachedPackument {
        CachedPackument {
            bytes: Bytes::from_static(body),
            content_type: "application/json".to_string(),
            content_encoding: None,
            etag: "\"test-etag\"".to_string(),
            stale_since: None,
        }
    }

    fn gz_entry(body: &'static [u8]) -> CachedPackument {
        CachedPackument {
            bytes: Bytes::from_static(body),
            content_type: "application/vnd.npm.install-v1+json".to_string(),
            content_encoding: Some("gzip".to_string()),
            etag: "\"test-etag-gz\"".to_string(),
            stale_since: None,
        }
    }

    // -- member-list keys (#4240) ------------------------------------------------

    fn ids(n: u8) -> Vec<uuid::Uuid> {
        (1..=n).map(|i| uuid::Uuid::from_bytes([i; 16])).collect()
    }

    #[test]
    fn member_list_digest_is_order_sensitive_and_self_describing() {
        let forward = ids(2);
        let reversed: Vec<_> = forward.iter().rev().copied().collect();
        let digest = member_list_digest(&forward);
        assert!(digest.starts_with('m') && digest.len() == 17, "{digest}");
        assert_eq!(digest, member_list_digest(&forward), "deterministic");
        assert_ne!(
            digest,
            member_list_digest(&reversed),
            "two orders can merge differently, so they must not share an entry"
        );
        assert_ne!(
            digest,
            member_list_digest(&forward[..1]),
            "a sub-list differs"
        );
    }

    #[test]
    fn remote_keys_are_scoped_by_repository_id() {
        // Literal, not re-derived. The repository segment is the repository
        // id: a repository key can be reused by a different repository, and
        // an entry cached for one must never answer for the other.
        let key = cache_key(NPM_REMOTE, "left-pad", false, true, "http://a");
        assert!(
            key.starts_with("00000000-0000-0000-0000-000000001001:left-pad:full:gzip:"),
            "{key}"
        );
        assert_ne!(
            invalidation_prefix(NPM_REMOTE, "left-pad"),
            invalidation_prefix(NPM_MAIN, "left-pad")
        );
        assert_eq!(
            flight_key(NPM_REMOTE, "left-pad", true, "http://a"),
            member_scoped_flight_key(NPM_REMOTE, "left-pad", None, true, "http://a")
        );
    }

    #[test]
    fn member_scoped_keys_nest_under_both_eviction_prefixes() {
        let list_a = member_list_digest(&ids(2));
        let list_b = member_list_digest(&ids(1));
        let key_a =
            member_scoped_cache_key(NPM_VIRTUAL, "pkg", Some(&list_a), false, false, "http://a");
        let key_b =
            member_scoped_cache_key(NPM_VIRTUAL, "pkg", Some(&list_b), false, false, "http://a");
        let remote = cache_key(NPM_VIRTUAL, "pkg", false, false, "http://a");

        // A publish drops every list's entries...
        let package = invalidation_prefix(NPM_VIRTUAL, "pkg");
        assert!(key_a.starts_with(&package) && key_b.starts_with(&package));
        assert_eq!(key_invalidation_prefix(&key_a), package);
        // ...and a list's own prefix selects that list and nothing else.
        let prefix_a = member_list_prefix(NPM_VIRTUAL, "pkg", &list_a);
        assert!(key_a.starts_with(&prefix_a));
        assert!(!key_b.starts_with(&prefix_a));
        assert!(!remote.starts_with(&prefix_a));
        // Different lists never coalesce onto one refresh.
        assert_ne!(
            member_scoped_flight_key(NPM_VIRTUAL, "pkg", Some(&list_a), false, "http://a"),
            member_scoped_flight_key(NPM_VIRTUAL, "pkg", Some(&list_b), false, "http://a")
        );
    }

    #[test]
    fn index_eviction_for_a_package_prefix_is_unchanged() {
        let members = vec![b"k1".to_vec(), b"k2".to_vec()];
        let plan = plan_index_eviction("r:p:", "r:p:", members.clone());
        assert_eq!(
            plan,
            IndexEviction {
                keys: members,
                drop_index: true
            }
        );
        assert_eq!(index_prefix_for("r:p:"), "r:p:");
        assert_eq!(index_prefix_for("r:p:mabc:"), "r:p:");
        assert_eq!(index_prefix_for("no-separators"), "no-separators");
    }

    #[test]
    fn index_eviction_for_a_narrower_prefix_filters_the_package_index() {
        let ns = REDIS_ENTRY_NAMESPACE;
        let keep = format!("{ns}r:p:mbbb:full:identity:h").into_bytes();
        let drop_one = format!("{ns}r:p:maaa:full:identity:h").into_bytes();
        let drop_two = format!("{ns}r:p:maaa:corgi:gzip:h").into_bytes();
        let plan = plan_index_eviction(
            "r:p:maaa:",
            "r:p:",
            vec![keep, drop_one.clone(), drop_two.clone()],
        );
        assert_eq!(plan.keys, vec![drop_one, drop_two]);
        assert!(!plan.drop_index, "the rest of the package stays indexed");

        let none = plan_index_eviction("r:p:mzzz:", "r:p:", vec![b"unrelated".to_vec()]);
        assert!(none.keys.is_empty() && !none.drop_index);
    }

    #[tokio::test]
    async fn invalidate_member_list_leaves_other_lists_and_generation_alone() {
        let cache = NpmPackumentCache::new(
            Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600))),
            Duration::from_secs(300),
        );
        let list_a = member_list_digest(&ids(2));
        let list_b = member_list_digest(&ids(1));
        let key = |list: &str, gzip| {
            member_scoped_cache_key(NPM_VIRTUAL, "pkg", Some(list), false, gzip, "http://a")
        };
        for list in [&list_a, &list_b] {
            for gzip in [false, true] {
                cache.store(&key(list, gzip), entry(b"{}")).await;
            }
        }
        let guard = cache.begin_store(NPM_VIRTUAL, "pkg");

        cache
            .invalidate_member_list(NPM_VIRTUAL, "pkg", &list_a)
            .await;
        for gzip in [false, true] {
            assert!(cache.lookup(&key(&list_a, gzip)).await.is_none());
            assert!(cache.lookup(&key(&list_b, gzip)).await.is_some());
        }
        // Another list's in-flight compute still stores: no generation bump.
        let late = key(&list_b, false);
        cache
            .store_guarded(&guard, &late, entry(b"{\"late\":1}"))
            .await;
        assert_eq!(
            cache.lookup(&late).await.map(|(e, _)| e.bytes),
            Some(Bytes::from_static(b"{\"late\":1}"))
        );

        // A publish still drops every list.
        cache.invalidate_package(NPM_VIRTUAL, "pkg").await;
        assert!(cache.lookup(&key(&list_b, false)).await.is_none());
    }

    // -- freshness classification --------------------------------------------

    #[test]
    fn classify_freshness_boundaries() {
        let fresh_ttl = Duration::from_secs(300);
        assert_eq!(
            classify_freshness(Duration::ZERO, fresh_ttl),
            Freshness::Fresh
        );
        assert_eq!(
            classify_freshness(Duration::from_secs(299), fresh_ttl),
            Freshness::Fresh
        );
        // Exactly the TTL is stale (fresh window is half-open).
        assert_eq!(
            classify_freshness(Duration::from_secs(300), fresh_ttl),
            Freshness::Stale
        );
        assert_eq!(
            classify_freshness(Duration::from_secs(86_000), fresh_ttl),
            Freshness::Stale
        );
    }

    #[test]
    fn expiry_boundaries() {
        let stale_max = Duration::from_secs(86_400);
        assert!(!is_expired(Duration::from_secs(86_399), stale_max));
        assert!(is_expired(Duration::from_secs(86_400), stale_max));
        assert!(is_expired(Duration::from_secs(1_000_000), stale_max));
    }

    // -- keys ------------------------------------------------------------------

    #[test]
    fn cache_key_shape_and_dimensions() {
        let base = "https://registry.example.test";
        let key = cache_key(NPM_MAIN, "lodash", false, true, base);
        assert!(
            key.starts_with(&format!("{NPM_MAIN}:lodash:full:gzip:")),
            "unexpected key prefix: {key}"
        );
        // Base-URL dimension: 16 hex chars, stable, and distinct per host.
        let hash = key.rsplit(':').next().unwrap();
        assert_eq!(hash.len(), 16);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(cache_key(NPM_MAIN, "lodash", false, true, base), key);
        let other = cache_key(NPM_MAIN, "lodash", false, true, "http://other.example.test");
        assert_ne!(key, other, "distinct base URLs must produce distinct keys");

        // Accept and encoding dimensions.
        let corgi = cache_key(NPM_MAIN, "@scope/pkg", true, false, base);
        assert!(corgi.starts_with(&format!("{NPM_MAIN}:@scope/pkg:corgi:identity:")));
    }

    #[test]
    fn flight_key_shares_encodings() {
        let base = "https://registry.example.test";
        let gzip_key = cache_key(R, "p", true, true, base);
        let identity_key = cache_key(R, "p", true, false, base);
        assert_ne!(gzip_key, identity_key);
        // One flight covers both encodings of the same packument...
        assert_eq!(
            flight_key(R, "p", true, base),
            flight_key(R, "p", true, base)
        );
        // ...but not the other Accept variant or another base URL.
        assert_ne!(
            flight_key(R, "p", true, base),
            flight_key(R, "p", false, base)
        );
        assert_ne!(
            flight_key(R, "p", true, base),
            flight_key(R, "p", true, "http://other.example.test")
        );
    }

    #[test]
    fn invalidation_prefix_matches_all_variants_of_one_package() {
        let base = "https://registry.example.test";
        let prefix = invalidation_prefix(REPO, "pkg");
        for abbreviated in [false, true] {
            for gzip in [false, true] {
                assert!(cache_key(REPO, "pkg", abbreviated, gzip, base).starts_with(&prefix));
            }
        }
        assert!(!cache_key(REPO, "pkg2", false, false, base).starts_with(&prefix));
        // "pkg" must not shadow packages it merely prefixes lexically.
        assert!(!cache_key(REPO, "pkg-extra", false, false, base).starts_with(&prefix));
    }

    // -- in-process backend ------------------------------------------------------

    #[tokio::test]
    async fn in_process_round_trip_reports_age() {
        let backend = InProcessPackumentCache::new(Duration::from_secs(60));
        assert!(backend.get("k").await.is_none());
        backend.set("k", "", entry(b"{}"), None).await;
        let hit = backend.get("k").await.expect("hit");
        assert_eq!(hit.entry, entry(b"{}"));
        assert!(hit.age < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn in_process_expired_entries_are_misses_and_swept() {
        let backend = InProcessPackumentCache::new(Duration::from_secs(60));
        let backdated = Instant::now() - Duration::from_secs(61);
        backend
            .set_with_stored_at("old", entry(b"{}"), backdated)
            .await;
        assert!(backend.get("old").await.is_none());

        // A write sweeps the expired entry out of the map entirely.
        backend.set("new", "", entry(b"{}"), None).await;
        assert!(!backend.entries.read().await.contains_key("old"));
        assert!(backend.get("new").await.is_some());
    }

    #[tokio::test]
    async fn in_process_cap_evicts_oldest() {
        let backend = InProcessPackumentCache::with_max_entries(Duration::from_secs(3600), 2);
        backend
            .set_with_stored_at(
                "oldest",
                entry(b"1"),
                Instant::now() - Duration::from_secs(30),
            )
            .await;
        backend
            .set_with_stored_at(
                "older",
                entry(b"2"),
                Instant::now() - Duration::from_secs(10),
            )
            .await;
        backend.set("newest", "", entry(b"3"), None).await;

        assert!(
            backend.get("oldest").await.is_none(),
            "oldest must be evicted"
        );
        assert!(backend.get("older").await.is_some());
        assert!(backend.get("newest").await.is_some());
        assert!(backend.entries.read().await.len() <= 2);
    }

    #[tokio::test]
    async fn in_process_overwrite_at_cap_keeps_other_entries() {
        let backend = InProcessPackumentCache::with_max_entries(Duration::from_secs(3600), 2);
        backend.set("a", "", entry(b"1"), None).await;
        backend.set("b", "", entry(b"2"), None).await;
        // Overwriting an existing key at cap must not evict anything.
        backend.set("a", "", entry(b"3"), None).await;
        assert_eq!(backend.get("a").await.unwrap().entry, entry(b"3"));
        assert!(backend.get("b").await.is_some());
    }

    #[tokio::test]
    async fn in_process_invalidate_prefix_is_scoped() {
        let backend = InProcessPackumentCache::new(Duration::from_secs(3600));
        let base = "https://registry.example.test";
        for abbreviated in [false, true] {
            for gzip in [false, true] {
                backend
                    .set(
                        &cache_key(REPO, "pkg", abbreviated, gzip, base),
                        "",
                        entry(b"{}"),
                        None,
                    )
                    .await;
            }
        }
        let survivor = cache_key(REPO, "other", false, false, base);
        backend.set(&survivor, "", entry(b"{}"), None).await;

        backend
            .invalidate_prefix(&invalidation_prefix(REPO, "pkg"))
            .await;

        for abbreviated in [false, true] {
            for gzip in [false, true] {
                assert!(backend
                    .get(&cache_key(REPO, "pkg", abbreviated, gzip, base))
                    .await
                    .is_none());
            }
        }
        assert!(backend.get(&survivor).await.is_some());
    }

    // -- redis entry framing -------------------------------------------------------

    #[test]
    fn redis_entry_round_trips_identity_and_gzip() {
        for e in [entry(b"{\"name\":\"x\"}"), gz_entry(b"\x1f\x8b compressed")] {
            let raw = encode_redis_entry(&e, 1_234_567_890_123);
            let (decoded, stored_at) = decode_redis_entry(&raw).expect("decode");
            assert_eq!(decoded, e);
            assert_eq!(stored_at, 1_234_567_890_123);
        }
    }

    #[test]
    fn redis_entry_round_trips_stale_since_7399() {
        let since = chrono::DateTime::from_timestamp_millis(1_700_000_000_123).unwrap();
        let e = CachedPackument {
            stale_since: Some(since),
            ..entry(b"{\"name\":\"x\"}")
        };
        let (decoded, _) = decode_redis_entry(&encode_redis_entry(&e, 7)).expect("decode");
        assert_eq!(decoded.stale_since, Some(since));
        assert_eq!(decoded, e);
    }

    #[test]
    fn redis_entry_decode_rejects_corrupt_input() {
        let good = encode_redis_entry(&entry(b"{}"), 42);
        // Empty / too short.
        assert!(decode_redis_entry(&[]).is_none());
        assert!(decode_redis_entry(&good[..10]).is_none());
        // Unknown version byte.
        let mut wrong_version = good.clone();
        wrong_version[0] = 99;
        assert!(decode_redis_entry(&wrong_version).is_none());
        // Content-type length pointing past the buffer.
        let mut oversize_ct = good.clone();
        oversize_ct[9] = 0xFF;
        oversize_ct[10] = 0xFF;
        assert!(decode_redis_entry(&oversize_ct).is_none());
        // Non-UTF-8 content type.
        let mut bad_utf8 = good.clone();
        bad_utf8[11] = 0xFF;
        assert!(decode_redis_entry(&bad_utf8).is_none());
        // The stale flag: cut off, an unknown value, a timestamp cut short.
        // The body is `{}`, so the flag is the third byte from the end.
        let flag_at = good.len() - 3;
        assert!(decode_redis_entry(&good[..flag_at]).is_none());
        let mut bad_flag = good.clone();
        bad_flag[flag_at] = 2;
        assert!(decode_redis_entry(&bad_flag).is_none());
        let mut short_since = good[..flag_at].to_vec();
        short_since.extend_from_slice(&[1, 0, 0, 0]);
        assert!(decode_redis_entry(&short_since).is_none());
    }

    #[test]
    fn redis_entry_empty_body_round_trips() {
        let e = CachedPackument {
            bytes: Bytes::new(),
            content_type: "application/json".to_string(),
            content_encoding: None,
            etag: "\"empty\"".to_string(),
            stale_since: None,
        };
        let (decoded, _) = decode_redis_entry(&encode_redis_entry(&e, 7)).expect("decode");
        assert_eq!(decoded, e);
    }

    #[test]
    fn redis_entry_decode_rejects_entry_without_etag() {
        // A v1 layout (no ETag field) re-tagged as v2 must be rejected rather
        // than decoded into an entry whose `If-None-Match` could never match.
        let e = CachedPackument {
            bytes: Bytes::from_static(b"{}"),
            content_type: "application/json".to_string(),
            content_encoding: None,
            etag: String::new(),
            stale_since: None,
        };
        assert!(decode_redis_entry(&encode_redis_entry(&e, 7)).is_none());
    }

    #[test]
    fn key_invalidation_prefix_recovers_prefix() {
        let base = "https://registry.example.test";
        for (repo, package) in [(REPO, "pkg"), (NPM_ALL, "@scope/name")] {
            let key = cache_key(repo, package, true, true, base);
            assert_eq!(
                key_invalidation_prefix(&key),
                invalidation_prefix(repo, package)
            );
        }
        // Degenerate inputs never panic; they yield an empty prefix.
        assert_eq!(key_invalidation_prefix("no-separators"), "");
        assert_eq!(key_invalidation_prefix("one:separator"), "");
    }

    #[test]
    fn redis_index_key_is_namespaced_per_prefix() {
        let index = RedisPackumentCache::index_key(&invalidation_prefix(REPO, "pkg"));
        assert_eq!(index, format!("ak:npm-packument:v4:idx:{REPO}:pkg:"));
        assert_eq!(
            RedisPackumentCache::namespaced("entry"),
            "ak:npm-packument:v4:entry"
        );
        assert_eq!(
            RedisPackumentCache::lease_key("flight"),
            "ak:npm-packument:refresh-lease:flight"
        );
        assert_ne!(
            index,
            RedisPackumentCache::index_key(&invalidation_prefix(REPO, "other"))
        );
    }

    /// The entry namespace must track [`REDIS_ENTRY_VERSION`]. The two are only
    /// tied together by a comment, and bumping the version while leaving the
    /// namespace behind silently reintroduces the rolling-deploy failure the
    /// namespace exists to prevent: mixed-version replicas sharing entry keys,
    /// each rejecting and overwriting the other's values.
    #[test]
    fn redis_entry_namespace_tracks_entry_version() {
        assert!(
            REDIS_ENTRY_NAMESPACE.ends_with(&format!("v{}:", REDIS_ENTRY_VERSION)),
            "entry namespace {REDIS_ENTRY_NAMESPACE:?} must carry v{REDIS_ENTRY_VERSION}"
        );
        // Coordination keys must NOT be version-scoped, or single-flight stops
        // deduplicating across versions mid-deploy.
        assert!(
            !REDIS_COORDINATION_NAMESPACE.contains(&format!("v{}:", REDIS_ENTRY_VERSION)),
            "coordination namespace must stay stable across entry versions"
        );
    }

    #[test]
    fn redis_url_validation() {
        assert!(
            RedisPackumentCache::new("redis://localhost:6379", Duration::from_secs(60)).is_ok()
        );
        assert!(RedisPackumentCache::new("not a url", Duration::from_secs(60)).is_err());
    }

    #[tokio::test]
    async fn redis_unreachable_degrades_and_arms_cooldown_gate() {
        // Port 1 on loopback refuses immediately: the first call pays the
        // (failed) connect, then the cooldown gate short-circuits.
        let backend =
            RedisPackumentCache::new("redis://127.0.0.1:1", Duration::from_secs(60)).expect("url");
        assert!(!backend.gate_armed(), "gate must start disarmed");
        assert_eq!(backend.try_get("k").await, Err(SharedCacheUnavailable));
        assert!(
            backend.gate_armed(),
            "a failed connect must arm the unavailability gate"
        );
        // Within the cooldown, operations fail fast without touching Redis.
        assert_eq!(
            backend.try_set("k", "", entry(b"{}"), None).await,
            Err(SharedCacheUnavailable)
        );
        assert_eq!(
            backend.try_invalidate_prefix("p:").await,
            Err(SharedCacheUnavailable)
        );
    }

    #[tokio::test]
    async fn redis_command_errors_arm_gate_and_success_clears_it() {
        // The gate must also cover post-connect command errors (a black-holed
        // Redis would otherwise cost the response timeout per request), and a
        // success must re-open it.
        let backend = RedisPackumentCache::new("redis://localhost:6379", Duration::from_secs(60))
            .expect("url");
        backend.note_error("get", &"simulated command error");
        assert!(
            backend.gate_armed(),
            "a command error must arm the unavailability gate"
        );
        assert_eq!(
            backend.try_get("k").await,
            Err(SharedCacheUnavailable),
            "operations inside the cooldown must fail fast"
        );
        backend.note_success();
        assert!(!backend.gate_armed(), "a success must clear the gate");
    }

    #[test]
    fn burst_gate_warns_once_until_reset() {
        let flag = AtomicBool::new(false);
        assert!(burst_should_warn(&flag), "first error of a burst must warn");
        assert!(!burst_should_warn(&flag), "repeat errors must not warn");
        assert!(!burst_should_warn(&flag));
        burst_reset(&flag);
        assert!(burst_should_warn(&flag), "a success re-arms the warning");
    }

    /// A RESP server with the commands the cache sends, minus `UNLINK`, like
    /// Infinispan's. Returns its URL and the names of the commands it got.
    async fn server_without_unlink() -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        #[derive(Default)]
        struct Store {
            values: HashMap<Vec<u8>, Vec<u8>>,
            sets: HashMap<Vec<u8>, HashSet<Vec<u8>>>,
        }
        fn bulk(value: &[u8]) -> Vec<u8> {
            [format!("${}\r\n", value.len()).as_bytes(), value, b"\r\n"].concat()
        }
        fn reply(store: &mut Store, args: &[Vec<u8>]) -> Vec<u8> {
            match args[0].as_slice() {
                b"SET" => {
                    store.values.insert(args[1].clone(), args[2].clone());
                    b"+OK\r\n".to_vec()
                }
                b"GET" => store
                    .values
                    .get(&args[1])
                    .map_or_else(|| b"$-1\r\n".to_vec(), |v| bulk(v)),
                b"SADD" => {
                    let set = store.sets.entry(args[1].clone()).or_default();
                    set.extend(args[2..].iter().cloned());
                    b":1\r\n".to_vec()
                }
                b"SREM" => {
                    if let Some(set) = store.sets.get_mut(&args[1]) {
                        set.retain(|member| !args[2..].contains(member));
                    }
                    b":1\r\n".to_vec()
                }
                b"SMEMBERS" => {
                    let set = store.sets.get(&args[1]).cloned().unwrap_or_default();
                    let mut out = format!("*{}\r\n", set.len()).into_bytes();
                    out.extend(set.iter().flat_map(|member| bulk(member)));
                    out
                }
                b"DEL" => {
                    for key in &args[1..] {
                        store.values.remove(key);
                        store.sets.remove(key);
                    }
                    b":1\r\n".to_vec()
                }
                b"EXPIRE" => b":1\r\n".to_vec(),
                _ => b"-ERR unknown command\r\n".to_vec(),
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("redis://{}", listener.local_addr().expect("address"));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let seen = commands.clone();
        tokio::spawn(async move {
            let mut store = Store::default();
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                // Requests are arrays of bulk strings: *<n>, then $<len> + bytes.
                while stream.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    let count: usize = line.trim()[1..].parse().expect("array length");
                    let mut args = Vec::with_capacity(count);
                    for _ in 0..count {
                        line.clear();
                        stream.read_line(&mut line).await.expect("bulk header");
                        let len: usize = line.trim()[1..].parse().expect("bulk length");
                        let mut arg = vec![0; len + 2];
                        stream.read_exact(&mut arg).await.expect("bulk body");
                        arg.truncate(len);
                        args.push(arg);
                    }
                    line.clear();
                    let name = String::from_utf8_lossy(&args[0]).into_owned();
                    seen.lock().expect("commands").push(name);
                    let answer = reply(&mut store, &args);
                    stream.write_all(&answer).await.expect("reply");
                }
            }
        });
        (url, commands)
    }

    /// #7546: a server without `UNLINK` left the entries in place, so the old
    /// packument came back once the cooldown was over.
    #[tokio::test]
    async fn invalidation_uses_del_on_a_server_without_unlink_7546() {
        let (url, commands) = server_without_unlink().await;
        let backend = RedisPackumentCache::new(&url, Duration::from_secs(60)).expect("url");
        let base = "https://registry.example.test";
        let prefix = invalidation_prefix(REPO, "pkg");
        let lists = [member_list_digest(&ids(1)), member_list_digest(&ids(2))];
        let keys = lists
            .each_ref()
            .map(|list| member_scoped_cache_key(REPO, "pkg", Some(list), false, false, base));
        for key in &keys {
            backend
                .try_set(key, &prefix, entry(b"{}"))
                .await
                .expect("set");
        }

        // One member list first: the other entry stays, and stays indexed.
        backend
            .try_invalidate_prefix(&member_list_prefix(REPO, "pkg", &lists[0]))
            .await
            .expect("narrow invalidation");
        assert!(!backend.gate_armed(), "the server is not unavailable");
        assert_eq!(backend.try_get(&keys[0]).await, Ok(None));
        assert!(backend.try_get(&keys[1]).await.expect("get").is_some());

        backend
            .try_invalidate_prefix(&prefix)
            .await
            .expect("package invalidation");
        assert_eq!(backend.try_get(&keys[1]).await, Ok(None));

        let commands = commands.lock().expect("commands");
        let sent = |name: &str| commands.iter().filter(|c| *c == name).count();
        assert_eq!(sent("UNLINK"), 1, "asked once, then remembered");
        assert_eq!(sent("DEL"), 2);
    }

    // -- redis integration (env-gated) -----------------------------------------
    //
    // Mirrors the `DATABASE_URL` skip pattern: these run only when
    // `NPM_PACKUMENT_CACHE_TEST_REDIS_URL` points at a disposable Redis.

    fn redis_integration_backend() -> Option<RedisPackumentCache> {
        let url = std::env::var("NPM_PACKUMENT_CACHE_TEST_REDIS_URL").ok()?;
        RedisPackumentCache::new(&url, Duration::from_secs(60)).ok()
    }

    #[tokio::test]
    async fn redis_integration_round_trip_and_keyset_invalidation() {
        let Some(backend) = redis_integration_backend() else {
            return;
        };
        // Unique repo segment per run so reruns never see leftover state.
        let repo = uuid::Uuid::new_v4();
        let base = "https://registry.example.test";
        let prefix = invalidation_prefix(repo, "pkg");

        // Round trip both encodings through a real server, including the
        // framing (binary body, content type, stored-at derived age).
        for (gzip, e) in [
            (false, entry(b"{\"name\":\"x\"}")),
            (true, gz_entry(b"\x1f\x8b!")),
        ] {
            let key = cache_key(repo, "pkg", false, gzip, base);
            backend
                .try_set(&key, &prefix, e.clone(), None)
                .await
                .expect("set against live Redis");
            let hit = backend
                .try_get(&key)
                .await
                .expect("get against live Redis")
                .expect("entry just written must be readable");
            assert_eq!(hit.entry, e);
            assert!(hit.age < Duration::from_secs(5), "age must be near zero");
        }
        let survivor_key = cache_key(repo, "other", false, false, base);
        backend
            .try_set(
                &survivor_key,
                &invalidation_prefix(repo, "other"),
                entry(b"{}"),
                None,
            )
            .await
            .expect("set survivor");

        // Keyset invalidation: drops every variant of the package (via the
        // index SET, no scans) and leaves the sibling package alone.
        backend
            .try_invalidate_prefix(&prefix)
            .await
            .expect("invalidate against live Redis");
        for gzip in [false, true] {
            let key = cache_key(repo, "pkg", false, gzip, base);
            assert_eq!(
                backend.try_get(&key).await.expect("get after invalidate"),
                None,
                "invalidated variants must be gone"
            );
        }
        assert!(
            backend
                .try_get(&survivor_key)
                .await
                .expect("get survivor")
                .is_some(),
            "invalidation must not touch other packages"
        );

        // #4240: a narrower prefix evicts only the matching member list and
        // keeps the rest of the package indexed, so a later package-wide
        // invalidation still finds the survivor.
        let list_a = member_list_digest(&[uuid::Uuid::from_bytes([1; 16])]);
        let list_b = member_list_digest(&[uuid::Uuid::from_bytes([2; 16])]);
        for list in [&list_a, &list_b] {
            let key = member_scoped_cache_key(repo, "pkg", Some(list), false, false, base);
            backend
                .try_set(&key, &prefix, entry(b"{}"), None)
                .await
                .expect("set member-list entry");
        }
        backend
            .try_invalidate_prefix(&member_list_prefix(repo, "pkg", &list_a))
            .await
            .expect("narrow invalidate");
        let key_a = member_scoped_cache_key(repo, "pkg", Some(&list_a), false, false, base);
        let key_b = member_scoped_cache_key(repo, "pkg", Some(&list_b), false, false, base);
        assert_eq!(backend.try_get(&key_a).await.expect("get a"), None);
        assert!(backend.try_get(&key_b).await.expect("get b").is_some());
        backend
            .try_invalidate_prefix(&prefix)
            .await
            .expect("package invalidate after narrow");
        assert_eq!(
            backend.try_get(&key_b).await.expect("get b after package"),
            None,
            "the survivor must still be indexed under the package"
        );

        // Repeat invalidation of a now-empty index is a no-op, not an error.
        backend
            .try_invalidate_prefix(&prefix)
            .await
            .expect("second invalidate");

        // Cleanup.
        let _ = backend
            .try_invalidate_prefix(&invalidation_prefix(repo, "other"))
            .await;
    }

    /// #7400: a gated entry's `expires_in` is its Redis lifetime, never the
    /// longer stale window.
    #[tokio::test]
    async fn redis_integration_entry_lives_no_longer_than_expires_in_7400() {
        let Some(backend) = redis_integration_backend() else {
            return;
        };
        let repo = uuid::Uuid::new_v4();
        let prefix = invalidation_prefix(repo, "pkg");
        let short = cache_key(repo, "pkg", false, false, "http://a");
        let long = cache_key(repo, "pkg", false, true, "http://a");
        backend
            .try_set(
                &short,
                &prefix,
                entry(b"{}"),
                Some(Duration::from_millis(1500)),
            )
            .await
            .expect("set against live Redis");
        backend
            .try_set(
                &long,
                &prefix,
                entry(b"{}"),
                Some(Duration::from_secs(7200)),
            )
            .await
            .expect("set against live Redis");
        let mut conn = backend.connection().await.expect("connection");
        let mut ttls = Vec::new();
        for key in [&short, &long] {
            let ttl: i64 = redis::cmd("PTTL")
                .arg(RedisPackumentCache::namespaced(key))
                .query_async(&mut conn)
                .await
                .expect("PTTL");
            ttls.push(ttl);
        }
        let (short_ttl, long_ttl) = (ttls[0], ttls[1]);
        assert!((1..=1500).contains(&short_ttl), "{short_ttl}");
        assert!(
            (1..=60_000).contains(&long_ttl),
            "capped at the stale window: {long_ttl}"
        );
        tokio::time::sleep(Duration::from_millis(1700)).await;
        assert_eq!(backend.try_get(&short).await.expect("get"), None);
        let _ = backend.try_invalidate_prefix(&prefix).await;
    }

    #[tokio::test]
    async fn redis_integration_refresh_lease_nx_ttl_and_compare_and_delete() {
        let Some(backend) = redis_integration_backend() else {
            return;
        };
        let flight = format!("it-lease-{}", uuid::Uuid::new_v4().simple());
        let ttl = Duration::from_secs(30);
        let token = backend
            .try_acquire_refresh_lease(&flight, ttl)
            .await
            .expect("acquire against live Redis")
            .expect("first acquire must be granted");

        // NX: while held, no other replica can acquire.
        assert!(
            backend
                .try_acquire_refresh_lease(&flight, ttl)
                .await
                .expect("second acquire")
                .is_none(),
            "a held lease must deny concurrent acquires"
        );

        // The lease must carry a TTL so a crashed holder cannot block
        // refreshes forever.
        let mut conn = backend.connection().await.expect("raw connection");
        let pttl: i64 = redis::cmd("PTTL")
            .arg(RedisPackumentCache::lease_key(&flight))
            .query_async(&mut conn)
            .await
            .expect("PTTL");
        assert!(
            pttl > 0 && pttl <= ttl.as_millis() as i64,
            "lease must expire on its own; PTTL={pttl}"
        );

        // Releasing with a stale token (an expired holder racing a new one)
        // must not free the current holder's lease.
        backend
            .try_release_refresh_lease(&flight, "stale-token")
            .await
            .expect("wrong-token release");
        assert!(
            backend
                .try_acquire_refresh_lease(&flight, ttl)
                .await
                .expect("acquire after wrong-token release")
                .is_none(),
            "a wrong-token release must leave the lease held"
        );

        // The holder's release frees the key for the next refresh cycle.
        backend
            .try_release_refresh_lease(&flight, &token)
            .await
            .expect("release");
        let second = backend
            .try_acquire_refresh_lease(&flight, ttl)
            .await
            .expect("reacquire")
            .expect("acquire after release must be granted");
        assert_ne!(second, token, "tokens are unique per acquisition");
        backend
            .try_release_refresh_lease(&flight, &second)
            .await
            .expect("cleanup release");
    }

    // -- layered backend ------------------------------------------------------------

    /// Scriptable shared cache: a real in-process store behind a health
    /// toggle, so outage / recovery transitions are deterministic. Refresh
    /// leases are scriptable too: `lease_grants` remaining grants
    /// (`usize::MAX` = always grant), with every acquire/release recorded.
    struct ScriptableSharedCache {
        healthy: AtomicBool,
        store: InProcessPackumentCache,
        lease_grants: AtomicUsize,
        lease_acquires: std::sync::Mutex<Vec<String>>,
        /// Every release ATTEMPT (including injected failures).
        lease_releases: std::sync::Mutex<Vec<(String, String)>>,
        granted_tokens: std::sync::Mutex<Vec<String>>,
        release_failures_remaining: AtomicUsize,
    }

    impl ScriptableSharedCache {
        fn new(healthy: bool) -> Self {
            Self {
                healthy: AtomicBool::new(healthy),
                store: InProcessPackumentCache::new(Duration::from_secs(3600)),
                lease_grants: AtomicUsize::new(usize::MAX),
                lease_acquires: std::sync::Mutex::new(Vec::new()),
                lease_releases: std::sync::Mutex::new(Vec::new()),
                granted_tokens: std::sync::Mutex::new(Vec::new()),
                release_failures_remaining: AtomicUsize::new(0),
            }
        }

        fn set_healthy(&self, healthy: bool) {
            self.healthy.store(healthy, Ordering::SeqCst);
        }

        fn set_lease_grants(&self, remaining: usize) {
            self.lease_grants.store(remaining, Ordering::SeqCst);
        }

        fn fail_next_releases(&self, count: usize) {
            self.release_failures_remaining
                .store(count, Ordering::SeqCst);
        }

        fn lease_acquires(&self) -> Vec<String> {
            self.lease_acquires.lock().unwrap().clone()
        }

        fn lease_releases(&self) -> Vec<(String, String)> {
            self.lease_releases.lock().unwrap().clone()
        }

        fn granted_tokens(&self) -> Vec<String> {
            self.granted_tokens.lock().unwrap().clone()
        }

        fn check(&self) -> Result<(), SharedCacheUnavailable> {
            if self.healthy.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(SharedCacheUnavailable)
            }
        }
    }

    #[async_trait]
    impl SharedCacheBackend for ScriptableSharedCache {
        async fn try_get(&self, key: &str) -> Result<Option<CacheHit>, SharedCacheUnavailable> {
            self.check()?;
            Ok(self.store.get(key).await)
        }
        async fn try_set(
            &self,
            key: &str,
            prefix: &str,
            entry: CachedPackument,
            expires_in: Option<Duration>,
        ) -> Result<(), SharedCacheUnavailable> {
            self.check()?;
            self.store.set(key, prefix, entry, expires_in).await;
            Ok(())
        }
        async fn try_invalidate_prefix(&self, prefix: &str) -> Result<(), SharedCacheUnavailable> {
            self.check()?;
            self.store.invalidate_prefix(prefix).await;
            Ok(())
        }
        async fn try_acquire_refresh_lease(
            &self,
            flight_key: &str,
            _ttl: Duration,
        ) -> Result<Option<String>, SharedCacheUnavailable> {
            self.check()?;
            self.lease_acquires
                .lock()
                .unwrap()
                .push(flight_key.to_string());
            let granted = self
                .lease_grants
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if !granted {
                return Ok(None);
            }
            let mut tokens = self.granted_tokens.lock().unwrap();
            let token = format!("token-{}", tokens.len());
            tokens.push(token.clone());
            Ok(Some(token))
        }
        async fn try_release_refresh_lease(
            &self,
            flight_key: &str,
            token: &str,
        ) -> Result<(), SharedCacheUnavailable> {
            self.check()?;
            self.lease_releases
                .lock()
                .unwrap()
                .push((flight_key.to_string(), token.to_string()));
            let failed = self
                .release_failures_remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if failed {
                return Err(SharedCacheUnavailable);
            }
            Ok(())
        }
    }

    fn layered(healthy: bool) -> (Arc<ScriptableSharedCache>, LayeredPackumentCache) {
        let shared = Arc::new(ScriptableSharedCache::new(healthy));
        let backend = LayeredPackumentCache::new(
            shared.clone(),
            InProcessPackumentCache::new(Duration::from_secs(3600)),
        );
        (shared, backend)
    }

    #[tokio::test]
    async fn layered_healthy_shared_cache_is_authoritative() {
        let (shared, backend) = layered(true);
        backend.set("k", "", entry(b"{}"), None).await;
        assert!(backend.get("k").await.is_some());

        // A cross-replica invalidation (visible only in the shared layer)
        // must win over this replica's still-warm local copy.
        shared.store.invalidate_prefix("k").await;
        assert!(
            backend.get("k").await.is_none(),
            "a healthy shared-cache miss is authoritative; the local copy must not resurface"
        );
    }

    #[tokio::test]
    async fn layered_outage_serves_from_warm_local_layer() {
        let (shared, backend) = layered(true);
        // Written while healthy: both layers hold the entry.
        backend.set("k", "", entry(b"{}"), None).await;

        shared.set_healthy(false);
        let hit = backend.get("k").await;
        assert!(
            hit.is_some(),
            "with Redis down, the pre-outage entry must be served from the local layer"
        );
        assert_eq!(hit.unwrap().entry, entry(b"{}"));
    }

    #[tokio::test]
    async fn layered_outage_writes_and_invalidations_apply_locally() {
        let (shared, backend) = layered(false);
        // Written during the outage: the local layer still caches it.
        backend.set("k", "", entry(b"{}"), None).await;
        assert!(backend.get("k").await.is_some());

        // Invalidation during the outage clears the local layer.
        backend.invalidate_prefix("k").await;
        assert!(backend.get("k").await.is_none());
        let _ = shared; // outage for the whole test
    }

    #[tokio::test]
    async fn layered_recovers_without_restart() {
        let (shared, backend) = layered(false);
        backend.set("outage-key", "", entry(b"local"), None).await;

        shared.set_healthy(true);
        // Next operations use the shared cache again, no restart or reset.
        backend
            .set("recovered-key", "", entry(b"shared"), None)
            .await;
        assert!(
            shared.store.get("recovered-key").await.is_some(),
            "after recovery, writes must reach the shared cache again"
        );
        assert!(
            backend.get("outage-key").await.is_none(),
            "a healthy shared-cache miss is authoritative again after recovery"
        );
    }

    // -- cross-replica refresh lease (#2248) --------------------------------------

    fn lease_facade(shared: Arc<ScriptableSharedCache>) -> NpmPackumentCache {
        NpmPackumentCache::new(
            Arc::new(LayeredPackumentCache::new(
                shared,
                InProcessPackumentCache::new(Duration::from_secs(3600)),
            )),
            Duration::from_secs(300),
        )
    }

    #[tokio::test]
    async fn refresh_under_lease_runs_refresh_and_releases_the_shared_lease() {
        let shared = Arc::new(ScriptableSharedCache::new(true));
        let cache = lease_facade(shared.clone());
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let ran = AtomicUsize::new(0);
        let result = cache
            .refresh_under_lease(claim, || async {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            })
            .await;
        assert_eq!(result, Some(Ok(())));
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        assert_eq!(shared.lease_acquires(), vec!["flight".to_string()]);
        let releases = shared.lease_releases();
        assert_eq!(releases.len(), 1, "the holder must release on completion");
        assert_eq!(releases[0].0, "flight");
        assert_eq!(
            releases[0].1,
            shared.granted_tokens()[0],
            "release must present the token the acquire was granted"
        );
        assert!(
            cache.try_claim_refresh("flight").is_some(),
            "the local claim must be freed afterwards"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_under_lease_skips_when_another_replica_holds_the_lease() {
        let shared = Arc::new(ScriptableSharedCache::new(true));
        shared.set_lease_grants(0);
        let cache = lease_facade(shared.clone());
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let ran = AtomicUsize::new(0);
        let result = cache
            .refresh_under_lease(claim, || async {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            })
            .await;
        assert!(result.is_none(), "a denied lease must skip the refresh");
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert!(
            shared.lease_releases().is_empty(),
            "no lease was held, so none may be released"
        );
        assert!(
            cache.try_claim_refresh("flight").is_some(),
            "the local claim must be freed so a later stale hit can retry"
        );
    }

    #[tokio::test]
    async fn refresh_under_lease_degrades_to_per_process_dedup_when_shared_unavailable() {
        let shared = Arc::new(ScriptableSharedCache::new(false));
        let cache = lease_facade(shared.clone());
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let ran = AtomicUsize::new(0);
        let result = cache
            .refresh_under_lease(claim, || async {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            })
            .await;
        assert_eq!(
            result,
            Some(Ok(())),
            "an unreachable shared store must not lose refreshes"
        );
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        assert!(
            shared.lease_releases().is_empty(),
            "no shared lease was held during the outage, so none is released"
        );
    }

    #[tokio::test]
    async fn refresh_under_lease_releases_lease_when_refresh_fails() {
        let shared = Arc::new(ScriptableSharedCache::new(true));
        let cache = lease_facade(shared.clone());
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let result = cache
            .refresh_under_lease(claim, || async { Err::<(), _>("boom") })
            .await;
        assert_eq!(result, Some(Err("boom")));
        assert_eq!(
            shared.lease_releases().len(),
            1,
            "a failed refresh still releases the lease so the next stale hit can retry"
        );
    }

    #[tokio::test]
    async fn refresh_under_lease_in_process_backend_always_proceeds() {
        let cache = NpmPackumentCache::new(
            Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600))),
            Duration::from_secs(300),
        );
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let ran = AtomicUsize::new(0);
        let result = cache
            .refresh_under_lease(claim, || async {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            })
            .await;
        assert_eq!(result, Some(Ok(())));
        assert_eq!(
            ran.load(Ordering::SeqCst),
            1,
            "without a shared backend the per-process claim is the only gate"
        );
    }

    #[tokio::test]
    async fn refresh_under_lease_two_replicas_race_exactly_one_refreshes() {
        // Two facades over one shared store model two replicas: each wins its
        // own per-process claim, so only the shared lease dedups them.
        let shared = Arc::new(ScriptableSharedCache::new(true));
        shared.set_lease_grants(1);
        let replica_a = lease_facade(shared.clone());
        let replica_b = lease_facade(shared.clone());
        let claim_a = replica_a.try_claim_refresh("flight").expect("claim a");
        let claim_b = replica_b.try_claim_refresh("flight").expect("claim b");
        let ran = AtomicUsize::new(0);
        let (a, b) = tokio::join!(
            replica_a.refresh_under_lease(claim_a, || async {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            }),
            replica_b.refresh_under_lease(claim_b, || async {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            }),
        );
        assert_eq!(
            ran.load(Ordering::SeqCst),
            1,
            "a cross-replica stale burst must collapse to one upstream refresh"
        );
        assert_eq!(
            [a.is_some(), b.is_some()]
                .iter()
                .filter(|ran| **ran)
                .count(),
            1,
            "exactly one replica runs the refresh, the other skips"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_under_lease_denial_parks_the_claim_before_rearming() {
        let shared = Arc::new(ScriptableSharedCache::new(true));
        shared.set_lease_grants(0);
        let cache = Arc::new(lease_facade(shared.clone()));
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let task = tokio::spawn({
            let cache = cache.clone();
            async move {
                cache
                    .refresh_under_lease(claim, || async { Ok::<_, &str>(()) })
                    .await
            }
        });
        // Mid-hold: the claim must still be parked, so a stale burst cannot
        // spawn a second shared-backend probe inside the window.
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(
            cache.try_claim_refresh("flight").is_none(),
            "the claim must stay held during the denial hold"
        );
        assert_eq!(task.await.expect("join"), None);
        assert!(
            cache.try_claim_refresh("flight").is_some(),
            "the claim re-arms once the hold elapses"
        );
        assert_eq!(
            shared.lease_acquires().len(),
            1,
            "one denied probe, not one per stale hit"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_under_lease_abandons_computes_that_outlive_the_lease_bound() {
        let shared = Arc::new(ScriptableSharedCache::new(true));
        let cache = lease_facade(shared.clone());
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let result = cache
            .refresh_under_lease(claim, || async {
                std::future::pending::<Result<(), &str>>().await
            })
            .await;
        assert!(
            result.is_none(),
            "a compute that outlives the lease bound must be abandoned, not              allowed to finish after a successor and overwrite its entry"
        );
        assert_eq!(
            shared.lease_releases().len(),
            1,
            "the lease is released even when the compute is abandoned"
        );
        assert!(
            cache.try_claim_refresh("flight").is_some(),
            "the claim re-arms after the abandoned refresh"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_under_lease_retries_a_failed_release_once() {
        let shared = Arc::new(ScriptableSharedCache::new(true));
        shared.fail_next_releases(1);
        let cache = lease_facade(shared.clone());
        let claim = cache.try_claim_refresh("flight").expect("claim");
        let result = cache
            .refresh_under_lease(claim, || async { Ok::<_, &str>(()) })
            .await;
        assert_eq!(result, Some(Ok(())));
        assert_eq!(
            shared.lease_releases().len(),
            2,
            "a release lost to a shared-store blip must be retried once so              the lease is not orphaned until TTL expiry"
        );
    }

    // -- facade -----------------------------------------------------------------------

    /// Deterministic backend: always returns the configured hit (if any) and
    /// records writes, so freshness paths are tested without sleeping.
    struct FixedAgeBackend {
        hit: std::sync::Mutex<Option<CacheHit>>,
        sets: AtomicUsize,
    }

    impl FixedAgeBackend {
        fn new(hit: Option<CacheHit>) -> Self {
            Self {
                hit: std::sync::Mutex::new(hit),
                sets: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl PackumentCacheBackend for FixedAgeBackend {
        async fn get(&self, _key: &str) -> Option<CacheHit> {
            self.hit.lock().unwrap().clone()
        }
        async fn set(
            &self,
            _key: &str,
            _prefix: &str,
            entry: CachedPackument,
            _expires_in: Option<Duration>,
        ) {
            self.sets.fetch_add(1, Ordering::SeqCst);
            *self.hit.lock().unwrap() = Some(CacheHit {
                entry,
                age: Duration::ZERO,
            });
        }
        async fn invalidate_prefix(&self, _prefix: &str) {
            *self.hit.lock().unwrap() = None;
        }
    }

    fn facade_with_age(age_secs: Option<u64>) -> NpmPackumentCache {
        let hit = age_secs.map(|secs| CacheHit {
            entry: entry(b"cached"),
            age: Duration::from_secs(secs),
        });
        NpmPackumentCache::new(
            Arc::new(FixedAgeBackend::new(hit)),
            Duration::from_secs(300),
        )
    }

    #[tokio::test]
    async fn lookup_classifies_fresh_and_stale() {
        assert_eq!(
            facade_with_age(Some(0)).lookup("k").await.unwrap().1,
            Freshness::Fresh
        );
        assert_eq!(
            facade_with_age(Some(400)).lookup("k").await.unwrap().1,
            Freshness::Stale
        );
        assert!(facade_with_age(None).lookup("k").await.is_none());
    }

    #[tokio::test]
    async fn lookup_gives_a_stale_computed_entry_a_short_fresh_window_7399() {
        let classify = |stale: bool, age: Duration| async move {
            let hit = CacheHit {
                entry: CachedPackument {
                    stale_since: stale
                        .then(|| chrono::DateTime::from_timestamp_millis(1_700_000_000_000))
                        .flatten(),
                    ..entry(b"cached")
                },
                age,
            };
            NpmPackumentCache::new(
                Arc::new(FixedAgeBackend::new(Some(hit))),
                Duration::from_secs(300),
            )
            .lookup("k")
            .await
            .unwrap()
            .1
        };
        let past_window = STALE_BUILT_FRESH_TTL + Duration::from_secs(1);
        assert_eq!(classify(true, Duration::ZERO).await, Freshness::Fresh);
        assert_eq!(classify(true, past_window).await, Freshness::Stale);
        assert_eq!(classify(false, past_window).await, Freshness::Fresh);
    }

    #[tokio::test]
    async fn refresh_claim_dedupes_and_releases_on_drop() {
        let cache = facade_with_age(None);
        let claim = cache.try_claim_refresh("flight").expect("first claim wins");
        assert!(
            cache.try_claim_refresh("flight").is_none(),
            "second claim for the same flight must lose"
        );
        assert!(
            cache.try_claim_refresh("other-flight").is_some(),
            "other flights are unaffected"
        );
        drop(claim);
        assert!(
            cache.try_claim_refresh("flight").is_some(),
            "dropping the claim releases the flight"
        );
    }

    #[tokio::test]
    async fn store_guarded_lands_when_no_invalidation_raced() {
        let backend = Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600)));
        let cache = NpmPackumentCache::new(backend, Duration::from_secs(300));
        let key = cache_key(REPO, "pkg", false, false, "http://localhost");

        let guard = cache.begin_store(REPO, "pkg");
        cache.store_guarded(&guard, &key, entry(b"fresh")).await;
        assert!(
            cache.lookup(&key).await.is_some(),
            "an unraced guarded store must land"
        );
    }

    #[tokio::test]
    async fn store_guarded_until_is_not_served_past_its_end_7400() {
        let backend = Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600)));
        let cache = NpmPackumentCache::new(backend, Duration::from_secs(300));
        let short = cache_key(REPO, "pkg", false, false, "http://localhost");
        let long = cache_key(REPO, "pkg", false, true, "http://localhost");

        let guard = cache.begin_store(REPO, "pkg");
        cache
            .store_guarded_until(
                &guard,
                &short,
                entry(b"{}"),
                Some(Duration::from_millis(50)),
            )
            .await;
        cache
            .store_guarded_until(&guard, &long, entry(b"{}"), Some(Duration::from_secs(7200)))
            .await;
        assert!(matches!(
            cache.lookup(&short).await,
            Some((_, Freshness::Fresh))
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            cache.lookup(&short).await.is_none(),
            "not even a stale answer past its end"
        );
        assert!(
            cache.lookup(&long).await.is_some(),
            "a later end than the stale window keeps the stale window"
        );
    }

    #[tokio::test]
    async fn invalidate_gated_drops_only_gated_entries_and_fails_guards_7400() {
        let backend = Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600)));
        let cache = NpmPackumentCache::new(backend, Duration::from_secs(300));
        let gate = gate_policy_digest(&["policy".to_string()]);
        let gated = |repo, package| {
            format!(
                "{}:{gate}",
                cache_key(repo, package, false, true, "http://a")
            )
        };
        let plain = cache_key(REPO, "pkg", false, true, "http://a");
        let (pkg_here, pkg_there, other) =
            (gated(REPO, "pkg"), gated(R, "pkg"), gated(REPO, "other"));
        for key in [&plain, &pkg_here, &pkg_there, &other] {
            cache.store(key, entry(b"{}")).await;
        }
        assert!(!is_gated_key(&plain, None), "gzip is not a gate segment");

        let guard = cache.begin_store(REPO, "unrelated");
        cache.invalidate_gated(Some("pkg")).await;
        assert!(cache.lookup(&pkg_here).await.is_none());
        assert!(
            cache.lookup(&pkg_there).await.is_none(),
            "in every repository"
        );
        assert!(cache.lookup(&other).await.is_some(), "another package");
        assert!(cache.lookup(&plain).await.is_some(), "an ungated entry");
        let late = cache_key(REPO, "unrelated", false, false, "http://a");
        cache.store_guarded(&guard, &late, entry(b"{}")).await;
        assert!(
            cache.lookup(&late).await.is_none(),
            "a compute started before may have missed the decision"
        );

        cache.invalidate_gated(None).await;
        assert!(cache.lookup(&other).await.is_none());
        assert!(cache.lookup(&plain).await.is_some());
    }

    #[tokio::test]
    async fn gate_release_reports_the_earliest_instant_inside_the_compute_7400() {
        let at = |secs| chrono::DateTime::from_timestamp(secs, 0);
        note_gate_release(at(1));
        let ((), first) = with_gate_release(async {
            note_gate_release(None);
            note_gate_release(at(300));
            futures::future::join_all([async { note_gate_release(at(200)) }]).await;
            note_gate_release(at(400));
        })
        .await;
        assert_eq!(first, at(200), "outside a compute a report goes nowhere");
        let ((), none) = with_gate_release(async {}).await;
        assert_eq!(none, None);
    }

    #[tokio::test]
    async fn store_guarded_skips_after_generation_map_cap_clear() {
        // A guard captured at the default generation must not survive the
        // cap-clear sweep: without the epoch bump, the swept map would
        // report generation 0 again and a pre-invalidation compute could
        // re-install exactly the data an invalidation dropped (routine once
        // the upstream feed drives invalidations at npm-churn rates).
        let backend = Arc::new(FixedAgeBackend::new(None));
        let cache = NpmPackumentCache::new(backend.clone(), Duration::from_secs(300));
        let guard = cache.begin_store(REPO, "pkg");
        cache.invalidate_package(REPO, "pkg").await;
        for i in 0..INVALIDATION_GENERATIONS_MAX {
            cache.invalidate_package(REPO, &format!("sweep-{i}")).await;
        }
        cache
            .store_guarded(&guard, "repo:pkg:full:identity:x", entry(b"stale"))
            .await;
        assert_eq!(
            backend.sets.load(Ordering::SeqCst),
            0,
            "a pre-invalidation guard must never store after the map was \
             swept at cap"
        );
    }

    #[tokio::test]
    async fn store_guarded_skips_after_racing_invalidation() {
        let backend = Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600)));
        let cache = NpmPackumentCache::new(backend, Duration::from_secs(300));
        let key = cache_key(REPO, "pkg", false, false, "http://localhost");

        // A compute captures its guard, then a publish invalidates the
        // package before the compute finishes: the store must be dropped so
        // pre-write data is never re-installed over the newer write.
        let guard = cache.begin_store(REPO, "pkg");
        cache.invalidate_package(REPO, "pkg").await;
        cache.store_guarded(&guard, &key, entry(b"pre-write")).await;
        assert!(
            cache.lookup(&key).await.is_none(),
            "a guarded store must be skipped after a racing invalidation"
        );

        // Other packages are unaffected: their generation did not change.
        let other_key = cache_key(REPO, "other", false, false, "http://localhost");
        let other_guard = cache.begin_store(REPO, "other");
        cache
            .store_guarded(&other_guard, &other_key, entry(b"ok"))
            .await;
        assert!(cache.lookup(&other_key).await.is_some());

        // A guard taken AFTER the invalidation stores normally again.
        let fresh_guard = cache.begin_store(REPO, "pkg");
        cache
            .store_guarded(&fresh_guard, &key, entry(b"post-write"))
            .await;
        assert_eq!(
            cache.lookup(&key).await.expect("post-write entry").0,
            entry(b"post-write")
        );
    }

    fn unavailable() -> &'static str {
        "timed out"
    }

    #[tokio::test]
    async fn serve_fresh_hit_never_computes() {
        let cache = facade_with_age(Some(1));
        let computed = AtomicUsize::new(0);
        let spawned = AtomicUsize::new(0);
        let served = cache
            .serve(
                "k",
                "serve-fresh-flight",
                || async {
                    computed.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, &str>(entry(b"computed"))
                },
                |_claim| {
                    spawned.fetch_add(1, Ordering::SeqCst);
                },
                unavailable,
            )
            .await
            .expect("serve");
        assert_eq!(served, entry(b"cached"));
        assert_eq!(computed.load(Ordering::SeqCst), 0);
        assert_eq!(spawned.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn serve_stale_hit_serves_immediately_and_claims_one_refresh() {
        let cache = facade_with_age(Some(400));
        let computed = AtomicUsize::new(0);
        let spawned = AtomicUsize::new(0);
        for _ in 0..3 {
            let served = cache
                .serve(
                    "k",
                    "serve-stale-flight",
                    || async {
                        computed.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, &str>(entry(b"computed"))
                    },
                    |claim| {
                        spawned.fetch_add(1, Ordering::SeqCst);
                        // Keep the claim alive across iterations, as a real
                        // in-flight refresh task would.
                        std::mem::forget(claim);
                    },
                    unavailable,
                )
                .await
                .expect("serve");
            assert_eq!(served, entry(b"cached"), "stale entries serve immediately");
        }
        assert_eq!(
            computed.load(Ordering::SeqCst),
            0,
            "stale never computes inline"
        );
        assert_eq!(
            spawned.load(Ordering::SeqCst),
            1,
            "a stale burst wins the refresh claim exactly once"
        );
    }

    #[tokio::test]
    async fn serve_miss_computes_inline() {
        let cache = facade_with_age(None);
        let computed = AtomicUsize::new(0);
        let served = cache
            .serve(
                "k",
                "serve-miss-flight",
                || async {
                    computed.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, &str>(entry(b"computed"))
                },
                |_claim| panic!("a miss must not spawn a background refresh"),
                unavailable,
            )
            .await
            .expect("serve");
        assert_eq!(served, entry(b"computed"));
        assert_eq!(computed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn serve_miss_propagates_compute_error() {
        let cache = facade_with_age(None);
        let result = cache
            .serve(
                "k",
                "serve-error-flight",
                || async { Err::<CachedPackument, _>("boom") },
                |_claim| {},
                unavailable,
            )
            .await;
        assert_eq!(result.unwrap_err(), "boom");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn serve_concurrent_misses_single_flight() {
        let backend = Arc::new(InProcessPackumentCache::new(Duration::from_secs(3600)));
        let cache = Arc::new(NpmPackumentCache::new(backend, Duration::from_secs(300)));
        let computed = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..16 {
            let cache = cache.clone();
            let computed = computed.clone();
            handles.push(tokio::spawn(async move {
                cache
                    .serve(
                        "concurrent-key",
                        "serve-concurrent-flight",
                        || async {
                            computed.fetch_add(1, Ordering::SeqCst);
                            // Hold the flight open long enough for the other
                            // tasks to join as followers.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let e = entry(b"computed-once");
                            cache.store("concurrent-key", e.clone()).await;
                            Ok::<_, String>(e)
                        },
                        |_claim| {},
                        || "timed out".to_string(),
                    )
                    .await
            }));
        }
        for handle in handles {
            let served = handle.await.expect("task").expect("serve");
            assert_eq!(served, entry(b"computed-once"));
        }
        assert_eq!(
            computed.load(Ordering::SeqCst),
            1,
            "concurrent misses for one key must fetch upstream exactly once"
        );
    }

    #[tokio::test]
    async fn serve_with_failing_shared_cache_still_caches_locally() {
        // Redis erroring on every call: the first request computes and the
        // second is a warm hit from the in-process layer — the request path
        // never observes the outage.
        let (_shared, layered_backend) = layered(false);
        let cache = NpmPackumentCache::new(Arc::new(layered_backend), Duration::from_secs(300));
        let computed = AtomicUsize::new(0);
        for _ in 0..2 {
            let served = cache
                .serve(
                    "outage-key",
                    "serve-outage-flight",
                    || async {
                        computed.fetch_add(1, Ordering::SeqCst);
                        let e = entry(b"computed");
                        cache.store("outage-key", e.clone()).await;
                        Ok::<_, String>(e)
                    },
                    |_claim| {},
                    || "timed out".to_string(),
                )
                .await
                .expect("serve must succeed during a shared-cache outage");
            assert_eq!(served, entry(b"computed"));
        }
        assert_eq!(
            computed.load(Ordering::SeqCst),
            1,
            "the second request must be served from the local fallback layer"
        );
    }

    // -- from_config ----------------------------------------------------------------------

    #[tokio::test]
    async fn from_config_respects_enable_flag() {
        let mut config = Config::test_config();
        config.npm_packument_cache_enabled = false;
        assert!(NpmPackumentCache::from_config(&config).is_none());

        config.npm_packument_cache_enabled = true;
        let cache = NpmPackumentCache::from_config(&config).expect("enabled by default");
        // No Redis URL configured: the in-process backend serves out of the
        // box — a store is immediately readable and classified fresh.
        cache.store("k", entry(b"{}")).await;
        assert_eq!(cache.lookup("k").await.unwrap().1, Freshness::Fresh);
    }

    #[test]
    fn from_config_invalid_redis_url_falls_back_in_process() {
        let mut config = Config::test_config();
        config.npm_packument_cache_redis_url = Some("definitely not a redis url".to_string());
        // Must not panic or return None: it degrades to the in-process backend.
        assert!(NpmPackumentCache::from_config(&config).is_some());
    }
}
