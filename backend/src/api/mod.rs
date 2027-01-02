//! API module - HTTP handlers and middleware.

pub mod authz;
pub mod download_response;
pub mod dto;
pub mod extractors;
pub mod handlers;
pub mod middleware;
pub mod openapi;
pub mod routes;
pub mod serve;
pub mod validation;

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod app_state_builder_tests;
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod route_inventory;

use crate::config::Config;
use crate::services::artifact_service::ArtifactService;
use crate::services::auth_service::AuthService;
use crate::services::dependency_track_service::DependencyTrackService;
use crate::services::event_bus::EventBus;
use crate::services::npm_attestation_cache::NpmAttestationCache;
use crate::services::npm_packument_cache::NpmPackumentCache;
use crate::services::opensearch_service::OpenSearchService;
use crate::services::permission_service::PermissionService;
use crate::services::plugin_registry::PluginRegistry;
use crate::services::proxy_service::ProxyService;
use crate::services::quality_check_service::QualityCheckService;
use crate::services::repository_service::RepositoryService;
use crate::services::rpm_repodata_cache::RpmRepodataCache;
use crate::services::scanner_service::ScannerService;
use crate::services::smtp_service::SmtpService;
use crate::services::wasm_plugin_service::WasmPluginService;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::storage::{StorageBackend, StorageLocation, StorageRegistry};
use bytes::Bytes;
use metrics_exporter_prometheus::PrometheusHandle;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{RwLock, Semaphore};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Repository info cache — shared between repo_visibility_middleware and
// format-handler resolvers to eliminate duplicate DB lookups per request.
// ---------------------------------------------------------------------------

/// How long a cached repository record is considered fresh.
/// Repository metadata (visibility, type, upstream URL) rarely changes, so
/// 60 seconds is a safe balance between performance and propagation speed.
pub const REPO_CACHE_TTL_SECS: u64 = 60;

/// Cached repository metadata populated by the repo-visibility middleware
/// and reused by format-handler resolvers to avoid a second DB round-trip.
///
/// The enforcement flags (`promotion_only`, `age_gate_*`, `curation_*`) ride
/// the same entry so a cache-built [`RepoInfo`](crate::api::handlers::proxy_helpers::RepoInfo)
/// is a faithful snapshot of the `repositories` row — a resolver that served
/// defaults instead would silently fail those gates open (#3778). Writes to
/// any of these columns fire the `ak_repository_changed_notify` trigger
/// (migration 239), which evicts the entry fleet-wide; the 60-second TTL is
/// the fallback bound.
#[derive(Clone, Debug)]
pub struct CachedRepo {
    pub id: Uuid,
    pub format: String,
    pub repo_type: String,
    pub upstream_url: Option<String>,
    pub storage_path: String,
    pub storage_backend: String,
    /// Baseline read audience. Carried instead of the deprecated `is_public`
    /// mirror so a cache hit and a cache miss reach the same decision, and so
    /// that narrowing a repository from `internal` to `private` is a real
    /// change to this field -- which is what the NOTIFY trigger keys off to
    /// evict this entry across instances (migration 245).
    pub visibility: crate::models::repository::RepositoryVisibility,
    /// The `index_upstream_url` config value (cargo-specific; `None` for
    /// other formats or when not configured).
    pub index_upstream_url: Option<String>,
    pub promotion_only: bool,
    pub age_gate_enabled: bool,
    pub age_gate_min_age_days: i32,
    /// Age-source mode wire value (migration 191).
    pub age_gate_mode: String,
    pub curation_enabled: bool,
    pub curation_default_action: String,
}

/// Thread-safe in-process cache for `CachedRepo` entries, keyed by repo key.
pub type RepoCache = Arc<RwLock<HashMap<String, (CachedRepo, Instant)>>>;

/// Thread-safe in-process *negative* cache for the repo-visibility middleware:
/// repo keys that resolved to no repository row, with the instant the lookup
/// ran. Same [`REPO_CACHE_TTL_SECS`] freshness window as [`RepoCache`].
///
/// Kept as a separate map rather than a tombstone variant inside `RepoCache`
/// because `RepoCache`'s value type is read by a dozen format-handler
/// resolvers; the misses are only ever consulted by the middleware.
///
/// #3750: without it, a repeated probe of an *existing* repository the caller
/// may not see answers from `RepoCache` (~40 µs) while a repeated probe of a
/// nonexistent key re-runs the `SELECT` every time (~350 µs) — a timing oracle
/// for repository existence on every native read surface.
pub type RepoMissCache = Arc<RwLock<HashMap<String, Instant>>>;

/// Hard cap on [`RepoMissCache`] entries after TTL eviction. Every probed key
/// an attacker invents would otherwise become a map entry, so the negative
/// cache — unlike the positive one, which is bounded by the number of
/// repositories that actually exist — is attacker-growable. Past the cap the
/// whole map is dropped: the next probe of each key pays one `SELECT` again,
/// which is exactly the pre-#3750 cost, so the failure mode of the bound is
/// the old behaviour rather than unbounded memory.
pub const REPO_MISS_CACHE_MAX_ENTRIES: usize = 10_000;

/// Drop `key` from both the positive and the negative repository caches.
///
/// Call this wherever a repository is created, renamed, reconfigured, or
/// deleted. The negative half matters for *creation*: a key someone probed
/// while it did not exist must not stay invisible for the rest of the TTL
/// once a repository is actually created under it (#3750).
pub async fn invalidate_repo_key(
    repo_cache: &RepoCache,
    repo_miss_cache: &RepoMissCache,
    key: &str,
) {
    REPO_CACHE_EPOCH.fetch_add(1, Ordering::SeqCst);
    repo_cache.write().await.remove(key);
    repo_miss_cache.write().await.remove(key);
}

/// Drop every entry of both repository caches: the cache-invalidation
/// listener may have missed a change.
pub async fn flush_repo_caches(repo_cache: &RepoCache, repo_miss_cache: &RepoMissCache) {
    REPO_CACHE_EPOCH.fetch_add(1, Ordering::SeqCst);
    repo_cache.write().await.clear();
    repo_miss_cache.write().await.clear();
}

/// Counts the invalidations of the repository caches. Moved before the entries
/// are removed, so a lookup that stores under a cache's lock either still sees
/// the old count and is removed after, or sees the new one and does not store.
static REPO_CACHE_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The epoch to note before reading a repository row for [`store_repo`] or
/// the negative cache.
pub fn repo_cache_epoch() -> u64 {
    REPO_CACHE_EPOCH.load(Ordering::SeqCst)
}

/// Cache `entry` under `key` and evict expired entries. A repository cache
/// invalidated since `epoch` was noted keeps nothing: the row may have been
/// read before the change, for example while the repository was still public.
pub async fn store_repo(repo_cache: &RepoCache, key: &str, entry: CachedRepo, epoch: u64) {
    let mut cache = repo_cache.write().await;
    cache.retain(|_, (_, at)| at.elapsed().as_secs() < REPO_CACHE_TTL_SECS);
    if repo_cache_epoch() == epoch {
        cache.insert(key.to_string(), (entry, Instant::now()));
    }
}

/// Thread-safe in-process cache for rendered cargo sparse-index entries.
/// Key: `"{repo_key}:{crate_name_lowercase}"`. Value: raw response bytes + insertion time.
pub type IndexCache = Arc<RwLock<HashMap<String, (Bytes, Instant)>>>;

/// Thread-safe in-process cache for signed APT Release artifacts
/// (`InRelease` and `Release.gpg`). Key: hex-encoded SHA-256 of
/// `(unsigned Release content || signing key fingerprint)`. Value: the
/// armored signed bytes.
///
/// OpenPGP signing of the Release file is CPU-bound (multi-millisecond per
/// hit on RSA-4096) and `apt update` requests both InRelease and Release.gpg
/// on every refresh. Caching by content hash means the signature is reused
/// across requests until the underlying Release content actually changes,
/// at which point the cache key naturally rotates. The `(repo_key,
/// distribution) -> set of cache keys` reverse index lets the revalidation
/// path purge stale entries when an upstream Release flip is detected
/// (mirroring the epoch-based lazy invalidation for #1147).
pub type SignedReleaseCache = Arc<RwLock<HashMap<String, SignedReleaseCacheEntry>>>;

/// A cached signed-Release payload together with the instant it was signed.
///
/// The timestamp exists because content-keyed invalidation alone is not enough
/// once signatures carry an expiration subpacket (#1327): a distribution whose
/// Release content never changes would otherwise keep serving the same
/// signature past its stated validity window. The eviction path compares
/// `inserted_at` against the signature expiry minus a safety margin, so the
/// cache stops serving an entry strictly before the signature inside it stops
/// verifying.
#[derive(Clone)]
pub struct SignedReleaseCacheEntry {
    /// The armored `InRelease` / `Release.gpg` bytes.
    pub bytes: Bytes,
    /// When the signature inside `bytes` was produced.
    pub inserted_at: chrono::DateTime<chrono::Utc>,
}

/// Reverse index from (repo_key, distribution) to the set of cache keys
/// installed under that scope. Lets the revalidation path drop just the
/// signed-Release entries that belong to the changed distribution without
/// scanning the entire cache.
pub type SignedReleaseCacheIndex = Arc<RwLock<HashMap<(String, String), Vec<String>>>>;

/// Soft cap on the signed-Release cache. Each distribution typically holds
/// at most two entries (InRelease + Release.gpg) per active fingerprint, so
/// 1024 is comfortably above the working-set size for a busy registry while
/// still bounding worst-case memory if the cache ever grows pathologically.
pub const SIGNED_RELEASE_CACHE_MAX_ENTRIES: usize = 1024;

/// Username of the built-in bootstrap admin account (#4634).
///
/// The first-run setup gate, `admin.password` and the SQL that provisions and
/// re-checks them all refer to this one account, so a pending password change
/// on any other admin must not arm, hold or re-arm the gate.
pub const BUILTIN_ADMIN_USERNAME: &str = "admin";

/// Application state shared across handlers
#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: PgPool,
    /// Shared auth service for request authentication/validation. Long-lived so
    /// API-token verification reuses the in-process token cache and singleflight
    /// coalescing (see #7248 / #6215). Registered for global token-cache flush.
    pub auth_service: Arc<AuthService>,
    /// The separate pool `/health` and `/readyz` read the database through
    /// (#4182), so a request pool saturated by a burst does not fail the
    /// probes of a replica that is busy, not broken. `None` (tests, or
    /// `DATABASE_PROBE_CONNECTIONS=0`): the probes use [`Self::db`]. Read it
    /// through [`Self::probe_db`].
    pub probe_pool: Option<PgPool>,
    pub storage: Arc<dyn StorageBackend>,
    pub storage_registry: Arc<StorageRegistry>,
    pub plugin_registry: Option<Arc<PluginRegistry>>,
    pub wasm_plugin_service: Option<Arc<WasmPluginService>>,
    pub scanner_service: Option<Arc<ScannerService>>,
    pub search_service: Option<Arc<OpenSearchService>>,
    pub dependency_track: Option<Arc<DependencyTrackService>>,
    pub quality_check_service: Option<Arc<QualityCheckService>>,
    pub permission_service: Arc<PermissionService>,
    pub proxy_service: Option<Arc<ProxyService>>,
    pub smtp_service: Option<Arc<SmtpService>>,
    pub metrics_handle: Option<Arc<PrometheusHandle>>,
    pub age_gate_service: Option<Arc<crate::services::age_gate_service::AgeGateService>>,
    /// When true, most API endpoints return 403 until the admin changes the default password.
    pub setup_required: Arc<AtomicBool>,
    pub event_bus: Arc<EventBus>,
    /// Short-lived in-process cache of repository metadata, shared between
    /// the repo-visibility middleware and format-handler resolvers.
    pub repo_cache: RepoCache,
    /// Short-lived in-process cache of repo keys that matched no repository
    /// row, so a repeated probe of a nonexistent key costs the same as a
    /// repeated probe of an existing one (#3750). Consulted only by the
    /// repo-visibility middleware; evicted alongside `repo_cache`.
    pub repo_miss_cache: RepoMissCache,
    /// In-process cache of rendered cargo sparse-index entries, keyed by
    /// `"{repo_key}:{crate_name_lowercase}"`. Eliminates storage I/O and
    /// SHA-256 re-verification on every warm index request.
    pub index_cache: IndexCache,
    /// Cache of computed npm packument responses with stale-while-revalidate
    /// (#2162): a warm hit skips the upstream metadata fetch, tarball-URL
    /// rewrite, abbreviation and serialize/compress work. `None` when
    /// disabled via `NPM_PACKUMENT_CACHE_ENABLED=false`. Invalidated on npm
    /// publish / dist-tag changes.
    pub npm_packument_cache: Option<Arc<NpmPackumentCache>>,
    /// Negative cache for proxied npm attestation answers (#3764): the
    /// `404`s `npm audit signatures` provokes on
    /// `/-/npm/v1/attestations/{pkg}@{ver}`, which were previously a fresh
    /// upstream round trip on every repeat. `None` when disabled via
    /// `NPM_ATTESTATION_NEGATIVE_CACHE_ENABLED=false` or a zero TTL. Needs no
    /// invalidation: npm forbids republishing a version, so entries are
    /// immutable facts that age out.
    pub npm_attestation_cache: Option<Arc<NpmAttestationCache>>,
    /// Live state of this replica's npm upstream change-feed consumer
    /// (#3069): written by the `FeedConsumer` (`main.rs` hands it this
    /// handle), read by `GET /api/v1/admin/npm/upstream-feed/status`.
    pub upstream_feed_status: Arc<crate::services::upstream_feed::FeedStatus>,
    /// In-process cache of signed APT `InRelease` / `Release.gpg` payloads,
    /// keyed by `SHA-256(unsigned Release || key fingerprint)`. Avoids
    /// re-signing on every `apt update` poll (#1236).
    pub signed_release_cache: SignedReleaseCache,
    /// Reverse index for `signed_release_cache` so the revalidation path
    /// can evict just the entries belonging to a specific
    /// `(repo_key, distribution)` when the underlying Release flips.
    pub signed_release_cache_index: SignedReleaseCacheIndex,
    /// Fingerprint-validated cache of rendered RPM repodata sets (#2521):
    /// warm `repomd.xml` / `primary.xml.gz` / `filelists.xml.gz` /
    /// `other.xml.gz` requests serve prebuilt bytes validated by one cheap
    /// aggregate query instead of refetching every artifact row and
    /// regenerating + recompressing the whole document set per request.
    pub rpm_repodata_cache: Arc<RpmRepodataCache>,
    /// Concurrency cap for bcrypt-bound auth work (login, password verify,
    /// API token verify). `None` when `auth_max_concurrency == 0`, in which
    /// case auth runs without a process-wide cap (legacy behaviour).
    ///
    /// See `config::auth_max_concurrency` for rationale: bcrypt-cost-12 is
    /// CPU-bound (~100-300 ms / verify), so without a fast-fail shed every
    /// extra concurrent login starves the blocking-thread pool and the rest
    /// of the API degrades along with it (#991, #1088).
    pub auth_semaphore: Option<Arc<Semaphore>>,
    /// Runtime guest-access setting (#867): env pin, else the
    /// `system_settings` row, else the default; cached with a short TTL,
    /// refreshed with the written value on write, closed when unreadable. Every consumer of "is anonymous access allowed"
    /// asks this instead of `config.guest_access_enabled`.
    pub guest_access_policy: Arc<crate::services::guest_access_policy::GuestAccessPolicy>,
    /// This replica's view of the monthly download transfer counter
    /// (`TRANSFER_QUOTA_BYTES`, see [`crate::services::quota`]).
    pub transfer_meter: Arc<crate::services::quota::TransferMeter>,
    /// Cancelled when the process shuts down. Work spawned from a request
    /// that outlives it (migration jobs) runs under a child of this token.
    pub shutdown_token: tokio_util::sync::CancellationToken,
}

/// The quota handles every `AppState` constructor installs: the process-wide
/// storage-quota settings, and this state's transfer meter.
fn build_quota_state(db: &PgPool, config: &Config) -> Arc<crate::services::quota::TransferMeter> {
    crate::services::quota::storage::install(&config.quotas);
    crate::services::quota::TransferMeter::new(db.clone(), &config.quotas)
}

/// Build an auth-concurrency semaphore from a config value, or `None` when
/// the operator has disabled the cap by setting `auth_max_concurrency = 0`.
fn build_auth_semaphore(max: usize) -> Option<Arc<Semaphore>> {
    if max == 0 {
        None
    } else {
        Some(Arc::new(Semaphore::new(max)))
    }
}

/// The runtime guest-access handle every `AppState` constructor installs
/// (#867): env pin and default from `config`, stored value from `db`.
fn build_guest_access_policy(
    db: &PgPool,
    config: &Config,
) -> Arc<crate::services::guest_access_policy::GuestAccessPolicy> {
    Arc::new(
        crate::services::guest_access_policy::GuestAccessPolicy::from_config(
            Some(db.clone()),
            config,
        ),
    )
}

impl AppState {
    pub fn new(
        config: Config,
        db: PgPool,
        storage: Arc<dyn StorageBackend>,
        storage_registry: Arc<StorageRegistry>,
    ) -> Self {
        let permission_service = Arc::new(PermissionService::new(db.clone()));
        let auth_semaphore = build_auth_semaphore(config.auth_max_concurrency);
        // Install the process-wide cap that `AuthService::verify_password` /
        // `hash_password` consult on every bcrypt-bound call. Idempotent —
        // the first AppState wins, which keeps multi-AppState test setups
        // deterministic.
        crate::services::auth_service::install_global_auth_semaphore(auth_semaphore.clone());
        if config.auth_max_concurrency == 0 {
            tracing::warn!(
                "AUTH_MAX_CONCURRENCY=0: bcrypt-bound auth runs without a process-wide cap. \
                 Under sustained load this can saturate the blocking-thread pool and starve \
                 the API (#991, #1088). Production deployments should leave this unset."
            );
        }
        let auth_service = Arc::new(AuthService::new(db.clone(), Arc::new(config.clone())));
        // Register for global token-cache flush on user deactivation/admin
        // invalidation (#931, #7248): every long-lived auth consumer must share
        // this cache so raw API token verification is cached and coalesced.
        auth_service.register_for_global_flush();
        let npm_packument_cache = NpmPackumentCache::from_config(&config);
        let npm_attestation_cache = NpmAttestationCache::from_config(&config);
        let guest_access_policy = build_guest_access_policy(&db, &config);
        let transfer_meter = build_quota_state(&db, &config);
        Self {
            config,
            db,
            auth_service,
            probe_pool: None,
            storage,
            storage_registry,
            plugin_registry: None,
            wasm_plugin_service: None,
            scanner_service: None,
            quality_check_service: None,
            search_service: None,
            dependency_track: None,
            permission_service,
            proxy_service: None,
            age_gate_service: None,
            smtp_service: None,
            metrics_handle: None,
            setup_required: Arc::new(AtomicBool::new(false)),
            event_bus: Arc::new(EventBus::new(1024)),
            repo_cache: Arc::new(RwLock::new(HashMap::new())),
            repo_miss_cache: Arc::new(RwLock::new(HashMap::new())),
            index_cache: Arc::new(RwLock::new(HashMap::new())),
            npm_packument_cache,
            npm_attestation_cache,
            upstream_feed_status: Arc::default(),
            signed_release_cache: Arc::new(RwLock::new(HashMap::new())),
            signed_release_cache_index: Arc::new(RwLock::new(HashMap::new())),
            rpm_repodata_cache: Arc::new(RpmRepodataCache::new()),
            auth_semaphore,
            guest_access_policy,
            transfer_meter,
            shutdown_token: tokio_util::sync::CancellationToken::new(),
        }
    }

    /// Create state with WASM plugin support: [`Self::new`] plus the plugin
    /// registry and runtime. There is one builder (#6740), so a component
    /// added to `new` cannot be missing or built differently on the plugin
    /// path, which is the one production uses when plugins are enabled.
    pub fn with_wasm_plugins(
        config: Config,
        db: PgPool,
        storage: Arc<dyn StorageBackend>,
        storage_registry: Arc<StorageRegistry>,
        plugin_registry: Arc<PluginRegistry>,
        wasm_plugin_service: Arc<WasmPluginService>,
    ) -> Self {
        let mut state = Self::new(config, db, storage, storage_registry);
        state.plugin_registry = Some(plugin_registry);
        state.wasm_plugin_service = Some(wasm_plugin_service);
        state
    }

    /// The pool health and readiness probes query: the dedicated probe pool
    /// when there is one, else the request pool.
    pub fn probe_db(&self) -> &PgPool {
        self.probe_pool.as_ref().unwrap_or(&self.db)
    }

    /// Return whether initial setup (the forced admin password change) is
    /// still required, re-checking the database when the process-local flag
    /// says it is.
    ///
    /// `setup_required` is per-process state: it is seeded from the DB once
    /// at startup and cleared by the change-password handler — but only on
    /// the replica that served that request. In a multi-replica deployment
    /// every OTHER replica kept blocking the API (and reporting setup mode)
    /// until it was restarted (#2492). This method makes the DB row the
    /// authority: while the local flag is still `true`, ask it
    /// ([`Self::setup_pending_in_db`]) and latch the flag to `false` once it
    /// confirms setup completed, so after that no further queries are issued.
    /// At runtime the flag flips back to `true` only when an admin that never
    /// finished setup is reactivated (#3723).
    ///
    /// Fails closed: if the DB cannot be reached the setup lock is kept.
    pub async fn setup_still_required(&self) -> bool {
        if !self
            .setup_required
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return false;
        }
        match self.setup_pending_in_db().await {
            Ok(true) => true,
            Ok(false) => {
                self.setup_required
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                tracing::info!(
                    "Setup completed (admin password was changed, possibly on another replica). \
                     API unlocked without restart."
                );
                false
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Could not re-check setup state in the database; keeping the setup lock"
                );
                true
            }
        }
    }

    /// Whether initial setup is pending according to the database: the
    /// built-in `admin` still has to replace the password it was provisioned
    /// with. `provision_admin_user` arms the gate at boot on the same terms.
    ///
    /// `must_change_password` alone is an ordinary pending change (an admin
    /// reset, a forced change, an expired password), and so is one on any other
    /// admin (#4634): it is enforced at that account's own login, by the
    /// per-user 428 in the auth middleware, and must not lock anyone else out
    /// (#7430).
    ///
    /// Only an **active** admin counts (#3723): local login filters on
    /// `is_active`, so a deactivated built-in admin can never complete the
    /// change-password flow, and gating on it would lock the instance with
    /// no in-band way out.
    pub(crate) async fn setup_pending_in_db(&self) -> sqlx::Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users \
             WHERE username = 'admin' AND is_admin = true AND external_id IS NULL \
               AND must_change_password = true AND setup_pending = true AND is_active = true)",
        )
        .fetch_one(&self.db)
        .await
    }

    /// Get the storage backend for a given repository.
    ///
    /// Delegates to the `StorageRegistry` which handles filesystem backends
    /// (creating a per-repo directory instance) and cloud backends (returning
    /// the shared instance).
    pub fn storage_for_repo(
        &self,
        location: &StorageLocation,
    ) -> crate::error::Result<Arc<dyn StorageBackend>> {
        self.storage_registry.backend_for(location)
    }

    /// Convenience for handlers that return `Result<..., Response>`.
    /// Resolves storage and maps errors to a 500 plain-text response, except a
    /// backend skipped at startup, which keeps its 503 (#4530).
    #[allow(clippy::result_large_err)]
    pub fn storage_for_repo_or_500(
        &self,
        location: &StorageLocation,
    ) -> Result<Arc<dyn StorageBackend>, Response> {
        self.storage_for_repo(location).map_err(|e| {
            tracing::error!("Storage backend resolution failed: {}", e);
            // A backend skipped at startup is a 503 naming it (#4530), not a
            // bare 500.
            if matches!(e, crate::error::AppError::ServiceUnavailable(_)) {
                return e.into_response();
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Storage operation failed",
            )
                .into_response()
        })
    }

    /// Set the scanner service for security scanning.
    pub fn set_scanner_service(&mut self, scanner_service: Arc<ScannerService>) {
        scanner_service.set_scan_queue_enabled(self.config.scan_queue_enabled);
        self.scanner_service = Some(scanner_service);
    }

    /// Set the quality check service for health scoring and quality gates.
    pub fn set_quality_check_service(&mut self, qc_service: Arc<QualityCheckService>) {
        self.quality_check_service = Some(qc_service);
    }

    /// Set the OpenSearch service for search indexing.
    pub fn set_search_service(&mut self, search_service: Arc<OpenSearchService>) {
        self.search_service = Some(search_service);
    }

    /// Set the Dependency-Track service for security analysis.
    pub fn set_dependency_track(&mut self, dt: Arc<DependencyTrackService>) {
        self.dependency_track = Some(dt);
    }

    /// Set the proxy service for remote repository proxying.
    pub fn set_proxy_service(&mut self, proxy_service: Arc<ProxyService>) {
        self.proxy_service = Some(proxy_service);
    }

    /// Set the age-gate service for proxy registry quality gates. Its review
    /// decisions invalidate this state's computed npm packuments (#7400).
    pub fn set_age_gate_service(
        &mut self,
        age_gate_service: Arc<crate::services::age_gate_service::AgeGateService>,
    ) {
        if let Some(cache) = &self.npm_packument_cache {
            age_gate_service.attach_npm_packument_cache(cache.clone());
        }
        self.age_gate_service = Some(age_gate_service);
    }

    /// Set the SMTP service for email delivery.
    pub fn set_smtp_service(&mut self, smtp_service: Arc<SmtpService>) {
        self.smtp_service = Some(smtp_service);
    }

    /// Set the Prometheus metrics handle for rendering /metrics output.
    pub fn set_metrics_handle(&mut self, handle: PrometheusHandle) {
        self.metrics_handle = Some(Arc::new(handle));
    }

    /// Create an ArtifactService with the shared search and scanner services.
    pub fn create_artifact_service(&self, storage: Arc<dyn StorageBackend>) -> ArtifactService {
        let mut svc =
            ArtifactService::new_with_search(self.db.clone(), storage, self.search_service.clone());
        if let Some(ref scanner) = self.scanner_service {
            svc.set_scanner_service(scanner.clone());
        }
        if let Some(ref qc) = self.quality_check_service {
            svc.set_quality_check_service(qc.clone());
        }
        // #3411: the artifact lifecycle publishes `artifact.uploaded` /
        // `artifact.deleted` onto the shared bus, which is what gives the
        // long-mapped-but-never-emitted artifact webhooks (and the matching
        // email subscriptions) a producer.
        svc.set_event_bus(self.event_bus.clone());
        svc
    }

    /// Create a RepositoryService with the shared search service.
    pub fn create_repository_service(&self) -> RepositoryService {
        RepositoryService::new_with_search(self.db.clone(), self.search_service.clone())
    }

    /// Try to claim a slot for a bcrypt-bound auth operation.
    ///
    /// **Deprecated as a per-handler call site**: handlers should NOT acquire
    /// this manually. The cap is now enforced inside
    /// [`crate::services::auth_service::AuthService::verify_password`] and
    /// `hash_password`, so every bcrypt entry point (login, validate_api_token,
    /// basic-auth fallback, SSO post-auth, password change) shares the same
    /// shed boundary. Holding a permit in the handler and another inside
    /// `verify_password` would double-count slots and cause spurious 503s.
    ///
    /// Kept as a thin wrapper for diagnostics / external observers that want
    /// to probe the same `auth_semaphore` used internally.
    pub fn try_acquire_auth_permit(
        &self,
    ) -> crate::error::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        match self.auth_semaphore.as_ref() {
            None => Ok(None),
            Some(sem) => match sem.clone().try_acquire_owned() {
                Ok(permit) => Ok(Some(permit)),
                Err(_) => Err(crate::error::AppError::ServiceUnavailable(
                    "Authentication service is at capacity, retry shortly".to_string(),
                )),
            },
        }
    }
}

pub type SharedState = Arc<AppState>;

/// Query parameter names whose value is a credential and must never reach a
/// log line, compared case-insensitively after percent-decoding the key.
///
/// - `token`, `key`, `api_key`, `password`, `secret`: the original set (#544).
/// - `ticket`: the single-use download ticket (`?ticket=`) the auth
///   middleware accepts in place of a header (#4675).
/// - `access_token`, `refresh_token`, `id_token`, `client_secret`, `code`:
///   OAuth2 / OCI `/v2/token` style credentials and the OIDC authorization
///   code on the SSO callback, should a client put them in the URL (#4675).
/// - `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`,
///   `x-goog-signature`, `x-goog-credential`, `signature`, `sig`:
///   presigned-URL signatures and session tokens (S3, GCS, CloudFront,
///   Azure SAS) (#4675).
const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "token",
    "key",
    "api_key",
    "password",
    "secret",
    "ticket",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "code",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-credential",
    "signature",
    "sig",
];

/// Whether a raw (possibly percent-encoded) query key names a credential.
/// The key is decoded first so `%74icket=` or `access%5Ftoken=` is caught
/// the same as the plain spelling.
fn is_sensitive_query_key(raw_key: &str) -> bool {
    let decoded = urlencoding::decode(&raw_key.replace('+', " "))
        .map(|k| k.into_owned())
        .unwrap_or_else(|_| raw_key.to_string());
    let k = decoded.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_PARAMS.contains(&k.as_str())
}

/// Redact credentials from a request path and query string for safe logging.
///
/// Query parameters named in [`SENSITIVE_QUERY_PARAMS`] (case-insensitive,
/// percent-decoded) have their values replaced with `[REDACTED]` (#544,
/// #4675). This is what the `http_request` span records as `uri`.
///
/// The path is passed through [`redact_token_path_segment`], which hides the
/// bearer token the two conda token-channel layouts carry in the path itself.
pub fn redact_sensitive_params(path: &str, query: Option<&str>) -> String {
    let path = redact_token_path_segment(path);
    match query {
        Some(q) => {
            let redacted: String = q
                .split('&')
                .map(|pair| {
                    if let Some((key, _)) = pair.split_once('=') {
                        if is_sensitive_query_key(key) {
                            return format!("{}=[REDACTED]", key);
                        }
                    }
                    pair.to_string()
                })
                .collect::<Vec<_>>()
                .join("&");
            format!("{}?{}", path, redacted)
        }
        None => path.into_owned(),
    }
}

/// Replace the token segment of a conda token-channel path with `[REDACTED]`.
///
/// Two layouts put a bearer token in the path rather than a header:
///
/// - `/conda/t/<TOKEN>/<repo_key>/...` (conda's `.condarc` token channel)
/// - `/t/<TOKEN>/conda/<repo_key>/...` (rattler / pixi `--conda-token`)
///
/// Only a path that STARTS with one of those prefixes is touched; a `/t/`
/// deeper in the path (a repository or package path that happens to contain
/// one) is left alone. Leading slashes are skipped the same way
/// `extract_conda_url_token` skips them, so `//conda/t/<TOKEN>/...` is
/// redacted too. Under `/conda/t/` the segment is only treated as a token when
/// more path follows it, so `/conda/t/channeldata.json` (a repository whose
/// key is literally `t`) stays readable, matching what the auth middleware
/// accepts as a credential. Everything around the token is kept verbatim.
pub fn redact_token_path_segment(path: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;

    let trimmed = path.trim_start_matches('/');
    let lead = &path[..path.len() - trimmed.len()];
    let (prefix, rest) = if let Some(rest) = trimmed.strip_prefix("t/") {
        ("t/", rest)
    } else if let Some(rest) = trimmed.strip_prefix("agentplugins/t/") {
        // #5251: as for conda, the segment is a token whenever anything
        // follows it (`/agentplugins/t/<TOKEN>/plugins` and `.../plugins/`
        // included); `/agentplugins/t/<doc>` is a route of a repository `t`.
        if !rest.contains('/') {
            return Cow::Borrowed(path);
        }
        ("agentplugins/t/", rest)
    } else if let Some(rest) = trimmed.strip_prefix("conda/t/") {
        // A token channel needs a path after the token; without one the
        // segment is a route under a repository named `t`.
        if !rest.contains('/') {
            return Cow::Borrowed(path);
        }
        ("conda/t/", rest)
    } else {
        return Cow::Borrowed(path);
    };
    let (token, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if token.is_empty() {
        return Cow::Borrowed(path);
    }
    Cow::Owned(format!("{lead}{prefix}[REDACTED]{tail}"))
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn make_cached_repo() -> CachedRepo {
        CachedRepo {
            id: Uuid::nil(),
            format: "cargo".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: None,
            storage_path: "/data/repos/my-repo".to_string(),
            storage_backend: "filesystem".to_string(),
            visibility: crate::models::repository::RepositoryVisibility::Public,
            index_upstream_url: None,
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        }
    }

    #[test]
    fn test_cached_repo_clone() {
        let original = make_cached_repo();
        let cloned = original.clone();
        assert_eq!(cloned.id, original.id);
        assert_eq!(cloned.format, original.format);
        assert_eq!(
            cloned.visibility.allows_anonymous_read(),
            original.visibility.allows_anonymous_read()
        );
        assert_eq!(cloned.storage_path, original.storage_path);
    }

    #[test]
    fn test_cached_repo_debug() {
        let repo = make_cached_repo();
        let debug = format!("{:?}", repo);
        assert!(debug.contains("cargo"));
        assert!(debug.contains("hosted"));
    }

    #[test]
    fn test_cached_repo_with_upstream() {
        let repo = CachedRepo {
            upstream_url: Some("https://crates.io".to_string()),
            index_upstream_url: Some("https://index.crates.io".to_string()),
            ..make_cached_repo()
        };
        assert_eq!(repo.upstream_url.as_deref(), Some("https://crates.io"));
        assert_eq!(
            repo.index_upstream_url.as_deref(),
            Some("https://index.crates.io")
        );
    }

    #[test]
    fn test_repo_cache_ttl_constant() {
        assert_eq!(REPO_CACHE_TTL_SECS, 60);
    }

    #[tokio::test]
    async fn test_repo_cache_insert_and_lookup() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let repo = make_cached_repo();
        cache
            .write()
            .await
            .insert("my-repo".to_string(), (repo.clone(), Instant::now()));

        let guard = cache.read().await;
        let (entry, at) = guard.get("my-repo").unwrap();
        assert_eq!(entry.id, repo.id);
        assert!(at.elapsed().as_secs() < REPO_CACHE_TTL_SECS);
    }

    #[tokio::test]
    async fn test_repo_cache_eviction_on_write() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let repo = make_cached_repo();

        // Insert an entry with a backdated timestamp (simulate expiry).
        let expired_at = Instant::now() - std::time::Duration::from_secs(REPO_CACHE_TTL_SECS + 1);
        cache
            .write()
            .await
            .insert("stale".to_string(), (repo.clone(), expired_at));

        // Insert a fresh entry and run eviction.
        {
            let mut w = cache.write().await;
            w.retain(|_, (_, at)| at.elapsed().as_secs() < REPO_CACHE_TTL_SECS);
            w.insert("fresh".to_string(), (repo, Instant::now()));
        }

        let guard = cache.read().await;
        assert!(
            guard.get("stale").is_none(),
            "stale entry should be evicted"
        );
        assert!(guard.get("fresh").is_some(), "fresh entry should remain");
    }

    #[tokio::test]
    async fn test_repo_cache_miss_returns_none() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let guard = cache.read().await;
        assert!(guard.get("nonexistent").is_none());
    }

    #[tokio::test]
    async fn test_index_cache_type_construction() {
        let cache: IndexCache = Arc::new(RwLock::new(HashMap::new()));
        assert!(cache.read().await.is_empty());
    }

    #[test]
    fn test_cached_repo_private_visibility() {
        let repo = CachedRepo {
            visibility: crate::models::repository::RepositoryVisibility::Private,
            ..make_cached_repo()
        };
        assert!(!repo.visibility.allows_anonymous_read());
    }

    #[tokio::test]
    async fn test_repo_cache_invalidation_by_key_removal() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let repo = make_cached_repo();
        cache
            .write()
            .await
            .insert("my-remote".to_string(), (repo, Instant::now()));
        assert!(cache.read().await.contains_key("my-remote"));

        // Simulate cache invalidation on repo update: remove the key.
        cache.write().await.remove("my-remote");
        assert!(
            !cache.read().await.contains_key("my-remote"),
            "entry should be removed after invalidation"
        );
    }

    #[tokio::test]
    async fn test_repo_cache_invalidation_preserves_other_entries() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let repo = make_cached_repo();
        cache
            .write()
            .await
            .insert("repo-a".to_string(), (repo.clone(), Instant::now()));
        cache
            .write()
            .await
            .insert("repo-b".to_string(), (repo, Instant::now()));

        // Invalidate only repo-a.
        cache.write().await.remove("repo-a");
        assert!(!cache.read().await.contains_key("repo-a"));
        assert!(
            cache.read().await.contains_key("repo-b"),
            "other entries should remain after targeted invalidation"
        );
    }

    #[tokio::test]
    async fn test_repo_cache_visibility_toggle() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let private_repo = CachedRepo {
            visibility: crate::models::repository::RepositoryVisibility::Private,
            ..make_cached_repo()
        };
        cache
            .write()
            .await
            .insert("my-cache".to_string(), (private_repo, Instant::now()));

        // Verify it's private.
        {
            let guard = cache.read().await;
            let (entry, _) = guard.get("my-cache").unwrap();
            assert!(!entry.visibility.allows_anonymous_read());
        }

        // Simulate update: remove old entry, insert updated one.
        cache.write().await.remove("my-cache");
        let public_repo = CachedRepo {
            visibility: crate::models::repository::RepositoryVisibility::Public,
            ..make_cached_repo()
        };
        cache
            .write()
            .await
            .insert("my-cache".to_string(), (public_repo, Instant::now()));

        // Verify the change is visible immediately.
        {
            let guard = cache.read().await;
            let (entry, _) = guard.get("my-cache").unwrap();
            assert!(
                entry.visibility.allows_anonymous_read(),
                "cache should reflect the updated visibility immediately"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Concurrent access exercise (ak-2q98): with tokio::sync::RwLock the
    // cache supports concurrent reads/writes from many tasks without
    // blocking the runtime, regardless of which order they arrive in.
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_repo_cache_concurrent_access() {
        let cache: RepoCache = Arc::new(RwLock::new(HashMap::new()));
        let mut handles = Vec::new();
        for i in 0..32 {
            let c = cache.clone();
            handles.push(tokio::spawn(async move {
                let key = format!("repo-{}", i % 8);
                let repo = CachedRepo {
                    id: Uuid::new_v4(),
                    format: "cargo".to_string(),
                    repo_type: "hosted".to_string(),
                    upstream_url: None,
                    storage_path: format!("/data/{}", key),
                    storage_backend: "filesystem".to_string(),
                    visibility: if i % 2 == 0 {
                        crate::models::repository::RepositoryVisibility::Public
                    } else {
                        crate::models::repository::RepositoryVisibility::Private
                    },
                    index_upstream_url: None,
                    promotion_only: false,
                    age_gate_enabled: false,
                    age_gate_min_age_days: 7,
                    age_gate_mode: "upstream_publish_time".to_string(),
                    curation_enabled: false,
                    curation_default_action: "allow".to_string(),
                };
                c.write().await.insert(key.clone(), (repo, Instant::now()));
                // Hold a read guard briefly to interleave readers + writers.
                let read = c.read().await;
                assert!(read.contains_key(&key));
            }));
        }
        for h in handles {
            h.await.expect("task panicked");
        }
        let guard = cache.read().await;
        // 8 distinct keys after 32 inserts.
        assert_eq!(guard.len(), 8);
    }

    // -- redact_sensitive_params --

    #[test]
    fn test_redact_no_query_string() {
        let result = redact_sensitive_params("/api/v1/artifacts", None);
        assert_eq!(result, "/api/v1/artifacts");
    }

    #[test]
    fn test_redact_normal_params_unchanged() {
        let result = redact_sensitive_params("/api/v1/search", Some("q=nginx&page=1"));
        assert_eq!(result, "/api/v1/search?q=nginx&page=1");
    }

    #[test]
    fn test_redact_token_param() {
        let result = redact_sensitive_params("/api/v1/download", Some("token=abc123&file=lib.tar"));
        assert_eq!(result, "/api/v1/download?token=[REDACTED]&file=lib.tar");
    }

    #[test]
    fn test_redact_api_key_param() {
        let result = redact_sensitive_params("/hook", Some("api_key=secret_val&event=push"));
        assert_eq!(result, "/hook?api_key=[REDACTED]&event=push");
    }

    #[test]
    fn test_redact_password_param() {
        let result = redact_sensitive_params("/login", Some("user=admin&password=hunter2"));
        assert_eq!(result, "/login?user=admin&password=[REDACTED]");
    }

    #[test]
    fn test_redact_secret_param() {
        let result = redact_sensitive_params("/webhook", Some("secret=s3cr3t&id=42"));
        assert_eq!(result, "/webhook?secret=[REDACTED]&id=42");
    }

    #[test]
    fn test_redact_key_param() {
        let result = redact_sensitive_params("/auth", Some("key=mykey"));
        assert_eq!(result, "/auth?key=[REDACTED]");
    }

    #[test]
    fn test_redact_mixed_case_param() {
        // The lowercase comparison should catch "Token" and "API_KEY"
        let result = redact_sensitive_params("/api", Some("Token=x&API_KEY=y&name=z"));
        assert_eq!(result, "/api?Token=[REDACTED]&API_KEY=[REDACTED]&name=z");
    }

    #[test]
    fn test_redact_multiple_sensitive_params() {
        let result =
            redact_sensitive_params("/endpoint", Some("token=a&password=b&secret=c&key=d"));
        assert_eq!(
            result,
            "/endpoint?token=[REDACTED]&password=[REDACTED]&secret=[REDACTED]&key=[REDACTED]"
        );
    }

    #[test]
    fn test_redact_download_ticket_param() {
        // #4675: the single-use download ticket must not reach the log plane.
        let result = redact_sensitive_params(
            "/api/v1/repositories/r/download/pkg.tgz",
            Some("ticket=0123456789abcdef0123456789abcdef"),
        );
        assert_eq!(
            result,
            "/api/v1/repositories/r/download/pkg.tgz?ticket=[REDACTED]"
        );
        let result = redact_sensitive_params(
            "/terraform/v1/providers/x/y/1.0.0/download/linux/amd64",
            Some("foo=1&TICKET=abc&bar=2"),
        );
        assert_eq!(
            result,
            "/terraform/v1/providers/x/y/1.0.0/download/linux/amd64?foo=1&TICKET=[REDACTED]&bar=2"
        );
    }

    #[test]
    fn test_redact_percent_encoded_ticket_key() {
        let result = redact_sensitive_params("/d", Some("%74icket=abc&x=1"));
        assert_eq!(result, "/d?%74icket=[REDACTED]&x=1");
    }

    #[test]
    fn test_redact_oauth_token_query_params() {
        // OCI `/v2/token` and OAuth2-style credentials carried in the URL.
        let result = redact_sensitive_params(
            "/v2/token",
            Some(
                "service=artifact-keeper&scope=repository:a/b:pull&account=bob\
                 &refresh_token=rt&access_token=at&id_token=it&client_secret=cs",
            ),
        );
        assert_eq!(
            result,
            "/v2/token?service=artifact-keeper&scope=repository:a/b:pull&account=bob\
             &refresh_token=[REDACTED]&access_token=[REDACTED]&id_token=[REDACTED]\
             &client_secret=[REDACTED]"
        );
    }

    #[test]
    fn test_redact_oidc_callback_code() {
        let result = redact_sensitive_params(
            "/api/v1/auth/sso/oidc/abc/callback",
            Some("code=authcode123&state=s1"),
        );
        assert_eq!(
            result,
            "/api/v1/auth/sso/oidc/abc/callback?code=[REDACTED]&state=s1"
        );
    }

    #[test]
    fn test_redact_presigned_style_params() {
        let result = redact_sensitive_params(
            "/blob",
            Some(
                "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20260101\
                 &X-Amz-Signature=deadbeef&X-Amz-Security-Token=st&sig=azsig\
                 &Signature=cfsig&X-Goog-Signature=gsig&Expires=1",
            ),
        );
        assert_eq!(
            result,
            "/blob?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=[REDACTED]\
             &X-Amz-Signature=[REDACTED]&X-Amz-Security-Token=[REDACTED]&sig=[REDACTED]\
             &Signature=[REDACTED]&X-Goog-Signature=[REDACTED]&Expires=1"
        );
    }

    #[test]
    fn test_redact_uri_without_secrets_unchanged() {
        let q = "q=ticket&page=2&sort=name&tickets=3&codec=h264&signed=true&key_id=k";
        assert_eq!(
            redact_sensitive_params("/api/v1/search", Some(q)),
            format!("/api/v1/search?{q}")
        );
        assert_eq!(
            redact_sensitive_params("/api/v1/repositories/r/download/ticket", None),
            "/api/v1/repositories/r/download/ticket"
        );
        // A bare key with no value has nothing to hide.
        assert_eq!(redact_sensitive_params("/d", Some("ticket")), "/d?ticket");
    }

    #[test]
    fn test_redact_conda_token_channel_path() {
        let result =
            redact_sensitive_params("/conda/t/ak_secret123/my-repo/noarch/repodata.json", None);
        assert_eq!(result, "/conda/t/[REDACTED]/my-repo/noarch/repodata.json");
    }

    #[test]
    fn test_redact_rattler_token_path() {
        let result = redact_sensitive_params(
            "/t/ak_secret123/conda/my-repo/linux-64/pkg-1.0-0.conda",
            None,
        );
        assert_eq!(
            result,
            "/t/[REDACTED]/conda/my-repo/linux-64/pkg-1.0-0.conda"
        );
    }

    #[test]
    fn test_redact_token_path_with_sensitive_query() {
        let result = redact_sensitive_params(
            "/t/ak_secret123/conda/my-repo/noarch/repodata.json",
            Some("token=abc&x=1"),
        );
        assert_eq!(
            result,
            "/t/[REDACTED]/conda/my-repo/noarch/repodata.json?token=[REDACTED]&x=1"
        );
    }

    #[test]
    fn test_redact_token_path_extra_leading_slashes() {
        let result = redact_sensitive_params(
            "/agentplugins/t/ak_secret123/plugins/claude-marketplace.json",
            None,
        );
        assert_eq!(
            result,
            "/agentplugins/t/[REDACTED]/plugins/claude-marketplace.json"
        );
        let result = redact_sensitive_params("/agentplugins/t/marketplace.json", None);
        assert_eq!(result, "/agentplugins/t/marketplace.json");
        for (raw, redacted) in [
            (
                "/agentplugins/t/ak_secret123/plugins",
                "/agentplugins/t/[REDACTED]/plugins",
            ),
            (
                "/agentplugins/t/ak_secret123/plugins/",
                "/agentplugins/t/[REDACTED]/plugins/",
            ),
            (
                "/agentplugins/t/ak_secret123/",
                "/agentplugins/t/[REDACTED]/",
            ),
        ] {
            assert_eq!(redact_sensitive_params(raw, None), redacted, "{raw}");
        }
        let result = redact_sensitive_params("//conda/t/ak_secret123/my-repo/", None);
        assert_eq!(result, "//conda/t/[REDACTED]/my-repo/");
    }

    #[test]
    fn test_redact_token_path_nested_t_untouched() {
        for path in [
            "/conda/my-repo/t/noarch/repodata.json",
            "/npm/some-repo/t/x",
            "/api/v1/repositories/t/artifacts",
            "/maven/repo/org/t/1.0/t-1.0.jar",
        ] {
            assert_eq!(redact_sensitive_params(path, None), path);
        }
    }

    #[test]
    fn test_redact_token_path_repo_named_t_untouched() {
        // `/conda/t/<doc>` with nothing after is the plain route for a
        // repository whose key is `t`, not a token channel.
        for path in ["/conda/t/channeldata.json", "/conda/t/upload", "/conda/t"] {
            assert_eq!(redact_sensitive_params(path, None), path);
        }
    }

    #[test]
    fn test_redact_token_path_empty_token_untouched() {
        assert_eq!(redact_sensitive_params("/t//conda/x", None), "/t//conda/x");
        assert_eq!(redact_sensitive_params("/t/", None), "/t/");
    }

    // -----------------------------------------------------------------------
    // Auth-concurrency semaphore (perf bundle #991/#1088)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_auth_semaphore_zero_disables_cap() {
        assert!(build_auth_semaphore(0).is_none());
    }

    #[test]
    fn test_build_auth_semaphore_positive_returns_some() {
        let sem = build_auth_semaphore(4).expect("expected a semaphore");
        // A fresh semaphore should have all permits available.
        assert_eq!(sem.available_permits(), 4);
    }

    #[test]
    fn test_auth_semaphore_sheds_when_saturated() {
        let sem = build_auth_semaphore(2).expect("expected a semaphore");
        let _p1 = sem.clone().try_acquire_owned().expect("permit 1");
        let _p2 = sem.clone().try_acquire_owned().expect("permit 2");
        // Third concurrent acquire must fail fast (the saturation signal that
        // surfaces as 503 ServiceUnavailable in `try_acquire_auth_permit`).
        assert!(sem.clone().try_acquire_owned().is_err());
    }

    #[test]
    fn test_auth_semaphore_releases_on_permit_drop() {
        let sem = build_auth_semaphore(1).expect("expected a semaphore");
        {
            let _p = sem.clone().try_acquire_owned().expect("permit");
            assert!(sem.clone().try_acquire_owned().is_err());
        }
        // Permit returned to the pool after drop, the next acquire must succeed.
        assert!(sem.clone().try_acquire_owned().is_ok());
    }

    /// #4530: `storage_for_repo_or_500` keeps the 503 of a backend skipped at
    /// startup (naming it, without the configuration error) and still maps
    /// every other resolution failure to the historic plain 500.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)] // STREAMING-EXEMPT: test reads a small, bounded error body
    async fn storage_for_repo_or_500_keeps_skipped_backend_503_4530() {
        use crate::api::handlers::test_db_helpers as tdh;
        let dir = std::env::temp_dir().join(format!("skip-4530-{}", Uuid::new_v4()));
        let mut state = tdh::build_state(tdh::lazy_pool(), dir.to_str().unwrap());
        let mut registry =
            StorageRegistry::new(std::collections::HashMap::new(), "filesystem".to_string());
        registry.record_skipped_backend("s3", "S3_PUBLIC_ENDPOINT=\"ftp://internal.example\"");
        Arc::get_mut(&mut state)
            .expect("fresh state has one owner")
            .storage_registry = Arc::new(registry);

        let skipped = state
            .storage_for_repo_or_500(&StorageLocation {
                backend: "s3".to_string(),
                path: "repo/x".to_string(),
            })
            .err()
            .expect("a skipped backend must not resolve");
        assert_eq!(skipped.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(skipped.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("'s3'"), "names the backend: {body}");
        assert!(
            !body.contains("internal.example"),
            "does not carry the configuration error: {body}"
        );

        let unknown = state
            .storage_for_repo_or_500(&StorageLocation {
                backend: "azure".to_string(),
                path: "repo/x".to_string(),
            })
            .err()
            .expect("an unconfigured backend must not resolve");
        assert_eq!(unknown.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
