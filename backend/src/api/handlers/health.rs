//! Health check endpoints.
//!
//! Provides Kubernetes-style probes:
//! - `/livez`   - lightweight liveness (process alive, no external deps)
//! - `/readyz`  - readiness gate: "this replica can serve artifacts", i.e. the
//!   database is reachable and migrations have applied. Initial-setup state
//!   (admin password change required) is reported as an informational field
//!   but does NOT cause a 503. A 503 here would make Kubernetes restart the
//!   pod and prevent operators from completing setup via `kubectl exec`. The
//!   other dependencies (OpenSearch, storage, scanner, LDAP) are reported in a
//!   `dependencies` object without gating, except that
//!   `READYZ_REQUIRE_SEARCH=true` makes an unhealthy OpenSearch a 503 (#4610).
//! - `/health`  - rich status page for dashboards (all services + pool stats)
//! - `/healthz` - alias for `/health`
//!
//! All four are registered at the router root (`api::routes`), outside the
//! `/api/v1` nest, so they are unauthenticated and no `rate_limit_*` layer
//! applies. That is deliberate: orchestrators, load balancers and dashboards
//! poll these constantly, and throttling or authenticating them turns a
//! dependency hiccup into a self-inflicted outage (a 429'd or 401'd liveness
//! probe reads as "dead" to Kubernetes). The cost of an anonymous request is
//! bounded at the work instead — every dependency sub-check on `/health` runs
//! behind a short-TTL, single-flight cache, so an arbitrary request rate
//! collapses to one probe per dependency per window (#3127).

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use once_cell::sync::Lazy;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use utoipa::{OpenApi, ToSchema};

use crate::api::SharedState;
use crate::storage::StorageBackend;

/// Canonical status string for a healthy db / migrations / storage check.
/// Held as a module-private constant so the readiness gate (`is_ready`) and
/// the call sites that build `CheckStatus` agree on one spelling. If a future
/// cleanup ever renames this vocabulary, both ends move together rather than
/// drifting silently and making the gate return false for everything.
const STATUS_HEALTHY: &str = "healthy";

/// Canonical status string for an unhealthy db / migrations / storage check.
const STATUS_UNHEALTHY: &str = "unhealthy";

/// Status string for a setup_complete check that has finished (admin
/// password was changed). Distinct from STATUS_HEALTHY because setup is
/// informational, not a readiness gate (see #889) - the vocabulary
/// difference signals that to readers and to anything diffing the JSON.
const SETUP_COMPLETE: &str = "complete";

/// Status string for a setup_complete check that has NOT yet finished.
const SETUP_INCOMPLETE: &str = "incomplete";

#[derive(Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub demo_mode: bool,
    pub checks: HealthChecks,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_pool: Option<DbPoolStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty: Option<bool>,
    /// Storage backends that were configured but skipped at startup because of
    /// a configuration error (#4530). Empty on a healthy deployment and omitted
    /// then; a non-empty list makes the overall status `unhealthy` and names
    /// each backend with the error that skipped it. These are also reported to
    /// the admin `GET /api/v1/admin/storage-backends` availability list as
    /// unavailable, so a repository on one of them does not look routable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_storage_backends: Vec<SkippedStorageBackend>,
    /// The TLS key exchange each outbound TLS path offers, and whether that
    /// includes hybrid post-quantum key exchange (#6733). One entry per
    /// stack: `rustls` (the process-default provider), `native_tls` (the
    /// linked OpenSSL on Linux) and `postgres`. Library versions are only
    /// included with `EXPOSE_DETAILED_HEALTH`. Informational: it never
    /// changes `status`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto: Option<crate::services::crypto_report::CryptoReport>,
}

/// One storage backend that was configured but skipped at startup (#4530).
#[derive(Serialize, ToSchema)]
pub struct SkippedStorageBackend {
    /// Backend name (`s3`, `azure`, `gcs`), the value a repository's
    /// `storage_backend` names.
    pub backend: String,
    /// The configuration error that skipped it, safe to publish: it names the
    /// environment variable and why its value was refused, never credentials
    /// (the public-endpoint parser redacts userinfo, #4503).
    pub error: String,
}

#[derive(Serialize, ToSchema)]
pub struct HealthChecks {
    pub database: CheckStatus,
    pub storage: CheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_scanner: Option<CheckStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opensearch: Option<CheckStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ldap: Option<CheckStatus>,
}

#[derive(Serialize, ToSchema)]
pub struct CheckStatus {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Lightweight liveness response.
#[derive(Serialize, ToSchema)]
pub struct LivezResponse {
    pub status: String,
}

/// Readiness response with per-check detail.
#[derive(Serialize, ToSchema)]
pub struct ReadyzResponse {
    pub status: String,
    pub checks: ReadyzChecks,
    /// Every other dependency `/health` probes, always present, so a probe
    /// reader sees degradation without `EXPOSE_DETAILED_HEALTH` (#4610).
    /// Each says whether it gates readiness (`required`).
    pub dependencies: ReadyzDependencies,
    /// The checks or dependencies that made this replica not ready. Omitted
    /// when ready.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failing: Vec<String>,
    /// Dependencies that are unhealthy but do not gate readiness (#5649,
    /// #5650): storage while the object store is unreachable or full, and
    /// equally OpenSearch, the scanner or LDAP when unhealthy and not
    /// required. The replica stays ready, since every replica shares the same
    /// store and pulling them all would only turn a storage outage into a
    /// total one, but a probe reader sees the degradation without reading
    /// each dependency. Omitted when nothing is degraded.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<String>,
}

/// Status of one dependency on `/readyz`.
///
/// `status` is `healthy`, `unhealthy` or `not_configured`; `required` says
/// whether it gates readiness on this deployment. `message` (the probe's
/// error text) is only included when `EXPOSE_DETAILED_HEALTH` is on, because
/// it can name internal hosts.
#[derive(Serialize, ToSchema, Clone, Debug)]
pub struct DependencyStatus {
    pub status: String,
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// The dependencies `/readyz` reports (#4610).
#[derive(Serialize, ToSchema, Clone, Debug)]
pub struct ReadyzDependencies {
    pub opensearch: DependencyStatus,
    pub storage: DependencyStatus,
    pub scanner: DependencyStatus,
    pub ldap: DependencyStatus,
}

/// Status string for an optional dependency this deployment does not use.
const STATUS_NOT_CONFIGURED: &str = "not_configured";

/// How long `/readyz` waits for any one dependency probe. Probes run
/// concurrently and share the `/health` TTL caches, so a dead dependency
/// costs the probe at most this long, once per cache window.
const READYZ_DEPENDENCY_TIMEOUT: Duration = Duration::from_secs(2);

impl DependencyStatus {
    fn not_configured(required: bool) -> Self {
        Self {
            status: STATUS_NOT_CONFIGURED.to_string(),
            required,
            message: None,
        }
    }

    /// Fold a probe result into the `/readyz` vocabulary: anything that is
    /// not `healthy` (the probes also say `unavailable` or `unknown`) is
    /// `unhealthy`.
    fn from_check(check: CheckStatus, required: bool, detailed: bool) -> Self {
        let healthy = check.status == STATUS_HEALTHY;
        Self {
            status: if healthy {
                STATUS_HEALTHY
            } else {
                STATUS_UNHEALTHY
            }
            .to_string(),
            required,
            message: if detailed { check.message } else { None },
        }
    }

    fn is_healthy(&self) -> bool {
        self.status == STATUS_HEALTHY
    }
}

/// How much later than the probe deadline the outer `/readyz` deadline (the
/// one that bounds the cache-lock wait) fires. It must never fire first: that
/// would drop the cached probe before it stores its timed-out result (#4781).
const READYZ_LOCK_WAIT_MARGIN: Duration = Duration::from_millis(100);

/// Run `probe` until `deadline`; a timeout is an unhealthy result.
async fn with_readyz_deadline<F>(
    name: &str,
    deadline: tokio::time::Instant,
    probe: F,
) -> CheckStatus
where
    F: std::future::Future<Output = CheckStatus>,
{
    match tokio::time::timeout_at(deadline, probe).await {
        Ok(check) => check,
        Err(_) => CheckStatus {
            status: STATUS_UNHEALTHY.to_string(),
            message: Some(format!(
                "{name} probe timed out ({}s)",
                READYZ_DEPENDENCY_TIMEOUT.as_secs()
            )),
        },
    }
}

/// Serve a `/readyz` dependency probe through its `/health` cache, with the
/// deadline applied INSIDE the cached probe, so a hung dependency's timeout
/// is cached for the TTL like any other result instead of costing every
/// `/readyz` the full deadline. The outer deadline bounds the wait for the
/// cache lock when a slower `/health` probe of the same dependency holds it.
///
/// Both deadlines derive from one `Instant` taken before the lock wait, and
/// the outer one is [`READYZ_LOCK_WAIT_MARGIN`] later, so the inner timeout
/// always fires first and its result is stored. Two independent
/// `timeout(READYZ_DEPENDENCY_TIMEOUT)` calls raced: the inner timer starts
/// only once the lock is held, so the outer could fire first and drop the
/// probe before the store (#4781).
async fn readyz_cached<F, Fut>(
    name: &str,
    cache: &HealthCache,
    ttl: Duration,
    probe: F,
) -> CheckStatus
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = CheckStatus>,
{
    let deadline = tokio::time::Instant::now() + READYZ_DEPENDENCY_TIMEOUT;
    with_readyz_deadline(
        name,
        deadline + READYZ_LOCK_WAIT_MARGIN,
        cached_check(cache, ttl, || with_readyz_deadline(name, deadline, probe())),
    )
    .await
}

/// Probe every dependency the detailed health knows about, concurrently, each
/// through its `/health` cache and under [`READYZ_DEPENDENCY_TIMEOUT`].
async fn probe_readyz_dependencies(state: &crate::api::AppState) -> ReadyzDependencies {
    let detailed = state.config.expose_detailed_health;
    let require_search = state.config.readyz_require_search;

    let opensearch = async {
        match &state.search_service {
            Some(svc) => DependencyStatus::from_check(
                readyz_cached(
                    "OpenSearch",
                    &OPENSEARCH_HEALTH_CACHE,
                    DEPENDENCY_HEALTH_TTL,
                    || probe_opensearch_health(svc),
                )
                .await,
                require_search,
                detailed,
            ),
            // OPENSEARCH_URL is set but startup could not reach the cluster,
            // so the server runs without search until it restarts. That is
            // an unhealthy dependency, not an unconfigured one.
            None if state.config.opensearch_url.is_some() => DependencyStatus::from_check(
                CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some(
                        "OpenSearch is configured but was unreachable at startup; \
                         search stays disabled until the server restarts"
                            .to_string(),
                    ),
                },
                require_search,
                detailed,
            ),
            None => DependencyStatus::not_configured(require_search),
        }
    };
    let storage = async {
        DependencyStatus::from_check(
            readyz_cached("Storage", &STORAGE_HEALTH_CACHE, STORAGE_HEALTH_TTL, || {
                probe_storage_health(&state.config, &state.storage)
            })
            .await,
            false,
            detailed,
        )
    };
    let scanner = async {
        match &state.config.trivy_url {
            Some(url) => DependencyStatus::from_check(
                readyz_cached(
                    "Scanner",
                    &SCANNER_HEALTH_CACHE,
                    DEPENDENCY_HEALTH_TTL,
                    || check_service_health(url, "/healthz", "Trivy"),
                )
                .await,
                false,
                detailed,
            ),
            None => DependencyStatus::not_configured(false),
        }
    };
    let ldap = async {
        if state.config.ldap_url.is_some() {
            DependencyStatus::from_check(
                readyz_cached("LDAP", &LDAP_HEALTH_CACHE, DEPENDENCY_HEALTH_TTL, || {
                    probe_ldap_health(&state.db, &state.config)
                })
                .await,
                false,
                detailed,
            )
        } else {
            DependencyStatus::not_configured(false)
        }
    };
    let (opensearch, storage, scanner, ldap) = tokio::join!(opensearch, storage, scanner, ldap);
    ReadyzDependencies {
        opensearch,
        storage,
        scanner,
        ldap,
    }
}

#[derive(Serialize, ToSchema)]
pub struct ReadyzChecks {
    pub database: CheckStatus,
    pub migrations: CheckStatus,
    pub setup_complete: CheckStatus,
}

/// Database connection pool statistics.
#[derive(Serialize, ToSchema)]
pub struct DbPoolStats {
    pub max_connections: u32,
    pub idle_connections: u32,
    pub active_connections: u32,
    pub size: u32,
}

/// Apply the detailed-health disclosure gate to the operator-only fields.
///
/// The public `/health` (and `/healthz`) endpoint is unauthenticated
/// (`routes.rs` registers it with no auth layer and the guest-access guard
/// allowlists it), so anything it serializes is readable by any anonymous
/// caller. The exact git commit SHA (`commit`), the prerelease/`dirty` flag,
/// and the live connection-pool internals (`db_pool`) let an attacker
/// fingerprint the precise build and observe pool pressure, so they are only
/// emitted when `detailed` is true (operator opt-in via
/// `EXPOSE_DETAILED_HEALTH`). When `detailed` is false, all three are `None`
/// and skipped by `skip_serializing_if`, leaving a minimal liveness response.
/// See #2226. Pure so the gate is unit-testable without a DB or a live pool.
fn gate_detailed_health_fields(
    detailed: bool,
    pool_stats: DbPoolStats,
    commit: Option<String>,
    dirty: Option<bool>,
) -> (Option<DbPoolStats>, Option<String>, Option<bool>) {
    if detailed {
        (Some(pool_stats), commit, dirty)
    } else {
        (None, None, None)
    }
}

/// Build the HTTP client used to probe operator-configured internal
/// services (Trivy, OpenSCAP).
///
/// Uses the **trusted-internal** client class
/// ([`internal_service_client_builder`]), not the fail-closed upstream
/// class: the probe targets come exclusively from server configuration
/// (`TRIVY_URL` / `OPENSCAP_URL`), never from request input, and in the
/// normal in-cluster / Compose topology they resolve to private-network
/// addresses that the upstream class rejects at DNS time — making
/// `/health` misreport a reachable sidecar as `unavailable` (issue
/// #2478). This matches the trust class already used by the periodic
/// `HealthMonitorService` and the scan clients for the same endpoints.
/// Cloud-metadata, loopback and link-local targets stay hard-blocked.
///
/// [`internal_service_client_builder`]: crate::services::http_client::internal_service_client_builder
fn build_service_probe_client() -> reqwest::Client {
    crate::services::http_client::internal_service_client_builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_default()
}

/// The one probe client, built on first use and reused for the process
/// lifetime.
///
/// Building a `reqwest::Client` is not free: every build runs
/// `apply_custom_ca_cert`, which does a **blocking** `std::fs::read` of
/// `CUSTOM_CA_CERT_PATH` on the async runtime when that variable is set
/// (`services/http_client.rs`), re-parses the PEM bundle, and hands back a
/// client with an empty connection pool — so each probe also pays a fresh TCP
/// (and TLS) handshake. Doing that per `/health` request on an
/// unauthenticated endpoint turns anonymous polling into runtime-blocking
/// filesystem work; one shared client makes it a one-off and lets the probe
/// keep its connection alive between windows (#3127).
static SERVICE_PROBE_CLIENT: Lazy<reqwest::Client> = Lazy::new(build_service_probe_client);

/// Return the shared probe client. `reqwest::Client` is an `Arc` internally,
/// so the clone shares one connection pool rather than creating a new one.
fn service_probe_client() -> reqwest::Client {
    SERVICE_PROBE_CLIENT.clone()
}

/// Probe an external service health endpoint and return a CheckStatus.
async fn check_service_health(
    base_url: &str,
    health_path: &str,
    service_name: &str,
) -> CheckStatus {
    let client = service_probe_client();
    let url = format!("{}{}", base_url.trim_end_matches('/'), health_path);
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => CheckStatus {
            status: STATUS_HEALTHY.to_string(),
            message: None,
        },
        Ok(resp) => CheckStatus {
            status: STATUS_UNHEALTHY.to_string(),
            message: Some(format!(
                "{} returned status {}",
                service_name,
                resp.status()
            )),
        },
        Err(e) => CheckStatus {
            status: "unavailable".to_string(),
            message: Some(format!("{} unreachable: {}", service_name, e)),
        },
    }
}

/// Health check endpoint -- rich status page for dashboards.
///
/// Checks database, storage (real write/read probe), optional services (Trivy,
/// OpenSearch, LDAP), and exposes DB connection pool statistics.
///
/// Every dependency sub-check is served through [`cached_check`], so repeated
/// polling of this unauthenticated endpoint cannot drive one probe per request
/// (#3127). The database check is left uncached deliberately: it is a single
/// `SELECT 1` against an already-established pool connection, which is the
/// cheapest thing on the page and the one signal that most needs to be live.
#[utoipa::path(
    get,
    path = "/health",
    context_path = "",
    tag = "health",
    responses(
        (status = 200, description = "Service is healthy", body = HealthResponse),
        (status = 503, description = "Service is unhealthy", body = HealthResponse),
    )
)]
pub async fn health_check(State(state): State<SharedState>) -> impl IntoResponse {
    let db_check = match sqlx::query("SELECT 1").fetch_one(state.probe_db()).await {
        Ok(_) => CheckStatus {
            status: STATUS_HEALTHY.to_string(),
            message: None,
        },
        Err(e) => CheckStatus {
            status: STATUS_UNHEALTHY.to_string(),
            message: Some(format!("Database connection failed: {}", e)),
        },
    };

    let storage_check = storage_health(&state.config, &state.storage).await;

    // Every dependency sub-check below runs behind a short-TTL, single-flight
    // cache (#3127). `/health` is unauthenticated and, by design, not
    // rate-limited, so the ceiling on what an anonymous caller can make this
    // endpoint do has to live in the work itself: one probe per dependency
    // per TTL window, regardless of request rate.
    let scanner_check = match &state.config.trivy_url {
        Some(url) => Some(check_scanner_health(url).await),
        None => None,
    };

    let opensearch_check = match &state.search_service {
        Some(svc) => Some(check_opensearch_health(svc).await),
        None => None,
    };

    let ldap_check = if state.config.ldap_url.is_some() {
        Some(check_ldap_health(&state.db, &state.config).await)
    } else {
        None
    };

    let storage_healthy = storage_check.status == STATUS_HEALTHY;
    let opensearch_healthy = opensearch_check
        .as_ref()
        .is_none_or(|c| c.status == STATUS_HEALTHY);

    // #4530: a backend that was configured but skipped at startup is a
    // deployment-level degradation even though the primary probe passes. A
    // repository on the skipped backend fails every request, so the operator
    // must see it here rather than only in a startup log line.
    let skipped_storage_backends =
        skipped_storage_backends(state.storage_registry.skipped_backends());
    let storage_backends_healthy = skipped_storage_backends.is_empty();

    let overall_status = if db_check.status == STATUS_HEALTHY
        && storage_healthy
        && storage_backends_healthy
        && opensearch_healthy
    {
        STATUS_HEALTHY
    } else {
        STATUS_UNHEALTHY
    };

    let pool_stats = DbPoolStats {
        max_connections: state.db.options().get_max_connections(),
        idle_connections: state.db.num_idle() as u32,
        active_connections: state.db.size().saturating_sub(state.db.num_idle() as u32),
        size: state.db.size(),
    };

    let git_sha = crate::build_info::GIT_SHA;
    let is_prerelease = env!("CARGO_PKG_VERSION").contains('-');
    let (commit, dirty) = if git_sha != "unknown" {
        (Some(git_sha.to_string()), Some(is_prerelease))
    } else {
        (None, None)
    };

    // Info-disclosure hardening (#2226): only surface commit SHA + db-pool
    // internals on the unauthenticated /health when an operator opts in.
    let (db_pool, commit, dirty) = gate_detailed_health_fields(
        state.config.expose_detailed_health,
        pool_stats,
        commit,
        dirty,
    );

    let response = HealthResponse {
        status: overall_status.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        demo_mode: state.config.demo_mode,
        checks: HealthChecks {
            database: db_check,
            storage: storage_check,
            security_scanner: scanner_check,
            opensearch: opensearch_check,
            ldap: ldap_check,
        },
        db_pool,
        commit,
        dirty,
        skipped_storage_backends,
        crypto: Some(
            crate::services::crypto_report::report(state.config.expose_detailed_health).await,
        ),
    };

    let status_code = if overall_status == STATUS_HEALTHY {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (status_code, Json(response))
}

/// Readiness probe - is the service ready to accept traffic?
///
/// Ready means "can serve artifacts": 200 once the database is reachable and
/// migrations have applied successfully. OpenSearch, storage, the scanner and
/// LDAP are probed too (concurrently, cached, at most
/// [`READYZ_DEPENDENCY_TIMEOUT`] each) and reported under `dependencies`, but
/// do not gate readiness: artifact serving works without them. With
/// `READYZ_REQUIRE_SEARCH=true` an unhealthy or unconfigured OpenSearch makes
/// this a 503 that names it under `failing` (#4610). Initial-setup state (whether the default admin password has
/// been changed) is reported as an informational field on the response but
/// does NOT influence the status code: a 503 here would make Kubernetes
/// restart the pod, terminating any `kubectl exec` session an operator is
/// using to complete setup. See issue #889.
///
/// API mutations are separately gated by the setup middleware
/// (`api::middleware::setup`) until setup is complete, so a 200 from this
/// endpoint does not imply that write traffic will be accepted.
#[utoipa::path(
    get,
    path = "/readyz",
    context_path = "",
    tag = "health",
    responses(
        (status = 200, description = "Service is ready", body = ReadyzResponse),
        (status = 503, description = "Service is not ready", body = ReadyzResponse),
    )
)]
pub async fn readiness_check(State(state): State<SharedState>) -> impl IntoResponse {
    // #5921: a replica draining for shutdown is not ready, whatever its
    // dependencies say; answer at once without probing them.
    if crate::services::shutdown_drain::is_draining() {
        let setup_required = state
            .setup_required
            .load(std::sync::atomic::Ordering::Relaxed);
        let (status_code, response) = draining_response(setup_required);
        return (status_code, Json(response));
    }
    // The database probe and the dependency probes run concurrently, each
    // under its own deadline, so a dead database answers within
    // READYZ_DATABASE_TIMEOUT instead of after two sequential pool acquires
    // plus the dependency probes (7-10 s before #5651, past the chart's 5 s
    // probe timeout).
    let ((db_check, migrations_check), dependencies) = tokio::join!(
        probe_readyz_database(state.probe_db()),
        probe_readyz_dependencies(&state)
    );

    let setup_required = state
        .setup_required
        .load(std::sync::atomic::Ordering::Relaxed);
    let (status_code, response) =
        build_readyz_response(db_check, migrations_check, setup_required, dependencies);
    if !response.failing.is_empty() {
        tracing::warn!(failing = ?response.failing, "/readyz: not ready");
    }

    if setup_required {
        tracing::debug!("/readyz: setup incomplete (informational, not blocking readiness)");
    }

    (status_code, Json(response))
}

/// How long `/readyz` waits for the database (#5651): a pool acquire plus one
/// query. A reachable database answers in milliseconds; past a second it is
/// not serving this replica's requests either.
const READYZ_DATABASE_TIMEOUT: Duration = Duration::from_secs(1);

/// The `/readyz` database and migrations checks in one round trip, bounded by
/// [`READYZ_DATABASE_TIMEOUT`] (#5651).
///
/// The migrations query answering at all proves the database reachable, so
/// the separate `SELECT 1` (a second pool acquire, each up to the probe
/// pool's 2 s acquire timeout while the database is down) is gone. A missing
/// `_sqlx_migrations` table (`42P01`) is a reachable database with no
/// migrations.
async fn probe_readyz_database(db: &sqlx::PgPool) -> (CheckStatus, CheckStatus) {
    let query = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE success = true)",
    )
    .fetch_one(db);
    let healthy = || CheckStatus {
        status: STATUS_HEALTHY.to_string(),
        message: None,
    };
    let unhealthy = |message: String| CheckStatus {
        status: STATUS_UNHEALTHY.to_string(),
        message: Some(message),
    };
    match tokio::time::timeout(READYZ_DATABASE_TIMEOUT, query).await {
        Ok(Ok(true)) => (healthy(), healthy()),
        Ok(Ok(false)) => (
            healthy(),
            unhealthy("No successful migrations found".to_string()),
        ),
        Ok(Err(sqlx::Error::Database(e))) if e.code().as_deref() == Some("42P01") => (
            healthy(),
            unhealthy(format!("Migration check failed: {}", e)),
        ),
        Ok(Err(e)) => (
            unhealthy(format!("Database unreachable: {}", e)),
            unhealthy("Migration check skipped: database unreachable".to_string()),
        ),
        Err(_) => (
            unhealthy(format!(
                "Database check timed out ({}s)",
                READYZ_DATABASE_TIMEOUT.as_secs()
            )),
            unhealthy("Migration check skipped: database unreachable".to_string()),
        ),
    }
}

/// Pure response-builder for the readiness probe.
///
/// Splits "what the response says" from "how we discovered it" so the
/// readiness logic is unit-testable without spinning up a `SharedState` or
/// a database pool. The handler is now a thin DB-binding wrapper around
/// this function. Any future regression in the readiness gate (#889) can
/// be caught by exercising this function directly with the three input
/// values, since it is the same logic the handler runs.
///
/// Setup state is informational only. It surfaces "admin password not yet
/// changed" so dashboards and operators can see the condition, but it is
/// intentionally excluded from the readiness gate (see #889 - restarting
/// the pod here makes setup impossible via `kubectl exec`).
///
/// `dependencies` carries each dependency's `required` flag, so the
/// `READYZ_REQUIRE_SEARCH` decision is made by the caller that built them.
fn build_readyz_response(
    db_check: CheckStatus,
    migrations_check: CheckStatus,
    setup_required: bool,
    dependencies: ReadyzDependencies,
) -> (StatusCode, ReadyzResponse) {
    let setup_check = if setup_required {
        CheckStatus {
            status: SETUP_INCOMPLETE.to_string(),
            message: Some("Admin password change required".to_string()),
        }
    } else {
        CheckStatus {
            status: SETUP_COMPLETE.to_string(),
            message: None,
        }
    };

    let mut failing = Vec::new();
    let mut degraded = Vec::new();
    if db_check.status != STATUS_HEALTHY {
        failing.push("database".to_string());
    }
    if migrations_check.status != STATUS_HEALTHY {
        failing.push("migrations".to_string());
    }
    for (name, dep) in [
        ("opensearch", &dependencies.opensearch),
        ("storage", &dependencies.storage),
        ("scanner", &dependencies.scanner),
        ("ldap", &dependencies.ldap),
    ] {
        if dep.required && !dep.is_healthy() {
            failing.push(name.to_string());
        } else if !dep.required && dep.status == STATUS_UNHEALTHY {
            degraded.push(name.to_string());
        }
    }

    let ready = is_ready(&db_check, &migrations_check) && failing.is_empty();

    let response = ReadyzResponse {
        status: if ready {
            "ready".to_string()
        } else {
            "not_ready".to_string()
        },
        checks: ReadyzChecks {
            database: db_check,
            migrations: migrations_check,
            setup_complete: setup_check,
        },
        dependencies,
        failing,
        degraded,
    };

    let status_code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (status_code, response)
}

/// Name of the `failing` entry a replica draining for shutdown reports.
const SHUTTING_DOWN: &str = "shutting_down";

/// Status of a check or dependency `/readyz` skipped because the process is
/// draining for shutdown.
const STATUS_NOT_CHECKED: &str = "not_checked";

/// The `/readyz` answer while the process drains for shutdown (#5921): a
/// stop was requested, so load balancers and the kubelet should take this
/// replica out of rotation while it keeps serving what still reaches it.
/// Nothing is probed: `failing` is exactly `["shutting_down"]` and every
/// check and dependency reads `not_checked`. `/livez` and `/health` are not
/// affected, so nothing restarts the process meanwhile.
fn draining_response(setup_required: bool) -> (StatusCode, ReadyzResponse) {
    let not_checked = || CheckStatus {
        status: STATUS_NOT_CHECKED.to_string(),
        message: None,
    };
    let dependency = || DependencyStatus {
        status: STATUS_NOT_CHECKED.to_string(),
        required: false,
        message: None,
    };
    let setup_complete = CheckStatus {
        status: if setup_required {
            SETUP_INCOMPLETE
        } else {
            SETUP_COMPLETE
        }
        .to_string(),
        message: None,
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        ReadyzResponse {
            status: "not_ready".to_string(),
            checks: ReadyzChecks {
                database: not_checked(),
                migrations: not_checked(),
                setup_complete,
            },
            dependencies: ReadyzDependencies {
                opensearch: dependency(),
                storage: dependency(),
                scanner: dependency(),
                ldap: dependency(),
            },
            failing: vec![SHUTTING_DOWN.to_string()],
            degraded: Vec::new(),
        },
    )
}

/// Compute whether the service should be reported as ready.
///
/// Only the database and migrations checks gate readiness. Setup state is
/// informational and intentionally excluded - see the docstring on
/// [`readiness_check`] and issue #889.
///
/// Uses the [`STATUS_HEALTHY`] constant rather than a string literal so that
/// the gate cannot silently start returning `false` if the vocabulary used
/// by upstream check builders is ever changed without updating this site.
fn is_ready(db_check: &CheckStatus, migrations_check: &CheckStatus) -> bool {
    db_check.status == STATUS_HEALTHY && migrations_check.status == STATUS_HEALTHY
}

/// Liveness probe - confirms the process is alive and can serve HTTP.
///
/// Takes no State parameter. If Axum can route the request and execute this
/// function, the process is alive. External service failures cannot trigger
/// pod restarts.
#[utoipa::path(
    get,
    path = "/livez",
    context_path = "",
    tag = "health",
    responses(
        (status = 200, description = "Process is alive", body = LivezResponse),
    )
)]
pub async fn liveness_check() -> impl IntoResponse {
    Json(LivezResponse {
        status: "ok".to_string(),
    })
}

/// How long a storage-health result is reused before the disk/network probe
/// is performed again. `/health` and `/healthz` are polled frequently (k8s
/// probes plus dashboards); re-running the probe on every request causes
/// needless disk churn for the filesystem backend and needless network
/// round-trips for object stores. A short TTL keeps a genuinely-broken
/// backend detected within a few seconds while collapsing bursts of polling
/// into a single probe.
const STORAGE_HEALTH_TTL: Duration = Duration::from_secs(5);

/// Process-wide cache of the most recent storage-health probe result.
///
/// Stored as `(probed_at, status)`. Guarded by a `tokio::sync::Mutex` so the
/// short critical section never blocks the async runtime. The first poll after
/// a TTL expiry refreshes it; concurrent pollers that arrive while a fresh
/// entry exists return the cached value without touching the disk.
static STORAGE_HEALTH_CACHE: Lazy<HealthCache> = Lazy::new(|| Mutex::new(None));

/// One cached sub-check result: `(probed_at, status)`.
///
/// Guarded by a `tokio::sync::Mutex` rather than a `std::sync::Mutex` because
/// the guard is held across the probe `.await` (see [`cached_check`]).
type HealthCache = Mutex<Option<(Instant, CheckStatus)>>;

/// TTL for the Trivy / OpenSearch / LDAP sub-checks. Same value and same
/// reasoning as [`STORAGE_HEALTH_TTL`]: short enough that a genuinely-broken
/// dependency is surfaced within seconds, long enough that any realistic
/// polling rate collapses to one probe per dependency per window.
const DEPENDENCY_HEALTH_TTL: Duration = Duration::from_secs(5);

/// Cached result of the security-scanner (Trivy) probe.
static SCANNER_HEALTH_CACHE: Lazy<HealthCache> = Lazy::new(|| Mutex::new(None));

/// Cached result of the OpenSearch cluster-health probe.
static OPENSEARCH_HEALTH_CACHE: Lazy<HealthCache> = Lazy::new(|| Mutex::new(None));

/// Cached result of the LDAP directory-bind probe.
static LDAP_HEALTH_CACHE: Lazy<HealthCache> = Lazy::new(|| Mutex::new(None));

/// Serve a dependency probe through a short-TTL, single-flight cache.
///
/// `/health` and `/healthz` are registered at the router root, outside the
/// `/api/v1` nest, so no `rate_limit_*` layer applies to them — and that is
/// deliberate (orchestrators and dashboards must never be throttled off their
/// own liveness signal). The cost of an anonymous request is therefore capped
/// here, at the work itself, rather than gated at the door: however many
/// requests arrive, each dependency is touched at most once per `ttl`.
///
/// The lock is intentionally held **across** `probe().await`, which makes
/// this single-flight as well as time-bounded. Releasing it first — the
/// obvious shape — leaves the interesting hole wide open: a cold cache plus a
/// simultaneous burst of N requests would let all N through to the real
/// dependency, which is exactly the request-storm shape this is meant to
/// absorb. Under the guard, the first caller probes and the rest wait briefly
/// and then read the entry it just wrote.
///
/// Taking `cache` as a parameter (rather than reaching for a static) keeps
/// the TTL and single-flight behaviour unit-testable against a caller-owned
/// cache, independent of process-wide state.
async fn cached_check<F, Fut>(cache: &HealthCache, ttl: Duration, probe: F) -> CheckStatus
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = CheckStatus>,
{
    let mut guard = cache.lock().await;
    if let Some((probed_at, ref status)) = *guard {
        if probed_at.elapsed() < ttl {
            return status.clone();
        }
    }

    let status = probe().await;
    *guard = Some((Instant::now(), status.clone()));
    status
}

/// Every process-wide health cache, so test helpers can treat them as a set.
#[cfg(test)]
fn all_health_caches() -> [&'static HealthCache; 4] {
    [
        &STORAGE_HEALTH_CACHE,
        &SCANNER_HEALTH_CACHE,
        &OPENSEARCH_HEALTH_CACHE,
        &LDAP_HEALTH_CACHE,
    ]
}

/// Clear every process-wide health cache.
///
/// These are `Lazy` statics shared by the whole test binary, so a test that
/// exercises caching must be able to start from a known-empty state or it
/// becomes order-dependent.
#[cfg(test)]
async fn reset_health_caches() {
    for cache in all_health_caches() {
        *cache.lock().await = None;
    }
}

/// Backdate every cached entry past its TTL so the next call re-probes.
/// Lets expiry behaviour be exercised deterministically, without sleeping.
#[cfg(test)]
async fn expire_health_caches() {
    let ttl = std::cmp::max(STORAGE_HEALTH_TTL, DEPENDENCY_HEALTH_TTL);
    let stale_at = Instant::now()
        .checked_sub(ttl + Duration::from_secs(1))
        .expect("test clock");
    for cache in all_health_caches() {
        if let Some((ref mut at, _)) = *cache.lock().await {
            *at = stale_at;
        }
    }
}

impl Clone for CheckStatus {
    fn clone(&self) -> Self {
        CheckStatus {
            status: self.status.clone(),
            message: self.message.clone(),
        }
    }
}

/// Build the `/health` list of backends that were configured but skipped at
/// startup (#4530), sorted by name so the body is stable across scrapes.
///
/// Pure (no state or I/O) so the ordering and shape are unit-testable without
/// a `SharedState`.
fn skipped_storage_backends(skipped: &HashMap<String, String>) -> Vec<SkippedStorageBackend> {
    let mut entries: Vec<SkippedStorageBackend> = skipped
        .iter()
        .map(|(backend, error)| SkippedStorageBackend {
            backend: backend.clone(),
            error: error.clone(),
        })
        .collect();
    entries.sort_by(|a, b| a.backend.cmp(&b.backend));
    entries
}

/// Verify storage backend connectivity, behind a short-TTL cache.
///
/// The actual probe lives in [`probe_storage_health`]; this wrapper collapses
/// frequent `/health` polling into one probe per [`STORAGE_HEALTH_TTL`] window
/// so the endpoint does not hammer the disk (filesystem) or the remote API
/// (object stores) on every request. A genuinely-broken backend is still
/// surfaced within the TTL once the cached entry expires.
///
/// The periodic health monitor records this same check (#5651), so it shares
/// the cache with `/health` and adds no storage traffic while `/health` is
/// polled.
pub(crate) async fn storage_health(
    config: &crate::config::Config,
    storage: &Arc<dyn StorageBackend>,
) -> CheckStatus {
    cached_check(&STORAGE_HEALTH_CACHE, STORAGE_HEALTH_TTL, || {
        probe_storage_health(config, storage)
    })
    .await
}

/// Probe the configured security scanner (Trivy), behind a short-TTL cache.
///
/// The uncached probe builds an HTTP request against the operator-configured
/// `TRIVY_URL`; running it per `/health` request let anonymous polling drive
/// scanner traffic one-for-one (#3127).
async fn check_scanner_health(url: &str) -> CheckStatus {
    cached_check(&SCANNER_HEALTH_CACHE, DEPENDENCY_HEALTH_TTL, || {
        check_service_health(url, "/healthz", "Trivy")
    })
    .await
}

/// Probe the OpenSearch cluster, behind a short-TTL cache.
async fn check_opensearch_health(
    svc: &crate::services::opensearch_service::OpenSearchService,
) -> CheckStatus {
    cached_check(&OPENSEARCH_HEALTH_CACHE, DEPENDENCY_HEALTH_TTL, || {
        probe_opensearch_health(svc)
    })
    .await
}

/// Perform the actual OpenSearch cluster-health query (uncached).
///
/// `yellow` counts as healthy: a single-node cluster reports yellow whenever
/// a replica cannot be allocated, which is the normal steady state for most
/// deployments and is not a service failure.
async fn probe_opensearch_health(
    svc: &crate::services::opensearch_service::OpenSearchService,
) -> CheckStatus {
    match svc.cluster_health().await {
        Ok(status) => match status.as_str() {
            "green" | "yellow" => CheckStatus {
                status: STATUS_HEALTHY.to_string(),
                message: None,
            },
            other => CheckStatus {
                status: STATUS_UNHEALTHY.to_string(),
                message: Some(format!("OpenSearch cluster status: {}", other)),
            },
        },
        Err(e) => CheckStatus {
            status: "unavailable".to_string(),
            message: Some(format!("OpenSearch unreachable: {}", e)),
        },
    }
}

/// Probe the configured LDAP directory, behind a short-TTL cache.
///
/// This is the sharpest leg of the `/health` fan-out (#3127): the uncached
/// probe constructs a fresh `LdapService` (which itself builds an HTTP client)
/// and performs a real service-account bind. Once per request, on an
/// unauthenticated endpoint, that lets an anonymous request storm be amplified
/// into a directory connection storm — capable of exhausting server-side
/// connection limits or interacting badly with the directory's own lockout and
/// throttling counters. Caching turns it into one bind per TTL window no
/// matter the request rate.
async fn check_ldap_health(db: &sqlx::PgPool, config: &crate::config::Config) -> CheckStatus {
    cached_check(&LDAP_HEALTH_CACHE, DEPENDENCY_HEALTH_TTL, || {
        probe_ldap_health(db, config)
    })
    .await
}

/// Perform the actual LDAP service-account bind (uncached).
async fn probe_ldap_health(db: &sqlx::PgPool, config: &crate::config::Config) -> CheckStatus {
    match crate::services::ldap_service::LdapService::new(
        db.clone(),
        std::sync::Arc::new(config.clone()),
    ) {
        Ok(svc) => match svc.check_health().await {
            Ok(()) => CheckStatus {
                status: STATUS_HEALTHY.to_string(),
                message: None,
            },
            Err(e) => {
                tracing::warn!(error = %e, "LDAP health check failed");
                CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some("LDAP server unreachable".to_string()),
                }
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "LDAP configuration error");
            CheckStatus {
                status: STATUS_UNHEALTHY.to_string(),
                message: Some("LDAP configuration error".to_string()),
            }
        }
    }
}

/// Perform the actual storage backend connectivity probe (uncached).
///
/// Filesystem: write a probe file to a UNIQUE per-call path and best-effort
/// remove it. A successful write proves every writability failure mode a
/// liveness probe cares about (read-only / full / unmounted volume, missing
/// permissions); those all surface as a write error. The path is unique per
/// call (`.health-probe-{uuid}`) so concurrent probes never share a file -
/// previously a fixed `.health-probe` path let one request's cleanup delete
/// the file another request was reading (spurious ENOENT) or let interleaved
/// writes corrupt the read-back (spurious mismatch), each yielding a bogus
/// 503 under concurrency.
///
/// S3, GCS, Azure: perform a real API call via the storage backend's
/// `health_check()` method, bounded by [`STORAGE_PROBE_TIMEOUT`].
/// Unhealthy filesystem-storage status that names the failed step but not the
/// error (#3907).
///
/// The `std::io::Error` behind a failed `canonicalize` or probe write carries
/// the OS error text, and the step itself runs against the configured storage
/// path, so echoing it into the detailed health payload is the same leak class
/// #3718 closed for format handlers. The fixed `message` is enough for a probe
/// consumer to tell the two failure modes apart; the raw error goes to the
/// server log, at warn because a failing probe repeats on every health poll.
fn unhealthy_filesystem_storage(message: &'static str, error: &std::io::Error) -> CheckStatus {
    tracing::warn!(error = %error, check = "storage", "{message}");
    CheckStatus {
        status: STATUS_UNHEALTHY.to_string(),
        message: Some(message.to_string()),
    }
}

/// Replace every URL in a storage error with `<url>`, keeping only the
/// product documentation link and the `example.com` placeholders the S3
/// diagnostics quote as guidance. The health endpoints are unauthenticated,
/// so a storage endpoint, bucket or key must never reach them.
fn redact_storage_urls(text: &str) -> String {
    static URL: Lazy<regex::Regex> =
        Lazy::new(|| regex::Regex::new(r#"(?i)\bhttps?://[^\s"'<>]+"#).expect("static regex"));
    URL.replace_all(text, |caps: &regex::Captures<'_>| {
        let url = &caps[0];
        let host = url
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', ':', '?', '#']).next().unwrap_or(""))
            .unwrap_or("")
            .to_ascii_lowercase();
        if host == "artifactkeeper.com" || host == "example.com" || host.ends_with(".example.com") {
            url.to_string()
        } else {
            "<url>".to_string()
        }
    })
    .into_owned()
}

/// How long the storage probe may take before the check reports the backend
/// unhealthy (#5649). The probe is one small write (filesystem) or one HEAD
/// (object stores). Two seconds matches `/readyz`'s per-dependency deadline
/// ([`READYZ_DEPENDENCY_TIMEOUT`]) and leaves room for a cross-region HEAD or
/// a credential refresh (IRSA, instance profile) without flapping, while
/// still reporting a stalled store promptly.
const STORAGE_PROBE_TIMEOUT: Duration = READYZ_DEPENDENCY_TIMEOUT;

/// Message for a storage check that a refused write marked degraded (#5650).
const STORAGE_FULL_CHECK_MESSAGE: &str =
    "storage backend refused writes for lack of space within the last 60s";

/// Probe the storage backend, then fold in what requests saw (#5650).
///
/// A connectivity probe cannot see a full bucket: the HEAD still succeeds.
/// Writes refused for lack of space are recorded where they are answered
/// (`507 STORAGE_FULL`, see [`crate::storage::failure`]), and for
/// [`crate::storage::failure::STORAGE_FULL_SIGNAL_WINDOW`] after the last one
/// the check is unhealthy even when the probe passes.
async fn probe_storage_health(
    config: &crate::config::Config,
    storage: &Arc<dyn StorageBackend>,
) -> CheckStatus {
    let probed = probe_storage_connectivity(config, storage).await;
    if probed.status == STATUS_HEALTHY
        && crate::storage::failure::refused_for_space_within(
            crate::storage::failure::STORAGE_FULL_SIGNAL_WINDOW,
        )
    {
        return CheckStatus {
            status: STATUS_UNHEALTHY.to_string(),
            message: Some(STORAGE_FULL_CHECK_MESSAGE.to_string()),
        };
    }
    probed
}

async fn probe_storage_connectivity(
    config: &crate::config::Config,
    storage: &Arc<dyn StorageBackend>,
) -> CheckStatus {
    match config.storage_backend.as_str() {
        "filesystem" => {
            // storage_path is from server config, not user input, but we
            // canonicalize and verify the probe stays under the base dir.
            let storage_base = match std::path::Path::new(&config.storage_path).canonicalize() {
                Ok(p) => p,
                Err(e) => return unhealthy_filesystem_storage("Storage path not accessible", &e),
            };
            // Unique per-call probe filename so concurrent /health requests
            // never share a file (which previously caused spurious 503s).
            let probe_path = storage_base.join(format!(".health-probe-{}", uuid::Uuid::new_v4()));
            if !probe_path.starts_with(&storage_base) {
                return CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some("Storage probe path escaped base directory".to_string()),
                };
            }
            // A write-only probe proves the writability failure modes that
            // matter (RO/full/unmounted/perms). Read-back is intentionally
            // dropped: it added nothing a liveness probe needs and was the
            // source of the cross-request data dependency.
            match tokio::time::timeout(STORAGE_PROBE_TIMEOUT, tokio::fs::write(&probe_path, b"ok"))
                .await
            {
                Ok(Ok(())) => {
                    let _ = tokio::fs::remove_file(&probe_path).await;
                    CheckStatus {
                        status: STATUS_HEALTHY.to_string(),
                        message: None,
                    }
                }
                Ok(Err(e)) => unhealthy_filesystem_storage("Storage write failed", &e),
                // A hung volume (a stalled NFS mount) blocks every request
                // that touches it; report it rather than waiting with it.
                Err(_) => CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some(format!(
                        "Storage write timed out ({}s)",
                        STORAGE_PROBE_TIMEOUT.as_secs()
                    )),
                },
            }
        }
        "s3" | "gcs" | "azure" => {
            // Perform a real connectivity probe, bounded by
            // STORAGE_PROBE_TIMEOUT, so a slow or hung backend does not block
            // the health endpoint (#5649).
            let probe = storage.health_check();
            match tokio::time::timeout(STORAGE_PROBE_TIMEOUT, probe).await {
                Ok(Ok(())) => CheckStatus {
                    status: STATUS_HEALTHY.to_string(),
                    message: None,
                },
                // /health and /healthz are unauthenticated, so the message
                // must never name the storage endpoint, bucket or key. Each
                // backend keeps request URLs out of its errors; this strips
                // any URL that still slips through.
                Ok(Err(e)) => CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some(format!(
                        "{} storage probe failed: {}",
                        config.storage_backend,
                        redact_storage_urls(&e.to_string())
                    )),
                },
                Err(_) => CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some(format!(
                        "{} storage probe timed out ({}s)",
                        config.storage_backend,
                        STORAGE_PROBE_TIMEOUT.as_secs()
                    )),
                },
            }
        }
        _ => CheckStatus {
            status: "unknown".to_string(),
            message: Some(format!("Unknown backend: {}", config.storage_backend)),
        },
    }
}

/// Prometheus metrics endpoint.
/// Renders all registered metrics from the metrics-exporter-prometheus recorder.
#[utoipa::path(
    get,
    path = "/metrics",
    context_path = "/api/v1/admin",
    tag = "health",
    responses(
        (status = 200, description = "Prometheus metrics in text format", content_type = "text/plain"),
    )
)]
pub async fn metrics(State(state): State<SharedState>) -> impl IntoResponse {
    let output = if let Some(ref handle) = state.metrics_handle {
        handle.render()
    } else {
        "# No metrics recorder installed\n".to_string()
    };

    (
        StatusCode::OK,
        [("content-type", "text/plain; charset=utf-8")],
        output,
    )
}

// ---------------------------------------------------------------------------
// Jemalloc heap profiling (only available with `--features profiling`)
// ---------------------------------------------------------------------------

/// Dump a jemalloc heap profile.
///
/// Requires the binary to be started with `_RJEM_MALLOC_CONF=prof:true` (or
/// the equivalent `MALLOC_CONF`). Returns a pprof-compatible heap profile
/// that can be analyzed with `jeprof` / `pprof`.
///
/// Query parameters:
/// - `activate` - if `"true"`, activate profiling at runtime (prof.active).
/// - `deactivate` - if `"true"`, deactivate profiling (prof.active = false).
/// - `dump` (default) - dump current profile to a temp file and return it.
#[cfg(feature = "profiling")]
pub async fn heap_profile(
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    use tikv_jemalloc_ctl::raw;

    // Activate profiling at runtime.
    if params.get("activate").map(|v| v == "true").unwrap_or(false) {
        let name = b"prof.active\0";
        let activated: bool = true;
        if let Err(e) = unsafe { raw::write(name, activated) } {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(axum::http::header::CONTENT_TYPE, "text/plain")],
                format!("Failed to activate profiling: {e}"),
            )
                .into_response();
        }
        return (StatusCode::OK, "profiling activated\n").into_response();
    }

    // Deactivate profiling.
    if params
        .get("deactivate")
        .map(|v| v == "true")
        .unwrap_or(false)
    {
        let name = b"prof.active\0";
        let deactivated: bool = false;
        if let Err(e) = unsafe { raw::write(name, deactivated) } {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(axum::http::header::CONTENT_TYPE, "text/plain")],
                format!("Failed to deactivate profiling: {e}"),
            )
                .into_response();
        }
        return (StatusCode::OK, "profiling deactivated\n").into_response();
    }

    // Dump heap profile.
    let path = format!("/tmp/ak_heap_{}.prof", std::process::id());
    let c_path = match std::ffi::CString::new(path.clone()) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("bad path: {e}")).into_response()
        }
    };

    let name = b"prof.dump\0";
    if let Err(e) = unsafe { raw::write(name, c_path.as_ptr() as *const std::ffi::c_char) } {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(axum::http::header::CONTENT_TYPE, "text/plain")],
            format!("Failed to dump profile: {e}\n\nHint: start with _RJEM_MALLOC_CONF=prof:true"),
        )
            .into_response();
    }

    match tokio::fs::read(&path).await {
        Ok(data) => {
            let _ = tokio::fs::remove_file(&path).await;
            (
                StatusCode::OK,
                [
                    (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        "attachment; filename=\"heap.prof\"",
                    ),
                ],
                data,
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to read profile: {e}"),
        )
            .into_response(),
    }
}

const DEFAULT_CPU_PROFILE_DURATION_SECS: u64 = 10;
const MAX_CPU_PROFILE_DURATION_SECS: u64 = 60;

fn parse_cpu_profile_duration(params: &HashMap<String, String>) -> Result<u64, &'static str> {
    let Some(raw) = params.get("duration") else {
        return Ok(DEFAULT_CPU_PROFILE_DURATION_SECS);
    };
    let duration = raw
        .parse::<u64>()
        .map_err(|_| "duration must be an integer number of seconds")?;
    if (1..=MAX_CPU_PROFILE_DURATION_SECS).contains(&duration) {
        Ok(duration)
    } else {
        Err("duration must be between 1 and 60 seconds")
    }
}

static CPU_PROFILE_LOCK: Mutex<()> = Mutex::const_new(());

#[cfg(all(feature = "profiling", not(target_os = "windows")))]
fn capture_cpu_profile(duration_secs: u64) -> Result<Vec<u8>, String> {
    use pprof::protos::Message;

    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(99)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .map_err(|e| format!("Failed to start CPU profiler: {e}"))?;

    std::thread::sleep(Duration::from_secs(duration_secs));

    let report = guard
        .report()
        .build()
        .map_err(|e| format!("Failed to build CPU profile: {e}"))?;
    let profile = report
        .pprof()
        .map_err(|e| format!("Failed to encode CPU profile: {e}"))?;
    let mut bytes = Vec::new();
    profile
        .encode(&mut bytes)
        .map_err(|e| format!("Failed to encode CPU profile: {e}"))?;
    Ok(bytes)
}

#[cfg(not(all(feature = "profiling", not(target_os = "windows"))))]
fn capture_cpu_profile(_duration_secs: u64) -> Result<Vec<u8>, String> {
    Err("CPU profiling is not enabled in this build".to_string())
}

async fn cpu_profile_with_capture(
    params: HashMap<String, String>,
    capture: fn(u64) -> Result<Vec<u8>, String>,
) -> axum::response::Response {
    let duration_secs = match parse_cpu_profile_duration(&params) {
        Ok(duration) => duration,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                [(axum::http::header::CONTENT_TYPE, "text/plain")],
                message,
            )
                .into_response()
        }
    };

    let permit = match CPU_PROFILE_LOCK.try_lock() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::CONFLICT,
                [(axum::http::header::CONTENT_TYPE, "text/plain")],
                "A CPU profile is already running",
            )
                .into_response()
        }
    };

    // Keep the guard with the sampler, not with this future: if the client
    // disconnects while the handler is awaiting the blocking task, dropping
    // the JoinHandle must not let a second profile start before this one ends.
    let bytes = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        capture(duration_secs)
    })
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(message)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(axum::http::header::CONTENT_TYPE, "text/plain")],
                message,
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(axum::http::header::CONTENT_TYPE, "text/plain")],
                format!("CPU profile task failed: {e}"),
            )
                .into_response()
        }
    };

    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"cpu.pb\"",
            ),
        ],
        bytes,
    )
        .into_response()
}

/// Capture a CPU profile (only available with `--features profiling`).
///
/// The optional `duration` query parameter is the number of seconds to sample,
/// from 1 to 60 (default 10). Only one profile can run at a time. The response
/// is a pprof-compatible protobuf; analyze it with `go tool pprof cpu.pb`.
pub async fn cpu_profile(
    axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>,
) -> impl IntoResponse {
    cpu_profile_with_capture(params, capture_cpu_profile).await
}

/// Memory statistics from jemalloc (available with `--features profiling`).
///
/// Returns a JSON object with allocated, active, resident, mapped, and
/// retained bytes.
#[cfg(feature = "profiling")]
pub async fn memory_stats() -> impl IntoResponse {
    use tikv_jemalloc_ctl::{epoch, stats};

    // Advance the jemalloc epoch to get fresh stats.
    let _ = epoch::advance();

    let allocated = stats::allocated::read().unwrap_or(0);
    let active = stats::active::read().unwrap_or(0);
    let resident = stats::resident::read().unwrap_or(0);
    let mapped = stats::mapped::read().unwrap_or(0);
    let retained = stats::retained::read().unwrap_or(0);

    axum::Json(serde_json::json!({
        "allocator": "jemalloc",
        "allocated_bytes": allocated,
        "active_bytes": active,
        "resident_bytes": resident,
        "mapped_bytes": mapped,
        "retained_bytes": retained,
    }))
}

#[derive(OpenApi)]
#[openapi(
    paths(health_check, readiness_check, liveness_check, metrics),
    components(schemas(
        HealthResponse,
        HealthChecks,
        CheckStatus,
        DbPoolStats,
        LivezResponse,
        ReadyzResponse,
        ReadyzChecks,
        ReadyzDependencies,
        DependencyStatus,
        SkippedStorageBackend,
        crate::services::crypto_report::CryptoReport,
        crate::services::crypto_report::TlsPath
    ))
)]
pub struct HealthApiDoc;

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // The test helpers below intentionally use TWO distinct status-string
    // vocabularies, matching what the production code emits:
    //
    //   * `healthy` / `unhealthy` for db / migrations / storage checks
    //     (anything that gates readiness or overall health)
    //   * `complete` / `incomplete` for setup_complete (informational only,
    //     intentionally NOT a readiness driver - see #889)
    //
    // The two vocabularies coexist on purpose. If you write a new test that
    // mixes them up (e.g. uses `unhealthy_check` for the setup_complete
    // field), the test passes for the wrong reason. The readyz tests below
    // drive `build_readyz_response` with `setup_required: bool` directly
    // rather than constructing a setup CheckStatus by hand, which avoids
    // the issue inside this module; the comment is here to warn anyone
    // adding new tests that bypass `build_readyz_response`.

    /// Serialises the tests that contend for the process-wide CPU profile
    /// lock. Taking that lock directly inside a test would make the tests
    /// order-dependent under `--test-threads` > 1.
    static CPU_PROFILE_TEST_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    #[test]
    fn cpu_profile_duration_is_bounded() {
        assert_eq!(
            parse_cpu_profile_duration(&HashMap::new()),
            Ok(DEFAULT_CPU_PROFILE_DURATION_SECS)
        );
        for (raw, expected) in [("1", 1), ("30", 30), ("60", MAX_CPU_PROFILE_DURATION_SECS)] {
            let params = HashMap::from([("duration".to_string(), raw.to_string())]);
            assert_eq!(parse_cpu_profile_duration(&params), Ok(expected));
        }
        for raw in ["0", "61", "-1", "abc", ""] {
            let params = HashMap::from([("duration".to_string(), raw.to_string())]);
            assert!(parse_cpu_profile_duration(&params).is_err(), "{raw}");
        }
    }

    #[tokio::test]
    async fn cpu_profile_rejects_invalid_duration_before_starting() {
        let params = HashMap::from([("duration".to_string(), "61".to_string())]);
        let response = cpu_profile(axum::extract::Query(params))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn cpu_profile_allows_one_capture_at_a_time() {
        let _test_guard = CPU_PROFILE_TEST_LOCK.lock().await;
        let _permit = CPU_PROFILE_LOCK.lock().await;
        let response = cpu_profile(axum::extract::Query(HashMap::new()))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[cfg(all(feature = "profiling", not(target_os = "windows")))]
    #[tokio::test]
    async fn cpu_profile_returns_pprof_data() {
        let _test_guard = CPU_PROFILE_TEST_LOCK.lock().await;
        let params = HashMap::from([("duration".to_string(), "1".to_string())]);
        let response = cpu_profile(axum::extract::Query(params))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "application/octet-stream"
        );
    }

    #[cfg(not(all(feature = "profiling", not(target_os = "windows"))))]
    #[tokio::test]
    async fn cpu_profile_reports_disabled_feature() {
        let _test_guard = CPU_PROFILE_TEST_LOCK.lock().await;
        let response = cpu_profile(axum::extract::Query(HashMap::new()))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    fn successful_cpu_capture(_duration_secs: u64) -> Result<Vec<u8>, String> {
        Ok(vec![1, 2, 3, 4])
    }

    fn panicking_cpu_capture(_duration_secs: u64) -> Result<Vec<u8>, String> {
        panic!("simulated sampler panic")
    }

    #[tokio::test]
    async fn cpu_profile_returns_captured_bytes() {
        let _test_guard = CPU_PROFILE_TEST_LOCK.lock().await;
        let response = cpu_profile_with_capture(HashMap::new(), successful_cpu_capture).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "application/octet-stream"
        );
        #[allow(clippy::disallowed_methods)]
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), &[1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn cpu_profile_reports_join_failure() {
        let _test_guard = CPU_PROFILE_TEST_LOCK.lock().await;
        let response = cpu_profile_with_capture(HashMap::new(), panicking_cpu_capture).await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        #[allow(clippy::disallowed_methods)]
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("CPU profile task failed"),
            "unexpected body: {}",
            String::from_utf8_lossy(&body)
        );
    }

    fn no_dependencies() -> ReadyzDependencies {
        ReadyzDependencies {
            opensearch: DependencyStatus::not_configured(false),
            storage: DependencyStatus::not_configured(false),
            scanner: DependencyStatus::not_configured(false),
            ldap: DependencyStatus::not_configured(false),
        }
    }

    fn healthy_check() -> CheckStatus {
        CheckStatus {
            status: STATUS_HEALTHY.to_string(),
            message: None,
        }
    }

    fn sample_pool_stats() -> DbPoolStats {
        DbPoolStats {
            max_connections: 20,
            idle_connections: 15,
            active_connections: 5,
            size: 20,
        }
    }

    /// #2478: the internal-service health probe (`TRIVY_URL` /
    /// `OPENSCAP_URL`) must be in the **trusted-internal** client class,
    /// not the fail-closed upstream class. Discriminating check: the
    /// per-hop redirect policy is wired per trust class, and a redirect to
    /// a private RFC1918 target is rejected by the upstream class but
    /// permitted by the trusted-internal class. Serve a `302` to a private
    /// address from a loopback listener (the entry hop uses an IP literal,
    /// which never consults the DNS resolver — mirroring
    /// `http_client.rs::test_webhook_client_refuses_redirect_to_metadata`)
    /// and assert the probe client does NOT fail with the redirect-policy
    /// rejection. With `base_client_builder` (the pre-#2478 code) this
    /// test fails with the "SSRF policy" redirect error.
    #[tokio::test]
    async fn test_service_probe_client_permits_private_redirect_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\n\
                          Location: http://10.255.255.9:9/healthz\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let client = service_probe_client();
        let url = format!("http://127.0.0.1:{}/healthz", addr.port());
        let result = client.get(&url).send().await;
        let _ = server.await;

        // Following the redirect means attempting to connect to
        // 10.255.255.9:9, which is expected to fail at the connect layer
        // (nothing routable there). The assertion is only that the
        // redirect POLICY did not reject the private target — that is
        // what distinguishes the trusted-internal class from the
        // fail-closed upstream class.
        if let Err(err) = result {
            assert!(
                !err.is_redirect() && !err.to_string().contains("SSRF"),
                "probe client must not reject a private redirect target \
                 (it must use the trusted-internal class), got: {err}"
            );
        }
    }

    /// #2478 companion: moving the probe to the trusted-internal class
    /// must NOT drop the SSRF guard entirely — a probe target resolving
    /// to loopback (e.g. `TRIVY_URL=http://localhost:...`) is still
    /// refused at DNS time, before any TCP connection. Mirrors the
    /// discriminating listener assertion in `http_client.rs`: an
    /// unguarded client WOULD connect to this listener, so asserting the
    /// listener never accepts a connection proves the resolver blocked
    /// the request.
    #[tokio::test]
    async fn test_service_probe_client_still_refuses_loopback_host() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let port = listener.local_addr().expect("local addr").port();

        let client = service_probe_client();
        let url = format!("http://localhost:{port}/healthz");
        let err = client
            .get(&url)
            .send()
            .await
            .expect_err("probe client must refuse a host resolving to loopback");
        assert!(
            err.is_connect()
                || err.is_request()
                || err.to_string().to_lowercase().contains("ssrf")
                || err.to_string().to_lowercase().contains("block"),
            "expected resolver rejection, got: {err}"
        );

        let accept_result =
            tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(
            accept_result.is_err(),
            "probe client must never connect to a loopback listener: {accept_result:?}"
        );
    }

    /// End-to-end regression guard: `check_service_health` against a live
    /// local endpoint returns `healthy` — the legitimate probe path still
    /// works after the trust-class change.
    #[tokio::test]
    async fn test_check_service_health_reports_healthy_on_200() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let status =
            check_service_health(&format!("http://127.0.0.1:{port}"), "/healthz", "Trivy").await;
        let _ = server.await;

        assert_eq!(status.status, STATUS_HEALTHY);
        assert!(status.message.is_none());
    }

    #[test]
    fn test_gate_detailed_health_fields_hidden_by_default() {
        // #2226: with detail disabled, commit/dirty/db_pool are all dropped so
        // the anonymous /health body cannot fingerprint the build or pool.
        let (db_pool, commit, dirty) = gate_detailed_health_fields(
            false,
            sample_pool_stats(),
            Some("da0aadeab497b1482181876931ab25933a6506d9".to_string()),
            Some(false),
        );
        assert!(db_pool.is_none());
        assert!(commit.is_none());
        assert!(dirty.is_none());
    }

    #[test]
    fn test_gate_detailed_health_fields_shown_when_enabled() {
        // With the operator opt-in, the detail is preserved verbatim.
        let (db_pool, commit, dirty) = gate_detailed_health_fields(
            true,
            sample_pool_stats(),
            Some("da0aadeab497b1482181876931ab25933a6506d9".to_string()),
            Some(true),
        );
        let pool = db_pool.expect("db_pool should be present when detailed");
        assert_eq!(pool.max_connections, 20);
        assert_eq!(
            commit.as_deref(),
            Some("da0aadeab497b1482181876931ab25933a6506d9")
        );
        assert_eq!(dirty, Some(true));
    }

    #[test]
    fn test_gate_detailed_health_fields_hidden_serializes_minimal() {
        // End-to-end on the response: gated-off fields are omitted from JSON
        // while status/version/checks/demo_mode remain for probes/dashboards.
        let (db_pool, commit, dirty) = gate_detailed_health_fields(
            false,
            sample_pool_stats(),
            Some("abc123".to_string()),
            Some(false),
        );
        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool,
            commit,
            dirty,
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"healthy\""));
        assert!(json.contains("\"version\":\"1.0.0\""));
        assert!(json.contains("\"database\""));
        assert!(!json.contains("\"db_pool\""));
        assert!(!json.contains("\"commit\""));
        assert!(!json.contains("\"dirty\""));
    }

    #[test]
    fn test_health_response_serialization() {
        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: CheckStatus {
                    status: STATUS_HEALTHY.to_string(),
                    message: Some("Connected".to_string()),
                },
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: Some(sample_pool_stats()),
            commit: None,
            dirty: None,
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"healthy\""));
        assert!(json.contains("\"version\":\"1.0.0\""));
        assert!(json.contains("\"database\""));
        assert!(json.contains("\"storage\""));
        assert!(json.contains("\"db_pool\""));
        assert!(json.contains("\"max_connections\":20"));
        // security_scanner is None, should be skipped
        assert!(!json.contains("\"security_scanner\""));
        // commit/dirty are None, should be skipped
        assert!(!json.contains("\"commit\""));
        assert!(!json.contains("\"dirty\""));
    }

    #[test]
    fn test_health_response_without_pool_stats() {
        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: None,
            dirty: None,
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(!json.contains("\"db_pool\""));
    }

    #[test]
    fn test_health_response_with_scanner() {
        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: Some(healthy_check()),
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: None,
            dirty: None,
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"security_scanner\""));
    }

    #[test]
    fn test_check_status_skip_none_message() {
        let status = healthy_check();
        let json = serde_json::to_string(&status).unwrap();
        assert!(!json.contains("message"));
    }

    #[test]
    fn test_check_status_with_message() {
        let status = CheckStatus {
            status: STATUS_UNHEALTHY.to_string(),
            message: Some("Connection refused".to_string()),
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"message\":\"Connection refused\""));
    }

    #[test]
    fn test_unhealthy_response_serialization() {
        let response = HealthResponse {
            status: STATUS_UNHEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some("Database connection failed: timeout".to_string()),
                },
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: None,
            dirty: None,
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"unhealthy\""));
        assert!(json.contains("Database connection failed"));
    }

    #[test]
    fn test_livez_response_serialization() {
        let response = LivezResponse {
            status: "ok".to_string(),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(json, r#"{"status":"ok"}"#);
    }

    fn unhealthy_check(message: &str) -> CheckStatus {
        CheckStatus {
            status: STATUS_UNHEALTHY.to_string(),
            message: Some(message.to_string()),
        }
    }

    fn setup_complete_check() -> CheckStatus {
        CheckStatus {
            status: SETUP_COMPLETE.to_string(),
            message: None,
        }
    }

    #[test]
    fn test_readyz_response_serialization() {
        let response = ReadyzResponse {
            status: "ready".to_string(),
            checks: ReadyzChecks {
                database: healthy_check(),
                migrations: healthy_check(),
                setup_complete: setup_complete_check(),
            },
            dependencies: no_dependencies(),
            failing: Vec::new(),
            degraded: Vec::new(),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"ready\""));
        assert!(json.contains("\"migrations\""));
        assert!(json.contains("\"setup_complete\""));
        assert!(json.contains("\"complete\""));
    }

    #[test]
    fn test_readyz_not_ready() {
        // Migrations failing should drive the response to not_ready / 503.
        let response = ReadyzResponse {
            status: "not_ready".to_string(),
            checks: ReadyzChecks {
                database: healthy_check(),
                migrations: unhealthy_check("No successful migrations found"),
                setup_complete: setup_complete_check(),
            },
            dependencies: no_dependencies(),
            failing: vec!["migrations".to_string()],
            degraded: Vec::new(),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"not_ready\""));
        assert!(json.contains("No successful migrations found"));
    }

    /// #5921: a replica draining for shutdown answers 503 naming only the
    /// reason, with nothing probed, and keeps reporting the setup state.
    #[test]
    fn draining_fails_readiness_and_names_only_the_reason() {
        for setup_required in [false, true] {
            let (code, response) = draining_response(setup_required);
            assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.status, "not_ready");
            assert_eq!(response.failing, vec![SHUTTING_DOWN.to_string()]);
            assert!(response.degraded.is_empty());
            assert_eq!(response.checks.database.status, STATUS_NOT_CHECKED);
            assert_eq!(response.checks.migrations.status, STATUS_NOT_CHECKED);
            assert_eq!(response.dependencies.storage.status, STATUS_NOT_CHECKED);
            assert_eq!(
                response.checks.setup_complete.status,
                if setup_required {
                    SETUP_INCOMPLETE
                } else {
                    SETUP_COMPLETE
                }
            );
        }
    }

    /// Regression for #889: when only `setup_required` is true, the readiness
    /// decision must remain "ready" so Kubernetes does not restart the pod
    /// and kick the operator out of `kubectl exec` while they change the
    /// default admin password.
    ///
    /// Drives `build_readyz_response` directly - the same pure function the
    /// handler runs after performing its DB queries - so a future regression
    /// that re-adds setup_complete to the all-healthy gate will fail this
    /// test, not just a copy of the response shape.
    #[test]
    fn test_build_readyz_response_ready_when_only_setup_incomplete() {
        let (status_code, response) = build_readyz_response(
            healthy_check(),
            healthy_check(),
            true, // setup_required
            no_dependencies(),
        );

        // The actual handler decision: 200 OK, status="ready".
        assert_eq!(
            status_code,
            StatusCode::OK,
            "setup_required must NOT drive 503 (#889)"
        );
        assert_eq!(response.status, "ready");

        // The informational setup field still surfaces the condition.
        assert_eq!(response.checks.setup_complete.status, SETUP_INCOMPLETE);
        assert_eq!(
            response.checks.setup_complete.message.as_deref(),
            Some("Admin password change required"),
        );
    }

    /// Symmetric: when setup is complete and everything is healthy, the
    /// handler returns 200 with status="ready" and `setup_complete=complete`.
    #[test]
    fn test_build_readyz_response_ready_when_all_complete() {
        let (status_code, response) = build_readyz_response(
            healthy_check(),
            healthy_check(),
            false, // setup_required
            no_dependencies(),
        );

        assert_eq!(status_code, StatusCode::OK);
        assert_eq!(response.status, "ready");
        assert_eq!(response.checks.setup_complete.status, SETUP_COMPLETE);
        assert!(response.checks.setup_complete.message.is_none());
    }

    /// An unhealthy database must always drive a not-ready response,
    /// regardless of whether setup is complete or incomplete. Exercises
    /// the same `build_readyz_response` the handler runs.
    #[test]
    fn test_build_readyz_response_not_ready_when_db_unhealthy_regardless_of_setup() {
        for setup_required in [false, true] {
            let (status_code, response) = build_readyz_response(
                unhealthy_check("Database unreachable: timeout"),
                healthy_check(),
                setup_required,
                no_dependencies(),
            );
            assert_eq!(
                status_code,
                StatusCode::SERVICE_UNAVAILABLE,
                "unhealthy db must drive 503 (setup_required={})",
                setup_required,
            );
            assert_eq!(response.status, "not_ready");
            assert_eq!(response.checks.database.status, STATUS_UNHEALTHY);
        }
    }

    /// Migrations failures also drive 503, regardless of setup state.
    #[test]
    fn test_build_readyz_response_not_ready_when_migrations_unhealthy() {
        for setup_required in [false, true] {
            let (status_code, response) = build_readyz_response(
                healthy_check(),
                unhealthy_check("No successful migrations found"),
                setup_required,
                no_dependencies(),
            );
            assert_eq!(status_code, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.status, "not_ready");
            assert_eq!(response.checks.migrations.status, STATUS_UNHEALTHY);
        }
    }

    #[test]
    fn test_is_ready_truth_table() {
        let healthy = healthy_check();
        let bad = unhealthy_check("nope");

        assert!(is_ready(&healthy, &healthy));
        assert!(!is_ready(&bad, &healthy));
        assert!(!is_ready(&healthy, &bad));
        assert!(!is_ready(&bad, &bad));
    }

    use async_trait::async_trait;
    use bytes::Bytes;

    /// Mock storage backend that reports healthy.
    struct HealthyMockBackend;

    #[async_trait]
    impl crate::storage::StorageBackend for HealthyMockBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(Bytes::new())
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(false)
        }
        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }
        async fn health_check(&self) -> crate::error::Result<()> {
            Ok(())
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    /// Mock storage backend that reports unhealthy.
    struct UnhealthyMockBackend;

    #[async_trait]
    impl crate::storage::StorageBackend for UnhealthyMockBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(Bytes::new())
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(false)
        }
        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }
        async fn health_check(&self) -> crate::error::Result<()> {
            Err(crate::error::AppError::Storage(
                "connection refused".to_string(),
            ))
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    fn test_config(backend: &str) -> crate::config::Config {
        crate::config::Config {
            storage_backend: backend.to_string(),
            gcs_bucket: Some("my-bucket".to_string()),
            ..crate::config::Config::test_config()
        }
    }

    /// Mock storage backend whose probe never answers: an object store that
    /// accepts the connection and then stalls (#5649).
    struct HangingMockBackend;

    #[async_trait]
    impl crate::storage::StorageBackend for HangingMockBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(Bytes::new())
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(false)
        }
        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }
        async fn health_check(&self) -> crate::error::Result<()> {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    /// #5649: a stalled object store is reported unhealthy within the 2s
    /// probe bound, not after the 5s it used to take.
    #[tokio::test]
    async fn test_storage_probe_is_bounded_to_two_seconds_5649() {
        crate::storage::failure::reset_failure_signal();
        let config = test_config("s3");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HangingMockBackend);
        let started = Instant::now();
        let status = probe_storage_health(&config, &storage).await;
        let took = started.elapsed();
        assert_eq!(status.status, STATUS_UNHEALTHY);
        assert!(
            took < Duration::from_millis(2500),
            "a stalled store must fail the probe within ~2s, took {took:?}"
        );
        assert!(status.message.unwrap().contains("timed out (2s)"));
    }

    /// #5650: a bucket at its quota still answers the connectivity probe, so
    /// the storage check is degraded by the writes that were refused, and
    /// clears once none has been refused for the signal window.
    #[tokio::test]
    async fn test_storage_check_is_degraded_after_an_out_of_space_refusal_5650() {
        let config = test_config("s3");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);
        crate::storage::failure::reset_failure_signal();
        assert_eq!(
            probe_storage_health(&config, &storage).await.status,
            STATUS_HEALTHY
        );

        // A 507 answered to a client is what records the refusal.
        let refused = crate::error::AppError::Storage(
            crate::storage::StorageFailure::Full.tag("Failed to put object"),
        );
        let _ = axum::response::IntoResponse::into_response(refused);
        let degraded = probe_storage_health(&config, &storage).await;
        assert_eq!(degraded.status, STATUS_UNHEALTHY);
        assert_eq!(
            degraded.message.as_deref(),
            Some(STORAGE_FULL_CHECK_MESSAGE)
        );

        crate::storage::failure::reset_failure_signal();
        assert_eq!(
            probe_storage_health(&config, &storage).await.status,
            STATUS_HEALTHY,
            "the check clears once writes stop being refused"
        );
    }

    /// #5649 / #5650: an unhealthy storage dependency does not make the
    /// replica unready (every replica shares the store), but `/readyz` names
    /// it under `degraded` so a probe reader sees it at a glance.
    #[test]
    fn test_readyz_reports_unhealthy_storage_as_degraded_5649() {
        let mut dependencies = no_dependencies();
        dependencies.storage = DependencyStatus::from_check(
            CheckStatus {
                status: STATUS_UNHEALTHY.to_string(),
                message: Some("s3 storage probe timed out (2s)".to_string()),
            },
            false,
            false,
        );
        let (status_code, response) =
            build_readyz_response(healthy_check(), healthy_check(), false, dependencies);
        assert_eq!(status_code, StatusCode::OK);
        assert_eq!(response.status, "ready");
        assert_eq!(response.degraded, vec!["storage".to_string()]);
        assert!(response.failing.is_empty());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["degraded"], serde_json::json!(["storage"]));
        assert_eq!(json["dependencies"]["storage"]["status"], STATUS_UNHEALTHY);

        let (_, healthy) =
            build_readyz_response(healthy_check(), healthy_check(), false, no_dependencies());
        let json = serde_json::to_value(&healthy).unwrap();
        assert!(
            json.get("degraded").is_none(),
            "omitted when nothing is degraded"
        );
    }

    #[tokio::test]
    async fn test_storage_health_gcs_healthy() {
        let config = test_config("gcs");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);
        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "healthy");
    }

    #[tokio::test]
    async fn test_storage_health_gcs_unhealthy() {
        let config = test_config("gcs");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(UnhealthyMockBackend);
        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "unhealthy");
        assert!(status.message.unwrap().contains("connection refused"));
    }

    /// A GCS backend pointed at a dead custom endpoint fails its probe in
    /// transport. The unauthenticated health JSON must not name the endpoint
    /// host, the bucket or the probe object key.
    #[tokio::test]
    async fn test_storage_health_gcs_transport_failure_omits_the_request_url() {
        let bucket = "health-redaction-probe-bucket";
        let config = crate::config::Config {
            storage_backend: "gcs".to_string(),
            gcs_bucket: Some(bucket.to_string()),
            ..crate::config::Config::test_config()
        };
        let backend = crate::storage::gcs::GcsBackend::new(crate::storage::gcs::GcsConfig {
            bucket: bucket.to_string(),
            project_id: None,
            service_account_email: None,
            private_key: None,
            redirect_downloads: false,
            signed_url_expiry: Duration::from_secs(3600),
            path_format: crate::storage::path_format::StoragePathFormat::Native,
            // Port 1 on loopback has no listener: a fast transport failure.
            endpoint: Some("http://127.0.0.1:1".to_string()),
        })
        .await
        .expect("backend builds");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(backend);

        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "unhealthy");
        let body = serde_json::to_string(&status).expect("serializes");
        for secret in ["127.0.0.1", bucket, ".health-probe", "http://"] {
            assert!(
                !body.contains(secret),
                "health JSON must not carry the request URL ({secret}): {body}"
            );
        }
    }

    /// Whatever a backend's error says, the health message drops any URL.
    #[tokio::test]
    async fn test_storage_health_strips_a_url_from_the_backend_error() {
        struct UrlEchoingBackend;
        #[async_trait]
        impl crate::storage::StorageBackend for UrlEchoingBackend {
            async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
                Ok(())
            }
            async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
                Ok(Bytes::new())
            }
            async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
                Ok(false)
            }
            async fn delete(&self, _key: &str) -> crate::error::Result<()> {
                Ok(())
            }
            async fn health_check(&self) -> crate::error::Result<()> {
                Err(crate::error::AppError::Storage(
                    "request failed for url (https://storage.internal.example:9000/private-bucket/.health-probe)"
                        .to_string(),
                ))
            }
            async fn put_stream(
                &self,
                key: &str,
                stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
            ) -> crate::error::Result<crate::storage::PutStreamResult> {
                crate::storage::buffered_put_stream_fallback(self, key, stream).await
            }
        }

        for backend in ["s3", "gcs", "azure"] {
            let config = test_config(backend);
            let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(UrlEchoingBackend);
            let message = probe_storage_health(&config, &storage)
                .await
                .message
                .expect("unhealthy carries a message");
            assert!(message.contains("request failed"), "{message}");
            for secret in [
                "storage.internal.example",
                "private-bucket",
                ".health-probe",
            ] {
                assert!(!message.contains(secret), "{backend}: {message}");
            }
        }
    }

    /// The S3 diagnostics' documentation and example links stay readable.
    #[test]
    fn test_redact_storage_urls_keeps_the_guidance_links() {
        let text = "See docs at https://artifactkeeper.com/docs/deployment/s3 \
                    (e.g. https://s3.example.com:9000) after GET \
                    http://minio.internal:9000/bucket/key?x=1 failed";
        let redacted = redact_storage_urls(text);
        assert!(redacted.contains("https://artifactkeeper.com/docs/deployment/s3"));
        assert!(redacted.contains("https://s3.example.com:9000"));
        assert!(!redacted.contains("minio.internal"), "{redacted}");
        assert!(redacted.contains("<url>"), "{redacted}");
    }

    #[tokio::test]
    async fn test_storage_health_s3_healthy() {
        let config = test_config("s3");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);
        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "healthy");
    }

    #[tokio::test]
    async fn test_storage_health_s3_unhealthy() {
        let config = test_config("s3");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(UnhealthyMockBackend);
        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "unhealthy");
        assert!(status.message.unwrap().contains("connection refused"));
    }

    #[tokio::test]
    async fn test_storage_health_azure_healthy() {
        let config = test_config("azure");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);
        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "healthy");
    }

    #[tokio::test]
    async fn test_storage_health_unknown_backend() {
        let config = test_config("ftp");
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);
        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, "unknown");
        assert!(status.message.unwrap().contains("Unknown backend: ftp"));
    }

    // -----------------------------------------------------------------------
    // #4530: backends skipped at startup surface on /health
    // -----------------------------------------------------------------------

    /// A healthy registry produces an EMPTY list, and the field is omitted from
    /// JSON so nothing changes for a deployment that never skipped a backend.
    #[test]
    fn test_skipped_storage_backends_empty_4530() {
        let entries = skipped_storage_backends(&HashMap::new());
        assert!(entries.is_empty());

        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: None,
            dirty: None,
            skipped_storage_backends: entries,
            crypto: None,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(
            !json.contains("skipped_storage_backends"),
            "an empty list must be omitted, got: {json}"
        );
    }

    /// A skipped backend is named with its configuration error, and the list is
    /// sorted by backend name so the body is stable across scrapes.
    #[test]
    fn test_skipped_storage_backends_names_and_sorts_4530() {
        let mut skipped = HashMap::new();
        skipped.insert(
            "s3".to_string(),
            "S3_PUBLIC_ENDPOINT is invalid".to_string(),
        );
        skipped.insert("gcs".to_string(), "GCS_PROJECT_ID not set".to_string());

        let entries = skipped_storage_backends(&skipped);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].backend, "gcs");
        assert_eq!(entries[0].error, "GCS_PROJECT_ID not set");
        assert_eq!(entries[1].backend, "s3");
        assert_eq!(entries[1].error, "S3_PUBLIC_ENDPOINT is invalid");

        // And it round-trips through the response JSON that a probe reads.
        let response = HealthResponse {
            status: STATUS_UNHEALTHY.to_string(),
            version: "1.0.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: None,
            dirty: None,
            skipped_storage_backends: entries,
            crypto: None,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"skipped_storage_backends\""));
        assert!(json.contains("\"backend\":\"s3\""));
        assert!(json.contains("S3_PUBLIC_ENDPOINT is invalid"));
    }

    #[test]
    fn test_db_pool_stats_serialization() {
        let stats = sample_pool_stats();
        let json = serde_json::to_string(&stats).unwrap();
        assert!(json.contains("\"max_connections\":20"));
        assert!(json.contains("\"idle_connections\":15"));
        assert!(json.contains("\"active_connections\":5"));
        assert!(json.contains("\"size\":20"));
    }

    #[test]
    fn test_health_response_with_commit_and_dirty() {
        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.1.0-rc.5".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: Some("abc1234def5678".to_string()),
            dirty: Some(true),
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"commit\":\"abc1234def5678\""));
        assert!(json.contains("\"dirty\":true"));
    }

    #[test]
    fn test_health_response_commit_omitted_when_none() {
        let response = HealthResponse {
            status: STATUS_HEALTHY.to_string(),
            version: "1.1.0".to_string(),
            demo_mode: false,
            checks: HealthChecks {
                database: healthy_check(),
                storage: healthy_check(),
                security_scanner: None,
                opensearch: None,
                ldap: None,
            },
            db_pool: None,
            commit: None,
            dirty: None,
            skipped_storage_backends: Vec::new(),
            crypto: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(!json.contains("\"commit\""));
        assert!(!json.contains("\"dirty\""));
    }

    // -----------------------------------------------------------------------
    // Filesystem storage-probe tests (issue #2019).
    //
    // These exercise `probe_storage_health` (the uncached inner probe) so they
    // are deterministic regardless of execution order; the process-wide TTL
    // cache is covered separately in `test_storage_health_ttl_cache`.
    // -----------------------------------------------------------------------

    fn fs_config(dir: &std::path::Path) -> crate::config::Config {
        crate::config::Config {
            storage_backend: "filesystem".to_string(),
            storage_path: dir.to_string_lossy().into_owned(),
            ..crate::config::Config::test_config()
        }
    }

    /// A healthy filesystem backend reports healthy, and the probe leaves no
    /// `.health-probe*` files behind (best-effort cleanup ran).
    #[tokio::test]
    async fn test_probe_storage_health_filesystem_healthy_no_leftover_files() {
        let dir = tempfile::tempdir().unwrap();
        let config = fs_config(dir.path());
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);

        let status = probe_storage_health(&config, &storage).await;
        assert_eq!(status.status, STATUS_HEALTHY);
        assert!(status.message.is_none());

        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".health-probe"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "probe left files behind: {:?}",
            leftovers.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );
    }

    /// An unwritable filesystem backend reports unhealthy. The probe directory
    /// is made read-only so the write fails (the failure mode k8s cares about:
    /// RO mount / missing permissions).
    #[cfg(unix)]
    #[tokio::test]
    async fn test_probe_storage_health_filesystem_unwritable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let config = fs_config(dir.path());
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);

        // Drop write permission on the storage dir so the probe write fails.
        let mut perms = std::fs::metadata(dir.path()).unwrap().permissions();
        perms.set_mode(0o500);
        std::fs::set_permissions(dir.path(), perms).unwrap();

        let status = probe_storage_health(&config, &storage).await;

        // Restore permissions so the tempdir can be cleaned up.
        let mut restore = std::fs::metadata(dir.path()).unwrap().permissions();
        restore.set_mode(0o700);
        std::fs::set_permissions(dir.path(), restore).unwrap();

        assert_eq!(status.status, STATUS_UNHEALTHY);
        // #3907: the fixed wording only, with neither the OS error text nor
        // the storage path that the raw `std::io::Error` would have carried.
        assert_eq!(status.message.as_deref(), Some("Storage write failed"));
    }

    /// #3907: a storage path that cannot be canonicalized reports unhealthy
    /// with a fixed message. The raw error names the configured path and the
    /// OS error (`No such file or directory`), neither of which may reach the
    /// detailed health payload.
    #[tokio::test]
    async fn test_probe_storage_health_filesystem_missing_path_does_not_echo_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("secret-internal-mount");
        let config = fs_config(&missing);
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);

        let status = probe_storage_health(&config, &storage).await;

        assert_eq!(status.status, STATUS_UNHEALTHY);
        let message = status.message.unwrap_or_default();
        assert_eq!(message, "Storage path not accessible");
        assert!(!message.contains("secret-internal-mount"));
        assert!(!message.contains("No such file"));
    }

    /// Regression guard for #2019: 40 concurrent filesystem probes against the
    /// same storage dir must ALL report healthy. On the old fixed-path code
    /// (`.health-probe` shared across calls with write -> read-back -> delete)
    /// this races - one call's `remove_file` deletes the file another call is
    /// reading (spurious ENOENT) or interleaved writes corrupt the read-back -
    /// producing spurious "unhealthy" results. The unique-per-call path removes
    /// the shared file, so every probe is independent.
    #[tokio::test]
    async fn test_probe_storage_health_filesystem_concurrent_all_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let config = Arc::new(fs_config(dir.path()));

        let mut handles = Vec::new();
        for _ in 0..40 {
            let config = Arc::clone(&config);
            handles.push(tokio::spawn(async move {
                let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);
                probe_storage_health(&config, &storage).await
            }));
        }

        let mut unhealthy = Vec::new();
        for h in handles {
            let status = h.await.unwrap();
            if status.status != STATUS_HEALTHY {
                unhealthy.push(status.message);
            }
        }
        assert!(
            unhealthy.is_empty(),
            "{} of 40 concurrent probes were not healthy: {:?}",
            unhealthy.len(),
            unhealthy
        );

        // No probe files should remain after the burst.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".health-probe"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "{} probe files left behind after concurrent burst",
            leftovers.len()
        );
    }

    /// The process-wide TTL cache returns a previously-cached result without
    /// re-probing, then refreshes after the entry expires. We seed the cache
    /// with a known value via `storage_health`, then mutate the cache's
    /// timestamp to simulate expiry and confirm a fresh probe runs.
    ///
    /// This test is `#[serial]`-free by construction: it owns the cache for the
    /// duration by clearing it first; other tests use `probe_storage_health`
    /// (uncached) so they cannot race this one through the shared cache.
    #[tokio::test]
    async fn test_storage_health_ttl_cache() {
        let dir = tempfile::tempdir().unwrap();
        let config = fs_config(dir.path());
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(HealthyMockBackend);

        // Start from a clean cache so we control its contents.
        *STORAGE_HEALTH_CACHE.lock().await = None;

        // First call populates the cache.
        let first = storage_health(&config, &storage).await;
        assert_eq!(first.status, STATUS_HEALTHY);
        {
            let cache = STORAGE_HEALTH_CACHE.lock().await;
            assert!(
                cache.is_some(),
                "first call should have populated the cache"
            );
        }

        // Overwrite the cache with a fresh-but-unhealthy sentinel; the next
        // call must return it WITHOUT re-probing (the probe would say healthy).
        {
            let mut cache = STORAGE_HEALTH_CACHE.lock().await;
            *cache = Some((
                Instant::now(),
                CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some("cached sentinel".to_string()),
                },
            ));
        }
        let cached = storage_health(&config, &storage).await;
        assert_eq!(
            cached.status, STATUS_UNHEALTHY,
            "fresh cache entry must be served without re-probing"
        );
        assert_eq!(cached.message.as_deref(), Some("cached sentinel"));

        // Expire the cached entry by backdating its timestamp; the next call
        // must re-probe and return the real (healthy) status.
        {
            let mut cache = STORAGE_HEALTH_CACHE.lock().await;
            let stale_at = Instant::now()
                .checked_sub(STORAGE_HEALTH_TTL + Duration::from_secs(1))
                .expect("test clock");
            if let Some((ref mut at, _)) = *cache {
                *at = stale_at;
            }
        }
        let refreshed = storage_health(&config, &storage).await;
        assert_eq!(
            refreshed.status, STATUS_HEALTHY,
            "expired cache entry must trigger a fresh probe"
        );

        // Leave the cache clean for any other consumer.
        *STORAGE_HEALTH_CACHE.lock().await = None;
    }

    // -----------------------------------------------------------------------
    // #3127: the unauthenticated, un-rate-limited `/health` must not fan out
    // one live dependency probe per request.
    //
    // The oracle here is deliberately "how many times did the dependency get
    // touched", not "did we call a cache wrapper": each sub-check is pointed
    // at a counting stub server (an HTTP listener for Trivy and OpenSearch, a
    // raw TCP listener for the LDAP directory) and the real `health_check`
    // handler is driven N times. A test that only asserted on the cache
    // internals would still pass if the handler stopped consulting them.
    // -----------------------------------------------------------------------

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};

    /// Serializes every test that touches the process-wide health caches.
    ///
    /// Those caches are `Lazy` statics shared by the entire test binary, so
    /// two tests seeding them concurrently would observe each other's
    /// entries and become order-dependent. Every cache-touching test takes
    /// this lock and starts from a cleared cache, which makes them
    /// deterministic in any order and under `--test-threads` > 1.
    static HEALTH_CACHE_TEST_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    /// Index of the end of the first complete HTTP request head in `buf`.
    fn request_head_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }

    /// A keep-alive-capable HTTP stub on loopback that counts accepted TCP
    /// connections and complete HTTP requests.
    struct CountingHttpStub {
        port: u16,
        conns: Arc<AtomicUsize>,
        reqs: Arc<AtomicUsize>,
        fail: Arc<AtomicBool>,
    }

    impl CountingHttpStub {
        fn conns(&self) -> usize {
            self.conns.load(AtomicOrdering::SeqCst)
        }
        fn reqs(&self) -> usize {
            self.reqs.load(AtomicOrdering::SeqCst)
        }
        /// Flip the stub to answering `500` so the dependency it stands in
        /// for looks genuinely broken.
        fn break_it(&self) {
            self.fail.store(true, AtomicOrdering::SeqCst);
        }
    }

    /// Spawn a [`CountingHttpStub`] that answers `200` with `body` until
    /// [`CountingHttpStub::break_it`] is called, then `500`.
    ///
    /// The connection is kept alive between requests, which is what makes
    /// the accepted-connection counter a usable oracle for "was one client
    /// (and therefore one connection pool) reused, or was a fresh
    /// `reqwest::Client` built per call".
    async fn spawn_counting_http_stub(body: &'static str) -> CountingHttpStub {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let port = listener.local_addr().expect("stub addr").port();
        let conns = Arc::new(AtomicUsize::new(0));
        let reqs = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(false));

        let (conns_t, reqs_t, fail_t) = (conns.clone(), reqs.clone(), fail.clone());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                conns_t.fetch_add(1, AtomicOrdering::SeqCst);
                let (reqs_c, fail_c) = (reqs_t.clone(), fail_t.clone());
                tokio::spawn(async move {
                    let mut acc: Vec<u8> = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => acc.extend_from_slice(&buf[..n]),
                        }
                        while let Some(end) = request_head_end(&acc) {
                            acc.drain(..end);
                            reqs_c.fetch_add(1, AtomicOrdering::SeqCst);
                            let (code, reason) = if fail_c.load(AtomicOrdering::SeqCst) {
                                (500, "Internal Server Error")
                            } else {
                                (200, "OK")
                            };
                            let resp = format!(
                                "HTTP/1.1 {code} {reason}\r\n\
                                 Content-Type: application/json\r\n\
                                 Content-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        CountingHttpStub {
            port,
            conns,
            reqs,
            fail,
        }
    }

    /// A raw TCP stub standing in for the LDAP directory. Counts accepted
    /// connections — i.e. directory binds attempted — then drops the socket
    /// so the bind fails fast instead of hanging until the 5s timeout.
    struct CountingTcpStub {
        port: u16,
        conns: Arc<AtomicUsize>,
    }

    impl CountingTcpStub {
        fn conns(&self) -> usize {
            self.conns.load(AtomicOrdering::SeqCst)
        }
    }

    async fn spawn_counting_tcp_stub() -> CountingTcpStub {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let port = listener.local_addr().expect("stub addr").port();
        let conns = Arc::new(AtomicUsize::new(0));

        let conns_t = conns.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                conns_t.fetch_add(1, AtomicOrdering::SeqCst);
                drop(sock);
            }
        });

        CountingTcpStub { port, conns }
    }

    /// `LdapConfig` reads the service-account credentials from the process
    /// environment, and `check_health` only performs a real directory bind
    /// when both are present — which is precisely the leg #3127 calls the
    /// sharpest. Set them for the duration of a test and restore them after.
    /// Always constructed while [`HEALTH_CACHE_TEST_LOCK`] is held.
    struct LdapBindEnvGuard {
        prev_dn: Option<String>,
        prev_pw: Option<String>,
    }

    impl LdapBindEnvGuard {
        fn set() -> Self {
            let prev_dn = std::env::var("LDAP_BIND_DN").ok();
            let prev_pw = std::env::var("LDAP_BIND_PASSWORD").ok();
            std::env::set_var("LDAP_BIND_DN", "cn=probe,dc=example,dc=com");
            std::env::set_var("LDAP_BIND_PASSWORD", "probe-secret");
            Self { prev_dn, prev_pw }
        }
    }

    impl Drop for LdapBindEnvGuard {
        fn drop(&mut self) {
            match &self.prev_dn {
                Some(v) => std::env::set_var("LDAP_BIND_DN", v),
                None => std::env::remove_var("LDAP_BIND_DN"),
            }
            match &self.prev_pw {
                Some(v) => std::env::set_var("LDAP_BIND_PASSWORD", v),
                None => std::env::remove_var("LDAP_BIND_PASSWORD"),
            }
        }
    }

    /// Build a real `SharedState` whose Trivy, OpenSearch and LDAP legs all
    /// point at the given loopback stub ports.
    fn fanout_state(
        pool: sqlx::PgPool,
        dir: &std::path::Path,
        trivy_port: u16,
        opensearch_port: u16,
        ldap_port: u16,
    ) -> crate::api::SharedState {
        let config = crate::config::Config {
            storage_backend: "filesystem".to_string(),
            storage_path: dir.to_string_lossy().into_owned(),
            trivy_url: Some(format!("http://127.0.0.1:{trivy_port}")),
            ldap_url: Some(format!("ldap://127.0.0.1:{ldap_port}")),
            ldap_base_dn: Some("dc=example,dc=com".to_string()),
            ..crate::config::Config::test_config()
        };
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(config.storage_path.clone()),
        );
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let mut state = crate::api::AppState::new(config, pool, storage, registry);
        state.search_service = Some(Arc::new(
            crate::services::opensearch_service::OpenSearchService::new(
                &format!("http://127.0.0.1:{opensearch_port}"),
                None,
                None,
                false,
            )
            .expect("build opensearch stub client"),
        ));
        Arc::new(state)
    }

    /// Drive `health_check` once and return the HTTP status it produced.
    async fn call_health(state: &crate::api::SharedState) -> StatusCode {
        use axum::response::IntoResponse as _;
        health_check(axum::extract::State(state.clone()))
            .await
            .into_response()
            .status()
    }

    /// Drive `health_check` once and return `(status, parsed body)`.
    ///
    /// streaming-invariant: test scaffolding exempt — the health response is
    /// a small bounded JSON document, not an artifact path (#1608). The limit
    /// is explicit so a runaway body still fails rather than OOMs.
    #[allow(clippy::disallowed_methods)]
    async fn call_health_json(state: &crate::api::SharedState) -> (StatusCode, serde_json::Value) {
        use axum::response::IntoResponse as _;
        let resp = health_check(axum::extract::State(state.clone()))
            .await
            .into_response();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read health body");
        (status, serde_json::from_slice(&bytes).expect("health json"))
    }

    /// #3127 core guard: repeated `/health` polling must touch each
    /// dependency ONCE per TTL window, not once per request.
    ///
    /// Ten sequential calls against the stubs. Pre-fix (an uncached probe per
    /// sub-check) this records 10 Trivy requests, 10 OpenSearch requests and
    /// 10 LDAP binds; with the TTL cache in place each counter is 1.
    #[tokio::test]
    async fn test_health_check_collapses_dependency_fanout_across_requests() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let _env = LdapBindEnvGuard::set();

        let trivy = spawn_counting_http_stub("{}").await;
        let opensearch = spawn_counting_http_stub("{\"status\":\"green\"}").await;
        let ldap = spawn_counting_tcp_stub().await;

        let dir = tempfile::tempdir().unwrap();
        let state = fanout_state(pool, dir.path(), trivy.port, opensearch.port, ldap.port);

        const POLLS: usize = 10;
        for _ in 0..POLLS {
            let _ = call_health(&state).await;
        }

        println!(
            "[#3127] {POLLS} sequential /health requests -> \
             trivy_probes={} opensearch_probes={} ldap_binds={}",
            trivy.reqs(),
            opensearch.reqs(),
            ldap.conns()
        );

        assert_eq!(
            trivy.reqs(),
            1,
            "{POLLS} /health requests must produce exactly 1 Trivy probe, got {}",
            trivy.reqs()
        );
        assert_eq!(
            opensearch.reqs(),
            1,
            "{POLLS} /health requests must produce exactly 1 OpenSearch \
             cluster-health query, got {}",
            opensearch.reqs()
        );
        assert_eq!(
            ldap.conns(),
            1,
            "{POLLS} /health requests must produce exactly 1 LDAP bind, got {}",
            ldap.conns()
        );

        reset_health_caches().await;
    }

    /// A concurrent burst — the shape an actual request storm takes — must
    /// also collapse to one probe per dependency. A cache that releases its
    /// lock before probing would let every request in a cold-cache burst
    /// through, so this pins the single-flight property specifically.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_health_check_collapses_dependency_fanout_under_concurrent_burst() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let _env = LdapBindEnvGuard::set();

        let trivy = spawn_counting_http_stub("{}").await;
        let opensearch = spawn_counting_http_stub("{\"status\":\"green\"}").await;
        let ldap = spawn_counting_tcp_stub().await;

        let dir = tempfile::tempdir().unwrap();
        let state = fanout_state(pool, dir.path(), trivy.port, opensearch.port, ldap.port);

        const BURST: usize = 25;
        let mut tasks = Vec::with_capacity(BURST);
        for _ in 0..BURST {
            let state = state.clone();
            tasks.push(tokio::spawn(async move { call_health(&state).await }));
        }
        for t in tasks {
            let _ = t.await.expect("health task");
        }

        println!(
            "[#3127] {BURST} CONCURRENT /health requests -> \
             trivy_probes={} opensearch_probes={} ldap_binds={}",
            trivy.reqs(),
            opensearch.reqs(),
            ldap.conns()
        );

        assert_eq!(
            trivy.reqs(),
            1,
            "a concurrent burst must still produce 1 Trivy probe, got {}",
            trivy.reqs()
        );
        assert_eq!(
            opensearch.reqs(),
            1,
            "a concurrent burst must still produce 1 OpenSearch query, got {}",
            opensearch.reqs()
        );
        assert_eq!(
            ldap.conns(),
            1,
            "a concurrent burst must still produce 1 LDAP bind, got {}",
            ldap.conns()
        );

        reset_health_caches().await;
    }

    /// The probe client must be built once and reused, not rebuilt per call
    /// (each rebuild re-reads `CUSTOM_CA_CERT_PATH` with a blocking
    /// `std::fs::read` on the async runtime and throws away the connection
    /// pool).
    ///
    /// Oracle: connection reuse. `check_service_health` is the *uncached*
    /// inner probe, so five sequential calls always make five HTTP requests;
    /// what changes is how many TCP connections they need. A fresh
    /// `reqwest::Client` per call means a fresh pool per call, so five
    /// connections. One shared client keeps the connection alive and needs
    /// exactly one.
    #[tokio::test]
    async fn test_service_probe_client_is_reused_across_probes() {
        let stub = spawn_counting_http_stub("{}").await;
        let base = format!("http://127.0.0.1:{}", stub.port);

        const PROBES: usize = 5;
        for _ in 0..PROBES {
            let status = check_service_health(&base, "/healthz", "Trivy").await;
            assert_eq!(status.status, STATUS_HEALTHY);
        }

        println!(
            "[#3127] {PROBES} uncached Trivy probes -> \
             http_requests={} tcp_connections={}",
            stub.reqs(),
            stub.conns()
        );

        assert_eq!(stub.reqs(), PROBES, "each probe must issue one request");
        assert_eq!(
            stub.conns(),
            1,
            "the probe client must be built once and reused: {PROBES} probes \
             opened {} TCP connections, meaning a new client (and a new \
             connection pool, and a re-read of the CA bundle) per call",
            stub.conns()
        );
    }

    /// Positive control (i): caching must not make `/health` claim health it
    /// does not have. With the OpenSearch dependency answering 500, `/health`
    /// reports 503 and names the broken legs in the body.
    #[tokio::test]
    async fn test_health_check_reports_unhealthy_when_dependency_is_down() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let _env = LdapBindEnvGuard::set();

        let trivy = spawn_counting_http_stub("{}").await;
        let opensearch = spawn_counting_http_stub("{\"status\":\"green\"}").await;
        let ldap = spawn_counting_tcp_stub().await;
        trivy.break_it();
        opensearch.break_it();

        let dir = tempfile::tempdir().unwrap();
        let state = fanout_state(pool, dir.path(), trivy.port, opensearch.port, ldap.port);

        let (status, body) = call_health_json(&state).await;
        println!("[#3127] dependency down -> status={status} body={body}");

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a genuinely broken dependency must still produce a 503"
        );
        assert_eq!(body["status"], STATUS_UNHEALTHY);
        assert_ne!(
            body["checks"]["opensearch"]["status"], STATUS_HEALTHY,
            "a 500 from OpenSearch must not be reported as healthy"
        );
        assert_ne!(
            body["checks"]["security_scanner"]["status"], STATUS_HEALTHY,
            "a 500 from Trivy must not be reported as healthy"
        );
        assert_eq!(
            body["checks"]["ldap"]["status"], STATUS_UNHEALTHY,
            "a directory that resets the connection must be reported unhealthy"
        );

        reset_health_caches().await;
    }

    /// #6733: `/health` carries a `crypto` block with one entry per TLS
    /// path, Postgres reported classical, and the linked library's version
    /// only with `EXPOSE_DETAILED_HEALTH`. It never changes `status`.
    #[tokio::test]
    async fn test_health_reports_crypto_per_tls_path_6733() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_string_lossy().into_owned();
        let public = crate::api::handlers::test_db_helpers::build_state(pool.clone(), &path);
        let detailed = crate::api::handlers::test_db_helpers::build_state_with(pool, &path, |c| {
            c.expose_detailed_health = true
        });

        let (status, body) = call_health_json(&public).await;
        // Informational only: the crypto block never changes the verdict.
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], STATUS_HEALTHY);
        let crypto = &body["crypto"];
        for key in ["rustls", "native_tls", "postgres"] {
            assert!(crypto[key].is_object(), "crypto.{key} missing: {crypto}");
            assert!(crypto[key]["used_by"].is_array(), "{key}: {crypto}");
        }
        assert_eq!(crypto["postgres"]["library"], "ring");
        assert_eq!(crypto["postgres"]["post_quantum"], false);
        assert!(
            crypto["native_tls"]["kx_groups"].is_array(),
            "the native-tls groups are measured: {crypto}"
        );
        assert!(
            crypto["native_tls"].get("version").is_none(),
            "the library version is detailed-only: {crypto}"
        );

        let (status, body) = call_health_json(&detailed).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], STATUS_HEALTHY);
        assert!(
            body["crypto"]["native_tls"].get("error").is_none(),
            "{}",
            body["crypto"]
        );
        if cfg!(target_os = "linux") {
            assert!(
                body["crypto"]["native_tls"]["version"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("OpenSSL")),
                "{}",
                body["crypto"]
            );
        }
    }

    /// Positive control (ii): the cache must not pin a stale `healthy`
    /// forever. A dependency that goes bad is served from cache inside the
    /// TTL window and surfaced as soon as the window expires.
    #[tokio::test]
    async fn test_health_check_surfaces_dependency_failure_after_ttl_expiry() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let _env = LdapBindEnvGuard::set();

        let trivy = spawn_counting_http_stub("{}").await;
        let opensearch = spawn_counting_http_stub("{\"status\":\"green\"}").await;
        let ldap = spawn_counting_tcp_stub().await;

        let dir = tempfile::tempdir().unwrap();
        let state = fanout_state(pool, dir.path(), trivy.port, opensearch.port, ldap.port);

        let (status, body) = call_health_json(&state).await;
        assert_eq!(status, StatusCode::OK, "healthy deps must produce a 200");
        assert_eq!(body["checks"]["opensearch"]["status"], STATUS_HEALTHY);

        // Dependency breaks. Inside the TTL window the cached result stands.
        opensearch.break_it();
        let (cached_status, cached_body) = call_health_json(&state).await;
        println!(
            "[#3127] dependency broke, within TTL -> status={cached_status} \
             opensearch={} (opensearch_probes={})",
            cached_body["checks"]["opensearch"]["status"],
            opensearch.reqs()
        );
        assert_eq!(
            cached_status,
            StatusCode::OK,
            "inside the TTL window the cached result is served"
        );
        assert_eq!(opensearch.reqs(), 1, "no re-probe inside the TTL window");

        // Expire every cached entry; the next poll must re-probe and report
        // the real, now-broken state.
        expire_health_caches().await;
        let (expired_status, expired_body) = call_health_json(&state).await;
        println!(
            "[#3127] after TTL expiry -> status={expired_status} \
             opensearch={} (opensearch_probes={})",
            expired_body["checks"]["opensearch"]["status"],
            opensearch.reqs()
        );

        assert_eq!(
            expired_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "an expired cache entry must re-probe and surface the failure"
        );
        assert_ne!(
            expired_body["checks"]["opensearch"]["status"], STATUS_HEALTHY,
            "the broken dependency must be reported once the TTL lapses"
        );
        assert_eq!(
            opensearch.reqs(),
            2,
            "exactly one re-probe after expiry, got {} total",
            opensearch.reqs()
        );

        reset_health_caches().await;
    }

    /// `cached_check` itself, driven against a caller-owned cache so the
    /// TTL and single-flight properties are pinned without touching any
    /// process-wide static: fresh entries are served without probing,
    /// expired ones re-probe, and a concurrent burst on a cold cache
    /// produces exactly one probe.
    #[tokio::test]
    async fn test_cached_check_ttl_and_single_flight() {
        let cache: HealthCache = Mutex::new(None);
        let probes = Arc::new(AtomicUsize::new(0));
        let ttl = Duration::from_secs(60);

        let probe = || {
            let probes = probes.clone();
            async move {
                probes.fetch_add(1, AtomicOrdering::SeqCst);
                // Yield so a burst genuinely interleaves rather than
                // completing inside one poll.
                tokio::task::yield_now().await;
                CheckStatus {
                    status: STATUS_HEALTHY.to_string(),
                    message: None,
                }
            }
        };

        // Cold cache -> one probe. Warm cache -> none.
        assert_eq!(
            cached_check(&cache, ttl, probe).await.status,
            STATUS_HEALTHY
        );
        assert_eq!(probes.load(AtomicOrdering::SeqCst), 1);
        for _ in 0..10 {
            let _ = cached_check(&cache, ttl, probe).await;
        }
        assert_eq!(
            probes.load(AtomicOrdering::SeqCst),
            1,
            "a fresh entry must be served without re-probing"
        );

        // A fresh entry is served verbatim, proving it came from the cache
        // and not from a re-run of the (healthy) probe.
        {
            let mut guard = cache.lock().await;
            *guard = Some((
                Instant::now(),
                CheckStatus {
                    status: STATUS_UNHEALTHY.to_string(),
                    message: Some("cached sentinel".to_string()),
                },
            ));
        }
        let served = cached_check(&cache, ttl, probe).await;
        assert_eq!(served.message.as_deref(), Some("cached sentinel"));
        assert_eq!(probes.load(AtomicOrdering::SeqCst), 1);

        // Backdate past the TTL -> exactly one refresh.
        {
            let mut guard = cache.lock().await;
            if let Some((ref mut at, _)) = *guard {
                *at = Instant::now()
                    .checked_sub(ttl + Duration::from_secs(1))
                    .expect("test clock");
            }
        }
        assert_eq!(
            cached_check(&cache, ttl, probe).await.status,
            STATUS_HEALTHY
        );
        assert_eq!(
            probes.load(AtomicOrdering::SeqCst),
            2,
            "an expired entry must trigger exactly one re-probe"
        );

        // Single flight: a burst against a cold cache probes once.
        let cache = Arc::new(Mutex::new(None));
        let probes = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..25 {
            let (cache, probes) = (cache.clone(), probes.clone());
            tasks.push(tokio::spawn(async move {
                cached_check(&cache, ttl, || {
                    let probes = probes.clone();
                    async move {
                        probes.fetch_add(1, AtomicOrdering::SeqCst);
                        tokio::task::yield_now().await;
                        CheckStatus {
                            status: STATUS_HEALTHY.to_string(),
                            message: None,
                        }
                    }
                })
                .await
            }));
        }
        for t in tasks {
            assert_eq!(t.await.expect("burst task").status, STATUS_HEALTHY);
        }
        assert_eq!(
            probes.load(AtomicOrdering::SeqCst),
            1,
            "a cold-cache burst must produce exactly one probe, got {}",
            probes.load(AtomicOrdering::SeqCst)
        );
    }

    /// A probe that never answers, counting how often `readyz_cached` runs it.
    fn hung_probe(
        probes: &Arc<AtomicUsize>,
    ) -> impl FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = CheckStatus> + Send>>
    {
        let probes = probes.clone();
        move || {
            probes.fetch_add(1, AtomicOrdering::SeqCst);
            Box::pin(std::future::pending())
        }
    }

    /// #4781: the outer `/readyz` deadline used to start before the cache
    /// lock was taken and the inner probe deadline only after, both 2 s, so
    /// any lock wait let the outer timer fire first and drop the probe
    /// before it stored its timeout. Holding the lock for 500 ms (an earlier
    /// prober that went away without storing) makes that gap deterministic
    /// under paused time: the timeout must still be cached, and the next
    /// call within the TTL must not probe again.
    #[tokio::test(start_paused = true)]
    async fn readyz_cached_stores_timeout_even_after_a_lock_wait() {
        let cache: Arc<HealthCache> = Arc::new(Mutex::new(None));
        let ttl = Duration::from_secs(60);
        let probes = Arc::new(AtomicUsize::new(0));

        let held = cache.clone().lock_owned().await;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            drop(held);
        });

        let start = tokio::time::Instant::now();
        let first = readyz_cached("OpenSearch", &cache, ttl, hung_probe(&probes)).await;
        let elapsed = start.elapsed();
        assert_eq!(first.status, STATUS_UNHEALTHY);
        assert_eq!(
            first.message.as_deref(),
            Some("OpenSearch probe timed out (2s)")
        );
        assert_eq!(probes.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(
            elapsed, READYZ_DEPENDENCY_TIMEOUT,
            "the probe deadline, not the later lock-wait one, ends the call"
        );
        assert!(
            cache.lock().await.is_some(),
            "the timed-out result must be cached"
        );

        let start = tokio::time::Instant::now();
        let second = readyz_cached("OpenSearch", &cache, ttl, hung_probe(&probes)).await;
        assert_eq!(second.message, first.message);
        assert_eq!(
            probes.load(AtomicOrdering::SeqCst),
            1,
            "a cached timeout is not paid again"
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// The lock wait stays bounded: a holder that never lets go costs the
    /// deadline plus the margin, and the waiter does not probe.
    #[tokio::test(start_paused = true)]
    async fn readyz_cached_bounds_the_lock_wait() {
        let cache: Arc<HealthCache> = Arc::new(Mutex::new(None));
        let probes = Arc::new(AtomicUsize::new(0));
        let _held = cache.clone().lock_owned().await;

        let start = tokio::time::Instant::now();
        let result = readyz_cached(
            "Scanner",
            &cache,
            Duration::from_secs(60),
            hung_probe(&probes),
        )
        .await;
        assert_eq!(result.status, STATUS_UNHEALTHY);
        assert_eq!(
            start.elapsed(),
            READYZ_DEPENDENCY_TIMEOUT + READYZ_LOCK_WAIT_MARGIN
        );
        assert_eq!(probes.load(AtomicOrdering::SeqCst), 0);
    }

    /// A healthy dependency is unchanged: answered at once, cached, probed once.
    #[tokio::test(start_paused = true)]
    async fn readyz_cached_healthy_probe_is_cached_and_immediate() {
        let cache: HealthCache = Mutex::new(None);
        let ttl = Duration::from_secs(60);
        let probes = Arc::new(AtomicUsize::new(0));
        let probe = || {
            let probes = probes.clone();
            async move {
                probes.fetch_add(1, AtomicOrdering::SeqCst);
                CheckStatus {
                    status: STATUS_HEALTHY.to_string(),
                    message: None,
                }
            }
        };

        let start = tokio::time::Instant::now();
        for _ in 0..3 {
            let check = readyz_cached("LDAP", &cache, ttl, probe).await;
            assert_eq!(check.status, STATUS_HEALTHY);
            assert!(check.message.is_none());
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(probes.load(AtomicOrdering::SeqCst), 1);
    }

    /// `/livez` must stay genuinely dependency-free: it is the probe
    /// Kubernetes uses to decide whether to restart the pod, so it must never
    /// touch Trivy, OpenSearch, the directory, storage or the database. The
    /// handler takes no `State` at all, and this pins the observable
    /// consequence.
    #[tokio::test]
    async fn test_liveness_check_touches_no_dependencies() {
        use axum::response::IntoResponse as _;

        let trivy = spawn_counting_http_stub("{}").await;
        let opensearch = spawn_counting_http_stub("{\"status\":\"green\"}").await;
        let ldap = spawn_counting_tcp_stub().await;

        for _ in 0..5 {
            let resp = liveness_check().await.into_response();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        println!(
            "[#3127] 5 /livez requests -> trivy_probes={} opensearch_probes={} \
             ldap_binds={}",
            trivy.reqs(),
            opensearch.reqs(),
            ldap.conns()
        );

        assert_eq!(trivy.reqs(), 0, "/livez must not probe the scanner");
        assert_eq!(opensearch.reqs(), 0, "/livez must not probe OpenSearch");
        assert_eq!(ldap.conns(), 0, "/livez must not bind to the directory");
    }

    // -----------------------------------------------------------------------
    // #4610: /readyz reports its dependencies and gates on search only when
    // READYZ_REQUIRE_SEARCH is set. Driven through a router so the status
    // code, body and handler are exercised together.
    // -----------------------------------------------------------------------

    /// A loopback port nothing listens on: bind, read the port, drop.
    async fn dead_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    fn readyz_state(
        pool: sqlx::PgPool,
        dir: &std::path::Path,
        opensearch_port: u16,
        require_search: bool,
    ) -> crate::api::SharedState {
        let config = crate::config::Config {
            storage_backend: "filesystem".to_string(),
            storage_path: dir.to_string_lossy().into_owned(),
            readyz_require_search: require_search,
            ..crate::config::Config::test_config()
        };
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(config.storage_path.clone()),
        );
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let mut state = crate::api::AppState::new(config, pool, storage, registry);
        state.search_service = Some(Arc::new(
            crate::services::opensearch_service::OpenSearchService::new(
                &format!("http://127.0.0.1:{opensearch_port}"),
                None,
                None,
                false,
            )
            .expect("opensearch client"),
        ));
        Arc::new(state)
    }

    /// GET /readyz through a router; returns status, parsed body, elapsed.
    #[allow(clippy::disallowed_methods)]
    async fn get_readyz(
        state: crate::api::SharedState,
    ) -> (StatusCode, serde_json::Value, Duration) {
        use tower::ServiceExt as _;
        let app = axum::Router::new()
            .route("/readyz", axum::routing::get(readiness_check))
            .with_state(state);
        let started = Instant::now();
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/readyz")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap(), elapsed)
    }

    /// A pool whose every query fails fast: nothing listens on port 1.
    fn unreachable_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(500))
            .connect_lazy("postgres://u:p@127.0.0.1:1/none")
            .unwrap()
    }

    #[tokio::test]
    async fn readyz_stays_ready_with_opensearch_down_and_reports_it() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let dir = tempfile::tempdir().unwrap();
        let state = readyz_state(pool, dir.path(), dead_port().await, false);

        let (status, body, elapsed) = get_readyz(state).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "ready");
        assert_eq!(body["dependencies"]["opensearch"]["status"], "unhealthy");
        assert_eq!(body["dependencies"]["opensearch"]["required"], false);
        assert_eq!(body["dependencies"]["storage"]["status"], "healthy");
        assert_eq!(body["dependencies"]["scanner"]["status"], "not_configured");
        assert_eq!(body["dependencies"]["ldap"]["status"], "not_configured");
        assert!(body.get("failing").is_none(), "{body}");
        assert!(
            body["dependencies"]["opensearch"].get("message").is_none(),
            "probe errors name internal hosts; hidden without EXPOSE_DETAILED_HEALTH: {body}"
        );
        assert!(
            elapsed < READYZ_DEPENDENCY_TIMEOUT + Duration::from_secs(1),
            "readyz must stay fast: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn readyz_require_search_makes_dead_opensearch_a_503_naming_it() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let dir = tempfile::tempdir().unwrap();
        let state = readyz_state(pool, dir.path(), dead_port().await, true);

        let (status, body, _) = get_readyz(state).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["status"], "not_ready");
        assert_eq!(body["failing"], serde_json::json!(["opensearch"]));
        assert_eq!(body["dependencies"]["opensearch"]["status"], "unhealthy");
        assert_eq!(body["dependencies"]["opensearch"]["required"], true);
        assert_eq!(body["checks"]["database"]["status"], "healthy");
    }

    #[tokio::test]
    async fn readyz_require_search_is_ready_when_opensearch_is_healthy() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        let opensearch = spawn_counting_http_stub("{\"status\":\"yellow\"}").await;
        let dir = tempfile::tempdir().unwrap();
        let state = readyz_state(pool, dir.path(), opensearch.port, true);

        let (status, body, _) = get_readyz(state).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["dependencies"]["opensearch"]["status"], "healthy");
    }

    /// OPENSEARCH_URL set, but startup could not reach the cluster and the
    /// server carries on without search: that is unhealthy, not
    /// "not configured", and gates readiness under the flag.
    #[tokio::test]
    async fn readyz_reports_search_that_failed_at_startup_as_unhealthy() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        for require_search in [false, true] {
            reset_health_caches().await;
            let dir = tempfile::tempdir().unwrap();
            let config = crate::config::Config {
                storage_backend: "filesystem".to_string(),
                storage_path: dir.path().to_string_lossy().into_owned(),
                opensearch_url: Some("http://127.0.0.1:1".to_string()),
                readyz_require_search: require_search,
                ..crate::config::Config::test_config()
            };
            let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
                crate::storage::filesystem::FilesystemStorage::new(config.storage_path.clone()),
            );
            let registry = Arc::new(crate::storage::StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".to_string(),
            ));
            let state = Arc::new(crate::api::AppState::new(
                config,
                pool.clone(),
                storage,
                registry,
            ));
            assert!(state.search_service.is_none());

            let (status, body, _) = get_readyz(state).await;
            assert_eq!(body["dependencies"]["opensearch"]["status"], "unhealthy");
            let expected = if require_search {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };
            assert_eq!(status, expected, "require_search={require_search}: {body}");
        }
    }

    /// A dependency that accepts connections but never answers costs one
    /// `/readyz` the deadline; the timed-out result is cached, so the next
    /// probe within the TTL answers at once.
    #[tokio::test]
    async fn readyz_hung_opensearch_costs_the_deadline_once_per_ttl() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        reset_health_caches().await;
        // Accepts TCP, never replies.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _hold = tokio::spawn(async move {
            let mut socks = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                socks.push(sock);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let state = readyz_state(pool, dir.path(), port, false);

        let (status, body, first) = get_readyz(state.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["dependencies"]["opensearch"]["status"], "unhealthy");
        assert!(
            first < READYZ_DEPENDENCY_TIMEOUT + Duration::from_secs(1),
            "bounded by the deadline: {first:?}"
        );
        let (_, body, second) = get_readyz(state).await;
        assert_eq!(body["dependencies"]["opensearch"]["status"], "unhealthy");
        assert!(
            second < Duration::from_millis(500),
            "the timeout is cached, not paid again: {second:?}"
        );
    }

    #[tokio::test]
    async fn readyz_database_down_is_503_regardless_of_search_flag() {
        let _lock = HEALTH_CACHE_TEST_LOCK.lock().await;
        for require_search in [false, true] {
            reset_health_caches().await;
            let opensearch = spawn_counting_http_stub("{\"status\":\"green\"}").await;
            let dir = tempfile::tempdir().unwrap();
            let state = readyz_state(
                unreachable_pool(),
                dir.path(),
                opensearch.port,
                require_search,
            );

            let (status, body, _) = get_readyz(state).await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "require_search={require_search}: {body}"
            );
            assert_eq!(body["status"], "not_ready");
            let failing = body["failing"].as_array().cloned().unwrap_or_default();
            assert!(failing.contains(&serde_json::json!("database")), "{body}");
            assert!(body["dependencies"].is_object(), "always present: {body}");
        }
    }

    /// #5651: a database that accepts the connection but never answers costs
    /// `/readyz` READYZ_DATABASE_TIMEOUT, once, not two sequential pool
    /// acquires; both checks report it.
    #[tokio::test]
    async fn readyz_database_probe_is_bounded_5651() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept and hold every connection without a byte of the protocol.
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_secs(30))
            .connect_lazy(&format!("postgres://u:p@127.0.0.1:{port}/db"))
            .unwrap();

        let started = std::time::Instant::now();
        let (db, migrations) = probe_readyz_database(&pool).await;
        let took = started.elapsed();

        assert!(
            took < READYZ_DATABASE_TIMEOUT + Duration::from_millis(500),
            "took {took:?}"
        );
        assert_eq!(db.status, STATUS_UNHEALTHY);
        assert_eq!(db.message.as_deref(), Some("Database check timed out (1s)"));
        assert_eq!(migrations.status, STATUS_UNHEALTHY);
        hold.abort();
    }
}
