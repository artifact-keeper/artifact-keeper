//! The storage health check behind `/health`, `/readyz` and the health monitor.
//!
//! All of them share one short-lived cached result, so polling one does not
//! add storage traffic for the others.

use std::sync::Arc;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use serde::Serialize;
use tokio::sync::Mutex;
use utoipa::ToSchema;

use crate::storage::StorageBackend;

/// Canonical status string for a healthy db / migrations / storage check.
/// Held as a module-private constant so the readiness gate (`is_ready`) and
/// the call sites that build `CheckStatus` agree on one spelling. If a future
/// cleanup ever renames this vocabulary, both ends move together rather than
/// drifting silently and making the gate return false for everything.
pub(crate) const STATUS_HEALTHY: &str = "healthy";

/// Canonical status string for an unhealthy db / migrations / storage check.
pub(crate) const STATUS_UNHEALTHY: &str = "unhealthy";

#[derive(Serialize, ToSchema)]
pub struct CheckStatus {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl Clone for CheckStatus {
    fn clone(&self) -> Self {
        CheckStatus {
            status: self.status.clone(),
            message: self.message.clone(),
        }
    }
}

/// One cached sub-check result: `(probed_at, status)`.
///
/// Guarded by a `tokio::sync::Mutex` rather than a `std::sync::Mutex` because
/// the guard is held across the probe `.await` (see [`cached_check`]).
pub(crate) type HealthCache = Mutex<Option<(Instant, CheckStatus)>>;

/// How long a storage-health result is reused before the disk/network probe
/// is performed again. `/health` and `/healthz` are polled frequently (k8s
/// probes plus dashboards); re-running the probe on every request causes
/// needless disk churn for the filesystem backend and needless network
/// round-trips for object stores. A short TTL keeps a genuinely-broken
/// backend detected within a few seconds while collapsing bursts of polling
/// into a single probe.
pub(crate) const STORAGE_HEALTH_TTL: Duration = Duration::from_secs(5);

/// Process-wide cache of the most recent storage-health probe result.
///
/// Stored as `(probed_at, status)`. Guarded by a `tokio::sync::Mutex` so the
/// short critical section never blocks the async runtime. The first poll after
/// a TTL expiry refreshes it; concurrent pollers that arrive while a fresh
/// entry exists return the cached value without touching the disk.
pub(crate) static STORAGE_HEALTH_CACHE: Lazy<HealthCache> = Lazy::new(|| Mutex::new(None));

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
pub(crate) async fn cached_check<F, Fut>(
    cache: &HealthCache,
    ttl: Duration,
    probe: F,
) -> CheckStatus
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
pub(crate) fn redact_storage_urls(text: &str) -> String {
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

/// How long `/readyz` waits for any one dependency probe. Probes run
/// concurrently and share the `/health` TTL caches, so a dead dependency
/// costs the probe at most this long, once per cache window.
pub(crate) const READYZ_DEPENDENCY_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the storage probe may take before the check reports the backend
/// unhealthy (#5649). The probe is one small write (filesystem) or one HEAD
/// (object stores). Two seconds matches `/readyz`'s per-dependency deadline
/// ([`READYZ_DEPENDENCY_TIMEOUT`]) and leaves room for a cross-region HEAD or
/// a credential refresh (IRSA, instance profile) without flapping, while
/// still reporting a stalled store promptly.
const STORAGE_PROBE_TIMEOUT: Duration = READYZ_DEPENDENCY_TIMEOUT;

/// Message for a storage check that a refused write marked degraded (#5650).
pub(crate) const STORAGE_FULL_CHECK_MESSAGE: &str =
    "storage backend refused writes for lack of space within the last 60s";

/// Probe the storage backend, then fold in what requests saw (#5650).
///
/// A connectivity probe cannot see a full bucket: the HEAD still succeeds.
/// Writes refused for lack of space are recorded where they are answered
/// (`507 STORAGE_FULL`, see [`crate::storage::failure`]), and for
/// [`crate::storage::failure::STORAGE_FULL_SIGNAL_WINDOW`] after the last one
/// the check is unhealthy even when the probe passes.
pub(crate) async fn probe_storage_health(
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
