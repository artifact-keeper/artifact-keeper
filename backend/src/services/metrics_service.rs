//! Prometheus metrics collection for business-level events.
//!
//! HTTP request instrumentation lives in `crate::api::middleware::metrics`.
//! This module provides helpers for recording domain-specific metrics such as
//! artifact uploads/downloads, security scans, backups, and storage gauges.
//!
//! The `metrics` facade can fan out to more than one recorder: `/metrics` is
//! always served from the Prometheus recorder, and when OTLP metrics export is
//! configured an OTel recorder is installed alongside it (#4337, see
//! [`install_otel_recorder`]). The handle returned by [`init_metrics`] keeps
//! rendering the Prometheus half.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use metrics::{counter, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};

/// The OpenTelemetry recorder handed over by `telemetry::init_tracing`, waiting
/// for [`init_metrics`] to install it beside the Prometheus recorder.
static PENDING_OTEL_RECORDER: Mutex<Option<Box<dyn metrics::Recorder + Send + Sync>>> =
    Mutex::new(None);

/// Name of the HTTP request latency histogram recorded by
/// `crate::api::middleware::metrics`.
pub const HTTP_REQUEST_DURATION_METRIC: &str = "ak_http_request_duration_seconds";

/// Bucket upper bounds (seconds) for [`HTTP_REQUEST_DURATION_METRIC`] (#3954).
///
/// Without explicit buckets `metrics-exporter-prometheus` renders a histogram
/// as a Prometheus *summary*: per-series quantiles pre-computed over the
/// exporter's own window, which cannot be aggregated across replicas, paths or
/// a chosen time range, so `histogram_quantile()` is unusable. Exporting
/// `_bucket{le=...}` series instead makes fleet-wide percentiles computable.
///
/// The range is sized for a registry: 5 ms covers a cached metadata hit, the
/// sub-second buckets cover database- and storage-bound requests, and the tail
/// out to 60 s covers upstream proxy fetches and large blob transfers.
pub const HTTP_REQUEST_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

/// Bucket upper bounds (seconds) for the scan queue wait and scan job duration
/// histograms. Bucketed for the same reason as the HTTP histogram: every
/// worker pod reports its own, and only buckets add up across pods. From a
/// same-process wake-up (100 ms) to a backlog of half an hour.
pub const SCAN_QUEUE_SECONDS_BUCKETS: &[f64] = &[
    0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0,
];

/// The configured (not yet installed) Prometheus builder: bucketed export of
/// the HTTP latency and scan queue histograms, defaults for everything else.
/// Split out of [`init_metrics`] so tests can build a local recorder from the
/// exact production configuration without installing a process-global one.
pub fn prometheus_builder() -> PrometheusBuilder {
    let builder = PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full(HTTP_REQUEST_DURATION_METRIC.to_string()),
            HTTP_REQUEST_DURATION_BUCKETS,
        )
        .expect("HTTP_REQUEST_DURATION_BUCKETS is a non-empty constant");
    ["ak_scan_queue_wait_seconds", "ak_scan_job_duration_seconds"]
        .into_iter()
        .fold(builder, |b, name| {
            b.set_buckets_for_metric(Matcher::Full(name.to_string()), SCAN_QUEUE_SECONDS_BUCKETS)
                .expect("SCAN_QUEUE_SECONDS_BUCKETS is a non-empty constant")
        })
}

/// Initialize the Prometheus metrics recorder and return the handle for rendering.
///
/// When OTLP metrics export is configured, `telemetry::init_tracing` (which
/// `main` runs first) has handed an OpenTelemetry recorder to
/// [`install_otel_recorder`]; the global recorder is then a fan-out of the
/// Prometheus recorder and that one, so `/metrics` reports exactly what it
/// does without OTLP. The `metrics` facade accepts one global recorder per
/// process, which is why both halves are installed here, once, rather than the
/// OTel half being added later.
pub fn init_metrics() -> PrometheusHandle {
    let otel = PENDING_OTEL_RECORDER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let (recorder, handle) = build_global_recorder(otel);
    metrics::set_global_recorder(recorder).expect("failed to install Prometheus recorder");
    handle
}

/// Publish `ak_build_info{version, git} 1` (#5656): the running build, for
/// dashboards that join it onto other series and for spotting a mixed-version
/// rollout. Called at startup, after the recorder is installed. It carries
/// `# HELP` text, like every family that is described.
pub fn publish_build_info() {
    metrics::describe_gauge!(
        "ak_build_info",
        "Always 1. The labels name the running build: version and git commit."
    );
    gauge!(
        "ak_build_info",
        "version" => crate::build_info::VERSION,
        "git" => crate::build_info::short_sha()
    )
    .set(1.0);
}

/// The recorder [`init_metrics`] installs: the Prometheus recorder alone, or a
/// fan-out of it and `otel`.
pub(crate) fn build_global_recorder(
    otel: Option<Box<dyn metrics::Recorder + Send + Sync>>,
) -> (Box<dyn metrics::Recorder + Sync>, PrometheusHandle) {
    let prometheus = prometheus_builder().build_recorder();
    let handle = prometheus.handle();
    let recorder: Box<dyn metrics::Recorder + Sync> = match otel {
        Some(otel) => Box::new(
            metrics_util::layers::FanoutBuilder::default()
                .add_recorder(prometheus)
                .add_recorder(otel)
                .build(),
        ),
        None => Box::new(prometheus),
    };
    (recorder, handle)
}

/// Hand the OpenTelemetry `metrics` recorder to [`init_metrics`] (#4337).
///
/// Called by `telemetry::init_tracing` when OTLP metrics export is enabled,
/// which `main` does before it calls [`init_metrics`] (the recorder must be in
/// place before the startup pool connect records anything, #4828). Nothing is
/// recorded to OTLP until [`init_metrics`] has installed the fan-out.
pub fn install_otel_recorder(otel: impl metrics::Recorder + Send + Sync + 'static) {
    *PENDING_OTEL_RECORDER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(otel));
}

/// Count one HTTP connection closed because the client did not deliver a
/// complete request head within `HTTP_HEADER_READ_TIMEOUT_SECS` (#4665): a
/// slow or stalled client, the slow-loris shape. Idle keep-alive connections
/// closed by `HTTP_KEEP_ALIVE_TIMEOUT_SECS` are not counted.
pub fn record_http_header_read_timeout() {
    counter!("ak_http_header_read_timeouts_total").increment(1);
}

/// Count one database pool connection failure (#4549), labelled by `stage`:
///
///   * `startup` — an initial pool-connect attempt failed at boot: Postgres
///     refusing sessions (`FATAL: sorry, too many clients already` seen from
///     this side as a connect error) or the attempt hitting
///     `DATABASE_ACQUIRE_TIMEOUT_SECS`. Each of the bounded startup retries
///     increments once, so a refusal storm shows its shape before the process
///     exits or recovers.
///   * `request` — a pool acquire timed out while serving a request and the
///     caller was answered `503 POOL_EXHAUSTED`.
///
/// The server-side `FATAL` lines themselves are only visible in the Postgres
/// log: a pool growth attempt that fails is absorbed by sqlx's internal
/// retry-until-acquire-timeout loop and leaves no other client-side trace.
/// Together the two stages cover the two places #4549's saturation became
/// visible — a replacement pod dying at startup and requests shedding load.
pub fn record_db_pool_connection_failure(stage: &'static str) {
    counter!("ak_db_pool_connection_failures_total", "stage" => stage.to_string()).increment(1);
}

/// Connections currently held open by the HTTP accept loop (#4676): every
/// accepted TCP connection, from accept until hyper finishes with it,
/// including idle keep-alive connections and ones still sending a request
/// head. A slow-connection hold shows as this gauge climbing while request
/// throughput does not.
pub const HTTP_CONNECTIONS_OPEN_METRIC: &str = "ak_http_connections_open";

/// Holds one unit of [`HTTP_CONNECTIONS_OPEN_METRIC`] for as long as it lives,
/// so a connection task that ends any way (return, panic, cancellation)
/// releases it.
pub struct OpenConnectionGuard(());

impl OpenConnectionGuard {
    pub fn open() -> Self {
        gauge!(HTTP_CONNECTIONS_OPEN_METRIC).increment(1.0);
        Self(())
    }
}

impl Drop for OpenConnectionGuard {
    fn drop(&mut self) {
        gauge!(HTTP_CONNECTIONS_OPEN_METRIC).decrement(1.0);
    }
}

/// Count one request refused with 429 by a rate limiter (#4676). `limiter` is
/// the limiter's fixed name (`login`, `login_global`, `token`, `auth`, `api`,
/// `registry_principal`, `registry_ip`, `search`, `presign`,
/// `password_change`, `upload`, `proxy_rescan`), never a key, user or address.
pub fn record_rate_limit_rejection(limiter: &'static str) {
    counter!("ak_rate_limit_rejections_total", "limiter" => limiter).increment(1);
}

/// Count one outbound URL refused by the SSRF guard (#4676), by the bounded
/// surface that asked: `upstream`, `webhook`, `sso`, `ldap`, `plugin`,
/// `peer`, `internal`. Recorded beside [`record_outbound_url_blocked`], whose
/// `label` is the caller's free-text field name; this one is the series to
/// alert on.
pub fn record_ssrf_block(surface: &'static str) {
    counter!("ak_ssrf_blocks_total", "surface" => surface).increment(1);
}

/// Where a rejected credential was presented, for `ak_auth_failures_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailureSurface {
    /// `POST /api/v1/auth/login`, and a Bearer JWT, API token or `X-API-Key`
    /// presented to any HTTP route.
    Api,
    /// HTTP Basic `username:password` presented to any HTTP route.
    Basic,
    /// The OCI credential exchange, `/v2/token`.
    V2Token,
    /// The CI OIDC token exchange, `POST /api/v1/auth/ci/token`.
    CiOidc,
    /// OIDC, SAML and LDAP sign-in.
    Sso,
}

impl AuthFailureSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Basic => "basic",
            Self::V2Token => "v2_token",
            Self::CiOidc => "ci_oidc",
            Self::Sso => "sso",
        }
    }
}

/// Why a credential was rejected, bucketed for `ak_auth_failures_total`. A
/// closed set so no username, token or message text can become a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailureReason {
    /// Wrong password for an account that can sign in locally (or a rejected
    /// LDAP bind).
    BadPassword,
    /// No account that can sign in with a password: unknown or inactive
    /// username, a federated account, or one with no stored password.
    UnknownUser,
    /// A token or assertion past its expiry.
    Expired,
    /// A wrong password against an account whose lockout is in force.
    Lockout,
    /// A token, assertion or header that did not validate.
    InvalidToken,
    /// A valid assertion that no policy admits (no CI OIDC mapping matches,
    /// or the identity provider's user is refused by the provider's rules).
    Scope,
}

impl AuthFailureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadPassword => "bad_password",
            Self::UnknownUser => "unknown_user",
            Self::Expired => "expired",
            Self::Lockout => "lockout",
            Self::InvalidToken => "invalid_token",
            Self::Scope => "scope",
        }
    }

    /// Bucket a rejected token's error: `Expired` when the validator said it
    /// had expired (`jsonwebtoken`'s `ExpiredSignature`, "API token expired",
    /// an expired SAML assertion), otherwise `fallback`. A message that does
    /// not commit either way ("Invalid or expired SSO state") is `fallback`.
    pub fn for_token_error(err: &crate::error::AppError, fallback: Self) -> Self {
        let message = err.to_string().to_ascii_lowercase();
        if message.contains("expired") && !message.contains("invalid or expired") {
            Self::Expired
        } else {
            fallback
        }
    }

    /// Bucket a local password rejection by the reason its audit event
    /// records (`auth_service::LoginFailure::reason`).
    pub fn for_login_audit_reason(reason: &str) -> Self {
        match reason {
            "invalid_password" => Self::BadPassword,
            "account_locked" => Self::Lockout,
            _ => Self::UnknownUser,
        }
    }
}

/// Count one rejected credential (#4676). Only a presented credential that
/// failed counts: a request with no credential at all, and a check that could
/// not complete (a 503 for a database outage or the bcrypt cap), do not.
pub fn record_auth_failure(surface: AuthFailureSurface, reason: AuthFailureReason) {
    counter!(
        "ak_auth_failures_total",
        "surface" => surface.as_str(),
        "reason" => reason.as_str(),
    )
    .increment(1);
}

/// [`record_auth_failure`] for an error a credential check returned, counted
/// only when the error is a credential or policy refusal (`Authentication`,
/// `Unauthorized`, `Authorization`), never for an outage or a malformed
/// request.
pub fn record_auth_failure_for_error(
    surface: AuthFailureSurface,
    err: &crate::error::AppError,
    fallback: AuthFailureReason,
) {
    use crate::error::AppError;
    if matches!(
        err,
        AppError::Authentication(_) | AppError::Unauthorized(_) | AppError::Authorization(_)
    ) {
        record_auth_failure(surface, AuthFailureReason::for_token_error(err, fallback));
    }
}

/// Count one proxy-scan decision on a pull (#4676). `verdict` is what the
/// pull was judged as (`clean`, `vulnerable`, `pending` for a first pull
/// served before its scan, `inconclusive` for an over-cap object or a scan
/// that could not finish); `action` is what was done with it (`served`,
/// `blocked` 403, `locked` 423, `recorded` for a record-only repository
/// serving a vulnerable verdict). A vulnerable verdict below the
/// repository's opted-in severity threshold is served as `clean`.
pub fn record_proxy_scan_verdict(verdict: &'static str, action: &'static str) {
    counter!(
        "ak_proxy_scan_verdicts_total",
        "verdict" => verdict,
        "action" => action,
    )
    .increment(1);
}

/// A proxied file that got no scan for now because the in-flight table had no
/// room (#5231): `423` under `fail_closed`, served `pending` otherwise. `limit`
/// names what was out of room.
pub fn record_proxy_scan_queue_refused(limit: &'static str) {
    counter!("ak_proxy_scan_queue_refused_total", "limit" => limit).increment(1);
}

/// A re-grade of a proxied file whose verdict, graded against the previous
/// vulnerability-DB build, decided a pull under the DB-update grace (#6300).
/// `outcome` is `queued` (a scan-queue job), `started` (in this process,
/// running or waiting its turn) or `deferred` (an image or OS package
/// re-grade found no free slot; a later pull asks again).
pub fn record_proxy_scan_regrade(outcome: &'static str) {
    counter!("ak_proxy_scan_regrades_total", "outcome" => outcome).increment(1);
}

/// The DB-update grace windows this process applies (#6300), in seconds:
/// `action_class` `serving` (`fail_open`, `record_only`) and `fail_closed`.
/// Alert when the re-grade backlog's age nears them
/// (`ak_proxy_scan_regrade_backlog_oldest_seconds`).
pub fn record_proxy_scan_db_grace_window(serving_secs: f64, fail_closed_secs: f64) {
    gauge!("ak_proxy_scan_db_grace_window_seconds", "action_class" => "serving").set(serving_secs);
    gauge!("ak_proxy_scan_db_grace_window_seconds", "action_class" => "fail_closed")
        .set(fail_closed_secs);
}

/// Age of the oldest proxy re-grade still waiting (#6300): `where` is
/// `queue` (a pending `proxy_file` job at the re-grade priority, published by
/// the scan worker) or `in_process` (this process's own backlog). `0` when
/// none waits.
pub fn record_proxy_scan_regrade_backlog_oldest(location: &'static str, secs: f64) {
    gauge!("ak_proxy_scan_regrade_backlog_oldest_seconds", "where" => location).set(secs);
}

/// One step of a proxy cache fill that runs detached from its request
/// (#5220, #5509, #5617). `kind` is `buffered` (a buffered fill, detached
/// from the start) or `stream_drain` (the rest of a streamed body whose client
/// stopped reading). `outcome`:
///
/// * `started`: the fill took a `PROXY_UPSTREAM_MAX_DETACHED_FILLS` permit
///   and runs on its own task;
/// * `finished`: it ended within its deadline (cached, or failed upstream);
/// * `abandoned`: it hit the fetch deadline plus the commit allowance and
///   was dropped unfinished;
/// * `refused`: no permit was free, so a buffered fill runs in its request
///   (and ends if the client goes away) and a drain is not started at all.
///
/// A steady `refused` rate means the cap is too low for the traffic.
pub fn record_proxy_detached_fill(kind: &'static str, outcome: &'static str) {
    counter!("ak_proxy_detached_fills_total", "kind" => kind, "outcome" => outcome).increment(1);
}

/// Detached proxy cache fills running now, by `kind` (see
/// [`record_proxy_detached_fill`]). `+1` when one starts, `-1` when it ends.
pub fn record_proxy_detached_fills_in_flight(kind: &'static str, delta: f64) {
    gauge!("ak_proxy_detached_fills_in_flight", "kind" => kind).increment(delta);
}

/// The `PROXY_UPSTREAM_MAX_DETACHED_FILLS` this process runs with (#5617), so
/// a dashboard can compare `ak_proxy_detached_fills_in_flight` with it.
pub fn record_proxy_detached_fills_limit(limit: usize) {
    gauge!("ak_proxy_detached_fills_limit").set(limit as f64);
}

/// The counter of bytes a Remote read from its upstream (#6400):
/// `ak_proxy_upstream_bytes_total{repository}`. Counted where the bytes come
/// off the upstream connection, so detached fills and drains count too. The
/// handle is taken once per Remote and incremented per chunk.
pub fn proxy_upstream_bytes_counter(repo_key: &str) -> metrics::Counter {
    counter!(
        "ak_proxy_upstream_bytes_total",
        "repository" => repo_key.to_string()
    )
}

/// An upstream fetch of Remote `repo_key` refused or cut off at one of its
/// upstream limits (#6400), by `reason`: `budget` (the Remote spent its
/// `upstream_bytes_per_day`), `max_object_size` (an object over
/// `upstream_max_object_bytes`) or `stream_deadline` (a streamed body cut off
/// at `PROXY_UPSTREAM_STREAM_DEADLINE_SECS`).
pub fn record_proxy_upstream_refusal(repo_key: &str, reason: &'static str) {
    counter!(
        "ak_proxy_upstream_refusals_total",
        "repository" => repo_key.to_string(),
        "reason" => reason
    )
    .increment(1);
}

/// A request that waited on another request's buffered fill, whose upstream
/// fetch then hit `PROXY_UPSTREAM_FETCH_DEADLINE_SECS`, took that verdict
/// (the stale copy, or the error) instead of fetching again (#5617).
pub fn record_proxy_fill_follower_inherited() {
    counter!("ak_proxy_fill_followers_inherited_total").increment(1);
}

/// A `popularity` curation rule flagged a Remote or Virtual download, which
/// is served (#5840). Counted on every flag; the log line is written at
/// `warn` once per (repository, package, rule) per hour. `rule_id` is the
/// rule's UUID, so the cardinality is bounded by the number of rules.
pub fn record_curation_proxy_flag(repo_key: &str, rule_id: uuid::Uuid) {
    counter!(
        "ak_curation_proxy_flags_total",
        "repository" => repo_key.to_string(),
        "rule_id" => rule_id.to_string(),
    )
    .increment(1);
}

/// A queued `fail_closed` proxy scan dropped because no request wanted it any
/// more (#5231).
pub fn record_proxy_scan_abandoned() {
    counter!("ak_proxy_scan_abandoned_total").increment(1);
}

/// Count one proxied pull served without a scan and without one queued, so it
/// never gets a verdict. `reason` is a fixed string, never the file name
pub fn record_proxy_scan_unscannable(repo_key: &str, format: &str, reason: &'static str) {
    counter!(
        "ak_proxy_scan_unscannable_total",
        "repository" => repo_key.to_string(),
        "format" => format.to_string(),
        "reason" => reason,
    )
    .increment(1);
}

/// Record one committed artifact upload: `ak_artifact_uploads_total` and the
/// `ak_artifact_upload_size_bytes` histogram. Called from
/// `scanner_service::trigger_scan_on_upload`, the post-commit step every
/// upload path reaches (#4642). Labels are the repository key and format only,
/// never an artifact name, so the series count stays bounded.
pub fn record_artifact_upload(repo_key: &str, format: &str, size_bytes: u64) {
    counter!("ak_artifact_uploads_total", "repository" => repo_key.to_string(), "format" => format.to_string()).increment(1);
    histogram!("ak_artifact_upload_size_bytes", "format" => format.to_string())
        .record(size_bytes as f64);
}

/// Count `count` served artifact downloads in `ak_artifact_downloads_total`.
/// Called by the download-event dispatcher once it has persisted the
/// `download_statistics` rows (#4642), so the counter moves by the rows a
/// flush wrote. Same bounded labels as [`record_artifact_upload`].
pub fn record_artifact_downloads(repo_key: &str, format: &str, count: u64) {
    counter!("ak_artifact_downloads_total", "repository" => repo_key.to_string(), "format" => format.to_string()).increment(count);
}

/// Record a proxy-cache lookup. `result` is a stable low-cardinality
/// string describing the outcome, used as a Prometheus label.
///
/// Both proxy fetch paths count, and a `HEAD` counts exactly like a `GET`
/// (#5322): the buffered path (metadata documents) with the `miss_*` detail
/// below, and the streaming path (package files, blobs, Hugging Face files,
/// every proxied `HEAD`) with `hit`, `miss` and `negative_hit`. Before
/// #5322 only the buffered path counted, so streamed serves never moved the
/// counter. A cache-only probe that falls through to a fetch counts once.
/// The cache-only Maven SHA-1 probe for a JAR's checksum header does not
/// count. A HEAD that then fetches an uncached sidecar still counts that
/// separate buffered lookup.
///
///   * `hit` -- valid cached body returned to the caller
///   * `miss` -- streaming path: no servable entry (absent, evicted, or stale
///     and not revalidated), so the request went upstream
///   * `negative_hit` -- streaming path: a cached upstream 404 was answered
///   * `miss_no_metadata` -- the metadata sidecar was absent (first
///     request for this key, OR sidecar was evicted/deleted out of band)
///   * `miss_expired` -- metadata loaded but `expires_at` was in the past
///   * `miss_no_content` -- metadata existed but the content object was
///     gone (typical eviction race; cache will refill on the next miss)
///   * `miss_checksum_mismatch` -- content loaded but its sha256 did not
///     match the recorded sidecar checksum; cache self-heals on the next
///     write but this should be very rare and indicates either backend
///     corruption or a content rewrite by a sibling writer
///   * `error` -- the storage backend returned a non-NotFound error
///     (network, ACL, KMS) so the lookup couldn't determine hit-or-miss
///
/// Operators investigating "why is the cache not working" can chart
/// `rate(ak_proxy_cache_lookups_total[5m])` by `result` and see exactly
/// which branch is responsible for slow repeat requests. The repository
/// label keeps cardinality bounded by the operator's repo count, which
/// matches the existing `ak_artifact_downloads_total` shape.
pub fn record_proxy_cache_lookup(repo_key: &str, result: &'static str) {
    // The same outcome tags the request's trace (#4455), as a span attribute
    // only: the repository label above is the metric's only per-repo series.
    crate::api::middleware::request_span::record_cache_outcome(result);
    counter!(
        "ak_proxy_cache_lookups_total",
        "repository" => repo_key.to_string(),
        "result" => result.to_string()
    )
    .increment(1);
}

/// A response served from a stale cache entry under the RFC 5861
/// `stale-if-error` grace because the upstream was unreachable (#4581).
///
/// A sustained rate means a remote's upstream is down while clients keep
/// getting 200s; alert on `rate(ak_proxy_stale_if_error_responses_total[5m]) > 0`.
pub fn record_proxy_stale_if_error_response(repo_key: &str) {
    counter!(
        "ak_proxy_stale_if_error_responses_total",
        "repo" => repo_key.to_string()
    )
    .increment(1);
}

/// Virtual conda merge pressure (#4608). `kind` is the merged document:
/// `repodata`, `channeldata` or `shard_index`.
///
/// A cache hit is a request answered without running a merge of its own:
/// `via="cache"` for a fresh merged document kept from an earlier merge,
/// `via="stale"` for a kept document served stale while one background merge
/// rebuilds it (#4879), and `via="singleflight"` for a request that waited on
/// the merge another request for the same document was already running.
pub fn record_conda_virtual_merge_cache_hit(kind: &'static str, via: &'static str) {
    counter!("ak_conda_virtual_merge_cache_hits_total", "kind" => kind, "via" => via).increment(1);
}

/// A request that started a merge (no usable cached document, none in
/// flight), in the foreground or as the background rebuild of a stale one.
pub fn record_conda_virtual_merge_cache_miss(kind: &'static str) {
    counter!("ak_conda_virtual_merge_cache_misses_total", "kind" => kind).increment(1);
}

/// A merge shed with 503 because it could not get a merge slot
/// (`reason="queue"`) or its share of the buffered-metadata budget
/// (`reason="budget"`) within `CONDA_VIRTUAL_MERGE_QUEUE_SECS`. Counted once
/// per merge, not once per request sharing it.
pub fn record_conda_virtual_merge_rejected(kind: &'static str, reason: &'static str) {
    counter!("ak_conda_virtual_merge_rejected_total", "kind" => kind, "reason" => reason)
        .increment(1);
}

/// Merges currently running (each holds one of
/// `CONDA_VIRTUAL_MAX_CONCURRENT_MERGES` slots).
pub fn set_conda_virtual_merge_inflight(merges: usize) {
    gauge!("ak_conda_virtual_merge_inflight").set(merges as f64);
}

/// Bytes of the buffered-metadata budget currently reserved by virtual conda
/// merges (fetch buffers, decoded member documents and merge output).
pub fn set_conda_virtual_merge_bytes_reserved(bytes: usize) {
    gauge!("ak_conda_virtual_merge_bytes_reserved").set(bytes as f64);
}

/// Bytes of the serve-time verification buffer budget currently reserved
/// (#4989): small stored objects read whole and checked before their status
/// is sent, held until the client has read them.
pub fn set_serve_verify_buffer_bytes_reserved(bytes: usize) {
    gauge!("ak_serve_verify_buffer_bytes_reserved").set(bytes as f64);
}

/// A small stored object served with its verification while streaming,
/// because the verification buffer budget had no room for it (#4989). A
/// steady rate means `AK_SERVE_VERIFY_BUFFER_BUDGET_BYTES` is too small for
/// the load.
pub fn record_serve_verify_buffer_fallback() {
    counter!("ak_serve_verify_buffer_fallback_total").increment(1);
}

/// A stored object whose bytes did not match their recorded SHA-256, found by
/// the serve-time verifier (`storage::verify`, #4323). `phase` is
/// `before_headers` (an object of at most 4 MiB, checked before anything is
/// sent: refused with the `502 STORED_OBJECT_INTEGRITY`, or for a Remote OCI
/// blob repaired from upstream, #5169) or `streaming` (the transfer was
/// aborted before its last chunk: a larger object, one the verification
/// budget had no room for, and every proxy-cache hit). The buffered
/// proxy-cache read is not counted here: its mismatch is a cache miss,
/// `ak_proxy_cache_lookups_total{result="miss_checksum_mismatch"}`. Any
/// increase means corrupted storage: the admin storage scrub finds the
/// affected rows.
pub fn record_stored_object_integrity_failure(phase: &'static str) {
    counter!("ak_stored_object_integrity_failures_total", "phase" => phase).increment(1);
}

/// A Remote's proxy-cache entry evicted because its stored bytes did not
/// match the digest its sidecar records (#4323); the next read refetches it
/// upstream. `repository` is the Remote's key.
pub fn record_proxy_cache_integrity_eviction(repository: &str) {
    counter!(
        "ak_proxy_cache_integrity_evictions_total",
        "repository" => repository.to_string()
    )
    .increment(1);
}

/// Outcome of a CEP-27 publish attestation decision (#4711). `outcome` is one
/// of [`CONDA_ATTESTATION_OUTCOMES`]; `repository` is the repository key.
///
/// * `verified`: an attestation PUT whose bundle verified, and was stored.
/// * `failed`: an attestation PUT whose bundle did not verify, stored anyway
///   because `CONDA_ATTESTATION_REQUIRE_VERIFIED` is explicitly off.
/// * `rejected`: an attestation PUT whose bundle did not verify, refused
///   because verification is required (the default).
/// * `absent`: a hosted package upload, which carries no attestation of its
///   own (CEP-27 attestations are attached afterwards by PUT).
pub fn record_conda_attestation(repo_key: &str, outcome: &'static str) {
    debug_assert!(CONDA_ATTESTATION_OUTCOMES.contains(&outcome));
    counter!(
        "ak_conda_attestation_total",
        "repository" => repo_key.to_string(),
        "outcome" => outcome,
    )
    .increment(1);
}

/// The bounded `outcome` label values of `ak_conda_attestation_total`.
pub const CONDA_ATTESTATION_OUTCOMES: [&str; 4] = ["verified", "failed", "absent", "rejected"];

/// A hosted conda upload whose builder `timestamp` lies past the allowed
/// clock skew (#6529, CEP 47 timestamp validation). `action` is one of
/// [`CONDA_FUTURE_TIMESTAMP_ACTIONS`]: `flagged` (accepted, the default) or
/// `rejected` (refused 400 under `CONDA_FUTURE_TIMESTAMP=reject`).
pub fn record_conda_future_timestamp(repo_key: &str, action: &'static str) {
    debug_assert!(CONDA_FUTURE_TIMESTAMP_ACTIONS.contains(&action));
    counter!(
        "ak_conda_future_timestamp_total",
        "repository" => repo_key.to_string(),
        "action" => action,
    )
    .increment(1);
}

/// The bounded `action` label values of `ak_conda_future_timestamp_total`.
pub const CONDA_FUTURE_TIMESTAMP_ACTIONS: [&str; 2] = ["flagged", "rejected"];

/// Install scripts found in an uploaded conda package's payload (#4711).
/// `kind` is the conda hook the script implements (`pre-link`, `post-link`,
/// `pre-unlink`), as `conda_scripts::classify_script_path` classifies it.
pub fn record_conda_install_script_findings(repo_key: &str, kind: &'static str, count: u64) {
    if count == 0 {
        return;
    }
    counter!(
        "ak_conda_install_script_findings_total",
        "repository" => repo_key.to_string(),
        "kind" => kind,
    )
    .increment(count);
}

/// Remote records a virtual conda channel's package allowlist (#4576)
/// dropped from one merge, per remote member (#4711). `repository` is the
/// virtual repository's key and `member` the remote member's key. Counted
/// once per merge, so cached and single-flighted requests add nothing.
pub fn record_conda_allowlist_dropped(virtual_repo_key: &str, member: &str, count: u64) {
    if count == 0 {
        return;
    }
    counter!(
        "ak_conda_allowlist_dropped_total",
        "repository" => virtual_repo_key.to_string(),
        "member" => member.to_string(),
    )
    .increment(count);
}

/// A conda first-listing stamp (#6525) that failed, by the build that tried
/// (`site`: `listing`, `render`, `shard_store`, `member_merge`,
/// `replication`). The rows stay pending and out of that build; the next one
/// stamps them, so a steady non-zero rate means stamps keep failing (lock
/// waits past 500 ms, or the database refusing writes).
pub fn record_conda_index_stamp_failure(site: &'static str) {
    counter!("ak_conda_index_stamp_failures_total", "site" => site).increment(1);
}

/// The delayed shard re-mark that follows a failed first-listing stamp
/// (#6525) failed as well (#6561). The rows it would have marked stay out of
/// the stored shards and repodata until something else changes the channel,
/// so any increase is worth an alert.
pub fn record_conda_index_remark_failure() {
    counter!("ak_conda_index_remark_failures_total").increment(1);
}

/// Publish `ak_conda_index_remark_failures_total` at 0 at startup (#6561), so
/// an alert on its increase has a series to compare against before the first
/// failure. `increment(0)` creates the series without changing it.
pub fn register_conda_index_counters() {
    metrics::describe_counter!(
        "ak_conda_index_remark_failures_total",
        "Shard re-marks after a failed conda first-listing stamp that failed too; \
         the rows stay unlisted until the channel next changes."
    );
    counter!("ak_conda_index_remark_failures_total").increment(0);
}

/// The `reason` values of `ak_ldap_reconcile_refused_total` (#7505).
pub const LDAP_RECONCILE_REFUSAL_REASONS: [&str; 5] = [
    "deactivate_cap",
    "deactivate_last_admin",
    "demote_cap",
    "demote_last_admin",
    "group_removal_cap",
];

/// An LDAP reconcile pass left a provider's batch unapplied (#7505). The pass
/// refuses again every hour until someone acts, so any increase is worth an
/// alert. `reason` is one of [`LDAP_RECONCILE_REFUSAL_REASONS`], `provider`
/// is the LDAP provider's name, bounded by the configured providers.
pub fn record_ldap_reconcile_refusal(provider: &str, reason: &'static str) {
    counter!(
        "ak_ldap_reconcile_refused_total",
        "provider" => provider.to_string(),
        "reason" => reason
    )
    .increment(1);
}

/// A successful group sync of one user by an LDAP reconcile pass (#7505),
/// whether or not it changed a membership.
pub fn record_ldap_reconcile_users_resynced(provider: &str) {
    counter!(
        "ak_ldap_reconcile_users_resynced_total",
        "provider" => provider.to_string()
    )
    .increment(1);
}

/// Publish a provider's LDAP reconcile series at 0 at the start of a pass
/// (#7505), so an alert on `increase()` sees the first refusal.
/// `increment(0)` creates a series without changing it.
pub fn register_ldap_reconcile_counters(provider: &str) {
    metrics::describe_counter!(
        "ak_ldap_reconcile_refused_total",
        "Provider batches an LDAP reconcile pass refused to apply (deactivations, admin \
         demotions or group membership removals), by provider and reason."
    );
    metrics::describe_counter!(
        "ak_ldap_reconcile_users_resynced_total",
        "Successful group syncs of a user by an LDAP reconcile pass, changed or not, by provider."
    );
    for reason in LDAP_RECONCILE_REFUSAL_REASONS {
        counter!(
            "ak_ldap_reconcile_refused_total",
            "provider" => provider.to_string(),
            "reason" => reason
        )
        .increment(0);
    }
    counter!(
        "ak_ldap_reconcile_users_resynced_total",
        "provider" => provider.to_string()
    )
    .increment(0);
}

/// Record a lookup against the npm attestation negative cache (#3764),
/// which memoises the `404`s that `npm audit signatures` provokes on the
/// `/-/npm/v1/attestations/{pkg}@{ver}` proxy path.
///
/// Deliberately a **separate** counter from
/// [`record_proxy_cache_lookup`] rather than another `result` label on it:
/// that metric is the artifact proxy-cache's hit rate, and folding a second
/// cache into the same series would silently change what every existing
/// `ak_proxy_cache_lookups_total` dashboard and alert is measuring.
///
/// `result` is one of:
///   * `hit` -- served from cache, no upstream request
///   * `miss_stored` -- upstream answered, the answer was cached
///   * `miss_uncacheable` -- upstream answered, but not with a cacheable
///     result (a real attestation `200`, an auth failure, a rate limit, a
///     5xx, or a body over the size cap)
///   * `error` -- upstream was unreachable, so the request fell through to
///     the local handler
///
/// Same bounded-label contract as [`record_proxy_cache_lookup`]: the
/// repository label is bounded by the operator's repo count, and the package
/// spec is deliberately NOT a label (its cardinality is unbounded).
pub fn record_npm_attestation_cache_lookup(repo_key: &str, result: &str) {
    counter!(
        "ak_npm_attestation_cache_lookups_total",
        "repository" => repo_key.to_string(),
        "result" => result.to_string()
    )
    .increment(1);
}

/// Record a download request blocked by the age gate. Incremented once per
/// blocked HTTP request (a client asking for one specific artifact version),
/// never per version in a metadata document, so packument/simple-index
/// fan-out cannot inflate the counter. Labels are bounded to repository and
/// format; package name and version are deliberately NOT labels (their
/// cardinality is unbounded).
pub fn record_age_gate_blocked_request(repo_key: &str, format: &str) {
    counter!("ak_age_gate_blocked_requests_total", "repository" => repo_key.to_string(), "format" => format.to_string()).increment(1);
}

/// Record a metadata listing fetch (npm packument / PyPI simple index) from
/// which the age gate withheld at least one version. Incremented once per
/// affected fetch — not once per withheld version — so it stays a
/// request-rate signal (how often listings are filtered) rather than a
/// version-volume signal. An npm packument served from the computed-packument
/// cache counts once, when it is computed, not on every hit (#7400). Same
/// bounded-label contract as
/// [`record_age_gate_blocked_request`].
pub fn record_age_gate_filtered_metadata(repo_key: &str, format: &str) {
    counter!("ak_age_gate_filtered_metadata_total", "repository" => repo_key.to_string(), "format" => format.to_string()).increment(1);
}

/// Record a backup event.
pub fn record_backup(backup_type: &str, success: bool, duration_secs: f64) {
    let status = if success { "success" } else { "failure" };
    counter!("ak_backup_operations_total", "type" => backup_type.to_string(), "status" => status.to_string()).increment(1);
    histogram!("ak_backup_duration_seconds", "type" => backup_type.to_string())
        .record(duration_secs);
}

/// Record a security scan event.
pub fn record_security_scan(scanner: &str, success: bool, duration_secs: f64) {
    let status = if success { "success" } else { "failure" };
    counter!("ak_security_scans_total", "scanner" => scanner.to_string(), "status" => status.to_string()).increment(1);
    histogram!("ak_security_scan_duration_seconds", "scanner" => scanner.to_string())
        .record(duration_secs);
}

/// Scan queue depth, the worker Deployment's scaling signal. Pair it with
/// [`record_scan_queue_oldest_pending`]: depth alone cannot tell a draining
/// queue from a wedged one. `priority_band` is the claim band
/// ([`crate::services::scan_queue::priority_band`]), so hosted scans waiting
/// behind a proxy backfill show up (#6634).
///
/// Cluster-wide, read from the queue table by every replica with the queue
/// on: aggregate across pods with `max()`, never `sum()`.
pub fn record_scan_queue_depth(kind: &str, priority_band: &str, state: &str, jobs: f64) {
    gauge!(
        "ak_scan_queue_depth",
        "kind" => kind.to_string(),
        "priority_band" => priority_band.to_string(),
        "state" => state.to_string()
    )
    .set(jobs);
}

/// Seconds the oldest DUE pending job of this kind and band has waited.
pub fn record_scan_queue_oldest_pending(kind: &str, priority_band: &str, secs: f64) {
    gauge!(
        "ak_scan_queue_oldest_pending_seconds",
        "kind" => kind.to_string(),
        "priority_band" => priority_band.to_string()
    )
    .set(secs);
}

/// How long one job actually WAITED before a worker picked it up
/// (`created_at` -> claim).
///
/// Distinct from [`record_scan_queue_oldest_pending`], which is a max: the
/// backlog age tells you the worst case, this tells you the distribution. A
/// single poison job stuck behind its backoff pins the gauge high while p50
/// stays healthy, and only the histogram separates those two situations.
pub fn record_scan_queue_wait(kind: &str, priority_band: &str, secs: f64) {
    histogram!(
        "ak_scan_queue_wait_seconds",
        "kind" => kind.to_string(),
        "priority_band" => priority_band.to_string()
    )
    .record(secs);
}

/// One scanner run in flight on this replica, counted in
/// `ak_scans_in_flight{scanner}` from start to drop (#6634). Every scan path
/// runs its scanners through the two loops in `scanner_service` that hold
/// one, so queued, in-process, proxy and rescan scans all count, and a scan
/// waiting for a scanner adapter to become ready counts while it waits.
/// `scanner` is the scanner's `scan_type`, a fixed set. Per-pod: `sum()`
/// across pods.
pub struct ScanInFlight(String);

impl ScanInFlight {
    pub fn start(scanner: &str) -> Self {
        gauge!("ak_scans_in_flight", "scanner" => scanner.to_string()).increment(1.0);
        Self(scanner.to_string())
    }
}

impl Drop for ScanInFlight {
    fn drop(&mut self) {
        gauge!("ak_scans_in_flight", "scanner" => std::mem::take(&mut self.0)).decrement(1.0);
    }
}

/// Live consumers of the queue: distinct workers currently holding a claim
/// that has not lapsed.
///
/// Cluster-wide, read from the queue table, so EVERY replica publishes the
/// same number. Aggregate with `max()` or `avg()` in a dashboard, never
/// `sum()`, which would multiply it by the replica count.
pub fn record_scan_queue_consumers(consumers: f64) {
    gauge!("ak_scan_queue_consumers").set(consumers);
}

/// This worker's own extraction-slot occupancy and ceiling.
///
/// Per-pod on purpose, unlike [`record_scan_queue_consumers`]: `sum()` across
/// pods gives the cluster capacity, and the per-pod series also shows an
/// imbalance where one replica is saturated while another idles. Occupancy at
/// capacity for a sustained period is the signal to scale the worker out.
pub fn record_scan_worker_slots(in_flight: f64, capacity: f64) {
    gauge!("ak_scan_worker_slots_in_flight").set(in_flight);
    gauge!("ak_scan_worker_slots_capacity").set(capacity);
}

/// Outcome and cost of one drained job. Separate from [`record_security_scan`],
/// which is labelled by *scanner*: putting `proxy_file` in that series would
/// read as a scanner name on every dashboard.
pub fn record_scan_job(kind: &str, outcome: &str, duration_secs: f64) {
    counter!(
        "ak_scan_jobs_total",
        "kind" => kind.to_string(),
        "outcome" => outcome.to_string()
    )
    .increment(1);
    histogram!("ak_scan_job_duration_seconds", "kind" => kind.to_string()).record(duration_secs);
}

/// Record a scanner backend health-check failure. Distinct from
/// `record_security_scan` so dashboards can separate "Trivy was down" from
/// "scan ran and failed mid-execution". `reason` is "unreachable" (network
/// error / timeout) or "unhealthy" (non-2xx response).
pub fn record_scanner_health_check_failure(scanner: &str, reason: &str) {
    counter!(
        "ak_scanner_health_check_failures_total",
        "scanner" => scanner.to_string(),
        "reason" => reason.to_string()
    )
    .increment(1);
}

/// Record a scan that succeeded at the scanner level but failed to persist
/// its package inventory in full (#1157). The scan row is marked
/// `inventory_status = 'partial'` and this counter increments so operator
/// dashboards can alert on "scans succeed but SBOMs are degraded" without
/// having to poll the scan_results table directly. `scan_type` matches the
/// label used in `record_security_scan` (e.g. `"trivy"`, `"openscap"`) so
/// the two metrics can be correlated.
pub fn record_scan_inventory_failure(scan_type: &str) {
    counter!(
        "scan_inventory_failures_total",
        "scan_type" => scan_type.to_string()
    )
    .increment(1);
}

/// Companion to `record_scan_inventory_failure`. Increments on every
/// successful `scan_packages` persistence. Exposing both counters lets
/// SRE alerts target the failure *ratio*
/// (`failures / (failures + success)`) rather than the raw failure rate,
/// which is brittle under traffic changes (low-traffic instances can
/// produce a few failures without being degraded; high-traffic instances
/// can produce many failures and still be healthy in ratio terms).
pub fn record_scan_inventory_success(scan_type: &str) {
    counter!(
        "scan_inventory_success_total",
        "scan_type" => scan_type.to_string()
    )
    .increment(1);
}

/// `ak_health_monitor_up{service}`: 1 when the health monitor's last check of
/// `service` was healthy, else 0 (#5651). One series per checked dependency
/// (database, storage, scanner-adapter, ...), so an alert can fire on a
/// component going down without polling the health log.
pub fn record_health_monitor_status(service: &str, healthy: bool) {
    metrics::describe_gauge!(
        "ak_health_monitor_up",
        "1 when the health monitor's last check of the service was healthy, else 0."
    );
    gauge!("ak_health_monitor_up", "service" => service.to_string()).set(if healthy {
        1.0
    } else {
        0.0
    });
}

/// `ak_health_monitor_postgres_restarts_total`: Postgres restarts the health
/// monitor detected (#5651). A restart is usually over before the next check,
/// so the up gauge alone would not show it.
pub fn record_health_monitor_postgres_restart() {
    metrics::describe_counter!(
        "ak_health_monitor_postgres_restarts_total",
        "Postgres restarts detected by the health monitor (pg_postmaster_start_time after the last check)."
    );
    counter!("ak_health_monitor_postgres_restarts_total").increment(1);
}

/// Record a webhook delivery event.
pub fn record_webhook_delivery(event: &str, success: bool) {
    let status = if success { "success" } else { "failure" };
    counter!("ak_webhook_deliveries_total", "event" => event.to_string(), "status" => status.to_string()).increment(1);
}

/// Record a webhook delivery row enqueued by the EventBus producer.
/// Distinct from `record_webhook_delivery` so dashboards can separate
/// "events that had matching subscribers" (enqueue count) from
/// "actual HTTP deliveries" (delivery count, success+failure).
pub fn record_webhook_delivery_enqueued(event: &str) {
    counter!("ak_webhook_deliveries_enqueued_total", "event" => event.to_string()).increment(1);
}

/// Record a webhook delivery row that the producer failed to insert into
/// `webhook_deliveries`. Counted distinctly from `enqueued_total` so an
/// alert can fire on persistent insert failures (DB down, constraint
/// violation, pool exhaustion) without polluting the success metric.
/// `reason` is a short tag classifying the failure (e.g. `"db_error"`).
pub fn record_webhook_delivery_enqueue_failed(event: &str, reason: &str) {
    counter!(
        "ak_webhook_deliveries_enqueue_failed_total",
        "event" => event.to_string(),
        "reason" => reason.to_string()
    )
    .increment(1);
}

/// Record that a webhook delivery exhausted its retry budget and was
/// dead-lettered. This is the signal ops watches to detect persistently
/// failing receivers; auto-disable also fires on this transition.
pub fn record_webhook_dead_letter(event: &str) {
    counter!(
        "ak_webhook_dead_letter_total",
        "event" => event.to_string()
    )
    .increment(1);
}

/// Record a failed send to one webhook endpoint and the backoff it now waits
/// out (#5195). Labelled by webhook id: webhooks are created by
/// administrators, so the label set stays small.
pub fn record_webhook_endpoint_failure(webhook_id: uuid::Uuid, backoff_secs: f64) {
    let id = webhook_id.to_string();
    counter!("ak_webhook_endpoint_failures_total", "webhook_id" => id.clone()).increment(1);
    gauge!("ak_webhook_endpoint_backoff_seconds", "webhook_id" => id).set(backoff_secs);
}

/// Record that a backed-off webhook endpoint accepted a delivery again.
pub fn record_webhook_endpoint_recovered(webhook_id: uuid::Uuid) {
    gauge!("ak_webhook_endpoint_backoff_seconds", "webhook_id" => webhook_id.to_string()).set(0.0);
}

/// Pending (not delivered, not dead-lettered) deliveries for one webhook.
pub fn set_webhook_delivery_backlog(webhook_id: uuid::Uuid, pending: f64) {
    gauge!("ak_webhook_delivery_backlog", "webhook_id" => webhook_id.to_string()).set(pending);
}

/// Record download side-effect events (stats/audit) dropped by the bounded
/// dispatcher (#2522). `kind` is `"stats"` or `"audit"`; `reason` is
/// `"queue_full"` (overflow shed under load), `"closed"` (workers gone),
/// `"uninitialised"` (no dispatcher installed — tests/embedders), or
/// `"flush_failed"` (the DB rejected the row even via the per-row fallback,
/// e.g. a poison row or event-store error — `count` is the rows lost). A
/// sustained `queue_full` rate means the event store cannot keep up with
/// download volume; any `flush_failed` deserves a look at the warn logs. The
/// byte plane is unaffected by design in every case.
pub fn record_download_events_dropped(kind: &str, reason: &str, count: u64) {
    counter!(
        "ak_download_events_dropped_total",
        "kind" => kind.to_string(),
        "reason" => reason.to_string()
    )
    .increment(count);
}

/// Update the bounded download-event queue-depth gauge (#2522). Sampled on
/// enqueue; a depth pinned at the configured capacity together with a rising
/// `ak_download_events_dropped_total{reason="queue_full"}` means the flush
/// workers are saturated.
pub fn set_download_event_queue_depth(depth: f64) {
    gauge!("ak_download_event_queue_depth").set(depth);
}

/// Record an outbound URL that was rejected by SSRF validation, either
/// at handler entry (`validate_outbound_url`) or on a redirect hop
/// inside the shared HTTP client. `reason` is `"hostname"` or `"ip"`,
/// `label` identifies the calling site (e.g. `"Webhook URL"`,
/// `"Cargo upstream download URL"`, `"http-client redirect"`).
pub fn record_outbound_url_blocked(reason: &str, label: &str) {
    counter!(
        "ak_outbound_url_blocked_total",
        "reason" => reason.to_string(),
        "label" => label.to_string()
    )
    .increment(1);
}

/// Update storage gauge metrics from database stats.
pub fn set_storage_gauge(total_bytes: i64, total_artifacts: i64, total_repos: i64) {
    gauge!("ak_storage_used_bytes").set(total_bytes as f64);
    gauge!("ak_artifacts_total").set(total_artifacts as f64);
    gauge!("ak_repositories_total").set(total_repos as f64);
}

/// Update user count gauge.
pub fn set_user_gauge(total_users: i64) {
    gauge!("ak_users_total").set(total_users as f64);
}

/// Labels of one gauge series, in exposition order.
type GaugeLabels = Vec<(&'static str, String)>;

/// Label sets published per gauge name by [`sync_labeled_gauges`]. Remembering
/// them lets a refresh zero a series whose subject is gone (an unregistered
/// peer, a drained queue), so its last value is not mistaken for a current
/// one (#6565). The exporter keeps a zeroed series until the process restarts.
static SYNCED_GAUGE_SERIES: OnceLock<Mutex<HashMap<&'static str, HashSet<GaugeLabels>>>> =
    OnceLock::new();

/// Publish `values` as the whole current set of `name`'s series and zero the
/// series the previous refresh published that are not in it.
fn sync_labeled_gauges(name: &'static str, values: Vec<(GaugeLabels, f64)>) {
    let mut series = SYNCED_GAUGE_SERIES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let known = series.entry(name).or_default();
    let current: HashSet<GaugeLabels> = values.iter().map(|(l, _)| l.clone()).collect();
    for labels in known.difference(&current) {
        gauge!(name, labels.as_slice()).set(0.0);
    }
    for (labels, value) in &values {
        gauge!(name, labels.as_slice()).set(*value);
    }
    *known = current;
}

/// Publish `values` as `name`'s series without zeroing the ones that are gone.
///
/// For gauges where 0 would read as a real state (a peer that is down, a Unix
/// time in 1970), so zeroing a removed subject would fire an alert on it. The
/// exporter cannot drop a series, so a removed subject's series keeps its last
/// value until the process restarts; alerts tell current subjects apart by
/// joining on [`sync_labeled_gauges`]' info gauges (`ak_peer_info`,
/// `ak_replication_subscription_info`), which do go to 0.
fn publish_labeled_gauges(name: &'static str, values: Vec<(GaugeLabels, f64)>) {
    for (labels, value) in &values {
        gauge!(name, labels.as_slice()).set(*value);
    }
}

fn peer_labels(peer_id: uuid::Uuid) -> GaugeLabels {
    vec![("peer_id", peer_id.to_string())]
}

/// Refresh the per-peer consecutive-failure gauges from current peer rows. The
/// label keeps the signal per peer so operators can choose their own threshold
/// without a new status value (#6565).
pub fn sync_peer_consecutive_failures_gauges(values: &[(uuid::Uuid, i32)]) {
    sync_labeled_gauges(
        "ak_peer_consecutive_failures",
        values
            .iter()
            .map(|(id, failures)| (peer_labels(*id), (*failures).max(0) as f64))
            .collect(),
    );
}

/// One `peer_instances` row as the replication gauges read it (#6550).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PeerGaugeRow {
    pub id: uuid::Uuid,
    pub name: String,
    pub consecutive_failures: i32,
    /// Status `online` or `syncing`.
    pub up: bool,
    pub last_heartbeat_seconds: Option<f64>,
}

/// Refresh the per-peer gauges (#6550): `ak_peer_info` (to read a peer's name
/// next to its id, 0 once the peer is removed), `ak_peer_up`,
/// `ak_peer_last_heartbeat_timestamp_seconds` and
/// `ak_peer_consecutive_failures`. `ak_peer_up` and the heartbeat time are not
/// zeroed for a removed peer (see [`publish_labeled_gauges`]).
pub fn sync_peer_gauges(peers: &[PeerGaugeRow]) {
    sync_labeled_gauges(
        "ak_peer_info",
        peers
            .iter()
            .map(|p| {
                (
                    vec![("peer_id", p.id.to_string()), ("peer", p.name.clone())],
                    1.0,
                )
            })
            .collect(),
    );
    publish_labeled_gauges(
        "ak_peer_up",
        peers
            .iter()
            .map(|p| (peer_labels(p.id), if p.up { 1.0 } else { 0.0 }))
            .collect(),
    );
    publish_labeled_gauges(
        "ak_peer_last_heartbeat_timestamp_seconds",
        peers
            .iter()
            .filter_map(|p| Some((peer_labels(p.id), p.last_heartbeat_seconds?)))
            .collect(),
    );
    let failures: Vec<(uuid::Uuid, i32)> = peers
        .iter()
        .map(|p| (p.id, p.consecutive_failures))
        .collect();
    sync_peer_consecutive_failures_gauges(&failures);
}

/// Sync tasks of one peer in one status, as the replication gauges read them
/// (#6550). `oldest_age_seconds` is the age of the oldest task in the group.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReplicationTaskGaugeRow {
    pub peer_id: uuid::Uuid,
    pub status: String,
    pub tasks: i64,
    pub oldest_age_seconds: f64,
}

/// Refresh `ak_replication_tasks{peer_id, status}` and
/// `ak_replication_oldest_pending_task_age_seconds{peer_id}` (#6550). A peer
/// whose queue drained goes back to 0.
pub fn sync_replication_task_gauges(rows: &[ReplicationTaskGaugeRow]) {
    sync_labeled_gauges(
        "ak_replication_tasks",
        rows.iter()
            .map(|r| {
                (
                    vec![
                        ("peer_id", r.peer_id.to_string()),
                        ("status", r.status.clone()),
                    ],
                    r.tasks as f64,
                )
            })
            .collect(),
    );
    sync_labeled_gauges(
        "ak_replication_oldest_pending_task_age_seconds",
        rows.iter()
            .filter(|r| r.status == "pending")
            .map(|r| (peer_labels(r.peer_id), r.oldest_age_seconds.max(0.0)))
            .collect(),
    );
}

/// One current subscription of a peer to a repository (#6550).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReplicationSubscriptionGaugeRow {
    pub peer_id: uuid::Uuid,
    pub repository: String,
}

/// One subscription's last completed replication, a transfer or a scheduled
/// mirror pass (#6550).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReplicationSuccessGaugeRow {
    pub peer_id: uuid::Uuid,
    pub repository: String,
    pub last_success_seconds: f64,
}

/// Refresh `ak_replication_subscription_info{peer_id, repository}` (1 for
/// every current subscription, 0 once it is removed) and
/// `ak_replication_last_success_timestamp_seconds{peer_id, repository}`
/// (#6550). The timestamp is not zeroed for a removed subscription (see
/// [`publish_labeled_gauges`]).
pub fn sync_replication_last_success_gauges(
    subscriptions: &[ReplicationSubscriptionGaugeRow],
    rows: &[ReplicationSuccessGaugeRow],
) {
    let labels = |peer_id: uuid::Uuid, repository: &str| -> GaugeLabels {
        vec![
            ("peer_id", peer_id.to_string()),
            ("repository", repository.to_string()),
        ]
    };
    sync_labeled_gauges(
        "ak_replication_subscription_info",
        subscriptions
            .iter()
            .map(|s| (labels(s.peer_id, &s.repository), 1.0))
            .collect(),
    );
    publish_labeled_gauges(
        "ak_replication_last_success_timestamp_seconds",
        rows.iter()
            .map(|r| (labels(r.peer_id, &r.repository), r.last_success_seconds))
            .collect(),
    );
}

/// Count one finished replication transfer to a peer (#6550), and on success
/// the bytes it sent.
pub fn record_replication_transfer(peer_id: uuid::Uuid, success: bool, bytes: i64) {
    let result = if success { "success" } else { "failure" };
    counter!(
        "ak_replication_transfers_total",
        "peer_id" => peer_id.to_string(),
        "result" => result
    )
    .increment(1);
    if success && bytes > 0 {
        counter!(
            "ak_replication_transferred_bytes_total",
            "peer_id" => peer_id.to_string()
        )
        .increment(bytes as u64);
    }
}

/// Update database connection pool gauge metrics.
pub fn set_db_pool_gauges(pool: &sqlx::PgPool) {
    let size = pool.size() as f64;
    let idle = pool.num_idle() as f64;
    gauge!("ak_db_pool_connections_active").set(size - idle);
    gauge!("ak_db_pool_connections_idle").set(idle);
    gauge!("ak_db_pool_connections_max").set(pool.options().get_max_connections() as f64);
    gauge!("ak_db_pool_connections_size").set(size);
}

/// Record a cleanup operation.
pub fn record_cleanup(cleanup_type: &str, items_removed: u64) {
    counter!("ak_cleanup_items_removed_total", "type" => cleanup_type.to_string())
        .increment(items_removed);
}

/// Record a structured audit-stream delivery failure. `reason` is a bounded
/// internal label (`queue_full`, `writer_disconnected`, or `write_error`) so
/// backpressure and broken stdout delivery are observable without logging back
/// into the same potentially-blocked stream.
pub fn record_audit_stream_failure(reason: &'static str) {
    counter!("ak_audit_stream_failures_total", "reason" => reason).increment(1);
}

/// Record an email dispatch that was dropped by the per-event rate limiter.
/// `reason` is the [`crate::services::email_rate_limiter::RateLimitDecision`]
/// label (`"recipient"` or `"domain"`); the `"allowed"` decision does not
/// trigger this counter. Fix for #1169.
pub fn record_email_dispatch_rate_limited(reason: &str) {
    counter!(
        "email_dispatch_rate_limited_total",
        "reason" => reason.to_string()
    )
    .increment(1);
}

/// Allow-list of event-type strings allowed as a Prometheus label on
/// the email-dispatch counters. Anything outside this set collapses to
/// `"other"` before becoming a label so a future emitter cannot blow up
/// cardinality with a `format!("event.{id}")` string.
const KNOWN_EMAIL_EVENT_TYPES: &[&str] = &[
    "artifact.created",
    "artifact.uploaded",
    "artifact.deleted",
    "scan.completed",
    "scan.failed",
    "repository.created",
    "repository.deleted",
    "license.violation",
    "vulnerability.detected",
];

/// Collapse an arbitrary event-type string to a bounded label set. See
/// [`KNOWN_EMAIL_EVENT_TYPES`] for the contract. Comparison is ASCII
/// case-insensitive so a producer that publishes `"Artifact.Uploaded"`
/// is still recognized and reported under the canonical lowercase
/// label (rather than silently bucketing into `"other"`).
fn bounded_email_event_type(event_type: &str) -> &'static str {
    for known in KNOWN_EMAIL_EVENT_TYPES {
        if known.eq_ignore_ascii_case(event_type) {
            return known;
        }
    }
    "other"
}

/// Record a per-recipient email dispatch attempt (post-limiter,
/// pre-SMTP). Paired with `email_dispatch_rate_limited_total`: the two
/// counters share the per-recipient unit so `attempted + rate_limited`
/// equals total per-recipient tries. `event_type` is collapsed to a
/// bounded allow-list (`KNOWN_EMAIL_EVENT_TYPES`) so a future emitter
/// cannot blow up Prometheus cardinality. Fix for #1172.
pub fn record_email_dispatch_attempted(event_type: &str) {
    counter!(
        "email_dispatch_attempted_total",
        "event_type" => bounded_email_event_type(event_type)
    )
    .increment(1);
}

/// Record a proxy-cache write refused because the fetched body's SHA-256
/// did not match the checksum embedded in a content-addressed path (e.g. an
/// RPM createrepo unique-filename `repodata/<sha256>-primary.xml.gz`).
///
/// This is a `target: "security"`-adjacent signal: a mismatch here means
/// either transport corruption or a dishonest/compromised upstream handed us
/// bytes that do not match the identity the path itself promises. The body
/// is still served to the client; only the cache write is skipped so a bad
/// body is never pinned as "immutable forever".
pub fn record_proxy_cache_checksum_mismatch(repo_key: &str) {
    counter!(
        "ak_proxy_cache_checksum_mismatch_total",
        "repository" => repo_key.to_string()
    )
    .increment(1);
}

/// Record a proxy-cache write skipped because the fetched object exceeded
/// the repository's `quota_bytes` (Phase-1 interim single-object guard for
/// bug artifact-keeper-x70; full per-repo usage accounting is deferred to
/// P4). The body is still served to the client; only the cache write is
/// skipped.
pub fn record_proxy_cache_quota_exceeded(repo_key: &str) {
    counter!(
        "ak_proxy_cache_quota_exceeded_total",
        "repository" => repo_key.to_string()
    )
    .increment(1);
}

/// Why a proxy-cache publish failed (#4319). A bounded label set: the class
/// says which step of the publish refused, not what the error text was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyCachePublishFailure {
    /// Writing the body to the backend failed: the buffered `put`, or the
    /// streaming `put_stream` into the staging key, for a reason on the
    /// storage side (an upstream error or the per-object ceiling is not
    /// counted, the backend did nothing wrong there).
    PutFailed,
    /// The backend refused the server-side copy from the staging key onto the
    /// live key (the GCS S3-compatible API answering 411 before #3737 was
    /// this class).
    CopyRejected,
    /// The copy reported success but the live key does not hold the staged
    /// bytes: a different size, or the ETag of an empty object (#4630).
    PublishMismatch,
    /// The body landed but the metadata sidecar that commits it could not be
    /// written, so the entry reads as a miss.
    CommitFailed,
}

impl ProxyCachePublishFailure {
    /// The `class` label value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PutFailed => "put_failed",
            Self::CopyRejected => "copy_rejected",
            Self::PublishMismatch => "publish_mismatch",
            Self::CommitFailed => "commit_failed",
        }
    }
}

/// Record a proxy-cache publish that failed (#4319), labelled by the storage
/// backend the proxy cache runs on and the failure class. The body was still
/// served to the client; only the cache write was lost, so before this a
/// backend that silently refused every cache write showed up in the logs
/// only. Alert on `sum by (backend, class)
/// (rate(ak_proxy_cache_publish_failures_total[5m])) > 0`.
pub fn record_proxy_cache_publish_failure(backend: &'static str, class: ProxyCachePublishFailure) {
    counter!(
        "ak_proxy_cache_publish_failures_total",
        "backend" => backend,
        "class" => class.as_str()
    )
    .increment(1);
}

/// Record a proxy serve that kept a cached body because upstream answered a
/// definitive 404/410 and the repository's `on_upstream_not_found` policy is
/// `keep` (#4640). The counter is the observable signal that a served body no
/// longer exists upstream, so an operator can list (and evict) content that is
/// being kept past its upstream life.
pub fn record_proxy_kept_on_upstream_not_found(repo_key: &str) {
    counter!(
        "ak_proxy_kept_on_upstream_not_found_total",
        "repository" => repo_key.to_string()
    )
    .increment(1);
}

/// Entries and bytes the per-Remote proxy-cache cap evicted (#4660). A
/// steady rate means the cap is smaller than the repository's working set and
/// clients are refetching what it evicts.
pub fn record_proxy_cache_cap_evictions(repo_key: &str, entries: u64, bytes: u64) {
    counter!(
        "ak_proxy_cache_cap_evicted_entries_total",
        "repository" => repo_key.to_string()
    )
    .increment(entries);
    counter!(
        "ak_proxy_cache_cap_evicted_bytes_total",
        "repository" => repo_key.to_string()
    )
    .increment(bytes);
}

/// An eviction run for the per-Remote proxy-cache cap could not get the cache
/// under its cap, so the repository refuses new cache fills for a while
/// (#4660). Any increment needs attention: storage is refusing deletes.
pub fn record_proxy_cache_cap_refusing(repo_key: &str) {
    counter!(
        "ak_proxy_cache_cap_refusing_total",
        "repository" => repo_key.to_string()
    )
    .increment(1);
}

/// One re-catalog sweep pass's counts (#6429), by `outcome`: `scanned` keys
/// listed, `recataloged` rows restored from a sidecar, the `skipped_*`
/// reasons, `met_row`, `raced` and `failed`. A steady `recataloged` rate means
/// catalog rows are being lost (a database crash or failover under the async
/// catalog commit, or failing catalog writes).
pub fn record_proxy_cache_recatalog(outcome: &'static str, count: u64) {
    counter!("ak_proxy_cache_recatalog_total", "outcome" => outcome).increment(count);
}

/// Bytes the re-catalog sweep put back on Remotes' ledgers (#6429).
pub fn record_proxy_cache_recatalog_bytes(bytes: u64) {
    counter!("ak_proxy_cache_recatalog_bytes_total").increment(bytes);
}

/// Counters recorded while a test ran, as `(name, labels, value)`; read one
/// with [`CounterCapture::get`].
#[cfg(test)]
pub(crate) struct CounterCapture(Vec<CapturedCounter>);

/// One captured counter series: name, labels, value.
#[cfg(test)]
type CapturedCounter = (String, Vec<(String, String)>, u64);

#[cfg(test)]
impl CounterCapture {
    /// The sum of every `name` series whose labels include all of `labels`.
    pub(crate) fn get(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        self.0
            .iter()
            .filter(|(n, ls, _)| {
                n == name
                    && labels
                        .iter()
                        .all(|(k, v)| ls.iter().any(|(lk, lv)| lk == k && lv == v))
            })
            .map(|(_, _, v)| *v)
            .sum()
    }
}

/// Run `f` against a thread-local debugging recorder and return what it
/// counted. Async work must run inside `f` on a current-thread runtime, so
/// the increments happen on this thread.
#[cfg(test)]
pub(crate) fn capture_counters<R>(f: impl FnOnce() -> R) -> (R, CounterCapture) {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let out = metrics::with_local_recorder(&recorder, f);
    let counters = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter_map(|(ck, _, _, value)| match value {
            DebugValue::Counter(v) => {
                let key = ck.key();
                Some((
                    key.name().to_string(),
                    key.labels()
                        .map(|l| (l.key().to_string(), l.value().to_string()))
                        .collect(),
                    v,
                ))
            }
            _ => None,
        })
        .collect();
    (out, CounterCapture(counters))
}

/// Run an async test body on a current-thread runtime under
/// [`capture_counters`].
#[cfg(test)]
pub(crate) fn capture_counters_async<F: std::future::Future>(
    f: impl FnOnce() -> F,
) -> (F::Output, CounterCapture) {
    capture_counters(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
            .block_on(f())
    })
}

/// Reads `ak_scans_in_flight` in tests. A `DebuggingRecorder` snapshot resets
/// every gauge it reads, so each read adds the change since the last one.
#[cfg(test)]
pub(crate) mod scans_in_flight_probe {
    use metrics_util::debugging::{DebugValue, Snapshotter};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    pub(crate) struct InFlightProbe {
        snapshotter: Snapshotter,
        totals: Arc<Mutex<HashMap<String, f64>>>,
    }

    impl InFlightProbe {
        pub(crate) fn new(snapshotter: Snapshotter) -> Self {
            Self {
                snapshotter,
                totals: Arc::default(),
            }
        }

        pub(crate) fn read(&self, scanner: &str) -> f64 {
            let mut totals = self.totals.lock().unwrap();
            for (key, _, _, value) in self.snapshotter.snapshot().into_vec() {
                if key.key().name() != "ak_scans_in_flight" {
                    continue;
                }
                let DebugValue::Gauge(change) = value else {
                    continue;
                };
                let label = key
                    .key()
                    .labels()
                    .find(|l| l.key() == "scanner")
                    .map(|l| l.value().to_string())
                    .unwrap_or_default();
                *totals.entry(label).or_default() += change.into_inner();
            }
            totals.get(scanner).copied().unwrap_or(0.0)
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Outcome {
        Clean,
        Error,
        Panic,
    }

    /// A `malware` scanner that records what `ak_scans_in_flight` read while
    /// it ran, then ends as told.
    pub(crate) struct ProbeScanner {
        pub(crate) probe: InFlightProbe,
        pub(crate) outcome: Outcome,
        pub(crate) seen: Mutex<Vec<f64>>,
    }

    impl ProbeScanner {
        pub(crate) fn new(probe: &InFlightProbe, outcome: Outcome) -> Arc<Self> {
            Arc::new(Self {
                probe: probe.clone(),
                outcome,
                seen: Mutex::default(),
            })
        }

        pub(crate) fn seen(&self) -> Vec<f64> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl crate::services::scanner_service::Scanner for ProbeScanner {
        fn name(&self) -> &str {
            "in-flight-probe"
        }
        fn scan_type(&self) -> &str {
            "malware"
        }
        async fn scan(
            &self,
            _: &crate::models::artifact::Artifact,
            _: Option<&crate::models::artifact::ArtifactMetadata>,
            _: &bytes::Bytes,
        ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
            let now = self.probe.read("malware");
            self.seen.lock().unwrap().push(now);
            match self.outcome {
                Outcome::Clean => Ok(Default::default()),
                Outcome::Error => Err(crate::error::AppError::Internal(
                    "probe scanner failed".to_string(),
                )),
                Outcome::Panic => panic!("probe scanner panicked"),
            }
        }
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// Render what a local recorder built from the production configuration
    /// exports after `record` runs against it. A local recorder, because only
    /// one global recorder may be installed per process.
    fn render_with_production_recorder(record: impl FnOnce()) -> String {
        let recorder = prometheus_builder().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, record);
        handle.render()
    }

    #[test]
    fn test_proxy_upstream_bytes_counter_sums_by_repository_6400() {
        let out = render_with_production_recorder(|| {
            let c = proxy_upstream_bytes_counter("npm-remote");
            c.increment(1000);
            c.increment(24);
            proxy_upstream_bytes_counter("other").increment(5);
        });
        assert!(
            out.contains("ak_proxy_upstream_bytes_total{repository=\"npm-remote\"} 1024"),
            "unexpected exposition: {out}"
        );
        assert!(
            out.contains("ak_proxy_upstream_bytes_total{repository=\"other\"} 5"),
            "unexpected exposition: {out}"
        );
    }

    #[test]
    fn test_stale_if_error_counter_is_labelled_by_repo() {
        let out = render_with_production_recorder(|| {
            record_proxy_stale_if_error_response("conda-forge");
            record_proxy_stale_if_error_response("conda-forge");
        });
        assert!(
            out.contains("ak_proxy_stale_if_error_responses_total{repo=\"conda-forge\"} 2"),
            "unexpected exposition: {out}"
        );
    }

    #[test]
    fn test_http_request_duration_exports_as_bucketed_histogram() {
        // #3954: without buckets the latency histogram rendered as a summary
        // (`quantile=` series, no `_bucket`), so no aggregate percentile
        // could be computed across replicas or paths.
        let rendered = render_with_production_recorder(|| {
            histogram!(HTTP_REQUEST_DURATION_METRIC, "method" => "GET", "path" => "/x", "status" => "200")
                .record(0.042);
        });

        assert!(
            rendered.contains("# TYPE ak_http_request_duration_seconds histogram"),
            "expected histogram type line, got:\n{rendered}"
        );
        assert!(
            !rendered.contains("quantile="),
            "summary quantile series must be gone, got:\n{rendered}"
        );
        for le in ["0.005", "0.05", "1", "60", "+Inf"] {
            assert!(
                rendered.contains(&format!("le=\"{le}\"")),
                "missing le={le} bucket, got:\n{rendered}"
            );
        }
        // 0.042 s lands in the 0.05 bucket but not the 0.025 one.
        assert!(rendered.contains(
            "ak_http_request_duration_seconds_bucket{method=\"GET\",path=\"/x\",status=\"200\",le=\"0.05\"} 1"
        ));
        assert!(rendered.contains(
            "ak_http_request_duration_seconds_bucket{method=\"GET\",path=\"/x\",status=\"200\",le=\"0.025\"} 0"
        ));
    }

    /// The scan queue dashboard reads `_bucket` across worker pods. As a
    /// summary each pod would export its own quantiles, which do not add up.
    #[test]
    fn test_scan_queue_histograms_export_as_buckets() {
        let rendered = render_with_production_recorder(|| {
            record_scan_queue_wait("proxy_file", "backfill", 42.0);
            record_scan_job("proxy_file", "completed", 0.3);
        });
        for name in ["ak_scan_queue_wait_seconds", "ak_scan_job_duration_seconds"] {
            assert!(
                rendered.contains(&format!("# TYPE {name} histogram")),
                "{name} is not a histogram, got:\n{rendered}"
            );
        }
        assert!(!rendered.contains("quantile="), "got:\n{rendered}");
        assert!(
            rendered.contains("ak_scan_queue_wait_seconds_bucket{kind=\"proxy_file\",priority_band=\"backfill\",le=\"60\"} 1")
        );
        assert!(
            rendered.contains("ak_scan_queue_wait_seconds_bucket{kind=\"proxy_file\",priority_band=\"backfill\",le=\"30\"} 0")
        );
        assert!(rendered
            .contains("ak_scan_job_duration_seconds_bucket{kind=\"proxy_file\",le=\"0.5\"} 1"));
        let b = SCAN_QUEUE_SECONDS_BUCKETS;
        assert!(b.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn test_unbucketed_histograms_keep_summary_export() {
        // Buckets are scoped to the metrics `prometheus_builder` names; every
        // other histogram keeps its existing exposition shape.
        let rendered = render_with_production_recorder(|| {
            record_artifact_upload("my-repo", "maven", 1024);
        });
        assert!(
            rendered.contains("# TYPE ak_artifact_upload_size_bytes summary"),
            "got:\n{rendered}"
        );
    }

    #[test]
    fn test_http_request_duration_buckets_span_5ms_to_60s_ascending() {
        let b = HTTP_REQUEST_DURATION_BUCKETS;
        assert_eq!(b.first(), Some(&0.005));
        assert_eq!(b.last(), Some(&60.0));
        assert!(b.windows(2).all(|w| w[0] < w[1]));
    }

    /// #4711: the conda counters carry only bounded labels, and a zero
    /// count creates no series.
    #[test]
    fn test_conda_security_counters_record_bounded_labels_4711() {
        let ((), c) = capture_counters(|| {
            for outcome in CONDA_ATTESTATION_OUTCOMES {
                record_conda_attestation("local", outcome);
            }
            record_conda_install_script_findings("local", "post-link", 2);
            record_conda_install_script_findings("local", "pre-link", 0);
            record_conda_allowlist_dropped("virt", "remote-a", 5);
            record_conda_allowlist_dropped("virt", "remote-b", 0);
        });
        for outcome in CONDA_ATTESTATION_OUTCOMES {
            assert_eq!(
                c.get(
                    "ak_conda_attestation_total",
                    &[("repository", "local"), ("outcome", outcome)]
                ),
                1
            );
        }
        assert_eq!(
            c.get(
                "ak_conda_install_script_findings_total",
                &[("repository", "local"), ("kind", "post-link")]
            ),
            2
        );
        assert_eq!(
            c.get(
                "ak_conda_install_script_findings_total",
                &[("kind", "pre-link")]
            ),
            0
        );
        assert_eq!(
            c.get(
                "ak_conda_allowlist_dropped_total",
                &[("repository", "virt"), ("member", "remote-a")]
            ),
            5
        );
        assert_eq!(
            c.get(
                "ak_conda_allowlist_dropped_total",
                &[("member", "remote-b")]
            ),
            0
        );
    }

    /// #4676: auth-failure reasons come from a closed set; message text only
    /// ever selects between them.
    #[test]
    fn test_auth_failure_reason_bucketing_4676() {
        use crate::error::AppError;
        let expired = [
            AppError::Authentication("Invalid token: ExpiredSignature".into()),
            AppError::Authentication("API token expired".into()),
            AppError::Authentication("Assertion has expired".into()),
            AppError::Authentication("CI JWT validation failed: ExpiredSignature".into()),
        ];
        for err in expired {
            assert_eq!(
                AuthFailureReason::for_token_error(&err, AuthFailureReason::InvalidToken),
                AuthFailureReason::Expired,
                "{err}"
            );
        }
        for err in [
            AppError::Authentication("Invalid token: InvalidSignature".into()),
            AppError::Authentication("Invalid or expired SSO state".into()),
            AppError::Unauthorized("Token has been revoked".into()),
        ] {
            assert_eq!(
                AuthFailureReason::for_token_error(&err, AuthFailureReason::InvalidToken),
                AuthFailureReason::InvalidToken,
                "{err}"
            );
        }
        assert_eq!(
            AuthFailureReason::for_login_audit_reason("invalid_password"),
            AuthFailureReason::BadPassword
        );
        assert_eq!(
            AuthFailureReason::for_login_audit_reason("account_locked"),
            AuthFailureReason::Lockout
        );
        for reason in [
            "unknown_or_inactive_user",
            "federated_account",
            "no_password_hash",
        ] {
            assert_eq!(
                AuthFailureReason::for_login_audit_reason(reason),
                AuthFailureReason::UnknownUser
            );
        }
    }

    /// #4676: only a credential or policy refusal counts; an outage or a
    /// malformed request does not.
    #[test]
    fn test_auth_failure_for_error_counts_only_refusals_4676() {
        use crate::error::AppError;
        let ((), c) = capture_counters(|| {
            for err in [
                AppError::Authentication("Invalid token: ExpiredSignature".into()),
                AppError::Unauthorized("Token has been revoked".into()),
                AppError::Authorization("no automatic account creation".into()),
                AppError::Database("connection refused".into()),
                AppError::ServiceUnavailable("at capacity".into()),
                AppError::Validation("Invalid request body".into()),
                AppError::Internal("JWKS fetch failed".into()),
            ] {
                record_auth_failure_for_error(
                    AuthFailureSurface::Sso,
                    &err,
                    AuthFailureReason::Scope,
                );
            }
        });
        assert_eq!(
            c.get(
                "ak_auth_failures_total",
                &[("surface", "sso"), ("reason", "expired")]
            ),
            1
        );
        assert_eq!(
            c.get(
                "ak_auth_failures_total",
                &[("surface", "sso"), ("reason", "scope")]
            ),
            2
        );
        assert_eq!(c.get("ak_auth_failures_total", &[]), 3);
    }

    #[test]
    fn test_record_artifact_upload_does_not_panic() {
        // Metrics macros are no-ops when no recorder is installed.
        record_artifact_upload("my-repo", "maven", 1024);
    }

    #[test]
    fn test_record_artifact_downloads_does_not_panic() {
        record_artifact_downloads("my-repo", "npm", 3);
    }

    #[test]
    fn test_scan_queue_scaling_metrics_do_not_panic() {
        record_scan_queue_wait("proxy_file", "client_waiting", 12.5);
        record_scan_queue_wait("hosted_artifact", "hosted", 0.0);
        record_scan_queue_consumers(3.0);
        record_scan_worker_slots(2.0, 4.0);
        // The zero-capacity case a pod reports before it has started: the
        // dashboard guards the divide with clamp_min, this guards the emit.
        record_scan_worker_slots(0.0, 0.0);
    }

    #[test]
    fn test_record_age_gate_blocked_request_does_not_panic() {
        record_age_gate_blocked_request("npm-remote", "npm");
        record_age_gate_blocked_request("pypi-remote", "pypi");
    }

    #[test]
    fn test_record_age_gate_filtered_metadata_does_not_panic() {
        record_age_gate_filtered_metadata("npm-remote", "npm");
        record_age_gate_filtered_metadata("pypi-remote", "pypi");
    }

    #[test]
    fn test_record_backup_does_not_panic() {
        record_backup("full", true, 12.5);
        record_backup("incremental", false, 0.3);
    }

    #[test]
    fn test_record_security_scan_does_not_panic() {
        record_security_scan("trivy", true, 5.0);
        record_security_scan("openscap", false, 1.2);
    }

    #[test]
    fn test_record_scanner_health_check_failure_does_not_panic() {
        record_scanner_health_check_failure("trivy", "unreachable");
        record_scanner_health_check_failure("trivy", "unhealthy");
    }

    #[test]
    fn test_record_scan_inventory_failure_does_not_panic() {
        record_scan_inventory_failure("trivy");
        record_scan_inventory_failure("openscap");
    }

    #[test]
    fn build_info_is_exported_with_help_text_5656() {
        let recorder = prometheus_builder().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, publish_build_info);
        let text = handle.render();
        assert!(text.contains("# HELP ak_build_info "), "{text}");
        let line = text
            .lines()
            .find(|l| l.starts_with("ak_build_info{"))
            .unwrap_or_else(|| panic!("no ak_build_info sample: {text}"));
        assert!(
            line.contains(&format!("version=\"{}\"", crate::build_info::VERSION)),
            "{line}"
        );
        assert!(line.ends_with(" 1"), "{line}");
    }

    #[test]
    fn test_record_scan_inventory_success_does_not_panic() {
        record_scan_inventory_success("trivy");
        record_scan_inventory_success("openscap");
    }

    #[test]
    fn test_record_webhook_delivery_does_not_panic() {
        record_webhook_delivery("artifact.created", true);
        record_webhook_delivery("artifact.deleted", false);
    }

    #[test]
    fn test_record_outbound_url_blocked_does_not_panic() {
        record_outbound_url_blocked("hostname", "Webhook URL");
        record_outbound_url_blocked("ip", "http-client redirect");
    }

    #[test]
    fn test_record_cleanup_does_not_panic() {
        record_cleanup("temp_files", 42);
    }

    #[test]
    fn test_set_storage_gauge_does_not_panic() {
        set_storage_gauge(1_000_000, 500, 10);
    }

    #[test]
    fn test_set_user_gauge_does_not_panic() {
        set_user_gauge(25);
    }

    /// The synced gauge families share one process-wide record of published
    /// series, so the tests that zero a removed series run one at a time.
    static SYNCED_GAUGE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_peer_consecutive_failures_gauges_report_current_and_removed_peers() {
        let _serial = SYNCED_GAUGE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_peer = uuid::Uuid::new_v4();
        let removed_peer = uuid::Uuid::new_v4();
        sync_peer_consecutive_failures_gauges(&[(removed_peer, 3)]);
        let rendered = render_with_production_recorder(|| {
            sync_peer_consecutive_failures_gauges(&[(active_peer, 4)]);
        });

        assert!(
            rendered.contains(&format!(
                "ak_peer_consecutive_failures{{peer_id=\"{}\"}} 4",
                active_peer
            )),
            "unexpected exposition: {rendered}"
        );
        assert!(
            rendered.contains(&format!(
                "ak_peer_consecutive_failures{{peer_id=\"{}\"}} 0",
                removed_peer
            )),
            "unexpected exposition: {rendered}"
        );
    }

    /// #6550: a removed peer's info, its failure count and a drained queue go
    /// back to 0. `ak_peer_up` and the heartbeat time of a removed peer are not
    /// zeroed, since 0 there reads as "down" and "no heartbeat since 1970".
    #[test]
    fn test_replication_gauges_zero_removed_peers_and_drained_queues_6550() {
        let _serial = SYNCED_GAUGE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kept = uuid::Uuid::new_v4();
        let removed = uuid::Uuid::new_v4();
        let peer = |id: uuid::Uuid, name: &str| PeerGaugeRow {
            id,
            name: name.to_string(),
            consecutive_failures: 0,
            up: true,
            last_heartbeat_seconds: Some(1_767_225_600.0),
        };
        let pending = |id: uuid::Uuid, tasks: i64| ReplicationTaskGaugeRow {
            peer_id: id,
            status: "pending".to_string(),
            tasks,
            oldest_age_seconds: 42.0,
        };
        sync_peer_gauges(&[peer(kept, "kept"), peer(removed, "removed")]);
        sync_replication_task_gauges(&[pending(kept, 5), pending(removed, 2)]);
        let out = render_with_production_recorder(|| {
            sync_peer_gauges(&[peer(kept, "kept")]);
            sync_replication_task_gauges(&[pending(removed, 2)]);
        });
        for line in [
            format!("ak_peer_up{{peer_id=\"{kept}\"}} 1"),
            format!("ak_peer_info{{peer_id=\"{kept}\",peer=\"kept\"}} 1"),
            format!("ak_peer_info{{peer_id=\"{removed}\",peer=\"removed\"}} 0"),
            format!("ak_peer_consecutive_failures{{peer_id=\"{removed}\"}} 0"),
            format!("ak_replication_tasks{{peer_id=\"{kept}\",status=\"pending\"}} 0"),
            format!("ak_replication_tasks{{peer_id=\"{removed}\",status=\"pending\"}} 2"),
            format!("ak_replication_oldest_pending_task_age_seconds{{peer_id=\"{kept}\"}} 0"),
            format!("ak_replication_oldest_pending_task_age_seconds{{peer_id=\"{removed}\"}} 42"),
        ] {
            assert!(out.contains(&line), "missing {line} in: {out}");
        }
        for series in [
            format!("ak_peer_up{{peer_id=\"{removed}\"}}"),
            format!("ak_peer_last_heartbeat_timestamp_seconds{{peer_id=\"{removed}\"}}"),
        ] {
            assert!(
                !out.contains(&series),
                "{series} of a removed peer must not be zeroed: {out}"
            );
        }
    }

    /// #6550: a removed subscription's info goes to 0, its last-success time is
    /// not zeroed (0 would read as "never since 1970" and fire a staleness
    /// alert).
    #[test]
    fn test_replication_subscription_gauges_zero_info_not_timestamp_6550() {
        let _serial = SYNCED_GAUGE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let peer = uuid::Uuid::new_v4();
        let sub = |repository: &str| ReplicationSubscriptionGaugeRow {
            peer_id: peer,
            repository: repository.to_string(),
        };
        let success = |repository: &str| ReplicationSuccessGaugeRow {
            peer_id: peer,
            repository: repository.to_string(),
            last_success_seconds: 1_767_225_600.0,
        };
        sync_replication_last_success_gauges(
            &[sub("kept"), sub("removed")],
            &[success("kept"), success("removed")],
        );
        let out = render_with_production_recorder(|| {
            sync_replication_last_success_gauges(&[sub("kept")], &[success("kept")]);
        });
        for line in [
            format!(
                "ak_replication_subscription_info{{peer_id=\"{peer}\",repository=\"kept\"}} 1"
            ),
            format!(
                "ak_replication_subscription_info{{peer_id=\"{peer}\",repository=\"removed\"}} 0"
            ),
            format!(
                "ak_replication_last_success_timestamp_seconds{{peer_id=\"{peer}\",repository=\"kept\"}} 1767225600"
            ),
        ] {
            assert!(out.contains(&line), "missing {line} in: {out}");
        }
        let removed = format!(
            "ak_replication_last_success_timestamp_seconds{{peer_id=\"{peer}\",repository=\"removed\"}}"
        );
        assert!(
            !out.contains(&removed),
            "{removed} must not be zeroed: {out}"
        );
    }

    #[test]
    fn test_record_webhook_delivery_enqueued_does_not_panic() {
        record_webhook_delivery_enqueued("artifact.uploaded");
    }

    #[test]
    fn test_record_webhook_delivery_enqueue_failed_does_not_panic() {
        record_webhook_delivery_enqueue_failed("artifact.uploaded", "db_error");
    }

    #[test]
    fn test_record_webhook_dead_letter_does_not_panic() {
        record_webhook_dead_letter("artifact.uploaded");
    }

    #[test]
    fn test_record_webhook_endpoint_metrics_do_not_panic() {
        let id = uuid::Uuid::new_v4();
        record_webhook_endpoint_failure(id, 30.0);
        record_webhook_endpoint_recovered(id);
        set_webhook_delivery_backlog(id, 3.0);
    }

    #[test]
    fn test_record_email_dispatch_rate_limited_does_not_panic() {
        record_email_dispatch_rate_limited("recipient");
        record_email_dispatch_rate_limited("domain");
    }

    #[test]
    fn test_record_email_dispatch_attempted_does_not_panic() {
        record_email_dispatch_attempted("artifact.uploaded");
    }

    #[test]
    fn test_record_proxy_cache_checksum_mismatch_does_not_panic() {
        record_proxy_cache_checksum_mismatch("my-rpm-repo");
    }

    #[test]
    fn test_record_proxy_cache_quota_exceeded_does_not_panic() {
        record_proxy_cache_quota_exceeded("my-rpm-repo");
    }

    #[test]
    fn test_bounded_email_event_type_passes_known() {
        assert_eq!(
            bounded_email_event_type("artifact.uploaded"),
            "artifact.uploaded"
        );
        assert_eq!(bounded_email_event_type("scan.completed"), "scan.completed");
        assert_eq!(
            bounded_email_event_type("vulnerability.detected"),
            "vulnerability.detected"
        );
    }

    #[test]
    fn test_bounded_email_event_type_collapses_unknown_to_other() {
        // High-cardinality input must not become a distinct label.
        assert_eq!(bounded_email_event_type("event.uuid-12345"), "other");
        assert_eq!(bounded_email_event_type(""), "other");
        assert_eq!(bounded_email_event_type("anything.else"), "other");
    }

    #[test]
    fn test_bounded_email_event_type_is_ascii_case_insensitive() {
        // A future emitter publishing `"Artifact.Uploaded"` should still
        // map to the canonical lowercase label, not silently collapse
        // into the "other" bucket.
        assert_eq!(
            bounded_email_event_type("Artifact.Uploaded"),
            "artifact.uploaded"
        );
        assert_eq!(bounded_email_event_type("SCAN.COMPLETED"), "scan.completed");
    }
}
