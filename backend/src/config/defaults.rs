//! Defaults and bounds of settings that `Config` reads (#6740).
//!
//! `config` is in the core layer and may not use the services above it, so the
//! constants it needs live here. Each service re-exports its own under the old
//! path.

/// Conservative TTL for mutable / unknown paths (5 minutes). Short enough that a
/// stale index is corrected quickly, long enough to coalesce bursts of index
/// reads behind one revalidation.
pub const MUTABLE_DEFAULT_TTL_SECS: i64 = 300;

/// TTL applied to a negative-cached upstream 404 (45 seconds). Long enough to
/// shield upstream from a hot-loop of misses on a not-yet-published artifact,
/// short enough that a freshly published artifact appears promptly.
pub const NEGATIVE_CACHE_TTL_SECS: i64 = 45;

/// Grace window during which a *stale* mutable entry is served when upstream is
/// unreachable (5xx / timeout) — RFC 5861 `stale-if-error` semantics. One hour
/// keeps clients working through a transient upstream outage rather than
/// returning a hard error for a body we already hold.
pub const STALE_IF_ERROR_GRACE_SECS: i64 = 3600;

/// Upper bound for a configurable `stale-if-error` grace window (#4581):
/// 30 days. The instance default is [`STALE_IF_ERROR_GRACE_SECS`]; a
/// repository may override it down to `0` (which disables serving stale
/// bodies entirely — an unreachable upstream then surfaces as a hard error).
/// The ceiling bounds `now + grace` well inside chrono's representable range
/// and keeps a fat-fingered override from pinning content forever.
pub const STALE_IF_ERROR_GRACE_MAX_SECS: i64 = 2_592_000;

/// Default fresh window. Aligned with the packument mutability policy in
/// [`crate::services::cache_classifier`]: a packument is a mutable pointer,
/// so 5 minutes bounds how long a warm hit can serve slightly-stale metadata
/// without any revalidation at all.
pub const NPM_PACKUMENT_FRESH_TTL_DEFAULT_SECS: u64 = MUTABLE_DEFAULT_TTL_SECS as u64;

/// Default stale window. Past the fresh TTL an entry is still served (a
/// background refresh brings it up to date); past this bound it is dropped
/// and the next request recomputes inline. For proxied packages there is no
/// upstream invalidation signal, so this is the worst-case metadata staleness
/// when the background refresh keeps failing.
pub const NPM_PACKUMENT_STALE_MAX_DEFAULT_SECS: u64 = 86_400;

/// Default TTL for a cached negative answer (24 h).
///
/// npm forbids republishing a version, so `404 no attestation for pkg@ver` is
/// stable for the lifetime of that version in all but one case: an
/// attestation added *after* publish. Against registry.npmjs.org a day of
/// staleness would therefore be sound — but this cache fronts *any* upstream,
/// including a Verdaccio/Nexus/Artifactory mirror that warms lazily and so
/// answers `404` for a package it has simply not fetched yet. There is no
/// eviction lever short of a process restart (the entry is per-replica and
/// this cache is not wired to `ak_cache_invalidation_v1`), so a wrong entry
/// would block a provenance-gated pipeline for the whole window on one
/// replica, which is the shape teams respond to by disabling the gate.
///
/// One hour keeps ~88.8% of the saved round trips against ~98.5% for a day
/// (measured over a traffic sample where these lookups were 17.8% of all
/// proxy requests and ~67 identical questions per URI per day), and keeps the
/// constant within an order of magnitude of this codebase's other cached
/// absence, `cache_classifier::NEGATIVE_CACHE_TTL_SECS` (45 s, "false-negatives
/// are user-visible and confusing"). `NPM_ATTESTATION_NEGATIVE_CACHE_TTL_SECS`
/// raises it for a deployment that proxies npm directly and wants the last
/// ~10%.
pub const NPM_ATTESTATION_NEGATIVE_TTL_DEFAULT_SECS: u64 = 3_600;

/// Default endpoint of npm's public replication feed.
pub const NPM_REPLICATION_FEED_DEFAULT_URL: &str = "https://replicate.npmjs.com/_changes";

/// The profile evaluated when `OPENSCAP_PROFILE` is unset: CIS Level 1 -
/// Server, a generic baseline present in every datastream the openscap image
/// ships (`ssg-rhel9-ds.xml`, `ssg-cs9-ds.xml`). The previous default,
/// `content_profile_standard`, is in neither, and the wrapper silently ran
/// `profiles[0]` (`anssi_bp28_enhanced`) instead (#6000). Kept in step with
/// `DEFAULT_PROFILE` in `scripts/openscap-wrapper.py`.
pub const DEFAULT_OPENSCAP_PROFILE: &str = "xccdf_org.ssgproject.content_profile_cis_server_l1";

/// Default signature validity window: 7 days.
///
/// Chosen to match the cadence at which Debian archives themselves re-sign
/// (`Valid-Until` on an official `InRelease` is typically 7 days), so a mirror
/// that is healthy by Debian's own standard is also healthy by ours.
pub const DEFAULT_SIGNATURE_EXPIRY_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Default rotation overlap window: 14 days.
pub const DEFAULT_ROTATION_OVERLAP_SECONDS: u64 = 14 * 24 * 60 * 60;

/// Minimum age (seconds) a blob must reach before `StorageGcService::run_blob_gc`
/// will consider it for deletion (#1408).
///
/// Pushes do not commit `oci_blobs` and `manifest_blob_refs` in a single
/// transaction: blobs are uploaded one by one through their own PUT
/// requests, then the manifest is pushed at the end. Between the blob
/// upload and the manifest push, the row exists with no live reference —
/// it is technically orphan but only because the client is mid-push. A
/// grace period absorbs the normal push window so blob GC can stay cheap
/// (no global advisory lock) while still being safe in practice.
/// Twenty-four hours is far above the longest realistic
/// upload-then-manifest gap and short enough that abandoned uploads do
/// not waste storage indefinitely. The bound is pinned by compile-time
/// `assert!`s in the test module to keep accidental drift out of band.
///
/// This is the DEFAULT. Operators can override it with
/// `BLOB_GC_MIN_AGE_SECS` (#2906, `Config::blob_gc_min_age_secs`), clamped by
/// [`clamp_min_blob_age_secs`]; a service built without
/// `StorageGcService::with_min_blob_age_secs` uses this value.
pub const MIN_BLOB_AGE_SECS: u64 = 24 * 60 * 60;

/// Lowest configurable minimum blob age (#2906). Short enough that a test
/// deployment can observe a pushed blob being reclaimed, long enough that a
/// push's own blob-then-manifest gap is never zero.
pub const MIN_BLOB_AGE_FLOOR_SECS: u64 = 60;

/// Highest configurable minimum blob age (#2906): the same seven-day ceiling
/// the default is pinned under, so a fat-fingered value cannot switch blob GC
/// off in practice.
pub const MIN_BLOB_AGE_CEILING_SECS: u64 = 7 * 24 * 60 * 60;

/// Below this the minimum blob age is shorter than a slow real-world push can
/// take, so `Config` logs a warning when an operator configures less (#2906).
pub const MIN_BLOB_AGE_RECOMMENDED_SECS: u64 = 60 * 60;

/// Clamp an operator-supplied minimum blob age into
/// [`MIN_BLOB_AGE_FLOOR_SECS`, `MIN_BLOB_AGE_CEILING_SECS`] (#2906).
pub fn clamp_min_blob_age_secs(secs: u64) -> u64 {
    secs.clamp(MIN_BLOB_AGE_FLOOR_SECS, MIN_BLOB_AGE_CEILING_SECS)
}

/// Ceiling for `GC_TRASH_RETENTION_DAYS` (#2072): ten years. Anything larger is
/// a typo, and an unbounded value would overflow `make_interval`.
pub const MAX_TRASH_RETENTION_DAYS: u32 = 3650;

/// Clamp an operator-supplied trash retention window into
/// `[0, MAX_TRASH_RETENTION_DAYS]` (#2072). `0` keeps today's behaviour:
/// soft-deleted artifacts are reclaimable by the next GC pass.
pub fn clamp_trash_retention_days(days: u32) -> u32 {
    days.min(MAX_TRASH_RETENTION_DAYS)
}

/// Default cap on rows the stuck-scan janitor reaps in a single tick.
/// Bounds memory for the `UPDATE ... RETURNING` payload and the audit-
/// emission batch so a post-upgrade backlog drains across successive
/// ticks rather than in one large batch. A long-stuck backlog on a
/// normally-healthy install is small; this only matters for pathological
/// cases (deploy after a long outage). Operators with very large backlogs
/// can tune via the `STUCK_SCAN_REAP_LIMIT` env var
/// (see [`crate::config::Config::stuck_scan_reap_limit`]).
pub const STUCK_SCAN_REAP_LIMIT_DEFAULT: i64 = 1000;

/// Clamp bounds for `STUCK_SCAN_REAP_LIMIT`. Lower bound 1 keeps the
/// janitor functional (zero would always reap nothing and silently
/// disable it); upper bound 10_000 caps single-tick memory and audit
/// fan-out so a misconfigured value cannot lock the pool for minutes.
pub const STUCK_SCAN_REAP_LIMIT_MIN: i64 = 1;
pub const STUCK_SCAN_REAP_LIMIT_MAX: i64 = 10_000;

/// Clamp `STUCK_SCAN_REAP_LIMIT` to `[1, 10_000]`. Out-of-range values
/// log a warning and saturate at the nearest bound rather than being
/// rejected, so a typo in operator config does not crash startup.
pub fn clamp_stuck_scan_reap_limit(value: i64) -> i64 {
    if value < STUCK_SCAN_REAP_LIMIT_MIN {
        tracing::warn!(
            value,
            floor = STUCK_SCAN_REAP_LIMIT_MIN,
            "STUCK_SCAN_REAP_LIMIT below floor; clamping to floor"
        );
        STUCK_SCAN_REAP_LIMIT_MIN
    } else if value > STUCK_SCAN_REAP_LIMIT_MAX {
        tracing::warn!(
            value,
            ceiling = STUCK_SCAN_REAP_LIMIT_MAX,
            "STUCK_SCAN_REAP_LIMIT above ceiling; clamping to ceiling"
        );
        STUCK_SCAN_REAP_LIMIT_MAX
    } else {
        value
    }
}
