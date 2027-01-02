//! Quarantine period service.
//!
//! Provides pure-function decision logic for artifact quarantine. When enabled
//! (globally or per-repo), newly uploaded artifacts are held in a "quarantined"
//! state for a configurable duration. Downloads are blocked until the artifact
//! is released (scan passed, admin override) or rejected (scan failed, admin).
//!
//! Configuration resolution order:
//! 1. Per-repo keys in `repository_config` (`quarantine_enabled`, `quarantine_duration_minutes`)
//! 2. Global env vars `QUARANTINE_ENABLED` / `QUARANTINE_DURATION_MINUTES`
//! 3. Hardcoded defaults (disabled, 60 minutes)
//!
//! The download gate decides on the typed [`QuarantineStatus`], so a match
//! over it, or over any other enum here, must name every variant: a `_` arm
//! would let a variant added later download (#6824). Production code only:
//! tests match on errors with a catch-all `panic!` arm.
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::match_wildcard_for_single_variants
    )
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::repository::RepositoryType;
use crate::models::security::QuarantineStatus;
use crate::services::upstream_metadata::PypiUploadTimes;
use ak_gates::quarantine::{download_decision, DownloadDecision};

// NOTE: `std::time::Duration` is referenced fully-qualified below to avoid
// clashing with `chrono::Duration` imported above.

/// How long a repo's quarantine override lookup stays cached.
const QUARANTINE_CONFIG_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// The `repository_config` quarantine override tuple: `(enabled, duration)`.
type RepoQuarantineSettings = (Option<bool>, Option<i64>);

/// Per-repo cache of the `repository_config` quarantine override lookup.
///
/// `resolve_config` runs on every proxy fetch and upload; the per-repo
/// `repository_config` SELECT it makes returns nothing for the common case (no
/// override). Caching the resolved tuple for a short TTL skips that query on
/// the hot path. `invalidate_config_cache` makes changes take effect
/// immediately: the settings-update handler calls it on the writing replica,
/// and the cache invalidation listener on every replica (migration 504). The
/// TTL bounds staleness when a notification is missed.
fn config_cache() -> &'static RwLock<HashMap<Uuid, (Instant, RepoQuarantineSettings)>> {
    static CACHE: OnceLock<RwLock<HashMap<Uuid, (Instant, RepoQuarantineSettings)>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Return a repo's cached override tuple if the entry is still fresh.
fn cached_repo_settings(repository_id: Uuid) -> Option<RepoQuarantineSettings> {
    let cache = config_cache().read().ok()?;
    let (inserted, settings) = cache.get(&repository_id)?;
    (inserted.elapsed() < QUARANTINE_CONFIG_TTL).then_some(*settings)
}

/// Moved by every invalidation before it clears the cache.
static CONFIG_EPOCH: AtomicU64 = AtomicU64::new(0);

fn config_epoch() -> u64 {
    CONFIG_EPOCH.load(Ordering::SeqCst)
}

/// Record a repo's override tuple, evicting expired entries to bound memory.
/// `epoch` is [`config_epoch`] from before the settings were read: when an
/// invalidation ran since, they may be the old ones and are not stored.
/// Recovers from a poisoned lock (mirroring `permission_service`) so a poisoned
/// write cannot silently turn the cache into a permanent no-op.
fn store_repo_settings(repository_id: Uuid, settings: RepoQuarantineSettings, epoch: u64) {
    let mut cache = match config_cache().write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!("quarantine config cache write lock poisoned, recovering to store");
            poisoned.into_inner()
        }
    };
    cache.retain(|_, (inserted, _)| inserted.elapsed() < QUARANTINE_CONFIG_TTL);
    if config_epoch() == epoch {
        cache.insert(repository_id, (Instant::now(), settings));
    }
}

/// Drop a repo's cached quarantine settings after they change. Recovers from a
/// poisoned lock so a stale entry can never outlive a settings update.
pub fn invalidate_config_cache(repository_id: Uuid) {
    CONFIG_EPOCH.fetch_add(1, Ordering::SeqCst);
    match config_cache().write() {
        Ok(mut cache) => {
            cache.remove(&repository_id);
        }
        Err(poisoned) => {
            tracing::error!("quarantine config cache write lock poisoned, recovering");
            poisoned.into_inner().remove(&repository_id);
        }
    }
}

/// Drop every repository's cached quarantine settings. For the cache
/// invalidation listener, when it may have missed a change.
pub fn flush_config_cache() {
    CONFIG_EPOCH.fetch_add(1, Ordering::SeqCst);
    config_cache()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// Default quarantine duration in minutes when not configured.
const DEFAULT_DURATION_MINUTES: i64 = 60;

// ---------------------------------------------------------------------------
// Pure-function decision logic (no I/O, fully testable)
// ---------------------------------------------------------------------------

/// Where a hold came from (`artifacts.quarantine_source`, migration 299,
/// #4510). Recorded next to `quarantine_status = 'quarantined'`, which stays
/// the one status every filter and guard reads, so the download gate can
/// answer a scan-policy hold with the policy 403 instead of the quarantine
/// 409 without matching on the free-text reason (an administrator can type
/// `Policy '...'` too).
///
/// `HoldSource` is `Upload` (the upload-time quarantine period,
/// [`apply_upload_hold`]; always timed), `Admin` (an administrator's
/// quarantine-now, [`quarantine_now`], or a scan-policy verdict carried to
/// another row of the same digest) or `ScanPolicy`. `HoldAnswer` is how
/// the gate answers an active hold: `Quarantine` (409), `ScanPolicy` (403) or
/// `AskPolicy` when the recorded source does not settle it (no source: a hold
/// written by a scanner before #5153, by a 1.11 replica during a rolling
/// upgrade, or before migration 299; or a source that contradicts the row).
/// Both are defined in `ak_gates::quarantine`, next to the proof of
/// `classify_hold_source`.
pub use ak_gates::quarantine::{HoldAnswer, HoldSource};

/// Pure classification of an active hold by its recorded source (#4510).
///
/// An `upload` source is only trusted on a timed hold: upload holds always
/// carry `quarantine_until`, so `upload` with no expiry is a stale label. A
/// scanner write that makes a hold permanent records its own source since
/// #5153; the label is left on rows written before that, or by an older
/// replica during a rolling upgrade.
pub fn classify_hold_source(source: Option<&str>, until: Option<DateTime<Utc>>) -> HoldAnswer {
    ak_gates::quarantine::classify_hold_source(source.and_then(HoldSource::parse), until.is_some())
}

/// The 403 a scan-policy refusal answers, shared by the policy half of the
/// gate and a scan-policy hold (#4510) so a client sees one body for both.
pub(crate) fn scan_policy_refusal() -> AppError {
    AppError::Authorization(
        "Artifact download is blocked by the repository's scan policy".to_string(),
    )
}

/// Resolved quarantine configuration for a single repository.
#[derive(Debug, Clone)]
pub struct QuarantineConfig {
    pub enabled: bool,
    pub duration_minutes: i64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            duration_minutes: DEFAULT_DURATION_MINUTES,
        }
    }
}

/// Determine whether an artifact should be quarantined on upload.
pub fn should_quarantine(config: &QuarantineConfig) -> bool {
    config.enabled
}

/// The error returned when quarantine is enabled on a virtual repository
/// (#3647, narrowed by #3912). A virtual repository caches nothing itself:
/// its members' Remote legs own the `proxy_cache_artifacts` rows, so the
/// policy is enabled on the member remotes instead, where every cached object
/// carries a releasable quarantine identity.
pub const VIRTUAL_QUARANTINE_UNSUPPORTED: &str = "quarantine is not supported on virtual \
     repositories: a virtual serves content cached per member remote repository, so the \
     Package Age Policy belongs on the member remote repositories, where each cached object \
     has a quarantine identity and POST /api/v1/quarantine/proxy-cache/{key}/release can \
     act on it. Enable quarantine on the members (or on a local/staging repository) instead.";

/// Whether the Package Age / quarantine policy can be enabled for a repository
/// of this type (#3647, #3912).
///
/// Hosted repositories (`Local` / `Staging`) qualify: their content lives in
/// `artifacts`, the table the quarantine state machine (`quarantine_status` /
/// `quarantine_until`, the release endpoint, the admin transitions) is keyed
/// on. `Remote` repositories qualify since #3912: the streaming and buffered
/// fetch paths honour the release-date window, and `proxy_cache_artifacts`
/// carries the quarantine columns that give a held cached object a releasable
/// identity. Only `Virtual` is refused: it has no cache of its own, so the
/// setting would be dead state — the policy is set on its member remotes.
pub fn supports_quarantine(repo_type: &RepositoryType) -> bool {
    matches!(
        repo_type,
        RepositoryType::Local | RepositoryType::Staging | RepositoryType::Remote
    )
}

/// Calculate the quarantine expiry timestamp from now.
pub fn quarantine_until(config: &QuarantineConfig, now: DateTime<Utc>) -> DateTime<Utc> {
    add_hold_window(now, config.duration_minutes)
}

/// `from` plus a configured hold duration. The duration is a number an
/// administrator typed: `ak_gates::quarantine::hold_window_millis` clamps it
/// to five thousand years, so the addition cannot overflow for any setting
/// (the unbounded `now + Duration::minutes(..)` it replaces could).
fn add_hold_window(from: DateTime<Utc>, duration_minutes: i64) -> DateTime<Utc> {
    let window = Duration::milliseconds(ak_gates::quarantine::hold_window_millis(duration_minutes));
    from.checked_add_signed(window)
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// Calculate the quarantine expiry from the upstream release date.
///
/// The Package Age Policy holds an artifact for `duration_minutes` measured
/// from when it was *released* upstream, not from when this instance first
/// ingested it (#1771). A release date older than the configured window
/// therefore yields an already-elapsed expiry, so an old upstream package is
/// not re-held from its first proxy fetch. Falls back to `now` (matching
/// [`quarantine_until`]) when no release date is known.
pub fn quarantine_until_from_release(
    config: &QuarantineConfig,
    release_date: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    add_hold_window(release_date.unwrap_or(now), config.duration_minutes)
}

/// Leave out of an npm packument the versions whose files the policy still
/// holds (#5933), so a range resolves to a version it can download instead of
/// stopping at the young version's 409.
///
/// A proxied file is held until its release time plus the window
/// ([`quarantine_until_from_release`]), and a version's `time` entry is that
/// release, so the same versions drop out here. A version without a readable
/// `time` entry stays: nothing says it is young, and its tarball keeps its
/// own hold. The rewrite is the Age Gate's (`apply_npm_packument_blocks`),
/// which also moves `latest` back to the newest version left. Returns whether
/// any version was left out.
pub fn hide_held_npm_versions(
    config: &QuarantineConfig,
    packument: &mut serde_json::Value,
    now: DateTime<Utc>,
) -> bool {
    use crate::services::age_gate_service::{
        apply_npm_packument_blocks, collect_npm_packument_versions,
    };
    use crate::services::upstream_metadata::UpstreamMetadataCache;

    if !should_quarantine(config) {
        return false;
    }
    let times = UpstreamMetadataCache::parse_npm_publish_times(packument);
    let held: std::collections::HashSet<String> = collect_npm_packument_versions(packument, &times)
        .into_iter()
        .filter_map(|(version, released)| still_held(config, released, now).then_some(version))
        .collect();
    if held.is_empty() {
        return false;
    }
    apply_npm_packument_blocks(packument, &held);
    true
}

/// Whether a proxied file released at `released` is inside the window. An
/// unknown release says nothing, so it is not.
fn still_held(
    config: &QuarantineConfig,
    released: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    released.is_some_and(|r| now < quarantine_until_from_release(config, Some(r), now))
}

fn pypi_json_file_version(file: &serde_json::Value) -> Option<String> {
    file.get("filename")
        .and_then(|f| f.as_str())
        .and_then(crate::services::age_gate_service::pypi_filename_version)
}

/// Whether a PEP 691 simple index lists a file of some version without its
/// own `upload-time`, so [`hide_held_pypi_json_files`] needs the upstream's
/// upload times to decide on it.
pub fn pypi_json_has_undated_files(index: &serde_json::Value) -> bool {
    index
        .get("files")
        .and_then(|f| f.as_array())
        .into_iter()
        .flatten()
        .any(|file| {
            crate::services::age_gate_service::pypi_json_file_upload_time(file).is_none()
                && pypi_json_file_version(file).is_some()
        })
}

/// When the upstream says `filename` of `version` was uploaded: that file's
/// own time, else its version's (the earliest file).
fn pypi_upstream_upload_time(
    upstream: &PypiUploadTimes,
    filename: Option<&str>,
    version: &str,
) -> Option<DateTime<Utc>> {
    filename
        .and_then(|f| upstream.files.get(f).copied())
        .or_else(|| {
            crate::services::age_gate_service::pypi_publish_time(&upstream.versions, version)
        })
}

/// Leave out of a PEP 691 simple index the files the policy still holds
/// (#7177), the PyPI twin of [`hide_held_npm_versions`], so pip picks a file
/// it can download instead of stopping at the young one's 409.
///
/// The hold is per file, measured from that file's upstream release, so the
/// decision is per file too: its PEP 700 `upload-time`, else its time in the
/// upstream's JSON API (`upstream`), by filename and then by version. A file
/// with none of these stays listed and keeps its own hold. A version left
/// without files also leaves the PEP 700 `versions` list. Returns whether any
/// file was left out.
pub fn hide_held_pypi_json_files(
    config: &QuarantineConfig,
    index: &mut serde_json::Value,
    upstream: &PypiUploadTimes,
    now: DateTime<Utc>,
) -> bool {
    use crate::services::age_gate_service::{
        apply_pypi_simple_json_blocks, collect_pypi_simple_json_versions,
    };

    if !should_quarantine(config) {
        return false;
    }
    let listed = collect_pypi_simple_json_versions(index);
    let Some(files) = index.get_mut("files").and_then(|f| f.as_array_mut()) else {
        return false;
    };
    let before = files.len();
    files.retain(|file| {
        let released =
            crate::services::age_gate_service::pypi_json_file_upload_time(file).or_else(|| {
                pypi_json_file_version(file).and_then(|v| {
                    pypi_upstream_upload_time(
                        upstream,
                        file.get("filename").and_then(|f| f.as_str()),
                        &v,
                    )
                })
            });
        !still_held(config, released, now)
    });
    if files.len() == before {
        return false;
    }
    let left: std::collections::HashSet<String> = collect_pypi_simple_json_versions(index)
        .into_iter()
        .map(|(version, _)| version)
        .collect();
    let emptied = listed
        .into_iter()
        .map(|(version, _)| version)
        .filter(|version| !left.contains(version))
        .collect();
    apply_pypi_simple_json_blocks(index, &emptied);
    true
}

/// Whether a PEP 503 simple index links a file of some version without its
/// own `data-upload-time`, the HTML twin of [`pypi_json_has_undated_files`].
pub fn pypi_html_has_undated_files(html: &str) -> bool {
    use crate::services::age_gate_service::{
        parse_pypi_simple_index_anchors, pypi_anchor_upload_time,
    };

    parse_pypi_simple_index_anchors(html).0.iter().any(|span| {
        span.version.is_some() && pypi_anchor_upload_time(&html[span.start..span.end]).is_none()
    })
}

/// The PEP 503 HTML twin of [`hide_held_pypi_json_files`] (#7177): drops the
/// links of the files the policy still holds, dated by the anchor's own
/// `data-upload-time`, else by the upstream's time for that filename, else for
/// its version. `None` when nothing is held, so the page is served as it was.
pub fn hide_held_pypi_html_files(
    config: &QuarantineConfig,
    html: &str,
    upstream: &PypiUploadTimes,
    now: DateTime<Utc>,
) -> Option<String> {
    use crate::services::age_gate_service::{
        extract_href_filename, parse_pypi_simple_index_anchors, pypi_anchor_upload_time,
        rebuild_pypi_simple_index_html_where,
    };

    if !should_quarantine(config) {
        return None;
    }
    let (spans, _) = parse_pypi_simple_index_anchors(html);
    let held: std::collections::HashSet<usize> = spans
        .iter()
        .filter(|span| {
            span.version.as_deref().is_some_and(|version| {
                let anchor = &html[span.start..span.end];
                let released = pypi_anchor_upload_time(anchor).or_else(|| {
                    pypi_upstream_upload_time(
                        upstream,
                        extract_href_filename(anchor).as_deref(),
                        version,
                    )
                });
                still_held(config, released, now)
            })
        })
        .map(|span| span.start)
        .collect();
    if held.is_empty() {
        return None;
    }
    Some(rebuild_pypi_simple_index_html_where(html, &spans, |span| {
        !held.contains(&span.start)
    }))
}

/// [`download_gate`] for a caller holding the column as text: decodes it
/// ([`QuarantineStatus::from_column`], an unrecognised value is
/// [`QuarantineStatus::Unknown`]) and decides on the type.
pub fn check_download_allowed(
    quarantine_status: Option<&str>,
    quarantine_until_ts: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<()> {
    download_gate(
        QuarantineStatus::from_column(quarantine_status),
        quarantine_until_ts,
        now,
    )
}

/// Decide whether a download should be blocked based on quarantine state.
///
/// Returns `Ok(())` if the download is allowed, or `Err` with a 409 Conflict
/// if the artifact is still quarantined.
///
/// The decision is [`ak_gates::quarantine::download_decision`], which Kani
/// checks (#6830); this function only turns each refusal into its HTTP error.
/// It fails closed: only NULL and the statuses that carry no hold (`released`,
/// `clean`, `unscanned`, `flagged`) download. A value this build does not
/// recognise ([`QuarantineStatus::Unknown`]) blocks with 409, so a status a
/// newer node writes during a rolling upgrade, or any value written with the
/// column's CHECK constraint dropped, cannot turn into a download (the same
/// rule as `classify_scan_state`, #5715). The match below names every
/// decision (`clippy::wildcard_enum_match_arm` is denied in this module), so a
/// decision added later does not pass clippy until it is given an answer here.
///
/// Deliberately does **not** include `quarantine_reason` in the error message.
/// Format download routes sit behind `repo_visibility_middleware`, which permits
/// anonymous reads of public repositories, so anything interpolated here is
/// world-readable — and the reason carries internal policy names, per-artifact
/// finding counts, and free-text admin incident notes (#2912). Authorized
/// callers read the reason from `GET /api/v1/quarantine/{artifact_id}` instead,
/// which is authenticated and repository-visibility checked.
pub fn download_gate(
    quarantine_status: Option<QuarantineStatus>,
    quarantine_until_ts: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<()> {
    match download_decision(quarantine_status, quarantine_until_ts, now) {
        DownloadDecision::Allow => Ok(()),
        DownloadDecision::Held => Err(AppError::Conflict(
            "Artifact is quarantined and pending security review".to_string(),
        )),
        DownloadDecision::Rejected => Err(AppError::Authorization(
            "Artifact was rejected during security review".to_string(),
        )),
        DownloadDecision::UnknownStatus => Err(AppError::Conflict(
            "Artifact has a quarantine status this server does not recognise".to_string(),
        )),
    }
}

/// The status a completed scan gives an artifact under a timed hold that no
/// scan policy refuses: findings reject it, a clean scan releases it. Without
/// a timed hold the scan writes `flagged` or `clean` instead.
pub use ak_gates::quarantine::status_after_scan;

// ---------------------------------------------------------------------------
// Database helpers (I/O layer)
// ---------------------------------------------------------------------------

/// Read the raw per-repository quarantine settings from `repository_config`.
///
/// Unlike [`resolve_config`], this does NOT merge global env defaults: it
/// returns exactly what is stored for the repository (`None` when a key is
/// unset or unparseable) so the repository API can echo the configured policy
/// back to clients (#1770 B). A failed read is an error, never "nothing
/// stored": [`resolve_config`] holds on it (#6824).
pub async fn repo_settings(db: &PgPool, repository_id: Uuid) -> Result<RepoQuarantineSettings> {
    repo_settings_on(db, repository_id).await
}

/// [`repo_settings`] on any executor, so an upload's own transaction reads
/// the settings its hold is decided on.
async fn repo_settings_on<'e>(
    db: impl sqlx::PgExecutor<'e>,
    repository_id: Uuid,
) -> Result<RepoQuarantineSettings> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT key, value FROM repository_config \
         WHERE repository_id = $1 AND key IN ('quarantine_enabled', 'quarantine_duration_minutes')",
    )
    .bind(repository_id)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let mut enabled = None;
    let mut duration = None;

    for (key, value) in &rows {
        match key.as_str() {
            "quarantine_enabled" => {
                if let Some(v) = value {
                    enabled = Some(v == "true" || v == "1");
                }
            }
            "quarantine_duration_minutes" => {
                if let Some(v) = value {
                    if let Ok(d) = v.parse::<i64>() {
                        duration = Some(d);
                    }
                }
            }
            _ => {}
        }
    }

    Ok((enabled, duration))
}

/// The `QUARANTINE_ENABLED` default for repositories without their own setting.
pub fn globally_enabled() -> bool {
    matches!(
        std::env::var("QUARANTINE_ENABLED").as_deref(),
        Ok("true" | "1")
    )
}

/// Resolve the effective quarantine config for a repository.
///
/// Checks `repository_config` first, then falls back to env vars, then defaults.
///
/// Fails closed: when the repository's settings cannot be read, the config is
/// enabled (with the global duration), so an upload is held and a listing
/// leaves young versions out rather than serving them on a setting nobody
/// read. A failed read is never cached; the next call reads again (#6824).
pub async fn resolve_config(db: &PgPool, repository_id: Uuid) -> QuarantineConfig {
    resolve_config_on(db, repository_id).await
}

/// [`resolve_config`] on any executor (an upload's own transaction).
async fn resolve_config_on<'e>(
    db: impl sqlx::PgExecutor<'e>,
    repository_id: Uuid,
) -> QuarantineConfig {
    let global_enabled = globally_enabled();
    let global_duration: i64 = std::env::var("QUARANTINE_DURATION_MINUTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_DURATION_MINUTES);

    // Per-repo overrides from repository_config take precedence. Cached for a
    // short TTL (invalidated on write) so this stays off the DB on the hot path.
    let epoch = config_epoch();
    let (enabled, duration) = match cached_repo_settings(repository_id) {
        Some(cached) => cached,
        None => match repo_settings_on(db, repository_id).await {
            Ok(settings) => {
                store_repo_settings(repository_id, settings, epoch);
                settings
            }
            Err(e) => {
                tracing::warn!(
                    %repository_id,
                    error = %e,
                    "quarantine settings could not be read; treating quarantine as enabled \
                     (inside an upload's transaction the failed read aborts it, so the upload fails)"
                );
                (Some(true), None)
            }
        },
    };

    QuarantineConfig {
        enabled: enabled.unwrap_or(global_enabled),
        duration_minutes: validate_duration(duration.unwrap_or(global_duration)),
    }
}

/// Whether the row's `quarantine_status` carries no hold: NULL or one of the
/// statuses the download gate serves without a hold (`released`, `clean`,
/// `unscanned`, `flagged`). The write guard for a status write that must not
/// overwrite a hold, a rejection, or a status this build does not recognise
/// (which the gate refuses, #6819). Unqualified, so it reads the column of the
/// statement's single `artifacts` row. A macro so callers keep `&'static str`
/// queries.
macro_rules! carries_no_hold_sql {
    () => {
        "(quarantine_status IS NULL \
          OR quarantine_status IN ('released', 'clean', 'unscanned', 'flagged'))"
    };
}
pub(crate) use carries_no_hold_sql;

/// The leading `SET` assignment of a write that stores bytes on an existing
/// `artifacts` row (an `INSERT ... ON CONFLICT (repository_id, path) DO UPDATE
/// SET` upsert, or an in-place `UPDATE artifacts SET`): it clears a lapsable
/// quarantine state when the write stores other bytes than the row held, or
/// revives a deleted row, so the upload hold applied after it in the same
/// transaction lands instead of being refused as "already quarantined" or
/// inheriting the old bytes' window (GHSA-7jgx-44vm-93pr).
///
/// `$new` is the SQL expression for the checksum being written
/// (`EXCLUDED.checksum_sha256` in an upsert, a bind in an `UPDATE`); the
/// `artifacts.` columns read the row as it was before the write.
///
/// Only NULL, `released` and the upload period's timed hold (`quarantined`
/// with an expiry, and source `upload` or none recorded) are cleared. An
/// administrator's or a scan policy's hold is kept whatever its expiry (those
/// holds are written without one). A rejection and a permanent quarantine (no
/// expiry) are never cleared, whatever the bytes: new bytes must not turn
/// either into a timed hold that then lapses into servable. An identical
/// republish over a live row keeps whatever state it had, a timed hold whose
/// window has passed included, so bytes that were being served stay served.
///
/// NULL, `released` and a timed hold whose window had already passed before
/// this transaction (the bytes were being served) clear to NULL: the
/// sub-selects yield no row. A timed hold that is still running is cleared by
/// lapsing it in place: it stays `quarantined` with `quarantine_until =
/// NOW()` and source `upload`, so the download gate no longer holds it and
/// [`set_quarantine`] lands the fresh hold on it (see
/// [`hold_lapsed_by_reset_sql`]), but the status never passes through NULL.
/// A release is bound to the bytes the row held when it last entered
/// `quarantined` (`artifacts.quarantine_checksum_sha256`, stamped by a
/// trigger on that status change, GHSA-qj5p-g25j-f7cx): taking a running
/// hold out and back in would restamp it onto the new bytes, and an
/// administrator's release of what they reviewed would then free bytes
/// nobody reviewed. A hold whose window had passed protected nothing, so its
/// new hold is stamped with the new bytes. Ends with a comma, so it goes
/// before the other assignments.
///
/// The caller must apply the upload hold ([`apply_upload_hold`],
/// [`renew_hold_lapsed_by_reset`]) on the SAME transaction as this write:
/// the hold recognises the lapsed row by `quarantine_until = NOW()`, the
/// transaction's start time, so a hold applied in a later transaction does
/// not land and the new bytes are served unheld. [`apply_upload_hold`] logs
/// a warning when it finds a row reset that way.
/// `ArtifactService::upload`'s compile-checked statement carries an inline
/// copy, pinned by `upload_statement_carries_the_hold_reset`.
macro_rules! hold_reset_on_new_bytes_sql {
    ($new:literal) => {
        concat!(
            "(quarantine_status, quarantine_until, quarantine_reason, quarantine_source) = \
             (SELECT artifacts.quarantine_status, artifacts.quarantine_until, \
                     artifacts.quarantine_reason, artifacts.quarantine_source \
               WHERE NOT (artifacts.quarantine_status IS NULL \
                          OR artifacts.quarantine_status = 'released' \
                          OR (artifacts.quarantine_status = 'quarantined' \
                              AND artifacts.quarantine_until IS NOT NULL \
                              AND COALESCE(artifacts.quarantine_source, 'upload') = 'upload')) \
                  OR (LOWER(artifacts.checksum_sha256) = LOWER(",
            $new,
            ") AND NOT artifacts.is_deleted) \
              UNION ALL \
              SELECT artifacts.quarantine_status, NOW(), NULL, 'upload' \
               WHERE artifacts.quarantine_status = 'quarantined' \
                 AND artifacts.quarantine_until >= NOW() \
                 AND COALESCE(artifacts.quarantine_source, 'upload') = 'upload' \
                 AND NOT (LOWER(artifacts.checksum_sha256) = LOWER(",
            $new,
            ") AND NOT artifacts.is_deleted)), "
        )
    };
}
pub(crate) use hold_reset_on_new_bytes_sql;

/// [`hold_reset_on_new_bytes_sql`] for an `artifacts` upsert: the bytes
/// written are `EXCLUDED.checksum_sha256`. Apply the upload hold on the same
/// transaction as the upsert, or a running hold it lapsed is served.
macro_rules! upsert_hold_reset_sql {
    () => {
        $crate::services::quarantine_service::hold_reset_on_new_bytes_sql!(
            "EXCLUDED.checksum_sha256"
        )
    };
}
pub(crate) use upsert_hold_reset_sql;

/// Whether a write of `quarantined` may land on the row: anything but a
/// rejection, an unrecognised status included. A block landing is always safe,
/// so a policy hold must not be kept out by a status a newer build serves.
macro_rules! quarantine_may_land_sql {
    () => {
        "quarantine_status IS DISTINCT FROM 'rejected'"
    };
}
pub(crate) use quarantine_may_land_sql;

/// The guard of the scanner's post-scan status write of `$status` (#6819):
/// `clean` or `flagged` land only on a row that carries no hold
/// ([`carries_no_hold_sql`]), never on a hold, a rejection or a status this
/// build does not recognise; `quarantined` lands on anything but a quarantine
/// or a rejection. For the known statuses this is the earlier guard (neither
/// `quarantined` nor `rejected`).
macro_rules! scan_status_write_allowed_sql {
    ($status:literal) => {
        concat!(
            "(",
            $crate::services::quarantine_service::carries_no_hold_sql!(),
            " OR (",
            $status,
            " = 'quarantined' AND quarantine_status IS DISTINCT FROM 'quarantined' AND ",
            $crate::services::quarantine_service::quarantine_may_land_sql!(),
            "))"
        )
    };
}
pub(crate) use scan_status_write_allowed_sql;

/// A running upload-period hold that [`hold_reset_on_new_bytes_sql`] lapsed
/// in this transaction because new bytes were written over it: `quarantined`
/// with `quarantine_until = NOW()` (the transaction's start time, the value
/// the reset wrote) and source `upload`. The upload hold applied after the
/// reset, in the same transaction, replaces it. A hold whose window passed in
/// an earlier transaction never matches, so an identical republish over it
/// (which the reset leaves alone) does not block bytes that were being
/// served; new bytes over it were already cleared to NULL by the reset. A
/// hold with no expiry (administrator, scan policy) or any other source never
/// matches.
macro_rules! hold_lapsed_by_reset_sql {
    () => {
        "(quarantine_status = 'quarantined' AND quarantine_until = NOW() \
          AND quarantine_source = 'upload')"
    };
}

/// Set quarantine status and expiry on an artifact.
///
/// Guarded so an upload-time hold can never *downgrade* a stronger state. The
/// artifact upsert reuses the same row id for a re-upload to an existing path,
/// and versioning-enabled formats deliberately allow that re-upload, so without
/// this guard a writer could overwrite a permanent admin- or policy-set
/// quarantine (`quarantine_until IS NULL`) — or a `rejected` artifact — with an
/// expiring hold that then lapses into downloadable (#2912). Mirrors the guard
/// on the scanner's failed-scan write.
///
/// A running upload hold that the upsert's reset lapsed for new bytes in this
/// transaction ([`hold_lapsed_by_reset_sql`]) is no hold, so the guard lets
/// the fresh one replace it, as it would a released row. The status stays
/// `quarantined` across that write, which keeps the hold's checksum stamp on
/// the bytes the row held when it entered `quarantined`.
///
/// Returns `true` when the row was updated and `false` when the guard held, so
/// callers do not log a hold they did not actually apply.
///
/// `source` is recorded in `quarantine_source` (#4510) in the same statement.
pub async fn set_quarantine<'e>(
    db: impl sqlx::PgExecutor<'e>,
    artifact_id: Uuid,
    status: &str,
    until: Option<DateTime<Utc>>,
    source: HoldSource,
) -> Result<bool> {
    let result = sqlx::query(concat!(
        "UPDATE artifacts SET quarantine_status = $2, quarantine_until = $3, \
                              quarantine_source = $4 \
         WHERE id = $1 AND is_deleted = false AND (",
        carries_no_hold_sql!(),
        " OR ",
        hold_lapsed_by_reset_sql!(),
        ")",
    ))
    .bind(artifact_id)
    .bind(status)
    .bind(until)
    .bind(source.as_str())
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(result.rows_affected() > 0)
}

/// The expiry of the upload hold `repository_id` asks for now, or `None` when
/// its quarantine is off. For a writer that applies the hold in its own
/// transaction (`index_time::settle_written_row`, #6525).
pub async fn upload_hold_until(db: &PgPool, repository_id: Uuid) -> Option<DateTime<Utc>> {
    let config = resolve_config(db, repository_id).await;
    should_quarantine(&config).then(|| quarantine_until(&config, Utc::now()))
}

/// Apply the upload-time quarantine hold to a freshly-written artifact row,
/// inside the transaction that writes the row.
///
/// Resolves the repository's quarantine config and, when enabled, marks the
/// artifact `quarantined` with an expiry `duration_minutes` in the future so
/// the download gate ([`check_download_allowed`]) holds it until release. This
/// is the single place the hold is applied on upload; every hosted format
/// upload path funnels through it (directly or via [`apply_upload_hold_hosted`])
/// so the Package Age Policy is enforced consistently rather than per-format.
///
/// Takes the upload's own connection, called before its commit
/// (GHSA-7jgx-44vm-93pr): the row and its hold commit together, so no reader
/// sees the new row without its hold, and an error is returned rather than
/// logged, so the caller rolls the upload back instead of answering success
/// for an artifact that was never held. This is a guarantee about the row,
/// not the stored object: a format that writes an overwrite to a storage key
/// derived from the path (Maven non-unique snapshots and other republishable
/// coordinates, Incus images) puts the new bytes where the old row points
/// before this transaction commits, and keeps them there if it rolls back,
/// so until then the old row's hold decision covers them (a tracked
/// follow-up). The row's earlier hold state for other bytes is cleared by the
/// upsert itself ([`upsert_hold_reset_sql`]), so the guard in
/// [`set_quarantine`] lands here.
///
/// Returns whether the hold was written: `false` when quarantine is off for
/// the repository (the default) or the row already carries a stronger state.
pub async fn apply_upload_hold(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    artifact_id: Uuid,
) -> Result<bool> {
    let config = resolve_config_on(&mut *conn, repository_id).await;
    if !should_quarantine(&config) {
        return Ok(false);
    }
    let until = quarantine_until(&config, Utc::now());
    let applied = set_quarantine(
        &mut *conn,
        artifact_id,
        QuarantineStatus::Quarantined.as_str(),
        Some(until),
        HoldSource::Upload,
    )
    .await?;
    if applied {
        tracing::info!(
            artifact_id = %artifact_id,
            quarantine_until = %until,
            "Artifact quarantined on upload"
        );
    } else {
        // The guard in `set_quarantine` held: the artifact is already under a
        // hold (permanent, or a running timed hold an identical republish
        // keeps) or has been rejected, which an upload hold must not weaken,
        // or it is an identical republish of bytes whose hold window had
        // already passed, which stay served.
        tracing::info!(
            artifact_id = %artifact_id,
            "Upload hold not applied; the row is already held or rejected, or \
             republishes bytes whose hold had already lapsed"
        );
        if reset_in_another_transaction(&mut *conn, artifact_id).await {
            tracing::warn!(
                artifact_id = %artifact_id,
                "Upload hold not applied to new bytes: the write that lapsed the \
                 row's running upload hold committed in another transaction, so \
                 the new bytes are served unheld; the write and its hold must \
                 share one transaction"
            );
        }
    }
    Ok(applied)
}

/// Whether the row looks like a running upload hold that
/// [`hold_reset_on_new_bytes_sql`] lapsed in an EARLIER transaction than the
/// caller's: `quarantined`, source `upload`, an expiry already in the past
/// that equals the row's `updated_at` (the reset writes the write's `NOW()`
/// to both). A hold whose window simply ran out has an expiry later than its
/// write. Best effort, for the warning in [`apply_upload_hold`]: a failed
/// read is logged and answers `false`.
async fn reset_in_another_transaction(conn: &mut sqlx::PgConnection, artifact_id: Uuid) -> bool {
    let read = sqlx::query_scalar::<_, bool>(
        "SELECT quarantine_status = 'quarantined' \
                AND quarantine_source = 'upload' \
                AND quarantine_until < NOW() \
                AND quarantine_until = updated_at \
           FROM artifacts WHERE id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(&mut *conn)
    .await;
    match read {
        Ok(Some(seen)) => seen,
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                error = %e,
                "Could not check whether another transaction lapsed the row's \
                 upload hold"
            );
            false
        }
    }
}

/// [`apply_upload_hold`], but only for hosted repositories, in the upload's
/// own transaction.
///
/// Proxy/remote and virtual repositories cache upstream artifacts with their
/// own sidecar quarantine state (the Package Age Policy hold is measured from
/// the upstream release date), so a cache insert must not be re-held here. The
/// shared insert paths (`proxy_helpers::insert_artifact` and the format upload
/// handlers) can be reached from those cache flows, so this guard scopes the
/// hold to hosted (`Local`/`Staging`) repositories.
pub async fn apply_upload_hold_hosted(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    artifact_id: Uuid,
) -> Result<bool> {
    if repo_is_hosted(&mut *conn, repository_id).await {
        apply_upload_hold(conn, repository_id, artifact_id).await
    } else {
        Ok(false)
    }
}

/// For a writer that is not an upload but stores bytes through
/// [`upsert_hold_reset_sql`] (a migration import): renews the upload hold
/// only where the reset lapsed a running upload hold in this transaction
/// ([`hold_lapsed_by_reset_sql`]), so other bytes written over bytes that
/// were still held get a fresh window instead of being served at once. A
/// first import, and an import over a row that carried no running hold, stay
/// unheld, as imports always were. The status stays `quarantined`, so the
/// hold's checksum stamp is kept. Nothing happens when the repository's
/// quarantine is off or it is not hosted. Returns whether the hold was
/// renewed.
pub async fn renew_hold_lapsed_by_reset(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    artifact_id: Uuid,
) -> Result<bool> {
    if !repo_is_hosted(&mut *conn, repository_id).await {
        return Ok(false);
    }
    let config = resolve_config_on(&mut *conn, repository_id).await;
    if !should_quarantine(&config) {
        return Ok(false);
    }
    let until = quarantine_until(&config, Utc::now());
    let result = sqlx::query(concat!(
        "UPDATE artifacts SET quarantine_until = $2 \
         WHERE id = $1 AND is_deleted = false AND ",
        hold_lapsed_by_reset_sql!(),
    ))
    .bind(artifact_id)
    .bind(until)
    .execute(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(result.rows_affected() > 0)
}

/// Return true when the repository is hosted (`Local` or `Staging`).
///
/// Fails closed: when the type cannot be read it answers `true`, so the
/// upload hold is applied (and decided by the repository's own config) rather
/// than skipped on a read nobody completed (#6824). Uses a runtime query (not
/// the compile-time-checked macro) so the guard needs no prepared-query
/// metadata.
async fn repo_is_hosted<'e>(db: impl sqlx::PgExecutor<'e>, repository_id: Uuid) -> bool {
    match sqlx::query_scalar::<_, String>("SELECT repo_type::text FROM repositories WHERE id = $1")
        .bind(repository_id)
        .fetch_optional(db)
        .await
    {
        Ok(repo_type) => matches!(repo_type.as_deref(), Some("local" | "staging")),
        Err(e) => {
            tracing::warn!(
                %repository_id,
                error = %e,
                "repository type could not be read; applying the upload hold"
            );
            true
        }
    }
}
/// Report every repository that still has `quarantine_enabled = true` stored
/// against a Virtual type (#3647, narrowed to virtual-only by #3912).
///
/// Enabling it there is refused at the API: a virtual has no cache of its
/// own, so the setting would be dead state — the policy belongs on the
/// member remote repositories. Rows written before the gate existed are
/// reported rather than silently rewritten: flipping an operator's security
/// setting during startup is worse than a loud warning. Returns the
/// repository keys it warned about so the audit is assertable in tests; a
/// read failure yields an empty list rather than failing startup.
pub async fn warn_unsupported_virtual_quarantine(db: &PgPool) -> Vec<String> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.key, r.repo_type::text \
         FROM repositories r \
         JOIN repository_config c ON c.repository_id = r.id \
         WHERE c.key = 'quarantine_enabled' AND c.value IN ('true', '1') \
           AND r.repo_type::text = 'virtual' \
         ORDER BY r.key",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    for (repo_key, repo_type) in &rows {
        tracing::warn!(
            repository = %repo_key,
            repo_type = %repo_type,
            "repository has quarantine enabled but is a {} repository: a virtual has no \
             cache of its own, so the setting is never consulted (#3647, #3912). Enable the \
             Package Age Policy on the member remote repositories instead, then disable it \
             here with `PATCH /api/v1/repositories/{}` and `{{\"quarantine_enabled\": false}}`; \
             the stored setting has been left unchanged.",
            repo_type,
            repo_key
        );
    }

    rows.into_iter().map(|(key, _)| key).collect()
}

/// Transition a quarantined artifact to released or rejected.
///
/// Only the transition `quarantined -> released` or `quarantined -> rejected`
/// is allowed. Returns 409 Conflict if the artifact is not currently
/// quarantined (e.g. already released or rejected).
/// `reason` is persisted on a rejection (so the admin's stated rejection reason
/// is the one stored, rather than whatever the earlier quarantine recorded) and
/// ignored on a release, which clears the reason outright.
pub async fn transition(
    db: &PgPool,
    artifact_id: Uuid,
    new_status: QuarantineStatus,
    reason: Option<&str>,
) -> Result<()> {
    // Validate: only quarantined -> released/rejected is allowed
    match new_status {
        QuarantineStatus::Released | QuarantineStatus::Rejected => {}
        QuarantineStatus::Quarantined => {
            return Err(AppError::Conflict(
                "Cannot transition to quarantined state".to_string(),
            ));
        }
        QuarantineStatus::Unscanned
        | QuarantineStatus::Clean
        | QuarantineStatus::Flagged
        | QuarantineStatus::Unknown => {
            return Err(AppError::Conflict(format!(
                "Cannot transition to {} state",
                new_status.as_str()
            )));
        }
    }

    // Use conditional UPDATE to ensure the artifact is currently quarantined.
    // This also prevents race conditions where a scanner tries to overwrite
    // a rejection set by an admin. Release clears quarantine_reason (the hold
    // is over); reject keeps it so the reason remains visible for the
    // rejected artifact.
    let written = if matches!(new_status, QuarantineStatus::Released) {
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = $2, quarantine_until = NULL, \
             quarantine_reason = NULL, quarantine_source = NULL \
             WHERE id = $1 AND quarantine_status = 'quarantined'",
        )
        .bind(artifact_id)
        .bind(new_status.as_str())
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected()
    } else {
        write_rejection(db, artifact_id, reason, None).await?
    };

    if written == 0 {
        return Err(AppError::Conflict(
            "Artifact is not in quarantined state; transition not allowed".to_string(),
        ));
    }

    Ok(())
}

/// Reject the quarantined row `artifact_id` while it still holds the bytes
/// `seen` (sha256 hex; `None` for any), and queue its retraction from
/// the replication peers in the same transaction: a push delivered before the
/// rejection would otherwise stay on the peer for good. Returns the rows
/// written (0 or 1).
///
/// Lock order is the `artifacts` row, then its `sync_tasks` rows, as in a
/// restore (`queue_restored_artifact_sync_tasks`) and a lifecycle page.
async fn write_rejection(
    db: &PgPool,
    artifact_id: Uuid,
    reason: Option<&str>,
    seen: Option<String>,
) -> Result<u64> {
    let mut tx = db
        .begin()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let written = sqlx::query(
        "UPDATE artifacts SET quarantine_status = 'rejected', quarantine_until = NULL, \
         quarantine_reason = COALESCE($2, quarantine_reason) \
         WHERE id = $1 AND quarantine_status = 'quarantined' \
           AND ($3::text IS NULL OR LOWER(TRIM(checksum_sha256)) = LOWER(TRIM($3::text)))",
    )
    .bind(artifact_id)
    .bind(reason)
    .bind(seen)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .rows_affected();
    if written > 0 {
        crate::services::peer_instance_service::PeerInstanceService::queue_rejected_retractions(
            &mut tx,
            artifact_id,
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(written)
}

/// The path prefixes of the files released together with `artifact_id`, when
/// its format stores one release as several rows: a Maven or Gradle version is
/// a `.jar`, a `.pom`, a `-sources.jar` and so on, each its own row
/// ([`MavenHandler::release_file_prefixes`]). `None` for any other format,
/// whose administrator actions stay on the one row.
///
/// [`MavenHandler::release_file_prefixes`]: crate::formats::maven::MavenHandler::release_file_prefixes
async fn release_file_prefixes(db: &PgPool, artifact_id: Uuid) -> Result<Option<Vec<String>>> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT a.path::text, r.format::text FROM artifacts a \
         JOIN repositories r ON r.id = a.repository_id WHERE a.id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let Some((path, _)) = row.filter(|(_, format)| matches!(format.as_str(), "maven" | "gradle"))
    else {
        return Ok(None);
    };
    let prefixes = crate::formats::maven::MavenHandler::release_file_prefixes(&path);
    if prefixes.is_empty() {
        tracing::warn!(
            %artifact_id,
            path,
            "path names no Maven version; the action applies to this file alone"
        );
    }
    Ok(Some(prefixes))
}

/// The reason of an administrator's hold that states none.
const DEFAULT_HOLD_REASON: &str = "Quarantined by administrator";

/// What precedes the end of a file's upload period in the reason of the
/// administrator hold that replaced it ([`with_upload_period`]).
const UPLOAD_PERIOD_NOTE: &str = " (upload period until ";

/// What ends the reason of a file that a release of its version kept held,
/// because a scan found something in it ([`other_file_after`]).
const SCAN_FOUND_NOTE: &str = "; a scan found problems in this file while it was held";

/// `reason`, noting the end of the upload period the administrator's hold
/// replaces, so that a release of the version can put the file back under it.
fn with_upload_period(reason: &str, until: Option<DateTime<Utc>>) -> String {
    match until {
        Some(until) => format!("{reason}{UPLOAD_PERIOD_NOTE}{})", until.to_rfc3339()),
        None => reason.to_string(),
    }
}

/// The two parts of [`with_upload_period`]. A reason that does not end in a
/// readable note is all reason.
fn split_upload_period(reason: &str) -> (&str, Option<DateTime<Utc>>) {
    if let Some((base, note)) = reason.rsplit_once(UPLOAD_PERIOD_NOTE) {
        let until = note.strip_suffix(')').map(DateTime::parse_from_rfc3339);
        if let Some(Ok(until)) = until {
            return (base, Some(until.with_timezone(&Utc)));
        }
    }
    (reason, None)
}

/// The hold columns of one file of a release.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct FileHold {
    id: Uuid,
    status: Option<QuarantineStatus>,
    until: Option<DateTime<Utc>>,
    reason: Option<String>,
    source: Option<String>,
    /// The row still holds the bytes its hold was placed on (GHSA-qj5p).
    bytes_unchanged: bool,
    /// A completed scan of the file's bytes has findings. One that does not say
    /// which bytes it read counts as well.
    scan_found: bool,
    /// A scan of the file's bytes has completed and none is waiting or
    /// running. A completed one that does not say which bytes it read is no scan
    /// of these (GHSA-g5cx-gp8x-3whr); a waiting one still counts.
    scan_done: bool,
}

impl FileHold {
    /// Held with no expiry, whoever placed the hold.
    fn is_permanent(&self) -> bool {
        self.status == Some(QuarantineStatus::Quarantined) && self.until.is_none()
    }

    /// Whether both files carry the same administrator hold: placed by one
    /// action, or with the same stated reason. The bare default reason does
    /// not identify a hold ([`HoldAction::Hold`] writes a distinct one for a
    /// release), so two of those are never taken for the same. Neither are two
    /// files kept held for what a scan found in each ([`SCAN_FOUND_NOTE`]):
    /// only an action that names such a file reaches it.
    fn same_admin_hold(&self, other: &Self) -> bool {
        let key = |hold: &Self| {
            let admin =
                hold.is_permanent() && hold.source.as_deref() == Some(HoldSource::Admin.as_str());
            hold.reason
                .as_deref()
                .filter(|_| admin)
                .map(|reason| split_upload_period(reason).0.to_string())
                .filter(|reason| {
                    reason != DEFAULT_HOLD_REASON && !reason.ends_with(SCAN_FOUND_NOTE)
                })
        };
        key(self).is_some_and(|reason| key(other).as_ref() == Some(&reason))
    }

    /// The end, past or not, of the upload period no scan had decided when
    /// the file was held: of its timed hold, or of the one its administrator
    /// hold replaced.
    fn undecided_period(&self) -> Option<DateTime<Utc>> {
        if self.status != Some(QuarantineStatus::Quarantined) {
            return None;
        }
        self.until
            .or_else(|| split_upload_period(self.reason.as_deref()?).1)
    }

    fn held_by_admin(&self, reason: &str) -> Self {
        Self {
            id: self.id,
            status: Some(QuarantineStatus::Quarantined),
            until: None,
            reason: Some(with_upload_period(reason, self.undecided_period())),
            source: Some(HoldSource::Admin.as_str().to_string()),
            bytes_unchanged: self.bytes_unchanged,
            scan_found: self.scan_found,
            scan_done: self.scan_done,
        }
    }
}

/// An administrator's action on a file and the release it belongs to.
#[derive(Debug, Clone)]
enum HoldAction {
    Hold { reason: String },
    Release,
    Reject { reason: Option<String> },
}

/// What `action`, taken on the file `named` (as it was before), makes of
/// `file`, another file of the same release. `None` leaves it as it is.
///
/// * A hold covers every file that is not blocked for good already. A scan
///   policy's hold, another administrator hold, a rejection and a status this
///   build does not know block it and are kept, so a release cannot lift them.
/// * A release lifts the same administrator hold only, and puts a file whose
///   upload period is not over back under it. A scan rejects a file with a
///   timed hold when it finds something in it, but cannot write over an
///   administrator's hold. So a file whose scan found something meanwhile
///   stays held, for a reason of its own, and only an action that names it can
///   release it. A file whose scan is not done gets its timed hold back even
///   when the period is over: it downloads, and the scan can still reject it.
/// * A rejection reaches only files that carry the same administrator hold.
///   Every other file stays as it is.
fn other_file_after(
    action: &HoldAction,
    named: &FileHold,
    file: &FileHold,
    now: DateTime<Utc>,
) -> Option<FileHold> {
    let same = file.same_admin_hold(named);
    let blocked = file.is_permanent()
        || file.status == Some(QuarantineStatus::Rejected)
        || file.status == Some(QuarantineStatus::Unknown);
    match action {
        HoldAction::Hold { reason } => (same || !blocked).then(|| file.held_by_admin(reason)),
        HoldAction::Release => (same && file.bytes_unchanged).then(|| {
            let period = file.undecided_period();
            if file.scan_found && period.is_some() {
                let reason = file.reason.as_deref().unwrap_or(DEFAULT_HOLD_REASON);
                let kept = format!("{}{SCAN_FOUND_NOTE}", split_upload_period(reason).0);
                return FileHold {
                    // The period stays noted: a new hold on this file replaces
                    // the reason, and a release of the version must still keep it.
                    reason: Some(with_upload_period(&kept, period)),
                    ..file.clone()
                };
            }
            let until = period.filter(|until| *until > now || !file.scan_done);
            FileHold {
                id: file.id,
                status: Some(match until {
                    Some(_) => QuarantineStatus::Quarantined,
                    None => QuarantineStatus::Released,
                }),
                until,
                reason: None,
                source: until.map(|_| HoldSource::Upload.as_str().to_string()),
                bytes_unchanged: file.bytes_unchanged,
                scan_found: file.scan_found,
                scan_done: file.scan_done,
            }
        }),
        HoldAction::Reject { reason } => same.then(|| FileHold {
            status: Some(QuarantineStatus::Rejected),
            reason: reason.clone().or_else(|| {
                let own = file.reason.as_deref()?;
                Some(split_upload_period(own).0.to_string())
            }),
            ..file.clone()
        }),
    }
}

/// What an administrator action wrote: whether it changed the row it named,
/// and the other files of the release (see [`HoldOutcome::release_files`]).
#[derive(Debug, Default)]
struct HoldWrite {
    named: bool,
    /// The bytes a release freed, read in the same statement.
    released_digest: Option<String>,
    release_files: Option<ReleaseFiles>,
}

/// Write `action` on the row `id`, bound to the bytes `seen`, and on the other
/// files under `scope` ([`release_file_prefixes`]), in one transaction, so a
/// release is never left half held. The rows are locked in id order first:
/// two administrators acting on two files of one release wait for each other
/// instead of deadlocking.
async fn write_hold(
    db: &PgPool,
    id: Uuid,
    seen: Option<String>,
    action: &HoldAction,
    scope: Option<&[String]>,
) -> Result<HoldWrite> {
    let database = |e: sqlx::Error| AppError::Database(e.to_string());
    let mut tx = db.begin().await.map_err(database)?;
    let files: Vec<FileHold> = match scope {
        // A file sits directly under its prefix: `g/a/1/` is also the start
        // of `g/a/1/foo/2.0/foo-2.0.jar`, a release of the group `g.a.1`.
        Some(prefixes) if !prefixes.is_empty() => sqlx::query_as(
            "SELECT s.id, s.quarantine_status AS status, s.quarantine_until AS until, \
                    s.quarantine_reason AS reason, s.quarantine_source AS source, \
                    COALESCE(LOWER(TRIM(s.checksum_sha256)) \
                        = LOWER(TRIM(s.quarantine_checksum_sha256)), false) AS bytes_unchanged, \
                    EXISTS (SELECT 1 FROM scan_results r \
                            WHERE r.artifact_id = s.id AND r.status = 'completed' \
                              AND r.findings_count > 0 \
                              AND (r.checksum_sha256 IS NULL \
                                   OR LOWER(r.checksum_sha256) = LOWER(s.checksum_sha256))) \
                      AS scan_found, \
                    COALESCE((SELECT BOOL_OR(r.status = 'completed' \
                                             AND r.checksum_sha256 IS NOT NULL) \
                                     AND NOT BOOL_OR(r.status IN ('pending', 'running')) \
                              FROM scan_results r \
                              WHERE r.artifact_id = s.id \
                                AND (r.checksum_sha256 IS NULL \
                                     OR LOWER(r.checksum_sha256) = LOWER(s.checksum_sha256))), \
                             false) AS scan_done \
             FROM artifacts s \
             JOIN artifacts named ON named.repository_id = s.repository_id \
             WHERE named.id = $1 AND (s.id = named.id OR (s.is_deleted = false \
               AND EXISTS (SELECT 1 FROM unnest($2::text[]) AS p(prefix) \
                           WHERE starts_with(s.path, p.prefix) \
                             AND strpos(substr(s.path, length(p.prefix) + 1), '/') = 0))) \
             ORDER BY s.id FOR UPDATE OF s",
        )
        .bind(id)
        .bind(prefixes)
        .fetch_all(&mut *tx)
        .await
        .map_err(database)?,
        _ => Vec::new(),
    };
    let now = Utc::now();
    let named = files.iter().find(|file| file.id == id);

    let mut released_digest = None;
    let written = match action {
        // Re-check `rejected` in the statement as well: the caller's read and
        // this write are not atomic, so a concurrent admin reject must not be
        // downgraded.
        HoldAction::Hold { reason } => sqlx::query(concat!(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NULL, \
             quarantine_reason = $2, quarantine_source = 'admin' \
             WHERE id = $1 AND is_deleted = false AND ",
            quarantine_may_land_sql!(),
            " AND ($3::text IS NULL OR LOWER(TRIM(checksum_sha256)) = LOWER(TRIM($3::text)))",
        ))
        .bind(id)
        .bind(with_upload_period(
            reason,
            named.and_then(FileHold::undecided_period),
        ))
        .bind(seen)
        .execute(&mut *tx)
        .await
        .map_err(database)?
        .rows_affected(),
        HoldAction::Release => {
            // The named row, and the rows of the same OCI manifest that were
            // deleted under a quarantine (GHSA-x3pm), each only while it holds
            // the bytes its hold is bound to (GHSA-qj5p). The deleted rows
            // follow the named one: when that holds other bytes, none is freed.
            // The ids are an array so that the primary key is used.
            // The named row is locked first, the order in which a scan's
            // [`Grading`] locks them, so the two wait instead of deadlocking.
            lock_for_grading(&mut tx, id).await?;
            let freed: Vec<String> = sqlx::query_scalar(concat!(
                "UPDATE artifacts SET quarantine_status = 'released', quarantine_until = NULL, \
                 quarantine_reason = NULL, quarantine_source = NULL \
                 WHERE quarantine_status = 'quarantined' \
                   AND LOWER(TRIM(checksum_sha256)) \
                       = LOWER(TRIM(COALESCE($2::bpchar, quarantine_checksum_sha256))) \
                   AND EXISTS (SELECT 1 FROM artifacts named WHERE named.id = $1 \
                         AND LOWER(TRIM(named.checksum_sha256)) \
                             = LOWER(TRIM(COALESCE($2::bpchar, \
                                                   named.quarantine_checksum_sha256)))) \
                   AND id = ANY(ARRAY(SELECT $1::uuid UNION ALL ",
                crate::services::oci_manifests::deleted_alias_ids_sql!(),
                ")) RETURNING LOWER(TRIM(checksum_sha256))"
            ))
            .bind(id)
            .bind(seen)
            .fetch_all(&mut *tx)
            .await
            .map_err(database)?;
            released_digest = freed.first().cloned();
            freed.len() as u64
        }
        HoldAction::Reject { reason } => sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'rejected', quarantine_until = NULL, \
             quarantine_reason = COALESCE($2, quarantine_reason) \
             WHERE id = $1 AND quarantine_status = 'quarantined' \
               AND ($3::text IS NULL OR LOWER(TRIM(checksum_sha256)) = LOWER(TRIM($3::text)))",
        )
        .bind(id)
        .bind(reason.clone())
        .bind(seen)
        .execute(&mut *tx)
        .await
        .map_err(database)?
        .rows_affected(),
    };
    if written == 0 {
        return Ok(HoldWrite::default());
    }

    let others: Vec<FileHold> = named.map_or_else(Vec::new, |named| {
        files
            .iter()
            .filter(|file| file.id != id)
            .filter_map(|file| other_file_after(action, named, file, now))
            .collect()
    });
    if !others.is_empty() {
        let column = |get: fn(&FileHold) -> Option<String>| others.iter().map(get).collect();
        let statuses: Vec<Option<String>> = column(|f| f.status.map(|s| s.as_str().to_string()));
        let reasons: Vec<Option<String>> = column(|f| f.reason.clone());
        let sources: Vec<Option<String>> = column(|f| f.source.clone());
        sqlx::query(
            "UPDATE artifacts a SET quarantine_status = f.status, quarantine_until = f.until, \
                    quarantine_reason = f.reason, quarantine_source = f.source \
             FROM unnest($1::uuid[], $2::text[], $3::timestamptz[], $4::text[], $5::text[]) \
                  AS f(id, status, until, reason, source) \
             WHERE a.id = f.id",
        )
        .bind(others.iter().map(|f| f.id).collect::<Vec<Uuid>>())
        .bind(statuses)
        .bind(others.iter().map(|f| f.until).collect::<Vec<_>>())
        .bind(reasons)
        .bind(sources)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    }
    // Every row this action rejected is taken back from the peers, the named
    // one and the other files of the version, in the same transaction
    // (GHSA-xw43).
    if matches!(action, HoldAction::Reject { .. }) {
        let rejected = others
            .iter()
            .filter(|f| f.status == Some(QuarantineStatus::Rejected))
            .map(|f| f.id);
        for rejected in std::iter::once(id).chain(rejected) {
            crate::services::peer_instance_service::PeerInstanceService::queue_rejected_retractions(
                &mut tx, rejected,
            )
            .await?;
        }
    }
    tx.commit().await.map_err(database)?;

    let still_held = match action {
        HoldAction::Hold { .. } | HoldAction::Reject { .. } => Vec::new(),
        // Not one whose timed hold is over: it downloads.
        HoldAction::Release => others
            .iter()
            .filter(|f| f.status == Some(QuarantineStatus::Quarantined))
            .filter(|f| f.until.is_none_or(|until| until > now))
            .map(|f| f.id)
            .collect(),
    };
    let changed: Vec<Uuid> = others.iter().map(|f| f.id).collect();
    let unchanged = files
        .iter()
        .map(|f| f.id)
        .filter(|file| *file != id && !changed.contains(file))
        .collect();
    Ok(HoldWrite {
        named: true,
        released_digest,
        release_files: scope.map(|_| ReleaseFiles {
            changed,
            still_held,
            unchanged,
        }),
    })
}

/// The admin rejection of [`transition`], bound to the bytes the
/// administrator saw (#5646), as [`quarantine_now_bound`] is: when an OCI tag
/// moved to another image before the write, the old image's row is rejected
/// (it must itself be quarantined, as for any rejection), never the new one.
///
/// The other files of the release ([`release_file_prefixes`]) are rejected
/// when they carry the same administrator hold, and stay as they are otherwise
/// ([`other_file_after`]).
pub async fn reject_bound(
    db: &PgPool,
    artifact_id: Uuid,
    reason: Option<&str>,
    expected_digest: Option<&str>,
) -> Result<HoldOutcome> {
    let seen = hold_binding(db, artifact_id, expected_digest).await?;
    let scope = release_file_prefixes(db, artifact_id).await?;
    let scope = scope.as_deref();
    let action = &HoldAction::Reject {
        reason: reason.map(str::to_string),
    };
    let not_quarantined = || {
        AppError::Conflict(
            "Artifact is not in quarantined state; transition not allowed".to_string(),
        )
    };
    bound_hold_write(
        db,
        artifact_id,
        seen,
        "rejected",
        not_quarantined,
        |id, seen| write_hold(db, id, seen, action, scope),
    )
    .await
}

/// The admin release of [`transition`], bound to the bytes the administrator
/// reviewed (#5766, GHSA-qj5p-g25j-f7cx), as [`reject_bound`] is:
/// `expected_digest`; for an OCI manifest row, the digest it names when read;
/// for any other row, the bytes the hold was placed on
/// (`artifacts.quarantine_checksum_sha256`). A row keeps its id when its bytes
/// are overwritten, and a hold placed on B1 stays on the row when B2 is
/// written over it, so a release without a digest frees only the bytes that
/// were held: once other bytes are written under the row, it is refused until
/// the administrator reviews them and sends their digest. When an OCI tag
/// moved to another image before the write, the release lands on a row of the
/// old digest (which must itself be quarantined), never on the tag row, so a
/// release decided for D1 cannot clear a newer hold on D2.
///
/// Releasing an administrator's hold also releases the other files of the
/// release ([`release_file_prefixes`]) that carry that hold. A file held for
/// a reason of its own stays held, and one whose upload period is not over
/// goes back under it ([`other_file_after`]).
///
/// Releasing any row of an OCI manifest also releases the rows of the same
/// bytes that were deleted under a quarantine (GHSA-x3pm-8w29-7whr), so one
/// release is enough when the held reference is gone. A quarantine on another
/// live row is a decision of its own and stays.
pub async fn release_bound(
    db: &PgPool,
    artifact_id: Uuid,
    expected_digest: Option<&str>,
) -> Result<HoldOutcome> {
    let seen = hold_binding(db, artifact_id, expected_digest).await?;
    let scope = release_file_prefixes(db, artifact_id).await?;
    let scope = scope.as_deref();
    let action = &HoldAction::Release;
    let outcome = bound_write(
        db,
        artifact_id,
        seen.clone(),
        "released",
        false,
        || AppError::Conflict(NOT_QUARANTINED.to_string()),
        |id, seen| write_hold(db, id, seen, action, scope),
    )
    .await;
    match outcome {
        Err(AppError::Conflict(message)) if message == NOT_QUARANTINED => {
            Err(release_refusal(db, artifact_id, seen.as_deref()).await?)
        }
        other => other,
    }
}

const NOT_QUARANTINED: &str = "Artifact is not in quarantined state; transition not allowed";

/// Why [`release_bound`] matched nothing: the row is not held, or it holds
/// other bytes than the release was decided for.
async fn release_refusal(db: &PgPool, artifact_id: Uuid, seen: Option<&str>) -> Result<AppError> {
    let row: Option<(Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT quarantine_status, LOWER(TRIM(checksum_sha256)), \
                LOWER(TRIM(quarantine_checksum_sha256)) \
         FROM artifacts WHERE id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let Some((status, current, held)) = row else {
        return Ok(AppError::NotFound(format!(
            "Artifact {artifact_id} not found"
        )));
    };
    Ok(AppError::Conflict(release_refusal_message(
        status.as_deref(),
        &current,
        held.as_deref(),
        seen,
    )))
}

/// The pure half of [`release_refusal`].
pub(crate) fn release_refusal_message(
    status: Option<&str>,
    current: &str,
    held: Option<&str>,
    seen: Option<&str>,
) -> String {
    if status != Some("quarantined") {
        return NOT_QUARANTINED.to_string();
    }
    // The current digest comes first and each message stays within 180
    // characters, so the web UI's toast (`API error 409: <JSON body>`, cut
    // at 240) still shows the whole digest. The UI sends no digest for an
    // artifact that is not an OCI image, so the messages name the CLI.
    match seen {
        Some(seen) if !seen.eq_ignore_ascii_case(current) => format!(
            "Not released: now sha256:{current}, not the expected_digest. Review it and send \
             its digest."
        ),
        Some(_) => NOT_QUARANTINED.to_string(),
        None if held.is_some_and(|h| h.eq_ignore_ascii_case(current)) => {
            NOT_QUARANTINED.to_string()
        }
        None if held.is_none() => format!(
            "Not released: now sha256:{current}, hold is pre-upgrade. Review, then: {RELEASE_CLI}"
        ),
        None => format!(
            "Not released: now sha256:{current}, not what was held. Review, then: {RELEASE_CLI}"
        ),
    }
}

/// The CLI command a refused release names: it sends `expected_digest`.
const RELEASE_CLI: &str = "ak quarantine release <id> --expected-digest <digest>";

/// Release a scan-policy hold whose policy no longer refuses the artifact (#5153).
///
/// A hold with `quarantine_source = 'scan_policy'` exists only because of the
/// policy. The caller has evaluated the policy and found it allows the artifact.
/// The guard is on the whole predicate, so an administrator's hold, an upload
/// hold, a rejection and a hold with no recorded origin (which may be an
/// administrator's) are never released here, including one set since that
/// evaluation. Returns whether a hold was released, and audits it.
///
/// The release lands only while the row still holds the bytes `seen` (sha256
/// hex) the policy was evaluated on (#5646, GHSA-g5cx-gp8x-3whr): a verdict
/// on one upload must not release the hold of bytes written over it since,
/// whatever the format.
///
/// The write goes through the caller's [`Grading`] of the artifact
/// (GHSA-mqh5-628r-f48r): the policy was evaluated under that lock, so no
/// other verdict was graded in between. The audit row is written once the
/// grading commits, so a release that rolls back is not audited.
pub async fn release_cleared_scan_policy_hold(
    grading: &mut Grading,
    artifact_id: Uuid,
    actor: Option<Uuid>,
    released_by: &str,
    seen: &str,
) -> Result<bool> {
    let released = sqlx::query(
        "UPDATE artifacts SET quarantine_status = 'released', quarantine_until = NULL, \
             quarantine_reason = NULL, quarantine_source = NULL \
         WHERE id = $1 AND quarantine_status = 'quarantined' \
           AND quarantine_until IS NULL AND quarantine_source = 'scan_policy' \
           AND LOWER(TRIM(checksum_sha256)) = LOWER(TRIM($2::text))",
    )
    .bind(artifact_id)
    .bind(seen.trim().to_ascii_lowercase())
    .execute(grading.conn())
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .rows_affected()
        == 1;
    if released {
        audit_scan_policy_release(grading, artifact_id, actor, released_by);
    }
    Ok(released)
}

/// The rows `a` that a scan policy holds. A deleted row counts when it is an
/// OCI manifest's: its hold still applies to the image's other references
/// (GHSA-x3pm-8w29-7whr).
macro_rules! scan_policy_hold_sql {
    () => {
        concat!(
            "(a.quarantine_status = 'quarantined' AND a.quarantine_until IS NULL \
              AND a.quarantine_source = 'scan_policy' \
              AND (NOT a.is_deleted OR (",
            $crate::services::oci_manifests::trashed_hold_sql!(),
            " AND ",
            $crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!(),
            ")))"
        )
    };
}
pub(crate) use scan_policy_hold_sql;

/// Evaluate the enabled scan policies for one artifact that a policy holds, and
/// release the hold when none of them refuses the bytes `checksum` (sha256 hex)
/// any more. Returns whether a hold was released.
///
/// GHSA-mqh5-628r-f48r: evaluated and released under the artifact's grading
/// lock, so a rescan that settles a new finding meanwhile is graded before this
/// release or after it, not in between. The hold is kept when the lock, the
/// evaluation or the write fails, and when the row no longer holds these bytes.
/// `released_by` goes into the audit row.
pub async fn release_scan_policy_hold_if_allowed(
    db: &PgPool,
    artifact_id: Uuid,
    repository_id: Uuid,
    checksum: &str,
    actor: Option<Uuid>,
    released_by: &str,
) -> bool {
    let mut grading = match Grading::begin(db, artifact_id).await {
        Ok(grading) => grading,
        Err(e) => {
            tracing::warn!(%artifact_id, released_by, error = %e, "grading lock failed; hold kept");
            return false;
        }
    };
    // On the locked connection: no second pool connection while the lock is
    // held. Graded on the bytes the release below requires the row to hold.
    let evaluated = crate::services::policy_service::PolicyService::evaluate_artifact_on(
        grading.conn(),
        artifact_id,
        repository_id,
        Some(checksum),
    )
    .await;
    let released = match evaluated {
        Ok(result) if result.allowed => {
            release_cleared_scan_policy_hold(
                &mut grading,
                artifact_id,
                actor,
                released_by,
                checksum,
            )
            .await
        }
        Ok(_) => Ok(false),
        Err(e) => Err(e),
    };
    match grading.finish(released).await {
        Ok(released) => released,
        Err(e) => {
            tracing::warn!(%artifact_id, released_by, error = %e, "policy evaluation or release failed; hold kept");
            false
        }
    }
}

/// How many holds [`scan_policy_holds_after`] returns at once.
const SCAN_POLICY_HOLD_BATCH: i64 = 500;

/// The next batch of artifacts that a scan policy holds in `repository_id`
/// (`None`: in every repository), in id order after `after`: artifact,
/// repository and sha256 hex of the bytes the row holds. Empty at the end.
pub async fn scan_policy_holds_after(
    db: &PgPool,
    repository_id: Option<Uuid>,
    after: Option<Uuid>,
) -> Result<Vec<(Uuid, Uuid, String)>> {
    sqlx::query_as(concat!(
        "SELECT a.id, a.repository_id, LOWER(TRIM(a.checksum_sha256)) FROM artifacts a \
         WHERE ($1::uuid IS NULL OR a.repository_id = $1) \
           AND ($2::uuid IS NULL OR a.id > $2) AND ",
        scan_policy_hold_sql!(),
        " ORDER BY a.id LIMIT $3"
    ))
    .bind(repository_id)
    .bind(after)
    .bind(SCAN_POLICY_HOLD_BATCH)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// The scan-policy holds of the deleted rows of the OCI image `artifact_id`
/// names, released when the policy allows a new scan of the same bytes `seen`
/// (GHSA-x3pm-8w29-7whr): they still count for the image, and no new scan runs on
/// a deleted row to clear them. An administrator's hold on one stays. An
/// acknowledgement does not use this: it evaluates each deleted row itself.
///
/// The write goes through the caller's [`Grading`] (GHSA-mqh5-628r-f48r). The
/// graded row can itself be deleted: on another connection this would wait for
/// the lock its own caller holds, which PostgreSQL cannot see as a deadlock.
/// The graded row is left to [`release_cleared_scan_policy_hold`]. The others
/// are locked in id order.
pub async fn release_deleted_scan_policy_holds(
    grading: &mut Grading,
    artifact_id: Uuid,
    released_by: &str,
    seen: &str,
) -> Result<()> {
    let released: Vec<Uuid> = sqlx::query_scalar(concat!(
        "UPDATE artifacts SET quarantine_status = 'released', quarantine_until = NULL, \
             quarantine_reason = NULL, quarantine_source = NULL \
         WHERE id = ANY(ARRAY(SELECT id FROM artifacts \
             WHERE quarantine_status = 'quarantined' \
               AND quarantine_until IS NULL AND quarantine_source = 'scan_policy' \
               AND LOWER(TRIM(checksum_sha256)) = LOWER(TRIM($2::text)) \
               AND id <> $1 AND id IN ",
        crate::services::oci_manifests::deleted_alias_ids_sql!(),
        " ORDER BY id FOR NO KEY UPDATE)) RETURNING id"
    ))
    .bind(artifact_id)
    .bind(seen)
    .fetch_all(grading.conn())
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    for deleted_id in released {
        audit_scan_policy_release(grading, deleted_id, None, released_by);
    }
    Ok(())
}

/// Record a release of [`Grading`]: its audit row is written when it commits.
fn audit_scan_policy_release(
    grading: &mut Grading,
    artifact_id: Uuid,
    actor: Option<Uuid>,
    released_by: &str,
) {
    let mut entry = crate::services::audit_service::AuditEntry::new(
        crate::services::audit_service::AuditAction::QuarantineReleased,
        crate::services::audit_service::ResourceType::Artifact,
    )
    .resource(artifact_id)
    .details(serde_json::json!({
        "artifact_id": artifact_id,
        "previous_status": "quarantined",
        "released_by": released_by,
    }));
    if let Some(actor) = actor {
        entry = entry.user(actor);
    }
    grading.audit_after_commit(entry);
    tracing::info!(%artifact_id, released_by, "Scan-policy hold released: the policy no longer refuses the artifact");
}

/// `FOR NO KEY UPDATE` on `artifact_id`: conflicts with another grading and
/// with an upload's upsert of the row, not with the `FOR KEY SHARE` that
/// scan-row and finding inserts take. [`Grading::begin`] takes it on the
/// graded row; a grading whose verdict lands on a second row (the scanned
/// digest's row after an OCI tag moved during the scan, #5646) takes it on
/// that row too, after the first, which is the order a tag move locks the
/// two in (`carry_moved_hold_cte`: the tag row, then the digest row).
pub(crate) async fn lock_for_grading(
    conn: &mut sqlx::PgConnection,
    artifact_id: Uuid,
) -> Result<()> {
    sqlx::query("SELECT 1 FROM artifacts WHERE id = $1 FOR NO KEY UPDATE")
        .bind(artifact_id)
        .fetch_optional(conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// A transaction holding the row lock that serialises the decisions graded
/// from an artifact's scan verdicts (GHSA-mqh5-628r-f48r).
///
/// Grading reads the artifact's quarantine state, evaluates the scan policy
/// over the stored verdicts, and then releases a hold or writes a status. Two
/// gradings of one artifact that overlapped (an upload scan and a rescan, a
/// scan and an acknowledgement) could interleave those steps, so a release
/// decided on one verdict landed after a newer verdict refused the artifact,
/// or a status written on an older verdict replaced a newer one. Every
/// grading now takes `FOR NO KEY UPDATE` on the artifact row first and writes
/// through this transaction, so it reads the state, the verdicts and the
/// policy after every grading before it has finished. A verdict is committed
/// before its grading starts, so the last grading of an artifact evaluates
/// its newest verdict. Uploads and administrator actions on the row wait for
/// the grading to finish. Row inserts that reference the artifact (scan
/// rows) do not.
///
/// A grading needs one pool connection: its reads, the policy evaluation
/// ([`crate::services::policy_service::PolicyService::evaluate_artifact_on`])
/// and its writes all run on the locked connection, so gradings that hold
/// their locks never wait on the pool for a second one. Audit rows are
/// written after the commit.
pub struct Grading {
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    db: PgPool,
    audits: Vec<crate::services::audit_service::AuditEntry>,
}

impl Grading {
    /// Lock `artifact_id` for grading. A row that no longer exists is not
    /// locked, and grading then finds nothing to write.
    pub async fn begin(db: &PgPool, artifact_id: Uuid) -> Result<Self> {
        let mut tx = db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        lock_for_grading(&mut tx, artifact_id).await?;
        Ok(Self {
            tx,
            db: db.clone(),
            audits: Vec::new(),
        })
    }

    /// Write `entry` once the grading has committed.
    pub fn audit_after_commit(&mut self, entry: crate::services::audit_service::AuditEntry) {
        self.audits.push(entry);
    }

    /// The locked connection, for the grading's reads of the row and its
    /// writes.
    pub fn conn(&mut self) -> &mut sqlx::PgConnection {
        &mut self.tx
    }

    /// End the grading: commit its writes when `result` is `Ok`, roll them
    /// back otherwise. Either way the lock is released.
    pub async fn finish<T>(self, result: Result<T>) -> Result<T> {
        match result {
            Ok(value) => {
                self.tx
                    .commit()
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                for entry in self.audits {
                    crate::services::audit_service::audit_fire_and_forget(self.db.clone(), entry)
                        .await;
                }
                Ok(value)
            }
            Err(e) => {
                if let Err(rollback) = self.tx.rollback().await {
                    tracing::warn!(error = %rollback, "grading rollback failed");
                }
                Err(e)
            }
        }
    }
}

/// Pure legality check for the admin quarantine-now action (#2912): only a
/// rejection refuses. Defined in `ak-gates`, where Kani checks it (#6830).
pub use ak_gates::quarantine::admin_quarantine_allowed;

/// Admin-initiated quarantine (#2912).
///
/// Idempotent, but idempotent *by writing*, not by returning early. `quarantined`
/// covers two materially different states: an expiring upload hold
/// (`quarantine_until` set, applied by [`apply_upload_hold`]) and a permanent
/// block (`quarantine_until` NULL). Short-circuiting on the status alone would
/// leave a timed hold untouched — the admin would get a 200 for a block that
/// silently lapses when the hold expires, and on an already-expired hold
/// ([`check_download_allowed`] treats `('quarantined', past)` as downloadable)
/// the artifact would stay downloadable outright. So the write always runs: it
/// clears `quarantine_until`, making the hold unconditional, and refreshes the
/// reason.
pub async fn quarantine_now(
    db: &PgPool,
    artifact_id: Uuid,
    reason: Option<String>,
) -> Result<&'static str> {
    Ok(quarantine_now_bound(db, artifact_id, reason, None)
        .await?
        .status)
}

/// What an administrator's hold did (#5646): the status written and, when
/// the OCI tag it named moved to another image before the hold landed, the
/// row of the old digest that took the hold instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldOutcome {
    pub status: &'static str,
    pub moved: Option<MovedHold>,
    /// The sha256 hex of the bytes a release freed (set by [`release_bound`]
    /// only), for the audit record.
    pub released_digest: Option<String>,
    /// The other files of the same release (a Maven or Gradle version is
    /// several rows). `None` for a format that stores a release as one row.
    pub release_files: Option<ReleaseFiles>,
}

/// What an administrator action did to the other files of a release.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseFiles {
    /// Every other file whose hold the action changed.
    pub changed: Vec<Uuid>,
    /// Those of `changed` a release left on a hold: back in their upload
    /// period, or held because a scan found problems meanwhile.
    pub still_held: Vec<Uuid>,
    /// The files the action left as they were: they are blocked for a reason
    /// of their own, or, on a release or a rejection, never carried this hold.
    pub unchanged: Vec<Uuid>,
}

/// The hold landed on the image the tag named when it was read, not on the
/// one it names now (#5646).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedHold {
    /// The row of `held_digest` that carries the hold.
    pub artifact_id: Uuid,
    pub held_digest: String,
    /// The digest the tag names now; it is not held by this action.
    pub moved_to: String,
}

/// The sha256 hex a hold on `artifact_id` binds to (#5646): the operator's
/// `expected_digest` (`sha256:<hex>`) when given, else the checksum of a live
/// OCI manifest row as read now. `None` (no binding) for any other row, a file
/// at a manifest-like path that no tag push writes included: a release of it
/// must compare with the bytes that were held, not with those the row holds by
/// now (GHSA-qj5p-g25j-f7cx).
async fn hold_binding(
    db: &PgPool,
    artifact_id: Uuid,
    expected_digest: Option<&str>,
) -> Result<Option<String>> {
    if let Some(expected) = expected_digest {
        let hex = expected
            .strip_prefix("sha256:")
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                AppError::Validation(
                    "expected_digest must be a sha256 digest (sha256:<64 hex>)".to_string(),
                )
            })?;
        return Ok(Some(hex.to_ascii_lowercase()));
    }
    crate::services::oci_manifests::oci_manifest_checksum(db, artifact_id)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
}

/// Run a hold write `write(row_id, seen)` bound to the bytes `seen` (#5646).
/// The write must match its row only while the row still holds `seen`. When
/// it matched nothing because an OCI tag moved, it is run once more against a
/// row of the old digest ([`hold_target`]), and the outcome says so. A write
/// that matched nothing for any other reason answers `refused`.
///
/// [`hold_target`]: crate::services::oci_manifests::hold_target
async fn bound_hold_write<F, Fut>(
    db: &PgPool,
    artifact_id: Uuid,
    seen: Option<String>,
    status: &'static str,
    refused: impl Fn() -> AppError,
    write: F,
) -> Result<HoldOutcome>
where
    F: Fn(Uuid, Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<HoldWrite>>,
{
    bound_write(db, artifact_id, seen, status, true, refused, write).await
}

/// [`bound_hold_write`], creating the old digest's row on a moved tag only
/// when `create_old_row` (see [`hold_target_with`]).
///
/// [`hold_target_with`]: crate::services::oci_manifests::hold_target_with
async fn bound_write<F, Fut>(
    db: &PgPool,
    artifact_id: Uuid,
    seen: Option<String>,
    status: &'static str,
    create_old_row: bool,
    refused: impl Fn() -> AppError,
    write: F,
) -> Result<HoldOutcome>
where
    F: Fn(Uuid, Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<HoldWrite>>,
{
    let written = write(artifact_id, seen.clone()).await?;
    if written.named {
        return Ok(HoldOutcome {
            status,
            moved: None,
            released_digest: written.released_digest,
            release_files: written.release_files,
        });
    }
    let Some(seen) = seen else {
        return Err(refused());
    };
    use crate::services::oci_manifests::{hold_target_with, oci_manifest_checksum, HoldTarget};
    let mut conn = db
        .acquire()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    // Only an OCI tag moves. Any other file at a manifest-like path was
    // overwritten; the action must not land on another file instead.
    if oci_manifest_checksum(&mut *conn, artifact_id)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .is_none()
    {
        return Err(refused());
    }
    let target = hold_target_with(&mut conn, artifact_id, &seen, create_old_row)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    drop(conn);
    match target {
        HoldTarget::Same => Err(refused()),
        HoldTarget::Gone {
            held_digest,
            moved_to,
        } => Err(AppError::Conflict(format!(
            "The tag moved to {moved_to} before the hold was applied, and {held_digest} has \
             no row left to hold; nothing was changed"
        ))),
        HoldTarget::Moved {
            artifact_id: target,
            held_digest,
            moved_to,
        } => {
            let written = write(target, Some(seen)).await?;
            if !written.named {
                return Err(refused());
            }
            tracing::warn!(
                %artifact_id,
                held_artifact_id = %target,
                %held_digest,
                %moved_to,
                status,
                "OCI tag moved before the hold was applied; held the digest it named when read"
            );
            Ok(HoldOutcome {
                status,
                moved: Some(MovedHold {
                    artifact_id: target,
                    held_digest,
                    moved_to,
                }),
                released_digest: written.released_digest,
                release_files: written.release_files,
            })
        }
    }
}

/// [`quarantine_now`] bound to the bytes the administrator saw (#5646):
/// `expected_digest`, or for an OCI manifest row the digest it names when
/// read. When an OCI tag moved to another image before the write, the old
/// image is quarantined (through a row of its digest) and the new one is
/// left alone; [`HoldOutcome::moved`] names both digests.
///
/// The hold covers the whole release: its other files
/// ([`release_file_prefixes`]) are held with the same reason, except one that
/// is already blocked for good for a reason of its own ([`other_file_after`]).
pub async fn quarantine_now_bound(
    db: &PgPool,
    artifact_id: Uuid,
    reason: Option<String>,
    expected_digest: Option<&str>,
) -> Result<HoldOutcome> {
    let Some((status, _until, _reason)) = fetch_quarantine_fields(db, artifact_id).await? else {
        return Err(AppError::NotFound(format!(
            "Artifact {artifact_id} not found"
        )));
    };
    let rejected = || {
        AppError::Conflict(
            "Artifact was rejected during security review; cannot re-quarantine".to_string(),
        )
    };
    if !admin_quarantine_allowed(QuarantineStatus::from_column(status.as_deref())) {
        return Err(rejected());
    }
    let seen = hold_binding(db, artifact_id, expected_digest).await?;
    let scope = release_file_prefixes(db, artifact_id).await?;
    let scope = scope.as_deref();
    // A hold on a release is found again by its reason, so one without a
    // reason gets a name of its own (see `FileHold::same_admin_hold`).
    let reason = reason.unwrap_or_else(|| match scope {
        Some(_) => {
            let hold = Uuid::new_v4().simple().to_string();
            format!("{DEFAULT_HOLD_REASON} (hold {})", &hold[..8])
        }
        None => DEFAULT_HOLD_REASON.to_string(),
    });
    let action = &HoldAction::Hold { reason };
    bound_hold_write(
        db,
        artifact_id,
        seen,
        "quarantined",
        rejected,
        |id, seen| write_hold(db, id, seen, action, scope),
    )
    .await
}

/// Fetch the raw `(quarantine_status, quarantine_until, quarantine_reason)`
/// for a live artifact.
///
/// Returns `Ok(None)` when no matching (non-deleted) row exists. Shared by
/// [`get_status`] and [`check_artifact_download`] so the identical SELECT is
/// expressed once.
async fn fetch_quarantine_fields(
    db: &PgPool,
    artifact_id: Uuid,
) -> Result<Option<(Option<String>, Option<DateTime<Utc>>, Option<String>)>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        quarantine_status: Option<String>,
        quarantine_until: Option<DateTime<Utc>>,
        quarantine_reason: Option<String>,
    }

    let row = sqlx::query_as::<_, Row>(
        "SELECT quarantine_status, quarantine_until, quarantine_reason \
         FROM artifacts WHERE id = $1 AND is_deleted = false",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(|r| (r.quarantine_status, r.quarantine_until, r.quarantine_reason)))
}

/// Fetch the quarantine status/expiry AND the owning repository_id in one query
/// (#2954). The download gate needs the repository_id to evaluate scan policy;
/// folding it into the same SELECT the quarantine check already runs keeps the
/// gate to a single read on the hot download path. Returns `Ok(None)` when no
/// matching (non-deleted) row exists, so an absent artifact stays a no-op.
/// The status decodes to the type, an unrecognised value to
/// [`QuarantineStatus::Unknown`] (#6824), never to an error.
async fn fetch_quarantine_fields_with_repo(
    db: &PgPool,
    artifact_id: Uuid,
) -> Result<Option<(Option<QuarantineStatus>, Option<DateTime<Utc>>, Uuid)>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        quarantine_status: Option<QuarantineStatus>,
        quarantine_until: Option<DateTime<Utc>>,
        repository_id: Uuid,
    }

    let row = sqlx::query_as::<_, Row>(
        "SELECT quarantine_status, quarantine_until, repository_id \
         FROM artifacts WHERE id = $1 AND is_deleted = false",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(|r| (r.quarantine_status, r.quarantine_until, r.repository_id)))
}

/// Fetch the current quarantine status and expiry for an artifact.
pub async fn get_status(
    db: &PgPool,
    artifact_id: Uuid,
) -> Result<(Option<String>, Option<DateTime<Utc>>)> {
    let (status, until, _reason) = fetch_quarantine_fields(db, artifact_id)
        .await?
        .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;
    Ok((status, until))
}

/// The quarantine status an administrator's release starts from: the row's, live
/// or a deleted OCI manifest row, whose hold still counts for its bytes
/// (GHSA-x3pm-8w29-7whr) and may be the only one left to release.
pub async fn releasable_status(db: &PgPool, artifact_id: Uuid) -> Result<Option<String>> {
    sqlx::query_scalar(concat!(
        "SELECT a.quarantine_status FROM artifacts a WHERE a.id = $1 AND (a.is_deleted = false OR (",
        crate::services::oci_manifests::trashed_hold_sql!(),
        " AND ",
        crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!(),
        "))"
    ))
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))
}

/// Quarantine state for the status endpoint: status, expiry, reason, and the
/// owning repository (needed to enforce visibility before disclosing the reason).
pub struct QuarantineStatusRow {
    pub quarantine_status: Option<String>,
    pub quarantine_until: Option<DateTime<Utc>>,
    pub quarantine_reason: Option<String>,
    pub repository_id: Uuid,
    /// The sha256 hex of the bytes the artifact holds now (GHSA-qj5p-g25j-f7cx).
    pub checksum_sha256: String,
    /// The sha256 hex of the bytes the row held when it last entered
    /// `quarantined` (`quarantine_checksum_sha256`); a hold renewed over new
    /// bytes without leaving `quarantined` keeps it. `None` when the row is
    /// not held or the hold predates recording it.
    pub quarantined_checksum_sha256: Option<String>,
}

/// Fetch quarantine status along with the artifact's repository_id.
///
/// Used by the quarantine status endpoint to enforce repository visibility.
/// Includes `quarantine_reason`: this is the authenticated, visibility-checked
/// read path, and is deliberately the *only* place the reason is disclosed (see
/// [`check_download_allowed`]).
pub async fn get_status_with_repo(db: &PgPool, artifact_id: Uuid) -> Result<QuarantineStatusRow> {
    #[derive(sqlx::FromRow)]
    struct Row {
        quarantine_status: Option<String>,
        quarantine_until: Option<DateTime<Utc>>,
        quarantine_reason: Option<String>,
        repository_id: Uuid,
        checksum_sha256: String,
        quarantined_checksum_sha256: Option<String>,
    }

    let row = sqlx::query_as::<_, Row>(
        "SELECT quarantine_status, quarantine_until, quarantine_reason, repository_id, \
                LOWER(TRIM(checksum_sha256)) AS checksum_sha256, \
                LOWER(TRIM(quarantine_checksum_sha256)) AS quarantined_checksum_sha256 \
         FROM artifacts WHERE id = $1 AND is_deleted = false",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;

    Ok(QuarantineStatusRow {
        quarantine_status: row.quarantine_status,
        quarantine_until: row.quarantine_until,
        quarantine_reason: row.quarantine_reason,
        repository_id: row.repository_id,
        checksum_sha256: row.checksum_sha256,
        quarantined_checksum_sha256: row.quarantined_checksum_sha256,
    })
}

/// Check quarantine status for an artifact before serving it.
///
/// This is the common quarantine gate for all download paths. It queries the
/// artifact's quarantine fields and returns an error if the artifact is
/// quarantined (409 Conflict) or rejected (403 Forbidden).
///
/// As of #2954 this delegates to [`enforce_download_gate`], which additionally
/// consults the repository's scan policy after the quarantine check. Repos with
/// no enabled scan policy are unaffected: `PolicyService::evaluate_artifact`
/// no-ops to `allowed` when no policy matches, so today's behavior is preserved
/// for operators who have not opted in.
pub async fn check_artifact_download(db: &PgPool, artifact_id: Uuid) -> Result<()> {
    enforce_download_gate(db, artifact_id).await
}

/// The shared download choke point (#2954): enforce quarantine THEN scan policy.
///
/// This folds `PolicyService::evaluate_artifact` — which enforces the
/// `scan_policies` columns `block_unscanned` / `block_on_fail` / `max_severity`
/// and previously only ran on the promotion gate —
/// into the single function every ~30 per-format download handler already calls,
/// so scan-policy blocking lights up on the raw download path for all formats at
/// once (it was a false affordance before: a hosted artifact with CVE findings
/// was downloadable unless a scan happened to auto-quarantine it).
///
/// NOT enforced here (or anywhere): `scan_configs.block_on_policy_violation`.
/// An earlier version of this comment named that toggle as the thing
/// `max_severity` implements, which was wrong — the toggle lives in a different
/// table, is never read by any gate, and its disposition (wire up vs remove) is
/// tracked in #3246 (#3144).
///
/// Ordering is deliberate: the quarantine state is checked FIRST (a quarantined
/// artifact is refused before any policy consideration), then the scan policy.
/// A disallowed policy result maps to 403. Since #4510 a hold that IS a
/// scan-policy hold answers that same 403 rather than the quarantine 409
/// ([`refine_hold_refusal`]); an upload-period or administrator hold stays 409.
///
/// Guardrail: when the artifact row is absent (deleted / never existed) this is
/// a no-op `Ok(())`, exactly as the pre-#2954 quarantine-only check was, and
/// when no enabled scan policy matches the repo the policy evaluation returns
/// `allowed` — so a repo without a scan policy sees NO change.
pub async fn enforce_download_gate(db: &PgPool, artifact_id: Uuid) -> Result<()> {
    let Some((status, until, repository_id)) =
        fetch_quarantine_fields_with_repo(db, artifact_id).await?
    else {
        // Artifact absent: preserve the pre-#2954 no-op behavior.
        return Ok(());
    };

    // Quarantine gate first (409 quarantined / 403 rejected; 403 for a
    // scan-policy hold, #4510).
    if let Err(e) = download_gate(status, until, Utc::now()) {
        return Err(refine_hold_refusal(db, artifact_id, repository_id, e).await);
    }

    // Scan-policy gate. No-op (allowed) when no enabled policy matches the repo.
    enforce_scan_policy_gate(db, artifact_id, repository_id).await
}

/// One row [`enforce_download_gate_rows`] decides, with the quarantine fields
/// the caller's lookup already selected.
#[derive(Debug, Clone, Copy)]
pub struct GateRow<'a> {
    pub artifact_id: Uuid,
    /// The artifact's owning repository.
    pub repository_id: Uuid,
    pub quarantine_status: Option<&'a str>,
    pub quarantine_until: Option<DateTime<Utc>>,
}

/// The quarantine half of [`enforce_download_gate`] for one row the caller
/// already read, with the same answers: 409 while the artifact is held, 403
/// when it was rejected or the hold is a scan-policy hold (#4510).
///
/// For a path that hands the bytes on without downloading them, such as a
/// promotion copying the artifact into another repository: what may not be
/// downloaded from its own repository may not leave it that way either.
///
/// Deliberately leaves out the scan-policy half
/// ([`enforce_scan_policy_gate`]). A promotion evaluates the scan policy
/// itself, as its promotion policy, and an administrator's
/// `skip_policy_check` overrides that, so a scan-policy block (one with no
/// hold behind it) can be promoted past by an administrator. A hold, a
/// rejection, and a scan-policy hold recorded as a hold cannot.
pub async fn enforce_hold_gate(db: &PgPool, row: &GateRow<'_>) -> Result<()> {
    match check_download_allowed(row.quarantine_status, row.quarantine_until, Utc::now()) {
        Ok(()) => Ok(()),
        Err(e) => Err(refine_hold_refusal(db, row.artifact_id, row.repository_id, e).await),
    }
}

/// [`enforce_hold_gate`] over several rows that hold the same bytes, or bytes
/// handed on together (the aliases of an OCI manifest and of its child
/// manifests): every row must pass, and the first refusal is returned.
pub async fn enforce_hold_gate_rows(db: &PgPool, rows: &[GateRow<'_>]) -> Result<()> {
    for row in rows {
        enforce_hold_gate(db, row).await?;
    }
    Ok(())
}

/// [`enforce_download_gate`] over several rows that hold the same bytes (the
/// aliases of one OCI manifest digest, #5457): every row must pass, and the
/// first refusal is returned with the row it came from. No rows passes, as an
/// absent artifact does.
///
/// Same decision and order as the per-row gate, from the fields in hand: the
/// quarantine half of every row first (no statement unless one is held), then
/// the scan-policy half, evaluated only when an enabled policy applies to the
/// row's repository (one statement per repository).
pub async fn enforce_download_gate_rows(
    db: &PgPool,
    rows: &[GateRow<'_>],
) -> std::result::Result<(), (Uuid, AppError)> {
    let now = Utc::now();
    for row in rows {
        if let Err(e) = check_download_allowed(row.quarantine_status, row.quarantine_until, now) {
            let e = refine_hold_refusal(db, row.artifact_id, row.repository_id, e).await;
            return Err((row.artifact_id, e));
        }
    }
    let mut applies: std::collections::HashMap<Uuid, bool> = std::collections::HashMap::new();
    for row in rows {
        let policy_applies = match applies.get(&row.repository_id) {
            Some(v) => *v,
            None => {
                let v = scan_policy_applies(db, row.repository_id)
                    .await
                    .map_err(|e| (row.artifact_id, e))?;
                applies.insert(row.repository_id, v);
                v
            }
        };
        if policy_applies {
            enforce_scan_policy_gate(db, row.artifact_id, row.repository_id)
                .await
                .map_err(|e| (row.artifact_id, e))?;
        }
    }
    Ok(())
}

/// Keep the lookup checkout for the live policy read. Return it before
/// any code that might need another checkout, including refusal refinement.
pub(crate) async fn enforce_selected_download_gate(
    db: &PgPool,
    mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    row: &GateRow<'_>,
) -> Result<()> {
    if let Err(e) = check_download_allowed(row.quarantine_status, row.quarantine_until, Utc::now())
    {
        drop(conn);
        return Err(refine_hold_refusal(db, row.artifact_id, row.repository_id, e).await);
    }
    let applies = scan_policy_applies_on(&mut conn, row.repository_id)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    drop(conn);
    if applies {
        enforce_scan_policy_gate(db, row.artifact_id, row.repository_id).await?;
    }
    Ok(())
}

/// Whether any enabled scan policy (repository-specific or global) applies to
/// `repository_id`: the predicate `PolicyService::evaluate_artifact` loads its
/// policies with.
pub(crate) async fn scan_policy_applies(db: &PgPool, repository_id: Uuid) -> Result<bool> {
    sqlx::query_scalar(SCAN_POLICY_APPLIES_SQL)
        .bind(repository_id)
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
}

/// Whether an enabled scan policy applies to `repository_id`, read now on
/// `conn` with no cache: for a decision written into stored state (the conda
/// shard store's first-listing stamp, #6525) rather than one a TTL bounds.
pub async fn scan_policy_applies_on(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(SCAN_POLICY_APPLIES_SQL)
        .bind(repository_id)
        .fetch_one(conn)
        .await
}

const SCAN_POLICY_APPLIES_SQL: &str = "SELECT EXISTS (SELECT 1 FROM scan_policies \
      WHERE is_enabled AND (repository_id = $1 OR repository_id IS NULL))";

/// Turn the quarantine 409 of an active hold into the scan-policy 403 when
/// the hold is a scan-policy hold (#4510). Any other refusal is returned
/// unchanged. Runs only for a refused (held) artifact, so the common
/// download pays nothing: one read of the hold's source and, when the source
/// does not settle it, the same policy evaluation the gate's policy half
/// runs. A failed read or evaluation keeps the 409: the artifact is refused
/// either way, only the label would differ.
pub async fn refine_hold_refusal(
    db: &PgPool,
    artifact_id: Uuid,
    repository_id: Uuid,
    refusal: AppError,
) -> AppError {
    if !matches!(refusal, AppError::Conflict(_)) {
        return refusal;
    }
    let row: Option<(Option<String>, Option<DateTime<Utc>>)> = match sqlx::query_as(
        "SELECT quarantine_source, quarantine_until FROM artifacts WHERE id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    {
        Ok(row) => row,
        Err(e) => {
            tracing::warn!(artifact_id = %artifact_id, error = %e, "hold source read failed; answering the quarantine 409");
            return refusal;
        }
    };
    let Some((source, until)) = row else {
        return refusal;
    };
    match classify_hold_source(source.as_deref(), until) {
        HoldAnswer::Quarantine => refusal,
        HoldAnswer::ScanPolicy => scan_policy_hold_refusal(db, artifact_id, repository_id).await,
        HoldAnswer::AskPolicy => {
            match crate::services::policy_service::PolicyService::new(db.clone())
                .evaluate_artifact(artifact_id, repository_id)
                .await
            {
                Ok(result) if !result.allowed => scan_policy_refusal(),
                Ok(_) => refusal,
                Err(e) => {
                    tracing::warn!(artifact_id = %artifact_id, error = %e, "scan policy evaluation failed for a held artifact; answering the quarantine 409");
                    refusal
                }
            }
        }
    }
}

/// The fields [`enforce_download_gate_for_row`] needs, read by the caller in
/// the same statement that resolved the artifact (#4181).
#[derive(Debug, Clone)]
pub struct DownloadGateRow<'a> {
    pub artifact_id: Uuid,
    /// The artifact's owning repository.
    pub repository_id: Uuid,
    pub quarantine_status: Option<&'a str>,
    pub quarantine_until: Option<DateTime<Utc>>,
    /// Whether any enabled scan policy (repository-specific or global)
    /// applies to `repository_id`: the predicate
    /// `PolicyService::evaluate_artifact` loads its policies with. A caller
    /// that cannot tell must pass `true`.
    pub scan_policy_applies: bool,
}

/// [`enforce_download_gate`] for a caller that already holds the artifact's
/// quarantine fields and knows whether a scan policy applies, so the common
/// download (no hold, no scan policy) costs no further statement (#4181).
///
/// Same decision, same order, same responses: the quarantine state first
/// (409 quarantined / 403 rejected, see [`check_download_allowed`]), then the
/// scan-policy gate. Skipping the policy evaluation when no enabled policy
/// applies is exactly what `evaluate_artifact` does itself (it answers
/// `allowed` for an empty policy set), only without the round trip.
pub async fn enforce_download_gate_for_row(db: &PgPool, row: &DownloadGateRow<'_>) -> Result<()> {
    if let Err(e) = check_download_allowed(row.quarantine_status, row.quarantine_until, Utc::now())
    {
        return Err(refine_hold_refusal(db, row.artifact_id, row.repository_id, e).await);
    }
    if !row.scan_policy_applies {
        return Ok(());
    }
    enforce_scan_policy_gate(db, row.artifact_id, row.repository_id).await
}

/// The scan-policy half of [`enforce_download_gate`], for callers that have
/// ALREADY applied the quarantine half from a row they hold (#3220).
///
/// `proxy_helpers::local_lookup_artifact` selects `quarantine_status` /
/// `quarantine_until` in the same round trip that resolves the artifact, so it
/// evaluates quarantine in-process via `check_quarantine_row` and only needs
/// this half — calling the whole of [`enforce_download_gate`] there would
/// re-read the quarantine columns it already has, once per probed virtual
/// member. Splitting it (rather than open-coding `PolicyService` at the second
/// call site) keeps ONE implementation of "what the scan policy decides and how
/// a block is rendered": the hand-repeated variant is exactly what left the
/// virtual-member paths quarantine-only while the direct paths were gated.
///
/// `repository_id` must be the artifact's owning repository. Both callers
/// satisfy this by construction: [`enforce_download_gate`] reads it from the
/// artifact row, and `local_lookup_artifact` passes the `repository_id` its own
/// `WHERE` clause matched on.
pub async fn enforce_scan_policy_gate(
    db: &PgPool,
    artifact_id: Uuid,
    repository_id: Uuid,
) -> Result<()> {
    let policy_result = crate::services::policy_service::PolicyService::new(db.clone())
        .evaluate_artifact(artifact_id, repository_id)
        .await?;
    policy_gate_refusal(&policy_result.violations, policy_result.allowed)
}

/// [`policy_gate_result`], saying why when the only thing wrong is that nobody
/// could grade the package. That names no policy and no finding, and what it
/// says (fix the repository's distribution) is what a client needs to report.
fn policy_gate_refusal(violations: &[String], allowed: bool) -> Result<()> {
    if !allowed
        && !violations.is_empty()
        && violations.iter().all(|v| v.contains("os_release_unknown"))
    {
        return Err(AppError::Authorization(OS_RELEASE_REFUSAL.to_string()));
    }
    policy_gate_result(allowed)
}

/// The download refusal for an operating-system package with no release.
pub(crate) const OS_RELEASE_REFUSAL: &str =
    "Artifact download is blocked by the repository's scan policy: \
     this operating-system package has no usable distribution release, so it was not graded; \
     a repository administrator can set the repository's distribution";

/// The refusal for a scan-policy hold: the policy's own, when it still refuses.
async fn scan_policy_hold_refusal(db: &PgPool, artifact_id: Uuid, repository_id: Uuid) -> AppError {
    match crate::services::policy_service::PolicyService::new(db.clone())
        .evaluate_artifact(artifact_id, repository_id)
        .await
    {
        Ok(result) => match policy_gate_refusal(&result.violations, result.allowed) {
            Err(refusal) => refusal,
            Ok(()) => scan_policy_refusal(),
        },
        Err(_) => scan_policy_refusal(),
    }
}

/// Map a scan-policy `allowed` decision onto the download gate result (#2954).
///
/// Split out from [`enforce_download_gate`] so the "disallowed → 403 with a
/// neutral, non-disclosing message" contract is pure and unit-testable. The
/// message deliberately omits the violated policy names / per-artifact finding
/// counts: the download route is anonymous-readable for public repos, so those
/// details must not leak here (mirrors [`check_download_allowed`]). Authorized
/// callers read specifics from the authenticated security endpoints.
fn policy_gate_result(allowed: bool) -> Result<()> {
    if allowed {
        Ok(())
    } else {
        Err(scan_policy_refusal())
    }
}

// ---------------------------------------------------------------------------
// Listing decision (#4288 item 1): which artifacts an index must not advertise
// ---------------------------------------------------------------------------

/// One artifact an index (conda repodata, and any other generated listing)
/// is about to advertise, with the quarantine fields the listing query
/// already selected.
#[derive(Debug, Clone, Copy)]
pub struct ListingCandidate<'a> {
    pub artifact_id: Uuid,
    pub quarantine_status: Option<&'a str>,
    pub quarantine_until: Option<DateTime<Utc>>,
}

/// How long one artifact's scan-policy listing decision is reused.
const LISTING_DECISION_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// How long "does any enabled scan policy apply to this repository" is reused.
const LISTING_POLICY_PRESENCE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
/// Policy evaluations one listing runs at once.
const LISTING_EVAL_CONCURRENCY: usize = 8;

fn listing_decision_cache() -> &'static moka::future::Cache<(Uuid, Uuid), bool> {
    static CACHE: OnceLock<moka::future::Cache<(Uuid, Uuid), bool>> = OnceLock::new();
    CACHE.get_or_init(|| {
        moka::future::Cache::builder()
            .max_capacity(200_000)
            .time_to_live(LISTING_DECISION_TTL)
            .build()
    })
}

fn listing_policy_presence_cache() -> &'static moka::future::Cache<Uuid, bool> {
    static CACHE: OnceLock<moka::future::Cache<Uuid, bool>> = OnceLock::new();
    CACHE.get_or_init(|| {
        moka::future::Cache::builder()
            .max_capacity(10_000)
            .time_to_live(LISTING_POLICY_PRESENCE_TTL)
            .build()
    })
}

/// Drop the cached listing decisions of every repository, after a change that
/// can move them (a scan policy write, a scan completing). The TTLs bound the
/// staleness for changes made elsewhere.
pub fn invalidate_listing_decisions() {
    listing_decision_cache().invalidate_all();
    listing_policy_presence_cache().invalidate_all();
    LISTING_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Bumped by every [`invalidate_listing_decisions`].
static LISTING_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Whether an enabled scan policy applies to `repository_id`, cached for
/// [`LISTING_POLICY_PRESENCE_TTL`] when `cached`.
async fn listing_policy_applies(db: &PgPool, repository_id: Uuid, cached: bool) -> Result<bool> {
    let presence = listing_policy_presence_cache();
    if cached {
        if let Some(v) = presence.get(&repository_id).await {
            return Ok(v);
        }
    }
    let v = scan_policy_applies(db, repository_id).await?;
    presence.insert(repository_id, v).await;
    Ok(v)
}

/// The epoch a generated index of `repository_id` that went through
/// [`listing_refusals`] stays valid for, for a cache keyed on the index's
/// catalog revision (conda's revision cache, #4978 item 6): `None` when no
/// enabled scan policy applies to the repository, so its listing decisions
/// are the quarantine fields alone and move with the catalog; otherwise a
/// value that changes every [`LISTING_DECISION_TTL`] and on every
/// [`invalidate_listing_decisions`] in this process, because a scan or a
/// policy edit can move a decision with no catalog write.
pub async fn listing_policy_epoch(db: &PgPool, repository_id: Uuid) -> Result<Option<u64>> {
    if !listing_policy_applies(db, repository_id, true).await? {
        return Ok(None);
    }
    let window = Utc::now().timestamp().max(0) as u64 / LISTING_DECISION_TTL.as_secs();
    let generation = LISTING_GENERATION.load(std::sync::atomic::Ordering::SeqCst);
    Ok(Some((generation << 32) | (window & 0xffff_ffff)))
}

/// The artifacts of `candidates` that the download gate would refuse, so a
/// generated index (conda `repodata.json` and its `removed` list) does not
/// advertise a package whose download then answers 403 or 409 (#4288 item 1).
///
/// The same two halves as [`enforce_download_gate`], in the same order:
///
/// * quarantine, decided in process from the fields the listing query already
///   holds (no statement);
/// * scan policy, only when an enabled policy applies to `repository_id` at
///   all (one cached statement per repository, [`LISTING_POLICY_PRESENCE_TTL`]),
///   then `PolicyService::evaluate_artifact` per candidate, the function the
///   gate itself calls, with a bounded number in flight and each decision
///   cached for [`LISTING_DECISION_TTL`].
///
/// So a repository without a scan policy (the common case) costs one cached
/// lookup per listing, and a repository with one costs one evaluation per
/// artifact per minute however often its index is generated. A listing that
/// is up to a minute behind a policy change only mis-lists; the download gate
/// stays authoritative. An evaluation that fails is treated as a refusal
/// (the package is left out of the listing), matching the fail-closed gate.
pub async fn listing_refusals(
    db: &PgPool,
    repository_id: Uuid,
    candidates: &[ListingCandidate<'_>],
) -> Result<std::collections::HashSet<Uuid>> {
    listing_refusals_with(db, repository_id, candidates, true).await
}

/// [`listing_refusals`] without its caches: every candidate's scan-policy
/// decision is evaluated now. For a listing that is itself the serve surface
/// (the MCP registry lists whole server.json documents, #5253), where a
/// decision a minute behind a scan that just completed would hand out a
/// refused recipe.
pub async fn listing_refusals_fresh(
    db: &PgPool,
    repository_id: Uuid,
    candidates: &[ListingCandidate<'_>],
) -> Result<std::collections::HashSet<Uuid>> {
    listing_refusals_with(db, repository_id, candidates, false).await
}

/// The live artifacts of `repository_ids` whose hold the download gate
/// refuses now (quarantined and not expired, rejected, or a status this build
/// does not know): what a generated index leaves out. The query of an index
/// that aggregates or pages excludes them there (`AND a.id <> ALL($n)`).
/// `name` narrows the answer to one package, compared case-insensitively.
///
/// One query, over rows that carry a hold. The gate's scan-policy half is not
/// consulted: it evaluates one artifact at a time, and these indexes cover a
/// whole repository for any reader. A policy that refuses an artifact when its
/// scan finishes places a hold, which is seen here. One added or tightened
/// after the scan refuses the download but places no hold until the next scan,
/// so such an artifact is still listed.
pub async fn held_listing_ids(
    db: &PgPool,
    repository_ids: &[Uuid],
    name: Option<&str>,
) -> Result<Vec<Uuid>> {
    type HoldRow = (Uuid, Option<String>, Option<DateTime<Utc>>);
    let rows: Vec<HoldRow> = sqlx::query_as(concat!(
        "SELECT a.id, a.quarantine_status, a.quarantine_until FROM artifacts a \
         WHERE a.repository_id = ANY($1) AND a.is_deleted = false \
           AND ($2::text IS NULL OR LOWER(a.name) = LOWER($2)) AND ",
        crate::services::index_time::pending_row_held_sql!("a"),
    ))
    .bind(repository_ids)
    .bind(name)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let now = Utc::now();
    Ok(rows
        .into_iter()
        .filter(|(_, status, until)| {
            check_download_allowed(status.as_deref(), *until, now).is_err()
        })
        .map(|(id, ..)| id)
        .collect())
}

/// What an index does with the rows on hold.
///
/// A hosted repository leaves them out. A virtual repository lists them, and
/// the download refuses: a client that no longer sees the held version would
/// take another member's version in its place, which can be a stranger's
/// package of the same name. A virtual index may still leave them out where
/// the first member that has the package answers for all of its versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldRows {
    LeftOut,
    Listed,
}

impl HeldRows {
    pub fn in_index_of(virtual_repository: bool) -> Self {
        if virtual_repository {
            Self::Listed
        } else {
            Self::LeftOut
        }
    }

    /// The rows the index leaves out: [`held_listing_ids`], or none.
    pub async fn left_out(
        self,
        db: &PgPool,
        repository_ids: &[Uuid],
        name: Option<&str>,
    ) -> Result<Vec<Uuid>> {
        match self {
            Self::LeftOut => held_listing_ids(db, repository_ids, name).await,
            Self::Listed => Ok(Vec::new()),
        }
    }
}

async fn listing_refusals_with(
    db: &PgPool,
    repository_id: Uuid,
    candidates: &[ListingCandidate<'_>],
    cached: bool,
) -> Result<std::collections::HashSet<Uuid>> {
    use futures::StreamExt;
    let now = Utc::now();
    let mut refused = std::collections::HashSet::new();
    let mut to_evaluate = Vec::new();
    for c in candidates {
        if check_download_allowed(c.quarantine_status, c.quarantine_until, now).is_err() {
            refused.insert(c.artifact_id);
        } else {
            to_evaluate.push(c.artifact_id);
        }
    }
    if to_evaluate.is_empty() {
        return Ok(refused);
    }

    let policy_applies = listing_policy_applies(db, repository_id, cached).await?;
    if !policy_applies {
        return Ok(refused);
    }

    let decisions = listing_decision_cache();
    let policy = crate::services::policy_service::PolicyService::new(db.clone());
    let outcomes: Vec<(Uuid, bool)> = futures::stream::iter(to_evaluate)
        .map(|artifact_id| {
            let policy = &policy;
            async move {
                if cached {
                    if let Some(blocked) = decisions.get(&(repository_id, artifact_id)).await {
                        return (artifact_id, blocked);
                    }
                }
                let blocked = match policy.evaluate_artifact(artifact_id, repository_id).await {
                    Ok(result) => !result.allowed,
                    Err(e) => {
                        tracing::warn!(
                            artifact_id = %artifact_id, error = %e,
                            "scan policy evaluation failed for a listing; leaving the package out"
                        );
                        return (artifact_id, true);
                    }
                };
                decisions
                    .insert((repository_id, artifact_id), blocked)
                    .await;
                (artifact_id, blocked)
            }
        })
        .buffer_unordered(LISTING_EVAL_CONCURRENCY)
        .collect()
        .await;
    refused.extend(
        outcomes
            .into_iter()
            .filter_map(|(id, blocked)| blocked.then_some(id)),
    );
    Ok(refused)
}

/// Validate that a quarantine duration is at least 1 minute.
pub fn validate_duration(minutes: i64) -> i64 {
    minutes.max(1)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// Why, when nobody could grade the package; never a policy name or a finding.
    #[test]
    fn test_policy_gate_refusal_says_why_only_for_an_unknown_release() {
        let unknown = "Policy 'secret-name': artifact has not been scanned (os_release_unknown)";
        let message = |violations: &[String]| match policy_gate_refusal(violations, false) {
            Err(AppError::Authorization(message)) => message,
            other => panic!("{other:?}"),
        };
        let why = message(&[unknown.to_string()]);
        assert_eq!(why, OS_RELEASE_REFUSAL);
        assert!(!why.contains("secret-name"));
        let neutral = "Artifact download is blocked by the repository's scan policy";
        assert_eq!(
            message(&["Policy 'p': 3 findings at or above high".to_string()]),
            neutral
        );
        assert_eq!(
            message(&[
                unknown.to_string(),
                "Policy 'p': latest scan failed".to_string()
            ]),
            neutral
        );
        assert_eq!(message(&[]), neutral);
        assert!(policy_gate_refusal(&[], true).is_ok());
    }

    /// GHSA-qj5p-g25j-f7cx: a refused release says why, and a refusal
    /// because of the content names the current digest first, so it survives
    /// the web UI's toast (`API error 409: <JSON body>`, cut at 240
    /// characters), and names the CLI command that sends a digest.
    #[test]
    fn release_refusal_names_the_changed_content() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        assert_eq!(
            release_refusal_message(Some("released"), &b, None, None),
            NOT_QUARANTINED
        );
        assert_eq!(
            release_refusal_message(Some("quarantined"), &b, Some(&b), None),
            NOT_QUARANTINED
        );
        assert_eq!(
            release_refusal_message(Some("quarantined"), &b, None, Some(&b.to_uppercase())),
            NOT_QUARANTINED
        );
        let changed = release_refusal_message(Some("quarantined"), &b, Some(&a), None);
        let unstamped = release_refusal_message(Some("quarantined"), &b, None, None);
        let other = release_refusal_message(Some("quarantined"), &b, Some(&b), Some(&a));
        let cli = "ak quarantine release <id> --expected-digest <digest>";
        assert!(changed.contains("not what was held"), "{changed}");
        assert!(unstamped.contains("pre-upgrade"), "{unstamped}");
        assert!(other.contains("expected_digest"), "{other}");
        for message in [&changed, &unstamped, &other] {
            assert!(
                message.starts_with(&format!("Not released: now sha256:{b}")),
                "the current digest comes first: {message}"
            );
            assert!(message.len() <= 180, "{} chars: {message}", message.len());
            let toast = format!(
                "API error 409: {}",
                serde_json::json!({"code": "CONFLICT", "message": message})
            );
            assert!(toast.len() <= 240, "{} chars in the toast", toast.len());
        }
        for message in [&changed, &unstamped] {
            assert!(message.contains(cli), "{message}");
        }
    }

    /// [`admin_quarantine_allowed`] on a column value given as text.
    fn admin_text(status: Option<&str>) -> bool {
        admin_quarantine_allowed(QuarantineStatus::from_column(status))
    }

    /// A literal row's label and whether each status-write guard admits it.
    type StatusGuardRow = (String, bool, bool, bool, bool, bool);

    /// #6819: the status-write guards never write `clean` or `flagged` over
    /// a hold, a rejection or a status this build does not recognise, while a
    /// policy or post-scan `quarantined` still lands on an unrecognised status
    /// (a block landing is always safe). Evaluated over literal rows, so the
    /// column's CHECK constraint does not get in the way.
    #[tokio::test]
    async fn status_write_guards_leave_an_unrecognised_status_alone() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let rows: Vec<StatusGuardRow> = sqlx::query_as(concat!(
            "SELECT label, ",
            carries_no_hold_sql!(),
            ", ",
            quarantine_may_land_sql!(),
            ", ",
            scan_status_write_allowed_sql!("'clean'"),
            ", ",
            scan_status_write_allowed_sql!("'flagged'"),
            ", ",
            scan_status_write_allowed_sql!("'quarantined'"),
            " FROM (VALUES \
               ('null', NULL::text), \
               ('released', 'released'), \
               ('clean', 'clean'), \
               ('unscanned', 'unscanned'), \
               ('flagged', 'flagged'), \
               ('quarantined', 'quarantined'), \
               ('rejected', 'rejected'), \
               ('unrecognised', 'pending_review'), \
               ('wrong case', 'CLEAN'), \
               ('empty', '') \
             ) AS t(label, quarantine_status)"
        ))
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 10);
        let get = |label: &str| {
            let r = rows.iter().find(|r| r.0 == label).unwrap();
            (r.1, r.2, r.3, r.4, r.5)
        };
        // (set_quarantine / no hold, policy hold, post-scan clean,
        //  post-scan flagged, post-scan quarantined)
        for label in ["null", "released", "clean", "unscanned", "flagged"] {
            assert_eq!(get(label), (true, true, true, true, true), "{label}");
        }
        assert_eq!(get("quarantined"), (false, true, false, false, false));
        assert_eq!(get("rejected"), (false, false, false, false, false));
        for label in ["unrecognised", "wrong case", "empty"] {
            assert_eq!(get(label), (false, true, false, false, true), "{label}");
        }
    }

    /// #6819: the scanner's two status writes go through the guard macros,
    /// and the OCI tag move's `moved` filter is the hold-rank set, so a revert
    /// to a hand-written predicate fails here.
    #[test]
    fn scanner_writes_and_tag_move_use_the_shared_guards() {
        let scanner = include_str!("scanner_service.rs");
        let post_scan = format!(
            "quarantine_service::{}!(\"$2\")",
            "scan_status_write_allowed_sql"
        );
        let policy = format!("quarantine_service::{}!()", "quarantine_may_land_sql");
        assert_eq!(
            scanner.matches(post_scan.as_str()).count(),
            1,
            "{post_scan}"
        );
        assert_eq!(scanner.matches(policy.as_str()).count(), 1, "{policy}");

        let oci = include_str!("oci_manifests.rs");
        let call = "$crate::services::oci_manifests::hold_rank_sql!(\"a\"),";
        let at = oci.find(call).expect("moved filter uses hold_rank_sql");
        assert!(
            oci[at + call.len()..]
                .trim_start()
                .starts_with("\" IN (1, 3, 4)"),
            "moved filter is hold_rank IN (1, 3, 4)"
        );
    }

    // -- the typed status (#6824) --

    /// Every value the column allows round-trips; anything else, including
    /// wrong case, an empty string and the `as_str` of `Unknown` itself,
    /// decodes to `Unknown`.
    #[test]
    fn quarantine_status_round_trips_and_decodes_anything_else_to_unknown() {
        for status in QuarantineStatus::KNOWN {
            assert_eq!(QuarantineStatus::parse(status.as_str()), status);
        }
        for raw in [
            "",
            "CLEAN",
            "Quarantined",
            " released",
            "pending_review",
            "unknown",
        ] {
            assert_eq!(
                QuarantineStatus::parse(raw),
                QuarantineStatus::Unknown,
                "{raw:?}"
            );
        }
        assert_eq!(QuarantineStatus::from_column(None), None);
        assert_eq!(
            QuarantineStatus::from_column(Some("rejected")),
            Some(QuarantineStatus::Rejected)
        );
    }

    /// The typed gate's answer for NULL, every variant and every expiry
    /// relative to the clock, against a table written out here: NULL and the
    /// hold-free statuses download, `quarantined` downloads once its expiry
    /// has passed (409 before it, or with none), `rejected` is a 403, and
    /// `Unknown` is a 409 whatever its expiry.
    #[test]
    fn the_typed_gate_answers_every_variant() {
        use QuarantineStatus as S;
        let now = Utc::now();
        let past = Some(now - Duration::minutes(1));
        let future = Some(now + Duration::minutes(1));
        #[derive(Debug, PartialEq)]
        enum Want {
            Ok,
            Conflict,
            Forbidden,
        }
        let answer = |status, until| match download_gate(status, until, now) {
            Ok(()) => Want::Ok,
            Err(AppError::Conflict(_)) => Want::Conflict,
            Err(AppError::Authorization(_)) => Want::Forbidden,
            Err(other) => panic!("unexpected {other:?}"),
        };
        for until in [None, past, Some(now), future] {
            for status in [
                None,
                Some(S::Released),
                Some(S::Clean),
                Some(S::Unscanned),
                Some(S::Flagged),
            ] {
                assert_eq!(answer(status, until), Want::Ok, "{status:?} {until:?}");
            }
            assert_eq!(
                answer(Some(S::Rejected), until),
                Want::Forbidden,
                "{until:?}"
            );
            assert_eq!(answer(Some(S::Unknown), until), Want::Conflict, "{until:?}");
        }
        assert_eq!(answer(Some(S::Quarantined), None), Want::Conflict);
        assert_eq!(answer(Some(S::Quarantined), future), Want::Conflict);
        assert_eq!(answer(Some(S::Quarantined), past), Want::Ok);
        assert_eq!(answer(Some(S::Quarantined), Some(now)), Want::Ok);
    }

    /// Decoding the column never errors: an unrecognised value, wrong case
    /// or an empty string reads as `Unknown`, so a status a newer build
    /// writes cannot fail the read (an upgrade must not become an outage).
    /// Literal rows, so the column's CHECK constraint does not get in the way.
    #[tokio::test]
    async fn quarantine_status_decodes_an_unrecognised_value_to_unknown() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let rows: Vec<(String, Option<QuarantineStatus>, Option<QuarantineStatus>)> =
            sqlx::query_as(
                "SELECT label, v::varchar(20), v::text FROM (VALUES \
                   ('null', NULL), \
                   ('clean', 'clean'), \
                   ('quarantined', 'quarantined'), \
                   ('rejected', 'rejected'), \
                   ('unrecognised', 'pending_review'), \
                   ('wrong case', 'CLEAN'), \
                   ('empty', '') \
                 ) AS t(label, v)",
            )
            .fetch_all(&pool)
            .await
            .expect("an unrecognised quarantine_status decodes without an error");
        let get = |label: &str| {
            let r = rows.iter().find(|r| r.0 == label).unwrap();
            assert_eq!(r.1, r.2, "varchar and text decode alike: {label}");
            r.1
        };
        assert_eq!(rows.len(), 7);
        assert_eq!(get("null"), None);
        assert_eq!(get("clean"), Some(QuarantineStatus::Clean));
        assert_eq!(get("quarantined"), Some(QuarantineStatus::Quarantined));
        assert_eq!(get("rejected"), Some(QuarantineStatus::Rejected));
        for label in ["unrecognised", "wrong case", "empty"] {
            assert_eq!(get(label), Some(QuarantineStatus::Unknown), "{label}");
        }
    }

    /// A pool on which every statement fails (nothing listens on port 1).
    fn unreachable_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("connect_lazy does not connect")
    }

    /// A policy read that fails denies (#6824). Each entry point is given an
    /// artifact the quarantine half alone would serve (NULL, `clean`,
    /// `released`), so only the failed read can refuse it: the scan-policy
    /// evaluation and the "does a policy apply" lookup. The whole gate is
    /// checked too, where the first read to fail is the artifact row. A held
    /// artifact whose hold source cannot be read keeps its refusal.
    #[tokio::test]
    async fn a_failed_policy_read_denies() {
        let db = unreachable_pool();
        let (artifact_id, repository_id) = (Uuid::new_v4(), Uuid::new_v4());

        // The whole gate: its first read, of the artifact row, fails.
        assert!(enforce_download_gate(&db, artifact_id).await.is_err());
        // The policy half alone, and the gates that hold the row already, so
        // the only statement left is a policy read.
        assert!(enforce_scan_policy_gate(&db, artifact_id, repository_id)
            .await
            .is_err());

        let row = DownloadGateRow {
            artifact_id,
            repository_id,
            quarantine_status: Some("clean"),
            quarantine_until: None,
            scan_policy_applies: true,
        };
        assert!(enforce_download_gate_for_row(&db, &row).await.is_err());

        let rows = [GateRow {
            artifact_id,
            repository_id,
            quarantine_status: None,
            quarantine_until: None,
        }];
        let refused = enforce_download_gate_rows(&db, &rows).await;
        assert!(matches!(refused, Err((id, _)) if id == artifact_id));

        let candidates = [ListingCandidate {
            artifact_id,
            quarantine_status: Some("released"),
            quarantine_until: None,
        }];
        assert!(listing_refusals(&db, repository_id, &candidates)
            .await
            .is_err());
        assert!(listing_refusals_fresh(&db, repository_id, &candidates)
            .await
            .is_err());

        let held = refine_hold_refusal(
            &db,
            artifact_id,
            repository_id,
            AppError::Conflict("held".to_string()),
        )
        .await;
        assert!(matches!(held, AppError::Conflict(_)));
    }

    /// A settings read that fails holds (#6824): the repository's quarantine
    /// config resolves as enabled, the upload hold is asked for, the hosted
    /// check applies it, and the failure is not cached, so the next read
    /// tries again. The repository is a fresh id with nothing stored, and
    /// `QUARANTINE_ENABLED` is not set in the test environment, so only the
    /// failed read can turn the hold on.
    #[tokio::test]
    async fn a_failed_settings_read_holds() {
        let db = unreachable_pool();
        let repository_id = Uuid::new_v4();
        assert!(!globally_enabled(), "QUARANTINE_ENABLED must be unset here");

        assert!(repo_settings(&db, repository_id).await.is_err());
        let config = resolve_config(&db, repository_id).await;
        assert!(should_quarantine(&config), "{config:?}");
        assert!(cached_repo_settings(repository_id).is_none());
        assert!(upload_hold_until(&db, repository_id).await.is_some());
        assert!(repo_is_hosted(&db, repository_id).await);
    }

    // -- the laws proved in formal/ArtifactKeeper/Quarantine/DownloadGate.lean --

    mod download_gate_props {
        use super::super::check_download_allowed;
        use super::admin_text;
        use chrono::{DateTime, TimeZone, Utc};
        use proptest::prelude::*;

        fn at(secs: i64) -> DateTime<Utc> {
            Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2000))]

            /// `rejected_never_downloads`.
            #[test]
            fn a_rejection_never_downloads(
                until in proptest::option::of(-1000i64..1000),
                now in -1000i64..1000,
            ) {
                prop_assert!(check_download_allowed(Some("rejected"), until.map(at), at(now)).is_err());
            }

            /// `permanent_hold_never_lapses`.
            #[test]
            fn a_hold_with_no_expiry_never_lapses(now in -1000i64..1000) {
                prop_assert!(check_download_allowed(Some("quarantined"), None, at(now)).is_err());
            }

            /// `timed_hold_blocks_until_expiry`.
            #[test]
            fn a_timed_hold_blocks_for_exactly_its_window(
                until in -1000i64..1000,
                now in -1000i64..1000,
            ) {
                let blocked =
                    check_download_allowed(Some("quarantined"), Some(at(until)), at(now)).is_err();
                prop_assert_eq!(blocked, now < until);
            }

            /// `lapsed_hold_stays_lapsed`.
            #[test]
            fn a_lapsed_hold_stays_lapsed(
                until in -1000i64..1000,
                now in -1000i64..1000,
                later in 0i64..1000,
            ) {
                if check_download_allowed(Some("quarantined"), Some(at(until)), at(now)).is_ok() {
                    prop_assert!(check_download_allowed(
                        Some("quarantined"),
                        Some(at(until)),
                        at(now + later)
                    )
                    .is_ok());
                }
            }
        }

        /// Every answer of the Lean model, generated by running it
        /// (`lake exe ak-oracle emit quarantine_download_gate` in `formal/`),
        /// replayed through the real functions. The vectors are never edited
        /// by hand: CI regenerates them from the model. A mismatch means the
        /// Rust drifted from the model; fix the Rust, or change the model,
        /// re-prove it and regenerate (formal/README.md, "Oracle vectors").
        #[test]
        fn matches_the_vectors_generated_from_the_lean_model() {
            const VECTORS: &str =
                include_str!("../../../formal/vectors/quarantine_download_gate.txt");
            // The model's abstract status, as the column values it stands for.
            // `c` is every value that carries no hold; `u` is values this build
            // does not know (`unrecognised_status_blocks`).
            fn concrete(status: &str) -> &'static [Option<&'static str>] {
                match status {
                    "q" => &[Some("quarantined")],
                    "r" => &[Some("rejected")],
                    "c" => &[
                        None,
                        Some("released"),
                        Some("clean"),
                        Some("unscanned"),
                        Some("flagged"),
                    ],
                    "u" => &[
                        Some(""),
                        Some("Quarantined"),
                        Some("REJECTED"),
                        Some("pending-review"),
                        Some("pending_review"),
                    ],
                    other => panic!("unknown status token {other:?} in the vectors"),
                }
            }
            let int = |t: &str| t.parse::<i64>().expect("integer token in the vectors");
            let mut header_cases = None;
            let mut cases = 0usize;
            let mut mismatches = Vec::new();
            for line in VECTORS.lines() {
                if let Some(n) = line.strip_prefix("# cases: ") {
                    header_cases = Some(n.parse::<usize>().expect("case count"));
                    continue;
                }
                if line.starts_with('#') || line.is_empty() {
                    continue;
                }
                let (input, expected) = line.split_once(" => ").expect("`input => answer`");
                let tokens: Vec<&str> = input.split(' ').collect();
                cases += 1;
                for &status in concrete(tokens[1]) {
                    let got = match tokens.as_slice() {
                        ["download", _, expiry, now] => {
                            let expiry = (*expiry != "-").then(|| at(int(expiry)));
                            if check_download_allowed(status, expiry, at(int(now))).is_ok() {
                                "allow"
                            } else {
                                "block"
                            }
                        }
                        ["admin", _] => {
                            if admin_text(status) {
                                "allow"
                            } else {
                                "refuse"
                            }
                        }
                        _ => panic!("unknown vector {line:?}"),
                    };
                    if got != expected {
                        mismatches.push(format!(
                            "{input} (status {status:?}): lean {expected}, rust {got}"
                        ));
                    }
                }
            }
            assert_eq!(
                Some(cases),
                header_cases,
                "the vector file is truncated or its header is wrong"
            );
            assert!(
                mismatches.is_empty(),
                "{} vector(s) disagree with the Lean model; first: {:#?}",
                mismatches.len(),
                &mismatches[..mismatches.len().min(5)]
            );
        }

        /// `admin_quarantine_refused_on_rejection` and the statuses that carry
        /// no hold: every other value the column's CHECK constraint allows is
        /// downloadable and may be quarantined by an administrator.
        #[test]
        fn statuses_without_a_hold_download_and_only_a_rejection_refuses_quarantine_now() {
            assert!(!admin_text(Some("rejected")));
            for status in [
                None,
                Some("released"),
                Some("clean"),
                Some("unscanned"),
                Some("flagged"),
            ] {
                assert!(
                    check_download_allowed(status, None, at(0)).is_ok(),
                    "{status:?}"
                );
                assert!(admin_text(status), "{status:?}");
            }
            assert!(admin_text(Some("quarantined")));
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2000))]

            /// `unrecognised_status_blocks`: any value outside the statuses the
            /// gate knows blocks with 409, whatever the expiry and the clock.
            #[test]
            fn an_unrecognised_status_never_downloads(
                status in "\\PC{0,20}",
                until in proptest::option::of(-1000i64..1000),
                now in -1000i64..1000,
            ) {
                prop_assume!(![
                    "quarantined", "rejected", "released", "clean", "unscanned", "flagged",
                ].contains(&status.as_str()));
                let got = check_download_allowed(Some(&status), until.map(at), at(now));
                prop_assert!(matches!(got, Err(crate::error::AppError::Conflict(_))), "{status:?}");
            }
        }
    }
    use chrono::Utc;

    // -----------------------------------------------------------------------
    // should_quarantine
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // policy_gate_result (#2954 hosted download gate)
    // -----------------------------------------------------------------------

    #[test]
    fn test_policy_gate_allowed_is_ok() {
        // No-policy repos / clean-and-scanned artifacts evaluate to allowed:
        // the gate must be a pass-through (the regression guardrail).
        assert!(policy_gate_result(true).is_ok());
    }

    #[test]
    fn test_policy_gate_disallowed_is_403() {
        // A blocking policy maps to 403 Forbidden (AppError::Authorization) with
        // a non-disclosing message.
        let err = policy_gate_result(false).unwrap_err();
        assert!(
            matches!(err, AppError::Authorization(_)),
            "disallowed policy must be a 403 Authorization error"
        );
        let msg = format!("{err}");
        assert!(
            msg.contains("scan policy"),
            "message should name the scan policy generically: {msg}"
        );
        // Must NOT leak specific policy names or finding counts.
        assert!(
            !msg.contains("critical"),
            "must not disclose finding detail"
        );
    }

    #[test]
    fn test_should_quarantine_enabled() {
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 30,
        };
        assert!(should_quarantine(&config));
    }

    #[test]
    fn test_should_quarantine_disabled() {
        let config = QuarantineConfig::default();
        assert!(!should_quarantine(&config));
    }

    // -----------------------------------------------------------------------
    // quarantine_until
    // -----------------------------------------------------------------------

    #[test]
    fn test_quarantine_until_adds_duration() {
        let now = Utc::now();
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 120,
        };
        let until = quarantine_until(&config, now);
        let diff = until - now;
        assert_eq!(diff.num_minutes(), 120);
    }

    #[test]
    fn test_quarantine_until_zero_duration() {
        let now = Utc::now();
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 0,
        };
        let until = quarantine_until(&config, now);
        assert_eq!(until, now);
    }

    // -----------------------------------------------------------------------
    // hide_held_npm_versions (#5933)
    // -----------------------------------------------------------------------

    fn axios_packument(now: DateTime<Utc>) -> serde_json::Value {
        serde_json::json!({
            "dist-tags": {"latest": "1.21.1", "next": "1.22.0-beta.1"},
            "versions": {"1.20.0": {}, "1.21.0": {}, "1.21.1": {}, "1.22.0-beta.1": {}},
            "time": {
                "created": (now - Duration::days(400)).to_rfc3339(),
                "modified": now.to_rfc3339(),
                "1.20.0": (now - Duration::days(60)).to_rfc3339(),
                "1.21.0": (now - Duration::days(21)).to_rfc3339(),
                "1.21.1": (now - Duration::days(7)).to_rfc3339(),
                "1.22.0-beta.1": (now - Duration::days(1)).to_rfc3339(),
            }
        })
    }

    fn eight_days(enabled: bool) -> QuarantineConfig {
        QuarantineConfig {
            enabled,
            duration_minutes: 8 * 24 * 60,
        }
    }

    #[test]
    fn test_hide_held_npm_versions_leaves_out_the_window_and_moves_latest() {
        let now = Utc::now();
        let mut doc = axios_packument(now);
        assert!(hide_held_npm_versions(&eight_days(true), &mut doc, now));
        let versions: Vec<&String> = doc["versions"].as_object().unwrap().keys().collect();
        assert_eq!(versions, ["1.20.0", "1.21.0"]);
        assert!(doc["time"].get("1.21.1").is_none());
        assert!(doc["time"].get("1.22.0-beta.1").is_none());
        assert!(doc["time"].get("modified").is_some());
        assert_eq!(doc["dist-tags"], serde_json::json!({"latest": "1.21.0"}));
    }

    #[test]
    fn test_hide_held_npm_versions_lists_a_version_again_after_its_window() {
        let now = Utc::now();
        let mut doc = axios_packument(now);
        let later = now + Duration::days(2);
        assert!(hide_held_npm_versions(&eight_days(true), &mut doc, later));
        assert!(doc["versions"].get("1.21.1").is_some());
        assert_eq!(doc["dist-tags"]["latest"], "1.21.1");
    }

    #[test]
    fn test_hide_held_npm_versions_off_or_outside_every_window_changes_nothing() {
        let now = Utc::now();
        let mut doc = axios_packument(now);
        assert!(!hide_held_npm_versions(&eight_days(false), &mut doc, now));
        assert_eq!(doc, axios_packument(now));
        let mut doc = axios_packument(now);
        let later = now + Duration::days(30);
        assert!(!hide_held_npm_versions(&eight_days(true), &mut doc, later));
        assert_eq!(doc, axios_packument(now));
    }

    #[test]
    fn test_hide_held_npm_versions_keeps_a_version_without_a_time_entry() {
        let now = Utc::now();
        let mut doc = axios_packument(now);
        doc["time"].as_object_mut().unwrap().remove("1.21.1");
        doc["time"]["1.22.0-beta.1"] = serde_json::json!("not a date");
        assert!(!hide_held_npm_versions(&eight_days(true), &mut doc, now));
        assert!(doc["versions"].get("1.21.1").is_some());
        assert!(doc["versions"].get("1.22.0-beta.1").is_some());
        assert_eq!(doc["dist-tags"]["latest"], "1.21.1");
    }

    #[test]
    fn test_hide_held_npm_versions_with_every_version_held_keeps_a_valid_document() {
        let now = Utc::now();
        let mut doc = axios_packument(now);
        let window = QuarantineConfig {
            enabled: true,
            duration_minutes: 365 * 24 * 60,
        };
        assert!(hide_held_npm_versions(&window, &mut doc, now));
        assert_eq!(doc["versions"], serde_json::json!({}));
        assert_eq!(doc["dist-tags"], serde_json::json!({}));
        assert!(doc["time"].get("created").is_some());
    }

    // -----------------------------------------------------------------------
    // hide_held_pypi_json_files / hide_held_pypi_html_files (#7177)
    // -----------------------------------------------------------------------

    fn pypi_index(now: DateTime<Utc>) -> serde_json::Value {
        serde_json::json!({
            "meta": {"api-version": "1.1"},
            "name": "pkg",
            "versions": ["1.0", "1.1", "1.2"],
            "files": [
                {"filename": "pkg-1.0.tar.gz", "upload-time": (now - Duration::days(60)).to_rfc3339()},
                {"filename": "pkg-1.0-py3-none-any.whl", "upload-time": (now - Duration::days(1)).to_rfc3339()},
                {"filename": "pkg-1.1.tar.gz"},
                {"filename": "pkg-1.2.tar.gz", "upload-time": (now - Duration::days(2)).to_rfc3339()},
                {"filename": "README"}
            ]
        })
    }

    fn file_names(index: &serde_json::Value) -> Vec<&str> {
        index["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["filename"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn test_hide_held_pypi_json_files_per_file_with_the_api_for_undated_ones() {
        let now = Utc::now();
        let mut index = pypi_index(now);
        assert!(pypi_json_has_undated_files(&index));
        let api = PypiUploadTimes {
            versions: HashMap::from([("1.1".to_string(), now - Duration::hours(3))]),
            files: HashMap::new(),
        };
        assert!(hide_held_pypi_json_files(
            &eight_days(true),
            &mut index,
            &api,
            now
        ));
        assert_eq!(file_names(&index), ["pkg-1.0.tar.gz", "README"]);
        assert_eq!(index["versions"], serde_json::json!(["1.0"]));
    }

    #[test]
    fn test_hide_held_pypi_json_files_keeps_an_undated_file_and_lists_again_later() {
        let now = Utc::now();
        let mut index = pypi_index(now);
        assert!(hide_held_pypi_json_files(
            &eight_days(true),
            &mut index,
            &PypiUploadTimes::default(),
            now
        ));
        assert_eq!(
            file_names(&index),
            ["pkg-1.0.tar.gz", "pkg-1.1.tar.gz", "README"]
        );
        let mut index = pypi_index(now);
        let later = now + Duration::days(8);
        assert!(!hide_held_pypi_json_files(
            &eight_days(true),
            &mut index,
            &PypiUploadTimes::default(),
            later
        ));
        assert_eq!(index, pypi_index(now));
    }

    #[test]
    fn test_hide_held_pypi_json_files_off_changes_nothing() {
        let now = Utc::now();
        let mut index = pypi_index(now);
        assert!(!hide_held_pypi_json_files(
            &eight_days(false),
            &mut index,
            &PypiUploadTimes::default(),
            now
        ));
        assert_eq!(index, pypi_index(now));
    }

    #[test]
    fn test_hide_held_pypi_html_files_drops_held_anchors_only() {
        let now = Utc::now();
        let young = (now - Duration::days(1)).to_rfc3339();
        let html = format!(
            "<html><body>\n\
             <a href=\"/r/simple/pkg/pkg-1.0.tar.gz#sha256=aa\">pkg-1.0.tar.gz</a><br/>\n\
             <a href=\"/r/simple/pkg/pkg-1.1.tar.gz\" data-upload-time=\"{young}\">pkg-1.1.tar.gz</a><br/>\n\
             <a href=\"/r/simple/pkg/pkg-1.2.tar.gz\">pkg-1.2.tar.gz</a><br/>\n\
             <a href=\"/r/simple/pkg/notes.txt\">notes.txt</a>\n\
             </body></html>"
        );
        assert!(pypi_html_has_undated_files(&html));
        let api = PypiUploadTimes {
            versions: HashMap::from([
                ("1.0".to_string(), now - Duration::days(60)),
                ("1.1".to_string(), now - Duration::days(60)),
                ("1.2".to_string(), now - Duration::hours(1)),
            ]),
            files: HashMap::new(),
        };
        let out = hide_held_pypi_html_files(&eight_days(true), &html, &api, now).expect("held");
        assert!(out.contains("pkg-1.0.tar.gz"), "{out}");
        assert!(
            !out.contains("pkg-1.1.tar.gz"),
            "the anchor's own time wins: {out}"
        );
        assert!(!out.contains("pkg-1.2.tar.gz"), "{out}");
        assert!(out.contains("notes.txt"), "{out}");
        assert!(out.ends_with("</body></html>"), "{out}");
        assert!(hide_held_pypi_html_files(&eight_days(false), &html, &api, now).is_none());
        assert!(hide_held_pypi_html_files(
            &eight_days(true),
            &html,
            &PypiUploadTimes::default(),
            now
        )
        .is_some_and(|out| out.contains("pkg-1.2.tar.gz")));
    }

    // -----------------------------------------------------------------------
    #[test]
    fn test_hide_held_pypi_html_files_dates_a_late_wheel_by_its_own_upload() {
        let now = Utc::now();
        let html = "<a href=\"/r/simple/pkg/pkg-1.0.tar.gz\">pkg-1.0.tar.gz</a>\n\
                    <a href=\"/r/simple/pkg/pkg-1.0-py3-none-any.whl#sha256=aa\">pkg-1.0-py3-none-any.whl</a>\n";
        let api = PypiUploadTimes {
            versions: HashMap::from([("1.0".to_string(), now - Duration::days(700))]),
            files: HashMap::from([
                ("pkg-1.0.tar.gz".to_string(), now - Duration::days(700)),
                (
                    "pkg-1.0-py3-none-any.whl".to_string(),
                    now - Duration::days(1),
                ),
            ]),
        };
        let out = hide_held_pypi_html_files(&eight_days(true), html, &api, now).expect("held");
        assert!(out.contains("pkg-1.0.tar.gz"), "{out}");
        assert!(!out.contains("pkg-1.0-py3-none-any.whl"), "{out}");
        let mut index = serde_json::json!({
            "versions": ["1.0"],
            "files": [{"filename": "pkg-1.0.tar.gz"}, {"filename": "pkg-1.0-py3-none-any.whl"}]
        });
        assert!(hide_held_pypi_json_files(
            &eight_days(true),
            &mut index,
            &api,
            now
        ));
        assert_eq!(file_names(&index), ["pkg-1.0.tar.gz"]);
        assert_eq!(index["versions"], serde_json::json!(["1.0"]));
    }

    // quarantine_until_from_release
    // -----------------------------------------------------------------------

    #[test]
    fn test_quarantine_until_from_release_recent_release_in_future() {
        let now = Utc::now();
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 120,
        };
        let release = now - Duration::minutes(30);
        let until = quarantine_until_from_release(&config, Some(release), now);
        assert_eq!(until, release + Duration::minutes(120));
        assert!(until > now, "recent release must still be held");
        // The held window composes with check_download_allowed -> blocked.
        assert!(check_download_allowed(Some("quarantined"), Some(until), now).is_err());
    }

    #[test]
    fn test_quarantine_until_from_release_old_release_already_expired() {
        let now = Utc::now();
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 60,
        };
        // Released long before the window: the hold has already elapsed.
        let release = now - Duration::days(365);
        let until = quarantine_until_from_release(&config, Some(release), now);
        assert!(until < now, "old release must yield an elapsed window");
        // And composes with check_download_allowed -> downloadable.
        assert!(check_download_allowed(Some("quarantined"), Some(until), now).is_ok());
    }

    #[test]
    fn test_quarantine_until_from_release_falls_back_to_now() {
        let now = Utc::now();
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 45,
        };
        let until = quarantine_until_from_release(&config, None, now);
        assert_eq!(until, quarantine_until(&config, now));
    }

    #[test]
    fn test_hold_with_the_largest_duration_does_not_panic() {
        let now = Utc::now();
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: i64::MAX,
        };
        for until in [
            quarantine_until(&config, now),
            quarantine_until_from_release(&config, Some(now), now),
        ] {
            assert!(check_download_allowed(Some("quarantined"), Some(until), now).is_err());
        }
    }

    /// A long window measured from an old release date still reaches past the
    /// present: the cap must not shorten it into a lapsed hold.
    #[test]
    fn test_long_hold_from_an_old_release_date_is_still_held() {
        let at = |s: &str| s.parse::<DateTime<Utc>>().expect("timestamp");
        let (release, now) = (at("1900-01-01T00:00:00Z"), at("2026-01-01T00:00:00Z"));
        let config = QuarantineConfig {
            enabled: true,
            duration_minutes: 200 * 365 * 24 * 60,
        };
        let until = quarantine_until_from_release(&config, Some(release), now);
        assert_eq!(until, release + Duration::days(200 * 365));
        assert!(check_download_allowed(Some("quarantined"), Some(until), now).is_err());
    }

    #[test]
    fn test_hold_from_a_release_date_near_the_maximum_does_not_panic() {
        let now = Utc::now();
        let release = DateTime::<Utc>::MAX_UTC - Duration::minutes(1);
        for duration_minutes in [60, i64::MAX] {
            let config = QuarantineConfig {
                enabled: true,
                duration_minutes,
            };
            let until = quarantine_until_from_release(&config, Some(release), now);
            assert_eq!(until, DateTime::<Utc>::MAX_UTC);
            assert!(check_download_allowed(Some("quarantined"), Some(until), now).is_err());
        }
    }

    // -----------------------------------------------------------------------
    // check_download_allowed
    // -----------------------------------------------------------------------

    #[test]
    fn test_download_allowed_no_quarantine() {
        let now = Utc::now();
        assert!(check_download_allowed(None, None, now).is_ok());
    }

    #[test]
    fn test_download_allowed_released() {
        let now = Utc::now();
        assert!(check_download_allowed(Some("released"), None, now).is_ok());
    }

    #[test]
    fn test_download_allowed_clean() {
        let now = Utc::now();
        assert!(check_download_allowed(Some("clean"), None, now).is_ok());
    }

    #[test]
    fn test_download_allowed_unscanned() {
        let now = Utc::now();
        assert!(check_download_allowed(Some("unscanned"), None, now).is_ok());
    }

    #[test]
    fn test_download_allowed_flagged() {
        // 'flagged' is from the proxy-scan workflow, not quarantine blocking
        let now = Utc::now();
        assert!(check_download_allowed(Some("flagged"), None, now).is_ok());
    }

    #[test]
    fn test_download_blocked_quarantined_within_window() {
        let now = Utc::now();
        let until = now + Duration::minutes(30);
        let result = check_download_allowed(Some("quarantined"), Some(until), now);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("quarantined"),
            "Error should mention quarantine: {err}"
        );
    }

    #[test]
    fn test_download_allowed_quarantine_expired() {
        let now = Utc::now();
        let until = now - Duration::minutes(5);
        assert!(check_download_allowed(Some("quarantined"), Some(until), now).is_ok());
    }

    #[test]
    fn test_download_blocked_quarantined_no_expiry() {
        // If quarantine_until is NULL but status is 'quarantined', block
        let now = Utc::now();
        let result = check_download_allowed(Some("quarantined"), None, now);
        assert!(result.is_err());
    }

    #[test]
    fn test_blocked_message_is_generic() {
        // Download routes are reachable anonymously on public repositories, so the
        // blocked-download message must stay generic. The reason (policy names,
        // finding counts, admin incident notes) is disclosed only by the
        // authenticated, visibility-checked status endpoint (#2912).
        let err = check_download_allowed(Some("quarantined"), None, Utc::now()).unwrap_err();
        let msg = match err {
            AppError::Conflict(m) => m,
            other => panic!("expected Conflict, got {other:?}"),
        };
        assert_eq!(
            msg, "Artifact is quarantined and pending security review",
            "message must not carry per-artifact detail"
        );

        let err = check_download_allowed(Some("rejected"), None, Utc::now()).unwrap_err();
        let msg = match err {
            AppError::Authorization(m) => m,
            other => panic!("expected Authorization, got {other:?}"),
        };
        assert_eq!(msg, "Artifact was rejected during security review");
    }

    #[test]
    fn test_download_blocked_rejected() {
        let now = Utc::now();
        let result = check_download_allowed(Some("rejected"), None, now);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("rejected"),
            "Error should mention rejection: {err}"
        );
    }

    // -----------------------------------------------------------------------
    // status_after_scan
    // -----------------------------------------------------------------------

    #[test]
    fn test_status_after_scan_clean() {
        assert_eq!(status_after_scan(false), QuarantineStatus::Released);
    }

    #[test]
    fn test_status_after_scan_findings() {
        assert_eq!(status_after_scan(true), QuarantineStatus::Rejected);
    }

    // -----------------------------------------------------------------------
    // QuarantineStatus::as_str
    // -----------------------------------------------------------------------

    #[test]
    fn test_quarantine_state_strings() {
        assert_eq!(QuarantineStatus::Quarantined.as_str(), "quarantined");
        assert_eq!(QuarantineStatus::Released.as_str(), "released");
        assert_eq!(QuarantineStatus::Rejected.as_str(), "rejected");
    }

    // -----------------------------------------------------------------------
    // QuarantineConfig defaults
    // -----------------------------------------------------------------------

    #[test]
    fn test_quarantine_config_default() {
        let config = QuarantineConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.duration_minutes, 60);
    }

    // -----------------------------------------------------------------------
    // validate_duration
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_duration_positive() {
        assert_eq!(validate_duration(30), 30);
        assert_eq!(validate_duration(1), 1);
        assert_eq!(validate_duration(1440), 1440);
    }

    #[test]
    fn test_validate_duration_zero_clamped() {
        assert_eq!(validate_duration(0), 1);
    }

    #[test]
    fn test_validate_duration_negative_clamped() {
        assert_eq!(validate_duration(-10), 1);
        assert_eq!(validate_duration(-1), 1);
    }

    // -----------------------------------------------------------------------
    // rejected returns 403 (Authorization error), not 409 (Conflict)
    // -----------------------------------------------------------------------

    #[test]
    fn test_rejected_returns_forbidden() {
        let now = Utc::now();
        let result = check_download_allowed(Some("rejected"), None, now);
        let err = result.unwrap_err();
        // AppError::Authorization maps to 403 FORBIDDEN
        match err {
            crate::error::AppError::Authorization(_) => {}
            other => panic!("Expected Authorization error, got: {other:?}"),
        }
    }

    #[test]
    fn test_quarantined_returns_conflict() {
        let now = Utc::now();
        let until = now + Duration::minutes(30);
        let result = check_download_allowed(Some("quarantined"), Some(until), now);
        let err = result.unwrap_err();
        // AppError::Conflict maps to 409 CONFLICT
        match err {
            crate::error::AppError::Conflict(_) => {}
            other => panic!("Expected Conflict error, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // admin_quarantine_allowed
    // -----------------------------------------------------------------------

    #[test]
    fn test_admin_quarantine_legality() {
        assert!(admin_text(None));
        assert!(admin_text(Some("clean")));
        assert!(admin_text(Some("flagged")));
        assert!(admin_text(Some("unscanned")));
        assert!(admin_text(Some("released")));
        assert!(!admin_text(Some("rejected")));
        // already quarantined is a no-op handled by the caller, not an error
        assert!(admin_text(Some("quarantined")));
    }

    // -----------------------------------------------------------------------
    // resolve_config cache
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_cache_store_and_invalidate() {
        let id = Uuid::new_v4();
        assert!(cached_repo_settings(id).is_none());
        store_repo_settings(id, (Some(true), Some(15)), config_epoch());
        assert_eq!(cached_repo_settings(id), Some((Some(true), Some(15))));
        invalidate_config_cache(id);
        assert!(cached_repo_settings(id).is_none());
    }

    /// Settings read before a change are not stored after its invalidation.
    #[test]
    fn settings_from_before_an_invalidation_are_not_cached() {
        let both: [fn(Uuid); 2] = [invalidate_config_cache, |_| flush_config_cache()];
        for invalidate in both {
            let id = Uuid::new_v4();
            let epoch = config_epoch();
            invalidate(id);
            store_repo_settings(id, (Some(false), None), epoch);
            assert!(cached_repo_settings(id).is_none());
        }
    }

    // DATABASE_URL-gated: covers resolve_config's cache-miss (query + populate)
    // and cache-hit paths, plus invalidation. The fixture repo has no override
    // in the DB, so a cached duration of 15 can only come from the cache.
    #[tokio::test]
    async fn test_resolve_config_uses_cache_and_invalidation() {
        let Some(fx) =
            crate::api::handlers::test_db_helpers::Fixture::setup("remote", "maven").await
        else {
            return;
        };
        // Start empty: the first call is a cache miss that queries the DB and
        // populates the cache.
        invalidate_config_cache(fx.repo_id);
        let _ = resolve_config(&fx.pool, fx.repo_id).await;
        assert!(
            cached_repo_settings(fx.repo_id).is_some(),
            "a cache miss must populate the cache"
        );
        // Seed a sentinel override; resolve_config must serve it from the cache
        // rather than the DB (which has no override for this repo).
        store_repo_settings(fx.repo_id, (Some(true), Some(15)), config_epoch());
        let cfg = resolve_config(&fx.pool, fx.repo_id).await;
        assert!(cfg.enabled, "cached override should be read");
        assert_eq!(cfg.duration_minutes, 15, "cached duration should be served");
        // Invalidation drops the entry (env-independent assertion).
        invalidate_config_cache(fx.repo_id);
        assert!(
            cached_repo_settings(fx.repo_id).is_none(),
            "invalidation must drop the cache entry"
        );
        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Only virtual repositories are not quarantine-capable (#3647, #3912)
    // -----------------------------------------------------------------------

    #[test]
    fn test_supports_quarantine_hosted_and_remote_types() {
        assert!(supports_quarantine(&RepositoryType::Local));
        assert!(supports_quarantine(&RepositoryType::Staging));
        // Remote qualifies since #3912: the fetch paths honour the
        // release-date window and `proxy_cache_artifacts` carries a
        // releasable quarantine identity.
        assert!(supports_quarantine(&RepositoryType::Remote));
        // A virtual has no cache of its own — the policy is set on its
        // member remotes, so enabling it there is refused.
        assert!(!supports_quarantine(&RepositoryType::Virtual));
    }

    #[test]
    fn test_virtual_quarantine_message_names_the_alternative() {
        // The operator has to be able to act on this without reading the
        // code: it must say where the policy DOES belong.
        assert!(VIRTUAL_QUARANTINE_UNSUPPORTED.contains("member remote"));
        assert!(VIRTUAL_QUARANTINE_UNSUPPORTED.contains("release"));
    }
    /// DB-backed: a row that already has `quarantine_enabled = true` on a
    /// Virtual repository (written before the enable-time gate existed) is
    /// reported by the startup audit with a WARN naming the repository, and the
    /// stored config is left exactly as it was.
    #[tokio::test]
    async fn test_startup_audit_warns_for_preexisting_enabled_virtual_repo() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("virtual", "maven").await else {
            return;
        };
        enable_quarantine(&fx.pool, fx.repo_id, 60).await;

        let capture = crate::api::handlers::test_db_helpers::LogCapture::default();
        let warned = {
            let _guard = capture.install(tracing::Level::WARN);
            warn_unsupported_virtual_quarantine(&fx.pool).await
        };

        assert!(
            warned.contains(&fx.repo_key),
            "the audit must report the enabled virtual repo, got {warned:?}"
        );
        let logs = capture.text();
        assert!(
            logs.contains(&fx.repo_key) && logs.contains("#3647"),
            "the WARN must name the repository and the issue, got {logs:?}"
        );

        // The stored setting is NOT rewritten: the operator decides.
        let (enabled, _) = repo_settings(&fx.pool, fx.repo_id).await.unwrap();
        assert_eq!(
            enabled,
            Some(true),
            "the audit must not silently change stored config"
        );
        fx.teardown().await;
    }

    /// DB-backed: #3912 made Remote repositories quarantine-capable, so a
    /// remote row with quarantine enabled is SUPPORTED and must not be
    /// warned about anymore.
    #[tokio::test]
    async fn test_startup_audit_ignores_remote_repos_now_supported() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("remote", "maven").await else {
            return;
        };
        enable_quarantine(&fx.pool, fx.repo_id, 60).await;
        let warned = warn_unsupported_virtual_quarantine(&fx.pool).await;
        assert!(
            !warned.contains(&fx.repo_key),
            "a remote repo with quarantine on is supported since #3912 and must not be warned about: {warned:?}"
        );
        fx.teardown().await;
    }

    /// DB-backed: a hosted repository with quarantine enabled is NOT reported.
    #[tokio::test]
    async fn test_startup_audit_ignores_hosted_repos() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        enable_quarantine(&fx.pool, fx.repo_id, 60).await;
        let warned = warn_unsupported_virtual_quarantine(&fx.pool).await;
        assert!(
            !warned.contains(&fx.repo_key),
            "a local repo with quarantine on is supported and must not be warned about: {warned:?}"
        );
        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // apply_upload_hold / apply_upload_hold_hosted (DB-backed; no-op without
    // DATABASE_URL). These cover the consolidated upload-time hold: it marks a
    // freshly-uploaded artifact quarantined when the repo has quarantine
    // enabled, is a no-op when disabled, and is skipped for non-hosted (proxy)
    // repositories so a cache insert is never double-held.
    // -----------------------------------------------------------------------

    async fn enable_quarantine(pool: &PgPool, repo_id: Uuid, minutes: i64) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, $2, $3), ($1, $4, $5)",
        )
        .bind(repo_id)
        .bind("quarantine_enabled")
        .bind("true")
        .bind("quarantine_duration_minutes")
        .bind(minutes.to_string())
        .execute(pool)
        .await
        .expect("enable quarantine config");
        invalidate_config_cache(repo_id);
    }

    async fn seed_row(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        repo_type: &str,
        path: &str,
    ) -> Uuid {
        crate::api::handlers::test_db_helpers::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info(repo_type, None),
            path,
            path,
            "pkg",
            "1.0.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await
    }

    #[tokio::test]
    async fn test_apply_upload_hold_sets_quarantine_when_enabled() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        // Seed while quarantine is disabled (default): the row must start
        // un-held so the assertion isolates the effect of apply_upload_hold.
        let aid = seed_row(&fx, "local", "com/example/a/1.0/a-1.0.jar").await;
        let (status, _) = get_status(&fx.pool, aid).await.expect("status");
        assert_eq!(status, None, "artifact must start un-quarantined");

        enable_quarantine(&fx.pool, fx.repo_id, 120).await;
        let before = Utc::now();
        apply_upload_hold(
            &mut fx.pool.acquire().await.expect("connection"),
            fx.repo_id,
            aid,
        )
        .await
        .expect("hold write");

        let (status, until) = get_status(&fx.pool, aid).await.expect("status");
        assert_eq!(status.as_deref(), Some("quarantined"));
        let until = until.expect("quarantine_until must be set");
        assert!(until > before, "expiry must be in the future");
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_apply_upload_hold_noop_when_disabled() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        let aid = seed_row(&fx, "local", "com/example/b/1.0/b-1.0.jar").await;
        apply_upload_hold(
            &mut fx.pool.acquire().await.expect("connection"),
            fx.repo_id,
            aid,
        )
        .await
        .expect("hold write");
        let (status, until) = get_status(&fx.pool, aid).await.expect("status");
        assert_eq!(
            status, None,
            "disabled quarantine must not hold the artifact"
        );
        assert_eq!(until, None);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_insert_artifact_holds_hosted_when_enabled() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        // Enable first, then seed through the insert_artifact chokepoint so the
        // hold is applied end-to-end for a helper-based hosted upload.
        enable_quarantine(&fx.pool, fx.repo_id, 60).await;
        let aid = seed_row(&fx, "local", "com/example/c/1.0/c-1.0.jar").await;
        let (status, _) = get_status(&fx.pool, aid).await.expect("status");
        assert_eq!(
            status.as_deref(),
            Some("quarantined"),
            "hosted upload via insert_artifact must be held when quarantine is enabled"
        );
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_apply_upload_hold_hosted_skips_proxy_repo() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("remote", "maven").await else {
            return;
        };
        // A remote repo with quarantine enabled: a cache-style insert must NOT
        // be quarantine-held (it carries its own sidecar hold), and an explicit
        // hosted-scoped call must also skip it.
        enable_quarantine(&fx.pool, fx.repo_id, 60).await;
        let aid = seed_row(&fx, "remote", "com/example/d/1.0/d-1.0.jar").await;
        apply_upload_hold_hosted(
            &mut fx.pool.acquire().await.expect("connection"),
            fx.repo_id,
            aid,
        )
        .await
        .expect("hold write");
        let (status, until) = get_status(&fx.pool, aid).await.expect("status");
        assert_eq!(
            status, None,
            "proxy/remote cache insert must not be quarantine-held"
        );
        assert_eq!(until, None);
        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // enforce_download_gate (#2954): quarantine THEN scan policy at the shared
    // download choke point. DB-backed; no-op without DATABASE_URL.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_enforce_download_gate_absent_artifact_is_noop() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        // A deleted / never-existing artifact preserves the pre-#2954 no-op.
        let result = enforce_download_gate(&fx.pool, Uuid::new_v4()).await;
        fx.teardown().await;
        assert!(result.is_ok(), "absent artifact must stay a no-op Ok");
    }

    #[tokio::test]
    async fn test_enforce_download_gate_no_policy_allows_then_quarantine_blocks() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        let aid = seed_row(&fx, "local", "com/example/g/1.0/g-1.0.jar").await;

        // Regression guardrail: no quarantine + no enabled scan policy => the
        // gate is a pass-through (repos that never opted in see NO change).
        let clean = enforce_download_gate(&fx.pool, aid).await;

        // Quarantined (unexpired hold): 409 Conflict BEFORE any policy logic.
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', \
                 quarantine_until = NOW() + INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(aid)
        .execute(&fx.pool)
        .await
        .expect("set quarantined");
        let quarantined = enforce_download_gate(&fx.pool, aid).await;

        // Rejected: 403.
        sqlx::query("UPDATE artifacts SET quarantine_status = 'rejected' WHERE id = $1")
            .bind(aid)
            .execute(&fx.pool)
            .await
            .expect("set rejected");
        let rejected = enforce_download_gate(&fx.pool, aid).await;

        fx.teardown().await;

        assert!(clean.is_ok(), "no hold + no policy must allow: {clean:?}");
        assert!(
            matches!(quarantined, Err(AppError::Conflict(_))),
            "active quarantine must be a 409 Conflict, got {quarantined:?}"
        );
        assert!(
            matches!(rejected, Err(AppError::Authorization(_))),
            "rejected artifact must be a 403, got {rejected:?}"
        );
    }

    #[tokio::test]
    async fn test_enforce_download_gate_blocks_unscanned_via_scan_policy() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        let aid = seed_row(&fx, "local", "com/example/h/1.0/h-1.0.jar").await;

        // A repo-scoped enabled policy with block_unscanned: the seeded
        // artifact has no completed scan, so the policy evaluation disallows
        // and the download gate must 403 — the exact false affordance #2954
        // closes (scan policy previously only ran on the promotion gate).
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'high', true, true, true)",
        )
        .bind(format!("gate-2954-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("insert block_unscanned policy");

        let result = enforce_download_gate(&fx.pool, aid).await;

        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        match result {
            Err(AppError::Authorization(msg)) => {
                assert!(
                    msg.contains("scan policy"),
                    "gate message names the scan policy generically: {msg}"
                );
                // Anonymous-readable route: no policy names / finding counts.
                assert!(!msg.contains("gate-2954"), "must not leak policy names");
            }
            other => panic!("unscanned artifact under block_unscanned must 403, got {other:?}"),
        }
    }

    /// Seed a scan row for `artifact_id` and return its id. `completed_at` is
    /// set only for `completed` rows, mirroring the production writers.
    #[cfg(test)]
    async fn seed_scan(
        pool: &PgPool,
        artifact_id: Uuid,
        repo_id: Uuid,
        scan_type: &str,
        status: &str,
        critical_count: i32,
        age_seconds: i64,
    ) -> Uuid {
        let scan_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO scan_results (
                id, artifact_id, repository_id, scan_type, status,
                findings_count, critical_count, high_count, medium_count, low_count, info_count,
                completed_at, created_at, checksum_sha256
            )
            VALUES ($1, $2, $3, $4, $5, $6, $6, 0, 0, 0, 0,
                    CASE WHEN $5 = 'completed'
                         THEN NOW() - make_interval(secs => $7::double precision)
                    END,
                    NOW() - make_interval(secs => $7::double precision),
                    (SELECT checksum_sha256 FROM artifacts WHERE id = $2))
            "#,
        )
        .bind(scan_id)
        .bind(artifact_id)
        .bind(repo_id)
        .bind(scan_type)
        .bind(status)
        .bind(critical_count)
        .bind(age_seconds as f64)
        .execute(pool)
        .await
        .expect("insert scan_result");
        scan_id
    }

    /// End-to-end regression test for the download-gate fail-open.
    ///
    /// The three pure `post_scan_gates` unit tests in `policy_service` pin the
    /// helper, but the bug never lived there — it lived in the wiring, so those
    /// tests pass even with the fail-open restored. This one drives the real
    /// `enforce_download_gate` against Postgres with the shape that actually
    /// reproduces it, and fails if the gate inputs regress to a single
    /// newest-row read.
    ///
    /// Fixture per iteration: an OLDER `grype` scan that completed with an
    /// unacknowledged critical finding, then a NEWER row from a second engine
    /// whose status is not `completed`. Pre-fix, that newer row switched the
    /// `max_severity` check off entirely and the artifact was served 200.
    #[tokio::test]
    async fn test_enforce_download_gate_severity_survives_newer_non_completed_scan() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };

        // block_unscanned / block_on_fail are OFF so max_severity is provably
        // the only gate that can produce the block.
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', false, false, true)",
        )
        .bind(format!("gate-3138-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("insert max_severity policy");

        let mut outcomes = Vec::new();
        for (i, newest) in ["pending", "running", "not_applicable", "failed"]
            .iter()
            .enumerate()
        {
            let aid = seed_row(&fx, "local", &format!("com/example/s{i}/1.0/s{i}-1.0.jar")).await;

            // Older completed scan carrying a real, unacknowledged critical.
            let scan_id = seed_scan(&fx.pool, aid, fx.repo_id, "grype", "completed", 1, 7200).await;
            sqlx::query(
                "INSERT INTO scan_findings \
                 (scan_result_id, artifact_id, severity, title, cve_id, source, is_acknowledged) \
                 VALUES ($1, $2, 'critical', 'seeded critical', 'CVE-3138-0001', 'test', false)",
            )
            .bind(scan_id)
            .bind(aid)
            .execute(&fx.pool)
            .await
            .expect("insert critical finding");

            // Newer row from a second engine that never reaches `completed`.
            seed_scan(&fx.pool, aid, fx.repo_id, "dependency", newest, 0, 60).await;

            outcomes.push((*newest, enforce_download_gate(&fx.pool, aid).await));
        }

        // Negative control: identical shape, but zero findings on record. If
        // this one blocks, the test above proves nothing (it would pass by
        // blocking unconditionally).
        let clean_aid = seed_row(&fx, "local", "com/example/clean/1.0/clean-1.0.jar").await;
        seed_scan(
            &fx.pool,
            clean_aid,
            fx.repo_id,
            "grype",
            "completed",
            0,
            7200,
        )
        .await;
        seed_scan(
            &fx.pool,
            clean_aid,
            fx.repo_id,
            "dependency",
            "pending",
            0,
            60,
        )
        .await;
        let clean = enforce_download_gate(&fx.pool, clean_aid).await;

        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        for (newest, result) in outcomes {
            match result {
                Err(AppError::Authorization(_)) => {}
                other => panic!(
                    "a newer '{newest}' scan row must not disable the max_severity gate: an \
                     unacknowledged critical is on record, expected 403, got {other:?}"
                ),
            }
        }
        assert!(
            clean.is_ok(),
            "an artifact with no findings must still download: {clean:?}"
        );
    }

    /// The same fail-open one layer down: `scanner_service` writes findings
    /// BEFORE flipping the row to `completed`, so a scanner that dies in
    /// between leaves an unacknowledged critical on record with no completed
    /// row anywhere. Keying the severity gate on "a completed scan exists"
    /// alone would serve that artifact 200.
    #[tokio::test]
    async fn test_enforce_download_gate_grades_findings_from_a_crashed_scan() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "maven").await else {
            return;
        };
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', false, false, true)",
        )
        .bind(format!("gate-3138-crash-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("insert max_severity policy");

        let aid = seed_row(&fx, "local", "com/example/crash/1.0/crash-1.0.jar").await;
        // Findings landed, then the scanner died: the janitor reaped the row
        // from `running` to `failed`. No completed row exists for this artifact.
        let scan_id = seed_scan(&fx.pool, aid, fx.repo_id, "grype", "failed", 0, 3600).await;
        sqlx::query(
            "INSERT INTO scan_findings \
             (scan_result_id, artifact_id, severity, title, cve_id, source, is_acknowledged) \
             VALUES ($1, $2, 'critical', 'finding from crashed scan', 'CVE-3138-0002', 'test', false)",
        )
        .bind(scan_id)
        .bind(aid)
        .execute(&fx.pool)
        .await
        .expect("insert critical finding");

        let result = enforce_download_gate(&fx.pool, aid).await;

        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        match result {
            Err(AppError::Authorization(_)) => {}
            other => panic!(
                "an unacknowledged critical from a crashed scan must still be graded, \
                 expected 403, got {other:?}"
            ),
        }
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod release_file_hold_tests {
    use super::*;

    fn file(status: Option<QuarantineStatus>, source: Option<&str>, reason: &str) -> FileHold {
        FileHold {
            id: Uuid::new_v4(),
            status,
            until: None,
            reason: Some(reason.to_string()),
            source: source.map(str::to_string),
            bytes_unchanged: true,
            scan_found: false,
            scan_done: true,
        }
    }

    fn admin(reason: &str) -> FileHold {
        file(Some(QuarantineStatus::Quarantined), Some("admin"), reason)
    }

    #[test]
    fn upload_period_survives_a_hold_and_its_release() {
        let now = Utc::now();
        let until = now + Duration::minutes(30);
        let uploaded = FileHold {
            until: Some(until),
            ..file(Some(QuarantineStatus::Quarantined), Some("upload"), "x")
        };
        let hold = HoldAction::Hold {
            reason: "incident".to_string(),
        };
        let clean = file(None, None, "");
        let held = other_file_after(&hold, &clean, &uploaded, now).expect("held");
        assert!(held.is_permanent());
        assert_eq!(held.source.as_deref(), Some("admin"));

        // Held again for another reason, then released: before the period
        // ends the file is back in it, afterwards it is free.
        let again = HoldAction::Hold {
            reason: "second look".to_string(),
        };
        let held = other_file_after(&again, &admin("incident"), &held, now).expect("held");
        let named = admin("second look");
        let back = other_file_after(&HoldAction::Release, &named, &held, now).expect("changed");
        assert_eq!(back.until, Some(until));
        assert_eq!(back.status, Some(QuarantineStatus::Quarantined));
        assert_eq!(back.source.as_deref(), Some("upload"));
        let free = other_file_after(&HoldAction::Release, &named, &held, until).expect("changed");
        assert_eq!(free.status, Some(QuarantineStatus::Released));
        assert_eq!(free.until, None);
    }

    /// A scan that outlasts both the upload period and the hold can still
    /// reject the file, because the release restores the timed hold it had.
    /// That hold is over, so the file downloads meanwhile, as without the
    /// administrator's hold. A file whose period was decided is freed.
    #[test]
    fn a_release_leaves_a_running_scan_its_timed_hold() {
        let now = Utc::now();
        let ended = now - Duration::minutes(5);
        let uploaded = FileHold {
            until: Some(ended),
            scan_done: false,
            ..file(Some(QuarantineStatus::Quarantined), Some("upload"), "x")
        };
        let hold = HoldAction::Hold {
            reason: "incident".to_string(),
        };
        let named = admin("incident");
        let held = other_file_after(&hold, &file(None, None, ""), &uploaded, now).expect("held");
        let release = |file: &FileHold| {
            other_file_after(&HoldAction::Release, &named, file, now).expect("changed")
        };
        let back = release(&held);
        assert_eq!(back.until, Some(ended));
        assert_eq!(back.source.as_deref(), Some("upload"));
        assert!(check_download_allowed(back.status.map(|s| s.as_str()), back.until, now).is_ok());

        let never_timed = FileHold {
            scan_done: false,
            ..admin("incident")
        };
        let scanned = FileHold {
            scan_done: true,
            ..held
        };
        for freed in [never_timed, scanned] {
            let freed = release(&freed);
            assert_eq!(freed.status, Some(QuarantineStatus::Released));
            assert_eq!(freed.until, None);
        }
    }

    /// On its own, a file whose scan finds something in its upload period is
    /// rejected. Under an administrator's hold the scan writes nothing, so the
    /// release of the version must not free it, also after the period and
    /// after a second hold. A file held once its scan had decided is freed.
    #[test]
    fn a_release_keeps_a_file_whose_scan_found_something_under_the_hold() {
        let now = Utc::now();
        let hold = |reason: &str| HoldAction::Hold {
            reason: reason.to_string(),
        };
        let uploaded = FileHold {
            until: Some(now + Duration::minutes(30)),
            ..file(Some(QuarantineStatus::Quarantined), Some("upload"), "x")
        };
        let later = now + Duration::hours(1);
        let held = other_file_after(&hold("one"), &file(None, None, ""), &uploaded, now)
            .and_then(|held| other_file_after(&hold("two"), &admin("one"), &held, later))
            .expect("held twice");
        let found = FileHold {
            scan_found: true,
            ..held.clone()
        };
        let named = admin("two");
        let kept = other_file_after(&HoldAction::Release, &named, &found, later).expect("kept");
        assert!(kept.is_permanent());
        assert!(
            !kept.same_admin_hold(&named),
            "not released with the version"
        );
        assert_eq!(
            other_file_after(&HoldAction::Release, &named, &kept, later),
            None
        );
        // A second file kept for its own findings has the same reason. An
        // action that names one of the two leaves the other as it is.
        let sibling = FileHold {
            id: Uuid::new_v4(),
            ..kept.clone()
        };
        for action in [HoldAction::Release, HoldAction::Reject { reason: None }] {
            assert_eq!(
                other_file_after(&action, &sibling, &kept, later),
                None,
                "{action:?}"
            );
        }
        // Held again by name, it is under the hold of the version once more,
        // and the next release of the version still keeps it.
        let again = kept.held_by_admin("two");
        assert!(again.same_admin_hold(&named));
        let kept = other_file_after(&HoldAction::Release, &named, &again, later).expect("kept");
        assert!(kept.is_permanent());
        assert!(!kept.same_admin_hold(&named));

        let decided = FileHold {
            scan_found: true,
            ..admin("two")
        };
        for free in [held, decided] {
            let free = other_file_after(&HoldAction::Release, &named, &free, later);
            let status = free.expect("changed").status;
            assert_eq!(status, Some(QuarantineStatus::Released));
        }
    }

    #[test]
    fn other_files_keep_a_block_of_their_own() {
        let now = Utc::now();
        let quarantined = Some(QuarantineStatus::Quarantined);
        let named = admin("incident");
        let actions = [
            HoldAction::Hold {
                reason: "incident".to_string(),
            },
            HoldAction::Release,
            HoldAction::Reject { reason: None },
        ];
        for own in [
            file(quarantined, Some("scan_policy"), "incident"),
            file(quarantined, None, "incident"),
            admin("licence review"),
            file(Some(QuarantineStatus::Rejected), Some("admin"), "incident"),
            file(Some(QuarantineStatus::Unknown), Some("admin"), "incident"),
        ] {
            for action in &actions {
                assert_eq!(
                    other_file_after(action, &named, &own, now),
                    None,
                    "{action:?} {own:?}"
                );
            }
        }
    }

    #[test]
    fn a_default_reason_does_not_pair_two_holds() {
        let named = admin(DEFAULT_HOLD_REASON);
        assert!(!admin(DEFAULT_HOLD_REASON).same_admin_hold(&named));
        assert!(admin("incident").same_admin_hold(&admin("incident")));
        let numbered = format!("{DEFAULT_HOLD_REASON} (hold 0a1b2c3d)");
        assert!(admin(&numbered).same_admin_hold(&admin(&numbered)));
    }

    #[test]
    fn a_rejection_reaches_only_the_files_under_the_same_hold() {
        let now = Utc::now();
        let reject = HoldAction::Reject {
            reason: Some("malware".to_string()),
        };
        let named = admin("incident");
        let same = other_file_after(&reject, &named, &admin("incident"), now).expect("changed");
        assert_eq!(same.status, Some(QuarantineStatus::Rejected));
        assert_eq!(same.reason.as_deref(), Some("malware"));
        for status in [None, Some(QuarantineStatus::Released)] {
            let other = file(status, None, "");
            assert_eq!(other_file_after(&reject, &named, &other, now), None);
        }
    }
}

/// #4510: where a hold came from, and the 403 a scan-policy hold answers.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod hold_source_4510_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers::{seed_artifact, Fixture};

    #[test]
    fn classify_hold_source_settles_only_consistent_sources() {
        let until = Some(Utc::now() + Duration::hours(1));
        assert_eq!(
            classify_hold_source(Some("scan_policy"), None),
            HoldAnswer::ScanPolicy
        );
        assert_eq!(
            classify_hold_source(Some("admin"), None),
            HoldAnswer::Quarantine
        );
        assert_eq!(
            classify_hold_source(Some("upload"), until),
            HoldAnswer::Quarantine
        );
        // An upload hold is always timed: a permanent hold labelled `upload`
        // is a stale label (a scanner write that kept the old source).
        assert_eq!(
            classify_hold_source(Some("upload"), None),
            HoldAnswer::AskPolicy
        );
        assert_eq!(classify_hold_source(None, None), HoldAnswer::AskPolicy);
        assert_eq!(
            classify_hold_source(Some("bogus"), until),
            HoldAnswer::AskPolicy
        );
        for s in [
            HoldSource::Upload,
            HoldSource::Admin,
            HoldSource::ScanPolicy,
        ] {
            assert_eq!(HoldSource::parse(s.as_str()), Some(s));
        }
    }

    async fn seed(fx: &Fixture, path: &str) -> Uuid {
        seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "pkg",
            "1.0.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await
    }

    /// End to end (#6824): a real `artifacts` row holding a status this build
    /// does not recognise is refused by `enforce_download_gate` with the 409.
    /// The CHECK constraint is dropped just long enough to write the value,
    /// and the row is reset and the constraint restored (from its own
    /// definition) before anything is asserted.
    #[tokio::test]
    async fn an_unrecognised_status_on_a_real_row_is_refused() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let id = seed(&fx, "unrecognised-6824.bin").await;
        let def: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
             WHERE conname = 'artifacts_quarantine_status_check'",
        )
        .fetch_one(&fx.pool)
        .await
        .expect("the status CHECK constraint exists");
        sqlx::query("ALTER TABLE artifacts DROP CONSTRAINT artifacts_quarantine_status_check")
            .execute(&fx.pool)
            .await
            .unwrap();
        let written =
            sqlx::query("UPDATE artifacts SET quarantine_status = 'pending_review' WHERE id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
        let gate = enforce_download_gate(&fx.pool, id).await;
        sqlx::query("UPDATE artifacts SET quarantine_status = NULL WHERE id = $1")
            .bind(id)
            .execute(&fx.pool)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE artifacts ADD CONSTRAINT artifacts_quarantine_status_check {def}"
        )))
        .execute(&fx.pool)
        .await
        .unwrap();

        assert_eq!(written.unwrap().rows_affected(), 1);
        assert!(matches!(gate, Err(AppError::Conflict(_))), "{gate:?}");
        fx.teardown().await;
    }

    async fn source_of(pool: &PgPool, id: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT quarantine_source FROM artifacts WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read quarantine_source")
    }

    async fn hold(pool: &PgPool, id: Uuid, source: Option<&str>) {
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NULL, \
             quarantine_reason = 'held', quarantine_source = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(source)
        .execute(pool)
        .await
        .expect("hold the artifact");
    }

    async fn block_unscanned_policy(pool: &PgPool, repo_id: Uuid) {
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("hold-source-4510-{repo_id}"))
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("insert block_unscanned policy");
    }

    fn status_of(r: &Result<()>) -> &'static str {
        match r {
            Ok(()) => "allowed",
            Err(AppError::Conflict(_)) => "409",
            Err(AppError::Authorization(_)) => "403",
            Err(_) => "other",
        }
    }

    /// The upload hold, the admin path and a release each write the source.
    #[tokio::test]
    async fn upload_hold_admin_quarantine_and_release_record_the_source() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let upload = seed(&fx, "s/upload-1.0.bin").await;
        let admin = seed(&fx, "s/admin-1.0.bin").await;
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'quarantine_enabled', 'true'), ($1, 'quarantine_duration_minutes', '60')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("enable quarantine");
        invalidate_config_cache(fx.repo_id);
        apply_upload_hold(
            &mut fx.pool.acquire().await.expect("connection"),
            fx.repo_id,
            upload,
        )
        .await
        .expect("hold write");
        quarantine_now(&fx.pool, admin, Some("incident".into()))
            .await
            .expect("quarantine now");
        let upload_source = source_of(&fx.pool, upload).await;
        let admin_source = source_of(&fx.pool, admin).await;
        transition(&fx.pool, admin, QuarantineStatus::Released, None)
            .await
            .expect("release");
        let released_source = source_of(&fx.pool, admin).await;
        fx.teardown().await;

        assert_eq!(upload_source.as_deref(), Some("upload"));
        assert_eq!(admin_source.as_deref(), Some("admin"));
        assert_eq!(released_source, None, "a release clears the source");
    }

    /// The gate answers a scan-policy hold with the policy 403, and an
    /// upload or administrator hold with the quarantine 409. A hold with no
    /// recorded source answers 403 exactly when a scan policy refuses the
    /// artifact.
    #[tokio::test]
    async fn scan_policy_holds_answer_403_other_holds_409() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let policy_hold = seed(&fx, "g/policy-1.0.bin").await;
        let admin_hold = seed(&fx, "g/admin-1.0.bin").await;
        let unknown_hold = seed(&fx, "g/unknown-1.0.bin").await;
        let upload_hold = seed(&fx, "g/upload-1.0.bin").await;
        hold(&fx.pool, policy_hold, Some("scan_policy")).await;
        hold(&fx.pool, admin_hold, Some("admin")).await;
        hold(&fx.pool, unknown_hold, None).await;
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', \
             quarantine_until = NOW() + INTERVAL '1 hour', quarantine_source = 'upload' \
             WHERE id = $1",
        )
        .bind(upload_hold)
        .execute(&fx.pool)
        .await
        .expect("upload hold");

        // No scan policy: a NULL-source hold is a plain hold.
        let unknown_without_policy = enforce_download_gate(&fx.pool, unknown_hold).await;
        block_unscanned_policy(&fx.pool, fx.repo_id).await;
        let mut seen = Vec::new();
        for id in [policy_hold, admin_hold, unknown_hold, upload_hold] {
            seen.push(status_of(&enforce_download_gate(&fx.pool, id).await));
        }
        // The by-row form (conda) agrees.
        let by_row = enforce_download_gate_for_row(
            &fx.pool,
            &DownloadGateRow {
                artifact_id: policy_hold,
                repository_id: fx.repo_id,
                quarantine_status: Some("quarantined"),
                quarantine_until: None,
                scan_policy_applies: true,
            },
        )
        .await;
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(status_of(&unknown_without_policy), "409");
        assert_eq!(
            seen,
            vec!["403", "409", "403", "409"],
            "scan_policy, admin, unrecorded-but-policy-refused, upload"
        );
        assert_eq!(status_of(&by_row), "403");
    }
}

/// #4288 item 1: the batched listing decision G5's `build_repodata` filter
/// calls, so repodata stops advertising a package a scan policy refuses.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod listing_refusals_4288_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers::{seed_artifact, Fixture};

    async fn seed(fx: &Fixture, path: &str) -> Uuid {
        seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "pkg",
            "1.0.0",
            "application/octet-stream",
            bytes::Bytes::from(path.to_string()),
            fx.user_id,
        )
        .await
    }

    #[tokio::test]
    async fn listing_refuses_what_the_download_gate_refuses() {
        let Some(fx) = Fixture::setup("local", "conda").await else {
            return;
        };
        let clean = seed(&fx, "linux-64/clean-1.0-0.conda").await;
        let unscanned = seed(&fx, "linux-64/unscanned-1.0-0.conda").await;
        let held = seed(&fx, "linux-64/held-1.0-0.conda").await;
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             VALUES ($1, $2, 'dependency', 'completed', 0, NOW(), NOW())",
        )
        .bind(clean)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("scan clean");
        let candidates = |held_status: Option<&'static str>| {
            vec![
                ListingCandidate {
                    artifact_id: clean,
                    quarantine_status: None,
                    quarantine_until: None,
                },
                ListingCandidate {
                    artifact_id: unscanned,
                    quarantine_status: None,
                    quarantine_until: None,
                },
                ListingCandidate {
                    artifact_id: held,
                    quarantine_status: held_status,
                    quarantine_until: None,
                },
            ]
        };
        invalidate_listing_decisions();
        let no_policy = listing_refusals(&fx.pool, fx.repo_id, &candidates(Some("quarantined")))
            .await
            .expect("no policy");
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("listing-4288-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("policy");
        invalidate_listing_decisions();
        let with_policy = listing_refusals(&fx.pool, fx.repo_id, &candidates(None))
            .await
            .expect("with policy");
        // Cached: removing the policy does not move the decision until the
        // caches are invalidated (or expire).
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        let cached = listing_refusals(&fx.pool, fx.repo_id, &candidates(None))
            .await
            .expect("cached");
        // The uncached variant (#5253) sees the change at once.
        let fresh = listing_refusals_fresh(&fx.pool, fx.repo_id, &candidates(None))
            .await
            .expect("fresh");
        invalidate_listing_decisions();
        let after = listing_refusals(&fx.pool, fx.repo_id, &candidates(None))
            .await
            .expect("after");
        let _ = sqlx::query("DELETE FROM scan_results WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(no_policy, [held].into_iter().collect(), "quarantine only");
        assert_eq!(
            with_policy,
            [unscanned, held].into_iter().collect(),
            "block_unscanned refuses the unscanned and the (unscanned) held package"
        );
        assert_eq!(cached, with_policy);
        assert!(
            fresh.is_empty(),
            "the fresh variant ignores the cached decisions"
        );
        assert!(after.is_empty(), "no policy, no hold: everything listed");
    }

    /// #4987: a scan reaching a terminal state and a label write drop the
    /// cached listing decisions, so a listing follows them at once instead of
    /// within the 60 s TTL.
    #[tokio::test]
    async fn a_completed_scan_and_a_label_write_invalidate_the_listing() {
        use crate::services::scan_result_service::ScanResultService;
        let Some(fx) = Fixture::setup("local", "conda").await else {
            return;
        };
        let scanned = seed(&fx, "linux-64/scanned-1.0-0.conda").await;
        let labelled = seed(&fx, "linux-64/labelled-1.0-0.conda").await;
        let scans = ScanResultService::new(fx.pool.clone());
        let running = scans
            .create_scan_result(scanned, fx.repo_id, "dependency")
            .await
            .expect("running scan");
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("listing-4987-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("policy");
        let candidates = [scanned, labelled].map(|artifact_id| ListingCandidate {
            artifact_id,
            quarantine_status: None,
            quarantine_until: None,
        });
        invalidate_listing_decisions();
        let before = listing_refusals(&fx.pool, fx.repo_id, &candidates)
            .await
            .expect("before");
        scans
            .complete_scan(
                running.id,
                0,
                0,
                0,
                0,
                0,
                0,
                Some("test-4987"),
                Utc::now(),
                "complete",
                None,
                None,
                None,
            )
            .await
            .expect("complete scan");
        let after_scan = listing_refusals(&fx.pool, fx.repo_id, &candidates)
            .await
            .expect("after scan");
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        let cached = listing_refusals(&fx.pool, fx.repo_id, &candidates)
            .await
            .expect("cached");
        crate::services::artifact_label_service::ArtifactLabelService::new(fx.pool.clone())
            .add_label(labelled, "team", "build")
            .await
            .expect("label");
        let after_label = listing_refusals(&fx.pool, fx.repo_id, &candidates)
            .await
            .expect("after label");
        let _ = sqlx::query("DELETE FROM scan_results WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(
            before,
            [scanned, labelled].into_iter().collect(),
            "both unscanned"
        );
        assert_eq!(
            after_scan,
            [labelled].into_iter().collect(),
            "the completed scan is seen at once"
        );
        assert_eq!(
            cached, after_scan,
            "a direct policy delete is not seen while cached"
        );
        assert!(after_label.is_empty(), "the label write dropped the cache");
    }
}

/// GHSA-7jgx-44vm-93pr: the reset that lapses a running upload hold and the
/// hold that replaces it must share one transaction. Split across two, the
/// hold does not land; `apply_upload_hold` then warns.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod reset_and_hold_share_one_transaction_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers::{enable_proxy_quarantine, Fixture};

    /// A row under a running upload hold, or one whose window ran out an
    /// hour after it was written.
    async fn held_row(fx: &Fixture, path: &str, lapsed: bool) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, quarantine_status, quarantine_until, \
             quarantine_source, updated_at) \
             VALUES ($1, $2, 'pkg', 1, repeat('a', 64), 'application/octet-stream', $2, \
                     'quarantined', \
                     CASE WHEN $3 THEN NOW() - INTERVAL '1 hour' ELSE NOW() + INTERVAL '1 hour' END, \
                     'upload', NOW() - INTERVAL '2 hours') \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .bind(path)
        .bind(lapsed)
        .fetch_one(&fx.pool)
        .await
        .expect("held row")
    }

    /// Write other bytes over the row through the reset, as an upsert does.
    async fn overwrite(conn: &mut sqlx::PgConnection, id: Uuid) {
        sqlx::query(concat!(
            "UPDATE artifacts SET ",
            hold_reset_on_new_bytes_sql!("$2"),
            "checksum_sha256 = $2, updated_at = NOW() WHERE id = $1"
        ))
        .bind(id)
        .bind("b".repeat(64))
        .execute(&mut *conn)
        .await
        .expect("overwrite");
    }

    #[tokio::test]
    async fn a_hold_applied_in_another_transaction_is_detected() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        enable_proxy_quarantine(&fx.pool, fx.repo_id, 60).await;
        let same = held_row(&fx, "same/1.0/x.bin", false).await;
        let split = held_row(&fx, "split/1.0/x.bin", false).await;
        let lapsed = held_row(&fx, "lapsed/1.0/x.bin", true).await;

        let mut tx = fx.pool.begin().await.unwrap();
        overwrite(&mut tx, same).await;
        let same_applied = apply_upload_hold(&mut tx, fx.repo_id, same).await.unwrap();
        tx.commit().await.unwrap();

        let mut tx = fx.pool.begin().await.unwrap();
        overwrite(&mut tx, split).await;
        tx.commit().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut tx = fx.pool.begin().await.unwrap();
        let split_applied = apply_upload_hold(&mut tx, fx.repo_id, split).await.unwrap();
        let split_seen = reset_in_another_transaction(&mut tx, split).await;
        let lapsed_seen = reset_in_another_transaction(&mut tx, lapsed).await;
        let same_seen = reset_in_another_transaction(&mut tx, same).await;
        tx.rollback().await.unwrap();
        fx.teardown().await;

        assert!(same_applied, "one transaction: the fresh hold lands");
        assert!(!same_seen, "a freshly held row is not a split reset");
        assert!(
            !split_applied,
            "split across transactions the hold does not land"
        );
        assert!(split_seen, "and the split is recognised for the warning");
        assert!(
            !lapsed_seen,
            "a window that simply ran out is not a split reset"
        );
    }
}

/// GHSA-qj5p-g25j-f7cx: every digest-bound hold write compares the stored
/// checksum case-insensitively, as `release_bound` does: a row whose checksum
/// was stored in uppercase is matched by the lowercase digest a client sends.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod bound_writes_ignore_checksum_case_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers::Fixture;

    const UPPER: &str = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";

    async fn row(fx: &Fixture, path: &str, status: Option<&str>, source: Option<&str>) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, quarantine_status, quarantine_source) \
             VALUES ($1, $2, 'pkg', 1, $3, 'application/octet-stream', $2, $4, $5) \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .bind(path)
        .bind(UPPER)
        .bind(status)
        .bind(source)
        .fetch_one(&fx.pool)
        .await
        .expect("row")
    }

    async fn status(fx: &Fixture, id: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT quarantine_status FROM artifacts WHERE id = $1")
            .bind(id)
            .fetch_one(&fx.pool)
            .await
            .expect("status")
    }

    #[tokio::test]
    async fn reject_quarantine_now_and_ack_release_match_an_uppercase_checksum() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let lower = UPPER.to_ascii_lowercase();
        let digest = format!("sha256:{lower}");
        let held = row(&fx, "a/1.0/a.bin", Some("quarantined"), Some("admin")).await;
        let open = row(&fx, "b/1.0/b.bin", None, None).await;
        let policy = row(&fx, "c/1.0/c.bin", Some("quarantined"), Some("scan_policy")).await;

        let rejected = reject_bound(&fx.pool, held, None, Some(&digest)).await;
        let quarantined = quarantine_now_bound(&fx.pool, open, None, Some(&digest)).await;
        let mut grading = Grading::begin(&fx.pool, policy).await.expect("grading");
        let released =
            release_cleared_scan_policy_hold(&mut grading, policy, None, "test", &lower).await;
        let released = grading.finish(released).await;
        let after = (
            status(&fx, held).await,
            status(&fx, open).await,
            status(&fx, policy).await,
        );
        fx.teardown().await;

        assert!(rejected.is_ok(), "reject: {rejected:?}");
        assert!(quarantined.is_ok(), "quarantine now: {quarantined:?}");
        assert!(matches!(released, Ok(true)), "ack release: {released:?}");
        assert_eq!(after.0.as_deref(), Some("rejected"));
        assert_eq!(after.1.as_deref(), Some("quarantined"));
        assert_eq!(after.2.as_deref(), Some("released"));
    }
}

/// GHSA-qj5p-g25j-f7cx: an action without a digest binds to the bytes read
/// now only at the path a tag push writes in an OCI repository, in every
/// format the OCI handler serves. Any other row is an ordinary file.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod manifest_path_binding_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers::Fixture;
    use crate::models::repository::RepositoryFormat;

    /// A row held over `a…` whose bytes were then replaced by `b…`.
    async fn swapped_row(fx: &Fixture, path: &str) -> Uuid {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, quarantine_status, quarantine_source) \
             VALUES ($1, $2, 'pkg', 1, repeat('a', 64), 'application/octet-stream', $2, \
                     'quarantined', 'admin') \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .bind(path)
        .fetch_one(&fx.pool)
        .await
        .expect("held row");
        sqlx::query("UPDATE artifacts SET checksum_sha256 = repeat('b', 64) WHERE id = $1")
            .bind(id)
            .execute(&fx.pool)
            .await
            .expect("swap the bytes");
        id
    }

    async fn status(fx: &Fixture, id: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT quarantine_status FROM artifacts WHERE id = $1")
            .bind(id)
            .fetch_one(&fx.pool)
            .await
            .expect("status")
    }

    #[tokio::test]
    async fn only_a_pushed_oci_manifest_binds_to_the_bytes_read_now() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let mut failures = Vec::new();
        for format in RepositoryFormat::ALL {
            let key = format.as_key();
            sqlx::query("UPDATE repositories SET format = $2::repository_format WHERE id = $1")
                .bind(fx.repo_id)
                .bind(key)
                .execute(&fx.pool)
                .await
                .expect("set the format");
            let oci = format.handler_key() == "oci";
            for (path, pushed) in [
                (format!("v2/{key}/manifests/1.0"), oci),
                (format!("{key}/manifests/1.0"), false),
                (format!("{key}/1.0/manifest.json"), false),
                (format!("{key}/1.0/list.manifest.json"), false),
            ] {
                let id = swapped_row(&fx, &path).await;
                let bound = hold_binding(&fx.pool, id, None).await.expect("binding");
                if bound != pushed.then(|| "b".repeat(64)) {
                    failures.push(format!("{key} {path}: bound to {bound:?}"));
                }
                let released = release_bound(&fx.pool, id, None).await;
                if released.is_ok() != pushed {
                    failures.push(format!("{key} {path}: release answered {released:?}"));
                }
            }
        }
        fx.teardown().await;
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// Blocking needs no binding: without a digest, a rejection and a
    /// quarantine land on the file whatever bytes it holds by then. The
    /// renewed hold keeps the digest it was first placed on, so a release
    /// without a digest still does not free the new bytes.
    #[tokio::test]
    async fn reject_and_quarantine_now_still_block_a_swapped_file() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let rejected_id = swapped_row(&fx, "a/manifest.json").await;
        let held_id = swapped_row(&fx, "b/manifest.json").await;
        let rejected = reject_bound(&fx.pool, rejected_id, None, None).await;
        let held = quarantine_now_bound(&fx.pool, held_id, None, None).await;
        let released = release_bound(&fx.pool, held_id, None).await;
        let after = (status(&fx, rejected_id).await, status(&fx, held_id).await);
        fx.teardown().await;

        assert!(rejected.is_ok(), "reject: {rejected:?}");
        assert!(held.is_ok(), "quarantine now: {held:?}");
        assert!(
            matches!(released, Err(AppError::Conflict(_))),
            "release without a digest: {released:?}"
        );
        assert_eq!(after.0.as_deref(), Some("rejected"));
        assert_eq!(after.1.as_deref(), Some("quarantined"));
    }
    /// With a digest the swapped file no longer holds, the action is refused.
    /// It must not move on to another file that holds those bytes, as it does
    /// for an OCI tag that moved.
    #[tokio::test]
    async fn an_action_with_a_digest_stays_on_the_file_it_names() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let named = swapped_row(&fx, "a/manifest.json").await;
        let copy = swapped_row(&fx, "b/manifest.json").await;
        sqlx::query("UPDATE artifacts SET checksum_sha256 = repeat('a', 64) WHERE id = $1")
            .bind(copy)
            .execute(&fx.pool)
            .await
            .expect("a second file with the first bytes");
        let digest = format!("sha256:{}", "a".repeat(64));

        let released = release_bound(&fx.pool, named, Some(&digest)).await;
        let after_release = status(&fx, copy).await;
        let rejected = reject_bound(&fx.pool, named, None, Some(&digest)).await;
        let after_reject = status(&fx, copy).await;
        sqlx::query("UPDATE artifacts SET quarantine_status = NULL WHERE id = $1")
            .bind(copy)
            .execute(&fx.pool)
            .await
            .expect("lift the hold of the second file");
        let held = quarantine_now_bound(&fx.pool, named, None, Some(&digest)).await;
        let after_hold = status(&fx, copy).await;
        let named_after = status(&fx, named).await;
        fx.teardown().await;

        for (action, outcome) in [
            ("release", &released),
            ("reject", &rejected),
            ("quarantine", &held),
        ] {
            assert!(
                matches!(outcome, Err(AppError::Conflict(_))),
                "{action}: {outcome:?}"
            );
        }
        assert_eq!(after_release.as_deref(), Some("quarantined"));
        assert_eq!(after_reject.as_deref(), Some("quarantined"));
        assert_eq!(after_hold, None);
        assert_eq!(named_after.as_deref(), Some("quarantined"));
    }
}
