//! Storage garbage collection service.
//!
//! Finds soft-deleted artifacts whose storage keys are no longer referenced
//! by any live artifact, deletes the physical storage files, and hard-deletes
//! the artifact records from the database.

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::services::release_ledger::{self, ReclaimedRow};
use crate::storage::keys::prefix_matches;
use crate::storage::{StorageBackend, StorageLocation, StorageRegistry};

const ABANDONED_OCI_UPLOAD_TTL_SQL: &str = "INTERVAL '24 hours'";
const ABANDONED_OCI_UPLOAD_SCAN_LIMIT: i64 = 1000;
const OCI_UPLOAD_CLEANUP_KEY_SCAN_LIMIT: i64 = 1000;

/// TTL for one cleanup-key sweep claim. One storage delete takes seconds;
/// 15 minutes comfortably covers a slow batch while bounding how long a
/// crashed sweeper blocks retries of its claimed keys.
const OCI_CLEANUP_KEY_CLAIM_TTL_SQL: &str = "INTERVAL '15 minutes'";

/// SQL fragment expressing the orphan-storage-key predicate.
///
/// A storage key is "orphaned" when:
/// 1. Every artifact pointing at it is soft-deleted (no live artifact shares
///    the key);
/// 2. No repository on its backend records the manifest in `oci_manifests`
///    (#1683): the row is the registry's record that the manifest exists, so
///    a manifest still pullable by digest keeps its object even with no tag,
///    including the child of an untagged index that is itself still pullable
///    (the reconcile keeps the child's row while its parent's row lives);
/// 3. It is not protected by an `oci_tags` row (manifests still tagged);
/// 4. It is not protected by an `oci_blobs` row (named blobs);
/// 5. It is not the per-architecture child of a still-tagged OCI image index
///    (`oci_manifest_refs` joined against `oci_tags`; see migration 092);
/// 6. No revision in `artifact_versions` names it (#7653): the history of a
///    versioned repository stays downloadable after its HEAD is deleted or
///    replaced.
///
/// Arms 3 and 5 are what the GC keyed on before the `oci_manifests` readers.
/// They are implied by arm 2 for every manifest the registry recorded, and
/// stay as a guard for one it has not recorded yet: a push served by a
/// pre-1.11 replica during a rolling upgrade gets its row from the next
/// reconcile, and the readers serve it from its tag until then. They can
/// only keep an object, never release one.
///
/// The fragment expects two bindings: the outer `artifacts` row aliased
/// `a` and the outer `repositories` row aliased `r`. Callers either inline
/// it in the main SELECT (where `a`/`r` come from the outer joins) or use
/// it under [`is_still_orphan`] to re-check a single (storage_key,
/// repository_id) tuple under a row-level lock.
///
/// Both the initial SELECT and the per-key re-check feed off this same
/// constant so the two checks cannot drift out of sync. Drift between the
/// two predicates is what makes a TOCTOU window real in the first place
/// (#1180); keeping them literally identical is the cheap structural
/// guarantee that they stay aligned.
///
/// The `'oci-manifests/'` literals below are the SQL embedding of
/// [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX) — the same prefix `manifest_storage_key()`
/// (`oci_v2.rs`) produces on writes and the lifecycle cascade
/// (`lifecycle_service.rs`, `CASCADE_OCI_TAGS_SQL`) matches on. Postgres
/// cannot read the Rust constant, so the literal is pinned to it by the
/// `const _: () = assert!(...)` after this constant (#1413).
const ORPHAN_PREDICATE_SQL: &str = r#"
a.is_deleted = true
AND NOT EXISTS (
    SELECT 1 FROM artifacts a2
    JOIN repositories a2r ON a2r.id = a2.repository_id
    WHERE a2.storage_key = a.storage_key
      AND a2.is_deleted = false
      AND a2r.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR a2r.storage_path = r.storage_path
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM repositories omr_repo
    JOIN oci_manifests om ON om.repository_id = omr_repo.id
    WHERE a.storage_key LIKE 'oci-manifests/%'
      AND om.digest = SUBSTRING(
        a.storage_key FROM LENGTH('oci-manifests/') + 1
      )
      AND omr_repo.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR omr_repo.storage_path = r.storage_path
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM oci_tags ot
    JOIN repositories otr ON otr.id = ot.repository_id
    WHERE a.storage_key LIKE 'oci-manifests/%'
      AND ot.manifest_digest = SUBSTRING(
        a.storage_key FROM LENGTH('oci-manifests/') + 1
      )
      AND otr.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR otr.storage_path = r.storage_path
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM oci_blobs ob
    JOIN repositories obr ON obr.id = ob.repository_id
    WHERE a.storage_key LIKE 'oci-blobs/%'
      AND ob.digest = SUBSTRING(
        a.storage_key FROM LENGTH('oci-blobs/') + 1
      )
      AND obr.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR obr.storage_path = r.storage_path
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM oci_manifest_refs omr
    JOIN oci_tags ot2 ON ot2.repository_id = omr.repository_id
                     AND ot2.manifest_digest = omr.parent_digest
    JOIN repositories omrr ON omrr.id = omr.repository_id
    WHERE a.storage_key LIKE 'oci-manifests/%'
      AND omr.child_digest = SUBSTRING(
        a.storage_key FROM LENGTH('oci-manifests/') + 1
      )
      AND omrr.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR omrr.storage_path = r.storage_path
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM artifact_versions av
    JOIN repositories avr ON avr.id = av.repository_id
    WHERE av.storage_key = a.storage_key
      AND avr.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR avr.storage_path = r.storage_path
      )
)
"#;

/// Compile-time guard: the `'oci-manifests/'` literals embedded in
/// [`ORPHAN_PREDICATE_SQL`] (both the `LIKE` filter and the `SUBSTRING`
/// offset) must match [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX). Postgres cannot
/// reference the Rust constant directly, so this keeps the SQL literal and
/// the write-path constant from drifting (#1413).
const _: () = assert!(prefix_matches("oci-manifests/"));

/// Minimum age (seconds) a blob must reach before [`StorageGcService::run_blob_gc`]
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
/// [`StorageGcService::with_min_blob_age_secs`] uses this value.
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

/// SQL fragment: `EXISTS (...)` — true when some `manifest_blob_refs` row
/// still protects the outer blob row aliased `ob` (joined to its
/// repository aliased `r`). Negate it to get "this blob is orphaned".
///
/// Scope mirrors the cloud/filesystem branch of [`ORPHAN_PREDICATE_SQL`],
/// because blob storage is content-addressed under `oci-blobs/<digest>`:
/// - Cloud backends (S3/Azure/GCS) share one bucket, so that key resolves
///   to the SAME physical object for every repo on the backend. A
///   reference from ANY same-backend repo must protect it; deleting on the
///   first orphan `(repo, digest)` row would destroy a blob other repos
///   still serve — the cross-repo dedup incident this table guards (57
///   blobs across 85 tags broken in prod by a per-`(repo,digest)`
///   reconciler).
/// - Filesystem repos each root their own tree at `storage_path`, so the
///   key resolves to a DISTINCT file per repo. Only a reference whose repo
///   shares this `storage_path` protects this repo's copy; another repo's
///   copy is independently reclaimable.
///
/// The outer query must expose `ob` (oci_blobs) and `r` (repositories) so
/// the initial scan and the locked re-check feed off one definition and
/// cannot drift (the #1180 lesson, applied to blob GC).
const BLOB_PROTECTED_BY_REFS_SQL: &str = r#"
    EXISTS (
        SELECT 1
        FROM manifest_blob_refs mbr
        JOIN repositories mr ON mr.id = mbr.repository_id
        WHERE mbr.blob_digest = ob.digest
          AND mr.storage_backend = r.storage_backend
          AND (
            r.storage_backend <> 'filesystem'
            OR mr.storage_path = r.storage_path
          )
    )
"#;

/// Page size for every keyset-paged GC candidate scan (#2524): the orphan
/// storage-key scan behind [`StorageGcService::run_gc`] and both blob-GC
/// phases. A pass holds at most one page of candidates in memory and walks
/// the whole candidate set page by page, so a deletion wave of any size is
/// bounded in memory and each page's query is bounded in rows returned.
pub(crate) const GC_CANDIDATE_PAGE_SIZE: i64 = 1000;

/// Default number of storage deletes one GC pass runs at once (#2524),
/// `STORAGE_GC_DELETE_CONCURRENCY`. Deletes run after the claim transaction
/// has committed, so concurrency costs object-store requests, never held
/// database locks or pooled connections.
pub const STORAGE_GC_DELETE_CONCURRENCY_DEFAULT: usize = 4;

/// Ceiling for `STORAGE_GC_DELETE_CONCURRENCY`. Higher values only queue in
/// the object-store client and compete with foreground transfers.
pub const STORAGE_GC_DELETE_CONCURRENCY_MAX: usize = 64;

/// Claimed deletes handed to the storage phase at a time (#2524). Bounds how
/// long the first claim of a chunk waits for its delete, and how many journal
/// rows a crash can leave for the candidate sweep to retry.
const GC_DELETE_CHUNK: usize = 64;

/// Per-run budget of one storage-GC pass (#2524). Zero means unlimited, the
/// default, which keeps the historical "reclaim everything eligible" pass.
///
/// A pass stops claiming new work once a budget is spent and reports which one
/// in [`StorageGcResult::budget_exhausted`]; the next pass resumes from the
/// remaining candidates. Read from the environment by
/// [`StorageGcService::new`], so every entry point (the scheduled tick, the
/// admin and per-repository endpoints) applies the same budget:
///
/// * `STORAGE_GC_MAX_KEYS_PER_RUN`: claimed storage keys (objects) per pass.
/// * `STORAGE_GC_MAX_BYTES_PER_RUN`: claimed bytes per pass. The key that
///   crosses the budget is still reclaimed, so a pass can overshoot by one
///   object.
/// * `STORAGE_GC_MAX_RUN_SECS`: wall-clock seconds per pass. Checked before
///   each claim, so a pass ends at most one delete chunk after the limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcRunBudget {
    pub max_keys: u64,
    pub max_bytes: u64,
    pub max_run_secs: u64,
}

impl GcRunBudget {
    /// The budget configured in the environment. Unset, empty or unparsable
    /// values mean unlimited.
    pub fn from_env() -> Self {
        let read = |name: &str| parse_gc_budget_value(std::env::var(name).ok().as_deref());
        Self {
            max_keys: read("STORAGE_GC_MAX_KEYS_PER_RUN"),
            max_bytes: read("STORAGE_GC_MAX_BYTES_PER_RUN"),
            max_run_secs: read("STORAGE_GC_MAX_RUN_SECS"),
        }
    }
}

/// Parse one `STORAGE_GC_MAX_*` value: a non-negative integer, `0` or
/// anything unparsable meaning unlimited.
pub(crate) fn parse_gc_budget_value(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0)
}

/// Parse `STORAGE_GC_DELETE_CONCURRENCY`, clamped to
/// `1..=STORAGE_GC_DELETE_CONCURRENCY_MAX`; unset or unparsable falls back to
/// [`STORAGE_GC_DELETE_CONCURRENCY_DEFAULT`].
pub(crate) fn parse_gc_delete_concurrency(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(STORAGE_GC_DELETE_CONCURRENCY_DEFAULT)
        .clamp(1, STORAGE_GC_DELETE_CONCURRENCY_MAX)
}

/// Which [`GcRunBudget`] limit ended a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GcBudgetStop {
    Keys,
    Bytes,
    Time,
}

impl GcBudgetStop {
    fn label(self) -> &'static str {
        match self {
            Self::Keys => "keys",
            Self::Bytes => "bytes",
            Self::Time => "time",
        }
    }
}

/// Running spend of one pass against its [`GcRunBudget`] (#2524).
#[derive(Debug)]
pub(crate) struct GcBudgetMeter {
    budget: GcRunBudget,
    started: std::time::Instant,
    keys: u64,
    bytes: u64,
    stopped: Option<GcBudgetStop>,
}

impl GcBudgetMeter {
    pub(crate) fn new(budget: GcRunBudget) -> Self {
        Self {
            budget,
            started: std::time::Instant::now(),
            keys: 0,
            bytes: 0,
            stopped: None,
        }
    }

    /// Whether the pass must stop claiming. Latches: once spent, a budget
    /// stays spent for the rest of the pass, and the first stop is recorded
    /// in `result` and counted in `ak_storage_gc_budget_stops_total`.
    pub(crate) fn exhausted(&mut self, result: &mut StorageGcResult) -> bool {
        if self.stopped.is_some() {
            return true;
        }
        let b = self.budget;
        let stop = if b.max_keys > 0 && self.keys >= b.max_keys {
            Some(GcBudgetStop::Keys)
        } else if b.max_bytes > 0 && self.bytes >= b.max_bytes {
            Some(GcBudgetStop::Bytes)
        } else if b.max_run_secs > 0 && self.started.elapsed().as_secs() >= b.max_run_secs {
            Some(GcBudgetStop::Time)
        } else {
            None
        };
        if let Some(stop) = stop {
            self.stopped = Some(stop);
            result.budget_exhausted = Some(stop.label().to_string());
            metrics::counter!("ak_storage_gc_budget_stops_total", "budget" => stop.label())
                .increment(1);
            tracing::info!(
                budget = stop.label(),
                keys_claimed = self.keys,
                bytes_claimed = self.bytes,
                "Storage GC: per-run budget spent; remaining candidates wait for the next pass"
            );
        }
        stop.is_some()
    }

    /// Account one claimed storage key of `bytes` bytes.
    pub(crate) fn charge(&mut self, bytes: i64) {
        self.keys += 1;
        self.bytes = self.bytes.saturating_add(bytes.max(0) as u64);
    }
}

/// The GC sweep a claimed delete came from: the `sweep` label of the
/// `ak_storage_gc_*` metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GcSweep {
    OrphanKeys,
    Blobs,
    OciCandidates,
    MavenFlat,
    AbandonedUploads,
    TrashPurge,
}

impl GcSweep {
    fn label(self) -> &'static str {
        match self {
            Self::OrphanKeys => "orphan_keys",
            Self::Blobs => "blobs",
            Self::OciCandidates => "oci_candidates",
            Self::MavenFlat => "maven_flat",
            Self::AbandonedUploads => "abandoned_uploads",
            Self::TrashPurge => "trash_purge",
        }
    }
}

/// The durable record that keeps a claimed delete retryable after its claim
/// transaction committed (#2524). The storage delete runs with no transaction
/// open, so a failure or a crash between the claim and the delete must leave
/// something a later pass can find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteJournal {
    /// An `oci_gc_candidates` row, written in the claim transaction with
    /// `recorded_at = NOW()`. Removed once the object is gone (or found live
    /// again); left in place on failure, so the candidate sweep retries it
    /// after the grace window with its full reference re-check.
    ///
    /// `orphan_key` selects the pre-delete re-check: the orphan-key sweep's
    /// own semantics ([`ORPHAN_KEY_REFERENCED_SQL`]) for a key it claimed,
    /// the candidate sweep's ([`OCI_GC_CANDIDATE_REFERENCED_SQL`]) otherwise.
    ///
    /// `leased_at` is the lease this claim stamped (migration 302), so a failed
    /// delete can release its own lease and no one else's.
    Candidate {
        id: i64,
        orphan_key: bool,
        leased_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// A tombstoned `oci_upload_cleanup_keys` row under a live claim (blob
    /// sweep). The push path refuses to commit an `oci_blobs` row for a key
    /// tombstoned this way (#3187/#3851), which is what closes the window
    /// between the claim and the delete. Reaped by token once the object is
    /// gone; on failure the claim is released and the unreferenced
    /// cleanup-key sweep retries it.
    CleanupKey { id: i64, token: Uuid },
    /// Already journaled by rows this sweep does not own (an abandoned upload
    /// session's temp and part keys each carry their own cleanup-key row), so
    /// there is nothing to finish or release here.
    External,
}

/// One storage delete claimed by a sweep's phase 1 and executed, with no
/// transaction open, by [`StorageGcService::finish_claimed_deletes`].
struct ClaimedDelete {
    sweep: GcSweep,
    storage: Arc<dyn StorageBackend>,
    /// `oci_gc_candidate_scope` of the object, for the pre-delete re-check.
    scope: StorageLocation,
    storage_key: String,
    journal: DeleteJournal,
    /// Bytes credited to `bytes_freed` when the delete lands.
    bytes: i64,
    /// Whether a landed delete counts in `storage_keys_deleted`. Maven
    /// checksum sidecars ride along with their base key and do not, as before.
    counts_as_key: bool,
}

/// What the storage phase did with one [`ClaimedDelete`].
enum DeleteOutcome {
    /// The object is gone. `journal_error` reports a failure to remove the
    /// journal row afterwards (harmless: a retry deletes an absent object).
    Deleted {
        journal_error: Option<String>,
    },
    /// The idempotent re-check found a new reference; the object was kept.
    StillReferenced,
    /// The claim's lease lapsed, or another writer took the slot over, before
    /// the delete could run within it (#6968 G3). The object was kept.
    LeaseLost(String),
    Failed(String),
}

/// How much of a delete lease must be left when a delete starts (#6968 G3).
/// The delete request is cut off this long before the lease ends, so it has
/// finished, or been abandoned, before an upload or a scrub repair can see the
/// lease as lapsed and trust the object again.
pub(crate) const DELETE_LEASE_MARGIN: std::time::Duration = std::time::Duration::from_secs(60);

/// What [`delete_within_lease`] did.
#[derive(Debug)]
pub(crate) enum LeasedDelete {
    /// The object is gone (or was already).
    Deleted,
    /// The lease was no longer the caller's, or too little of it was left;
    /// nothing was deleted.
    LeaseLost,
    /// The delete failed; it did not land.
    Failed(String),
    /// The delete did not finish before the margin. It was abandoned, but the
    /// request may still land, so the caller must leave its lease to lapse
    /// instead of releasing it.
    TimedOut(String),
}

/// Delete `key` within the time left on the caller's delete lease (#6968 G3,
/// RD1, RD3, RD5).
///
/// The upload commit guard and the scrub repair trust an object again once
/// the lease on its slot is older than 15 minutes. A delete that started
/// after that, or ran past it, could remove bytes a row committed meanwhile
/// (a slow store, a stalled process, a repository-delete worker that lost its
/// claim). `time_left` is the lease's remaining time as the database clock
/// sees it, read right before this call and `None` when the lease is no
/// longer the caller's. The delete starts only with more than
/// [`DELETE_LEASE_MARGIN`] left and is cut off at the margin.
pub(crate) async fn delete_within_lease(
    storage: &dyn StorageBackend,
    key: &str,
    time_left: Option<std::time::Duration>,
) -> LeasedDelete {
    let Some(budget) = time_left
        .and_then(|left| left.checked_sub(DELETE_LEASE_MARGIN))
        .filter(|budget| !budget.is_zero())
    else {
        return LeasedDelete::LeaseLost;
    };
    match tokio::time::timeout(budget, storage.delete(key)).await {
        Ok(Ok(())) | Ok(Err(AppError::NotFound(_))) => LeasedDelete::Deleted,
        Ok(Err(e)) => LeasedDelete::Failed(e.to_string()),
        Err(_) => LeasedDelete::TimedOut(format!(
            "the delete did not finish within the {}s left on its lease",
            budget.as_secs()
        )),
    }
}

/// Time left on the delete lease `leased_at` that a writer stamped on the
/// `oci_gc_candidates` row `id`, or `None` when the row no longer carries it
/// (another writer took the slot over, the lease was released, or the row
/// is gone). Read with `clock_timestamp()`, the same clock the upload commit
/// guard compares the lease with.
pub(crate) async fn candidate_lease_time_left(
    db: &PgPool,
    id: i64,
    leased_at: Option<chrono::DateTime<chrono::Utc>>,
) -> sqlx::Result<Option<std::time::Duration>> {
    let Some(leased_at) = leased_at else {
        return Ok(None);
    };
    let left: Option<f64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (leased_at + make_interval(secs => $3) - clock_timestamp()))::float8 \
         FROM oci_gc_candidates WHERE id = $1 AND leased_at = $2",
    )
    .bind(id)
    .bind(leased_at)
    .bind(crate::services::artifact_service::GC_DELETE_LEASE_SECS)
    .fetch_optional(db)
    .await?;
    Ok(left.map(|secs| std::time::Duration::from_secs_f64(secs.max(0.0))))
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

/// Extra `AND` clause appended to [`ORPHAN_PREDICATE_SQL`] for a trash
/// retention window of `days` (#2072): a soft-deleted row keeps its storage
/// key alive until it has been in the trash for `days` days.
///
/// `0` (the default) yields an empty clause, so the predicate is byte-for-byte
/// what it was before retention existed. `deleted_at IS NULL` counts as
/// expired: those rows were soft-deleted before migration 261 added the
/// column, i.e. at least as long ago as the upgrade, and must not become
/// unreclaimable just because retention was switched on afterwards.
///
/// The `NOT EXISTS` arm drops a row whose key is still named by a trashed row
/// inside the window in the same scope (same backend; same `storage_path` on
/// filesystem, matching [`is_still_orphan`]'s lock). Without it the scan
/// would admit such a key through its expired row and the locked re-check
/// would then skip it: a dry run would over-report what is reclaimable, and
/// every pass would lock and skip the same keys.
///
/// The value is a clamped `u32` rendered as an integer literal, never caller
/// text, so formatting it into the SQL is injection-safe.
pub(crate) fn trash_retention_clause(days: u32) -> String {
    if days == 0 {
        return String::new();
    }
    let days = clamp_trash_retention_days(days);
    format!(
        r#"
AND (a.deleted_at IS NULL OR a.deleted_at < NOW() - make_interval(days => {days}))
AND NOT EXISTS (
    SELECT 1
    FROM artifacts kept
    JOIN repositories keptr ON keptr.id = kept.repository_id
    WHERE kept.storage_key = a.storage_key
      AND kept.is_deleted = true
      AND kept.deleted_at >= NOW() - make_interval(days => {days})
      AND keptr.storage_backend = r.storage_backend
      AND (
        r.storage_backend <> 'filesystem'
        OR keptr.storage_path = r.storage_path
      )
)
"#
    )
}

/// [`ORPHAN_PREDICATE_SQL`] plus the trash-retention clause for `days`. Both
/// the candidate scan and the locked re-check ([`is_still_orphan`]) build
/// their predicate here, so the two cannot drift (the #1180 rule). Because the
/// re-check is a `bool_and` over every row sharing the key, an object shared
/// by one expired and one still-retained trashed row is kept until both have
/// expired.
fn orphan_predicate_sql(days: u32) -> String {
    format!("{ORPHAN_PREDICATE_SQL}{}", trash_retention_clause(days))
}

/// Keyset cursor over the orphan storage-key scan (#2524): the full GROUP BY
/// key of the last group on the previous page. The default (all empty
/// strings) sorts before every real group, so it starts the first page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OrphanKeyCursor {
    storage_key: String,
    storage_backend: String,
    storage_path: String,
}

impl OrphanKeyCursor {
    fn from_row(row: &sqlx::postgres::PgRow) -> Option<Self> {
        Some(Self {
            storage_key: row.try_get("storage_key").ok()?,
            storage_backend: row.try_get("storage_backend").ok()?,
            storage_path: row.try_get("storage_path").ok()?,
        })
    }
}

/// Keyset cursor over a blob-GC candidate scan (#2524): the
/// `(repository_id, digest)` primary key of the last row on the previous
/// page. The default (nil UUID, empty digest) sorts before every real row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BlobCursor {
    repository_id: Uuid,
    digest: String,
}

impl BlobCursor {
    fn from_row(row: &sqlx::postgres::PgRow) -> Option<Self> {
        Some(Self {
            repository_id: row.try_get("repository_id").ok()?,
            digest: row.try_get("digest").ok()?,
        })
    }
}

/// Which blob-GC phase a paged pass is running (#1660, paged in #2524).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlobGcPhase {
    /// Phase A: stamp `pending_delete_at` on aged orphan blobs.
    Mark,
    /// Phase B: delete blobs marked at least `grace_secs` ago.
    Sweep { grace_secs: i64 },
}

impl BlobGcPhase {
    /// Operation label used when a later page's candidate query fails.
    fn select_label(self) -> &'static str {
        match self {
            Self::Mark => "select orphan blobs",
            Self::Sweep { .. } => "select pending-delete blobs",
        }
    }

    /// Dry-run log line for one candidate of this phase.
    fn dry_run_message(self) -> &'static str {
        match self {
            Self::Mark => "Blob GC (dry-run): would mark orphan blob for deletion",
            Self::Sweep { .. } => "Blob GC (dry-run): would sweep marked orphan blob",
        }
    }
}

/// SQL for one keyset page of `oci_blobs` candidates whose phase filter is
/// `filter` (#2524). Binds: `$1` the filter's seconds, `$2`/`$3` the
/// [`BlobCursor`], `$4` the page size. Both phases share the projection, the
/// [`BLOB_PROTECTED_BY_REFS_SQL`] orphan test and the ordering, so only the
/// age filter differs between them.
fn blob_candidate_page_sql(filter: &str) -> String {
    format!(
        r#"
        SELECT ob.repository_id,
               ob.digest,
               ob.size_bytes,
               ob.storage_key,
               r.storage_backend,
               r.storage_path
        FROM oci_blobs ob
        JOIN repositories r ON r.id = ob.repository_id
        WHERE {filter}
          AND NOT {protected}
          AND (ob.repository_id, ob.digest) > ($2, $3)
        ORDER BY ob.repository_id, ob.digest
        LIMIT $4
        "#,
        protected = BLOB_PROTECTED_BY_REFS_SQL,
    )
}

/// The cursor for the page after `page`, or `None` when paging is done
/// (#2524). A short page is the last one: the scan already returned every
/// remaining candidate. A full page continues from its last row. A last row
/// that cannot be decoded also stops paging, rather than restarting from a
/// default cursor and looping.
fn next_page_cursor<T, C>(
    page: &[T],
    page_size: i64,
    decode: impl Fn(&T) -> Option<C>,
) -> Option<C> {
    if (page.len() as i64) < page_size {
        return None;
    }
    page.last().and_then(decode)
}

/// [`next_page_cursor`] for a production pass: a full page whose last row
/// cannot be decoded still ends the pass, but is recorded in `result.errors`
/// so a truncated pass is visible instead of silently looking complete.
fn continue_paging<T, C>(
    page: &[T],
    page_size: i64,
    decode: impl Fn(&T) -> Option<C>,
    result: &mut StorageGcResult,
) -> Option<C> {
    let next = next_page_cursor(page, page_size, decode);
    if next.is_none() && page.len() as i64 >= page_size {
        let msg = format_gc_error(
            "decode page cursor",
            "<page>",
            "last row of a full page could not be decoded; remaining candidates wait for the next pass",
        );
        tracing::warn!("{}", msg);
        result.errors.push(msg);
    }
    next
}

/// Handle a failed candidate-page query (#2524). The FIRST page failing means
/// the pass never started, so the error propagates exactly as the unpaged
/// scan's did. A later page failing must not discard the work earlier pages
/// already committed: it is recorded in `result.errors` and the pass stops.
fn record_page_error(
    result: &mut StorageGcResult,
    first_page: bool,
    operation: &str,
    error: AppError,
) -> Result<()> {
    if first_page {
        return Err(error);
    }
    let msg = format_gc_error(operation, "<page>", &error.to_string());
    tracing::warn!("{}", msg);
    result.errors.push(msg);
    Ok(())
}

/// Storage-key prefix under which committed OCI blobs are stored. The SQL
/// embedding of the key shape `oci_v2.rs` writes; paired with
/// [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX)
/// for the manifest half.
const OCI_BLOB_STORAGE_PREFIX: &str = "oci-blobs/";

/// Upper bound on recorded OCI GC candidates examined per GC pass (#3733).
const OCI_GC_CANDIDATE_SCAN_LIMIT: i64 = 1000;

/// Grace window a recorded OCI GC candidate must clear before the sweep will
/// delete its object (#3733), as a SQL interval.
///
/// The candidate set is the one GC input with NO row to lock: its whole
/// purpose is to name objects whose reference rows are gone. A push landing
/// the same digest into another repository writes the object first and the
/// `oci_blobs` row after, so a sweep firing in that window would delete an
/// object the pusher is about to reference. That is the same hazard
/// [`MIN_BLOB_AGE_SECS`] exists for, so it takes the same answer and the same
/// value: the interval is bound from the service's configured minimum blob age,
/// the very field the blob-GC scan binds, so a configured
/// `BLOB_GC_MIN_AGE_SECS` (#2906) moves both windows together. The placeholder
/// is `$2` in [`StorageGcService::select_oci_gc_candidates`].
/// `configured_min_blob_age_governs_both_grace_windows` pins the two together.
const OCI_GC_CANDIDATE_MIN_AGE_SQL: &str = "make_interval(secs => $2::BIGINT)";

/// One `EXISTS (...)` arm of [`OCI_GC_CANDIDATE_REFERENCED_SQL`]: some row of
/// `table` (aliased `t`) still references the candidate object when
/// `match_expr` holds AND the referencing repository resolves that key to the
/// SAME physical object.
///
/// "Same physical object" is the cloud/filesystem split
/// [`BLOB_PROTECTED_BY_REFS_SQL`] already draws: cloud backends share one flat
/// keyspace so any same-backend repository's reference protects the object;
/// `filesystem` gives each repository its own tree, so only a repository
/// rooted at the same `storage_path` does.
///
/// Bindings: `$1` candidate `storage_key`, `$2` `storage_backend`, `$3`
/// `storage_path`.
fn candidate_reference_arm(table: &str, match_expr: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM {table} t \
           JOIN repositories tr ON tr.id = t.repository_id \
          WHERE {match_expr} \
            AND tr.storage_backend = $2 \
            AND (tr.storage_backend <> 'filesystem' OR tr.storage_path = $3))"
    )
}

/// SQL boolean: is the recorded OCI GC candidate bound to `$1`/`$2`/`$3` still
/// referenced by ANY surviving repository (#3733)?
///
/// True means some other repository still serves the object and the candidate
/// row is simply dropped; false means nothing on this backend can reach it any
/// more and the object is reclaimable. The arms cover every table that makes
/// an OCI object reachable, which is a superset of the two the GC's own
/// candidate scans start from (`artifacts`, `oci_blobs`) — a manifest can be
/// referenced by a tag or by an image index with no `artifacts` row of its
/// own, and a blob by a `manifest_blob_refs` edge, so testing only the scan
/// tables would delete objects another repository is still serving (#1598).
static OCI_GC_CANDIDATE_REFERENCED_SQL: Lazy<String> =
    Lazy::new(|| candidate_referenced_sql("t.storage_key = $1"));

/// [`OCI_GC_CANDIDATE_REFERENCED_SQL`] for a key the blob sweep has
/// tombstoned (#2524): identical, except that the sweep's own tombstoned
/// cleanup-key row (`$4`) is not counted as a reference.
static TOMBSTONED_KEY_REFERENCED_SQL: Lazy<String> =
    Lazy::new(|| candidate_referenced_sql("t.storage_key = $1 AND t.id <> $4"));

/// [`OCI_GC_CANDIDATE_REFERENCED_SQL`] for a key the orphan-key sweep has just
/// claimed (#2524). Since the #1683 readers the two are the same predicate:
/// an image-index edge protects a manifest only while its parent is tagged,
/// exactly as in [`ORPHAN_PREDICATE_SQL`], which is the predicate the claim
/// itself proved, and a manifest the registry still records is protected by
/// its `oci_manifests` row instead of by edges.
static ORPHAN_KEY_REFERENCED_SQL: Lazy<String> =
    Lazy::new(|| candidate_referenced_sql("t.storage_key = $1"));

/// Build the candidate reference predicate; `journal_match` is the
/// `oci_upload_cleanup_keys` arm's match expression.
///
/// For a manifest key the arms are the `oci_manifests` row (#1683, the
/// registry's record that some repository on the backend still holds the
/// manifest), plus the two arms the GC keyed on before it, as a guard for a
/// manifest not recorded yet: a tag, and an edge from a tagged index. An edge
/// whose parent is untagged no longer counts on its own: a still-pullable
/// parent keeps its child's row, and a stale edge left by a deleted index
/// used to keep the object with no record of why (the #2524 stale-edge leak).
fn candidate_referenced_sql(journal_match: &str) -> String {
    let blob_digest = format!("SUBSTRING($1 FROM LENGTH('{OCI_BLOB_STORAGE_PREFIX}') + 1)");
    let manifest_digest = format!(
        "SUBSTRING($1 FROM LENGTH('{}') + 1)",
        crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX
    );
    let is_blob = format!("$1 LIKE '{OCI_BLOB_STORAGE_PREFIX}%'");
    let is_manifest = format!(
        "$1 LIKE '{}%'",
        crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX
    );
    [
        // A live OR soft-deleted `artifacts` row means the ordinary sweep
        // owns this key; leave it to the predicate that can see its bytes and
        // its promotion rows.
        candidate_reference_arm("artifacts", "t.storage_key = $1"),
        // #4833: non-OCI keys a repository delete spared because another
        // repository shared them. An older revision or a row-less Maven flat
        // object of a surviving repository keeps the object alive too.
        candidate_reference_arm("artifact_versions", "t.storage_key = $1"),
        candidate_reference_arm("maven_flat_object_owner", "t.storage_key = $1"),
        candidate_reference_arm(
            "oci_blobs",
            &format!("{is_blob} AND t.digest = {blob_digest}"),
        ),
        candidate_reference_arm(
            "manifest_blob_refs",
            &format!("{is_blob} AND t.blob_digest = {blob_digest}"),
        ),
        candidate_reference_arm(
            "oci_manifests",
            &format!("{is_manifest} AND t.digest = {manifest_digest}"),
        ),
        candidate_reference_arm(
            "oci_tags",
            &format!("{is_manifest} AND t.manifest_digest = {manifest_digest}"),
        ),
        candidate_reference_arm(
            "oci_manifest_refs",
            &format!(
                "{is_manifest} AND t.child_digest = {manifest_digest} \
                 AND EXISTS (SELECT 1 FROM oci_tags pt \
                              WHERE pt.repository_id = t.repository_id \
                                AND pt.manifest_digest = t.parent_digest)"
            ),
        ),
        // #3851: another repository's cleanup-journal row for the key is an
        // in-flight (or not yet reaped) push of this very object; the journal
        // sweeps own it from here.
        candidate_reference_arm("oci_upload_cleanup_keys", journal_match),
    ]
    .join("\n   OR ")
}

/// Storage-key prefix shared by every flat Maven object (artifacts, checksum
/// sidecars, `maven-metadata.xml`). Mirrors the `format!("maven/{}", path)`
/// key construction in `api/handlers/maven.rs`.
const MAVEN_FLAT_KEY_PREFIX: &str = "maven/";

/// Checksum sidecar suffixes the Maven upload handler stores as *row-less*
/// puts (no `artifacts` row; see `parse_checksum_path` in
/// `api/handlers/maven.rs`). These objects are invisible to the
/// artifacts-driven orphan sweep, which is exactly why GC used to leave
/// `.md5`/`.sha1` files behind after their base artifact was reclaimed
/// (#2668). GC derives these keys from the base key when reclaiming it.
pub(crate) const MAVEN_SIDECAR_SUFFIXES: [&str; 4] = [".md5", ".sha1", ".sha256", ".sha512"];

/// Upper bound on flat-object attribution rows examined per GC pass.
const ORPHAN_MAVEN_FLAT_SCAN_LIMIT: i64 = 1000;

/// TTL for the [`StorageGcService::run_scheduled_tick`] singleton lease.
/// Matches the GC's own default hourly cadence so a crashed holder's lease
/// lapses in time for the next natural tick rather than blocking it.
const STORAGE_GC_LEASE_TTL_SECS: f64 = 3600.0;

/// `scheduler_leases.job_name` the scheduled storage-GC tick claims.
///
/// This is an OPERATOR-VISIBLE wire value: diagnosing a stuck or contended
/// tick means `SELECT * FROM scheduler_leases WHERE job_name = 'storage_gc'`,
/// and it is what the #3384 runbook names. The scheduler passes this constant
/// rather than a literal so the value the scheduler claims and the value the
/// regression test pins cannot drift apart.
pub(crate) const SCHEDULED_GC_JOB_NAME: &str = "storage_gc";

/// SQL fragment expressing the orphaned row-less Maven flat-object predicate
/// over an outer `maven_flat_object_owner` row aliased `o` (#2668).
///
/// Row-less Maven objects (checksum sidecars, verbatim `maven-metadata.xml`,
/// legacy GAV-grouped companions) have no `artifacts` row, so the main
/// artifacts-driven sweep can never reclaim them. Their only durable DB
/// record is the `maven_flat_object_owner` attribution table (#2574/#2584),
/// which this sweep walks. A row is collectable only when every catalog
/// layer that could anchor (make readable) its object is gone:
///
/// 1. No `artifacts` row — live OR soft-deleted — on the same backend still
///    uses the key. Soft-deleted rows protect the object until the main
///    sweep hard-deletes them, so a resurrectable coordinate is never
///    stripped of its companions early.
/// 2. No parent artifact's metadata `files[]` (any parent, live or
///    soft-deleted) lists the key (legacy GAV-grouped companions).
/// 3. A `maven-metadata.xml` key (or a checksum sidecar of one) additionally
///    requires that NO live artifact exists under its directory prefix on
///    the same backend: the metadata document stays while any version of
///    its groupId/artifactId (or group, for group-level plugin metadata)
///    is still live. The `LIKE` prefix test carries `ESCAPE ''`
///    ([`crate::services::maven_flat_attribution::metadata_rollup_dir_anchor_sql`]),
///    which is what makes it able only to over-match (`%`/`_` in a stored key
///    match a superset) and never to under-match. Without that clause a
///    literal `\` in the key is read as an escape character and the guard
///    misses its own directory -- a `NOT EXISTS` miss means DELETE.
/// 4. A checksum sidecar additionally requires its base key to be anchored
///    by neither an `artifacts` row (any state) nor a metadata `files[]`
///    reference on the same backend.
///
/// The one-hour age floor keeps the sweep away from in-flight first
/// publishes, whose claim row is inserted just before the object bytes are
/// written. Scan and per-row locked re-check share this constant so the two
/// predicates cannot drift (the #1180 lesson).
///
/// Guards 2 and 5 -- the `files[]` reference tests -- are built from the
/// shared [`crate::services::maven_flat_attribution::metadata_files_name_key_sql`]
/// fragment rather than an inline copy. Their inline copies matched snake_case
/// `storage_key` only, while the legacy #418-era GAV-grouped upload handler
/// wrote camelCase `storageKey`; in a `NOT EXISTS` guard a missed reference
/// means DELETE, so
/// every live GAV companion (and every checksum sidecar of one) read as
/// unreferenced and was purged by the sweep while its parent artifact was
/// still serving it (#3156).
///
/// The FIRST arm is the source allowlist
/// ([`crate::services::maven_flat_attribution::SYSTEM_WRITTEN_ATTRIBUTION_SOURCES`]).
/// Everything below it tests catalog *anchors*, which is only a proof of
/// garbage for rows the system wrote and can re-derive. An owner row is also
/// what makes a row-less legacy object READABLE (#2574/#2585), and for an
/// object whose only catalog record is its owner row every anchor arm is true
/// by construction and permanently — so before this arm existed, an
/// operator-inserted row (the documented repair for keys the catalog-only
/// backfill cannot see) nominated its own object for deletion within the hour
/// (#3431). Unknown/novel sources are protected by default: the arm is an
/// allowlist, so the failure direction is leaked storage, never lost bytes.
///
/// Guards 3, 4 and 5 likewise take their sidecar-suffix regex from
/// [`crate::services::maven_flat_attribution::GUARDED_SIDECAR_SUFFIXES`] rather
/// than an inline `(md5|sha1|sha256|sha512)` alternation. The inline copies
/// omitted `.asc`, which the READ path resolves to its base
/// (`strip_checksum_suffix`) and which migrations 163 and 170 step (3') both
/// backfill into `maven_flat_object_owner` -- so a `<base>.asc` the server was
/// still serving matched neither the verbatim guards (nothing references a
/// sidecar by name) nor the sidecar arms (the regex did not recognise it as a
/// sidecar), read as orphan, and was reclaimed while its base stayed live
/// (#3197). The rollup guard shares
/// [`crate::services::maven_flat_attribution::is_metadata_rollup_key_sql`] /
/// [`crate::services::maven_flat_attribution::metadata_rollup_dir_anchor_sql`]
/// with the repository-delete collector for the same anti-drift reason.
static ORPHAN_MAVEN_FLAT_PREDICATE_SQL: Lazy<String> = Lazy::new(|| {
    use crate::services::maven_flat_attribution as mfa;
    let sidecar_base = mfa::sidecar_base_key_sql("o.storage_key");
    format!(
        r#"
{system_source}
AND o.storage_key LIKE 'maven/%'
AND o.created_at < NOW() - INTERVAL '1 hour'
AND NOT EXISTS (
    SELECT 1 FROM artifacts a
    JOIN repositories ar ON ar.id = a.repository_id
    WHERE a.storage_key = o.storage_key
      AND ar.storage_backend = o.storage_backend
)
AND NOT EXISTS (
    SELECT 1 FROM artifact_metadata am
    JOIN artifacts pa ON pa.id = am.artifact_id
    JOIN repositories pr ON pr.id = pa.repository_id
    WHERE pr.storage_backend = o.storage_backend
      AND {files_match}
)
AND NOT EXISTS (
    SELECT 1 FROM artifacts a2
    JOIN repositories r2 ON r2.id = a2.repository_id
    WHERE {is_rollup}
      AND r2.storage_backend = o.storage_backend
      AND a2.is_deleted = false
      AND {rollup_anchor}
)
AND NOT EXISTS (
    SELECT 1 FROM artifacts ab
    JOIN repositories rb ON rb.id = ab.repository_id
    WHERE {is_sidecar}
      AND ab.storage_key = {sidecar_base}
      AND rb.storage_backend = o.storage_backend
)
AND NOT EXISTS (
    SELECT 1 FROM artifact_metadata am2
    JOIN artifacts pa2 ON pa2.id = am2.artifact_id
    JOIN repositories pr2 ON pr2.id = pa2.repository_id
    WHERE {is_sidecar}
      AND pr2.storage_backend = o.storage_backend
      AND {sidecar_base_files_match}
)
"#,
        system_source = mfa::system_written_source_sql("o.source"),
        files_match = mfa::metadata_files_name_key_sql("am.metadata->'files'", "o.storage_key"),
        is_rollup = mfa::is_metadata_rollup_key_sql("o.storage_key"),
        rollup_anchor = mfa::metadata_rollup_dir_anchor_sql("a2.storage_key", "o.storage_key"),
        is_sidecar = mfa::is_sidecar_key_sql("o.storage_key"),
        sidecar_base_files_match =
            mfa::metadata_files_name_key_sql("am2.metadata->'files'", &sidecar_base),
    )
});

/// Result of a storage GC run.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StorageGcResult {
    pub dry_run: bool,
    pub storage_keys_deleted: i64,
    pub artifacts_removed: i64,
    pub bytes_freed: i64,
    pub errors: Vec<String>,
    /// Orphaned row-less Maven flat objects this pass identified but left in
    /// place because the sweep is not opted in (`MAVEN_FLAT_GC_ENABLED`
    /// unset, #3431). Report-only: these objects and their attribution rows
    /// were NOT deleted and are not counted in `storage_keys_deleted`. Always
    /// `0` on a dry run (a dry run deletes nothing anyway) and when the sweep
    /// is enabled.
    #[serde(default)]
    pub maven_flat_objects_gated: i64,
    /// Which per-run budget ended this pass early (#2524): `keys`, `bytes`
    /// or `time` (`STORAGE_GC_MAX_KEYS_PER_RUN`, `STORAGE_GC_MAX_BYTES_PER_RUN`,
    /// `STORAGE_GC_MAX_RUN_SECS`). `null` when the pass saw every eligible
    /// candidate. A dry run applies the same budget, so it predicts what one
    /// live pass would reclaim.
    #[serde(default)]
    pub budget_exhausted: Option<String>,
}

/// Default grace window (hours) used to classify "recent" OCI blobs in the
/// reclaimable report. A blob younger than this is excluded from the
/// `aged_*` figures because its parent manifest push may still be in
/// flight (the upload writes the `oci_blobs` row before the manifest that
/// references it commits). This mirrors the grace-window guard that the
/// future blob GC sweep will use, but here it only affects *reporting* —
/// nothing is ever deleted by this path.
pub const BLOB_REPORT_GRACE_HOURS_DEFAULT: i64 = 24;

/// Per-repository row in the OCI blob footprint report.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct OciBlobRepoFootprint {
    /// Repository id owning these `oci_blobs` rows.
    pub repository_id: Uuid,
    /// Number of `oci_blobs` rows attributed to this repository.
    pub blob_rows: i64,
    /// Sum of `oci_blobs.size_bytes` for this repository's rows. On shared
    /// backends (anything other than `filesystem`) blobs are deduplicated
    /// across repos — one physical object per digest per backend — so the
    /// same physical bytes can be counted under more than one repository
    /// here. On `filesystem` each repository stores its own independent
    /// copy under its `storage_path`, so its rows are that repo's real
    /// bytes. See [`OciBlobFootprintReport::physical_bytes`] for the
    /// dedup-aware total.
    pub logical_bytes: i64,
}

/// Read-only OCI blob storage footprint report (issue #1408).
///
/// This is a **reporting-only** view. It performs no deletion and takes no
/// locks. It surfaces how much storage the tracked `oci_blobs` rows
/// account for so operators can see the magnitude of un-reclaimed blob
/// layers before any garbage-collection mechanism is enabled.
///
/// It deliberately does NOT attempt to classify which blobs are
/// "reclaimable orphans": that is the blob GC's job (mark-and-sweep over
/// `manifest_blob_refs`, per [`BLOB_PROTECTED_BY_REFS_SQL`]). A naive
/// per-`(repository_id, digest)` orphan heuristic would mis-handle shared
/// backends (anything other than `filesystem`), where all referencing
/// repos share ONE physical object per digest per backend, and report
/// in-use blobs as reclaimable; on `filesystem` each repository keeps an
/// independent copy under its own `storage_path`. The numbers here are
/// exact aggregates only.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct OciBlobFootprintReport {
    /// Total number of `oci_blobs` rows across all repositories.
    pub total_blob_rows: i64,
    /// Number of distinct blob digests (content-addressed identities). When
    /// this is smaller than `total_blob_rows`, the difference is cross-repo
    /// sharing of a content identity (one physical object shared by all
    /// referencing repos on shared backends; an independent copy per
    /// repository on `filesystem`).
    pub distinct_digests: i64,
    /// Sum of `size_bytes` over every `oci_blobs` row. Double-counts
    /// deduplicated blobs once per referencing repository.
    pub logical_bytes: i64,
    /// Sum of `size_bytes` counting each distinct **physical storage
    /// object** exactly once, per the ownership model of
    /// [`BLOB_PROTECTED_BY_REFS_SQL`]: on shared backends (anything other
    /// than `filesystem`) a digest is one object per backend; on
    /// `filesystem` each repository stores its own copy under its
    /// `storage_path`, so the same digest in two filesystem repositories
    /// counts twice.
    pub physical_bytes: i64,
    /// Grace window (hours) applied to the `aged_*` figures below.
    pub grace_hours: i64,
    /// Distinct digests with at least one physical copy older than
    /// `grace_hours` (eligible to be *considered* by a future GC sweep once
    /// a reference table exists). Reporting only.
    pub aged_distinct_digests: i64,
    /// Physical bytes (same physical-object grouping as `physical_bytes`)
    /// older than `grace_hours`.
    pub aged_physical_bytes: i64,
    /// Per-repository logical footprint, largest `logical_bytes` first.
    pub per_repository: Vec<OciBlobRepoFootprint>,
}

/// Storage garbage collection service.
///
/// For cloud backends (S3/Azure/GCS), the shared storage instance handles all
/// deletions directly since storage keys are globally unique. For filesystem,
/// each repository has its own storage directory, so the service resolves the
/// correct backend per repo using the repository's `storage_path`.
pub struct StorageGcService {
    db: PgPool,
    storage_registry: Arc<StorageRegistry>,
    /// Days a soft-deleted artifact stays restorable before GC may reclaim it
    /// (#2072). `0`, the default from [`StorageGcService::new`], keeps the
    /// historical behaviour: reclaimable on the next pass. Set from
    /// `Config::gc_trash_retention_days` via
    /// [`StorageGcService::with_trash_retention_days`].
    trash_retention_days: u32,
    /// Rows per keyset page of every candidate scan (#2524). Always
    /// [`GC_CANDIDATE_PAGE_SIZE`] in production; tests shrink it to exercise
    /// multi-page passes without seeding thousands of rows.
    candidate_page_size: i64,
    /// Opt-in gate for [`StorageGcService::cleanup_orphan_maven_flat_objects`]
    /// (#3431). `false` — the default from [`StorageGcService::new`] — makes
    /// that sweep report-only. Set from `Config::maven_flat_gc_enabled` via
    /// [`StorageGcService::with_maven_flat_gc_enabled`] at every production
    /// entry point (scheduler + admin handlers), so an entry point that
    /// forgets to wire the flag fails SAFE.
    maven_flat_gc_enabled: bool,
    /// Grace window (seconds) shielding both an unreferenced `oci_blobs` row
    /// and a recorded OCI GC candidate from deletion (#1408, #3733). Defaults
    /// to [`MIN_BLOB_AGE_SECS`]; set from `Config::blob_gc_min_age_secs` via
    /// [`StorageGcService::with_min_blob_age_secs`] (#2906).
    min_blob_age_secs: u64,
    /// Per-run budget (#2524); [`GcRunBudget::from_env`] by default.
    run_budget: GcRunBudget,
    /// Storage deletes in flight at once (#2524),
    /// `STORAGE_GC_DELETE_CONCURRENCY`.
    delete_concurrency: usize,
}

#[derive(Debug)]
struct AbandonedOciUploadSession {
    id: Uuid,
    location: StorageLocation,
    storage_keys: Vec<String>,
    bytes_received: i64,
}

#[derive(Debug)]
struct OciUploadCleanupKey {
    id: i64,
    location: StorageLocation,
    storage_key: String,
    /// Sweep-claim token (RowClaimedQueue): `Some` when the row was claimed
    /// for a real (destructive) sweep, `None` for dry-run candidate scans.
    /// The row DELETE and the failure release must present it.
    claim_token: Option<Uuid>,
}

/// Liveness clauses shared by both cleanup-journal sweeps: a storage object is
/// only reclaimable while no live upload part and no committed `oci_blobs` row
/// references it. Written against the bare table name so the fragment composes
/// into an `UPDATE`/`DELETE` on `oci_upload_cleanup_keys`.
const CLEANUP_KEY_SHARED_LIVENESS_SQL: &str = r#"
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_parts p
                WHERE p.storage_key = oci_upload_cleanup_keys.storage_key
              )
              AND NOT EXISTS (
                SELECT 1 FROM oci_blobs b
                WHERE b.storage_key = oci_upload_cleanup_keys.storage_key
              )
              -- #3851: journal rows are per (repository, key), so on a backend
              -- whose repositories share one object namespace another
              -- repository's in-flight push can hold its own row for this
              -- very object. A fresh, un-tombstoned sibling row is a live
              -- push: never delete the bytes under it. Aged siblings are
              -- abandoned uploads themselves and do not block (so two
              -- abandoned rows cannot pin an object forever).
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_cleanup_keys sibling
                WHERE sibling.storage_key = oci_upload_cleanup_keys.storage_key
                  AND sibling.id <> oci_upload_cleanup_keys.id
                  AND sibling.pending_delete_at IS NULL
                  AND GREATEST(sibling.last_registered_at,
                               COALESCE(sibling.storage_write_completed_at, sibling.created_at))
                      >= NOW() - INTERVAL '24 hours'
              )"#;

/// Advisory-lock seed namespacing [`lock_cleanup_journal_key`]'s key hash.
const CLEANUP_JOURNAL_KEY_LOCK_SEED: i64 = 3851;

/// Serialize cleanup-journal registration against a sweep's phase-1 tombstone
/// for one storage key (#3851), for the rest of the caller's transaction.
///
/// Journal rows are per (repository, key), so a push registering a NEW row
/// for a key and a sweep tombstoning ANOTHER repository's row for the same
/// key no longer meet on a shared row lock the way they did under the old
/// global `UNIQUE(storage_key)`. Both sides take this lock first, so each one's
/// next statement sees the other's committed effect: a sweep whose tombstone
/// runs after a registration sees the fresh sibling row and skips the delete;
/// a registration after a tombstone sees it and refuses the push.
pub(crate) async fn lock_cleanup_journal_key(
    conn: &mut sqlx::PgConnection,
    storage_key: &str,
) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, $2))")
        .bind(storage_key)
        .bind(CLEANUP_JOURNAL_KEY_LOCK_SEED)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Committed-key (`storage_write_completed_at IS NOT NULL`) half of the
/// liveness predicate. Deliberately NOT guarded by `s.id = upload_session_id`
/// — see the matching row `DELETE` in
/// [`StorageGcService::cleanup_unreferenced_oci_upload_keys`].
const UNREFERENCED_CLEANUP_KEY_LIVENESS_HEAD_SQL: &str = r#"
              AND storage_write_completed_at IS NOT NULL
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_sessions s
                WHERE s.storage_temp_key = oci_upload_cleanup_keys.storage_key
              )"#;

/// Pending-key (`storage_write_completed_at IS NULL`) half of the liveness
/// predicate. The owning session is re-checked by id as well as by key — see
/// the matching row `DELETE` in
/// [`StorageGcService::reap_pending_oci_upload_cleanup_keys`].
const PENDING_CLEANUP_KEY_LIVENESS_HEAD_SQL: &str = r#"
              AND storage_write_completed_at IS NULL
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_sessions s
                WHERE s.id = oci_upload_cleanup_keys.upload_session_id
                   OR s.storage_temp_key = oci_upload_cleanup_keys.storage_key
              )"#;

/// Which cleanup-journal sweep owns a claimed key, and therefore which
/// liveness predicate must still hold at the instant of its storage delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanupSweepKind {
    /// [`StorageGcService::cleanup_unreferenced_oci_upload_keys`].
    Unreferenced,
    /// [`StorageGcService::reap_pending_oci_upload_cleanup_keys`].
    Pending,
}

impl CleanupSweepKind {
    /// SQL fragment (a chain of `AND` clauses) re-asserted immediately before
    /// this sweep's destructive storage delete. Mirrors the sweep's guarded
    /// row `DELETE` so the pre-delete hook and the post-delete row removal
    /// agree on exactly what "still reclaimable" means (#3085).
    fn liveness_predicate_sql(self) -> String {
        let head = match self {
            Self::Unreferenced => UNREFERENCED_CLEANUP_KEY_LIVENESS_HEAD_SQL,
            Self::Pending => PENDING_CLEANUP_KEY_LIVENESS_HEAD_SQL,
        };
        format!("{head}{CLEANUP_KEY_SHARED_LIVENESS_SQL}")
    }
}

impl StorageGcService {
    /// The registry the service reads and deletes through, for the blob-GC
    /// tick's refs backfill retry (#6970).
    pub(crate) fn storage_registry(&self) -> Arc<StorageRegistry> {
        self.storage_registry.clone()
    }

    pub fn new(db: PgPool, storage_registry: Arc<StorageRegistry>) -> Self {
        Self {
            db,
            storage_registry,
            trash_retention_days: 0,
            candidate_page_size: GC_CANDIDATE_PAGE_SIZE,
            // Fail safe: the orphan Maven flat-object sweep never deletes
            // until a caller explicitly opts in (#3431).
            maven_flat_gc_enabled: false,
            min_blob_age_secs: MIN_BLOB_AGE_SECS,
            // Read here rather than threaded through `Config` so every entry
            // point (scheduler, admin and per-repository endpoints) gets the
            // same budget without each having to remember to pass it.
            run_budget: GcRunBudget::from_env(),
            delete_concurrency: parse_gc_delete_concurrency(
                std::env::var("STORAGE_GC_DELETE_CONCURRENCY")
                    .ok()
                    .as_deref(),
            ),
        }
    }

    /// Override the per-run budget (#2524). Production reads it from the
    /// environment in [`Self::new`]; tests set it directly.
    #[must_use]
    pub fn with_run_budget(mut self, budget: GcRunBudget) -> Self {
        self.run_budget = budget;
        self
    }

    /// Override how many storage deletes run at once (#2524), clamped like
    /// `STORAGE_GC_DELETE_CONCURRENCY`.
    #[must_use]
    pub fn with_delete_concurrency(mut self, concurrency: usize) -> Self {
        self.delete_concurrency = concurrency.clamp(1, STORAGE_GC_DELETE_CONCURRENCY_MAX);
        self
    }

    /// Override the minimum blob age (#2906, `BLOB_GC_MIN_AGE_SECS`). The
    /// value is clamped by [`clamp_min_blob_age_secs`] and governs both the
    /// unreferenced-blob scan and the OCI GC candidate sweep, which guard the
    /// same push-time hazard and must not drift apart.
    #[must_use]
    pub fn with_min_blob_age_secs(mut self, secs: u64) -> Self {
        self.min_blob_age_secs = clamp_min_blob_age_secs(secs);
        self
    }

    /// The minimum blob age this service enforces, as the `BIGINT` both grace
    /// windows bind. The clamp keeps it far below `i64::MAX`.
    fn min_blob_age_bind(&self) -> i64 {
        self.min_blob_age_secs as i64
    }

    /// Opt the orphaned row-less Maven flat-object sweep into live deletion
    /// (#3431). Mirrors `BLOB_GC_ENABLED`: without this the sweep still runs
    /// and reports what it would reclaim, but deletes nothing.
    #[must_use]
    pub fn with_maven_flat_gc_enabled(mut self, enabled: bool) -> Self {
        self.maven_flat_gc_enabled = enabled;
        self
    }

    /// Keep soft-deleted artifacts restorable for `days` days before GC may
    /// reclaim them (#2072, `GC_TRASH_RETENTION_DAYS`). Clamped by
    /// [`clamp_trash_retention_days`]; `0` is the historical behaviour.
    #[must_use]
    pub fn with_trash_retention_days(mut self, days: u32) -> Self {
        self.trash_retention_days = clamp_trash_retention_days(days);
        self
    }

    /// Test seam: shrink the keyset page size so a handful of seeded rows
    /// spans several pages (#2524).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_candidate_page_size(mut self, page_size: i64) -> Self {
        self.candidate_page_size = page_size.max(1);
        self
    }

    /// Get the storage backend for a given storage location.
    pub(crate) fn storage_for_location(
        &self,
        location: &StorageLocation,
    ) -> Result<Arc<dyn StorageBackend>> {
        self.storage_registry.backend_for(location)
    }

    /// Run garbage collection on orphaned storage keys.
    ///
    /// Finds storage keys referenced only by soft-deleted artifacts (no live
    /// artifact shares the same key), deletes the physical file from the
    /// correct storage backend, then hard-deletes the database records.
    ///
    /// Each key is reclaimed in two phases (#2524):
    ///
    /// 1. **Claim**, in a short per-key transaction: re-verify the orphan
    ///    predicate under `FOR UPDATE` row locks so a concurrent restore or
    ///    re-upload that lands between the outer SELECT and this point keeps
    ///    its references (#1180), hard-delete the `promotion_approvals` and
    ///    `artifacts` rows, and journal the key in `oci_gc_candidates`. The
    ///    transaction commits before any storage call.
    /// 2. **Delete**, with no transaction open: re-check the key against every
    ///    reference table (the candidate sweep's predicate), delete the object
    ///    (bounded concurrency), then drop the journal row. A failed delete
    ///    leaves the journal row, and the candidate sweep retries it after the
    ///    grace window. Nothing holds a row lock or a pooled connection across
    ///    an object-store request.
    ///
    /// A pass honours the [`GcRunBudget`] configured for the service.
    pub async fn run_gc(&self, dry_run: bool) -> Result<StorageGcResult> {
        self.run_gc_inner(None, dry_run).await
    }

    /// One scheduled storage-GC tick, gated by the cluster-wide `job_name`
    /// singleton lease (`cluster_work::SchedulerLease`). Every replica's
    /// scheduler independently computes the same cron occurrence, so without
    /// this gate every replica ran `run_gc` at the same instant — confirmed
    /// in production via `pg_stat_activity`: multiple identical copies of the
    /// Maven flat-object orphan scan running concurrently for 20+ minutes,
    /// sharing one `xact_start` (artifact-keeper#3384).
    ///
    /// Returns `true` if this replica won the lease and ran the tick,
    /// `false` if another replica currently holds it (a no-op tick).
    ///
    /// Only the scheduler's automatic tick should call this — the on-demand
    /// admin/per-repo GC endpoints (`storage_gc.rs`) call
    /// `run_gc`/`run_gc_for_repository` directly and must keep working even
    /// while a scheduled tick holds this lease.
    ///
    /// SCOPE (#3503): the lease covers the WHOLE scheduled tick, not just
    /// `run_gc`. `follow_on` is the remainder of the tick — the blob-GC
    /// mark/sweep and the post-GC storage-stats recompute, supplied by the
    /// scheduler — and runs under the same held lease, after `run_gc`,
    /// before release. A replica that loses the lease therefore skips the
    /// tick ENTIRELY instead of skipping `run_gc` and then running the rest
    /// concurrently on every replica (the residual N-times duplication
    /// #3384/#3503 measured). One lease for the whole tick also avoids the
    /// gap where a replica could lose the job between workloads and silently
    /// continue.
    ///
    /// LEASE LOSS (#3502): because one lease now spans the whole tick,
    /// including the destructive blob sweep in `follow_on`, the window in
    /// which this replica can keep deleting after another replica has
    /// legitimately reclaimed the job is the whole tick. So this is an
    /// explicitly named call site of #3084's lease-loss token: the renewal
    /// heartbeat cancels it the moment a renewal reports ownership lost, and
    /// it is handed to `follow_on`, which checks it at each of its phase
    /// boundaries (blob-GC mark, blob-GC sweep, stats recompute). A tick that
    /// loses its lease abandons the workloads it has not started rather than
    /// racing the new owner through blob deletion.
    ///
    /// This method changes WHO runs the sweep, never WHAT it deletes. The
    /// `MAVEN_FLAT_GC_ENABLED` opt-in gate (#3431) lives further in, in
    /// `cleanup_orphan_maven_flat_objects`, and is reached through
    /// `run_gc(false)` exactly as it is from the on-demand endpoints. The
    /// blob-GC dry-run/readiness gating likewise stays where it was, inside
    /// the scheduler's `follow_on` closure — the lease decides who runs,
    /// never whether deletion is enabled.
    pub(crate) async fn run_scheduled_tick<F, Fut>(&self, job_name: &str, follow_on: F) -> bool
    where
        F: FnOnce(tokio_util::sync::CancellationToken) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        self.run_scheduled_tick_with_ttl(job_name, STORAGE_GC_LEASE_TTL_SECS, follow_on)
            .await
    }

    /// TTL seam for [`Self::run_scheduled_tick`]. The production TTL is an
    /// hour, which puts the renewal heartbeat 30 minutes out; a test that
    /// needs a real heartbeat — and therefore a real lease-loss cancellation
    /// — passes a TTL at the renewal loop's 5-second floor instead.
    async fn run_scheduled_tick_with_ttl<F, Fut>(
        &self,
        job_name: &str,
        ttl_secs: f64,
        follow_on: F,
    ) -> bool
    where
        F: FnOnce(tokio_util::sync::CancellationToken) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let Some(lease) = crate::services::cluster_work::try_acquire_scheduler_lease_quiet(
            &self.db, job_name, ttl_secs,
        )
        .await
        else {
            tracing::debug!("Another replica owns the storage GC lease; skipping tick");
            return false;
        };
        // A pass can outlive the fixed TTL on a large registry; keep the
        // lease alive for as long as this one runs. `lease_lost` fires if a
        // renewal reports the claim reassigned (#3502/#3084); dropping the
        // guard only stops the heartbeat, so the token is the only way the
        // tick learns it no longer owns the job.
        let (lease_renewal, lease_lost) =
            lease.spawn_renewal_with_cancellation(self.db.clone(), ttl_secs);

        tracing::info!("Running scheduled storage garbage collection");

        match self.run_gc(false).await {
            Ok(result) => {
                // run_gc logs the pass's summary line (#5656).
                if result.storage_keys_deleted > 0 {
                    crate::services::metrics_service::record_cleanup(
                        "storage_gc",
                        result.artifacts_removed as u64,
                    );
                }
                if !result.errors.is_empty() {
                    tracing::warn!("Storage GC completed with {} errors", result.errors.len());
                    // Surface the actual messages, not just the count, so the
                    // orchestration-layer log is actionable.
                    for err in &result.errors {
                        tracing::warn!(gc_error = %err, "Storage GC error");
                    }
                }
            }
            Err(e) => {
                tracing::warn!("Storage garbage collection failed: {}", e);
            }
        }

        // #3503: the rest of the scheduled tick (blob-GC mark + sweep and the
        // post-GC storage-stats recompute) runs under the SAME lease so the
        // whole tick has exactly one owner per occurrence.
        //
        //
        // #3502: the follow-on is handed the lease-loss token and stops at
        // its own phase boundaries. It is where blob deletion happens, so a
        // tick that has lost the job must not sweep behind the new owner.
        // The check lives there rather than being duplicated here: the first
        // phase boundary is reached before any of the remaining work starts,
        // so a token already fired by the time `run_gc` returned skips the
        // whole follow-on regardless.
        follow_on(lease_lost).await;

        drop(lease_renewal);
        lease.release(&self.db).await;
        true
    }

    /// Repository-scoped variant of [`Self::run_gc`] (web #708).
    ///
    /// Every candidate scan is filtered to rows owned by `repository_id`:
    /// soft-deleted artifacts in this repository (main sweep), this
    /// repository's abandoned OCI upload sessions, its orphaned upload
    /// cleanup keys, and its orphaned Maven flat-object attribution rows.
    ///
    /// The orphan *predicates* are deliberately NOT narrowed: a storage key
    /// is only ever reclaimed when no live artifact, tag, blob, or manifest
    /// reference exists for it anywhere on the instance. A dry run therefore
    /// reports "bytes reclaimable now, attributable to this repository" —
    /// honest under cross-repo dedup because a shared blob still referenced
    /// by another repository never appears in the candidate set. On a shared
    /// (cloud) backend a live (non-dry-run) run hard-deletes every
    /// repository's soft-deleted rows for a reclaimed key — exactly what the
    /// instance-wide pass would do for the same key — so per-repo scoping
    /// can never strand or prematurely delete another tenant's data.
    pub async fn run_gc_for_repository(
        &self,
        repository_id: Uuid,
        dry_run: bool,
    ) -> Result<StorageGcResult> {
        self.run_gc_inner(Some(repository_id), dry_run).await
    }

    async fn run_gc_inner(
        &self,
        repo_scope: Option<Uuid>,
        dry_run: bool,
    ) -> Result<StorageGcResult> {
        let gc_started = std::time::Instant::now();
        let mut result = empty_gc_result(dry_run);
        let mut meter = GcBudgetMeter::new(self.run_budget);

        // Keyset-paged candidate selection (#2524): at most one page of
        // orphan keys is held in memory at a time, and the cursor (the last
        // key of the page) strictly advances, so a key that is skipped (no
        // longer orphan, storage error) is not re-read in the same pass.
        let mut cursor = OrphanKeyCursor::default();
        let mut first_page = true;
        'pages: loop {
            if meter.exhausted(&mut result) {
                break;
            }
            let page = match self.select_orphans_page(repo_scope, &cursor).await {
                Ok(page) => page,
                Err(e) => {
                    record_page_error(&mut result, first_page, "select orphan keys", e)?;
                    break;
                }
            };
            for chunk in page.chunks(GC_DELETE_CHUNK) {
                let mut claimed = Vec::new();
                for row in chunk {
                    if meter.exhausted(&mut result) {
                        self.finish_claimed_deletes(claimed, &mut result).await;
                        break 'pages;
                    }
                    let bytes: i64 = row.try_get("total_bytes").unwrap_or(0);
                    if dry_run {
                        let count: i64 = row.try_get("artifact_count").unwrap_or(0);
                        accumulate_dry_run(&mut result, bytes, count);
                        meter.charge(bytes);
                    } else if let Some(keys) = self.claim_orphan_key(row, &mut result).await {
                        if !keys.is_empty() {
                            meter.charge(bytes);
                        }
                        claimed.extend(keys);
                    }
                }
                self.finish_claimed_deletes(claimed, &mut result).await;
            }
            match continue_paging(
                &page,
                self.candidate_page_size,
                OrphanKeyCursor::from_row,
                &mut result,
            ) {
                Some(next) => cursor = next,
                None => break,
            }
            first_page = false;
        }

        // Run each OCI cleanup sweep independently so a failure in one does
        // not skip the others. Each sweep already isolates per-key errors
        // into `result.errors`; here we capture a failure of the sweep's
        // own setup query (e.g. the candidate SELECT) the same way instead
        // of `?`-propagating out of run_gc and aborting later sweeps. Every
        // sweep shares the pass's budget and stops claiming once it is spent.
        if let Err(e) = self
            .cleanup_abandoned_oci_uploads(repo_scope, dry_run, &mut meter, &mut result)
            .await
        {
            let msg = format_gc_error(
                "run abandoned OCI upload cleanup",
                "<sweep>",
                &e.to_string(),
            );
            tracing::warn!("{}", msg);
            result.errors.push(msg);
        }
        if let Err(e) = self
            .cleanup_unreferenced_oci_upload_keys(repo_scope, dry_run, &mut result)
            .await
        {
            let msg = format_gc_error(
                "run unreferenced OCI upload cleanup-key sweep",
                "<sweep>",
                &e.to_string(),
            );
            tracing::warn!("{}", msg);
            result.errors.push(msg);
        }
        if let Err(e) = self
            .reap_pending_oci_upload_cleanup_keys(repo_scope, dry_run, &mut result)
            .await
        {
            let msg = format_gc_error(
                "run pending OCI upload cleanup-key reaper",
                "<sweep>",
                &e.to_string(),
            );
            tracing::warn!("{}", msg);
            result.errors.push(msg);
        }
        if let Err(e) = self
            .cleanup_oci_gc_candidates(repo_scope, dry_run, &mut meter, &mut result)
            .await
        {
            let msg = format_gc_error(
                "run OCI delete-orphan candidate sweep",
                "<sweep>",
                &e.to_string(),
            );
            tracing::warn!("{}", msg);
            result.errors.push(msg);
        }
        if let Err(e) = self
            .cleanup_orphan_maven_flat_objects(repo_scope, dry_run, &mut meter, &mut result)
            .await
        {
            let msg = format_gc_error(
                "run orphan Maven flat-object sweep",
                "<sweep>",
                &e.to_string(),
            );
            tracing::warn!("{}", msg);
            result.errors.push(msg);
        }

        // One summary line per live (not dry-run) pass, also when it found
        // nothing: a scheduled pass used to log only "Running scheduled
        // storage garbage collection", which did not say whether it finished
        // or what it did (#5656). Dry runs answer their caller instead.
        if !dry_run {
            tracing::info!(
                storage_keys_deleted = result.storage_keys_deleted,
                artifacts_removed = result.artifacts_removed,
                bytes_freed = result.bytes_freed,
                errors = result.errors.len(),
                budget_exhausted = result.budget_exhausted.as_deref().unwrap_or(""),
                elapsed_ms = u64::try_from(gc_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "Storage GC complete: deleted {} keys, removed {} artifacts, freed {} bytes",
                result.storage_keys_deleted,
                result.artifacts_removed,
                result.bytes_freed
            );
        }
        self.publish_journal_backlog().await;

        Ok(result)
    }

    /// Phase 1 for one orphan-candidate storage key (#2524): the #1180 locked
    /// re-check, the row hard-deletes and the journal entry, in one short
    /// transaction that commits before any storage call. Returns the deletes
    /// to run (the key, plus any row-less Maven checksum sidecars), an empty
    /// list for a proxy-cache key whose object this sweep does not own, or
    /// `None` when the key was skipped or failed (recorded in `result`).
    ///
    /// What the row lock used to protect across the delete is still covered:
    /// a restore or a path-scoped re-upload that updates one of these rows
    /// blocks on the lock and, once this commits, finds the row gone, exactly
    /// as when the delete ran inside the transaction. A new row sharing the
    /// key is caught by the re-check the storage phase runs immediately
    /// before the delete, which is the same window the in-transaction delete
    /// had (the lock never blocked an INSERT of a new row).
    async fn claim_orphan_key(
        &self,
        row: &sqlx::postgres::PgRow,
        result: &mut StorageGcResult,
    ) -> Option<Vec<ClaimedDelete>> {
        let storage_key: String = row.try_get("storage_key").unwrap_or_default();
        let storage_backend: String = row.try_get("storage_backend").unwrap_or_default();
        let storage_path: String = row.try_get("storage_path").unwrap_or_default();
        let bytes: i64 = row.try_get("total_bytes").unwrap_or(0);

        // Resolve the correct storage backend for this repo
        let location = StorageLocation {
            backend: storage_backend.clone(),
            path: storage_path.clone(),
        };
        let storage = match self.storage_for_location(&location) {
            Ok(s) => s,
            Err(e) => {
                let msg = format_gc_error("resolve storage", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        };

        // Begin a per-key transaction. The transaction holds row locks on
        // the matching `artifacts` rows from `is_still_orphan`'s FOR UPDATE
        // clause through the DB row deletes and the journal write. Any writer
        // trying to flip `is_deleted = false` is blocked behind the lock. It
        // commits before the storage delete (#2524).
        let mut tx = match self.db.begin().await {
            Ok(t) => t,
            Err(e) => {
                let msg = format_gc_error("begin gc tx", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        };

        // Re-verify the orphan predicate inside the tx, taking a row
        // lock on the matching artifact rows. If a concurrent push has
        // landed a live reference (`oci_tags`, `oci_blobs`,
        // `oci_manifest_refs` parent re-tag, or a new live artifact
        // sharing the key), this returns `false` and the GC pass
        // skips the key to revisit on the next run.
        let locked_ids = match is_still_orphan(
            &mut tx,
            &storage_key,
            &storage_backend,
            &storage_path,
            self.trash_retention_days,
        )
        .await
        {
            Ok(Some(ids)) => ids,
            Ok(None) => {
                let _ = tx.rollback().await;
                tracing::debug!(
                    storage_key = storage_key.as_str(),
                    "GC skipped key: no longer orphan after row-lock re-check"
                );
                return None;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                let msg = format_gc_error("re-check orphan", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        };

        // Proxy-cache content is NOT this sweep's to reclaim (#3368). A
        // soft-deleted `artifacts` row can carry a `proxy-cache/` key: legacy
        // rows from before the proxy catalog was split out (#1278). The key is
        // derived purely from `(repo_key, path)`, so the object such a row
        // names is the SAME object a live `proxy_cache_artifacts` row points
        // at, and this predicate never consults that catalog: deleting it
        // would destroy a live cache entry and leave a dangling catalog row
        // whose `size_bytes` only clears on the next fetch. Proxy-cache
        // objects are reclaimed by `purge_repo_cache` and by TTL/lifecycle
        // expiry.
        //
        // The stale `artifacts` ROW is still reclaimed below, which is the
        // point of skipping only the delete rather than excluding the key from
        // the candidate scan: the row is a redundant second reference to an
        // object the proxy catalog owns, and leaving it behind would make
        // these rows unreclaimable. Apart from an explicit trash purge, the
        // hard-delete here is the only reaper of soft-deleted `artifacts` rows.
        let is_cache_object =
            crate::services::proxy_service::ProxyService::is_proxy_cache_key(&storage_key);

        // Delete promotion_approvals (no CASCADE on this FK)
        if let Err(e) = sqlx::query(
            r#"
            DELETE FROM promotion_approvals
            WHERE artifact_id IN (
                SELECT a.id FROM artifacts a
                JOIN repositories r ON r.id = a.repository_id
                WHERE a.storage_key = $1 AND a.is_deleted = true
                  AND r.storage_backend = $2
                  AND (r.storage_backend <> 'filesystem' OR r.storage_path = $3)
                  AND a.id = ANY($4)
            )
            "#,
        )
        .bind(&storage_key)
        .bind(&storage_backend)
        .bind(&storage_path)
        .bind(&locked_ids)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            let msg = format_gc_error("delete promotion_approvals", &storage_key, &e.to_string());
            tracing::warn!("{}", msg);
            result.errors.push(msg);
            return None;
        }

        // Hard-delete artifact records (cascades to child tables).
        // `RETURNING` feeds the catalog prune below: this and a trash
        // purge are the only reapers of soft-deleted `artifacts` rows, so
        // they are the only places a `packages` / `package_versions` row
        // may be removed (#3660) — a soft delete must stay restorable.
        //
        // Both deletes are scoped exactly like `is_still_orphan`'s lock and
        // re-check (same backend; same `storage_path` on filesystem). Keys are
        // content-addressed, so another scope can hold a row with this key
        // that was never locked or re-checked here: a trashed row still
        // inside its retention window, or one whose own object lives under a
        // different filesystem root. Deleting it would empty that scope's
        // trash entry and strand its object with no row (#2072). Only the rows
        // `is_still_orphan` locked and checked go (#6968 G4): one committed
        // and trashed since is still inside its retention window.
        let purged: Vec<ReclaimedRow> = match sqlx::query_as(
            "DELETE FROM artifacts a USING repositories r \
             WHERE r.id = a.repository_id AND a.storage_key = $1 AND a.is_deleted = true \
               AND r.storage_backend = $2 \
               AND (r.storage_backend <> 'filesystem' OR r.storage_path = $3) \
               AND a.id = ANY($4) \
             RETURNING a.repository_id, a.path, a.name, a.version, a.checksum_sha256, r.format",
        )
        .bind(&storage_key)
        .bind(&storage_backend)
        .bind(&storage_path)
        .bind(&locked_ids)
        .fetch_all(&mut *tx)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                let msg = format_gc_error("hard-delete artifacts", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        };

        // GHSA-2f3m-rx6c-qp6f: the trash row was the only record of a
        // deleted release, and publish checks refuse other bytes for it only
        // while the row exists. Record the releases among the purged rows in
        // this transaction, so the coordinate stays reserved; not recorded,
        // the rows stay (a failure here must not free a release).
        if !is_cache_object {
            if let Err(e) = release_ledger::record_reclaimed(&mut tx, &purged).await {
                let _ = tx.rollback().await;
                let msg =
                    format_gc_error("record reclaimed releases", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        }

        // Drop the catalog rows the purged artifacts backed, so the
        // Packages page's `total` stops counting rows whose bytes are
        // gone for good. Best-effort: a prune failure must not strand
        // the reclaim, and the read-path filter hides the row anyway.
        for row in &purged {
            if let Err(e) = crate::services::package_service::prune_catalog_for_purged_artifact(
                &mut tx,
                row.repository_id,
                &row.checksum_sha256,
            )
            .await
            {
                tracing::warn!("GC could not prune catalog rows for {}: {}", storage_key, e);
            }
        }

        let mut claimed = Vec::new();
        if !is_cache_object {
            // Sidecars ride along (#2668); see `claim_key_with_sidecars`.
            match claim_key_with_sidecars(
                &mut tx,
                &storage,
                &location,
                &storage_key,
                GcSweep::OrphanKeys,
                bytes,
            )
            .await
            {
                Ok(keys) => claimed.extend(keys),
                Err((operation, e)) => {
                    let _ = tx.rollback().await;
                    let msg = format_gc_error(operation, &storage_key, &e.to_string());
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    return None;
                }
            }
        } else {
            tracing::debug!(
                storage_key = storage_key.as_str(),
                "GC reclaiming the stale artifacts row only; the object belongs to the \
                 proxy cache catalog and is left for purge_repo_cache / lifecycle expiry"
            );
        }

        if let Err(e) = tx.commit().await {
            let msg = format_gc_error("commit gc tx", &storage_key, &e.to_string());
            tracing::warn!("{}", msg);
            result.errors.push(msg);
            return None;
        }

        // The rows are gone for good now, whatever the storage phase does:
        // a failed delete is retried from the journal, never by resurrecting
        // the rows.
        result.artifacts_removed += purged.len() as i64;
        Some(claimed)
    }

    /// Phase 2 of every two-phase sweep (#2524): run the claimed storage
    /// deletes with at most `delete_concurrency` in flight, then fold the
    /// outcomes into `result` and the `ak_storage_gc_*` counters. Runs with no
    /// transaction open and no connection held between statements.
    async fn finish_claimed_deletes(
        &self,
        claimed: Vec<ClaimedDelete>,
        result: &mut StorageGcResult,
    ) {
        use futures::StreamExt;
        if claimed.is_empty() {
            return;
        }
        let outcomes: Vec<(ClaimedDelete, DeleteOutcome)> = futures::stream::iter(claimed)
            .map(|c| async move {
                let outcome = self.finish_one_claimed_delete(&c).await;
                (c, outcome)
            })
            .buffer_unordered(self.delete_concurrency)
            .collect()
            .await;
        for (c, outcome) in outcomes {
            let sweep = c.sweep.label();
            match outcome {
                DeleteOutcome::Deleted { journal_error } => {
                    metrics::counter!("ak_storage_gc_objects_deleted_total", "sweep" => sweep)
                        .increment(1);
                    metrics::counter!("ak_storage_gc_bytes_freed_total", "sweep" => sweep)
                        .increment(c.bytes.max(0) as u64);
                    if c.counts_as_key {
                        result.storage_keys_deleted += 1;
                        result.bytes_freed += c.bytes;
                    }
                    if c.sweep == GcSweep::Blobs {
                        // Audit log: blob deletion is irreversible, so this
                        // trail is the operator's record of what GC reclaimed.
                        tracing::info!(
                            storage_key = c.storage_key.as_str(),
                            size_bytes = c.bytes,
                            "Blob GC: swept marked orphan blob"
                        );
                    }
                    if let Some(msg) = journal_error {
                        tracing::warn!("{}", msg);
                        result.errors.push(msg);
                    }
                }
                DeleteOutcome::StillReferenced => {
                    metrics::counter!("ak_storage_gc_deletes_skipped_live_total", "sweep" => sweep)
                        .increment(1);
                    tracing::info!(
                        storage_key = c.storage_key.as_str(),
                        sweep,
                        "Storage GC: key gained a reference after its claim; object kept"
                    );
                }
                DeleteOutcome::LeaseLost(msg) => {
                    metrics::counter!("ak_storage_gc_deletes_skipped_lease_total", "sweep" => sweep)
                        .increment(1);
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                }
                DeleteOutcome::Failed(msg) => {
                    metrics::counter!("ak_storage_gc_delete_failures_total", "sweep" => sweep)
                        .increment(1);
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                }
            }
        }
    }

    /// Phase 2 of a trash purge (#6968), after its transaction committed:
    /// the GC delete phase for the claimed keys. Whether the base object was
    /// deleted; a key found referenced is kept, and a failed delete is left
    /// journaled for the candidate sweep to retry.
    pub(crate) async fn finish_trash_purge(&self, claim: TrashPurgeClaim) -> bool {
        let mut base_deleted = false;
        for c in &claim.claimed {
            match self.finish_one_claimed_delete(c).await {
                DeleteOutcome::Deleted { journal_error } => {
                    base_deleted |= c.counts_as_key;
                    if let Some(msg) = journal_error {
                        tracing::warn!("{}", msg);
                    }
                }
                DeleteOutcome::StillReferenced => {}
                DeleteOutcome::LeaseLost(msg) | DeleteOutcome::Failed(msg) => {
                    tracing::warn!("Trash purge: {}", msg)
                }
            }
        }
        base_deleted
    }

    /// Re-check, delete and finish one claimed delete (see
    /// [`Self::finish_claimed_deletes`]).
    async fn finish_one_claimed_delete(&self, c: &ClaimedDelete) -> DeleteOutcome {
        // Idempotent re-check, as close to the delete as it can be: a
        // reference that appeared after the claim (a new live row sharing a
        // content-addressed key, another repository's blob row) keeps the
        // object. An error here proves nothing, so the object is kept too.
        let referenced = match c.journal {
            DeleteJournal::Candidate {
                orphan_key: false, ..
            } => candidate_is_still_referenced(&self.db, &c.storage_key, &c.scope).await,
            DeleteJournal::Candidate {
                orphan_key: true, ..
            } => claimed_orphan_key_is_still_referenced(&self.db, &c.storage_key, &c.scope).await,
            DeleteJournal::CleanupKey { id, .. } => {
                tombstoned_key_is_still_referenced(&self.db, &c.storage_key, &c.scope, id).await
            }
            DeleteJournal::External => Ok(false),
        };
        match referenced {
            Ok(false) => {}
            Ok(true) => {
                if let Err(e) = self.finish_journal(c).await {
                    tracing::warn!(
                        storage_key = c.storage_key.as_str(),
                        error = %e,
                        "Storage GC: could not drop the journal row of a key found live"
                    );
                }
                return DeleteOutcome::StillReferenced;
            }
            Err(e) => {
                let msg = format_gc_error("re-check claimed key", &c.storage_key, &e.to_string());
                self.release_journal(c, &msg).await;
                return DeleteOutcome::Failed(msg);
            }
        }

        // An already-absent object is success (#1660): a retry after a crash
        // between the delete and the journal cleanup must finish, not fail
        // forever. The cloud backends already map NotFound to Ok.
        //
        // The delete runs only within this claim's lease (#6968 G3): once the
        // lease lapses, an upload of the same bytes commits again and the
        // re-check above no longer covers it.
        let outcome = match c.journal {
            DeleteJournal::External => match c.storage.delete(&c.storage_key).await {
                Ok(()) | Err(AppError::NotFound(_)) => LeasedDelete::Deleted,
                Err(e) => LeasedDelete::Failed(e.to_string()),
            },
            _ => match self.delete_lease_time_left(c).await {
                Ok(left) => delete_within_lease(c.storage.as_ref(), &c.storage_key, left).await,
                Err(e) => {
                    let msg = format_gc_error("read delete lease", &c.storage_key, &e.to_string());
                    self.release_journal(c, &msg).await;
                    return DeleteOutcome::Failed(msg);
                }
            },
        };
        match outcome {
            LeasedDelete::Deleted => {}
            LeasedDelete::LeaseLost => {
                let msg = format_gc_error(
                    "delete storage key",
                    &c.storage_key,
                    "its delete lease lapsed or was taken over before the delete; object kept",
                );
                // Clears the lease only if it is still this claim's (a lapsed
                // one holds nothing up any more).
                self.release_journal(c, &msg).await;
                return DeleteOutcome::LeaseLost(msg);
            }
            LeasedDelete::Failed(e) => {
                let msg = format_gc_error("delete storage key", &c.storage_key, &e);
                self.release_journal(c, &msg).await;
                return DeleteOutcome::Failed(msg);
            }
            // The request may still land: keep the lease until it lapses.
            LeasedDelete::TimedOut(e) => {
                return DeleteOutcome::Failed(format_gc_error(
                    "delete storage key",
                    &c.storage_key,
                    &e,
                ));
            }
        }

        let journal_error = self.finish_journal(c).await.err().map(|e| {
            format_gc_error(
                "remove gc journal row",
                &c.storage_key,
                &format!("{e}; the object is gone and a later pass drops the row"),
            )
        });
        DeleteOutcome::Deleted { journal_error }
    }

    /// Time left on the lease a claimed delete holds (#6968 G3): its
    /// `oci_gc_candidates` lease, or its cleanup-key claim, which the OCI push
    /// path honours the same way. `None` when the claim no longer holds it.
    async fn delete_lease_time_left(
        &self,
        c: &ClaimedDelete,
    ) -> sqlx::Result<Option<std::time::Duration>> {
        match c.journal {
            DeleteJournal::Candidate { id, leased_at, .. } => {
                candidate_lease_time_left(&self.db, id, leased_at).await
            }
            DeleteJournal::CleanupKey { id, token } => {
                let left: Option<f64> = sqlx::query_scalar(
                    "SELECT EXTRACT(EPOCH FROM (claim_expires_at - clock_timestamp()))::float8 \
                     FROM oci_upload_cleanup_keys \
                     WHERE id = $1 AND claim_token = $2 AND claim_expires_at IS NOT NULL",
                )
                .bind(id)
                .bind(token)
                .fetch_optional(&self.db)
                .await?;
                Ok(left.map(|secs| std::time::Duration::from_secs_f64(secs.max(0.0))))
            }
            DeleteJournal::External => Ok(None),
        }
    }

    /// Remove a claimed delete's journal row once it is settled (object gone,
    /// or the key found live again).
    async fn finish_journal(&self, c: &ClaimedDelete) -> sqlx::Result<()> {
        match c.journal {
            // Only the lease this claim stamped (#6968): another writer of
            // the same slot (a GC claim, a trash purge) may have taken it
            // over, and dropping its row would let an upload commit a row for
            // bytes that writer is about to delete. It drops the row itself.
            DeleteJournal::Candidate { id, leased_at, .. } => {
                sqlx::query(
                    "DELETE FROM oci_gc_candidates \
                     WHERE id = $1 AND leased_at IS NOT DISTINCT FROM $2",
                )
                .bind(id)
                .bind(leased_at)
                .execute(&self.db)
                .await?;
            }
            DeleteJournal::CleanupKey { id, token } => {
                sqlx::query(
                    "DELETE FROM oci_upload_cleanup_keys WHERE id = $1 AND claim_token = $2",
                )
                .bind(id)
                .bind(token)
                .execute(&self.db)
                .await?;
            }
            DeleteJournal::External => {}
        }
        Ok(())
    }

    /// Leave a failed claimed delete retryable. A candidate row stays (the
    /// candidate sweep retries it after the grace window, which `recorded_at`
    /// still measures) with its lease cleared, so the upload commit guard stops
    /// refusing this content for the rest of the lease window (#5168). A
    /// cleanup-key tombstone has its claim lapsed with the error recorded, so
    /// pushes of the digest are no longer refused and the unreferenced
    /// cleanup-key sweep retries the object.
    ///
    /// The candidate's lease is cleared only if it is still the one this claim
    /// stamped. Another GC claim or a repository-delete purge can take the slot
    /// over while this delete runs; its delete may be about to land, and
    /// clearing its lease would let an upload commit a row for the bytes it is
    /// removing. A failure to clear leaves the lease to age out, which only
    /// holds uploads up.
    async fn release_journal(&self, c: &ClaimedDelete, error: &str) {
        match c.journal {
            DeleteJournal::Candidate { id, leased_at, .. } => {
                let _ = sqlx::query(
                    "UPDATE oci_gc_candidates SET leased_at = NULL \
                     WHERE id = $1 AND leased_at = $2",
                )
                .bind(id)
                .bind(leased_at)
                .execute(&self.db)
                .await;
            }
            DeleteJournal::CleanupKey { id, token } => {
                let _ = sqlx::query(
                    "UPDATE oci_upload_cleanup_keys SET last_error = $3, claim_expires_at = NOW() \
                     WHERE id = $1 AND claim_token = $2",
                )
                .bind(id)
                .bind(token)
                .bind(error)
                .execute(&self.db)
                .await;
            }
            DeleteJournal::External => {}
        }
    }

    /// Export the GC journal backlogs (#2524, #7434): `ak_storage_gc_journal_rows` (the
    /// `oci_gc_candidates` rows waiting for a sweep, including deletes that
    /// failed and are waiting to be retried) and
    /// `ak_storage_gc_journal_oldest_age_seconds`, plus the eligible upload cleanup
    /// count and age. Both measurements are independent and best-effort.
    async fn publish_journal_backlog(&self) {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS rows, \
                    COALESCE(EXTRACT(EPOCH FROM NOW() - MIN(recorded_at)), 0)::DOUBLE PRECISION \
                        AS oldest \
               FROM oci_gc_candidates",
        )
        .fetch_one(&self.db)
        .await;
        if let Ok(row) = row {
            let rows: i64 = row.try_get("rows").unwrap_or(0);
            let oldest: f64 = row.try_get("oldest").unwrap_or(0.0);
            metrics::gauge!("ak_storage_gc_journal_rows").set(rows as f64);
            metrics::gauge!("ak_storage_gc_journal_oldest_age_seconds").set(oldest.max(0.0));
        }

        // Count both families in one snapshot, including work leased by another
        // worker. Split the pending session guard into two anti-joins so each
        // lookup can use its own index even with many open sessions.
        let sql = format!(
            r#"
            SELECT COUNT(*),
                   COALESCE(EXTRACT(EPOCH FROM NOW() - MIN(oci_upload_cleanup_keys.created_at)), 0)::DOUBLE PRECISION
            FROM (
                SELECT c.id, c.repository_id, c.storage_key, c.created_at
                FROM oci_upload_cleanup_keys c
                WHERE {completed}
                UNION ALL
                SELECT c.id, c.repository_id, c.storage_key, c.created_at
                FROM oci_upload_cleanup_keys c
                WHERE {pending}
                  AND NOT EXISTS (
                      SELECT 1 FROM oci_upload_sessions s WHERE s.id = c.upload_session_id
                  )
            ) AS oci_upload_cleanup_keys
            JOIN repositories r ON r.id = oci_upload_cleanup_keys.repository_id
            WHERE NOT EXISTS (
                SELECT 1 FROM oci_upload_sessions s
                WHERE s.storage_temp_key = oci_upload_cleanup_keys.storage_key
            )
            {CLEANUP_KEY_SHARED_LIVENESS_SQL}
            "#,
            completed = OciCleanupKeyFamily::Unreferenced.age_predicate_sql(),
            pending = OciCleanupKeyFamily::Pending.age_predicate_sql(),
        );
        match sqlx::query_as::<_, (i64, f64)>(sqlx::AssertSqlSafe(sql))
            .fetch_one(&self.db)
            .await
        {
            Ok((rows, oldest)) => {
                metrics::gauge!("ak_storage_gc_upload_cleanup_rows").set(rows as f64);
                metrics::gauge!("ak_storage_gc_upload_cleanup_oldest_age_seconds")
                    .set(oldest.max(0.0));
            }
            Err(error) => tracing::warn!(%error, "Failed to measure OCI upload cleanup backlog"),
        }
    }

    /// Reclaim OCI blob layers that no live manifest references (#1408).
    ///
    /// Deletion design originated in #1409; this rebuilds it on top of the
    /// merged `manifest_blob_refs` table + backfill (#1641/#1635).
    ///
    /// Iterates `oci_blobs` rows whose digest has zero matching rows in
    /// `manifest_blob_refs` and deletes both the storage object and the DB
    /// row.
    ///
    /// The orphan predicate is **backend-aware** (see
    /// [`BLOB_PROTECTED_BY_REFS_SQL`]). Blob storage is content-addressed
    /// under `oci-blobs/<digest>`: on cloud backends (S3/Azure/GCS) that
    /// key is one shared object across every repo on the bucket, so a
    /// reference from ANY same-backend repo protects it and orphan-ness is
    /// scoped per digest cross-repo — deleting per `(repo, digest)` would
    /// destroy a blob other repos still serve (`BLOB_UNKNOWN` on pull). On
    /// filesystem each repo roots its own tree, so the key is a distinct
    /// file per repo and orphan-ness is scoped to the same `storage_path`.
    /// This mirrors the cloud/filesystem branch of `ORPHAN_PREDICATE_SQL`.
    ///
    /// Grace period (`MIN_BLOB_AGE_SECS` by default, `BLOB_GC_MIN_AGE_SECS`
    /// when configured, #2906) shields in-flight pushes: a
    /// client first uploads blobs, then PUTs the manifest, which writes the
    /// matching `manifest_blob_refs` rows. Between those two steps the blob
    /// is "orphan" in the strict sense; skipping rows younger than the
    /// grace period covers the typical push window without serializing push
    /// throughput on a global lock.
    ///
    /// Deletion is **two-phase mark-and-sweep** (#1660): [`run_blob_gc_mark`]
    /// stamps `pending_delete_at` on aged orphan candidates under a per-row
    /// `FOR UPDATE` lock (no storage I/O), and [`run_blob_gc_sweep`] later
    /// deletes the storage object then the row (still under the lock) for
    /// blobs marked past the sweep-grace window and still orphan. The mark and
    /// the push-path resurrection (which clears the marker) serialize on the
    /// same `oci_blobs` row lock the push takes (#1610/#2190), so a blob
    /// re-adopted in the mark→sweep window is un-marked and skipped by the
    /// sweep — closing the commit-then-delete TOCTOU without moving storage
    /// deletion outside a row lock. This convenience wrapper runs both phases
    /// back-to-back with a zero sweep-grace so a single call still reclaims an
    /// aged orphan; the scheduler drives the phases on independent cadences
    /// with a real grace window.
    ///
    /// SAFETY: callers (the scheduler) must additionally gate the live pass
    /// behind
    /// [`manifest_blob_refs_backfill::any_live_manifest_missing_refs`] and
    /// an explicit operator opt-in; this method itself only enforces the
    /// grace window and the per-row locked re-check. Every deletion is
    /// audit-logged at INFO with the digest and freed byte count.
    ///
    /// [`run_blob_gc_mark`]: Self::run_blob_gc_mark
    /// [`run_blob_gc_sweep`]: Self::run_blob_gc_sweep
    pub async fn run_blob_gc(&self, dry_run: bool) -> Result<StorageGcResult> {
        if dry_run {
            // Dry-run is strictly read-only: report the candidate orphan set
            // (Phase A's would-mark set) without writing or clearing any
            // marker and without any storage I/O.
            return self.run_blob_gc_mark(true).await;
        }

        // Apply mode: mark aged orphans, then immediately sweep with a zero
        // grace so a single call reclaims a steady orphan (the mark commits
        // before the sweep selects, so its `pending_delete_at` is already in
        // the past). The two passes go through the marker so the crash-safety
        // and push-resurrection invariants hold even on this combined path.
        let mark = self.run_blob_gc_mark(false).await?;
        let mut result = self.run_blob_gc_sweep(false, 0).await?;
        // Surface any marking errors alongside the sweep's. The reclaimed
        // counters stay the sweep's (marking deletes nothing), so
        // `storage_keys_deleted` keeps meaning "objects actually removed".
        result.errors.extend(mark.errors);
        Ok(result)
    }

    /// Phase A of two-phase blob GC — **mark**. Selects aged orphan
    /// candidates ([`select_orphan_blobs`]) and, under the same per-row
    /// `FOR UPDATE` lock the push path takes (#1610/#2190), re-checks
    /// orphan-ness and stamps `pending_delete_at = NOW()`. It performs **no
    /// storage I/O**: the object stays present, so a marked-but-not-yet-swept
    /// blob is never a dangling reference, and the blob is orphan so nothing
    /// pulls it anyway.
    ///
    /// A concurrent re-push that re-adopts a marked blob clears the marker
    /// under the same lock (`persist_tag_and_refs` / finalize
    /// `ON CONFLICT DO UPDATE`, #1660 PR1), so a blob that becomes live again
    /// is resurrected and the later sweep skips it. Marking and resurrection
    /// therefore strictly serialize on the row lock, which is what lets the
    /// sweep keep storage deletion under a normal row lock without reopening
    /// the commit-then-delete TOCTOU. `pending_delete_at IS NULL` in the mark
    /// UPDATE keeps an existing (older) mark's timestamp, so the sweep grace
    /// is measured from the first mark and a re-mark is a no-op.
    ///
    /// Dry-run reports the candidate set and writes nothing.
    ///
    /// [`select_orphan_blobs`]: Self::select_orphan_blobs
    pub async fn run_blob_gc_mark(&self, dry_run: bool) -> Result<StorageGcResult> {
        // Apply mode: first prune `manifest_blob_refs` of manifests that are no
        // longer live (tag overwrite / lifecycle expiry / index or manifest
        // deletion), so their config + layer blobs become eligible in this same
        // pass (#1409 H1). Without this the protect predicate keeps a digest
        // pinned forever once any manifest referenced it, even after every
        // referencing manifest is gone. Dry-run stays strictly read-only and so
        // reports the pre-prune orphan set only.
        if !dry_run {
            match self.prune_orphan_blob_refs().await {
                Ok(pruned) if pruned > 0 => {
                    tracing::info!("Blob GC: pruned {} stale manifest_blob_refs rows", pruned);
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("Blob GC: manifest_blob_refs prune failed: {}", e),
            }
        }

        self.run_blob_gc_phase(BlobGcPhase::Mark, dry_run).await
    }

    /// Phase B of two-phase blob GC — **sweep**. Deletes blobs marked
    /// (`pending_delete_at`) at least `sweep_grace_secs` ago that are STILL
    /// orphan ([`select_pending_delete_blobs`]).
    ///
    /// Each blob is reclaimed in two steps (#2524), so no transaction or row
    /// lock is held across the object-store call:
    ///
    /// 1. **Claim**, in one short transaction: under the same per-row
    ///    `FOR UPDATE` lock the push path and Phase A take, re-check that the
    ///    blob is still marked AND still orphan; under the per-key
    ///    cleanup-journal lock, check that no push of the key is in flight;
    ///    then delete the `oci_blobs` row and publish a tombstoned
    ///    `oci_upload_cleanup_keys` row under a live claim. Commit.
    /// 2. **Delete**, with nothing held: re-check every reference table, delete
    ///    the object (idempotent, `NotFound` is success, #1660 PR1), then reap
    ///    the tombstone by its claim token.
    ///
    /// The tombstone is the cleanup-key sweep's protocol (#3187/#3851), which
    /// the push path already honours: a push that registers the key while the
    /// tombstone is live is refused retryably (another repository) or refused
    /// at its commit-time claim (same repository), so it never commits an
    /// `oci_blobs` row for bytes this sweep is deleting. A push that
    /// registered first is seen by the claim's in-flight check and the blob is
    /// skipped. A re-push that cleared the marker before the claim fails the
    /// locked re-check, as before. A failed delete releases the claim and
    /// leaves the journal row for the unreferenced cleanup-key sweep; a crash
    /// leaves a tombstone that lapses with its claim.
    ///
    /// Dry-run reports the sweepable set and deletes nothing.
    ///
    /// [`select_pending_delete_blobs`]: Self::select_pending_delete_blobs
    pub async fn run_blob_gc_sweep(
        &self,
        dry_run: bool,
        sweep_grace_secs: i64,
    ) -> Result<StorageGcResult> {
        let result = self
            .run_blob_gc_phase(
                BlobGcPhase::Sweep {
                    grace_secs: sweep_grace_secs,
                },
                dry_run,
            )
            .await?;

        // Live passes only: a dry run's counters are "would sweep", which the
        // scheduler already reports as such.
        if !result.dry_run && result.storage_keys_deleted > 0 {
            tracing::info!(
                "Blob GC: swept {} blob objects, freed {} bytes",
                result.storage_keys_deleted,
                result.bytes_freed
            );
        }

        Ok(result)
    }

    /// Shared keyset-paged driver for both blob-GC phases (#2524): walks the
    /// phase's candidate set one page at a time (at most
    /// `candidate_page_size` rows in memory), reporting each candidate on a
    /// dry run and otherwise handing it to the phase's per-row step, which
    /// keeps its own row-lock re-check exactly as before.
    async fn run_blob_gc_phase(
        &self,
        phase: BlobGcPhase,
        dry_run: bool,
    ) -> Result<StorageGcResult> {
        let mut result = empty_gc_result(dry_run);
        // The budget bounds the destructive phase only: marking performs no
        // storage I/O and must keep up with the orphan set, or the sweep
        // would never see the blobs it is allowed to reclaim.
        let mut meter = GcBudgetMeter::new(match phase {
            BlobGcPhase::Mark => GcRunBudget::default(),
            BlobGcPhase::Sweep { .. } => self.run_budget,
        });
        let mut cursor = BlobCursor::default();
        let mut first_page = true;
        'pages: loop {
            if meter.exhausted(&mut result) {
                break;
            }
            let page = match self.select_blob_phase_page(phase, &cursor).await {
                Ok(page) => page,
                Err(e) => {
                    record_page_error(&mut result, first_page, phase.select_label(), e)?;
                    break;
                }
            };
            for chunk in page.chunks(GC_DELETE_CHUNK) {
                let mut claimed = Vec::new();
                for row in chunk {
                    if meter.exhausted(&mut result) {
                        self.finish_claimed_deletes(claimed, &mut result).await;
                        break 'pages;
                    }
                    let bytes: i64 = row.try_get("size_bytes").unwrap_or(0);
                    if dry_run {
                        let digest: String = row.try_get("digest").unwrap_or_default();
                        tracing::info!(
                            digest = digest.as_str(),
                            size_bytes = bytes,
                            "{}",
                            phase.dry_run_message()
                        );
                        accumulate_dry_run(&mut result, bytes, 1);
                        meter.charge(bytes);
                        continue;
                    }
                    match phase {
                        BlobGcPhase::Mark => self.mark_orphan_blob(row, &mut result).await,
                        BlobGcPhase::Sweep { .. } => {
                            if let Some(c) = self.claim_marked_blob(row, &mut result).await {
                                meter.charge(bytes);
                                claimed.push(c);
                            }
                        }
                    }
                }
                self.finish_claimed_deletes(claimed, &mut result).await;
            }
            match continue_paging(
                &page,
                self.candidate_page_size,
                BlobCursor::from_row,
                &mut result,
            ) {
                Some(next) => cursor = next,
                None => break,
            }
            first_page = false;
        }
        Ok(result)
    }

    /// One keyset page of the candidate set for `phase` (#2524).
    async fn select_blob_phase_page(
        &self,
        phase: BlobGcPhase,
        after: &BlobCursor,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        match phase {
            BlobGcPhase::Mark => self.select_orphan_blobs(after).await,
            BlobGcPhase::Sweep { grace_secs } => {
                self.select_pending_delete_blobs(grace_secs, after).await
            }
        }
    }

    /// Phase A per-row step: re-check one candidate under its `FOR UPDATE`
    /// row lock and stamp `pending_delete_at` (see [`Self::run_blob_gc_mark`]).
    async fn mark_orphan_blob(&self, row: &sqlx::postgres::PgRow, result: &mut StorageGcResult) {
        let digest: String = row.try_get("digest").unwrap_or_default();
        let storage_key: String = row.try_get("storage_key").unwrap_or_default();
        let repository_id: Uuid = match row.try_get("repository_id") {
            Ok(v) => v,
            Err(e) => {
                let msg = format_gc_error("read repo id", &digest, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return;
            }
        };
        let bytes: i64 = row.try_get("size_bytes").unwrap_or(0);

        let mut tx = match self.db.begin().await {
            Ok(t) => t,
            Err(e) => {
                let msg = format_gc_error("begin blob gc mark tx", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return;
            }
        };

        // Re-check orphan-ness under the per-row `FOR UPDATE` lock so a
        // concurrent push that just referenced this blob is observed and
        // the blob is not marked (mark phase ignores the marker itself).
        match is_blob_still_orphan(&mut tx, repository_id, &digest, false).await {
            Ok(true) => {}
            Ok(false) => {
                let _ = tx.rollback().await;
                tracing::debug!(
                    digest = digest.as_str(),
                    "Blob GC mark skipped digest: no longer orphan after row-lock re-check"
                );
                return;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                let msg = format_gc_error("re-check blob orphan", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return;
            }
        }

        // Stamp the marker while still holding the lock. No storage I/O.
        // `pending_delete_at IS NULL` keeps an existing (earlier) mark's
        // timestamp untouched, so the sweep grace is always measured from
        // the FIRST mark and a re-mark affects zero rows — we only count /
        // log a blob that was NEWLY marked this pass.
        let newly_marked = match sqlx::query(
            r#"
            UPDATE oci_blobs
            SET pending_delete_at = NOW()
            WHERE repository_id = $1
              AND digest = $2
              AND pending_delete_at IS NULL
            "#,
        )
        .bind(repository_id)
        .bind(&digest)
        .execute(&mut *tx)
        .await
        {
            Ok(res) => res.rows_affected() > 0,
            Err(e) => {
                let _ = tx.rollback().await;
                let msg = format_gc_error("mark blob pending delete", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return;
            }
        };

        if let Err(e) = tx.commit().await {
            let msg = format_gc_error("commit blob gc mark tx", &storage_key, &e.to_string());
            tracing::warn!("{}", msg);
            result.errors.push(msg);
            return;
        }

        if newly_marked {
            tracing::debug!(
                digest = digest.as_str(),
                size_bytes = bytes,
                "Blob GC: marked orphan blob pending deletion"
            );
            record_gc_success(result, bytes, 1);
        }
    }

    /// Phase B claim step for one marked candidate (see
    /// [`Self::run_blob_gc_sweep`]): the locked re-check, the in-flight push
    /// check, the row delete and the tombstone, in one transaction that
    /// commits before the storage delete. `None` when the blob was skipped
    /// (resurrected, re-referenced, or a push of the key is in flight) or the
    /// claim failed (recorded in `result`).
    async fn claim_marked_blob(
        &self,
        row: &sqlx::postgres::PgRow,
        result: &mut StorageGcResult,
    ) -> Option<ClaimedDelete> {
        let digest: String = row.try_get("digest").unwrap_or_default();
        let storage_key: String = row.try_get("storage_key").unwrap_or_default();
        let storage_backend: String = row.try_get("storage_backend").unwrap_or_default();
        let storage_path: String = row.try_get("storage_path").unwrap_or_default();
        let repository_id: Uuid = match row.try_get("repository_id") {
            Ok(v) => v,
            Err(e) => {
                let msg = format_gc_error("read repo id", &digest, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        };
        let bytes: i64 = row.try_get("size_bytes").unwrap_or(0);

        let location = StorageLocation {
            backend: storage_backend.clone(),
            path: storage_path.clone(),
        };
        let storage = match self.storage_for_location(&location) {
            Ok(s) => s,
            Err(e) => {
                let msg = format_gc_error("resolve storage", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                return None;
            }
        };

        let claimed = async {
            let mut tx = self.db.begin().await?;
            // Re-check UNDER the row lock that the blob is still marked AND
            // still orphan. `require_pending = true` makes a blob whose marker
            // a concurrent push cleared (resurrection) fail the check.
            if !is_blob_still_orphan(&mut tx, repository_id, &digest, true).await? {
                tracing::debug!(
                    digest = digest.as_str(),
                    "Blob GC sweep skipped digest: resurrected or no longer orphan after \
                     row-lock re-check"
                );
                return Ok::<_, sqlx::Error>(None);
            }
            // Serialize with push registration and commit for this key
            // (#3851). A fresh, un-tombstoned journal row is a push of these
            // bytes in flight (it registers before it writes the object, and
            // an upload completion holds it for as long as its committing
            // lease is live); a live tombstone is another sweep's delete.
            // Either way the bytes are not this sweep's to delete now.
            lock_cleanup_journal_key(&mut tx, &storage_key).await?;
            let busy = sqlx::query(
                "SELECT 1 AS present FROM oci_upload_cleanup_keys c \
                 WHERE c.storage_key = $1 \
                   AND ((c.pending_delete_at IS NOT NULL \
                         AND (c.claim_expires_at IS NULL OR c.claim_expires_at > NOW())) \
                        OR (c.pending_delete_at IS NULL \
                            AND GREATEST(c.last_registered_at, \
                                         COALESCE(c.storage_write_completed_at, c.created_at)) \
                                >= NOW() - INTERVAL '24 hours')) \
                 LIMIT 1",
            )
            .bind(&storage_key)
            .fetch_optional(&mut *tx)
            .await?;
            if busy.is_some() {
                tracing::info!(
                    digest = digest.as_str(),
                    "Blob GC sweep skipped digest: a push of this blob is in flight"
                );
                return Ok(None);
            }
            // Delete only while still marked: belt-and-suspenders against ever
            // removing a resurrected (un-marked) row; we hold the lock and the
            // re-check already proved the marker is set.
            sqlx::query(
                "DELETE FROM oci_blobs \
                 WHERE repository_id = $1 AND digest = $2 AND pending_delete_at IS NOT NULL",
            )
            .bind(repository_id)
            .bind(&digest)
            .execute(&mut *tx)
            .await?;
            // Publish the tombstone. An existing row for (repository, key) is
            // an aged, abandoned journal row (the check above refused a fresh
            // one), so taking it over is safe.
            let tombstone_sql = format!(
                "INSERT INTO oci_upload_cleanup_keys \
                     (repository_id, storage_key, storage_write_completed_at, \
                      pending_delete_at, claimed_by, claim_token, claim_expires_at) \
                 VALUES ($1, $2, NOW(), NOW(), $3, gen_random_uuid(), NOW() + {OCI_CLEANUP_KEY_CLAIM_TTL_SQL}) \
                 ON CONFLICT (repository_id, storage_key) DO UPDATE SET \
                     storage_write_completed_at = \
                         COALESCE(oci_upload_cleanup_keys.storage_write_completed_at, NOW()), \
                     pending_delete_at = NOW(), \
                     claimed_by = EXCLUDED.claimed_by, \
                     claim_token = EXCLUDED.claim_token, \
                     claim_expires_at = EXCLUDED.claim_expires_at \
                 RETURNING id, claim_token"
            );
            let tombstone = sqlx::query(sqlx::AssertSqlSafe(&*tombstone_sql))
            .bind(repository_id)
            .bind(&storage_key)
            .bind(crate::services::cluster_work::WorkerIdentity::for_process().as_str())
            .fetch_one(&mut *tx)
            .await?;
            let id: i64 = tombstone.try_get("id")?;
            let token: Uuid = tombstone.try_get("claim_token")?;
            tx.commit().await?;
            Ok(Some((id, token)))
        }
        .await;

        match claimed {
            Ok(Some((id, token))) => Some(ClaimedDelete {
                sweep: GcSweep::Blobs,
                storage,
                scope: oci_gc_candidate_scope(&location),
                storage_key,
                journal: DeleteJournal::CleanupKey { id, token },
                bytes,
                counts_as_key: true,
            }),
            Ok(None) => None,
            Err(e) => {
                let msg = format_gc_error("claim blob sweep", &storage_key, &e.to_string());
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                None
            }
        }
    }

    /// Delete `manifest_blob_refs` rows whose manifest is no longer live, so
    /// the blobs they pinned become reclaimable (#1409 H1).
    ///
    /// A ref is stale when its `manifest_digest`, in its repository, is
    /// neither tagged (`oci_tags`), nor stored by a live `artifacts` row (by
    /// the `oci-manifests/<digest>` key or, for a pre-#2457 migrated
    /// manifest, by checksum), nor the child of an index that is tagged or
    /// still recorded in `oci_manifests` (#1683: the child of an untagged
    /// index that is still pullable by digest keeps its blobs, or pulling
    /// the index would fail on the child's layers). Tag overwrite, lifecycle
    /// expiry and manifest/index deletion all leave such refs behind; without
    /// pruning them [`BLOB_PROTECTED_BY_REFS_SQL`] would protect the digest
    /// forever. Conservative: any still-reachable manifest keeps its refs, so
    /// this can only ever over-protect (a leak), never expose a live blob.
    ///
    /// The refs are the last proof a 1.11 reader accepts for an untagged
    /// manifest (#1681), so the `oci_manifests` rows that only they kept are
    /// retired right after, under the reconcile's locked re-check
    /// ([`retire_rows_if_stale`](crate::services::oci_manifests::retire_rows_if_stale)):
    /// a manifest is never served by digest after its blobs became
    /// reclaimable. A row the re-check keeps (a fresh write, or another
    /// reference) is left for the reconcile.
    async fn prune_orphan_blob_refs(&self) -> Result<u64> {
        let pruned: Vec<(Uuid, String, i64)> = sqlx::query_as(
            r#"
            WITH pruned AS (
                DELETE FROM manifest_blob_refs mbr
                WHERE NOT EXISTS (
                    SELECT 1 FROM oci_tags ot
                    WHERE ot.repository_id = mbr.repository_id
                      AND ot.manifest_digest = mbr.manifest_digest
                )
                AND NOT EXISTS (
                    SELECT 1 FROM oci_manifest_refs omr
                    WHERE omr.repository_id = mbr.repository_id
                      AND omr.child_digest = mbr.manifest_digest
                      AND (
                            EXISTS (
                                SELECT 1 FROM oci_tags ot2
                                WHERE ot2.repository_id = omr.repository_id
                                  AND ot2.manifest_digest = omr.parent_digest
                            )
                         OR EXISTS (
                                SELECT 1 FROM oci_manifests pm
                                WHERE pm.repository_id = omr.repository_id
                                  AND pm.digest = omr.parent_digest
                            )
                      )
                )
                AND NOT EXISTS (
                    SELECT 1 FROM artifacts a
                    WHERE a.repository_id = mbr.repository_id
                      AND a.is_deleted = false
                      AND a.storage_key = 'oci-manifests/' || mbr.manifest_digest
                )
                AND NOT (
                    mbr.manifest_digest LIKE 'sha256:%'
                    AND EXISTS (
                        SELECT 1 FROM artifacts a
                        WHERE a.repository_id = mbr.repository_id
                          AND a.is_deleted = false
                          AND a.checksum_sha256 = SUBSTRING(mbr.manifest_digest FROM 8)::bpchar
                    )
                )
                RETURNING mbr.repository_id, mbr.manifest_digest
            )
            SELECT repository_id, manifest_digest, COUNT(*) AS refs
            FROM pruned
            GROUP BY repository_id, manifest_digest
            "#,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
        let ref_rows: i64 = pruned.iter().map(|(_, _, refs)| refs).sum();
        let manifests: Vec<(Uuid, String)> = pruned
            .into_iter()
            .map(|(repo_id, digest, _)| (repo_id, digest))
            .collect();
        if !manifests.is_empty() {
            let retired =
                crate::services::oci_manifests::retire_rows_if_stale(&self.db, &manifests).await;
            if retired > 0 {
                tracing::info!(
                    "Blob GC: retired {} oci_manifests rows of manifests whose blob refs were pruned",
                    retired
                );
            }
        }
        Ok(u64::try_from(ref_rows).unwrap_or(0))
    }

    /// List `oci_blobs` rows older than the grace period whose digest is
    /// not protected by any in-scope `manifest_blob_refs` row
    /// ([`BLOB_PROTECTED_BY_REFS_SQL`]: cloud backends protect cross-repo on
    /// the shared bucket; filesystem protects only within the same
    /// `storage_path`). The grace period is the only safeguard against the
    /// push-time race described on [`Self::run_blob_gc`].
    async fn select_orphan_blobs(&self, after: &BlobCursor) -> Result<Vec<sqlx::postgres::PgRow>> {
        let sql =
            blob_candidate_page_sql("ob.created_at < NOW() - make_interval(secs => $1::BIGINT)");
        self.fetch_blob_candidate_page(&sql, self.min_blob_age_bind(), after)
            .await
    }

    /// Phase B selection: `oci_blobs` rows marked `pending_delete_at` at least
    /// `sweep_grace_secs` in the past that are STILL orphan (no in-scope
    /// `manifest_blob_refs`). Reuses [`BLOB_PROTECTED_BY_REFS_SQL`] so the
    /// sweep predicate cannot drift from the mark/scan predicate. The
    /// sweep-grace window is a second safety margin after the mark: it gives a
    /// re-push time to resurrect a blob (clear the marker) before its storage
    /// object is deleted. The per-row locked re-check ([`is_blob_still_orphan`]
    /// with the marker clause) remains the authoritative gate; this scan only
    /// narrows the candidate set, and the partial index
    /// `oci_blobs_pending_delete_idx` keeps it off the healthy, unmarked rows.
    async fn select_pending_delete_blobs(
        &self,
        sweep_grace_secs: i64,
        after: &BlobCursor,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        let sql = blob_candidate_page_sql(
            "ob.pending_delete_at IS NOT NULL \
             AND ob.pending_delete_at < NOW() - make_interval(secs => $1::BIGINT)",
        );
        self.fetch_blob_candidate_page(&sql, sweep_grace_secs, after)
            .await
    }

    /// Run one blob-candidate keyset page built by [`blob_candidate_page_sql`]:
    /// `$1` is the phase's age/grace seconds, `$2`/`$3` the cursor, `$4` the
    /// page size (#2524).
    async fn fetch_blob_candidate_page(
        &self,
        sql: &str,
        age_secs: i64,
        after: &BlobCursor,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(age_secs)
            .bind(after.repository_id)
            .bind(&after.digest)
            .bind(self.candidate_page_size)
            .fetch_all(&self.db)
            .await
            .map_err(|e| crate::error::AppError::Database(e.to_string()))
    }

    /// One keyset page (at most `candidate_page_size` groups, #2524) of the
    /// initial scan that lists candidate orphan storage keys, resuming
    /// strictly after `after` ([`OrphanKeyCursor::default`] for the first page).
    ///
    /// Each page is a snapshot of the orphan set at one point in time. Each
    /// candidate is re-checked under a row-level lock by
    /// [`is_still_orphan`] before deletion so that pushes landing between
    /// this scan and the per-key delete cannot get their references
    /// silently dropped (#1180).
    ///
    /// Visibility is `pub(crate)` so that unit tests in the same crate can
    /// inspect the candidate set per-storage-key (through the test-only
    /// [`Self::select_orphans`], which walks every page). The dry-run regression
    /// tests (#1490 / #1493) cannot assert on the global
    /// `storage_keys_deleted` counter because concurrent integration tests
    /// share the same Postgres database, and a peer test's in-flight
    /// orphan row would inflate that counter. Asserting per-key against
    /// this candidate list keeps each test isolated from its neighbors.
    /// `repo_scope` (`Some(id)`) restricts the scan to soft-deleted artifacts
    /// owned by that repository (web #708); the orphan predicate itself stays
    /// instance-wide, so a scoped scan can only ever *narrow* the candidate
    /// set, never admit a key the instance-wide scan would protect.
    pub(crate) async fn select_orphans_page(
        &self,
        repo_scope: Option<Uuid>,
        after: &OrphanKeyCursor,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        // Keyset page (#2524): groups are ordered by their full group key and
        // the page resumes strictly after `after`, so memory is bounded by the
        // page size however large the orphan set is. The row-value comparison
        // and the ORDER BY use the same collation, so no group is skipped or
        // repeated between pages. The redundant `a.storage_key >= $1` is
        // implied by the row comparison but, unlike it, is a single-column
        // condition the planner can push into `idx_artifacts_storage_key`
        // (migration 157), so each page range-scans from the cursor instead
        // of re-filtering every soft-deleted row.
        let sql = format!(
            r#"
            SELECT a.storage_key, r.storage_backend, r.storage_path,
                   SUM(a.size_bytes)::BIGINT AS total_bytes,
                   COUNT(*) as artifact_count
            FROM artifacts a
            JOIN repositories r ON r.id = a.repository_id
            WHERE {predicate}
              AND a.storage_key >= $1
              AND (a.storage_key, r.storage_backend, r.storage_path) > ($1, $2, $3)
              {scope}
            GROUP BY a.storage_key, r.storage_backend, r.storage_path
            ORDER BY a.storage_key, r.storage_backend, r.storage_path
            LIMIT $4
            "#,
            predicate = orphan_predicate_sql(self.trash_retention_days),
            scope = repo_scope_clause("a.repository_id", 5, repo_scope),
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql))
            .bind(&after.storage_key)
            .bind(&after.storage_backend)
            .bind(&after.storage_path)
            .bind(self.candidate_page_size);
        if let Some(id) = repo_scope {
            query = query.bind(id);
        }
        query
            .fetch_all(&self.db)
            .await
            .map_err(|e| crate::error::AppError::Database(e.to_string()))
    }

    /// Every orphan candidate, walking all keyset pages. Test-only: the
    /// production sweep consumes one page at a time (#2524), but the dry-run
    /// regression tests assert on the whole candidate set per storage key.
    #[cfg(test)]
    pub(crate) async fn select_orphans(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        let mut all = Vec::new();
        let mut cursor = OrphanKeyCursor::default();
        loop {
            let page = self.select_orphans_page(repo_scope, &cursor).await?;
            let next = next_page_cursor(&page, self.candidate_page_size, OrphanKeyCursor::from_row);
            all.extend(page);
            match next {
                Some(c) => cursor = c,
                None => return Ok(all),
            }
        }
    }

    /// Build the read-only OCI blob footprint report (issue #1408).
    ///
    /// Performs only `SELECT` aggregates against `oci_blobs` (joined to
    /// `repositories` for backend/path scoping); it never deletes
    /// anything, takes no row locks, and touches no storage backend. Safe
    /// to call on a hot production database.
    ///
    /// `grace_hours` is clamped to a sane range via
    /// [`clamp_grace_hours`]; the clamped value is echoed back in the
    /// report so callers see exactly what window was applied.
    pub async fn oci_blob_footprint_report(
        &self,
        grace_hours: i64,
    ) -> Result<OciBlobFootprintReport> {
        let grace_hours = clamp_grace_hours(grace_hours);

        // Aggregate 1: global totals + dedup-aware physical bytes + aged
        // figures, all in one pass. The production report is always
        // cluster-wide (`digest_scope: None`); see
        // [`Self::fetch_blob_footprint_totals`] for the semantics and for
        // why a scoped mode exists at all.
        let totals = self.fetch_blob_footprint_totals(grace_hours, None).await?;

        // Aggregate 2: per-repository logical footprint, biggest first.
        let per_repo_sql = r#"
            SELECT repository_id,
                   COUNT(*) AS blob_rows,
                   COALESCE(SUM(size_bytes), 0)::BIGINT AS logical_bytes
            FROM oci_blobs
            GROUP BY repository_id
            ORDER BY logical_bytes DESC, repository_id ASC
        "#;
        let per_repo_rows = sqlx::query(sqlx::AssertSqlSafe(per_repo_sql))
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let per_repository = per_repo_rows
            .into_iter()
            .map(|row| {
                let repository_id = row
                    .try_get("repository_id")
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(map_repo_footprint(
                    repository_id,
                    decode_report_i64(&row, "blob_rows")?,
                    decode_report_i64(&row, "logical_bytes")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(assemble_blob_footprint_report(
            totals,
            grace_hours,
            per_repository,
        ))
    }

    /// Fetch the totals block of the OCI blob footprint report.
    ///
    /// Physical identity mirrors [`BLOB_PROTECTED_BY_REFS_SQL`] (and
    /// `StorageRegistry::backend_is_repo_isolated`): on shared backends
    /// (anything other than 'filesystem') the content-addressed key
    /// `oci-blobs/<digest>` resolves to ONE object per backend, so a
    /// digest counts once per backend; on 'filesystem' every repository
    /// roots its own tree at `storage_path`, so the same digest under
    /// two paths is two real files and must count twice. `per_object`
    /// therefore groups by (digest, backend, path-if-filesystem);
    /// `size_bytes` is MAX within a group (rows for the same digest
    /// share a size) and `first_seen` is the group's oldest row.
    /// `distinct_digests` stays digest-level (content identities),
    /// independent of how many physical copies exist; counting it over
    /// `per_object` equals counting over the scoped rows directly (the
    /// NOT NULL `repository_id` FK means the join drops no rows) and
    /// saves a fourth scan of the table.
    ///
    /// DELIBERATE: rows with `pending_delete_at IS NOT NULL` (the
    /// mark-and-sweep marker, migration 141) are INCLUDED in every
    /// figure — marked-but-not-yet-swept bytes are still physically on
    /// disk, and this is a footprint view. Do not "fix" by excluding
    /// them.
    ///
    /// `grace_hours` binds as int8, but `make_interval` only defines int4
    /// named parameters, so the SQL must cast `$1::int` or Postgres
    /// rejects the call outright (#2626). Safe: [`clamp_grace_hours`] caps
    /// the value at 8760 (callers pass the already-clamped value). The
    /// SUM(...) columns need `::BIGINT` because SUM over bigint yields
    /// NUMERIC, which the i64 decodes below reject — and a failed decode
    /// is a hard error (propagated), never a silent zero.
    ///
    /// `digest_scope`: `None` aggregates the whole cluster — the only
    /// mode the production report uses. `Some(digests)` restricts every
    /// figure to rows whose digest is in the given set. The scoped mode
    /// exists for the DB-backed regression test (#3129): the test
    /// database is shared by the entire `cargo nextest` run
    /// (process-per-test), so a before/after delta over cluster-wide
    /// totals races every concurrent suite that inserts or deletes
    /// `oci_blobs` rows. Scoping to the test's own UUID-derived
    /// (collision-free) digests makes the expected figures exact and
    /// deterministic while still exercising this very statement — the
    /// scoped and unscoped paths share ONE SQL string, so the grouping,
    /// dedup and age logic the test pins is the logic the report ships.
    async fn fetch_blob_footprint_totals(
        &self,
        grace_hours: i64,
        digest_scope: Option<&[String]>,
    ) -> Result<BlobFootprintTotals> {
        let totals_sql = r#"
            WITH scoped AS (
                SELECT digest, size_bytes, created_at, repository_id
                FROM oci_blobs
                WHERE $2::text[] IS NULL OR digest = ANY($2)
            ),
            per_object AS (
                SELECT ob.digest,
                       MAX(ob.size_bytes) AS size_bytes,
                       MIN(ob.created_at) AS first_seen
                FROM scoped ob
                JOIN repositories r ON r.id = ob.repository_id
                GROUP BY ob.digest,
                         r.storage_backend,
                         CASE WHEN r.storage_backend = 'filesystem'
                              THEN r.storage_path ELSE '' END
            )
            SELECT
                (SELECT COUNT(*) FROM scoped)                          AS total_blob_rows,
                (SELECT COALESCE(SUM(size_bytes), 0)::BIGINT
                   FROM scoped)                                        AS logical_bytes,
                COUNT(DISTINCT digest)                                 AS distinct_digests,
                COALESCE(SUM(size_bytes), 0)::BIGINT                   AS physical_bytes,
                COUNT(DISTINCT digest) FILTER (
                    WHERE first_seen < NOW() - make_interval(hours => $1::int)
                )                                                      AS aged_distinct_digests,
                COALESCE(SUM(size_bytes) FILTER (
                    WHERE first_seen < NOW() - make_interval(hours => $1::int)
                ), 0)::BIGINT                                          AS aged_physical_bytes
            FROM per_object
        "#;

        let totals = sqlx::query(sqlx::AssertSqlSafe(totals_sql))
            .bind(grace_hours)
            .bind(digest_scope)
            .fetch_one(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(BlobFootprintTotals {
            total_blob_rows: decode_report_i64(&totals, "total_blob_rows")?,
            distinct_digests: decode_report_i64(&totals, "distinct_digests")?,
            logical_bytes: decode_report_i64(&totals, "logical_bytes")?,
            physical_bytes: decode_report_i64(&totals, "physical_bytes")?,
            aged_distinct_digests: decode_report_i64(&totals, "aged_distinct_digests")?,
            aged_physical_bytes: decode_report_i64(&totals, "aged_physical_bytes")?,
        })
    }

    async fn cleanup_abandoned_oci_uploads(
        &self,
        repo_scope: Option<Uuid>,
        dry_run: bool,
        meter: &mut GcBudgetMeter,
        result: &mut StorageGcResult,
    ) -> Result<()> {
        let session_ids = self
            .select_abandoned_oci_upload_session_ids(repo_scope)
            .await?;
        let mut sessions_removed = 0_i64;
        let mut upload_keys_deleted = 0_i64;

        let mut claimed = Vec::new();
        // Deletes landed by the mid-loop flushes, for the summary log line.
        let mut landed = 0_i64;
        for session_id in session_ids {
            if meter.exhausted(result) {
                break;
            }
            let mut tx = match self.db.begin().await {
                Ok(t) => t,
                Err(e) => {
                    let msg = format_gc_error(
                        "begin abandoned OCI upload cleanup tx",
                        &session_id.to_string(),
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            let session = match lock_abandoned_oci_upload_session(&mut tx, session_id).await {
                Ok(Some(session)) => session,
                Ok(None) => {
                    let _ = tx.rollback().await;
                    continue;
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    let msg = format_gc_error(
                        "lock abandoned OCI upload session",
                        &session_id.to_string(),
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            if dry_run {
                let _ = tx.rollback().await;
                result.storage_keys_deleted += session.storage_keys.len() as i64;
                result.bytes_freed += session.bytes_received.max(0);
                for _ in &session.storage_keys {
                    meter.charge(0);
                }
                continue;
            }

            let storage = match self.storage_for_location(&session.location) {
                Ok(s) => s,
                Err(e) => {
                    let _ = tx.rollback().await;
                    let msg = format_gc_error(
                        "resolve abandoned OCI upload storage",
                        &session.id.to_string(),
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            // Phase 1 (#2524): drop the session under its lock and commit
            // before touching storage. Every temp and part key of a session
            // was journaled in `oci_upload_cleanup_keys` when it was
            // registered, and those rows are deliberately kept (see below),
            // so an object whose delete fails or never runs is still reaped
            // by the cleanup-key sweeps once nothing references it.
            if let Err(e) = sqlx::query("DELETE FROM oci_upload_sessions WHERE id = $1")
                .bind(session.id)
                .execute(&mut *tx)
                .await
            {
                let _ = tx.rollback().await;
                let msg = format_gc_error(
                    "delete abandoned OCI upload session",
                    &session.id.to_string(),
                    &e.to_string(),
                );
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                continue;
            }

            // NOTE: we intentionally do NOT delete this session's
            // oci_upload_cleanup_keys rows here. This sweep only deletes the
            // session's temp + part objects (session.storage_keys); the
            // final-part / completion-temp objects left by a failed completion
            // attempt are journaled under this session but are NOT in
            // session.storage_keys (they were never inserted into
            // oci_upload_parts), so they are reaped by the unreferenced-key
            // sweep instead. Deleting the journal rows here would remove their
            // only owner and strand those objects forever. The cost is that the
            // unreferenced sweep re-issues a now-NotFound delete for the
            // already-removed temp/part keys (a benign metrics double-count).
            if let Err(e) = tx.commit().await {
                let msg = format_gc_error(
                    "commit abandoned OCI upload cleanup tx",
                    &session.id.to_string(),
                    &e.to_string(),
                );
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                continue;
            }

            sessions_removed += 1;
            let scope = oci_gc_candidate_scope(&session.location);
            for (n, key) in session.storage_keys.iter().enumerate() {
                meter.charge(0);
                claimed.push(ClaimedDelete {
                    sweep: GcSweep::AbandonedUploads,
                    storage: storage.clone(),
                    scope: scope.clone(),
                    storage_key: key.clone(),
                    journal: DeleteJournal::External,
                    // The session's received bytes are credited once, with its
                    // first key.
                    bytes: if n == 0 {
                        session.bytes_received.max(0)
                    } else {
                        0
                    },
                    counts_as_key: true,
                });
            }
            if claimed.len() >= GC_DELETE_CHUNK {
                let before = result.storage_keys_deleted;
                self.finish_claimed_deletes(std::mem::take(&mut claimed), result)
                    .await;
                landed += result.storage_keys_deleted - before;
            }
        }
        let before = result.storage_keys_deleted;
        self.finish_claimed_deletes(claimed, result).await;
        upload_keys_deleted += landed + result.storage_keys_deleted - before;

        if sessions_removed > 0 {
            tracing::info!(
                "Storage GC: removed {} abandoned OCI upload sessions and deleted {} upload keys",
                sessions_removed,
                upload_keys_deleted
            );
        }

        Ok(())
    }

    async fn select_abandoned_oci_upload_session_ids(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<Uuid>> {
        let sql = format!(
            r#"
            SELECT id
            FROM oci_upload_sessions
            WHERE updated_at < NOW() - {ttl}
              {scope}
            ORDER BY updated_at ASC
            LIMIT $1
            "#,
            ttl = ABANDONED_OCI_UPLOAD_TTL_SQL,
            scope = repo_scope_clause("repository_id", 2, repo_scope),
        );
        let mut query =
            sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(ABANDONED_OCI_UPLOAD_SCAN_LIMIT);
        if let Some(id) = repo_scope {
            query = query.bind(id);
        }
        let rows = query
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                row.try_get::<Uuid, _>("id")
                    .map_err(|e| AppError::Database(e.to_string()))
            })
            .collect()
    }

    async fn cleanup_unreferenced_oci_upload_keys(
        &self,
        repo_scope: Option<Uuid>,
        dry_run: bool,
        result: &mut StorageGcResult,
    ) -> Result<()> {
        // Dry-run scans must not write claims; a real sweep claims rows
        // (RowClaimedQueue) so concurrent replicas drain disjoint keys and
        // the external storage delete only ever runs under a live claim. Both
        // paths preserve the optional repository scope.
        let cleanup_keys = if dry_run {
            self.select_unreferenced_oci_upload_cleanup_keys(repo_scope)
                .await?
        } else {
            self.claim_unreferenced_oci_upload_cleanup_keys(repo_scope)
                .await?
        };
        let mut cleanup_rows_removed = 0_i64;

        for cleanup_key in cleanup_keys {
            if dry_run {
                result.storage_keys_deleted += 1;
                continue;
            }

            let storage = match self.storage_for_location(&cleanup_key.location) {
                Ok(s) => s,
                Err(e) => {
                    let msg = format_gc_error(
                        "resolve OCI upload cleanup-key storage",
                        &cleanup_key.storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    self.release_cleanup_key_claim(&cleanup_key, &msg).await;
                    result.errors.push(msg);
                    continue;
                }
            };

            // PHASE 1 (#3187): re-assert ownership AND liveness and publish the
            // `pending_delete_at` tombstone, atomically, before touching
            // storage. Earlier keys in this batch may have taken long enough
            // that this row's claim lapsed and another replica's sweep now owns
            // it, or that a concurrent push committed an `oci_blobs` row for
            // this key and the object is live again (#3085). The tombstone is
            // what a racing push reads to know it must not commit; a push that
            // beat us to the row lock has already deleted the row, so this
            // matches nothing and we skip the delete.
            if !self
                .tombstone_cleanup_key_for_delete(&cleanup_key, CleanupSweepKind::Unreferenced)
                .await
            {
                tracing::info!(
                    storage_key = %cleanup_key.storage_key,
                    "cleanup-key claim lost or key became live mid-batch; skipping its storage delete"
                );
                continue;
            }

            match storage.delete(&cleanup_key.storage_key).await {
                Ok(()) | Err(AppError::NotFound(_)) => {}
                Err(e) => {
                    metrics::counter!("ak_storage_gc_delete_failures_total", "sweep" => "upload_cleanup_keys")
                        .increment(1);
                    let msg = format_gc_error(
                        "delete OCI upload cleanup-key storage",
                        &cleanup_key.storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    // Release the claim with the error recorded so the next
                    // sweep retries the storage delete.
                    self.release_cleanup_key_claim(&cleanup_key, &msg).await;
                    result.errors.push(msg);
                    continue;
                }
            }

            // PHASE 3 (#3187): reap the journal row. `pending_delete_at IS NOT
            // NULL` ties this to the tombstone phase 1 published, so the row we
            // remove is provably the one whose object we just deleted.
            let reaped = sqlx::query(
                r#"
                DELETE FROM oci_upload_cleanup_keys
                WHERE id = $1
                  AND claim_token = $2
                  AND pending_delete_at IS NOT NULL
                  AND storage_write_completed_at IS NOT NULL
                  -- Intentionally NOT guarded by `s.id = upload_session_id`
                  -- (unlike the pending reaper): a committed cleanup key is a
                  -- part / final-part / completion-temp key, never a session's
                  -- storage_temp_key. The part check below protects live PATCH
                  -- parts; the final-part / completion-temp objects left behind
                  -- by a FAILED completion attempt are genuine orphans even
                  -- while their session survives (it was reset to `open` for
                  -- retry), so they MUST be reapable without waiting for the
                  -- session to be abandoned. Adding the session-id branch here
                  -- would strand them until the 24h sweep.
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_upload_sessions s
                    WHERE s.storage_temp_key = oci_upload_cleanup_keys.storage_key
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_upload_parts p
                    WHERE p.storage_key = oci_upload_cleanup_keys.storage_key
                  )
                  -- A cleanup key may be a final `oci-blobs/<digest>` object
                  -- (journaled around the blob copy/commit so a failed
                  -- `oci_blobs` INSERT does not orphan it). Once an `oci_blobs`
                  -- row references the key the blob is live: never reap it, even
                  -- if a concurrent push committed the row after this writer's
                  -- own commit failed. This is the guard that makes journaling
                  -- the blob key safe against data loss.
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_blobs b
                    WHERE b.storage_key = oci_upload_cleanup_keys.storage_key
                  )
                "#,
            )
            .bind(cleanup_key.id)
            .bind(cleanup_key.claim_token)
            .execute(&self.db)
            .await;

            let reaped = match reaped {
                Ok(r) => r,
                Err(e) => {
                    let msg = format_gc_error(
                        "delete OCI upload cleanup-key row",
                        &cleanup_key.storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            // #3187: a zero-row match used to be counted as a clean success —
            // the sweep incremented both counters unconditionally — which is
            // precisely how a lost race made itself invisible. Phase 1 proved
            // this row was ours, tombstoned, and reclaimable, and the push side
            // can no longer remove a live tombstone, so a miss here is a real
            // anomaly: report it instead of banking it.
            if reaped.rows_affected() != 1 {
                let msg = format_gc_error(
                    "reap OCI upload cleanup-key row",
                    &cleanup_key.storage_key,
                    "tombstoned row vanished or stopped matching between the storage delete \
                     and its reap; the object was deleted but its journal row was not",
                );
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                continue;
            }

            cleanup_rows_removed += 1;
            result.storage_keys_deleted += 1;
        }

        if cleanup_rows_removed > 0 {
            tracing::info!(
                "Storage GC: removed {} stale OCI upload cleanup-key rows",
                cleanup_rows_removed
            );
        }

        Ok(())
    }

    async fn select_unreferenced_oci_upload_cleanup_keys(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<OciUploadCleanupKey>> {
        let sql = format!(
            r#"
            SELECT c.id, c.storage_key, c.claim_token, r.storage_backend, r.storage_path
            FROM oci_upload_cleanup_keys c
            JOIN repositories r ON r.id = c.repository_id
            WHERE c.storage_write_completed_at IS NOT NULL
              AND c.storage_write_completed_at < NOW() - {ttl}
              {scope}
              -- See the matching DELETE: a committed key (part/final/completion
              -- temp) is intentionally reapable even while its session lives,
              -- so this is NOT guarded by `s.id = c.upload_session_id`.
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_sessions s
                WHERE s.storage_temp_key = c.storage_key
              )
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_parts p
                WHERE p.storage_key = c.storage_key
              )
              -- Never select a key that a live `oci_blobs` row references: it is
              -- a committed blob, not an orphan. This candidate guard is only
              -- point-in-time — the object is deleted before the row DELETE
              -- re-asserts predicates, so a digest that goes live AFTER the
              -- scan is caught by `hold_cleanup_key_claim_for_delete`, which
              -- re-asserts this same predicate immediately before the
              -- destructive delete (#3085).
              AND NOT EXISTS (
                SELECT 1 FROM oci_blobs b
                WHERE b.storage_key = c.storage_key
              )
            ORDER BY c.created_at ASC
            LIMIT $1
            "#,
            ttl = ABANDONED_OCI_UPLOAD_TTL_SQL,
            scope = repo_scope_clause("c.repository_id", 2, repo_scope),
        );
        let mut query =
            sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(OCI_UPLOAD_CLEANUP_KEY_SCAN_LIMIT);
        if let Some(id) = repo_scope {
            query = query.bind(id);
        }
        let rows = query
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        rows.into_iter()
            .map(|row| decode_oci_cleanup_key_row(&row))
            .collect()
    }

    /// Claim a batch of unreferenced cleanup keys for a destructive sweep
    /// (RowClaimedQueue, see [`crate::services::cluster_work`]).
    ///
    /// Same candidate predicates as
    /// [`Self::select_unreferenced_oci_upload_cleanup_keys`], plus: rows with
    /// a live claim are skipped (another replica's sweep owns them), and
    /// selected rows are stamped with a fresh token under
    /// FOR UPDATE SKIP LOCKED so concurrent sweeps drain disjoint keys. The
    /// storage delete runs only for returned rows; the row DELETE and the
    /// failure release must present the token.
    async fn claim_unreferenced_oci_upload_cleanup_keys(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<OciUploadCleanupKey>> {
        self.claim_oci_upload_cleanup_keys(repo_scope, OciCleanupKeyFamily::Unreferenced)
            .await
    }

    /// Shared claim body for both cleanup-key families. The FOR UPDATE
    /// SKIP LOCKED candidate CTE, the claim stamp, and the RETURNING shape
    /// were byte-identical between the pending and unreferenced claims; only
    /// the family predicates differ (see [`OciCleanupKeyFamily`]). Collapsed
    /// in #3503's PR so the two destructive claim paths cannot drift apart.
    async fn claim_oci_upload_cleanup_keys(
        &self,
        repo_scope: Option<Uuid>,
        family: OciCleanupKeyFamily,
    ) -> Result<Vec<OciUploadCleanupKey>> {
        let sql = format!(
            r#"
            WITH candidate AS (
                SELECT c.id
                FROM oci_upload_cleanup_keys c
                WHERE {age}
                  AND (c.claim_expires_at IS NULL OR c.claim_expires_at <= NOW())
                  {scope}
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_upload_sessions s
                    WHERE {session}
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_upload_parts p
                    WHERE p.storage_key = c.storage_key
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_blobs b
                    WHERE b.storage_key = c.storage_key
                  )
                ORDER BY c.created_at ASC
                LIMIT $1
                FOR UPDATE OF c SKIP LOCKED
            )
            UPDATE oci_upload_cleanup_keys u
            SET claimed_by = $2,
                claim_token = gen_random_uuid(),
                claim_expires_at = NOW() + {claim_ttl}
            FROM candidate, repositories r
            WHERE u.id = candidate.id
              AND r.id = u.repository_id
            RETURNING u.id, u.storage_key, u.claim_token,
                      r.storage_backend, r.storage_path
            "#,
            age = family.age_predicate_sql(),
            session = family.session_predicate_sql(),
            claim_ttl = OCI_CLEANUP_KEY_CLAIM_TTL_SQL,
            scope = repo_scope_clause("c.repository_id", 3, repo_scope),
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql))
            .bind(OCI_UPLOAD_CLEANUP_KEY_SCAN_LIMIT)
            .bind(crate::services::cluster_work::WorkerIdentity::for_process().as_str());
        if let Some(id) = repo_scope {
            query = query.bind(id);
        }
        let rows = query
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        rows.into_iter()
            .map(|row| decode_oci_cleanup_key_row(&row))
            .collect()
    }

    /// Token-guarded claim release after a failed storage delete: records the
    /// error and lapses the claim so the next sweep (on any replica) retries.
    async fn release_cleanup_key_claim(&self, cleanup_key: &OciUploadCleanupKey, error: &str) {
        let _ = sqlx::query(
            r#"
            UPDATE oci_upload_cleanup_keys
            SET last_error = $2, claim_expires_at = NOW()
            WHERE id = $1
              AND claim_token = $3
            "#,
        )
        .bind(cleanup_key.id)
        .bind(error)
        .bind(cleanup_key.claim_token)
        .execute(&self.db)
        .await;
    }

    /// **Phase 1 of the two-phase cleanup-key sweep (#3187).** Re-assert
    /// ownership **and liveness** for one cleanup key and, in the same atomic
    /// `UPDATE`, stamp `pending_delete_at` — the durable tombstone that tells
    /// the push path this key's bytes are about to be destroyed. Returns `true`
    /// only when the key is still this sweeper's, still reclaimable, and now
    /// tombstoned; the caller must skip the destructive delete otherwise.
    ///
    /// Two independent things can change between the claim and the delete:
    ///
    /// 1. **Ownership.** A claimed batch (up to
    ///    `OCI_UPLOAD_CLEANUP_KEY_SCAN_LIMIT` rows) walks its storage deletes
    ///    sequentially, and slow object-store deletes can outlive the fixed
    ///    claim TTL — a lapsed tail claim may then be re-claimed by another
    ///    replica's sweep while this one is still walking its list, letting
    ///    both attempt the same destructive delete.
    /// 2. **Liveness (#3085).** A digest re-pushed after this row was claimed
    ///    commits an `oci_blobs` row for the very same `storage_key`, so the
    ///    object is live again. The claim-time predicate is stale by then and
    ///    the sweep's guarded row `DELETE` re-checks liveness only *after* the
    ///    bytes are already gone — it saves the journal row, not the blob.
    ///
    /// # Why the tombstone, and why this closes the window
    ///
    /// #3158 performed the re-check here but nothing else, and was explicit
    /// that this only *narrowed* the race: the `UPDATE` runs on the pool as a
    /// single autocommit statement, so its row lock — on
    /// `oci_upload_cleanup_keys`, never on `oci_blobs` — is released the
    /// instant it commits, and the caller then deletes the object holding
    /// nothing. A push committing its `oci_blobs` row inside that gap still
    /// lost its bytes.
    ///
    /// It cannot be fixed on this side alone. The blob GC one layer down gets
    /// its guarantee from [`is_blob_still_orphan`] holding `SELECT ... FOR
    /// UPDATE` on the *`oci_blobs` row* across the storage delete, which works
    /// because a re-push of a marked blob `ON CONFLICT`s onto that existing
    /// row and blocks. Here the racing push **INSERTs a new** `oci_blobs` row,
    /// so there is no row to lock and `FOR UPDATE` on `oci_blobs` would lock
    /// nothing. The only object both sides already touch is this journal row,
    /// so the push has to participate — see
    /// [`claim_cleanup_journal_row_for_blob_commit`], which is the other half
    /// of this protocol and must be read with it.
    ///
    /// The two halves meet on this row's lock, and the tombstone is what makes
    /// the meeting decisive in both orders:
    ///
    /// * **Sweep first.** This `UPDATE` commits the tombstone. The push's
    ///   `SELECT ... FOR UPDATE` then sees `pending_delete_at` set with a live
    ///   claim and refuses to commit its `oci_blobs` row at all. The storage
    ///   delete destroys bytes nothing references.
    /// * **Push first.** The push holds `FOR UPDATE` on this row and deletes
    ///   it inside the same transaction that inserts `oci_blobs`. This
    ///   `UPDATE` blocks on that lock, and when it is released the row is
    ///   gone — zero rows affected, `false`, and the caller skips the storage
    ///   delete. The bytes survive.
    ///
    /// Neither side holds a lock across the object-store call, which is the
    /// reason this shape was chosen over wrapping the storage delete in an
    /// explicit `FOR UPDATE` transaction (see migration 194 for the cost
    /// comparison).
    ///
    /// A tombstone is only binding while the claim that set it is live. A
    /// sweep that crashes between phase 1 and phase 3 leaves one behind; it
    /// lapses with `claim_expires_at` rather than dooming that digest forever,
    /// and the push side treats an expired claim as no tombstone.
    ///
    /// `kind` selects the liveness predicate matching the calling sweep's own
    /// row `DELETE`, so phase 1 and phase 3 agree on "still reclaimable".
    async fn tombstone_cleanup_key_for_delete(
        &self,
        cleanup_key: &OciUploadCleanupKey,
        kind: CleanupSweepKind,
    ) -> bool {
        let sql = format!(
            "UPDATE oci_upload_cleanup_keys \
             SET claim_expires_at = NOW() + {claim_ttl}, pending_delete_at = NOW() \
             WHERE id = $1 AND claim_token = $2{liveness}",
            claim_ttl = OCI_CLEANUP_KEY_CLAIM_TTL_SQL,
            liveness = kind.liveness_predicate_sql(),
        );
        // #3851: under the per-key lock shared with registration, so the
        // sibling-row liveness clause sees any push that registered first.
        let tombstoned = async {
            let mut tx = self.db.begin().await?;
            lock_cleanup_journal_key(&mut tx, &cleanup_key.storage_key).await?;
            let r = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(cleanup_key.id)
                .bind(cleanup_key.claim_token)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(r.rows_affected() == 1)
        }
        .await;
        match tombstoned {
            Ok(done) => done,
            Err(e) => {
                tracing::warn!(
                    storage_key = %cleanup_key.storage_key,
                    error = %e,
                    "failed to tombstone cleanup-key claim; skipping its storage delete"
                );
                false
            }
        }
    }

    /// Reconcile aged `oci_upload_cleanup_keys` rows whose storage write was
    /// never marked complete (`storage_write_completed_at IS NULL`).
    ///
    /// The normal sweep ([`cleanup_unreferenced_oci_upload_keys`]) only
    /// reaps rows whose write has been marked complete. A crash or failed
    /// storage write between the register-row INSERT and the mark leaves the
    /// row stuck at NULL forever, so the table grows without bound. This
    /// reaper closes that leak: it picks up rows that are
    ///
    /// 1. still NULL (never marked complete), and
    /// 2. older than [`ABANDONED_OCI_UPLOAD_TTL_SQL`] (so no in-flight write
    ///    can still be racing to create the object), and
    /// 3. not referenced by any live upload session or part.
    ///
    /// For each, it best-effort deletes the storage object (treating
    /// `NotFound` as success, since a crashed write may never have created
    /// it) and then deletes the row, re-asserting the NULL + unreferenced
    /// predicate in the DELETE's WHERE clause so it cannot race the writer
    /// that may be marking the row complete concurrently.
    async fn reap_pending_oci_upload_cleanup_keys(
        &self,
        repo_scope: Option<Uuid>,
        dry_run: bool,
        result: &mut StorageGcResult,
    ) -> Result<()> {
        // Dry-run scans must not write claims; a real sweep claims rows so
        // concurrent replicas drain disjoint keys and the storage delete
        // only ever runs under a live claim. Both paths preserve the optional
        // repository scope.
        let cleanup_keys = if dry_run {
            self.select_pending_oci_upload_cleanup_keys(repo_scope)
                .await?
        } else {
            self.claim_pending_oci_upload_cleanup_keys(repo_scope)
                .await?
        };
        let mut cleanup_rows_removed = 0_i64;

        for cleanup_key in cleanup_keys {
            if dry_run {
                result.storage_keys_deleted += 1;
                continue;
            }

            let storage = match self.storage_for_location(&cleanup_key.location) {
                Ok(s) => s,
                Err(e) => {
                    let msg = format_gc_error(
                        "resolve pending OCI upload cleanup-key storage",
                        &cleanup_key.storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    self.release_cleanup_key_claim(&cleanup_key, &msg).await;
                    result.errors.push(msg);
                    continue;
                }
            };

            // PHASE 1 (#3187): same tail-expiry and same liveness window as the
            // unreferenced sweep (#3085), and the same tombstone. Re-assert
            // ownership and the pending-key liveness predicate and publish
            // `pending_delete_at` atomically, so neither a lapsed claim nor a
            // concurrent push that committed an `oci_blobs` row for this key
            // can be followed by a delete of its bytes.
            if !self
                .tombstone_cleanup_key_for_delete(&cleanup_key, CleanupSweepKind::Pending)
                .await
            {
                tracing::info!(
                    storage_key = %cleanup_key.storage_key,
                    "pending cleanup-key claim lost or key became live mid-batch; skipping its storage delete"
                );
                continue;
            }

            match storage.delete(&cleanup_key.storage_key).await {
                Ok(()) | Err(AppError::NotFound(_)) => {}
                Err(e) => {
                    metrics::counter!("ak_storage_gc_delete_failures_total", "sweep" => "upload_cleanup_keys")
                        .increment(1);
                    let msg = format_gc_error(
                        "delete pending OCI upload cleanup-key storage",
                        &cleanup_key.storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    // Release the claim with the error recorded so the next
                    // sweep retries the storage delete.
                    self.release_cleanup_key_claim(&cleanup_key, &msg).await;
                    result.errors.push(msg);
                    continue;
                }
            }

            // Re-assert NULL + unreferenced in the DELETE so a concurrent
            // mark (writer flipping storage_write_completed_at to a value
            // and inserting a session/part) cannot have the row reaped out
            // from under it after we observed it as pending. The owning
            // session (upload_session_id) is also re-checked so a row whose
            // upload is still live is never reaped, even when the row's
            // storage_key is a part key that does not textually match the
            // session's storage_temp_key.
            // PHASE 3 (#3187): see the unreferenced sweep. `pending_delete_at
            // IS NOT NULL` ties the reap to the tombstone phase 1 published.
            let reaped = sqlx::query(
                r#"
                DELETE FROM oci_upload_cleanup_keys
                WHERE id = $1
                  AND claim_token = $2
                  AND pending_delete_at IS NOT NULL
                  AND storage_write_completed_at IS NULL
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_upload_sessions s
                    WHERE s.id = oci_upload_cleanup_keys.upload_session_id
                       OR s.storage_temp_key = oci_upload_cleanup_keys.storage_key
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_upload_parts p
                    WHERE p.storage_key = oci_upload_cleanup_keys.storage_key
                  )
                  -- A pending key may be a final blob key whose copy succeeded
                  -- but whose `oci_blobs` commit failed (left NULL-marked). If a
                  -- concurrent push has since committed an `oci_blobs` row for
                  -- the same digest/key, the blob is live: never reap it.
                  AND NOT EXISTS (
                    SELECT 1 FROM oci_blobs b
                    WHERE b.storage_key = oci_upload_cleanup_keys.storage_key
                  )
                "#,
            )
            .bind(cleanup_key.id)
            .bind(cleanup_key.claim_token)
            .execute(&self.db)
            .await;

            let reaped = match reaped {
                Ok(r) => r,
                Err(e) => {
                    let msg = format_gc_error(
                        "delete pending OCI upload cleanup-key row",
                        &cleanup_key.storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            // #3187: a zero-row match is an anomaly, not a success. See the
            // matching block in `cleanup_unreferenced_oci_upload_keys`.
            if reaped.rows_affected() != 1 {
                let msg = format_gc_error(
                    "reap pending OCI upload cleanup-key row",
                    &cleanup_key.storage_key,
                    "tombstoned row vanished or stopped matching between the storage delete \
                     and its reap; the object was deleted but its journal row was not",
                );
                tracing::warn!("{}", msg);
                result.errors.push(msg);
                continue;
            }

            cleanup_rows_removed += 1;
            result.storage_keys_deleted += 1;
        }

        if cleanup_rows_removed > 0 {
            tracing::info!(
                "Storage GC: reaped {} aged pending OCI upload cleanup-key rows",
                cleanup_rows_removed
            );
        }

        Ok(())
    }

    async fn select_pending_oci_upload_cleanup_keys(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<OciUploadCleanupKey>> {
        let sql = format!(
            r#"
            SELECT c.id, c.storage_key, c.claim_token, r.storage_backend, r.storage_path
            FROM oci_upload_cleanup_keys c
            JOIN repositories r ON r.id = c.repository_id
            WHERE c.storage_write_completed_at IS NULL
              AND c.created_at < NOW() - {ttl}
              {scope}
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_sessions s
                WHERE s.id = c.upload_session_id
                   OR s.storage_temp_key = c.storage_key
              )
              AND NOT EXISTS (
                SELECT 1 FROM oci_upload_parts p
                WHERE p.storage_key = c.storage_key
              )
              -- Never reap a pending key that a live `oci_blobs` row references
              -- (a concurrent push committed the same digest). The storage
              -- delete runs before the row DELETE, so this guard is required on
              -- the SELECT to avoid destroying a live blob's bytes.
              AND NOT EXISTS (
                SELECT 1 FROM oci_blobs b
                WHERE b.storage_key = c.storage_key
              )
            ORDER BY c.created_at ASC
            LIMIT $1
            "#,
            ttl = ABANDONED_OCI_UPLOAD_TTL_SQL,
            scope = repo_scope_clause("c.repository_id", 2, repo_scope),
        );
        let mut query =
            sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(OCI_UPLOAD_CLEANUP_KEY_SCAN_LIMIT);
        if let Some(id) = repo_scope {
            query = query.bind(id);
        }
        let rows = query
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        rows.into_iter()
            .map(|row| decode_oci_cleanup_key_row(&row))
            .collect()
    }

    /// Reclaim orphaned row-less Maven flat objects (#2668).
    ///
    /// Checksum sidecars, verbatim `maven-metadata.xml` documents, and legacy
    /// GAV-grouped companion files are stored with no `artifacts` row, so the
    /// artifacts-driven orphan sweep never sees them. Their durable DB record
    /// is the `maven_flat_object_owner` attribution table (#2574/#2584): this
    /// sweep walks it and deletes the storage object + attribution row for
    /// every key whose catalog anchors are all gone, per
    /// [`ORPHAN_MAVEN_FLAT_PREDICATE_SQL`]. In particular this reclaims the
    /// `maven-metadata.xml` (+ sidecars) of a groupId/artifactId whose last
    /// version has been deleted and GC'd — the exact class of files reported
    /// leaking on S3.
    ///
    /// Safety mirrors the main sweep: each candidate is re-verified under a
    /// per-row `FOR UPDATE` lock on its attribution row before its object is
    /// deleted, using the same predicate constant as the scan (#1180
    /// discipline), and the one-hour age floor in the predicate keeps the
    /// sweep away from claims inserted by an in-flight first publish. The
    /// storage delete tolerates an already-absent object (NotFound => Ok,
    /// #1660) so a crash between the object delete and the row delete leaves
    /// a re-collectable orphan, never an error loop.
    ///
    /// Attribution rows exist only for shared cloud namespaces
    /// (S3/GCS/Azure); filesystem repositories keep an isolated key space and
    /// have their sidecars reclaimed inline by the main sweep
    /// ([`claim_key_with_sidecars`]) and their remaining metadata at
    /// repository deletion.
    async fn cleanup_orphan_maven_flat_objects(
        &self,
        repo_scope: Option<Uuid>,
        dry_run: bool,
        meter: &mut GcBudgetMeter,
        result: &mut StorageGcResult,
    ) -> Result<()> {
        let candidates = self.select_orphan_maven_flat_objects(repo_scope).await?;

        // Opt-in gate (#3431), mirroring BLOB_GC_ENABLED's "bias to leaking
        // storage over losing data". This sweep's entire subject matter is
        // objects the catalog cannot see; on an instance migrated from another
        // registry that absence is the EXPECTED state of legitimate legacy
        // data — it is why the attribution table exists — so catalog absence
        // alone is not proof of garbage. Unset, the pass still reports what it
        // would reclaim and deletes nothing.
        if !dry_run && !self.maven_flat_gc_enabled {
            let gated = candidates.len() as i64;
            result.maven_flat_objects_gated += gated;
            if gated > 0 {
                tracing::info!(
                    maven_flat_objects_gated = gated,
                    "Maven flat GC (disabled): would reclaim {} orphaned row-less Maven flat \
                     objects; deleting nothing (set MAVEN_FLAT_GC_ENABLED=true to delete)",
                    gated,
                );
            }
            return Ok(());
        }

        let mut claimed = Vec::new();
        // Deletes landed by the mid-loop flushes, for the summary log line.
        let mut landed = 0_i64;
        for row in candidates {
            if meter.exhausted(result) {
                break;
            }
            let storage_key: String = row
                .try_get("storage_key")
                .map_err(|e| AppError::Database(e.to_string()))?;
            let storage_backend: String = row
                .try_get("storage_backend")
                .map_err(|e| AppError::Database(e.to_string()))?;
            let storage_path: String = row
                .try_get("storage_path")
                .map_err(|e| AppError::Database(e.to_string()))?;

            if dry_run {
                result.storage_keys_deleted += 1;
                meter.charge(0);
                continue;
            }

            let location = StorageLocation {
                backend: storage_backend.clone(),
                path: storage_path,
            };
            let storage = match self.storage_for_location(&location) {
                Ok(s) => s,
                Err(e) => {
                    let msg =
                        format_gc_error("resolve maven flat storage", &storage_key, &e.to_string());
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            // Phase 1 (#2524): re-verify under the row lock so a claim that a
            // concurrent publish re-anchored (new artifact row / files[]
            // reference / live version under a metadata directory) is observed
            // and skipped, then drop the attribution row and journal the
            // object, and commit before the storage delete.
            let scope = oci_gc_candidate_scope(&location);
            let claim = async {
                let mut tx = self
                    .db
                    .begin()
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                if !is_maven_flat_object_still_orphan(&mut tx, &storage_backend, &storage_key)
                    .await?
                {
                    return Ok::<_, AppError>(None);
                }
                drop_maven_attribution_rows(
                    &mut tx,
                    &storage_backend,
                    std::slice::from_ref(&storage_key),
                )
                .await?;
                let journal =
                    journal_gc_candidates(&mut tx, &scope, std::slice::from_ref(&storage_key))
                        .await?;
                tx.commit()
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(journal
                    .into_iter()
                    .next()
                    .map(|(_, id, leased_at)| (id, leased_at)))
            }
            .await;
            match claim {
                Ok(Some((id, leased_at))) => {
                    meter.charge(0);
                    claimed.push(ClaimedDelete {
                        sweep: GcSweep::MavenFlat,
                        storage,
                        scope,
                        storage_key,
                        journal: DeleteJournal::Candidate {
                            id,
                            orphan_key: false,
                            leased_at,
                        },
                        bytes: 0,
                        counts_as_key: true,
                    });
                }
                Ok(None) => {
                    tracing::debug!(
                        storage_key = storage_key.as_str(),
                        "Maven flat GC skipped key: no longer orphan after row-lock re-check"
                    );
                }
                Err(e) => {
                    let msg =
                        format_gc_error("claim maven flat object", &storage_key, &e.to_string());
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                }
            }
            if claimed.len() >= GC_DELETE_CHUNK {
                let before = result.storage_keys_deleted;
                self.finish_claimed_deletes(std::mem::take(&mut claimed), result)
                    .await;
                landed += result.storage_keys_deleted - before;
            }
        }
        let before = result.storage_keys_deleted;
        self.finish_claimed_deletes(claimed, result).await;
        let objects_removed = landed + result.storage_keys_deleted - before;

        if objects_removed > 0 {
            tracing::info!(
                "Storage GC: reclaimed {} orphaned row-less Maven flat objects",
                objects_removed
            );
        }

        Ok(())
    }

    /// Candidate scan for [`Self::cleanup_orphan_maven_flat_objects`]. A
    /// snapshot only — every candidate is re-verified under a `FOR UPDATE`
    /// row lock before deletion. `pub(crate)` so unit tests can assert on
    /// per-key candidacy without racing sibling tests on shared counters
    /// (#1493 pattern).
    pub(crate) async fn select_orphan_maven_flat_objects(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        let sql = format!(
            r#"
            SELECT o.storage_key, o.storage_backend, r.storage_path
            FROM maven_flat_object_owner o
            JOIN repositories r ON r.id = o.repository_id
            WHERE {predicate}
              {scope}
            ORDER BY o.storage_key
            LIMIT $1
            "#,
            predicate = ORPHAN_MAVEN_FLAT_PREDICATE_SQL.as_str(),
            scope = repo_scope_clause("o.repository_id", 2, repo_scope),
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(ORPHAN_MAVEN_FLAT_SCAN_LIMIT);
        if let Some(id) = repo_scope {
            query = query.bind(id);
        }
        query
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Reclaim the OCI objects a deleted repository left behind (#3733).
    ///
    /// Repository deletion excludes `oci-manifests/%` / `oci-blobs/%` from its
    /// direct purge (they are content-addressed and may be shared cross-repo,
    /// #1598) and then CASCADEs away the `artifacts` and `oci_blobs` rows the
    /// ordinary sweeps scan from. The objects therefore became undiscoverable
    /// at exactly the moment they became reclaimable. The delete path records
    /// the repository's committed OCI keys into `oci_gc_candidates` first (see
    /// [`record_oci_gc_candidates`]), and this sweep is what consumes them.
    ///
    /// Each candidate ends the pass gone from the set, one of two ways:
    /// * still referenced by a surviving repository
    ///   ([`OCI_GC_CANDIDATE_REFERENCED_SQL`]) — the row is dropped and the
    ///   object left untouched, because some other repository still serves it;
    /// * referenced by nothing — the object is deleted and the row dropped.
    ///
    /// That makes the sweep idempotent and keeps the set bounded by the
    /// deletion rate rather than by the catalogue size. Candidates younger
    /// than [`OCI_GC_CANDIDATE_MIN_AGE_SQL`] are skipped: see that constant
    /// for why this particular input needs a grace window.
    ///
    /// `bytes_freed` is deliberately not credited here. The rows that carried
    /// `size_bytes` are gone by construction, and inventing a figure would
    /// make the GC report lie; the object count is exact.
    ///
    /// Not run under a repository scope: a candidate belongs to a repository
    /// that no longer exists, so no scope can match it and a per-repository
    /// dry run must not report instance-wide work as this repository's.
    async fn cleanup_oci_gc_candidates(
        &self,
        repo_scope: Option<Uuid>,
        dry_run: bool,
        meter: &mut GcBudgetMeter,
        result: &mut StorageGcResult,
    ) -> Result<()> {
        if repo_scope.is_some() {
            return Ok(());
        }
        let candidates = self.select_oci_gc_candidates().await?;
        let mut candidates_dropped = 0_i64;
        let mut claimed = Vec::new();
        // Deletes landed by the mid-loop flushes, for the summary log line.
        let mut landed = 0_i64;

        for candidate in candidates {
            if meter.exhausted(result) {
                break;
            }
            let OciGcCandidate {
                id,
                storage_key,
                location,
            } = candidate;

            if dry_run {
                // Read-only: report only the candidates that would actually
                // lose their object, so a dry run never counts one that a
                // surviving repository still references.
                match candidate_is_still_referenced(&self.db, &storage_key, &location).await {
                    Ok(false) => {
                        result.storage_keys_deleted += 1;
                        meter.charge(0);
                    }
                    Ok(true) => {}
                    Err(e) => {
                        let msg = format_gc_error(
                            "re-check OCI GC candidate",
                            &storage_key,
                            &e.to_string(),
                        );
                        tracing::warn!("{}", msg);
                        result.errors.push(msg);
                    }
                }
                continue;
            }

            let storage = match self.storage_for_location(&location) {
                Ok(s) => s,
                Err(e) => {
                    let msg = format_gc_error(
                        "resolve OCI GC candidate storage",
                        &storage_key,
                        &e.to_string(),
                    );
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                    continue;
                }
            };

            match self
                .claim_oci_gc_candidate(id, &storage_key, &location)
                .await
            {
                Ok(CandidateClaim::Claimed { leased_at }) => {
                    meter.charge(0);
                    claimed.push(ClaimedDelete {
                        sweep: GcSweep::OciCandidates,
                        storage,
                        scope: location,
                        storage_key,
                        journal: DeleteJournal::Candidate {
                            id,
                            orphan_key: false,
                            leased_at,
                        },
                        bytes: 0,
                        counts_as_key: true,
                    });
                }
                Ok(CandidateClaim::Dropped) => {
                    candidates_dropped += 1;
                    tracing::debug!(
                        storage_key = storage_key.as_str(),
                        "Storage GC: OCI candidate still referenced by another repository; \
                         dropped from the candidate set, object kept"
                    );
                }
                Ok(CandidateClaim::Gone) => {}
                Err(e) => {
                    let msg =
                        format_gc_error("claim OCI GC candidate", &storage_key, &e.to_string());
                    tracing::warn!("{}", msg);
                    result.errors.push(msg);
                }
            }
            if claimed.len() >= GC_DELETE_CHUNK {
                let before = result.storage_keys_deleted;
                self.finish_claimed_deletes(std::mem::take(&mut claimed), result)
                    .await;
                landed += result.storage_keys_deleted - before;
            }
        }
        let before = result.storage_keys_deleted;
        self.finish_claimed_deletes(claimed, result).await;
        let objects_removed = landed + result.storage_keys_deleted - before;

        if objects_removed > 0 || candidates_dropped > 0 {
            tracing::info!(
                candidates_dropped,
                "Storage GC: consumed OCI delete-orphan candidates"
            );
        }

        Ok(())
    }

    /// Phase 1 for one recorded candidate (#2524), in a short transaction:
    /// lock the row (`SKIP LOCKED`, so concurrent replicas take disjoint
    /// rows), and re-test it against every reference table. A referenced
    /// candidate is dropped; an unreferenced one is leased by moving its
    /// `recorded_at` to now, which takes it out of every other pass's
    /// candidate scan for the grace window while this pass deletes its object
    /// outside the transaction.
    async fn claim_oci_gc_candidate(
        &self,
        id: i64,
        storage_key: &str,
        location: &StorageLocation,
    ) -> Result<CandidateClaim> {
        let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
        let mut tx = self.db.begin().await.map_err(db_err)?;
        let sql = format!(
            "SELECT id FROM oci_gc_candidates \
              WHERE id = $1 AND recorded_at < NOW() - {OCI_GC_CANDIDATE_MIN_AGE_SQL} \
              FOR UPDATE SKIP LOCKED"
        );
        let locked = sqlx::query(sqlx::AssertSqlSafe(&*sql))
            .bind(id)
            .bind(self.min_blob_age_bind())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if locked.is_none() {
            // Consumed or leased by another pass since the scan.
            return Ok(CandidateClaim::Gone);
        }
        let referenced = candidate_is_still_referenced(&mut *tx, storage_key, location).await?;
        let outcome = if referenced {
            sqlx::query("DELETE FROM oci_gc_candidates WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            CandidateClaim::Dropped
        } else {
            let leased_at = sqlx::query_scalar(
                "UPDATE oci_gc_candidates SET recorded_at = NOW() WHERE id = $1 \
                 RETURNING leased_at",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            CandidateClaim::Claimed { leased_at }
        };
        tx.commit().await.map_err(db_err)?;
        Ok(outcome)
    }

    /// Candidate scan for [`Self::cleanup_oci_gc_candidates`]. A snapshot
    /// only — every row is re-locked and re-tested before anything is
    /// deleted. `pub(crate)` so tests can assert on candidacy without racing
    /// sibling tests on shared counters.
    pub(crate) async fn select_oci_gc_candidates(&self) -> Result<Vec<OciGcCandidate>> {
        let sql = format!(
            "SELECT id, storage_key, storage_backend, storage_path \
               FROM oci_gc_candidates \
              WHERE recorded_at < NOW() - {OCI_GC_CANDIDATE_MIN_AGE_SQL} \
              ORDER BY id \
              LIMIT $1"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(&*sql))
            .bind(OCI_GC_CANDIDATE_SCAN_LIMIT)
            .bind(self.min_blob_age_bind())
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        rows.iter().map(decode_oci_gc_candidate_row).collect()
    }

    /// Claim a batch of aged pending (never-marked-complete) cleanup keys
    /// for a destructive sweep. Same candidate predicates as
    /// [`Self::select_pending_oci_upload_cleanup_keys`], plus live-claim
    /// exclusion and FOR UPDATE SKIP LOCKED, mirroring
    /// [`Self::claim_unreferenced_oci_upload_cleanup_keys`].
    async fn claim_pending_oci_upload_cleanup_keys(
        &self,
        repo_scope: Option<Uuid>,
    ) -> Result<Vec<OciUploadCleanupKey>> {
        self.claim_oci_upload_cleanup_keys(repo_scope, OciCleanupKeyFamily::Pending)
            .await
    }
}

/// Which cleanup-key family a claim sweep drains (#3503 PR dedup): aged
/// PENDING rows (never marked storage-write-complete) or UNREFERENCED
/// completed rows. The two destructive claims shared their entire SQL
/// scaffolding; only these predicates differ. Each `*_sql` body is verbatim
/// the text of the former per-family query, so the generated SQL is
/// unchanged.
#[derive(Clone, Copy)]
enum OciCleanupKeyFamily {
    Pending,
    Unreferenced,
}

impl OciCleanupKeyFamily {
    /// Family age/eligibility predicate over the candidate row alias `c`.
    fn age_predicate_sql(self) -> String {
        match self {
            OciCleanupKeyFamily::Pending => format!(
                "c.storage_write_completed_at IS NULL\n                  \
                 AND c.created_at < NOW() - {}",
                ABANDONED_OCI_UPLOAD_TTL_SQL
            ),
            OciCleanupKeyFamily::Unreferenced => format!(
                "c.storage_write_completed_at IS NOT NULL\n                  \
                 AND c.storage_write_completed_at < NOW() - {}",
                ABANDONED_OCI_UPLOAD_TTL_SQL
            ),
        }
    }

    /// Family live-session guard over aliases `s` (sessions) and `c`.
    /// Pending keys are also anchored to their own session id; committed
    /// (part/final/completion temp) keys are intentionally reapable even
    /// while their session lives — see the SELECT-side comments.
    fn session_predicate_sql(self) -> &'static str {
        match self {
            OciCleanupKeyFamily::Pending => {
                "s.id = c.upload_session_id\n                       OR s.storage_temp_key = c.storage_key"
            }
            OciCleanupKeyFamily::Unreferenced => "s.storage_temp_key = c.storage_key",
        }
    }
}

/// The row-less Maven checksum sidecars of `storage_key` to reclaim with it
/// (#2668): every `<key><suffix>` that no `artifacts` row on this backend
/// (live or soft-deleted) names, since a row-backed key belongs to the
/// artifacts-driven sweep. Empty for a non-Maven key. Reads only, inside the
/// caller's transaction.
async fn maven_sidecars_to_reclaim(
    tx: &mut Transaction<'_, Postgres>,
    storage_key: &str,
    storage_backend: &str,
) -> Result<Vec<String>> {
    if !storage_key.starts_with(MAVEN_FLAT_KEY_PREFIX) {
        return Ok(Vec::new());
    }
    let mut sidecars = Vec::new();
    for suffix in MAVEN_SIDECAR_SUFFIXES {
        let sidecar_key = format!("{storage_key}{suffix}");
        let row_backed: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM artifacts a \
                 JOIN repositories r ON r.id = a.repository_id \
                 WHERE a.storage_key = $1 AND r.storage_backend = $2 \
             )",
        )
        .bind(&sidecar_key)
        .bind(storage_backend)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        if !row_backed {
            sidecars.push(sidecar_key);
        }
    }
    Ok(sidecars)
}

/// Drop the `maven_flat_object_owner` attribution rows of `keys` on
/// `storage_backend`, inside the caller's transaction. A no-op for keys that
/// have none (every non-Maven key).
async fn drop_maven_attribution_rows(
    tx: &mut Transaction<'_, Postgres>,
    storage_backend: &str,
    keys: &[String],
) -> Result<()> {
    if !keys.iter().any(|k| k.starts_with(MAVEN_FLAT_KEY_PREFIX)) {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM maven_flat_object_owner \
         WHERE storage_backend = $1 AND storage_key = ANY($2)",
    )
    .bind(storage_backend)
    .bind(keys)
    .execute(&mut **tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// Journal `keys` as GC deletes in flight (#2524), inside the claim
/// transaction, returning each key with its `oci_gc_candidates` row id.
///
/// `recorded_at = NOW()` doubles as a lease: the candidate sweep only takes
/// rows older than the grace window, so it leaves a fresh claim to the pass
/// that wrote it and picks the row up only if that pass failed or crashed.
/// An existing row for the same object (recorded by a repository delete, or
/// left by a failed earlier pass) is taken over the same way.
async fn journal_gc_candidates(
    tx: &mut Transaction<'_, Postgres>,
    scope: &StorageLocation,
    keys: &[String],
) -> Result<Vec<(String, i64, Option<chrono::DateTime<chrono::Utc>>)>> {
    let rows = sqlx::query(
        "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path) \
         SELECT k, $2, $3 FROM UNNEST($1::TEXT[]) AS k \
         ON CONFLICT (storage_backend, storage_path, storage_key) \
             DO UPDATE SET recorded_at = NOW() \
         RETURNING id, storage_key, leased_at",
    )
    .bind(keys)
    .bind(&scope.backend)
    .bind(&scope.path)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get::<String, _>("storage_key")
                    .map_err(|e| AppError::Database(e.to_string()))?,
                r.try_get::<i64, _>("id")
                    .map_err(|e| AppError::Database(e.to_string()))?,
                r.try_get("leased_at")
                    .map_err(|e| AppError::Database(e.to_string()))?,
            ))
        })
        .collect()
}

/// Phase 1 of a row-backed key's delete, inside the caller's transaction
/// (#2524), shared by the orphan-key sweep and the trash purge (#6968).
///
/// Row-less Maven checksum sidecars (`.md5`, `.sha1`, ...) are written with
/// no `artifacts` row of their own, so no sweep enumerates them; they are
/// reclaimed with their base object or they leak forever (#2668). Their
/// attribution rows go with the base key's, here, and their objects are
/// journaled with it, so a failure anywhere after the commit is retried by
/// the candidate sweep. The error names the step that failed.
async fn claim_key_with_sidecars(
    tx: &mut Transaction<'_, Postgres>,
    storage: &Arc<dyn StorageBackend>,
    location: &StorageLocation,
    storage_key: &str,
    sweep: GcSweep,
    bytes: i64,
) -> std::result::Result<Vec<ClaimedDelete>, (&'static str, AppError)> {
    let mut keys = vec![storage_key.to_string()];
    keys.extend(
        maven_sidecars_to_reclaim(tx, storage_key, &location.backend)
            .await
            .map_err(|e| ("collect maven sidecars", e))?,
    );
    drop_maven_attribution_rows(tx, &location.backend, &keys)
        .await
        .map_err(|e| ("delete maven attribution rows", e))?;
    let scope = oci_gc_candidate_scope(location);
    let journal = journal_gc_candidates(tx, &scope, &keys)
        .await
        .map_err(|e| ("journal gc delete", e))?;
    Ok(journal
        .into_iter()
        .map(|(key, id, leased_at)| {
            let is_base = key == storage_key;
            ClaimedDelete {
                sweep,
                storage: storage.clone(),
                scope: scope.clone(),
                storage_key: key,
                journal: DeleteJournal::Candidate {
                    id,
                    orphan_key: true,
                    leased_at,
                },
                bytes: if is_base { bytes } else { 0 },
                counts_as_key: is_base,
            }
        })
        .collect())
}

/// The trash purge's object delete, run the way GC runs its own (#6968).
///
/// [`TrashPurgeClaim::journal`] takes the key's `oci_gc_candidates` slot in
/// the purge transaction BEFORE the purge checks for other references, so an
/// upload of the same bytes either committed first (and the check sees its
/// row) or finds the slot leased and does not trust the object. Nothing is
/// deleted inside the transaction: [`StorageGcService::finish_trash_purge`]
/// runs after the commit, re-checks for a reference, deletes and drops the
/// slot. A rolled-back purge therefore deletes nothing (G2), and a reference
/// that appears meanwhile keeps the object (G1).
pub(crate) struct TrashPurgeClaim {
    claimed: Vec<ClaimedDelete>,
}

impl TrashPurgeClaim {
    /// Lease the slot of `storage_key` in the purge transaction.
    pub(crate) async fn journal(
        tx: &mut Transaction<'_, Postgres>,
        storage: Arc<dyn StorageBackend>,
        location: &StorageLocation,
        storage_key: &str,
    ) -> Result<Self> {
        let scope = oci_gc_candidate_scope(location);
        let journal = journal_gc_candidates(tx, &scope, &[storage_key.to_string()]).await?;
        let claimed = journal
            .into_iter()
            .map(|(key, id, leased_at)| ClaimedDelete {
                sweep: GcSweep::TrashPurge,
                storage: storage.clone(),
                scope: scope.clone(),
                storage_key: key,
                journal: DeleteJournal::Candidate {
                    id,
                    orphan_key: true,
                    leased_at,
                },
                bytes: 0,
                counts_as_key: true,
            })
            .collect();
        Ok(Self { claimed })
    }

    /// Once the purge found no other reference: claim the key's row-less
    /// Maven sidecars with it. The base key's slot is upserted again in the
    /// same transaction, which keeps the lease [`Self::journal`] took.
    pub(crate) async fn with_sidecars(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        location: &StorageLocation,
    ) -> Result<()> {
        let Some(base) = self.claimed.first() else {
            return Ok(());
        };
        let (storage, key) = (base.storage.clone(), base.storage_key.clone());
        self.claimed =
            claim_key_with_sidecars(tx, &storage, location, &key, GcSweep::TrashPurge, 0)
                .await
                .map_err(|(_, e)| e)?;
        Ok(())
    }
}

/// Re-verify the orphaned-flat-object predicate for a single
/// (storage_backend, storage_key) attribution row inside an open transaction,
/// holding a `FOR UPDATE` lock on that row (#2668).
///
/// Step 1 locks the attribution row (a vanished row returns `false`); step 2
/// re-evaluates [`ORPHAN_MAVEN_FLAT_PREDICATE_SQL`] — the same constant the
/// candidate scan uses, so the two checks cannot drift (#1180).
async fn is_maven_flat_object_still_orphan(
    tx: &mut Transaction<'_, Postgres>,
    storage_backend: &str,
    storage_key: &str,
) -> Result<bool> {
    let locked = sqlx::query(
        "SELECT storage_key FROM maven_flat_object_owner \
         WHERE storage_backend = $1 AND storage_key = $2 \
         FOR UPDATE",
    )
    .bind(storage_backend)
    .bind(storage_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if locked.is_none() {
        return Ok(false);
    }

    let sql = format!(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM maven_flat_object_owner o
            WHERE o.storage_backend = $1
              AND o.storage_key = $2
              AND {predicate}
        ) AS still_orphan
        "#,
        predicate = ORPHAN_MAVEN_FLAT_PREDICATE_SQL.as_str(),
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(storage_backend)
        .bind(storage_key)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.try_get::<bool, _>("still_orphan").unwrap_or(false))
}

/// Outcome of [`StorageGcService::claim_oci_gc_candidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateClaim {
    /// Unreferenced and leased to this pass: delete its object. `leased_at` is
    /// the lease the claim stamped.
    Claimed {
        leased_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Still referenced: the row was dropped and the object is kept.
    Dropped,
    /// Consumed or leased by another pass since the scan.
    Gone,
}

/// One recorded OCI GC candidate (#3733): a committed OCI object key whose
/// referencing rows went away with a deleted repository.
#[derive(Debug, Clone)]
pub(crate) struct OciGcCandidate {
    id: i64,
    storage_key: String,
    /// Where the key resolves. Reconstructed from the recorded scope, so
    /// `path` is empty on every backend but `filesystem` — which is exactly
    /// what [`StorageRegistry::backend_for`](crate::storage::StorageRegistry::backend_for)
    /// ignores there.
    location: StorageLocation,
}

impl OciGcCandidate {
    /// The object key this candidate names. Read by tests asserting which
    /// objects a pass would consider.
    #[cfg(test)]
    pub(crate) fn storage_key(&self) -> &str {
        &self.storage_key
    }
}

fn decode_oci_gc_candidate_row(row: &sqlx::postgres::PgRow) -> Result<OciGcCandidate> {
    let decode = |column: &str| -> Result<String> {
        row.try_get(column)
            .map_err(|e| AppError::Database(e.to_string()))
    };
    Ok(OciGcCandidate {
        id: row
            .try_get("id")
            .map_err(|e| AppError::Database(e.to_string()))?,
        storage_key: decode("storage_key")?,
        location: StorageLocation {
            backend: decode("storage_backend")?,
            path: decode("storage_path")?,
        },
    })
}

/// The `(storage_backend, storage_path)` scope an OCI GC candidate records for
/// `location` (#3733).
///
/// Only `filesystem` isolates repositories by path, so only there is the path
/// part of the object's identity. Every other backend shares one flat
/// keyspace: normalizing the path away means two repositories on the same
/// bucket record ONE candidate row per object rather than one each, and the
/// sweep's reference predicate matches on the backend alone — the same
/// cloud/filesystem split [`BLOB_PROTECTED_BY_REFS_SQL`] draws.
pub(crate) fn oci_gc_candidate_scope(location: &StorageLocation) -> StorageLocation {
    StorageLocation {
        backend: location.backend.clone(),
        path: if location.backend == "filesystem" {
            location.path.clone()
        } else {
            String::new()
        },
    }
}

/// Is the recorded OCI GC candidate still referenced by a surviving
/// repository? See [`OCI_GC_CANDIDATE_REFERENCED_SQL`].
///
/// Generic over the executor so the dry-run scan can ask on the pool while the
/// destructive sweep asks inside the transaction that holds the candidate
/// row's lock: one predicate, two call sites, no drift (the #1180 lesson).
async fn candidate_is_still_referenced<'e, E>(
    executor: E,
    storage_key: &str,
    location: &StorageLocation,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let sql = format!(
        "SELECT ({}) AS referenced",
        OCI_GC_CANDIDATE_REFERENCED_SQL.as_str()
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(storage_key)
        .bind(&location.backend)
        .bind(&location.path)
        .fetch_one(executor)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    row.try_get("referenced")
        .map_err(|e| AppError::Database(e.to_string()))
}

/// [`candidate_is_still_referenced`] with the orphan-key sweep's semantics
/// ([`ORPHAN_KEY_REFERENCED_SQL`]), for the key that sweep claimed.
async fn claimed_orphan_key_is_still_referenced(
    db: &PgPool,
    storage_key: &str,
    scope: &StorageLocation,
) -> Result<bool> {
    let sql = format!(
        "SELECT ({}) AS referenced",
        ORPHAN_KEY_REFERENCED_SQL.as_str()
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(storage_key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    row.try_get("referenced")
        .map_err(|e| AppError::Database(e.to_string()))
}

/// [`candidate_is_still_referenced`] for a blob key the blob sweep has
/// tombstoned under cleanup-key row `journal_id` (#2524), which must not count
/// as a reference to itself.
async fn tombstoned_key_is_still_referenced(
    db: &PgPool,
    storage_key: &str,
    scope: &StorageLocation,
    journal_id: i64,
) -> Result<bool> {
    let sql = format!(
        "SELECT ({}) AS referenced",
        TOMBSTONED_KEY_REFERENCED_SQL.as_str()
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(storage_key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .bind(journal_id)
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    row.try_get("referenced")
        .map_err(|e| AppError::Database(e.to_string()))
}

/// Record the non-OCI object keys a repository delete leaves in place into the
/// durable GC candidate set (#4833).
///
/// `purged` is what `collect_repo_artifact_object_keys` (repository
/// handlers) gathered for the delete to remove directly; every other key this
/// repository's `artifacts` rows name (outside the OCI and proxy-cache key spaces, which have their own
/// owners) was spared because another repository on the same storage still
/// references it. The cascade then drops this repository's rows, and if the
/// sharing repository goes too (deleted next, or concurrently and racing this
/// one past the same guard), nothing records the object any more. The
/// candidate sweep re-tests each key against every surviving repository, so
/// recording a key that stays shared costs one dropped row.
///
/// The repository's own revision history (`artifact_versions`, #4865) is
/// covered too: those rows cascade away with the live ones, so a revision key
/// the purge spares for a surviving repository needs the same hand-off — and a
/// revision key the purge removes directly is already in `purged` and stays
/// out of the candidate set.
///
/// MUST run BEFORE the repository row is deleted. Idempotent, like
/// [`record_oci_gc_candidates`]. Returns the number of rows newly recorded.
///
/// The repository delete job (#4311) journals every key of each batch it
/// deletes instead ([`journal_repository_delete_keys`] and the job's batch
/// statement), spared or not, and its purge leaves the spared ones journaled;
/// this whole-repository form remains for the tests that pin the hand-off.
#[cfg(test)]
pub(crate) async fn record_spared_artifact_gc_candidates(
    db: &PgPool,
    repo_id: Uuid,
    location: &StorageLocation,
    purged: &std::collections::BTreeSet<String>,
) -> Result<u64> {
    let scope = oci_gc_candidate_scope(location);
    let purged: Vec<&str> = purged.iter().map(String::as_str).collect();
    let sql = format!(
        r#"
        INSERT INTO oci_gc_candidates
            (storage_key, storage_backend, storage_path, source_repository_id)
        SELECT DISTINCT k.storage_key, $2, $3, $1
          FROM (
            SELECT a.storage_key FROM artifacts a WHERE a.repository_id = $1
            UNION
            SELECT v.storage_key FROM artifact_versions v WHERE v.repository_id = $1
          ) k
         WHERE k.storage_key NOT LIKE 'proxy-cache/%'
           AND k.storage_key NOT LIKE '{manifest}%'
           AND k.storage_key NOT LIKE '{blob}%'
           AND NOT (k.storage_key = ANY($4))
        ON CONFLICT (storage_backend, storage_path, storage_key) DO NOTHING
        "#,
        manifest = crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX,
        blob = OCI_BLOB_STORAGE_PREFIX,
    );
    let recorded = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(repo_id)
        .bind(&scope.backend)
        .bind(&scope.path)
        .bind(&purged)
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
    Ok(recorded)
}

/// Journal keys a repository delete is about to purge (#4311): one
/// `oci_gc_candidates` row per key, carrying the repository as
/// `source_repository_id`, so the row reads as a waiting candidate (not a GC
/// lease) to the upload commit guard. The purge re-checks each key right
/// before its delete; a key it keeps, or a job that never gets to it, is left
/// to the candidate sweep. Idempotent.
pub(crate) async fn journal_repository_delete_keys(
    db: &PgPool,
    repo_id: Uuid,
    location: &StorageLocation,
    keys: &[String],
) -> Result<u64> {
    if keys.is_empty() {
        return Ok(0);
    }
    let scope = oci_gc_candidate_scope(location);
    let recorded = sqlx::query(
        "INSERT INTO oci_gc_candidates \
             (storage_key, storage_backend, storage_path, source_repository_id) \
         SELECT DISTINCT k, $2, $3, $1 FROM UNNEST($4::text[]) AS k \
         ON CONFLICT (storage_backend, storage_path, storage_key) DO NOTHING",
    )
    .bind(repo_id)
    .bind(&scope.backend)
    .bind(&scope.path)
    .bind(keys)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .rows_affected();
    Ok(recorded)
}

/// Record a repository's committed OCI object keys into the durable GC
/// candidate set (#3733).
///
/// MUST run BEFORE the repository row is deleted: the delete CASCADEs away
/// `artifacts`, `oci_blobs`, `oci_tags`, `oci_manifest_refs` and
/// `manifest_blob_refs`, which are the only way to derive these keys, and the
/// repository-delete purge deliberately does not delete the objects themselves
/// (content-addressed, possibly shared — #1598).
///
/// Records every key those tables can name, not just the two the GC's ordinary
/// candidate scans start from, because a manifest can be reachable through a
/// tag or an image-index edge with no `artifacts` row of its own. Recording a
/// key that turns out to be shared costs nothing: the sweep re-tests each one
/// against every surviving repository and drops a still-referenced candidate
/// without touching its object.
///
/// Idempotent — the upsert keeps the earliest `recorded_at`, so a retried
/// delete neither duplicates work nor restarts the sweep's grace window.
/// Returns the number of candidate rows newly recorded.
pub(crate) async fn record_oci_gc_candidates(
    db: impl sqlx::PgExecutor<'_>,
    repo_id: Uuid,
    location: &StorageLocation,
) -> Result<u64> {
    let scope = oci_gc_candidate_scope(location);
    let sql = format!(
        r#"
        INSERT INTO oci_gc_candidates
            (storage_key, storage_backend, storage_path, source_repository_id)
        SELECT k.storage_key, $2, $3, $1
        FROM (
            SELECT DISTINCT a.storage_key
              FROM artifacts a
             WHERE a.repository_id = $1
               AND (a.storage_key LIKE '{manifest}%' OR a.storage_key LIKE '{blob}%')
            UNION
            SELECT ob.storage_key FROM oci_blobs ob
             WHERE ob.repository_id = $1 AND ob.storage_key LIKE '{blob}%'
            UNION
            SELECT '{blob}' || mbr.blob_digest FROM manifest_blob_refs mbr
             WHERE mbr.repository_id = $1
            UNION
            SELECT '{manifest}' || ot.manifest_digest FROM oci_tags ot
             WHERE ot.repository_id = $1
            UNION
            SELECT '{manifest}' || omr.child_digest FROM oci_manifest_refs omr
             WHERE omr.repository_id = $1
            UNION
            SELECT '{manifest}' || omr.parent_digest FROM oci_manifest_refs omr
             WHERE omr.repository_id = $1
            UNION
            -- #4311: a manifest known only through its `oci_manifests` record
            -- (an untagged image no index points at, overwritten tag history)
            -- has no artifacts row, tag or edge; without this arm its object
            -- leaks once the repository's rows cascade away.
            SELECT '{manifest}' || om.digest FROM oci_manifests om
             WHERE om.repository_id = $1
            UNION
            -- #3851: a final blob object this repository's abandoned push
            -- wrote (journaled, but its `oci_blobs` row never landed). The
            -- repository delete leaves it in place on a shared-namespace
            -- backend because another repository may use it; once the
            -- journal row cascades away this candidate is its only record.
            SELECT c.storage_key FROM oci_upload_cleanup_keys c
             WHERE c.repository_id = $1 AND c.storage_key LIKE '{blob}%'
        ) AS k(storage_key)
        ON CONFLICT (storage_backend, storage_path, storage_key) DO NOTHING
        "#,
        manifest = crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX,
        blob = OCI_BLOB_STORAGE_PREFIX,
    );
    let recorded = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(repo_id)
        .bind(&scope.backend)
        .bind(&scope.path)
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
    Ok(recorded)
}

/// Decode an `oci_upload_cleanup_keys` JOIN `repositories` row into an
/// [`OciUploadCleanupKey`]. Shared by the unreferenced and pending cleanup-key
/// selects, which project the identical column set.
fn decode_oci_cleanup_key_row(row: &sqlx::postgres::PgRow) -> Result<OciUploadCleanupKey> {
    Ok(OciUploadCleanupKey {
        id: row
            .try_get::<i64, _>("id")
            .map_err(|e| AppError::Database(e.to_string()))?,
        storage_key: row
            .try_get::<String, _>("storage_key")
            .map_err(|e| AppError::Database(e.to_string()))?,
        location: StorageLocation {
            backend: row
                .try_get::<String, _>("storage_backend")
                .map_err(|e| AppError::Database(e.to_string()))?,
            path: row
                .try_get::<String, _>("storage_path")
                .map_err(|e| AppError::Database(e.to_string()))?,
        },
        claim_token: row
            .try_get::<Option<Uuid>, _>("claim_token")
            .map_err(|e| AppError::Database(e.to_string()))?,
    })
}

async fn lock_abandoned_oci_upload_session(
    tx: &mut Transaction<'_, Postgres>,
    session_id: Uuid,
) -> sqlx::Result<Option<AbandonedOciUploadSession>> {
    let sql = format!(
        r#"
        SELECT s.id, r.storage_backend, r.storage_path,
               s.storage_temp_key, s.bytes_received
        FROM oci_upload_sessions s
        JOIN repositories r ON r.id = s.repository_id
        WHERE s.id = $1
          AND s.updated_at < NOW() - {ttl}
        FOR UPDATE OF s
        "#,
        ttl = ABANDONED_OCI_UPLOAD_TTL_SQL,
    );
    let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(session_id)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Ok(None);
    };

    let storage_temp_key: String = row.try_get("storage_temp_key")?;
    let part_rows = sqlx::query(
        r#"
        SELECT storage_key
        FROM oci_upload_parts
        WHERE upload_session_id = $1
        ORDER BY part_index ASC
        "#,
    )
    .bind(session_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut storage_keys: Vec<String> = part_rows
        .into_iter()
        .map(|row| row.try_get::<String, _>("storage_key"))
        .collect::<sqlx::Result<Vec<_>>>()?;
    storage_keys.push(storage_temp_key);
    storage_keys.sort();
    storage_keys.dedup();

    Ok(Some(AbandonedOciUploadSession {
        id: row.try_get("id")?,
        location: StorageLocation {
            backend: row.try_get("storage_backend")?,
            path: row.try_get("storage_path")?,
        },
        storage_keys,
        bytes_received: row.try_get("bytes_received")?,
    }))
}

/// Re-verify the orphan predicate for a single (storage_key, repo
/// location) inside an open transaction with a `FOR UPDATE` lock on the
/// candidate `artifacts` rows.
///
/// Returns `Ok(true)` if every soft-deleted `artifacts` row matching the
/// key still satisfies the orphan predicate; `Ok(false)` if any racing
/// writer has landed a protecting reference.
///
/// Postgres forbids `FOR UPDATE` together with aggregate functions in
/// the same SELECT, so we split the check into two steps:
///
/// 1. Acquire row locks on every `artifacts` row matching the
///    (storage_key, backend) tuple (path-narrowed only on `filesystem`
///    because cloud backends share a global keyspace across repos on
///    the same backend type) with a separate `SELECT ... FOR UPDATE`.
///    This is the bit that blocks any racing writer from flipping
///    `is_deleted` or otherwise modifying these rows until our tx ends.
/// 2. Re-evaluate the orphan predicate (an aggregate over the locked
///    rows) in a second non-locking SELECT. Because we hold the lock
///    from step 1, no row visible in step 2 can change underneath us
///    for the rest of the transaction.
///
/// The aggregate uses `bool_and`; if there are no matching rows the
/// aggregate is NULL and `COALESCE` returns false so we skip the delete
/// (there's nothing left to delete anyway).
///
/// Lock scope rationale: `ORPHAN_PREDICATE_SQL` treats `oci_tags`,
/// `oci_blobs`, and `oci_manifest_refs` as cross-repo on cloud backends
/// because S3/GCS/Azure storage keys are globally unique within the
/// configured bucket. The lock here must match the same scope, or a
/// racing writer in a sibling cloud repo could flip `is_deleted=false`
/// on a row that shares the storage_key without being blocked, and the
/// recheck would still observe the new live row in step 2 only if it
/// committed before the snapshot. Widening the lock to all repos on
/// the same cloud backend closes that window.
async fn is_still_orphan(
    tx: &mut Transaction<'_, Postgres>,
    storage_key: &str,
    storage_backend: &str,
    storage_path: &str,
    trash_retention_days: u32,
) -> sqlx::Result<Option<Vec<Uuid>>> {
    // Step 1: acquire row locks, and keep the ids: the caller deletes only
    // these rows (#6968 G4). A row committed after this lock was never
    // checked against the retention window, and if it is trashed before the
    // caller's delete it must stay in the trash.
    // `FOR UPDATE OF a` restricts the lock to the artifacts table so
    // we do not inadvertently lock the joined repositories row.
    //
    // Filesystem narrows by `storage_path` (each repo has its own
    // filesystem root); cloud backends span every repo on the same
    // backend type because they all share one bucket and the same
    // storage_key resolves to the same object.
    let locked: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT a.id
        FROM artifacts a
        JOIN repositories r ON r.id = a.repository_id
        WHERE a.storage_key = $1
          AND r.storage_backend = $2
          AND (
            r.storage_backend <> 'filesystem'
            OR r.storage_path = $3
          )
        FOR UPDATE OF a
        "#,
    )
    .bind(storage_key)
    .bind(storage_backend)
    .bind(storage_path)
    .fetch_all(&mut **tx)
    .await?;

    // Step 2: re-evaluate the orphan predicate against the locked rows.
    // Match scope used by step 1.
    let sql = format!(
        r#"
        SELECT COALESCE(bool_and({predicate}), false) AS still_orphan
        FROM artifacts a
        JOIN repositories r ON r.id = a.repository_id
        WHERE a.storage_key = $1
          AND r.storage_backend = $2
          AND (
            r.storage_backend <> 'filesystem'
            OR r.storage_path = $3
          )
        "#,
        predicate = orphan_predicate_sql(trash_retention_days),
    );

    let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(storage_key)
        .bind(storage_backend)
        .bind(storage_path)
        .fetch_one(&mut **tx)
        .await?;

    Ok(row
        .try_get::<bool, _>("still_orphan")
        .unwrap_or(false)
        .then_some(locked))
}

/// Re-verify the blob-orphan predicate for a single (repo, digest) inside
/// an open transaction with a `FOR UPDATE` lock on the `oci_blobs` row
/// (#1408; design from #1409).
///
/// The lock is narrowed to the (repo, digest) row because
/// `oci_blobs.repository_id` is part of its primary key. The orphan
/// re-check uses the same backend-aware [`BLOB_PROTECTED_BY_REFS_SQL`]
/// fragment as [`StorageGcService::select_orphan_blobs`] (cloud =
/// cross-repo on the shared bucket, filesystem = same `storage_path`), so
/// the initial scan and the locked re-check cannot drift.
///
/// `bool_and` collapses to a single value; an empty result (row gone)
/// returns `false` so the caller skips the delete.
///
/// `require_pending_mark` selects the phase (#1660): Phase A (**mark**)
/// passes `false` and ignores the marker; Phase B (**sweep**) passes `true`
/// and additionally requires the row to still carry a `pending_delete_at`
/// marker, so a blob a concurrent push resurrected (marker cleared under this
/// same lock) fails the check and is not swept. The `FOR UPDATE` lock in
/// step 1 is taken unconditionally in both phases, so the mark/sweep/resurrect
/// operations serialize on the row regardless of the marker filter.
async fn is_blob_still_orphan(
    tx: &mut Transaction<'_, Postgres>,
    repository_id: Uuid,
    digest: &str,
    require_pending_mark: bool,
) -> sqlx::Result<bool> {
    // Step 1: lock the (repo, digest) row so a racing pusher cannot
    // re-reference this blob between the re-check and the delete.
    sqlx::query(
        r#"
        SELECT id FROM oci_blobs
        WHERE repository_id = $1 AND digest = $2
        FOR UPDATE
        "#,
    )
    .bind(repository_id)
    .bind(digest)
    .fetch_all(&mut **tx)
    .await?;

    // Step 2: join the locked row back to its repository so the shared
    // `ob`/`r`-correlated fragment can resolve the row's backend and
    // storage_path; this keeps the re-check identical in scope to the
    // initial scan. When `require_pending_mark` ($3) is true, a row whose
    // marker a racer cleared is filtered out, `bool_and` over the empty set
    // collapses to the COALESCE default `false`, and the sweep skips it.
    let sql = format!(
        r#"
        SELECT COALESCE(bool_and(NOT {protected}), false) AS still_orphan
        FROM oci_blobs ob
        JOIN repositories r ON r.id = ob.repository_id
        WHERE ob.repository_id = $1 AND ob.digest = $2
          AND (NOT $3 OR ob.pending_delete_at IS NOT NULL)
        "#,
        protected = BLOB_PROTECTED_BY_REFS_SQL,
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(repository_id)
        .bind(digest)
        .bind(require_pending_mark)
        .fetch_one(&mut **tx)
        .await?;

    Ok(row.try_get::<bool, _>("still_orphan").unwrap_or(false))
}

/// Outcome of the push side's commit-time guard on a blob key's
/// cleanup-journal row. See [`claim_cleanup_journal_row_for_blob_commit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CleanupJournalClaim {
    /// No sweep owns this key. The journal row (if it still existed) has been
    /// deleted inside the caller's transaction, under the row lock, so a sweep
    /// that reaches phase 1 afterwards will match zero rows and skip its
    /// storage delete. The caller may commit its `oci_blobs` row.
    Cleared,
    /// A cleanup sweep has tombstoned this key under a live claim, or has
    /// already reaped its journal row: the object either is being deleted right
    /// now or is already gone. The caller **must not** commit an `oci_blobs`
    /// row for it, and must roll back and report a retryable failure.
    Doomed,
}

/// **The push side of the two-phase cleanup-key protocol (#3187).** Read this
/// together with [`StorageGcService::tombstone_cleanup_key_for_delete`], which
/// is the sweep side; neither half is correct alone.
///
/// Call this inside the *same transaction* that commits the `oci_blobs` row
/// for `storage_key`, strictly before that INSERT commits. `journal_id` is the
/// row id returned when the push registered the key
/// (`register_oci_upload_cleanup_key`), captured then rather than looked up by
/// `storage_key` now, so that a sweep having reaped *the row this push
/// registered* is distinguishable from there never having been one.
///
/// # Why the push has to participate
///
/// The cleanup sweep destroys `oci-blobs/<digest>` objects it believes nothing
/// references. Its liveness predicate is `NOT EXISTS (SELECT 1 FROM oci_blobs
/// ...)`, and a re-push of a swept digest **INSERTs a new** `oci_blobs` row —
/// there is no existing row for the sweep to have locked, so no amount of
/// `FOR UPDATE` on `oci_blobs` (the mechanism that protects the blob GC one
/// layer down, via [`is_blob_still_orphan`]) can serialize the two. The
/// journal row is the only object both sides touch, and this function is what
/// makes the push touch it under a lock.
///
/// # The protocol
///
/// 1. `SELECT ... FOR UPDATE` the journal row. This blocks against a sweep's
///    in-flight phase-1 tombstone `UPDATE`, and makes a sweep's phase-1
///    `UPDATE` block against us. That mutual exclusion is the whole guarantee;
///    everything below is just deciding who won.
/// 2. **Row present, tombstoned, claim still live** → [`Doomed`]. The sweep
///    committed its intent before we took the lock, so its `storage.delete()`
///    is already in flight or done. Committing an `oci_blobs` row here is
///    exactly the #3085 data loss.
/// 3. **Row present, no tombstone (or a lapsed claim)** → delete it under the
///    lock and return [`Cleared`]. A sweep's phase-1 `UPDATE` now finds no row,
///    so it never deletes the object. A tombstone whose `claim_expires_at` has
///    passed belongs to a crashed sweep and is not binding — otherwise a crash
///    would doom that digest permanently.
/// 4. **Row absent** → the push registered a row and something removed it.
///    Three causes, and they must not be conflated:
///    * A **concurrent push of the same key** won and cleared the row in the
///      same transaction that committed its own `oci_blobs` row. An
///      `oci_blobs` row referencing this key proves it: the peer's journal
///      delete and its INSERT commit together, so we cannot observe one
///      without the other. The bytes are live → [`Cleared`].
///    * The **repository was deleted**, cascading the journal row away
///      (`oci_upload_cleanup_keys.repository_id ... ON DELETE CASCADE`). No
///      sweep is involved and there is nothing to protect; return [`Cleared`]
///      so the caller's own `oci_blobs` INSERT fails on its foreign key and
///      reports *that*, rather than this function inventing a concurrent-GC
///      diagnosis for an unrelated failure.
///    * Otherwise a **sweep reaped it**. Phase 3 only removes a row whose
///      object it just deleted, so the bytes are gone → [`Doomed`].
///
/// [`Doomed`]: CleanupJournalClaim::Doomed
/// [`Cleared`]: CleanupJournalClaim::Cleared
pub(crate) async fn claim_cleanup_journal_row_for_blob_commit(
    conn: &mut sqlx::PgConnection,
    journal_id: i64,
    repository_id: Uuid,
    storage_key: &str,
) -> sqlx::Result<CleanupJournalClaim> {
    // Step 0 (#3851): take the per-key lock shared with registration and the
    // sweep's phase-1 tombstone, for the rest of the caller's transaction, and
    // refuse if ANY repository's row for this key is tombstoned under a live
    // claim. Journal rows are per repository, so on a shared-namespace backend
    // another repository's sweep can be deleting this very object while our
    // own row is untouched. (A filesystem repository has its own copy of
    // every object, so another repository's sweep cannot touch it.) Holding
    // the lock until the `oci_blobs` INSERT
    // commits also means a sweep's tombstone that runs after us sees that row
    // and skips the delete.
    lock_cleanup_journal_key(&mut *conn, storage_key).await?;
    let foreign_sweep = sqlx::query(
        "SELECT 1 AS present FROM oci_upload_cleanup_keys \
         WHERE storage_key = $1 AND id <> $2 \
           AND pending_delete_at IS NOT NULL \
           AND (claim_expires_at IS NULL OR claim_expires_at > NOW()) \
           AND NOT EXISTS ( \
             SELECT 1 FROM repositories r \
             WHERE r.id = $3 AND r.storage_backend = 'filesystem') \
         LIMIT 1",
    )
    .bind(storage_key)
    .bind(journal_id)
    .bind(repository_id)
    .fetch_optional(&mut *conn)
    .await?;
    if foreign_sweep.is_some() {
        return Ok(CleanupJournalClaim::Doomed);
    }

    // Step 1: take the row lock. `FOR UPDATE` conflicts with the sweep's
    // phase-1 `UPDATE`, so from here on exactly one of the two proceeds.
    //
    // `claim_expires_at IS NULL` is folded into "binding", not out of it, so
    // the expression is never SQL NULL and the conservative answer is the
    // default. Phase 1 always writes the tombstone and the lease together, so
    // a tombstone with no lease should not exist; if one ever does, refusing
    // the push is the safe way to be wrong.
    let row = sqlx::query(
        "SELECT pending_delete_at IS NOT NULL \
              AND (claim_expires_at IS NULL OR claim_expires_at > NOW()) AS doomed \
         FROM oci_upload_cleanup_keys WHERE id = $1 FOR UPDATE",
    )
    .bind(journal_id)
    .fetch_optional(&mut *conn)
    .await?;

    let Some(row) = row else {
        // Step 4: our journal row is gone. A peer push that cleared it
        // committed its `oci_blobs` row in the same transaction, so that row
        // is visible to us now if it exists at all. Since #3851 journal rows
        // are per (repository, key), so the only peer that can have cleared
        // ours pushed to this same repository: its proof row is in this
        // repository, and a deletion of this repository is also a deletion
        // of the row's owner (checked below).
        let live = sqlx::query(
            "SELECT 1 AS present FROM oci_blobs \
             WHERE storage_key = $1 AND repository_id = $2 LIMIT 1",
        )
        .bind(storage_key)
        .bind(repository_id)
        .fetch_optional(&mut *conn)
        .await?;
        if live.is_some() {
            return Ok(CleanupJournalClaim::Cleared);
        }
        // Not a peer push. Before blaming a sweep, rule out the repository
        // having been deleted underneath us, which cascades the journal row
        // away for reasons that have nothing to do with GC.
        let repo_alive = sqlx::query("SELECT 1 AS present FROM repositories WHERE id = $1")
            .bind(repository_id)
            .fetch_optional(&mut *conn)
            .await?;
        return Ok(if repo_alive.is_some() {
            CleanupJournalClaim::Doomed
        } else {
            CleanupJournalClaim::Cleared
        });
    };

    // Step 2: a live tombstone means the sweep got here first. A decode
    // failure propagates rather than defaulting — a guard against data loss
    // must not fail open on an unreadable answer.
    if row.try_get::<bool, _>("doomed")? {
        return Ok(CleanupJournalClaim::Doomed);
    }

    // Step 3: we hold the lock and the key is not doomed. Remove the journal
    // row inside the caller's transaction so it lands atomically with the
    // `oci_blobs` INSERT that follows.
    sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE id = $1")
        .bind(journal_id)
        .execute(&mut *conn)
        .await?;

    Ok(CleanupJournalClaim::Cleared)
}

/// Accumulate dry-run totals into a GC result.
pub(crate) fn accumulate_dry_run(result: &mut StorageGcResult, bytes: i64, count: i64) {
    result.storage_keys_deleted += 1;
    result.artifacts_removed += count;
    result.bytes_freed += bytes;
}

/// Record a successful GC deletion in the result.
pub(crate) fn record_gc_success(result: &mut StorageGcResult, bytes: i64, count: i64) {
    result.storage_keys_deleted += 1;
    result.artifacts_removed += count;
    result.bytes_freed += bytes;
}

/// Format a GC error message for a specific operation and storage key.
pub(crate) fn format_gc_error(operation: &str, storage_key: &str, error: &str) -> String {
    format!("Failed to {} for key {}: {}", operation, storage_key, error)
}

/// SQL clause restricting a GC candidate scan to one repository (#708).
///
/// Returns `AND <column> = $<param>` when `repo_scope` is `Some`, or an empty
/// string for the instance-wide scan. `param` is the 1-based placeholder
/// index the clause should use — one past the number of binds the unscoped
/// query already has — and the caller must bind the scoped id in that
/// position. Extracted as a pure helper so the clause shape (and its bind
/// arithmetic) is unit-testable without a database.
fn repo_scope_clause(column: &str, param: usize, repo_scope: Option<Uuid>) -> String {
    match repo_scope {
        Some(_) => format!("AND {column} = ${param}"),
        None => String::new(),
    }
}

/// Decoded global aggregate values for the OCI blob footprint report.
///
/// This is the row-free intermediate between the `totals_sql` query in
/// `StorageGcService::fetch_blob_footprint_totals` and the final
/// [`OciBlobFootprintReport`]. Splitting it out lets the report-assembly
/// logic (which is pure arithmetic/struct shuffling, not I/O) be unit
/// tested without a live database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlobFootprintTotals {
    pub total_blob_rows: i64,
    pub distinct_digests: i64,
    pub logical_bytes: i64,
    pub physical_bytes: i64,
    pub aged_distinct_digests: i64,
    pub aged_physical_bytes: i64,
}

/// Decode an `i64` aggregate column from a footprint-report row,
/// propagating the failure as a database error.
///
/// Deliberately NOT `unwrap_or(0)`: a decode mismatch (e.g. an un-cast
/// `NUMERIC` from `SUM`) silently reporting "0 bytes" is the swallow class
/// this codebase keeps re-finding — a plausible default standing in for an
/// error — and a footprint report that reads 0 could steer a wrong
/// deletion decision downstream.
fn decode_report_i64(row: &sqlx::postgres::PgRow, column: &str) -> Result<i64> {
    row.try_get(column)
        .map_err(|e| AppError::Database(format!("decode footprint column {column}: {e}")))
}

/// Build a single per-repository footprint row from decoded column values.
///
/// Pure mapping helper shared by the per-repo aggregate decode loop and
/// the unit tests. Holds no row/DB dependency so the construction can be
/// exercised without Postgres.
pub(crate) fn map_repo_footprint(
    repository_id: Uuid,
    blob_rows: i64,
    logical_bytes: i64,
) -> OciBlobRepoFootprint {
    OciBlobRepoFootprint {
        repository_id,
        blob_rows,
        logical_bytes,
    }
}

/// Assemble the final [`OciBlobFootprintReport`] from already-decoded
/// totals, the (already clamped) grace window, and the per-repository
/// rows.
///
/// Pure: it does no I/O and takes no locks. Extracted from
/// [`StorageGcService::oci_blob_footprint_report`] so the report-assembly
/// step is covered by `--lib` unit tests even though the surrounding query
/// execution requires a database.
pub(crate) fn assemble_blob_footprint_report(
    totals: BlobFootprintTotals,
    grace_hours: i64,
    per_repository: Vec<OciBlobRepoFootprint>,
) -> OciBlobFootprintReport {
    OciBlobFootprintReport {
        total_blob_rows: totals.total_blob_rows,
        distinct_digests: totals.distinct_digests,
        logical_bytes: totals.logical_bytes,
        physical_bytes: totals.physical_bytes,
        grace_hours,
        aged_distinct_digests: totals.aged_distinct_digests,
        aged_physical_bytes: totals.aged_physical_bytes,
        per_repository,
    }
}

/// Clamp a caller-supplied grace window (hours) for the blob footprint
/// report into a defensible range.
///
/// A non-positive or absurd value is coerced rather than rejected so the
/// reporting endpoint never errors on a bad query parameter:
/// - values `<= 0` fall back to [`BLOB_REPORT_GRACE_HOURS_DEFAULT`]
///   (a zero/negative grace window would mark freshly-uploaded blobs as
///   "aged", defeating the upload-race guard the window represents);
/// - values are capped at one year (8760 h) so `make_interval` cannot be
///   handed a pathological argument.
pub(crate) fn clamp_grace_hours(grace_hours: i64) -> i64 {
    const MAX_GRACE_HOURS: i64 = 24 * 365;
    if grace_hours <= 0 {
        BLOB_REPORT_GRACE_HOURS_DEFAULT
    } else {
        grace_hours.min(MAX_GRACE_HOURS)
    }
}

/// Check whether a storage backend type uses a shared (cloud) backend.
#[cfg(test)]
pub(crate) fn is_cloud_backend(backend_type: &str) -> bool {
    matches!(backend_type, "s3" | "azure" | "gcs")
}

/// Create an empty GC result for a given dry_run mode.
pub(crate) fn empty_gc_result(dry_run: bool) -> StorageGcResult {
    StorageGcResult {
        dry_run,
        storage_keys_deleted: 0,
        artifacts_removed: 0,
        bytes_freed: 0,
        errors: Vec::new(),
        maven_flat_objects_gated: 0,
        budget_exhausted: None,
    }
}

#[cfg(test)]
static STORAGE_GC_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
    std::sync::OnceLock::new();

#[cfg(test)]
pub(crate) async fn storage_gc_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    STORAGE_GC_TEST_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {

    use super::*;

    use async_trait::async_trait;
    use bytes::Bytes;
    use std::sync::Arc;
    use uuid::Uuid;

    /// #3368: GC must not delete proxy-cache OBJECTS, but must still reap the
    /// stale `artifacts` ROWS that name them.
    ///
    /// A soft-deleted legacy `artifacts` row can carry a proxy-cache key, and
    /// because `CacheKeys::derive` is pure, that is the SAME key a live
    /// `proxy_cache_artifacts` row points at. The orphan predicate never
    /// consults that catalog, so deleting the object destroys a live cache
    /// entry and strands its catalog row (whose `size_bytes` then over-counts
    /// until the next fetch). Anchoring the key layout is what made that
    /// delete actually land — before, it addressed a key nothing had written.
    ///
    /// Skipping the *object* rather than excluding the *key* from the
    /// candidate scan is load-bearing: this hard-delete is the only automatic
    /// reaper of soft-deleted `artifacts` rows (the other production
    /// `DELETE FROM artifacts` are the path-specific re-upload tombstone in
    /// `handlers/mod.rs` and an explicit trash purge), so excluding the key
    /// would leave these rows unreclaimable forever.
    ///
    /// FAILS ON MAIN: the object is deleted.
    #[tokio::test]
    async fn test_gc_spares_proxy_cache_objects_but_reaps_their_rows_3368() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "pypi").await else {
            return;
        };

        // A live cache object, written where the proxy cache writes it, plus
        // the stale soft-deleted `artifacts` row that also names it.
        let uid = Uuid::new_v4().simple().to_string();
        let cache_key = format!("proxy-cache/remote-{uid}/simple/six/six-1.0.whl/__content__");
        let hosted_key = format!("pypi/six/1.0/six-1.0-{uid}.whl");
        let storage = fixture
            .state
            .storage_for_repo(
                &tdh::make_repo_info(
                    fixture.repo_id,
                    &fixture.repo_key,
                    &fixture.storage_dir,
                    "local",
                    None,
                )
                .storage_location(),
            )
            .expect("resolve storage");
        for key in [&cache_key, &hosted_key] {
            storage
                .put(key, bytes::Bytes::from_static(b"payload"))
                .await
                .expect("seed object");
        }
        for key in [&cache_key, &hosted_key] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key, uploaded_by, is_deleted) \
                 VALUES ($1, $2, 'six', '1.0', 7, 'cafe', 'application/zip', $2, $3, true)",
            )
            .bind(fixture.repo_id)
            .bind(key)
            .bind(fixture.user_id)
            .execute(&fixture.pool)
            .await
            .expect("insert soft-deleted row");
        }

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        service.run_gc(false).await.expect("gc run");

        let cache_object = storage
            .exists(&cache_key)
            .await
            .expect("probe cache object");
        let hosted_object = storage
            .exists(&hosted_key)
            .await
            .expect("probe hosted object");
        let rows_left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND storage_key = ANY($2)",
        )
        .bind(fixture.repo_id)
        .bind(vec![cache_key.clone(), hosted_key.clone()])
        .fetch_one(&fixture.pool)
        .await
        .expect("count surviving rows");

        fixture.teardown().await;

        assert!(
            cache_object,
            "#3368: the proxy-cache object is owned by proxy_cache_artifacts, which this \
             predicate cannot see; GC must leave it to purge_repo_cache / lifecycle expiry"
        );
        assert!(
            !hosted_object,
            "negative control: a hosted orphan object must still be reclaimed, or the whole \
             sweep has been disabled rather than scoped"
        );
        assert_eq!(
            rows_left, 0,
            "both stale rows must still be hard-deleted; this is the only reaper of \
             soft-deleted artifacts rows, so sparing the object must not spare the row"
        );
    }

    // -----------------------------------------------------------------------
    // #3733: OCI objects orphaned by a repository delete
    // -----------------------------------------------------------------------

    /// The candidate sweep's grace window and the blob GC's must stay the same
    /// value: they exist for the same hazard (an object written before the row
    /// that references it), so a change to one that skips the other would
    /// silently make this sweep the riskier of the two. Since #2906 both bind
    /// one configurable value; this pins the default and the SQL spelling, and
    /// `configured_min_blob_age_governs_both_grace_windows` pins the behaviour.
    #[test]
    fn oci_gc_candidate_grace_matches_blob_grace() {
        assert_eq!(MIN_BLOB_AGE_SECS, 24 * 60 * 60);
        assert_eq!(
            OCI_GC_CANDIDATE_MIN_AGE_SQL, "make_interval(secs => $2::BIGINT)",
            "the candidate interval must be bound from the configured minimum blob age, \
             not spelled as a literal that a BLOB_GC_MIN_AGE_SECS override would miss"
        );
    }

    /// #2906: the operator knob is clamped into a sane corridor, and the
    /// default sits inside it unchanged.
    #[test]
    fn min_blob_age_clamp_bounds() {
        assert_eq!(clamp_min_blob_age_secs(0), MIN_BLOB_AGE_FLOOR_SECS);
        assert_eq!(clamp_min_blob_age_secs(59), 60);
        assert_eq!(clamp_min_blob_age_secs(60), 60);
        assert_eq!(clamp_min_blob_age_secs(3600), 3600);
        assert_eq!(
            clamp_min_blob_age_secs(MIN_BLOB_AGE_SECS),
            MIN_BLOB_AGE_SECS
        );
        assert_eq!(clamp_min_blob_age_secs(u64::MAX), MIN_BLOB_AGE_CEILING_SECS);
        // A recommended floor above the hard floor, both under the default.
        const _: () = assert!(MIN_BLOB_AGE_FLOOR_SECS < MIN_BLOB_AGE_RECOMMENDED_SECS);
        const _: () = assert!(MIN_BLOB_AGE_RECOMMENDED_SECS <= MIN_BLOB_AGE_SECS);
    }

    /// #2906: a configured minimum blob age moves BOTH grace windows: the
    /// unreferenced-`oci_blobs` scan (mark phase input) and the recorded OCI GC
    /// candidate scan. A two-hour-old orphan blob and a two-hour-old candidate
    /// are shielded by the 24h default and eligible under a 1h override.
    #[tokio::test]
    async fn configured_min_blob_age_governs_both_grace_windows() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let digest = format!("sha256:{}", Uuid::new_v4().simple().to_string().repeat(2));
        let blob_key = format!("{OCI_BLOB_STORAGE_PREFIX}{digest}");
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key, created_at) \
             VALUES ($1, $2, 1, $3, NOW() - INTERVAL '2 hours')",
        )
        .bind(fx.repo_id)
        .bind(&digest)
        .bind(&blob_key)
        .execute(&fx.pool)
        .await
        .expect("insert two-hour-old orphan blob");
        let candidate_key = format!(
            "{OCI_BLOB_STORAGE_PREFIX}sha256:{}",
            Uuid::new_v4().simple()
        );
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path, recorded_at) \
             VALUES ($1, 'filesystem', $2, NOW() - INTERVAL '2 hours')",
        )
        .bind(&candidate_key)
        .bind(fx.storage_dir.to_string_lossy().to_string())
        .execute(&fx.pool)
        .await
        .expect("insert two-hour-old OCI GC candidate");

        let sees = |service: StorageGcService| {
            let digest = digest.clone();
            let candidate_key = candidate_key.clone();
            async move {
                // select_orphan_blobs is keyset-paged (#2524): walk every page
                // so the answer does not depend on how many other orphans the
                // shared test DB holds.
                let mut blob = false;
                let mut cursor = BlobCursor::default();
                loop {
                    let page = service
                        .select_orphan_blobs(&cursor)
                        .await
                        .expect("orphan blob scan");
                    if page
                        .iter()
                        .any(|r| r.try_get::<String, _>("digest").ok().as_deref() == Some(&digest))
                    {
                        blob = true;
                        break;
                    }
                    match next_page_cursor(&page, service.candidate_page_size, BlobCursor::from_row)
                    {
                        Some(next) => cursor = next,
                        None => break,
                    }
                }
                let candidate = service
                    .select_oci_gc_candidates()
                    .await
                    .expect("candidate scan")
                    .iter()
                    .any(|c| c.storage_key() == candidate_key);
                (blob, candidate)
            }
        };
        let registry = fx.state.storage_registry.clone();
        let default_view = sees(StorageGcService::new(fx.pool.clone(), registry.clone())).await;
        let configured_view =
            sees(StorageGcService::new(fx.pool.clone(), registry).with_min_blob_age_secs(3600))
                .await;

        sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&candidate_key)
            .execute(&fx.pool)
            .await
            .expect("remove test candidate");
        fx.teardown().await;

        assert_eq!(
            default_view,
            (false, false),
            "the 24h default must shield a two-hour-old blob and candidate"
        );
        assert_eq!(
            configured_view,
            (true, true),
            "a 1h BLOB_GC_MIN_AGE_SECS must expose both to GC, together"
        );
    }

    /// The reference predicate must test every table that can make an OCI
    /// object reachable, not just the two the ordinary candidate scans start
    /// from. A manifest reachable only through `oci_tags` or an image-index
    /// edge, or a blob reachable only through `manifest_blob_refs`, is exactly
    /// the cross-repo reference #1598 lost data over.
    #[test]
    fn oci_gc_candidate_predicate_covers_every_reference_table() {
        let sql = OCI_GC_CANDIDATE_REFERENCED_SQL.as_str();
        for table in [
            "artifacts",
            "oci_blobs",
            "manifest_blob_refs",
            "oci_tags",
            "oci_manifest_refs",
            "oci_upload_cleanup_keys",
            "artifact_versions",
            "maven_flat_object_owner",
        ] {
            assert!(
                sql.contains(&format!("FROM {table} t ")),
                "reference predicate must consult {table}"
            );
        }
        assert!(
            sql.contains("tr.storage_backend <> 'filesystem' OR tr.storage_path = $3"),
            "the predicate must keep the cloud/filesystem object-identity split"
        );
    }

    /// Cloud backends share one flat keyspace, so a candidate's identity there
    /// is (backend, key) alone; `filesystem` roots a tree per repository, so
    /// the path is part of the identity.
    #[test]
    fn oci_gc_candidate_scope_normalizes_cloud_paths() {
        let fs = oci_gc_candidate_scope(&StorageLocation {
            backend: "filesystem".to_string(),
            path: "/srv/ak/repo-a".to_string(),
        });
        assert_eq!(fs.path, "/srv/ak/repo-a");
        let s3 = oci_gc_candidate_scope(&StorageLocation {
            backend: "s3".to_string(),
            path: "/srv/ak/repo-a".to_string(),
        });
        assert_eq!(
            s3.path, "",
            "two repositories on one bucket must record ONE candidate row per object"
        );
    }

    /// #3733: deleting an OCI repository leaves its committed
    /// `oci-manifests/*` / `oci-blobs/*` objects on storage — the purge
    /// excludes them because they may be shared (#1598) — and then CASCADEs
    /// away the `artifacts` / `oci_blobs` rows Storage GC and Blob GC scan
    /// from, so nothing can ever find them again.
    ///
    /// Push-shaped fixture, two repositories sharing one layer blob:
    /// deleting the first must leave the shared blob alone (repo B still
    /// serves it) while reclaiming the layer and manifest only repo A had;
    /// deleting the second must then reclaim the rest.
    ///
    /// FAILS ON MAIN: every one of repo A's objects survives both deletes.
    #[tokio::test]
    async fn oci_objects_orphaned_by_repository_delete_are_reclaimed_3733() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        // Both repositories root at ONE directory, so the filesystem backend
        // resolves a given key to the SAME physical object for both — the flat
        // global keyspace every cloud backend has, and the shape in which
        // cross-repo blob sharing is observable at all.
        let (repo_b, _repo_b_key, repo_b_dir) = tdh::create_repo(&fx.pool, "local", "docker").await;
        let shared_root = fx.storage_dir.to_string_lossy().into_owned();
        sqlx::query("UPDATE repositories SET storage_path = $1 WHERE id = ANY($2)")
            .bind(&shared_root)
            .bind(&[fx.repo_id, repo_b][..])
            .execute(&fx.pool)
            .await
            .expect("share one storage root between both repos");

        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: shared_root.clone(),
        };
        let storage = fx
            .state
            .storage_for_repo(&location)
            .expect("resolve shared storage");

        // Randomized per run: a fixed digest could be referenced by another
        // test's leftover rows and mask the bug by satisfying the predicate for
        // the wrong reason.
        let shared_layer = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let solo_layer = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let manifest_a = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let manifest_b = format!("sha256:{:0>64}", Uuid::new_v4().simple());

        let blob_key = |d: &str| format!("oci-blobs/{d}");
        let manifest_key = |d: &str| format!("oci-manifests/{d}");
        for key in [
            blob_key(&shared_layer),
            blob_key(&solo_layer),
            manifest_key(&manifest_a),
            manifest_key(&manifest_b),
        ] {
            storage
                .put(&key, bytes::Bytes::from(format!("bytes for {key}")))
                .await
                .expect("seed OCI object");
        }

        // Push-shaped rows: each repo has a tagged manifest with an `artifacts`
        // row, `manifest_blob_refs` edges to its layers, and `oci_blobs` rows
        // for the layers it uploaded. The shared layer is uploaded (and so
        // rowed) by BOTH.
        for (repo, digest) in [
            (fx.repo_id, &shared_layer),
            (fx.repo_id, &solo_layer),
            (repo_b, &shared_layer),
        ] {
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 VALUES ($1, $2, 7, $3)",
            )
            .bind(repo)
            .bind(digest)
            .bind(blob_key(digest))
            .execute(&fx.pool)
            .await
            .expect("seed oci_blobs row");
        }
        for (repo, manifest, layer) in [
            (fx.repo_id, &manifest_a, &shared_layer),
            (fx.repo_id, &manifest_a, &solo_layer),
            (repo_b, &manifest_b, &shared_layer),
        ] {
            sqlx::query(
                "INSERT INTO manifest_blob_refs \
                 (manifest_digest, blob_digest, repository_id, kind) VALUES ($1, $2, $3, 'layer')",
            )
            .bind(manifest)
            .bind(layer)
            .bind(repo)
            .execute(&fx.pool)
            .await
            .expect("seed manifest_blob_refs row");
        }
        for (repo, manifest) in [(fx.repo_id, &manifest_a), (repo_b, &manifest_b)] {
            sqlx::query(
                "INSERT INTO oci_tags \
                 (repository_id, name, tag, manifest_digest, manifest_content_type) \
                 VALUES ($1, 'temp', 'v1', $2, 'application/vnd.oci.image.manifest.v1+json')",
            )
            .bind(repo)
            .bind(manifest)
            .execute(&fx.pool)
            .await
            .expect("seed oci_tags row");
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'temp', 'v1', 7, 'cafe', \
                         'application/vnd.oci.image.manifest.v1+json', $2)",
            )
            .bind(repo)
            .bind(manifest_key(manifest))
            .execute(&fx.pool)
            .await
            .expect("seed manifest artifacts row");
        }

        let service = StorageGcService::new(fx.pool.clone(), fx.state.storage_registry.clone());

        // --- Delete repo A, exactly as the handler does: record, then delete.
        delete_repo_recording_candidates(&fx.pool, fx.repo_id, &location).await;
        age_oci_gc_candidates(&fx.pool).await;
        // Every key repo A referenced must be discoverable again, including
        // the shared one: the sweep, not the scan, decides what survives.
        let scanned: std::collections::BTreeSet<String> = service
            .select_oci_gc_candidates()
            .await
            .expect("scan recorded candidates")
            .iter()
            .map(|c| c.storage_key().to_string())
            .collect();
        let scanned_all_of_repo_a = [
            blob_key(&shared_layer),
            blob_key(&solo_layer),
            manifest_key(&manifest_a),
        ]
        .iter()
        .all(|k| scanned.contains(k));
        service.run_gc(false).await.expect("gc after first delete");

        let shared_after_a = storage.exists(&blob_key(&shared_layer)).await.unwrap();
        let solo_after_a = storage.exists(&blob_key(&solo_layer)).await.unwrap();
        let manifest_a_after = storage.exists(&manifest_key(&manifest_a)).await.unwrap();
        let manifest_b_after = storage.exists(&manifest_key(&manifest_b)).await.unwrap();
        let candidates_left_a = surviving_candidate_count(
            &fx.pool,
            &[
                blob_key(&shared_layer),
                blob_key(&solo_layer),
                manifest_key(&manifest_a),
            ],
        )
        .await;

        // --- Delete repo B: nothing references any of it now.
        delete_repo_recording_candidates(&fx.pool, repo_b, &location).await;
        age_oci_gc_candidates(&fx.pool).await;
        service.run_gc(false).await.expect("gc after second delete");

        let shared_after_b = storage.exists(&blob_key(&shared_layer)).await.unwrap();
        let manifest_b_final = storage.exists(&manifest_key(&manifest_b)).await.unwrap();

        let _ = std::fs::remove_dir_all(&repo_b_dir);
        fx.teardown().await;

        assert!(
            scanned_all_of_repo_a,
            "#3733: the recorded candidates are the ONLY way these keys are discoverable \
             once the repository's rows have CASCADED away"
        );
        assert!(
            shared_after_a,
            "the layer repo B still serves must survive repo A's delete; reclaiming it is \
             the #1598 data-loss bug"
        );
        assert!(
            !solo_after_a,
            "#3733: the layer only repo A referenced is unreachable from any surviving \
             repository and must be reclaimed"
        );
        assert!(
            !manifest_a_after,
            "#3733: repo A's manifest object must be reclaimed once its tag/artifact rows \
             have CASCADED away"
        );
        assert!(
            manifest_b_after,
            "negative control: repo B's own manifest is still tagged and must be untouched"
        );
        assert_eq!(
            candidates_left_a, 0,
            "every candidate must be consumed by its sweep — deleted with its object, or \
             dropped because something still references it — so the set stays bounded"
        );
        assert!(
            !shared_after_b,
            "#3733: once the last repository referencing the shared layer is gone the object \
             must be reclaimed too"
        );
        assert!(
            !manifest_b_final,
            "#3733: repo B's manifest must be reclaimed as well"
        );
    }

    /// #3851 review SF1: a cloud repository's abandoned push wrote its final
    /// `oci-blobs/<digest>` object (journaled) but never landed the
    /// `oci_blobs` row. Repository delete leaves shared-namespace blob keys in
    /// place, and the journal row cascades away — so the recorded candidate is
    /// the object's only record, and the sweep must reclaim it.
    #[tokio::test]
    async fn abandoned_journaled_blob_of_a_deleted_cloud_repo_is_reclaimed() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        const CLOUD: &str = "sf1-shared-cloud";
        let shared: Arc<dyn crate::storage::StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(&fx.storage_dir),
        );
        let mut backends = std::collections::HashMap::new();
        backends.insert(CLOUD.to_string(), shared.clone());
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            "filesystem".to_string(),
        ));
        sqlx::query("UPDATE repositories SET storage_backend = $1 WHERE id = $2")
            .bind(CLOUD)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("cloud-style repo");
        let location = StorageLocation {
            backend: CLOUD.to_string(),
            path: fx.storage_dir.to_string_lossy().into_owned(),
        };

        let key = format!("oci-blobs/sha256:{:0>64}", Uuid::new_v4().simple());
        shared
            .put(&key, Bytes::from_static(b"abandoned push"))
            .await
            .expect("final copy");
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key) VALUES ($1, $2)",
        )
        .bind(fx.repo_id)
        .bind(&key)
        .execute(&fx.pool)
        .await
        .expect("journal row");

        delete_repo_recording_candidates(&fx.pool, fx.repo_id, &location).await;
        let recorded = surviving_candidate_count(&fx.pool, std::slice::from_ref(&key)).await;
        age_oci_gc_candidates(&fx.pool).await;
        StorageGcService::new(fx.pool.clone(), registry)
            .run_gc(false)
            .await
            .expect("gc");
        let survived = shared.exists(&key).await.expect("exists");
        let left = surviving_candidate_count(&fx.pool, std::slice::from_ref(&key)).await;
        fx.teardown().await;

        assert_eq!(
            recorded, 1,
            "the journaled blob key must be recorded as a candidate"
        );
        assert!(!survived, "the orphaned object must be reclaimed");
        assert_eq!(left, 0, "the candidate is consumed");
    }

    /// Seed an `artifacts` row naming `key` in `repo` (generic, content-addressed
    /// shape), soft-deleted when `trashed`.
    async fn seed_generic_artifact_row(pool: &PgPool, repo: Uuid, key: &str, trashed: bool) {
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                 content_type, storage_key, is_deleted, deleted_at) \
             VALUES ($1, $2, 'payload.bin', 7, $3, 'application/octet-stream', $4, $5, \
                     CASE WHEN $5 THEN NOW() - INTERVAL '48 hours' END)",
        )
        .bind(repo)
        .bind(format!("dir/{}/payload.bin", Uuid::new_v4().simple()))
        .bind("0".repeat(64))
        .bind(key)
        .bind(trashed)
        .execute(pool)
        .await
        .expect("seed generic artifacts row");
    }

    /// #4833: two repositories delete while sharing content-addressed generic
    /// keys on one storage root (the shape every cloud backend has). Each
    /// delete spares a key the other still holds, so when both collect before
    /// either cascades, the objects outlive both and nothing records them. The
    /// delete now hands every spared key to the candidate set; the sweep must
    /// keep an object a surviving repository still references (here by an
    /// older revision) and reclaim one nothing references.
    #[tokio::test]
    async fn spared_generic_keys_are_reclaimed_once_no_repository_references_them_4833() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (repo_b, _kb, repo_b_dir) = tdh::create_repo(&fx.pool, "local", "generic").await;
        let (repo_c, _kc, repo_c_dir) = tdh::create_repo(&fx.pool, "local", "generic").await;
        let shared_root = fx.storage_dir.to_string_lossy().into_owned();
        sqlx::query("UPDATE repositories SET storage_path = $1 WHERE id = ANY($2)")
            .bind(&shared_root)
            .bind(&[fx.repo_id, repo_b, repo_c][..])
            .execute(&fx.pool)
            .await
            .expect("share one storage root");
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: shared_root,
        };
        let storage = fx.state.storage_for_repo(&location).expect("storage");
        let content_key = || {
            let sha = format!("{:0>64}", Uuid::new_v4().simple());
            format!("{}/{}/{}", &sha[..2], &sha[2..4], sha)
        };
        let orphaned = content_key();
        let revision_held = content_key();
        for key in [&orphaned, &revision_held] {
            storage
                .put(key, Bytes::from_static(b"payload"))
                .await
                .expect("seed object");
            seed_generic_artifact_row(&fx.pool, fx.repo_id, key, false).await;
            seed_generic_artifact_row(&fx.pool, repo_b, key, false).await;
        }
        sqlx::query(
            "INSERT INTO artifact_versions (repository_id, path, revision, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
             VALUES ($1, 'dir/old.bin', 1, 'old.bin', 7, $2, 'application/octet-stream', $3)",
        )
        .bind(repo_c)
        .bind("0".repeat(64))
        .bind(&revision_held)
        .execute(&fx.pool)
        .await
        .expect("seed artifact_versions row");

        // Both deletes collect before either cascades: each spares both keys.
        let none = std::collections::BTreeSet::new();
        let mut recorded = 0;
        for repo in [fx.repo_id, repo_b] {
            recorded += record_spared_artifact_gc_candidates(&fx.pool, repo, &location, &none)
                .await
                .expect("record spared keys");
        }
        sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(&[fx.repo_id, repo_b][..])
            .execute(&fx.pool)
            .await
            .expect("delete A and B");
        age_oci_gc_candidates(&fx.pool).await;
        StorageGcService::new(fx.pool.clone(), fx.state.storage_registry.clone())
            .run_gc(false)
            .await
            .expect("gc");
        let orphaned_survived = storage.exists(&orphaned).await.expect("exists");
        let revision_held_survived = storage.exists(&revision_held).await.expect("exists");
        let left =
            surviving_candidate_count(&fx.pool, &[orphaned.clone(), revision_held.clone()]).await;

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_c)
            .execute(&fx.pool)
            .await
            .expect("delete C");
        let _ = std::fs::remove_dir_all(&repo_b_dir);
        let _ = std::fs::remove_dir_all(&repo_c_dir);
        fx.teardown().await;

        assert_eq!(
            recorded, 2,
            "each spared key is recorded once per storage scope"
        );
        assert!(
            !orphaned_survived,
            "#4833: an object no surviving repository references must be reclaimed"
        );
        assert!(
            revision_held_survived,
            "an older revision in a surviving repository must keep the object"
        );
        assert_eq!(left, 0, "every candidate is consumed by its sweep");
    }

    /// #7653: deleting the HEAD of a versioned coordinate must not take the
    /// bytes its revision still points to. A trashed row without a revision
    /// is reclaimed as before.
    #[tokio::test]
    async fn trashed_head_keeps_the_bytes_a_revision_names_7653() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fx.storage_dir.to_string_lossy().into_owned(),
        };
        let storage = fx.state.storage_for_repo(&location).expect("storage");
        let content_key = || {
            let sha = format!("{:0>64}", Uuid::new_v4().simple());
            format!("{}/{}/{}", &sha[..2], &sha[2..4], sha)
        };
        let orphaned = content_key();
        let revision_held = content_key();
        for key in [&orphaned, &revision_held] {
            storage
                .put(key, Bytes::from_static(b"payload"))
                .await
                .expect("seed object");
            seed_generic_artifact_row(&fx.pool, fx.repo_id, key, true).await;
        }
        sqlx::query(
            "INSERT INTO artifact_versions (repository_id, path, revision, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
             VALUES ($1, 'dir/held.bin', 1, 'held.bin', 7, $2, 'application/octet-stream', $3)",
        )
        .bind(fx.repo_id)
        .bind("0".repeat(64))
        .bind(&revision_held)
        .execute(&fx.pool)
        .await
        .expect("seed artifact_versions row");

        StorageGcService::new(fx.pool.clone(), fx.state.storage_registry.clone())
            .run_gc(false)
            .await
            .expect("gc");
        let orphaned_survived = storage.exists(&orphaned).await.expect("exists");
        let revision_held_survived = storage.exists(&revision_held).await.expect("exists");
        fx.teardown().await;

        assert!(!orphaned_survived, "an unreferenced object is reclaimed");
        assert!(
            revision_held_survived,
            "a revision must keep its object after the HEAD is deleted"
        );
    }

    /// #4833 (GC side): on `filesystem` every repository keeps its own copy of
    /// a content-addressed key in its own tree. A trashed copy in one
    /// repository must be reclaimable while another repository serves ITS copy
    /// of the same key; the orphan predicate's live-row arm used to look across
    /// every repository and kept the trashed file forever.
    #[tokio::test]
    async fn trashed_filesystem_copy_is_reclaimed_while_another_repo_serves_the_same_key_4833() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (repo_b, _kb, repo_b_dir) = tdh::create_repo(&fx.pool, "local", "generic").await;
        let loc_a = StorageLocation {
            backend: "filesystem".to_string(),
            path: fx.storage_dir.to_string_lossy().into_owned(),
        };
        let loc_b = StorageLocation {
            backend: "filesystem".to_string(),
            path: repo_b_dir.to_string_lossy().into_owned(),
        };
        let storage_a = fx.state.storage_for_repo(&loc_a).expect("storage A");
        let storage_b = fx.state.storage_for_repo(&loc_b).expect("storage B");
        let sha = format!("{:0>64}", Uuid::new_v4().simple());
        let key = format!("{}/{}/{}", &sha[..2], &sha[2..4], sha);
        for s in [&storage_a, &storage_b] {
            s.put(&key, Bytes::from_static(b"payload"))
                .await
                .expect("seed copy");
        }
        seed_generic_artifact_row(&fx.pool, fx.repo_id, &key, true).await;
        seed_generic_artifact_row(&fx.pool, repo_b, &key, false).await;

        StorageGcService::new(fx.pool.clone(), fx.state.storage_registry.clone())
            .run_gc(false)
            .await
            .expect("gc");
        let a_survived = storage_a.exists(&key).await.expect("exists A");
        let b_survived = storage_b.exists(&key).await.expect("exists B");
        let b_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND storage_key = $2",
        )
        .bind(repo_b)
        .bind(&key)
        .fetch_one(&fx.pool)
        .await
        .expect("count B rows");

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_b)
            .execute(&fx.pool)
            .await
            .expect("delete B");
        let _ = std::fs::remove_dir_all(&repo_b_dir);
        fx.teardown().await;

        assert!(
            !a_survived,
            "#4833: the trashed copy in repo A's tree must be reclaimed"
        );
        assert!(b_survived, "repo B's own copy must be untouched");
        assert_eq!(b_rows, 1, "repo B's live row must be untouched");
    }

    /// Repository-delete hand-off, as `delete_repository` performs it: record
    /// the committed OCI keys, then let the delete CASCADE the rows away.
    async fn delete_repo_recording_candidates(
        pool: &PgPool,
        repo_id: Uuid,
        location: &StorageLocation,
    ) {
        record_oci_gc_candidates(pool, repo_id, location)
            .await
            .expect("record OCI GC candidates");
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("delete repository");
    }

    /// Push the recorded candidates past the sweep's grace window. The window
    /// protects an object written before the row that references it; nothing
    /// in this fixture is mid-push, so aging the rows is the honest way to
    /// reach the sweep in one pass.
    async fn age_oci_gc_candidates(pool: &PgPool) {
        sqlx::query("UPDATE oci_gc_candidates SET recorded_at = NOW() - INTERVAL '48 hours'")
            .execute(pool)
            .await
            .expect("age OCI GC candidates");
    }

    /// Candidate rows still naming any of `keys`. Scoped to this test's own
    /// randomized keys so a sibling test's rows in the shared database cannot
    /// make the assertion flap.
    async fn surviving_candidate_count(pool: &PgPool, keys: &[String]) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM oci_gc_candidates WHERE storage_key = ANY($1)")
            .bind(keys)
            .fetch_one(pool)
            .await
            .expect("count surviving candidates")
    }

    // -----------------------------------------------------------------------
    // Mock storage backend for unit tests
    // -----------------------------------------------------------------------

    struct MockStorage;

    #[async_trait]
    impl crate::storage::StorageBackend for MockStorage {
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
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    fn make_pool() -> PgPool {
        use sqlx::postgres::PgPoolOptions;
        PgPoolOptions::new()
            .max_connections(1)
            .idle_timeout(std::time::Duration::from_secs(1))
            // Every acquire is doomed (no DB at localhost/test); fail in 1s
            // instead of sqlx's default 30s so the db-unreachable tests do
            // not serialize 30-60s sleeps through the db-serial group.
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy_with(
                sqlx::postgres::PgConnectOptions::new()
                    .host("localhost")
                    .database("test"),
            )
    }

    fn make_service(backend_type: &str) -> StorageGcService {
        let mut backends = std::collections::HashMap::new();
        if backend_type != "filesystem" {
            backends.insert(
                backend_type.to_string(),
                Arc::new(MockStorage) as Arc<dyn crate::storage::StorageBackend>,
            );
        }
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            backend_type.to_string(),
        ));
        StorageGcService::new(make_pool(), registry)
    }

    // -----------------------------------------------------------------------
    // StorageGcResult: serialization (existing tests)
    // -----------------------------------------------------------------------

    #[test]
    fn test_storage_gc_result_serialization() {
        let result = StorageGcResult {
            dry_run: false,
            storage_keys_deleted: 5,
            artifacts_removed: 12,
            bytes_freed: 1024 * 1024,
            errors: vec![],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"storage_keys_deleted\":5"));
        assert!(json.contains("\"artifacts_removed\":12"));
    }

    #[test]
    fn test_storage_gc_result_dry_run() {
        let result = StorageGcResult {
            dry_run: true,
            storage_keys_deleted: 0,
            artifacts_removed: 0,
            bytes_freed: 0,
            errors: vec![],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"dry_run\":true"));
    }

    #[test]
    fn test_storage_gc_result_with_errors() {
        let result = StorageGcResult {
            dry_run: false,
            storage_keys_deleted: 3,
            artifacts_removed: 3,
            bytes_freed: 512,
            errors: vec!["Failed to delete key abc".to_string()],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        let deserialized: StorageGcResult = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.errors.len(), 1);
        assert_eq!(deserialized.storage_keys_deleted, 3);
    }

    // -----------------------------------------------------------------------
    // StorageGcResult: additional serde and edge-case tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_storage_gc_result_serde_roundtrip() {
        let original = StorageGcResult {
            dry_run: true,
            storage_keys_deleted: 42,
            artifacts_removed: 100,
            bytes_freed: 999_999_999,
            errors: vec![
                "error one".to_string(),
                "error two".to_string(),
                "error three".to_string(),
            ],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&original).unwrap();
        let restored: StorageGcResult = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.dry_run, original.dry_run);
        assert_eq!(restored.storage_keys_deleted, original.storage_keys_deleted);
        assert_eq!(restored.artifacts_removed, original.artifacts_removed);
        assert_eq!(restored.bytes_freed, original.bytes_freed);
        assert_eq!(restored.errors, original.errors);
    }

    #[test]
    fn test_storage_gc_result_deserialization_from_json() {
        let json = r#"{
            "dry_run": false,
            "storage_keys_deleted": 7,
            "artifacts_removed": 20,
            "bytes_freed": 4096,
            "errors": ["something went wrong"]
        }"#;
        let result: StorageGcResult = serde_json::from_str(json).unwrap();
        assert!(!result.dry_run);
        assert_eq!(result.storage_keys_deleted, 7);
        assert_eq!(result.artifacts_removed, 20);
        assert_eq!(result.bytes_freed, 4096);
        assert_eq!(result.errors, vec!["something went wrong"]);
    }

    #[test]
    fn test_storage_gc_result_large_numbers() {
        let result = StorageGcResult {
            dry_run: false,
            storage_keys_deleted: i64::MAX,
            artifacts_removed: i64::MAX,
            bytes_freed: i64::MAX,
            errors: vec![],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        let restored: StorageGcResult = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.storage_keys_deleted, i64::MAX);
        assert_eq!(restored.artifacts_removed, i64::MAX);
        assert_eq!(restored.bytes_freed, i64::MAX);
    }

    #[test]
    fn test_storage_gc_result_empty_errors_vec() {
        let result = StorageGcResult {
            dry_run: false,
            storage_keys_deleted: 0,
            artifacts_removed: 0,
            bytes_freed: 0,
            errors: vec![],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"errors\":[]"));
    }

    #[test]
    fn test_storage_gc_result_debug_format() {
        let result = StorageGcResult {
            dry_run: true,
            storage_keys_deleted: 1,
            artifacts_removed: 2,
            bytes_freed: 3,
            errors: vec!["err".to_string()],
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let debug = format!("{:?}", result);
        assert!(debug.contains("StorageGcResult"));
        assert!(debug.contains("dry_run: true"));
        assert!(debug.contains("storage_keys_deleted: 1"));
        assert!(debug.contains("artifacts_removed: 2"));
        assert!(debug.contains("bytes_freed: 3"));
        assert!(debug.contains("err"));
    }

    #[test]
    fn test_storage_gc_result_multiple_errors() {
        let errors: Vec<String> = (0..50).map(|i| format!("error {}", i)).collect();
        let result = StorageGcResult {
            dry_run: false,
            storage_keys_deleted: 50,
            artifacts_removed: 50,
            bytes_freed: 50 * 1024,
            errors: errors.clone(),
            maven_flat_objects_gated: 0,
            budget_exhausted: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        let restored: StorageGcResult = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.errors.len(), 50);
        assert_eq!(restored.errors[0], "error 0");
        assert_eq!(restored.errors[49], "error 49");
    }

    // -----------------------------------------------------------------------
    // empty_gc_result
    // -----------------------------------------------------------------------

    #[test]
    fn test_empty_gc_result_dry_run_true() {
        let result = empty_gc_result(true);
        assert!(result.dry_run);
        assert_eq!(result.storage_keys_deleted, 0);
        assert_eq!(result.artifacts_removed, 0);
        assert_eq!(result.bytes_freed, 0);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn test_empty_gc_result_dry_run_false() {
        let result = empty_gc_result(false);
        assert!(!result.dry_run);
        assert_eq!(result.storage_keys_deleted, 0);
        assert_eq!(result.artifacts_removed, 0);
        assert_eq!(result.bytes_freed, 0);
        assert!(result.errors.is_empty());
    }

    // -----------------------------------------------------------------------
    // is_cloud_backend
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_cloud_backend_s3() {
        assert!(is_cloud_backend("s3"));
    }

    #[test]
    fn test_is_cloud_backend_azure() {
        assert!(is_cloud_backend("azure"));
    }

    #[test]
    fn test_is_cloud_backend_gcs() {
        assert!(is_cloud_backend("gcs"));
    }

    #[test]
    fn test_is_cloud_backend_filesystem() {
        assert!(!is_cloud_backend("filesystem"));
    }

    #[test]
    fn test_is_cloud_backend_empty_string() {
        assert!(!is_cloud_backend(""));
    }

    #[test]
    fn test_is_cloud_backend_unknown() {
        assert!(!is_cloud_backend("unknown"));
    }

    #[test]
    fn test_is_cloud_backend_case_sensitive() {
        assert!(!is_cloud_backend("S3"));
        assert!(!is_cloud_backend("Azure"));
        assert!(!is_cloud_backend("GCS"));
    }

    // -----------------------------------------------------------------------
    // format_gc_error
    // -----------------------------------------------------------------------

    #[test]
    fn test_format_gc_error_basic() {
        let msg = format_gc_error("delete storage key", "abc123", "file not found");
        assert_eq!(
            msg,
            "Failed to delete storage key for key abc123: file not found"
        );
    }

    #[test]
    fn test_format_gc_error_hard_delete() {
        let msg = format_gc_error(
            "hard-delete artifacts",
            "sha256:deadbeef",
            "connection reset",
        );
        assert_eq!(
            msg,
            "Failed to hard-delete artifacts for key sha256:deadbeef: connection reset"
        );
    }

    #[test]
    fn test_format_gc_error_promotion_approvals() {
        let msg = format_gc_error(
            "delete promotion_approvals",
            "key-42",
            "foreign key violation",
        );
        assert_eq!(
            msg,
            "Failed to delete promotion_approvals for key key-42: foreign key violation"
        );
    }

    #[test]
    fn test_format_gc_error_special_chars_in_key() {
        let msg = format_gc_error("delete", "path/to/key with spaces", "denied");
        assert_eq!(
            msg,
            "Failed to delete for key path/to/key with spaces: denied"
        );
    }

    #[test]
    fn test_format_gc_error_special_chars_in_error() {
        let msg = format_gc_error("delete", "key1", "error: \"quote\" & <angle>");
        assert_eq!(
            msg,
            "Failed to delete for key key1: error: \"quote\" & <angle>"
        );
    }

    #[test]
    fn test_format_gc_error_empty_strings() {
        let msg = format_gc_error("", "", "");
        assert_eq!(msg, "Failed to  for key : ");
    }

    // -----------------------------------------------------------------------
    // accumulate_dry_run
    // -----------------------------------------------------------------------

    #[test]
    fn test_accumulate_dry_run_single_call() {
        let mut result = empty_gc_result(true);
        accumulate_dry_run(&mut result, 1024, 3);

        assert_eq!(result.storage_keys_deleted, 1);
        assert_eq!(result.artifacts_removed, 3);
        assert_eq!(result.bytes_freed, 1024);
    }

    #[test]
    fn test_accumulate_dry_run_multiple_calls() {
        let mut result = empty_gc_result(true);
        accumulate_dry_run(&mut result, 100, 2);
        accumulate_dry_run(&mut result, 200, 5);
        accumulate_dry_run(&mut result, 300, 1);

        assert_eq!(result.storage_keys_deleted, 3);
        assert_eq!(result.artifacts_removed, 8);
        assert_eq!(result.bytes_freed, 600);
    }

    #[test]
    fn test_accumulate_dry_run_zero_values() {
        let mut result = empty_gc_result(true);
        accumulate_dry_run(&mut result, 0, 0);

        assert_eq!(result.storage_keys_deleted, 1);
        assert_eq!(result.artifacts_removed, 0);
        assert_eq!(result.bytes_freed, 0);
    }

    #[test]
    fn test_accumulate_dry_run_preserves_errors() {
        let mut result = empty_gc_result(true);
        result.errors.push("pre-existing error".to_string());
        accumulate_dry_run(&mut result, 512, 1);

        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0], "pre-existing error");
    }

    // -----------------------------------------------------------------------
    // record_gc_success
    // -----------------------------------------------------------------------

    #[test]
    fn test_record_gc_success_single_call() {
        let mut result = empty_gc_result(false);
        record_gc_success(&mut result, 2048, 4);

        assert_eq!(result.storage_keys_deleted, 1);
        assert_eq!(result.artifacts_removed, 4);
        assert_eq!(result.bytes_freed, 2048);
    }

    #[test]
    fn test_record_gc_success_multiple_calls() {
        let mut result = empty_gc_result(false);
        record_gc_success(&mut result, 1000, 1);
        record_gc_success(&mut result, 2000, 2);
        record_gc_success(&mut result, 3000, 3);

        assert_eq!(result.storage_keys_deleted, 3);
        assert_eq!(result.artifacts_removed, 6);
        assert_eq!(result.bytes_freed, 6000);
    }

    #[test]
    fn test_record_gc_success_zero_values() {
        let mut result = empty_gc_result(false);
        record_gc_success(&mut result, 0, 0);

        assert_eq!(result.storage_keys_deleted, 1);
        assert_eq!(result.artifacts_removed, 0);
        assert_eq!(result.bytes_freed, 0);
    }

    #[test]
    fn test_record_gc_success_preserves_errors() {
        let mut result = empty_gc_result(false);
        result.errors.push("earlier failure".to_string());
        record_gc_success(&mut result, 512, 1);

        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0], "earlier failure");
        assert_eq!(result.storage_keys_deleted, 1);
    }

    // -----------------------------------------------------------------------
    // StorageGcService::new and storage_for_location
    // -----------------------------------------------------------------------

    fn loc(backend: &str, path: &str) -> StorageLocation {
        StorageLocation {
            backend: backend.to_string(),
            path: path.to_string(),
        }
    }

    #[tokio::test]
    async fn test_storage_for_location_s3_returns_shared() {
        let service = make_service("s3");
        let storage_a = service.storage_for_location(&loc("s3", "/repo/a")).unwrap();
        let storage_b = service.storage_for_location(&loc("s3", "/repo/b")).unwrap();

        // Both should point to the same Arc allocation (the shared storage).
        assert!(Arc::ptr_eq(&storage_a, &storage_b));
    }

    #[tokio::test]
    async fn test_storage_for_location_azure_returns_shared() {
        let service = make_service("azure");
        let storage_a = service
            .storage_for_location(&loc("azure", "/data/repo1"))
            .unwrap();
        let storage_b = service
            .storage_for_location(&loc("azure", "/data/repo2"))
            .unwrap();

        assert!(Arc::ptr_eq(&storage_a, &storage_b));
    }

    #[tokio::test]
    async fn test_storage_for_location_gcs_returns_shared() {
        let service = make_service("gcs");
        let storage_a = service
            .storage_for_location(&loc("gcs", "/bucket/path1"))
            .unwrap();
        let storage_b = service
            .storage_for_location(&loc("gcs", "/bucket/path2"))
            .unwrap();

        assert!(Arc::ptr_eq(&storage_a, &storage_b));
    }

    #[tokio::test]
    async fn test_storage_for_location_filesystem_creates_new() {
        let service = make_service("filesystem");
        let storage_a = service
            .storage_for_location(&loc("filesystem", "/data/repo-a"))
            .unwrap();
        let storage_b = service
            .storage_for_location(&loc("filesystem", "/data/repo-b"))
            .unwrap();

        // Filesystem backends should be distinct allocations per path.
        assert!(!Arc::ptr_eq(&storage_a, &storage_b));
    }

    #[tokio::test]
    async fn test_storage_for_location_unknown_returns_error() {
        let service = make_service("filesystem");
        let result = service.storage_for_location(&loc("minio", "/local/path"));
        assert!(result.is_err(), "Unknown backend should return error");
    }

    #[tokio::test]
    async fn test_storage_for_location_cloud_ignores_path() {
        let service = make_service("s3");
        let storage_root = service.storage_for_location(&loc("s3", "/")).unwrap();
        let storage_deep = service
            .storage_for_location(&loc("s3", "/very/deep/nested/path/to/repo"))
            .unwrap();

        // Cloud backends always return the same shared storage regardless of path.
        assert!(Arc::ptr_eq(&storage_root, &storage_deep));
    }

    // -----------------------------------------------------------------------
    // run_gc (database error path)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_run_gc_returns_error_when_db_unreachable() {
        let service = make_service("filesystem");
        // The lazy pool has no real database behind it, so run_gc must fail
        // when it tries to execute the orphan query.
        let result = service.run_gc(false).await;
        assert!(result.is_err(), "run_gc should fail without a database");
    }

    #[tokio::test]
    async fn test_run_gc_dry_run_returns_error_when_db_unreachable() {
        let service = make_service("s3");
        let result = service.run_gc(true).await;
        assert!(
            result.is_err(),
            "run_gc dry_run should also fail without a database"
        );
    }

    // -----------------------------------------------------------------------
    // repo_scope_clause (web #708)
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_scope_clause_unscoped_is_empty() {
        assert_eq!(repo_scope_clause("a.repository_id", 1, None), "");
    }

    #[test]
    fn test_repo_scope_clause_scoped_renders_and_predicate() {
        assert_eq!(
            repo_scope_clause("a.repository_id", 1, Some(Uuid::new_v4())),
            "AND a.repository_id = $1"
        );
    }

    #[test]
    fn test_repo_scope_clause_uses_supplied_param_index() {
        // Selects that already bind a LIMIT at $1 must place the scope bind
        // at $2; the index is the caller's, not the helper's.
        assert_eq!(
            repo_scope_clause("c.repository_id", 2, Some(Uuid::new_v4())),
            "AND c.repository_id = $2"
        );
    }

    // -----------------------------------------------------------------------
    // run_gc_for_repository (web #708)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_run_gc_for_repository_returns_error_when_db_unreachable() {
        let service = make_service("filesystem");
        let result = service.run_gc_for_repository(Uuid::new_v4(), false).await;
        assert!(
            result.is_err(),
            "repo-scoped run_gc should fail without a database"
        );
    }

    #[tokio::test]
    async fn test_run_gc_for_repository_dry_run_returns_error_when_db_unreachable() {
        let service = make_service("s3");
        let result = service.run_gc_for_repository(Uuid::new_v4(), true).await;
        assert!(
            result.is_err(),
            "repo-scoped dry run should also fail without a database"
        );
    }

    /// A soft-deleted, unreferenced artifact is an orphan candidate for its
    /// OWN repository's scoped scan, but must never appear in a scan scoped
    /// to a different repository — per-key assertions keep this isolated
    /// from concurrent tests sharing the database (#1493 pattern).
    #[tokio::test]
    async fn test_select_orphans_repo_scope_filters_to_target_repository() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let uid = Uuid::new_v4().simple().to_string();
        let storage_key = format!("maven/com/acme/{uid}/gc-scope-1.0.jar");
        insert_maven_artifact_row(
            &fixture.pool,
            fixture.repo_id,
            fixture.user_id,
            &storage_key,
            true,
        )
        .await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let own_repo = service.select_orphans(Some(fixture.repo_id)).await;
        let other_repo = service.select_orphans(Some(Uuid::new_v4())).await;

        let storage_path_str = fixture.storage_dir.to_string_lossy().into_owned();
        fixture.teardown().await;

        let key_present = |orphans: &[sqlx::postgres::PgRow]| {
            orphans.iter().any(|row| {
                let key: String = row.try_get("storage_key").unwrap_or_default();
                let path: String = row.try_get("storage_path").unwrap_or_default();
                key == storage_key && path == storage_path_str
            })
        };

        let own_repo = own_repo.expect("own-repo scoped scan succeeds");
        assert!(
            key_present(&own_repo),
            "scan scoped to the owning repository must include its orphan key"
        );
        let other_repo = other_repo.expect("other-repo scoped scan succeeds");
        assert!(
            !key_present(&other_repo),
            "scan scoped to a different repository must not include the key"
        );
    }

    /// The lease name is an operator-visible wire value (`SELECT * FROM
    /// scheduler_leases WHERE job_name = 'storage_gc'`), so pin it. Renaming
    /// it silently breaks every runbook and dashboard built on #3384 while
    /// leaving both replicas perfectly happy.
    #[test]
    fn scheduled_gc_lease_job_name_is_the_documented_wire_name() {
        assert_eq!(
            SCHEDULED_GC_JOB_NAME, "storage_gc",
            "the scheduled GC lease name is operator-visible (#3384) — do not rename it"
        );
    }

    /// #3502: the scheduled storage-GC tick is an explicitly NAMED call site
    /// of #3084's lease-loss token — not merely a beneficiary of the general
    /// mechanism.
    ///
    /// Wiring pin, against a real Postgres heartbeat: the token
    /// `run_scheduled_tick` hands its follow-on must be the lease's OWN loss
    /// token, so that when another replica reclaims the job the follow-on
    /// sees it fire while it is still running. Before the fix,
    /// `SchedulerLease::spawn_renewal` discarded that token and the tick had
    /// nothing to hand anyone; reverting `run_scheduled_tick` to
    /// `spawn_renewal` fails this test.
    ///
    /// What the fired token then causes is asserted next door, in
    /// `scheduler_service::test_storage_gc_tick_follow_on_abandons_remaining_workloads_on_lease_loss_3502`.
    ///
    /// Real-time (not `start_paused`): the renewal closure does real database
    /// I/O. TTL 15s puts the heartbeat at the renewal loop's 5s floor, so the
    /// steal is observed within ~5s plus DB latency.
    #[tokio::test]
    async fn scheduled_gc_tick_hands_its_follow_on_the_real_lease_loss_token_3502() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let job = format!("test-gc-tick-lease-loss-{}", Uuid::new_v4());

        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let service = StorageGcService::new(pool.clone(), registry);

        let observed = std::sync::atomic::AtomicBool::new(false);
        let (job_name, steal_pool, seen) = (&job, &pool, &observed);
        let ran = service
            .run_scheduled_tick_with_ttl(&job, 15.0, |lease_lost| async move {
                // Negative control first: the lease is still ours, so nothing
                // may have cancelled the token the tick just handed us.
                assert!(
                    !lease_lost.is_cancelled(),
                    "a tick that still holds its lease must not hand the \
                     follow-on a cancelled token"
                );

                // Another replica reclaims the job: overwrite the claim
                // token, which is what an expired-and-reclaimed row looks
                // like to the old holder.
                sqlx::query(
                    "UPDATE scheduler_leases SET claim_token = gen_random_uuid() \
                     WHERE job_name = $1",
                )
                .bind(job_name)
                .execute(steal_pool)
                .await
                .expect("steal the lease");

                // The next heartbeat must report ownership lost and cancel
                // the token this follow-on is holding.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                while !lease_lost.is_cancelled() && std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                assert!(
                    lease_lost.is_cancelled(),
                    "losing the storage-GC lease mid-tick must fire the token the \
                     tick handed its follow-on — this is the signal the remaining \
                     workloads check between phases (#3502)"
                );
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
            })
            .await;

        assert!(ran, "this replica won the lease and must have run the tick");
        assert!(
            observed.load(std::sync::atomic::Ordering::SeqCst),
            "the follow-on must have been invoked with the lease-loss token"
        );

        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(&job)
            .execute(&pool)
            .await;
    }

    /// [`StorageGcService::run_scheduled_tick`] must skip (return `false`)
    /// while another replica holds the named lease, and must acquire, run,
    /// and release it (returning `true`) once that lease is free — the
    /// concurrency guard added for artifact-keeper#3384.
    ///
    /// Runs against the REAL [`SCHEDULED_GC_JOB_NAME`], not a random name, so
    /// the argument the scheduler actually passes is under test; nothing else
    /// in the tree claims that lease (the scheduler itself never starts in a
    /// `--lib` test binary).
    ///
    /// Also pins the other half of the contract: the on-demand admin endpoint
    /// is NOT gated by this lease and must still run while a scheduled tick
    /// holds it. That is the property the whole change is allowed to be
    /// invisible on — an operator hitting `POST /api/v1/admin/storage-gc`
    /// during a tick must not silently get a no-op.
    #[tokio::test]
    async fn run_scheduled_tick_respects_the_singleton_lease() {
        use crate::api::handlers::storage_gc::{run_storage_gc, StorageGcRequest};
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::auth::AuthExtension;
        use crate::services::cluster_work;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let storage = fixture_storage(&fixture);
        let uid = Uuid::new_v4().simple().to_string();
        let job = SCHEDULED_GC_JOB_NAME;

        // One genuinely orphaned, system-written, past-the-age-floor object.
        // The fixture config leaves `MAVEN_FLAT_GC_ENABLED` off, so a pass
        // that reaches it REPORTS it (`maven_flat_objects_gated`) and deletes
        // nothing. That counter is what makes the on-demand assertion below
        // observable: a lease-gated no-op would report zero.
        let probe_key = format!("maven/ondemand3384/{uid}/lib/maven-metadata.xml");
        seed_objects(&storage, &[&probe_key]).await;
        insert_flat_attribution_row_with_source(
            &fixture.pool,
            fixture.repo_id,
            &probe_key,
            2,
            "metadata_rollup",
        )
        .await;
        // Defensive: a previous crashed run of this test could have left the
        // singleton row behind, which would make the first assertion pass for
        // the wrong reason.
        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(job)
            .execute(&fixture.pool)
            .await;

        // Simulate another replica already holding the lease for this tick.
        let other_replica_lease =
            cluster_work::try_acquire_scheduler_lease(&fixture.pool, job, "other-replica", 60.0)
                .await
                .expect("query ok")
                .expect("first claim wins");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        // #3503: the whole tick — run_gc AND the follow-on (blob-GC +
        // stats in production) — must skip while another replica owns the
        // lease. Before #3503 the follow-on ran on every replica regardless,
        // which is exactly what this flag would have observed.
        let follow_on_ran = std::sync::atomic::AtomicBool::new(false);
        assert!(
            !service
                .run_scheduled_tick(job, |_| async {
                    follow_on_ran.store(true, std::sync::atomic::Ordering::SeqCst);
                })
                .await,
            "tick must skip while another replica holds the lease"
        );
        assert!(
            !follow_on_ran.load(std::sync::atomic::Ordering::SeqCst),
            "the follow-on half of the tick (blob GC + stats recompute) must \
             NOT run on a replica that failed to win the lease (#3503)"
        );

        // The on-demand admin endpoint shares the service but NOT the lease:
        // it calls `run_gc` directly and must still work here.
        let admin = AuthExtension {
            user_id: fixture.user_id,
            username: fixture.username.clone(),
            is_admin: true,
            // An unrestricted session: `Default` is the deny-by-default
            // `Restricted([])`, which the instance-wide GC gate refuses.
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            ..Default::default()
        };
        let on_demand = run_storage_gc(
            axum::extract::State(fixture.state.clone()),
            axum::extract::Extension(admin),
            axum::Json(StorageGcRequest { dry_run: false }),
        )
        .await;
        let on_demand =
            on_demand.expect("on-demand admin GC must not error while the lease is held");
        assert!(
            on_demand.0.maven_flat_objects_gated >= 1,
            "the on-demand admin GC endpoint must not be blocked by the \
             scheduled tick's lease — it must actually run the flat-object \
             sweep and report the seeded orphan, not return an empty no-op \
             result: {:?}",
            on_demand.0
        );
        assert!(
            storage.exists(&probe_key).await.expect("exists check"),
            "the on-demand pass is gated the same way the scheduled one is: \
             MAVEN_FLAT_GC_ENABLED is off, so it reports and deletes nothing"
        );

        // Free the lease; the next tick must win it, run, and release it.
        other_replica_lease.release(&fixture.pool).await;
        assert!(
            service
                .run_scheduled_tick(job, |_| async {
                    follow_on_ran.store(true, std::sync::atomic::Ordering::SeqCst);
                })
                .await,
            "tick must run once the lease is free"
        );
        assert!(
            follow_on_ran.load(std::sync::atomic::Ordering::SeqCst),
            "the follow-on half of the tick must run (under the lease) on the \
             replica that won it — a lease that silently skips the work would \
             leave blob GC and the stats recompute dormant cluster-wide"
        );

        let held_after = cluster_work::try_acquire_scheduler_lease(
            &fixture.pool,
            job,
            "post-tick-checker",
            60.0,
        )
        .await
        .expect("query ok");
        assert!(
            held_after.is_some(),
            "a completed tick must release the lease, not hold it forever"
        );

        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(job)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;
    }

    /// Winning the lease must change WHO sweeps, never WHAT is swept.
    ///
    /// The #3431 incident was an unrecoverable data loss on exactly this
    /// sweep, and this PR is its reachability multiplier (the trigram index
    /// makes the candidate scan orders of magnitude faster, so a pass that
    /// used to be slow enough to be starved now reliably completes to its
    /// full 1000-key budget). Both #3431 guards are
    /// therefore re-asserted THROUGH the leased entry point rather than only
    /// through `run_gc`/`run_gc_for_repository`:
    ///
    /// 1. `MAVEN_FLAT_GC_ENABLED` unset ⇒ a won tick deletes nothing.
    /// 2. Opted in, the `metadata_rollup` row is reclaimed (positive control,
    ///    so (1) cannot pass by simply never finding a candidate) while the
    ///    `operator_repair` row — a source outside
    ///    `SYSTEM_WRITTEN_ATTRIBUTION_SOURCES` — is preserved.
    #[tokio::test]
    async fn run_scheduled_tick_honours_the_flat_gc_gate_and_source_allowlist() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let storage = fixture_storage(&fixture);
        let uid = Uuid::new_v4().simple().to_string();
        let job = format!("test-storage-gc-gate-{uid}");

        // Both are genuinely orphaned and past the one-hour age floor; the
        // ONLY difference between them is `source`.
        let system_key = format!("maven/gate3384/{uid}/sys/maven-metadata.xml");
        let operator_key = format!("maven/gate3384/{uid}/ops/maven-metadata.xml");
        seed_objects(&storage, &[&system_key, &operator_key]).await;
        insert_flat_attribution_row_with_source(
            &fixture.pool,
            fixture.repo_id,
            &system_key,
            2,
            "metadata_rollup",
        )
        .await;
        insert_flat_attribution_row_with_source(
            &fixture.pool,
            fixture.repo_id,
            &operator_key,
            2,
            "operator_repair",
        )
        .await;

        // (1) Gate unset — default construction, exactly as production builds
        // it when MAVEN_FLAT_GC_ENABLED is absent.
        let gated =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        assert!(
            gated.run_scheduled_tick(&job, |_| async {}).await,
            "the gated tick must still WIN the lease — the gate is about \
             deleting, not about running"
        );
        let after_gated = objects_left(&storage, &[&system_key, &operator_key]).await;
        let sys_rows_gated = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &system_key).await;

        // (2) Same fixture data, same leased entry point, opted in.
        let enabled =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone())
                .with_maven_flat_gc_enabled(true);
        assert!(
            enabled.run_scheduled_tick(&job, |_| async {}).await,
            "the second tick must win the lease the first one released"
        );
        let after_enabled = objects_left(&storage, &[&system_key, &operator_key]).await;
        let ops_rows_enabled =
            count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &operator_key).await;

        let _ = sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(&job)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;

        assert_eq!(
            after_gated,
            vec![true, true],
            "with MAVEN_FLAT_GC_ENABLED unset a WON tick must delete nothing \
             (#3431); leasing the tick must not open a second path around the gate"
        );
        assert_eq!(
            sys_rows_gated, 1,
            "the gated tick must leave the attribution row in place too"
        );
        assert_eq!(
            after_enabled,
            vec![false, true],
            "opted in, the leased tick reclaims the system-written \
             `metadata_rollup` object (positive control) and PRESERVES the \
             `operator_repair` one — the #3431 source allowlist still holds \
             through the lease path"
        );
        assert_eq!(
            ops_rows_enabled, 1,
            "an operator_repair attribution row is a primary record nothing \
             can re-derive; it must survive an opted-in leased tick"
        );
    }

    /// Reference kind for [`insert_referenced_soft_deleted_artifact`].
    enum RefKind {
        /// Insert an `oci_tags` row pointing at the digest.
        Tag {
            image: &'static str,
            tag: &'static str,
        },
        /// Insert an `oci_blobs` row pointing at the digest.
        Blob,
    }

    /// Set up the canonical "soft-deleted artifact still referenced by an
    /// OCI table" scenario for storage-GC isolation tests.
    ///
    /// Inserts an `oci_tags` or `oci_blobs` row for `digest` and a
    /// soft-deleted `artifacts` row pointing at the same `storage_key`.
    /// Returns the byte size that was written to the `artifacts` row so
    /// callers can correlate with on-disk data when needed.
    ///
    /// Centralizing this layout removes the boilerplate duplication that
    /// previously lived inline in the three GC isolation tests and makes
    /// it easy for new regression tests to follow the same pattern.
    async fn insert_referenced_soft_deleted_artifact(
        pool: &PgPool,
        repo_id: Uuid,
        user_id: Uuid,
        digest: &str,
        storage_key: &str,
        size_bytes: i64,
        kind: RefKind,
    ) {
        let (path, name, version, content_type, checksum) = match &kind {
            RefKind::Tag { image, tag } => {
                sqlx::query(
                    r#"
                    INSERT INTO oci_tags (
                        repository_id, name, tag, manifest_digest, manifest_content_type
                    )
                    VALUES ($1, $2, $3, $4, 'application/vnd.oci.image.manifest.v1+json')
                    "#,
                )
                .bind(repo_id)
                .bind(*image)
                .bind(*tag)
                .bind(digest)
                .execute(pool)
                .await
                .expect("insert oci tag");
                (
                    format!("v2/{}/manifests/{}", image, tag),
                    format!("{}:{}", image, tag),
                    (*tag).to_string(),
                    "application/vnd.oci.image.manifest.v1+json",
                    digest.trim_start_matches("sha256:").to_string(),
                )
            }
            RefKind::Blob => {
                sqlx::query(
                    r#"
                    INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key)
                    VALUES ($1, $2, $3, $4)
                    "#,
                )
                .bind(repo_id)
                .bind(digest)
                .bind(size_bytes)
                .bind(storage_key)
                .execute(pool)
                .await
                .expect("insert oci blob");
                (
                    format!("v2/gc-image/blobs/{}", digest),
                    format!("gc-image:{}", digest),
                    digest.to_string(),
                    "application/octet-stream",
                    digest.trim_start_matches("sha256:").to_string(),
                )
            }
        };

        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, uploaded_by, is_deleted
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(repo_id)
        .bind(path)
        .bind(name)
        .bind(version)
        .bind(size_bytes)
        .bind(checksum)
        .bind(content_type)
        .bind(storage_key)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("insert soft-deleted artifact");
    }

    /// Assert that `(storage_key, "filesystem", storage_path)` does NOT
    /// appear in the dry-run orphan-candidate set returned by
    /// [`StorageGcService::select_orphans`]. The per-key form is the
    /// isolation-safe alternative to asserting on the global
    /// `storage_keys_deleted` counter (see #1493).
    fn assert_key_not_orphaned(
        orphans: &[sqlx::postgres::PgRow],
        storage_key: &str,
        storage_path: &str,
        ref_kind: &str,
    ) {
        let our_key_collected = orphans.iter().any(|row| {
            let key: String = row.try_get("storage_key").unwrap_or_default();
            let backend: String = row.try_get("storage_backend").unwrap_or_default();
            let path: String = row.try_get("storage_path").unwrap_or_default();
            key == storage_key && backend == "filesystem" && path == storage_path
        });
        assert!(
            !our_key_collected,
            "GC must not flag {} as orphan while it is still referenced by {}",
            storage_key, ref_kind
        );
    }

    #[tokio::test]
    async fn test_run_gc_dry_run_keeps_oci_manifest_referenced_by_tag() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "a".repeat(64));
        let storage_key = format!("oci-manifests/{}", digest);

        insert_referenced_soft_deleted_artifact(
            &fixture.pool,
            fixture.repo_id,
            fixture.user_id,
            &digest,
            &storage_key,
            123,
            RefKind::Tag {
                image: "gc-image",
                tag: "latest",
            },
        )
        .await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let orphans = service.select_orphans(None).await;

        let storage_path_str = fixture.storage_dir.to_string_lossy().into_owned();
        fixture.teardown().await;

        let orphans = orphans.expect("dry-run candidate scan succeeds");
        assert_key_not_orphaned(&orphans, &storage_key, &storage_path_str, "oci_tags");
    }

    #[tokio::test]
    async fn test_run_gc_dry_run_keeps_oci_blob_referenced_by_blob_index() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "b".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);

        insert_referenced_soft_deleted_artifact(
            &fixture.pool,
            fixture.repo_id,
            fixture.user_id,
            &digest,
            &storage_key,
            456,
            RefKind::Blob,
        )
        .await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let orphans = service.select_orphans(None).await;

        let storage_path_str = fixture.storage_dir.to_string_lossy().into_owned();
        fixture.teardown().await;

        let orphans = orphans.expect("dry-run candidate scan succeeds");
        assert_key_not_orphaned(&orphans, &storage_key, &storage_path_str, "oci_blobs");
    }

    // -----------------------------------------------------------------------
    // #2668: row-less Maven sidecar + metadata reclamation
    // -----------------------------------------------------------------------

    /// The sidecar suffix regex embedded (three times) in
    /// [`ORPHAN_MAVEN_FLAT_PREDICATE_SQL`] must be the one the delete guards
    /// share — `GUARDED_SIDECAR_SUFFIXES`, not `MAVEN_SIDECAR_SUFFIXES`. A
    /// suffix missing from the SQL silently exempts that sidecar class from
    /// guards 3/4/5, and an exempt sidecar in a `NOT EXISTS` guard is a
    /// PURGED one.
    ///
    /// The two lists point in opposite directions and pinning the wrong one is
    /// how #3197 happened: the predicate was pinned to `MAVEN_SIDECAR_SUFFIXES`
    /// (the four suffixes GC *derives for deletion*), so `.asc` — which the read
    /// path resolves to its base and which migrations 163/170 backfill into the
    /// attribution table — was never recognised as a sidecar here at all.
    ///
    /// This is the only check on the `.asc` gap that runs WITHOUT a database;
    /// `test_orphan_maven_flat_scan_spares_asc_signature_of_live_base_3197`
    /// skips silently when `DATABASE_URL` is unset.
    #[test]
    fn test_maven_sidecar_suffixes_match_flat_predicate_sql() {
        use crate::services::maven_flat_attribution::GUARDED_SIDECAR_SUFFIXES;
        for suffix in GUARDED_SIDECAR_SUFFIXES {
            let bare = suffix.trim_start_matches('.');
            assert!(
                ORPHAN_MAVEN_FLAT_PREDICATE_SQL.contains(bare),
                "ORPHAN_MAVEN_FLAT_PREDICATE_SQL is missing guarded sidecar \
                 suffix {suffix}: keys ending in it are not recognised as \
                 sidecars, so guards 4/5 never fire and the object is purged \
                 while its base is still served (#3197)"
            );
        }
        let expected_alternation = format!(
            "({})",
            GUARDED_SIDECAR_SUFFIXES
                .map(|s| s.trim_start_matches('.'))
                .join("|")
        );
        assert!(
            ORPHAN_MAVEN_FLAT_PREDICATE_SQL.contains(&expected_alternation),
            "the SQL sidecar regex alternation must be built from \
             GUARDED_SIDECAR_SUFFIXES; expected {expected_alternation}"
        );
        // ...and every suffix GC derives for deletion must be in there too.
        // `guarded_sidecar_suffixes_are_a_superset_of_the_gc_derived_list`
        // pins the containment; this states the consequence for the SQL.
        for suffix in MAVEN_SIDECAR_SUFFIXES {
            assert!(
                GUARDED_SIDECAR_SUFFIXES.contains(&suffix),
                "{suffix} is derived for deletion but not guarded"
            );
        }
    }

    /// Guard 3 (the `maven-metadata.xml` rollup anchor) must be built from the
    /// fragments the repository-delete collector also uses, so the two delete
    /// paths cannot disagree about which keys are rollups or which directory a
    /// rollup covers — the divergence #3197 reported in the other direction.
    #[test]
    fn test_flat_predicate_rollup_guard_uses_shared_fragments() {
        use crate::services::maven_flat_attribution as mfa;
        let anchor = mfa::metadata_rollup_dir_anchor_sql("a2.storage_key", "o.storage_key");
        for fragment in [
            mfa::is_metadata_rollup_key_sql("o.storage_key"),
            mfa::metadata_rollup_dir_prefix_sql("o.storage_key"),
            anchor.clone(),
        ] {
            assert!(
                ORPHAN_MAVEN_FLAT_PREDICATE_SQL.contains(&fragment),
                "the rollup guard must use the shared fragment `{fragment}`, \
                 not an inline copy"
            );
        }
        assert!(
            anchor.contains("ESCAPE ''"),
            "the rollup anchor must disable LIKE escape processing: without it \
             a literal backslash in a stored key is read as an escape \
             character and the guard misses its OWN directory, so a NOT EXISTS \
             delete guard deletes a still-served rollup; anchor: {anchor}"
        );
    }

    /// #3156: a live parent artifact's metadata `files[]` must anchor its
    /// row-less companion against the flat-object sweep under BOTH spellings —
    /// primarily camelCase `storageKey`, which is what the GAV-grouped upload
    /// handler writes. The two guards this covers are `NOT EXISTS`, so a missed
    /// reference means DELETE: pre-fix, the sweep collected a live companion
    /// (guard 2) and its checksum sidecar (guard 5) for purge while the parent
    /// was still serving them.
    ///
    /// This test FAILS if either production predicate is reverted to the
    /// `jsonb_array_elements ... f->>'storage_key'` form, and its positive
    /// control (a genuinely unreferenced key) keeps the fix from passing by
    /// never collecting anything.
    ///
    /// The scan is repository-scoped, so this test does not race the
    /// cluster-wide `test_run_gc_*` tests and needs no GC lock (#1493 pattern).
    #[tokio::test]
    async fn test_orphan_maven_flat_scan_spares_camelcase_referenced_companion_3156() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let uid = Uuid::new_v4().simple().to_string();

        let camel_key = format!("maven/gav3156/{uid}/demo-1.0.0.pom");
        let camel_sidecar = format!("{camel_key}.sha1");
        let snake_key = format!("maven/gav3156/{uid}/demo-1.0.0-sources.jar");
        let orphan_key = format!("maven/gav3156/{uid}/gone-9.9.9.pom");

        seed_flat_parent_metadata(
            &fixture.pool,
            fixture.repo_id,
            fixture.user_id,
            &format!("maven/gav3156/{uid}/demo-1.0.0.jar"),
            "storageKey",
            &camel_key,
        )
        .await;
        seed_flat_parent_metadata(
            &fixture.pool,
            fixture.repo_id,
            fixture.user_id,
            &format!("maven/gav3156/{uid}/legacy-1.0.0.jar"),
            "storage_key",
            &snake_key,
        )
        .await;
        for key in [&camel_key, &camel_sidecar, &snake_key, &orphan_key] {
            insert_flat_attribution_row(&fixture.pool, fixture.repo_id, key, 2).await;
        }

        let rows = service
            .select_orphan_maven_flat_objects(Some(fixture.repo_id))
            .await;
        let collected: Vec<String> = rows
            .expect("scan succeeds")
            .iter()
            .map(|r| r.get::<String, _>("storage_key"))
            .collect();
        fixture.teardown().await;

        assert!(
            !collected.contains(&camel_key),
            "guard 2: a companion its live parent lists as camelCase \
             `storageKey` must NOT be collected for purge (#3156); \
             collected: {collected:?}"
        );
        assert!(
            !collected.contains(&camel_sidecar),
            "guard 5: the checksum sidecar of a camelCase-listed companion \
             must NOT be collected either (#3156); collected: {collected:?}"
        );
        assert!(
            !collected.contains(&snake_key),
            "the snake_case spelling must keep being honoured too; \
             collected: {collected:?}"
        );
        assert!(
            collected.contains(&orphan_key),
            "positive control: a key no parent references must still be \
             collected for purge; collected: {collected:?}"
        );
    }

    /// #3197: the flat-object sweep must not reclaim a `.asc` signature whose
    /// base object is still anchored.
    ///
    /// Guards 3/4/5 tested `\.(md5|sha1|sha256|sha512)$` — the list GC derives
    /// keys to DELETE from — while the read path resolves `.asc` to its base
    /// (`strip_checksum_suffix`) and migrations 163 / 170 step (3') backfill
    /// `.asc` rows into `maven_flat_object_owner`. So a `.asc` matched neither
    /// the verbatim guards (nothing references a sidecar by name) nor the
    /// sidecar arms (it was not recognised as a sidecar), read as orphan, and
    /// was collected while the server was still serving it.
    ///
    /// Both anchoring shapes the `.asc` gap reaches are covered: guard 4 (base
    /// with a live `artifacts` row) and guard 3 (a `maven-metadata.xml` rollup
    /// whose subtree is still live).
    ///
    /// TWO positive controls keep the fix honest — a `.asc` whose base is
    /// genuinely unreferenced, and a rollup `.asc` over an empty subtree.
    /// Without them, sparing every key ending in `.asc` would pass.
    #[tokio::test]
    async fn test_orphan_maven_flat_scan_spares_asc_signature_of_live_base_3197() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let uid = Uuid::new_v4().simple().to_string();

        // Guard 4: a live base object; its `.asc` and `.sha1` are row-less.
        let pom = format!("maven/gav3197/{uid}/lib/1.0/lib-1.0.pom");
        let pom_asc = format!("{pom}.asc");
        let pom_sha1 = format!("{pom}.sha1");
        // Guard 3: the rollup over that still-live subtree, signed.
        let live_rollup_asc = format!("maven/gav3197/{uid}/lib/maven-metadata.xml.asc");
        // Positive controls: nothing anchors either of these.
        let orphan_asc = format!("maven/gav3197/{uid}/lib/9.9.9/gone-9.9.9.pom.asc");
        let dead_rollup_asc = format!("maven/gav3197/{uid}/dead/maven-metadata.xml.asc");

        insert_maven_artifact_row(&fixture.pool, fixture.repo_id, fixture.user_id, &pom, false)
            .await;
        for key in [
            &pom_asc,
            &pom_sha1,
            &live_rollup_asc,
            &orphan_asc,
            &dead_rollup_asc,
        ] {
            insert_flat_attribution_row(&fixture.pool, fixture.repo_id, key, 2).await;
        }

        let rows = service
            .select_orphan_maven_flat_objects(Some(fixture.repo_id))
            .await;
        let collected: Vec<String> = rows
            .expect("scan succeeds")
            .iter()
            .map(|r| r.get::<String, _>("storage_key"))
            .collect();
        fixture.teardown().await;

        assert!(
            !collected.contains(&pom_asc),
            "guard 4: the `.asc` signature of a base with a live artifacts row \
             must NOT be collected — the read path still serves it off that \
             base (#3197); collected: {collected:?}"
        );
        assert!(
            !collected.contains(&pom_sha1),
            "the `.sha1` of the same base must keep being spared too; \
             collected: {collected:?}"
        );
        assert!(
            !collected.contains(&live_rollup_asc),
            "guard 3: the `.asc` of a maven-metadata.xml whose subtree is still \
             live must NOT be collected — losing it breaks signature \
             verification of the document that resolves version ranges \
             (#3197); collected: {collected:?}"
        );
        assert!(
            collected.contains(&orphan_asc),
            "positive control: a `.asc` whose BASE nothing anchors is a genuine \
             orphan and must still be collected — otherwise sparing every \
             `.asc` unconditionally would pass; collected: {collected:?}"
        );
        assert!(
            collected.contains(&dead_rollup_asc),
            "positive control: a rollup `.asc` over a subtree with no live \
             artifact must still be collected; collected: {collected:?}"
        );
    }

    /// The rollup anchor must survive a literal backslash in the stored key.
    ///
    /// Guard 3 builds its `LIKE` pattern FROM the candidate key
    /// (`metadata_rollup_dir_anchor_sql`), and Postgres's default `LIKE`
    /// escape character is a backslash. Without an `ESCAPE` clause the prefix
    /// `.../com/ba\ck/lib/` is read as the pattern `.../com/back/lib/`, so the
    /// rollup's OWN live artifact no longer matches, the guard reads "nothing
    /// anchors this", and a `NOT EXISTS` miss means DELETE — the sweep
    /// reclaims a `maven-metadata.xml` that is still being served. The loss is
    /// silent, because the Maven read path synthesises a substitute document.
    ///
    /// The backslash fixture deliberately has NO artifact under the collapsed
    /// `.../com/back/lib/` directory. If such a sibling existed the accidental
    /// pattern would match it and the rollup would be spared *without* the
    /// fix, making the test green for the wrong reason.
    ///
    /// The `%` and `_` fixtures pin the OTHER direction: those characters
    /// widen the pattern, so the guard over-matches and therefore
    /// over-PROTECTS. That is the safe failure direction on an unrecoverable
    /// delete path and `ESCAPE ''` keeps it deliberately — these two
    /// assertions fail if anyone later swaps in an exact SQL-side escaper.
    ///
    /// TWO positive controls keep the fix honest: a genuinely unreferenced
    /// rollup whose directory contains a backslash, and a plain one. Without
    /// them, sparing every key containing a backslash would pass.
    #[tokio::test]
    async fn test_orphan_maven_flat_scan_spares_rollup_whose_directory_contains_a_backslash() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let uid = Uuid::new_v4().simple().to_string();
        let root = format!("maven/gcesc/{uid}/com");

        // 1. The oracle. `\c` collapses to `c` without ESCAPE, and nothing
        //    lives under the collapsed `back/lib/` directory.
        let bs_rollup = format!(r"{root}/ba\ck/lib/maven-metadata.xml");
        let bs_live = format!(r"{root}/ba\ck/lib/1.0/lib-1.0.jar");
        // 2/3. Over-protect pins: the live artifact sits under a DIFFERENT
        //      directory that only the widened pattern reaches.
        let pct_rollup = format!("{root}/pc%nt/lib/maven-metadata.xml");
        let pct_live = format!("{root}/pcXXnt/lib/1.0/lib-1.0.jar");
        let und_rollup = format!("{root}/us_c/lib/maven-metadata.xml");
        let und_live = format!("{root}/usZc/lib/1.0/lib-1.0.jar");
        // 4/5. Positive controls: nothing live under either directory, and
        //      nothing under the backslash one's collapsed `dead/lib/` form.
        let dead_bs_rollup = format!(r"{root}/de\ad/lib/maven-metadata.xml");
        let dead_rollup = format!("{root}/plain/lib/maven-metadata.xml");

        for key in [&bs_live, &pct_live, &und_live] {
            insert_maven_artifact_row(&fixture.pool, fixture.repo_id, fixture.user_id, key, false)
                .await;
        }
        for key in [
            &bs_rollup,
            &pct_rollup,
            &und_rollup,
            &dead_bs_rollup,
            &dead_rollup,
        ] {
            insert_flat_attribution_row(&fixture.pool, fixture.repo_id, key, 2).await;
        }

        let rows = service
            .select_orphan_maven_flat_objects(Some(fixture.repo_id))
            .await;
        let collected: Vec<String> = rows
            .expect("scan succeeds")
            .iter()
            .map(|r| r.get::<String, _>("storage_key"))
            .collect();
        fixture.teardown().await;

        assert!(
            !collected.contains(&bs_rollup),
            "guard 3: a maven-metadata.xml whose directory contains a literal \
             backslash must NOT be collected while its own subtree is still \
             live — without ESCAPE '' the derived pattern names a DIFFERENT \
             directory and the guard misses its own artifact; \
             collected: {collected:?}"
        );
        assert!(
            !collected.contains(&pct_rollup),
            "a `%` in a stored key must keep WIDENING the anchor (over-PROTECT, \
             the safe direction on an unrecoverable delete path); this fails if \
             the anchor is switched to an exact SQL-side escaper; \
             collected: {collected:?}"
        );
        assert!(
            !collected.contains(&und_rollup),
            "a `_` in a stored key must keep widening the anchor for the same \
             reason as `%`; collected: {collected:?}"
        );
        assert!(
            collected.contains(&dead_bs_rollup),
            "positive control: a rollup over an EMPTY subtree must still be \
             collected even though its directory contains a backslash — \
             otherwise sparing every backslash key would pass; \
             collected: {collected:?}"
        );
        assert!(
            collected.contains(&dead_rollup),
            "positive control: a plain rollup over an empty subtree must still \
             be collected; collected: {collected:?}"
        );
    }

    /// Seed a parent `artifacts` row plus an `artifact_metadata` row whose
    /// `files[]` array lists a row-less companion under `json_key_name`.
    async fn seed_flat_parent_metadata(
        pool: &PgPool,
        repo_id: Uuid,
        user_id: Uuid,
        parent_key: &str,
        json_key_name: &str,
        companion_key: &str,
    ) {
        insert_maven_artifact_row(pool, repo_id, user_id, parent_key, false).await;
        crate::api::handlers::test_db_helpers::attach_maven_files_metadata(
            pool,
            parent_key,
            json_key_name,
            companion_key,
        )
        .await;
    }

    /// Insert a Maven `artifacts` row pointing at `storage_key`
    /// (`path` = key without the `maven/` prefix).
    async fn insert_maven_artifact_row(
        pool: &PgPool,
        repo_id: Uuid,
        user_id: Uuid,
        storage_key: &str,
        is_deleted: bool,
    ) {
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, uploaded_by, is_deleted
            )
            VALUES ($1, $2, $3, 'gc2668', '1.0', 10, 'cafe', 'application/java-archive',
                    $4, $5, $6)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(repo_id)
        .bind(storage_key.trim_start_matches("maven/"))
        .bind(storage_key)
        .bind(user_id)
        .bind(is_deleted)
        .execute(pool)
        .await
        .expect("insert maven artifact row");
    }

    /// Insert a `maven_flat_object_owner` attribution row aged `age_hours`
    /// into the past (0 = fresh).
    async fn insert_flat_attribution_row(
        pool: &PgPool,
        repo_id: Uuid,
        storage_key: &str,
        age_hours: i32,
    ) {
        insert_flat_attribution_row_with_source(
            pool,
            repo_id,
            storage_key,
            age_hours,
            "write_claim",
        )
        .await;
    }

    /// [`insert_flat_attribution_row`] with an explicit `source`, for the
    /// #3431 tests that turn on which writer produced the row. `source` is a
    /// test literal, never external input.
    async fn insert_flat_attribution_row_with_source(
        pool: &PgPool,
        repo_id: Uuid,
        storage_key: &str,
        age_hours: i32,
        source: &str,
    ) {
        sqlx::query(
            "INSERT INTO maven_flat_object_owner \
                 (storage_backend, storage_key, repository_id, source, created_at) \
             VALUES ('filesystem', $1, $2, $4, \
                     NOW() - make_interval(hours => $3))",
        )
        .bind(storage_key)
        .bind(repo_id)
        .bind(age_hours)
        .bind(source)
        .execute(pool)
        .await
        .expect("insert flat attribution row");
    }

    fn fixture_storage(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
    ) -> Arc<dyn crate::storage::StorageBackend> {
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend")
    }
    /// Shared scaffolding for the #2668 tests: maven fixture, its filesystem
    /// storage backend, a GC service, and a unique key namespace.
    async fn maven_gc_2668_setup() -> Option<(
        crate::api::handlers::test_db_helpers::Fixture,
        Arc<dyn crate::storage::StorageBackend>,
        StorageGcService,
        String,
    )> {
        let fixture =
            crate::api::handlers::test_db_helpers::Fixture::setup("local", "maven").await?;
        let storage = fixture_storage(&fixture);
        // These are the #2668 RECLAIM tests, so they opt the flat-object
        // sweep in explicitly (#3431). The default is report-only; the gate
        // itself is covered by
        // `test_run_gc_gated_flat_sweep_reports_but_deletes_nothing_3431`.
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone())
                .with_maven_flat_gc_enabled(true);
        let uid = Uuid::new_v4().simple().to_string();
        Some((fixture, storage, service, uid))
    }

    async fn seed_objects(storage: &Arc<dyn crate::storage::StorageBackend>, keys: &[&String]) {
        for key in keys {
            storage
                .put(key, Bytes::from_static(b"gc2668"))
                .await
                .expect("seed object");
        }
    }

    /// `exists()` per key, in order. Errors fail the test (filesystem exists
    /// checks should never error here).
    async fn objects_left(
        storage: &Arc<dyn crate::storage::StorageBackend>,
        keys: &[&String],
    ) -> Vec<bool> {
        let mut left = Vec::with_capacity(keys.len());
        for key in keys {
            left.push(storage.exists(key).await.expect("exists check"));
        }
        left
    }

    async fn count_rows(pool: &PgPool, table_sql: &str, key: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(table_sql))
            .bind(key)
            .fetch_one(pool)
            .await
            .expect("count rows")
    }

    const COUNT_ARTIFACTS_SQL: &str = "SELECT COUNT(*) FROM artifacts WHERE storage_key = $1";
    const COUNT_ATTRIBUTION_SQL: &str =
        "SELECT COUNT(*) FROM maven_flat_object_owner WHERE storage_key = $1";

    /// #2668 exploit repro, fixed: deleting a Maven package left its `.md5` /
    /// `.sha1` checksum sidecars on storage forever, because those are
    /// row-less puts the artifacts-driven sweep never enumerates. Reclaiming
    /// the base key must now take its sidecars with it.
    #[tokio::test]
    async fn test_run_gc_reclaims_maven_checksum_sidecars_2668() {
        let _gc_guard = storage_gc_test_guard().await;
        let Some((fixture, storage, service, uid)) = maven_gc_2668_setup().await else {
            return;
        };

        let jar = format!("maven/gc2668/{uid}/app/1.0/app-1.0.jar");
        let sha1 = format!("{jar}.sha1");
        let md5 = format!("{jar}.md5");
        seed_objects(&storage, &[&jar, &sha1, &md5]).await;
        insert_maven_artifact_row(&fixture.pool, fixture.repo_id, fixture.user_id, &jar, true)
            .await;

        let gc = service.run_gc(false).await;

        let left = objects_left(&storage, &[&jar, &sha1, &md5]).await;
        let rows_left = count_rows(&fixture.pool, COUNT_ARTIFACTS_SQL, &jar).await;
        fixture.teardown().await;

        gc.expect("run_gc succeeds");
        assert_eq!(
            left,
            vec![false, false, false],
            "orphan Maven base object AND its row-less .sha1/.md5 sidecars \
             must all be reclaimed (#2668)"
        );
        assert_eq!(rows_left, 0, "soft-deleted artifact rows are hard-deleted");
    }

    /// Reference-safety: a live Maven artifact keeps its object AND its
    /// sidecars; and a key that merely LOOKS like a sidecar but is backed by
    /// its own live `artifacts` row is never blind-deleted when the
    /// lookalike base is reclaimed.
    #[tokio::test]
    async fn test_run_gc_never_deletes_referenced_maven_objects_2668() {
        let _gc_guard = storage_gc_test_guard().await;
        let Some((fixture, storage, service, uid)) = maven_gc_2668_setup().await else {
            return;
        };

        // Scenario 1: live artifact + sidecar -> everything survives.
        let live_jar = format!("maven/gc2668/{uid}/live/1.0/live-1.0.jar");
        let live_sha1 = format!("{live_jar}.sha1");
        // Scenario 2: orphan base whose ".sha512" key is a real, LIVE,
        // row-backed artifact -> base reclaimed, lookalike untouched.
        let orphan_jar = format!("maven/gc2668/{uid}/edge/1.0/edge-1.0.jar");
        let lookalike = format!("{orphan_jar}.sha512");
        seed_objects(&storage, &[&live_jar, &live_sha1, &orphan_jar, &lookalike]).await;
        for (key, is_deleted) in [(&live_jar, false), (&orphan_jar, true), (&lookalike, false)] {
            insert_maven_artifact_row(
                &fixture.pool,
                fixture.repo_id,
                fixture.user_id,
                key,
                is_deleted,
            )
            .await;
        }

        let gc = service.run_gc(false).await;

        let left = objects_left(&storage, &[&live_jar, &live_sha1, &orphan_jar, &lookalike]).await;
        let lookalike_rows = count_rows(&fixture.pool, COUNT_ARTIFACTS_SQL, &lookalike).await;
        fixture.teardown().await;

        gc.expect("run_gc succeeds");
        assert_eq!(
            left,
            vec![true, true, false, true],
            "live artifact + its sidecar survive; the orphan base is reclaimed; \
             a row-backed live object whose key looks like a sidecar is never \
             blind-deleted (#2668 safety)"
        );
        assert_eq!(lookalike_rows, 1, "the live lookalike row must be intact");
    }

    /// The flat-object sweep reclaims a stored `maven-metadata.xml` (and its
    /// sidecar) once no live artifact remains under its directory, and drops
    /// the attribution rows so the key is not locked forever.
    #[tokio::test]
    async fn test_run_gc_collects_orphan_maven_metadata_2668() {
        let _gc_guard = storage_gc_test_guard().await;
        let Some((fixture, storage, service, uid)) = maven_gc_2668_setup().await else {
            return;
        };

        let meta = format!("maven/gc2668/{uid}/lib/maven-metadata.xml");
        let meta_sha1 = format!("{meta}.sha1");
        seed_objects(&storage, &[&meta, &meta_sha1]).await;
        // Aged rows (past the 1h in-flight-publish grace); no live artifacts
        // exist under maven/gc2668/{uid}/lib/.
        insert_flat_attribution_row(&fixture.pool, fixture.repo_id, &meta, 2).await;
        insert_flat_attribution_row(&fixture.pool, fixture.repo_id, &meta_sha1, 2).await;

        let gc = service.run_gc(false).await;

        let left = objects_left(&storage, &[&meta, &meta_sha1]).await;
        let rows_left = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &meta).await
            + count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &meta_sha1).await;
        fixture.teardown().await;

        gc.expect("run_gc succeeds");
        assert_eq!(
            left,
            vec![false, false],
            "orphaned maven-metadata.xml and its checksum sidecar must be \
             reclaimed once their directory has no live artifacts (#2668)"
        );
        assert_eq!(
            rows_left, 0,
            "attribution rows are dropped with the objects"
        );
    }

    /// Safety + grace: a stored `maven-metadata.xml` whose directory still
    /// holds a live version is protected, and a freshly-claimed key (younger
    /// than the in-flight-publish grace) is not touched even when orphan.
    #[tokio::test]
    async fn test_run_gc_keeps_live_and_fresh_maven_metadata_2668() {
        let _gc_guard = storage_gc_test_guard().await;
        let Some((fixture, storage, service, uid)) = maven_gc_2668_setup().await else {
            return;
        };

        // Live version under the GA directory protects its metadata.
        let jar = format!("maven/gc2668/{uid}/keep/1.0/keep-1.0.jar");
        let meta = format!("maven/gc2668/{uid}/keep/maven-metadata.xml");
        // Fresh orphan claim: inside the grace window.
        let fresh_meta = format!("maven/gc2668/{uid}/fresh/maven-metadata.xml");
        seed_objects(&storage, &[&jar, &meta, &fresh_meta]).await;
        insert_maven_artifact_row(&fixture.pool, fixture.repo_id, fixture.user_id, &jar, false)
            .await;
        insert_flat_attribution_row(&fixture.pool, fixture.repo_id, &meta, 2).await;
        insert_flat_attribution_row(&fixture.pool, fixture.repo_id, &fresh_meta, 0).await;

        let gc = service.run_gc(false).await;

        let left = objects_left(&storage, &[&meta, &fresh_meta]).await;
        let rows_left = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &meta).await
            + count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &fresh_meta).await;
        fixture.teardown().await;

        gc.expect("run_gc succeeds");
        assert_eq!(
            left,
            vec![true, true],
            "maven-metadata.xml survives while a live version exists under its \
             directory, and a claim younger than the grace window is not swept \
             (#2668 safety)"
        );
        assert_eq!(rows_left, 2, "both attribution rows must be intact");
    }

    // -----------------------------------------------------------------------
    // #3431: the attribution table must not nominate its own keys for deletion
    // -----------------------------------------------------------------------

    /// Revert-proof, DB-free: the source allowlist must be IN the predicate,
    /// and every value in it must be one the system actually writes.
    ///
    /// `ORPHAN_MAVEN_FLAT_PREDICATE_SQL` enumerates its candidates FROM
    /// `maven_flat_object_owner` and tests catalog anchors only. Since
    /// #2574/#2585 an owner row is also what makes a row-less legacy object
    /// READABLE, so for an object whose only catalog record is its owner row
    /// every anchor arm is true by construction and permanently: without this
    /// arm the row that makes the object servable is the row that queues it
    /// for deletion (#3431).
    #[test]
    fn test_flat_predicate_restricts_reclaim_to_system_written_sources_3431() {
        use crate::services::maven_flat_attribution as mfa;

        let arm = mfa::system_written_source_sql("o.source");
        assert!(
            ORPHAN_MAVEN_FLAT_PREDICATE_SQL.contains(&arm),
            "ORPHAN_MAVEN_FLAT_PREDICATE_SQL must restrict reclaim to \
             system-written attribution sources (#3431); expected the arm \
             {arm} to appear in:\n{}",
            ORPHAN_MAVEN_FLAT_PREDICATE_SQL.as_str()
        );
        for source in mfa::SYSTEM_WRITTEN_ATTRIBUTION_SOURCES {
            assert!(
                arm.contains(&format!("'{source}'")),
                "{source} must be quoted into the SQL allowlist"
            );
        }
        // An ALLOWLIST, not a denylist: the arm must name the sources it
        // permits, never the ones it excludes, so an unknown/future value is
        // protected by default rather than reclaimed by default.
        assert!(
            arm.contains(" IN (") && !arm.contains("NOT IN"),
            "the source arm must be an allowlist (`IN`), so unknown sources \
             fail SAFE (#3431); got: {arm}"
        );
    }

    /// #3431 repro, fixed: an operator repairs a fail-closed 404 by inserting
    /// an attribution row by hand (`source='manual'`, the documented
    /// remediation for keys the catalog-only backfill of migrations 163/170
    /// cannot see). Before the fix the next hourly pass deleted the S3 object
    /// AND the row, so the key went 404 -> 200 -> permanently gone.
    ///
    /// The sweep is opted IN here, so this test isolates the source allowlist
    /// from the opt-in gate: reverting the allowlist alone must fail it.
    ///
    /// The `write_claim` positive control is load-bearing — the fix must not
    /// disable the sweep's legitimate purpose. An orphaned claim left by a
    /// crashed first publish is exactly the leftover it exists to collect,
    /// and without this assertion "spare everything" would pass.
    #[tokio::test]
    async fn test_run_gc_spares_operator_attributed_flat_object_3431() {
        let Some((fixture, storage, service, uid)) = maven_gc_2668_setup().await else {
            return;
        };

        // Hand-repaired legacy companion: no artifacts row, no files[]
        // reference, nothing under its directory. Its owner row is the ONLY
        // record of it, and the only reason a GET serves it.
        let manual = format!("maven/gc3431/{uid}/com/example/lib/1.0.0/lib-1.0.0.pom");
        // Orphaned write claim from a crashed publish: system-written, and
        // re-derivable (the next publish re-claims the key).
        let claim = format!("maven/gc3431/{uid}/com/example/crashed/1.0.0/crashed-1.0.0.jar");
        seed_objects(&storage, &[&manual, &claim]).await;
        insert_flat_attribution_row_with_source(
            &fixture.pool,
            fixture.repo_id,
            &manual,
            2,
            "manual",
        )
        .await;
        insert_flat_attribution_row(&fixture.pool, fixture.repo_id, &claim, 2).await;

        let gc = service.run_gc_for_repository(fixture.repo_id, false).await;

        let left = objects_left(&storage, &[&manual, &claim]).await;
        let manual_rows = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &manual).await;
        let claim_rows = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &claim).await;
        fixture.teardown().await;

        gc.expect("run_gc_for_repository succeeds");
        assert!(
            left[0],
            "an object whose owner row an OPERATOR wrote (source='manual') \
             must survive the sweep — that row is a primary record, not a \
             re-derivable cache, and deleting the object destroys the only \
             physical copy (#3431)"
        );
        assert_eq!(
            manual_rows, 1,
            "the operator's attribution row must survive too — it is the only \
             record that the key was hand-attributed, and losing it makes the \
             object unreadable even if the bytes were restored (#3431)"
        );
        assert!(
            !left[1],
            "positive control: an orphaned `write_claim` is system-written and \
             re-derivable, so it must STILL be reclaimed — the fix must not \
             disable the sweep's legitimate purpose (#3431)"
        );
        assert_eq!(
            claim_rows, 0,
            "the reclaimed claim's attribution row is dropped with its object"
        );
    }

    /// Per-source candidacy, at the scan: every system-written source stays
    /// reclaimable once its anchors are gone, and every non-system source —
    /// including a value no code in this tree has ever written — is spared.
    ///
    /// The unknown-source case (`external_repair_tool`) is the FAIL-SAFE
    /// property: the arm is an allowlist, so a value stamped by a future code
    /// path or an external repair tool is protected until someone
    /// deliberately adds it. Getting this backwards leaks storage; getting it
    /// right the other way destroys the only copy of an object.
    ///
    /// Repository-scoped, so no GC lock is needed (#1493 pattern).
    #[tokio::test]
    async fn test_orphan_maven_flat_scan_spares_non_system_sources_3431() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::maven_flat_attribution::SYSTEM_WRITTEN_ATTRIBUTION_SOURCES;

        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let uid = Uuid::new_v4().simple().to_string();

        // Non-system sources: the operator repair from the report, plus a
        // value nothing in this tree writes.
        let protected_sources = ["manual", "external_repair_tool"];

        let mut expect_collected = Vec::new();
        for source in SYSTEM_WRITTEN_ATTRIBUTION_SOURCES {
            let key = format!("maven/scan3431/{uid}/{source}/1.0/gone-1.0.pom");
            insert_flat_attribution_row_with_source(
                &fixture.pool,
                fixture.repo_id,
                &key,
                2,
                source,
            )
            .await;
            expect_collected.push((source, key));
        }
        let mut expect_spared = Vec::new();
        for source in protected_sources {
            let key = format!("maven/scan3431/{uid}/{source}/1.0/kept-1.0.pom");
            insert_flat_attribution_row_with_source(
                &fixture.pool,
                fixture.repo_id,
                &key,
                2,
                source,
            )
            .await;
            expect_spared.push((source, key));
        }

        let rows = service
            .select_orphan_maven_flat_objects(Some(fixture.repo_id))
            .await;
        let collected: Vec<String> = rows
            .expect("scan succeeds")
            .iter()
            .map(|r| r.get::<String, _>("storage_key"))
            .collect();
        fixture.teardown().await;

        for (source, key) in &expect_collected {
            assert!(
                collected.contains(key),
                "source='{source}' is written by the system and is a cache \
                 over other catalog state, so it must STAY reclaimable once \
                 its anchors are gone — sparing it leaks storage forever \
                 (#3431); collected: {collected:?}"
            );
        }
        for (source, key) in &expect_spared {
            assert!(
                !collected.contains(key),
                "source='{source}' is not one the system writes, so its row is \
                 a primary record nothing can re-derive and its object must NOT \
                 be collected; unknown sources are protected by DEFAULT because \
                 the arm is an allowlist (#3431); collected: {collected:?}"
            );
        }
    }

    /// The opt-in gate (#3431), mirroring `BLOB_GC_ENABLED`: with
    /// `MAVEN_FLAT_GC_ENABLED` unset the sweep still reports what it would
    /// reclaim but deletes nothing — neither the object nor its attribution
    /// row. Flipping the flag on the same fixture data reclaims it, which
    /// keeps the gate from passing by simply never finding candidates.
    ///
    /// This runs through `run_gc_for_repository`, the per-repository admin
    /// endpoint's entry point, which shares both the predicate constant and
    /// the gate with the scheduled pass.
    #[tokio::test]
    async fn test_run_gc_gated_flat_sweep_reports_but_deletes_nothing_3431() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fixture) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let storage = fixture_storage(&fixture);
        let uid = Uuid::new_v4().simple().to_string();

        // Genuinely orphaned, system-written, past the age floor: the source
        // allowlist alone would reclaim this one.
        let key = format!("maven/gate3431/{uid}/lib/maven-metadata.xml");
        seed_objects(&storage, &[&key]).await;
        insert_flat_attribution_row(&fixture.pool, fixture.repo_id, &key, 2).await;

        // Default construction == MAVEN_FLAT_GC_ENABLED unset.
        let gated =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let gated_result = gated
            .run_gc_for_repository(fixture.repo_id, false)
            .await
            .expect("gated run_gc_for_repository succeeds");
        let survived = storage.exists(&key).await.expect("exists check");
        let rows_after_gated = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &key).await;

        // Same data, same code path, flag on.
        let enabled =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone())
                .with_maven_flat_gc_enabled(true);
        let enabled_result = enabled
            .run_gc_for_repository(fixture.repo_id, false)
            .await
            .expect("enabled run_gc_for_repository succeeds");
        let left_after_enabled = storage.exists(&key).await.expect("exists check");
        let rows_after_enabled = count_rows(&fixture.pool, COUNT_ATTRIBUTION_SQL, &key).await;
        fixture.teardown().await;

        assert!(
            survived,
            "with MAVEN_FLAT_GC_ENABLED unset the flat-object sweep must \
             delete nothing (#3431)"
        );
        assert_eq!(
            rows_after_gated, 1,
            "the attribution row must survive the gated pass too"
        );
        assert_eq!(
            gated_result.maven_flat_objects_gated, 1,
            "the gated pass must still REPORT what it would reclaim, so an \
             operator can size the sweep before opting in (#3431)"
        );
        assert_eq!(
            gated_result.storage_keys_deleted, 0,
            "a gated pass must not count un-deleted objects as deleted"
        );

        assert!(
            !left_after_enabled,
            "positive control: with the flag on, the very same key IS \
             reclaimed — otherwise the gate test would pass on a sweep that \
             simply never finds candidates (#3431)"
        );
        assert_eq!(
            rows_after_enabled, 0,
            "the enabled pass drops the attribution row with the object"
        );
        assert_eq!(
            enabled_result.maven_flat_objects_gated, 0,
            "nothing is gated once the sweep is opted in"
        );
    }

    /// End-to-end variant of the manifest-survival test: run GC with
    /// `dry_run = false` so the entire delete path executes (storage delete
    /// + promotion_approvals + artifacts hard-delete) and assert the
    /// physical manifest file is still on disk afterward.
    ///
    /// The dry-run tests above prove the SQL filter is correct; this proves
    /// the filter is also honored by the code path that actually deletes
    /// files. Without this, a future refactor of the delete loop could
    /// regress the fix and the dry-run tests would still pass.
    #[tokio::test]
    async fn test_run_gc_live_keeps_oci_manifest_referenced_by_tag() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "c".repeat(64));
        let storage_key = format!("oci-manifests/{}", digest);
        let manifest_body = Bytes::from_static(
            b"{\"schemaVersion\":2,\"mediaType\":\
              \"application/vnd.oci.image.manifest.v1+json\",\"config\":{},\"layers\":[]}",
        );

        // Materialize the manifest in the filesystem backend so the GC
        // delete path has a real file to operate on.
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, manifest_body.clone())
            .await
            .expect("write manifest to storage");
        assert!(
            storage.exists(&storage_key).await.expect("exists check"),
            "manifest must exist before GC runs"
        );

        insert_referenced_soft_deleted_artifact(
            &fixture.pool,
            fixture.repo_id,
            fixture.user_id,
            &digest,
            &storage_key,
            manifest_body.len() as i64,
            RefKind::Tag {
                image: "gc-image-live",
                tag: "latest",
            },
        )
        .await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_gc(false).await.expect("live gc succeeds");

        let file_still_exists = storage.exists(&storage_key).await.expect("exists check");
        let row_still_exists = count_soft_deleted_with_key(&fixture.pool, &storage_key).await == 1;

        fixture.teardown().await;

        // Per-key assertions: concurrent integration tests share this DB,
        // so the global `storage_keys_deleted` counter is not isolation-safe
        // here. Verifying our specific row + file survived is.
        assert!(
            row_still_exists,
            "soft-deleted artifact row for {} must survive a live GC pass while oci_tags references it",
            storage_key
        );
        assert!(
            file_still_exists,
            "manifest file must remain on disk after a live GC pass when oci_tags references it"
        );
    }

    #[tokio::test]
    async fn test_run_gc_removes_abandoned_oci_upload_session_storage() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let (storage, upload_id, temp_key, part_key) =
            seed_abandoned_oci_upload_session(&fixture).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let temp_exists = storage.exists(&temp_key).await.expect("temp exists check");
        let part_exists = storage.exists(&part_key).await.expect("part exists check");
        let session_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_upload_sessions WHERE id = $1")
                .bind(upload_id)
                .fetch_one(&fixture.pool)
                .await
                .expect("count upload sessions");
        let part_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_parts WHERE upload_session_id = $1",
        )
        .bind(upload_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("count upload parts");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&temp_key) || err.contains(&part_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for abandoned upload keys: {:?}",
            key_errors
        );
        assert!(!temp_exists, "GC must delete stale upload temp objects");
        assert!(!part_exists, "GC must delete stale upload part objects");
        assert_eq!(session_count, 0, "GC must remove the stale upload session");
        assert_eq!(part_count, 0, "GC must cascade stale upload parts");
        assert!(
            result.storage_keys_deleted >= 2,
            "GC result should include the upload temp and part keys"
        );
    }

    #[tokio::test]
    async fn test_run_gc_dry_run_reports_abandoned_oci_upload_session_storage() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let (storage, upload_id, temp_key, part_key) =
            seed_abandoned_oci_upload_session(&fixture).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(true).await.expect("dry-run gc succeeds");

        let temp_exists = storage.exists(&temp_key).await.expect("temp exists check");
        let part_exists = storage.exists(&part_key).await.expect("part exists check");
        let session_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_upload_sessions WHERE id = $1")
                .bind(upload_id)
                .fetch_one(&fixture.pool)
                .await
                .expect("count upload sessions");
        let part_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_parts WHERE upload_session_id = $1",
        )
        .bind(upload_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("count upload parts");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&temp_key) || err.contains(&part_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "dry-run GC produced errors for abandoned upload keys: {:?}",
            key_errors
        );
        assert!(temp_exists, "dry-run must not delete upload temp objects");
        assert!(part_exists, "dry-run must not delete upload part objects");
        assert_eq!(session_count, 1, "dry-run must keep the upload session");
        assert_eq!(part_count, 1, "dry-run must keep upload parts");
        assert!(
            result.storage_keys_deleted >= 2,
            "dry-run result should count the upload temp and part keys"
        );
        assert!(
            result.bytes_freed >= 8,
            "dry-run result should count abandoned upload bytes"
        );
    }

    #[tokio::test]
    async fn test_run_gc_removes_unreferenced_oci_upload_cleanup_key_storage() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let storage_key = format!(
            "oci-uploads/{}.part.00000000.{}",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, Bytes::from_static(b"unreferenced"))
            .await
            .expect("write unreferenced cleanup key");

        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (
                repository_id, storage_key, created_at, storage_write_completed_at
            )
            VALUES ($1, $2, NOW() - INTERVAL '25 hours', NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&storage_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&storage_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&storage_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for cleanup key: {:?}",
            key_errors
        );
        assert!(
            !key_exists,
            "GC must delete unreferenced cleanup-key storage"
        );
        assert_eq!(cleanup_key_count, 0, "GC must delete cleanup-key row");
        assert!(
            result.storage_keys_deleted >= 1,
            "GC result should include the cleanup-key storage object"
        );
    }

    /// Regression for #1527: a blob key (`oci-blobs/<digest>`) journaled around
    /// the blob copy/commit must NEVER be reclaimed once an `oci_blobs` row
    /// references it, even for an aged committed cleanup row. A concurrent push
    /// of the same digest can commit the row after a different writer's commit
    /// failed; reaping then would destroy a live blob's bytes (data loss).
    #[tokio::test]
    async fn test_run_gc_keeps_cleanup_key_referenced_by_committed_oci_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        let blob_key = format!("oci-blobs/{}", digest);
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&blob_key, Bytes::from_static(b"live blob bytes"))
            .await
            .expect("write live blob object");

        // A live `oci_blobs` row references the key (concurrent committed push).
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) VALUES ($1, $2, $3, $4)",
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .bind(15_i64)
        .bind(&blob_key)
        .execute(&fixture.pool)
        .await
        .expect("insert referencing oci_blobs row");

        // An aged, committed cleanup-journal entry for the same key (left behind
        // when the success-path clear was lost, e.g. a transient DB blip).
        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (
                repository_id, storage_key, created_at, storage_write_completed_at
            )
            VALUES ($1, $2, NOW() - INTERVAL '25 hours', NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .execute(&fixture.pool)
        .await
        .expect("insert committed cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&blob_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&blob_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&blob_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for referenced blob key: {:?}",
            key_errors
        );
        assert!(
            key_exists,
            "GC must NEVER delete a blob object referenced by a live oci_blobs row"
        );
        assert_eq!(
            cleanup_key_count, 1,
            "GC must keep the cleanup row while an oci_blobs row references the key"
        );
    }

    /// Regression for #1527: when an `oci_blobs` commit fails after the blob
    /// object was copied, the orphaned `oci-blobs/<digest>` object is left
    /// journaled but NULL-marked (write never confirmed). With no referencing
    /// `oci_blobs` row, the pending reaper must reclaim it once aged.
    #[tokio::test]
    async fn test_run_gc_reaps_pending_orphaned_blob_key_without_oci_blob_row() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let digest = format!("sha256:{}", "b".repeat(64));
        let blob_key = format!("oci-blobs/{}", digest);
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&blob_key, Bytes::from_static(b"orphaned blob bytes"))
            .await
            .expect("write orphaned blob object");

        // NULL-marked (storage_write_completed_at IS NULL) aged journal entry,
        // no referencing oci_blobs row: the orphan left by a failed commit.
        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (
                repository_id, storage_key, created_at
            )
            VALUES ($1, $2, NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .execute(&fixture.pool)
        .await
        .expect("insert pending cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&blob_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&blob_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&blob_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors reaping orphaned blob key: {:?}",
            key_errors
        );
        assert!(
            !key_exists,
            "GC must reclaim the orphaned blob object (no oci_blobs row references it)"
        );
        assert_eq!(
            cleanup_key_count, 0,
            "GC must delete the cleanup row for the reclaimed orphan"
        );
    }

    #[tokio::test]
    async fn test_run_gc_keeps_cleanup_key_referenced_by_active_upload_part() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let upload_id = Uuid::new_v4();
        let temp_key = format!("oci-uploads/{}", upload_id);
        let part_key = format!("{}.part.00000000.{}", temp_key, Uuid::new_v4());
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&part_key, Bytes::from_static(b"active"))
            .await
            .expect("write active part");

        sqlx::query(
            r#"
            INSERT INTO oci_upload_sessions (
                id, repository_id, user_id, bytes_received, storage_temp_key, updated_at
            )
            VALUES ($1, $2, $3, 6, $4, NOW())
            "#,
        )
        .bind(upload_id)
        .bind(fixture.repo_id)
        .bind(fixture.user_id)
        .bind(&temp_key)
        .execute(&fixture.pool)
        .await
        .expect("insert active upload session");
        sqlx::query(
            r#"
            INSERT INTO oci_upload_parts (
                upload_session_id, part_index, storage_key, size_bytes, digest_sha256
            )
            VALUES ($1, 0, $2, 6, 'unused-test-digest')
            "#,
        )
        .bind(upload_id)
        .bind(&part_key)
        .execute(&fixture.pool)
        .await
        .expect("insert active upload part");
        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (
                repository_id, upload_session_id, storage_key, created_at,
                storage_write_completed_at
            )
            VALUES ($1, $2, $3, NOW() - INTERVAL '25 hours', NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(upload_id)
        .bind(&part_key)
        .execute(&fixture.pool)
        .await
        .expect("insert cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&part_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&part_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&part_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for active cleanup key: {:?}",
            key_errors
        );
        assert!(key_exists, "GC must not delete active upload part storage");
        assert_eq!(
            cleanup_key_count, 1,
            "GC must keep cleanup row while a live part references it"
        );
    }

    #[tokio::test]
    async fn test_run_gc_keeps_cleanup_key_referenced_by_active_upload_session() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let upload_id = Uuid::new_v4();
        let temp_key = format!("oci-uploads/{}", upload_id);
        let pending_part_key = format!("{}.part.00000001.{}", temp_key, Uuid::new_v4());
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&pending_part_key, Bytes::from_static(b"pending"))
            .await
            .expect("write pending part");

        sqlx::query(
            r#"
            INSERT INTO oci_upload_sessions (
                id, repository_id, user_id, bytes_received, storage_temp_key, updated_at
            )
            VALUES ($1, $2, $3, 7, $4, NOW())
            "#,
        )
        .bind(upload_id)
        .bind(fixture.repo_id)
        .bind(fixture.user_id)
        .bind(&temp_key)
        .execute(&fixture.pool)
        .await
        .expect("insert active upload session");
        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (
                repository_id, upload_session_id, storage_key, created_at
            )
            VALUES ($1, $2, $3, NOW() - INTERVAL '8 days')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(upload_id)
        .bind(&pending_part_key)
        .execute(&fixture.pool)
        .await
        .expect("insert cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage
            .exists(&pending_part_key)
            .await
            .expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&pending_part_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&pending_part_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for active-session cleanup key: {:?}",
            key_errors
        );
        assert!(
            key_exists,
            "GC must not delete pending upload storage while its session is live"
        );
        assert_eq!(
            cleanup_key_count, 1,
            "GC must keep cleanup row while a live upload session references it"
        );
    }

    #[tokio::test]
    async fn test_run_gc_keeps_pending_cleanup_key_until_storage_write_is_marked() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let storage_key = format!(
            "oci-uploads/{}.part.00000000.{}",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");

        // A recent (within-TTL) pending row: the writer may still be racing
        // to create the object and mark the write complete, so GC must leave
        // it alone. Only once the row ages past the TTL without being marked
        // does the pending reaper treat it as a crashed-writer leak
        // (covered by test_run_gc_reaps_aged_pending_oci_upload_cleanup_key).
        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key, created_at)
            VALUES ($1, $2, NOW())
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert pending cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&storage_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&storage_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&storage_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for missing pending cleanup key: {:?}",
            key_errors
        );
        assert!(
            !key_exists,
            "test fixture should not create the pending key"
        );
        assert_eq!(
            cleanup_key_count, 1,
            "GC must keep a within-TTL pending cleanup row until the writer marks the storage write complete"
        );
    }

    /// An AGED, unreferenced NULL row (the writer crashed between the
    /// register INSERT and the storage-write-completed mark) must be
    /// reaped: the storage object is best-effort deleted and the row is
    /// removed. Without the reaper this row would leak forever because
    /// the committed-row sweep requires `storage_write_completed_at IS NOT
    /// NULL`.
    #[tokio::test]
    async fn test_run_gc_reaps_aged_pending_oci_upload_cleanup_key() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let storage_key = format!(
            "oci-uploads/{}.part.00000000.{}",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        // The crashed write may or may not have materialized the object;
        // here we materialize it to assert the reaper deletes it.
        storage
            .put(&storage_key, Bytes::from_static(b"orphaned-pending"))
            .await
            .expect("write aged pending cleanup key");

        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key, created_at)
            VALUES ($1, $2, NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert aged pending cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&storage_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&storage_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&storage_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for aged pending cleanup key: {:?}",
            key_errors
        );
        assert!(
            !key_exists,
            "reaper must delete the storage object for an aged pending cleanup key"
        );
        assert_eq!(
            cleanup_key_count, 0,
            "reaper must delete the aged pending cleanup-key row"
        );
    }

    /// A RECENT NULL row (created within the TTL) must NOT be reaped: a
    /// write may still be in flight and racing to create the object, so
    /// reaping now could delete an object the writer is about to record.
    #[tokio::test]
    async fn test_run_gc_keeps_recent_pending_oci_upload_cleanup_key() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let storage_key = format!(
            "oci-uploads/{}.part.00000000.{}",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, Bytes::from_static(b"recent-pending"))
            .await
            .expect("write recent pending cleanup key");

        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key, created_at)
            VALUES ($1, $2, NOW())
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert recent pending cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&storage_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&storage_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&storage_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for recent pending cleanup key: {:?}",
            key_errors
        );
        assert!(
            key_exists,
            "reaper must not delete the storage object for a recent pending cleanup key"
        );
        assert_eq!(
            cleanup_key_count, 1,
            "reaper must keep a recent pending cleanup-key row inside the TTL"
        );
    }

    /// An aged NULL row that is still referenced by a live upload session
    /// must NOT be reaped: the session still owns the storage object and
    /// will eventually finalize or be swept by the abandoned-session path.
    #[tokio::test]
    async fn test_run_gc_keeps_aged_pending_cleanup_key_referenced_by_live_session() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let upload_id = Uuid::new_v4();
        let temp_key = format!("oci-uploads/{}", upload_id);
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&temp_key, Bytes::from_static(b"live-session-temp"))
            .await
            .expect("write live session temp object");

        // A live (recently updated) session whose storage_temp_key matches
        // the cleanup row's storage_key, so the reaper's NOT EXISTS guard
        // must protect it despite the cleanup row being aged + NULL.
        sqlx::query(
            r#"
            INSERT INTO oci_upload_sessions (
                id, repository_id, user_id, bytes_received, storage_temp_key, updated_at
            )
            VALUES ($1, $2, $3, 0, $4, NOW())
            "#,
        )
        .bind(upload_id)
        .bind(fixture.repo_id)
        .bind(fixture.user_id)
        .bind(&temp_key)
        .execute(&fixture.pool)
        .await
        .expect("insert live upload session");
        sqlx::query(
            r#"
            INSERT INTO oci_upload_cleanup_keys (
                repository_id, upload_session_id, storage_key, created_at
            )
            VALUES ($1, $2, $3, NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(upload_id)
        .bind(&temp_key)
        .execute(&fixture.pool)
        .await
        .expect("insert aged pending cleanup key row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service.run_gc(false).await.expect("live gc succeeds");

        let key_exists = storage.exists(&temp_key).await.expect("exists check");
        let cleanup_key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&temp_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("count cleanup key rows");
        let key_errors = result
            .errors
            .iter()
            .filter(|err| err.contains(&temp_key))
            .cloned()
            .collect::<Vec<_>>();

        fixture.teardown().await;

        assert!(
            key_errors.is_empty(),
            "GC produced errors for referenced aged pending cleanup key: {:?}",
            key_errors
        );
        assert!(
            key_exists,
            "reaper must not delete storage referenced by a live upload session"
        );
        assert_eq!(
            cleanup_key_count, 1,
            "reaper must keep an aged pending cleanup row while a live session references it"
        );
    }

    // -----------------------------------------------------------------------
    // Regression for #1179: multi-arch index child-manifest protection
    // -----------------------------------------------------------------------

    /// Helper: count how many soft-deleted `artifacts` rows still exist
    /// for a given storage_key. Used by the #1179 / #1180 tests below to
    /// assert "the GC did/did not collect MY rows" rather than asserting
    /// global GC counts. Tests share the database with other concurrent
    /// integration tests, so global counts are unreliable for narrow
    /// regression assertions; per-key checks are not.
    async fn count_soft_deleted_with_key(pool: &PgPool, storage_key: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM artifacts WHERE storage_key = $1 AND is_deleted = true",
        )
        .bind(storage_key)
        .fetch_one(pool)
        .await
        .expect("count soft-deleted artifacts")
    }

    async fn seed_abandoned_oci_upload_session(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
    ) -> (Arc<dyn StorageBackend>, Uuid, String, String) {
        let upload_id = Uuid::new_v4();
        let temp_key = format!("oci-uploads/{}", upload_id);
        let part_key = format!("{}.part.00000000.{}", temp_key, Uuid::new_v4());
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");

        storage
            .put(&temp_key, Bytes::new())
            .await
            .expect("write upload temp object");
        storage
            .put(&part_key, Bytes::from_static(b"orphaned"))
            .await
            .expect("write upload part object");

        sqlx::query(
            r#"
            INSERT INTO oci_upload_sessions (
                id, repository_id, user_id, bytes_received, storage_temp_key, updated_at
            )
            VALUES ($1, $2, $3, 8, $4, NOW() - INTERVAL '25 hours')
            "#,
        )
        .bind(upload_id)
        .bind(fixture.repo_id)
        .bind(fixture.user_id)
        .bind(&temp_key)
        .execute(&fixture.pool)
        .await
        .expect("insert abandoned upload session");
        sqlx::query(
            r#"
            INSERT INTO oci_upload_parts (
                upload_session_id, part_index, storage_key, size_bytes, digest_sha256
            )
            VALUES ($1, 0, $2, 8, $3)
            "#,
        )
        .bind(upload_id)
        .bind(&part_key)
        .bind("unused-test-digest")
        .execute(&fixture.pool)
        .await
        .expect("insert abandoned upload part");

        (storage, upload_id, temp_key, part_key)
    }

    /// Push a multi-arch image scenario: the index manifest is tagged
    /// (recorded in `oci_tags`) and its per-architecture child manifests
    /// are recorded in `oci_manifest_refs`. Each child manifest also has
    /// a soft-deleted `artifacts` row (a typical sequence: the index
    /// was tagged once with one child, then re-tagged with a new child,
    /// which soft-deleted the old child's `artifacts` row). Storage GC
    /// must not collect either the index or the children while the
    /// index remains tagged.
    ///
    /// Without the #1179 fix, the index itself is protected by
    /// `oci_tags` but the children are unprotected and a multi-arch
    /// `pull <repo>@<index-digest>` after GC would return
    /// MANIFEST_UNKNOWN for the platform-specific layers.
    ///
    /// Runs a live (non-dry-run) GC and asserts per-storage-key that
    /// the specific child rows survived, so concurrent integration
    /// tests against the same database cannot interfere.
    #[tokio::test]
    async fn test_run_gc_keeps_oci_index_child_manifests() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let image = "gc-multi-arch";
        let tag = "v1";
        let index_digest = format!("sha256:{}", "1".repeat(64));
        let child_amd64_digest = format!("sha256:{}", "2".repeat(64));
        let child_arm64_digest = format!("sha256:{}", "3".repeat(64));
        let child_keys = [
            format!("oci-manifests/{}", child_amd64_digest),
            format!("oci-manifests/{}", child_arm64_digest),
        ];

        // Materialize the index manifest body in storage so the live
        // GC delete path resolves real files. (The children themselves
        // do not need bodies; the GC's protection runs against the DB
        // predicates, not the filesystem.)
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        for child_key in &child_keys {
            storage
                .put(child_key, Bytes::from_static(b"{}"))
                .await
                .expect("write child manifest stub");
        }

        sqlx::query(
            r#"
            INSERT INTO oci_tags (
                repository_id, name, tag, manifest_digest, manifest_content_type
            )
            VALUES ($1, $2, $3, $4, 'application/vnd.oci.image.index.v1+json')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(image)
        .bind(tag)
        .bind(&index_digest)
        .execute(&fixture.pool)
        .await
        .expect("insert oci tag for index");

        for child in [&child_amd64_digest, &child_arm64_digest] {
            sqlx::query(
                r#"
                INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id)
                VALUES ($1, $2, $3)
                "#,
            )
            .bind(&index_digest)
            .bind(child)
            .bind(fixture.repo_id)
            .execute(&fixture.pool)
            .await
            .expect("insert oci_manifest_refs row");

            // A soft-deleted artifacts row makes the child a GC candidate
            // unless something else protects it. The new oci_manifest_refs
            // NOT EXISTS clause is the only thing that should protect it
            // here: the child digest is not in oci_tags or oci_blobs.
            sqlx::query(
                r#"
                INSERT INTO artifacts (
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, content_type, storage_key, uploaded_by, is_deleted
                )
                VALUES (
                    $1, $2, $3, $4, $5, 1024,
                    $6, 'application/vnd.oci.image.manifest.v1+json', $7, $8, true
                )
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(fixture.repo_id)
            .bind(format!("v2/{}/manifests/{}", image, child))
            .bind(format!("{}:{}", image, child))
            .bind(child)
            .bind(child.trim_start_matches("sha256:"))
            .bind(format!("oci-manifests/{}", child))
            .bind(fixture.user_id)
            .execute(&fixture.pool)
            .await
            .expect("insert soft-deleted child artifact");
        }

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_gc(false).await.expect("live gc succeeds");

        let mut surviving = Vec::new();
        for child_key in &child_keys {
            surviving.push((
                child_key.clone(),
                count_soft_deleted_with_key(&fixture.pool, child_key).await,
                storage.exists(child_key).await.expect("exists check"),
            ));
        }

        fixture.teardown().await;

        for (key, db_count, on_disk) in surviving {
            assert_eq!(
                db_count, 1,
                "child manifest row {} must survive GC while the parent index is tagged",
                key
            );
            assert!(
                on_disk,
                "child manifest file {} must remain on disk after GC",
                key
            );
        }
    }

    /// #1683: the blob-ref prune keeps the refs of the child of an untagged
    /// index the registry still records (so the index pull does not lose the
    /// child's layers), prunes those of an image whose tag moved away, and
    /// retires that image's `oci_manifests` row in the same run: a 1.11
    /// reader stops serving it by digest when its refs go, and so does this
    /// one.
    ///
    /// FAILS ON MAIN: the child's refs are pruned (its parent is untagged) and
    /// the overwritten image keeps its row after its refs are gone.
    #[tokio::test]
    async fn blob_ref_prune_follows_oci_manifests_1683() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let repo = fixture.repo_id;
        let index = format!("sha256:{}", "a1".repeat(32));
        let child = format!("sha256:{}", "b2".repeat(32));
        let moved = format!("sha256:{}", "c3".repeat(32));
        let blob = format!("sha256:{}", "d4".repeat(32));
        for digest in [&index, &child, &moved] {
            sqlx::query(
                "INSERT INTO oci_manifests (repository_id, digest, content_type, size_bytes, \
                 last_referenced_at) VALUES ($1, $2, 'application/json', 2, NOW() - INTERVAL '1 hour')",
            )
            .bind(repo)
            .bind(digest)
            .execute(&fixture.pool)
            .await
            .expect("seed oci_manifests row");
        }
        sqlx::query(
            "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(&index)
        .bind(&child)
        .bind(repo)
        .execute(&fixture.pool)
        .await
        .expect("seed index edge");
        for digest in [&child, &moved] {
            sqlx::query(
                "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) \
                 VALUES ($1, $2, $3, 'layer')",
            )
            .bind(digest)
            .bind(&blob)
            .bind(repo)
            .execute(&fixture.pool)
            .await
            .expect("seed blob ref");
        }

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        service.prune_orphan_blob_refs().await.expect("prune");
        let refs = |digest: String| {
            let pool = fixture.pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM manifest_blob_refs \
                     WHERE repository_id = $1 AND manifest_digest = $2",
                )
                .bind(repo)
                .bind(digest)
                .fetch_one(&pool)
                .await
                .expect("count refs")
            }
        };
        let rows = |digest: String| {
            let pool = fixture.pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM oci_manifests WHERE repository_id = $1 AND digest = $2",
                )
                .bind(repo)
                .bind(digest)
                .fetch_one(&pool)
                .await
                .expect("count rows")
            }
        };
        let child_refs = refs(child.clone()).await;
        let moved_refs = refs(moved.clone()).await;
        let child_rows = rows(child.clone()).await;
        let moved_rows = rows(moved.clone()).await;
        let index_rows = rows(index.clone()).await;
        fixture.teardown().await;

        assert_eq!(
            child_refs, 1,
            "the child of a recorded index keeps its refs"
        );
        assert_eq!(moved_refs, 0, "the overwritten image's refs are pruned");
        assert_eq!(moved_rows, 0, "and its row is retired with them");
        assert_eq!((child_rows, index_rows), (1, 1));
    }

    /// #1683: the orphan predicate keeps an `oci-manifests/` object while any
    /// repository on the backend records the digest in `oci_manifests`, with
    /// no tag and no tagged parent.
    ///
    /// FAILS ON MAIN: the predicate does not read `oci_manifests`, so the
    /// trashed row is reaped and the object deleted.
    #[tokio::test]
    async fn test_run_gc_keeps_a_manifest_recorded_in_oci_manifests_1683() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let digest = format!("sha256:{}", "e5".repeat(32));
        let key = format!("oci-manifests/{digest}");
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&key, Bytes::from_static(b"{}"))
            .await
            .expect("write manifest stub");
        sqlx::query(
            "INSERT INTO oci_manifests (repository_id, digest, content_type, size_bytes) \
             VALUES ($1, $2, 'application/json', 2)",
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .execute(&fixture.pool)
        .await
        .expect("seed row");
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, uploaded_by, is_deleted
            )
            VALUES ($1, $2, $3, 'app:tmp', 'tmp', 2, $4,
                    'application/vnd.oci.image.manifest.v1+json', $5, $6, true)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(fixture.repo_id)
        .bind("v2/app/manifests/tmp")
        .bind(digest.trim_start_matches("sha256:"))
        .bind(&key)
        .bind(fixture.user_id)
        .execute(&fixture.pool)
        .await
        .expect("seed trashed row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_gc(false).await.expect("live gc succeeds");
        let still_there = storage.exists(&key).await.expect("exists check");
        let trashed = count_soft_deleted_with_key(&fixture.pool, &key).await;
        fixture.teardown().await;

        assert!(still_there, "the recorded manifest's object must stay");
        assert_eq!(trashed, 1, "its trashed row waits for the record to go");
    }

    /// Counterpart: once the parent index tag is gone, the children
    /// become eligible for collection. Verifies the predicate is keyed
    /// on the parent being live in `oci_tags`, not just on the presence
    /// of any `oci_manifest_refs` row.
    ///
    /// Asserts per-storage-key (live GC) so the test does not collide
    /// with other DB-using tests running in parallel against a shared
    /// Postgres instance.
    #[tokio::test]
    async fn test_run_gc_collects_orphaned_index_children() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let image = "gc-multi-arch-orphan";
        let index_digest = format!("sha256:{}", "4".repeat(64));
        let child_digest = format!("sha256:{}", "5".repeat(64));
        let child_key = format!("oci-manifests/{}", child_digest);

        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&child_key, Bytes::from_static(b"{}"))
            .await
            .expect("write child manifest stub");

        // oci_manifest_refs row exists, but oci_tags does NOT point at
        // the index (e.g. the tag was overwritten or deleted).
        sqlx::query(
            r#"
            INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id)
            VALUES ($1, $2, $3)
            "#,
        )
        .bind(&index_digest)
        .bind(&child_digest)
        .bind(fixture.repo_id)
        .execute(&fixture.pool)
        .await
        .expect("insert orphaned ref row");

        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, uploaded_by, is_deleted
            )
            VALUES (
                $1, $2, $3, $4, $5, 1024,
                $6, 'application/vnd.oci.image.manifest.v1+json', $7, $8, true
            )
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(fixture.repo_id)
        .bind(format!("v2/{}/manifests/{}", image, child_digest))
        .bind(format!("{}:{}", image, child_digest))
        .bind(&child_digest)
        .bind(child_digest.trim_start_matches("sha256:"))
        .bind(&child_key)
        .bind(fixture.user_id)
        .execute(&fixture.pool)
        .await
        .expect("insert soft-deleted child artifact");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_gc(false).await.expect("live gc succeeds");

        let remaining_rows = count_soft_deleted_with_key(&fixture.pool, &child_key).await;
        let file_still_exists = storage.exists(&child_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            remaining_rows, 0,
            "child manifest of an untagged index should be hard-deleted by GC"
        );
        assert!(
            !file_still_exists,
            "child manifest file must be removed from storage when no parent tag protects it"
        );
    }

    // -----------------------------------------------------------------------
    // Regression for #1180: TOCTOU race between SELECT and per-key delete
    // -----------------------------------------------------------------------

    /// Race a tag-insert against the per-key re-verification window.
    ///
    /// The simulation: pre-stage a soft-deleted artifact that would
    /// normally be collected, run GC, but BEFORE the re-check runs (or
    /// while it runs against an empty `oci_tags`), race in an
    /// `oci_tags` row pointing at the same manifest digest. The new
    /// FOR UPDATE re-check must observe the inserted row and skip the
    /// delete; the storage file must survive.
    ///
    /// Synchronization approach: we run GC inside one task and the
    /// racing tag-insert inside another, joined via `tokio::join!`. To
    /// make the race deterministic we drive it inside a transaction
    /// the test controls: the tag-insert task starts its tx, inserts
    /// the protecting row, sleeps briefly to let GC's outer SELECT run
    /// (which uses its own connection and will observe the empty
    /// `oci_tags` since the insert is uncommitted), then commits. The
    /// GC's per-key re-check runs after, sees the committed row, and
    /// skips the delete.
    ///
    /// On a system without the FOR UPDATE re-check (the pre-#1180
    /// code), the racing tag-insert would be observed by neither the
    /// outer SELECT nor the per-key delete, and GC would proceed to
    /// remove the storage file even though it is now referenced.
    #[tokio::test]
    async fn test_run_gc_toctou_skips_key_when_tag_inserted_during_pass() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let image = "gc-race";
        let tag = "racy";
        let digest = format!("sha256:{}", "9".repeat(64));
        let storage_key = format!("oci-manifests/{}", digest);
        let manifest_body = Bytes::from_static(
            b"{\"schemaVersion\":2,\"mediaType\":\
              \"application/vnd.oci.image.manifest.v1+json\",\"config\":{},\"layers\":[]}",
        );

        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, manifest_body.clone())
            .await
            .expect("write manifest to storage");

        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, uploaded_by, is_deleted
            )
            VALUES (
                $1, $2, $3, $4, $5, $9,
                $6, 'application/vnd.oci.image.manifest.v1+json', $7, $8, true
            )
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(fixture.repo_id)
        .bind(format!("v2/{}/manifests/{}", image, tag))
        .bind(format!("{}:{}", image, tag))
        .bind(tag)
        .bind("9".repeat(64))
        .bind(&storage_key)
        .bind(fixture.user_id)
        .bind(manifest_body.len() as i64)
        .execute(&fixture.pool)
        .await
        .expect("insert soft-deleted artifact");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        // Channel to let the racer signal "I have started my tx and
        // inserted the protecting row" so we can deterministically
        // order: outer SELECT runs first (no protecting row visible),
        // then the racer commits before the per-key re-check runs.
        let (insert_started_tx, insert_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (gc_outer_select_done_tx, gc_outer_select_done_rx) =
            tokio::sync::oneshot::channel::<()>();

        let pool_for_racer = fixture.pool.clone();
        let repo_id = fixture.repo_id;
        let digest_for_racer = digest.clone();
        let image_for_racer = image.to_string();
        let tag_for_racer = tag.to_string();

        let racer = tokio::spawn(async move {
            // Wait until GC has run its outer SELECT so we are racing
            // with the per-key delete window, not the initial scan.
            gc_outer_select_done_rx
                .await
                .expect("gc signals after outer select");
            // The protecting tag-insert. The pre-#1180 code path would
            // happily delete the storage file because its per-key
            // delete did not re-check, so the new live row would point
            // at a dangling key.
            sqlx::query(
                r#"
                INSERT INTO oci_tags (
                    repository_id, name, tag, manifest_digest, manifest_content_type
                )
                VALUES ($1, $2, $3, $4, 'application/vnd.oci.image.manifest.v1+json')
                "#,
            )
            .bind(repo_id)
            .bind(image_for_racer)
            .bind(tag_for_racer)
            .bind(digest_for_racer)
            .execute(&pool_for_racer)
            .await
            .expect("racing tag insert");

            // Signal the GC task to proceed into its per-key delete now
            // that the protecting row is committed.
            insert_started_tx
                .send(())
                .expect("signal gc to continue after insert");
        });

        let gc_task = async {
            // Manually replicate run_gc but expose the SELECT-vs-recheck
            // boundary so the racer can land its insert at the right
            // moment. We can't insert this hook into the production
            // run_gc method without polluting its signature, so instead
            // we drive the service through its public API and rely on
            // synchronization via two oneshot channels.

            // Step 1: call the outer SELECT directly through the same
            // service instance so we can signal afterwards.
            let orphans = service.select_orphans(None).await.expect("select orphans");
            assert!(
                orphans.iter().any(|r| {
                    let key: String = r.try_get("storage_key").unwrap_or_default();
                    key == storage_key
                }),
                "outer SELECT should still see the candidate before the racer commits"
            );

            // Signal the racer that the outer SELECT has run, then
            // wait for the racer's INSERT to commit.
            gc_outer_select_done_tx
                .send(())
                .expect("signal racer after outer select");
            insert_started_rx.await.expect("racer signals after insert");

            // Step 2: run the full GC pass. Internally this re-issues
            // the outer SELECT and then the per-key transactional
            // re-check, which is now expected to find the protecting
            // oci_tags row and skip the delete.
            service.run_gc(false).await.expect("gc run")
        };

        let (gc_result, _) = tokio::join!(gc_task, racer);

        let file_still_exists = storage.exists(&storage_key).await.expect("exists check");
        let row_still_exists = count_soft_deleted_with_key(&fixture.pool, &storage_key).await == 1;
        let any_error_for_our_key = gc_result
            .errors
            .iter()
            .any(|e| e.contains(storage_key.as_str()));

        fixture.teardown().await;

        assert!(
            !any_error_for_our_key,
            "GC produced an error for our specific key (other-test errors ignored): \
             our key {}, all errors {:?}",
            storage_key, gc_result.errors
        );
        assert!(
            file_still_exists,
            "manifest file must survive the racing tag insert"
        );
        assert!(
            row_still_exists,
            "the soft-deleted artifact row must still exist (not hard-deleted) after the racing \
             tag insert"
        );
    }

    // -----------------------------------------------------------------------
    // clamp_grace_hours (issue #1408 blob footprint report)
    // -----------------------------------------------------------------------

    #[test]
    fn test_clamp_grace_hours_zero_falls_back_to_default() {
        assert_eq!(clamp_grace_hours(0), BLOB_REPORT_GRACE_HOURS_DEFAULT);
    }

    #[test]
    fn test_clamp_grace_hours_negative_falls_back_to_default() {
        assert_eq!(clamp_grace_hours(-5), BLOB_REPORT_GRACE_HOURS_DEFAULT);
        assert_eq!(clamp_grace_hours(i64::MIN), BLOB_REPORT_GRACE_HOURS_DEFAULT);
    }

    #[test]
    fn test_clamp_grace_hours_passes_through_normal_values() {
        assert_eq!(clamp_grace_hours(1), 1);
        assert_eq!(clamp_grace_hours(24), 24);
        assert_eq!(clamp_grace_hours(168), 168);
    }

    #[test]
    fn test_clamp_grace_hours_caps_at_one_year() {
        let one_year = 24 * 365;
        assert_eq!(clamp_grace_hours(one_year), one_year);
        assert_eq!(clamp_grace_hours(one_year + 1), one_year);
        assert_eq!(clamp_grace_hours(i64::MAX), one_year);
    }

    #[test]
    fn test_clamp_grace_hours_default_is_positive() {
        // A zero input must clamp to a strictly positive window, otherwise
        // the upload-race guard the grace window represents is defeated.
        assert!(clamp_grace_hours(0) > 0);
    }

    // -----------------------------------------------------------------------
    // OciBlobFootprintReport / OciBlobRepoFootprint serde contract
    // -----------------------------------------------------------------------

    fn sample_report() -> OciBlobFootprintReport {
        OciBlobFootprintReport {
            total_blob_rows: 120,
            distinct_digests: 95,
            logical_bytes: 432_000_000_000,
            physical_bytes: 403_000_000_000,
            grace_hours: 24,
            aged_distinct_digests: 80,
            aged_physical_bytes: 344_000_000_000,
            per_repository: vec![
                OciBlobRepoFootprint {
                    repository_id: Uuid::nil(),
                    blob_rows: 70,
                    logical_bytes: 300_000_000_000,
                },
                OciBlobRepoFootprint {
                    repository_id: Uuid::from_u128(1),
                    blob_rows: 50,
                    logical_bytes: 132_000_000_000,
                },
            ],
        }
    }

    #[test]
    fn test_blob_footprint_report_serde_roundtrip() {
        let original = sample_report();
        let json = serde_json::to_string(&original).unwrap();
        let restored: OciBlobFootprintReport = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, original);
    }

    #[test]
    fn test_blob_footprint_report_field_names() {
        let json = serde_json::to_string(&sample_report()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        for field in [
            "total_blob_rows",
            "distinct_digests",
            "logical_bytes",
            "physical_bytes",
            "grace_hours",
            "aged_distinct_digests",
            "aged_physical_bytes",
            "per_repository",
        ] {
            assert!(value.get(field).is_some(), "missing field '{field}'");
        }
    }

    #[test]
    fn test_blob_footprint_report_preserves_large_byte_totals() {
        // The whole point of the report is making ~403 GB visible; ensure the
        // i64 byte fields survive a serde round trip without truncation.
        let json = serde_json::to_string(&sample_report()).unwrap();
        let restored: OciBlobFootprintReport = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.logical_bytes, 432_000_000_000);
        assert_eq!(restored.physical_bytes, 403_000_000_000);
        assert_eq!(restored.aged_physical_bytes, 344_000_000_000);
    }

    #[test]
    fn test_blob_footprint_report_physical_le_logical_in_sample() {
        // Dedup-aware physical bytes can never exceed the double-counting
        // logical sum; the sample data must respect that invariant.
        let r = sample_report();
        assert!(r.physical_bytes <= r.logical_bytes);
        assert!(r.distinct_digests <= r.total_blob_rows);
        assert!(r.aged_physical_bytes <= r.physical_bytes);
        assert!(r.aged_distinct_digests <= r.distinct_digests);
    }

    #[test]
    fn test_blob_repo_footprint_serde_roundtrip() {
        let original = OciBlobRepoFootprint {
            repository_id: Uuid::from_u128(42),
            blob_rows: 7,
            logical_bytes: 9_999,
        };
        let json = serde_json::to_string(&original).unwrap();
        let restored: OciBlobRepoFootprint = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, original);
    }

    // -----------------------------------------------------------------------
    // map_repo_footprint / assemble_blob_footprint_report (pure assembly)
    // -----------------------------------------------------------------------

    #[test]
    fn test_map_repo_footprint_copies_all_fields() {
        let id = Uuid::from_u128(7);
        let row = map_repo_footprint(id, 13, 4096);
        assert_eq!(row.repository_id, id);
        assert_eq!(row.blob_rows, 13);
        assert_eq!(row.logical_bytes, 4096);
    }

    #[test]
    fn test_map_repo_footprint_zero_values() {
        let row = map_repo_footprint(Uuid::nil(), 0, 0);
        assert_eq!(row.repository_id, Uuid::nil());
        assert_eq!(row.blob_rows, 0);
        assert_eq!(row.logical_bytes, 0);
    }

    fn sample_totals() -> BlobFootprintTotals {
        BlobFootprintTotals {
            total_blob_rows: 120,
            distinct_digests: 95,
            logical_bytes: 432_000_000_000,
            physical_bytes: 403_000_000_000,
            aged_distinct_digests: 80,
            aged_physical_bytes: 344_000_000_000,
        }
    }

    #[test]
    fn test_assemble_blob_footprint_report_maps_every_total() {
        let totals = sample_totals();
        let per_repo = vec![
            map_repo_footprint(Uuid::nil(), 70, 300_000_000_000),
            map_repo_footprint(Uuid::from_u128(1), 50, 132_000_000_000),
        ];
        let report = assemble_blob_footprint_report(totals, 24, per_repo.clone());

        assert_eq!(report.total_blob_rows, totals.total_blob_rows);
        assert_eq!(report.distinct_digests, totals.distinct_digests);
        assert_eq!(report.logical_bytes, totals.logical_bytes);
        assert_eq!(report.physical_bytes, totals.physical_bytes);
        assert_eq!(report.aged_distinct_digests, totals.aged_distinct_digests);
        assert_eq!(report.aged_physical_bytes, totals.aged_physical_bytes);
        assert_eq!(report.per_repository, per_repo);
    }

    #[test]
    fn test_assemble_blob_footprint_report_echoes_grace_hours() {
        // The clamped grace window is threaded straight through; assembly
        // must not re-clamp or otherwise mutate it.
        let report = assemble_blob_footprint_report(sample_totals(), 168, vec![]);
        assert_eq!(report.grace_hours, 168);
        assert!(report.per_repository.is_empty());
    }

    #[test]
    fn test_assemble_blob_footprint_report_matches_sample_report_shape() {
        // Building via the assembly helper must yield the same value as the
        // hand-written sample used by the serde contract tests.
        let report = assemble_blob_footprint_report(
            sample_totals(),
            24,
            vec![
                map_repo_footprint(Uuid::nil(), 70, 300_000_000_000),
                map_repo_footprint(Uuid::from_u128(1), 50, 132_000_000_000),
            ],
        );
        assert_eq!(report, sample_report());
    }

    #[test]
    fn test_assemble_blob_footprint_report_empty_repositories() {
        let report = assemble_blob_footprint_report(
            BlobFootprintTotals {
                total_blob_rows: 0,
                distinct_digests: 0,
                logical_bytes: 0,
                physical_bytes: 0,
                aged_distinct_digests: 0,
                aged_physical_bytes: 0,
            },
            BLOB_REPORT_GRACE_HOURS_DEFAULT,
            vec![],
        );
        assert_eq!(report.total_blob_rows, 0);
        assert_eq!(report.grace_hours, BLOB_REPORT_GRACE_HOURS_DEFAULT);
        assert!(report.per_repository.is_empty());
    }

    #[test]
    fn test_blob_footprint_report_empty_per_repository() {
        let report = OciBlobFootprintReport {
            total_blob_rows: 0,
            distinct_digests: 0,
            logical_bytes: 0,
            physical_bytes: 0,
            grace_hours: BLOB_REPORT_GRACE_HOURS_DEFAULT,
            aged_distinct_digests: 0,
            aged_physical_bytes: 0,
            per_repository: vec![],
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"per_repository\":[]"));
        let restored: OciBlobFootprintReport = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, report);
    }

    // -----------------------------------------------------------------------
    // run_blob_gc (#1408; deletion design ported from #1409)
    //
    // The no-DB error-mapping tests run anywhere. The database-backed tests
    // exercise the blob-orphan source against a real postgres + filesystem
    // backend; they are gated on `tdh::Fixture::setup` returning Some, which
    // only happens when DATABASE_URL is set and migrations are applied (the
    // same gate the pre-existing storage GC tests above use).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_run_blob_gc_returns_error_when_db_unreachable() {
        let service = make_service("filesystem");
        let result = service.run_blob_gc(false).await;
        assert!(
            result.is_err(),
            "run_blob_gc must fail when select_orphan_blobs cannot reach DB"
        );
    }

    #[tokio::test]
    async fn test_run_blob_gc_dry_run_returns_error_when_db_unreachable() {
        let service = make_service("s3");
        let result = service.run_blob_gc(true).await;
        assert!(
            result.is_err(),
            "run_blob_gc dry_run shares the same SELECT and must also fail without a DB"
        );
    }

    // Compile-time pins: the grace period stays inside a sane corridor.
    // 1 hour minimum gives in-flight pushes room to finish blob upload and
    // manifest PUT; 7 days maximum prevents long-lived debris from
    // accumulating after the user has long forgotten the abandoned upload.
    // Any change crossing these bounds should be a conscious policy
    // decision, not an accidental typo.
    const _BLOB_AGE_LOWER: () = assert!(MIN_BLOB_AGE_SECS >= 60 * 60);
    const _BLOB_AGE_UPPER: () = assert!(MIN_BLOB_AGE_SECS <= 7 * 24 * 60 * 60);

    /// Stash a blob row with a `created_at` far enough in the past that
    /// `MIN_BLOB_AGE_SECS` does not protect it.
    async fn insert_old_blob(
        pool: &PgPool,
        repo_id: Uuid,
        digest: &str,
        storage_key: &str,
        size: i64,
    ) {
        sqlx::query(
            r#"
            INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key, created_at)
            VALUES ($1, $2, $3, $4, NOW() - INTERVAL '30 days')
            "#,
        )
        .bind(repo_id)
        .bind(digest)
        .bind(size)
        .bind(storage_key)
        .execute(pool)
        .await
        .expect("insert old oci_blobs row");
    }

    /// Flip a test repo to a cloud backend. On cloud, blob storage is a
    /// single content-addressed object shared by every repo on the bucket,
    /// so the GC predicate protects it cross-repo; filesystem fixtures (the
    /// default) get an independent copy per `storage_path`. Exercises the
    /// cloud branch of [`BLOB_PROTECTED_BY_REFS_SQL`].
    async fn set_repo_backend(pool: &PgPool, repo_id: Uuid, backend: &str) {
        sqlx::query("UPDATE repositories SET storage_backend = $2 WHERE id = $1")
            .bind(repo_id)
            .bind(backend)
            .execute(pool)
            .await
            .expect("update repo storage_backend");
    }

    /// Set up two repos that both hold the same aged blob digest, with a
    /// `manifest_blob_refs` entry only in repo A. Returns `(fixture_a,
    /// fixture_b, shared_digest)` or `None` when no DB is configured. Shared
    /// by the cloud and filesystem scope tests so they assert the backend
    /// difference without duplicating the setup.
    async fn setup_two_repos_one_ref(
        digest_seed: char,
    ) -> Option<(
        crate::api::handlers::test_db_helpers::Fixture,
        crate::api::handlers::test_db_helpers::Fixture,
        String,
    )> {
        use crate::api::handlers::test_db_helpers as tdh;
        let fixture_a = tdh::Fixture::setup("local", "docker").await?;
        let Some(fixture_b) = tdh::Fixture::setup("local", "docker").await else {
            fixture_a.teardown().await;
            return None;
        };

        let shared_digest = format!("sha256:{}", digest_seed.to_string().repeat(64));
        let storage_key = format!("oci-blobs/{}", shared_digest);
        // Repo A has the blob and a manifest referencing it.
        insert_old_blob(
            &fixture_a.pool,
            fixture_a.repo_id,
            &shared_digest,
            &storage_key,
            555,
        )
        .await;
        sqlx::query(
            r#"
            INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
            VALUES ($1, $2, $3, 'layer')
            "#,
        )
        .bind(format!("sha256:{}", "1".repeat(64)))
        .bind(&shared_digest)
        .bind(fixture_a.repo_id)
        .execute(&fixture_a.pool)
        .await
        .expect("insert ref in repo A");
        // Repo B has the same blob digest but no manifest references it.
        insert_old_blob(
            &fixture_b.pool,
            fixture_b.repo_id,
            &shared_digest,
            &storage_key,
            555,
        )
        .await;

        Some((fixture_a, fixture_b, shared_digest))
    }

    /// Report whether the blob `(repo_id, digest)` WOULD be flagged orphan,
    /// re-evaluating the exact backend-aware predicate `select_orphan_blobs`
    /// uses ([`BLOB_PROTECTED_BY_REFS_SQL`]). Scoped to one (repo, digest)
    /// so concurrent tests' rows can't leak into the assertion, and so
    /// cloud-vs-filesystem scoping is observable from the evaluated repo's
    /// perspective.
    async fn would_gc_flag_blob(pool: &PgPool, repo_id: Uuid, digest: &str) -> bool {
        let sql = format!(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM oci_blobs ob
                JOIN repositories r ON r.id = ob.repository_id
                WHERE ob.repository_id = $1
                  AND ob.digest = $2
                  AND ob.created_at < NOW() - make_interval(secs => $3::BIGINT)
                  AND NOT {protected}
            )
            "#,
            protected = BLOB_PROTECTED_BY_REFS_SQL,
        );
        sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(&*sql))
            .bind(repo_id)
            .bind(digest)
            .bind(MIN_BLOB_AGE_SECS as i64)
            .fetch_one(pool)
            .await
            .expect("orphan-blob predicate check")
    }

    #[tokio::test]
    async fn test_run_blob_gc_flags_orphan_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "c".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        insert_old_blob(&fixture.pool, fixture.repo_id, &digest, &storage_key, 789).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        // Dry-run must complete without errors. We don't pin a count because
        // concurrent tests may insert other orphans.
        let result = service.run_blob_gc(true).await.expect("dry-run succeeds");
        assert!(
            result.dry_run,
            "dry-run result must carry the dry_run flag for the scheduler's gate"
        );
        assert!(
            result.errors.is_empty(),
            "blob gc dry-run must not surface errors: {:?}",
            result.errors
        );
        // OUR digest must be flagged orphan by the underlying predicate.
        let flagged = would_gc_flag_blob(&fixture.pool, fixture.repo_id, &digest).await;

        fixture.teardown().await;

        assert!(
            flagged,
            "an aged oci_blobs row with no manifest_blob_refs must be flagged orphan"
        );
    }

    #[tokio::test]
    async fn test_run_blob_gc_keeps_blob_referenced_by_manifest_blob_refs() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let manifest_digest = format!("sha256:{}", "d".repeat(64));
        let blob_digest = format!("sha256:{}", "e".repeat(64));
        let storage_key = format!("oci-blobs/{}", blob_digest);

        insert_old_blob(
            &fixture.pool,
            fixture.repo_id,
            &blob_digest,
            &storage_key,
            321,
        )
        .await;
        sqlx::query(
            r#"
            INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
            VALUES ($1, $2, $3, 'layer')
            "#,
        )
        .bind(&manifest_digest)
        .bind(&blob_digest)
        .bind(fixture.repo_id)
        .execute(&fixture.pool)
        .await
        .expect("insert manifest_blob_refs row");

        let flagged = would_gc_flag_blob(&fixture.pool, fixture.repo_id, &blob_digest).await;

        fixture.teardown().await;

        assert!(
            !flagged,
            "blob must not be flagged orphan while manifest_blob_refs references it"
        );
    }

    /// Incident-replay (the production bug that motivated #1409): on CLOUD
    /// backends blob storage is a single content-addressed object per
    /// bucket, so an `oci_blobs` row in any same-backend repo with a live
    /// `manifest_blob_refs` entry must protect the shared object — even when
    /// the row being evaluated lives in a different repo with no references
    /// of its own. The earlier per-`(repo,digest)` reconciler deleted on the
    /// first orphan row and destroyed a shared blob (57 blobs / 85 tags).
    #[tokio::test]
    async fn test_run_blob_gc_keeps_blob_referenced_from_another_repo() {
        let _gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some((fixture_a, fixture_b, shared_digest)) = setup_two_repos_one_ref('9').await else {
            return;
        };
        // Both repos live on the same cloud backend, where the digest
        // resolves to one shared object.
        set_repo_backend(&fixture_a.pool, fixture_a.repo_id, "s3").await;
        set_repo_backend(&fixture_b.pool, fixture_b.repo_id, "s3").await;

        // Evaluate from repo B (the one WITHOUT a local ref): repo A's
        // reference on the shared cloud object must still protect it.
        let flagged = would_gc_flag_blob(&fixture_b.pool, fixture_b.repo_id, &shared_digest).await;

        fixture_a.teardown().await;
        fixture_b.teardown().await;

        assert!(
            !flagged,
            "on a cloud backend a blob must not be flagged orphan while ANY same-backend repo's \
             manifest_blob_refs references the digest; otherwise blob GC would delete the shared \
             object and break the other repo"
        );
    }

    /// Apply-mode counterpart to [`test_run_blob_gc_flags_orphan_blob`]. The
    /// live pass must actually delete the file from storage and the row from
    /// `oci_blobs`. Covers the per-row loop body in
    /// [`StorageGcService::run_blob_gc`] that dry-run skips.
    #[tokio::test]
    async fn test_run_blob_gc_apply_deletes_orphan_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "1".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        let blob_body = Bytes::from_static(b"orphan-payload");
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, blob_body.clone())
            .await
            .expect("write blob to storage");

        insert_old_blob(
            &fixture.pool,
            fixture.repo_id,
            &digest,
            &storage_key,
            blob_body.len() as i64,
        )
        .await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_blob_gc(false).await.expect("apply succeeds");

        let row_remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_blobs WHERE digest = $1")
                .bind(&digest)
                .fetch_one(&fixture.pool)
                .await
                .expect("count oci_blobs");
        let file_still_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 0,
            "live blob GC must hard-delete the oci_blobs row for an orphan digest"
        );
        assert!(
            !file_still_exists,
            "live blob GC must delete the storage object for an orphan digest"
        );
    }

    /// #1660: idempotent GC storage-delete. When the storage object is already
    /// absent (e.g. a retry after a crash between the storage delete and the
    /// `oci_blobs` row delete), `run_blob_gc` must treat the `NotFound` from
    /// `storage.delete` as success and still hard-delete the orphan row —
    /// otherwise the orphan leaks forever. The filesystem backend returns
    /// `NotFound` for a missing key (unlike the cloud backends' `Ok`), so this
    /// exercises the NotFound tolerance added at the blob-GC delete site.
    #[tokio::test]
    async fn test_run_blob_gc_reclaims_orphan_with_absent_object() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "4".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);

        // Insert the orphan row but DO NOT write the storage object: this is
        // the post-crash state where the object is already gone but the row
        // remains. GC's storage.delete will hit NotFound.
        insert_old_blob(&fixture.pool, fixture.repo_id, &digest, &storage_key, 42).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let result = service
            .run_blob_gc(false)
            .await
            .expect("apply succeeds even when the storage object is already absent");

        let row_remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .fetch_one(&fixture.pool)
        .await
        .expect("count oci_blobs");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 0,
            "an orphan blob whose storage object is already absent must still be reclaimed \
             (NotFound from storage.delete is treated as success, not a rollback)"
        );
        assert!(
            result.errors.is_empty(),
            "a NotFound storage delete must not be recorded as a GC error; got {:?}",
            result.errors
        );
    }

    /// Apply-mode counterpart to
    /// [`test_run_blob_gc_keeps_blob_referenced_by_manifest_blob_refs`].
    /// Ensures the per-row `is_blob_still_orphan` re-check inside the
    /// transaction sees the live `manifest_blob_refs` row and skips delete.
    #[tokio::test]
    async fn test_run_blob_gc_apply_keeps_referenced_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let manifest_digest = format!("sha256:{}", "2".repeat(64));
        let blob_digest = format!("sha256:{}", "3".repeat(64));
        let storage_key = format!("oci-blobs/{}", blob_digest);
        let blob_body = Bytes::from_static(b"referenced-payload");
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, blob_body.clone())
            .await
            .expect("write blob to storage");

        insert_old_blob(
            &fixture.pool,
            fixture.repo_id,
            &blob_digest,
            &storage_key,
            blob_body.len() as i64,
        )
        .await;
        sqlx::query(
            r#"
            INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
            VALUES ($1, $2, $3, 'layer')
            "#,
        )
        .bind(&manifest_digest)
        .bind(&blob_digest)
        .bind(fixture.repo_id)
        .execute(&fixture.pool)
        .await
        .expect("insert manifest_blob_refs row");
        // The referencing manifest must be LIVE (tagged) for the ref to be
        // legitimate: apply-mode prunes refs of manifests that are no longer
        // reachable (#1409 H1), so an untagged manifest's ref would be
        // correctly removed and its blob reclaimed. Tagging keeps this the
        // "referenced by a live manifest" case the test asserts.
        sqlx::query(
            r#"
            INSERT INTO oci_tags (
                repository_id, name, tag, manifest_digest, manifest_content_type
            )
            VALUES ($1, 'keep-img', 'latest', $2,
                    'application/vnd.oci.image.manifest.v1+json')
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&manifest_digest)
        .execute(&fixture.pool)
        .await
        .expect("tag referencing manifest so its ref is live");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_blob_gc(false).await.expect("apply succeeds");

        let row_remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
        )
        .bind(fixture.repo_id)
        .bind(&blob_digest)
        .fetch_one(&fixture.pool)
        .await
        .expect("count oci_blobs");
        let file_still_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 1,
            "oci_blobs row must survive when a manifest_blob_refs entry references the digest"
        );
        assert!(
            file_still_exists,
            "storage object must survive when a manifest_blob_refs entry references the digest"
        );
    }

    /// H1 (#1409): apply-mode first prunes `manifest_blob_refs` whose
    /// manifest is no longer live, so a blob pinned only by a dead manifest is
    /// reclaimed in the same pass. Here the referencing manifest is never
    /// tagged and is not an index child, so its ref is stale; after prune the
    /// blob has no protection and must be deleted. This is the headline
    /// scenario ("reclaim orphan blobs once their manifests are gone") that
    /// could not happen before H1 because the ref pinned the digest forever.
    #[tokio::test]
    async fn test_run_blob_gc_prunes_orphan_ref_and_reclaims_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let manifest_digest = format!("sha256:{}", "4".repeat(64));
        let blob_digest = format!("sha256:{}", "5".repeat(64));
        let storage_key = format!("oci-blobs/{}", blob_digest);
        let blob_body = Bytes::from_static(b"dead-manifest-payload");
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(&storage_key, blob_body.clone())
            .await
            .expect("write blob to storage");

        insert_old_blob(
            &fixture.pool,
            fixture.repo_id,
            &blob_digest,
            &storage_key,
            blob_body.len() as i64,
        )
        .await;
        // A ref from a manifest that is NOT tagged and NOT an index child:
        // stale, so prune must remove it.
        sqlx::query(
            r#"
            INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
            VALUES ($1, $2, $3, 'layer')
            "#,
        )
        .bind(&manifest_digest)
        .bind(&blob_digest)
        .bind(fixture.repo_id)
        .execute(&fixture.pool)
        .await
        .expect("insert stale manifest_blob_refs row");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        let _ = service.run_blob_gc(false).await.expect("apply succeeds");

        let refs_remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM manifest_blob_refs WHERE repository_id = $1 AND manifest_digest = $2",
        )
        .bind(fixture.repo_id)
        .bind(&manifest_digest)
        .fetch_one(&fixture.pool)
        .await
        .expect("count manifest_blob_refs");
        let blob_remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
        )
        .bind(fixture.repo_id)
        .bind(&blob_digest)
        .fetch_one(&fixture.pool)
        .await
        .expect("count oci_blobs");
        let file_still_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            refs_remaining, 0,
            "apply-mode must prune the manifest_blob_refs row of a manifest that is no longer live"
        );
        assert_eq!(
            blob_remaining, 0,
            "once its only (stale) ref is pruned, the orphan blob row must be reclaimed in the same pass"
        );
        assert!(
            !file_still_exists,
            "the orphan blob's storage object must be deleted after its stale ref is pruned"
        );
    }

    #[tokio::test]
    async fn test_run_blob_gc_respects_grace_period() {
        // Even with zero manifest_blob_refs rows, a blob still inside the
        // grace window represents an in-flight push and must be left alone.
        // This is the explicit safeguard against the upload-then-manifest
        // race documented on run_blob_gc.
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "f".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        // created_at = NOW() default; well inside MIN_BLOB_AGE_SECS.
        sqlx::query(
            r#"
            INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key)
            VALUES ($1, $2, 1024, $3)
            "#,
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert fresh oci_blobs row");

        let flagged = would_gc_flag_blob(&fixture.pool, fixture.repo_id, &digest).await;

        fixture.teardown().await;

        assert!(
            !flagged,
            "blobs younger than MIN_BLOB_AGE_SECS must be skipped to protect in-flight pushes"
        );
    }

    #[tokio::test]
    async fn test_run_blob_gc_filesystem_scopes_orphan_per_storage_path() {
        // Filesystem counterpart to the cloud cross-repo test: each
        // filesystem repo roots its own tree, so the same digest is a
        // DISTINCT physical file per repo. A reference in repo A must NOT
        // protect repo B's independent copy (otherwise B's orphan file would
        // leak forever), while repo A's own copy stays protected. The
        // predicate is backend-aware, not unconditionally global.
        let _gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some((fixture_a, fixture_b, shared_digest)) = setup_two_repos_one_ref('7').await else {
            return;
        };
        // Both repos keep the default `filesystem` backend, each with its
        // own storage_path.

        let flagged_b =
            would_gc_flag_blob(&fixture_b.pool, fixture_b.repo_id, &shared_digest).await;
        let flagged_a =
            would_gc_flag_blob(&fixture_a.pool, fixture_a.repo_id, &shared_digest).await;

        fixture_a.teardown().await;
        fixture_b.teardown().await;

        assert!(
            flagged_b,
            "on filesystem a blob referenced only from another repo's storage_path must still be \
             flagged orphan: the copies are physically distinct files"
        );
        assert!(
            !flagged_a,
            "repo A's own copy must remain protected by its own manifest_blob_refs entry"
        );
    }

    // -----------------------------------------------------------------------
    // Two-phase mark-and-sweep (#1660 PR2). These DB-backed tests exercise the
    // load-bearing races the mark/sweep split is designed to close: the
    // push-adopt resurrection race, the crash-after-mark and
    // crash-between-storage-and-row-delete recovery paths, the sweep-grace
    // timing, and the "referenced blob is never marked" invariant.
    // -----------------------------------------------------------------------

    /// Read a blob's `pending_delete_at` marker (NULL when unmarked).
    async fn blob_pending_delete_at(
        pool: &PgPool,
        repo_id: Uuid,
        digest: &str,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        sqlx::query_scalar(
            "SELECT pending_delete_at FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
        )
        .bind(repo_id)
        .bind(digest)
        .fetch_one(pool)
        .await
        .expect("read pending_delete_at")
    }

    /// Count the `oci_blobs` rows for one (repo, digest).
    async fn blob_row_count(pool: &PgPool, repo_id: Uuid, digest: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
        )
        .bind(repo_id)
        .bind(digest)
        .fetch_one(pool)
        .await
        .expect("count oci_blobs")
    }

    /// Write an orphan blob object + row and return the resolved filesystem
    /// backend so the caller can assert on the storage object. Shared by the
    /// mark/sweep tests so they do not duplicate the fixture wiring.
    async fn seed_orphan_blob_object(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        digest: &str,
        storage_key: &str,
        body: &Bytes,
    ) -> Arc<dyn StorageBackend> {
        let location = StorageLocation {
            backend: "filesystem".to_string(),
            path: fixture.storage_dir.to_string_lossy().to_string(),
        };
        let storage = fixture
            .state
            .storage_registry
            .backend_for(&location)
            .expect("filesystem backend");
        storage
            .put(storage_key, body.clone())
            .await
            .expect("write blob to storage");
        insert_old_blob(
            &fixture.pool,
            fixture.repo_id,
            digest,
            storage_key,
            body.len() as i64,
        )
        .await;
        storage
    }

    /// (e) A still-referenced blob is NEVER marked. Phase A must leave
    /// `pending_delete_at` NULL for a blob a live (tagged) manifest still
    /// references, so it can never become sweep-eligible.
    #[tokio::test]
    async fn test_run_blob_gc_mark_skips_referenced_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let manifest_digest = format!("sha256:{}", "a".repeat(64));
        let blob_digest = format!("sha256:{}", "b".repeat(64));
        let storage_key = format!("oci-blobs/{}", blob_digest);
        let body = Bytes::from_static(b"referenced-not-marked");
        let _storage = seed_orphan_blob_object(&fixture, &blob_digest, &storage_key, &body).await;

        sqlx::query(
            "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) \
             VALUES ($1, $2, $3, 'layer')",
        )
        .bind(&manifest_digest)
        .bind(&blob_digest)
        .bind(fixture.repo_id)
        .execute(&fixture.pool)
        .await
        .expect("insert manifest_blob_refs row");
        // Tag the manifest so its ref is LIVE (mark prunes refs of dead
        // manifests first, so an untagged manifest's ref would be removed).
        sqlx::query(
            "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
             VALUES ($1, 'keep-img', 'latest', $2, 'application/vnd.oci.image.manifest.v1+json')",
        )
        .bind(fixture.repo_id)
        .bind(&manifest_digest)
        .execute(&fixture.pool)
        .await
        .expect("tag referencing manifest");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        service
            .run_blob_gc_mark(false)
            .await
            .expect("mark succeeds");

        let marked = blob_pending_delete_at(&fixture.pool, fixture.repo_id, &blob_digest).await;

        fixture.teardown().await;

        assert!(
            marked.is_none(),
            "a blob referenced by a live manifest must never be marked pending_delete_at"
        );
    }

    /// (a) The push-adopt race. GC marks blob `D`; before the sweep runs, a
    /// concurrent re-push resurrects `D` (clears the marker under the push-path
    /// row lock, exactly what the finalize `ON CONFLICT DO UPDATE` /
    /// `persist_tag_and_refs` un-mark do). The sweep's marker-aware re-check
    /// (`require_pending = true`) must then SKIP `D`: its row and storage
    /// object survive. This is the TOCTOU a naive commit-then-delete reorder
    /// would reopen.
    #[tokio::test]
    async fn test_run_blob_gc_sweep_skips_resurrected_blob() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "c".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        let body = Bytes::from_static(b"resurrected-payload");
        let storage = seed_orphan_blob_object(&fixture, &digest, &storage_key, &body).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        // Phase A: mark the orphan.
        service
            .run_blob_gc_mark(false)
            .await
            .expect("mark succeeds");
        assert!(
            blob_pending_delete_at(&fixture.pool, fixture.repo_id, &digest)
                .await
                .is_some(),
            "mark phase must stamp pending_delete_at on the orphan"
        );

        // Concurrent re-push resurrects D: the finalize upsert clears the
        // marker under the push-path lock (#1660 PR1). We issue the same
        // marker-clearing UPDATE here.
        sqlx::query(
            "UPDATE oci_blobs SET pending_delete_at = NULL \
             WHERE repository_id = $1 AND digest = $2",
        )
        .bind(fixture.repo_id)
        .bind(&digest)
        .execute(&fixture.pool)
        .await
        .expect("resurrect (clear marker)");

        // Phase B: sweep with zero grace. The resurrected (un-marked) blob
        // must be skipped by the marker-aware re-check.
        service
            .run_blob_gc_sweep(false, 0)
            .await
            .expect("sweep succeeds");

        let row_remaining = blob_row_count(&fixture.pool, fixture.repo_id, &digest).await;
        let file_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 1,
            "a blob resurrected (marker cleared) before the sweep must survive: the sweep's \
             marker-aware re-check skips it"
        );
        assert!(
            file_exists,
            "a resurrected blob's storage object must not be deleted by the sweep"
        );
    }

    /// (d) + grace timing. A freshly-marked orphan younger than the sweep
    /// grace stays marked but is NOT swept; once past the grace it is swept
    /// (storage object + row both gone). Mirrors the mark->sweep cadence the
    /// scheduler drives.
    #[tokio::test]
    async fn test_run_blob_gc_sweep_respects_grace_then_deletes() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "d".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        let body = Bytes::from_static(b"grace-then-delete");
        let storage = seed_orphan_blob_object(&fixture, &digest, &storage_key, &body).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        service
            .run_blob_gc_mark(false)
            .await
            .expect("mark succeeds");

        // Sweep with a 1h grace: the blob was just marked, so it is younger
        // than the grace and must stay marked, storage + row intact.
        service
            .run_blob_gc_sweep(false, 3600)
            .await
            .expect("in-grace sweep succeeds");
        assert_eq!(
            blob_row_count(&fixture.pool, fixture.repo_id, &digest).await,
            1,
            "a blob still inside the sweep grace must not be swept"
        );
        assert!(
            blob_pending_delete_at(&fixture.pool, fixture.repo_id, &digest)
                .await
                .is_some(),
            "an in-grace blob must remain marked for a later sweep"
        );
        assert!(
            storage.exists(&storage_key).await.expect("exists check"),
            "an in-grace blob's storage object must survive"
        );

        // Sweep with zero grace: now eligible, so the blob is swept.
        service
            .run_blob_gc_sweep(false, 0)
            .await
            .expect("post-grace sweep succeeds");

        let row_remaining = blob_row_count(&fixture.pool, fixture.repo_id, &digest).await;
        let file_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 0,
            "a genuinely-orphan blob past the sweep grace must have its row reclaimed"
        );
        assert!(
            !file_exists,
            "a genuinely-orphan blob past the sweep grace must have its storage object deleted"
        );
    }

    /// (b) Crash after mark, before sweep. A blob left marked by a mark pass
    /// that then crashed must be completed by the next sweep: it stays marked
    /// (object intact, orphan so unpullable) and a later sweep deletes both.
    #[tokio::test]
    async fn test_run_blob_gc_sweep_completes_after_crash_between_mark_and_sweep() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "e".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        let body = Bytes::from_static(b"crash-after-mark");
        let storage = seed_orphan_blob_object(&fixture, &digest, &storage_key, &body).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        // Phase A commits the marker, then "crash" — no sweep runs. State:
        // row marked, object present.
        service
            .run_blob_gc_mark(false)
            .await
            .expect("mark succeeds");
        assert!(
            blob_pending_delete_at(&fixture.pool, fixture.repo_id, &digest)
                .await
                .is_some(),
            "after a mark-then-crash the row stays marked"
        );
        assert!(
            storage.exists(&storage_key).await.expect("exists check"),
            "after a mark-then-crash the storage object is intact (no dangling ref possible)"
        );

        // The next sweep completes the deletion.
        service
            .run_blob_gc_sweep(false, 0)
            .await
            .expect("recovery sweep succeeds");

        let row_remaining = blob_row_count(&fixture.pool, fixture.repo_id, &digest).await;
        let file_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 0,
            "the next sweep must complete a marked-but-unswept blob"
        );
        assert!(
            !file_exists,
            "the recovery sweep must delete the storage object"
        );
    }

    /// (c) Crash between storage-delete and row-delete. The object is already
    /// gone but the row is still marked. The next sweep must idempotently
    /// re-run `storage.delete` (NotFound -> Ok) and remove the row — a
    /// re-collectable orphan, never a leaked object or a dangling row — and
    /// must not record an error.
    #[tokio::test]
    async fn test_run_blob_gc_sweep_recollects_after_crash_mid_delete() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "f".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        let body = Bytes::from_static(b"crash-mid-delete");
        let storage = seed_orphan_blob_object(&fixture, &digest, &storage_key, &body).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        service
            .run_blob_gc_mark(false)
            .await
            .expect("mark succeeds");

        // Simulate the crash: the sweep's storage.delete succeeded but the
        // row delete never committed. The object is gone; the row stays
        // marked.
        storage
            .delete(&storage_key)
            .await
            .expect("remove object (crash point)");
        assert!(
            blob_pending_delete_at(&fixture.pool, fixture.repo_id, &digest)
                .await
                .is_some(),
            "post-crash the marked row still exists"
        );

        // The re-sweep must idempotently complete: NotFound from storage.delete
        // is success, the marked row is removed, no error recorded.
        let result = service
            .run_blob_gc_sweep(false, 0)
            .await
            .expect("re-sweep succeeds even when the object is already absent");

        let row_remaining = blob_row_count(&fixture.pool, fixture.repo_id, &digest).await;
        let file_exists = storage.exists(&storage_key).await.expect("exists check");

        fixture.teardown().await;

        assert_eq!(
            row_remaining, 0,
            "a re-sweep after a crash between storage-delete and row-delete must reclaim the row"
        );
        assert!(
            !file_exists,
            "the storage object stays gone (no leaked object)"
        );
        assert!(
            result.errors.is_empty(),
            "a NotFound during the recovery sweep must not be recorded as an error; got {:?}",
            result.errors
        );
    }

    /// A re-mark of an already-marked blob is a no-op: the `pending_delete_at
    /// IS NULL` guard leaves the ORIGINAL timestamp untouched, so the sweep
    /// grace is always measured from the first mark (a blob cannot dodge the
    /// sweep by being re-marked every tick).
    #[tokio::test]
    async fn test_run_blob_gc_mark_is_idempotent_and_preserves_timestamp() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let digest = format!("sha256:{}", "1".repeat(64));
        let storage_key = format!("oci-blobs/{}", digest);
        let body = Bytes::from_static(b"idempotent-mark");
        let _storage = seed_orphan_blob_object(&fixture, &digest, &storage_key, &body).await;

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        service.run_blob_gc_mark(false).await.expect("first mark");
        let first = blob_pending_delete_at(&fixture.pool, fixture.repo_id, &digest)
            .await
            .expect("first mark must stamp the marker");

        // A second mark pass must NOT overwrite the timestamp.
        service.run_blob_gc_mark(false).await.expect("second mark");
        let second = blob_pending_delete_at(&fixture.pool, fixture.repo_id, &digest)
            .await
            .expect("blob is still marked after a second pass");

        fixture.teardown().await;

        assert_eq!(
            first, second,
            "re-marking an already-marked blob must preserve the original pending_delete_at \
             so the sweep grace is measured from the first mark"
        );
    }

    // -----------------------------------------------------------------------
    // oci_blob_footprint_report: DB-backed regression test (#2626)
    // -----------------------------------------------------------------------

    /// Seed one repository plus its `oci_blobs` rows for the footprint test.
    /// `storage_path` is derived from the unique key, so two filesystem
    /// repos never share a path and two cloud repos never share one either
    /// (proving path is IGNORED for shared backends).
    async fn seed_footprint_repo(pool: &PgPool, backend: &str, blobs: &[(&str, i64)]) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("gc-fp-{}", &id.to_string()[..8]);
        sqlx::query(
            "INSERT INTO repositories \
                 (id, key, name, format, repo_type, storage_backend, storage_path) \
             VALUES ($1, $2, $2, 'docker'::repository_format, \
                     'local'::repository_type, $3, $4)",
        )
        .bind(id)
        .bind(&key)
        .bind(backend)
        .bind(format!("/data/{key}"))
        .execute(pool)
        .await
        .expect("insert repository");
        for (digest, size) in blobs {
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 VALUES ($1, $2, $3, 'oci-blobs/' || $2)",
            )
            .bind(id)
            .bind(digest)
            .bind(size)
            .execute(pool)
            .await
            .expect("insert oci blob");
        }
        id
    }

    /// #2626 regression + physical-bytes model + age filter, end to end
    /// against real Postgres (`--lib`, so the coverage/unit CI jobs run it):
    ///
    /// 1. The report must EXECUTE: `make_interval` only defines int4 named
    ///    parameters, so the un-cast int8 bind made every call fail with
    ///    "function make_interval(hours => bigint) does not exist".
    /// 2. Physical bytes follow [`BLOB_PROTECTED_BY_REFS_SQL`]'s ownership
    ///    model: a digest shared by two `filesystem` repos is TWO real
    ///    files (counted per `storage_path`), while a digest shared by two
    ///    repos on a shared backend is ONE object.
    /// 3. The age filter is genuinely exercised: backdating a blob past the
    ///    grace window must move the `aged_*` figures by exactly that blob.
    ///    A vacuous filter (always true or always false) fails either the
    ///    aged==0 assertion before the backdate or the aged==300 one after.
    ///
    /// The model assertions run against `fetch_blob_footprint_totals`
    /// scoped to the seeded digests — the SAME statement the unscoped
    /// production report executes — so every figure is EXACT (`==`), not a
    /// cluster-wide before/after delta. The previous delta form raced every
    /// concurrent suite that deletes `oci_blobs` rows (`cargo nextest` is
    /// process-per-test against one shared database) and was flaky in CI
    /// (#3129). The digests are locally generated UUIDs, so no concurrent
    /// test can add or remove matching rows. The unscoped report itself is
    /// still called and pinned by race-free ABSOLUTE lower bounds (our rows
    /// exist for the whole test, so cluster totals can never be below our
    /// contribution), which also proves the `None` scope arm filters
    /// nothing out. Per-repository rows are keyed by our own repo ids and
    /// asserted exactly, as before.
    #[tokio::test]
    async fn test_oci_blob_footprint_report_executes_dedups_and_ages() {
        use crate::api::handlers::test_db_helpers as tdh;

        // The backdated orphan blob below is old enough for a concurrent
        // blob-GC mark/sweep test to reap mid-assertion; serialize with
        // that cluster the same way the run_blob_gc tests do.
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let registry = Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let svc = StorageGcService::new(pool.clone(), registry);

        // Fixture: a digest shared by two filesystem repos (distinct
        // storage_path => two physical files), a digest unique to repo_a,
        // and a digest shared by two repos on a shared backend ('s3': one
        // physical object regardless of path).
        let shared_fs = format!("sha256:{}", Uuid::new_v4().simple());
        let only_a = format!("sha256:{}", Uuid::new_v4().simple());
        let shared_cloud = format!("sha256:{}", Uuid::new_v4().simple());
        let repo_a =
            seed_footprint_repo(&pool, "filesystem", &[(&shared_fs, 1_000), (&only_a, 300)]).await;
        let repo_b = seed_footprint_repo(&pool, "filesystem", &[(&shared_fs, 1_000)]).await;
        let repo_c = seed_footprint_repo(&pool, "s3", &[(&shared_cloud, 700)]).await;
        let repo_d = seed_footprint_repo(&pool, "s3", &[(&shared_cloud, 700)]).await;

        let digests = [shared_fs.clone(), only_a.clone(), shared_cloud.clone()];

        // Totals scoped to exactly the seeded digests: deterministic under
        // any concurrent suite, so every figure is exact.
        let t1 = svc
            .fetch_blob_footprint_totals(24, Some(&digests))
            .await
            .expect("scoped footprint totals must execute (#2626)");
        assert_eq!(t1.total_blob_rows, 5, "five rows seeded across four repos");
        assert_eq!(t1.distinct_digests, 3, "three content identities seeded");
        assert_eq!(
            t1.logical_bytes, 3_700,
            "1000+300+1000 fs + 700+700 cloud rows seeded"
        );
        // Filesystem copies count per storage_path (1000 + 1000 + 300) and
        // the cloud digest counts once (700). Global per-digest dedup would
        // report 2000 here; per-path-everywhere counting would report
        // 3700. Both MUST fail this.
        assert_eq!(
            t1.physical_bytes, 3_000,
            "fs digest per path + cloud digest once"
        );
        // Every seeded row is seconds old: nothing crosses the 24h grace
        // window yet. An always-true age filter reports 3000 here.
        assert_eq!(t1.aged_distinct_digests, 0);
        assert_eq!(t1.aged_physical_bytes, 0);

        // The production (unscoped) report must EXECUTE (#2626) and share
        // the same statement. Our rows exist for the whole test and no
        // other suite can delete them, so cluster totals at this snapshot
        // are at least our contribution — an absolute lower bound that
        // holds regardless of concurrent inserts/deletes elsewhere (no
        // before/after delta, which is what made this test flaky, #3129).
        // A `None` digest scope that wrongly filtered rows out would
        // report 0 here and fail.
        let r1 = svc
            .oci_blob_footprint_report(24)
            .await
            .expect("footprint report must execute after seeding (#2626)");
        assert_eq!(r1.grace_hours, 24);
        assert!(
            r1.total_blob_rows >= 5,
            "cluster row count can never be below our 5 live rows, got {}",
            r1.total_blob_rows
        );
        assert!(
            r1.distinct_digests >= 3,
            "cluster digest count can never be below our 3 live digests, got {}",
            r1.distinct_digests
        );
        // Snapshot-internal invariants (computed in one statement, so
        // consistent even mid-churn).
        assert!(r1.logical_bytes >= r1.physical_bytes);
        assert!(r1.aged_physical_bytes <= r1.physical_bytes);

        // Backdate the unique digest past the 24h grace window: the aged
        // figures must move by exactly that blob (all our other rows are
        // seconds old). A filter that ignores `first_seen` in either
        // direction fails these exact assertions.
        sqlx::query(
            "UPDATE oci_blobs SET created_at = NOW() - INTERVAL '48 hours' \
             WHERE repository_id = $1 AND digest = $2",
        )
        .bind(repo_a)
        .bind(&only_a)
        .execute(&pool)
        .await
        .expect("backdate blob");

        let t2 = svc
            .fetch_blob_footprint_totals(24, Some(&digests))
            .await
            .expect("scoped footprint totals must execute after backdating");
        assert_eq!(
            t2.aged_distinct_digests, 1,
            "exactly the backdated digest crossed the grace window"
        );
        assert_eq!(
            t2.aged_physical_bytes, 300,
            "backdated 300-byte blob crossed the grace window: {} -> {}",
            t1.aged_physical_bytes, t2.aged_physical_bytes
        );
        // The backdate must not disturb the non-aged figures.
        assert_eq!(t2.total_blob_rows, 5);
        assert_eq!(t2.logical_bytes, 3_700);
        assert_eq!(t2.physical_bytes, 3_000);

        // Per-repo rows are isolated to our repos and exact.
        let by_repo: std::collections::HashMap<Uuid, (i64, i64)> = r1
            .per_repository
            .iter()
            .map(|r| (r.repository_id, (r.blob_rows, r.logical_bytes)))
            .collect();
        assert_eq!(by_repo.get(&repo_a), Some(&(2, 1_300)));
        assert_eq!(by_repo.get(&repo_b), Some(&(1, 1_000)));
        assert_eq!(by_repo.get(&repo_c), Some(&(1, 700)));
        assert_eq!(by_repo.get(&repo_d), Some(&(1, 700)));

        // Cleanup (repositories cascade-deletes oci_blobs).
        for repo in [repo_a, repo_b, repo_c, repo_d] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repo)
                .execute(&pool)
                .await;
        }
    }

    /// Cleanup-journal sweep claims (Tier-2: no-op without DATABASE_URL).
    ///
    /// The claim (not the row DELETE) is what stops two replicas from both
    /// attempting the external storage delete for one key: while a claim is
    /// live the key is invisible to other sweepers, and a failed storage
    /// delete releases the claim with the error recorded for retry.
    #[tokio::test]
    async fn cleanup_key_sweep_claim_is_exclusive_and_releasable() {
        use crate::api::handlers::test_db_helpers as tdh;

        // Advisory (cross-process) lock: nextest runs each test in its own
        // process, so the in-process storage_gc_test_guard cannot stop the
        // OTHER cleanup-claim test from claiming this test's aged fixture
        // rows out from under it.
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let storage_key = format!("oci-uploads/claim-test/{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES ($1, $2, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours')",
        )
        .bind(fixture.repo_id)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert cleanup key");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        // First sweeper claims the key.
        let batch = service
            .claim_unreferenced_oci_upload_cleanup_keys(None)
            .await
            .expect("claim query ok");
        let mine = batch
            .into_iter()
            .find(|k| k.storage_key == storage_key)
            .expect("aged committed key must be claimable");
        let first_token = mine.claim_token.expect("claim must carry a token");

        // A concurrent sweeper must not see it while the claim is live.
        let contended = service
            .claim_unreferenced_oci_upload_cleanup_keys(None)
            .await
            .expect("claim query ok");
        assert!(
            contended.iter().all(|k| k.storage_key != storage_key),
            "a claimed cleanup key must not be handed to a second sweeper"
        );

        // A failed storage delete releases the claim with the error recorded;
        // the key becomes sweepable again under a fresh token.
        service
            .release_cleanup_key_claim(&mine, "storage boom")
            .await;
        let retried = service
            .claim_unreferenced_oci_upload_cleanup_keys(None)
            .await
            .expect("claim query ok");
        let mine_again = retried
            .into_iter()
            .find(|k| k.storage_key == storage_key)
            .expect("released key must be claimable again");
        assert_ne!(
            mine_again.claim_token,
            Some(first_token),
            "reclaim must mint a fresh token"
        );
        let last_error: Option<String> = sqlx::query_scalar(
            "SELECT last_error FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&storage_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("fetch last_error");
        assert_eq!(last_error.as_deref(), Some("storage boom"));

        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE storage_key = $1")
            .bind(&storage_key)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;
    }

    /// The repository-scoped live GC path must apply its scope while claiming,
    /// not only while dry-run selecting. Otherwise an admin collecting repo A
    /// could claim and delete repo B's cleanup-journal keys.
    #[tokio::test]
    async fn repository_scoped_cleanup_claims_do_not_cross_repositories() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(repo_a) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let Some(repo_b) = tdh::Fixture::setup("local", "docker").await else {
            repo_a.teardown().await;
            return;
        };

        let committed_a = format!("oci-uploads/scoped-committed-a/{}", Uuid::new_v4());
        let committed_b = format!("oci-uploads/scoped-committed-b/{}", Uuid::new_v4());
        let pending_a = format!("oci-uploads/scoped-pending-a/{}", Uuid::new_v4());
        let pending_b = format!("oci-uploads/scoped-pending-b/{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES \
                 ($1, $2, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours'), \
                 ($1, $3, NOW() - INTERVAL '48 hours', NULL), \
                 ($4, $5, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours'), \
                 ($4, $6, NOW() - INTERVAL '48 hours', NULL)",
        )
        .bind(repo_a.repo_id)
        .bind(&committed_a)
        .bind(&pending_a)
        .bind(repo_b.repo_id)
        .bind(&committed_b)
        .bind(&pending_b)
        .execute(&repo_a.pool)
        .await
        .expect("insert repository-scoped cleanup keys");

        let service =
            StorageGcService::new(repo_a.pool.clone(), repo_a.state.storage_registry.clone());
        let committed = service
            .claim_unreferenced_oci_upload_cleanup_keys(Some(repo_a.repo_id))
            .await
            .expect("claim scoped committed keys");
        let pending = service
            .claim_pending_oci_upload_cleanup_keys(Some(repo_a.repo_id))
            .await
            .expect("claim scoped pending keys");

        assert!(committed.iter().any(|key| key.storage_key == committed_a));
        assert!(committed.iter().all(|key| key.storage_key != committed_b));
        assert!(pending.iter().any(|key| key.storage_key == pending_a));
        assert!(pending.iter().all(|key| key.storage_key != pending_b));

        let other_claims: (Option<Uuid>, Option<Uuid>) = sqlx::query_as(
            "SELECT \
                 (SELECT claim_token FROM oci_upload_cleanup_keys WHERE storage_key = $1), \
                 (SELECT claim_token FROM oci_upload_cleanup_keys WHERE storage_key = $2)",
        )
        .bind(&committed_b)
        .bind(&pending_b)
        .fetch_one(&repo_a.pool)
        .await
        .expect("read other repository claim state");
        assert_eq!(
            other_claims,
            (None, None),
            "repo B keys must remain entirely unclaimed by repo A's live sweep"
        );

        let _ = sqlx::query(
            "DELETE FROM oci_upload_cleanup_keys \
             WHERE storage_key IN ($1, $2, $3, $4)",
        )
        .bind(&committed_a)
        .bind(&pending_a)
        .bind(&committed_b)
        .bind(&pending_b)
        .execute(&repo_a.pool)
        .await;
        repo_b.teardown().await;
        repo_a.teardown().await;
    }

    /// A batch's tail claim can lapse mid-sweep (slow object-store deletes);
    /// the pre-delete renewal keeps a still-owned key held for the full
    /// batch, and fences a sweeper whose lapsed claim was already re-claimed
    /// by another replica.
    #[tokio::test]
    async fn tail_claim_renewal_keeps_ownership_and_fences_reclaimed_sweeper() {
        use crate::api::handlers::test_db_helpers as tdh;

        // Advisory (cross-process) lock — see
        // cleanup_key_sweep_claim_is_exclusive_and_releasable.
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let storage_key = format!("oci-uploads/renew-test/{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES ($1, $2, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours')",
        )
        .bind(fixture.repo_id)
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("insert cleanup key");

        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());

        let claimed = service
            .claim_unreferenced_oci_upload_cleanup_keys(None)
            .await
            .expect("claim query ok");
        let mine = claimed
            .into_iter()
            .find(|k| k.storage_key == storage_key)
            .expect("aged committed key must be claimable");

        // A live owner renews: the deadline moves forward and the key stays
        // invisible to concurrent sweepers.
        assert!(
            service
                .tombstone_cleanup_key_for_delete(&mine, CleanupSweepKind::Unreferenced)
                .await,
            "the live owner must be able to renew its claim"
        );
        let contended = service
            .claim_unreferenced_oci_upload_cleanup_keys(None)
            .await
            .expect("claim query ok");
        assert!(
            contended.iter().all(|k| k.storage_key != storage_key),
            "a renewed claim must keep the key invisible to other sweepers"
        );

        // Tail-lapse scenario: the claim expires mid-batch and another
        // replica re-claims the key. The original sweeper's pre-delete
        // renewal must now fail, so it skips the destructive delete.
        sqlx::query(
            "UPDATE oci_upload_cleanup_keys SET claim_expires_at = NOW() - INTERVAL '1 minute' \
             WHERE storage_key = $1",
        )
        .bind(&storage_key)
        .execute(&fixture.pool)
        .await
        .expect("lapse claim");
        let reclaimed = service
            .claim_unreferenced_oci_upload_cleanup_keys(None)
            .await
            .expect("claim query ok");
        assert!(
            reclaimed.iter().any(|k| k.storage_key == storage_key),
            "a lapsed tail claim must be reclaimable by another sweeper"
        );
        assert!(
            !service
                .tombstone_cleanup_key_for_delete(&mine, CleanupSweepKind::Unreferenced)
                .await,
            "a superseded token must not renew (the delete is skipped)"
        );

        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE storage_key = $1")
            .bind(&storage_key)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #3085: blob liveness must be re-checked immediately before the
    // destructive storage delete, not only at claim time and at the guarded
    // row DELETE that runs *after* the bytes are already gone.
    // -----------------------------------------------------------------------

    /// The pre-delete hook is only a guard if its predicate actually names
    /// the liveness tables. Runs without a database, so the shape is pinned on
    /// every CI run even when the DB-backed sweeps below skip.
    #[test]
    fn cleanup_sweep_liveness_predicates_assert_blob_and_part_liveness() {
        for kind in [CleanupSweepKind::Unreferenced, CleanupSweepKind::Pending] {
            let sql = kind.liveness_predicate_sql();
            assert!(
                sql.contains("FROM oci_blobs b"),
                "{kind:?} pre-delete re-check must refuse a key a committed oci_blobs row                  references (#3085): {sql}"
            );
            assert!(
                sql.contains("FROM oci_upload_parts p"),
                "{kind:?} pre-delete re-check must refuse a key a live upload part                  references: {sql}"
            );
            assert!(
                sql.contains("FROM oci_upload_sessions s"),
                "{kind:?} pre-delete re-check must refuse a key a live upload session                  references: {sql}"
            );
        }
    }

    /// Each sweep's pre-delete re-check must match its own guarded row
    /// `DELETE`: the committed sweep reaps only marked-complete rows, the
    /// pending reaper only never-marked rows. Swapping them would make the
    /// hook reject every key and silently disable the sweep.
    #[test]
    fn cleanup_sweep_liveness_predicates_match_their_sweep_marker() {
        let unreferenced = CleanupSweepKind::Unreferenced.liveness_predicate_sql();
        let pending = CleanupSweepKind::Pending.liveness_predicate_sql();
        assert!(
            unreferenced.contains("storage_write_completed_at IS NOT NULL"),
            "committed sweep re-check must keep its marked-complete guard: {unreferenced}"
        );
        assert!(
            pending.contains("storage_write_completed_at IS NULL"),
            "pending reaper re-check must keep its never-marked guard: {pending}"
        );
        assert!(
            pending.contains("s.id = oci_upload_cleanup_keys.upload_session_id"),
            "pending reaper re-check must also protect a key whose owning session is still              live: {pending}"
        );
        assert_ne!(unreferenced, pending);
    }

    /// Storage backend that records every `delete` and, the first time it is
    /// asked to delete `trip_key`, performs the "concurrent push" that makes
    /// `revive_key` live (commits an `oci_blobs` row for it).
    ///
    /// This reproduces the real production shape deterministically: a claimed
    /// batch walks its storage deletes sequentially, so a push that lands
    /// while an earlier key in the batch is being deleted makes a later key in
    /// the same batch live before the sweep reaches it.
    struct MidBatchPushStorage {
        db: PgPool,
        revive_key: String,
        revive_repo: Uuid,
        revive_digest: String,
        deleted: std::sync::Mutex<Vec<String>>,
        pushed: std::sync::atomic::AtomicBool,
    }

    impl MidBatchPushStorage {
        fn deleted_keys(&self) -> Vec<String> {
            self.deleted.lock().expect("deleted lock").clone()
        }

        /// Did the simulated concurrent push actually commit its `oci_blobs`
        /// row? If it never fired, the sweep reached the revive key first and
        /// the test never entered the window it exists to cover — a false red
        /// rather than a regression, so the tests assert this explicitly.
        fn pushed(&self) -> bool {
            self.pushed.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl crate::storage::StorageBackend for MidBatchPushStorage {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(Bytes::new())
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            // Fire the concurrent push on the FIRST delete that is not the
            // revive key itself, rather than on one specific "head" key.
            //
            // The claim query orders its candidate CTE by `created_at`, but it
            // returns rows from `UPDATE ... RETURNING`, which carries NO row
            // order guarantee — the CTE's ORDER BY does not survive it. The
            // observed order therefore depends on the chosen plan, and it
            // flips once `oci_upload_cleanup_keys` holds rows from other
            // tests. Keying the push off a named head made this test pass in
            // isolation and fail in the full module run.
            let tripped = {
                let mut seen = self.deleted.lock().expect("deleted lock");
                seen.push(key.to_string());
                key != self.revive_key
                    && !self.pushed.swap(true, std::sync::atomic::Ordering::SeqCst)
            };
            if tripped {
                sqlx::query(
                    "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                     VALUES ($1, $2, 1, $3)",
                )
                .bind(self.revive_repo)
                .bind(&self.revive_digest)
                .bind(&self.revive_key)
                .execute(&self.db)
                .await
                .expect("concurrent push commits its oci_blobs row");
            }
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

    /// Seed three aged, committed, unreferenced cleanup keys ordered
    /// `trip` -> `revive` -> `control` by `created_at` (the sweep's claim
    /// order), wire a [`MidBatchPushStorage`] in front of them, and return the
    /// service plus the recorder.
    async fn setup_mid_batch_push_sweep(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        tag: &str,
    ) -> (StorageGcService, Arc<MidBatchPushStorage>, [String; 3]) {
        // The sweep must resolve through an interceptable backend:
        // `StorageRegistry::backend_for` hardcodes "filesystem" to the real FS.
        set_repo_backend(&fixture.pool, fixture.repo_id, "s3").await;

        let run = Uuid::new_v4().simple().to_string();
        let trip_key = format!("oci-uploads/{tag}-trip/{run}");
        let revive_digest = format!("sha256:{run}{}", "0".repeat(32));
        let revive_key = format!("oci-blobs/{revive_digest}");
        let control_key = format!("oci-uploads/{tag}-control/{run}");

        // `revive` ($3) is seeded NEWEST so that any order-preserving plan puts
        // it last, maximising the chance another key is deleted (and so fires
        // the push) before the sweep reaches it. The tests assert the push
        // actually fired rather than trusting this.
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES ($1, $2, NOW() - INTERVAL '72 hours', NOW() - INTERVAL '72 hours'), \
                    ($1, $3, NOW() - INTERVAL '70 hours', NOW() - INTERVAL '70 hours'), \
                    ($1, $4, NOW() - INTERVAL '71 hours', NOW() - INTERVAL '71 hours')",
        )
        .bind(fixture.repo_id)
        .bind(&trip_key)
        .bind(&revive_key)
        .bind(&control_key)
        .execute(&fixture.pool)
        .await
        .expect("seed cleanup keys");

        let storage = Arc::new(MidBatchPushStorage {
            db: fixture.pool.clone(),
            revive_key: revive_key.clone(),
            revive_repo: fixture.repo_id,
            revive_digest,
            deleted: std::sync::Mutex::new(Vec::new()),
            pushed: std::sync::atomic::AtomicBool::new(false),
        });
        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "s3".to_string(),
            storage.clone() as Arc<dyn crate::storage::StorageBackend>,
        );
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            "s3".to_string(),
        ));
        let service = StorageGcService::new(fixture.pool.clone(), registry);
        (service, storage, [trip_key, revive_key, control_key])
    }

    /// Collect what the sweep actually deleted, then drop everything the
    /// fixture seeded (including the "concurrent push" `oci_blobs` row, which
    /// outlives the journal rows) and tear the repository down.
    async fn finish_mid_batch_push_sweep(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        storage: &MidBatchPushStorage,
        keys: &[String; 3],
    ) -> Vec<String> {
        let deleted = storage.deleted_keys();
        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE storage_key = ANY($1)")
            .bind(&keys[..])
            .execute(&fixture.pool)
            .await;
        let _ = sqlx::query("DELETE FROM oci_blobs WHERE storage_key = $1")
            .bind(&keys[1])
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;
        deleted
    }

    /// #3085 regression: a digest that is re-pushed after the sweep claimed
    /// its journal row is LIVE. The sweep re-checks liveness when it claims
    /// the key and again at the guarded row `DELETE`, but the row `DELETE`
    /// runs *after* the storage object is already gone — so without a
    /// re-check in the pre-delete hook the live blob loses its bytes.
    ///
    /// The `control` key in the same batch is never revived and MUST still be
    /// swept, so the guard cannot pass by simply refusing to delete anything.
    #[tokio::test]
    async fn unreferenced_sweep_keeps_bytes_of_blob_that_went_live_after_claim() {
        use crate::api::handlers::test_db_helpers as tdh;

        // BOTH guards are required, and they are not interchangeable.
        //
        // `storage_gc_test_guard` is an in-process mutex; `blob_gc_serial_lock`
        // is a Postgres advisory lock. This test runs an UNSCOPED
        // (`repo_scope = None`) cleanup-key sweep, exactly like the sibling
        // `test_run_gc_*` tests, which take only the in-process mutex. Holding
        // just the advisory lock does not exclude them, so under the single-
        // process `cargo test --workspace --lib` job a sibling's cluster-wide
        // sweep reaps this test's fixtures first and `deleted` comes back
        // empty. (Under nextest the `db-serial` group already serializes the
        // module, which is why that run stayed green and hid this.)
        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let (service, storage, keys) = setup_mid_batch_push_sweep(&fixture, "gc3085u").await;
        let [trip_key, revive_key, control_key] = keys.clone();

        // Scope the sweep to this fixture's repository. The sweep is otherwise
        // cluster-wide, so rows other tests left in `oci_upload_cleanup_keys`
        // join the batch and change both its size and its walk order. The
        // pre-delete hook under test is per-key and identical either way.
        let mut result = empty_gc_result(false);
        service
            .cleanup_unreferenced_oci_upload_keys(Some(fixture.repo_id), false, &mut result)
            .await
            .expect("unreferenced cleanup-key sweep runs");

        let pushed = storage.pushed();
        let deleted = finish_mid_batch_push_sweep(&fixture, &storage, &keys).await;

        assert!(
            pushed,
            "precondition: the concurrent push must fire before the sweep reaches the revive \
             key, otherwise this test never enters the window it covers: {deleted:?}"
        );
        assert!(
            deleted.contains(&trip_key),
            "a still-unreferenced key must be swept (one of these drives the concurrent \
             push): {deleted:?}"
        );
        assert!(
            deleted.contains(&control_key),
            "positive control: a still-unreferenced key must still be swept, otherwise the \
             liveness guard could pass by never deleting anything: {deleted:?}"
        );
        assert!(
            !deleted.contains(&revive_key),
            "#3085: blob liveness must be re-checked immediately before the storage delete. \
             An oci_blobs row committed after the claim makes the blob live, so its bytes \
             must survive the sweep: {deleted:?}"
        );
    }

    /// Same window on the pending (NULL-marked) reaper, which shares the
    /// pre-delete hook.
    #[tokio::test]
    async fn pending_reaper_keeps_bytes_of_blob_that_went_live_after_claim() {
        use crate::api::handlers::test_db_helpers as tdh;

        // See the note on the unreferenced-sweep test above: the in-process
        // mutex is what excludes the sibling `test_run_gc_*` cluster-wide
        // sweeps under `cargo test --workspace --lib`. The advisory lock alone
        // does not.
        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let (service, storage, keys) = setup_mid_batch_push_sweep(&fixture, "gc3085p").await;
        let [trip_key, revive_key, control_key] = keys.clone();
        // The pending reaper only sees rows whose storage write was never
        // marked complete.
        sqlx::query(
            "UPDATE oci_upload_cleanup_keys SET storage_write_completed_at = NULL \
             WHERE storage_key = ANY($1)",
        )
        .bind(&keys[..])
        .execute(&fixture.pool)
        .await
        .expect("un-mark the seeded rows");

        // Repo-scoped for the same reason as the unreferenced-sweep test above.
        let mut result = empty_gc_result(false);
        service
            .reap_pending_oci_upload_cleanup_keys(Some(fixture.repo_id), false, &mut result)
            .await
            .expect("pending cleanup-key reaper runs");

        let pushed = storage.pushed();
        let deleted = finish_mid_batch_push_sweep(&fixture, &storage, &keys).await;

        assert!(
            pushed,
            "precondition: the concurrent push must fire before the reaper reaches the revive \
             key, otherwise this test never enters the window it covers: {deleted:?}"
        );
        assert!(
            deleted.contains(&trip_key),
            "a still-unreferenced pending key must be reaped (one of these drives the \
             concurrent push): {deleted:?}"
        );
        assert!(
            deleted.contains(&control_key),
            "positive control: a still-unreferenced pending key must still be reaped: {deleted:?}"
        );
        assert!(
            !deleted.contains(&revive_key),
            "#3085: the pending reaper shares the pre-delete hook and must also refuse to \
             delete the bytes of a blob that went live after the claim: {deleted:?}"
        );
    }

    // -----------------------------------------------------------------------
    // #3187: closing the pre-delete window #3158 only narrowed.
    //
    // The tests above cover the POST-CLAIM gap: a push landing after the batch
    // was claimed but before the sweep reached that key, which the #3158
    // per-key liveness re-check already refuses. They deliberately do NOT
    // cover the residual window, which is what these tests exist for: the gap
    // between the sweep's pre-delete hook returning `true` and its
    // `storage.delete()` completing. In #3158 the hook held no lock there, so
    // a push committing an `oci_blobs` row inside that gap still lost its
    // bytes and nothing could observe it.
    //
    // Proving a TOCTOU closure needs a seam at the exact instant of the race,
    // not a sequence of calls. Two seams are used:
    //
    //   * `PreDeleteWindowStorage` runs the real push-side protocol INSIDE the
    //     sweep's own `storage.delete()` await for the very key being deleted.
    //     That is, by construction, the post-hold/pre-delete window.
    //   * `cleanup_key_tombstone_blocks_while_a_push_holds_the_journal_row`
    //     drives the opposite order with two live connections and proves the
    //     sweep's phase 1 genuinely BLOCKS on the push's row lock — the
    //     mutual exclusion #3158's autocommit `UPDATE` did not have.
    // -----------------------------------------------------------------------

    /// What the simulated push did when it ran inside the sweep's storage
    /// delete. `None` means the seam never fired.
    type PushOutcome = std::sync::Mutex<Option<CleanupJournalClaim>>;

    /// Storage backend that, while deleting `target_key`, runs the **real**
    /// push-side commit protocol
    /// ([`claim_cleanup_journal_row_for_blob_commit`]) on its own connection
    /// and, if that protocol permits it, commits the `oci_blobs` row exactly
    /// as a real push would.
    ///
    /// The push therefore executes strictly after the sweep's phase-1 hook
    /// returned `true` and strictly before the object is gone — the window
    /// #3158 left open. Committing the `oci_blobs` row for real (rather than
    /// just recording a verdict) is what makes the test revert-sensitive: with
    /// the tombstone removed from phase 1, the guard returns `Cleared`, the
    /// row lands, and the invariant assertion below fails on live bytes being
    /// deleted.
    struct PreDeleteWindowStorage {
        db: PgPool,
        target_key: String,
        target_journal_id: i64,
        target_repo: Uuid,
        target_digest: String,
        deleted: std::sync::Mutex<Vec<String>>,
        outcome: PushOutcome,
    }

    impl PreDeleteWindowStorage {
        fn deleted_keys(&self) -> Vec<String> {
            self.deleted.lock().expect("deleted lock").clone()
        }
        fn outcome(&self) -> Option<CleanupJournalClaim> {
            *self.outcome.lock().expect("outcome lock")
        }
    }

    #[async_trait]
    impl crate::storage::StorageBackend for PreDeleteWindowStorage {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            Ok(Bytes::new())
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            let fire = {
                let mut seen = self.deleted.lock().expect("deleted lock");
                seen.push(key.to_string());
                key == self.target_key
            };
            if fire {
                // The push runs on its own connection, as it does in
                // production: this is a different request, not the sweep.
                let mut tx = self.db.begin().await.expect("push begins its transaction");
                let claim = claim_cleanup_journal_row_for_blob_commit(
                    &mut tx,
                    self.target_journal_id,
                    self.target_repo,
                    &self.target_key,
                )
                .await
                .expect("push runs the cleanup-journal guard");
                match claim {
                    CleanupJournalClaim::Cleared => {
                        // The protocol said it was safe to publish the blob.
                        sqlx::query(
                            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, \
                             storage_key) VALUES ($1, $2, 1, $3) \
                             ON CONFLICT (repository_id, digest) DO NOTHING",
                        )
                        .bind(self.target_repo)
                        .bind(&self.target_digest)
                        .bind(&self.target_key)
                        .execute(&mut *tx)
                        .await
                        .expect("push commits its oci_blobs row");
                        tx.commit().await.expect("push commits");
                    }
                    CleanupJournalClaim::Doomed => {
                        // The protocol refused. A real push returns a
                        // retryable 503 here and publishes nothing.
                        tx.rollback().await.expect("push rolls back");
                    }
                }
                *self.outcome.lock().expect("outcome lock") = Some(claim);
            }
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

    /// Seed one aged, unreferenced blob-key journal row plus a control key,
    /// and wire a [`PreDeleteWindowStorage`] that races the blob key.
    async fn setup_pre_delete_window_sweep(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        tag: &str,
        marked_complete: bool,
    ) -> (StorageGcService, Arc<PreDeleteWindowStorage>, [String; 2]) {
        set_repo_backend(&fixture.pool, fixture.repo_id, "s3").await;

        let run = Uuid::new_v4().simple().to_string();
        let digest = format!("sha256:{run}{}", "0".repeat(32));
        let blob_key = format!("oci-blobs/{digest}");
        let control_key = format!("oci-uploads/{tag}-control/{run}");
        let marker = if marked_complete {
            "NOW() - INTERVAL '72 hours'"
        } else {
            "NULL"
        };

        let journal_id: i64 = sqlx::query(sqlx::AssertSqlSafe(&*format!(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES ($1, $2, NOW() - INTERVAL '72 hours', {marker}) RETURNING id"
        )))
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("seed blob cleanup key")
        .try_get("id")
        .expect("journal id");

        sqlx::query(sqlx::AssertSqlSafe(&*format!(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES ($1, $2, NOW() - INTERVAL '71 hours', {marker})"
        )))
        .bind(fixture.repo_id)
        .bind(&control_key)
        .execute(&fixture.pool)
        .await
        .expect("seed control cleanup key");

        let storage = Arc::new(PreDeleteWindowStorage {
            db: fixture.pool.clone(),
            target_key: blob_key.clone(),
            target_journal_id: journal_id,
            target_repo: fixture.repo_id,
            target_digest: digest,
            deleted: std::sync::Mutex::new(Vec::new()),
            outcome: std::sync::Mutex::new(None),
        });
        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "s3".to_string(),
            storage.clone() as Arc<dyn crate::storage::StorageBackend>,
        );
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            "s3".to_string(),
        ));
        let service = StorageGcService::new(fixture.pool.clone(), registry);
        (service, storage, [blob_key, control_key])
    }

    /// Is there a live `oci_blobs` row for this storage key?
    async fn blob_row_exists(pool: &PgPool, storage_key: &str) -> bool {
        sqlx::query("SELECT 1 AS present FROM oci_blobs WHERE storage_key = $1")
            .bind(storage_key)
            .fetch_optional(pool)
            .await
            .expect("query oci_blobs")
            .is_some()
    }

    async fn cleanup_pre_delete_window(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        keys: &[String; 2],
    ) {
        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE storage_key = ANY($1)")
            .bind(&keys[..])
            .execute(&fixture.pool)
            .await;
        let _ = sqlx::query("DELETE FROM oci_blobs WHERE storage_key = $1")
            .bind(&keys[0])
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;
    }

    /// #3187, the window itself: a push that commits **inside** the sweep's
    /// `storage.delete()` await for the very key being deleted.
    ///
    /// This is the interleaving #3158 explicitly could not cover. The sweep's
    /// phase-1 hook has already returned `true`, so under #3158 nothing at all
    /// stood between the push and a live `oci_blobs` row pointing at bytes the
    /// next instruction destroys.
    ///
    /// The invariant asserted is the one that actually matters, and it is
    /// symmetric: the registry must never end up with BOTH the object deleted
    /// AND a row referencing it. Either outcome alone is fine — a refused push
    /// is a retry, a survived blob is a skipped sweep.
    #[tokio::test]
    async fn unreferenced_sweep_refuses_a_push_landing_in_the_pre_delete_window() {
        use crate::api::handlers::test_db_helpers as tdh;

        // Both guards, for the reasons documented on the #3085 tests above:
        // the in-process mutex excludes the sibling cluster-wide sweeps, the
        // advisory lock excludes other processes under nextest.
        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let (service, storage, keys) =
            setup_pre_delete_window_sweep(&fixture, "gc3187u", true).await;
        let [blob_key, control_key] = keys.clone();

        let mut result = empty_gc_result(false);
        service
            .cleanup_unreferenced_oci_upload_keys(Some(fixture.repo_id), false, &mut result)
            .await
            .expect("unreferenced cleanup-key sweep runs");

        let outcome = storage.outcome();
        let deleted = storage.deleted_keys();
        let row_live = blob_row_exists(&fixture.pool, &blob_key).await;
        cleanup_pre_delete_window(&fixture, &keys).await;

        // Precondition first: if the seam never fired, the test entered no
        // window at all and every assertion below would pass vacuously.
        assert!(
            outcome.is_some(),
            "precondition: the simulated push must run inside the sweep's storage delete for \
             this key, otherwise this test proves nothing. deleted={deleted:?}"
        );
        // THE claim. Not "the push was refused" — that is one way to satisfy
        // it. The registry must simply never end up with the object deleted
        // AND a row still pointing at it.
        assert!(
            !(deleted.contains(&blob_key) && row_live),
            "#3187 data loss: the sweep deleted {blob_key} AND an oci_blobs row references it. \
             A push landing in the post-hold, pre-storage-delete window must never produce \
             both. outcome={outcome:?} deleted={deleted:?}"
        );
        // And the mechanism that delivered it, so a future change that
        // satisfies the invariant by accident is still visible here.
        assert_eq!(
            outcome,
            Some(CleanupJournalClaim::Doomed),
            "the two-phase tombstone must be what refused the push. `Cleared` means the push \
             was allowed to publish a blob whose bytes are being destroyed. deleted={deleted:?}"
        );
        assert!(
            !row_live,
            "a push the protocol refused must not leave an oci_blobs row behind"
        );
        assert!(
            deleted.contains(&control_key),
            "positive control: a genuinely unreferenced key must still be swept, otherwise \
             the guard could pass by never deleting anything: {deleted:?}"
        );
    }

    /// Same window on the pending (NULL-marked) reaper, which shares phase 1.
    #[tokio::test]
    async fn pending_reaper_refuses_a_push_landing_in_the_pre_delete_window() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let (service, storage, keys) =
            setup_pre_delete_window_sweep(&fixture, "gc3187p", false).await;
        let [blob_key, control_key] = keys.clone();

        let mut result = empty_gc_result(false);
        service
            .reap_pending_oci_upload_cleanup_keys(Some(fixture.repo_id), false, &mut result)
            .await
            .expect("pending cleanup-key reaper runs");

        let outcome = storage.outcome();
        let deleted = storage.deleted_keys();
        let row_live = blob_row_exists(&fixture.pool, &blob_key).await;
        cleanup_pre_delete_window(&fixture, &keys).await;

        assert!(
            outcome.is_some(),
            "precondition: the simulated push must run inside the reaper's storage delete for \
             this key. deleted={deleted:?}"
        );
        assert!(
            !(deleted.contains(&blob_key) && row_live),
            "#3187 data loss via the pending reaper: {blob_key} deleted AND referenced. \
             outcome={outcome:?} deleted={deleted:?}"
        );
        assert_eq!(
            outcome,
            Some(CleanupJournalClaim::Doomed),
            "the pending reaper shares phase 1, so a push landing inside its storage delete \
             must be refused the same way. deleted={deleted:?}"
        );
        assert!(
            deleted.contains(&control_key),
            "positive control: a genuinely unreferenced pending key must still be reaped: \
             {deleted:?}"
        );
    }

    /// #3187, the other order: the **push** reaches the journal row first.
    ///
    /// This is the half a sequential test cannot fake, and the half #3158's
    /// autocommit `UPDATE` did not have. Two live connections: the push holds
    /// `SELECT ... FOR UPDATE` on the journal row inside an open transaction,
    /// and the sweep's phase-1 tombstone `UPDATE` must **block** on it rather
    /// than sail past and go on to delete the object.
    ///
    /// The blocking assertion is one-sided in the safe direction: Postgres
    /// cannot grant two conflicting row locks, so this cannot pass by timing
    /// luck. It can only fail if phase 1 stopped taking the row lock at all.
    #[tokio::test]
    async fn cleanup_key_tombstone_blocks_while_a_push_holds_the_journal_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::time::Duration;

        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let run = Uuid::new_v4().simple().to_string();
        let digest = format!("sha256:{run}{}", "0".repeat(32));
        let blob_key = format!("oci-blobs/{digest}");
        let claim_token = Uuid::new_v4();
        let journal_id: i64 = sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at, \
                  claim_token, claim_expires_at) \
             VALUES ($1, $2, NOW() - INTERVAL '72 hours', NOW() - INTERVAL '72 hours', \
                     $3, NOW() + INTERVAL '15 minutes') RETURNING id",
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .bind(claim_token)
        .fetch_one(&fixture.pool)
        .await
        .expect("seed claimed blob cleanup key")
        .try_get("id")
        .expect("journal id");

        let cleanup_key = OciUploadCleanupKey {
            id: journal_id,
            location: StorageLocation {
                backend: "s3".to_string(),
                path: String::new(),
            },
            storage_key: blob_key.clone(),
            claim_token: Some(claim_token),
        };
        let service = StorageGcService::new(
            fixture.pool.clone(),
            Arc::new(crate::storage::StorageRegistry::new(
                std::collections::HashMap::new(),
                "s3".to_string(),
            )),
        );

        // The push gets there first and holds the row lock in an open
        // transaction, exactly as it does around its `oci_blobs` INSERT.
        let mut push_tx = fixture.pool.begin().await.expect("push begins");
        let claim = claim_cleanup_journal_row_for_blob_commit(
            &mut push_tx,
            journal_id,
            fixture.repo_id,
            &blob_key,
        )
        .await
        .expect("push runs the cleanup-journal guard");
        assert_eq!(
            claim,
            CleanupJournalClaim::Cleared,
            "no sweep has tombstoned this key yet, so the push must be allowed to proceed"
        );

        // Phase 1 must not be able to make progress while that transaction is
        // open. `timeout` returning Err is the proof: the future is parked on
        // the row lock.
        let tombstone =
            service.tombstone_cleanup_key_for_delete(&cleanup_key, CleanupSweepKind::Unreferenced);
        tokio::pin!(tombstone);
        let blocked = tokio::time::timeout(Duration::from_millis(750), &mut tombstone).await;
        assert!(
            blocked.is_err(),
            "#3187: the sweep's phase-1 tombstone must BLOCK on the journal row lock a \
             committing push holds. It completed instead, which means the push and the \
             sweep no longer serialize and the sweep would go on to delete live bytes."
        );

        // Release: the push commits its journal-row delete (in production, in
        // the same transaction as the `oci_blobs` INSERT).
        push_tx.commit().await.expect("push commits");

        let held = tombstone.await;
        assert!(
            !held,
            "once the push committed, the journal row is gone, so phase 1 must match zero \
             rows and report `false` — the caller then skips the storage delete and the \
             pushed bytes survive"
        );

        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE id = $1")
            .bind(journal_id)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;
    }

    /// A tombstone left by a sweep that crashed must not doom the digest
    /// forever: it lapses with the claim lease, and a later push proceeds.
    #[tokio::test]
    async fn expired_cleanup_key_tombstone_does_not_block_a_push() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let run = Uuid::new_v4().simple().to_string();
        let blob_key = format!("oci-blobs/sha256:{run}{}", "0".repeat(32));
        let journal_id: i64 = sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, storage_write_completed_at, \
                  claim_token, claim_expires_at, pending_delete_at) \
             VALUES ($1, $2, NOW(), $3, NOW() - INTERVAL '1 hour', NOW() - INTERVAL '1 hour') \
             RETURNING id",
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .bind(Uuid::new_v4())
        .fetch_one(&fixture.pool)
        .await
        .expect("seed stranded tombstone")
        .try_get("id")
        .expect("journal id");

        let mut tx = fixture.pool.begin().await.expect("push begins");
        let claim = claim_cleanup_journal_row_for_blob_commit(
            &mut tx,
            journal_id,
            fixture.repo_id,
            &blob_key,
        )
        .await
        .expect("push runs the cleanup-journal guard");
        tx.commit().await.expect("push commits");

        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE id = $1")
            .bind(journal_id)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;

        assert_eq!(
            claim,
            CleanupJournalClaim::Cleared,
            "a tombstone whose claim lease has lapsed belongs to a crashed sweep and must \
             not block the push — otherwise one crash strands that digest permanently"
        );
    }

    /// A push whose journal row a sweep already reaped must NOT be allowed to
    /// publish an `oci_blobs` row: the reap only happens after the object was
    /// deleted, so those bytes are gone.
    #[tokio::test]
    async fn push_whose_journal_row_was_reaped_is_refused() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let run = Uuid::new_v4().simple().to_string();
        let blob_key = format!("oci-blobs/sha256:{run}{}", "0".repeat(32));
        let journal_id: i64 = sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key) \
             VALUES ($1, $2) RETURNING id",
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("seed journal row")
        .try_get("id")
        .expect("journal id");

        // The sweep completes: object deleted, row reaped.
        sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE id = $1")
            .bind(journal_id)
            .execute(&fixture.pool)
            .await
            .expect("sweep reaps the row");

        let mut tx = fixture.pool.begin().await.expect("push begins");
        let claim = claim_cleanup_journal_row_for_blob_commit(
            &mut tx,
            journal_id,
            fixture.repo_id,
            &blob_key,
        )
        .await
        .expect("push runs the cleanup-journal guard");
        tx.rollback().await.expect("push rolls back");
        fixture.teardown().await;

        assert_eq!(
            claim,
            CleanupJournalClaim::Doomed,
            "the journal row this push registered is gone and no oci_blobs row references \
             the key, so a sweep reaped it after deleting the object. Treating a missing \
             row as `Cleared` would publish a blob whose bytes no longer exist."
        );
    }

    /// The counterpart to the test above: a journal row that vanished because
    /// its **repository** was deleted (`ON DELETE CASCADE`) was not reaped by a
    /// sweep, and must not be reported as one.
    ///
    /// Absence of the row is not by itself evidence of GC. Conflating the two
    /// makes an unrelated failure — a push racing a repository deletion, whose
    /// `oci_blobs` INSERT is about to fail on its foreign key — surface as a
    /// misleading "storage was being reclaimed concurrently; retry" that no
    /// retry can fix.
    #[tokio::test]
    async fn push_whose_repository_was_deleted_is_not_blamed_on_gc() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let run = Uuid::new_v4().simple().to_string();
        let blob_key = format!("oci-blobs/sha256:{run}{}", "0".repeat(32));
        let journal_id: i64 = sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key) \
             VALUES ($1, $2) RETURNING id",
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("seed journal row")
        .try_get("id")
        .expect("journal id");
        let repo_id = fixture.repo_id;

        // The repository goes away mid-push; the journal row cascades with it.
        // `teardown` deletes the repository, so run it before the guard.
        fixture.teardown().await;

        let mut tx = fixture.pool.begin().await.expect("push begins");
        let claim =
            claim_cleanup_journal_row_for_blob_commit(&mut tx, journal_id, repo_id, &blob_key)
                .await
                .expect("push runs the cleanup-journal guard");
        tx.rollback().await.expect("push rolls back");

        assert_eq!(
            claim,
            CleanupJournalClaim::Cleared,
            "the repository is gone, so no sweep reaped this row and there are no bytes to \
             protect. The caller's oci_blobs INSERT will fail on its foreign key and report \
             that accurately, instead of this guard inventing a concurrent-GC diagnosis."
        );
    }

    /// The acceptance criterion the issue calls out separately: a reap that
    /// matches zero rows must be REPORTED, not banked as a success.
    ///
    /// Before #3187 the sweeps incremented `cleanup_rows_removed` and
    /// `storage_keys_deleted` unconditionally, so the exact interleaving where
    /// a push won left no journal row and no error — the data loss was
    /// invisible. Here the seam removes the journal row during the storage
    /// delete, reproducing what the old unguarded
    /// `clear_oci_upload_cleanup_key_best_effort` did.
    #[tokio::test]
    async fn sweep_reports_a_zero_row_reap_instead_of_counting_it_as_a_success() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _sweep_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        /// Deletes the journal row out from under the sweep, mid storage
        /// delete — the old push behaviour this fix removed.
        struct RowStealingStorage {
            db: PgPool,
            journal_id: i64,
        }

        #[async_trait]
        impl crate::storage::StorageBackend for RowStealingStorage {
            async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
                Ok(())
            }
            async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
                Ok(Bytes::new())
            }
            async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
                Ok(true)
            }
            async fn delete(&self, _key: &str) -> crate::error::Result<()> {
                sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE id = $1")
                    .bind(self.journal_id)
                    .execute(&self.db)
                    .await
                    .expect("steal the journal row");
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

        set_repo_backend(&fixture.pool, fixture.repo_id, "s3").await;
        let run = Uuid::new_v4().simple().to_string();
        let blob_key = format!("oci-blobs/sha256:{run}{}", "0".repeat(32));
        let journal_id: i64 = sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys \
                 (repository_id, storage_key, created_at, storage_write_completed_at) \
             VALUES ($1, $2, NOW() - INTERVAL '72 hours', NOW() - INTERVAL '72 hours') \
             RETURNING id",
        )
        .bind(fixture.repo_id)
        .bind(&blob_key)
        .fetch_one(&fixture.pool)
        .await
        .expect("seed journal row")
        .try_get("id")
        .expect("journal id");

        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "s3".to_string(),
            Arc::new(RowStealingStorage {
                db: fixture.pool.clone(),
                journal_id,
            }) as Arc<dyn crate::storage::StorageBackend>,
        );
        let service = StorageGcService::new(
            fixture.pool.clone(),
            Arc::new(crate::storage::StorageRegistry::new(
                backends,
                "s3".to_string(),
            )),
        );

        let mut result = empty_gc_result(false);
        service
            .cleanup_unreferenced_oci_upload_keys(Some(fixture.repo_id), false, &mut result)
            .await
            .expect("unreferenced cleanup-key sweep runs");

        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE storage_key = $1")
            .bind(&blob_key)
            .execute(&fixture.pool)
            .await;
        fixture.teardown().await;

        assert_eq!(
            result.storage_keys_deleted, 0,
            "#3187: a reap that matched zero rows must not be counted as a swept key — \
             counting it unconditionally is exactly what made a lost race invisible"
        );
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("reap OCI upload cleanup-key row")),
            "#3187: a zero-row reap must be reported as an error so the operator can see \
             the object was deleted but its journal row was not: {:?}",
            result.errors
        );
    }

    /// The sibling-row guard's freshness window is the abandoned-upload TTL
    /// the sweeps age rows by; a drift would let one block the other forever
    /// or not at all (#3851).
    #[test]
    fn sibling_liveness_window_matches_the_abandoned_upload_ttl() {
        assert!(
            CLEANUP_KEY_SHARED_LIVENESS_SQL.contains(ABANDONED_OCI_UPLOAD_TTL_SQL),
            "sibling guard must age rows by {ABANDONED_OCI_UPLOAD_TTL_SQL}"
        );
    }

    /// #3851: journal rows are per (repository, key). Where repositories share
    /// one object namespace, an abandoned row in repository A and a live push's
    /// fresh row in repository B name the same object, so A's sweep must not
    /// tombstone (and then delete) it while B's row is fresh — and may once B's
    /// row is gone.
    #[tokio::test]
    async fn cleanup_tombstone_refuses_while_another_repository_has_a_fresh_row() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _storage_guard = storage_gc_test_guard().await;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(repo_a) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let Some(repo_b) = tdh::Fixture::setup("local", "docker").await else {
            repo_a.teardown().await;
            return;
        };

        let key = format!("oci-blobs/sha256:{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key, created_at) \
             VALUES ($1, $3, NOW() - INTERVAL '48 hours'), ($2, $3, NOW())",
        )
        .bind(repo_a.repo_id)
        .bind(repo_b.repo_id)
        .bind(&key)
        .execute(&repo_a.pool)
        .await
        .expect("one key journaled by two repositories");

        let service =
            StorageGcService::new(repo_a.pool.clone(), repo_a.state.storage_registry.clone());
        let abandoned = service
            .claim_pending_oci_upload_cleanup_keys(Some(repo_a.repo_id))
            .await
            .expect("claim")
            .into_iter()
            .find(|k| k.storage_key == key)
            .expect("repository A's aged row is claimable");

        let recorder = crate::services::metrics_service::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let _local = metrics::set_default_local_recorder(&recorder);
        service.publish_journal_backlog().await;
        let protected_rows = gc_sample(&handle.render(), UPLOAD_ROWS);

        assert!(
            !service
                .tombstone_cleanup_key_for_delete(&abandoned, CleanupSweepKind::Pending)
                .await,
            "a live push in another repository holds a fresh row for this object"
        );

        // Repository B's push finishes (its row is cleared at commit): the
        // abandoned row is reclaimable again.
        sqlx::query(
            "DELETE FROM oci_upload_cleanup_keys WHERE repository_id = $1 AND storage_key = $2",
        )
        .bind(repo_b.repo_id)
        .bind(&key)
        .execute(&repo_a.pool)
        .await
        .expect("clear B's row");
        // A claim alone does not hide work, but a fresh sibling does.
        service.publish_journal_backlog().await;
        assert_eq!(
            gc_sample(&handle.render(), UPLOAD_ROWS),
            protected_rows + 1.0
        );
        assert!(
            service
                .tombstone_cleanup_key_for_delete(&abandoned, CleanupSweepKind::Pending)
                .await,
            "with no live sibling the sweep may tombstone its abandoned row"
        );

        let _ = sqlx::query("DELETE FROM oci_upload_cleanup_keys WHERE storage_key = $1")
            .bind(&key)
            .execute(&repo_a.pool)
            .await;
        repo_b.teardown().await;
        repo_a.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #2524: keyset-paged GC candidate selection
    // #2072: trash retention (GC_TRASH_RETENTION_DAYS + artifacts.deleted_at)
    // -----------------------------------------------------------------------

    /// #2072: retention 0 (the default) must leave the orphan predicate
    /// byte-for-byte as it was, so an upgrade reclaims exactly what it did.
    #[tokio::test]
    async fn trash_retention_zero_leaves_orphan_predicate_unchanged_2072() {
        assert_eq!(trash_retention_clause(0), "");
        assert_eq!(orphan_predicate_sql(0), ORPHAN_PREDICATE_SQL);
        assert_eq!(make_service("filesystem").trash_retention_days, 0);
    }

    #[test]
    fn trash_retention_clause_treats_unknown_deletion_time_as_expired_2072() {
        let clause = trash_retention_clause(30);
        assert!(clause.contains("make_interval(days => 30)"), "{clause}");
        assert!(
            clause.contains("a.deleted_at IS NULL OR"),
            "rows trashed before migration 261 must stay reclaimable: {clause}"
        );
        assert!(orphan_predicate_sql(30).starts_with(ORPHAN_PREDICATE_SQL));
    }

    #[tokio::test]
    async fn trash_retention_days_are_clamped_2072() {
        assert_eq!(clamp_trash_retention_days(0), 0);
        assert_eq!(clamp_trash_retention_days(60), 60);
        assert_eq!(
            clamp_trash_retention_days(u32::MAX),
            MAX_TRASH_RETENTION_DAYS
        );
        assert!(trash_retention_clause(u32::MAX).contains("days => 3650)"));
        let service = make_service("filesystem").with_trash_retention_days(u32::MAX);
        assert_eq!(service.trash_retention_days, MAX_TRASH_RETENTION_DAYS);
    }

    #[test]
    fn next_page_cursor_continues_only_after_a_full_decodable_page_2524() {
        let decode = |v: &i32| (*v >= 0).then_some(*v);
        assert_eq!(next_page_cursor::<i32, i32>(&[], 2, decode), None);
        assert_eq!(
            next_page_cursor(&[1], 2, decode),
            None,
            "short page is last"
        );
        assert_eq!(next_page_cursor(&[1, 2], 2, decode), Some(2));
        assert_eq!(
            next_page_cursor(&[1, -1], 2, decode),
            None,
            "an undecodable last row must stop paging, not restart it"
        );
    }

    #[test]
    fn continue_paging_reports_an_undecodable_full_page_2524() {
        let decode = |v: &i32| (*v >= 0).then_some(*v);
        let mut result = empty_gc_result(false);
        assert_eq!(continue_paging(&[1], 2, decode, &mut result), None);
        assert_eq!(continue_paging(&[1, 2], 2, decode, &mut result), Some(2));
        assert!(result.errors.is_empty(), "normal paging records nothing");
        assert_eq!(continue_paging(&[1, -1], 2, decode, &mut result), None);
        assert_eq!(result.errors.len(), 1);
        assert!(result.errors[0].contains("decode page cursor"));
    }

    #[test]
    fn record_page_error_propagates_first_page_and_keeps_later_work_2524() {
        let mut result = empty_gc_result(false);
        let err = record_page_error(
            &mut result,
            true,
            "select orphan keys",
            AppError::Database("boom".into()),
        );
        assert!(err.is_err(), "a failed first page is a failed pass");
        assert!(result.errors.is_empty());

        record_gc_success(&mut result, 10, 1);
        record_page_error(
            &mut result,
            false,
            "select orphan keys",
            AppError::Database("boom".into()),
        )
        .expect("a later page failing must not discard committed work");
        assert_eq!(result.storage_keys_deleted, 1);
        assert_eq!(result.errors.len(), 1);
        assert!(result.errors[0].contains("select orphan keys"));
    }

    #[tokio::test]
    async fn blob_candidate_pages_are_keyset_ordered_and_limited_2524() {
        let sql = blob_candidate_page_sql("ob.created_at < NOW()");
        assert!(
            sql.contains("(ob.repository_id, ob.digest) > ($2, $3)"),
            "{sql}"
        );
        assert!(
            sql.contains("ORDER BY ob.repository_id, ob.digest"),
            "{sql}"
        );
        assert!(sql.contains("LIMIT $4"), "{sql}");
        assert!(sql.contains(BLOB_PROTECTED_BY_REFS_SQL));
        assert_eq!(BlobGcPhase::Mark.select_label(), "select orphan blobs");
        let sweep = BlobGcPhase::Sweep { grace_secs: 0 };
        assert_eq!(sweep.select_label(), "select pending-delete blobs");
        assert_ne!(BlobGcPhase::Mark.dry_run_message(), sweep.dry_run_message());
        assert_eq!(
            make_service("filesystem").candidate_page_size,
            GC_CANDIDATE_PAGE_SIZE
        );
    }

    /// Seed a soft-deleted `artifacts` row (and, when `with_object`, its
    /// stored object) in the fixture repository. `deleted_days_ago` backdates
    /// `deleted_at`; `None` leaves it NULL, as for rows trashed before
    /// migration 261.
    async fn seed_trashed_row(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        path: &str,
        storage_key: &str,
        deleted_days_ago: Option<i32>,
        with_object: bool,
    ) {
        use crate::api::handlers::test_db_helpers as tdh;
        if with_object {
            let storage = fixture
                .state
                .storage_for_repo(
                    &tdh::make_repo_info(
                        fixture.repo_id,
                        &fixture.repo_key,
                        &fixture.storage_dir,
                        "local",
                        None,
                    )
                    .storage_location(),
                )
                .expect("resolve storage");
            storage
                .put(storage_key, Bytes::from_static(b"payload"))
                .await
                .expect("seed object");
        }
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by, is_deleted, deleted_at) \
             VALUES ($1, $2, 'trashed', '1.0', 7, 'cafe', 'application/octet-stream', $3, $4, true, \
                     NOW() - make_interval(days => $5))",
        )
        .bind(fixture.repo_id)
        .bind(path)
        .bind(storage_key)
        .bind(fixture.user_id)
        .bind(deleted_days_ago.unwrap_or(0))
        .execute(&fixture.pool)
        .await
        .expect("insert trashed row");
        if deleted_days_ago.is_none() {
            // Only `deleted_at` changes, so the stamp trigger does not fire.
            sqlx::query(
                "UPDATE artifacts SET deleted_at = NULL WHERE repository_id = $1 AND path = $2",
            )
            .bind(fixture.repo_id)
            .bind(path)
            .execute(&fixture.pool)
            .await
            .expect("clear deleted_at");
        }
    }

    async fn fixture_object_exists(
        fixture: &crate::api::handlers::test_db_helpers::Fixture,
        storage_key: &str,
    ) -> bool {
        use crate::api::handlers::test_db_helpers as tdh;
        fixture
            .state
            .storage_for_repo(
                &tdh::make_repo_info(
                    fixture.repo_id,
                    &fixture.repo_key,
                    &fixture.storage_dir,
                    "local",
                    None,
                )
                .storage_location(),
            )
            .expect("resolve storage")
            .exists(storage_key)
            .await
            .expect("probe object")
    }

    async fn surviving_rows(pool: &PgPool, repo_id: Uuid) -> Vec<String> {
        sqlx::query_scalar("SELECT path FROM artifacts WHERE repository_id = $1 ORDER BY path")
            .bind(repo_id)
            .fetch_all(pool)
            .await
            .expect("list surviving rows")
    }

    /// #2524 regression: candidate selection is keyset-paged and the sweep
    /// walks every page. Seeds more orphan keys than one page holds (page
    /// size shrunk to 2, five keys) and requires that a single pass reports
    /// and then reclaims all of them, while no page exceeds the page size.
    #[tokio::test]
    async fn paged_orphan_scan_reclaims_more_candidates_than_one_page_2524() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let uid = Uuid::new_v4().simple().to_string();
        let keys: Vec<String> = (0..5).map(|i| format!("generic/paged-{uid}-{i}")).collect();
        for key in &keys {
            seed_trashed_row(&fixture, key, key, Some(0), true).await;
        }
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone())
                .with_candidate_page_size(2);

        let first = service
            .select_orphans_page(Some(fixture.repo_id), &OrphanKeyCursor::default())
            .await
            .expect("first page");
        let dry = service
            .run_gc_for_repository(fixture.repo_id, true)
            .await
            .expect("dry run");
        let live = service
            .run_gc_for_repository(fixture.repo_id, false)
            .await
            .expect("live run");
        let rows_left = surviving_rows(&fixture.pool, fixture.repo_id).await;
        let mut objects_left = 0;
        for key in &keys {
            objects_left += i32::from(fixture_object_exists(&fixture, key).await);
        }
        fixture.teardown().await;

        assert_eq!(first.len(), 2, "a page must never exceed the page size");
        assert_eq!(dry.storage_keys_deleted, 5, "dry run must count every page");
        assert!(live.errors.is_empty(), "{:?}", live.errors);
        assert_eq!(
            live.storage_keys_deleted, 5,
            "live run must reclaim every page"
        );
        assert!(rows_left.is_empty(), "rows left behind: {rows_left:?}");
        assert_eq!(objects_left, 0, "objects left behind");
    }

    /// #2524 regression for both blob-GC phases: five aged orphan blobs with a
    /// page size of 2 must all be marked and then swept in one call.
    #[tokio::test]
    async fn paged_blob_gc_marks_and_sweeps_more_blobs_than_one_page_2524() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let digests: Vec<String> = (0..5)
            .map(|_| format!("sha256:{}", Uuid::new_v4().simple().to_string().repeat(2)))
            .collect();
        for digest in &digests {
            insert_old_blob(
                &fixture.pool,
                fixture.repo_id,
                digest,
                &format!("{OCI_BLOB_STORAGE_PREFIX}{digest}"),
                11,
            )
            .await;
        }
        let service =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone())
                .with_candidate_page_size(2);

        let dry = service.run_blob_gc(true).await.expect("dry run");
        let live = service.run_blob_gc(false).await.expect("live run");
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1 AND digest = ANY($2)",
        )
        .bind(fixture.repo_id)
        .bind(&digests)
        .fetch_one(&fixture.pool)
        .await
        .expect("count blobs");
        fixture.teardown().await;

        assert!(dry.storage_keys_deleted >= 5, "dry run saw {dry:?}");
        assert!(live.errors.is_empty(), "{:?}", live.errors);
        assert!(live.storage_keys_deleted >= 5, "live run swept {live:?}");
        assert_eq!(left, 0, "every page of orphan blobs must be swept");
    }

    /// #2072: with a retention window, a row trashed inside the window
    /// survives GC (row and object) while one trashed before it, and one
    /// whose deletion time predates migration 261, are reclaimed. An object
    /// shared by an expired and a retained row is kept for the retained one.
    /// With the default (0) the retained row is reclaimed too: today's
    /// behaviour.
    #[tokio::test]
    async fn trash_retention_spares_rows_inside_the_window_2072() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _gc_guard = storage_gc_test_guard().await;
        let Some(fixture) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let uid = Uuid::new_v4().simple().to_string();
        let young = format!("generic/young-{uid}");
        let old = format!("generic/old-{uid}");
        let legacy = format!("generic/legacy-{uid}");
        let shared = format!("generic/shared-{uid}");
        seed_trashed_row(&fixture, &young, &young, Some(2), true).await;
        seed_trashed_row(&fixture, &old, &old, Some(10), true).await;
        seed_trashed_row(&fixture, &legacy, &legacy, None, true).await;
        seed_trashed_row(&fixture, &format!("{shared}-a"), &shared, Some(10), true).await;
        seed_trashed_row(&fixture, &format!("{shared}-b"), &shared, Some(2), false).await;

        let retained =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone())
                .with_trash_retention_days(7);
        let dry = retained
            .run_gc_for_repository(fixture.repo_id, true)
            .await
            .expect("dry run");
        let live = retained
            .run_gc_for_repository(fixture.repo_id, false)
            .await
            .expect("live run");
        let after_retained = surviving_rows(&fixture.pool, fixture.repo_id).await;
        let young_object = fixture_object_exists(&fixture, &young).await;
        let old_object = fixture_object_exists(&fixture, &old).await;
        let shared_object = fixture_object_exists(&fixture, &shared).await;

        let default =
            StorageGcService::new(fixture.pool.clone(), fixture.state.storage_registry.clone());
        default
            .run_gc_for_repository(fixture.repo_id, false)
            .await
            .expect("default run");
        let after_default = surviving_rows(&fixture.pool, fixture.repo_id).await;
        let young_object_after_default = fixture_object_exists(&fixture, &young).await;
        fixture.teardown().await;

        assert!(live.errors.is_empty(), "{:?}", live.errors);
        // The shared key still has a retained row in the same scope, so the
        // scan itself excludes it: the dry run reports exactly what the live
        // run reclaims.
        assert_eq!(dry.storage_keys_deleted, 2, "old and legacy: {dry:?}");
        assert_eq!(live.storage_keys_deleted, 2, "old and legacy: {live:?}");
        assert_eq!(
            after_retained,
            vec![format!("{shared}-a"), format!("{shared}-b"), young.clone()],
            "rows inside the window, and rows sharing their object, must survive"
        );
        assert!(young_object, "a retained row's object must survive");
        assert!(
            shared_object,
            "an object a retained row still names must survive"
        );
        assert!(!old_object, "an expired row's object must be reclaimed");
        assert!(
            after_default.is_empty(),
            "retention 0 must reclaim everything, as before #2072: {after_default:?}"
        );
        assert!(!young_object_after_default);
    }

    /// #2072 review: content-addressed keys are shared across scopes. Two
    /// filesystem repositories (distinct roots) trash the same key; A's row
    /// is past the retention window, B's is inside it. Reclaiming A's scope
    /// must delete only A's row and object: B's row was never locked or
    /// re-checked by A's pass, so it and its object must survive.
    ///
    /// FAILS before the scoped hard-delete: the unscoped
    /// `DELETE ... WHERE storage_key = $1` removed B's retained row too,
    /// emptying B's trash entry and stranding B's object with no row.
    #[tokio::test]
    async fn reclaim_never_deletes_another_scopes_retained_row_2072() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _gc_guard = storage_gc_test_guard().await;
        let Some(repo_a) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let Some(repo_b) = tdh::Fixture::setup("local", "generic").await else {
            repo_a.teardown().await;
            return;
        };
        let key = format!("generic/shared-scope-{}", Uuid::new_v4().simple());
        seed_trashed_row(&repo_a, &key, &key, Some(10), true).await;
        seed_trashed_row(&repo_b, &key, &key, Some(2), true).await;

        let service =
            StorageGcService::new(repo_a.pool.clone(), repo_a.state.storage_registry.clone())
                .with_trash_retention_days(7);
        let result = service
            .run_gc_for_repository(repo_a.repo_id, false)
            .await
            .expect("gc run");
        let a_rows = surviving_rows(&repo_a.pool, repo_a.repo_id).await;
        let b_rows = surviving_rows(&repo_b.pool, repo_b.repo_id).await;
        let a_object = fixture_object_exists(&repo_a, &key).await;
        let b_object = fixture_object_exists(&repo_b, &key).await;
        repo_b.teardown().await;
        repo_a.teardown().await;

        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert!(a_rows.is_empty(), "A's expired row must be reclaimed");
        assert!(!a_object, "A's object must be reclaimed");
        assert_eq!(b_rows, vec![key.clone()], "B's retained row must survive");
        assert!(b_object, "B's object must survive with its row");
    }

    /// #2072: the migration-261 trigger stamps `deleted_at` only when
    /// `is_deleted` actually flips, clears it on revival, and leaves it alone
    /// on unrelated updates (including re-asserting the same flag value).
    #[tokio::test]
    async fn deleted_at_trigger_fires_only_on_is_deleted_flips_2072() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fixture) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let path = format!("generic/trigger-{}", Uuid::new_v4().simple());
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                 content_type, storage_key, uploaded_by) \
             VALUES ($1, $2, 't', 1, 'cafe', 'application/octet-stream', $2, $3) RETURNING id",
        )
        .bind(fixture.repo_id)
        .bind(&path)
        .bind(fixture.user_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("insert live row");
        let deleted_at = |pool: PgPool| async move {
            sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
                "SELECT deleted_at FROM artifacts WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("read deleted_at")
        };
        let exec = |pool: PgPool, sql: &'static str| async move {
            sqlx::query(sql).bind(id).execute(&pool).await.expect(sql);
        };

        let live = deleted_at(fixture.pool.clone()).await;
        exec(
            fixture.pool.clone(),
            "UPDATE artifacts SET is_deleted = true WHERE id = $1",
        )
        .await;
        let trashed = deleted_at(fixture.pool.clone()).await;
        exec(
            fixture.pool.clone(),
            "UPDATE artifacts SET deleted_at = NOW() - INTERVAL '3 days' WHERE id = $1",
        )
        .await;
        exec(
            fixture.pool.clone(),
            "UPDATE artifacts SET is_deleted = true, size_bytes = 2, updated_at = NOW() WHERE id = $1",
        )
        .await;
        let after_unrelated = deleted_at(fixture.pool.clone()).await;
        exec(
            fixture.pool.clone(),
            "UPDATE artifacts SET is_deleted = false WHERE id = $1",
        )
        .await;
        let revived = deleted_at(fixture.pool.clone()).await;
        fixture.teardown().await;

        assert_eq!(live, None, "a live insert has no deletion time");
        assert!(trashed.is_some(), "a soft delete must stamp deleted_at");
        let backdated = after_unrelated.expect("an unrelated update must not clear deleted_at");
        assert!(
            backdated < chrono::Utc::now() - chrono::Duration::days(2),
            "an update that does not flip is_deleted must not restamp deleted_at"
        );
        assert_eq!(revived, None, "reviving a row must clear deleted_at");
    }

    // -----------------------------------------------------------------------
    // #2524: storage deletes outside the claim transaction, per-run budgets
    // -----------------------------------------------------------------------

    /// A cloud-shaped (shared namespace) storage backend that records every
    /// delete and, at the moment of each delete, counts the GC pool's
    /// connections that are inside a transaction. The GC runs on its own pool
    /// tagged with a unique `application_name`, so other tests' sessions in
    /// the shared database never show up in the probe.
    struct TxProbeStorage {
        objects: std::sync::Mutex<std::collections::HashMap<String, Bytes>>,
        deleted: std::sync::Mutex<Vec<String>>,
        probe_pool: PgPool,
        gc_application_name: String,
        max_open_tx_during_delete: std::sync::atomic::AtomicI64,
        fail_deletes: std::sync::atomic::AtomicUsize,
    }

    impl TxProbeStorage {
        fn new(probe_pool: PgPool, gc_application_name: String) -> Self {
            Self {
                objects: Default::default(),
                deleted: Default::default(),
                probe_pool,
                gc_application_name,
                max_open_tx_during_delete: std::sync::atomic::AtomicI64::new(0),
                fail_deletes: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn holds(&self, key: &str) -> bool {
            self.objects.lock().unwrap().contains_key(key)
        }
        fn max_open_tx(&self) -> i64 {
            self.max_open_tx_during_delete
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl crate::storage::StorageBackend for TxProbeStorage {
        async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), content);
            Ok(())
        }
        async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| AppError::NotFound(key.to_string()))
        }
        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            Ok(self.holds(key))
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            // A single-row read returns before the server has ended that
            // statement's implicit transaction, so a session may still show
            // one for a moment. A transaction held across this delete stays.
            let mut open: i64 = 0;
            for _ in 0..20 {
                open = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity \
                     WHERE application_name = $1 AND xact_start IS NOT NULL",
                )
                .bind(&self.gc_application_name)
                .fetch_one(&self.probe_pool)
                .await
                .expect("probe pg_stat_activity");
                if open == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            self.max_open_tx_during_delete
                .fetch_max(open, std::sync::atomic::Ordering::SeqCst);
            let fail = self
                .fail_deletes
                .fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| n.checked_sub(1),
                )
                .is_ok();
            if fail {
                return Err(AppError::Storage("injected delete failure".into()));
            }
            self.objects
                .lock()
                .unwrap()
                .remove(key)
                .ok_or_else(|| AppError::NotFound(key.to_string()))?;
            self.deleted.lock().unwrap().push(key.to_string());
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

    /// A repository on a probe backend, plus a GC service on its own tagged
    /// pool whose registry resolves that backend to the probe.
    struct ProbeRig {
        fx: crate::api::handlers::test_db_helpers::Fixture,
        backend: String,
        storage: Arc<TxProbeStorage>,
        gc_pool: PgPool,
    }

    impl ProbeRig {
        async fn setup(format: &str) -> Option<Self> {
            use crate::api::handlers::test_db_helpers as tdh;
            use std::str::FromStr;
            let fx = tdh::Fixture::setup("local", format).await?;
            let tag = Uuid::new_v4().simple().to_string();
            let backend = format!("probe-{}", &tag[..12]);
            let application_name = format!("ak-gc-probe-{}", &tag[..12]);
            let url = std::env::var("DATABASE_URL").ok()?;
            let options = sqlx::postgres::PgConnectOptions::from_str(&url)
                .ok()?
                .application_name(&application_name);
            let gc_pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(4)
                .connect_with(options)
                .await
                .expect("connect GC probe to the fixture database");
            sqlx::query("UPDATE repositories SET storage_backend = $1 WHERE id = $2")
                .bind(&backend)
                .bind(fx.repo_id)
                .execute(&fx.pool)
                .await
                .expect("probe-backed repository");
            let storage = Arc::new(TxProbeStorage::new(fx.pool.clone(), application_name));
            Some(Self {
                fx,
                backend,
                storage,
                gc_pool,
            })
        }

        fn service(&self) -> StorageGcService {
            let mut backends = std::collections::HashMap::new();
            backends.insert(
                self.backend.clone(),
                self.storage.clone() as Arc<dyn crate::storage::StorageBackend>,
            );
            let registry = Arc::new(crate::storage::StorageRegistry::new(
                backends,
                "filesystem".to_string(),
            ));
            StorageGcService::new(self.gc_pool.clone(), registry)
                .with_run_budget(GcRunBudget::default())
        }

        /// Seed `n` soft-deleted generic rows, each with its own object.
        async fn seed_orphans(&self, n: usize) -> Vec<String> {
            let mut keys = Vec::new();
            for _ in 0..n {
                let key = format!("generic/{}/payload.bin", Uuid::new_v4().simple());
                self.storage
                    .put(&key, Bytes::from_static(b"payload"))
                    .await
                    .unwrap();
                seed_generic_artifact_row(&self.fx.pool, self.fx.repo_id, &key, true).await;
                keys.push(key);
            }
            keys
        }

        async fn rows_left(&self, keys: &[String]) -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE storage_key = ANY($1)")
                .bind(keys)
                .fetch_one(&self.fx.pool)
                .await
                .unwrap()
        }

        async fn journal_rows(&self, keys: &[String]) -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_gc_candidates WHERE storage_key = ANY($1)")
                .bind(keys)
                .fetch_one(&self.fx.pool)
                .await
                .unwrap()
        }

        async fn teardown(self) {
            let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_backend = $1")
                .bind(&self.backend)
                .execute(&self.fx.pool)
                .await;
            self.gc_pool.close().await;
            self.fx.teardown().await;
        }
    }

    fn gc_sample(body: &str, name: &str) -> f64 {
        body.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("missing {name} in {body}"))
            .parse()
            .unwrap()
    }

    const UPLOAD_ROWS: &str = "ak_storage_gc_upload_cleanup_rows";
    const UPLOAD_AGE: &str = "ak_storage_gc_upload_cleanup_oldest_age_seconds";
    const UPLOAD_FAILURES: &str =
        r#"ak_storage_gc_delete_failures_total{sweep="upload_cleanup_keys"}"#;

    #[tokio::test]
    async fn upload_cleanup_backlog_counts_due_rows_across_batches_7434() {
        let _guard = storage_gc_test_guard().await;
        let _blob_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("docker").await else {
            return;
        };
        let recorder = crate::services::metrics_service::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let _local = metrics::set_default_local_recorder(&recorder);
        let gc = rig.service();
        let repo = rig.fx.repo_id;
        let pool = &rig.fx.pool;
        let session = Uuid::new_v4();
        let prefix = format!("oci-uploads/{session}/");

        // A session remains protective until removed, even after its own TTL.
        sqlx::query(
            "INSERT INTO oci_upload_sessions
                (id, repository_id, user_id, storage_temp_key, updated_at)
             VALUES ($1, $2, $3, $4, NOW() - INTERVAL '3 days')",
        )
        .bind(session)
        .bind(repo)
        .bind(rig.fx.user_id)
        .bind(format!("{prefix}temp"))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oci_upload_parts
                (upload_session_id, part_index, storage_key, size_bytes, digest_sha256)
             VALUES ($1, 0, $2, 1, 'test')",
        )
        .bind(session)
        .bind(format!("{prefix}part"))
        .execute(pool)
        .await
        .unwrap();
        insert_old_blob(
            pool,
            repo,
            &format!("sha256:{:0>64}", session.simple()),
            &format!("{prefix}blob"),
            1,
        )
        .await;

        // The oldest eligible row starts four days old. Draining a full
        // batch can take over a minute on a remote test database.
        let started = std::time::Instant::now();
        let assert_oldest_age = |age: f64| {
            let upper = 345_600.0 + started.elapsed().as_secs_f64() + 1.0;
            assert!((345_600.0..=upper).contains(&age), "oldest age: {age}");
        };
        sqlx::query(r#"
            INSERT INTO oci_upload_cleanup_keys
                (repository_id, storage_key, upload_session_id, created_at, storage_write_completed_at)
            SELECT $1, $2 || suffix, owner_id, NOW() - age, NOW() - completed
            FROM (VALUES
                ('temp', NULL::uuid, INTERVAL '6 days', NULL::interval),
                ('part', NULL, INTERVAL '6 days', NULL),
                ('blob', NULL, INTERVAL '6 days', NULL),
                ('session', $3, INTERVAL '6 days', NULL),
                ('young', NULL, INTERVAL '23 hours', NULL),
                ('recent-write', NULL, INTERVAL '6 days', INTERVAL '23 hours'),
                ('done', $3, INTERVAL '4 days', INTERVAL '25 hours')
            ) AS keys(suffix, owner_id, age, completed)
        "#)
        .bind(repo)
        .bind(&prefix)
        .bind(session)
        .execute(pool)
        .await
        .unwrap();

        // Only the completed write linked by session ID alone is eligible.
        for completed in [false, true] {
            sqlx::query(
                "UPDATE oci_upload_cleanup_keys SET storage_write_completed_at =
                     CASE WHEN $3 THEN NOW() - INTERVAL '5 days' END
                 WHERE repository_id = $1 AND storage_key = ANY($2)",
            )
            .bind(repo)
            .bind(
                ["temp", "part", "blob"]
                    .map(|k| format!("{prefix}{k}"))
                    .to_vec(),
            )
            .bind(completed)
            .execute(pool)
            .await
            .unwrap();
            gc.publish_journal_backlog().await;
            let body = handle.render();
            assert_eq!(gc_sample(&body, UPLOAD_ROWS), 1.0, "completed={completed}");
            assert_oldest_age(gc_sample(&body, UPLOAD_AGE));
        }

        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key, created_at)
             SELECT $1, $2 || i, NOW() - INTERVAL '2 days' FROM generate_series(1, 1001) i",
        )
        .bind(repo)
        .bind(&prefix)
        .execute(pool)
        .await
        .unwrap();
        let claimed = gc
            .claim_unreferenced_oci_upload_cleanup_keys(Some(repo))
            .await
            .unwrap();
        assert_eq!(claimed.len(), 1);
        gc.run_gc_for_repository(Uuid::new_v4(), true)
            .await
            .unwrap();
        let body = handle.render();
        assert_eq!(gc_sample(&body, UPLOAD_ROWS), 1002.0);
        let journal_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oci_gc_candidates")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(
            gc_sample(&body, "ak_storage_gc_journal_rows"),
            journal_rows as f64
        );
        assert!(gc_sample(&body, "ak_storage_gc_journal_oldest_age_seconds") >= 0.0);
        let age = gc_sample(&body, UPLOAD_AGE);
        assert_oldest_age(age);
        assert!(!body.contains(UPLOAD_FAILURES));

        // Leave the active claim in place and drain one full pending batch.
        let mut result = empty_gc_result(false);
        gc.reap_pending_oci_upload_cleanup_keys(Some(repo), false, &mut result)
            .await
            .unwrap();
        assert!(result.errors.is_empty());
        gc.publish_journal_backlog().await;
        let remaining = handle.render();
        assert_eq!(gc_sample(&remaining, UPLOAD_ROWS), 2.0);
        let age = gc_sample(&remaining, UPLOAD_AGE);
        assert_oldest_age(age);
        assert!(!remaining.contains(UPLOAD_FAILURES));

        // A failed refresh must preserve both values.
        rig.gc_pool.close().await;
        gc.publish_journal_backlog().await;
        let stale = handle.render();
        assert_eq!(gc_sample(&stale, UPLOAD_ROWS), 2.0);
        assert_eq!(gc_sample(&stale, UPLOAD_AGE), age);
        rig.teardown().await;
    }

    async fn scrape_gc_metrics(state: crate::api::SharedState) -> String {
        use axum::{
            body::{to_bytes, Body},
            http::Request,
            routing::get,
            Router,
        };
        use tower::ServiceExt;
        let response = Router::new()
            .route("/metrics", get(crate::api::handlers::health::metrics))
            .with_state(state)
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(response.status().is_success());
        String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn upload_cleanup_retry_metrics_7434() {
        use std::sync::atomic::Ordering;
        let _guard = storage_gc_test_guard().await;
        let _blob_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("docker").await else {
            return;
        };
        let recorder = crate::services::metrics_service::prometheus_builder().build_recorder();
        let _local = metrics::set_default_local_recorder(&recorder);
        let mut state = rig.fx.state.clone();
        Arc::make_mut(&mut state).set_metrics_handle(recorder.handle());
        let gc = rig.service();
        let repo = rig.fx.repo_id;
        let digest = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let key = format!("oci-blobs/{digest}");
        rig.storage
            .put(&key, Bytes::from_static(b"x"))
            .await
            .unwrap();
        insert_old_blob(&rig.fx.pool, repo, &digest, &key, 1).await;
        sqlx::query(
            "UPDATE oci_blobs SET pending_delete_at = NOW() - INTERVAL '2 hours'
             WHERE storage_key = $1",
        )
        .bind(&key)
        .execute(&rig.fx.pool)
        .await
        .unwrap();
        rig.storage.fail_deletes.store(3, Ordering::SeqCst);
        gc.run_blob_gc_sweep(false, 3600).await.unwrap();
        gc.publish_journal_backlog().await;
        let initial = scrape_gc_metrics(state.clone()).await;
        let blobs = r#"ak_storage_gc_delete_failures_total{sweep="blobs"}"#;
        assert_eq!(gc_sample(&initial, blobs), 1.0);
        assert_eq!(gc_sample(&initial, UPLOAD_ROWS), 0.0);
        assert_eq!(gc_sample(&initial, UPLOAD_AGE), 0.0);

        sqlx::query("UPDATE oci_upload_cleanup_keys SET created_at = NOW() - INTERVAL '2 days',
                     storage_write_completed_at = NOW() - INTERVAL '25 hours' WHERE storage_key = $1")
            .bind(&key).execute(&rig.fx.pool).await.unwrap();
        gc.run_gc_for_repository(repo, true).await.unwrap();
        assert!(!recorder.handle().render().contains(UPLOAD_FAILURES));
        for n in 1..=2 {
            gc.run_gc_for_repository(repo, false).await.unwrap();
            let body = scrape_gc_metrics(state.clone()).await;
            assert_eq!(gc_sample(&body, blobs), 1.0);
            assert_eq!(gc_sample(&body, UPLOAD_FAILURES), n as f64);
            assert_eq!(gc_sample(&body, UPLOAD_ROWS), 1.0);
            assert!((172_800.0..172_860.0).contains(&gc_sample(&body, UPLOAD_AGE)));
        }
        gc.run_gc_for_repository(repo, false).await.unwrap();
        assert!(!rig.storage.holds(&key));
        let recovered = scrape_gc_metrics(state.clone()).await;
        assert_eq!(gc_sample(&recovered, UPLOAD_FAILURES), 2.0);
        assert_eq!(gc_sample(&recovered, UPLOAD_ROWS), 0.0);
        assert_eq!(gc_sample(&recovered, UPLOAD_AGE), 0.0);

        // A released claim can be retried by the second worker. Count actual
        // failed calls, regardless of which worker wins the race.
        sqlx::query(
            "INSERT INTO oci_upload_cleanup_keys (repository_id, storage_key, created_at)
             VALUES ($1, $2, NOW() - INTERVAL '2 days')",
        )
        .bind(repo)
        .bind(format!("oci-uploads/{repo}"))
        .execute(&rig.fx.pool)
        .await
        .unwrap();
        rig.storage.fail_deletes.store(2, Ordering::SeqCst);
        let other = rig.service();
        let (a, b) = tokio::join!(
            gc.run_gc_for_repository(repo, false),
            other.run_gc_for_repository(repo, false)
        );
        let attempts = 2 - rig.storage.fail_deletes.swap(0, Ordering::SeqCst);
        assert!(attempts > 0);
        assert_eq!(a.unwrap().errors.len() + b.unwrap().errors.len(), attempts);
        let failures = (2 + attempts) as f64;
        assert_eq!(
            gc_sample(&recorder.handle().render(), UPLOAD_FAILURES),
            failures
        );
        // Missing object: the probe returns NotFound and the row drains.
        gc.run_gc_for_repository(repo, false).await.unwrap();
        let body = scrape_gc_metrics(state).await;
        assert_eq!(gc_sample(&body, UPLOAD_FAILURES), failures);
        assert_eq!(gc_sample(&body, UPLOAD_ROWS), 0.0);
        assert_eq!(gc_sample(&body, UPLOAD_AGE), 0.0);
        rig.teardown().await;
    }

    /// #2524: the orphan-key sweep must not hold a transaction (and the row
    /// locks in it) across the object-store delete.
    ///
    /// FAILS ON MAIN: the delete ran inside the per-key `FOR UPDATE`
    /// transaction, so the probe saw one open transaction.
    #[tokio::test]
    async fn orphan_key_delete_runs_with_no_transaction_open_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(2).await;

        // The probe observes every connection in this GC pool. Serialize
        // deletes so the other key's reference check cannot be mistaken
        // for a transaction held across this key's storage call.
        let result = rig
            .service()
            .with_delete_concurrency(1)
            .run_gc_for_repository(rig.fx.repo_id, false)
            .await
            .expect("gc");

        let max_open = rig.storage.max_open_tx();
        let deleted = rig.storage.deleted.lock().unwrap().clone();
        let rows = rig.rows_left(&keys).await;
        let journal = rig.journal_rows(&keys).await;
        rig.teardown().await;

        for key in &keys {
            assert!(deleted.contains(key), "{key} must be reclaimed: {result:?}");
        }
        assert_eq!(
            max_open, 0,
            "no GC connection may be inside a transaction while storage deletes"
        );
        assert_eq!(rows, 0, "the soft-deleted rows are hard-deleted");
        assert_eq!(journal, 0, "a landed delete leaves no journal row behind");
        assert_eq!(result.storage_keys_deleted, 2);
        assert_eq!(result.artifacts_removed, 2);
    }

    /// #2524: the blob sweep claims (row delete plus tombstone) in a
    /// transaction that commits before the storage delete.
    ///
    /// FAILS ON MAIN: the blob delete ran under the `oci_blobs` row lock.
    #[tokio::test]
    async fn blob_sweep_delete_runs_with_no_transaction_open_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("docker").await else {
            return;
        };
        let digest = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let key = format!("oci-blobs/{digest}");
        rig.storage
            .put(&key, Bytes::from_static(b"layer"))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key, created_at, \
                 pending_delete_at) \
             VALUES ($1, $2, 5, $3, NOW() - INTERVAL '3 days', NOW() - INTERVAL '2 hours')",
        )
        .bind(rig.fx.repo_id)
        .bind(&digest)
        .bind(&key)
        .execute(&rig.fx.pool)
        .await
        .expect("marked aged blob");

        let result = rig
            .service()
            .run_blob_gc_sweep(false, 3600)
            .await
            .expect("sweep");

        let max_open = rig.storage.max_open_tx();
        let held = rig.storage.holds(&key);
        let blob_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_blobs WHERE storage_key = $1")
                .bind(&key)
                .fetch_one(&rig.fx.pool)
                .await
                .unwrap();
        let journal: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&key)
        .fetch_one(&rig.fx.pool)
        .await
        .unwrap();
        rig.teardown().await;

        assert!(!held, "the marked orphan blob is swept: {result:?}");
        assert_eq!(
            max_open, 0,
            "no transaction may be open across the blob delete"
        );
        assert_eq!(blob_rows, 0);
        assert_eq!(
            journal, 0,
            "the tombstone is reaped once the object is gone"
        );
    }

    /// #2524: the recorded-candidate sweep leases its row and deletes the
    /// object after the lease commits.
    ///
    /// FAILS ON MAIN: the delete ran under the candidate row's `FOR UPDATE`.
    #[tokio::test]
    async fn candidate_sweep_delete_runs_with_no_transaction_open_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let key = format!("generic/{}/spared.bin", Uuid::new_v4().simple());
        rig.storage
            .put(&key, Bytes::from_static(b"spared"))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path, \
                 recorded_at) VALUES ($1, $2, '', NOW() - INTERVAL '3 days')",
        )
        .bind(&key)
        .bind(&rig.backend)
        .execute(&rig.fx.pool)
        .await
        .expect("aged candidate");

        rig.service().run_gc(false).await.expect("gc");

        let max_open = rig.storage.max_open_tx();
        let held = rig.storage.holds(&key);
        let journal = rig.journal_rows(std::slice::from_ref(&key)).await;
        rig.teardown().await;

        assert!(!held, "the unreferenced candidate's object is reclaimed");
        assert_eq!(max_open, 0, "no transaction may be open across the delete");
        assert_eq!(journal, 0, "the candidate is consumed");
    }

    /// #2524: a key budget caps how many keys one pass reclaims, reports
    /// which budget stopped it, and the next pass resumes.
    ///
    /// FAILS ON MAIN: there is no budget, so the first pass reclaims all five.
    #[tokio::test]
    async fn key_budget_caps_each_pass_and_the_next_pass_resumes_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(5).await;
        let gc = rig.service().with_run_budget(GcRunBudget {
            max_keys: 2,
            ..GcRunBudget::default()
        });

        let first = gc
            .run_gc_for_repository(rig.fx.repo_id, false)
            .await
            .unwrap();
        let after_first = rig.rows_left(&keys).await;
        let second = gc
            .run_gc_for_repository(rig.fx.repo_id, false)
            .await
            .unwrap();
        let third = gc
            .run_gc_for_repository(rig.fx.repo_id, false)
            .await
            .unwrap();
        let after_third = rig.rows_left(&keys).await;
        let deleted = rig.storage.deleted.lock().unwrap().len();
        rig.teardown().await;

        assert_eq!(first.storage_keys_deleted, 2, "{first:?}");
        assert_eq!(first.budget_exhausted.as_deref(), Some("keys"));
        assert_eq!(after_first, 3, "three keys wait for the next pass");
        assert_eq!(second.storage_keys_deleted, 2);
        assert_eq!(third.storage_keys_deleted, 1);
        assert_eq!(
            third.budget_exhausted, None,
            "a pass that saw every candidate reports no budget stop"
        );
        assert_eq!(after_third, 0);
        assert_eq!(deleted, 5);
    }

    /// #2524: a byte budget stops a pass once the claimed bytes reach it; the
    /// key that crosses the budget is still reclaimed.
    #[tokio::test]
    async fn byte_budget_stops_a_pass_once_reached_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        // Each seeded row is 7 bytes: 7 < 10, then 14 >= 10 stops the pass.
        let keys = rig.seed_orphans(4).await;
        let result = rig
            .service()
            .with_run_budget(GcRunBudget {
                max_bytes: 10,
                ..GcRunBudget::default()
            })
            .run_gc_for_repository(rig.fx.repo_id, false)
            .await
            .unwrap();
        let rows = rig.rows_left(&keys).await;
        rig.teardown().await;

        assert_eq!(result.storage_keys_deleted, 2, "{result:?}");
        assert_eq!(result.bytes_freed, 14);
        assert_eq!(result.budget_exhausted.as_deref(), Some("bytes"));
        assert_eq!(rows, 2);
    }

    /// #2524: a dry run applies the same budget (so it predicts one live
    /// pass), deletes nothing, and writes no journal or claim rows.
    ///
    /// FAILS ON MAIN: the dry run reports all five keys.
    #[tokio::test]
    async fn dry_run_with_a_budget_reports_one_pass_and_deletes_nothing_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(5).await;
        let result = rig
            .service()
            .with_run_budget(GcRunBudget {
                max_keys: 2,
                ..GcRunBudget::default()
            })
            .run_gc_for_repository(rig.fx.repo_id, true)
            .await
            .unwrap();
        let rows = rig.rows_left(&keys).await;
        let journal = rig.journal_rows(&keys).await;
        let deleted = rig.storage.deleted.lock().unwrap().len();
        let all_held = keys.iter().all(|k| rig.storage.holds(k));
        rig.teardown().await;

        assert!(result.dry_run);
        assert_eq!(result.storage_keys_deleted, 2, "{result:?}");
        assert_eq!(result.budget_exhausted.as_deref(), Some("keys"));
        assert_eq!(rows, 5, "a dry run removes no row");
        assert_eq!(journal, 0, "a dry run journals nothing");
        assert_eq!(deleted, 0, "a dry run deletes no object");
        assert!(all_held);
    }

    /// #2524: dry runs of the blob sweep and the candidate sweep stay
    /// read-only under the two-phase rewrite: no row removed, no tombstone,
    /// no lease taken, no object deleted.
    #[tokio::test]
    async fn blob_and_candidate_dry_runs_take_no_claims_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("docker").await else {
            return;
        };
        let digest = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let blob_key = format!("oci-blobs/{digest}");
        let spared_key = format!("generic/{}/spared.bin", Uuid::new_v4().simple());
        for key in [&blob_key, &spared_key] {
            rig.storage
                .put(key, Bytes::from_static(b"x"))
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key, created_at, \
                 pending_delete_at) \
             VALUES ($1, $2, 1, $3, NOW() - INTERVAL '3 days', NOW() - INTERVAL '2 hours')",
        )
        .bind(rig.fx.repo_id)
        .bind(&digest)
        .bind(&blob_key)
        .execute(&rig.fx.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path, \
                 recorded_at) VALUES ($1, $2, '', NOW() - INTERVAL '3 days')",
        )
        .bind(&spared_key)
        .bind(&rig.backend)
        .execute(&rig.fx.pool)
        .await
        .unwrap();

        let gc = rig.service();
        let sweep = gc.run_blob_gc_sweep(true, 3600).await.unwrap();
        let pass = gc.run_gc(true).await.unwrap();

        let blob_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_blobs WHERE storage_key = $1 AND pending_delete_at IS NOT NULL",
        )
        .bind(&blob_key)
        .fetch_one(&rig.fx.pool)
        .await
        .unwrap();
        let tombstones: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_upload_cleanup_keys WHERE storage_key = $1",
        )
        .bind(&blob_key)
        .fetch_one(&rig.fx.pool)
        .await
        .unwrap();
        let still_aged: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_gc_candidates \
             WHERE storage_key = $1 AND recorded_at < NOW() - INTERVAL '2 days'",
        )
        .bind(&spared_key)
        .fetch_one(&rig.fx.pool)
        .await
        .unwrap();
        let deleted = rig.storage.deleted.lock().unwrap().len();
        rig.teardown().await;

        assert!(sweep.storage_keys_deleted >= 1, "{sweep:?}");
        assert!(pass.dry_run);
        assert_eq!(blob_rows, 1, "the marked blob row is untouched");
        assert_eq!(tombstones, 0, "a dry run publishes no tombstone");
        assert_eq!(still_aged, 1, "a dry run takes no candidate lease");
        assert_eq!(deleted, 0, "a dry run deletes no object");
    }

    /// #2524: a storage delete that fails after the claim committed leaves
    /// its journal row, and the candidate sweep reclaims the object once the
    /// grace window has passed. The rows are not resurrected.
    #[tokio::test]
    async fn failed_delete_is_retried_from_the_journal_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(1).await;
        rig.storage
            .fail_deletes
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let gc = rig.service();

        let first = gc
            .run_gc_for_repository(rig.fx.repo_id, false)
            .await
            .unwrap();
        let rows = rig.rows_left(&keys).await;
        let journal_after_failure = rig.journal_rows(&keys).await;
        let held_after_failure = rig.storage.holds(&keys[0]);
        sqlx::query(
            "UPDATE oci_gc_candidates SET recorded_at = NOW() - INTERVAL '3 days' \
             WHERE storage_key = ANY($1)",
        )
        .bind(&keys)
        .execute(&rig.fx.pool)
        .await
        .unwrap();
        gc.run_gc(false).await.unwrap();
        let held_after_retry = rig.storage.holds(&keys[0]);
        let journal_after_retry = rig.journal_rows(&keys).await;
        rig.teardown().await;

        assert_eq!(first.storage_keys_deleted, 0, "{first:?}");
        assert!(first
            .errors
            .iter()
            .any(|e| e.contains("injected delete failure")));
        assert_eq!(
            first.artifacts_removed, 1,
            "the rows were removed at claim time"
        );
        assert_eq!(rows, 0);
        assert!(held_after_failure);
        assert_eq!(
            journal_after_failure, 1,
            "the failed delete stays journaled"
        );
        assert!(!held_after_retry, "the candidate sweep retries the delete");
        assert_eq!(journal_after_retry, 0);
    }

    /// Claim the single orphan `key` of `rig`'s repository, as a sweep would.
    async fn claim_seeded_orphan(
        rig: &ProbeRig,
        gc: &StorageGcService,
        key: &str,
    ) -> Vec<ClaimedDelete> {
        let page = gc
            .select_orphans_page(Some(rig.fx.repo_id), &OrphanKeyCursor::default())
            .await
            .unwrap();
        let row = page
            .iter()
            .find(|r| r.try_get::<String, _>("storage_key").ok().as_deref() == Some(key))
            .expect("seeded key is a candidate");
        gc.claim_orphan_key(row, &mut empty_gc_result(false))
            .await
            .expect("claimed")
    }

    /// The `(recorded_at, leased_at)` of `key`'s journal row.
    async fn journal_lease(
        rig: &ProbeRig,
        key: &str,
    ) -> (
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) {
        sqlx::query_as(
            "SELECT recorded_at, leased_at FROM oci_gc_candidates WHERE storage_key = $1",
        )
        .bind(key)
        .fetch_one(&rig.fx.pool)
        .await
        .expect("journal row")
    }

    /// #5168: a failed storage delete clears the journal row's lease, so the
    /// upload commit guard accepts this content at once instead of refusing it
    /// with a 503 for 15 minutes. The object is still there, and the row and its
    /// `recorded_at` stay, so the candidate sweep still retries the delete
    /// after the grace window.
    #[tokio::test]
    async fn failed_delete_releases_its_lease_for_uploads_5168() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(1).await;
        rig.storage
            .fail_deletes
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let gc = rig.service();
        let claimed = claim_seeded_orphan(&rig, &gc, &keys[0]).await;
        let (recorded_at, lease_held) = journal_lease(&rig, &keys[0]).await;

        let mut result = empty_gc_result(false);
        gc.finish_claimed_deletes(claimed, &mut result).await;

        let (recorded_after, lease_after) = journal_lease(&rig, &keys[0]).await;
        let held = rig.storage.holds(&keys[0]);
        let location = StorageLocation {
            backend: rig.backend.clone(),
            path: sqlx::query_scalar("SELECT storage_path FROM repositories WHERE id = $1")
                .bind(rig.fx.repo_id)
                .fetch_one(&rig.fx.pool)
                .await
                .unwrap(),
        };
        let mut tx = rig.fx.pool.begin().await.unwrap();
        let guard = crate::services::artifact_service::guard_cas_key_for_commit(
            &mut tx,
            rig.storage.as_ref(),
            &location,
            &keys[0],
        )
        .await
        .expect("guard");
        tx.rollback().await.unwrap();
        rig.teardown().await;

        assert!(lease_held.is_some(), "the claim took a lease");
        assert_eq!(lease_after, None, "the failed delete released its lease");
        assert_eq!(
            recorded_after, recorded_at,
            "the retry's grace window must not move"
        );
        assert!(held, "the delete failed, so the object is still stored");
        assert!(
            matches!(guard, crate::services::artifact_service::CasKeyGuard::Clear),
            "an upload of this content must not be refused"
        );
    }

    /// #5168: a failed delete releases only its own lease. If another claim
    /// took the slot over while this delete ran, that claim's delete may still
    /// land, so its lease must keep holding uploads off. Clearing it would let
    /// an upload commit a row for bytes that are about to be deleted.
    #[tokio::test]
    async fn failed_delete_keeps_a_newer_claims_lease_5168() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(1).await;
        rig.storage
            .fail_deletes
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let gc = rig.service();
        let claimed = claim_seeded_orphan(&rig, &gc, &keys[0]).await;
        let (_, first_lease) = journal_lease(&rig, &keys[0]).await;

        // A second claim takes the slot, as `journal_gc_candidates` and the
        // repository-delete purge do: the trigger moves the lease with it.
        sqlx::query("UPDATE oci_gc_candidates SET recorded_at = NOW() WHERE storage_key = $1")
            .bind(&keys[0])
            .execute(&rig.fx.pool)
            .await
            .unwrap();
        let (_, second_lease) = journal_lease(&rig, &keys[0]).await;

        let mut result = empty_gc_result(false);
        gc.finish_claimed_deletes(claimed, &mut result).await;
        let (_, lease_after) = journal_lease(&rig, &keys[0]).await;
        rig.teardown().await;

        assert_ne!(first_lease, second_lease, "the slot changed hands");
        // #6968 RD1: the first claim no longer holds the slot, so it does not
        // even try the delete; the claim that holds it now deletes.
        assert!(
            result.errors.iter().any(|e| e.contains("taken over")),
            "{:?}",
            result.errors
        );
        assert_eq!(lease_after, second_lease, "the newer lease must survive");
    }

    /// Move the lease of `claimed` (and of its journal row) `secs` into the
    /// past, as if the claim had been taken that long ago. `recorded_at` is
    /// left alone, so the trigger of migration 302 keeps the moved lease.
    async fn age_claim_lease(rig: &ProbeRig, claimed: &mut [ClaimedDelete], secs: i64) {
        for c in claimed.iter_mut() {
            if let DeleteJournal::Candidate { id, leased_at, .. } = &mut c.journal {
                let aged: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                    "UPDATE oci_gc_candidates \
                     SET leased_at = leased_at - make_interval(secs => $2) \
                     WHERE id = $1 RETURNING leased_at",
                )
                .bind(*id)
                .bind(secs as f64)
                .fetch_one(&rig.fx.pool)
                .await
                .expect("age lease");
                *leased_at = aged;
            }
        }
    }

    /// #6968 G3: a claimed delete that reaches the store after its 15-minute
    /// lease lapsed is not run. The upload commit guard trusts the object
    /// again once the lease lapsed, so a delete landing now could remove the
    /// bytes of a row committed meanwhile. The object stays, the lapsed lease
    /// is released and the row is left for the candidate sweep.
    ///
    /// FAILS WITHOUT THE FIX: the delete ran and the object was gone.
    #[tokio::test]
    async fn claimed_delete_after_its_lease_lapsed_keeps_the_object_6968() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(1).await;
        let gc = rig.service();
        let mut claimed = claim_seeded_orphan(&rig, &gc, &keys[0]).await;
        // The pass stalled 16 minutes between its claim and the delete.
        age_claim_lease(&rig, &mut claimed, 16 * 60).await;

        let mut result = empty_gc_result(false);
        gc.finish_claimed_deletes(claimed, &mut result).await;
        let held = rig.storage.holds(&keys[0]);
        let (_, lease_after) = journal_lease(&rig, &keys[0]).await;
        let journal = rig.journal_rows(&keys).await;
        rig.teardown().await;

        assert!(held, "a delete past its lease must not run");
        assert_eq!(result.storage_keys_deleted, 0);
        assert!(
            result.errors.iter().any(|e| e.contains("lapsed")),
            "{:?}",
            result.errors
        );
        assert_eq!(lease_after, None, "the lapsed lease is released");
        assert_eq!(journal, 1, "the candidate sweep retries the key");
    }

    /// #6968 G3: a lease with less than [`DELETE_LEASE_MARGIN`] left is as
    /// good as lapsed: the delete could still be in flight when it ends. One
    /// with time to spare deletes as before.
    #[tokio::test]
    async fn claimed_delete_needs_the_margin_left_on_its_lease_6968() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(2).await;
        let gc = rig.service();
        let mut late = claim_seeded_orphan(&rig, &gc, &keys[0]).await;
        age_claim_lease(&rig, &mut late, 15 * 60 - 30).await;
        let mut in_time = claim_seeded_orphan(&rig, &gc, &keys[1]).await;
        age_claim_lease(&rig, &mut in_time, 10 * 60).await;

        let mut result = empty_gc_result(false);
        gc.finish_claimed_deletes(late, &mut result).await;
        gc.finish_claimed_deletes(in_time, &mut result).await;
        let late_held = rig.storage.holds(&keys[0]);
        let in_time_held = rig.storage.holds(&keys[1]);
        rig.teardown().await;

        assert!(late_held, "30 s left is inside the margin");
        assert!(!in_time_held, "5 minutes left is enough");
        assert_eq!(result.storage_keys_deleted, 1);
    }

    /// A store that never answers a delete.
    struct HangingStorage;

    #[async_trait]
    impl crate::storage::StorageBackend for HangingStorage {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }
        async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
            Err(AppError::NotFound(key.to_string()))
        }
        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }
        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            futures::future::pending().await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    /// #6968 G3: the delete starts only with more than the margin left, and is
    /// cut off at the margin so it cannot outlive the lease.
    #[tokio::test]
    async fn delete_within_lease_is_bounded_by_the_lease_6968() {
        let secs = std::time::Duration::from_secs_f64;
        let none = delete_within_lease(&MockStorage, "k", None).await;
        let inside_margin = delete_within_lease(&MockStorage, "k", Some(secs(59.0))).await;
        let ok = delete_within_lease(&MockStorage, "k", Some(secs(600.0))).await;
        let started = std::time::Instant::now();
        let hung = delete_within_lease(&HangingStorage, "k", Some(secs(60.3))).await;
        let waited = started.elapsed();

        assert!(matches!(none, LeasedDelete::LeaseLost), "{none:?}");
        assert!(
            matches!(inside_margin, LeasedDelete::LeaseLost),
            "{inside_margin:?}"
        );
        assert!(matches!(ok, LeasedDelete::Deleted), "{ok:?}");
        assert!(matches!(hung, LeasedDelete::TimedOut(_)), "{hung:?}");
        assert!(waited < std::time::Duration::from_secs(5), "{waited:?}");
    }

    /// #2524: the storage phase re-checks a claimed key just before deleting
    /// it. A live row that started sharing the content-addressed key after
    /// the claim committed keeps the object, and the journal row is dropped.
    #[tokio::test]
    async fn claimed_key_that_gains_a_live_row_is_kept_2524() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(1).await;
        let gc = rig.service();
        let page = gc
            .select_orphans_page(Some(rig.fx.repo_id), &OrphanKeyCursor::default())
            .await
            .unwrap();
        let row = page
            .iter()
            .find(|r| r.try_get::<String, _>("storage_key").ok().as_deref() == Some(&keys[0]))
            .expect("seeded key is a candidate");
        let mut result = empty_gc_result(false);
        let claimed = gc
            .claim_orphan_key(row, &mut result)
            .await
            .expect("claimed");
        // A re-upload of the same bytes lands now, between claim and delete.
        seed_generic_artifact_row(&rig.fx.pool, rig.fx.repo_id, &keys[0], false).await;
        gc.finish_claimed_deletes(claimed, &mut result).await;

        let held = rig.storage.holds(&keys[0]);
        let journal = rig.journal_rows(&keys).await;
        rig.teardown().await;

        assert!(held, "the object a new live row serves must survive");
        assert_eq!(result.storage_keys_deleted, 0);
        assert_eq!(journal, 0, "the live key's journal row is dropped");
    }

    /// #6968 G4: the orphan-key claim hard-deletes only the trashed rows it
    /// locked and checked against the trash retention window. A row of the
    /// same key committed after that check and trashed before the delete is
    /// still inside its retention window and must stay restorable. The claim
    /// is held between its check and its delete by a lock on
    /// `promotion_approvals`, the statement in between.
    ///
    /// FAILS WITHOUT THE FIX: the delete picked trashed rows by `is_deleted`
    /// alone and took the new row too.
    #[tokio::test]
    async fn claim_keeps_a_row_trashed_after_its_retention_check_6968() {
        let _gc_guard = storage_gc_test_guard().await;
        let _blob_gc_guard = crate::api::handlers::test_db_helpers::blob_gc_serial_lock().await;
        let Some(rig) = ProbeRig::setup("generic").await else {
            return;
        };
        let keys = rig.seed_orphans(1).await;
        let gc = rig.service().with_trash_retention_days(1);
        let page = gc
            .select_orphans_page(Some(rig.fx.repo_id), &OrphanKeyCursor::default())
            .await
            .unwrap();
        let row = page
            .iter()
            .find(|r| r.try_get::<String, _>("storage_key").ok().as_deref() == Some(&keys[0]))
            .expect("the expired trashed row makes the key a candidate");

        let mut gate = rig.fx.pool.begin().await.expect("begin gate");
        sqlx::query("LOCK TABLE promotion_approvals IN EXCLUSIVE MODE")
            .execute(&mut *gate)
            .await
            .expect("lock promotion_approvals");
        let mut result = empty_gc_result(false);
        let pool = rig.fx.pool.clone();
        let repo_id = rig.fx.repo_id;
        let key = keys[0].clone();
        let (claimed, (held, fresh)) = tokio::join!(gc.claim_orphan_key(row, &mut result), async {
            let mut held = false;
            for _ in 0..500 {
                held = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' \
                       AND query LIKE '%DELETE FROM promotion_approvals%')",
                )
                .fetch_one(&pool)
                .await
                .expect("poll claim");
                if held {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            // The same bytes are uploaded at another path and trashed now.
            let fresh: Uuid = sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                     checksum_sha256, content_type, storage_key, is_deleted, deleted_at) \
                 VALUES ($1, $2, 'payload.bin', 7, $3, 'application/octet-stream', $4, \
                         true, NOW()) RETURNING id",
            )
            .bind(repo_id)
            .bind(format!("dir/{}/payload.bin", Uuid::new_v4().simple()))
            .bind("0".repeat(64))
            .bind(&key)
            .fetch_one(&pool)
            .await
            .expect("fresh trashed row");
            gate.rollback().await.expect("release gate");
            (held, fresh)
        });
        let fresh_left: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM artifacts WHERE id = $1)")
                .bind(fresh)
                .fetch_one(&rig.fx.pool)
                .await
                .unwrap();
        // Let the re-check run: the fresh trashed row keeps the object.
        if let Some(claimed) = claimed {
            gc.finish_claimed_deletes(claimed, &mut result).await;
        }
        let object_held = rig.storage.holds(&keys[0]);
        let _ = sqlx::query("DELETE FROM artifacts WHERE id = $1")
            .bind(fresh)
            .execute(&rig.fx.pool)
            .await;
        rig.teardown().await;

        assert!(held, "the claim reached the gate");
        assert!(
            fresh_left,
            "a row inside its retention window stays in the trash"
        );
        assert!(object_held, "and keeps its bytes");
        assert_eq!(result.artifacts_removed, 1, "the expired row is reclaimed");
    }

    #[test]
    fn budget_and_concurrency_env_values_parse_2524() {
        assert_eq!(parse_gc_budget_value(None), 0);
        assert_eq!(parse_gc_budget_value(Some("")), 0);
        assert_eq!(parse_gc_budget_value(Some(" 500 ")), 500);
        assert_eq!(parse_gc_budget_value(Some("-1")), 0);
        assert_eq!(parse_gc_budget_value(Some("lots")), 0);
        assert_eq!(
            parse_gc_delete_concurrency(None),
            STORAGE_GC_DELETE_CONCURRENCY_DEFAULT
        );
        assert_eq!(parse_gc_delete_concurrency(Some("0")), 1);
        assert_eq!(parse_gc_delete_concurrency(Some("8")), 8);
        assert_eq!(
            parse_gc_delete_concurrency(Some("100000")),
            STORAGE_GC_DELETE_CONCURRENCY_MAX
        );
    }

    #[test]
    fn budget_meter_latches_the_first_stop_2524() {
        let mut result = empty_gc_result(false);
        let mut meter = GcBudgetMeter::new(GcRunBudget {
            max_keys: 1,
            max_bytes: 1,
            max_run_secs: 0,
        });
        assert!(!meter.exhausted(&mut result));
        meter.charge(5);
        assert!(meter.exhausted(&mut result));
        assert_eq!(result.budget_exhausted.as_deref(), Some("keys"));
        meter.charge(5);
        assert!(meter.exhausted(&mut result));
        assert_eq!(result.budget_exhausted.as_deref(), Some("keys"));
        let mut unlimited = GcBudgetMeter::new(GcRunBudget::default());
        for _ in 0..10_000 {
            unlimited.charge(i64::MAX);
        }
        assert!(!unlimited.exhausted(&mut result));
    }
}
