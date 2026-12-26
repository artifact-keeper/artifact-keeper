//! Rendering a hosted RPM repository's repodata: the package rows, the XML
//! documents, and the heal of packages stored without a repodata block.

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::io::Write;
use tracing::{error, info, warn};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::error::map_db_err;
use crate::formats::rpm::RpmHandler;
use crate::services::app_state::SharedState;
use crate::services::rpm_layout;
use crate::services::rpm_metadata::{
    build_rpm_artifact_metadata, is_forbidden_xml_control, is_size_limit_error, parse_rpm_filename,
    rpm_repodata_block, unparseable_block, RepodataBlock, RPM_REPODATA_INFO_VERSION,
    RPM_REPODATA_KEY,
};
use crate::services::rpm_repodata_cache::RenderedRepodata;
use crate::util::metadata_epoch::metadata_epoch;

/// Whether a stored repodata `block` can be rendered as is, rather than
/// re-derived by the heal. v1 blocks predate the source-package flag
/// (#5278); one is still current when it cannot be a source package's (an
/// unparseable marker carries nothing to render with, and a package whose
/// stored header fields name a SOURCERPM was built from one, so its header
/// never sets RPMTAG_SOURCEPACKAGE, unless it is named `.src.rpm`), so only
/// the packages that may be source packages are re-read, not every package
/// stored before the upgrade.
fn repodata_block_is_current(artifact: &RpmArtifact, block: &serde_json::Value) -> bool {
    match block.get("v").and_then(|v| v.as_u64()) {
        Some(RPM_REPODATA_INFO_VERSION) => true,
        Some(1) => {
            block.get("unparseable").is_some()
                || (artifact
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("source_rpm"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
                    && !artifact.path.ends_with(".src.rpm"))
        }
        _ => false,
    }
}

#[allow(dead_code)]
#[derive(sqlx::FromRow)]
pub(crate) struct RpmArtifact {
    pub(crate) id: uuid::Uuid,
    pub(crate) path: String,
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) size_bytes: i64,
    pub(crate) checksum_sha256: String,
    pub(crate) storage_key: String,
    pub(crate) metadata: Option<serde_json::Value>,
    /// Drives the repodata metadata epoch (`<revision>`/`<timestamp>`) so the
    /// render stays a pure function of repository state (#2636).
    pub(crate) updated_at: chrono::DateTime<chrono::Utc>,
}

/// The rows a repodata render describes, in its deterministic total order
/// (#2636). `$1` is the repository id set, `$2` the root prefix.
pub(crate) const REPODATA_ARTIFACTS_SQL: &str = r#"
        SELECT a.id, a.path, a.name, a.version, a.size_bytes, a.checksum_sha256,
               a.storage_key, a.updated_at, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1) AND a.is_deleted = false
          AND a.path LIKE '%.rpm'
          AND starts_with(a.path, $2)
        ORDER BY a.name, a.version, a.path, a.id
        "#;

/// Metadata JSON held in memory at once by a repodata render (#4544). Rows
/// stream from one consistent snapshot and are rendered in batches of about
/// this many bytes of metadata, so peak memory follows the batch, not the
/// root: a root of 2,500 packages with 2.5 GB of file-list metadata used to
/// load all of it (plus every uncompressed document) before the first byte
/// was gzipped. A single package larger than the budget is its own batch.
pub(crate) const RPM_REPODATA_RENDER_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// What a streamed render did, for tests and the render log line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RenderStats {
    pub(crate) packages: usize,
    pub(crate) batches: usize,
    /// Largest batch by estimated metadata bytes.
    pub(crate) max_batch_bytes: usize,
    /// Most rows in one batch.
    pub(crate) max_batch_rows: usize,
}

/// Whether a snapshot render heals packages that lack a current repodata
/// block (#3801) as it reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenderHeal {
    /// Heal inside the snapshot (the on-request render): one request does
    /// everything, at the cost of holding the snapshot across storage reads.
    InSnapshot,
    /// The caller healed beforehand ([`heal_root`], the precomputed
    /// builder); a package still lacking its block only marks the render
    /// incomplete.
    Before,
}

/// A finished [`render_repodata_snapshot`].
pub(crate) struct SnapshotRender<W> {
    pub(crate) docs: RepodataDocs<W>,
    pub(crate) stats: RenderStats,
    /// False when some package's dependency data is missing for a transient
    /// reason (#3801).
    pub(crate) heal_complete: bool,
    /// The earliest heal retry deadline among the rendered packages.
    pub(crate) valid_until: Option<std::time::Instant>,
    /// Live `.rpm` count and latest `updated_at` of the rendered snapshot:
    /// the same values [`repodata_fingerprint`] reads.
    pub(crate) count: i64,
    pub(crate) latest_update: Option<chrono::DateTime<chrono::Utc>>,
}

/// Render the repodata set for the live `.rpm` rows of `repo_ids` under
/// `prefix` into `sinks` (primary, filelists, other) from one snapshot.
///
/// One `REPEATABLE READ` read-only transaction gives the count (the
/// `packages=` attribute every document opens with) and the row stream the
/// same snapshot, so the documents agree with each other exactly as the
/// single-query render did. Rows are accumulated until `batch_bytes` of
/// metadata, then (with [`RenderHeal::InSnapshot`]) healed (#3801), appended
/// to the three gzip streams off the async runtime and dropped.
///
/// The transaction stays open for the whole render, so on a large root it
/// holds back the vacuum horizon (its snapshot xmin) for that long, like any
/// long-running read. It is read-only and takes no row locks; rows changed
/// meanwhile are reclaimed by the first vacuum after it ends. With
/// [`RenderHeal::InSnapshot`] that includes the heal's storage reads; the
/// precomputed builder heals first and renders with [`RenderHeal::Before`].
pub(crate) async fn render_repodata_snapshot<W: Write + Send + 'static>(
    state: &SharedState,
    repo_ids: &[uuid::Uuid],
    prefix: &str,
    batch_bytes: usize,
    spill_bytes: usize,
    sinks: [W; 3],
    heal: RenderHeal,
) -> Result<SnapshotRender<W>, Response> {
    use futures::TryStreamExt;

    let render_failed = |e: tokio::task::JoinError| {
        error!(error = %e, "RPM repodata render task failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to render repository metadata",
        )
            .into_response()
    };

    let mut tx = state.db.begin().await.map_err(map_db_err)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
    let (count, latest_update): (i64, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        r#"
        SELECT COUNT(*), MAX(a.updated_at)
        FROM artifacts a
        WHERE a.repository_id = ANY($1) AND a.is_deleted = false
          AND a.path LIKE '%.rpm'
          AND starts_with(a.path, $2)
        "#,
    )
    .bind(repo_ids)
    .bind(prefix)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_db_err)?;

    let mut writer = Some(RepodataWriter::with_sinks(
        usize::try_from(count).unwrap_or(0),
        prefix,
        spill_bytes,
        sinks,
    ));
    let mut stats = RenderStats::default();
    let mut heal_complete = true;
    let mut valid_until: Option<std::time::Instant> = None;
    let mut batch: Vec<RpmArtifact> = Vec::new();
    let mut held = 0usize;
    {
        let mut rows = sqlx::query_as::<_, RpmArtifact>(REPODATA_ARTIFACTS_SQL)
            .bind(repo_ids)
            .bind(prefix)
            .fetch(&mut *tx);
        loop {
            let row = rows.try_next().await.map_err(map_db_err)?;
            let done = row.is_none();
            if let Some(row) = row {
                held += row.metadata.as_ref().map_or(0, json_weight);
                batch.push(row);
            }
            if batch.is_empty() {
                // Only reachable at the end of the stream.
                break;
            }
            if !done && held < batch_bytes {
                continue;
            }
            let mut rows_now = std::mem::take(&mut batch);
            stats.batches += 1;
            stats.packages += rows_now.len();
            stats.max_batch_bytes = stats.max_batch_bytes.max(held);
            stats.max_batch_rows = stats.max_batch_rows.max(rows_now.len());
            held = 0;
            heal_complete &= match heal {
                RenderHeal::InSnapshot => heal_rpm_repodata_info(state, &mut rows_now).await,
                RenderHeal::Before => !rows_now.iter().any(needs_repodata_heal),
            };
            valid_until = match (valid_until, earliest_retry_deadline(&rows_now)) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let mut w = writer.take().expect("writer present between batches");
            writer = Some(
                tokio::task::spawn_blocking(move || {
                    w.push_batch(&rows_now);
                    w
                })
                .await
                .map_err(render_failed)?,
            );
            if done {
                break;
            }
        }
    }
    // Read-only: ending the transaction releases the snapshot.
    let _ = tx.rollback().await;
    if i64::try_from(stats.packages).ok() != Some(count) {
        // One snapshot answers both queries, so this cannot happen; if it
        // ever does, refuse the render rather than serve documents whose
        // `packages=` disagrees with their contents.
        error!(
            counted = count,
            streamed = stats.packages,
            "RPM repodata render: row count changed within one snapshot"
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to render repository metadata",
        )
            .into_response());
    }

    let w = writer.take().expect("writer present after the last batch");
    let docs = tokio::task::spawn_blocking(move || w.finish_docs())
        .await
        .map_err(render_failed)?
        .map_err(|e| {
            error!(error = %e, "RPM repodata render: writing a document failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to render repository metadata",
            )
                .into_response()
        })?;
    Ok(SnapshotRender {
        docs,
        stats,
        heal_complete,
        valid_until,
        count,
        latest_update,
    })
}

/// Rows of `repo_id` under `prefix` that may lack a current repodata block,
/// a page at a time in id order. A superset of [`needs_repodata_heal`]
/// (which the heal rechecks), so only those rows' metadata is transferred.
/// The version test mirrors [`repodata_block_is_current`]: a v1 block that
/// cannot be a source package's is not a candidate (#5278).
pub(crate) const HEAL_CANDIDATES_SQL: &str = r#"
        SELECT a.id, a.path, a.name, a.version, a.size_bytes, a.checksum_sha256,
               a.storage_key, a.updated_at, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1 AND a.is_deleted = false
          AND a.path LIKE '%.rpm'
          AND starts_with(a.path, $2)
          AND a.id > $3
          AND (am.metadata IS NULL
               OR jsonb_typeof(am.metadata -> 'repodata') IS DISTINCT FROM 'object'
               OR ((am.metadata -> 'repodata' -> 'v') IS DISTINCT FROM to_jsonb(2)
                   AND NOT ((am.metadata -> 'repodata' -> 'v') = to_jsonb(1)
                            AND ((am.metadata -> 'repodata') ? 'unparseable'
                                 OR (COALESCE(am.metadata ->> 'source_rpm', '') <> ''
                                     AND a.path NOT LIKE '%.src.rpm'))))
               OR (am.metadata -> 'repodata') ? 'retry_after')
        ORDER BY a.id
        LIMIT $4
        "#;

/// Rows healed per page by [`heal_root`].
pub(crate) const HEAL_PAGE_ROWS: i64 = 256;

/// Heal (#3801) every package of `repo_id` under `prefix` that lacks a
/// current repodata block, outside any snapshot: plain reads, then the
/// storage reads and the per-package writes, page by page (#4544). The
/// precomputed builder runs this before it opens the snapshot it renders
/// from, so the render does no storage reads and holds no second database
/// connection. Returns `false` when some package could not be settled for a
/// transient reason.
pub(crate) async fn heal_root(
    state: &SharedState,
    repo_id: uuid::Uuid,
    prefix: &str,
) -> Result<bool, sqlx::Error> {
    let mut after = uuid::Uuid::nil();
    let mut complete = true;
    loop {
        let mut page: Vec<RpmArtifact> = sqlx::query_as(HEAL_CANDIDATES_SQL)
            .bind(repo_id)
            .bind(prefix)
            .bind(after)
            .bind(HEAL_PAGE_ROWS)
            .fetch_all(&state.db)
            .await?;
        let Some(last) = page.last() else {
            return Ok(complete);
        };
        after = last.id;
        let full = page.len() as i64 == HEAL_PAGE_ROWS;
        complete &= heal_rpm_repodata_info(state, &mut page).await;
        if !full {
            return Ok(complete);
        }
    }
}

/// Approximate in-memory weight of a metadata document: its string and key
/// bytes plus a fixed cost per value. Only used to size render batches.
pub(crate) fn json_weight(value: &serde_json::Value) -> usize {
    const NODE: usize = 16;
    match value {
        serde_json::Value::String(s) => NODE + s.len(),
        serde_json::Value::Array(items) => NODE + items.iter().map(json_weight).sum::<usize>(),
        serde_json::Value::Object(map) => {
            NODE + map
                .iter()
                .map(|(k, v)| k.len() + json_weight(v))
                .sum::<usize>()
        }
        _ => NODE,
    }
}

/// Upper bound on the header prefix read back from storage when healing a
/// package's repodata block: the most a within-limits package's headers can
/// span, so a hostile size field cannot turn a render into a larger read.
pub(crate) const RPM_HEAL_HEADER_LIMIT: usize = crate::formats::rpm::RPM_HEADER_READ_MAX;

/// Storage reads in flight while healing one render.
const RPM_HEAL_CONCURRENCY: usize = 8;

/// The instant the earliest retryable marker among `artifacts` falls due:
/// a render describing such a package must not outlive it, or a stable
/// repository would never retry the package (#3801).
fn earliest_retry_deadline(artifacts: &[RpmArtifact]) -> Option<std::time::Instant> {
    let now = chrono::Utc::now().timestamp();
    artifacts
        .iter()
        .filter_map(|a| {
            a.metadata
                .as_ref()?
                .get(RPM_REPODATA_KEY)?
                .get("retry_after")?
                .as_i64()
        })
        // Only deadlines still ahead: an expired marker whose re-heal failed
        // again must not pin the render's validity to "now".
        .filter(|&due| due > now)
        .min()
        .map(|due| {
            std::time::Instant::now()
                + std::time::Duration::from_secs(u64::try_from(due - now).unwrap_or(0))
        })
}

/// Whether `artifact` still needs its repodata block derived: no block of
/// the current version, neither real nor an "unparseable" marker.
pub(crate) fn needs_repodata_heal(artifact: &RpmArtifact) -> bool {
    needs_repodata_heal_at(artifact, chrono::Utc::now().timestamp())
}

pub(crate) fn needs_repodata_heal_at(artifact: &RpmArtifact, now: i64) -> bool {
    let Some(block) = artifact
        .metadata
        .as_ref()
        .and_then(|m| m.get(RPM_REPODATA_KEY))
    else {
        return true;
    };
    if !repodata_block_is_current(artifact, block) {
        return true;
    }
    // A marker written after repeated TRANSIENT failures (storage down,
    // object unreadable) is retried once it is old enough; a deterministic
    // one (the header itself is unusable) never is.
    block
        .get("retry_after")
        .and_then(|t| t.as_i64())
        .is_some_and(|t| now >= t)
}

/// Consecutive transient heal failures after which a package is settled
/// with a retryable marker (retried after [`RPM_HEAL_RETRY_SECS`]) instead
/// of keeping its repository's renders uncacheable.
pub(crate) const RPM_HEAL_MAX_TRANSIENT_FAILURES: i64 = 5;

/// Delay before a package settled by transient failures is retried.
const RPM_HEAL_RETRY_SECS: i64 = 24 * 60 * 60;

/// Metadata key counting consecutive transient heal failures.
const RPM_HEAL_FAILURES_KEY: &str = "repodata_heal_failures";

/// Packages stored before #3801 (or pushed through a path that could not see
/// the whole header) carry no current [`RPM_REPODATA_KEY`] block, so their
/// `primary.xml` entry would declare no dependencies. Re-derive the block from
/// the stored package's header — a ranged read of the first few KiB, not the
/// payload — and render with it.
///
/// Each package's block is persisted as soon as its own read and parse
/// finish, so a render cancelled half-way (a client timing out on a large
/// legacy repository) keeps its progress. A package whose header is
/// malformed, over the limits or missing from storage gets a persisted
/// "unparseable" marker and is never re-read. Returns `false` when any
/// package could not be settled for a transient reason (storage or database
/// error): that render still serves, but must not be cached, so the next
/// request retries instead of pinning dependency-less metadata. Persisting
/// does not touch `artifacts.updated_at`, so the fingerprint does not move
/// (at positive depth, migration 247's metadata trigger ignores exactly these
/// bookkeeping writes, #4216).
pub(crate) async fn heal_rpm_repodata_info(
    state: &SharedState,
    artifacts: &mut [RpmArtifact],
) -> bool {
    use futures::StreamExt;

    let stale: Vec<usize> = artifacts
        .iter()
        .enumerate()
        .filter(|(_, a)| needs_repodata_heal(a))
        .map(|(i, _)| i)
        .collect();
    if stale.is_empty() {
        return true;
    }

    let ids: Vec<uuid::Uuid> = stale.iter().map(|&i| artifacts[i].id).collect();
    let rows = match sqlx::query(
        "SELECT a.id, r.storage_backend, r.storage_path \
         FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
         WHERE a.id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "RPM repodata heal: storage lookup failed");
            return false;
        }
    };
    let locations: std::collections::HashMap<uuid::Uuid, crate::storage::StorageLocation> = rows
        .iter()
        .filter_map(|r| {
            use sqlx::Row;
            Some((
                r.try_get("id").ok()?,
                crate::storage::StorageLocation {
                    backend: r.try_get("storage_backend").ok()?,
                    path: r.try_get("storage_path").ok()?,
                },
            ))
        })
        .collect();

    let mut complete = true;
    let mut jobs = Vec::with_capacity(stale.len());
    for i in stale {
        let a = &artifacts[i];
        let Some(location) = locations.get(&a.id).cloned() else {
            complete = false;
            continue;
        };
        jobs.push(HealJob {
            index: i,
            artifact_id: a.id,
            filename: a.path.rsplit('/').next().unwrap_or(&a.path).to_string(),
            storage_key: a.storage_key.clone(),
            size_bytes: a.size_bytes,
            location,
            metadata: a.metadata.clone().filter(|m| m.is_object()),
        });
    }
    let results: Vec<(usize, Option<serde_json::Value>, bool)> = futures::stream::iter(jobs)
        .map(|job| heal_one(state, job))
        .buffer_unordered(RPM_HEAL_CONCURRENCY)
        .collect()
        .await;

    let mut healed = 0usize;
    for (i, metadata, settled) in results {
        complete &= settled;
        if let Some(metadata) = metadata {
            artifacts[i].metadata = Some(metadata);
            healed += 1;
        }
    }
    if healed > 0 {
        info!(
            healed,
            "RPM repodata: derived dependency metadata for stored packages (#3801)"
        );
    }
    complete
}

struct HealJob {
    index: usize,
    artifact_id: uuid::Uuid,
    filename: String,
    storage_key: String,
    size_bytes: i64,
    location: crate::storage::StorageLocation,
    metadata: Option<serde_json::Value>,
}

/// Heal one package: read its header, derive the block off the async
/// runtime, persist it. Returns the metadata to render with (when a block
/// was derived) and whether the package is settled (persisted).
async fn heal_one(state: &SharedState, job: HealJob) -> (usize, Option<serde_json::Value>, bool) {
    let block_and_base = match read_rpm_header_prefix(
        state,
        &job.location,
        &job.storage_key,
        job.size_bytes,
    )
    .await
    {
        Ok(prefix) => {
            let (filename, needs_base) = (job.filename.clone(), job.metadata.is_none());
            tokio::task::spawn_blocking(move || {
                let block = match rpm_repodata_block(&prefix, false) {
                    RepodataBlock::Info(b) | RepodataBlock::Unparseable(b) => b,
                    RepodataBlock::OverLimit(reason) => unparseable_block(&reason),
                    RepodataBlock::Pending => unparseable_block("RPM header incomplete"),
                };
                // A row with no metadata at all also gets the NEVRA/text
                // fields the upload would have recorded, where they parse.
                let base = needs_base
                    .then(|| {
                        build_rpm_artifact_metadata(&filename, &prefix)
                            .ok()
                            .flatten()
                    })
                    .flatten();
                (block, base)
            })
            .await
            .ok()
        }
        Err(HeaderRead::Permanent(reason)) => Some((unparseable_block(&reason), None)),
        Err(HeaderRead::Transient(reason)) => {
            metrics::counter!("ak_rpm_repodata_heal_transient_failures_total").increment(1);
            warn!(artifact_id = %job.artifact_id, %reason, "RPM repodata heal: header read failed");
            None
        }
    };
    let Some((block, base)) = block_and_base else {
        let settled = record_transient_heal_failure(&state.db, job.artifact_id).await;
        return (job.index, None, settled);
    };

    let mut metadata = job
        .metadata
        .or(base)
        .unwrap_or_else(|| serde_json::json!({ "filename": job.filename }));
    metadata[RPM_REPODATA_KEY] = block;
    match persist_repodata_block(&state.db, job.artifact_id, &metadata).await {
        Ok(()) => (job.index, Some(metadata), true),
        Err(e) if is_size_limit_error(&e) => {
            // Too large to store: settle it as unparseable rather than
            // re-deriving (and rendering) the oversized block every time.
            let reason = format!("repodata block too large to store: {e}");
            metadata[RPM_REPODATA_KEY] = unparseable_block(&reason);
            let settled = persist_repodata_block(&state.db, job.artifact_id, &metadata)
                .await
                .is_ok();
            (job.index, Some(metadata), settled)
        }
        Err(e) => {
            warn!(artifact_id = %job.artifact_id, error = %e, "RPM repodata heal: persist failed");
            (job.index, Some(metadata), false)
        }
    }
}

/// Merge `metadata`'s repodata block into the artifact's row (inserting the
/// whole value when there is no row): a concurrent writer of any other key
/// is not overwritten with this render's stale copy, and the transient
/// failure counter is cleared.
async fn persist_repodata_block(
    db: &sqlx::PgPool,
    artifact_id: uuid::Uuid,
    metadata: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         VALUES ($1, 'rpm', $2) \
         ON CONFLICT (artifact_id) DO UPDATE SET metadata = CASE \
             WHEN jsonb_typeof(artifact_metadata.metadata) = 'object' \
             THEN (artifact_metadata.metadata - $4::text) \
                  || jsonb_build_object($3::text, EXCLUDED.metadata -> $3::text) \
             ELSE EXCLUDED.metadata END",
    )
    .bind(artifact_id)
    .bind(metadata)
    .bind(RPM_REPODATA_KEY)
    .bind(RPM_HEAL_FAILURES_KEY)
    .execute(db)
    .await
    .map(|_| ())
}

/// Count one transient heal failure for `artifact_id`. After
/// [`RPM_HEAL_MAX_TRANSIENT_FAILURES`] in a row the package is settled with
/// a marker that is retried after [`RPM_HEAL_RETRY_SECS`], so one unreadable
/// object cannot keep its repository (and every virtual repository over
/// it) re-rendering. Returns whether the package is now settled.
async fn record_transient_heal_failure(db: &sqlx::PgPool, artifact_id: uuid::Uuid) -> bool {
    let failures: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         VALUES ($1, 'rpm', jsonb_build_object($2::text, 1)) \
         ON CONFLICT (artifact_id) DO UPDATE SET metadata = CASE \
             WHEN jsonb_typeof(artifact_metadata.metadata) = 'object' \
             THEN artifact_metadata.metadata || jsonb_build_object($2::text, \
                  COALESCE((artifact_metadata.metadata ->> $2::text)::bigint, 0) + 1) \
             ELSE jsonb_build_object($2::text, 1) END \
         RETURNING (metadata ->> $2::text)::bigint",
    )
    .bind(artifact_id)
    .bind(RPM_HEAL_FAILURES_KEY)
    .fetch_one(db)
    .await;
    let Ok(failures) = failures else {
        return false;
    };
    if failures < RPM_HEAL_MAX_TRANSIENT_FAILURES {
        return false;
    }
    metrics::counter!("ak_rpm_repodata_heal_retry_markers_total").increment(1);
    warn!(
        artifact_id = %artifact_id,
        failures,
        "RPM repodata heal: package unreadable, retried in {RPM_HEAL_RETRY_SECS}s"
    );
    let mut marker = unparseable_block(&format!(
        "stored package unreadable after {failures} attempts"
    ));
    marker["retry_after"] = serde_json::json!(chrono::Utc::now().timestamp() + RPM_HEAL_RETRY_SECS);
    let metadata = serde_json::json!({ RPM_REPODATA_KEY: marker });
    persist_repodata_block(db, artifact_id, &metadata)
        .await
        .is_ok()
}

/// Why a stored package's header could not be read back.
#[derive(Debug)]
pub(crate) enum HeaderRead {
    /// Retrying cannot help (corrupt size, a header that keeps growing):
    /// record the package as unparseable.
    Permanent(String),
    /// Storage unavailable, erroring, or the object missing (a mount blip or
    /// a storage migration looks exactly like that): retry on a later
    /// render, up to [`RPM_HEAL_MAX_TRANSIENT_FAILURES`] times in a row.
    Transient(String),
}

/// Read just enough of a stored package to cover its lead, signature header
/// and main header, growing the ranged read as the header sizes are learned.
async fn read_rpm_header_prefix(
    state: &SharedState,
    location: &crate::storage::StorageLocation,
    key: &str,
    size_bytes: i64,
) -> Result<Bytes, HeaderRead> {
    let storage = state
        .storage_for_repo(location)
        .map_err(|e| HeaderRead::Transient(e.to_string()))?;
    read_rpm_header_prefix_from(storage.as_ref(), key, size_bytes).await
}

/// [`read_rpm_header_prefix`] against an already-resolved backend. A header
/// that would need more than the stored size or [`RPM_HEAL_HEADER_LIMIT`]
/// stops the growth; the short prefix is returned and fails to parse.
pub(crate) async fn read_rpm_header_prefix_from(
    storage: &dyn crate::storage::StorageBackend,
    key: &str,
    size_bytes: i64,
) -> Result<Bytes, HeaderRead> {
    let size = usize::try_from(size_bytes)
        .map_err(|_| HeaderRead::Permanent("negative recorded package size".into()))?;
    let mut want = size.min(64 * 1024);
    for _ in 0..4 {
        let bytes = storage
            .get_range(key, 0, want)
            .await
            .map_err(|e| HeaderRead::Transient(e.to_string()))?;
        match RpmHandler::header_bytes_needed(&bytes) {
            Some(needed)
                if needed > bytes.len()
                    && needed > want
                    && needed <= size
                    && needed <= RPM_HEAL_HEADER_LIMIT =>
            {
                want = needed;
            }
            _ => return Ok(bytes),
        }
    }
    Err(HeaderRead::Permanent(
        "RPM header size did not converge".into(),
    ))
}

/// Uncompressed bytes a document buffers before it starts compressing
/// (#4544). A document that stays under this is gzipped in one call, exactly
/// as the whole-catalogue render did, so typical repositories keep
/// byte-identical compressed files across the upgrade (and across replicas
/// of mixed versions during a rolling one). Past it the buffer is handed to
/// the encoder and later writes stream through: the zlib-rs backend's output
/// depends on how its input is split, so a document that large gets new
/// (still deterministic) compressed bytes, which only the repositories that
/// could not render before reach.
pub(crate) const RPM_REPODATA_DOC_SPILL_BYTES: usize = 32 * 1024 * 1024;

/// A [`Write`] that forwards to `inner` and keeps the SHA-256 and length of
/// everything written, so a compressed document's `repomd.xml` checksum and
/// size are known without holding the document (#4544).
pub(crate) struct DigestSink<W> {
    inner: W,
    sha256: Sha256,
    len: usize,
}

impl<W: Write> DigestSink<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            sha256: Sha256::new(),
            len: 0,
        }
    }
}

impl<W: Write> Write for DigestSink<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.sha256.update(&buf[..n]);
        self.len += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// One compressed index document being written: the uncompressed bytes
/// buffered so far (up to [`RPM_REPODATA_DOC_SPILL_BYTES`]) or the gzip
/// stream they spilled into, plus the running checksum and size of the
/// uncompressed (open) bytes. A render therefore never materialises a large
/// uncompressed document (#4544).
///
/// The compressed bytes go to `W`: a `Vec<u8>` for the on-request render, a
/// spool file for the precomputed builder. The gzip output depends only on
/// how the input is split, never on the sink, so both produce the same bytes.
/// The first write error is kept and returned by [`XmlDocStream::finish`].
struct XmlDocStream<W: Write> {
    pending: Vec<u8>,
    sink: Option<W>,
    gz: Option<GzEncoder<DigestSink<W>>>,
    open_sha256: Sha256,
    open_size: usize,
    spill_bytes: usize,
    error: Option<std::io::Error>,
}

/// A finished [`XmlDocStream`]: the sink holding the gzipped bytes and the
/// four values `repomd.xml` advertises for them.
pub(crate) struct FinishedDoc<W> {
    pub(crate) sink: W,
    pub(crate) size: usize,
    sha256: String,
    open_sha256: String,
    open_size: usize,
}

impl<W: Write> XmlDocStream<W> {
    fn new(sink: W, spill_bytes: usize) -> Self {
        Self {
            pending: Vec::new(),
            sink: Some(sink),
            gz: None,
            open_sha256: Sha256::new(),
            open_size: 0,
            spill_bytes,
            error: None,
        }
    }

    fn write(&mut self, xml: &str) {
        if self.error.is_some() {
            return;
        }
        self.open_sha256.update(xml.as_bytes());
        self.open_size += xml.len();
        let result = match self.gz.as_mut() {
            Some(gz) => gz.write_all(xml.as_bytes()),
            None => {
                self.pending.extend_from_slice(xml.as_bytes());
                if self.pending.len() > self.spill_bytes {
                    let sink = self.sink.take().expect("sink present before the spill");
                    let mut gz = GzEncoder::new(DigestSink::new(sink), Compression::default());
                    let result = gz.write_all(&self.pending);
                    self.pending = Vec::new();
                    self.gz = Some(gz);
                    result
                } else {
                    Ok(())
                }
            }
        };
        if let Err(e) = result {
            self.error = Some(e);
        }
    }

    fn finish(self) -> std::io::Result<FinishedDoc<W>> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let digest = match self.gz {
            Some(gz) => gz.finish()?,
            None => {
                // One call, exactly as `gzip_bytes` compresses.
                let sink = self.sink.expect("sink present without a spill");
                let mut gz = GzEncoder::new(DigestSink::new(sink), Compression::default());
                gz.write_all(&self.pending)?;
                gz.finish()?
            }
        };
        Ok(FinishedDoc {
            size: digest.len,
            sha256: format!("{:x}", digest.sha256.finalize()),
            open_sha256: format!("{:x}", self.open_sha256.finalize()),
            open_size: self.open_size,
            sink: digest.inner,
        })
    }
}

/// The documents of one finished render: `repomd.xml` and the sinks holding
/// the compressed primary, filelists and other documents it describes.
pub(crate) struct RepodataDocs<W> {
    pub(crate) repomd_xml: String,
    pub(crate) primary: FinishedDoc<W>,
    pub(crate) filelists: FinishedDoc<W>,
    pub(crate) other: FinishedDoc<W>,
}

/// Incremental writer for one repodata set (#4544). The package count is
/// fixed up front (it is the `packages=` attribute of each document's
/// opening element); packages are then appended in batches, each document
/// gzipped and hashed as it grows, and [`RepodataWriter::finish`] closes the
/// documents and builds the `repomd.xml` that describes them. Every package
/// is one write to each document whatever the batching, so the output is a
/// pure function of the rows (#2636); the uncompressed documents are exactly
/// what the whole-slice generators build, and a document under
/// [`RPM_REPODATA_DOC_SPILL_BYTES`] compresses to exactly the same bytes.
pub(crate) struct RepodataWriter<W: Write = Vec<u8>> {
    prefix: String,
    primary: XmlDocStream<W>,
    filelists: XmlDocStream<W>,
    other: XmlDocStream<W>,
    /// Most recent `updated_at` seen: the metadata epoch (#2636).
    latest_update: Option<chrono::DateTime<chrono::Utc>>,
    /// Scratch buffer reused for each package's elements.
    scratch: String,
}

impl RepodataWriter<Vec<u8>> {
    pub(crate) fn new(packages: usize, prefix: &str) -> Self {
        Self::with_spill(packages, prefix, RPM_REPODATA_DOC_SPILL_BYTES)
    }

    pub(crate) fn with_spill(packages: usize, prefix: &str, spill_bytes: usize) -> Self {
        Self::with_sinks(
            packages,
            prefix,
            spill_bytes,
            [Vec::new(), Vec::new(), Vec::new()],
        )
    }

    pub(crate) fn finish(self) -> RenderedRepodata {
        let docs = self.finish_docs().expect("in-memory repodata write failed");
        RenderedRepodata {
            repomd_xml: Bytes::from(docs.repomd_xml),
            primary_gz: Bytes::from(docs.primary.sink),
            filelists_gz: Bytes::from(docs.filelists.sink),
            other_gz: Bytes::from(docs.other.sink),
            cacheable: true,
            valid_until: None,
        }
    }
}

impl<W: Write> RepodataWriter<W> {
    /// A writer whose primary, filelists and other documents (in that order)
    /// are compressed into `sinks`.
    pub(crate) fn with_sinks(
        packages: usize,
        prefix: &str,
        spill_bytes: usize,
        [primary, filelists, other]: [W; 3],
    ) -> Self {
        let mut writer = Self {
            prefix: prefix.to_string(),
            primary: XmlDocStream::new(primary, spill_bytes),
            filelists: XmlDocStream::new(filelists, spill_bytes),
            other: XmlDocStream::new(other, spill_bytes),
            latest_update: None,
            scratch: String::new(),
        };
        writer.primary.write(&primary_xml_header(packages));
        writer.filelists.write(&filelists_xml_header(packages));
        writer.other.write(&other_xml_header(packages));
        writer
    }

    /// Append `artifacts` (already in the render order) to all three
    /// documents. The stored repodata blocks are deserialized once per
    /// batch and shared by the three generators.
    pub(crate) fn push_batch(&mut self, artifacts: &[RpmArtifact]) {
        let infos = repodata_infos(artifacts);
        for (artifact, info) in artifacts.iter().zip(&infos) {
            self.scratch.clear();
            push_primary_package(&mut self.scratch, artifact, info, &self.prefix);
            self.primary.write(&self.scratch);
            self.scratch.clear();
            push_filelists_package(&mut self.scratch, artifact, info);
            self.filelists.write(&self.scratch);
            self.scratch.clear();
            push_other_package(&mut self.scratch, artifact, info);
            self.other.write(&self.scratch);
        }
        self.latest_update =
            metadata_epoch_max(self.latest_update, artifacts.iter().map(|a| a.updated_at));
    }

    pub(crate) fn finish_docs(mut self) -> std::io::Result<RepodataDocs<W>> {
        self.primary.write("</metadata>\n");
        self.filelists.write("</filelists>\n");
        self.other.write("</otherdata>\n");
        let primary = self.primary.finish()?;
        let filelists = self.filelists.finish()?;
        let other = self.other.finish()?;

        let updateinfo = updateinfo_document();

        // #2636: the metadata epoch is derived from repository *state*, never
        // from the clock. `repomd.xml` and `repomd.xml.asc` render this
        // document independently, one request apart, and the client verifies
        // the signature from the second render against the bytes of the
        // first. See the `metadata_epoch` module docs.
        let timestamp = metadata_epoch(self.latest_update).timestamp();
        let repomd_xml = repomd_document(timestamp, [&primary, &filelists, &other], &updateinfo);
        Ok(RepodataDocs {
            repomd_xml,
            primary,
            filelists,
            other,
        })
    }
}

/// `updateinfo.xml.gz` (an empty advisory list) and the values `repomd.xml`
/// advertises for it. Constant, so it is rendered per request and never
/// stored.
struct UpdateinfoDoc {
    gz: Vec<u8>,
    sha256: String,
    open_sha256: String,
    open_size: usize,
}

fn updateinfo_document() -> UpdateinfoDoc {
    let xml = generate_updateinfo_xml();
    let gz = gzip_bytes(xml.as_bytes());
    UpdateinfoDoc {
        sha256: sha256_hex(&gz),
        open_sha256: sha256_hex(xml.as_bytes()),
        open_size: xml.len(),
        gz,
    }
}

/// `repomd.xml` for one rendered set: the checksums and sizes of the
/// primary, filelists and other documents (in that order) and of
/// `updateinfo.xml.gz`.
fn repomd_document<W>(
    timestamp: i64,
    [primary, filelists, other]: [&FinishedDoc<W>; 3],
    updateinfo: &UpdateinfoDoc,
) -> String {
    let (updateinfo_sha256, updateinfo_open_sha256, updateinfo_open_size) = (
        &updateinfo.sha256,
        &updateinfo.open_sha256,
        updateinfo.open_size,
    );
    let (primary_sha256, primary_open_sha256, primary_open_size) =
        (&primary.sha256, &primary.open_sha256, primary.open_size);
    let (filelists_sha256, filelists_open_sha256, filelists_open_size) = (
        &filelists.sha256,
        &filelists.open_sha256,
        filelists.open_size,
    );
    let (other_sha256, other_open_sha256, other_open_size) =
        (&other.sha256, &other.open_sha256, other.open_size);
    let repomd_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>{timestamp}</revision>
  <data type="primary">
    <location href="repodata/primary.xml.gz"/>
    <checksum type="sha256">{primary_sha256}</checksum>
    <open-checksum type="sha256">{primary_open_sha256}</open-checksum>
    <timestamp>{timestamp}</timestamp>
    <size>{primary_size}</size>
    <open-size>{primary_open_size}</open-size>
  </data>
  <data type="filelists">
    <location href="repodata/filelists.xml.gz"/>
    <checksum type="sha256">{filelists_sha256}</checksum>
    <open-checksum type="sha256">{filelists_open_sha256}</open-checksum>
    <timestamp>{timestamp}</timestamp>
    <size>{filelists_size}</size>
    <open-size>{filelists_open_size}</open-size>
  </data>
  <data type="other">
    <location href="repodata/other.xml.gz"/>
    <checksum type="sha256">{other_sha256}</checksum>
    <open-checksum type="sha256">{other_open_sha256}</open-checksum>
    <timestamp>{timestamp}</timestamp>
    <size>{other_size}</size>
    <open-size>{other_open_size}</open-size>
  </data>
  <data type="updateinfo">
    <location href="repodata/updateinfo.xml.gz"/>
    <checksum type="sha256">{updateinfo_sha256}</checksum>
    <open-checksum type="sha256">{updateinfo_open_sha256}</open-checksum>
    <timestamp>{timestamp}</timestamp>
    <size>{updateinfo_size}</size>
    <open-size>{updateinfo_open_size}</open-size>
  </data>
</repomd>
"#,
        primary_sha256 = primary_sha256,
        primary_open_sha256 = primary_open_sha256,
        filelists_sha256 = filelists_sha256,
        filelists_open_sha256 = filelists_open_sha256,
        other_sha256 = other_sha256,
        other_open_sha256 = other_open_sha256,
        updateinfo_sha256 = updateinfo_sha256,
        updateinfo_open_sha256 = updateinfo_open_sha256,
        timestamp = timestamp,
        primary_size = primary.size,
        primary_open_size = primary_open_size,
        filelists_size = filelists.size,
        filelists_open_size = filelists_open_size,
        other_size = other.size,
        other_open_size = other_open_size,
        updateinfo_size = updateinfo.gz.len(),
        updateinfo_open_size = updateinfo_open_size,
    );

    repomd_xml
}

/// The later of `current` and the newest of `more`.
fn metadata_epoch_max(
    current: Option<chrono::DateTime<chrono::Utc>>,
    more: impl Iterator<Item = chrono::DateTime<chrono::Utc>>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    current.into_iter().chain(more).max()
}

/// Build the artifact path for an RPM package.
pub(crate) fn build_rpm_artifact_path(filename: &str) -> String {
    format!("packages/{}", filename)
}

/// Each artifact's current repodata block, deserialized once.
pub(crate) fn repodata_infos(
    artifacts: &[RpmArtifact],
) -> Vec<Option<crate::formats::rpm::RpmRepodataInfo>> {
    artifacts.iter().map(rpm_repodata_info).collect()
}

/// The opening of `primary.xml` for a document listing `packages` packages.
pub(crate) fn primary_xml_header(packages: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="{}">
"#,
        packages
    )
}

/// The arch a package is listed under: `src` for a source package, whatever
/// its stored arch says (#5278). Packages stored before 1.11.12 recorded an
/// SRPM's header ARCH (the build host's) as their arch; the healed repodata
/// block knows better.
fn package_arch(stored: String, info: Option<&crate::formats::rpm::RpmRepodataInfo>) -> String {
    if info.is_some_and(|i| i.source) {
        crate::formats::rpm::RPM_SOURCE_ARCH.to_string()
    } else {
        stored
    }
}

/// Append one package's `primary.xml` element. Shared by the whole-slice generator
/// and the streaming render (#4544), so both emit the same bytes.
pub(crate) fn push_primary_package(
    xml: &mut String,
    artifact: &RpmArtifact,
    info: &Option<crate::formats::rpm::RpmRepodataInfo>,
    prefix: &str,
) {
    let filename = artifact.path.rsplit('/').next().unwrap_or(&artifact.path);

    // Extract metadata from artifact_metadata if available, else parse filename
    let (name, version, release, arch, summary) = if let Some(ref meta) = artifact.metadata {
        (
            meta.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&artifact.name)
                .to_string(),
            meta.get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_string(),
            meta.get("release")
                .and_then(|v| v.as_str())
                .unwrap_or("1")
                .to_string(),
            meta.get("arch")
                .and_then(|v| v.as_str())
                .unwrap_or("noarch")
                .to_string(),
            meta.get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        )
    } else if let Some((n, v, r, a)) = parse_rpm_filename(filename) {
        (n, v, r, a, String::new())
    } else {
        (
            artifact.name.clone(),
            artifact.version.clone().unwrap_or_else(|| "0".to_string()),
            "1".to_string(),
            "noarch".to_string(),
            String::new(),
        )
    };
    let arch = package_arch(arch, info.as_ref());

    // Header-derived fields recorded at upload time (#2588). Blank when the
    // artifact predates header extraction or the header was unparseable.
    let meta_str = |key: &str| -> String {
        artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let description = meta_str("description");
    let url = meta_str("url");
    let license = meta_str("license");
    let source_rpm = meta_str("source_rpm");

    // The hosted RPM route serves packages under `packages/<file>` (see the
    // `/rpm/{repo}/{path}` handler). Artifacts uploaded through the native
    // RPM PUT already carry a `packages/`-prefixed path, but ones pushed via
    // the generic upload flow are stored at their bare path. Emit a location
    // that always matches the download route so both upload paths resolve.
    let location = if !prefix.is_empty() {
        rpm_layout::location_href(
            artifact
                .path
                .strip_prefix(prefix)
                .expect("query scoped to root"),
        )
    } else if artifact.path.starts_with("packages/") {
        artifact.path.clone()
    } else {
        build_rpm_artifact_path(filename)
    };

    // Header-derived repodata block (#3801): dependencies, file list,
    // sizes, header range. Absent only for packages whose header could
    // not be parsed at upload and has not been healed since.
    // Header-derived block, deserialized once per render.
    let info = info.as_ref();
    let epoch = info.and_then(|i| i.epoch).unwrap_or(0);
    let group = meta_str("group");

    // Element order is createrepo_c's: name, arch, version, checksum,
    // summary, description, packager, url, time, size, location, format.
    xml.push_str("  <package type=\"rpm\">\n");
    xml.push_str(&format!("    <name>{}</name>\n", xml_escape(&name)));
    xml.push_str(&format!("    <arch>{}</arch>\n", xml_escape(&arch)));
    xml.push_str(&format!(
        "    <version epoch=\"{epoch}\" ver=\"{}\" rel=\"{}\"/>\n",
        xml_escape(&version),
        xml_escape(&release),
    ));
    xml.push_str(&format!(
        "    <checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>\n",
        artifact.checksum_sha256
    ));
    xml.push_str(&format!(
        "    <summary>{}</summary>\n",
        xml_escape(&summary)
    ));
    xml.push_str(&format!(
        "    <description>{}</description>\n",
        xml_escape(&description)
    ));
    // createrepo_c writes <packager>, <url>, <rpm:vendor>, <rpm:group>
    // and <rpm:buildhost> even when the header has no value (empty).
    let packager = info.and_then(|i| i.packager.as_deref()).unwrap_or("");
    xml.push_str(&format!(
        "    <packager>{}</packager>\n",
        xml_escape(packager)
    ));
    xml.push_str(&format!("    <url>{}</url>\n", xml_escape(&url)));
    xml.push_str(&format!(
        "    <time file=\"{}\" build=\"{}\"/>\n",
        artifact.updated_at.timestamp(),
        info.and_then(|i| i.build_time).unwrap_or(0)
    ));
    let installed = info.and_then(|i| i.installed_size).unwrap_or(0);
    match info.and_then(|i| i.archive_size) {
        Some(archive) => xml.push_str(&format!(
            "    <size package=\"{}\" installed=\"{installed}\" archive=\"{archive}\"/>\n",
            artifact.size_bytes
        )),
        None => xml.push_str(&format!(
            "    <size package=\"{}\" installed=\"{installed}\"/>\n",
            artifact.size_bytes
        )),
    }
    xml.push_str(&format!(
        "    <location href=\"{}\"/>\n",
        xml_escape(&location)
    ));

    xml.push_str("    <format>\n");
    xml.push_str(&format!(
        "      <rpm:license>{}</rpm:license>\n",
        xml_escape(&license)
    ));
    let vendor = info.and_then(|i| i.vendor.as_deref()).unwrap_or("");
    xml.push_str(&format!(
        "      <rpm:vendor>{}</rpm:vendor>\n",
        xml_escape(vendor)
    ));
    xml.push_str(&format!(
        "      <rpm:group>{}</rpm:group>\n",
        xml_escape(&group)
    ));
    let buildhost = info.and_then(|i| i.buildhost.as_deref()).unwrap_or("");
    xml.push_str(&format!(
        "      <rpm:buildhost>{}</rpm:buildhost>\n",
        xml_escape(buildhost)
    ));
    xml.push_str(&format!(
        "      <rpm:sourcerpm>{}</rpm:sourcerpm>\n",
        xml_escape(&source_rpm)
    ));
    if let Some(i) = info {
        xml.push_str(&format!(
            "      <rpm:header-range start=\"{}\" end=\"{}\"/>\n",
            i.header_start, i.header_end
        ));
        push_rpm_entry_list(xml, "rpm:provides", &i.provides);
        push_rpm_entry_list(xml, "rpm:requires", &i.requires);
        push_rpm_entry_list(xml, "rpm:conflicts", &i.conflicts);
        push_rpm_entry_list(xml, "rpm:obsoletes", &i.obsoletes);
        push_rpm_entry_list(xml, "rpm:suggests", &i.suggests);
        push_rpm_entry_list(xml, "rpm:enhances", &i.enhances);
        push_rpm_entry_list(xml, "rpm:recommends", &i.recommends);
        push_rpm_entry_list(xml, "rpm:supplements", &i.supplements);
        // Only "primary" files (`/etc/*`, `*bin/*`, `/usr/lib/sendmail`)
        // go here, as createrepo_c does; the full list is filelists.xml.
        push_rpm_file_list(
            xml,
            "      ",
            i.files
                .iter()
                .filter(|f| crate::formats::rpm::is_primary_file(&f.path)),
        );
    }
    xml.push_str("    </format>\n");
    xml.push_str("  </package>\n");
}

pub(crate) fn generate_filelists_xml(artifacts: &[RpmArtifact]) -> String {
    generate_filelists_xml_with(artifacts, &repodata_infos(artifacts))
}

pub(crate) fn generate_filelists_xml_with(
    artifacts: &[RpmArtifact],
    infos: &[Option<crate::formats::rpm::RpmRepodataInfo>],
) -> String {
    let mut xml = filelists_xml_header(artifacts.len());
    for (artifact, info) in artifacts.iter().zip(infos) {
        push_filelists_package(&mut xml, artifact, info);
    }
    xml.push_str("</filelists>\n");
    xml
}

/// The opening of `filelists.xml` for a document listing `packages` packages.
fn filelists_xml_header(packages: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="{}">
"#,
        packages
    )
}

/// Append one package's `filelists.xml` element. Shared by the whole-slice generator
/// and the streaming render (#4544), so both emit the same bytes.
fn push_filelists_package(
    xml: &mut String,
    artifact: &RpmArtifact,
    info: &Option<crate::formats::rpm::RpmRepodataInfo>,
) {
    let (name, version, release, arch) = if let Some(ref meta) = artifact.metadata {
        (
            meta.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&artifact.name)
                .to_string(),
            meta.get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_string(),
            meta.get("release")
                .and_then(|v| v.as_str())
                .unwrap_or("1")
                .to_string(),
            meta.get("arch")
                .and_then(|v| v.as_str())
                .unwrap_or("noarch")
                .to_string(),
        )
    } else {
        let filename = artifact.path.rsplit('/').next().unwrap_or(&artifact.path);
        parse_rpm_filename(filename).unwrap_or_else(|| {
            (
                artifact.name.clone(),
                artifact.version.clone().unwrap_or_else(|| "0".to_string()),
                "1".to_string(),
                "noarch".to_string(),
            )
        })
    };

    let info = info.as_ref();
    let arch = package_arch(arch, info);
    xml.push_str(&format!(
        r#"  <package pkgid="{checksum}" name="{name}" arch="{arch}">
    <version epoch="{epoch}" ver="{version}" rel="{release}"/>
"#,
        checksum = artifact.checksum_sha256,
        name = xml_escape(&name),
        arch = xml_escape(&arch),
        epoch = info.and_then(|i| i.epoch).unwrap_or(0),
        version = xml_escape(&version),
        release = xml_escape(&release),
    ));
    // The complete file list (#3801), so file requirements outside the
    // primary set (`/usr/share/...`, `/usr/lib64/...`) resolve too.
    if let Some(i) = info {
        push_rpm_file_list(xml, "    ", i.files.iter());
    }
    xml.push_str("  </package>\n");
}

pub(crate) fn generate_other_xml(artifacts: &[RpmArtifact]) -> String {
    generate_other_xml_with(artifacts, &repodata_infos(artifacts))
}

pub(crate) fn generate_other_xml_with(
    artifacts: &[RpmArtifact],
    infos: &[Option<crate::formats::rpm::RpmRepodataInfo>],
) -> String {
    let mut xml = other_xml_header(artifacts.len());
    for (artifact, info) in artifacts.iter().zip(infos) {
        push_other_package(&mut xml, artifact, info);
    }
    xml.push_str("</otherdata>\n");
    xml
}

/// The opening of `other.xml` for a document listing `packages` packages.
fn other_xml_header(packages: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<otherdata xmlns="http://linux.duke.edu/metadata/other" packages="{}">
"#,
        packages
    )
}

/// Append one package's `other.xml` element. Shared by the whole-slice generator
/// and the streaming render (#4544), so both emit the same bytes.
fn push_other_package(
    xml: &mut String,
    artifact: &RpmArtifact,
    info: &Option<crate::formats::rpm::RpmRepodataInfo>,
) {
    let (name, version, release) = if let Some(ref meta) = artifact.metadata {
        (
            meta.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&artifact.name)
                .to_string(),
            meta.get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_string(),
            meta.get("release")
                .and_then(|v| v.as_str())
                .unwrap_or("1")
                .to_string(),
        )
    } else {
        let filename = artifact.path.rsplit('/').next().unwrap_or(&artifact.path);
        let parsed = parse_rpm_filename(filename);
        (
            parsed
                .as_ref()
                .map(|p| p.0.clone())
                .unwrap_or_else(|| artifact.name.clone()),
            parsed
                .as_ref()
                .map(|p| p.1.clone())
                .unwrap_or_else(|| artifact.version.clone().unwrap_or_else(|| "0".to_string())),
            parsed
                .as_ref()
                .map(|p| p.2.clone())
                .unwrap_or_else(|| "1".to_string()),
        )
    };

    xml.push_str(&format!(
        r#"  <package pkgid="{checksum}" name="{name}" arch="{arch}">
    <version epoch="{epoch}" ver="{version}" rel="{release}"/>
  </package>
"#,
        checksum = artifact.checksum_sha256,
        name = xml_escape(&name),
        arch = xml_escape(&package_arch(
            artifact
                .metadata
                .as_ref()
                .and_then(|m| m.get("arch"))
                .and_then(|v| v.as_str())
                .unwrap_or("noarch")
                .to_string(),
            info.as_ref(),
        )),
        epoch = info.as_ref().and_then(|i| i.epoch).unwrap_or(0),
        version = xml_escape(&version),
        release = xml_escape(&release),
    ));
}

/// The header-derived repodata block recorded for `artifact` at upload (or
/// healed since — see [`heal_rpm_repodata_info`]). `None` when absent or not
/// in the current shape.
pub(crate) fn rpm_repodata_info(
    artifact: &RpmArtifact,
) -> Option<crate::formats::rpm::RpmRepodataInfo> {
    let value = artifact.metadata.as_ref()?.get(RPM_REPODATA_KEY)?;
    if !repodata_block_is_current(artifact, value) || value.get("unparseable").is_some() {
        return None;
    }
    // Deserialize from the borrowed value: cloning a package's block first
    // doubled its footprint for the length of the render (#4544).
    <crate::formats::rpm::RpmRepodataInfo as serde::Deserialize>::deserialize(value).ok()
}

/// Serialize one `<rpm:provides>`/`<rpm:requires>`/... list in
/// createrepo_c's element format (`<rpm:entry name flags epoch ver rel
/// pre/>`, attributes present only when set). Omitted entirely when empty.
/// Shared with the RPM publication serializer.
pub(crate) fn push_rpm_entry_list(
    xml: &mut String,
    tag: &str,
    entries: &[crate::services::curation_sync::RpmEntry],
) {
    if entries.is_empty() {
        return;
    }
    xml.push_str(&format!("      <{tag}>\n"));
    for e in entries {
        xml.push_str(&format!(
            "        <rpm:entry name=\"{}\"",
            xml_escape(&e.name)
        ));
        for (attr, value) in [
            ("flags", &e.flags),
            ("epoch", &e.epoch),
            ("ver", &e.ver),
            ("rel", &e.rel),
            ("pre", &e.pre),
        ] {
            if let Some(v) = value {
                xml.push_str(&format!(" {attr}=\"{}\"", xml_escape(v)));
            }
        }
        xml.push_str("/>\n");
    }
    xml.push_str(&format!("      </{tag}>\n"));
}

/// Serialize `<file>` elements (`type="dir"`/`type="ghost"` when typed).
fn push_rpm_file_list<'a>(
    xml: &mut String,
    indent: &str,
    files: impl Iterator<Item = &'a crate::services::curation_sync::RpmFileEntry>,
) {
    for file in files {
        match &file.kind {
            Some(k) => xml.push_str(&format!(
                "{indent}<file type=\"{}\">{}</file>\n",
                xml_escape(k),
                xml_escape(&file.path)
            )),
            None => xml.push_str(&format!(
                "{indent}<file>{}</file>\n",
                xml_escape(&file.path)
            )),
        }
    }
}

pub(crate) fn generate_updateinfo_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<updates></updates>
"#
    .to_string()
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

pub(crate) fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("gzip write failed");
    encoder.finish().expect("gzip finish failed")
}

/// Escape `s` for an XML 1.0 text node or attribute value. Characters XML
/// 1.0 cannot represent at all (C0 controls other than tab/LF/CR, U+FFFE,
/// U+FFFF) are dropped: uploads carrying them are refused (#3801), but rows
/// stored earlier must still never make a whole document ill-formed.
pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_forbidden_xml_control(c) => {}
            c => out.push(c),
        }
    }
    out
}
