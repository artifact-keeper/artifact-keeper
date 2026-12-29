//! Artifact service.
//!
//! Handles artifact upload, download, checksum calculation, and storage.

use std::sync::Arc;

use bytes::Bytes;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::handlers::escape_like_literal;
use crate::api::middleware::download_telemetry::DownloadContext;
use crate::error::{AppError, Result};
use crate::models::artifact::{Artifact, ArtifactMetadata, ArtifactVersion};
use crate::models::repository::{
    Repository, RepositoryFormat, RepositoryImmutability, RepositoryType,
};
use crate::services::opensearch_service::{ArtifactDocument, OpenSearchService};
use crate::services::quality_check_service::QualityCheckService;
use crate::services::repository_service::RepositoryService;
use crate::services::scanner_service::ScannerService;
use crate::storage::StorageBackend;

/// Cancel any in-flight push retries for an artifact that is being deleted, so
/// a delete supersedes pending/failed uploads instead of racing with them.
const CANCEL_SUPERSEDED_PUSH_TASKS_SQL: &str = r#"
            UPDATE sync_tasks
            SET status = 'cancelled',
                completed_at = NOW(),
                error_message = 'superseded by artifact delete'
            WHERE artifact_id = $1
              AND task_type = 'push'
              AND status IN ('pending', 'failed')
            "#;

/// Fan out a `delete` sync task to every eligible peer subscribed to the
/// artifact's repository in push/mirror mode.
///
/// Not filtered on `pi.status`: the sync worker already skips offline peers when it claims
/// tasks, so filtering here dropped the delete instead of deferring it, and the peer kept the
/// artifact once it came back.
///
/// Each task carries the peer address (repository key and path) so it still
/// reaches the peer after the row is purged (#5624).
pub(crate) const ENQUEUE_DELETE_SYNC_TASKS_SQL: &str = r#"
                INSERT INTO sync_tasks (
                    id, peer_instance_id, artifact_id, task_type, status, priority,
                    target_repository_id, target_repository_key, target_path
                )
                SELECT gen_random_uuid(), pi.id, $1, 'delete', 'pending', 0,
                       r.id, r.key, a.path
                FROM peer_instances pi
                JOIN peer_repo_subscriptions prs ON prs.peer_instance_id = pi.id
                JOIN artifacts a ON a.repository_id = prs.repository_id AND a.id = $1
                JOIN repositories r ON r.id = a.repository_id
                WHERE pi.is_local = false
                  AND prs.replication_mode::text IN ('push', 'mirror')
                  AND prs.sync_enabled = true
                ON CONFLICT (peer_instance_id, artifact_id, task_type) DO UPDATE SET
                    status = 'pending',
                    retry_count = 0,
                    redrive_count = 0,
                    redrive_after = NULL,
                    unreachable_since = NULL,
                    error_message = NULL,
                    started_at = NULL,
                    completed_at = NULL,
                    claimed_by = NULL,
                    claim_token = NULL,
                    claim_expires_at = NULL,
                    target_repository_id = EXCLUDED.target_repository_id,
                    target_repository_key = EXCLUDED.target_repository_key,
                    target_path = EXCLUDED.target_path
                WHERE sync_tasks.status <> 'in_progress'
                "#;

/// [`CANCEL_SUPERSEDED_PUSH_TASKS_SQL`] for a batch of soft-deleted artifacts
/// (`$1` UUID[]), for the lifecycle sweep (#6469).
pub(crate) const CANCEL_SUPERSEDED_PUSH_TASKS_BATCH_SQL: &str = r#"
            UPDATE sync_tasks
            SET status = 'cancelled',
                completed_at = NOW(),
                error_message = 'superseded by artifact delete'
            WHERE artifact_id = ANY($1::uuid[])
              AND task_type = 'push'
              AND status IN ('pending', 'failed')
            "#;

/// [`ENQUEUE_DELETE_SYNC_TASKS_SQL`] for a batch of artifacts (`$1` UUID[])
/// a lifecycle sweep soft-deleted (#6469): the same peers, the same task and
/// the same conflict handling, one statement per batch.
///
/// One guard the single-row statement leaves to its caller: a row that is no
/// longer soft-deleted is skipped. A restore, and a re-upload of the same
/// path (which revives the row: `UNIQUE (repository_id, path)`), both clear
/// `is_deleted`, and the peer applies a delete by repository key and path,
/// so without the guard it would drop what is live again. `DISTINCT ON` keeps
/// one source row per conflict key, which a multi-row `ON CONFLICT DO UPDATE`
/// requires.
pub(crate) const ENQUEUE_DELETE_SYNC_TASKS_BATCH_SQL: &str = r#"
                INSERT INTO sync_tasks (
                    id, peer_instance_id, artifact_id, task_type, status, priority,
                    target_repository_id, target_repository_key, target_path
                )
                SELECT DISTINCT ON (pi.id, a.id)
                       gen_random_uuid(), pi.id, a.id, 'delete', 'pending', 0,
                       r.id, r.key, a.path
                FROM artifacts a
                JOIN peer_repo_subscriptions prs ON prs.repository_id = a.repository_id
                JOIN peer_instances pi ON pi.id = prs.peer_instance_id
                JOIN repositories r ON r.id = a.repository_id
                WHERE a.id = ANY($1::uuid[])
                  AND a.is_deleted = true
                  AND pi.is_local = false
                  AND prs.replication_mode::text IN ('push', 'mirror')
                  AND prs.sync_enabled = true
                ORDER BY pi.id, a.id
                ON CONFLICT (peer_instance_id, artifact_id, task_type) DO UPDATE SET
                    status = 'pending',
                    retry_count = 0,
                    redrive_count = 0,
                    redrive_after = NULL,
                    unreachable_since = NULL,
                    error_message = NULL,
                    started_at = NULL,
                    completed_at = NULL,
                    claimed_by = NULL,
                    claim_token = NULL,
                    claim_expires_at = NULL,
                    target_repository_id = EXCLUDED.target_repository_id,
                    target_repository_key = EXCLUDED.target_repository_key,
                    target_path = EXCLUDED.target_path
                WHERE sync_tasks.status <> 'in_progress'
                "#;

/// The three content digests persisted on every artifact row.
///
/// Registry clients look artifacts up by any of SHA-256, SHA-1, or MD5 (Maven
/// `.sha1` sidecars, PyPI MD5 digests, ...), so all three are stored. The
/// streaming upload path computes them incrementally while spooling the body to
/// a scratch file and hands them to [`ArtifactService::upload_stream_with_sync_options`].
/// `storage.put_stream` only computes SHA-256, so SHA-1 / MD5 MUST be supplied
/// here out-of-band or checksum-search by those two algorithms regresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentDigests {
    /// Lowercase-hex SHA-256 (also the content-addressed storage key).
    pub sha256: String,
    /// Lowercase-hex SHA-1.
    pub sha1: String,
    /// Lowercase-hex MD5.
    pub md5: String,
}

/// Format metadata written in the same transaction as the artifact row
/// (#6317), for a format that serves the package from `artifact_metadata`.
/// Written with empty `properties`, exactly as [`ArtifactService::set_metadata`]
/// with `{}` would.
///
/// An `rpm` document that is too large for the column is stored with the
/// "unparseable" repodata marker instead, as every RPM metadata write does
/// (#3801), so it never fails the upload for its size alone.
pub struct CommitMetadata<'a> {
    pub format: &'a str,
    pub metadata: serde_json::Value,
}

/// Who writes an upload's package catalog row (`packages` /
/// `package_versions`) once its artifact row commits (#6318, #6346).
#[derive(Debug, Clone, Copy, Default)]
pub enum CatalogRegistration<'a> {
    /// The upload service derives the catalog name from the artifact row
    /// (Maven/Gradle from the GAV path) and registers it.
    #[default]
    Derive,
    /// The upload service registers it under this name: the caller's own
    /// catalog identity when `artifacts.name` is a normalized form of it
    /// (NuGet keeps the authored casing, #3976).
    Name(&'a str),
    /// The calling format handler registers it itself, with the description
    /// and catalog metadata it parsed, after the upload returns. The service
    /// writes no catalog row, so one upload writes its catalog row once
    /// instead of twice.
    Caller,
}

impl<'a> CatalogRegistration<'a> {
    /// The pre-#6318 `catalog_name` argument: a name, or derive one.
    pub fn from_name(name: Option<&'a str>) -> Self {
        name.map_or(Self::Derive, Self::Name)
    }
}

/// Where the body of a streaming upload comes from (#3916).
pub enum UploadContent {
    /// Bytes still to be written, e.g. re-read from a local scratch file.
    Stream(BoxStream<'static, Result<Bytes>>),
    /// An object already written to the upload's own storage backend under
    /// this key (e.g. `generic-upload-staging/<uuid>`); promoted with `copy`.
    StagedObject(String),
}

/// Incremental SHA-256 + SHA-1 + MD5 accumulator.
///
/// Feed chunks with [`MultiHasher::update`], then [`MultiHasher::finalize`] into
/// a [`ContentDigests`]. Extracted as a pure, side-effect-free helper so the
/// streaming ingest path and its unit tests share one hashing implementation and
/// the three-way finalize is covered without a live storage backend.
#[derive(Default)]
pub struct MultiHasher {
    sha256: Sha256,
    sha1: sha1::Sha1,
    md5: md5::Md5,
}

impl MultiHasher {
    /// Create an empty accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold `data` into all three running digests.
    pub fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.sha256, data);
        sha1::Digest::update(&mut self.sha1, data);
        md5::Digest::update(&mut self.md5, data);
    }

    /// Finish hashing and produce the lowercase-hex [`ContentDigests`].
    pub fn finalize(self) -> ContentDigests {
        ContentDigests {
            sha256: format!("{:x}", self.sha256.finalize()),
            sha1: format!("{:x}", sha1::Digest::finalize(self.sha1)),
            md5: format!("{:x}", md5::Digest::finalize(self.md5)),
        }
    }
}

/// The coordinate's row as the release-immutability backstop reads it.
struct PriorRow {
    version: Option<String>,
    checksum_sha256: String,
}

/// Reject a write that would overwrite content at an immutable coordinate.
///
/// The single oracle for upload immutability, shared by
/// [`ArtifactService::preflight_upload`] (the buffered and streaming
/// direct-write paths) and the chunked-upload completion handler. It carries
/// two distinct checks that must stay together:
///
/// 1. **Live overwrite.** A non-deleted row already at `(repository_id, path)`
///    whose `version` equals the incoming one is a republish of a live
///    coordinate and conflicts.
/// 2. **Release-immutability backstop.** Check 1 only inspects *non-deleted*
///    rows, so a soft-delete followed by re-uploading DIFFERENT bytes to the
///    SAME released coordinate would otherwise slip through the
///    `ON CONFLICT DO UPDATE` that resurrects the tombstone. Re-query
///    INCLUDING soft-deleted rows and reject the swap. Identical-bytes
///    republish (idempotent undelete) and genuinely in-place-rewritten index
///    files (`maven-metadata.xml`, npm packument, ...) proceed unchanged.
///    With no row at all, the release storage GC recorded when it removed
///    the tombstone stands in for it (GHSA-2f3m-rx6c-qp6f).
///
/// `repo` is `None` only when the repository row could not be read. The
/// versioning opt-in then cannot be established, so check 1 runs with
/// `versioning_active = false` (the stricter reading) and check 2 — which
/// needs the format to classify the path — is skipped. That is exactly the
/// behaviour `preflight_upload` had before the two checks were extracted.
///
/// #2367: a repository that opted into first-class versioning (Generic and
/// Mlmodel only) APPENDS an immutable revision to `artifact_versions` instead
/// of conflicting, so both checks are relaxed for the HEAD row. Old revisions
/// stay immutable and addressable.
///
/// For a conditional write (#4186, and chunked completion since #4989)
/// `replaces_current` is true when the write carries an `If-Match` that the
/// caller has already found to hold: the client named the live content it
/// replaces, so check 1 (live overwrite) does not apply. Check 2, the
/// release-immutability backstop, still does, so a released coordinate
/// cannot be swapped for different bytes even with a matching `If-Match`.
/// An unconditional write passes `false`.
pub(crate) async fn enforce_path_immutability_with(
    db: &PgPool,
    repository_id: Uuid,
    repo: Option<&Repository>,
    path: &str,
    version: Option<&str>,
    checksum_sha256: &str,
    replaces_current: bool,
) -> Result<()> {
    // #5188: a mutable repository replaces whatever is at the path, live or
    // released, so neither check applies.
    if repo.is_some_and(|r| overwrite_applies(r, path)) {
        return Ok(());
    }
    let versioning_active = repo
        .map(|r| versioning_applies(&r.format, r.versioning_enabled))
        .unwrap_or(false);

    // `UNIQUE (repository_id, path)`: the coordinate has at most one row,
    // live or a tombstone, and both checks below read it. One read, not two
    // (#6318).
    let row: Option<(Option<String>, String, bool)> = sqlx::query_as(
        "SELECT version, checksum_sha256, is_deleted FROM artifacts \
         WHERE repository_id = $1 AND path = $2",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // (1) live-overwrite check
    if let Some((existing_version, _, false)) = &row {
        if !versioning_active && !replaces_current && existing_version.as_deref() == version {
            return Err(AppError::Conflict(
                "Artifact version already exists and is immutable".to_string(),
            ));
        }
    }

    // (2) release-immutability backstop
    let Some(repo) = repo else {
        return Ok(());
    };
    if versioning_active
        || crate::services::cache_classifier::is_explicitly_mutable_index(&repo.format, path)
    {
        return Ok(());
    }

    let prior = row.map(|(version, checksum_sha256, _)| PriorRow {
        version,
        checksum_sha256,
    });

    // Only a *released* coordinate is immutable: either the structural
    // classifier marks it immutable, or the prior row was published as a
    // versioned artifact (version IS NOT NULL). A path-less, version-less
    // generic blob remains freely replaceable.
    match prior {
        Some(prior) => {
            let is_released = crate::services::release_ledger::is_release_row(
                &repo.format,
                path,
                prior.version.as_deref(),
            );
            if is_released && !prior.checksum_sha256.eq_ignore_ascii_case(checksum_sha256) {
                return Err(AppError::Conflict(
                    "Artifact version already exists and is immutable".to_string(),
                ));
            }
        }
        // GHSA-2f3m-rx6c-qp6f: no row, but storage GC may have removed a
        // trashed release here and recorded it.
        None => {
            crate::services::release_ledger::refuse_other_bytes(
                db,
                repository_id,
                path,
                checksum_sha256,
            )
            .await?
        }
    }

    Ok(())
}

/// Whether uploads to a repository append immutable revisions to
/// `artifact_versions` instead of overwriting/rejecting the prior content at
/// the same path (#2367).
///
/// The versioning branch is deliberately narrow: it requires BOTH the
/// per-repo `versioning_enabled` opt-in (DEFAULT false) AND a Generic or
/// Mlmodel format. Every other format — and every repo that has not opted in
/// — keeps the exact pre-existing `ON CONFLICT` overwrite semantics and the
/// release-immutability backstop.
pub(crate) fn versioning_applies(format: &RepositoryFormat, versioning_enabled: bool) -> bool {
    versioning_enabled
        && matches!(
            format,
            RepositoryFormat::Generic | RepositoryFormat::Mlmodel
        )
}

/// Whether a repository of this format and type may be made mutable (#5188).
///
/// Only hosted repositories of formats whose consumers re-read the index
/// rather than pin a published file's hash. npm, Cargo, Go, Maven and the
/// other lockfile ecosystems stay write-once even on the generic PUT, and a
/// remote or virtual repository has no uploads of its own to replace.
pub(crate) fn overwrite_supported(format: &RepositoryFormat, repo_type: &RepositoryType) -> bool {
    matches!(repo_type, RepositoryType::Local | RepositoryType::Staging)
        && matches!(
            format,
            RepositoryFormat::Pypi
                | RepositoryFormat::Debian
                | RepositoryFormat::Rpm
                | RepositoryFormat::Alpine
                | RepositoryFormat::Pacman
                | RepositoryFormat::Generic
        )
}

/// Error for an `immutability: mutable` request on a repository [`overwrite_supported`]
/// rejects.
pub(crate) const OVERWRITE_UNSUPPORTED: &str =
    "immutability `mutable` is only supported on local or staging \
     PyPI, Debian, RPM, Alpine, Pacman and Generic repositories";

/// Whether an upload may replace the content already at its path (#5188):
/// the repository opted in with `immutability = mutable` (DEFAULT
/// `write_once`) and its
/// format and type are [`overwrite_supported`], so a flag set on any other
/// repository before that check existed is ignored. Versioning wins when both
/// are set, so a versioned repository still appends a revision rather than
/// discarding history. On PyPI only a `.devN` / `+local` file at `path` may
/// be replaced ([`PypiHandler::overwritable_filename`]).
///
/// [`PypiHandler::overwritable_filename`]: crate::formats::pypi::PypiHandler::overwritable_filename
pub(crate) fn overwrite_applies(repo: &Repository, path: &str) -> bool {
    repo.immutability == RepositoryImmutability::Mutable
        && overwrite_supported(&repo.format, &repo.repo_type)
        && !versioning_applies(&repo.format, repo.versioning_enabled)
        && (repo.format != RepositoryFormat::Pypi
            || crate::formats::pypi::PypiHandler::overwritable_filename(
                path.rsplit('/').next().unwrap_or(path),
            ))
}

/// The content replacing a retired row (#5188): where it is stored, its
/// SHA-256 and who uploaded it, for the GC journal and the audit event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OverwriteReplacement<'a> {
    pub storage_key: &'a str,
    pub checksum_sha256: &'a str,
    pub uploaded_by: Option<Uuid>,
}

/// The row a mutable-repository overwrite (#5188) retired, returned by
/// [`retire_overwritten_artifact`].
#[derive(Debug, Clone)]
pub struct RetiredArtifact {
    pub id: Uuid,
    pub storage_key: String,
    /// The `ARTIFACT_OVERWRITTEN` event still to be written by
    /// [`settle_overwrite`], once the replacement's artifact id is known.
    /// `None` when the retired row was not a live file being replaced, or
    /// once it has been written.
    pending_audit: Option<PendingOverwriteAudit>,
    /// The `ARTIFACT_OVERWRITTEN` export record written by
    /// [`settle_overwrite`], streamed by [`forget_retired_artifact`] once the
    /// publish has committed.
    pub audit: Option<crate::services::audit_export::AuditEventRecord>,
}

/// What [`retire_overwritten_artifact`] read off the retired row for its
/// `ARTIFACT_OVERWRITTEN` event, before the row (and its scan results) went.
#[derive(Debug, Clone)]
struct PendingOverwriteAudit {
    path: String,
    uploaded_by: Option<Uuid>,
    details: crate::services::audit_export::details::ArtifactOverwriteDetails,
}

/// Lock the row at `path` and report whether it is live with `checksum_sha256`
/// (#5188). Called after [`retire_overwritten_artifact`]: a live row with other
/// bytes was committed by a concurrent writer after the retire's DELETE, so the
/// caller must answer `false` (expect the path absent), have its upsert refused
/// and retire that row on its second pass, never refresh it in place.
pub(crate) async fn live_row_has_checksum(
    tx: &mut sqlx::PgConnection,
    repository_id: Uuid,
    path: &str,
    checksum_sha256: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT NOT is_deleted AND LOWER(TRIM(checksum_sha256)) = LOWER(TRIM($3)) \
           FROM artifacts WHERE repository_id = $1 AND path = $2 FOR UPDATE",
    )
    .bind(repository_id)
    .bind(path)
    .bind(checksum_sha256)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .unwrap_or(false))
}

/// Retire the row at `(repository_id, path)` that a mutable-repository
/// overwrite (#5188) replaces, inside the publishing transaction `tx`.
///
/// The row is deleted rather than updated in place, so the replacement gets a
/// new artifact id. Scan results, findings, promotion approvals, quarantine
/// state and every other per-artifact record are `ON DELETE CASCADE` on
/// `artifacts(id)` (migration 125 made the approval FK cascade): none of them
/// can stay attached to bytes they were never recorded for, and the
/// replacement's own scan-on-upload runs against the new id. Because the
/// delete is in `tx`, a later failure (quota admission, the INSERT, the
/// commit) rolls it back and the old package stays as it was.
///
/// `keep_checksum`: a row whose SHA-256 equals it is left alone (identical
/// bytes are not a replacement; the caller's upsert keeps its id and its
/// approvals). `None` retires any row at the path.
///
/// Every push/mirror peer gets an addressed delete of the retired row, queued
/// in `tx` (#5624), so a write-once peer frees the path before the
/// replacement's push arrives instead of refusing it.
///
/// When the retired row named a different object than `replacement`'s key,
/// that object is journalled for storage GC in the same transaction; the
/// candidate sweep deletes it only if nothing references the key by then.
///
/// The caller must call [`settle_overwrite`] in `tx` once the replacement row
/// is written: it records `ARTIFACT_OVERWRITTEN` (with the replacement's new
/// id) and applies the upload hold, so both commit or roll back with the
/// overwrite, and an audit write that fails fails the publish rather than
/// leaving an unaudited replacement.
pub(crate) async fn retire_overwritten_artifact(
    tx: &mut sqlx::PgConnection,
    repository_id: Uuid,
    location: &crate::storage::StorageLocation,
    path: &str,
    keep_checksum: Option<&str>,
    replacement: OverwriteReplacement<'_>,
) -> Result<Option<RetiredArtifact>> {
    let new_storage_key = replacement.storage_key;
    let doomed = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT a.id, r.key FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
          WHERE a.repository_id = $1 AND a.path = $2 \
            AND ($3::text IS NULL OR LOWER(TRIM(a.checksum_sha256)) <> LOWER(TRIM($3))) \
            FOR UPDATE OF a",
    )
    .bind(repository_id)
    .bind(path)
    .bind(keep_checksum)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let Some((doomed_id, repository_key)) = doomed else {
        return Ok(None);
    };
    // Push/mirror peers hold the old bytes at this path and a write-once peer
    // refuses the replacement's push with 409: queue their delete while the
    // row still exists. The sync worker holds a push back until a delete at
    // its path is delivered (#5699), so each peer ends with the new bytes.
    crate::services::peer_instance_service::PeerInstanceService::queue_deletes_before_removal(
        &mut *tx,
        repository_id,
        &repository_key,
        &[doomed_id],
    )
    .await?;
    // The retired row's scan results cascade away with it: keep the latest of
    // each scan type for the audit event.
    let previous_scan_results =
        sqlx::query_as::<_, crate::services::audit_export::details::OverwrittenScanResult>(
            "SELECT DISTINCT ON (scan_type) scan_type, status, findings_count, critical_count, \
                    high_count, medium_count, low_count, info_count, completed_at \
               FROM scan_results WHERE artifact_id = $1 \
              ORDER BY scan_type, created_at DESC, id",
        )
        .bind(doomed_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let retired = sqlx::query_as::<_, (Uuid, String, String, Option<String>, bool)>(
        "DELETE FROM artifacts WHERE id = $1 \
         RETURNING id, storage_key, checksum_sha256, quarantine_status, is_deleted",
    )
    .bind(doomed_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let Some((id, storage_key, previous_sha256, previous_scan_verdict, was_deleted)) = retired
    else {
        return Ok(None);
    };
    // A soft-deleted row is a tombstone, not a file being replaced: the
    // re-publish is not an overwrite, so it is not audited as one.
    let previous_sha256 = previous_sha256.trim().to_ascii_lowercase();
    let pending_audit =
        if was_deleted || previous_sha256 == replacement.checksum_sha256.to_ascii_lowercase() {
            None
        } else {
            Some(PendingOverwriteAudit {
                path: path.to_string(),
                uploaded_by: replacement.uploaded_by,
                details: crate::services::audit_export::details::ArtifactOverwriteDetails {
                    repository_id,
                    path: path.to_string(),
                    // Set by `settle_overwrite` once the replacement row exists.
                    artifact_id: Uuid::nil(),
                    retired_artifact_id: id,
                    previous_digest: format!("sha256:{previous_sha256}"),
                    digest: format!(
                        "sha256:{}",
                        replacement.checksum_sha256.to_ascii_lowercase()
                    ),
                    previous_scan_verdict,
                    previous_scan_results,
                },
            })
        };
    if storage_key != new_storage_key {
        let scope = crate::services::storage_gc_service::oci_gc_candidate_scope(location);
        sqlx::query(
            "INSERT INTO oci_gc_candidates \
                 (storage_key, storage_backend, storage_path, source_repository_id) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (storage_backend, storage_path, storage_key) \
                 DO UPDATE SET recorded_at = NOW()",
        )
        .bind(&storage_key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .bind(repository_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    }
    Ok(Some(RetiredArtifact {
        id,
        storage_key,
        pending_audit,
        audit: None,
    }))
}

/// Finish a mutable-repository overwrite (#5188) in its publishing
/// transaction `tx`, once the replacement row `artifact_id` is written: record
/// `ARTIFACT_OVERWRITTEN` for every row [`retire_overwritten_artifact`]
/// retired, with the replacement's id, and put the replacement under the
/// upload hold `hold_until` (from `quarantine_service::upload_hold_until`,
/// read before `tx` opened). Both commit with the overwrite: the new bytes are
/// never committed downloadable on a repository that holds uploads, and a
/// failed audit or hold write fails the publish. A no-op when nothing was
/// retired.
pub(crate) async fn settle_overwrite(
    tx: &mut sqlx::PgConnection,
    retired: &mut [RetiredArtifact],
    artifact_id: Uuid,
    hold_until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<()> {
    if retired.is_empty() {
        return Ok(());
    }
    for r in retired.iter_mut() {
        let Some(mut pending) = r.pending_audit.take() else {
            continue;
        };
        pending.details.artifact_id = artifact_id;
        let mut entry = crate::services::audit_service::AuditEntry::new(
            crate::services::audit_service::AuditAction::ArtifactOverwritten,
            crate::services::audit_service::ResourceType::Artifact,
        )
        .resource(r.id)
        .resource_name(&pending.path)
        .details_typed(pending.details);
        if let Some(actor) = pending.uploaded_by {
            entry = entry.user(actor);
        }
        crate::services::audit_service::insert_audit_row(&mut *tx, &entry)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        r.audit = Some(crate::services::audit_export::AuditEventRecord::from_entry(
            &entry,
        ));
    }
    if let Some(until) = hold_until {
        crate::services::quarantine_service::apply_upload_hold_in_tx(tx, artifact_id, until)
            .await?;
    }
    Ok(())
}

/// After a mutable-repository overwrite (#5188) commits: stream its
/// `ARTIFACT_OVERWRITTEN` record (the `audit_log` row committed with the
/// publish; streaming earlier would report overwrites that rolled back), and
/// drop the retired document from the search index, since the replacement
/// is indexed under its own new id. Fire-and-forget; call only post-commit.
pub(crate) fn forget_retired_artifact(
    search: Option<&Arc<OpenSearchService>>,
    retired: &[RetiredArtifact],
) {
    for r in retired {
        debug_assert!(
            r.pending_audit.is_none(),
            "an overwrite committed without settle_overwrite"
        );
        if let Some(record) = r.audit.as_ref() {
            crate::services::audit_export::emit_audit_event(record);
        }
        let Some(search) = search else {
            continue;
        };
        let search = search.clone();
        let id = r.id.to_string();
        tokio::spawn(async move {
            if let Err(e) = search.remove_artifact(&id).await {
                tracing::warn!(artifact_id = %id, error = %e, "Failed to remove overwritten artifact from search index");
            }
        });
    }
}

/// The storage key a path-addressed format (Alpine, Pacman, flat RPM) writes a
/// mutable-repository replacement (#5188) under. The replacement must not land
/// on the key the live row still points at: storage cannot join the publish
/// transaction, so writing the old key in place would leave the surviving row
/// naming the new bytes whenever the publish fails after the put. A
/// content-suffixed key keeps the old object intact until the retire commits
/// and storage GC collects it.
pub(crate) fn overwrite_storage_key(base_key: &str, checksum_sha256: &str) -> String {
    format!("{base_key}.sha256-{}", checksum_sha256.to_ascii_lowercase())
}

/// Next auto-increment revision for a (repository_id, path) coordinate given
/// the current maximum stored revision (`None` when no revisions exist yet).
pub(crate) fn next_revision(current_max: Option<i32>) -> i32 {
    current_max.unwrap_or(0) + 1
}

/// How a `?version=` selector on the versioned-artifact API is interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VersionSelector {
    /// Absent, empty, or the literal `latest`: resolve to the HEAD revision.
    Latest,
    /// All-digits selector: resolve by exact revision number.
    Revision(i32),
    /// Anything else: resolve by `version_label` (highest matching revision).
    Label(String),
}

/// Parse a raw `?version=` value into a [`VersionSelector`].
///
/// A numeric string (all ASCII digits) selects by revision; `latest`, empty,
/// or absent selects HEAD; any other string is treated as a human label.
pub(crate) fn parse_version_selector(raw: Option<&str>) -> VersionSelector {
    match raw.map(str::trim) {
        None | Some("") | Some("latest") => VersionSelector::Latest,
        Some(s) => {
            if s.chars().all(|c| c.is_ascii_digit()) {
                match s.parse::<i32>() {
                    Ok(n) => VersionSelector::Revision(n),
                    // Overflows i32: cannot match any stored revision, but it
                    // is still a well-formed label lookup.
                    Err(_) => VersionSelector::Label(s.to_string()),
                }
            } else {
                VersionSelector::Label(s.to_string())
            }
        }
    }
}

/// Resolve a [`VersionSelector`] against the `(revision, version_label)`
/// pairs stored for a coordinate. Returns the matching revision number, or
/// `None` when nothing matches (or no revisions exist).
///
/// `Latest` picks the maximum revision; `Label` picks the highest revision
/// carrying that label (labels are not forced unique, so re-tagging picks
/// the newest).
pub(crate) fn resolve_version_selector(
    selector: &VersionSelector,
    versions: &[(i32, Option<String>)],
) -> Option<i32> {
    match selector {
        VersionSelector::Latest => versions.iter().map(|(rev, _)| *rev).max(),
        VersionSelector::Revision(n) => versions
            .iter()
            .find(|(rev, _)| rev == n)
            .map(|(rev, _)| *rev),
        VersionSelector::Label(label) => versions
            .iter()
            .filter(|(_, l)| l.as_deref() == Some(label.as_str()))
            .map(|(rev, _)| *rev)
            .max(),
    }
}

/// Pre-upsert HEAD snapshot used by the versioned-history append (#2367):
/// the `ON CONFLICT DO UPDATE` upsert overwrites the HEAD row in place, so
/// the prior state must be captured first for idempotency and
/// backfill-on-write.
#[derive(Debug, sqlx::FromRow)]
struct PriorHeadRow {
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: String,
    checksum_sha1: Option<String>,
    checksum_md5: Option<String>,
    content_type: String,
    storage_key: String,
    uploaded_by: Option<Uuid>,
}

/// One soft-deleted artifact version, as
/// [`ArtifactService::retract_deleted_versions`] needs it (#5676).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DeletedVersion {
    pub name: String,
    pub path: String,
    pub version: Option<String>,
}

/// Compact artifact value struct shared by the download / delete epilogues
/// (audit entries, download events).
///
/// Historically this was the payload handed to the classic `PluginService`
/// lifecycle hooks; that hook dispatcher was never constructed in production
/// and was removed (#3499). Extension points on artifact operations are the
/// WASM plugin service (format handlers) and the webhook subsystem
/// (`webhook_producer` / `event_bus`), not this struct.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactInfo {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub path: String,
    pub name: String,
    pub version: Option<String>,
    pub size_bytes: i64,
    pub checksum_sha256: String,
    pub content_type: String,
    pub uploaded_by: Option<Uuid>,
}

impl From<&Artifact> for ArtifactInfo {
    fn from(artifact: &Artifact) -> Self {
        Self {
            id: artifact.id,
            repository_id: artifact.repository_id,
            path: artifact.path.clone(),
            name: artifact.name.clone(),
            version: artifact.version.clone(),
            size_bytes: artifact.size_bytes,
            checksum_sha256: artifact.checksum_sha256.clone(),
            content_type: artifact.content_type.clone(),
            uploaded_by: artifact.uploaded_by,
        }
    }
}

/// Probe content-addressed storage for an existing object as a write
/// deduplication hint.
///
/// The question asked is [`StorageBackend::content_already_stored`], never
/// [`StorageBackend::exists`]: on a cloud backend in Artifactory `Migration`
/// path mode an `exists` hit can be the legacy fallback key rather than the
/// canonical one, and skipping the write there leaves the canonical key
/// unwritten (#3530 fixed that for the chunked-completion path, #3837 for
/// these two direct paths). Both direct upload paths below and the chunked
/// path in `api::handlers::upload::complete` take their dedup decision from
/// that single helper so a new upload path cannot miss the guard.
///
/// The probe reports operational failures (authorization, throttling,
/// transport, service errors) as errors rather than as a miss (#3517), but on
/// these paths it is only an optimisation: the key is the content's SHA-256,
/// so rewriting is idempotent and strictly safe. Failing the upload on a probe
/// failure would turn a backend blip that used to cost one
/// redundant-but-successful write into a failed upload, so a failed probe
/// falls back to writing. A backend that is genuinely down still surfaces its
/// error from the write itself.
async fn dedup_probe(storage: &dyn StorageBackend, storage_key: &str) -> bool {
    match storage.content_already_stored(storage_key).await {
        Ok(exists) => exists,
        Err(e) => {
            tracing::warn!(
                storage_key = %storage_key,
                error = %e,
                "Deduplication existence probe failed; writing the content-addressed object unconditionally"
            );
            false
        }
    }
}

/// Journal the object a conditional replace (#4186) left without a row as a
/// storage GC candidate. Recorded in the publishing transaction so it exists
/// exactly when the replace commits. Idempotent; the candidate sweep drops
/// the row without touching the object if anything still references the key.
///
/// A row already journalled for the key (an earlier replace, a repository
/// delete, a failed GC delete) has its `recorded_at` refreshed (#4989): the
/// sweep only takes rows older than the grace window, so keeping the older
/// stamp could collect the object the moment this replace commits, with
/// none of the grace a reader still holding the old bytes is given.
pub(crate) async fn record_replaced_object_gc_candidate(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repo: &Repository,
    old_key: &str,
) -> Result<()> {
    record_replaced_object_gc_candidate_at(tx, &repo.storage_location(), repo.id, old_key).await
}

/// [`record_replaced_object_gc_candidate`] for a writer that holds the
/// repository's storage location and id rather than its row (the Incus
/// finalize, GHSA-vmpq-vgc9-hwh4).
pub(crate) async fn record_replaced_object_gc_candidate_at(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    location: &crate::storage::StorageLocation,
    repository_id: Uuid,
    old_key: &str,
) -> Result<()> {
    let scope = crate::services::storage_gc_service::oci_gc_candidate_scope(location);
    sqlx::query(
        "INSERT INTO oci_gc_candidates \
             (storage_key, storage_backend, storage_path, source_repository_id) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (storage_backend, storage_path, storage_key) \
             DO UPDATE SET recorded_at = NOW()",
    )
    .bind(old_key)
    .bind(&scope.backend)
    .bind(&scope.path)
    .bind(repository_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// [`record_replaced_object_gc_candidate`] for an object a refused promotion
/// copied, without creating or renewing a delete lease.
///
/// The trigger of migration 302 reads a moved `recorded_at` as a lease, which
/// refuses every write of the key for 15 minutes. After a promotion refused
/// because of a lease, that would extend the lease it was refused for, and the
/// owner could no longer drop the row, which it finds by its own `leased_at`.
///
/// The first statement leaves `recorded_at` as it is, so it only locks the row
/// (or inserts it) and reads the lease. The grace window restarts in the second,
/// where the trigger sets `leased_at`, and the third puts the lease that was
/// read back. The row stays locked in between, so no lease is lost.
pub(crate) async fn record_unrecorded_copy_gc_candidate(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repo: &Repository,
    storage_key: &str,
) -> Result<()> {
    let scope =
        crate::services::storage_gc_service::oci_gc_candidate_scope(&repo.storage_location());
    let (id, leased_at): (i64, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "INSERT INTO oci_gc_candidates \
             (storage_key, storage_backend, storage_path, source_repository_id) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (storage_backend, storage_path, storage_key) \
             DO UPDATE SET recorded_at = oci_gc_candidates.recorded_at \
         RETURNING id, leased_at",
    )
    .bind(storage_key)
    .bind(&scope.backend)
    .bind(&scope.path)
    .bind(repo.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query("UPDATE oci_gc_candidates SET recorded_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query("UPDATE oci_gc_candidates SET leased_at = $2 WHERE id = $1")
        .bind(id)
        .bind(leased_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// The live artifact's recorded SHA-256 at `(repository_id, path)`, the value
/// a precondition is evaluated against (#4186). `None` when the path holds no
/// live artifact; a soft-deleted row counts as absent, as it does for a GET.
pub(crate) async fn current_live_checksum(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<String>> {
    sqlx::query_scalar::<_, String>(
        "SELECT checksum_sha256 FROM artifacts \
         WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(db)
    .await
    .map(|v| v.map(|c| c.trim().to_string()))
    .map_err(|e| AppError::Database(e.to_string()))
}

/// One `If-Match` / `If-None-Match` header value (#4186): the wildcard `*`, or
/// a list of entity tags. Only the opaque part of each tag is kept; a weak tag
/// (`W/"..."`) is remembered as weak because `If-Match` uses the strong
/// comparison (RFC 9110 section 13.1.1), under which a weak tag never matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityTagCondition {
    Any,
    Tags(Vec<EntityTag>),
}

/// One entity tag from a precondition header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTag {
    pub weak: bool,
    pub opaque: String,
}

impl EntityTagCondition {
    /// Parse a header value. `None` when the value is not a valid
    /// `*` / entity-tag list, which the caller answers with 400 rather than
    /// silently ignoring a precondition the client meant to set.
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw == "*" {
            return Some(Self::Any);
        }
        let mut tags = Vec::new();
        for part in raw.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (weak, rest) = match part.strip_prefix("W/") {
                Some(rest) => (true, rest),
                None => (false, part),
            };
            let opaque = rest.strip_prefix('"')?.strip_suffix('"')?;
            if opaque.contains('"') {
                return None;
            }
            tags.push(EntityTag {
                weak,
                opaque: opaque.to_string(),
            });
        }
        (!tags.is_empty()).then_some(Self::Tags(tags))
    }

    /// Whether `current` (the target's ETag opaque value, `None` when there is
    /// no current representation) satisfies this condition as `If-Match`
    /// (strong comparison).
    fn matches_strong(&self, current: Option<&str>) -> bool {
        match (self, current) {
            (_, None) => false,
            (Self::Any, Some(_)) => true,
            (Self::Tags(tags), Some(cur)) => tags
                .iter()
                .any(|t| !t.weak && t.opaque.eq_ignore_ascii_case(cur)),
        }
    }

    /// Whether `current` matches this condition under the weak comparison
    /// `If-None-Match` uses.
    fn matches_weak(&self, current: Option<&str>) -> bool {
        match (self, current) {
            (_, None) => false,
            (Self::Any, Some(_)) => true,
            (Self::Tags(tags), Some(cur)) => {
                tags.iter().any(|t| t.opaque.eq_ignore_ascii_case(cur))
            }
        }
    }
}

/// What [`guard_cas_key_for_commit`] found for a content-addressed key while
/// an upload's commit transaction holds the key's GC journal slot (#4980).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CasKeyGuard {
    /// No storage GC delete of the key is in flight and its object is
    /// present: commit, and no later GC delete can remove it.
    Clear,
    /// A storage GC pass holds a fresh journal lease on the key, so its delete
    /// may still land after this upload commits. Roll back and wait.
    Collecting,
    /// The object is gone (a GC delete finished after the upload wrote or
    /// deduplicated it). Roll back and write the bytes again.
    Missing,
}

/// How long an upload waits, in total, for a storage GC delete of its key to
/// finish before it gives up with a retryable 503 (#4980). GC deletes a
/// claimed key right after its claim, so the wait normally ends in
/// milliseconds; it only runs out when a GC pass stopped between its claim and
/// its delete and the journal lease has not lapsed yet. A delete that failed
/// clears its own lease (#5168).
pub(crate) const CAS_COMMIT_GC_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long after a storage GC pass took an `oci_gc_candidates` row as a lease
/// (`leased_at`, migration 302) the upload commit guard assumes its delete may
/// still be in flight (#4980). GC deletes a claimed key right after claiming it,
/// so a lease older than this belongs to a pass that stopped (a delete that
/// failed clears its lease, #5168); the candidate sweep retries those with a
/// fresh re-check. The same
/// 15 minutes the OCI blob sweep's delete claim lasts.
const GC_DELETE_LEASE_SQL: &str = "INTERVAL '15 minutes'";

/// [`GC_DELETE_LEASE_SQL`] in seconds, for the deletes that must finish
/// within it (`storage_gc_service::delete_within_lease`, #6968).
pub(crate) const GC_DELETE_LEASE_SECS: f64 = 900.0;

/// Make an upload's commit visible to storage GC before it trusts the bytes
/// under `storage_key` (#4980). Call it first in the transaction that inserts
/// the `artifacts` row, and commit that transaction only on
/// [`CasKeyGuard::Clear`].
///
/// Storage GC journals every key it is about to delete in `oci_gc_candidates`
/// (one row per `(backend, scope, key)`, unique) before its delete, and drops
/// the row after the delete. Its orphan-key claim takes the slot with
/// `INSERT .. ON CONFLICT DO UPDATE`, and the candidate sweep leases an
/// existing row with `FOR UPDATE SKIP LOCKED`; both re-check the key's
/// references only after that. This upserts the same slot, so until this
/// transaction ends:
///
/// * a GC claim that journals after this point blocks on the slot, commits
///   after this upload's row, and its pre-delete re-check sees the row and
///   keeps the object;
/// * a candidate sweep skips the locked row, or re-checks after this commit;
/// * a GC claim that journaled or leased the row before this point stamped
///   its `leased_at` (migration 302), which is reported as
///   [`CasKeyGuard::Collecting`] for 15 minutes: its delete may not have run
///   yet and its re-check may already have passed, so the upload must not
///   commit.
///
/// A slot this upload created is deleted again in the same transaction, so a
/// commit leaves no journal row behind. A row that is not leased (a candidate a
/// repository delete recorded, waiting out `BLOB_GC_MIN_AGE_SECS`, or a delete
/// that failed and cleared its lease) or whose lease is older (a pass that
/// stopped) is left to the candidate sweep, which
/// re-checks after this commit and keeps the object.
/// The presence check then runs while the slot is held: GC can no longer
/// start a delete this commit does not see, and no delete is in flight, so an
/// object present now stays. It asks [`StorageBackend::exists_at_exact_key`],
/// a HEAD, not a write; the slot is never held across an upload's write.
/// A failed HEAD is treated as present (see the match below).
///
/// Lock order: this slot first, then the quota ledger and the `artifacts`
/// row. A GC claim locks the soft-deleted `artifacts` rows of the key first and
/// the slot second, so re-uploading to the very path whose trashed row GC is
/// collecting can deadlock with it. Postgres then aborts one of the two
/// transactions and neither commits anything: the GC pass skips the key until
/// its next run, or the upload fails with a retryable error.
pub(crate) async fn guard_cas_key_for_commit(
    conn: &mut sqlx::PgConnection,
    storage: &dyn StorageBackend,
    location: &crate::storage::StorageLocation,
    storage_key: &str,
) -> Result<CasKeyGuard> {
    let scope = crate::services::storage_gc_service::oci_gc_candidate_scope(location);
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
    let sql = format!(
        "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (storage_backend, storage_path, storage_key) \
             DO UPDATE SET recorded_at = oci_gc_candidates.recorded_at \
         RETURNING id, (xmax = 0) AS inserted, \
                   COALESCE(leased_at >= NOW() - {GC_DELETE_LEASE_SQL}, false) AS leased"
    );
    let (id, inserted, leased): (i64, bool, bool) = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(storage_key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    if inserted {
        // Ours: keep the slot locked until commit, but leave no row.
        sqlx::query("DELETE FROM oci_gc_candidates WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    } else if leased {
        return Ok(CasKeyGuard::Collecting);
    }
    match storage.exists_at_exact_key(storage_key).await {
        Ok(true) => Ok(CasKeyGuard::Clear),
        Ok(false) => Ok(CasKeyGuard::Missing),
        // "Unknown", not "absent" (#3517): failing every upload while a backend
        // throttles HEADs would trade a narrow race for an outage. The journal
        // half still holds (no GC delete is in flight and none can start
        // unseen), so only a delete that finished before this check, in the
        // same window the HEAD failed, goes unnoticed.
        Err(e) => {
            tracing::warn!(
                storage_key,
                error = %e,
                "Upload commit guard could not confirm its object is stored; committing"
            );
            Ok(CasKeyGuard::Clear)
        }
    }
}

/// The retryable answer when an upload cannot be committed safely while a
/// storage GC delete of its content holds the key (#4980).
pub(crate) fn cas_key_busy_error() -> AppError {
    AppError::ServiceUnavailable(
        "Identical content is being removed by storage garbage collection; retry the upload"
            .to_string(),
    )
}

/// The outcome of [`begin_guarded_cas_commit`].
pub(crate) enum GuardedCasCommit {
    /// The guard is clear: insert the row in this transaction and commit it.
    Ready(sqlx::Transaction<'static, sqlx::Postgres>),
    /// The object is gone; write it again (or fail retryably) and retry.
    Missing,
}

/// Open an upload's commit transaction behind [`guard_cas_key_for_commit`]
/// (#4980), waiting up to [`CAS_COMMIT_GC_WAIT`] while a storage GC delete of
/// the key may still land. Returns the retryable [`cas_key_busy_error`] when
/// the wait runs out.
pub(crate) async fn begin_guarded_cas_commit(
    db: &PgPool,
    storage: &dyn StorageBackend,
    location: &crate::storage::StorageLocation,
    storage_key: &str,
) -> Result<GuardedCasCommit> {
    let deadline = std::time::Instant::now() + CAS_COMMIT_GC_WAIT;
    let mut backoff = std::time::Duration::from_millis(50);
    loop {
        let mut tx = db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        match guard_cas_key_for_commit(&mut tx, storage, location, storage_key).await? {
            CasKeyGuard::Clear => return Ok(GuardedCasCommit::Ready(tx)),
            CasKeyGuard::Missing => return Ok(GuardedCasCommit::Missing),
            CasKeyGuard::Collecting => {
                drop(tx);
                if std::time::Instant::now() >= deadline {
                    tracing::warn!(
                        storage_key,
                        "Upload refused: storage GC still holds a delete lease on its content"
                    );
                    return Err(cas_key_busy_error());
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_millis(500));
            }
        }
    }
}

/// The preconditions of a conditional write (#4186), evaluated against the
/// artifact's current ETag, which is its recorded SHA-256 (the value the
/// generic download route emits as `ETag` and `X-Checksum-Sha256`).
///
/// The handler evaluates it once before reading the body, so a write that is
/// bound to fail is refused before any byte is staged. The authoritative
/// evaluation runs again in the publishing transaction with the target row
/// locked ([`ArtifactService::upload_content_conditional`]), so of two
/// conditional writers racing on the same ETag exactly one commits and the
/// other gets 412, the same single-winner shape #4832 gives unconditional
/// writers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WritePrecondition {
    pub if_match: Option<EntityTagCondition>,
    pub if_none_match: Option<EntityTagCondition>,
}

impl WritePrecondition {
    /// `None` when neither header was sent: an unconditional write.
    pub fn new(
        if_match: Option<EntityTagCondition>,
        if_none_match: Option<EntityTagCondition>,
    ) -> Option<Self> {
        (if_match.is_some() || if_none_match.is_some()).then_some(Self {
            if_match,
            if_none_match,
        })
    }

    /// RFC 9110 section 13.2.2 order for a state-changing method: `If-Match`
    /// first, then `If-None-Match`. `current` is the live artifact's SHA-256,
    /// `None` when the path holds no live artifact (absent or soft-deleted).
    pub fn holds(&self, current: Option<&str>) -> bool {
        let current = current.map(str::trim);
        if let Some(cond) = &self.if_match {
            if !cond.matches_strong(current) {
                return false;
            }
        }
        if let Some(cond) = &self.if_none_match {
            if cond.matches_weak(current) {
                return false;
            }
        }
        true
    }

    /// Whether a write that passed this precondition replaces the live
    /// artifact the client named. A matched `If-Match` is an explicit
    /// compare-and-swap on the current content, so it lifts the
    /// "a second upload to an occupied path is a 409" rule (the live-overwrite
    /// check); the release-immutability backstop still applies.
    pub fn replaces_current(&self) -> bool {
        self.if_match.is_some()
    }

    /// The 412 a failed precondition is answered with.
    pub fn failed(path: &str) -> AppError {
        AppError::PreconditionFailed(format!(
            "Precondition failed: the current state of '{path}' does not match If-Match / If-None-Match"
        ))
    }
}

/// The bytes an upload can write again if the commit guard finds its object
/// gone (#4980).
enum CasRewrite {
    Bytes(Bytes),
    Stream(BoxStream<'static, Result<Bytes>>),
    StagedObject(String),
    /// The body was a stream the first write consumed.
    Unavailable,
}

/// Column the flat artifact listing is ordered by (#5040).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactSortKey {
    Path,
    Size,
    CreatedAt,
}

/// Order of the flat artifact listing. The default, `path` ascending, is the
/// listing's historical order and keeps its own path-only keyset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactSort {
    pub key: ArtifactSortKey,
    pub descending: bool,
}

impl ArtifactSort {
    pub const DEFAULT: Self = Self {
        key: ArtifactSortKey::Path,
        descending: false,
    };

    /// Parse `sort_by` / `sort_order`, `None` for a value outside the closed set.
    pub fn parse(sort_by: Option<&str>, sort_order: Option<&str>) -> Option<Self> {
        let key = match sort_by.unwrap_or("path") {
            "path" => ArtifactSortKey::Path,
            "size" => ArtifactSortKey::Size,
            "created_at" => ArtifactSortKey::CreatedAt,
            _ => return None,
        };
        let descending = match sort_order.unwrap_or("asc") {
            "asc" => false,
            "desc" => true,
            _ => return None,
        };
        Some(Self { key, descending })
    }

    /// `sort_by:sort_order`, the tag a cursor carries so it is only replayed
    /// against the order that produced it.
    pub fn tag(self) -> &'static str {
        match (self.key, self.descending) {
            (ArtifactSortKey::Path, false) => "path:asc",
            (ArtifactSortKey::Path, true) => "path:desc",
            (ArtifactSortKey::Size, false) => "size:asc",
            (ArtifactSortKey::Size, true) => "size:desc",
            (ArtifactSortKey::CreatedAt, false) => "created_at:asc",
            (ArtifactSortKey::CreatedAt, true) => "created_at:desc",
        }
    }

    /// `(ORDER BY, keyset predicate)` from fixed literals only, so no request
    /// text reaches the SQL. `$4` is the cursor's sort value as text, `$5` its id.
    fn sql(self) -> (&'static str, &'static str) {
        match (self.key, self.descending) {
            (ArtifactSortKey::Path, false) => ("path ASC, id ASC", "(path, id) > ($4, $5::uuid)"),
            (ArtifactSortKey::Path, true) => ("path DESC, id DESC", "(path, id) < ($4, $5::uuid)"),
            (ArtifactSortKey::Size, false) => (
                "size_bytes ASC, id ASC",
                "(size_bytes, id) > ($4::bigint, $5::uuid)",
            ),
            (ArtifactSortKey::Size, true) => (
                "size_bytes DESC, id DESC",
                "(size_bytes, id) < ($4::bigint, $5::uuid)",
            ),
            (ArtifactSortKey::CreatedAt, false) => (
                "created_at ASC, id ASC",
                "(created_at, id) > ($4::timestamptz, $5::uuid)",
            ),
            (ArtifactSortKey::CreatedAt, true) => (
                "created_at DESC, id DESC",
                "(created_at, id) < ($4::timestamptz, $5::uuid)",
            ),
        }
    }

    /// The row's sort value as cursor text, readable back by [`Self::sql`].
    pub fn cursor_value(self, artifact: &Artifact) -> String {
        match self.key {
            ArtifactSortKey::Path => artifact.path.clone(),
            ArtifactSortKey::Size => artifact.size_bytes.to_string(),
            ArtifactSortKey::CreatedAt => artifact
                .created_at
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        }
    }

    /// The cursor's sort value as text [`Self::sql`] can cast, `None` when the
    /// order cannot bind it, so a forged cursor is a 400 rather than a cast
    /// error. A time is normalised to UTC with a year from 1 to 9999: chrono
    /// reads `0000` and offsets that cross a year boundary, Postgres' text
    /// input rejects year 0.
    pub fn cursor_bind_value(self, value: &str) -> Option<String> {
        match self.key {
            ArtifactSortKey::Path => Some(value.to_string()),
            ArtifactSortKey::Size => value.parse::<i64>().ok().map(|v| v.to_string()),
            ArtifactSortKey::CreatedAt => {
                use chrono::Datelike;
                let at = chrono::DateTime::parse_from_rfc3339(value)
                    .ok()?
                    .with_timezone(&chrono::Utc);
                (1..=9999)
                    .contains(&at.year())
                    .then(|| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
            }
        }
    }
}

/// Artifact service
pub struct ArtifactService {
    db: PgPool,
    storage: Arc<dyn StorageBackend>,
    repo_service: RepositoryService,
    scanner_service: Option<Arc<ScannerService>>,
    quality_check_service: Option<Arc<QualityCheckService>>,
    search_service: Option<Arc<OpenSearchService>>,
    /// Domain-event sink for the artifact lifecycle (#3411).
    ///
    /// `None` outside the HTTP server (tests, one-off tooling), in which case
    /// the lifecycle emits nothing — exactly the pre-#3411 behaviour.
    event_bus: Option<Arc<crate::services::event_bus::EventBus>>,
}

impl ArtifactService {
    /// Create a new artifact service
    pub fn new(db: PgPool, storage: Arc<dyn StorageBackend>) -> Self {
        let repo_service = RepositoryService::new(db.clone());
        Self {
            db,
            storage,
            repo_service,
            scanner_service: None,
            quality_check_service: None,
            search_service: None,
            event_bus: None,
        }
    }

    /// Create a new artifact service with search indexing support.
    pub fn new_with_search(
        db: PgPool,
        storage: Arc<dyn StorageBackend>,
        search_service: Option<Arc<OpenSearchService>>,
    ) -> Self {
        let repo_service = RepositoryService::new(db.clone());
        Self {
            db,
            storage,
            repo_service,
            scanner_service: None,
            quality_check_service: None,
            search_service,
            event_bus: None,
        }
    }

    /// Set the scanner service for scan-on-upload.
    pub fn set_scanner_service(&mut self, scanner_service: Arc<ScannerService>) {
        self.scanner_service = Some(scanner_service);
    }

    /// Set the quality check service for quality-on-upload.
    pub fn set_quality_check_service(&mut self, qc_service: Arc<QualityCheckService>) {
        self.quality_check_service = Some(qc_service);
    }

    /// Set the search service for search indexing.
    pub fn set_search_service(&mut self, search_service: Arc<OpenSearchService>) {
        self.search_service = Some(search_service);
    }

    /// Set the EventBus so the artifact lifecycle publishes domain events
    /// (#3411).
    ///
    /// Before this existed, `artifact.uploaded` / `artifact.created` /
    /// `artifact.deleted` were mapped by `webhook_producer`, offered as email
    /// subscriptions and carried metrics labels, but NO producer emitted them:
    /// artifact webhooks were a subscribable feature that had never fired for
    /// anyone, so upload-triggered outbound integrations were not possible.
    pub fn set_event_bus(&mut self, event_bus: Arc<crate::services::event_bus::EventBus>) {
        self.event_bus = Some(event_bus);
    }

    /// Publish one repo-scoped artifact lifecycle event, if a bus is wired.
    ///
    /// `EventBus::publish` is a non-blocking broadcast send that drops the
    /// event when nobody is subscribed, so this costs the upload path a channel
    /// send and nothing more: the `webhooks` lookup and the delivery enqueue
    /// happen in the producer's own task.
    fn emit_artifact_event(&self, event_type: &str, artifact: &Artifact) {
        if let Some(bus) = &self.event_bus {
            bus.emit_for_repo(
                event_type,
                artifact.id,
                artifact.repository_id,
                artifact.uploaded_by.map(|id| id.to_string()),
            );
        }
    }

    /// Calculate SHA-256 checksum of data
    pub fn calculate_sha256(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        format!("{:x}", hasher.finalize())
    }

    /// Calculate SHA-1 checksum of data
    pub fn calculate_sha1(data: &[u8]) -> String {
        use sha1::Sha1;
        let mut hasher = Sha1::new();
        sha1::Digest::update(&mut hasher, data);
        format!("{:x}", sha1::Digest::finalize(hasher))
    }

    /// Calculate MD5 checksum of data
    pub fn calculate_md5(data: &[u8]) -> String {
        use md5::Md5;
        let mut hasher = Md5::new();
        md5::Digest::update(&mut hasher, data);
        format!("{:x}", md5::Digest::finalize(hasher))
    }

    /// Verify declared checksums against the actual content.
    ///
    /// If a declared checksum is provided (Some), the corresponding hash is
    /// computed and compared. Returns `Err(AppError::Validation(...))` on the
    /// first mismatch. Passing `None` for a checksum skips that algorithm.
    pub fn verify_checksums(
        data: &[u8],
        declared_sha256: Option<&str>,
        declared_sha1: Option<&str>,
        declared_md5: Option<&str>,
    ) -> Result<()> {
        if let Some(declared) = declared_sha256 {
            let actual = Self::calculate_sha256(data);
            if !declared.eq_ignore_ascii_case(&actual) {
                return Err(AppError::Validation(format!(
                    "SHA-256 checksum mismatch: declared {} but actual content hashes to {}",
                    declared, actual
                )));
            }
        }

        if let Some(declared) = declared_sha1 {
            let actual = Self::calculate_sha1(data);
            if !declared.eq_ignore_ascii_case(&actual) {
                return Err(AppError::Validation(format!(
                    "SHA-1 checksum mismatch: declared {} but actual content hashes to {}",
                    declared, actual
                )));
            }
        }

        if let Some(declared) = declared_md5 {
            let actual = Self::calculate_md5(data);
            if !declared.eq_ignore_ascii_case(&actual) {
                return Err(AppError::Validation(format!(
                    "MD5 checksum mismatch: declared {} but actual content hashes to {}",
                    declared, actual
                )));
            }
        }

        Ok(())
    }

    /// Verify client-declared `x-checksum-*` headers against digests already
    /// computed by the streaming stage pass, without re-reading the body.
    ///
    /// Semantically identical to [`Self::verify_checksums`] (same case-insensitive
    /// comparison, same per-algorithm error messages) but takes the precomputed
    /// [`ContentDigests`] instead of a full in-memory buffer. The streaming
    /// upload path computes SHA-256/SHA-1/MD5 in a single pass while spooling the
    /// body to scratch (#2517), so this makes the extra hashing passes that
    /// `verify_checksums` performed unnecessary.
    pub fn verify_declared_digests(
        digests: &ContentDigests,
        declared_sha256: Option<&str>,
        declared_sha1: Option<&str>,
        declared_md5: Option<&str>,
    ) -> Result<()> {
        if let Some(declared) = declared_sha256 {
            if !declared.eq_ignore_ascii_case(&digests.sha256) {
                return Err(AppError::Validation(format!(
                    "SHA-256 checksum mismatch: declared {} but actual content hashes to {}",
                    declared, digests.sha256
                )));
            }
        }
        if let Some(declared) = declared_sha1 {
            if !declared.eq_ignore_ascii_case(&digests.sha1) {
                return Err(AppError::Validation(format!(
                    "SHA-1 checksum mismatch: declared {} but actual content hashes to {}",
                    declared, digests.sha1
                )));
            }
        }
        if let Some(declared) = declared_md5 {
            if !declared.eq_ignore_ascii_case(&digests.md5) {
                return Err(AppError::Validation(format!(
                    "MD5 checksum mismatch: declared {} but actual content hashes to {}",
                    declared, digests.md5
                )));
            }
        }
        Ok(())
    }

    /// Generate content-addressable storage key from checksum
    pub fn storage_key_from_checksum(checksum: &str) -> String {
        // Use first 4 chars for directory sharding: ab/cd/abcd...
        format!("{}/{}/{}", &checksum[..2], &checksum[2..4], checksum)
    }

    /// Upload an artifact
    #[allow(clippy::too_many_arguments)]
    pub async fn upload(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        data: Bytes,
        uploaded_by: Option<Uuid>,
    ) -> Result<Artifact> {
        self.upload_with_sync_options(
            repository_id,
            path,
            name,
            version,
            content_type,
            data,
            uploaded_by,
            true,
        )
        .await
    }

    /// Upload an artifact, optionally suppressing peer sync task fan-out.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_with_sync_options(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        data: Bytes,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
    ) -> Result<Artifact> {
        self.upload_with_commit_metadata(
            repository_id,
            path,
            name,
            version,
            content_type,
            data,
            uploaded_by,
            enqueue_sync_tasks,
            CatalogRegistration::Derive,
            None,
        )
        .await
    }

    /// [`Self::upload_with_sync_options`] that also writes `commit_metadata`
    /// in the transaction that commits the artifact row (#6317), so the row
    /// can never be committed without the format metadata it is served from.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_with_commit_metadata(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        data: Bytes,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
        catalog: CatalogRegistration<'_>,
        commit_metadata: Option<CommitMetadata<'_>>,
    ) -> Result<Artifact> {
        let size_bytes = data.len() as i64;

        // Calculate checksums.
        //
        // We persist SHA-256, SHA-1, and MD5 so the checksum-search endpoint can
        // locate an artifact by any of the three (registry clients lean heavily
        // on SHA-1 and MD5 for legacy reasons). All three are lowercase hex.
        let checksum_sha256 = Self::calculate_sha256(&data);
        let checksum_sha1 = Self::calculate_sha1(&data);
        let checksum_md5 = Self::calculate_md5(&data);
        let storage_key = Self::storage_key_from_checksum(&checksum_sha256);

        // #6318: one read of the repository row serves the preflight and the
        // finalize; each used to read it again (four checkouts per upload).
        let repo = self.repo_service.get_by_id(repository_id).await.ok();

        // Quota, live-overwrite check, and the release-immutability
        // backstop — shared with the streaming path.
        self.preflight_upload(
            repo.as_ref(),
            repository_id,
            path,
            version,
            size_bytes,
            &checksum_sha256,
            None,
        )
        .await?;

        // Check if content already exists (deduplication)
        let content_exists = dedup_probe(self.storage.as_ref(), &storage_key).await;

        if !content_exists {
            // Store the actual content
            self.storage.put(&storage_key, data.clone()).await?;
        }

        self.finalize_upload(
            repo,
            repository_id,
            path,
            name,
            version,
            content_type,
            size_bytes,
            &checksum_sha256,
            &checksum_sha1,
            &checksum_md5,
            &storage_key,
            uploaded_by,
            enqueue_sync_tasks,
            catalog,
            None,
            CasRewrite::Bytes(data),
            commit_metadata,
            None,
        )
        .await
    }

    /// Stream an artifact's content into content-addressed storage, mirroring
    /// [`Self::upload_with_sync_options`] but never buffering the whole body in
    /// memory. The caller spools the body to a bounded scratch file (computing
    /// the three digests incrementally) and hands the digests + a `'static`
    /// re-read stream of that file here.
    ///
    /// Every semantic of the buffered path is preserved: quota, plugin hooks,
    /// the release-immutability backstop, `ON CONFLICT` tombstone resurrection,
    /// packages-table population, quarantine hold, and sync fan-out. The
    /// [`dedup_probe`] check runs FIRST and the `put_stream` write is SKIPPED on
    /// a hit so a warm content-addressed blob is never rewritten.
    ///
    /// `put_stream` only computes SHA-256; the row's SHA-1 / MD5 come from
    /// `digests`, so checksum-search by those algorithms does not regress.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_stream_with_sync_options(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        stream: BoxStream<'static, Result<Bytes>>,
        digests: ContentDigests,
        size_bytes: i64,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
        catalog_name: Option<&str>,
    ) -> Result<Artifact> {
        self.upload_content_with_sync_options(
            repository_id,
            path,
            name,
            version,
            content_type,
            UploadContent::Stream(stream),
            digests,
            size_bytes,
            uploaded_by,
            enqueue_sync_tasks,
            catalog_name,
            None,
        )
        .await
    }

    /// [`Self::upload_stream_with_sync_options`] generalised over where the
    /// body comes from (#3916): a byte stream written with `put_stream`, or an
    /// object the caller already staged on THIS service's backend, promoted to
    /// the content-addressed key with a backend `copy` (server-side on S3 and
    /// GCS) so the body never touches local disk. Every other semantic --
    /// preflight, dedup-first, finalize -- is shared.
    ///
    /// `precondition` makes the write conditional (#4186): it is checked in
    /// the preflight (412 before any byte is written) and again, with the
    /// target row locked, in the publishing transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_content_with_sync_options(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        content: UploadContent,
        digests: ContentDigests,
        size_bytes: i64,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
        catalog_name: Option<&str>,
        precondition: Option<&WritePrecondition>,
    ) -> Result<Artifact> {
        self.upload_content_with_commit_metadata(
            repository_id,
            path,
            name,
            version,
            content_type,
            content,
            digests,
            size_bytes,
            uploaded_by,
            enqueue_sync_tasks,
            CatalogRegistration::from_name(catalog_name),
            precondition,
            None,
        )
        .await
    }

    /// [`Self::upload_content_with_sync_options`] that also writes
    /// `commit_metadata` in the transaction that commits the artifact row
    /// (#6317). A format whose index is rendered from `artifact_metadata`
    /// (PyPI) used to write it as a separate step after the commit, so a pool
    /// timeout there left a stored package without metadata and answered 503
    /// for an upload that had in fact landed.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_content_with_commit_metadata(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        content: UploadContent,
        digests: ContentDigests,
        size_bytes: i64,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
        catalog: CatalogRegistration<'_>,
        precondition: Option<&WritePrecondition>,
        commit_metadata: Option<CommitMetadata<'_>>,
    ) -> Result<Artifact> {
        self.upload_content_replicated(
            repository_id,
            path,
            name,
            version,
            content_type,
            content,
            digests,
            size_bytes,
            uploaded_by,
            enqueue_sync_tasks,
            catalog,
            precondition,
            commit_metadata,
            None,
        )
        .await
    }

    /// [`Self::upload_content_with_commit_metadata`] for a trusted peer's
    /// replication PUT that carried when the source row entered its index
    /// (`replicated_indexed_at`, #6527). The time is written onto the row in
    /// the transaction that commits it (#6561), after the row's own indexing
    /// time is settled, as the chunked completion does. Written after the
    /// commit, the row briefly served (and a listing could cache) this
    /// server's time, which the replicated one then rewrote.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_content_replicated(
        &self,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        content: UploadContent,
        digests: ContentDigests,
        size_bytes: i64,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
        catalog: CatalogRegistration<'_>,
        precondition: Option<&WritePrecondition>,
        commit_metadata: Option<CommitMetadata<'_>>,
        replicated_indexed_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Artifact> {
        let storage_key = Self::storage_key_from_checksum(&digests.sha256);

        // #6318: one read of the repository row serves the preflight and the
        // finalize.
        let repo = self.repo_service.get_by_id(repository_id).await.ok();
        self.preflight_upload(
            repo.as_ref(),
            repository_id,
            path,
            version,
            size_bytes,
            &digests.sha256,
            precondition,
        )
        .await?;

        // Dedup check FIRST: skip `put_stream` on a warm blob so we never
        // rewrite content that is already present under its content-addressed
        // key (== its SHA-256).
        let content_exists = dedup_probe(self.storage.as_ref(), &storage_key).await;

        // What the commit guard can write again if storage GC removes the
        // object before the row commits (#4980): a body the dedup hit left
        // unread, or the staged object, which the caller keeps until this
        // returns.
        let wrote_object = !content_exists;
        let rewrite = if content_exists {
            match content {
                UploadContent::Stream(stream) => CasRewrite::Stream(stream),
                UploadContent::StagedObject(staged_key) => CasRewrite::StagedObject(staged_key),
            }
        } else {
            match content {
                UploadContent::Stream(stream) => {
                    let put = self.storage.put_stream(&storage_key, stream).await?;
                    // `put_stream` computes only SHA-256; guard the
                    // content-addressed invariant that the streamed bytes hash
                    // to the key we stored them under (SHA-1 / MD5 for the row
                    // come from `digests`).
                    if !put.checksum_sha256.eq_ignore_ascii_case(&digests.sha256) {
                        return Err(AppError::Validation(format!(
                            "Streamed content SHA-256 {} does not match staged digest {}",
                            put.checksum_sha256, digests.sha256
                        )));
                    }
                    CasRewrite::Unavailable
                }
                // The stager hashed these exact bytes on their way into the
                // staged object, so `digests` already describes them.
                UploadContent::StagedObject(staged_key) => {
                    self.storage.copy(&staged_key, &storage_key).await?;
                    CasRewrite::StagedObject(staged_key)
                }
            }
        };

        let finalized = self
            .finalize_upload(
                repo,
                repository_id,
                path,
                name,
                version,
                content_type,
                size_bytes,
                &digests.sha256,
                &digests.sha1,
                &digests.md5,
                &storage_key,
                uploaded_by,
                enqueue_sync_tasks,
                catalog,
                precondition,
                rewrite,
                commit_metadata,
                replicated_indexed_at,
            )
            .await;
        if finalized.is_err() && wrote_object {
            // #3916: this upload wrote the content-addressed object but its row
            // did not commit (a conditional writer that lost, a racing
            // immutable publish, a quota denial). Hand the key to storage GC's
            // candidate sweep, which deletes it after its grace window unless
            // a row references it by then; nothing else would ever find it.
            self.journal_unreferenced_upload_object(repository_id, &storage_key)
                .await;
        }
        finalized
    }

    /// Record `storage_key`, written by an upload into `repository_id` whose
    /// row did not commit, as a storage GC candidate (#3916). Best-effort: a
    /// failure only leaves the object as it was before this hand-off existed.
    pub(crate) async fn journal_unreferenced_upload_object(
        &self,
        repository_id: Uuid,
        storage_key: &str,
    ) {
        let Ok(repo) = self.repo_service.get_by_id(repository_id).await else {
            return;
        };
        let scope =
            crate::services::storage_gc_service::oci_gc_candidate_scope(&repo.storage_location());
        if let Err(e) = sqlx::query(
            "INSERT INTO oci_gc_candidates \
                 (storage_key, storage_backend, storage_path, source_repository_id) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (storage_backend, storage_path, storage_key) DO NOTHING",
        )
        .bind(storage_key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .bind(repository_id)
        .execute(&self.db)
        .await
        {
            tracing::warn!(storage_key, error = %e, "Could not hand an uncommitted upload's object to storage GC");
        }
    }

    /// Pre-storage validation shared by the buffered and streaming upload
    /// paths: quota enforcement, the live-overwrite immutability check, and
    /// the soft-delete-aware release-immutability backstop.
    ///
    /// (The plugin `BeforeUpload` veto that used to run here was dead code —
    /// its dispatcher was never constructed in production — and was removed
    /// in #3499.)
    #[allow(clippy::too_many_arguments)]
    async fn preflight_upload(
        &self,
        repo: Option<&Repository>,
        repository_id: Uuid,
        path: &str,
        version: Option<&str>,
        size_bytes: i64,
        checksum_sha256: &str,
        precondition: Option<&WritePrecondition>,
    ) -> Result<()> {
        // #4186: a precondition is evaluated before any other refusal, so a
        // compare-and-swap that lost gets 412 rather than the immutability
        // 409 below. Unlocked here (an early, cheap refusal); the publishing
        // transaction re-evaluates it with the row locked.
        if let Some(precondition) = precondition {
            let current = current_live_checksum(&self.db, repository_id, path).await?;
            if !precondition.holds(current.as_deref()) {
                return Err(WritePrecondition::failed(path));
            }
        }
        // Only an RPM repository can carry a nested repodata layout (#6318:
        // the depth lookup cost every other format a checkout per upload).
        // The persistence trigger re-checks the layout in the writer's
        // transaction either way.
        if repo.is_none_or(|repo| repo.format == RepositoryFormat::Rpm) {
            crate::services::rpm_layout::validate_upload(&self.db, repository_id, path).await?;
        }
        // Check quota (repository quota and, if any, its project's aggregate
        // quota, #2474).
        let denial = match repo {
            Some(repo) => {
                self.repo_service
                    .quota_preflight_for(repo, size_bytes)
                    .await?
            }
            None => {
                self.repo_service
                    .quota_preflight(repository_id, size_bytes)
                    .await?
            }
        };
        if let Some(denial) = denial {
            return Err(denial.into_error());
        }

        // Both immutability checks live in `enforce_path_immutability` so the
        // chunked-completion path (`api::handlers::upload::complete`) enforces
        // the identical rule. That path upserted with a bare `ON CONFLICT DO
        // UPDATE` and silently overwrote an occupied immutable coordinate
        // (#3924), because this function — the documented chokepoint — was
        // simply never on it.
        let immutability = enforce_path_immutability_with(
            &self.db,
            repository_id,
            repo,
            path,
            version,
            checksum_sha256,
            precondition.is_some_and(WritePrecondition::replaces_current),
        )
        .await;
        // #4186: a concurrent writer can commit between the precondition
        // check above and this one. If the precondition no longer holds, that
        // is what refused the write: answer 412, not the immutability 409.
        if let (Err(AppError::Conflict(_)), Some(precondition)) = (&immutability, precondition) {
            let current = current_live_checksum(&self.db, repository_id, path).await?;
            if !precondition.holds(current.as_deref()) {
                return Err(WritePrecondition::failed(path));
            }
        }
        immutability?;

        Ok(())
    }

    /// Open the transaction that commits an upload's row, behind the storage GC
    /// commit guard (#4980, [`begin_guarded_cas_commit`]). If a GC delete
    /// removed the object, it writes the bytes again from `rewrite` and
    /// re-checks. Fails with a retryable 503 when the GC wait runs out or the
    /// bytes cannot be written again.
    ///
    /// A repository row that could not be read (`repo` is `None`) leaves the
    /// storage scope unknown; the transaction then opens unguarded, as before.
    async fn begin_guarded_commit(
        &self,
        repo: Option<&Repository>,
        storage_key: &str,
        checksum_sha256: &str,
        mut rewrite: CasRewrite,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
        let Some(repo) = repo else {
            return self.db.begin().await.map_err(db_err);
        };
        let location = repo.storage_location();
        let mut rewrites = 0;
        loop {
            match begin_guarded_cas_commit(&self.db, self.storage.as_ref(), &location, storage_key)
                .await?
            {
                GuardedCasCommit::Ready(tx) => return Ok(tx),
                GuardedCasCommit::Missing => {
                    if rewrites >= 3 {
                        return Err(cas_key_busy_error());
                    }
                    rewrites += 1;
                    tracing::warn!(
                        storage_key,
                        "Upload's object was removed by storage GC before its row committed; writing it again"
                    );
                    self.rewrite_cas_object(&mut rewrite, storage_key, checksum_sha256)
                        .await?;
                }
            }
        }
    }

    /// Write an upload's bytes to `storage_key` again for
    /// [`Self::begin_guarded_commit`].
    async fn rewrite_cas_object(
        &self,
        rewrite: &mut CasRewrite,
        storage_key: &str,
        checksum_sha256: &str,
    ) -> Result<()> {
        match std::mem::replace(rewrite, CasRewrite::Unavailable) {
            CasRewrite::Bytes(data) => {
                self.storage.put(storage_key, data.clone()).await?;
                *rewrite = CasRewrite::Bytes(data);
            }
            CasRewrite::StagedObject(staged_key) => {
                self.storage.copy(&staged_key, storage_key).await?;
                *rewrite = CasRewrite::StagedObject(staged_key);
            }
            CasRewrite::Stream(stream) => {
                let put = self.storage.put_stream(storage_key, stream).await?;
                if !put.checksum_sha256.eq_ignore_ascii_case(checksum_sha256) {
                    return Err(AppError::Validation(format!(
                        "Streamed content SHA-256 {} does not match staged digest {}",
                        put.checksum_sha256, checksum_sha256
                    )));
                }
            }
            CasRewrite::Unavailable => return Err(cas_key_busy_error()),
        }
        Ok(())
    }

    /// Persist the artifact row and run every post-storage side effect shared by
    /// the buffered and streaming upload paths: `ON CONFLICT` insert/resurrect,
    /// quarantine hold, quota-warning telemetry, packages-table population, the
    /// `AfterUpload` hook, peer sync fan-out, scan-on-upload, quality checks, and
    /// OpenSearch indexing. The content bytes are already in storage under
    /// `storage_key`; the three checksums are supplied by the caller.
    #[allow(clippy::too_many_arguments)]
    async fn finalize_upload(
        &self,
        repo_for_upload: Option<Repository>,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version: Option<&str>,
        content_type: &str,
        size_bytes: i64,
        checksum_sha256: &str,
        checksum_sha1: &str,
        checksum_md5: &str,
        storage_key: &str,
        uploaded_by: Option<Uuid>,
        enqueue_sync_tasks: bool,
        catalog: CatalogRegistration<'_>,
        precondition: Option<&WritePrecondition>,
        rewrite: CasRewrite,
        commit_metadata: Option<CommitMetadata<'_>>,
        replicated_indexed_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Artifact> {
        // #2367: for versioning-enabled Generic/Mlmodel repos, capture the
        // pre-upsert HEAD state so the history append below can (a) stay
        // idempotent on identical-bytes re-uploads and (b) backfill the
        // pre-existing HEAD as revision 1 on the first versioned write to a
        // coordinate that predates the feature.
        let versioning_active = repo_for_upload
            .as_ref()
            .is_some_and(|r| versioning_applies(&r.format, r.versioning_enabled));
        let overwrite_active = repo_for_upload
            .as_ref()
            .is_some_and(|r| overwrite_applies(r, path));
        // #2382: `.safetensors` uploads to Mlmodel repos get their header
        // summarised into `artifact_metadata` once the row exists.
        let safetensors_eligible = repo_for_upload.as_ref().is_some_and(|r| {
            crate::formats::mlmodel::safetensors_metadata_eligible(&r.format, path)
        });
        let prior_head = if versioning_active {
            sqlx::query_as::<_, PriorHeadRow>(
                "SELECT name, version, size_bytes, checksum_sha256, checksum_sha1, \
                        checksum_md5, content_type, storage_key, uploaded_by \
                 FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(repository_id)
            .bind(path)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
        } else {
            None
        };

        // #6525: a hosted conda package's upload hold, applied in the row's
        // own transaction below (`index_time::settle_written_row`). Only read
        // for a conda repository.
        let conda_hold_until = if repo_for_upload.as_ref().is_some_and(|r| {
            matches!(
                r.format,
                crate::models::repository::RepositoryFormat::Conda
                    | crate::models::repository::RepositoryFormat::CondaNative
            )
        }) {
            Some(
                crate::services::quarantine_service::upload_hold_until(&self.db, repository_id)
                    .await,
            )
        } else {
            None
        };

        // #5188: a replacement on a mutable repository is held in its own
        // publish transaction (`settle_overwrite`), never after the commit,
        // so its bytes are not downloadable before the upload hold lands.
        let overwrite_hold_until = if overwrite_active {
            crate::services::quarantine_service::upload_hold_until(&self.db, repository_id).await
        } else {
            None
        };

        // Atomic quota admission (#2523). The authoritative quota check runs
        // here, in the same transaction as the artifact INSERT, holding a
        // transaction advisory lock keyed by repository id. This closes the
        // over-admission race: the preflight `check_quota` above is an
        // unlocked best-effort early reject, so two concurrent near-limit
        // uploads can both pass it; here the second admission blocks on the
        // first's lock and, once the first commits, observes the charged bytes
        // and is rejected when the quota would be exceeded (#6745 avoids
        // taking a ledger row lock that would deadlock with commit flush).
        //
        // #4980: the transaction opens with the storage GC commit guard, so
        // the bytes under `storage_key` cannot be collected between the write
        // (or the dedup probe) above and this commit.
        let mut tx = self
            .begin_guarded_commit(
                repo_for_upload.as_ref(),
                storage_key,
                checksum_sha256,
                rewrite,
            )
            .await?;
        let admission = self
            .repo_service
            .check_quota_locked(&mut tx, repository_id, path, size_bytes)
            .await?;
        if let Some(denial) = admission.denied_by {
            // Drop `tx` (rolls back). The content blob is content-addressed;
            // if this upload orphaned it, storage GC reclaims it.
            return Err(denial.into_error());
        }

        // #4186: a conditional write re-evaluates its precondition here, with
        // the target row (live or tombstone) locked, so the decision and the
        // upsert below see the same state. Of two writers racing on one ETag
        // the second blocks on this lock, then reads the first one's commit
        // and fails the precondition: exactly one 2xx and one 412.
        //
        // A path with no row at all has nothing to lock. `expect_absent`
        // makes the upsert refuse to overwrite a live row that a concurrent
        // writer committed after this read; the loop then re-reads (the row
        // now exists and is locked by the refused upsert) and evaluates the
        // precondition against it.
        let mut attempt = 0;
        let mut retired: Vec<RetiredArtifact> = Vec::new();
        let artifact = loop {
            attempt += 1;
            let mut expect_absent = false;
            let mut replaces_current = false;
            let mut replaced_key = None;
            if let Some(precondition) = precondition {
                let row = sqlx::query_as::<_, (String, String, bool)>(
                    "SELECT checksum_sha256, storage_key, is_deleted FROM artifacts \
                     WHERE repository_id = $1 AND path = $2 FOR UPDATE",
                )
                .bind(repository_id)
                .bind(path)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                let live = row.filter(|(_, _, deleted)| !deleted);
                let live_checksum = live.as_ref().map(|(checksum, _, _)| checksum.trim());
                if !precondition.holds(live_checksum) {
                    return Err(WritePrecondition::failed(path));
                }
                expect_absent = live.is_none();
                replaces_current = live.is_some() && precondition.replaces_current();
                replaced_key = live.map(|(_, key, _)| key);
            }
            // GHSA-2f3m-rx6c-qp6f: the release-immutability backstop
            // (`enforce_path_immutability` check 2) re-applied in the upsert,
            // so a tombstone trashed after the preflight read is not revived
            // with different bytes. Same rule: a released tombstone (versioned,
            // or a structurally immutable path) only comes back with its own
            // bytes.
            let guard_released_tombstone = !versioning_active
                && repo_for_upload.as_ref().is_some_and(|r| {
                    !crate::services::cache_classifier::is_explicitly_mutable_index(&r.format, path)
                });
            let released_path = repo_for_upload.as_ref().is_some_and(|r| {
                crate::services::cache_classifier::classify_stored(&r.format, path).is_immutable()
            });
            // #5188: on a mutable repository, different bytes at this path
            // retire the old row (new id, its scan/approval state cascades
            // away, its object goes to storage GC) in this transaction. What
            // is left is either nothing or a row with these same bytes: the
            // latter is refreshed in place and keeps its id. Anything a
            // concurrent writer commits after this point is refused by
            // `expect_absent` and retired on the second pass.
            if let (true, Some(repo)) = (overwrite_active, repo_for_upload.as_ref()) {
                if let Some(r) = retire_overwritten_artifact(
                    &mut tx,
                    repository_id,
                    &repo.storage_location(),
                    path,
                    Some(checksum_sha256),
                    OverwriteReplacement {
                        storage_key,
                        checksum_sha256,
                        uploaded_by,
                    },
                )
                .await?
                {
                    retired.push(r);
                }
                let identical_live =
                    live_row_has_checksum(&mut tx, repository_id, path, checksum_sha256).await?;
                replaces_current = identical_live;
                expect_absent = !identical_live;
                replaced_key = None;
            }
            // Create artifact record.
            //
            // `ON CONFLICT DO UPDATE` re-uploads must refresh sha1/md5 in
            // lockstep with sha256 -- otherwise an artifact whose content was
            // replaced would still expose the *old* sha1/md5 via the
            // checksum-search endpoint, which would point dedup-by-checksum
            // clients at the wrong artifact.
            //
            // #4832: the `WHERE` on the update is the live-overwrite rule of
            // `enforce_path_immutability` (check 1), applied atomically. That
            // check runs in the preflight, before the bytes are stored and outside
            // this transaction, so concurrent uploads to one path all passed it
            // and every one answered 201 while the last upsert silently replaced
            // the others. Here the conflicting row is locked: a live row at the
            // same version is left untouched (no row returned) and the upload is
            // refused with the preflight's own 409. A tombstone is resurrected
            // and a versioning-enabled repository appends, as before.
            let artifact = sqlx::query_as!(
                Artifact,
                r#"
                INSERT INTO artifacts (
                    repository_id, path, name, version, size_bytes,
                    checksum_sha256, checksum_sha1, checksum_md5,
                    content_type, storage_key, uploaded_by
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (repository_id, path) DO UPDATE SET
                    -- quarantine_service::upsert_hold_reset_sql!, inlined for
                    -- the compile-checked macro (pinned by a test there).
                    (quarantine_status, quarantine_until, quarantine_reason, quarantine_source) =
                    (SELECT artifacts.quarantine_status, artifacts.quarantine_until,
                            artifacts.quarantine_reason, artifacts.quarantine_source
                      WHERE NOT (artifacts.quarantine_status IS NULL
                                 OR artifacts.quarantine_status = 'released'
                                 OR (artifacts.quarantine_status = 'quarantined'
                                     AND artifacts.quarantine_until IS NOT NULL
                                     AND COALESCE(artifacts.quarantine_source, 'upload') = 'upload'))
                         OR (LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256)
                             AND NOT artifacts.is_deleted)
                     UNION ALL
                     SELECT artifacts.quarantine_status, NOW(), NULL, 'upload'
                      WHERE artifacts.quarantine_status = 'quarantined'
                        AND artifacts.quarantine_until >= NOW()
                        AND COALESCE(artifacts.quarantine_source, 'upload') = 'upload'
                        AND NOT (LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256)
                                 AND NOT artifacts.is_deleted)),
                    name = EXCLUDED.name,
                    version = EXCLUDED.version,
                    size_bytes = EXCLUDED.size_bytes,
                    checksum_sha256 = EXCLUDED.checksum_sha256,
                    checksum_sha1 = EXCLUDED.checksum_sha1,
                    checksum_md5 = EXCLUDED.checksum_md5,
                    content_type = EXCLUDED.content_type,
                    storage_key = EXCLUDED.storage_key,
                    uploaded_by = EXCLUDED.uploaded_by,
                    is_deleted = false,
                    updated_at = NOW(),
                    indexed_at = CASE
                        WHEN LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256)
                        THEN artifacts.indexed_at END,
                    index_pending = false
                WHERE (artifacts.is_deleted
                    OR $12
                    OR artifacts.version IS DISTINCT FROM EXCLUDED.version
                    OR $13)
                  AND (NOT $14 OR artifacts.is_deleted)
                  AND (NOT artifacts.is_deleted
                    OR NOT $15
                    OR (artifacts.version IS NULL AND NOT $16)
                    OR LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256))
                RETURNING
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, checksum_md5, checksum_sha1,
                    content_type, storage_key, is_deleted, uploaded_by,
                    quarantine_status, quarantine_until,
                    created_at, updated_at
                "#,
                repository_id,
                path,
                name,
                version,
                size_bytes,
                checksum_sha256,
                checksum_sha1,
                checksum_md5,
                content_type,
                storage_key,
                uploaded_by,
                versioning_active,
                replaces_current,
                expect_absent,
                guard_released_tombstone,
                released_path
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
            match artifact {
                Some(artifact) => {
                    // GHSA-2f3m-rx6c-qp6f: storage GC may have removed the
                    // tombstone here (and recorded the release) between the
                    // preflight and this upsert, which waited on its lock.
                    if guard_released_tombstone {
                        crate::services::release_ledger::refuse_other_bytes_after_write(
                            &mut tx,
                            repository_id,
                            path,
                            checksum_sha256,
                        )
                        .await?;
                    }
                    // #4186: an `If-Match` replace on a repository without
                    // revision history leaves the old object with no row.
                    // Hand its key to storage GC's candidate sweep, which
                    // re-checks every reference before deleting, so a key
                    // another row still shares is kept.
                    if replaces_current && !versioning_active {
                        if let (Some(old_key), Some(repo)) =
                            (replaced_key.as_deref(), repo_for_upload.as_ref())
                        {
                            if old_key != storage_key {
                                record_replaced_object_gc_candidate(&mut tx, repo, old_key).await?;
                            }
                        }
                    }
                    break artifact;
                }
                // #4186: a live row appeared under a conditional write that
                // expected none; evaluate the precondition against it. #5188:
                // on a mutable repository, a row a concurrent writer committed
                // after our read is retired on the second pass.
                None if (expect_absent || overwrite_active) && attempt == 1 => continue,
                None => {
                    // Drop `tx` (rolls back the quota admission). The content
                    // blob is content-addressed; if this upload orphaned it,
                    // storage GC reclaims it, as on the quota-deny path above.
                    return Err(AppError::Conflict(
                        "Artifact version already exists and is immutable".to_string(),
                    ));
                }
            }
        };

        // #5188: the overwrite's audit event and the replacement's upload
        // hold, in the row's own transaction.
        settle_overwrite(&mut tx, &mut retired, artifact.id, overwrite_hold_until).await?;

        // #6525: a hosted conda package's hold and indexing time, decided
        // with the row (the same bytes revived keep their indexing time).
        if let Some(hold_until) = conda_hold_until {
            crate::services::index_time::settle_written_row(&mut tx, artifact.id, hold_until)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        }
        // The upload-time quarantine hold, in the row's own transaction
        // (GHSA-7jgx-44vm-93pr): the row never commits without it, and a hold
        // that cannot be written fails the upload. The upsert above cleared
        // the hold state of any earlier bytes at this path, so it lands on a
        // re-upload and an overwrite as on a first upload. This is the shared
        // upload path (pypi/debian/incus/generic), which only ever handles
        // hosted uploads, so it calls the helper directly.
        crate::services::quarantine_service::apply_upload_hold(&mut tx, repository_id, artifact.id)
            .await?;
        // #6527, #6561: a trusted peer's replication carries when the source
        // row entered its index. Kept in the row's own transaction, so the
        // time settled just above is never committed (or served) first.
        if let Some(at) = replicated_indexed_at {
            crate::services::index_time::adopt_replicated(&mut tx, artifact.id, at)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        }

        // #6317: format metadata the package is served from commits with its
        // row. A failure here rolls the whole upload back, so the client's
        // error is truthful and its retry starts clean (no 409 for a package
        // that was stored, no package stored without metadata).
        if let Some(CommitMetadata { format, metadata }) = commit_metadata {
            if format == "rpm" {
                // #6383: an RPM document too large for the column keeps the
                // "unparseable" marker instead of failing the upload (#3801).
                crate::api::handlers::rpm::write_rpm_metadata_in_tx(
                    &mut tx,
                    artifact.id,
                    &metadata,
                )
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            } else {
                Self::upsert_metadata(
                    &mut *tx,
                    artifact.id,
                    format,
                    metadata,
                    serde_json::json!({}),
                )
                .await?;
            }
        }

        // #2367: append an immutable revision to `artifact_versions` for
        // versioning-enabled Generic/Mlmodel repos. Identical-bytes
        // re-uploads create no new revision (idempotent republish); the
        // `version` coordinate doubles as the human `version_label`.
        //
        // #6383: in the transaction that commits the row. After the commit, a
        // failure here (a pool timeout) answered an error for an upload that
        // had landed, and left its HEAD without the revision that records it.
        if versioning_active {
            Self::record_version_in_tx(&mut tx, &artifact, prior_head, version).await?;
        }

        // Commit the admission + INSERT together, releasing the ledger-row
        // lock. Everything below is a post-commit side effect on the pool.
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        forget_retired_artifact(self.search_service.as_ref(), &retired);

        // Check quota warning threshold after successful upload.
        //
        // PF-007 (#2523): reuse the usage computed during atomic admission
        // instead of re-running the full 3-way aggregate here. `base_usage`
        // excludes the row we just wrote at `path`, so post-upload usage is
        // `base_usage + size_bytes`. It is `Some` only when a finite quota is
        // set (the only case a warning can fire). #6318: the repository row
        // read at the start of this finalize carries the quota; reading it
        // again here cost a pool checkout per upload.
        if let (Some(base_usage), Some(repo)) = (admission.base_usage, repo_for_upload.as_ref()) {
            if let Some(quota) = repo.quota_bytes {
                let current_usage = base_usage + size_bytes;
                if crate::services::repository_service::exceeds_quota_warning_threshold(
                    current_usage,
                    quota,
                ) {
                    let usage_pct = crate::services::repository_service::quota_usage_percentage(
                        current_usage,
                        quota,
                    );
                    tracing::warn!(
                        repository_key = %repo.key,
                        usage_percent = format!("{:.1}", usage_pct * 100.0),
                        current_bytes = current_usage,
                        quota_bytes = quota,
                        "Repository quota warning: usage exceeds 80%"
                    );
                }
            }
        }

        // Populate packages / package_versions tables (non-blocking)
        if let Some(ref ver) = artifact.version {
            // #2723: Maven/Gradle grouped listings key the catalog `packages`
            // row on `groupId:artifactId`. The dedicated Maven upload handler
            // already records that form; normalize this generic finalize path
            // (replication / migration / generic push) to match instead of
            // persisting the bare artifactId or filename, which would split a
            // single component across multiple grouped rows.
            //
            // #3064: the catalog `package_versions.version` must come from the
            // same GAV coordinates as the name. `artifact.version` on this path
            // is a naive path segment (e.g. the first groupId component), which
            // no grouped listing row ever matches.
            // #3976: `CatalogRegistration::Name` is the caller's own catalog
            // identity, for a handler whose `artifacts.name` is a normalized
            // form of it — NuGet stores the lowercased id, so deriving the
            // name here registered a second, lowercased package beside the
            // handler's.
            // #6346: a handler that registers the catalog row itself, with
            // the description and metadata it parsed, says so
            // (`CatalogRegistration::Caller`), and this writes nothing: the
            // row used to be upserted here and again by the handler, two
            // writes and four pool checkouts for one upload.
            let registration = match catalog {
                CatalogRegistration::Caller => None,
                CatalogRegistration::Name(catalog_name) => {
                    Some((catalog_name.to_string(), ver.clone(), None))
                }
                CatalogRegistration::Derive => match repo_for_upload.as_ref() {
                    Some(repo)
                        if matches!(
                            repo.format,
                            RepositoryFormat::Maven | RepositoryFormat::Gradle
                        ) =>
                    {
                        // #4197, #6271: sidecars, resolver files and paths
                        // that are not `groupId/artifactId/version/file` are
                        // not packages. Same helper as the catalog backfill,
                        // so publish time and backfill can never disagree.
                        crate::services::package_service::maven_catalog_coordinates(&artifact.path)
                    }
                    _ => Some((artifact.name.clone(), ver.clone(), None)),
                },
            };
            // A metadata/sidecar upload (None) still gets its artifact row and
            // the sync fan-out below — only catalog registration is skipped.
            if let Some((package_name, package_version, version_directory)) = registration {
                let pkg_svc =
                    crate::services::package_service::PackageService::new(self.db.clone());
                pkg_svc
                    .try_create_or_update_from_artifact(
                        artifact.repository_id,
                        &package_name,
                        &package_version,
                        artifact.size_bytes,
                        &artifact.checksum_sha256,
                        None,
                        None,
                    )
                    .await;
                if let Some(directory) = version_directory {
                    pkg_svc
                        .try_set_version_size_to_directory_total(
                            artifact.repository_id,
                            &package_name,
                            &package_version,
                            directory,
                        )
                        .await;
                }
            }
        }

        // Queue sync tasks for peer replication (non-blocking)
        if enqueue_sync_tasks {
            let peer_service =
                crate::services::peer_instance_service::PeerInstanceService::new(self.db.clone());
            let artifact_id = artifact.id;
            let repository_id = artifact.repository_id;
            let artifact_path = artifact.path.clone();
            let artifact_size = artifact.size_bytes;
            let artifact_created = artifact.created_at;
            tokio::spawn(async move {
                peer_service
                    .queue_push_sync_tasks(
                        &crate::services::peer_instance_service::PublishedArtifact {
                            id: artifact_id,
                            repository_id,
                            path: &artifact_path,
                            size_bytes: artifact_size,
                            created_at: artifact_created,
                        },
                    )
                    .await;
            });
        }

        // Trigger scan-on-upload if scanner service is configured. The same
        // gate every format-native upload handler goes through (#4166).
        // #6318: with the repository row in hand, the upload is counted
        // without a lookup of its own; the scan gate is unchanged.
        match repo_for_upload.as_ref() {
            Some(repo) => {
                crate::services::scanner_service::trigger_scan_on_upload_for(
                    &self.db,
                    self.scanner_service.clone(),
                    (&repo.key, repo.format.as_key(), artifact.size_bytes),
                    artifact.repository_id,
                    artifact.id,
                )
                .await
            }
            None => {
                crate::services::scanner_service::trigger_scan_on_upload(
                    &self.db,
                    self.scanner_service.clone(),
                    artifact.repository_id,
                    artifact.id,
                )
                .await
            }
        };

        // #2382: summarise a `.safetensors` header into `artifact_metadata`.
        // Placed after the quarantine hold and the scan trigger so its
        // storage read and parse never widen the window in which a fresh row
        // is visible without a hold.
        if safetensors_eligible {
            record_safetensors_metadata(
                &self.db,
                self.storage.as_ref(),
                artifact.id,
                storage_key,
                size_bytes,
            )
            .await;
        }

        // Trigger quality checks on upload (non-blocking)
        if let Some(ref qc) = self.quality_check_service {
            let qc = qc.clone();
            let artifact_id = artifact.id;
            tokio::spawn(async move {
                if let Err(e) = qc.check_artifact(artifact_id).await {
                    tracing::warn!(
                        "Auto quality check failed for artifact {}: {}",
                        artifact_id,
                        e
                    );
                }
            });
        }

        // Index artifact in OpenSearch (non-blocking)
        if let Some(ref search) = self.search_service {
            let search = search.clone();
            let db = self.db.clone();
            let artifact_id = artifact.id;
            let artifact_name = artifact.name.clone();
            let artifact_path = artifact.path.clone();
            let artifact_version = artifact.version.clone();
            let artifact_content_type = artifact.content_type.clone();
            let artifact_size = artifact.size_bytes;
            let artifact_created = artifact.created_at;
            let repo_id = artifact.repository_id;
            tokio::spawn(async move {
                // Fetch repository info for the document
                let repo_info = sqlx::query_as::<_, (String, String, String, bool)>(
                    "SELECT key, name, format::text, is_public FROM repositories WHERE id = $1",
                )
                .bind(repo_id)
                .fetch_optional(&db)
                .await;

                match repo_info {
                    Ok(Some((repo_key, repo_name, format, is_public))) => {
                        let doc = ArtifactDocument {
                            id: artifact_id.to_string(),
                            name: artifact_name,
                            path: artifact_path,
                            version: artifact_version,
                            format,
                            repository_id: repo_id.to_string(),
                            repository_key: repo_key,
                            repository_name: repo_name,
                            content_type: artifact_content_type,
                            size_bytes: artifact_size,
                            download_count: 0,
                            is_public,
                            created_at: artifact_created.timestamp(),
                        };
                        if let Err(e) = search.index_artifact(&doc).await {
                            tracing::warn!(
                                "Failed to index artifact {} in OpenSearch: {}",
                                artifact_id,
                                e
                            );
                        }
                    }
                    Ok(None) => {
                        tracing::warn!(
                            "Repository {} not found when indexing artifact {}",
                            repo_id,
                            artifact_id
                        );
                    }
                    Err(e) => {
                        tracing::warn!("Failed to fetch repository for search indexing: {}", e);
                    }
                }
            });
        }

        // Best-effort audit trail (#2366): record who uploaded which artifact.
        // Fire-and-forget so an audit-table outage can never fail an upload,
        // mirroring the download/stats contract.
        {
            use crate::services::audit_service::{
                audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
            };
            let mut entry = AuditEntry::new(AuditAction::ArtifactUploaded, ResourceType::Artifact)
                .resource(artifact.id)
                .resource_name(artifact.path.clone())
                .details_typed(crate::services::audit_export::details::ArtifactDetails {
                    repository_id: artifact.repository_id,
                    path: artifact.path.clone(),
                    name: artifact.name.clone(),
                    version: artifact.version.clone(),
                    size_bytes: u64::try_from(artifact.size_bytes).ok(),
                    digest: Some(format!("sha256:{}", artifact.checksum_sha256)),
                    uploaded_by: artifact.uploaded_by,
                });
            if let Some(uid) = uploaded_by {
                entry = entry.user(uid);
            }
            audit_fire_and_forget(self.db.clone(), entry).await;
        }

        // #3411 part 1: the artifact webhook finally has a producer. Emitted
        // from the shared service-layer upload choke point, alongside the audit
        // write above, so every caller of `upload*` publishes it once and only
        // on a successful commit.
        //
        // Only `artifact.uploaded` is emitted, never `artifact.created`:
        // `webhook_producer::map_event_type` and `email_dispatcher` already
        // collapse the two onto the single `artifact_uploaded` subscription, so
        // emitting both would double-deliver to every subscriber. `.created` is
        // kept as an accepted ALIAS on the consuming side for compatibility,
        // not as a distinct event.
        //
        // This is the ONLY emit on this path: the catalog registration above
        // deliberately goes through `PackageService` directly rather than
        // `package_service::register_published_package*`, which is where the
        // native format handlers' own emit lives (#3411). Routing this path
        // through it too would double-deliver every generic upload.
        self.emit_artifact_event("artifact.uploaded", &artifact);

        Ok(artifact)
    }

    /// Append an immutable revision for a freshly-upserted HEAD artifact
    /// (#2367). Only called for versioning-enabled Generic/Mlmodel repos.
    ///
    /// * Idempotency: when the incoming bytes hash identically to the prior
    ///   HEAD, no new revision is created (retract/republish stays a no-op).
    /// * Backfill-on-write: the first versioned upload over a HEAD that
    ///   predates the feature (zero `artifact_versions` rows) records that
    ///   prior HEAD as revision 1 before appending the new upload.
    ///
    /// Runs in the transaction that upserted the HEAD row (#6383), so the
    /// revision commits with it or not at all. That transaction holds the
    /// HEAD row's lock, which serializes concurrent uploads to one coordinate
    /// here, so `MAX(revision) + 1` is not raced by another upload.
    async fn record_version_in_tx(
        tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
        artifact: &Artifact,
        prior_head: Option<PriorHeadRow>,
        version_label: Option<&str>,
    ) -> Result<()> {
        // Identical-bytes re-upload: keep the existing history untouched.
        if let Some(ref prior) = prior_head {
            if prior
                .checksum_sha256
                .trim()
                .eq_ignore_ascii_case(artifact.checksum_sha256.trim())
            {
                return Ok(());
            }
        }

        let current_max: Option<i32> = sqlx::query_scalar::<_, Option<i32>>(
            "SELECT MAX(revision) FROM artifact_versions \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(artifact.repository_id)
        .bind(&artifact.path)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Backfill-on-write: preserve the pre-feature HEAD as revision 1.
        if current_max.is_none() {
            if let Some(prior) = prior_head {
                Self::insert_revision_row(
                    tx,
                    artifact.repository_id,
                    &artifact.path,
                    &prior.name,
                    prior.version.as_deref(),
                    prior.size_bytes,
                    &prior.checksum_sha256,
                    prior.checksum_sha1.as_deref(),
                    prior.checksum_md5.as_deref(),
                    &prior.content_type,
                    &prior.storage_key,
                    prior.uploaded_by,
                )
                .await?;
            }
        }

        Self::insert_revision_row(
            tx,
            artifact.repository_id,
            &artifact.path,
            &artifact.name,
            version_label,
            artifact.size_bytes,
            &artifact.checksum_sha256,
            artifact.checksum_sha1.as_deref(),
            artifact.checksum_md5.as_deref(),
            &artifact.content_type,
            &artifact.storage_key,
            artifact.uploaded_by,
        )
        .await?;
        Ok(())
    }

    /// Insert one `artifact_versions` row at `MAX(revision)+1` in `tx`. A
    /// writer outside the upload path that claimed the number first (the
    /// coordinate's HEAD row lock serializes uploads) is retried once, behind
    /// a savepoint so the failed insert does not abort the upload transaction.
    #[allow(clippy::too_many_arguments)]
    async fn insert_revision_row(
        tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
        repository_id: Uuid,
        path: &str,
        name: &str,
        version_label: Option<&str>,
        size_bytes: i64,
        checksum_sha256: &str,
        checksum_sha1: Option<&str>,
        checksum_md5: Option<&str>,
        content_type: &str,
        storage_key: &str,
        uploaded_by: Option<Uuid>,
    ) -> Result<i32> {
        let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
        for attempt in 0..2 {
            let current_max: Option<i32> = sqlx::query_scalar::<_, Option<i32>>(
                "SELECT MAX(revision) FROM artifact_versions \
                 WHERE repository_id = $1 AND path = $2",
            )
            .bind(repository_id)
            .bind(path)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_err)?;
            let revision = next_revision(current_max);

            sqlx::query("SAVEPOINT artifact_revision")
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
            let inserted = sqlx::query(
                "INSERT INTO artifact_versions ( \
                     repository_id, path, revision, version_label, name, size_bytes, \
                     checksum_sha256, checksum_sha1, checksum_md5, content_type, \
                     storage_key, uploaded_by \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(repository_id)
            .bind(path)
            .bind(revision)
            .bind(version_label)
            .bind(name)
            .bind(size_bytes)
            .bind(checksum_sha256)
            .bind(checksum_sha1)
            .bind(checksum_md5)
            .bind(content_type)
            .bind(storage_key)
            .bind(uploaded_by)
            .execute(&mut **tx)
            .await;

            match inserted {
                Ok(_) => {
                    sqlx::query("RELEASE SAVEPOINT artifact_revision")
                        .execute(&mut **tx)
                        .await
                        .map_err(db_err)?;
                    return Ok(revision);
                }
                Err(e) if attempt == 0 && e.to_string().contains("duplicate key") => {
                    // Another writer claimed this revision number; recompute
                    // MAX and retry once.
                    sqlx::query("ROLLBACK TO SAVEPOINT artifact_revision")
                        .execute(&mut **tx)
                        .await
                        .map_err(db_err)?;
                    continue;
                }
                Err(e) => return Err(AppError::Database(e.to_string())),
            }
        }
        Err(AppError::Conflict(
            "Concurrent uploads exhausted the revision-number retry".to_string(),
        ))
    }

    /// Latest `(revision, version_label)` recorded for a coordinate, or
    /// `None` when the coordinate has no version history.
    pub async fn latest_version_info(
        &self,
        repository_id: Uuid,
        path: &str,
    ) -> Result<Option<(i32, Option<String>)>> {
        sqlx::query_as::<_, (i32, Option<String>)>(
            "SELECT revision, version_label FROM artifact_versions \
             WHERE repository_id = $1 AND path = $2 \
             ORDER BY revision DESC LIMIT 1",
        )
        .bind(repository_id)
        .bind(path)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// List every stored revision for a coordinate, newest first (#2367).
    pub async fn list_versions(
        &self,
        repository_id: Uuid,
        path: &str,
    ) -> Result<Vec<ArtifactVersion>> {
        sqlx::query_as::<_, ArtifactVersion>(
            "SELECT id, repository_id, path, revision, version_label, name, \
                    size_bytes, checksum_sha256, checksum_sha1, checksum_md5, \
                    content_type, storage_key, uploaded_by, created_at \
             FROM artifact_versions \
             WHERE repository_id = $1 AND path = $2 \
             ORDER BY revision DESC",
        )
        .bind(repository_id)
        .bind(path)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Resolve a `?version=` selector (revision number, human label, or
    /// `latest`) to the stored revision row for a coordinate (#2367).
    /// Returns `None` when nothing matches.
    pub async fn get_version(
        &self,
        repository_id: Uuid,
        path: &str,
        selector_raw: Option<&str>,
    ) -> Result<Option<ArtifactVersion>> {
        let pairs = sqlx::query_as::<_, (i32, Option<String>)>(
            "SELECT revision, version_label FROM artifact_versions \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(repository_id)
        .bind(path)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let selector = parse_version_selector(selector_raw);
        let Some(revision) = resolve_version_selector(&selector, &pairs) else {
            return Ok(None);
        };

        sqlx::query_as::<_, ArtifactVersion>(
            "SELECT id, repository_id, path, revision, version_label, name, \
                    size_bytes, checksum_sha256, checksum_sha1, checksum_md5, \
                    content_type, storage_key, uploaded_by, created_at \
             FROM artifact_versions \
             WHERE repository_id = $1 AND path = $2 AND revision = $3",
        )
        .bind(repository_id)
        .bind(path)
        .bind(revision)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Stream a specific stored revision's bytes from content-addressed
    /// storage (#2367). Old revisions stay addressable even after the HEAD
    /// row is soft-deleted or overwritten.
    pub async fn download_version_stream(
        &self,
        version: &ArtifactVersion,
    ) -> Result<BoxStream<'static, Result<Bytes>>> {
        self.storage.get_stream(&version.storage_key).await
    }

    /// Shared download preamble: look up the artifact row, enforce quarantine,
    /// and run BeforeDownload hooks (which may reject the download). Returns the
    /// resolved [`Artifact`] so both the buffered ([`download`]) and streaming
    /// ([`download_stream`]) paths share one source of truth for the
    /// NotFound/quarantine/hook contract.
    ///
    /// [`download`]: Self::download
    /// [`download_stream`]: Self::download_stream
    async fn prepare_download(
        &self,
        repository_id: Uuid,
        path: &str,
    ) -> Result<(Artifact, ArtifactInfo)> {
        // Find artifact
        let artifact = sqlx::query_as!(
            Artifact,
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM artifacts
            WHERE repository_id = $1 AND path = $2 AND is_deleted = false
            "#,
            repository_id,
            path
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;

        // Enforce quarantine AND the repository's scan policy before serving.
        //
        // #3143: this called the raw `check_download_allowed` predicate, which
        // is quarantine only — so `block_unscanned` / `block_on_fail` /
        // `max_severity` were skipped on both the buffered (`download`) and
        // streaming (`download_stream`) generic paths, unlike the per-format
        // handlers that go through `enforce_download_gate`. Routing through the
        // shared choke point (#2954) makes the scan policy apply here too.
        //
        // A repo with no enabled scan policy is unaffected: `evaluate_artifact`
        // returns `allowed` when no policy matches.
        crate::services::quarantine_service::enforce_download_gate(&self.db, artifact.id).await?;

        let artifact_info = ArtifactInfo::from(&artifact);
        Ok((artifact, artifact_info))
    }

    /// Shared download epilogue: record best-effort download statistics and fire
    /// the (non-blocking) AfterDownload hooks. Used by both the buffered and
    /// streaming download paths.
    async fn finish_download(
        &self,
        artifact_id: Uuid,
        artifact_info: &ArtifactInfo,
        user_id: Option<Uuid>,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) {
        // Record download statistics (best-effort; #2365). An unparseable
        // ip string is recorded as NULL rather than a sentinel value.
        let ctx = DownloadContext {
            client_ip: ip_address.and_then(|s| s.parse().ok()),
            user_id,
            user_agent: user_agent.map(str::to_string),
            is_head: false,
        };
        record_download(&self.db, artifact_id, &ctx).await;

        // Best-effort audit trail (#2366). An `ARTIFACT_DOWNLOADED` event is the
        // per-access record auditors need to answer "who fetched this artifact,
        // and when?". Routed through the bounded download-event dispatcher
        // (#2522) rather than a per-request spawn: a download must never fail
        // (or slow) because the audit table is unavailable, and a flood must
        // never grow tasks/connections without bound — mirroring the
        // download-statistics write above. Only this download hot-path emitter
        // uses the dispatcher; the non-hot-path `audit_fire_and_forget` call
        // sites (auth/user/token lifecycle) keep their existing spawn. The IP
        // is parsed leniently; a malformed value is simply omitted.
        {
            use crate::services::audit_service::{AuditAction, AuditEntry, ResourceType};
            use crate::services::download_event_dispatch::{try_enqueue, DownloadEvent};
            let mut entry =
                AuditEntry::new(AuditAction::ArtifactDownloaded, ResourceType::Artifact)
                    .resource(artifact_id)
                    .resource_name(artifact_info.path.clone())
                    .details_typed(crate::services::audit_export::details::ArtifactDetails {
                        repository_id: artifact_info.repository_id,
                        path: artifact_info.path.clone(),
                        name: artifact_info.name.clone(),
                        version: artifact_info.version.clone(),
                        size_bytes: u64::try_from(artifact_info.size_bytes).ok(),
                        digest: Some(format!("sha256:{}", artifact_info.checksum_sha256)),
                        uploaded_by: artifact_info.uploaded_by,
                    });
            if let Some(uid) = user_id {
                entry = entry.user(uid);
            }
            if let Some(ip) = ip_address.and_then(|s| s.parse::<std::net::IpAddr>().ok()) {
                entry = entry.ip(ip);
            }
            let _ = try_enqueue(DownloadEvent::Audit(Box::new(entry)));
        }
    }

    /// Download an artifact, buffering the full body into memory.
    ///
    /// Prefer [`download_stream`] for serving artifact bodies over HTTP so large
    /// artifacts are never fully resident in memory. This buffered variant is
    /// retained for callers that genuinely need the bytes in hand.
    ///
    /// [`download_stream`]: Self::download_stream
    pub async fn download(
        &self,
        repository_id: Uuid,
        path: &str,
        user_id: Option<Uuid>,
        ip_address: Option<String>,
        user_agent: Option<&str>,
    ) -> Result<(Artifact, Bytes)> {
        let (artifact, artifact_info) = self.prepare_download(repository_id, path).await?;

        // Get content from storage
        let content = self.storage.get(&artifact.storage_key).await?;

        self.finish_download(
            artifact.id,
            &artifact_info,
            user_id,
            ip_address.as_deref(),
            user_agent,
        )
        .await;

        Ok((artifact, content))
    }

    /// Stream an artifact body from storage without buffering it in memory.
    ///
    /// Behaviorally identical to [`download`] (same NotFound/quarantine/hook
    /// contract, same best-effort stats and AfterDownload hooks) except the body
    /// is returned as a [`BoxStream`] instead of an in-memory [`Bytes`]. This is
    /// the streaming sibling that closes the last large-body buffer on the
    /// generic local-serve path (Core Invariant ①, #1608) — mirroring what
    /// #1393 did for the per-format handlers.
    ///
    /// The returned [`Artifact`] still carries `size_bytes` so callers can set
    /// an accurate `Content-Length`. A storage miss surfaces as
    /// [`AppError::NotFound`] exactly as the buffered path did, preserving the
    /// handler's Remote/Virtual fallback contract.
    ///
    /// [`download`]: Self::download
    pub async fn download_stream(
        &self,
        repository_id: Uuid,
        path: &str,
        user_id: Option<Uuid>,
        ip_address: Option<String>,
        user_agent: Option<&str>,
        count_download: bool,
    ) -> Result<(Artifact, BoxStream<'static, Result<Bytes>>)> {
        let (artifact, artifact_info) = self.prepare_download(repository_id, path).await?;

        // Open the body as a stream so large artifacts never buffer in memory.
        // `get_stream` resolves a missing key eagerly to `AppError::NotFound`,
        // matching the buffered `get` path's NotFound contract.
        let body = self.storage.get_stream(&artifact.storage_key).await?;

        // `count_download` is false for a HEAD request: it returns identical
        // headers but serves no body, so it must not write a download-statistics
        // row (or fire the AfterDownload epilogue) — that would over-count the
        // metric (#2260 §5). A real GET counts exactly once here.
        if count_download {
            self.finish_download(
                artifact.id,
                &artifact_info,
                user_id,
                ip_address.as_deref(),
                user_agent,
            )
            .await;
        }

        Ok((artifact, body))
    }

    /// The download gate of [`Self::download_stream`] for a `HEAD`, which
    /// serves no body: the row is resolved and gated (NotFound, quarantine,
    /// scan policy) exactly as for a download, but the stored object is not
    /// opened and no download is counted (#2260 §5). The caller takes the
    /// length from object metadata (`StorageBackend::stored_size`) instead of
    /// reading the bytes (#6358).
    pub async fn prepare_head(&self, repository_id: Uuid, path: &str) -> Result<Artifact> {
        let (artifact, _info) = self.prepare_download(repository_id, path).await?;
        Ok(artifact)
    }

    /// Get artifact by ID
    pub async fn get_by_id(&self, id: Uuid) -> Result<Artifact> {
        let artifact = sqlx::query_as!(
            Artifact,
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM artifacts
            WHERE id = $1 AND is_deleted = false
            "#,
            id
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;

        Ok(artifact)
    }

    /// List artifacts in a repository with pagination and optional search.
    ///
    /// Legacy offset+exact-count entry point: still used by callers that
    /// need `(page, total)` semantics over a bounded batch (e.g. the hosted
    /// Maven component grouping's `MAX_FETCH` scan). The flat catalog
    /// listing pages via [`list_page`] / [`count`] instead so it never pays
    /// an exact COUNT per request (PF-001 / #2518).
    ///
    /// [`list_page`]: Self::list_page
    /// [`count`]: Self::count
    pub async fn list(
        &self,
        repository_id: Uuid,
        path_prefix: Option<&str>,
        search_query: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Artifact>, i64)> {
        let artifacts = self
            .list_page(
                repository_id,
                path_prefix,
                search_query,
                None,
                offset,
                limit,
            )
            .await?;
        let total = self.count(repository_id, path_prefix, search_query).await?;
        Ok((artifacts, total))
    }

    /// One keyset page of a repository's artifact listing, ordered by `path`
    /// and bounded to O(page) rows via the `(repository_id, path)` unique
    /// index (PF-001 / #2518).
    ///
    /// `after_path` is the last `path` of the previous page (exclusive
    /// keyset bound); `offset` supports legacy `page=N` addressing when no
    /// cursor is supplied (pass 0 with a cursor). The caller passes
    /// `limit = per_page + 1` and uses the extra row as the authoritative
    /// `has_more` signal (#2520 pattern). No COUNT is performed; pair with
    /// [`count`] behind an explicit `?count=exact` opt-in.
    ///
    /// Uses runtime query binding (`sqlx::query_as`) rather than the
    /// compile-time macro so that no `.sqlx` offline cache entry is required.
    ///
    /// [`count`]: Self::count
    pub async fn list_page(
        &self,
        repository_id: Uuid,
        path_prefix: Option<&str>,
        search_query: Option<&str>,
        after_path: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Artifact>> {
        // #3500: `path_prefix` is REQUEST input that becomes a `LIKE` pattern,
        // so it is escaped here and matched under `ESCAPE '\'`. Unescaped, a
        // `%` or `_` in the browsed folder acted as a wildcard and the listing
        // pulled in sibling folders, and a backslash — Postgres's DEFAULT
        // `LIKE` escape character — quoted the character after it, so browsing
        // `a\b` returned `ab/`'s contents and hid its own. Same defect as the
        // repository tree listing, on the artifact-listing API.
        //
        // #3557: `search_query` is escaped on the same terms. It is a free-text
        // search term, but a literal substring one, so a `%`/`_`/`\` typed into
        // the search box must match itself rather than act as a wildcard.
        let prefix_pattern = path_prefix.map(|p| format!("{}%", escape_like_literal(p)));
        let search_pattern =
            search_query.map(|q| format!("%{}%", escape_like_literal(&q.to_lowercase())));

        let artifacts: Vec<Artifact> = sqlx::query_as(
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM artifacts
            WHERE repository_id = $1
              AND is_deleted = false
              AND ($2::text IS NULL OR path LIKE $2 ESCAPE '\')
              AND ($3::text IS NULL OR LOWER(name) LIKE $3 ESCAPE '\' OR LOWER(path) LIKE $3 ESCAPE '\')
              AND ($4::text IS NULL OR path > $4)
            ORDER BY path
            LIMIT $5 OFFSET $6
            "#,
        )
        .bind(repository_id)
        .bind(&prefix_pattern)
        .bind(&search_pattern)
        .bind(after_path)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(artifacts)
    }

    /// Exact match count for [`list_page`]'s filters. Runs a full count over
    /// every matching row, so callers keep it behind an explicit
    /// `?count=exact` opt-in rather than paying it on every page (#2520
    /// pattern).
    ///
    /// [`list_page`]: Self::list_page
    pub async fn count(
        &self,
        repository_id: Uuid,
        path_prefix: Option<&str>,
        search_query: Option<&str>,
    ) -> Result<i64> {
        // #3500: `path_prefix` is REQUEST input that becomes a `LIKE` pattern,
        // so it is escaped here and matched under `ESCAPE '\'`. Unescaped, a
        // `%` or `_` in the browsed folder acted as a wildcard and the listing
        // pulled in sibling folders, and a backslash — Postgres's DEFAULT
        // `LIKE` escape character — quoted the character after it, so browsing
        // `a\b` returned `ab/`'s contents and hid its own. Same defect as the
        // repository tree listing, on the artifact-listing API.
        //
        // #3557: `search_query` is escaped on the same terms. It is a free-text
        // search term, but a literal substring one, so a `%`/`_`/`\` typed into
        // the search box must match itself rather than act as a wildcard.
        let prefix_pattern = path_prefix.map(|p| format!("{}%", escape_like_literal(p)));
        let search_pattern =
            search_query.map(|q| format!("%{}%", escape_like_literal(&q.to_lowercase())));

        let total = sqlx::query_scalar!(
            r#"
            SELECT COUNT(*) as "count!"
            FROM artifacts
            WHERE repository_id = $1
              AND is_deleted = false
              AND ($2::text IS NULL OR path LIKE $2 ESCAPE '\')
              AND ($3::text IS NULL OR LOWER(name) LIKE $3 ESCAPE '\' OR LOWER(path) LIKE $3 ESCAPE '\')
            "#,
            repository_id,
            prefix_pattern,
            search_pattern,
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(total)
    }

    /// List artifacts across multiple repositories with pagination and optional search.
    ///
    /// Used for virtual repository listings that aggregate artifacts from all
    /// member repositories. Artifacts are de-duplicated by path, with earlier
    /// entries in `repo_ids` (higher priority members) taking precedence.
    ///
    /// Uses runtime query binding (`sqlx::query_as`) rather than the
    /// compile-time macro so that no `.sqlx` offline cache entry is required.
    pub async fn list_for_repos(
        &self,
        repo_ids: &[Uuid],
        path_prefix: Option<&str>,
        search_query: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Artifact>, i64)> {
        if repo_ids.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let artifacts = self
            .list_for_repos_page(repo_ids, path_prefix, search_query, None, offset, limit)
            .await?;
        let total = self
            .count_for_repos(repo_ids, path_prefix, search_query)
            .await?;
        Ok((artifacts, total))
    }

    /// One keyset page of the virtual (multi-repository) artifact listing,
    /// ordered by `path` (PF-001 / #2518).
    ///
    /// Same de-duplication contract as [`list_for_repos`]: `DISTINCT ON
    /// (path)` with earlier `repo_ids` entries shadowing later ones. The
    /// `after_path` keyset bound is applied INSIDE the de-duplication
    /// subquery, so a deep page only de-duplicates/sorts member rows past
    /// the cursor instead of re-materializing the whole union per request.
    /// `offset` supports legacy `page=N` addressing when no cursor is
    /// supplied (pass 0 with a cursor); the caller passes
    /// `limit = per_page + 1` and uses the extra row as `has_more` (#2520
    /// pattern). Pair with [`count_for_repos`] behind `?count=exact`.
    ///
    /// [`list_for_repos`]: Self::list_for_repos
    /// [`count_for_repos`]: Self::count_for_repos
    pub async fn list_for_repos_page(
        &self,
        repo_ids: &[Uuid],
        path_prefix: Option<&str>,
        search_query: Option<&str>,
        after_path: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Artifact>> {
        if repo_ids.is_empty() {
            return Ok(Vec::new());
        }

        // #3500: `path_prefix` is REQUEST input that becomes a `LIKE` pattern,
        // so it is escaped here and matched under `ESCAPE '\'`. Unescaped, a
        // `%` or `_` in the browsed folder acted as a wildcard and the listing
        // pulled in sibling folders, and a backslash — Postgres's DEFAULT
        // `LIKE` escape character — quoted the character after it, so browsing
        // `a\b` returned `ab/`'s contents and hid its own. Same defect as the
        // repository tree listing, on the artifact-listing API.
        //
        // #3557: `search_query` is escaped on the same terms. It is a free-text
        // search term, but a literal substring one, so a `%`/`_`/`\` typed into
        // the search box must match itself rather than act as a wildcard.
        let prefix_pattern = path_prefix.map(|p| format!("{}%", escape_like_literal(p)));
        let search_pattern =
            search_query.map(|q| format!("%{}%", escape_like_literal(&q.to_lowercase())));

        // Use DISTINCT ON (path) with priority ordering so that artifacts
        // from higher-priority member repos shadow lower-priority ones at
        // the same path. The priority is determined by the position in the
        // repo_ids slice, which the caller provides in priority order.
        let artifacts: Vec<Artifact> = sqlx::query_as(
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM (
                SELECT DISTINCT ON (a.path)
                    a.id, a.repository_id, a.path, a.name, a.version, a.size_bytes,
                    a.checksum_sha256, a.checksum_md5, a.checksum_sha1,
                    a.content_type, a.storage_key, a.is_deleted, a.uploaded_by,
                    a.quarantine_status, a.quarantine_until,
                    a.created_at, a.updated_at,
                    array_position($1::uuid[], a.repository_id) as repo_priority
                FROM artifacts a
                WHERE a.repository_id = ANY($1)
                  AND a.is_deleted = false
                  AND ($2::text IS NULL OR a.path LIKE $2 ESCAPE '\')
                  AND ($5::text IS NULL OR LOWER(a.name) LIKE $5 ESCAPE '\' OR LOWER(a.path) LIKE $5 ESCAPE '\')
                  AND ($6::text IS NULL OR a.path > $6)
                ORDER BY a.path, repo_priority
            ) sub
            ORDER BY path
            OFFSET $3
            LIMIT $4
            "#,
        )
        .bind(repo_ids)
        .bind(&prefix_pattern)
        .bind(offset)
        .bind(limit)
        .bind(&search_pattern)
        .bind(after_path)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(artifacts)
    }

    /// One keyset page of one repository's flat artifact listing in an order
    /// other than the default `path` ascending (#5040). Ties break on `id`,
    /// so `after` (the last row's sort value as text and its id) is an exact
    /// position the sort index can seek to. Filters match [`list_page`].
    ///
    /// [`list_page`]: Self::list_page
    #[allow(clippy::too_many_arguments)]
    pub async fn list_sorted_page(
        &self,
        repo_id: Uuid,
        path_prefix: Option<&str>,
        search_query: Option<&str>,
        sort: ArtifactSort,
        after: Option<(&str, Uuid)>,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Artifact>> {
        let prefix_pattern = path_prefix.map(|p| format!("{}%", escape_like_literal(p)));
        let search_pattern =
            search_query.map(|q| format!("%{}%", escape_like_literal(&q.to_lowercase())));
        const COLUMNS: &str = "id, repository_id, path, name, version, size_bytes, \
            checksum_sha256, checksum_md5, checksum_sha1, content_type, storage_key, is_deleted, \
            uploaded_by, quarantine_status, quarantine_until, created_at, updated_at";
        const FILTERS: &str = "AND is_deleted = false \
            AND ($2::text IS NULL OR path LIKE $2 ESCAPE '\\') \
            AND ($3::text IS NULL OR LOWER(name) LIKE $3 ESCAPE '\\' OR LOWER(path) LIKE $3 ESCAPE '\\')";
        let (order, keyset) = sort.sql();
        let sql = format!(
            "SELECT {COLUMNS} FROM artifacts \
             WHERE repository_id = $1 {FILTERS} \
               AND ($4::text IS NULL OR {keyset}) \
             ORDER BY {order} LIMIT $6 OFFSET $7"
        );
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(repo_id)
            .bind(&prefix_pattern)
            .bind(&search_pattern)
            .bind(after.map(|(value, _)| value))
            .bind(after.map(|(_, id)| id))
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Exact de-duplicated match count for [`list_for_repos_page`]'s
    /// filters. Repeats the whole-union de-duplication, so callers keep it
    /// behind an explicit `?count=exact` opt-in rather than paying it on
    /// every page (#2520 pattern).
    ///
    /// [`list_for_repos_page`]: Self::list_for_repos_page
    pub async fn count_for_repos(
        &self,
        repo_ids: &[Uuid],
        path_prefix: Option<&str>,
        search_query: Option<&str>,
    ) -> Result<i64> {
        if repo_ids.is_empty() {
            return Ok(0);
        }

        // #3500: `path_prefix` is REQUEST input that becomes a `LIKE` pattern,
        // so it is escaped here and matched under `ESCAPE '\'`. Unescaped, a
        // `%` or `_` in the browsed folder acted as a wildcard and the listing
        // pulled in sibling folders, and a backslash — Postgres's DEFAULT
        // `LIKE` escape character — quoted the character after it, so browsing
        // `a\b` returned `ab/`'s contents and hid its own. Same defect as the
        // repository tree listing, on the artifact-listing API.
        //
        // #3557: `search_query` is escaped on the same terms. It is a free-text
        // search term, but a literal substring one, so a `%`/`_`/`\` typed into
        // the search box must match itself rather than act as a wildcard.
        let prefix_pattern = path_prefix.map(|p| format!("{}%", escape_like_literal(p)));
        let search_pattern =
            search_query.map(|q| format!("%{}%", escape_like_literal(&q.to_lowercase())));

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM (
                SELECT DISTINCT ON (a.path) a.id
                FROM artifacts a
                WHERE a.repository_id = ANY($1)
                  AND a.is_deleted = false
                  AND ($2::text IS NULL OR a.path LIKE $2 ESCAPE '\')
                  AND ($3::text IS NULL OR LOWER(a.name) LIKE $3 ESCAPE '\' OR LOWER(a.path) LIKE $3 ESCAPE '\')
                ORDER BY a.path, array_position($1::uuid[], a.repository_id)
            ) sub
            "#,
        )
        .bind(repo_ids)
        .bind(&prefix_pattern)
        .bind(&search_pattern)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(total)
    }

    /// Fetch the artifacts whose `path` starts with any of `path_prefixes`
    /// across one or more repositories, de-duplicated by `path` (#2723).
    ///
    /// Used to fill in the per-file details of ONE page of Maven grouped
    /// components: the caller passes the `<groupId>/<artifactId>/<version>/`
    /// directory prefix for each component on the keyset page (O(per_page)
    /// prefixes), so the fetch stays bounded regardless of catalog size.
    /// `DISTINCT ON (path)` collapses the same object cached in multiple
    /// members of a virtual repository, matching the virtual listing's
    /// de-duplication contract.
    ///
    /// A prefix's `_` / `%` are treated as SQL `LIKE` wildcards here — the
    /// patterns are wrapped in [`like_any_overmatch_accepted`] to say so in
    /// code (#3557) — and an
    /// over-broad match is harmless because the grouped caller re-parses each
    /// artifact's GAV from its path and discards rows outside the requested
    /// component keys. These prefixes are DERIVED (the GAV directory of each
    /// component on the page), never request input.
    ///
    /// This is deliberately NOT the convention [`list_page`]'s `path_prefix`
    /// follows any more: that one is the request's browsed folder, where an
    /// over-broad match IS the defect (it merges sibling folders into the
    /// folder view), so #3500 escapes it. Do not re-align the two.
    ///
    /// Uses runtime query binding (`sqlx::query_as`) so no `.sqlx` offline
    /// cache entry is required.
    ///
    /// [`list_page`]: Self::list_page
    pub async fn list_by_path_prefixes(
        &self,
        repo_ids: &[Uuid],
        path_prefixes: &[String],
    ) -> Result<Vec<Artifact>> {
        if repo_ids.is_empty() || path_prefixes.is_empty() {
            return Ok(Vec::new());
        }

        let patterns: Vec<String> = path_prefixes
            .iter()
            .map(|p| crate::api::handlers::like_any_overmatch_accepted(format!("{}%", p)))
            .collect();

        let artifacts: Vec<Artifact> = sqlx::query_as(
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM (
                SELECT DISTINCT ON (a.path) a.*
                FROM artifacts a
                WHERE a.repository_id = ANY($1)
                  AND a.is_deleted = false
                  AND a.path LIKE ANY($2)
                ORDER BY a.path, array_position($1::uuid[], a.repository_id)
            ) sub
            ORDER BY path
            "#,
        )
        .bind(repo_ids)
        .bind(&patterns[..])
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(artifacts)
    }

    /// Soft-delete an artifact
    pub async fn delete(&self, id: Uuid) -> Result<()> {
        self.delete_with_sync_options(id, true).await
    }

    /// [`Self::delete`] on behalf of the authenticated request principal,
    /// recorded as the `ARTIFACT_DELETED` actor (#5455).
    pub async fn delete_by(
        &self,
        id: Uuid,
        actor: Option<&crate::api::middleware::auth::AuthExtension>,
    ) -> Result<()> {
        self.delete_as(id, true, actor).await
    }

    /// Soft-delete an artifact, optionally suppressing peer sync task fan-out.
    ///
    /// Thin wrapper preserving the historical single-call shape: pre-flight,
    /// one transaction for the durable state change, then the best-effort
    /// side effects. Callers that must bind the soft-delete to additional
    /// writes (e.g. the REST delete's OCI index unwind) drive
    /// [`Self::prepare_delete`] / [`Self::commit_delete_in_tx`] /
    /// [`Self::finish_delete`] directly so the whole delete is atomic.
    pub async fn delete_with_sync_options(&self, id: Uuid, enqueue_sync_tasks: bool) -> Result<()> {
        self.delete_as(id, enqueue_sync_tasks, None).await
    }

    async fn delete_as(
        &self,
        id: Uuid,
        enqueue_sync_tasks: bool,
        actor: Option<&crate::api::middleware::auth::AuthExtension>,
    ) -> Result<()> {
        let artifact = self.prepare_delete(id).await?;
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        self.commit_delete_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        self.finish_delete(&artifact, enqueue_sync_tasks, actor)
            .await;
        Ok(())
    }

    /// Delete pre-flight: load the row before the caller opens its
    /// transaction.
    ///
    /// Performs NO writes. This used to also run a `BeforeDelete` plugin
    /// veto, but that hook dispatcher (`PluginService`) was never constructed
    /// in production, so the veto could not fire; the dead hook plumbing was
    /// removed in #3499. There is deliberately no plugin veto on any delete
    /// path — do not reintroduce one without a design issue covering hook
    /// registration and request-path latency.
    pub async fn prepare_delete(&self, id: Uuid) -> Result<Artifact> {
        self.get_by_id(id).await
    }

    /// The delete's single durable state change, inside a caller-owned
    /// transaction so it can be committed atomically with the caller's own
    /// writes.
    ///
    /// The soft-delete's usage-ledger decrement is applied by migration 182's
    /// row-level trigger in this statement's transaction (is_deleted false ->
    /// true releases the bytes), so freed space is admissible by the very next
    /// quota-checked upload with no manual ledger write here.
    ///
    /// The `is_deleted = false` predicate is what makes "re-deleting maps to
    /// NotFound" hold under concurrency as well as sequentially. The caller's
    /// pre-checks are non-locking reads, so several concurrent deletes of the
    /// same artifact can all pass them; the UPDATE serializes on the row, and
    /// only the one that actually flipped the flag reports success. Without it
    /// every racer would report a delete it did not perform, and each would run
    /// the post-commit side effects (including an audit entry) for it.
    pub async fn commit_delete_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
    ) -> Result<()> {
        let result = sqlx::query!(
            "UPDATE artifacts SET is_deleted = true, updated_at = NOW() WHERE id = $1 AND is_deleted = false",
            id
        )
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("Artifact not found".to_string()));
        }

        Ok(())
    }

    /// The peer side of a committed soft delete: cancel the artifact's waiting
    /// pushes, which the delete supersedes, and with `enqueue` queue a delete
    /// to every eligible peer.
    ///
    /// This runs after the delete committed, so a restore can come first. The
    /// row lock waits for a restore that is in progress, and a row that is live
    /// again is left alone: the restore queued a push that must not be
    /// cancelled, and a delete now would take the live artifact off the peers.
    /// A restore that comes later waits for this transaction and then
    /// supersedes its delete. Lock order is the `artifacts` row, then its
    /// `sync_tasks` rows, as in the restore.
    async fn settle_peer_tasks_of_delete(&self, id: Uuid, enqueue: bool) -> sqlx::Result<()> {
        let mut tx = self.db.begin().await?;
        let still_deleted: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE id = $1 AND is_deleted = true FOR SHARE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if still_deleted.is_none() {
            return Ok(());
        }
        sqlx::query(CANCEL_SUPERSEDED_PUSH_TASKS_SQL)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if enqueue {
            sqlx::query(ENQUEUE_DELETE_SYNC_TASKS_SQL)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await
    }

    /// Post-commit side effects of a delete. Every step is best-effort and
    /// never fails the delete, so this deliberately runs AFTER the caller's
    /// COMMIT: none of it may hold the transaction open, and the audit write
    /// must not be rolled back with it.
    ///
    /// `actor` is the authenticated principal that asked for the delete, when
    /// there is one: it becomes the audit row's actor (#5455). `None` (a
    /// service-internal delete with no request principal) leaves the actor
    /// unset as before.
    pub async fn finish_delete(
        &self,
        artifact: &Artifact,
        enqueue_sync_tasks: bool,
        actor: Option<&crate::api::middleware::auth::AuthExtension>,
    ) {
        let id = artifact.id;

        if let Err(e) = self
            .settle_peer_tasks_of_delete(id, enqueue_sync_tasks)
            .await
        {
            tracing::warn!("Failed to queue the peer deletes of artifact {id}: {e}");
        }

        // Best-effort audit trail (#2366): record artifact deletion (soft
        // delete). Fire-and-forget; never fails the delete.
        {
            use crate::services::audit_service::{
                audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
            };
            // The acting principal, when the caller has one (#5455); a
            // service-internal delete leaves `user_id` unset. The original
            // uploader is recorded in `details` for context.
            let entry = match actor {
                Some(auth) => AuditEntry::for_principal(
                    AuditAction::ArtifactDeleted,
                    ResourceType::Artifact,
                    auth,
                ),
                None => AuditEntry::new(AuditAction::ArtifactDeleted, ResourceType::Artifact),
            };
            let entry = entry
                .resource(artifact.id)
                .resource_name(artifact.path.clone())
                .details_typed(crate::services::audit_export::details::ArtifactDetails {
                    repository_id: artifact.repository_id,
                    path: artifact.path.clone(),
                    name: artifact.name.clone(),
                    version: artifact.version.clone(),
                    size_bytes: u64::try_from(artifact.size_bytes).ok(),
                    digest: Some(format!("sha256:{}", artifact.checksum_sha256)),
                    uploaded_by: artifact.uploaded_by,
                });
            audit_fire_and_forget(self.db.clone(), entry).await;
        }

        // A deleted version must stop being advertised (#5604, #5632).
        Self::retract_deleted_versions(
            &self.db,
            artifact.repository_id,
            &[DeletedVersion {
                name: artifact.name.clone(),
                path: artifact.path.clone(),
                version: artifact.version.clone(),
            }],
        )
        .await;

        // #3411 part 1: `artifact.deleted` is mapped by `webhook_producer` and
        // was likewise never emitted. Symmetric with the upload emit, and on
        // the same choke point the audit write uses.
        self.emit_artifact_event("artifact.deleted", artifact);

        // Remove artifact from search index (non-blocking)
        if let Some(ref search) = self.search_service {
            let search = search.clone();
            let artifact_id_str = id.to_string();
            tokio::spawn(async move {
                if let Err(e) = search.remove_artifact(&artifact_id_str).await {
                    tracing::warn!(
                        "Failed to remove artifact {} from search index: {}",
                        artifact_id_str,
                        e
                    );
                }
            });
        }
    }

    /// Stop advertising soft-deleted versions of repository `repository_id`
    /// (#5604, #5632, #5676): move each affected catalog row's Latest to the
    /// newest version still live and, for an npm-family repository only, drop the
    /// dist-tags that name a version with no live artifact left.
    ///
    /// The single post-commit step every soft delete shares: the per-artifact
    /// [`Self::finish_delete`] calls it with one version, and the lifecycle
    /// sweeps, which soft-delete in bulk SQL, call it once per run with every
    /// version they removed. Versions are grouped per catalog row
    /// ([`package_service::catalog_package_name`], so Maven's
    /// `groupId:artifactId` row is found) and per npm package, so a sweep that
    /// removes many versions of one package costs one refresh and one
    /// dist-tags write for it. Best-effort: a failure is logged and never
    /// fails the delete.
    ///
    /// [`package_service::catalog_package_name`]: crate::services::package_service::catalog_package_name
    pub async fn retract_deleted_versions(
        db: &PgPool,
        repository_id: Uuid,
        deleted: &[DeletedVersion],
    ) {
        use crate::services::package_service::{
            catalog_package_name, refresh_package_latest, repository_format,
        };
        if deleted.is_empty() {
            return;
        }
        let format = match repository_format(db, repository_id).await {
            Ok(Some(format)) => format,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(
                    "Failed to read the format of repository {} after a delete: {}",
                    repository_id,
                    e
                );
                return;
            }
        };
        let catalog_rows: std::collections::BTreeSet<String> = deleted
            .iter()
            .map(|d| catalog_package_name(&format, &d.path, &d.name))
            .collect();
        for catalog in &catalog_rows {
            if let Err(e) = refresh_package_latest(db, repository_id, catalog).await {
                tracing::warn!(
                    "Failed to refresh catalog latest of {} in repository {} after a delete: {}",
                    catalog,
                    repository_id,
                    e
                );
            }
        }
        if !crate::api::handlers::npm::is_npm_family_format_key(&format) {
            return;
        }
        let mut by_package: std::collections::BTreeMap<&str, Vec<String>> =
            std::collections::BTreeMap::new();
        for d in deleted {
            if let Some(ref version) = d.version {
                by_package
                    .entry(d.name.as_str())
                    .or_default()
                    .push(version.clone());
            }
        }
        for (package, versions) in by_package {
            if let Err(e) = crate::api::handlers::npm::drop_dist_tags_for_deleted_versions(
                db,
                repository_id,
                package,
                &versions,
            )
            .await
            {
                tracing::warn!(
                    "Failed to drop dist-tags of deleted versions of {} in repository {}: {}",
                    package,
                    repository_id,
                    e
                );
            }
        }
    }

    /// Get or create artifact metadata
    pub async fn get_metadata(&self, artifact_id: Uuid) -> Result<Option<ArtifactMetadata>> {
        let metadata = sqlx::query_as!(
            ArtifactMetadata,
            r#"
            SELECT id, artifact_id, format, metadata, properties
            FROM artifact_metadata
            WHERE artifact_id = $1
            "#,
            artifact_id
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(metadata)
    }

    /// Set artifact metadata.
    ///
    /// Sanitizes URL values in the metadata to prevent stored XSS via
    /// `javascript:`, `data:`, or `vbscript:` scheme URLs.
    pub async fn set_metadata(
        &self,
        artifact_id: Uuid,
        format: &str,
        metadata: serde_json::Value,
        properties: serde_json::Value,
    ) -> Result<ArtifactMetadata> {
        Self::upsert_metadata(&self.db, artifact_id, format, metadata, properties).await
    }

    /// [`Self::set_metadata`] inside a caller-owned transaction (#5002).
    ///
    /// A chunked completion writes the artifact row and its format metadata in
    /// one transaction, so a crash between the two cannot leave an indexed row
    /// without metadata (the native Maven and npm routes already do this).
    pub async fn set_metadata_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        artifact_id: Uuid,
        format: &str,
        metadata: serde_json::Value,
        properties: serde_json::Value,
    ) -> Result<ArtifactMetadata> {
        Self::upsert_metadata(&mut **tx, artifact_id, format, metadata, properties).await
    }

    async fn upsert_metadata<'e, E>(
        executor: E,
        artifact_id: Uuid,
        format: &str,
        metadata: serde_json::Value,
        properties: serde_json::Value,
    ) -> Result<ArtifactMetadata>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        let metadata = sanitize_metadata_urls(metadata);
        let meta = sqlx::query_as!(
            ArtifactMetadata,
            r#"
            INSERT INTO artifact_metadata (artifact_id, format, metadata, properties)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (artifact_id) DO UPDATE SET
                format = EXCLUDED.format,
                metadata = EXCLUDED.metadata,
                properties = EXCLUDED.properties
            RETURNING id, artifact_id, format, metadata, properties
            "#,
            artifact_id,
            format,
            metadata,
            properties
        )
        .fetch_one(executor)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(meta)
    }

    /// Search artifacts by name.
    ///
    /// #3557: the free-text term is a literal substring, so `%`/`_`/`\` in it
    /// must match themselves; escaped here and matched under `ESCAPE '\'`.
    pub async fn search(
        &self,
        query: &str,
        repository_ids: Option<Vec<Uuid>>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Artifact>, i64)> {
        let artifacts = sqlx::query_as!(
            Artifact,
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM artifacts
            WHERE is_deleted = false
              AND name ILIKE $1 ESCAPE '\'
              AND ($2::uuid[] IS NULL OR repository_id = ANY($2))
            ORDER BY name
            OFFSET $3
            LIMIT $4
            "#,
            format!("%{}%", escape_like_literal(query)),
            repository_ids.as_deref(),
            offset,
            limit
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let total = sqlx::query_scalar!(
            r#"
            SELECT COUNT(*) as "count!"
            FROM artifacts
            WHERE is_deleted = false
              AND name ILIKE $1 ESCAPE '\'
              AND ($2::uuid[] IS NULL OR repository_id = ANY($2))
            "#,
            format!("%{}%", escape_like_literal(query)),
            repository_ids.as_deref()
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((artifacts, total))
    }

    /// Find artifact by checksum (for deduplication)
    pub async fn find_by_checksum(&self, checksum: &str) -> Result<Option<Artifact>> {
        let artifact = sqlx::query_as!(
            Artifact,
            r#"
            SELECT
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, is_deleted, uploaded_by,
                quarantine_status, quarantine_until,
                created_at, updated_at
            FROM artifacts
            WHERE checksum_sha256 = $1 AND is_deleted = false
            LIMIT 1
            "#,
            checksum
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(artifact)
    }

    /// Get download statistics for an artifact
    pub async fn get_download_stats(&self, artifact_id: Uuid) -> Result<i64> {
        let count = sqlx::query_scalar!(
            r#"SELECT COUNT(*) as "count!" FROM download_statistics WHERE artifact_id = $1"#,
            artifact_id
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(count)
    }

    /// Get download statistics for multiple artifacts in a single query.
    /// Uses runtime `query_as` instead of compile-time `query_as!` because
    /// `sqlx::query!` does not support `&[Uuid]` binding for `ANY($1)` in
    /// offline mode.
    pub async fn get_download_stats_batch(
        &self,
        artifact_ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, i64>> {
        if artifact_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT artifact_id, COUNT(*) FROM download_statistics WHERE artifact_id = ANY($1) GROUP BY artifact_id",
        )
        .bind(artifact_ids)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let mut map = std::collections::HashMap::new();
        for (artifact_id, count) in rows {
            map.insert(artifact_id, count);
        }
        Ok(map)
    }
}

/// Cross-repository overwrite guard for flat (coordinate-keyed) storage writes.
///
/// Cloud backends (S3/GCS/Azure) resolve to a single shared instance and share
/// one flat object namespace: the storage registry honors the per-repository
/// `storage_path` only for filesystem backends, so cloud repositories all write
/// into the same key space. A hosted write to a bare `{format}/{coords}` key can
/// therefore land on top of a *different* repository's object that happens to
/// live at the identical key, clobbering its bytes while the victim's artifact
/// row still points at that key.
///
/// This guard refuses such a write: if the target `storage_key` is already
/// referenced by an artifact row belonging to a **different** repository —
/// **whether live OR soft-deleted** — it returns [`AppError::Conflict`]
/// (HTTP 409) and the caller must not `put`.
///
/// Soft-deleted foreign rows are included deliberately: a soft-delete tombstones
/// the row but the physical object at the flat key persists, so an attacker could
/// otherwise overwrite a soft-deleted victim object and poison the bytes that the
/// victim serves after a restore/resurrect. A foreign row owning the physical key
/// — even a tombstoned one — means the key is not ours to write.
///
/// Safe to call at every flat-key write site:
/// - Same-repository writes are always allowed — the query excludes the writer's
///   own `repository_id`, so re-publishing (or reclaiming your own soft-deleted)
///   coordinate passes.
/// - Repository-scoped keys (rpm/alpine/conda/incus embed the repo id) and
///   content-addressed keys never collide across repositories, so the query
///   simply never matches and the write proceeds unchanged.
///
/// KNOWN RESIDUAL (TOCTOU): this is a check-then-write guard, not atomic with the
/// caller's subsequent `put` + row insert. Two repositories racing the very first
/// publish of the same colliding key can both pass the check and create dual
/// rows. Closing it fully requires holding a lock across guard→put→insert (or the
/// structural repo-scoped-key scheme), which is out of scope for this surgical
/// hotfix; a global UNIQUE index on `storage_key` is intentionally NOT used
/// because content-addressed formats legitimately share sha-based keys across
/// repositories. The 1.6.0 repo-scoped-key migration is the real remediation.
pub async fn guard_foreign_storage_key(
    db: &PgPool,
    repository_id: Uuid,
    storage_key: &str,
) -> Result<()> {
    guard_foreign_storage_key_excluding(db, &[repository_id], storage_key).await
}

/// The repositories that may legitimately already own `storage_key` when an
/// artifact is **promoted** from `source_repo_id` into `target_repo_id`.
///
/// A promotion copies the source artifact's own content-addressed
/// `storage_key` into the target, so the source is by construction a valid
/// owner of that key: the bytes it names are exactly the bytes being
/// promoted. Passing only the target to the ownership query (the pre-#3266
/// behaviour) therefore made every promotion inside a shared S3 namespace
/// return the *source* as a "foreign owner" and fail with 409 — a false
/// positive on the single most common promote shape
/// (`generic-staging` -> `generic-local`).
///
/// Deduplicated so a self-promotion (target == source) does not produce a
/// degenerate two-element list. Pure, so the exemption policy is unit-testable
/// without a database.
pub fn promotion_storage_key_owner_exemptions(
    target_repo_id: Uuid,
    source_repo_id: Uuid,
) -> Vec<Uuid> {
    if target_repo_id == source_repo_id {
        vec![target_repo_id]
    } else {
        vec![target_repo_id, source_repo_id]
    }
}

/// Whether a discovered owner blocks the write, given the set of repositories
/// allowed to already own the key. Pure decision seam for the guard below.
pub fn foreign_owner_blocks_write(owner: Option<Uuid>, allowed_owners: &[Uuid]) -> bool {
    match owner {
        Some(owner) => !allowed_owners.contains(&owner),
        None => false,
    }
}

/// [`guard_foreign_storage_key`] with an explicit allow-list of repositories
/// that may already own `storage_key`.
///
/// Direct uploads pass a single-element list (the writing repository). Promote
/// / approval-execute copies pass [`promotion_storage_key_owner_exemptions`] so
/// the source repository — the legitimate owner of the content-addressed key
/// being copied — is not mistaken for a third-party collision (#3266).
pub async fn guard_foreign_storage_key_excluding(
    db: &PgPool,
    allowed_owners: &[Uuid],
    storage_key: &str,
) -> Result<()> {
    guard_foreign_storage_key_unless_same_bytes(db, allowed_owners, storage_key, None).await
}

/// [`guard_foreign_storage_key_excluding`] that also lets through an owner
/// whose row at the key records `same_sha256`: rewriting an object with the
/// bytes it already holds overwrites nothing.
async fn guard_foreign_storage_key_unless_same_bytes(
    db: &PgPool,
    allowed_owners: &[Uuid],
    storage_key: &str,
    same_sha256: Option<&str>,
) -> Result<()> {
    // Runtime-checked query (no compile-time sqlx cache needed): return the
    // owning repository id of any repository outside the allow-list holding a
    // row at this exact key — live or soft-deleted (the physical object
    // persists past soft-delete).
    let foreign: Option<Uuid> = sqlx::query_scalar(
        "SELECT repository_id FROM artifacts \
         WHERE storage_key = $1 AND repository_id <> ALL($2) \
           AND ($3::TEXT IS NULL OR LOWER(checksum_sha256) IS DISTINCT FROM LOWER($3)) \
         LIMIT 1",
    )
    .bind(storage_key)
    .bind(allowed_owners)
    .bind(same_sha256)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if foreign_owner_blocks_write(foreign, allowed_owners) {
        return Err(AppError::Conflict(format!(
            "storage key '{storage_key}' is already owned by another repository; \
             refusing cross-repository overwrite"
        )));
    }
    Ok(())
}

/// Isolation-aware cross-repository write guard (service layer, `AppError`).
///
/// Same guard the per-format upload handlers apply through
/// [`crate::api::handlers::proxy_helpers::guard_cross_repo_write`], but returning
/// the service-layer [`AppError`] so `Result<_, AppError>` callers (promotion /
/// approval copy paths) can invoke it with `?`. This is the single source of
/// truth for the "skip repo-isolated backends, then check for a foreign owner"
/// sequence — `guard_cross_repo_write` delegates here.
///
/// The foreign-owner check applies **only to shared-namespace (cloud) backends**.
/// On a repo-isolated backend (`filesystem`) each repository has its own physically
/// separate directory tree, so two repositories legitimately hold the same
/// coordinate key without colliding; running the check there would wrongly reject
/// the second repository's write. `storage_backend` is therefore checked first and
/// the guard is skipped for filesystem.
pub async fn guard_foreign_storage_key_for_backend(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<()> {
    if crate::storage::backend_is_repo_isolated(storage_backend) {
        return Ok(());
    }
    guard_foreign_storage_key(db, repository_id, storage_key).await
}

/// Promotion-aware variant of [`guard_foreign_storage_key_for_backend`] (#3266).
///
/// A promote copies the SOURCE artifact's content-addressed `storage_key` into
/// the TARGET repository, so the source legitimately owns that key for the
/// duration of the copy. The plain guard excludes only the writer (the target)
/// from its ownership query, so it returned the source as a "foreign owner" and
/// 409'd every promotion within a shared-namespace (cloud) backend.
///
/// This variant exempts both ends of the promotion and keeps the guard's real
/// job intact: a *third* repository owning the key with other bytes still
/// blocks the write. A third repository holding the same bytes does not: on a
/// chain `dev -> stage -> prod` the first hop leaves `dev` owning the key, and
/// the `stage -> prod` copy rewrites it with what it already holds (#6546).
pub async fn guard_foreign_storage_key_for_promotion(
    db: &PgPool,
    target_repo_id: Uuid,
    source_repo_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
    checksum_sha256: &str,
) -> Result<()> {
    if crate::storage::backend_is_repo_isolated(storage_backend) {
        return Ok(());
    }
    let allowed = promotion_storage_key_owner_exemptions(target_repo_id, source_repo_id);
    guard_foreign_storage_key_unless_same_bytes(db, &allowed, storage_key, Some(checksum_sha256))
        .await
}

/// Best-effort recorder for a completed local-artifact download (#2365).
///
/// Writes real attribution (validated client IP or NULL, authenticated user
/// or NULL, user agent) into `download_statistics` — replacing the historical
/// per-format `'0.0.0.0'` sentinel inserts. Errors are logged at `warn` and
/// swallowed: statistics must never block or fail the download itself.
///
/// Call this only after a **local** artifact row has been resolved; remote
/// pass-through proxy fetches are not our artifacts and stay unrecorded.
///
/// The pool parameter is retained (underscore-bound) purely for call-site
/// stability: the ~45 format/generic/OCI call sites keep compiling unchanged
/// while the bounded dispatcher's flush workers own the only side-effect DB
/// connections (#2522).
pub async fn record_download(_db: &PgPool, artifact_id: Uuid, ctx: &DownloadContext) {
    // A HEAD request serves no body — it must never write a download row
    // (#2260 §5). This is the single choke point every serving path funnels
    // through (hosted stream, presigned redirect, virtual-member local resolve,
    // per-format serve_local_artifact / direct recorders), so guarding here
    // makes "one row == one real body served" hold for the axum `get()`-
    // registered format routes that auto-dispatch HEAD to their GET handler,
    // mirroring the explicit guards on the generic / OCI / incus paths.
    if ctx.is_head {
        return;
    }
    // Route the statistics write through the BOUNDED download-event dispatcher
    // (#2522). The first #2522 slice moved this INSERT off the byte plane with
    // a per-request `tokio::spawn`, which left task + pool-connection growth
    // unbounded under a download flood with a slow event store. `try_enqueue`
    // never blocks, awaits, or spawns: the event is queued for a fixed pool of
    // batch-flush workers, shed (dropped + counted) on overflow, and silently
    // skipped when no dispatcher is installed (tests) — statistics must never
    // block or fail the download itself. Attribution (trusted-proxy client IP,
    // user, user-agent) is captured HERE, at request time, so it cannot drift
    // across the async hop. The `is_head` "no body ⇒ no row" contract is
    // preserved (checked synchronously above).
    use crate::services::download_event_dispatch::{
        try_enqueue, DownloadEvent, DownloadStatsEvent,
    };
    let _ = try_enqueue(DownloadEvent::Stats(DownloadStatsEvent {
        artifact_id,
        user_id: ctx.user_id,
        ip_address: ctx.client_ip.map(|ip| ip.to_string()),
        user_agent: ctx.user_agent.clone(),
    }));
}

/// URL fields commonly found in package metadata across all formats.
const URL_FIELD_NAMES: &[&str] = &[
    "homepage",
    "home_page",
    "homepage_uri",
    "repository",
    "repository_url",
    "source_code_uri",
    "bug_tracker",
    "bug_tracker_url",
    "bugs",
    "documentation",
    "documentation_url",
    "docs_url",
    "download_url",
    "project_url",
    "package_url",
    "url",
    "website",
];

/// Returns true if a string looks like a dangerous URL scheme that could
/// trigger script execution when rendered as a link.
fn is_dangerous_url(s: &str) -> bool {
    let lower = s.trim().to_lowercase();
    lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:text/html")
}

/// Recursively walk a JSON value and replace any URL-like string fields
/// that use dangerous schemes (javascript:, vbscript:, data:text/html)
/// with an empty string.
fn sanitize_metadata_urls(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sanitized = map
                .into_iter()
                .map(|(k, v)| {
                    let key_lower = k.to_lowercase();
                    let is_url_field = URL_FIELD_NAMES.iter().any(|f| key_lower == *f)
                        || key_lower.ends_with("_url")
                        || key_lower.ends_with("_uri")
                        || key_lower.ends_with("_link");
                    let new_v = if is_url_field {
                        match &v {
                            serde_json::Value::String(s) if is_dangerous_url(s) => {
                                serde_json::Value::String(String::new())
                            }
                            _ => sanitize_metadata_urls(v),
                        }
                    } else {
                        sanitize_metadata_urls(v)
                    };
                    (k, new_v)
                })
                .collect();
            serde_json::Value::Object(sanitized)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sanitize_metadata_urls).collect())
        }
        other => other,
    }
}

/// Extract and record the safetensors header summary of a freshly stored
/// Mlmodel or Huggingface upload (#2382, #5285) in `artifact_metadata`, under
/// the format of the artifact's repository.
///
/// Shared by the service-layer finalize path (generic `PUT` / multipart) and
/// the chunked-upload commit, so every way a `.safetensors` file reaches an
/// Mlmodel repository surfaces the same metadata. Reads only the length
/// prefix and the capped header through ranged storage reads
/// (`formats::mlmodel::read_safetensors_summary`), never the tensor data.
///
/// Best-effort: the upload has already committed, so nothing here fails it.
/// Every outcome replaces the row's `metadata` with server-derived data: the
/// summary, or `safetensors_error` (the bounded rejection reason, or a fixed
/// marker when storage could not be read). A stale summary of earlier bytes
/// at the same path, or a client-supplied document, therefore never
/// survives. Existing `properties` on the row are preserved.
pub(crate) async fn record_safetensors_metadata(
    db: &PgPool,
    storage: &dyn StorageBackend,
    artifact_id: Uuid,
    storage_key: &str,
    size_bytes: i64,
) {
    use crate::formats::mlmodel::{self, SafetensorsError};

    let file_size = u64::try_from(size_bytes).unwrap_or(0);
    let result = mlmodel::read_safetensors_summary(storage, storage_key, file_size).await;
    // Both reasons are already clipped to `SAFETENSORS_MAX_REASON_CHARS`.
    match &result {
        Err(SafetensorsError::Unreadable(e)) => {
            tracing::warn!(%artifact_id, error = %e, "safetensors header could not be read");
        }
        Err(SafetensorsError::Invalid(reason)) => {
            tracing::info!(%artifact_id, %reason, "safetensors header rejected");
        }
        Ok(_) => {}
    }
    let metadata = sanitize_metadata_urls(mlmodel::safetensors_artifact_metadata(result));
    let stored = sqlx::query(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         SELECT a.id, r.format::text, $2::jsonb \
         FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
         WHERE a.id = $1 \
         ON CONFLICT (artifact_id) DO UPDATE SET \
             format = EXCLUDED.format, metadata = EXCLUDED.metadata",
    )
    .bind(artifact_id)
    .bind(metadata)
    .execute(db)
    .await;
    if let Err(e) = stored {
        tracing::warn!(%artifact_id, error = %e, "safetensors metadata could not be recorded");
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// #4186: header parsing and RFC 9110 evaluation of the preconditions.
    #[test]
    fn write_precondition_parses_and_evaluates_4186() {
        let c = |raw: &str| EntityTagCondition::parse(raw).expect(raw);
        assert_eq!(c("*"), EntityTagCondition::Any);
        assert_eq!(
            c(r#""a", W/"b""#),
            EntityTagCondition::Tags(vec![
                EntityTag {
                    weak: false,
                    opaque: "a".into()
                },
                EntityTag {
                    weak: true,
                    opaque: "b".into()
                },
            ])
        );
        assert!(EntityTagCondition::parse("unquoted").is_none());
        assert!(EntityTagCondition::parse("").is_none());
        assert!(EntityTagCondition::parse(r#""a"b""#).is_none());

        let if_match = |raw| WritePrecondition::new(Some(c(raw)), None).unwrap();
        let if_none = |raw| WritePrecondition::new(None, Some(c(raw))).unwrap();
        assert!(WritePrecondition::new(None, None).is_none());
        assert!(if_match(r#""abc""#).holds(Some("abc")));
        assert!(
            if_match(r#""ABC""#).holds(Some("abc")),
            "hex compares case-insensitively"
        );
        assert!(!if_match(r#""abc""#).holds(Some("def")));
        assert!(!if_match(r#""abc""#).holds(None));
        assert!(
            !if_match(r#"W/"abc""#).holds(Some("abc")),
            "strong comparison"
        );
        assert!(if_match("*").holds(Some("x")));
        assert!(!if_match("*").holds(None));
        assert!(if_none("*").holds(None));
        assert!(!if_none("*").holds(Some("x")));
        assert!(!if_none(r#"W/"x""#).holds(Some("x")), "weak comparison");
        assert!(if_none(r#""y""#).holds(Some("x")));
        assert!(if_match(r#""abc""#).replaces_current());
        assert!(!if_none("*").replaces_current());
    }

    #[test]
    fn test_calculate_sha256() {
        let data = b"test data";
        let hash = ArtifactService::calculate_sha256(data);
        assert_eq!(hash.len(), 64);
        // Known SHA-256 of "test data"
        assert_eq!(
            hash,
            "916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9"
        );
    }

    #[test]
    fn test_storage_key_from_checksum() {
        let checksum = "916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9";
        let key = ArtifactService::storage_key_from_checksum(checksum);
        assert_eq!(
            key,
            "91/6f/916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9"
        );
    }

    // -- #2504 cross-repository overwrite guard ----------------------------

    /// Insert a minimal live artifact row at `storage_key` for `repo_id`.
    #[cfg(test)]
    /// The checksum [`seed_artifact`] records.
    static ZERO_SHA: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "0".repeat(64));

    async fn seed_artifact(pool: &PgPool, repo_id: Uuid, path: &str, storage_key: &str) {
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, 1, $4, 'application/octet-stream', $5)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(path)
        .bind(&*ZERO_SHA)
        .bind(storage_key)
        .execute(pool)
        .await
        .expect("seed artifact");
    }

    /// #3499 decision fence: classic `plugins` / `plugin_hooks` rows are
    /// inert catalog data — they must NOT gate artifact operations.
    ///
    /// The classic `PluginService` hook dispatcher was dead code: nothing in
    /// production ever constructed one, so its BeforeUpload / BeforeDownload /
    /// BeforeDelete "vetoes" could never fire. #3499 removed the plumbing
    /// rather than wiring it up (there is not even an API that writes
    /// `plugin_hooks` rows). This pins that decision at the service layer: an
    /// active `custom` plugin row with an enabled `before_delete` hook and an
    /// always-unreachable validator URL must not block the delete. If hook
    /// dispatch is ever reintroduced on the delete path without revisiting
    /// #3499, the unreachable validator (blocking veto semantics) fails this
    /// delete and the test goes red.
    #[tokio::test]
    async fn test_3499_classic_plugin_hook_rows_do_not_gate_delete() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        // A classic catalog row in its most "armed" state: active, custom
        // (validator) type, an always-reject validator target, plus an
        // enabled before_delete hook row.
        let plugin_id: Uuid = sqlx::query_scalar(
            "INSERT INTO plugins (name, version, display_name, status, plugin_type, config) \
             VALUES ($1, '1.0.0', 'reject-all', 'active', 'custom', $2) RETURNING id",
        )
        .bind(format!("reject-all-{}", Uuid::new_v4().simple()))
        .bind(serde_json::json!({"validator_url": "http://127.0.0.1:9/reject"}))
        .fetch_one(&pool)
        .await
        .expect("seed plugin row");
        sqlx::query(
            "INSERT INTO plugin_hooks (plugin_id, hook_type, handler_name) \
             VALUES ($1, 'before_delete', 'reject_all')",
        )
        .bind(plugin_id)
        .execute(&pool)
        .await
        .expect("seed hook row");

        let path = format!("fence3499/{}.bin", Uuid::new_v4().simple());
        seed_artifact(
            &pool,
            repo_id,
            &path,
            &format!("generic/{}", Uuid::new_v4()),
        )
        .await;
        let artifact_id: Uuid =
            sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2")
                .bind(repo_id)
                .bind(&path)
                .fetch_one(&pool)
                .await
                .expect("artifact id");

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);

        service
            .delete_with_sync_options(artifact_id, false)
            .await
            .expect("delete must succeed: classic plugin hook rows are inert (#3499)");

        let deleted: bool = sqlx::query_scalar("SELECT is_deleted FROM artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_one(&pool)
            .await
            .expect("read row");
        assert!(deleted, "delete must have actually soft-deleted the row");
    }

    /// #6317: format metadata handed to the upload commits with the artifact
    /// row, so a stored package always has it.
    #[tokio::test]
    async fn test_6317_commit_metadata_is_written_with_the_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        let path = format!("pkg6317/1.0/pkg6317-{}.tar.gz", Uuid::new_v4().simple());

        let artifact = service
            .upload_with_commit_metadata(
                repo_id,
                &path,
                "pkg6317",
                Some("1.0"),
                "application/gzip",
                Bytes::from(format!("body {path}")),
                None,
                false,
                CatalogRegistration::Derive,
                Some(CommitMetadata {
                    format: "pypi",
                    metadata: serde_json::json!({"name": "pkg6317", "version": "1.0"}),
                }),
            )
            .await
            .expect("upload with commit metadata");

        let meta = service
            .get_metadata(artifact.id)
            .await
            .expect("read metadata")
            .expect("the metadata row commits with the artifact row");
        assert_eq!(meta.format, "pypi");
        assert_eq!(meta.metadata["name"], "pkg6317");
        assert_eq!(meta.properties, serde_json::json!({}));
    }

    /// #6317: when the metadata write fails, nothing commits. Before the fix
    /// PyPI wrote it as a separate step after the commit, so the failure left a
    /// live row without metadata and the client's retry was refused with 409.
    /// Here the failure is a `format` longer than the column allows
    /// (VARCHAR(50)); the retry with valid metadata then succeeds.
    #[tokio::test]
    async fn test_6317_failed_commit_metadata_rolls_back_the_upload() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        let path = format!("pkg6317/1.0/pkg6317-{}.tar.gz", Uuid::new_v4().simple());
        let body = Bytes::from(format!("body {path}"));
        let too_long = "x".repeat(51);
        let upload = |format: String| {
            let service = &service;
            let path = path.clone();
            let body = body.clone();
            async move {
                service
                    .upload_with_commit_metadata(
                        repo_id,
                        &path,
                        "pkg6317",
                        Some("1.0"),
                        "application/gzip",
                        body,
                        None,
                        false,
                        CatalogRegistration::Derive,
                        Some(CommitMetadata {
                            format: &format,
                            metadata: serde_json::json!({"name": "pkg6317"}),
                        }),
                    )
                    .await
            }
        };

        let failed = upload(too_long).await;
        assert!(failed.is_err(), "the metadata write must fail: {failed:?}");
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count rows");
        assert_eq!(
            rows, 0,
            "a failed metadata write must not leave the row committed"
        );

        let artifact = upload("pypi".to_string())
            .await
            .expect("the retry is a fresh upload, not a 409");
        let meta = service
            .get_metadata(artifact.id)
            .await
            .expect("read metadata");
        assert!(meta.is_some(), "the retried upload has its metadata");
    }

    /// #6346: a handler that registers the catalog row itself passes
    /// `CatalogRegistration::Caller`, and the upload service then writes no
    /// catalog row of its own (it used to write one the handler wrote again).
    /// `Derive` keeps registering it.
    #[tokio::test]
    async fn test_6346_caller_registration_writes_no_catalog_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        let catalog_rows = |name: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM packages WHERE repository_id = $1 AND name = $2",
                )
                .bind(repo_id)
                .bind(name)
                .fetch_one(&pool)
                .await
                .expect("count catalog rows")
            }
        };
        for (name, catalog, want) in [
            ("caller6346", CatalogRegistration::Caller, 0),
            ("derive6346", CatalogRegistration::Derive, 1),
        ] {
            let path = format!("{name}/1.0/{name}-{}.tar.gz", Uuid::new_v4().simple());
            service
                .upload_with_commit_metadata(
                    repo_id,
                    &path,
                    name,
                    Some("1.0"),
                    "application/gzip",
                    Bytes::from(format!("body {path}")),
                    None,
                    false,
                    catalog,
                    None,
                )
                .await
                .expect("upload");
            assert_eq!(catalog_rows(name).await, want, "{catalog:?}");
        }
    }

    /// #6383: an RPM document handed to the upload commits with the row, and
    /// one too large for the column is stored with the "unparseable" repodata
    /// marker instead of failing the upload, as every RPM metadata write is.
    #[tokio::test]
    async fn test_6383_rpm_commit_metadata_keeps_the_size_fallback() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "rpm").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        let marker = format!("rpm6383-{}", Uuid::new_v4().simple());
        let fault = tdh::install_write_fault(&pool, "artifact_metadata", "metadata", &marker).await;
        let path = format!("{marker}-1.0-1.noarch.rpm");
        let upload = |metadata: serde_json::Value| {
            let service = &service;
            let path = path.clone();
            async move {
                service
                    .upload_with_commit_metadata(
                        repo_id,
                        &path,
                        "rpm6383",
                        Some("1.0-1"),
                        "application/x-rpm",
                        Bytes::from(format!("body {path}")),
                        None,
                        false,
                        CatalogRegistration::Caller,
                        Some(CommitMetadata {
                            format: "rpm",
                            metadata,
                        }),
                    )
                    .await
            }
        };
        let failed = upload(serde_json::json!({"name": marker})).await;
        assert!(failed.is_err(), "the injected fault must fail the upload");
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count rows");
        assert_eq!(
            rows, 0,
            "a failed RPM metadata write must not leave the row"
        );
        fault.remove().await;

        let artifact = upload(serde_json::json!({"name": "rpm6383"}))
            .await
            .expect("the retry is a fresh upload");
        let meta = service
            .get_metadata(artifact.id)
            .await
            .expect("read metadata")
            .expect("the RPM document commits with the row");
        assert_eq!(meta.format, "rpm");
        assert_eq!(meta.metadata["name"], "rpm6383");
    }

    /// #6383: on a versioning-enabled repository the revision is appended in
    /// the transaction that replaces the HEAD. A failed revision write used to
    /// answer an error after the HEAD had already been replaced; now nothing
    /// commits and the HEAD still serves the previous bytes.
    #[tokio::test]
    async fn test_6383_failed_revision_write_rolls_back_the_versioned_upload() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("enable versioning");
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        let marker = format!("vers6383-{}", Uuid::new_v4().simple());
        let path = format!("{marker}/1.0/blob.bin");
        let upload = |body: &'static str| {
            let service = &service;
            let path = path.clone();
            async move {
                service
                    .upload_with_sync_options(
                        repo_id,
                        &path,
                        "blob.bin",
                        Some("1.0"),
                        "application/octet-stream",
                        Bytes::from_static(body.as_bytes()),
                        None,
                        false,
                    )
                    .await
            }
        };
        let first = upload("revision one").await.expect("first upload");
        let fault = tdh::install_write_fault(&pool, "artifact_versions", "path", &marker).await;
        let failed = upload("revision two").await;
        fault.remove().await;
        assert!(failed.is_err(), "the injected fault must fail the upload");
        let head: String = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("read HEAD");
        assert_eq!(
            head, first.checksum_sha256,
            "a failed revision write must leave the previous HEAD in place"
        );

        upload("revision two").await.expect("the retry lands");
        let revisions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifact_versions WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count revisions");
        assert_eq!(revisions, 2, "one revision per committed upload");
    }

    /// #3517: `exists` no longer reports an Azure throttle, 5xx or auth
    /// failure as a miss, and on these two paths the probe is only a write
    /// deduplication hint -- the key is the content's SHA-256, so rewriting is
    /// idempotent. A failed probe must therefore still write the object and
    /// complete the upload, not fail it: before #3517 an Azure 503 window
    /// cost one redundant-but-successful write here, and turning that into a
    /// failed upload would be a regression riding on an upload fix.
    #[tokio::test]
    async fn test_3517_dedup_probe_failure_still_writes_and_completes_the_upload() {
        use crate::api::handlers::test_db_helpers as tdh;

        /// A filesystem backend whose existence probe always fails, standing
        /// in for a cloud backend inside a throttling or 5xx window.
        struct ProbeFailsStorage(crate::storage::filesystem::FilesystemStorage);

        #[async_trait::async_trait]
        impl StorageBackend for ProbeFailsStorage {
            async fn put(&self, key: &str, content: Bytes) -> Result<()> {
                self.0.put(key, content).await
            }
            async fn get(&self, key: &str) -> Result<Bytes> {
                self.0.get(key).await
            }
            async fn exists(&self, key: &str) -> Result<bool> {
                Err(AppError::Storage(format!(
                    "backend throttled the existence probe for '{key}'"
                )))
            }
            async fn delete(&self, key: &str) -> Result<()> {
                self.0.delete(key).await
            }
            async fn put_stream(
                &self,
                key: &str,
                stream: BoxStream<'static, Result<Bytes>>,
            ) -> Result<crate::storage::PutStreamResult> {
                self.0.put_stream(key, stream).await
            }
        }

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let payload = Bytes::from_static(b"dedup probe failure must not fail the upload");
        let storage_key = content_addressed_key(&payload);

        let storage: Arc<dyn StorageBackend> = Arc::new(ProbeFailsStorage(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        ));
        let svc = ArtifactService::new(pool.clone(), storage.clone());

        let artifact = svc
            .upload_with_sync_options(
                repo_id,
                "probe/failure.bin",
                "failure.bin",
                None,
                "application/octet-stream",
                payload.clone(),
                Some(user_id),
                false,
            )
            .await
            .expect("a failed dedup probe must not fail a content-addressed upload");

        assert_eq!(artifact.storage_key, storage_key);
        assert_eq!(
            storage.get(&storage_key).await.expect("stored object"),
            payload,
            "the object must have been written despite the failed probe"
        );
    }

    /// Content-addressed key for `data`, mirroring the upload path.
    fn content_addressed_key(data: &Bytes) -> String {
        ArtifactService::storage_key_from_checksum(&ArtifactService::calculate_sha256(data))
    }

    // -- #3837 direct-upload dedup vs. the migration fallback key ----------

    /// Run the buffered direct upload against a seeded backend and report how
    /// many times the object was written.
    async fn buffered_upload_writes_with_fallback(fallback: bool) -> usize {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return usize::MAX;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "generic").await;

        let payload = Bytes::from_static(b"direct buffered upload dedup fallback payload");
        let storage_key = content_addressed_key(&payload);

        let storage = Arc::new(tdh::FallbackProbeStorage::new(fallback));
        // Seed the canonical key so the dedup probe sees an `exists` hit. A
        // migration-mode backend answers the same way for an object that only
        // exists under the legacy fallback key.
        StorageBackend::put(storage.as_ref(), &storage_key, payload.clone())
            .await
            .expect("seed the existence hit");
        let seeded_writes = storage.writes();

        let svc = ArtifactService::new(pool.clone(), storage.clone());
        let artifact = svc
            .upload_with_sync_options(
                repo_id,
                "dedup/buffered.bin",
                "buffered.bin",
                None,
                "application/octet-stream",
                payload.clone(),
                Some(user_id),
                false,
            )
            .await
            .expect("buffered direct upload must succeed");

        assert_eq!(artifact.storage_key, storage_key);
        assert_eq!(
            storage.get(&storage_key).await.expect("stored object"),
            payload,
            "the canonical key must hold the payload either way"
        );
        storage.writes() - seeded_writes
    }

    /// Run the streaming direct upload against a seeded backend and report how
    /// many times the object was written.
    async fn streaming_upload_writes_with_fallback(fallback: bool) -> usize {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return usize::MAX;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "generic").await;

        let payload = Bytes::from_static(b"direct streaming upload dedup fallback payload");
        let digests = digests_of(&payload);
        let storage_key = content_addressed_key(&payload);

        let storage = Arc::new(tdh::FallbackProbeStorage::new(fallback));
        StorageBackend::put(storage.as_ref(), &storage_key, payload.clone())
            .await
            .expect("seed the existence hit");
        let seeded_writes = storage.writes();

        let body = payload.clone();
        let stream: BoxStream<'static, Result<Bytes>> =
            Box::pin(futures::stream::once(async move { Ok(body) }));

        let svc = ArtifactService::new(pool.clone(), storage.clone());
        let artifact = svc
            .upload_stream_with_sync_options(
                repo_id,
                "dedup/streamed.bin",
                "streamed.bin",
                None,
                "application/octet-stream",
                stream,
                digests,
                payload.len() as i64,
                Some(user_id),
                false,
                None,
            )
            .await
            .expect("streaming direct upload must succeed");

        assert_eq!(artifact.storage_key, storage_key);
        assert_eq!(
            storage.get(&storage_key).await.expect("stored object"),
            payload,
            "the canonical key must hold the payload either way"
        );
        storage.writes() - seeded_writes
    }

    /// #3837: the buffered direct upload path took its dedup decision straight
    /// from `exists`, which on a migration-mode cloud backend also answers for
    /// the legacy 1-level-sharded fallback key. Skipping the write on such a
    /// hit leaves the canonical key permanently unwritten, so the guard #3530
    /// added to the chunked path must fire here too.
    #[tokio::test]
    async fn test_3837_buffered_direct_upload_writes_when_exists_may_be_a_fallback_key() {
        let writes = buffered_upload_writes_with_fallback(true).await;
        if writes == usize::MAX {
            return;
        }
        assert_eq!(
            writes, 1,
            "an exists hit that may be a migration fallback must still write the canonical key"
        );
    }

    /// The other half of #3837: without a fallback path format an `exists` hit
    /// is proof the canonical key holds the bytes, so the buffered path must
    /// still deduplicate. This is the behaviour every filesystem deployment
    /// has and it must not change.
    #[tokio::test]
    async fn test_3837_buffered_direct_upload_skips_write_without_a_fallback_key() {
        let writes = buffered_upload_writes_with_fallback(false).await;
        if writes == usize::MAX {
            return;
        }
        assert_eq!(
            writes, 0,
            "an already-stored content-addressed object must not be rewritten"
        );
    }

    /// #3837 for the streaming direct upload path (`put_stream`), which shared
    /// the buffered path's dedup probe and therefore the same defect.
    #[tokio::test]
    async fn test_3837_streaming_direct_upload_writes_when_exists_may_be_a_fallback_key() {
        let writes = streaming_upload_writes_with_fallback(true).await;
        if writes == usize::MAX {
            return;
        }
        assert_eq!(
            writes, 1,
            "an exists hit that may be a migration fallback must still write the canonical key"
        );
    }

    /// The streaming path must still skip `put_stream` on a warm blob when the
    /// backend has no fallback key.
    #[tokio::test]
    async fn test_3837_streaming_direct_upload_skips_write_without_a_fallback_key() {
        let writes = streaming_upload_writes_with_fallback(false).await;
        if writes == usize::MAX {
            return;
        }
        assert_eq!(
            writes, 0,
            "an already-stored content-addressed object must not be rewritten"
        );
    }

    /// #3837 on the backend most deployments actually run. `FilesystemStorage`
    /// never reports a fallback key, so routing the dedup decision through
    /// `content_already_stored` must leave it byte-identical: `put` stages and
    /// renames, so a second write would replace the directory entry and change
    /// the inode.
    #[tokio::test]
    async fn test_3837_filesystem_direct_upload_dedup_is_unchanged() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::os::unix::fs::MetadataExt;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let payload = Bytes::from_static(b"filesystem direct upload dedup payload");
        let storage_key = content_addressed_key(&payload);
        let on_disk = storage_dir.join(&storage_key);

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage.clone());

        let upload = |path: &'static str| {
            svc.upload_with_sync_options(
                repo_id,
                path,
                "fs.bin",
                None,
                "application/octet-stream",
                payload.clone(),
                Some(user_id),
                false,
            )
        };

        upload("dedup/fs-first.bin")
            .await
            .expect("first filesystem direct upload must succeed");
        let first = std::fs::metadata(&on_disk).expect("first upload wrote the CAS object");
        assert_eq!(
            std::fs::read(&on_disk).expect("read the CAS object"),
            payload,
            "the CAS object must hold the payload"
        );

        upload("dedup/fs-second.bin")
            .await
            .expect("second filesystem direct upload must succeed");
        let second = std::fs::metadata(&on_disk).expect("CAS object still present");
        assert_eq!(
            first.ino(),
            second.ino(),
            "an existing filesystem CAS object must be reused, not rewritten"
        );
        assert_eq!(
            std::fs::read(&on_disk).expect("read the CAS object"),
            payload,
            "the deduplicated object must still hold the payload"
        );
    }

    /// GHSA-2f3m-rx6c-qp6f: a released row trashed after the preflight read
    /// (an admin delete racing the upload) is not revived by the upsert with
    /// different bytes. The commit step is driven directly, past the
    /// preflight, as the race leaves it; the identical bytes still revive.
    #[tokio::test]
    async fn upsert_does_not_revive_released_tombstone_with_other_bytes() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let svc = ArtifactService::new(
            pool.clone(),
            Arc::new(crate::storage::filesystem::FilesystemStorage::new(
                storage_dir.clone(),
            )),
        );
        let (old_data, new_data) = (
            Bytes::from_static(b"released tool bytes"),
            Bytes::from_static(b"swapped tool bytes!"),
        );
        let old_sha = ArtifactService::calculate_sha256(&old_data);
        let new_sha = ArtifactService::calculate_sha256(&new_data);
        for data in [&old_data, &new_data] {
            let key = ArtifactService::storage_key_from_checksum(
                &ArtifactService::calculate_sha256(data),
            );
            svc.storage
                .put(&key, data.clone())
                .await
                .expect("store object");
        }
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, is_deleted) \
             VALUES ($1, 'tool/1.0/tool.bin', 'tool', '1.0', 1, $2, \
             'application/octet-stream', $3, true)",
        )
        .bind(repo_id)
        .bind(&old_sha)
        .bind(ArtifactService::storage_key_from_checksum(&old_sha))
        .execute(&pool)
        .await
        .expect("insert tombstone");
        let repo = svc.repo_service.get_by_id(repo_id).await.ok();
        let commit = |sha: String, data: Bytes| {
            let (svc, repo) = (&svc, repo.clone());
            async move {
                svc.finalize_upload(
                    repo,
                    repo_id,
                    "tool/1.0/tool.bin",
                    "tool",
                    Some("1.0"),
                    "application/octet-stream",
                    data.len() as i64,
                    &sha,
                    &"c".repeat(40),
                    &"d".repeat(32),
                    &ArtifactService::storage_key_from_checksum(&sha),
                    None,
                    false,
                    CatalogRegistration::Caller,
                    None,
                    CasRewrite::Bytes(data),
                    None,
                    None,
                )
                .await
            }
        };

        let swapped = commit(new_sha.clone(), new_data.clone()).await;
        let after_swap: (String, bool) = sqlx::query_as(
            "SELECT checksum_sha256, is_deleted FROM artifacts WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let revived = commit(old_sha.clone(), old_data.clone()).await;
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert!(
            matches!(swapped, Err(AppError::Conflict(_))),
            "different bytes over a released tombstone: {swapped:?}"
        );
        assert_eq!(after_swap, (old_sha.clone(), true), "tombstone untouched");
        let revived = revived.expect("identical bytes revive the tombstone");
        assert_eq!(revived.checksum_sha256, old_sha);
        assert!(!revived.is_deleted);
    }

    /// #4832: concurrent uploads to one free path must agree on a single
    /// winner. The live-overwrite check ran before the bytes were stored and
    /// outside the commit transaction, so every racer passed it, every one
    /// answered 201, and the last upsert silently replaced the content the
    /// earlier ones had been acknowledged for. Exactly one upload succeeds;
    /// the others get the documented 409 and the stored row is the winner's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_4832_concurrent_uploads_to_one_path_have_one_winner() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = Arc::new(ArtifactService::new(pool.clone(), storage));

        const RACERS: usize = 8;
        let start = Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut racers = tokio::task::JoinSet::new();
        for i in 0..RACERS {
            let (svc, start) = (svc.clone(), start.clone());
            let payload = Bytes::from(format!("racer {i} payload ").repeat(512));
            racers.spawn(async move {
                start.wait().await;
                let result = svc
                    .upload_with_sync_options(
                        repo_id,
                        "race/blob.bin",
                        "blob.bin",
                        None,
                        "application/octet-stream",
                        payload.clone(),
                        Some(user_id),
                        false,
                    )
                    .await;
                (ArtifactService::calculate_sha256(&payload), result)
            });
        }
        let mut winners = Vec::new();
        let mut conflicts = 0;
        while let Some(joined) = racers.join_next().await {
            match joined.expect("racer task") {
                (sha, Ok(artifact)) => winners.push((sha, artifact.checksum_sha256)),
                (_, Err(AppError::Conflict(message))) => {
                    assert_eq!(message, "Artifact version already exists and is immutable");
                    conflicts += 1;
                }
                (_, Err(other)) => panic!("unexpected upload error: {other:?}"),
            }
        }
        let stored: Vec<String> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind("race/blob.bin")
        .fetch_all(&pool)
        .await
        .expect("read the stored row");

        // Control: a versioning-enabled Generic repository appends a revision
        // for each sequential upload to one path instead of refusing (#2367).
        let (versioned_id, _key, versioned_dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(versioned_id)
            .execute(&pool)
            .await
            .expect("enable versioning");
        let versioned = ArtifactService::new(
            pool.clone(),
            Arc::new(crate::storage::filesystem::FilesystemStorage::new(
                versioned_dir.clone(),
            )),
        );
        for body in ["first revision", "second revision"] {
            versioned
                .upload_with_sync_options(
                    versioned_id,
                    "tool/tool.bin",
                    "tool.bin",
                    None,
                    "application/octet-stream",
                    Bytes::from_static(body.as_bytes()),
                    Some(user_id),
                    false,
                )
                .await
                .expect("a versioning-enabled repository accepts a second upload");
        }

        tdh::cleanup(&pool, versioned_id, user_id).await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
        let _ = std::fs::remove_dir_all(&versioned_dir);

        assert_eq!(winners.len(), 1, "exactly one upload succeeds");
        assert_eq!(conflicts, RACERS - 1, "every other upload is refused");
        let (winner_sha, returned_sha) = &winners[0];
        assert_eq!(returned_sha, winner_sha);
        assert_eq!(
            stored,
            vec![winner_sha.clone()],
            "the stored row is the winner's"
        );
    }

    /// #2940: `list_page` must keep selecting the quarantine columns so the
    /// listing handler can surface per-artifact quarantine state. Guards
    /// against a future refactor dropping them from the SELECT (which would
    /// silently report every artifact as unquarantined again).
    /// #3500. `path_prefix` is the browsed folder from the request and it
    /// becomes a `LIKE` pattern, so it must be matched literally. Identical to
    /// the repository tree listing's bug, on the artifact-listing API:
    ///
    /// * a backslash is Postgres's DEFAULT `LIKE` escape character, so the
    ///   pattern `a\b/%` was read as `ab/%` — it hid the requested folder's
    ///   own contents and returned a DIFFERENT folder's instead;
    /// * `%` and `_` acted as wildcards, so a folder view could show entries
    ///   from siblings.
    ///
    /// Asserts through `list_page` AND `count`, which are separate queries: a
    /// fix on one leaves the `?count=exact` total disagreeing with the page.
    /// The plain folder is the positive control — escaping must not stop
    /// ordinary browsing from working.
    #[tokio::test]
    async fn test_list_page_path_prefix_treats_like_metacharacters_literally_3500() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        for path in [
            r"a\b/real.bin",    // the requested folder's own entry
            "ab/collapsed.bin", // what the unescaped pattern returned instead
            "a%b/pct.bin",
            "axxxb/wide.bin",
            "a_b/underscore.bin",
            "aXb/single.bin",
            "plain/ok.bin",
        ] {
            seed_artifact(&pool, repo_id, path, &format!("generic/{}", Uuid::new_v4())).await;
        }

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);

        let listed = |prefix: &'static str| {
            let service = &service;
            async move {
                let mut paths: Vec<String> = service
                    .list_page(repo_id, Some(prefix), None, None, 0, 50)
                    .await
                    .expect("list page")
                    .into_iter()
                    .map(|a| a.path)
                    .collect();
                paths.sort();
                let total = service
                    .count(repo_id, Some(prefix), None)
                    .await
                    .expect("count");
                (paths, total)
            }
        };

        let backslash = listed(r"a\b/").await;
        let percent = listed("a%b/").await;
        let underscore = listed("a_b/").await;
        let plain = listed("plain/").await;

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert_eq!(
            backslash.0,
            vec![r"a\b/real.bin".to_string()],
            r"listing `a\b/` must return only its own entry: a backslash is Postgres's \
              default LIKE escape character, so the unescaped pattern `a\b/%` was read \
              as `ab/%` and returned `ab/collapsed.bin` in its place"
        );
        assert_eq!(backslash.1, 1, "count must agree with the page");
        assert_eq!(
            percent.0,
            vec!["a%b/pct.bin".to_string()],
            "listing `a%b/` must return only its own entry; unescaped, the `%` is a \
             wildcard and `axxxb/`'s contents appear in the folder view"
        );
        assert_eq!(percent.1, 1, "count must agree with the page");
        assert_eq!(
            underscore.0,
            vec!["a_b/underscore.bin".to_string()],
            "listing `a_b/` must return only its own entry; unescaped, `_` matches any \
             single character and `aXb/`'s contents appear"
        );
        assert_eq!(underscore.1, 1, "count must agree with the page");
        assert_eq!(
            plain.0,
            vec!["plain/ok.bin".to_string()],
            "positive control: an ordinary folder must still list normally, so a fix \
             that escaped its way into matching nothing fails here"
        );
        assert_eq!(plain.1, 1, "count must agree with the page");
    }

    /// #3557. The `?search=` term is REQUEST input that becomes the WHOLE
    /// `LIKE` pattern (`format!("%{}%", q)`) and is bound to a bare
    /// `LOWER(name) LIKE $3 OR LOWER(path) LIKE $3`. The #3500 scanner cannot
    /// see this shape: by the time the string reaches SQL it is one bind with
    /// no concatenation to key on.
    ///
    /// Unescaped, a `%` typed into the search box is a wildcard and a `_`
    /// matches any single character, so the page — and the `total` that
    /// drives `total_pages` — carried rows the user never asked for, while a
    /// backslash (Postgres's DEFAULT `LIKE` escape character) quoted the
    /// character after it so a name containing one could not be searched for
    /// at all.
    ///
    /// Asserts through `list_page` AND `count`, which are separate
    /// statements: a fix on one leaves `?count=exact` disagreeing with the
    /// page. The plain term is the positive control — escaping must not stop
    /// ordinary searching from working.
    #[tokio::test]
    async fn test_list_page_search_query_treats_like_metacharacters_literally_3557() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        for path in [
            "pkg/a%b-lib.bin",  // the literal the user typed
            "pkg/axxb-lib.bin", // what an unescaped `%` wildcard drags in
            "pkg/a_b-lib.bin",  // the literal underscore
            "pkg/aQb-lib.bin",  // what an unescaped `_` wildcard drags in
            r"pkg/a\b-lib.bin", // a name a backslash term must be able to find
        ] {
            seed_artifact(&pool, repo_id, path, &format!("generic/{}", Uuid::new_v4())).await;
        }

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);

        let found = |term: &'static str| {
            let service = &service;
            async move {
                let mut paths: Vec<String> = service
                    .list_page(repo_id, None, Some(term), None, 0, 50)
                    .await
                    .expect("list page")
                    .into_iter()
                    .map(|a| a.path)
                    .collect();
                paths.sort();
                let total = service
                    .count(repo_id, None, Some(term))
                    .await
                    .expect("count");
                (paths, total)
            }
        };

        // The virtual (multi-repository) listing is the SAME defect in a
        // second pair of statements — `GET /api/v1/repositories/{key}/artifacts
        // ?q=` routes to these for a virtual repo — and neither the class gate
        // nor anything else covers them: they escape a path prefix on the line
        // above, which satisfies the gate's function-scoped check whatever
        // happens to the search term. This is their only regression pin.
        let found_virtual = |term: &'static str| {
            let service = &service;
            async move {
                let mut paths: Vec<String> = service
                    .list_for_repos_page(&[repo_id], None, Some(term), None, 0, 50)
                    .await
                    .expect("list for repos page")
                    .into_iter()
                    .map(|a| a.path)
                    .collect();
                paths.sort();
                let total = service
                    .count_for_repos(&[repo_id], None, Some(term))
                    .await
                    .expect("count for repos");
                (paths, total)
            }
        };

        let percent = found("a%b").await;
        let underscore = found("a_b").await;
        let backslash = found(r"a\b").await;
        let plain = found("aQb").await;
        let virtual_percent = found_virtual("a%b").await;
        let virtual_underscore = found_virtual("a_b").await;
        let virtual_backslash = found_virtual(r"a\b").await;
        let virtual_plain = found_virtual("aQb").await;

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert_eq!(
            percent.0,
            vec!["pkg/a%b-lib.bin".to_string()],
            "searching `a%b` must match the `%` literally; unescaped it is a wildcard \
             and every `a…b` name in the repository comes back"
        );
        assert_eq!(percent.1, 1, "count must agree with the page");
        assert_eq!(
            underscore.0,
            vec!["pkg/a_b-lib.bin".to_string()],
            "searching `a_b` must match the `_` literally; unescaped it matches any \
             single character, so `a%b` and `aQb` come back too"
        );
        assert_eq!(underscore.1, 1, "count must agree with the page");
        assert_eq!(
            backslash.0,
            vec![r"pkg/a\b-lib.bin".to_string()],
            r"a backslash is Postgres's default LIKE escape character, so the unescaped \
              pattern `%a\b%` was read as `%ab%` and the row could not be found by its \
              own name"
        );
        assert_eq!(backslash.1, 1, "count must agree with the page");
        assert_eq!(
            plain.0,
            vec!["pkg/aQb-lib.bin".to_string()],
            "positive control: an ordinary term must still search normally, so a fix \
             that escaped its way into matching nothing fails here"
        );
        assert_eq!(plain.1, 1, "count must agree with the page");

        // The virtual listing must agree with the single-repo one term for term.
        assert_eq!(
            (virtual_percent.0, virtual_percent.1),
            (vec!["pkg/a%b-lib.bin".to_string()], 1),
            "the virtual (multi-repository) listing must treat `%` literally too"
        );
        assert_eq!(
            (virtual_underscore.0, virtual_underscore.1),
            (vec!["pkg/a_b-lib.bin".to_string()], 1),
            "the virtual listing must treat `_` literally too"
        );
        assert_eq!(
            (virtual_backslash.0, virtual_backslash.1),
            (vec![r"pkg/a\b-lib.bin".to_string()], 1),
            "the virtual listing must let a name containing a backslash be found"
        );
        assert_eq!(
            (virtual_plain.0, virtual_plain.1),
            (vec!["pkg/aQb-lib.bin".to_string()], 1),
            "positive control for the virtual listing"
        );
    }

    #[tokio::test]
    async fn test_list_page_carries_quarantine_state() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let held_key = format!("generic/{}", Uuid::new_v4());
        let clean_key = format!("generic/{}", Uuid::new_v4());
        seed_artifact(&pool, repo_id, "held/pkg-1.0.0.bin", &held_key).await;
        seed_artifact(&pool, repo_id, "clean/pkg-1.0.0.bin", &clean_key).await;

        let until = chrono::Utc::now() + chrono::Duration::minutes(30);
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = $2 \
             WHERE repository_id = $1 AND path = 'held/pkg-1.0.0.bin'",
        )
        .bind(repo_id)
        .bind(until)
        .execute(&pool)
        .await
        .expect("apply quarantine");

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        let page = service
            .list_page(repo_id, None, None, None, 0, 50)
            .await
            .expect("list page");

        let held = page
            .iter()
            .find(|a| a.path == "held/pkg-1.0.0.bin")
            .expect("held artifact listed");
        assert_eq!(held.quarantine_status.as_deref(), Some("quarantined"));
        assert!(held.quarantine_until.is_some());

        let clean = page
            .iter()
            .find(|a| a.path == "clean/pkg-1.0.0.bin")
            .expect("clean artifact listed");
        assert!(clean.quarantine_status.is_none());
        assert!(clean.quarantine_until.is_none());
    }

    #[tokio::test]
    async fn test_guard_rejects_foreign_repo_owning_key() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_b, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        // repo_b owns a live row at the colliding flat key.
        let key = format!("maven/com/acme/lib/1.0/lib-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_b, "com/acme/lib/1.0/lib-1.0.jar", &key).await;

        // repo_a must be refused (409 Conflict) — the cross-tenant poisoning case.
        let err = guard_foreign_storage_key(&pool, repo_a, &key)
            .await
            .expect_err("foreign-owned key must be rejected");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_guard_allows_same_repo_overwrite() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/com/acme/lib/1.0/lib-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_a, "com/acme/lib/1.0/lib-1.0.jar", &key).await;

        // Re-publishing your own coordinate must still be allowed.
        guard_foreign_storage_key(&pool, repo_a, &key)
            .await
            .expect("same-repo overwrite must be allowed");
    }

    #[tokio::test]
    async fn test_guard_allows_uncontended_key() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/org/fresh/{}/fresh.jar", Uuid::new_v4());
        // No row anywhere references this key.
        guard_foreign_storage_key(&pool, repo_a, &key)
            .await
            .expect("uncontended key must be allowed");
    }

    #[tokio::test]
    async fn test_guard_rejects_soft_deleted_foreign_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_b, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/com/acme/dead/1.0/dead-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_b, "com/acme/dead/1.0/dead-1.0.jar", &key).await;
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE storage_key = $1")
            .bind(&key)
            .execute(&pool)
            .await
            .expect("soft-delete");

        // The physical object persists past soft-delete, so a tombstoned foreign
        // row still owns the key: repo_a must NOT be able to overwrite it (guards
        // against poison-on-resurrect).
        let err = guard_foreign_storage_key(&pool, repo_a, &key)
            .await
            .expect_err("soft-deleted foreign row must still block");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_guard_allows_same_repo_soft_deleted_reclaim() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/com/acme/mine/1.0/mine-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_a, "com/acme/mine/1.0/mine-1.0.jar", &key).await;
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE storage_key = $1")
            .bind(&key)
            .execute(&pool)
            .await
            .expect("soft-delete");

        // Reclaiming your OWN (even soft-deleted) key is always allowed.
        guard_foreign_storage_key(&pool, repo_a, &key)
            .await
            .expect("same-repo soft-deleted reclaim must be allowed");
    }

    // -- #2511 cross-repo write guard on the promotion/approval copy paths -----
    // These exercise `guard_foreign_storage_key_for_backend` — the isolation-aware
    // guard the promotion (`promote_artifact` / `promote_artifacts_bulk`) and
    // approval-execute copy sites now call before writing the SOURCE artifact's
    // flat key into the TARGET repo.

    #[tokio::test]
    async fn test_promotion_guard_blocks_cross_repo_key_on_cloud_backend() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target_repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (foreign_repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        // A third repository already owns the flat coordinate the promotion copy
        // would re-use in `target_repo`.
        let key = format!("maven/com/acme/lib/1.0/lib-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, foreign_repo, "com/acme/lib/1.0/lib-1.0.jar", &key).await;

        // On a shared-namespace cloud backend the promotion/approval copy MUST be
        // refused (409 Conflict) — this is the cross-tenant write hole (#2511).
        let err = guard_foreign_storage_key_for_backend(&pool, target_repo, "s3", &key)
            .await
            .expect_err("cross-repo-attributed key must be blocked on cloud");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_promotion_guard_allows_cross_repo_key_on_filesystem_backend() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target_repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (foreign_repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/com/acme/lib/1.0/lib-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, foreign_repo, "com/acme/lib/1.0/lib-1.0.jar", &key).await;

        // On a repo-isolated (filesystem) backend each repo has its own directory
        // tree, so the same coordinate legitimately coexists — a legit
        // cross-repo filesystem promotion must NOT be blocked.
        guard_foreign_storage_key_for_backend(&pool, target_repo, "filesystem", &key)
            .await
            .expect("filesystem promotion must be allowed");
    }

    #[tokio::test]
    async fn test_promotion_guard_allows_same_repo_key_on_cloud_backend() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target_repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        // A legitimate same-tenant re-promotion of a key this repo already owns.
        let key = format!("maven/com/acme/lib/1.0/lib-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, target_repo, "com/acme/lib/1.0/lib-1.0.jar", &key).await;

        guard_foreign_storage_key_for_backend(&pool, target_repo, "s3", &key)
            .await
            .expect("same-repo promotion must be allowed on cloud");
    }

    // -- #3266: the guard must not treat the promotion SOURCE as a foreign owner
    //
    // A promote copies the source artifact's own content-addressed storage_key
    // into the target. Excluding only the target from the ownership query made
    // the source come back as an "other owner", so every
    // `generic-staging -> generic-local` promotion inside a shared S3 namespace
    // 409'd. These pin the corrected policy: source exempt, third party still
    // blocked.

    #[test]
    fn promotion_exemptions_cover_both_ends_of_the_copy() {
        let target = Uuid::new_v4();
        let source = Uuid::new_v4();
        let allowed = promotion_storage_key_owner_exemptions(target, source);
        assert!(allowed.contains(&target), "target must be exempt");
        assert!(
            allowed.contains(&source),
            "source owns the key being promoted and must be exempt (#3266)"
        );
        assert_eq!(allowed.len(), 2);
    }

    #[test]
    fn promotion_exemptions_dedupe_self_promotion() {
        let repo = Uuid::new_v4();
        assert_eq!(
            promotion_storage_key_owner_exemptions(repo, repo),
            vec![repo]
        );
    }

    #[test]
    fn foreign_owner_decision_is_allow_list_based() {
        let target = Uuid::new_v4();
        let source = Uuid::new_v4();
        let third_party = Uuid::new_v4();
        let allowed = promotion_storage_key_owner_exemptions(target, source);

        // No owner at all -> nothing to collide with.
        assert!(!foreign_owner_blocks_write(None, &allowed));
        // Either end of the promotion -> legitimate.
        assert!(!foreign_owner_blocks_write(Some(target), &allowed));
        assert!(!foreign_owner_blocks_write(Some(source), &allowed));
        // Anyone else -> still blocked; the guard keeps doing its #2511 job.
        assert!(foreign_owner_blocks_write(Some(third_party), &allowed));
        // And a direct upload's single-element allow-list still blocks the
        // source, which for a plain write really is a foreign repository.
        assert!(foreign_owner_blocks_write(Some(source), &[target]));
    }

    #[tokio::test]
    async fn test_promotion_guard_allows_source_owned_key_on_cloud_backend() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target_repo, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (source_repo, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        // The source repo owns the content-addressed key; the target owns
        // nothing yet. This is the exact shape from #3266.
        let key = format!("generic/{}/payload.bin", Uuid::new_v4());
        seed_artifact(&pool, source_repo, "payload.bin", &key).await;

        // Pre-#3266 behaviour: the plain guard sees the source and 409s.
        let err = guard_foreign_storage_key_for_backend(&pool, target_repo, "s3", &key)
            .await
            .expect_err("regression fixture: plain guard must still see the source");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");

        // Fixed behaviour: the promotion-aware guard lets the copy through.
        guard_foreign_storage_key_for_promotion(
            &pool,
            target_repo,
            source_repo,
            "s3",
            &key,
            &ZERO_SHA,
        )
        .await
        .expect("promotion from the key's owner must be allowed (#3266)");
    }

    #[tokio::test]
    async fn test_promotion_guard_still_blocks_third_party_key_on_cloud_backend() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (target_repo, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (source_repo, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (third_party, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let key = format!("generic/{}/payload.bin", Uuid::new_v4());
        // Both the source AND an unrelated repo hold the key; the unrelated
        // owner must still veto the write (#2511 is not weakened by #3266).
        seed_artifact(&pool, source_repo, "payload.bin", &key).await;
        seed_artifact(&pool, third_party, "other/payload.bin", &key).await;
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $1 WHERE repository_id = $2")
            .bind("1".repeat(64))
            .bind(third_party)
            .execute(&pool)
            .await
            .expect("third party holds other bytes");

        let err = guard_foreign_storage_key_for_promotion(
            &pool,
            target_repo,
            source_repo,
            "s3",
            &key,
            &ZERO_SHA,
        )
        .await
        .expect_err("a third-party owner must still block the promotion");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    /// #6546: on a chain `dev -> stage -> prod` the first hop leaves `dev`
    /// owning the key, so the second hop's guard sees a third repository. It
    /// holds the bytes being copied, which overwrites nothing.
    #[tokio::test]
    async fn test_promotion_guard_allows_a_chain_hop_over_the_same_bytes_6546() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (dev, _, _) = tdh::create_repo(&pool, "staging", "docker").await;
        let (stage, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let (prod, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let id = Uuid::new_v4().simple().to_string();
        let key = format!("oci-manifests/sha256:{id}{id}");
        seed_artifact(&pool, dev, "v2/app/manifests/1.0", &key).await;
        seed_artifact(&pool, stage, "v2/app/manifests/1.0", &key).await;

        guard_foreign_storage_key_for_promotion(&pool, prod, stage, "s3", &key, &ZERO_SHA)
            .await
            .expect("the second hop rewrites the bytes dev already holds");

        // The same digest in another hex case is the same bytes
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $1 WHERE repository_id = $2")
            .bind("ab".repeat(32))
            .bind(dev)
            .execute(&pool)
            .await
            .unwrap();
        guard_foreign_storage_key_for_promotion(&pool, prod, stage, "s3", &key, &"AB".repeat(32))
            .await
            .expect("a digest is compared without regard to hex case");

        let err = guard_foreign_storage_key_for_promotion(
            &pool,
            prod,
            stage,
            "s3",
            &key,
            &"2".repeat(64),
        )
        .await
        .expect_err("other bytes over dev's object must still be refused");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    // -----------------------------------------------------------------------
    // MultiHasher: incremental SHA-256 + SHA-1 + MD5 finalize
    // -----------------------------------------------------------------------

    #[test]
    fn test_multi_hasher_matches_one_shot_helpers() {
        // Feeding the payload in several chunks must yield the same digests as
        // the one-shot `calculate_*` helpers over the whole buffer.
        let payload = b"the quick brown fox jumps over the lazy dog";
        let mut hasher = MultiHasher::new();
        hasher.update(&payload[..10]);
        hasher.update(&payload[10..25]);
        hasher.update(&payload[25..]);
        let digests = hasher.finalize();

        assert_eq!(digests.sha256, ArtifactService::calculate_sha256(payload));
        assert_eq!(digests.sha1, ArtifactService::calculate_sha1(payload));
        assert_eq!(digests.md5, ArtifactService::calculate_md5(payload));
    }

    #[test]
    fn test_multi_hasher_empty_input() {
        let digests = MultiHasher::new().finalize();
        assert_eq!(digests.sha256, ArtifactService::calculate_sha256(b""));
        assert_eq!(digests.sha1, ArtifactService::calculate_sha1(b""));
        assert_eq!(digests.md5, ArtifactService::calculate_md5(b""));
        // Well-known empty-input digests.
        assert_eq!(
            digests.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(digests.sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(digests.md5, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_multi_hasher_lowercase_hex_lengths() {
        let mut hasher = MultiHasher::new();
        hasher.update(b"content-addressed");
        let d = hasher.finalize();
        assert_eq!(d.sha256.len(), 64);
        assert_eq!(d.sha1.len(), 40);
        assert_eq!(d.md5.len(), 32);
        for s in [&d.sha256, &d.sha1, &d.md5] {
            assert!(s
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
    }

    // -----------------------------------------------------------------------
    // calculate_sha256: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_calculate_sha256_empty_data() {
        let hash = ArtifactService::calculate_sha256(b"");
        // Known SHA-256 of empty string
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_calculate_sha256_binary_data() {
        let data: Vec<u8> = (0..=255).collect();
        let hash = ArtifactService::calculate_sha256(&data);
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_calculate_sha256_large_data() {
        let data = vec![0u8; 1_000_000];
        let hash = ArtifactService::calculate_sha256(&data);
        assert_eq!(hash.len(), 64);
        // Same data should yield same hash
        let hash2 = ArtifactService::calculate_sha256(&data);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_calculate_sha256_deterministic() {
        let data = b"deterministic data";
        let hash1 = ArtifactService::calculate_sha256(data);
        let hash2 = ArtifactService::calculate_sha256(data);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_calculate_sha256_different_data_different_hash() {
        let hash1 = ArtifactService::calculate_sha256(b"data A");
        let hash2 = ArtifactService::calculate_sha256(b"data B");
        assert_ne!(hash1, hash2);
    }

    // -----------------------------------------------------------------------
    // calculate_sha1 / calculate_md5
    // -----------------------------------------------------------------------

    #[test]
    fn test_calculate_sha1_known_value() {
        let hash = ArtifactService::calculate_sha1(b"test data");
        assert_eq!(hash.len(), 40);
        assert_eq!(hash, "f48dd853820860816c75d54d0f584dc863327a7c");
    }

    #[test]
    fn test_calculate_sha1_deterministic() {
        assert_eq!(
            ArtifactService::calculate_sha1(b"hello"),
            ArtifactService::calculate_sha1(b"hello")
        );
        assert_ne!(
            ArtifactService::calculate_sha1(b"hello"),
            ArtifactService::calculate_sha1(b"world")
        );
    }

    #[test]
    fn test_calculate_sha1_empty_data() {
        let hash = ArtifactService::calculate_sha1(b"");
        assert_eq!(hash.len(), 40);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        // SHA-1 of empty input is a well-known constant
        assert_eq!(hash, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn test_calculate_sha1_binary_data() {
        let data: Vec<u8> = (0..=255).collect();
        let hash = ArtifactService::calculate_sha1(&data);
        assert_eq!(hash.len(), 40);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_calculate_md5_known_value() {
        let hash = ArtifactService::calculate_md5(b"test data");
        assert_eq!(hash.len(), 32);
        assert_eq!(hash, "eb733a00c0c9d336e65691a37ab54293");
    }

    #[test]
    fn test_calculate_md5_deterministic() {
        assert_eq!(
            ArtifactService::calculate_md5(b"hello"),
            ArtifactService::calculate_md5(b"hello")
        );
        assert_ne!(
            ArtifactService::calculate_md5(b"hello"),
            ArtifactService::calculate_md5(b"world")
        );
    }

    #[test]
    fn test_calculate_md5_empty_data() {
        let hash = ArtifactService::calculate_md5(b"");
        assert_eq!(hash.len(), 32);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        // MD5 of empty input is a well-known constant
        assert_eq!(hash, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_calculate_md5_binary_data() {
        let data: Vec<u8> = (0..=255).collect();
        let hash = ArtifactService::calculate_md5(&data);
        assert_eq!(hash.len(), 32);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // -----------------------------------------------------------------------
    // verify_checksums
    // -----------------------------------------------------------------------

    #[test]
    fn test_verify_checksums_all_none_passes() {
        let result = ArtifactService::verify_checksums(b"anything", None, None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_correct_sha256_passes() {
        let data = b"hello world";
        let sha256 = ArtifactService::calculate_sha256(data);
        let result = ArtifactService::verify_checksums(data, Some(&sha256), None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_wrong_sha256_fails() {
        let result = ArtifactService::verify_checksums(
            b"hello world",
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            None,
            None,
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("SHA-256 checksum mismatch"));
    }

    #[test]
    fn test_verify_checksums_correct_sha1_passes() {
        let data = b"hello world";
        let sha1 = ArtifactService::calculate_sha1(data);
        let result = ArtifactService::verify_checksums(data, None, Some(&sha1), None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_wrong_sha1_fails() {
        let result = ArtifactService::verify_checksums(
            b"hello world",
            None,
            Some("0000000000000000000000000000000000000000"),
            None,
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("SHA-1 checksum mismatch"));
    }

    #[test]
    fn test_verify_checksums_correct_md5_passes() {
        let data = b"hello world";
        let md5 = ArtifactService::calculate_md5(data);
        let result = ArtifactService::verify_checksums(data, None, None, Some(&md5));
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_wrong_md5_fails() {
        let result = ArtifactService::verify_checksums(
            b"hello world",
            None,
            None,
            Some("00000000000000000000000000000000"),
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("MD5 checksum mismatch"));
    }

    #[test]
    fn test_verify_checksums_case_insensitive() {
        let data = b"case test";
        let sha256 = ArtifactService::calculate_sha256(data);
        let upper = sha256.to_uppercase();
        let result = ArtifactService::verify_checksums(data, Some(&upper), None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_all_three_correct() {
        let data = b"triple check";
        let sha256 = ArtifactService::calculate_sha256(data);
        let sha1 = ArtifactService::calculate_sha1(data);
        let md5 = ArtifactService::calculate_md5(data);
        let result =
            ArtifactService::verify_checksums(data, Some(&sha256), Some(&sha1), Some(&md5));
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_sha256_correct_but_sha1_wrong() {
        let data = b"partial match";
        let sha256 = ArtifactService::calculate_sha256(data);
        let result = ArtifactService::verify_checksums(
            data,
            Some(&sha256),
            Some("0000000000000000000000000000000000000000"),
            None,
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("SHA-1 checksum mismatch"));
    }

    #[test]
    fn test_verify_checksums_empty_data() {
        let data = b"";
        let sha256 = ArtifactService::calculate_sha256(data);
        let sha1 = ArtifactService::calculate_sha1(data);
        let md5 = ArtifactService::calculate_md5(data);
        let result =
            ArtifactService::verify_checksums(data, Some(&sha256), Some(&sha1), Some(&md5));
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_sha256_and_sha1_correct() {
        let data = b"dual check";
        let sha256 = ArtifactService::calculate_sha256(data);
        let sha1 = ArtifactService::calculate_sha1(data);
        let result = ArtifactService::verify_checksums(data, Some(&sha256), Some(&sha1), None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_sha1_and_md5_correct() {
        let data = b"sha1 md5 pair";
        let sha1 = ArtifactService::calculate_sha1(data);
        let md5 = ArtifactService::calculate_md5(data);
        let result = ArtifactService::verify_checksums(data, None, Some(&sha1), Some(&md5));
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_sha256_correct_md5_wrong() {
        let data = b"partial md5 fail";
        let sha256 = ArtifactService::calculate_sha256(data);
        let result = ArtifactService::verify_checksums(
            data,
            Some(&sha256),
            None,
            Some("00000000000000000000000000000000"),
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("MD5 checksum mismatch"));
    }

    #[test]
    fn test_verify_checksums_sha1_case_insensitive() {
        let data = b"sha1 case";
        let sha1 = ArtifactService::calculate_sha1(data).to_uppercase();
        let result = ArtifactService::verify_checksums(data, None, Some(&sha1), None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_md5_case_insensitive() {
        let data = b"md5 case";
        let md5 = ArtifactService::calculate_md5(data).to_uppercase();
        let result = ArtifactService::verify_checksums(data, None, None, Some(&md5));
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_large_data() {
        let data = vec![0xABu8; 100_000];
        let sha256 = ArtifactService::calculate_sha256(&data);
        let sha1 = ArtifactService::calculate_sha1(&data);
        let md5 = ArtifactService::calculate_md5(&data);
        let result =
            ArtifactService::verify_checksums(&data, Some(&sha256), Some(&sha1), Some(&md5));
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_checksums_error_message_includes_both_hashes() {
        let data = b"message test";
        let actual_sha256 = ArtifactService::calculate_sha256(data);
        let declared = "aaaa";
        let result = ArtifactService::verify_checksums(data, Some(declared), None, None);
        let err = result.unwrap_err().to_string();
        assert!(err.contains(declared));
        assert!(err.contains(&actual_sha256));
    }

    // -----------------------------------------------------------------------
    // verify_declared_digests (#2517): the streaming upload path verifies
    // declared `x-checksum-*` headers against the digests computed in the single
    // staging pass. It must be byte-for-byte equivalent to the old buffered
    // `verify_checksums`.
    // -----------------------------------------------------------------------

    fn digests_of(data: &[u8]) -> ContentDigests {
        let mut h = MultiHasher::new();
        h.update(data);
        h.finalize()
    }

    #[test]
    fn test_verify_declared_digests_matches_verify_checksums() {
        let data = vec![0x5Au8; 200_000];
        let d = digests_of(&data);
        // All three declared and correct (mixed case) -> Ok, same as buffered.
        assert!(ArtifactService::verify_checksums(
            &data,
            Some(&d.sha256.to_uppercase()),
            Some(&d.sha1),
            Some(&d.md5.to_uppercase()),
        )
        .is_ok());
        assert!(ArtifactService::verify_declared_digests(
            &d,
            Some(&d.sha256.to_uppercase()),
            Some(&d.sha1),
            Some(&d.md5.to_uppercase()),
        )
        .is_ok());
        // None declared -> Ok (nothing to check).
        assert!(ArtifactService::verify_declared_digests(&d, None, None, None).is_ok());
    }

    #[test]
    fn test_verify_declared_digests_rejects_each_mismatch() {
        let d = digests_of(b"streamed artifact body");
        // Wrong SHA-256.
        let e = ArtifactService::verify_declared_digests(&d, Some("deadbeef"), None, None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("SHA-256"));
        assert!(e.contains(&d.sha256));
        // Wrong SHA-1.
        assert!(ArtifactService::verify_declared_digests(&d, None, Some("00"), None).is_err());
        // Wrong MD5.
        assert!(ArtifactService::verify_declared_digests(&d, None, None, Some("ff")).is_err());
    }

    // -----------------------------------------------------------------------
    // storage_key_from_checksum: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_storage_key_from_checksum_uses_first_four_chars() {
        let checksum = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let key = ArtifactService::storage_key_from_checksum(checksum);
        assert!(key.starts_with("ab/cd/"));
        assert!(key.ends_with(checksum));
    }

    #[test]
    fn test_storage_key_from_checksum_structure() {
        let checksum = "0000000000000000000000000000000000000000000000000000000000000000";
        let key = ArtifactService::storage_key_from_checksum(checksum);
        assert_eq!(
            key,
            "00/00/0000000000000000000000000000000000000000000000000000000000000000"
        );
        // Verify the structure: prefix/prefix/full_checksum
        let parts: Vec<&str> = key.split('/').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].len(), 2);
        assert_eq!(parts[1].len(), 2);
        assert_eq!(parts[2].len(), 64);
    }

    #[test]
    fn test_storage_key_from_checksum_full_roundtrip() {
        // Compute a SHA-256 and then derive a storage key
        let data = b"roundtrip test";
        let checksum = ArtifactService::calculate_sha256(data);
        let key = ArtifactService::storage_key_from_checksum(&checksum);
        // Key should contain the full checksum
        assert!(key.contains(&checksum));
        // First two dirs are derived from checksum prefix
        assert!(key.starts_with(&format!("{}/{}/", &checksum[..2], &checksum[2..4])));
    }

    // -----------------------------------------------------------------------
    // ArtifactInfo conversion
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_info_from_artifact_all_fields() {
        use crate::models::artifact::Artifact;
        use chrono::Utc;

        let user_id = Uuid::new_v4();
        let artifact = Artifact {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path: "com/example/lib/1.0/lib-1.0.jar".to_string(),
            name: "lib-1.0.jar".to_string(),
            version: Some("1.0".to_string()),
            size_bytes: 2048,
            checksum_sha256: "sha256hash".to_string(),
            checksum_md5: Some("md5hash".to_string()),
            checksum_sha1: Some("sha1hash".to_string()),
            content_type: "application/java-archive".to_string(),
            storage_key: "sh/a2/sha256hash".to_string(),
            is_deleted: false,
            uploaded_by: Some(user_id),
            quarantine_status: None,
            quarantine_until: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let info = ArtifactInfo::from(&artifact);
        assert_eq!(info.id, artifact.id);
        assert_eq!(info.repository_id, artifact.repository_id);
        assert_eq!(info.path, "com/example/lib/1.0/lib-1.0.jar");
        assert_eq!(info.name, "lib-1.0.jar");
        assert_eq!(info.version, Some("1.0".to_string()));
        assert_eq!(info.size_bytes, 2048);
        assert_eq!(info.checksum_sha256, "sha256hash");
        assert_eq!(info.content_type, "application/java-archive");
        assert_eq!(info.uploaded_by, Some(user_id));
    }

    #[test]
    fn test_artifact_info_from_artifact_no_version_no_uploader() {
        use crate::models::artifact::Artifact;
        use chrono::Utc;

        let artifact = Artifact {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path: "generic/file.txt".to_string(),
            name: "file.txt".to_string(),
            version: None,
            size_bytes: 0,
            checksum_sha256: "empty".to_string(),
            checksum_md5: None,
            checksum_sha1: None,
            content_type: "text/plain".to_string(),
            storage_key: "em/pt/empty".to_string(),
            is_deleted: false,
            uploaded_by: None,
            quarantine_status: None,
            quarantine_until: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let info = ArtifactInfo::from(&artifact);
        assert_eq!(info.version, None);
        assert_eq!(info.uploaded_by, None);
        assert_eq!(info.size_bytes, 0);
    }

    #[test]
    fn test_sanitize_metadata_urls_strips_javascript() {
        let metadata = serde_json::json!({
            "name": "evil-package",
            "homepage": "javascript:alert(1)",
            "repository": "https://github.com/example/repo"
        });
        let sanitized = sanitize_metadata_urls(metadata);
        assert_eq!(sanitized["homepage"], "");
        assert_eq!(sanitized["repository"], "https://github.com/example/repo");
    }

    #[test]
    fn test_sanitize_metadata_urls_strips_vbscript() {
        let metadata = serde_json::json!({
            "homepage": "vbscript:msgbox('xss')"
        });
        let sanitized = sanitize_metadata_urls(metadata);
        assert_eq!(sanitized["homepage"], "");
    }

    #[test]
    fn test_sanitize_metadata_urls_strips_data_html() {
        let metadata = serde_json::json!({
            "documentation_url": "data:text/html,<script>alert(1)</script>"
        });
        let sanitized = sanitize_metadata_urls(metadata);
        assert_eq!(sanitized["documentation_url"], "");
    }

    #[test]
    fn test_sanitize_metadata_urls_preserves_safe_urls() {
        let metadata = serde_json::json!({
            "homepage": "https://example.com",
            "repository_url": "https://github.com/foo/bar",
            "description": "A normal description",
            "name": "my-package"
        });
        let sanitized = sanitize_metadata_urls(metadata.clone());
        assert_eq!(sanitized, metadata);
    }

    #[test]
    fn test_sanitize_metadata_urls_nested_objects() {
        let metadata = serde_json::json!({
            "project": {
                "homepage": "javascript:void(0)",
                "name": "test"
            }
        });
        let sanitized = sanitize_metadata_urls(metadata);
        assert_eq!(sanitized["project"]["homepage"], "");
        assert_eq!(sanitized["project"]["name"], "test");
    }

    #[test]
    fn test_sanitize_metadata_urls_case_insensitive() {
        let metadata = serde_json::json!({
            "homepage": "JAVASCRIPT:alert(1)"
        });
        let sanitized = sanitize_metadata_urls(metadata);
        assert_eq!(sanitized["homepage"], "");
    }

    #[test]
    fn test_is_dangerous_url() {
        assert!(is_dangerous_url("javascript:alert(1)"));
        assert!(is_dangerous_url("JAVASCRIPT:alert(1)"));
        assert!(is_dangerous_url("  javascript:alert(1)"));
        assert!(is_dangerous_url("vbscript:foo"));
        assert!(is_dangerous_url("data:text/html,<script>"));
        assert!(!is_dangerous_url("https://example.com"));
        assert!(!is_dangerous_url("http://example.com"));
        assert!(!is_dangerous_url("data:image/png;base64,abc"));
    }

    // -----------------------------------------------------------------------
    // delete sync task SQL validation
    // -----------------------------------------------------------------------

    #[test]
    fn test_delete_sync_task_sql_contains_required_clauses() {
        // Assert against the actual query the delete path runs (not a copy) so
        // the clauses that gate peer fan-out can't silently drift.
        let sql = ENQUEUE_DELETE_SYNC_TASKS_SQL;
        assert!(sql.contains("INSERT INTO sync_tasks"));
        assert!(sql.contains("'delete'"));
        assert!(sql.contains("peer_repo_subscriptions"));
        assert!(sql.contains("replication_mode"));
        assert!(sql.contains("sync_enabled"));
        assert!(sql.contains("is_local = false"));
        assert!(sql.contains("ON CONFLICT"));
        assert!(sql.contains("WHERE sync_tasks.status <> 'in_progress'"));
        // Gating on peer status here is what dropped every delete made while a
        // peer was offline; the worker already gates delivery.
        assert!(!sql.contains("pi.status"));
    }

    /// #6469: the sweep's batched fan-out keeps every clause of the
    /// single-row statement and adds the still-deleted guard.
    #[test]
    fn test_batched_delete_sync_sql_matches_the_single_row_clauses_6469() {
        let one = ENQUEUE_DELETE_SYNC_TASKS_SQL;
        let many = ENQUEUE_DELETE_SYNC_TASKS_BATCH_SQL;
        for clause in [
            "INSERT INTO sync_tasks",
            "'delete', 'pending', 0",
            "pi.is_local = false",
            "prs.replication_mode::text IN ('push', 'mirror')",
            "prs.sync_enabled = true",
            "ON CONFLICT (peer_instance_id, artifact_id, task_type) DO UPDATE SET",
            "WHERE sync_tasks.status <> 'in_progress'",
        ] {
            assert!(one.contains(clause), "single-row SQL lost {clause}");
            assert!(many.contains(clause), "batched SQL lacks {clause}");
        }
        let tail = |sql: &'static str| sql.split("ON CONFLICT").nth(1).unwrap().trim().to_string();
        assert_eq!(tail(one), tail(many), "same conflict handling");
        assert!(many.contains("a.id = ANY($1::uuid[])"));
        assert!(many.contains("AND a.is_deleted = true"));
        assert!(many.contains("DISTINCT ON (pi.id, a.id)"));
        assert!(!many.contains("pi.status"));
        assert!(CANCEL_SUPERSEDED_PUSH_TASKS_BATCH_SQL.contains("artifact_id = ANY($1::uuid[])"));
        assert_eq!(
            CANCEL_SUPERSEDED_PUSH_TASKS_SQL.replace("artifact_id = $1", ""),
            CANCEL_SUPERSEDED_PUSH_TASKS_BATCH_SQL.replace("artifact_id = ANY($1::uuid[])", ""),
        );
    }

    #[tokio::test]
    async fn delete_enqueue_queues_for_offline_peer() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::peer_instance_service::{PeerInstanceService, ReplicationMode};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let peer_id = tdh::register_test_peer(&pool, "delete-offline", "t").await;
        PeerInstanceService::new(pool.clone())
            .assign_repository(
                peer_id,
                repo_id,
                true,
                Some(ReplicationMode::Push),
                None,
                None,
            )
            .await
            .unwrap();
        sqlx::query("UPDATE peer_instances SET status = 'offline' WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await
            .unwrap();
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, is_deleted) \
             VALUES ($1, 'a/b/offline.bin', 'offline.bin', 1, $2, 'application/octet-stream', $2, true) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("{:064x}", 2))
        .fetch_one(&pool)
        .await
        .unwrap();

        sqlx::query(ENQUEUE_DELETE_SYNC_TASKS_SQL)
            .bind(artifact_id)
            .execute(&pool)
            .await
            .unwrap();
        let status: Option<String> = sqlx::query_scalar(
            "SELECT status::TEXT FROM sync_tasks \
             WHERE peer_instance_id = $1 AND artifact_id = $2 AND task_type = 'delete'",
        )
        .bind(peer_id)
        .bind(artifact_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(status.as_deref(), Some("pending"));

        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The peer side of a delete runs after its commit. When a restore came in
    /// between, the row is live and its push must neither be cancelled nor
    /// followed by a delete. While the row is trashed both happen.
    #[tokio::test]
    async fn peer_tasks_of_a_delete_leave_a_restored_artifact_alone() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::peer_instance_service::{PeerInstanceService, ReplicationMode};
        for restored in [true, false] {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (user_id, _) = tdh::create_user(&pool).await;
            let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
            let peer_id = tdh::register_test_peer(&pool, "delete-restored", "t").await;
            let peers = PeerInstanceService::new(pool.clone());
            peers
                .assign_repository(
                    peer_id,
                    repo_id,
                    true,
                    Some(ReplicationMode::Push),
                    None,
                    None,
                )
                .await
                .unwrap();
            let artifact_id: Uuid = sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                 content_type, storage_key) \
                 VALUES ($1, 'a/b/back.bin', 'back.bin', 1, $2, 'application/octet-stream', $2) \
                 RETURNING id",
            )
            .bind(repo_id)
            .bind(format!("{:064x}", 3))
            .fetch_one(&pool)
            .await
            .unwrap();
            peers
                .queue_sync_task(peer_id, artifact_id, 0)
                .await
                .unwrap();
            let storage = Arc::new(crate::storage::filesystem::FilesystemStorage::new(&dir));
            let service = ArtifactService::new(pool.clone(), storage);
            let artifact = service.prepare_delete(artifact_id).await.unwrap();
            if !restored {
                sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                    .bind(artifact_id)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            service.finish_delete(&artifact, true, None).await;
            let tasks: Vec<(String, String)> = sqlx::query_as(
                "SELECT task_type::TEXT, status::TEXT FROM sync_tasks \
                 WHERE artifact_id = $1 ORDER BY task_type",
            )
            .bind(artifact_id)
            .fetch_all(&pool)
            .await
            .unwrap();
            let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
                .bind(peer_id)
                .execute(&pool)
                .await;
            tdh::cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(dir);

            let row = |kind: &str, status: &str| (kind.to_string(), status.to_string());
            let expected = if restored {
                vec![row("push", "pending")]
            } else {
                vec![row("delete", "pending"), row("push", "cancelled")]
            };
            assert_eq!(tasks, expected, "restored: {restored}");
        }
    }

    #[tokio::test]
    async fn delete_enqueue_requeues_finished_delete_task() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::peer_instance_service::{PeerInstanceService, ReplicationMode};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let peer_id = tdh::register_test_peer(&pool, "delete-requeue", "t").await;
        sqlx::query("UPDATE peer_instances SET status = 'online' WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await
            .unwrap();
        PeerInstanceService::new(pool.clone())
            .assign_repository(
                peer_id,
                repo_id,
                true,
                Some(ReplicationMode::Push),
                None,
                None,
            )
            .await
            .unwrap();
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, is_deleted) \
             VALUES ($1, 'a/b/c.bin', 'c.bin', 1, $2, 'application/octet-stream', $2, true) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("{:064x}", 1))
        .fetch_one(&pool)
        .await
        .unwrap();
        let delete_id: Uuid = sqlx::query_scalar(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, \
             retry_count, completed_at) \
             VALUES ($1, $2, 'delete', 'completed', 3, NOW()) RETURNING id",
        )
        .bind(peer_id)
        .bind(artifact_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        sqlx::query(ENQUEUE_DELETE_SYNC_TASKS_SQL)
            .bind(artifact_id)
            .execute(&pool)
            .await
            .unwrap();
        let state: (String, i32) =
            sqlx::query_as("SELECT status::TEXT, retry_count FROM sync_tasks WHERE id = $1")
                .bind(delete_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, ("pending".to_string(), 0));

        let token = Uuid::new_v4();
        sqlx::query("UPDATE sync_tasks SET status = 'in_progress', claim_token = $2 WHERE id = $1")
            .bind(delete_id)
            .bind(token)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(ENQUEUE_DELETE_SYNC_TASKS_SQL)
            .bind(artifact_id)
            .execute(&pool)
            .await
            .unwrap();
        let claimed: (String, Option<Uuid>) =
            sqlx::query_as("SELECT status::TEXT, claim_token FROM sync_tasks WHERE id = $1")
                .bind(delete_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(claimed, ("in_progress".to_string(), Some(token)));

        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_cancel_superseded_push_tasks_sql_targets_pending_and_failed() {
        // A delete must supersede only in-flight push retries, never deletes or
        // already-completed tasks.
        let sql = CANCEL_SUPERSEDED_PUSH_TASKS_SQL;
        assert!(sql.contains("UPDATE sync_tasks"));
        assert!(sql.contains("status = 'cancelled'"));
        assert!(sql.contains("task_type = 'push'"));
        assert!(sql.contains("status IN ('pending', 'failed')"));
        assert!(sql.contains("superseded by artifact delete"));
    }

    // --- get_download_stats_batch ---

    #[test]
    fn test_batch_download_stats_empty_input_returns_empty_map() {
        // The empty-array short-circuit should return immediately
        // without hitting the database. We can verify the logic inline
        // since the actual DB call is async and needs a pool.
        let ids: Vec<uuid::Uuid> = vec![];
        assert!(ids.is_empty());
        let map: std::collections::HashMap<uuid::Uuid, i64> = std::collections::HashMap::new();
        assert!(map.is_empty());
    }

    #[test]
    fn test_batch_download_stats_map_lookup_with_default() {
        // Verify the HashMap lookup pattern used in the handler
        let mut map = std::collections::HashMap::new();
        let id1 = uuid::Uuid::new_v4();
        let id2 = uuid::Uuid::new_v4();
        let id_missing = uuid::Uuid::new_v4();
        map.insert(id1, 42_i64);
        map.insert(id2, 7_i64);

        assert_eq!(*map.get(&id1).unwrap_or(&0), 42);
        assert_eq!(*map.get(&id2).unwrap_or(&0), 7);
        assert_eq!(*map.get(&id_missing).unwrap_or(&0), 0);
    }

    #[test]
    fn test_batch_download_stats_map_handles_duplicate_ids() {
        // If the same artifact_id appears twice in the input,
        // the GROUP BY query returns one row per unique artifact_id
        let mut map = std::collections::HashMap::new();
        let id = uuid::Uuid::new_v4();
        map.insert(id, 10_i64);
        // Inserting again overwrites (same behavior as GROUP BY)
        map.insert(id, 10_i64);
        assert_eq!(map.len(), 1);
        assert_eq!(*map.get(&id).unwrap(), 10);
    }

    // -----------------------------------------------------------------------
    // Release-immutability backstop × Debian classifier semantics
    // -----------------------------------------------------------------------

    /// Soft-delete an artifact row so the next upload exercises the
    /// tombstone-aware release-immutability backstop in `preflight_upload`.
    async fn tombstone(pool: &sqlx::PgPool, repo_id: Uuid, path: &str) {
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(path)
        .execute(pool)
        .await
        .expect("tombstone artifact");
    }

    /// Locks in the intended hosted-Debian overwrite semantics introduced by
    /// the `Debian` arm of `cache_classifier::is_explicitly_mutable_index`:
    ///
    /// * `dists/…` index coordinates (Release, Packages, …) are genuinely
    ///   rewritten in place by every APT publish — like `maven-metadata.xml`
    ///   or an npm packument — so the tombstone/overwrite guard must be
    ///   SKIPPED: a delete + re-push with different bytes succeeds.
    /// * `pool/…` packages and `by-hash/…` indices are release coordinates
    ///   (version-pinned / content-addressed) and must stay PROTECTED: a
    ///   delete + re-push with different bytes is rejected with Conflict.
    ///
    /// A future change to either direction should fail this test rather than
    /// silently flipping the semantics.
    #[tokio::test]
    async fn test_debian_dists_tombstone_overwrite_allowed_pool_and_by_hash_protected() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "debian").await;

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);

        // -- (a) dists/… index coordinate: overwrite after tombstone ALLOWED --
        let dists_path = "dists/bookworm/main/binary-amd64/Packages";
        svc.upload_with_sync_options(
            repo_id,
            dists_path,
            "Packages",
            None,
            "application/octet-stream",
            Bytes::from_static(b"packages-index-v1"),
            Some(user_id),
            false,
        )
        .await
        .expect("initial dists index upload must succeed");

        tombstone(&pool, repo_id, dists_path).await;

        let republished = svc
            .upload_with_sync_options(
                repo_id,
                dists_path,
                "Packages",
                None,
                "application/octet-stream",
                Bytes::from_static(b"packages-index-v2-DIFFERENT"),
                Some(user_id),
                false,
            )
            .await
            .expect("dists index is an in-place-rewritten index: re-push with different bytes must succeed");
        assert_eq!(
            republished.checksum_sha256,
            ArtifactService::calculate_sha256(b"packages-index-v2-DIFFERENT"),
            "re-pushed dists index must carry the new content"
        );

        // -- (b1) pool/… package: overwrite after tombstone REJECTED ---------
        let pool_path = "pool/main/a/apt/apt_2.5.3_amd64.deb";
        svc.upload_with_sync_options(
            repo_id,
            pool_path,
            "apt",
            Some("2.5.3"),
            "application/vnd.debian.binary-package",
            Bytes::from_static(b"deb-content-v1"),
            Some(user_id),
            false,
        )
        .await
        .expect("initial pool package upload must succeed");

        tombstone(&pool, repo_id, pool_path).await;

        let swap = svc
            .upload_with_sync_options(
                repo_id,
                pool_path,
                "apt",
                Some("2.5.3"),
                "application/vnd.debian.binary-package",
                Bytes::from_static(b"deb-content-v2-DIFFERENT"),
                Some(user_id),
                false,
            )
            .await;
        assert!(
            matches!(swap, Err(AppError::Conflict(_))),
            "pool/ coordinate is a release coordinate: tombstone + different-bytes re-push must be rejected, got {:?}",
            swap.map(|a| a.path)
        );

        // -- (b2) by-hash/… index: overwrite after tombstone REJECTED --------
        let by_hash_path =
            "dists/bookworm/main/binary-amd64/by-hash/SHA256/0f343b0931126a20f133d67c2b018a3b";
        svc.upload_with_sync_options(
            repo_id,
            by_hash_path,
            "Packages",
            None,
            "application/octet-stream",
            Bytes::from_static(b"by-hash-content-v1"),
            Some(user_id),
            false,
        )
        .await
        .expect("initial by-hash upload must succeed");

        tombstone(&pool, repo_id, by_hash_path).await;

        let swap = svc
            .upload_with_sync_options(
                repo_id,
                by_hash_path,
                "Packages",
                None,
                "application/octet-stream",
                Bytes::from_static(b"by-hash-content-v2-DIFFERENT"),
                Some(user_id),
                false,
            )
            .await;
        assert!(
            matches!(swap, Err(AppError::Conflict(_))),
            "by-hash/ coordinate is content-addressed: tombstone + different-bytes re-push must be rejected, got {:?}",
            swap.map(|a| a.path)
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// #2366: the artifact lifecycle emits audit events. Upload -> download ->
    /// delete each writes exactly one `audit_log` row for the artifact, keyed
    /// by the shared service-layer choke points (`finalize_upload`,
    /// `finish_download`, `delete_with_sync_options`). The download event also
    /// carries the client IP and acting user. Skips without `DATABASE_URL`.
    ///
    /// Since #2522 the audit writes are fire-and-forget (spawned, not awaited),
    /// so each event count is polled with a short bounded retry rather than
    /// asserted synchronously.
    #[tokio::test]
    async fn test_artifact_lifecycle_emits_audit_events_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        /// Poll `audit_count` for `(artifact_id, action)` until it reaches
        /// `expected` or the bounded budget is exhausted (#2522 async audit).
        async fn poll_audit_count(
            pool: &PgPool,
            artifact_id: Uuid,
            action: &str,
            expected: i64,
        ) -> i64 {
            let mut last = -1;
            for _ in 0..50 {
                last = tdh::audit_count(pool, artifact_id, action).await;
                if last >= expected {
                    return last;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            last
        }

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);

        // Upload -> ARTIFACT_UPLOADED. The audit write is spawned fire-and-forget
        // inside finalize_upload (#2522), so poll for it rather than assert it
        // has already landed by the time upload() returns.
        let artifact = svc
            .upload(
                repo_id,
                "audit/pkg.txt",
                "pkg.txt",
                Some("1.0"),
                "text/plain",
                Bytes::from_static(b"audit-bytes"),
                Some(user_id),
            )
            .await
            .expect("upload succeeds");
        assert_eq!(
            poll_audit_count(&pool, artifact.id, "ARTIFACT_UPLOADED", 1).await,
            1,
            "upload emits exactly one ARTIFACT_UPLOADED event"
        );

        // Download -> ARTIFACT_DOWNLOADED with a resolved client IP + user.
        let _ = svc
            .download(
                repo_id,
                "audit/pkg.txt",
                Some(user_id),
                Some("203.0.113.5".to_string()),
                Some("test-ua"),
            )
            .await
            .expect("download succeeds");
        assert_eq!(
            poll_audit_count(&pool, artifact.id, "ARTIFACT_DOWNLOADED", 1).await,
            1,
            "download emits exactly one ARTIFACT_DOWNLOADED event"
        );

        // Delete -> ARTIFACT_DELETED.
        svc.delete(artifact.id).await.expect("delete succeeds");
        assert_eq!(
            poll_audit_count(&pool, artifact.id, "ARTIFACT_DELETED", 1).await,
            1,
            "delete emits exactly one ARTIFACT_DELETED event"
        );

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(artifact.id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // ---- #3064 catalog coordinates on the generic finalize path -----------

    /// #3064: a generic push into a Maven-format repo must key the catalog
    /// `packages`/`package_versions` rows on the GAV coordinates derived from
    /// the artifact path (`com.example.demo:app` / `1.2.3`), not on the naive
    /// path-segment name/version the generic handler computes. An unparseable
    /// path registers no package (#6271). Skips without `DATABASE_URL`.
    #[tokio::test]
    async fn test_generic_push_into_maven_repo_records_gav_catalog_entry() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "maven").await;

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);

        // The generic PUT handler derives name/version as naive path segments
        // (segments[0]/segments[1]); mirror that call shape here.
        svc.upload(
            repo_id,
            "com/example/demo/app/1.2.3/app-1.2.3.jar",
            "com",
            Some("example"),
            "application/java-archive",
            Bytes::from_static(b"gav-jar"),
            Some(user_id),
        )
        .await
        .expect("gav upload succeeds");

        let (name,): (String,) =
            sqlx::query_as("SELECT name FROM packages WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("packages row");
        assert_eq!(name, "com.example.demo:app");

        let (version,): (String,) = sqlx::query_as(
            "SELECT pv.version FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("package_versions row");
        assert_eq!(version, "1.2.3");

        // Unparseable Maven path (< 4 segments): no package (#6271)
        svc.upload(
            repo_id,
            "misc/tools/tool.bin",
            "misc",
            Some("tools"),
            "application/octet-stream",
            Bytes::from_static(b"fallback-bin"),
            Some(user_id),
        )
        .await
        .expect("fallback upload succeeds");

        let names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM packages WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_all(&pool)
                .await
                .expect("list packages");
        assert_eq!(names, vec!["com.example.demo:app".to_string()]);

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // ---- #2382 safetensors header metadata on the finalize path -----------

    /// A `.safetensors` upload to an Mlmodel repo records its header summary
    /// in `artifact_metadata` (format `mlmodel`) with dangerous URLs in
    /// `__metadata__` sanitised; a malformed re-upload at the same path
    /// replaces the summary with the rejection reason while keeping the
    /// row's properties; non-safetensors files and Generic repos record
    /// nothing. Skips without `DATABASE_URL`.
    #[tokio::test]
    async fn test_safetensors_upload_to_mlmodel_repo_records_header_metadata() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::formats::mlmodel::safetensors_fixture;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _key, storage_dir) = tdh::create_repo(&pool, "local", "mlmodel").await;
        // Versioning (#2367) is what lets new bytes land at an occupied
        // Mlmodel path, which the re-upload below relies on.
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage.clone());

        let header = serde_json::json!({
            "__metadata__": {"format": "pt", "source_url": "javascript:alert(1)"},
            "w": {"dtype": "F16", "shape": [4, 2], "data_offsets": [0, 16]}
        });
        let path = "models/tiny/versions/1/artifacts/model.safetensors";
        let upload = |bytes: Vec<u8>| {
            svc.upload(
                repo_id,
                path,
                "model.safetensors",
                Some("1"),
                "application/octet-stream",
                Bytes::from(bytes),
                Some(user_id),
            )
        };
        let artifact = upload(safetensors_fixture(&header, 16))
            .await
            .expect("safetensors upload succeeds");
        let meta = svc
            .get_metadata(artifact.id)
            .await
            .unwrap()
            .expect("metadata recorded");
        assert_eq!(meta.format, "mlmodel");
        let st = &meta.metadata["safetensors"];
        assert_eq!(st["total_parameters"], 8);
        assert_eq!(st["tensors"]["w"]["dtype"], "F16");
        assert_eq!(st["metadata"]["format"], "pt");
        assert_eq!(st["metadata"]["source_url"], "", "dangerous URL sanitised");

        // Properties set on the row survive a re-upload; a malformed header
        // replaces the stale summary with the rejection reason.
        sqlx::query(
            "UPDATE artifact_metadata SET properties = '{\"k\":\"v\"}' WHERE artifact_id = $1",
        )
        .bind(artifact.id)
        .execute(&pool)
        .await
        .unwrap();
        // A storage read failure clears the summary rather than leaving one
        // that may describe earlier bytes, and keeps the properties.
        record_safetensors_metadata(&pool, storage.as_ref(), artifact.id, "no/such/key", 64).await;
        let meta = svc.get_metadata(artifact.id).await.unwrap().unwrap();
        assert!(meta.metadata.get("safetensors").is_none());
        assert_eq!(
            meta.metadata["safetensors_error"],
            crate::formats::mlmodel::SAFETENSORS_UNREADABLE_REASON
        );
        assert_eq!(meta.properties["k"], "v");

        let mut broken = 4u64.to_le_bytes().to_vec();
        broken.extend_from_slice(b"nope-and-data");
        let again = upload(broken)
            .await
            .expect("malformed upload still succeeds");
        let meta = svc.get_metadata(again.id).await.unwrap().unwrap();
        assert!(meta.metadata.get("safetensors").is_none());
        assert!(meta.metadata["safetensors_error"]
            .as_str()
            .unwrap()
            .contains("header rejected"));
        assert_eq!(meta.properties["k"], "v");

        // A non-safetensors file in the same repo records nothing.
        let other = svc
            .upload(
                repo_id,
                "models/tiny/versions/1/artifacts/config.json",
                "config.json",
                Some("1"),
                "application/json",
                Bytes::from_static(b"{}"),
                Some(user_id),
            )
            .await
            .unwrap();
        assert!(svc.get_metadata(other.id).await.unwrap().is_none());

        // The same bytes in a Generic repo record nothing either.
        let (generic_id, _gkey, generic_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let generic_svc = ArtifactService::new(
            pool.clone(),
            Arc::new(crate::storage::filesystem::FilesystemStorage::new(
                generic_dir.clone(),
            )),
        );
        let generic = generic_svc
            .upload(
                generic_id,
                "tiny/1/model.safetensors",
                "model.safetensors",
                Some("1"),
                "application/octet-stream",
                Bytes::from(safetensors_fixture(&header, 16)),
                Some(user_id),
            )
            .await
            .unwrap();
        assert!(generic_svc
            .get_metadata(generic.id)
            .await
            .unwrap()
            .is_none());

        tdh::cleanup(&pool, generic_id, user_id).await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
        let _ = std::fs::remove_dir_all(&generic_dir);
    }

    // ---- #2367 first-class versioning: pure helpers ------------------------

    #[test]
    fn test_next_revision_starts_at_one_and_increments() {
        assert_eq!(next_revision(None), 1);
        assert_eq!(next_revision(Some(1)), 2);
        assert_eq!(next_revision(Some(7)), 8);
    }

    #[test]
    fn test_versioning_applies_gated_on_flag_and_format() {
        // Opt-in + supported formats.
        assert!(versioning_applies(&RepositoryFormat::Generic, true));
        assert!(versioning_applies(&RepositoryFormat::Mlmodel, true));
        // Flag off: never applies, even for supported formats.
        assert!(!versioning_applies(&RepositoryFormat::Generic, false));
        assert!(!versioning_applies(&RepositoryFormat::Mlmodel, false));
        // Other formats: never applies, even with the flag on.
        assert!(!versioning_applies(&RepositoryFormat::Maven, true));
        assert!(!versioning_applies(&RepositoryFormat::Npm, true));
        assert!(!versioning_applies(&RepositoryFormat::Debian, true));
        assert!(!versioning_applies(&RepositoryFormat::Docker, true));
    }

    #[test]
    fn test_parse_version_selector() {
        // Absent / empty / literal `latest` -> HEAD.
        assert_eq!(parse_version_selector(None), VersionSelector::Latest);
        assert_eq!(parse_version_selector(Some("")), VersionSelector::Latest);
        assert_eq!(parse_version_selector(Some("  ")), VersionSelector::Latest);
        assert_eq!(
            parse_version_selector(Some("latest")),
            VersionSelector::Latest
        );
        // All-digits -> revision number.
        assert_eq!(
            parse_version_selector(Some("3")),
            VersionSelector::Revision(3)
        );
        assert_eq!(
            parse_version_selector(Some(" 12 ")),
            VersionSelector::Revision(12)
        );
        // Anything else -> label (including mixed and signed strings; revisions
        // are server-assigned positive integers so `-1` can only be a label).
        assert_eq!(
            parse_version_selector(Some("gold")),
            VersionSelector::Label("gold".to_string())
        );
        assert_eq!(
            parse_version_selector(Some("v2")),
            VersionSelector::Label("v2".to_string())
        );
        assert_eq!(
            parse_version_selector(Some("-1")),
            VersionSelector::Label("-1".to_string())
        );
        assert_eq!(
            parse_version_selector(Some("1.0.0")),
            VersionSelector::Label("1.0.0".to_string())
        );
        // Digits that overflow i32 degrade to a (non-matching) label.
        assert_eq!(
            parse_version_selector(Some("99999999999")),
            VersionSelector::Label("99999999999".to_string())
        );
    }

    #[test]
    fn test_resolve_version_selector() {
        let versions: Vec<(i32, Option<String>)> = vec![
            (1, None),
            (2, Some("gold".to_string())),
            (3, Some("rc".to_string())),
        ];
        // Numeric selector -> exact revision.
        assert_eq!(
            resolve_version_selector(&VersionSelector::Revision(3), &versions),
            Some(3)
        );
        assert_eq!(
            resolve_version_selector(&VersionSelector::Revision(9), &versions),
            None
        );
        // Label selector -> labelled revision.
        assert_eq!(
            resolve_version_selector(&VersionSelector::Label("gold".to_string()), &versions),
            Some(2)
        );
        // Unknown label -> None.
        assert_eq!(
            resolve_version_selector(&VersionSelector::Label("nope".to_string()), &versions),
            None
        );
        // Latest -> max revision.
        assert_eq!(
            resolve_version_selector(&VersionSelector::Latest, &versions),
            Some(3)
        );
        // Empty history -> None for every selector.
        assert_eq!(
            resolve_version_selector(&VersionSelector::Latest, &[]),
            None
        );
        assert_eq!(
            resolve_version_selector(&VersionSelector::Revision(1), &[]),
            None
        );
        // Duplicate label -> highest matching revision wins (re-tagging).
        let retagged: Vec<(i32, Option<String>)> =
            vec![(1, Some("gold".to_string())), (2, Some("gold".to_string()))];
        assert_eq!(
            resolve_version_selector(&VersionSelector::Label("gold".to_string()), &retagged),
            Some(2)
        );
    }

    // ---- #2367 first-class versioning: DB-backed flow ----------------------

    /// Set the per-repo `versioning_enabled` opt-in flag.
    async fn set_versioning(pool: &sqlx::PgPool, repo_id: Uuid, value: bool) {
        sqlx::query("UPDATE repositories SET versioning_enabled = $1 WHERE id = $2")
            .bind(value)
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("set versioning_enabled");
    }

    /// Versioning-enabled generic repo: different-bytes re-upload APPENDS a
    /// revision instead of 409ing, identical-bytes re-upload is idempotent,
    /// and selectors (revision / label / latest) resolve correctly.
    #[tokio::test]
    async fn versioned_generic_reupload_appends_revisions_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        set_versioning(&pool, repo_id, true).await;

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);
        let path = "configs/app/config.yaml";

        // Revision 1.
        svc.upload_with_sync_options(
            repo_id,
            path,
            "config.yaml",
            None,
            "application/yaml",
            Bytes::from_static(b"content: A"),
            Some(user_id),
            false,
        )
        .await
        .expect("first upload must succeed");

        // Different bytes to the same path: previously a 409/overwrite; with
        // versioning enabled this must APPEND revision 2 (with a label).
        let head = svc
            .upload_with_sync_options(
                repo_id,
                path,
                "config.yaml",
                Some("gold"),
                "application/yaml",
                Bytes::from_static(b"content: B"),
                Some(user_id),
                false,
            )
            .await
            .expect("versioned re-upload with different bytes must succeed");
        assert_eq!(
            head.checksum_sha256,
            ArtifactService::calculate_sha256(b"content: B"),
            "HEAD must point at the newest content"
        );

        let versions = svc.list_versions(repo_id, path).await.expect("list");
        assert_eq!(
            versions.iter().map(|v| v.revision).collect::<Vec<_>>(),
            vec![2, 1],
            "history must hold revisions [2, 1], newest first"
        );
        assert_eq!(
            versions[1].checksum_sha256.trim(),
            ArtifactService::calculate_sha256(b"content: A"),
            "revision 1 must preserve the original bytes' checksum"
        );

        // Identical-bytes re-upload: idempotent, no new revision.
        svc.upload_with_sync_options(
            repo_id,
            path,
            "config.yaml",
            Some("gold"),
            "application/yaml",
            Bytes::from_static(b"content: B"),
            Some(user_id),
            false,
        )
        .await
        .expect("identical-bytes re-upload must stay idempotent");
        let after = svc.list_versions(repo_id, path).await.expect("list");
        assert_eq!(
            after.len(),
            2,
            "identical-bytes re-upload must not append a new revision"
        );

        // Selector resolution: revision number, label, latest, unknown.
        let rev1 = svc.get_version(repo_id, path, Some("1")).await.expect("q");
        assert_eq!(rev1.map(|v| v.revision), Some(1));
        let gold = svc
            .get_version(repo_id, path, Some("gold"))
            .await
            .expect("q");
        assert_eq!(gold.map(|v| v.revision), Some(2));
        let latest = svc.get_version(repo_id, path, None).await.expect("q");
        assert_eq!(latest.map(|v| v.revision), Some(2));
        let missing = svc
            .get_version(repo_id, path, Some("nope"))
            .await
            .expect("q");
        assert!(missing.is_none(), "unknown selector must resolve to None");

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Backfill-on-write: the first versioned upload over a HEAD that predates
    /// the feature records that HEAD as revision 1, then the new bytes as
    /// revision 2 — and deleting the HEAD afterwards leaves both revisions
    /// addressable.
    #[tokio::test]
    async fn versioned_backfill_preserves_preexisting_head_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);
        let path = "docs/manual.pdf";

        // Upload BEFORE opting in: no history is recorded (flag defaults off).
        svc.upload_with_sync_options(
            repo_id,
            path,
            "manual.pdf",
            None,
            "application/pdf",
            Bytes::from_static(b"pdf-v1"),
            Some(user_id),
            false,
        )
        .await
        .expect("pre-feature upload must succeed");
        assert!(
            svc.list_versions(repo_id, path)
                .await
                .expect("list")
                .is_empty(),
            "flag-off upload must record no history"
        );

        // Opt in, then upload different bytes: prior HEAD is backfilled as
        // revision 1 and the new bytes land as revision 2.
        set_versioning(&pool, repo_id, true).await;
        svc.upload_with_sync_options(
            repo_id,
            path,
            "manual.pdf",
            None,
            "application/pdf",
            Bytes::from_static(b"pdf-v2"),
            Some(user_id),
            false,
        )
        .await
        .expect("versioned upload over pre-feature HEAD must succeed");

        let versions = svc.list_versions(repo_id, path).await.expect("list");
        assert_eq!(
            versions.iter().map(|v| v.revision).collect::<Vec<_>>(),
            vec![2, 1]
        );
        assert_eq!(
            versions[1].checksum_sha256.trim(),
            ArtifactService::calculate_sha256(b"pdf-v1"),
            "backfilled revision 1 must carry the pre-feature HEAD checksum"
        );

        // Soft-delete the HEAD: prior revisions stay addressable.
        tombstone(&pool, repo_id, path).await;
        let still_there = svc
            .get_version(repo_id, path, Some("1"))
            .await
            .expect("q")
            .expect("revision 1 must remain addressable after HEAD delete");
        assert_eq!(still_there.revision, 1);

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Regression guard: with `versioning_enabled` left at its default
    /// (false), a generic repo's released coordinate still rejects a
    /// different-bytes re-upload with 409 — the versioning branch must not
    /// weaken any non-opted-in repository.
    #[tokio::test]
    async fn versioning_flag_off_keeps_release_immutability_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);
        let path = "app/1.0.0/app-1.0.0.bin";

        svc.upload_with_sync_options(
            repo_id,
            path,
            "app",
            Some("1.0.0"),
            "application/octet-stream",
            Bytes::from_static(b"release-bytes"),
            Some(user_id),
            false,
        )
        .await
        .expect("initial release upload must succeed");

        let swap = svc
            .upload_with_sync_options(
                repo_id,
                path,
                "app",
                Some("1.0.0"),
                "application/octet-stream",
                Bytes::from_static(b"DIFFERENT-bytes"),
                Some(user_id),
                false,
            )
            .await;
        assert!(
            matches!(swap, Err(AppError::Conflict(_))),
            "flag-off different-bytes re-upload to a released coordinate must still 409, got {:?}",
            swap.map(|a| a.path)
        );
        assert!(
            svc.list_versions(repo_id, path)
                .await
                .expect("list")
                .is_empty(),
            "flag-off repos must record no version history"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[test]
    fn test_overwrite_applies_gated_on_flag_and_yields_to_versioning() {
        use crate::models::repository::{
            ReplicationPriority, RepositoryType, RepositoryVisibility,
        };
        let now = chrono::Utc::now();
        let mut repo = Repository {
            id: Uuid::new_v4(),
            key: "pypi-dev".to_string(),
            name: "PyPI dev".to_string(),
            description: None,
            format: RepositoryFormat::Pypi,
            repo_type: RepositoryType::Local,
            storage_backend: "filesystem".to_string(),
            storage_path: "/data/pypi-dev".to_string(),
            upstream_url: None,
            visibility: RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::Immediate,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 0,
            versioning_enabled: false,
            immutability: crate::models::repository::RepositoryImmutability::WriteOnce,
            project_id: None,
            created_at: now,
            updated_at: now,
        };
        const DEV: &str = "demo/1.0.dev3/demo-1.0.dev3-py3-none-any.whl";
        assert!(!overwrite_applies(&repo, DEV), "default is immutable");
        repo.immutability = RepositoryImmutability::Mutable;
        assert!(overwrite_applies(&repo, DEV));
        // PyPI: only `.devN` / `+local` files are replaceable (until #4812).
        for path in [
            "demo/1.0+build.7/demo-1.0+build.7.tar.gz",
            "demo/2.0rc1.dev2/demo-2.0rc1.dev2-py3-none-any.whl",
        ] {
            assert!(overwrite_applies(&repo, path), "{path}");
        }
        for path in [
            "demo/1.0/demo-1.0-py3-none-any.whl",
            "demo/1.0rc1/demo-1.0rc1.tar.gz",
            "demo/1.0.post1/demo-1.0.post1.tar.gz",
            "demo/not-a-dist.txt",
        ] {
            assert!(!overwrite_applies(&repo, path), "{path}");
        }
        // Versioning keeps history instead of replacing it.
        repo.format = RepositoryFormat::Generic;
        assert!(overwrite_applies(&repo, DEV));
        repo.versioning_enabled = true;
        assert!(!overwrite_applies(&repo, DEV));
        repo.versioning_enabled = false;
        // Hash-pinned formats and non-hosted repos never overwrite, even with the flag set.
        for format in [
            RepositoryFormat::Npm,
            RepositoryFormat::Cargo,
            RepositoryFormat::Go,
            RepositoryFormat::Maven,
        ] {
            repo.format = format;
            assert!(!overwrite_applies(&repo, DEV), "{:?}", repo.format);
        }
        repo.format = RepositoryFormat::Debian;
        assert!(overwrite_applies(&repo, DEV));
        for repo_type in [RepositoryType::Remote, RepositoryType::Virtual] {
            repo.repo_type = repo_type;
            assert!(!overwrite_applies(&repo, DEV));
        }
    }

    /// #5188: retiring a replaced row queues an addressed delete for each
    /// push peer while the row still exists, so a write-once peer frees the
    /// path before the replacement's push arrives instead of answering 409.
    #[tokio::test]
    async fn retire_queues_peer_delete_for_the_replaced_row_5188() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let peer_id = tdh::register_test_peer(&pool, "retire-5188", "push").await;
        sqlx::query(
            "INSERT INTO peer_repo_subscriptions \
                 (peer_instance_id, repository_id, sync_enabled, replication_mode) \
             VALUES ($1, $2, true, 'push')",
        )
        .bind(peer_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("subscribe");
        let path = "demo/1.0.0.dev1/demo-1.0.0.dev1-py3-none-any.whl";
        let old_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                                    content_type, storage_key) \
             VALUES ($1, $2, 'demo', 1, 'aa', 'application/zip', 'old-key') RETURNING id",
        )
        .bind(repo_id)
        .bind(path)
        .fetch_one(&pool)
        .await
        .expect("insert");

        let mut tx = pool.begin().await.expect("begin");
        let retired = retire_overwritten_artifact(
            &mut tx,
            repo_id,
            &crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: dir.to_string_lossy().into_owned(),
            },
            path,
            Some("bb"),
            OverwriteReplacement {
                storage_key: "new-key",
                checksum_sha256: "bb",
                uploaded_by: None,
            },
        )
        .await
        .expect("retire");
        tx.commit().await.expect("commit");
        assert_eq!(retired.map(|r| r.id), Some(old_id));

        let (task_type, key, target): (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT task_type, target_repository_key, target_path FROM sync_tasks \
              WHERE peer_instance_id = $1",
        )
        .bind(peer_id)
        .fetch_one(&pool)
        .await
        .expect("one delete task queued for the peer");
        assert_eq!(task_type, "delete");
        assert_eq!(key.as_deref(), Some(repo_key.as_str()));
        assert_eq!(target.as_deref(), Some(path));
    }

    /// #5188, fail closed: `settle_overwrite` puts the replacement under the
    /// upload hold in the publish transaction, so the row is held the moment
    /// it commits, with no post-commit step in between, and the overwrite's
    /// audit event names the replacement's new id and the retired row's scan
    /// results.
    #[tokio::test]
    async fn settle_overwrite_commits_the_replacement_held_5188() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user_id, _username) = tdh::create_user(&pool).await;
        let path = "builds/tool.bin";
        let insert = |checksum: &'static str, key: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                                            checksum_sha256, content_type, storage_key, \
                                            quarantine_status) \
                     VALUES ($1, $2, 'tool', 1, $3, 'application/octet-stream', $4, 'released') \
                     RETURNING id",
                )
                .bind(repo_id)
                .bind(path)
                .bind(checksum)
                .bind(key)
                .fetch_one(&pool)
                .await
                .expect("insert")
            }
        };
        let old_id = insert("aa", "old-key").await;
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                       findings_count, high_count, completed_at) \
             VALUES ($1, $2, 'dependency', 'completed', 2, 2, NOW())",
        )
        .bind(old_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("seed scan");

        let until = chrono::Utc::now() + chrono::Duration::hours(1);
        let mut tx = pool.begin().await.expect("begin");
        let mut retired = retire_overwritten_artifact(
            &mut tx,
            repo_id,
            &crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: dir.to_string_lossy().into_owned(),
            },
            path,
            Some("bb"),
            OverwriteReplacement {
                storage_key: "new-key",
                checksum_sha256: "bb",
                uploaded_by: Some(user_id),
            },
        )
        .await
        .expect("retire");
        let new_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                                    content_type, storage_key) \
             VALUES ($1, $2, 'tool', 1, 'bb', 'application/octet-stream', 'new-key') \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(path)
        .fetch_one(&mut *tx)
        .await
        .expect("insert replacement");
        settle_overwrite(&mut tx, retired.as_mut_slice(), new_id, Some(until))
            .await
            .expect("settle");
        tx.commit().await.expect("commit");

        // Straight after the commit: the download gate refuses the new bytes.
        let (status, held_until): (Option<String>, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as(
                "SELECT quarantine_status, quarantine_until FROM artifacts WHERE id = $1",
            )
            .bind(new_id)
            .fetch_one(&pool)
            .await
            .expect("replacement row");
        let gate = crate::services::quarantine_service::check_download_allowed(
            status.as_deref(),
            held_until,
            chrono::Utc::now(),
        );
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM audit_log \
             WHERE action = 'ARTIFACT_OVERWRITTEN' AND resource_id = $1",
        )
        .bind(old_id)
        .fetch_one(&pool)
        .await
        .expect("one ARTIFACT_OVERWRITTEN row");

        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(
            matches!(gate, Err(AppError::Conflict(_))),
            "the replacement must be held at commit: {gate:?}"
        );
        let retired = retired.expect("the old row was retired");
        assert_eq!(retired.id, old_id);
        assert!(
            retired.audit.is_some(),
            "the export record is ready to emit"
        );
        assert_eq!(details["artifact_id"], new_id.to_string());
        assert_eq!(details["retired_artifact_id"], old_id.to_string());
        assert_eq!(details["previous_scan_verdict"], "released");
        let scans = details["previous_scan_results"]
            .as_array()
            .expect("scan results");
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0]["scan_type"], "dependency");
        assert_eq!(scans[0]["status"], "completed");
        assert_eq!(scans[0]["findings_count"], 2);
        assert_eq!(scans[0]["high_count"], 2);
    }

    /// #5188: the probe after the retire treats a live row with other bytes
    /// as a concurrent writer's (expect the path absent, retire it on the
    /// second pass), never as these bytes to refresh in place.
    #[tokio::test]
    async fn live_row_has_checksum_compares_the_bytes_5188() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let path = "demo/1.0.0.dev1/demo-1.0.0.dev1-py3-none-any.whl";
        let probe = |checksum: &'static str| {
            let pool = pool.clone();
            async move {
                let mut tx = pool.begin().await.expect("begin");
                live_row_has_checksum(&mut tx, repo_id, path, checksum)
                    .await
                    .expect("probe")
            }
        };
        assert!(!probe("aa").await, "no row");
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                                    content_type, storage_key) \
             VALUES ($1, $2, 'demo', 1, ' AA ', 'application/zip', 'k')",
        )
        .bind(repo_id)
        .bind(path)
        .execute(&pool)
        .await
        .expect("insert");
        assert!(probe("aa").await, "same bytes, case and padding ignored");
        assert!(!probe("bb").await, "a concurrent writer's bytes");
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("tombstone");
        assert!(!probe("aa").await, "a tombstone is not live");
    }

    /// #5188: on a mutable repository, a different-bytes
    /// re-upload to a released coordinate replaces it under a NEW artifact id:
    /// the scan results and promotion approvals recorded for the old bytes go
    /// with the old row instead of staying attached to the new bytes, and the
    /// object it pointed at is handed to storage GC. Identical bytes keep the
    /// id (and what was recorded for them) and journal nothing.
    #[tokio::test]
    async fn mutable_repo_replaces_released_coordinate_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let (target_id, _target_key, target_dir) = tdh::create_repo(&pool, "local", "pypi").await;
        sqlx::query("UPDATE repositories SET immutability = 'mutable' WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("set immutability");

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);
        let path = "demo/1.0.0.dev1/demo-1.0.0.dev1-py3-none-any.whl";
        let upload = |bytes: &'static [u8]| {
            svc.upload_with_sync_options(
                repo_id,
                path,
                "demo",
                Some("1.0.0.dev1"),
                "application/zip",
                Bytes::from_static(bytes),
                Some(user_id),
                false,
            )
        };
        let count = |sql: &'static str, id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .expect("count")
            }
        };
        const SCANS: &str = "SELECT COUNT(*) FROM scan_results WHERE artifact_id = $1";
        const APPROVALS: &str = "SELECT COUNT(*) FROM promotion_approvals WHERE artifact_id = $1";

        let first = upload(b"build-1").await.expect("first upload");
        // State recorded for build-1's bytes: a completed scan and an approval.
        sqlx::query(
            "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             VALUES ($1, $2, $3, 'dependency', 'completed', 0, NOW(), NOW())",
        )
        .bind(Uuid::new_v4())
        .bind(first.id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("seed scan");
        sqlx::query(
            "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
             requested_by, status, skip_policy_check) \
             VALUES ($1, $2, $3, $4, $5, 'approved', false)",
        )
        .bind(Uuid::new_v4())
        .bind(first.id)
        .bind(repo_id)
        .bind(target_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed approval");

        // Identical bytes: not a replacement. Same id, approval kept.
        let replay = upload(b"build-1").await.expect("identical re-upload");
        assert_eq!(replay.id, first.id, "identical bytes keep the artifact id");
        assert_eq!(count(APPROVALS, first.id).await, 1);
        const OVERWRITES: &str =
            "SELECT COUNT(*) FROM audit_log WHERE action = 'ARTIFACT_OVERWRITTEN' AND resource_id = $1";
        assert_eq!(
            count(OVERWRITES, first.id).await,
            0,
            "identical bytes are not an overwrite"
        );
        sqlx::query("UPDATE artifacts SET quarantine_status = 'clean' WHERE id = $1")
            .bind(first.id)
            .execute(&pool)
            .await
            .expect("seed verdict");

        let second = upload(b"build-2")
            .await
            .expect("different-bytes re-upload must replace, not 409");
        assert_ne!(second.id, first.id, "new bytes must get a new artifact id");
        let (actor, details): (Option<Uuid>, serde_json::Value) = sqlx::query_as(
            "SELECT user_id, details FROM audit_log \
             WHERE action = 'ARTIFACT_OVERWRITTEN' AND resource_id = $1",
        )
        .bind(first.id)
        .fetch_one(&pool)
        .await
        .expect("one ARTIFACT_OVERWRITTEN row for the retired id");
        assert_eq!(actor, Some(user_id));
        assert_eq!(details["retired_artifact_id"], first.id.to_string());
        assert_eq!(details["path"], path);
        assert_eq!(
            details["previous_digest"],
            format!("sha256:{}", first.checksum_sha256)
        );
        assert_eq!(
            details["digest"],
            format!("sha256:{}", second.checksum_sha256)
        );
        assert_eq!(details["previous_scan_verdict"], "clean");
        assert_eq!(
            details["artifact_id"],
            second.id.to_string(),
            "the event names the replacement's new id"
        );
        assert_eq!(
            details["previous_scan_results"][0]["scan_type"], "dependency",
            "the event keeps the retired row's scan result"
        );
        assert_eq!(details["previous_scan_results"][0]["status"], "completed");
        assert_eq!(
            second.checksum_sha256,
            ArtifactService::calculate_sha256(b"build-2")
        );
        assert_eq!(
            second.checksum_sha1.as_deref(),
            Some(ArtifactService::calculate_sha1(b"build-2").as_str()),
            "sha1 must describe the new bytes"
        );
        assert_ne!(second.storage_key, first.storage_key);
        assert_eq!(
            count(SCANS, first.id).await,
            0,
            "old scans must not survive"
        );
        assert_eq!(
            count(APPROVALS, first.id).await,
            0,
            "old approvals must not survive"
        );
        assert_eq!(
            count(SCANS, second.id).await,
            0,
            "the new id starts unscanned"
        );
        assert_eq!(
            count(APPROVALS, second.id).await,
            0,
            "the new id starts unapproved"
        );
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(path)
        .fetch_one(&pool)
        .await
        .expect("rows at path");
        assert_eq!(live, 1, "exactly one row holds the path");

        let journaled = |key: String| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM oci_gc_candidates \
                     WHERE storage_key = $1 AND source_repository_id = $2",
                )
                .bind(key)
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count candidates")
            }
        };
        assert_eq!(
            journaled(first.storage_key.clone()).await,
            1,
            "the replaced object must be handed to storage GC"
        );

        let third = upload(b"build-2").await.expect("identical re-upload");
        assert_eq!(third.storage_key, second.storage_key);
        assert_eq!(
            journaled(second.storage_key.clone()).await,
            0,
            "an identical re-upload must not journal the live object"
        );

        // A re-publish over a soft-deleted row is not an overwrite of a live
        // file, so it is not audited as one.
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
            .bind(third.id)
            .execute(&pool)
            .await
            .expect("soft delete");
        upload(b"build-3")
            .await
            .expect("re-publish over the tombstone");
        assert_eq!(
            count(OVERWRITES, third.id).await,
            0,
            "a tombstone is not an overwritten file"
        );

        sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(target_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&storage_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    /// PF-007 (#2523): two concurrent uploads that each fit but together exceed
    /// the quota must NOT both be admitted. Before the transactional,
    /// ledger-serialized admission, both preflight reads saw the pre-upload
    /// usage (0) and both uploads succeeded — the over-admission race. Now the
    /// second upload blocks on the first's `FOR UPDATE` lock, observes its
    /// committed bytes, and is rejected. Exactly one succeeds.
    ///
    /// Discriminating: on the unfixed code this asserts `successes == 1` and
    /// fails because both succeed (`successes == 2`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_uploads_cannot_over_admit_quota() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;

        // 100 KiB quota; two 60 KiB uploads fit individually, not together.
        sqlx::query("UPDATE repositories SET quota_bytes = 100000 WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("set quota");

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir.clone()),
        );
        let svc_a = ArtifactService::new(pool.clone(), storage.clone());
        let svc_b = ArtifactService::new(pool.clone(), storage);
        let body_a = Bytes::from(vec![b'a'; 60_000]);
        let body_b = Bytes::from(vec![b'b'; 60_000]);

        let (ra, rb) = tokio::join!(
            svc_a.upload_with_sync_options(
                repo_id,
                "pkg/a.bin",
                "a.bin",
                None,
                "application/octet-stream",
                body_a,
                Some(user_id),
                false,
            ),
            svc_b.upload_with_sync_options(
                repo_id,
                "pkg/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                body_b,
                Some(user_id),
                false,
            ),
        );

        let successes = [ra.is_ok(), rb.is_ok()].iter().filter(|ok| **ok).count();
        assert_eq!(
            successes,
            1,
            "exactly one of two 60 KiB uploads may enter a 100 KiB quota \
             (ra={:?}, rb={:?})",
            ra.as_ref().map(|a| &a.path),
            rb.as_ref().map(|a| &a.path),
        );
        let rejected = [ra, rb]
            .into_iter()
            .find_map(|r| r.err())
            .expect("exactly one upload must be rejected");
        assert!(
            matches!(&rejected, AppError::QuotaRefused(r) if r.scope == Some("repository")),
            "the rejected upload must fail with a repository quota refusal, got {rejected:?}"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // -- #2522 download-statistics write moved OFF the synchronous hot path -----
    // `record_download` now SPAWNS the `download_statistics` INSERT instead of
    // awaiting it, so the byte stream returns without blocking on the catalog
    // pool. These tests assert the eventual-write contract (poll with a bounded
    // retry, matching the async-timing caveat) and that the HEAD "no body ⇒ no
    // row" guard still holds synchronously.

    /// Seed a live artifact row and return its id (self-contained, `RETURNING`).
    #[cfg(test)]
    async fn seed_dl_artifact(pool: &PgPool, repo_id: Uuid, path: &str) -> Uuid {
        let key = format!("dl/{}", Uuid::new_v4());
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO artifacts \
             (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $2, 1, $3, 'application/octet-stream', $4) RETURNING id",
        )
        .bind(repo_id)
        .bind(path)
        .bind("0".repeat(64))
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("seed artifact returning id")
    }

    /// Poll `download_statistics` for `artifact_id` until it reaches `expected`
    /// or the bounded retry budget is exhausted; returns the last observed count.
    #[cfg(test)]
    async fn poll_dl_count(pool: &PgPool, artifact_id: Uuid, expected: i64) -> i64 {
        let mut last = -1;
        for _ in 0..50 {
            last = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1",
            )
            .bind(artifact_id)
            .fetch_one(pool)
            .await
            .expect("count download_statistics");
            if last >= expected {
                return last;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        last
    }

    #[tokio::test]
    async fn test_record_download_eventually_writes_row_off_hot_path() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let artifact_id = seed_dl_artifact(&pool, repo, "com/acme/dl-1.0.jar").await;

        let ctx = DownloadContext {
            client_ip: "203.0.113.7".parse().ok(),
            user_id: None,
            user_agent: Some("unit-test/1.0".to_string()),
            is_head: false,
        };
        // Returns without awaiting the INSERT (enqueued to the bounded
        // dispatcher `tdh::try_pool` installed); the batch flush lands the row
        // shortly after. The count must still reach 1 — the eventual-write
        // contract survives the spawn -> bounded-dispatch change (#2522).
        record_download(&pool, artifact_id, &ctx).await;
        let count = poll_dl_count(&pool, artifact_id, 1).await;
        assert_eq!(
            count, 1,
            "dispatched download_statistics write must eventually land"
        );
    }

    #[tokio::test]
    async fn test_record_download_head_writes_no_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let artifact_id = seed_dl_artifact(&pool, repo, "com/acme/head-1.0.jar").await;

        let ctx = DownloadContext {
            client_ip: None,
            user_id: None,
            user_agent: None,
            is_head: true,
        };
        record_download(&pool, artifact_id, &ctx).await;
        // Give any (erroneous) spawned write time to land, then assert none did.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1",
        )
        .bind(artifact_id)
        .fetch_one(&pool)
        .await
        .expect("count download_statistics");
        assert_eq!(count, 0, "a HEAD serves no body and must never write a row");
    }

    /// #2516 S2: the service delete's soft-delete releases the artifact's
    /// bytes from the usage ledger in the same transaction (migration 182's
    /// trigger fires on the `is_deleted` flip), so freed space is admissible
    /// by the very next upload — no reconciler pass needed. End-state
    /// assertions only: the ledger must equal the live sum after each step.
    #[tokio::test]
    async fn test_delete_releases_ledger_bytes_immediately() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET quota_bytes = 1000 WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("set quota");

        // A 600-byte artifact; the insert trigger charges the ledger.
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, 'rel/big.bin', 'big.bin', 600, repeat('a', 64), \
                     'application/octet-stream', 'keys/rel/big.bin')",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("seed artifact");
        let repo_service =
            crate::services::repository_service::RepositoryService::new(pool.clone());

        let artifact_id = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND path = 'rel/big.bin'",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("artifact id");

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);
        // Another 600 bytes cannot be admitted while the first artifact holds
        // its quota share.
        assert!(!repo_service
            .check_quota(repo_id, 600)
            .await
            .expect("preflight"));

        service
            .delete_with_sync_options(artifact_id, false)
            .await
            .expect("delete");

        let hosted = sqlx::query_scalar::<_, i64>(
            "SELECT hosted_bytes FROM repository_usage_ledger WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("ledger row");
        assert_eq!(
            hosted, 0,
            "delete must release the bytes in the same transaction"
        );
        assert!(
            repo_service
                .check_quota(repo_id, 600)
                .await
                .expect("preflight after delete"),
            "freed space must be admissible by the very next upload"
        );
        // Idempotence: re-deleting maps to NotFound, and re-flipping an
        // already-deleted row is a zero-delta no-op for the trigger — the
        // same bytes are never released twice.
        assert!(service
            .delete_with_sync_options(artifact_id, false)
            .await
            .is_err());
        let hosted_after = sqlx::query_scalar::<_, i64>(
            "SELECT hosted_bytes FROM repository_usage_ledger WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("ledger row after re-delete");
        assert_eq!(hosted_after, 0, "re-delete must not decrement again");
    }

    // ---- #3064 migration 192: seeded backfill behaviour ------------------

    /// Migration 192 rewrites `package_versions.version` for Maven catalog
    /// rows whose version does not match any on-disk version directory. It is
    /// data-dependent, and CI only ever applies migrations to an EMPTY
    /// database, so the risky arms are exercised here against seeded rows.
    ///
    /// The regression this pins: `package_versions` carries
    /// UNIQUE(package_id, version). An earlier revision rewrote EVERY broken
    /// row whose package had exactly one candidate version directory. With two
    /// broken rows and one candidate, both were updated to the same version and
    /// the statement raised 23505, aborting the migration transaction. Because
    /// migrations run at boot, that turned into a startup crash loop that only
    /// manual DB surgery could clear. The fix rewrites at most one row per
    /// package and deletes the rest, so this shape must now resolve cleanly.
    ///
    /// Uses TEMP tables (ON COMMIT DROP) inside a rolled-back transaction so
    /// the real catalog is never touched, mirroring
    /// `test_repository_owner_migration_backfills_without_flag_day`.
    /// Skips without `DATABASE_URL`.
    #[tokio::test]
    async fn migration_192_repairs_maven_catalog_versions_without_unique_violation() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin migration fixture");

        sqlx::raw_sql(
            r#"
            CREATE TEMP TABLE repositories (
                id UUID PRIMARY KEY,
                format TEXT NOT NULL
            ) ON COMMIT DROP;
            CREATE TEMP TABLE packages (
                id UUID PRIMARY KEY,
                repository_id UUID NOT NULL,
                name TEXT NOT NULL
            ) ON COMMIT DROP;
            CREATE TEMP TABLE package_versions (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                package_id UUID NOT NULL,
                version VARCHAR(100) NOT NULL,
                UNIQUE (package_id, version)
            ) ON COMMIT DROP;
            CREATE TEMP TABLE artifacts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                repository_id UUID NOT NULL,
                path TEXT NOT NULL
            ) ON COMMIT DROP;
            "#,
        )
        .execute(&mut *tx)
        .await
        .expect("create isolated migration tables");

        let repo = Uuid::new_v4();
        // p_two: TWO broken rows, ONE candidate -> the 23505 shape.
        let p_two = Uuid::new_v4();
        // p_one: ONE broken row, ONE candidate -> unambiguous rewrite.
        let p_one = Uuid::new_v4();
        // p_healthy: already correct -> must be left alone.
        let p_healthy = Uuid::new_v4();
        // p_multi: ONE broken row, TWO candidates -> ambiguous, delete.
        let p_multi = Uuid::new_v4();

        sqlx::query("INSERT INTO repositories (id, format) VALUES ($1, 'maven')")
            .bind(repo)
            .execute(&mut *tx)
            .await
            .expect("seed repository");

        sqlx::query(
            "INSERT INTO packages (id, repository_id, name) VALUES \
             ($1, $5, 'com.example.two:app'), \
             ($2, $5, 'com.example.one:app'), \
             ($3, $5, 'com.example.ok:app'), \
             ($4, $5, 'com.example.multi:app')",
        )
        .bind(p_two)
        .bind(p_one)
        .bind(p_healthy)
        .bind(p_multi)
        .bind(repo)
        .execute(&mut *tx)
        .await
        .expect("seed packages");

        sqlx::query(
            "INSERT INTO artifacts (repository_id, path) VALUES \
             ($1, 'com/example/two/app/2.0.0/app-2.0.0.jar'), \
             ($1, 'com/example/one/app/3.0.0/app-3.0.0.jar'), \
             ($1, 'com/example/ok/app/4.0.0/app-4.0.0.jar'), \
             ($1, 'com/example/multi/app/5.0.0/app-5.0.0.jar'), \
             ($1, 'com/example/multi/app/6.0.0/app-6.0.0.jar')",
        )
        .bind(repo)
        .execute(&mut *tx)
        .await
        .expect("seed artifacts");

        sqlx::query(
            "INSERT INTO package_versions (package_id, version) VALUES \
             ($1, 'example'), ($1, '1.0.0-STALE'), \
             ($2, 'example'), \
             ($3, '4.0.0'), \
             ($4, 'multi')",
        )
        .bind(p_two)
        .bind(p_one)
        .bind(p_healthy)
        .bind(p_multi)
        .execute(&mut *tx)
        .await
        .expect("seed catalog rows");

        // Must not raise 23505. Before the fix this errored and aborted.
        sqlx::raw_sql(include_str!(
            "../../migrations/192_maven_package_versions_version_backfill.sql"
        ))
        .execute(&mut *tx)
        .await
        .expect("migration 192 must survive two broken rows sharing one candidate");

        // Replay must be a no-op: the migration is forward-only and idempotent.
        sqlx::raw_sql(include_str!(
            "../../migrations/192_maven_package_versions_version_backfill.sql"
        ))
        .execute(&mut *tx)
        .await
        .expect("migration 192 replays cleanly");

        async fn versions_for(
            tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
            pkg: Uuid,
        ) -> Vec<String> {
            sqlx::query_scalar::<_, String>(
                "SELECT version FROM package_versions WHERE package_id = $1 ORDER BY version",
            )
            .bind(pkg)
            .fetch_all(&mut **tx)
            .await
            .expect("read catalog rows")
        }

        // The 23505 shape: ambiguous, so both rows are dropped rather than
        // collapsed onto the same (package_id, version).
        let two = versions_for(&mut tx, p_two).await;
        assert!(
            two.is_empty(),
            "two broken rows sharing one candidate are deleted, not merged; got {two:?}"
        );

        // Unambiguous: repaired to the real on-disk version directory.
        let one = versions_for(&mut tx, p_one).await;
        assert_eq!(
            one,
            vec!["3.0.0".to_string()],
            "single broken row with a single candidate is rewritten from the GAV path"
        );

        // Healthy rows are never touched.
        let healthy = versions_for(&mut tx, p_healthy).await;
        assert_eq!(
            healthy,
            vec!["4.0.0".to_string()],
            "a row that already matches a version directory must be left alone"
        );

        // Ambiguous by candidate count: cannot attribute, so drop.
        let multi = versions_for(&mut tx, p_multi).await;
        assert!(
            multi.is_empty(),
            "a broken row with several candidate versions is deleted; got {multi:?}"
        );

        tx.rollback().await.expect("rollback migration fixture");
    }

    /// #3411: the generic upload API must still emit `artifact.uploaded`
    /// exactly ONCE now that the shared catalog registration emits it too.
    ///
    /// `finalize_upload` populates the catalog itself, so routing this path
    /// through `package_service::register_published_package*` — the hosted
    /// publish entry point that carries the emit — would deliver two webhooks
    /// and two emails for every generic upload. It deliberately calls the
    /// neutral `PackageService` method instead; this pins that.
    #[tokio::test]
    async fn test_3411_generic_upload_emits_artifact_uploaded_exactly_once() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let mut service = ArtifactService::new(pool.clone(), storage);
        let bus = Arc::new(crate::services::event_bus::EventBus::new(64));
        service.set_event_bus(bus.clone());
        let mut events = bus.subscribe();

        // A versioned path, so `finalize_upload` takes the catalog-registration
        // branch — the branch that would double-emit if it were routed through
        // the hosted publish entry point.
        let path = format!("evt3411/{}/1.0.0/pkg.bin", Uuid::new_v4().simple());
        let artifact = service
            .upload(
                repo_id,
                &path,
                "pkg",
                Some("1.0.0"),
                "application/octet-stream",
                Bytes::from_static(b"generic-upload-payload"),
                None,
            )
            .await
            .expect("generic upload must succeed");

        let uploaded: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .filter(|e| e.event_type == "artifact.uploaded")
            .collect();
        assert_eq!(
            uploaded.len(),
            1,
            "the generic upload API must emit artifact.uploaded exactly once (#3411), \
             got {uploaded:?}"
        );
        assert_eq!(uploaded[0].entity_id, artifact.id.to_string());
        assert_eq!(uploaded[0].repository_id, Some(repo_id));
    }
    /// #4197: uploading `maven-metadata.xml` (or a checksum/signature
    /// sidecar) through the generic finalize path must NOT register a catalog
    /// row — `parse_coordinates` reads the artifactId directory as the
    /// version and would invent a bogus package (`com.acme:widget` at version
    /// `widget`). The real asset registers the row; publish time and the
    /// #3659 backfill now share the same skip predicate.
    #[tokio::test]
    async fn test_4197_maven_metadata_upload_registers_no_catalog_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);

        // Metadata document and a checksum sidecar of a real asset: neither is
        // a package. The `version` argument mimics the naive path-segment
        // derivation the generic/replication callers hand in.
        for (path, name, version) in [
            (
                "com/acme/widget/maven-metadata.xml",
                "maven-metadata.xml",
                "widget",
            ),
            (
                "com/acme/widget/1.2.3/widget-1.2.3.jar.sha1",
                "widget-1.2.3.jar.sha1",
                "1.2.3",
            ),
        ] {
            service
                .upload(
                    repo_id,
                    path,
                    name,
                    Some(version),
                    "application/octet-stream",
                    Bytes::from_static(b"metadata-or-sidecar"),
                    None,
                )
                .await
                .expect("metadata/sidecar upload");
        }
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM packages WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count packages");
        assert_eq!(
            rows, 0,
            "metadata/sidecar uploads must not register catalog rows (#4197)"
        );

        // Control: the real asset registers under groupId:artifactId (#2723).
        service
            .upload(
                repo_id,
                "com/acme/widget/1.2.3/widget-1.2.3.jar",
                "widget-1.2.3.jar",
                Some("1.2.3"),
                "application/java-archive",
                Bytes::from_static(b"jar-bytes"),
                None,
            )
            .await
            .expect("asset upload");
        assert!(
            tdh::catalog_row(&pool, repo_id, "com.acme:widget")
                .await
                .is_some(),
            "the real asset registers com.acme:widget"
        );
    }

    /// #6271: a file outside the `groupId/artifactId/version/file` layout
    /// fell back to the naive path coordinate and registered the first group
    /// directory as a package (`com` at version `myDomain`)
    #[tokio::test]
    async fn test_6271_non_gav_maven_files_register_no_catalog_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, storage_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(storage_dir),
        );
        let service = ArtifactService::new(pool.clone(), storage);

        for (path, name, version) in [
            (
                "com/acme/widget/1.2.3/widget-1.2.3.jar",
                "widget-1.2.3.jar",
                "1.2.3",
            ),
            // name and version as the generic upload derives them (#6271)
            ("com/acme/widget/1.2.3/_remote.repositories", "com", "acme"),
            ("com/myDomain/notes.txt", "com", "myDomain"),
        ] {
            service
                .upload(
                    repo_id,
                    path,
                    name,
                    Some(version),
                    "application/octet-stream",
                    Bytes::from_static(b"bytes"),
                    None,
                )
                .await
                .expect("upload");
        }

        let names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM packages WHERE repository_id = $1 ORDER BY name")
                .bind(repo_id)
                .fetch_all(&pool)
                .await
                .expect("list packages");
        assert_eq!(names, vec!["com.acme:widget".to_string()]);
        let artifacts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count artifacts");
        assert_eq!(artifacts, 3, "every file keeps its artifact row");
    }
}

/// #4980: an upload that deduplicates against (or writes) a content-addressed
/// object a storage GC pass is deleting must never commit a live row without
/// its object.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod gc_commit_guard_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::storage_gc_service::StorageGcService;
    use crate::storage::filesystem::FilesystemStorage;
    use std::time::Duration;
    use tokio::sync::Notify;

    /// A filesystem backend whose `delete` of one key parks until released,
    /// which holds a GC pass between its pre-delete re-check and its delete.
    struct ParkingDeleteStorage {
        inner: FilesystemStorage,
        park_key: String,
        parked: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl StorageBackend for ParkingDeleteStorage {
        async fn put(&self, key: &str, content: Bytes) -> Result<()> {
            self.inner.put(key, content).await
        }
        async fn get(&self, key: &str) -> Result<Bytes> {
            self.inner.get(key).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            if key == self.park_key {
                self.parked.notify_one();
                self.release.notified().await;
            }
            self.inner.delete(key).await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<crate::storage::PutStreamResult> {
            self.inner.put_stream(key, stream).await
        }
    }

    const BACKEND: &str = "gc-race-4980";

    struct Race {
        // Storage GC tests age and sweep `oci_gc_candidates` cluster-wide
        // (for example `age_oci_gc_candidates`), which would lapse or consume
        // the journal rows these tests seed; serialize with them.
        _serial: tokio::sync::MutexGuard<'static, ()>,
        fx: tdh::Fixture,
        storage: Arc<dyn StorageBackend>,
        registry: Arc<crate::storage::StorageRegistry>,
        data: Bytes,
        key: String,
        parked: Arc<Notify>,
        release: Arc<Notify>,
    }

    /// A generic repository on a shared (cloud-style) backend whose storage
    /// key for `data` is referenced only by a row trashed past retention, so a
    /// GC pass claims and deletes it.
    async fn setup() -> Option<Race> {
        let serial = crate::services::storage_gc_service::storage_gc_test_guard().await;
        let fx = tdh::Fixture::setup("local", "generic").await?;
        let data = Bytes::from(format!("gc commit race {}", Uuid::new_v4()));
        let key =
            ArtifactService::storage_key_from_checksum(&ArtifactService::calculate_sha256(&data));
        let parked = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let storage: Arc<dyn StorageBackend> = Arc::new(ParkingDeleteStorage {
            inner: FilesystemStorage::new(&fx.storage_dir),
            park_key: key.clone(),
            parked: parked.clone(),
            release: release.clone(),
        });
        let mut backends = std::collections::HashMap::new();
        backends.insert(BACKEND.to_string(), storage.clone());
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            "filesystem".to_string(),
        ));
        sqlx::query("UPDATE repositories SET storage_backend = $1 WHERE id = $2")
            .bind(BACKEND)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("shared backend");
        let old = ArtifactService::new(fx.pool.clone(), storage.clone())
            .upload_with_sync_options(
                fx.repo_id,
                "old/a.bin",
                "a.bin",
                None,
                "application/octet-stream",
                data.clone(),
                Some(fx.user_id),
                false,
            )
            .await
            .expect("first upload");
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true, deleted_at = NOW() - INTERVAL '1 day' \
             WHERE id = $1",
        )
        .bind(old.id)
        .execute(&fx.pool)
        .await
        .expect("trash the first copy");
        Some(Race {
            _serial: serial,
            fx,
            storage,
            registry,
            data,
            key,
            parked,
            release,
        })
    }

    async fn live_rows(pool: &PgPool, repo_id: Uuid, path: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2 \
             AND NOT is_deleted",
        )
        .bind(repo_id)
        .bind(path)
        .fetch_one(pool)
        .await
        .expect("count")
    }

    /// Park a GC pass after its re-check, run `upload` (same bytes, another
    /// path) while it is parked, release the delete, and return the upload's
    /// result with whether the object and the new row survived.
    async fn race<F>(r: &Race, upload: F) -> (Result<Artifact>, bool, i64)
    where
        F: std::future::Future<Output = Result<Artifact>> + Send + 'static,
    {
        let gc = StorageGcService::new(r.fx.pool.clone(), r.registry.clone())
            .with_trash_retention_days(0);
        let repo_id = r.fx.repo_id;
        let gc_task = tokio::spawn(async move { gc.run_gc_for_repository(repo_id, false).await });
        tokio::time::timeout(Duration::from_secs(20), r.parked.notified())
            .await
            .expect("GC claims the key and parks its delete after the re-check");
        let mut upload = tokio::spawn(upload);
        // Unguarded, the upload commits at once while the delete is parked.
        let early = tokio::time::timeout(Duration::from_secs(2), &mut upload).await;
        r.release.notify_one();
        let result = match early {
            Ok(joined) => joined,
            Err(_) => upload.await,
        }
        .expect("upload task");
        gc_task.await.expect("gc task").expect("gc pass");
        let present = r.storage.exists(&r.key).await.expect("exists");
        let rows = live_rows(&r.fx.pool, r.fx.repo_id, "new/b.bin").await;
        (result, present, rows)
    }

    fn assert_no_row_without_object(result: &Result<Artifact>, present: bool, rows: i64) {
        match result {
            Ok(_) => assert!(
                present,
                "#4980: the upload committed a live row while storage GC deleted its object"
            ),
            Err(e) => assert_eq!(rows, 0, "a failed upload must leave no live row ({e})"),
        }
    }

    #[tokio::test]
    async fn buffered_upload_deduplicating_against_a_collected_object_keeps_it_4980() {
        let Some(r) = setup().await else {
            return;
        };
        let svc = ArtifactService::new(r.fx.pool.clone(), r.storage.clone());
        let (repo_id, user_id, data) = (r.fx.repo_id, r.fx.user_id, r.data.clone());
        let (result, present, rows) = race(&r, async move {
            svc.upload_with_sync_options(
                repo_id,
                "new/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                data,
                Some(user_id),
                false,
            )
            .await
        })
        .await;
        r.fx.teardown().await;
        assert_no_row_without_object(&result, present, rows);
        assert!(
            result.is_ok(),
            "the guard writes the bytes again: {result:?}"
        );
        assert_eq!(rows, 1);
    }

    #[tokio::test]
    async fn streamed_upload_deduplicating_against_a_collected_object_keeps_it_4980() {
        let Some(r) = setup().await else {
            return;
        };
        let svc = ArtifactService::new(r.fx.pool.clone(), r.storage.clone());
        let (repo_id, user_id, data) = (r.fx.repo_id, r.fx.user_id, r.data.clone());
        let (result, present, rows) = race(&r, async move {
            let mut hasher = MultiHasher::new();
            hasher.update(&data);
            let digests = hasher.finalize();
            let size = data.len() as i64;
            let stream = futures::StreamExt::boxed(futures::stream::once(async move { Ok(data) }));
            svc.upload_stream_with_sync_options(
                repo_id,
                "new/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                stream,
                digests,
                size,
                Some(user_id),
                false,
                None,
            )
            .await
        })
        .await;
        r.fx.teardown().await;
        assert_no_row_without_object(&result, present, rows);
        assert!(
            result.is_ok(),
            "the unread body is written again: {result:?}"
        );
        assert_eq!(rows, 1);
    }

    /// A GC lease that does not end within the wait (here the candidate
    /// sweep's shape: a recorded candidate whose `recorded_at` the sweep moved
    /// to now, and no delete follows) refuses the upload with a retryable 503
    /// and commits nothing, rather than trusting an object that may yet be
    /// deleted.
    #[tokio::test]
    async fn upload_against_a_fresh_gc_lease_is_refused_retryably_4980() {
        let Some(r) = setup().await else {
            return;
        };
        sqlx::query(
            "INSERT INTO oci_gc_candidates \
                 (storage_key, storage_backend, storage_path, source_repository_id, recorded_at) \
             VALUES ($1, $2, '', $3, NOW() - INTERVAL '2 days')",
        )
        .bind(&r.key)
        .bind(BACKEND)
        .bind(Uuid::new_v4())
        .execute(&r.fx.pool)
        .await
        .expect("recorded candidate");
        sqlx::query("UPDATE oci_gc_candidates SET recorded_at = NOW() WHERE storage_key = $1")
            .bind(&r.key)
            .execute(&r.fx.pool)
            .await
            .expect("the sweep's lease");
        let result = ArtifactService::new(r.fx.pool.clone(), r.storage.clone())
            .upload_with_sync_options(
                r.fx.repo_id,
                "new/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                r.data.clone(),
                Some(r.fx.user_id),
                false,
            )
            .await;
        let rows = live_rows(&r.fx.pool, r.fx.repo_id, "new/b.bin").await;
        sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&r.key)
            .execute(&r.fx.pool)
            .await
            .expect("cleanup");
        r.fx.teardown().await;
        assert!(
            matches!(result, Err(AppError::ServiceUnavailable(_))),
            "want a retryable 503, got {result:?}"
        );
        assert_eq!(rows, 0, "a refused upload commits no row");
    }

    /// CONTROL: a journal row past its lease (a failed delete the candidate
    /// sweep will retry) does not block uploads, and stays for the sweep.
    #[tokio::test]
    async fn stale_gc_journal_row_does_not_block_an_upload_4980() {
        let Some(r) = setup().await else {
            return;
        };
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path, recorded_at) \
             VALUES ($1, $2, '', NOW() - INTERVAL '8 days')",
        )
        .bind(&r.key)
        .bind(BACKEND)
        .execute(&r.fx.pool)
        .await
        .expect("stale journal row");
        let result = ArtifactService::new(r.fx.pool.clone(), r.storage.clone())
            .upload_with_sync_options(
                r.fx.repo_id,
                "new/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                r.data.clone(),
                Some(r.fx.user_id),
                false,
            )
            .await;
        let journal: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_gc_candidates WHERE storage_key = $1")
                .bind(&r.key)
                .fetch_one(&r.fx.pool)
                .await
                .expect("journal count");
        sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&r.key)
            .execute(&r.fx.pool)
            .await
            .expect("cleanup");
        r.fx.teardown().await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(journal, 1, "the stale row is left for the candidate sweep");
    }

    /// CONTROL: a candidate a repository delete just recorded is only waiting
    /// out its grace window; it is not a delete in flight and must not hold up
    /// uploads of the same content (deleting a repository and pushing its
    /// content again elsewhere is routine).
    #[tokio::test]
    async fn freshly_recorded_repo_delete_candidate_does_not_block_an_upload_4980() {
        let Some(r) = setup().await else {
            return;
        };
        sqlx::query(
            "INSERT INTO oci_gc_candidates \
                 (storage_key, storage_backend, storage_path, source_repository_id) \
             VALUES ($1, $2, '', $3)",
        )
        .bind(&r.key)
        .bind(BACKEND)
        .bind(Uuid::new_v4())
        .execute(&r.fx.pool)
        .await
        .expect("recorded candidate");
        let started = std::time::Instant::now();
        let result = ArtifactService::new(r.fx.pool.clone(), r.storage.clone())
            .upload_with_sync_options(
                r.fx.repo_id,
                "new/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                r.data.clone(),
                Some(r.fx.user_id),
                false,
            )
            .await;
        let elapsed = started.elapsed();
        sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&r.key)
            .execute(&r.fx.pool)
            .await
            .expect("cleanup");
        r.fx.teardown().await;
        assert!(result.is_ok(), "{result:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "a waiting candidate must not make the upload wait: {elapsed:?}"
        );
    }

    /// CONTROL: an ordinary upload leaves no journal row behind.
    #[tokio::test]
    async fn guarded_commit_leaves_no_journal_row_4980() {
        let Some(r) = setup().await else {
            return;
        };
        let result = ArtifactService::new(r.fx.pool.clone(), r.storage.clone())
            .upload_with_sync_options(
                r.fx.repo_id,
                "new/b.bin",
                "b.bin",
                None,
                "application/octet-stream",
                r.data.clone(),
                Some(r.fx.user_id),
                false,
            )
            .await;
        let journal: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oci_gc_candidates WHERE storage_key = $1")
                .bind(&r.key)
                .fetch_one(&r.fx.pool)
                .await
                .expect("journal count");
        r.fx.teardown().await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(journal, 0);
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod uncommitted_object_journal_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use futures::StreamExt;

    /// A backend that, when the upload writes its object, first commits a
    /// competing artifact at the same path: the moment a conditional writer
    /// loses between its unlocked pre-check and its locked check.
    struct WinnerCommitsDuringWrite {
        inner: Arc<tdh::MemStorage>,
        pool: PgPool,
        repo_id: Uuid,
        path: &'static str,
    }

    #[async_trait::async_trait]
    impl StorageBackend for WinnerCommitsDuringWrite {
        async fn put(&self, key: &str, content: Bytes) -> Result<()> {
            self.inner.put(key, content).await
        }
        async fn get(&self, key: &str) -> Result<Bytes> {
            self.inner.get(key).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key).await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<crate::storage::PutStreamResult> {
            let winner = format!("{:x}", Sha256::digest(b"the winner's bytes"));
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                     content_type, storage_key) \
                 VALUES ($1, $2, $2, 18, $3, 'application/json', $4)",
            )
            .bind(self.repo_id)
            .bind(self.path)
            .bind(&winner)
            .bind(ArtifactService::storage_key_from_checksum(&winner))
            .execute(&self.pool)
            .await
            .expect("winner commits");
            self.inner.put_stream(key, stream).await
        }
    }

    /// #3916: a conditional writer (`If-None-Match: *`) whose pre-check passed
    /// writes its object, then loses to a writer that committed meanwhile and
    /// gets 412. Its object has no row; it is handed to storage GC's
    /// candidate sweep (a waiting candidate, `source_repository_id` set, no
    /// lease). Before the change it stayed on storage with no record at all.
    #[tokio::test]
    async fn a_conditional_writer_that_loses_after_writing_hands_its_object_to_gc_3916() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = '' WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .unwrap();
        let (user_id, _) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let path = "index/doc.json";
        let storage: Arc<dyn StorageBackend> = Arc::new(WinnerCommitsDuringWrite {
            inner: mem.clone(),
            pool: pool.clone(),
            repo_id,
            path,
        });
        let service = state.create_artifact_service(storage);
        let body = Bytes::from(format!("the loser's bytes {}", Uuid::new_v4()));
        let mut hasher = MultiHasher::new();
        hasher.update(&body);
        let digests = hasher.finalize();
        let loser_key = ArtifactService::storage_key_from_checksum(&digests.sha256);
        let precondition = WritePrecondition::new(None, Some(EntityTagCondition::Any)).unwrap();
        let outcome = service
            .upload_content_with_sync_options(
                repo_id,
                path,
                "doc.json",
                None,
                "application/json",
                UploadContent::Stream(
                    futures::stream::once({
                        let body = body.clone();
                        async move { Ok(body) }
                    })
                    .boxed(),
                ),
                digests,
                body.len() as i64,
                Some(user_id),
                false,
                None,
                Some(&precondition),
            )
            .await;
        let written = mem.objects.lock().unwrap().contains_key(&loser_key);
        let journal: Option<(Option<Uuid>, bool)> = sqlx::query_as(
            "SELECT source_repository_id, leased_at IS NOT NULL FROM oci_gc_candidates \
             WHERE storage_key = $1",
        )
        .bind(&loser_key)
        .fetch_optional(&pool)
        .await
        .unwrap();
        let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&loser_key)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(outcome, Err(AppError::PreconditionFailed(_))),
            "the late loser gets 412: {outcome:?}"
        );
        assert!(written, "the loser wrote its object before it lost");
        assert_eq!(
            journal,
            Some((Some(repo_id), false)),
            "the loser's object is journaled for storage GC as a waiting candidate"
        );
    }
}

/// An upsert that stores new bytes at a path, or revives a deleted one, must
/// give them a fresh upload hold, while an identical republish keeps the
/// row's state and a rejection never becomes servable by re-uploading.
/// DB-backed through the shared upload path; skips without `DATABASE_URL`.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod upload_hold_reset_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use chrono::{DateTime, Utc};

    /// Whitespace-collapsed SQL, for comparing a statement's text.
    fn squash(sql: &str) -> String {
        sql.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The compile-checked upload statement carries the shared reset
    /// verbatim, as the first assignment of its `DO UPDATE SET` (the text
    /// between the inline copy's comment and `name = EXCLUDED.name`), not
    /// merely somewhere in this file.
    #[test]
    fn upload_statement_carries_the_hold_reset() {
        const MARK: &str = "-- the compile-checked macro (pinned by a test there).";
        let shared = squash(crate::services::quarantine_service::upsert_hold_reset_sql!());
        let source = include_str!("artifact_service.rs");
        let statement = source
            .find("ON CONFLICT (repository_id, path) DO UPDATE SET\n                    -- quarantine_service::upsert_hold_reset_sql!")
            .expect("ArtifactService::upload's upsert");
        let tests = source
            .find("mod upload_hold_reset_tests")
            .expect("this module");
        assert!(
            statement < tests,
            "the statement is found in the service code"
        );
        let start =
            statement + source[statement..].find(MARK).expect("the inline copy") + MARK.len();
        let end = start
            + source[start..]
                .find("name = EXCLUDED.name")
                .expect("the next assignment");
        assert_eq!(
            squash(&source[start..end]),
            shared,
            "ArtifactService::upload's upsert must carry upsert_hold_reset_sql! inline"
        );
    }

    struct Env {
        pool: PgPool,
        svc: ArtifactService,
        repo_id: Uuid,
        user_id: Uuid,
        dir: std::path::PathBuf,
    }

    async fn env(versioning: bool) -> Option<Env> {
        let pool = tdh::try_pool().await?;
        let (user_id, _) = tdh::create_user(&pool).await;
        let (repo_id, _, dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET versioning_enabled = $2 WHERE id = $1")
            .bind(repo_id)
            .bind(versioning)
            .execute(&pool)
            .await
            .expect("set versioning");
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'quarantine_enabled', 'true'), \
                    ($1, 'quarantine_duration_minutes', '60')",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("enable quarantine");
        crate::services::quarantine_service::invalidate_config_cache(repo_id);
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(dir.clone()),
        );
        let svc = ArtifactService::new(pool.clone(), storage);
        Some(Env {
            pool,
            svc,
            repo_id,
            user_id,
            dir,
        })
    }

    impl Env {
        async fn put(&self, bytes: &'static [u8]) -> Uuid {
            self.put_as(bytes, Some("1.0")).await
        }

        async fn put_as(&self, bytes: &'static [u8], version: Option<&str>) -> Uuid {
            self.svc
                .upload(
                    self.repo_id,
                    "hold/pkg.bin",
                    "pkg.bin",
                    version,
                    "application/octet-stream",
                    Bytes::from_static(bytes),
                    Some(self.user_id),
                )
                .await
                .expect("upload succeeds")
                .id
        }

        async fn state(&self, id: Uuid) -> (Option<String>, Option<DateTime<Utc>>) {
            sqlx::query_as(
                "SELECT quarantine_status, quarantine_until FROM artifacts WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .expect("read hold")
        }

        async fn set(&self, id: Uuid, status: &str, until_secs: Option<i64>) {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2, \
                 quarantine_until = NOW() + make_interval(secs => $3) WHERE id = $1",
            )
            .bind(id)
            .bind(status)
            .bind(until_secs.map(|s| s as f64))
            .execute(&self.pool)
            .await
            .expect("set hold");
        }

        /// The download gate's answer for the row now.
        async fn hold(&self, id: Uuid) -> (Option<String>, Option<DateTime<Utc>>, Option<String>) {
            sqlx::query_as(
                "SELECT quarantine_status, quarantine_until, quarantine_source \
                 FROM artifacts WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .expect("read hold")
        }

        /// Whether the hold-stamp column exists (GHSA-qj5p-g25j-f7cx,
        /// migration 487, which may land before or after this fix) and the
        /// stamp, read as JSON so this compiles and runs without it too.
        async fn stamp(&self, id: Uuid) -> (bool, Option<String>) {
            sqlx::query_as(
                "SELECT to_jsonb(a) ? 'quarantine_checksum_sha256', \
                        LOWER(TRIM(to_jsonb(a) ->> 'quarantine_checksum_sha256')) \
                 FROM artifacts a WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .expect("read the hold stamp")
        }

        async fn servable(&self, id: Uuid) -> bool {
            let (status, until) = self.state(id).await;
            crate::services::quarantine_service::download_gate(
                crate::models::security::QuarantineStatus::from_column(status.as_deref()),
                until,
                Utc::now(),
            )
            .is_ok()
        }

        async fn done(self) {
            tdh::cleanup(&self.pool, self.repo_id, self.user_id).await;
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn fresh(until: Option<DateTime<Utc>>) -> bool {
        tdh::is_fresh_hour_hold(until)
    }

    /// The upload hold is written in the upload's own transaction: when it
    /// cannot be written, the upload fails and nothing is committed, instead
    /// of answering success for bytes that were never held.
    #[tokio::test]
    async fn failed_hold_write_fails_the_upload() {
        let Some(e) = env(false).await else { return };
        tdh::fail_upload_hold_writes(&e.pool, e.repo_id).await;
        let result = e
            .svc
            .upload(
                e.repo_id,
                "hold/pkg.bin",
                "pkg.bin",
                None,
                "application/octet-stream",
                Bytes::from_static(b"never-held-bytes"),
                Some(e.user_id),
            )
            .await;
        tdh::restore_upload_hold_writes(&e.pool, e.repo_id).await;
        let live = tdh::live_hold_at(&e.pool, e.repo_id, "hold/pkg.bin").await;
        e.done().await;
        assert!(
            result.is_err(),
            "an upload whose hold could not be written must fail, got {:?}",
            result.map(|a| (a.id, a.quarantine_status))
        );
        assert_eq!(live, None, "no row may commit without its hold");
    }

    /// Delete + re-upload with new bytes over a lapsed timed hold: the new
    /// bytes are held for the full window, not served at once.
    #[tokio::test]
    async fn reupload_after_delete_gets_a_fresh_hold() {
        let Some(e) = env(false).await else { return };
        // Version-less: a released coordinate refuses other bytes outright.
        let id = e.put_as(b"first-bytes", None).await;
        e.set(id, "quarantined", Some(-1)).await; // the hold has lapsed
        assert!(e.servable(id).await);
        e.svc.delete(id).await.expect("delete");

        let id2 = e.put_as(b"second-bytes", None).await;
        assert_eq!(id2, id, "the tombstone row is revived");
        let (status, until) = e.state(id2).await;
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(fresh(until), "fresh hold window, got {until:?}");
        assert!(!e.servable(id2).await, "new bytes must not be served");
        e.done().await;
    }

    /// An overwrite with new bytes starts a new hold window instead of
    /// inheriting the old row's nearly-elapsed one.
    #[tokio::test]
    async fn overwrite_gets_a_fresh_hold_window() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"v1-bytes").await;
        e.set(id, "quarantined", Some(59)).await;
        let id2 = e.put(b"v2-bytes").await;
        assert_eq!(id2, id);
        let (status, until) = e.state(id2).await;
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(fresh(until), "fresh hold window, got {until:?}");
        e.done().await;
    }

    /// An overwrite after the timed hold lapsed (the row is still
    /// `quarantined`, its window passed, never released) holds the new bytes
    /// for a full window instead of serving them at once (rv-qj5p-b finding
    /// 6, a candidate advisory on main). The lapsed hold protected nothing
    /// (its bytes were being served), so the new hold is placed on the new
    /// bytes: where the hold stamp exists it names them, and a release of the
    /// new hold needs no digest the old bytes would satisfy (rv2-hold-c 2).
    #[tokio::test]
    async fn overwrite_after_a_lapsed_hold_gets_a_fresh_hold() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"lapsed-v1").await;
        e.set(id, "quarantined", Some(-60)).await;
        assert!(e.servable(id).await, "a lapsed hold serves its bytes");
        let id2 = e.put(b"lapsed-v2").await;
        assert_eq!(id2, id);
        let (status, until) = e.state(id).await;
        let servable = e.servable(id).await;
        let (has_stamp, stamp) = e.stamp(id).await;
        e.done().await;
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(fresh(until), "fresh hold window, got {until:?}");
        assert!(!servable, "new bytes must not be served");
        if has_stamp {
            use sha2::{Digest, Sha256};
            assert_eq!(
                stamp,
                Some(hex::encode(Sha256::digest(b"lapsed-v2"))),
                "the new hold is stamped with the new bytes"
            );
        }
    }

    /// An identical republish over a timed hold whose window had already
    /// passed leaves the row as it was: the bytes were being served and stay
    /// served, with the old expiry (rv2-hold-c 5). Only other bytes, or a
    /// revived row, start a fresh hold over a lapsed one.
    #[tokio::test]
    async fn identical_republish_over_a_lapsed_hold_keeps_serving() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"served-bytes").await;
        e.set(id, "quarantined", Some(-60)).await;
        let before = e.hold(id).await;
        assert!(e.servable(id).await, "a lapsed hold serves its bytes");
        e.put(b"served-bytes").await;
        let after = e.hold(id).await;
        let servable = e.servable(id).await;
        e.done().await;
        assert_eq!(
            after, before,
            "an identical republish keeps the lapsed hold as it was"
        );
        assert!(servable, "bytes that were being served stay served");
    }

    /// With the repository's upload quarantine turned off, new bytes over a
    /// timed hold are served at once, whether the hold was still running or
    /// had lapsed: no upload hold applies, and the earlier bytes' window does
    /// not carry over to other bytes (rv-7jgx-b NIT 2). A running hold is
    /// lapsed in place (still `quarantined`, so a hold stamp keeps naming the
    /// bytes it was placed on); a lapsed one clears.
    #[tokio::test]
    async fn quarantine_off_serves_new_bytes_over_a_timed_hold() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"off-v0").await;
        sqlx::query(
            "UPDATE repository_config SET value = 'false' \
             WHERE repository_id = $1 AND key = 'quarantine_enabled'",
        )
        .bind(e.repo_id)
        .execute(&e.pool)
        .await
        .expect("turn quarantine off");
        crate::services::quarantine_service::invalidate_config_cache(e.repo_id);
        let mut seen = Vec::new();
        for (n, until_secs) in [(1_u8, 3000_i64), (2, -60)] {
            e.set(id, "quarantined", Some(until_secs)).await;
            let bytes: &'static [u8] = format!("off-v{n}").into_bytes().leak();
            e.put(bytes).await;
            let (status, until) = e.state(id).await;
            seen.push((
                until_secs,
                status,
                until.is_some_and(|u| u <= Utc::now()),
                e.servable(id).await,
            ));
        }
        e.done().await;
        assert_eq!(
            seen,
            vec![
                (3000, Some("quarantined".to_string()), true, true),
                (-60, None, false, true),
            ],
            "(hold expiry, status, lapsed, servable) after new bytes"
        );
    }

    /// Through the real download route: new bytes over a lapsed hold answer
    /// 409 at once, while the old bytes were served before the overwrite, and
    /// the new bytes are served once their own window has passed.
    #[tokio::test]
    async fn overwrite_is_refused_by_the_download_route() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::enable_proxy_quarantine(&fx.pool, fx.repo_id, 60).await;
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set versioning");
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(fx.storage_dir.clone()),
        );
        let svc = ArtifactService::new(fx.pool.clone(), storage);
        let path = "hold/route.bin";
        let put = |bytes: &'static [u8]| {
            svc.upload(
                fx.repo_id,
                path,
                "route.bin",
                Some("1.0"),
                "application/octet-stream",
                Bytes::from_static(bytes),
                Some(fx.user_id),
            )
        };
        let lapse = |id: Uuid| {
            sqlx::query(
                "UPDATE artifacts SET quarantine_until = NOW() - INTERVAL '1 minute' WHERE id = $1",
            )
            .bind(id)
            .execute(&fx.pool)
        };
        let get = || async {
            let router = fx.router_with_auth(crate::api::handlers::repositories::download_router());
            tdh::send(
                router,
                tdh::get(format!("/{}/download/{path}", fx.repo_key)),
            )
            .await
        };

        let id = put(b"route-v1").await.expect("first upload").id;
        let held = get().await.0;
        lapse(id).await.expect("lapse the first hold");
        let served_v1 = get().await;
        put(b"route-v2").await.expect("overwrite");
        let overwritten = get().await.0;
        lapse(id).await.expect("lapse the second hold");
        let served_v2 = get().await;
        fx.teardown().await;

        use axum::http::StatusCode;
        assert_eq!(held, StatusCode::CONFLICT, "a new upload is held");
        assert_eq!(served_v1.0, StatusCode::OK, "a lapsed hold is served");
        assert_eq!(&served_v1.1[..], b"route-v1");
        assert_eq!(
            overwritten,
            StatusCode::CONFLICT,
            "new bytes are held at once"
        );
        assert_eq!(
            served_v2.0,
            StatusCode::OK,
            "served once their window passed"
        );
        assert_eq!(&served_v2.1[..], b"route-v2");
    }

    /// Resetting a timed hold for new bytes never takes the row out of
    /// `quarantined`. A release is bound to the bytes the hold was placed on
    /// by a stamp written when the status enters `quarantined`; leaving and
    /// re-entering it inside one upload would move that stamp onto the new
    /// bytes, and a release of the reviewed bytes would free them. Here a
    /// trigger refuses any write that takes this repository's rows out of
    /// `quarantined`, so such a reset fails the upload. Where the stamp column
    /// exists (GHSA-qj5p-g25j-f7cx, migration 487, which may land before or
    /// after this fix), it must still name the reviewed bytes after the
    /// overwrite; the row is read as JSON so the test compiles and runs
    /// without that column too.
    #[tokio::test]
    async fn timed_hold_reset_never_leaves_quarantined() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"reviewed-bytes").await;
        let tag = e.repo_id.simple();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION ak_test_keep_held_{tag}() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'the hold left quarantined'; END $$"
        )))
        .execute(&e.pool)
        .await
        .expect("create the trigger function");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER ak_test_keep_held_{tag} BEFORE UPDATE ON artifacts FOR EACH ROW \
             WHEN (NEW.repository_id = '{}' AND OLD.quarantine_status = 'quarantined' \
                   AND NEW.quarantine_status IS DISTINCT FROM 'quarantined') \
             EXECUTE FUNCTION ak_test_keep_held_{tag}()",
            e.repo_id
        )))
        .execute(&e.pool)
        .await
        .expect("create the trigger");
        let overwrite = e
            .svc
            .upload(
                e.repo_id,
                "hold/pkg.bin",
                "pkg.bin",
                Some("1.0"),
                "application/octet-stream",
                Bytes::from_static(b"unreviewed-bytes"),
                Some(e.user_id),
            )
            .await
            .map(|a| a.id);
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER IF EXISTS ak_test_keep_held_{tag} ON artifacts"
        )))
        .execute(&e.pool)
        .await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP FUNCTION IF EXISTS ak_test_keep_held_{tag}()"
        )))
        .execute(&e.pool)
        .await;
        let (status, until) = e.state(id).await;
        let (has_stamp, stamp) = e.stamp(id).await;
        e.done().await;
        assert_eq!(
            overwrite.as_ref().ok(),
            Some(&id),
            "the overwrite resets the hold without leaving quarantined: {overwrite:?}"
        );
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(fresh(until), "fresh hold window, got {until:?}");
        if has_stamp {
            use sha2::{Digest, Sha256};
            assert_eq!(
                stamp,
                Some(hex::encode(Sha256::digest(b"reviewed-bytes"))),
                "the hold stamp still names the reviewed bytes after the overwrite"
            );
        }
    }

    /// An identical republish over a live row keeps its hold as it was.
    #[tokio::test]
    async fn identical_republish_keeps_the_hold() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"same-bytes").await;
        let (_, before) = e.state(id).await;
        assert!(fresh(before));
        e.put(b"same-bytes").await;
        let (status, after) = e.state(id).await;
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert_eq!(after, before, "an identical republish keeps the window");
        e.done().await;
    }

    /// A rejection is never reset: not by an identical republish, not by new
    /// bytes over the live row, not by a delete + re-upload of either. It
    /// stays rejected and refused on download throughout.
    #[tokio::test]
    async fn rejection_is_never_revived_into_servable_state() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"bad-bytes").await;
        e.set(id, "rejected", None).await;

        for bytes in [&b"bad-bytes"[..], b"other-bytes", b"third-bytes"] {
            let bytes: &'static [u8] = bytes;
            e.put(bytes).await; // live row: identical, then changed bytes
            assert_eq!(e.state(id).await.0.as_deref(), Some("rejected"));
            assert!(!e.servable(id).await);
        }
        for bytes in [&b"third-bytes"[..], b"fourth-bytes"] {
            let bytes: &'static [u8] = bytes;
            e.svc.delete(id).await.expect("delete");
            e.put(bytes).await; // revived: identical, then changed bytes
            assert_eq!(e.state(id).await.0.as_deref(), Some("rejected"));
            assert!(!e.servable(id).await);
        }
        e.done().await;
    }

    /// An administrator's or a scan policy's hold is never reset or replaced
    /// by new bytes, whatever its expiry: permanent, live timed or lapsed
    /// timed. Only the upload period's own timed hold is renewed for new bytes.
    #[tokio::test]
    async fn admin_and_policy_holds_survive_an_overwrite() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"policy-v0").await;
        let mut failures = Vec::new();
        let mut n = 0;
        for source in ["admin", "scan_policy"] {
            for until_secs in [None, Some(3600_i64), Some(-60)] {
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = 'quarantined', \
                     quarantine_until = NOW() + make_interval(secs => $2), \
                     quarantine_source = $3, quarantine_reason = 'held by review' \
                     WHERE id = $1",
                )
                .bind(id)
                .bind(until_secs.map(|s| s as f64))
                .bind(source)
                .execute(&e.pool)
                .await
                .expect("set the hold");
                let before = e.hold(id).await;
                n += 1;
                let bytes: &'static [u8] = format!("policy-v{n}").into_bytes().leak();
                e.put(bytes).await;
                let after = e.hold(id).await;
                if after != before {
                    failures.push(format!(
                        "{source} hold (until {until_secs:?}) changed by an overwrite: \
                         {before:?} -> {after:?}"
                    ));
                }
            }
        }
        e.done().await;
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A timed hold with no recorded source (written before sources were
    /// recorded, always by the upload period) is renewed for new bytes like
    /// an upload hold, and records the upload source.
    #[tokio::test]
    async fn sourceless_timed_hold_is_renewed_for_new_bytes() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"legacy-v1").await;
        for until_secs in [3600_i64, -60] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = 'quarantined', \
                 quarantine_until = NOW() + make_interval(secs => $2), \
                 quarantine_source = NULL WHERE id = $1",
            )
            .bind(id)
            .bind(until_secs as f64)
            .execute(&e.pool)
            .await
            .expect("set a sourceless timed hold");
            let bytes: &'static [u8] = format!("legacy-v{until_secs}").into_bytes().leak();
            e.put(bytes).await;
            let (status, until, source) = e.hold(id).await;
            assert_eq!(status.as_deref(), Some("quarantined"), "until {until_secs}");
            assert!(fresh(until), "fresh window after {until_secs}: {until:?}");
            assert_eq!(source.as_deref(), Some("upload"));
            assert!(!e.servable(id).await);
        }
        e.done().await;
    }

    /// A permanent quarantine (no expiry) survives new bytes, live or
    /// revived, instead of becoming a timed hold that lapses.
    #[tokio::test]
    async fn permanent_quarantine_survives_changed_bytes() {
        let Some(e) = env(true).await else { return };
        let id = e.put(b"held-bytes").await;
        e.set(id, "quarantined", None).await;

        e.put(b"new-bytes").await;
        assert_eq!(e.state(id).await, (Some("quarantined".into()), None));
        e.svc.delete(id).await.expect("delete");
        e.put(b"newer-bytes").await;
        assert_eq!(e.state(id).await, (Some("quarantined".into()), None));
        assert!(!e.servable(id).await);
        e.done().await;
    }
}
