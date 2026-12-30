//! Backup and restore service.
//!
//! Handles full and incremental backups of the registry data and artifacts.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures::stream::BoxStream;
use futures::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::io::{Read, Write};
use std::sync::Arc;
use tar::{Archive, Builder};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio_util::io::{ReaderStream, StreamReader, SyncIoBridge};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::services::audit_service::{AuditAction, AuditEntry, AuditService, ResourceType};
use crate::services::metrics_service;
use crate::services::storage_service::StorageService;
use crate::storage::{StorageLocation, StorageRegistry};
use crate::util::bounded_archive;

/// Backup status
#[derive(Debug, Clone, Copy, PartialEq, sqlx::Type, Serialize, Deserialize)]
#[sqlx(type_name = "backup_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum BackupStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

impl std::fmt::Display for BackupStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackupStatus::Pending => write!(f, "pending"),
            BackupStatus::InProgress => write!(f, "in_progress"),
            BackupStatus::Completed => write!(f, "completed"),
            BackupStatus::Failed => write!(f, "failed"),
            BackupStatus::Cancelled => write!(f, "cancelled"),
        }
    }
}

/// Backup type
#[derive(Debug, Clone, Copy, PartialEq, sqlx::Type, Serialize, Deserialize)]
#[sqlx(type_name = "backup_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum BackupType {
    Full,
    Incremental,
    Metadata,
}

/// Backup record
#[derive(Debug)]
pub struct Backup {
    pub id: Uuid,
    pub backup_type: BackupType,
    pub status: BackupStatus,
    pub storage_path: Option<String>,
    pub size_bytes: Option<i64>,
    pub artifact_count: Option<i64>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    /// SHA-256 over the archive's payload entries, recorded at capture time
    /// and verified before any row of a restore is ingested (#3373).
    ///
    /// The anchor lives here, on the row, and not only in the archive's own
    /// manifest: an expected digest that travels inside the file it
    /// authenticates can be rewritten by whoever rewrote the file. `NULL`
    /// means the archive predates this column, in which case the restore falls
    /// back to the manifest's own checksum and refuses outright if there is
    /// none — see [`verify_archive_integrity`].
    pub payload_checksum: Option<String>,
}

/// Backup manifest stored in each backup
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: String,
    pub backup_id: Uuid,
    pub backup_type: BackupType,
    pub created_at: DateTime<Utc>,
    pub database_tables: Vec<String>,
    /// Number of artifact objects whose bytes were successfully read and are
    /// present in the archive.
    pub artifact_count: i64,
    /// Number of enumerated artifact objects whose bytes could **not** be read
    /// and are therefore absent from the archive (#3170).
    ///
    /// Recorded so an existing archive can be audited without re-running the
    /// backup, and so [`BackupService::restore`] can refuse to present an
    /// incomplete archive as a clean restore. Defaults to `0` when absent so
    /// archives written before this field existed still deserialize.
    #[serde(default)]
    pub artifacts_unreadable: i64,
    pub total_size_bytes: i64,
    pub checksum: String,
    /// What this archive carries and what it does NOT (#5654).
    ///
    /// Defaults to empty for archives written before the field existed;
    /// those were produced by the same exporter, so a restore falls back to
    /// [`EXCLUDED_CATEGORIES`] to describe what they lack.
    #[serde(default)]
    pub contents: BackupContents,
}

/// The data a backup archive covers, stated outright so a "full" backup can
/// no longer be mistaken for a copy of the whole server (#5654).
///
/// Every backup type captures the tables in [`ALLOWED_EXPORT_TABLES`] and the
/// content tables of `backup_service/content_tables.rs` (Docker/OCI images,
/// groups, webhooks, settings, scan data), plus (for full and incremental
/// backups) the bytes those `artifacts` and `oci_blobs` rows point at.
/// Everything else on the server is left out, and this records exactly what.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BackupContents {
    /// Whether the archive carries artifact bytes (`artifacts/<key>`
    /// entries). `false` for a metadata backup.
    #[serde(default)]
    pub artifact_bytes: bool,
    /// The kinds of data this archive does NOT contain, by category.
    #[serde(default)]
    pub excluded: Vec<ExcludedContent>,
    /// Every table on the source database that is not in the archive, read
    /// from the catalog at backup time so the list is exact.
    #[serde(default)]
    pub excluded_tables: Vec<String>,
    /// Keys of the repositories in scope that hold Docker/OCI images. Since
    /// #5654 their manifests, blobs, tags and manifest index are all in the
    /// archive; the list names what a restore brings back.
    #[serde(default)]
    pub oci_repositories: Vec<String>,
}

/// One category of data a backup archive does not contain (#5654).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExcludedContent {
    pub category: String,
    pub description: String,
    /// The source tables behind this category that exist on the server.
    #[serde(default)]
    pub tables: Vec<String>,
}

/// The categories of data no backup type captures (#5654), with the tables
/// behind each. Tables not named here are still listed, exactly, in
/// [`BackupContents::excluded_tables`]; these are the ones an operator is
/// most likely to assume a "full" backup includes.
///
/// Docker/OCI images, groups, webhooks, admin settings and scan data are
/// captured (see `backup_service/content_tables.rs`); what is left here is
/// history or derived state.
const EXCLUDED_CATEGORIES: &[(&str, &str, &[&str])] = &[
    (
        "webhook_deliveries",
        "Webhook delivery history and retry queue. Webhooks and their signing keys are \
         captured.",
        &["webhook_deliveries"],
    ),
    (
        "proxy_scan_data",
        "Scan verdicts of objects cached from upstreams. The proxy cache itself is not backed \
         up, so these are recomputed when the objects are fetched again.",
        &[
            "proxy_scan_results",
            "proxy_scan_findings",
            "proxy_scan_packages",
        ],
    ),
    (
        "package_metadata",
        "Package and version indexes, per-artifact metadata and npm dist-tags.",
        &[
            "packages",
            "package_versions",
            "artifact_metadata",
            "npm_dist_tags",
        ],
    ),
    (
        "signing_keys",
        "Repository signing keys and signing configuration.",
        &["signing_keys", "repository_signing_config"],
    ),
];

/// Categories an archive written before #5654 also lacks: that exporter did
/// not capture images, groups, webhooks, settings or scan data.
const LEGACY_EXCLUDED_CATEGORIES: &[&str] =
    &["oci_images", "groups", "webhooks", "settings", "scan_data"];

/// Category reported for a metadata backup, which carries no artifact bytes.
const ARTIFACT_BYTES_CATEGORY: &str = "artifact_bytes";

/// Describe what a backup of `backup_type` leaves out (#5654), given the
/// tables that exist on the source database (`catalog`).
///
/// A category is reported with only the tables the server actually has, and
/// dropped when it has none of them, so the manifest never names a table the
/// source did not have.
fn excluded_content(catalog: &[String], backup_type: BackupType) -> Vec<ExcludedContent> {
    let mut excluded = Vec::new();
    if !backup_includes_artifact_bytes(backup_type) {
        excluded.push(ExcludedContent {
            category: ARTIFACT_BYTES_CATEGORY.to_string(),
            description: "Artifact content: a metadata backup carries the database rows only."
                .to_string(),
            tables: Vec::new(),
        });
    }
    for (category, description, tables) in EXCLUDED_CATEGORIES {
        let present: Vec<String> = tables
            .iter()
            .filter(|t| catalog.iter().any(|c| c == *t))
            .map(|t| t.to_string())
            .collect();
        if present.is_empty() {
            continue;
        }
        excluded.push(ExcludedContent {
            category: category.to_string(),
            description: description.to_string(),
            tables: present,
        });
    }
    excluded
}

/// The tables of `catalog` a backup does not export (#5654), sorted.
fn excluded_tables(catalog: &[String]) -> Vec<String> {
    let mut tables: Vec<String> = catalog
        .iter()
        .filter(|t| {
            !ALLOWED_EXPORT_TABLES.contains(&t.as_str()) && !content_tables::is_content_table(t)
        })
        .cloned()
        .collect();
    tables.sort();
    tables.dedup();
    tables
}

/// Metadata key that opts a backup in to completing despite unreadable
/// artifact bytes (#3170).
///
/// Absent/false — the default — means a backup that cannot read an artifact's
/// bytes FAILS. Partial backups remain possible, but only as an explicit
/// operator choice, never as a silent default.
const ALLOW_PARTIAL_ARTIFACTS_KEY: &str = "allow_partial_artifacts";

/// Whether the backup's metadata opts in to a partial (best-effort) archive.
fn allow_partial_artifacts(metadata: Option<&serde_json::Value>) -> bool {
    metadata
        .and_then(|m| m.get(ALLOW_PARTIAL_ARTIFACTS_KEY))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Build the operator-facing message for a backup that could not read every
/// artifact's bytes (#3170).
///
/// Names the affected keys (capped, with an overflow count) so the job's
/// `error_message` is actionable without trawling logs.
fn unreadable_artifacts_message(unreadable: &[(String, String)]) -> String {
    const MAX_LISTED: usize = 5;
    let listed = unreadable
        .iter()
        .take(MAX_LISTED)
        .map(|(key, err)| format!("{key} ({err})"))
        .collect::<Vec<_>>()
        .join("; ");
    let overflow = unreadable.len().saturating_sub(MAX_LISTED);
    let suffix = if overflow > 0 {
        format!(" and {overflow} more")
    } else {
        String::new()
    };
    format!(
        "backup is missing artifact content: {} artifact object(s) could not be read: {}{}. \
         The archive does NOT contain these bytes. Set `{}` in the backup metadata to accept \
         a partial archive deliberately.",
        unreadable.len(),
        listed,
        suffix,
        ALLOW_PARTIAL_ARTIFACTS_KEY
    )
}

/// Request to create a backup
#[derive(Debug)]
pub struct CreateBackupRequest {
    pub backup_type: BackupType,
    pub repository_ids: Option<Vec<Uuid>>,
    /// Optional list of repository ids to exclude from the backup (#2772).
    ///
    /// Airgapped/bandwidth-limited deployments use this to keep specific
    /// repositories out of full and incremental backups. When `None` or
    /// empty no repositories are excluded, so existing behavior is unchanged.
    /// When an explicit include list is also supplied the excluded ids are
    /// removed from it; otherwise every repository except the excluded ones
    /// is backed up.
    pub exclude_repository_ids: Option<Vec<Uuid>>,
    /// Optional lower bound on artifact modification time (#2789).
    ///
    /// When set, only artifacts whose `updated_at >= since` are included in the
    /// backup, letting operators capture just the changes made from a given
    /// date/timestamp to now (an incremental "since this point" backup). When
    /// `None` every artifact is included, so full and incremental backups behave
    /// exactly as before.
    pub since: Option<DateTime<Utc>>,
    pub created_by: Option<Uuid>,
    /// Optional operator-supplied name/label for the archive (#2790).
    ///
    /// When set it becomes the identifying part of the archive filename;
    /// when `None` the historical `{uuid}` name is used, so existing
    /// deployments are unaffected.
    pub name: Option<String>,
}

/// The outcome of a backup run that actually executed.
///
/// A run that reaches a terminal state — including a FAILED one — is a fact
/// about the *backup*, recorded on the backup row as `status` plus
/// `error_message`. It is not a fact about the request that triggered it.
/// [`BackupService::execute_run`] therefore returns `Ok` for a failed run and
/// reports the failure in [`failure`](Self::failure), so a synchronous trigger
/// can answer with the backup resource (carrying `status = failed` and the
/// message naming what went wrong) instead of collapsing the run's outcome
/// into a transport-level error whose body discards it (#3327).
///
/// `failure` is `None` only for a run that completed with every enumerated
/// artifact's bytes captured; it is `Some` with the exact message persisted to
/// `backups.error_message` otherwise. Callers that want the historical
/// "a failed run is an `Err`" shape — the scheduler does, because a failed
/// occurrence must mark its `backup_schedule_runs` row failed — keep using
/// [`BackupService::execute`], which is a thin wrapper over this.
#[derive(Debug)]
pub struct BackupRun {
    /// The backup row as persisted after the run, i.e. with its terminal
    /// `status` and, for a failed run, its `error_message`.
    pub backup: Backup,
    /// `Some(message)` when the run reached a terminal FAILED state; the
    /// message is the same one written to `backups.error_message`.
    pub failure: Option<String>,
}

/// One artifact object to capture in a backup, together with the repository
/// storage locations its bytes live under.
///
/// The storage key alone is not enough: a filesystem repository roots its
/// objects at `<STORAGE_PATH>/<repo_key>`, so reading the key through the
/// deployment-global storage handle misses every object (#5053). A
/// content-addressed key can be referenced by several repositories (promotion
/// copies the bytes under the same key), so the object is captured once and
/// may be read from any of them.
#[derive(Debug, Clone)]
struct ArtifactObject {
    storage_key: String,
    /// Every distinct location of a repository that references the key, in a
    /// stable order. Never empty.
    locations: Vec<StorageLocation>,
}

/// Backup service
pub struct BackupService {
    db: PgPool,
    /// Primary storage: where source artifacts are read from during a backup
    /// and restored to during a restore. Always the deployment's main storage
    /// bucket.
    ///
    /// This is the legacy/global handle. When a [`StorageRegistry`] is
    /// attached it is used only as the fallback for artifacts whose repository
    /// location is unknown (e.g. a legacy archive with no repository rows);
    /// otherwise artifact bytes are resolved per repository so filesystem
    /// repositories are read from and written to their own directory tree.
    storage: Arc<StorageService>,
    /// Resolves each artifact's repository-specific storage location
    /// (`storage_backend` + `storage_path`). `None` keeps the historical
    /// single-handle behavior, which is correct only when every repository
    /// shares the global root (and is what existing unit tests construct).
    storage_registry: Option<Arc<StorageRegistry>>,
    /// Storage for backup **archives** (`.tar.gz`). Defaults to `storage`, but
    /// points at a separate bucket when `BACKUP_S3_BUCKET` is configured
    /// (#2507). Only the archive read/write path uses this handle, so a
    /// dedicated backup bucket never changes where artifacts live.
    archive_storage: Arc<StorageService>,
    active_backup: Arc<Mutex<Option<Uuid>>>,
}

/// Allowlist of database tables that may be exported via backup.
const ALLOWED_EXPORT_TABLES: &[&str] = &[
    "users",
    "repositories",
    "artifacts",
    "download_statistics",
    "api_tokens",
    "roles",
    "user_roles",
    "permission_grants",
];

/// The `repositories` export. Only the non-secret RPM repodata depth is
/// added, and only when positive. It lives in a checksum-covered payload, not
/// the mutable manifest.
const REPOSITORIES_EXPORT_SQL: &str =
    "SELECT to_jsonb(t) || CASE WHEN ak_rpm_repodata_depth(id) > 0 \
     THEN jsonb_build_object('repodata_depth', ak_rpm_repodata_depth(id)) \
     ELSE '{}'::jsonb END FROM repositories t";

/// The scoped `repositories` export (#5884): [`REPOSITORIES_EXPORT_SQL`] with
/// a curation source or target outside the scope (`$1`) written as NULL, as
/// `virtual_repo_members` leaves out a membership whose member is out of
/// scope. The caller appends the `WHERE` clause.
const REPOSITORIES_SCOPED_EXPORT_SQL: &str =
    "SELECT to_jsonb(t) || CASE WHEN ak_rpm_repodata_depth(id) > 0 \
     THEN jsonb_build_object('repodata_depth', ak_rpm_repodata_depth(id)) \
     ELSE '{}'::jsonb END || jsonb_build_object( \
       'curation_source_repo_id', \
       CASE WHEN t.curation_source_repo_id = ANY($1) THEN t.curation_source_repo_id END, \
       'curation_target_repo_id', \
       CASE WHEN t.curation_target_repo_id = ANY($1) THEN t.curation_target_repo_id END) \
     FROM repositories t";

/// The `api_tokens` export, every parent before the tokens it minted
/// (`parent_token_id`, GHSA-756c-4f93-5cmr). Restore inserts rows one by one
/// in export order and the foreign key is checked per row (a non-strict
/// restore commits each row on its own, so a deferred constraint would not
/// help), while a plain scan returns rows in heap order, where a parent that
/// was used or revoked after minting can sit after its child. Ordered by
/// generation, computed from the links themselves, not by `created_at`, so
/// the order does not depend on the clock. A LEFT JOIN, so a row the walk
/// cannot reach from a root (only a hand-made cycle of links could be one)
/// is still exported, last, instead of silently dropped.
const API_TOKENS_EXPORT_SQL: &str = "WITH RECURSIVE generation(id, depth) AS ( \
       SELECT id, 0 FROM api_tokens WHERE parent_token_id IS NULL \
       UNION ALL \
       SELECT t.id, g.depth + 1 FROM api_tokens t JOIN generation g ON t.parent_token_id = g.id \
     ) \
     SELECT row_to_json(t) FROM api_tokens t LEFT JOIN generation g ON g.id = t.id \
     ORDER BY g.depth NULLS LAST, t.created_at, t.id";

/// Validate that a table name is in the export allowlist.
fn validate_export_table(table: &str) -> Result<()> {
    if !ALLOWED_EXPORT_TABLES.contains(&table) {
        return Err(AppError::Validation(format!(
            "Invalid export table: {}",
            table
        )));
    }
    Ok(())
}

/// Tables restored by [`BackupService::restore`], in dependency order.
///
/// This MUST stay in sync with [`ALLOWED_EXPORT_TABLES`]: restore rejects any
/// table outside the allowlist (GHSA-95fx-g94v-8jqg, enforced in
/// `restore_table`), so an allowlisted table missing here would silently never
/// be restored. `test_restore_table_order_covers_allowlist` pins the
/// invariant.
const RESTORE_TABLE_ORDER: &[&str] = &[
    "users",
    "roles",
    "user_roles",
    "repositories",
    "permission_grants",
    "artifacts",
    "download_statistics",
    "api_tokens",
];

/// Entries queued for the archive writer. An artifact's stream is opened only
/// once the writer has written everything queued before it (#5858), so a
/// queued entry never spends its S3 bulk timeout waiting behind another.
const ARCHIVE_QUEUE_DEPTH: usize = 2;

const ARCHIVE_CHUNK: usize = 256 * 1024;

struct ArchiveEntry {
    /// Name the payload checksum covers, a table name or a storage key
    name: String,
    path: String,
    size: u64,
    body: BoxStream<'static, Result<Bytes>>,
}

enum ArchivePiece {
    Entry(ArchiveEntry),
    /// The writer fills in the payload checksum and appends it last
    Seal(BackupManifest),
}

/// `append_data` writes paths over 100 characters as GNU LongLink (#758)
fn append_tar_entry<W: Write>(
    tar: &mut Builder<W>,
    path: &str,
    size: u64,
    data: impl Read,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_mtime(Utc::now().timestamp() as u64);
    header.set_cksum();
    tar.append_data(&mut header, path, data)?;
    Ok(())
}

#[cfg(test)]
fn build_backup_tar(
    tables: &[(&str, &[u8])],
    artifacts: &[(&str, &[u8])],
    manifest: &[u8],
) -> Result<Vec<u8>> {
    let mut tar_buffer = Vec::new();
    {
        let encoder = GzEncoder::new(&mut tar_buffer, Compression::default());
        let mut tar = Builder::new(encoder);
        for (table, json_bytes) in tables {
            let path = format!("database/{}.json", table);
            append_tar_entry(&mut tar, &path, json_bytes.len() as u64, *json_bytes)?;
        }
        for (key, content) in artifacts {
            let path = format!("artifacts/{}", key);
            append_tar_entry(&mut tar, &path, content.len() as u64, *content)?;
        }
        append_tar_entry(&mut tar, "manifest.json", manifest.len() as u64, manifest)?;
        tar.into_inner()?.finish()?;
    }
    Ok(tar_buffer)
}

/// Entry body fed into the payload checksum, the tar header already promised its length
struct EntryBody<'a, R> {
    inner: R,
    remaining: u64,
    summary: &'a mut PayloadSummary,
    name: &'a str,
}

impl<R: Read> Read for EntryBody<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            return match self.inner.read(&mut [0u8; 1])? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{} is longer than its stored size", self.name),
                )),
            };
        }
        let max = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..max])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("{} is shorter than its stored size", self.name),
            ));
        }
        self.summary.update(&buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Runs on a blocking thread, a channel closed before the seal means the backup failed.
/// `written` counts the entries already in the archive, which is how the feeder
/// knows the writer is ready for the next artifact (#5858).
fn write_archive(
    mut pieces: mpsc::Receiver<ArchivePiece>,
    out: impl Write,
    written: watch::Sender<u64>,
) -> Result<BackupManifest> {
    let mut tar = Builder::new(GzEncoder::new(out, Compression::default()));
    let mut summary = PayloadSummary::default();
    while let Some(piece) = pieces.blocking_recv() {
        match piece {
            ArchivePiece::Entry(entry) => {
                summary.begin(&entry.name, entry.size);
                let reader = blocking_reader(entry.body);
                let body = EntryBody {
                    inner: reader,
                    remaining: entry.size,
                    summary: &mut summary,
                    name: &entry.name,
                };
                append_tar_entry(&mut tar, &entry.path, entry.size, body)?;
                written.send_modify(|n| *n += 1);
            }
            ArchivePiece::Seal(mut manifest) => {
                (manifest.total_size_bytes, manifest.checksum) = summary.finish();
                let bytes = serde_json::to_vec_pretty(&manifest)?;
                append_tar_entry(
                    &mut tar,
                    "manifest.json",
                    bytes.len() as u64,
                    bytes.as_slice(),
                )?;
                tar.into_inner()?.finish()?.flush()?;
                return Ok(manifest);
            }
        }
    }
    Err(AppError::Internal(
        "backup archive abandoned before it was sealed".to_string(),
    ))
}

/// The pipe closes the same way on failure, so an unsealed archive ends in an
/// error and the backend discards the partial object instead of publishing it
fn sealed_archive_stream(
    pipe: tokio::io::DuplexStream,
    sealed: oneshot::Receiver<bool>,
) -> BoxStream<'static, Result<Bytes>> {
    let verdict = futures::stream::once(sealed).filter_map(|sealed| {
        let verdict: Option<Result<Bytes>> = match sealed {
            Ok(true) => None,
            _ => Some(Err(AppError::Internal(
                "backup archive was not sealed".to_string(),
            ))),
        };
        futures::future::ready(verdict)
    });
    ReaderStream::with_capacity(pipe, ARCHIVE_CHUNK)
        .map_err(|e| AppError::Storage(format!("backup archive stream: {e}")))
        .chain(verdict)
        .boxed()
}

/// A synchronous reader over a storage stream, for tar on a blocking thread
fn blocking_reader(stream: BoxStream<'static, Result<Bytes>>) -> impl Read {
    SyncIoBridge::new(StreamReader::new(
        stream.map_err(|e| std::io::Error::other(e.to_string())),
    ))
}

/// The first location takes the archive stream, the others copy from a location already written
/// The disk-threshold refusal of a backup whose archive lands on the storage
/// volume: a filesystem archive handle, which writes under `STORAGE_PATH`
/// (#5191). An archive in an object store (`BACKUP_S3_BUCKET`, or S3/GCS/Azure
/// storage) is not refused.
fn archive_disk_refusal(archive: &StorageService) -> Option<crate::services::quota::QuotaRefusal> {
    if archive.backend_kind() != "filesystem" {
        return None;
    }
    crate::services::quota::disk::refusal(None)
}

async fn restore_to(
    db: &PgPool,
    backend: Arc<dyn crate::storage::StorageBackend>,
    location: &crate::storage::StorageLocation,
    key: &str,
    body: Option<BoxStream<'static, Result<Bytes>>>,
    copy_from: Option<&Arc<dyn crate::storage::StorageBackend>>,
) -> Result<Arc<dyn crate::storage::StorageBackend>> {
    let source = match (body, copy_from) {
        (Some(body), _) => body,
        (None, Some(from)) => from.get_stream(key).await?,
        (None, None) => {
            return Err(AppError::Storage(
                "its archive stream went to a location that failed".to_string(),
            ))
        }
    };
    // #6969: wait out any fresh GC delete lease before writing, without
    // holding a transaction across a potentially long put. A GC claim that
    // lands after this check and deletes the object before the table pass is
    // caught and rewritten by `BackupService::verify_restored_objects` once
    // the restored row exists. A lease that outlasts the wait ends the object
    // pass with an error, so no row is committed without its bytes.
    crate::services::artifact_service::wait_for_cas_gc_delete(db, backend.as_ref(), location, key)
        .await?;
    backend.put_stream(key, source).await?;
    Ok(backend)
}

/// What the verify pass keeps of an archive
struct ScannedArchive {
    /// The `database/*` and `manifest.json` entries, in archive order
    entries: Vec<(std::path::PathBuf, Vec<u8>)>,
    checksum: String,
    /// One per `artifacts/` entry, in archive order, for the write pass to match
    artifact_digests: Vec<[u8; 32]>,
    /// Storage keys of the `artifacts/` entries, to report rows whose bytes are missing
    artifact_keys: std::collections::HashSet<String>,
}

/// Restore pass one: hash the whole payload, holding only the small entries
fn scan_archive(
    compressed: impl Read,
    limits: ExtractLimits,
    compressed_len: u64,
    max_buffered: u64,
) -> Result<ScannedArchive> {
    let mut summary = PayloadSummary::default();
    let mut entries = Vec::new();
    let mut artifact_digests = Vec::new();
    let mut artifact_keys = std::collections::HashSet::new();
    let mut buffered = 0u64;
    let mut chunk = vec![0u8; ARCHIVE_CHUNK];
    BackupService::walk_archive(compressed, limits, compressed_len, |path, size, body| {
        let name = payload_name(path);
        if let (Some(name), Some(key)) = (&name, artifact_storage_key(path)) {
            summary.begin(name, size);
            let mut digest = PayloadSummary::default();
            digest.begin(name, size);
            loop {
                let n = body.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                summary.update(&chunk[..n]);
                digest.update(&chunk[..n]);
            }
            artifact_digests.push(digest.digest());
            artifact_keys.insert(key);
            return Ok(());
        }
        let is_manifest = path.file_name().and_then(|n| n.to_str()) == Some("manifest.json");
        if name.is_none() && !is_manifest {
            return Ok(());
        }
        buffered = buffered.saturating_add(size);
        if buffered > max_buffered {
            return Err(AppError::Validation(format!(
                "archive rejected: its table dumps and manifest exceed the {max_buffered} bytes \
                 a restore holds in memory"
            )));
        }
        let mut content = Vec::new();
        body.read_to_end(&mut content)?;
        if let Some(name) = &name {
            summary.begin(name, content.len() as u64);
            summary.update(&content);
        }
        entries.push((path.to_path_buf(), content));
        Ok(())
    })?;
    Ok(ScannedArchive {
        entries,
        checksum: summary.finish().1,
        artifact_digests,
        artifact_keys,
    })
}

/// One artifact on its way out of the archive in the write pass
struct RestoreEntry {
    storage_key: String,
    body: BoxStream<'static, Result<Bytes>>,
}

/// Restore pass two: stream each artifact to the restore loop. An entry that
/// differs from what pass one verified ends its stream in an error, so the
/// storage backend never publishes it
fn stream_artifact_entries(
    compressed: impl Read,
    limits: ExtractLimits,
    compressed_len: u64,
    digests: &[[u8; 32]],
    out: mpsc::Sender<RestoreEntry>,
) -> Result<()> {
    let changed = || {
        AppError::Validation(
            "archive integrity check failed: the archive changed after it was verified; \
             refusing to restore the rest of it"
                .to_string(),
        )
    };
    let mut expected = digests.iter();
    let mut chunk = vec![0u8; ARCHIVE_CHUNK];
    BackupService::walk_archive(compressed, limits, compressed_len, |path, size, body| {
        let Some(storage_key) = artifact_storage_key(path) else {
            return Ok(());
        };
        let expected = expected.next().ok_or_else(changed)?;
        let (tx, rx) = mpsc::channel(2);
        let mut digest = PayloadSummary::default();
        digest.begin(&storage_key, size);
        let entry = RestoreEntry {
            storage_key,
            body: tokio_stream::wrappers::ReceiverStream::new(rx).boxed(),
        };
        if out.blocking_send(entry).is_err() {
            return Err(AppError::Internal(
                "restore stopped reading the archive".to_string(),
            ));
        }
        // A writer that gave up still has the entry read and checked
        let mut open = true;
        loop {
            let n = body.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            digest.update(&chunk[..n]);
            if open {
                open = tx
                    .blocking_send(Ok(Bytes::copy_from_slice(&chunk[..n])))
                    .is_ok();
            }
        }
        if digest.digest() != *expected {
            let _ = tx.blocking_send(Err(changed()));
            return Err(changed());
        }
        Ok(())
    })?;
    match expected.next() {
        Some(_) => Err(changed()),
        None => Ok(()),
    }
}

/// Normalize the operator-supplied backup key prefix (`BACKUP_S3_PREFIX`).
///
/// Splits on `/` and drops empty, `.`, and `..` segments — the storage key
/// is joined into a filesystem path on the filesystem backend, so traversal
/// segments must never survive — then rejoins. Returns `None` when nothing
/// usable remains, so `BACKUP_S3_PREFIX=""` or `"/"` behaves like unset.
fn normalize_backup_prefix(raw: &str) -> Option<String> {
    let cleaned: Vec<&str> = raw
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.join("/"))
    }
}

/// Storage key for a new backup archive (#2508).
///
/// The relative key always keeps the `backups/` root; when a prefix is
/// configured via `BACKUP_S3_PREFIX` it is prepended, mirroring how
/// `S3_PREFIX` prepends to artifact keys:
/// `{BACKUP_S3_PREFIX}/backups/YYYY/MM/DD/{uuid}.tar.gz`.
///
/// Back-compat: reads, restores, and deletes always resolve through the
/// `backups.storage_path` recorded at creation time, so changing (or
/// unsetting) the prefix later never strands existing archives.
fn backup_storage_key(raw_prefix: Option<&str>, relative: &str) -> String {
    match raw_prefix.and_then(normalize_backup_prefix) {
        Some(prefix) => format!("{}/{}", prefix, relative),
        None => relative.to_string(),
    }
}

/// Maximum length of an operator-supplied backup name (before extension).
const MAX_BACKUP_NAME_LEN: usize = 128;

/// Resolve the base filename (including the `.tar.gz` extension) for a new
/// backup archive (#2790).
///
/// When an operator supplies a custom `name` it is sanitized and used as the
/// archive's identifying label, with a short unique suffix derived from
/// `file_id` appended so two backups sharing a name can never resolve to the
/// same storage key (which would silently overwrite the older archive). When
/// no name is given the historical `{uuid}.tar.gz` name is preserved, so
/// existing deployments are unaffected.
///
/// The custom name is restricted to `[A-Za-z0-9._-]`; anything containing a
/// path separator, `..`, whitespace, or any other character is rejected
/// rather than silently rewritten, so the name can never escape the
/// `backups/` prefix or smuggle in a traversal sequence.
fn resolve_backup_filename(name: Option<&str>, file_id: Uuid) -> Result<String> {
    let Some(raw) = name else {
        return Ok(format!("{}.tar.gz", file_id));
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation(
            "Backup name must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_BACKUP_NAME_LEN {
        return Err(AppError::Validation(format!(
            "Backup name must be at most {} characters",
            MAX_BACKUP_NAME_LEN
        )));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(AppError::Validation(
            "Backup name must not be '.' or '..'".to_string(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::Validation(
            "Backup name may only contain letters, digits, '.', '_', and '-'".to_string(),
        ));
    }

    let suffix = file_id.simple().to_string();
    Ok(format!("{}-{}.tar.gz", trimmed, &suffix[..8]))
}

/// Count entries under the `artifacts/` prefix in a tar.gz archive.
#[cfg(test)]
fn count_artifacts_in_tar(tar_data: &[u8]) -> Result<i64> {
    let decoder = GzDecoder::new(tar_data);
    let mut archive = Archive::new(decoder);
    let mut count = 0i64;

    for entry in archive
        .entries()
        .map_err(|e| AppError::Internal(e.to_string()))?
    {
        let entry = entry.map_err(|e| AppError::Internal(e.to_string()))?;
        let path = entry
            .path()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        if path.starts_with("artifacts/") {
            count += 1;
        }
    }

    Ok(count)
}

/// Resolve the effective set of repository ids to back up given an optional
/// include-list and an optional exclude-list (#2772).
///
/// Returns `None` to mean "every repository" (no row filtering), matching the
/// historical default when neither list is supplied. This keeps the default
/// backup path byte-for-byte identical to before the exclude feature.
///
/// Semantics:
/// * No exclude list (or an empty one): the include list is returned as-is.
/// * Include + exclude: excluded ids are removed from the include list.
/// * Exclude only: every repository in `all_repository_ids` except the
///   excluded ones is returned.
fn resolve_effective_repository_ids(
    include: Option<Vec<Uuid>>,
    exclude: Option<Vec<Uuid>>,
    all_repository_ids: &[Uuid],
) -> Option<Vec<Uuid>> {
    // An empty exclude list is a no-op, indistinguishable from "no exclusions".
    let exclude = exclude.filter(|ex| !ex.is_empty());

    match (include, exclude) {
        (include, None) => include,
        (Some(include), Some(exclude)) => {
            let excluded: std::collections::HashSet<Uuid> = exclude.into_iter().collect();
            Some(
                include
                    .into_iter()
                    .filter(|id| !excluded.contains(id))
                    .collect(),
            )
        }
        (None, Some(exclude)) => {
            let excluded: std::collections::HashSet<Uuid> = exclude.into_iter().collect();
            Some(
                all_repository_ids
                    .iter()
                    .copied()
                    .filter(|id| !excluded.contains(id))
                    .collect(),
            )
        }
    }
}

/// Read the optional `since` cutoff (#2789) from a backup's stored metadata.
///
/// Returns `None` when no cutoff was recorded (the key is absent or JSON null),
/// which preserves the historical "every artifact" behavior. A malformed value
/// is treated as no cutoff rather than failing the backup.
fn parse_since_filter(metadata: Option<&serde_json::Value>) -> Option<DateTime<Utc>> {
    metadata
        .and_then(|m| m.get("since"))
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value::<DateTime<Utc>>(v.clone()).ok())
}

/// Reject backup requests whose declared type the archive would not honor
/// (#3011): an `Incremental` backup without a `since` anchor would produce a
/// byte-identical full archive while reporting itself incremental. Until the
/// incremental epic (#2788) gives it a stored anchor of its own, the anchor
/// must be explicit.
fn validate_backup_request(backup_type: BackupType, since: Option<DateTime<Utc>>) -> Result<()> {
    if backup_type == BackupType::Incremental && since.is_none() {
        return Err(AppError::Validation(
            "An incremental backup requires 'since': without a cutoff it would capture a full \
             archive while reporting itself incremental. Pass 'since' or request a full backup."
                .to_string(),
        ));
    }
    Ok(())
}

/// Whether archives of this backup type carry artifact BYTES (#3011).
///
/// A `Metadata` backup captures the database dump (including artifact rows)
/// and the manifest, but no artifact content — that is the distinction the
/// API advertises, so `do_backup` must actually honor it.
fn backup_includes_artifact_bytes(backup_type: BackupType) -> bool {
    match backup_type {
        BackupType::Full | BackupType::Incremental => true,
        BackupType::Metadata => false,
    }
}

/// Compute the manifest's integrity pair — total payload bytes and a SHA-256
/// over every payload entry (name and content, in archive order) — from the
/// same `(name, bytes)` pairs the tar is built from (#3011).
///
/// The digest covers entry names and lengths as well as content so a renamed
/// or reordered entry cannot collide with a clean archive.
#[cfg(test)]
fn payload_summary<'a>(entries: impl Iterator<Item = (&'a str, &'a [u8])>) -> (i64, String) {
    let mut summary = PayloadSummary::default();
    for (name, bytes) in entries {
        summary.begin(name, bytes.len() as u64);
        summary.update(bytes);
    }
    summary.finish()
}

/// [`payload_summary`] for streamed entries: `begin`, then `update` with the bytes in order
#[derive(Default)]
struct PayloadSummary {
    hasher: Sha256,
    total_size_bytes: i64,
}

impl PayloadSummary {
    fn begin(&mut self, name: &str, len: u64) {
        self.hasher.update((name.len() as u64).to_le_bytes());
        self.hasher.update(name.as_bytes());
        self.hasher.update(len.to_le_bytes());
        self.total_size_bytes += len as i64;
    }

    fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    fn finish(self) -> (i64, String) {
        (
            self.total_size_bytes,
            format!("{:x}", self.hasher.finalize()),
        )
    }

    fn digest(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

/// Map extracted archive entries back to the `(name, bytes)` payload pairs
/// [`payload_summary`] hashed at backup time: `database/<t>.json` contributes
/// its table name, `artifacts/<key>` its storage key; `manifest.json` (and
/// anything unrecognized) is not payload. Entry order is tar order, which is
/// the order the backup hashed them in.
#[cfg(test)]
fn archive_payload_entries(entries: &[(std::path::PathBuf, Vec<u8>)]) -> Vec<(String, &[u8])> {
    entries
        .iter()
        .filter_map(|(path, content)| payload_name(path).map(|name| (name, content.as_slice())))
        .collect()
}

/// The name an archive entry is hashed under, `None` for anything that is not payload
fn payload_name(path: &std::path::Path) -> Option<String> {
    if path.starts_with("database/") {
        path.file_stem()
            .and_then(|s| s.to_str())
            .map(|table| table.to_string())
    } else if path.starts_with("artifacts/") {
        path.strip_prefix("artifacts/")
            .ok()
            .map(|key| key.to_string_lossy().to_string())
    } else {
        None
    }
}

/// The storage key an `artifacts/` entry restores to
fn artifact_storage_key(path: &std::path::Path) -> Option<String> {
    path.strip_prefix("artifacts/")
        .ok()
        .map(|key| key.to_string_lossy().to_string())
        .filter(|key| !key.is_empty())
}

/// Ceiling on decompressed bytes relative to the archive's compressed size
/// (#3373).
///
/// A backup archive is mostly artifact bytes, which are usually already
/// compressed, plus JSON table dumps, which compress at roughly 10:1. A factor
/// of 100 leaves an order of magnitude of headroom over the worst legitimate
/// case while still refusing the ~1000:1 expansion a zero-filled bomb needs.
/// Expressing the ceiling as a ratio rather than an absolute means a large
/// instance's genuinely large backup is not penalised: its budget grows with
/// it, while a small archive claiming to expand to gigabytes does not get one.
const MAX_DECOMPRESSION_RATIO: u64 = 100;

/// Floor under the decompressed-bytes ceiling (#3373).
///
/// The ratio alone would give a very small archive a very small budget, which
/// would refuse a legitimate metadata-only backup of a small instance. 32 MiB
/// is comfortably above that and far below anything that threatens the process.
const MIN_DECOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

/// Absolute stop on the number of entries a restore will decompress (#3373).
///
/// Belt and braces next to the byte budget: entry headers are themselves bytes
/// off the budget, so an entry swarm already costs, but a hard count keeps the
/// verify pass's per-artifact digests (32 bytes each) bounded.
const MAX_ARCHIVE_ENTRIES: usize = 1_000_000;

/// Ceiling on what a restore holds in memory: the table dumps and the manifest,
/// read before the archive is verified (#3373, #5336)
const MAX_BUFFERED_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Bounds applied while decompressing a restore archive (#3373).
///
/// Carried as a value rather than read from constants inside the extractor so
/// the bomb behaviour is testable at kilobyte scale instead of gigabyte scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl ExtractLimits {
    /// Bounds for an archive of `compressed_len` compressed bytes:
    /// `max(compressed_len * RATIO, MIN_DECOMPRESSED_BYTES)`. No absolute
    /// ceiling: the restore streams, so a bigger budget costs time, not memory
    pub fn for_archive(compressed_len: u64) -> Self {
        let ratio_budget = compressed_len.saturating_mul(MAX_DECOMPRESSION_RATIO);
        Self {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_total_bytes: ratio_budget.max(MIN_DECOMPRESSED_BYTES),
        }
    }
}

/// Refuse an archive entry whose path is not a plain relative path (#3373).
///
/// `do_restore` maps an `artifacts/<key>` entry straight to a storage key, so
/// the path in the archive chooses where the bytes land, and what that means
/// depends entirely on the configured backend:
///
/// * filesystem — `FilesystemBackend::key_to_path` drops `..` and root
///   components, so the write lands sanitised inside the storage root;
/// * S3 — `object_store`'s `PathPart` percent-encodes `.` and `..`, so the
///   segments stay literal;
/// * GCS — the key goes through `urlencoding::encode`;
/// * Azure — `validate_blob_key` (`storage/azure.rs`) refuses a key with a dot
///   segment. The key goes into the blob URL as written, and before that check
///   `../../other-container/x` resolved out of the configured container.
///
/// Refusing the shape here covers every consumer of the entries at once and
/// stops the guarantee depending on which backend a deployment happens to run.
/// Nothing is lost: `tar::Builder` refuses to write a `..` path, so no archive
/// this product has ever produced contains one.
fn reject_unsafe_entry_path(path: &std::path::Path) -> Result<()> {
    use std::path::Component;
    for component in path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::Validation(format!(
                    "archive rejected: entry path {:?} is not a plain relative path; a backup \
                     archive this product wrote never contains one",
                    path
                )));
            }
        }
    }
    Ok(())
}

/// The refusal an archive gets for busting its decompression budget (#3373).
fn bomb_error(limits: &ExtractLimits, compressed_len: u64) -> AppError {
    AppError::Validation(format!(
        "archive rejected: decompressing it exceeds the {} byte limit for an archive of {} \
         compressed bytes, which is the shape of a decompression bomb",
        limits.max_total_bytes, compressed_len
    ))
}

/// Which anchor established an archive's integrity (#3373).
///
/// Recorded on the restore's audit event so an operator can tell a restore that
/// was checked against the server's own record from one that was only checked
/// against the archive's own manifest — or not checked at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityAnchor {
    /// Verified against `backups.payload_checksum`, recorded at capture time
    /// and unreachable from the archive. This is the strong case.
    Recorded,
    /// Verified against the checksum inside the archive's own manifest. Detects
    /// corruption; a tamperer who rewrote the payload could have rewritten this
    /// too. Applies only to archives captured before `payload_checksum` existed.
    Manifest,
    /// Not verified at all — no recorded digest and no manifest checksum. Only
    /// reachable when the caller explicitly opted in.
    Waived,
}

impl std::fmt::Display for IntegrityAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntegrityAnchor::Recorded => write!(f, "recorded"),
            IntegrityAnchor::Manifest => write!(f, "manifest"),
            IntegrityAnchor::Waived => write!(f, "waived"),
        }
    }
}

/// Establish that extracted archive entries are the ones this backup captured,
/// before a single row of them is ingested (#3373).
///
/// The archive is the untrusted input here — restore itself sits behind
/// `admin_middleware`, so the caller is already an admin; what is being
/// defended against is an archive tampered with at rest, or fetched back from
/// compromised or third-party storage. An expected digest that travels *inside*
/// that archive cannot serve as the check, which is exactly how the previous
/// version failed: it skipped verification whenever `manifest.checksum` was
/// empty, so blanking one JSON field disabled the control.
///
/// The anchors, in order of strength:
///
/// 1. `recorded_checksum` — `backups.payload_checksum`, written by `do_backup`
///    when the archive was captured. `restore` resolves its archive through a
///    `backups` row (there is no path that ingests a foreign archive), so this
///    column is always available for anything captured since #3373 and is not
///    reachable from the archive bytes.
/// 2. The manifest's own `checksum`, for archives captured before that column
///    existed. Detects corruption, not tampering — reported as such.
/// 3. Nothing. Refused, unless `allow_unverified` was explicitly set by the
///    caller; that is an affirmative operator decision, recorded on the audit
///    event, and it cannot be arranged by editing the archive.
///
/// A mismatch is always an error, even under `allow_unverified`: the opt-in
/// says "I accept an archive whose integrity cannot be established", not "I
/// accept one that is provably not the archive that was captured".
fn verify_archive_integrity(
    recorded_checksum: Option<&str>,
    manifest: Option<&BackupManifest>,
    actual: &str,
    allow_unverified: bool,
) -> std::result::Result<IntegrityAnchor, String> {
    let recorded = recorded_checksum.map(str::trim).filter(|c| !c.is_empty());
    let from_manifest = manifest
        .map(|m| m.checksum.trim())
        .filter(|c| !c.is_empty());

    let (expected, anchor) = match (recorded, from_manifest) {
        (Some(expected), _) => (expected, IntegrityAnchor::Recorded),
        (None, Some(expected)) => (expected, IntegrityAnchor::Manifest),
        (None, None) => {
            if allow_unverified {
                return Ok(IntegrityAnchor::Waived);
            }
            return Err(
                "archive integrity cannot be established: this backup has no recorded payload \
                 checksum and the archive's manifest carries none either, so there is nothing to \
                 check the contents against. That is the expected state for an archive captured \
                 before this release -- but it is also what a tampered archive looks like, \
                 because blanking the manifest checksum or removing manifest.json is how an \
                 attacker turns this check off. A restore is a privileged operation and the \
                 archive is privileged material; prefer re-running the backup to capture one \
                 with a recorded checksum. Only if you can vouch for this archive's provenance, \
                 repeat the request with allow_unverified_archive=true to accept an unverifiable \
                 archive deliberately."
                    .to_string(),
            );
        }
    };

    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "archive integrity check failed: the {} payload checksum for this backup is {} but \
             the archive's contents hash to {}; refusing to restore from an archive that is not \
             the one that was captured",
            anchor, expected, actual
        ));
    }
    Ok(anchor)
}

/// Fail the in-flight backup if its durable claim was lost (#3084).
///
/// Checked between chunks of work — table exports, artifact reads, the final
/// archive write — so a worker whose `backup_schedule_runs` claim another
/// replica reclaimed (renewal failure under a DB partition, expired TTL)
/// aborts instead of writing a second archive for the same occurrence.
fn ensure_backup_not_cancelled(cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(AppError::Internal(
            "backup aborted: its run claim was lost, so another replica may own this occurrence"
                .to_string(),
        ));
    }
    Ok(())
}

fn backup_table<'a>(entries: &'a [(std::path::PathBuf, Vec<u8>)], table: &str) -> Option<&'a [u8]> {
    entries
        .iter()
        .find(|(path, _)| {
            path.starts_with("database/")
                && path.file_stem().and_then(|s| s.to_str()) == Some(table)
        })
        .map(|(_, bytes)| bytes.as_slice())
}

fn archive_repository_layouts(
    entries: &[(std::path::PathBuf, Vec<u8>)],
) -> Result<std::collections::BTreeMap<Uuid, u32>> {
    let mut layouts = std::collections::BTreeMap::new();
    if let Some(bytes) = backup_table(entries, "repositories") {
        let rows: Vec<serde_json::Value> = serde_json::from_slice(bytes)?;
        for row in rows {
            let id: Uuid = serde_json::from_value(row["id"].clone())?;
            let depth = match row.get("repodata_depth") {
                None => 0,
                Some(value) => value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| {
                        AppError::Validation(
                            "Invalid repodata_depth in backup repository record".into(),
                        )
                    })?,
            };
            crate::services::rpm_layout::validate_depth(depth)?;
            if depth > 0
                && (row["format"] != "rpm"
                    || row["repo_type"] != "local"
                    || (!row["format_key"].is_null() && row["format_key"] != "rpm")
                    || row["curation_enabled"] != false
                    || !row["curation_source_repo_id"].is_null()
                    || !row["curation_target_repo_id"].is_null()
                    || !row["active_publication_id"].is_null())
            {
                return Err(AppError::UnprocessableEntity(
                    crate::services::rpm_layout::UNSUPPORTED.into(),
                ));
            }
            if layouts.insert(id, depth).is_some() {
                return Err(AppError::Validation(
                    "Duplicate repository layout in backup".into(),
                ));
            }
        }
    }
    if let Some(bytes) = backup_table(entries, "artifacts") {
        let rows: Vec<serde_json::Value> = serde_json::from_slice(bytes)?;
        for row in rows {
            let id: Uuid = serde_json::from_value(row["repository_id"].clone())?;
            // A legacy/partial archive with no repository record implies depth zero.
            layouts.entry(id).or_insert(0);
        }
    }
    Ok(layouts)
}

/// Which repositories own each archived artifact storage key, read from the
/// archive's own `artifacts` and `repositories` rows (#5053).
///
/// Restore must put bytes back where each owning repository reads them. On
/// filesystem that is the repository's `storage_path`, not the
/// deployment-global root, so the key alone is not enough to choose a
/// destination. A content-addressed key can legitimately be owned by several
/// repositories (promotion copies the bytes under the same key), so every
/// owner is kept rather than the first one seen.
///
/// The repository location recorded in the archive is kept only as a
/// fallback: the restore resolves each owner from the LIVE `repositories` row
/// first (see [`BackupService::resolve_restore_locations`]).
#[derive(Debug, Default)]
struct ArchiveArtifactOwners {
    /// Storage key -> owning repository ids, de-duplicated, in archive order.
    owners: std::collections::HashMap<String, Vec<Uuid>>,
    /// Repository id -> the storage location the archive recorded for it.
    archived_locations: std::collections::HashMap<Uuid, StorageLocation>,
    /// Repository id -> the key the archive recorded for it.
    archived_keys: std::collections::HashMap<Uuid, String>,
    /// Storage key -> the `(repository id, checksum_sha256)` of every
    /// archived `artifacts` row that names it, de-duplicated (#6976).
    checksums: std::collections::HashMap<String, Vec<(Uuid, String)>>,
}

/// Read [`ArchiveArtifactOwners`] out of extracted archive entries.
///
/// The tables are read best-effort: a malformed or absent pair leaves the
/// affected keys without owners, and those fall back to the legacy global
/// handle rather than failing the bytes half of a restore (the database half
/// validates and reports malformed rows separately).
fn archive_artifact_owners(entries: &[(std::path::PathBuf, Vec<u8>)]) -> ArchiveArtifactOwners {
    let mut owners = ArchiveArtifactOwners::default();
    let id_of = |row: &serde_json::Value, field: &str| {
        row.get(field)
            .and_then(serde_json::Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
    };

    if let Some(bytes) = backup_table(entries, "repositories") {
        if let Ok(rows) = serde_json::from_slice::<Vec<serde_json::Value>>(bytes) {
            for row in rows {
                let (Some(id), Some(backend), Some(path)) = (
                    id_of(&row, "id"),
                    row.get("storage_backend")
                        .and_then(serde_json::Value::as_str),
                    row.get("storage_path").and_then(serde_json::Value::as_str),
                ) else {
                    continue;
                };
                owners.archived_locations.insert(
                    id,
                    StorageLocation {
                        backend: backend.to_string(),
                        path: path.to_string(),
                    },
                );
                if let Some(key) = row.get("key").and_then(serde_json::Value::as_str) {
                    owners.archived_keys.insert(id, key.to_string());
                }
            }
        }
    }

    if let Some(bytes) = backup_table(entries, "artifacts") {
        if let Ok(rows) = serde_json::from_slice::<Vec<serde_json::Value>>(bytes) {
            for row in rows {
                let (Some(storage_key), Some(repository_id)) = (
                    row.get("storage_key").and_then(serde_json::Value::as_str),
                    id_of(&row, "repository_id"),
                ) else {
                    continue;
                };
                if let Some(checksum) = row
                    .get("checksum_sha256")
                    .and_then(serde_json::Value::as_str)
                {
                    let checksums = owners.checksums.entry(storage_key.to_string()).or_default();
                    if !checksums
                        .iter()
                        .any(|(repository, c)| *repository == repository_id && c == checksum)
                    {
                        checksums.push((repository_id, checksum.to_string()));
                    }
                }
                let repositories = owners.owners.entry(storage_key.to_string()).or_default();
                if !repositories.contains(&repository_id) {
                    repositories.push(repository_id);
                }
            }
        }
    }
    content_tables::add_oci_blob_owners(
        &archive_table_rows(entries, "oci_blobs"),
        &mut owners.owners,
    );

    owners
}

/// Parse one `database/<table>.json` entry as rows, best-effort: an absent or
/// malformed table yields no rows (the database half of a restore validates
/// and reports malformed rows itself).
fn archive_table_rows(
    entries: &[(std::path::PathBuf, Vec<u8>)],
    table: &str,
) -> Vec<serde_json::Value> {
    backup_table(entries, table)
        .and_then(|bytes| serde_json::from_slice::<Vec<serde_json::Value>>(bytes).ok())
        .unwrap_or_default()
}

/// Whether an archived `artifacts` row is a Docker/OCI manifest row (#5654):
/// the `v2/<image>/manifests/<ref>` path `oci_v2` writes, or a key under the
/// OCI manifest storage prefix.
fn is_oci_manifest_row(row: &serde_json::Value) -> bool {
    let path = row
        .get("path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let key = row
        .get("storage_key")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    (path.starts_with("v2/") && path.contains("/manifests/"))
        || key.starts_with(crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX)
}

/// The repositories of an archive whose Docker/OCI images it cannot restore
/// (#5654), by repository key (or id, when the archive has no row for it).
///
/// Read from the archive's own checksum-covered `artifacts` rows, so archives
/// written before [`BackupContents`] existed are caught too, and merged with
/// the manifest's `oci_repositories` (which also names OCI repositories that
/// have tags but no manifest rows).
fn archive_oci_repositories(
    entries: &[(std::path::PathBuf, Vec<u8>)],
    manifest: Option<&BackupManifest>,
) -> Vec<String> {
    // Archives written since #5654 carry the images.
    if content_tables::archive_has_oci_tables(|t| backup_table(entries, t).is_some()) {
        return Vec::new();
    }
    let keys: std::collections::HashMap<String, String> =
        archive_table_rows(entries, "repositories")
            .iter()
            .filter_map(|row| {
                let id = row.get("id")?.as_str()?;
                let key = row.get("key")?.as_str()?;
                Some((id.to_string(), key.to_string()))
            })
            .collect();
    let mut repositories: Vec<String> = archive_table_rows(entries, "artifacts")
        .iter()
        .filter(|row| is_oci_manifest_row(row))
        .filter_map(|row| row.get("repository_id")?.as_str().map(str::to_string))
        .map(|id| keys.get(&id).cloned().unwrap_or(id))
        .collect();
    if let Some(manifest) = manifest {
        repositories.extend(manifest.contents.oci_repositories.iter().cloned());
    }
    repositories.sort();
    repositories.dedup();
    repositories
}

/// Storage keys the archive's own `artifacts` rows reference but whose bytes
/// it does not carry (#5654), sorted. A restore of those rows produces
/// artifacts that 404.
fn archive_missing_artifact_bytes(
    entries: &[(std::path::PathBuf, Vec<u8>)],
    present: &std::collections::HashSet<String>,
) -> Vec<String> {
    let mut missing: Vec<String> = archive_table_rows(entries, "artifacts")
        .iter()
        .filter_map(|row| row.get("storage_key")?.as_str())
        .filter(|key| !key.is_empty() && !present.contains(*key))
        .map(str::to_string)
        .collect();
    missing.extend(
        content_tables::oci_blob_owners(&archive_table_rows(entries, "oci_blobs"))
            .into_iter()
            .map(|(key, _)| key)
            .filter(|key| !present.contains(key)),
    );
    missing.sort();
    missing.dedup();
    missing
}

/// `items` joined for a message, the first `max` named and the rest counted.
fn capped_list(items: &[String], max: usize) -> String {
    let listed = items
        .iter()
        .take(max)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    match items.len().saturating_sub(max) {
        0 => listed,
        more => format!("{listed} and {more} more"),
    }
}

/// A live `artifacts` row that points at an archived object's storage key,
/// with where its repository reads that key (#6976).
#[derive(Debug, Clone, PartialEq)]
struct LiveObjectRow {
    repository_id: Uuid,
    repository_key: String,
    path: String,
    checksum: String,
    location: StorageLocation,
}

impl LiveObjectRow {
    /// How a restore names this row's object to an operator.
    fn describe(&self, storage_key: &str) -> String {
        format!(
            "{} in repository {} (storage key {})",
            self.path, self.repository_key, storage_key
        )
    }
}

/// Whether two repository locations read `storage_key` from the same stored
/// object (#6976), as [`StorageRegistry::backend_for`] resolves them.
///
/// A filesystem location roots its own `FilesystemStorage` at its path, so
/// two filesystem repositories share the object only when their paths are
/// the same directory (compared by path components, so a trailing `/` does
/// not matter), or when the key is in a bucket-root namespace that resolves
/// at the global root (`bucket_root`: the registry has one, #3368). Every
/// other backend name resolves to one shared, registered instance that
/// ignores the path, so the same backend name means the same object.
fn same_stored_object(
    a: &StorageLocation,
    b: &StorageLocation,
    storage_key: &str,
    bucket_root: bool,
) -> bool {
    if a.backend != b.backend {
        return false;
    }
    if !crate::storage::backend_is_repo_isolated(&a.backend) {
        return true;
    }
    std::path::Path::new(&a.path) == std::path::Path::new(&b.path)
        || (bucket_root && crate::storage::key_is_bucket_root_anchored(storage_key))
}

/// The rows of `live` that changed since the backup (#6976). `archived` is
/// what the archive's own `artifacts` rows record for the object, as
/// `(repository id, checksum)`. A live row changed when its checksum is none
/// of those the archive recorded for its own repository. A row of a
/// repository the archive has no row for (one created since, or one outside
/// the backup that reads the same object) is compared with every archived
/// checksum of the object instead.
///
/// A restore must not write the object where any changed row reads it: it
/// does not replace existing rows, so the newer row would describe the older
/// bytes. Distinct repositories can hold different content under one
/// coordinate key, each in its own directory, and an archive carries one
/// object per key, so another repository's archived checksum says nothing
/// about the bytes this row needs: hence the row's own repository first.
///
/// Empty, so the object is written, when no live row reads it, when every
/// live row matches the archive (rewriting repairs lost or damaged bytes),
/// or when the archive records no checksum for the key (a legacy archive, an
/// OCI blob key) and there is nothing to compare with.
fn rows_changed_since_backup<'a>(
    archived: &[(Uuid, String)],
    live: impl IntoIterator<Item = &'a LiveObjectRow>,
) -> Vec<&'a LiveObjectRow> {
    if archived.is_empty() {
        return Vec::new();
    }
    live.into_iter()
        .filter(|row| {
            let own_repository = archived
                .iter()
                .any(|(repository, _)| *repository == row.repository_id);
            !archived
                .iter()
                .filter(|(repository, _)| !own_repository || *repository == row.repository_id)
                .any(|(_, checksum)| checksum.trim().eq_ignore_ascii_case(row.checksum.trim()))
        })
        .collect()
}

/// Check a repository location taken from an archive (not from the live
/// database) before a restore writes to it (#5053).
///
/// Only the `filesystem` backend uses the location path as a directory; it
/// must stay strictly below the configured storage root (`STORAGE_PATH`), so
/// an archive cannot steer restored bytes into an arbitrary directory. The
/// check is lexical: the path must be in the same form as the root and carry
/// no `..` component. Other backends resolve to a shared, registered
/// instance and ignore the path, so they need no check here.
fn validate_archived_location(
    location: &StorageLocation,
    storage_root: Option<&std::path::Path>,
) -> std::result::Result<(), String> {
    use std::path::Component;

    if location.backend != "filesystem" {
        return Ok(());
    }
    let Some(root) = storage_root else {
        return Err(format!(
            "archived filesystem location '{}' cannot be checked: no storage root is configured",
            location.path
        ));
    };
    let path = std::path::Path::new(&location.path);
    let escapes = path.components().any(|c| c == Component::ParentDir);
    if escapes || path == root || !path.starts_with(root) {
        return Err(format!(
            "archived filesystem location '{}' is not below the configured storage root '{}'",
            location.path,
            root.display()
        ));
    }
    Ok(())
}

const RESTORE_LAYOUT_LOCK_TIMEOUT: &str = "5s";

/// SQLSTATE 55P03 (lock_not_available) is raised when `lock_timeout` fires;
/// 57014 (query_canceled) when a session or role `statement_timeout` fires
/// first. Both mean the layout lock stayed held, so both map to Conflict.
fn is_lock_wait_cancelled_code(code: &str) -> bool {
    matches!(code, "55P03" | "57014")
}

fn is_lock_wait_cancelled(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| is_lock_wait_cancelled_code(&c))
}

async fn validate_restore_layouts(
    conn: &mut sqlx::PgConnection,
    layouts: &std::collections::BTreeMap<Uuid, u32>,
    lock: bool,
) -> Result<()> {
    validate_restore_layouts_with_timeout(conn, layouts, lock, RESTORE_LAYOUT_LOCK_TIMEOUT).await
}

async fn validate_restore_layouts_with_timeout(
    conn: &mut sqlx::PgConnection,
    layouts: &std::collections::BTreeMap<Uuid, u32>,
    lock: bool,
    lock_timeout: &str,
) -> Result<()> {
    // `layouts` is a BTreeMap, so its keys already yield repository IDs in
    // sorted order; concurrent strict restores take locks in that order to
    // avoid deadlocks.
    let ids: Vec<Uuid> = layouts.keys().copied().collect();
    if lock {
        // Take the layout locks before this transaction owns any rows, so a
        // short-lived artifact writer can finish instead of failing the restore.
        // Bound the wait: a writer holding a long-lived or idle-in-transaction
        // shared lock would otherwise pin a pool connection indefinitely. While
        // this exclusive request is queued, new artifact writes to that
        // repository do not block: their shared try-locks conflict with the
        // queued request, so they fail immediately with AK_RPM_DEPTH_BUSY.
        let previous_lock_timeout: String =
            sqlx::query_scalar("SELECT current_setting('lock_timeout')")
                .fetch_one(&mut *conn)
                .await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(lock_timeout)
            .execute(&mut *conn)
            .await?;
        let lock_result: Result<()> = async {
            for id in &ids {
                let locked = sqlx::query(
                    "SELECT pg_advisory_xact_lock(hashtextextended('rpm-depth:' || $1::text, 0))",
                )
                .bind(id)
                .execute(&mut *conn)
                .await;
                match locked {
                    Ok(_) => {}
                    Err(e) if is_lock_wait_cancelled(&e) => {
                        return Err(AppError::Conflict(
                            "Repository layout is being changed; retry the operation".into(),
                        ));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(())
        }
        .await;
        // A lock timeout aborts the transaction (SQLSTATE 25P02 on later
        // commands), so reset lock_timeout only on the success path and let
        // the caller roll back the aborted transaction on error. SET LOCAL
        // also ends with the transaction anyway.
        lock_result?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(previous_lock_timeout)
            .execute(&mut *conn)
            .await?;
    }
    let existing: Vec<(Uuid, i32)> =
        sqlx::query_as("SELECT id, ak_rpm_repodata_depth(id) FROM repositories WHERE id=ANY($1)")
            .bind(ids)
            .fetch_all(conn)
            .await?;
    for (id, current) in existing {
        if i64::from(current) != i64::from(layouts[&id]) {
            return Err(AppError::Conflict(format!(
                "Cannot restore repository {id}: archive repodata_depth {} differs from existing {current}",
                layouts[&id],
            )));
        }
    }
    Ok(())
}

fn validated_restore_rows(table: &str, content: &[u8]) -> Result<Vec<serde_json::Value>> {
    // The table name is interpolated into SQL; the fixed allowlist is mandatory.
    if !ALLOWED_EXPORT_TABLES.contains(&table) && !content_tables::is_content_table(table) {
        return Err(AppError::Validation(format!(
            "Invalid restore table: {table}"
        )));
    }
    Ok(serde_json::from_slice(content)?)
}

/// What restoring one table's rows did (#5856).
#[derive(Debug, Default)]
struct TableRestore {
    /// Rows in the archive.
    rows: usize,
    /// Rows inserted. A row that already exists is skipped, not counted.
    restored: usize,
    /// One `key (error)` line per row that failed.
    failed: Vec<String>,
}

/// The primary key columns of `table`, empty when it has none or the catalog
/// cannot be read (the row is then named by its position).
async fn primary_key_columns(conn: &mut sqlx::PgConnection, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_index i \
         JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) \
         WHERE i.indrelid = to_regclass($1) AND i.indisprimary \
         ORDER BY array_position(i.indkey::int2[], a.attnum)",
    )
    .bind(table)
    .fetch_all(conn)
    .await
    .unwrap_or_default()
}

/// Name an archived row by its primary key, never by its contents (#5856).
fn row_label(row: &serde_json::Value, primary_key: &[String], index: usize) -> String {
    let parts: Vec<String> = primary_key
        .iter()
        .filter_map(|column| {
            let value = row.get(column)?;
            let value = match value {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Number(n) => n.to_string(),
                _ => return None,
            };
            Some(format!("{column}={value}"))
        })
        .collect();
    if parts.is_empty() || parts.len() != primary_key.len() {
        format!("row {}", index + 1)
    } else {
        parts.join(",")
    }
}

/// Why a row failed, without the values PostgreSQL quotes for a data
/// exception (`invalid input syntax for type uuid: "..."`), which could be
/// the row's secret (#5856). Integrity violations name only the constraint.
fn row_error(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(db) => match db.code() {
            Some(code) if code.starts_with("22") => {
                format!("a value does not fit its column (SQLSTATE {code})")
            }
            _ => db.message().to_string(),
        },
        _ => "database error".to_string(),
    }
}

/// The error of a restore whose object pass stopped (#5857), saying what was
/// written: the objects before the failure, and no database rows, since the
/// tables are restored only after every object is.
fn object_pass_failed(error: AppError, objects_written: i32) -> AppError {
    let note = format!(
        "No database rows were restored. {objects_written} artifact object(s) were written to \
         storage before the restore stopped; no row refers to them yet. Re-running the restore \
         from an intact archive is safe: it writes every object again, then restores the tables."
    );
    match error {
        AppError::Validation(m) => AppError::Validation(format!("{m}. {note}")),
        AppError::Storage(m) => AppError::Storage(format!("{m}. {note}")),
        AppError::Internal(m) => AppError::Internal(format!("{m}. {note}")),
        AppError::NotFound(m) => AppError::NotFound(format!("{m}. {note}")),
        AppError::Database(m) => AppError::Database(format!("{m}. {note}")),
        other => {
            tracing::warn!(error = %other, "restore stopped in its object pass. {note}");
            other
        }
    }
}

/// A backend that cannot report the length without reading gets that one object buffered
async fn open_sized_stream(
    backend: &dyn crate::storage::StorageBackend,
    key: &str,
) -> Result<(u64, BoxStream<'static, Result<Bytes>>)> {
    match backend.stored_size(key).await? {
        Some(size) => Ok((size, backend.get_stream(key).await?)),
        None => {
            let bytes = backend.get(key).await?;
            let size = bytes.len() as u64;
            Ok((
                size,
                futures::stream::once(async move { Ok(bytes) }).boxed(),
            ))
        }
    }
}

impl BackupService {
    pub fn new(db: PgPool, storage: Arc<StorageService>) -> Self {
        // Default: backup archives live in the same bucket as artifacts, so
        // the archive handle is just a clone of primary storage. This keeps
        // behavior byte-identical when `BACKUP_S3_BUCKET` is unset (#2507).
        let archive_storage = storage.clone();
        Self {
            db,
            storage,
            storage_registry: None,
            archive_storage,
            active_backup: Arc::new(Mutex::new(None)),
        }
    }

    /// Attach the deployment's storage registry so artifact bytes are read
    /// from and written to each repository's configured backend and path
    /// (#5053).
    ///
    /// Without it the service uses [`Self::storage`] for every artifact. That
    /// is only correct when every repository stores objects directly under the
    /// global root; a filesystem repository roots them at its own
    /// `storage_path`, so a backup must resolve the repository location per
    /// artifact rather than reuse one handle for all of them.
    pub fn with_storage_registry(mut self, storage_registry: Arc<StorageRegistry>) -> Self {
        self.storage_registry = Some(storage_registry);
        self
    }

    /// Construct a backup service whose **archives** are read from/written to a
    /// dedicated storage handle, separate from the artifact storage (#2507).
    ///
    /// Callers resolve `archive_storage` via
    /// [`StorageService::backup_archive_from_config`]; when `BACKUP_S3_BUCKET`
    /// is unset it is a clone of `storage`, so this is equivalent to
    /// [`BackupService::new`].
    pub fn with_archive_storage(
        db: PgPool,
        storage: Arc<StorageService>,
        archive_storage: Arc<StorageService>,
    ) -> Self {
        Self {
            db,
            storage,
            storage_registry: None,
            archive_storage,
            active_backup: Arc::new(Mutex::new(None)),
        }
    }

    /// Create a new backup job
    pub async fn create(&self, req: CreateBackupRequest) -> Result<Backup> {
        validate_backup_request(req.backup_type, req.since)?;
        let prefix = std::env::var("BACKUP_S3_PREFIX").ok();
        let file_id = Uuid::new_v4();
        let filename = resolve_backup_filename(req.name.as_deref(), file_id)?;
        let storage_path = backup_storage_key(
            prefix.as_deref(),
            &format!("backups/{}/{}", Utc::now().format("%Y/%m/%d"), filename),
        );

        let backup = sqlx::query_as!(
            Backup,
            r#"
            INSERT INTO backups (backup_type, storage_path, created_by, metadata)
            VALUES ($1, $2, $3, $4)
            RETURNING
                id, backup_type as "backup_type: BackupType",
                status as "status: BackupStatus",
                storage_path, size_bytes, artifact_count,
                started_at, completed_at, error_message,
                metadata, created_by, created_at, payload_checksum
            "#,
            req.backup_type as BackupType,
            storage_path,
            req.created_by,
            serde_json::json!({
                "repository_ids": req.repository_ids,
                "exclude_repository_ids": req.exclude_repository_ids,
                "since": req.since,
                "name": req.name,
            })
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(backup)
    }

    /// Get backup by ID
    pub async fn get_by_id(&self, id: Uuid) -> Result<Backup> {
        let backup = sqlx::query_as!(
            Backup,
            r#"
            SELECT
                id, backup_type as "backup_type: BackupType",
                status as "status: BackupStatus",
                storage_path, size_bytes, artifact_count,
                started_at, completed_at, error_message,
                metadata, created_by, created_at, payload_checksum
            FROM backups
            WHERE id = $1
            "#,
            id
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Backup not found".to_string()))?;

        Ok(backup)
    }

    /// List backups
    pub async fn list(
        &self,
        status: Option<BackupStatus>,
        backup_type: Option<BackupType>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<Backup>, i64)> {
        let backups = sqlx::query_as!(
            Backup,
            r#"
            SELECT
                id, backup_type as "backup_type: BackupType",
                status as "status: BackupStatus",
                storage_path, size_bytes, artifact_count,
                started_at, completed_at, error_message,
                metadata, created_by, created_at, payload_checksum
            FROM backups
            WHERE ($1::backup_status IS NULL OR status = $1)
              AND ($2::backup_type IS NULL OR backup_type = $2)
            ORDER BY created_at DESC
            OFFSET $3
            LIMIT $4
            "#,
            status as Option<BackupStatus>,
            backup_type as Option<BackupType>,
            offset,
            limit
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let total = sqlx::query_scalar!(
            r#"
            SELECT COUNT(*) as "count!"
            FROM backups
            WHERE ($1::backup_status IS NULL OR status = $1)
              AND ($2::backup_type IS NULL OR backup_type = $2)
            "#,
            status as Option<BackupStatus>,
            backup_type as Option<BackupType>
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((backups, total))
    }

    /// Execute a backup, treating a failed run as an `Err`.
    ///
    /// Kept for callers whose own bookkeeping keys off the `Result` — the
    /// scheduler marks its `backup_schedule_runs` occurrence failed from this
    /// `Err` — so their behavior is byte-for-byte unchanged. Callers that need
    /// to report the run's outcome rather than react to it use
    /// [`execute_run`](Self::execute_run).
    pub async fn execute(&self, backup_id: Uuid) -> Result<Backup> {
        self.execute_cancellable(backup_id, CancellationToken::new())
            .await
    }

    /// [`execute`](Self::execute) with an external cancellation boundary: the
    /// scheduler passes the token wired to its run-claim renewal loop so a
    /// lost claim aborts the in-flight archive between chunks (#3084). A
    /// fresh, never-cancelled token makes this identical to `execute`.
    pub async fn execute_cancellable(
        &self,
        backup_id: Uuid,
        cancel: CancellationToken,
    ) -> Result<Backup> {
        let run = self.execute_run_cancellable(backup_id, cancel).await?;
        match run.failure {
            Some(message) => Err(AppError::Internal(message)),
            None => Ok(run.backup),
        }
    }

    /// Execute a backup and report how the run ended.
    ///
    /// Returns `Ok` for any run that actually executed, including one that
    /// FAILED — the failure is carried in [`BackupRun::failure`] and is already
    /// persisted on the backup row as `status = failed` plus `error_message`
    /// (#3327). `Err` is reserved for the cases where there is no run outcome
    /// to report: another backup is already in progress, the backup does not
    /// exist, or the status bookkeeping itself could not be written.
    pub async fn execute_run(&self, backup_id: Uuid) -> Result<BackupRun> {
        self.execute_run_cancellable(backup_id, CancellationToken::new())
            .await
    }

    /// [`execute_run`](Self::execute_run) with an external cancellation
    /// boundary — see [`execute_cancellable`](Self::execute_cancellable).
    pub async fn execute_run_cancellable(
        &self,
        backup_id: Uuid,
        cancel: CancellationToken,
    ) -> Result<BackupRun> {
        // Read the row up front so audit events and metrics can name the
        // backup's type and creator even when the run itself fails (#3011).
        let pending = self.get_by_id(backup_id).await?;
        let backup_type_str = format!("{:?}", pending.backup_type).to_lowercase();

        // Check if another backup is running
        {
            let mut active = self.active_backup.lock().await;
            if active.is_some() {
                return Err(AppError::Conflict(
                    "Another backup is already in progress".to_string(),
                ));
            }
            *active = Some(backup_id);
        }

        // Mark as in progress
        self.update_status(backup_id, BackupStatus::InProgress, None)
            .await?;

        self.log_audit(
            AuditEntry::new(AuditAction::BackupStarted, ResourceType::Backup)
                .resource(backup_id)
                .details(serde_json::json!({ "backup_type": backup_type_str })),
            pending.created_by,
        )
        .await;

        let started = std::time::Instant::now();
        let result = self.do_backup(backup_id, &cancel).await;
        metrics_service::record_backup(
            &backup_type_str,
            result.is_ok(),
            started.elapsed().as_secs_f64(),
        );

        // Clear active backup
        {
            let mut active = self.active_backup.lock().await;
            *active = None;
        }

        match result {
            Ok(backup) => {
                self.update_status(backup_id, BackupStatus::Completed, None)
                    .await?;
                self.log_audit(
                    AuditEntry::new(AuditAction::BackupCompleted, ResourceType::Backup)
                        .resource(backup_id)
                        .details(serde_json::json!({
                            "backup_type": backup_type_str,
                            "size_bytes": backup.size_bytes,
                            "artifact_count": backup.artifact_count,
                        })),
                    pending.created_by,
                )
                .await;
                // Re-read for the same reason the failed arm does: `do_backup`
                // loaded the row while it was still `in_progress`, so returning
                // it unchanged would answer a caller that has just been told to
                // trust `status` with a status that is no longer true. Falls
                // back to the pre-read row if the re-read fails — the run did
                // complete, and that is not worth failing the call over.
                let backup = self.get_by_id(backup_id).await.unwrap_or(backup);
                Ok(BackupRun {
                    backup,
                    failure: None,
                })
            }
            Err(e) => {
                let message = e.to_string();
                self.update_status(backup_id, BackupStatus::Failed, Some(&message))
                    .await?;
                self.log_audit(
                    AuditEntry::new(AuditAction::BackupFailed, ResourceType::Backup)
                        .resource(backup_id)
                        .details(serde_json::json!({
                            "backup_type": backup_type_str,
                            "error": message,
                        })),
                    pending.created_by,
                )
                .await;
                // Re-read so the caller receives the row exactly as persisted
                // (`status = failed`, `error_message` set). If even that read
                // fails there is no recorded outcome to report, so the original
                // error propagates rather than being invented.
                match self.get_by_id(backup_id).await {
                    Ok(backup) => Ok(BackupRun {
                        backup,
                        failure: Some(message),
                    }),
                    Err(_) => Err(e),
                }
            }
        }
    }

    /// Best-effort audit write for backup/restore lifecycle events (#3011).
    ///
    /// Backup and restore are among the highest-privilege operations in the
    /// product, so every run leaves `BACKUP_*` / `RESTORE_*` entries in the
    /// audit trail. Audit failure never fails the operation itself — the run's
    /// own durable bookkeeping (the `backups` row) is the source of truth.
    async fn log_audit(&self, entry: AuditEntry, actor: Option<Uuid>) {
        let entry = match actor {
            Some(user_id) => entry.user(user_id),
            None => entry,
        };
        if let Err(e) = AuditService::new(self.db.clone()).log(entry).await {
            tracing::warn!(error = %e, "failed to write backup audit event");
        }
    }

    async fn do_backup(&self, backup_id: Uuid, cancel: &CancellationToken) -> Result<Backup> {
        let backup = self.get_by_id(backup_id).await?;
        // The disk usage threshold (#5191): an archive written to the storage
        // volume itself (no BACKUP_S3_BUCKET, filesystem storage) is refused
        // while the volume is at its block threshold, before anything is
        // exported. An archive in a separate bucket is not.
        if let Some(refusal) = archive_disk_refusal(&self.archive_storage) {
            return Err(AppError::QuotaRefused(Box::new(refusal)));
        }

        // Export database tables as JSON
        let mut table_names = vec![
            "users",
            "repositories",
            "artifacts",
            "download_statistics",
            "api_tokens",
            "roles",
            "user_roles",
            "permission_grants",
        ];

        // Optional "changes since" cutoff (#2789). When present only artifacts
        // modified at-or-after this timestamp are dumped, so an incremental
        // backup can capture just the delta from a given date to now. `None`
        // keeps every artifact, preserving the historical behavior.
        let since_filter = parse_since_filter(backup.metadata.as_ref());

        // Layout and artifact rows must describe the same database snapshot.
        let (mut snapshot, repository_filter) =
            Self::open_export_snapshot(&self.db, backup.metadata.as_ref()).await?;
        let mut table_data: Vec<(String, Vec<u8>)> = Vec::new();
        for table in &table_names {
            ensure_backup_not_cancelled(cancel)?;
            let json_data = Self::export_core_table(
                &mut snapshot,
                table,
                repository_filter.as_deref(),
                since_filter,
            )
            .await?;
            let json_bytes = serde_json::to_vec_pretty(&json_data)?;
            table_data.push((table.to_string(), json_bytes));
        }
        // Images, groups, webhooks, settings and scan data (#5654).
        ensure_backup_not_cancelled(cancel)?;
        table_data.extend(
            content_tables::export_content_tables(
                &mut snapshot,
                repository_filter.as_deref(),
                since_filter,
            )
            .await?,
        );
        table_names.extend(content_tables::restore_order());

        // Fetch artifact objects and content. A metadata backup carries no
        // artifact bytes — that is the advertised distinction between the
        // types, so it must be honored rather than silently producing a full
        // archive (#3011). Each object carries its repository's storage
        // location, because a filesystem repository roots its bytes under its
        // own `storage_path` rather than the deployment-global root (#5053).
        let artifacts = if backup_includes_artifact_bytes(backup.backup_type) {
            Self::artifact_objects(&mut snapshot, repository_filter.as_deref(), since_filter)
                .await?
        } else {
            Vec::new()
        };
        let contents = Self::backup_contents(
            &mut snapshot,
            backup.backup_type,
            repository_filter.as_deref(),
        )
        .await?;
        snapshot.commit().await?;

        let storage_path = backup
            .storage_path
            .clone()
            .ok_or_else(|| AppError::Internal("Backup has no storage path".to_string()))?;

        // Entries stream through a blocking tar+gzip writer into a pipe the archive store uploads from (#5336)
        let (pieces, pieces_rx) = mpsc::channel(ARCHIVE_QUEUE_DEPTH);
        let (sink, pipe) = tokio::io::duplex(ARCHIVE_CHUNK);
        let (sealed_tx, sealed_rx) = oneshot::channel();
        let (entries_written, writer_progress) = watch::channel(0);
        let writer = tokio::task::spawn_blocking(move || {
            let written = write_archive(pieces_rx, SyncIoBridge::new(sink), entries_written);
            let _ = sealed_tx.send(written.is_ok());
            written
        });
        let upload = self
            .archive_storage
            .put_stream(&storage_path, sealed_archive_stream(pipe, sealed_rx));
        let feed = self.feed_archive(
            (pieces, writer_progress),
            &backup,
            &table_names,
            table_data,
            artifacts,
            contents,
            cancel,
        );
        let (fed, uploaded) = tokio::join!(feed, upload);
        let written = writer
            .await
            .map_err(|e| AppError::Internal(format!("backup archive writer: {e}")))?;

        // A failed stage stops the others, report the cause, not the broken pipe it left behind
        let (artifact_count, unreadable) = fed?;
        let (manifest, put) = match (written, uploaded) {
            (Ok(manifest), Ok(put)) => (manifest, put),
            (Err(AppError::Io(e)), Err(upload)) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                return Err(upload)
            }
            (Err(e), _) | (Ok(_), Err(e)) => return Err(e),
        };

        // Update backup record. `payload_checksum` records the manifest's
        // digest on the ROW as well, which is what gives the restore path an
        // expected value that lives outside the archive it authenticates
        // (#3373): a tamperer who rewrites the archive — including its
        // manifest — cannot reach this column. `size_bytes` is the archive's
        // own length and is checked the same way, before a byte is
        // decompressed.
        sqlx::query(
            r#"
            UPDATE backups
            SET size_bytes = $2, artifact_count = $3, payload_checksum = $4,
                completed_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(backup_id)
        .bind(put.bytes_written as i64)
        .bind(artifact_count)
        .bind(&manifest.checksum)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // A backup that could not read every artifact's bytes must not present
        // as a clean success (#3170). The archive and its manifest are written
        // first, deliberately: the partial data plus the recorded miss count is
        // strictly more useful to an operator than discarding both, and the
        // manifest is what lets `restore` refuse the archive later. The job
        // itself then fails, so the failure is visible at the moment it happens
        // rather than at restore time when there is no recourse.
        if !unreadable.is_empty() {
            let message = unreadable_artifacts_message(&unreadable);
            if allow_partial_artifacts(backup.metadata.as_ref()) {
                tracing::warn!(
                    backup_id = %backup_id,
                    unreadable = unreadable.len(),
                    "{}", message
                );
            } else {
                tracing::error!(backup_id = %backup_id, "{}", message);
                return Err(AppError::Internal(message));
            }
        }

        self.get_by_id(backup_id).await
    }

    /// Record what this backup covers and what it leaves out (#5654), read in
    /// the backup's own snapshot.
    ///
    /// The excluded tables come from the catalog, so the list stays exact as
    /// migrations add tables. The OCI repositories are those in scope holding
    /// tags, blobs or manifest rows.
    async fn backup_contents(
        conn: &mut sqlx::PgConnection,
        backup_type: BackupType,
        repository_filter: Option<&[Uuid]>,
    ) -> Result<BackupContents> {
        let catalog: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' \
             ORDER BY 1",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let repo_ids: Option<Vec<Uuid>> = repository_filter.map(|r| r.to_vec());
        let oci_repositories: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT r.key FROM repositories r
            WHERE ($1::uuid[] IS NULL OR r.id = ANY($1))
              AND (EXISTS (SELECT 1 FROM oci_tags t WHERE t.repository_id = r.id)
                   OR EXISTS (SELECT 1 FROM oci_blobs b WHERE b.repository_id = r.id)
                   OR EXISTS (SELECT 1 FROM artifacts a
                              WHERE a.repository_id = r.id
                                AND ((a.path LIKE 'v2/%' AND a.path LIKE '%/manifests/%')
                                     OR starts_with(a.storage_key, $2))))
            ORDER BY r.key
            "#,
        )
        .bind(repo_ids)
        .bind(crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(BackupContents {
            artifact_bytes: backup_includes_artifact_bytes(backup_type),
            excluded: excluded_content(&catalog, backup_type),
            excluded_tables: excluded_tables(&catalog),
            oci_repositories,
        })
    }

    /// An artifact that cannot be opened is left out and recorded (#3170), one that
    /// fails partway fails the backup since its header is already written.
    ///
    /// Each artifact is opened only when the writer has written every entry
    /// sent before it (#5858). `S3_BULK_TIMEOUT_SECS` runs from the moment a
    /// GET starts, so a stream opened early and left queued behind a large or
    /// slow entry would lose part of its time limit before a byte of it was
    /// read.
    #[allow(clippy::too_many_arguments)]
    async fn feed_archive(
        &self,
        (pieces, mut writer_progress): (mpsc::Sender<ArchivePiece>, watch::Receiver<u64>),
        backup: &Backup,
        table_names: &[&str],
        table_data: Vec<(String, Vec<u8>)>,
        artifacts: Vec<ArtifactObject>,
        contents: BackupContents,
        cancel: &CancellationToken,
    ) -> Result<(i64, Vec<(String, String)>)> {
        let mut artifact_count: i64 = 0;
        let mut unreadable: Vec<(String, String)> = Vec::new();
        let mut sent: u64 = 0;
        // A failed send means the writer stopped, it or the upload reports why
        for (name, json_bytes) in table_data {
            let entry = ArchiveEntry {
                path: format!("database/{}.json", name),
                size: json_bytes.len() as u64,
                body: futures::stream::once(async move { Ok(Bytes::from(json_bytes)) }).boxed(),
                name,
            };
            if pieces.send(ArchivePiece::Entry(entry)).await.is_err() {
                return Ok((artifact_count, unreadable));
            }
            sent += 1;
        }
        for artifact in artifacts {
            ensure_backup_not_cancelled(cancel)?;
            // A writer that stopped drops its progress sender; it or the upload reports why
            if writer_progress
                .wait_for(|written| *written >= sent)
                .await
                .is_err()
            {
                return Ok((artifact_count, unreadable));
            }
            let (size, body) = match self.open_artifact(&artifact).await {
                Ok(opened) => opened,
                Err(e) => {
                    tracing::warn!(
                        backup_id = %backup.id,
                        storage_key = %artifact.storage_key,
                        locations = artifact.locations.len(),
                        error = %e,
                        "backup could not read artifact bytes; the archive will not contain this object"
                    );
                    unreadable.push((artifact.storage_key, e.to_string()));
                    continue;
                }
            };
            let entry = ArchiveEntry {
                path: format!("artifacts/{}", artifact.storage_key),
                size,
                body,
                name: artifact.storage_key,
            };
            if pieces.send(ArchivePiece::Entry(entry)).await.is_err() {
                return Ok((artifact_count, unreadable));
            }
            sent += 1;
            artifact_count += 1;
        }

        // Checked before the seal, which is what lets the upload publish the archive (#3084)
        ensure_backup_not_cancelled(cancel)?;

        // Both counts are recorded so an archive can be audited without re-running it (#3170)
        let manifest = BackupManifest {
            version: "1.0".to_string(),
            backup_id: backup.id,
            backup_type: backup.backup_type,
            created_at: Utc::now(),
            database_tables: table_names.iter().map(|s| s.to_string()).collect(),
            artifact_count,
            artifacts_unreadable: unreadable.len() as i64,
            total_size_bytes: 0,
            checksum: String::new(),
            contents,
        };
        let _ = pieces.send(ArchivePiece::Seal(manifest)).await;
        Ok((artifact_count, unreadable))
    }

    /// Export one core table limited to the backup's scope (#5884). The
    /// repository filter keeps `repositories` to the repositories in scope,
    /// and `artifacts` and `download_statistics` to the artifacts in scope
    /// (repository filter and `since` cutoff), so a scoped archive never
    /// brings back a repository it does not cover or a statistics row whose
    /// artifact it does not carry. Every other core table is server-wide and
    /// exported whole. Without a filter or cutoff this is [`Self::export_table`].
    ///
    /// A scoped `repositories` row whose curation source or target is out of
    /// scope has that column written as NULL: the archive does not carry the
    /// referenced repository, so restoring the reference would fail its
    /// foreign key once that repository is gone.
    async fn export_core_table(
        conn: &mut sqlx::PgConnection,
        table: &str,
        repository_filter: Option<&[Uuid]>,
        since: Option<DateTime<Utc>>,
    ) -> Result<serde_json::Value> {
        let repo_ids: Option<Vec<Uuid>> = repository_filter.map(|r| r.to_vec());
        // The scoped arms name their table literally; every other table is
        // validated by `export_table`.
        let query = match table {
            "artifacts" => return Self::export_artifacts(conn, repository_filter, since).await,
            "repositories" if repo_ids.is_some() => {
                // `$2` is bound for every query; this keeps it typed.
                format!(
                    "{REPOSITORIES_SCOPED_EXPORT_SQL} WHERE t.id = ANY($1) \
                     AND ($2::timestamptz IS NULL OR TRUE)"
                )
            }
            "download_statistics" if repo_ids.is_some() || since.is_some() => format!(
                "SELECT row_to_json(t) FROM download_statistics t WHERE t.artifact_id IN ({})",
                content_tables::ARTIFACTS_IN_SCOPE
            ),
            _ => return Self::export_table(conn, table).await,
        };
        let rows: Vec<serde_json::Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(&*query))
            .bind(repo_ids)
            .bind(since)
            .fetch_all(conn)
            .await
            .map_err(|e| AppError::Database(format!("export {table}: {e}")))?;
        Ok(serde_json::Value::Array(rows))
    }

    async fn export_table(conn: &mut sqlx::PgConnection, table: &str) -> Result<serde_json::Value> {
        validate_export_table(table)?;

        // Export table data as JSON array
        let query = if table == "repositories" {
            REPOSITORIES_EXPORT_SQL.to_string()
        } else if table == "api_tokens" {
            API_TOKENS_EXPORT_SQL.to_string()
        } else {
            format!("SELECT row_to_json(t) FROM {} t", table)
        };
        let rows: Vec<serde_json::Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(&*query))
            .fetch_all(conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(serde_json::Value::Array(rows))
    }

    /// Resolve the effective set of repository ids covered by a backup from its
    /// stored metadata (#2772).
    ///
    /// Reads the optional `repository_ids` (include) and `exclude_repository_ids`
    /// (exclude) lists and combines them via [`resolve_effective_repository_ids`].
    /// Returns `None` when no filtering applies (no include list and no
    /// exclusions), so full backups keep dumping every repository exactly as
    /// before. The complete repository set is only queried for the exclude-only
    /// case, where it is needed to compute "everything except the excluded ids".
    /// Open the backup's `REPEATABLE READ, READ ONLY` snapshot and resolve
    /// its repository filter inside it (#5884), so an exclude-only filter
    /// lists exactly the repositories the snapshot's rows are read from. The
    /// filter's query, when it runs, is the snapshot's first.
    async fn open_export_snapshot(
        db: &PgPool,
        metadata: Option<&serde_json::Value>,
    ) -> Result<(
        sqlx::Transaction<'static, sqlx::Postgres>,
        Option<Vec<Uuid>>,
    )> {
        let mut snapshot = db.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *snapshot)
            .await?;
        let repository_filter = Self::effective_repository_filter(&mut snapshot, metadata).await?;
        Ok((snapshot, repository_filter))
    }

    async fn effective_repository_filter(
        conn: &mut sqlx::PgConnection,
        metadata: Option<&serde_json::Value>,
    ) -> Result<Option<Vec<Uuid>>> {
        let include_filter: Option<Vec<Uuid>> = metadata
            .and_then(|m| m.get("repository_ids"))
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let exclude_filter: Option<Vec<Uuid>> = metadata
            .and_then(|m| m.get("exclude_repository_ids"))
            .and_then(|v| serde_json::from_value(v.clone()).ok());

        let needs_all_repositories = include_filter.is_none()
            && exclude_filter
                .as_ref()
                .is_some_and(|ex: &Vec<Uuid>| !ex.is_empty());
        let all_repository_ids: Vec<Uuid> = if needs_all_repositories {
            sqlx::query_scalar("SELECT id FROM repositories")
                .fetch_all(conn)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?
        } else {
            Vec::new()
        };

        Ok(resolve_effective_repository_ids(
            include_filter,
            exclude_filter,
            &all_repository_ids,
        ))
    }

    /// List the artifact objects to include in a backup together with the
    /// storage locations of the repositories that reference each one.
    ///
    /// This is the read path that makes filesystem repositories work: their
    /// bytes live under `<repo.storage_path>` (e.g.
    /// `<STORAGE_PATH>/maven-releases`), not under the deployment-global
    /// storage root, so a single global handle cannot reach them (#5053).
    ///
    /// The filters are the backup's repository filter (`None` => every
    /// repository) and the optional `since` cutoff (#2789; `None` => every
    /// modification time); both are null-guarded. Each storage key appears
    /// once, however many repositories reference it, so a shared
    /// content-addressed object is read and archived once and the manifest's
    /// `artifact_count` counts objects, not references.
    async fn artifact_objects(
        conn: &mut sqlx::PgConnection,
        repository_filter: Option<&[Uuid]>,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<ArtifactObject>> {
        let repo_ids: Option<Vec<Uuid>> = repository_filter.map(|r| r.to_vec());
        // OCI blob bytes are archived like artifact bytes (#5654).
        let query = format!(
            r#"
            SELECT a.storage_key, r.storage_backend, r.storage_path
            FROM artifacts a
            JOIN repositories r ON r.id = a.repository_id
            WHERE ($1::uuid[] IS NULL OR a.repository_id = ANY($1))
              AND ($2::timestamptz IS NULL OR a.updated_at >= $2)
            UNION
            {}
            ORDER BY 1, 2, 3
            "#,
            content_tables::OCI_BLOB_OBJECTS_SQL
        );
        let rows: Vec<(String, String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(&*query))
            .bind(repo_ids)
            .bind(since)
            .fetch_all(conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Rows arrive sorted by key, so each key's locations are adjacent.
        let mut objects: Vec<ArtifactObject> = Vec::new();
        for (storage_key, backend, path) in rows {
            let location = StorageLocation { backend, path };
            match objects.last_mut() {
                Some(last) if last.storage_key == storage_key => last.locations.push(location),
                _ => objects.push(ArtifactObject {
                    storage_key,
                    locations: vec![location],
                }),
            }
        }
        Ok(objects)
    }

    /// Read one artifact's bytes from a repository storage location that
    /// references it.
    ///
    /// The locations are tried in order and the first readable copy wins, so a
    /// shared object is still captured when one repository's copy is missing.
    /// Falls back to the deployment-global handle when no registry is attached
    /// (legacy construction), preserving the historical behavior exactly.
    async fn open_artifact(
        &self,
        artifact: &ArtifactObject,
    ) -> Result<(u64, BoxStream<'static, Result<Bytes>>)> {
        let Some(registry) = &self.storage_registry else {
            let size = self.storage.size(&artifact.storage_key).await?;
            let body = self.storage.get_stream(&artifact.storage_key).await?;
            return Ok((size, body));
        };
        let mut last_error = None;
        for location in &artifact.locations {
            let opened = match registry.backend_for(location) {
                Ok(backend) => open_sized_stream(backend.as_ref(), &artifact.storage_key).await,
                Err(e) => Err(e),
            };
            match opened {
                Ok(opened) => return Ok(opened),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            AppError::Internal(format!(
                "artifact {} has no repository storage location",
                artifact.storage_key
            ))
        }))
    }

    /// Resolve where a restore writes each archived artifact key (#5053).
    ///
    /// Every repository that owns the key in the archive gets a copy. Each
    /// owner's location comes from the LIVE `repositories` row when there is
    /// one: with `ON CONFLICT DO NOTHING` an existing repository keeps its own
    /// `storage_path`, and a new host may mount `STORAGE_PATH` elsewhere, so
    /// the path recorded in the archive can be stale.
    ///
    /// The objects are restored before the tables (#5857), so a repository the
    /// archive brings back has no live row yet. When `restores_rows` and no
    /// live repository holds its key, the table pass that follows inserts the
    /// archived row, so its archived location is the location that row will
    /// name and is used as is, exactly as the live row was used when the
    /// tables went first. Otherwise (a bytes-only restore, or a key a live
    /// repository already holds, whose row will be skipped) the archived
    /// location is used only after [`validate_archived_location`] accepts it.
    /// An owner whose location is refused is reported in `result.errors` and
    /// skipped.
    ///
    /// Keys absent from the returned map have no owner with a known location
    /// (e.g. a legacy archive without the rows) and keep the global-handle
    /// behavior.
    async fn resolve_restore_locations(
        &self,
        registry: &StorageRegistry,
        owners: ArchiveArtifactOwners,
        restores_rows: bool,
        result: &mut RestoreResult,
    ) -> Result<std::collections::HashMap<String, Vec<StorageLocation>>> {
        use std::collections::{HashMap, HashSet};

        let mut repository_ids: Vec<Uuid> = owners.owners.values().flatten().copied().collect();
        repository_ids.sort_unstable();
        repository_ids.dedup();
        let live: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT id, storage_backend, storage_path FROM repositories WHERE id = ANY($1)",
        )
        .bind(&repository_ids)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let mut repository_locations: HashMap<Uuid, StorageLocation> = live
            .into_iter()
            .map(|(id, backend, path)| (id, StorageLocation { backend, path }))
            .collect();
        // Archived keys a live repository already holds: those rows are
        // skipped by the table pass.
        let wanted_keys: Vec<&str> = repository_ids
            .iter()
            .filter(|id| !repository_locations.contains_key(id))
            .filter_map(|id| owners.archived_keys.get(id).map(String::as_str))
            .collect();
        let taken_keys: HashSet<String> = if restores_rows && !wanted_keys.is_empty() {
            sqlx::query_scalar("SELECT key FROM repositories WHERE key = ANY($1)")
                .bind(&wanted_keys)
                .fetch_all(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };

        let mut refused: Vec<Uuid> = Vec::new();
        for id in repository_ids {
            if repository_locations.contains_key(&id) {
                continue;
            }
            let Some(archived) = owners.archived_locations.get(&id) else {
                continue;
            };
            let inserted_by_this_restore = restores_rows
                && owners
                    .archived_keys
                    .get(&id)
                    .is_some_and(|key| !taken_keys.contains(key));
            if inserted_by_this_restore {
                repository_locations.insert(id, archived.clone());
                continue;
            }
            match validate_archived_location(archived, registry.filesystem_bucket_root()) {
                Ok(()) => {
                    repository_locations.insert(id, archived.clone());
                }
                Err(reason) => {
                    refused.push(id);
                    tracing::warn!(repository_id = %id, "{}", reason);
                    result.errors.push(format!(
                        "not restoring artifact bytes for repository {id}: it does not exist on \
                         this server and {reason}"
                    ));
                }
            }
        }

        let mut locations: HashMap<String, Vec<StorageLocation>> = HashMap::new();
        for (storage_key, repositories) in owners.owners {
            let mut key_locations: Vec<StorageLocation> = Vec::new();
            for location in repositories
                .iter()
                .filter_map(|id| repository_locations.get(id))
            {
                if !key_locations.contains(location) {
                    key_locations.push(location.clone());
                }
            }
            // No owner has any repository row, live or archived: the archive
            // cannot say where the bytes belong, so the key keeps the legacy
            // global-handle behavior (it is left out of the map). A key whose
            // only owners were refused stays in the map with no destinations.
            if key_locations.is_empty() && !repositories.iter().any(|id| refused.contains(id)) {
                continue;
            }
            locations.insert(storage_key, key_locations);
        }
        Ok(locations)
    }

    /// Export the `artifacts` table as a JSON array, honoring the resolved
    /// repository filter (#2772) and the optional `since` cutoff (#2789).
    ///
    /// When both filters are `None` this returns every artifact row, identical
    /// to `export_table("artifacts")`, so unfiltered backups are unchanged. A
    /// repository filter keeps only the covered repositories' rows; a `since`
    /// cutoff keeps only rows with `updated_at >= since`, so an incremental
    /// backup dumps just the metadata changed after the given timestamp.
    async fn export_artifacts(
        conn: &mut sqlx::PgConnection,
        repository_filter: Option<&[Uuid]>,
        since: Option<DateTime<Utc>>,
    ) -> Result<serde_json::Value> {
        // Runtime (non-macro) query so no offline `.sqlx` prepare is needed and
        // both optional predicates live in a single statement.
        let repo_ids: Option<Vec<Uuid>> = repository_filter.map(|r| r.to_vec());
        let rows: Vec<serde_json::Value> = sqlx::query_scalar(
            r#"
            SELECT row_to_json(t) FROM artifacts t
            WHERE ($1::uuid[] IS NULL OR repository_id = ANY($1))
              AND ($2::timestamptz IS NULL OR updated_at >= $2)
            "#,
        )
        .bind(repo_ids)
        .bind(since)
        .fetch_all(conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(serde_json::Value::Array(rows))
    }

    async fn update_status(
        &self,
        backup_id: Uuid,
        status: BackupStatus,
        error_message: Option<&str>,
    ) -> Result<()> {
        let started_at = if status == BackupStatus::InProgress {
            Some(Utc::now())
        } else {
            None
        };

        let completed_at = if matches!(
            status,
            BackupStatus::Completed | BackupStatus::Failed | BackupStatus::Cancelled
        ) {
            Some(Utc::now())
        } else {
            None
        };

        sqlx::query(
            r#"
            UPDATE backups
            SET
                status = $2,
                error_message = COALESCE($3, error_message),
                started_at = COALESCE($4, started_at),
                completed_at = COALESCE($5, completed_at)
            WHERE id = $1
            "#,
        )
        .bind(backup_id)
        .bind(status)
        .bind(error_message)
        .bind(started_at)
        .bind(completed_at)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }

    /// Restore from a backup.
    ///
    /// Reads the archive twice: once to verify it, holding only the table
    /// dumps, then again to stream the artifacts to storage.
    pub async fn restore(&self, backup_id: Uuid, options: RestoreOptions) -> Result<RestoreResult> {
        let backup = self.get_by_id(backup_id).await?;

        if backup.status != BackupStatus::Completed {
            return Err(AppError::Validation(
                "Can only restore from completed backups".to_string(),
            ));
        }

        // `target_repository_id` has never been read by anything (#3373): a
        // caller who scoped a restore to one repository got a full global
        // ingest of the identity tables and a 200. Silently ignoring a
        // parameter is worse than not offering it, so it is refused until it
        // means something.
        if options.target_repository_id.is_some() {
            return Err(AppError::Validation(
                "target_repository_id is not supported: a restore always ingests the whole \
                 archive, and accepting a scope this operation does not honor would report a \
                 partial restore that did not happen. Omit the field."
                    .to_string(),
            ));
        }

        // Restore is among the highest-privilege operations in the product;
        // every attempt and its outcome must reach the audit trail (#3011).
        // `allow_unverified_archive` is recorded on the attempt because it is
        // the one way an archive whose integrity could not be established
        // reaches the database (#3373).
        self.log_audit(
            AuditEntry::new(AuditAction::RestoreStarted, ResourceType::Backup)
                .resource(backup_id)
                .details(serde_json::json!({
                    "restore_database": options.restore_database,
                    "restore_artifacts": options.restore_artifacts,
                    "allow_unverified_archive": options.allow_unverified_archive,
                    "rebind_identities_by_name": options.rebind_identities_by_name,
                })),
            options.actor,
        )
        .await;

        let result = self.do_restore(&backup, &options).await;
        match &result {
            Ok(r) => {
                // One event per restore that held identity rows back, so the
                // operator can see whose access did not come back.
                if !r.identity_rows_skipped.is_empty() {
                    self.log_audit(
                        AuditEntry::new(
                            AuditAction::RestoreIdentityRowsSkipped,
                            ResourceType::Backup,
                        )
                        .resource(backup_id)
                        .details(serde_json::json!({
                            "skipped": r.identity_rows_skipped,
                        })),
                        options.actor,
                    )
                    .await;
                }
                self.log_audit(
                    AuditEntry::new(AuditAction::RestoreCompleted, ResourceType::Backup)
                        .resource(backup_id)
                        .details(serde_json::json!({
                            "tables_restored": r.tables_restored.len(),
                            "artifacts_restored": r.artifacts_restored,
                            "errors": r.errors.len(),
                            "integrity_anchor": r.integrity_anchor.to_string(),
                            "status": r.status.to_string(),
                        })),
                    options.actor,
                )
                .await;
            }
            Err(e) => {
                self.log_audit(
                    AuditEntry::new(AuditAction::RestoreFailed, ResourceType::Backup)
                        .resource(backup_id)
                        .details(serde_json::json!({ "error": e.to_string() })),
                    options.actor,
                )
                .await;
            }
        }
        result
    }

    async fn do_restore(&self, backup: &Backup, options: &RestoreOptions) -> Result<RestoreResult> {
        // Download backup archive
        let storage_path = backup
            .storage_path
            .as_ref()
            .ok_or_else(|| AppError::Internal("Backup has no storage path".to_string()))?;
        // Read the archive back from the (optionally separate) backup bucket.
        let archive_len = self.archive_storage.size(storage_path).await?;

        // The archive's own length was recorded on the row at capture time, so
        // it can be checked before a single byte is decompressed (#3373). This
        // is the cheap half of the integrity check and it refuses a swapped
        // archive -- including a decompression bomb -- without paying for the
        // decompression. Rows with no recorded length predate `size_bytes`
        // being written and fall through to the checks below.
        if let Some(recorded_len) = backup.size_bytes {
            if recorded_len >= 0 && archive_len as i64 != recorded_len {
                return Err(AppError::Validation(format!(
                    "archive integrity check failed: this backup recorded an archive of {} bytes \
                     but {} bytes were read back from storage; refusing to restore from an \
                     archive that is not the one that was captured",
                    recorded_len, archive_len
                )));
            }
        }

        // Pass one reads the whole archive and writes nothing, so an archive
        // that fails verification never reaches live storage (#5336)
        let limits = ExtractLimits::for_archive(archive_len);
        let compressed = self.archive_storage.get_stream(storage_path).await?;
        let scanned = tokio::task::spawn_blocking(move || {
            scan_archive(
                blocking_reader(compressed),
                limits,
                archive_len,
                MAX_BUFFERED_BYTES,
            )
        })
        .await
        .map_err(|e| AppError::Internal(format!("restore verify pass: {e}")))??;
        let entries = scanned.entries;

        // The archive is the untrusted input. Establish that its contents are
        // the ones this backup captured BEFORE any row is ingested (#3373).
        // Refuses outright when there is nothing to check against, rather than
        // letting a blanked manifest field turn the control off.
        let manifest = Self::read_manifest(&entries);
        let integrity_anchor = verify_archive_integrity(
            backup.payload_checksum.as_deref(),
            manifest.as_ref(),
            &scanned.checksum,
            options.allow_unverified_archive,
        )
        .map_err(AppError::Validation)?;
        // Layout values are validated up front (a malformed archive is refused
        // before anything is written); they are compared with the live
        // repositories only when rows are restored below. A bytes-only restore
        // (`restore_database: false`) installs no layout, so it must not be
        // refused over one.
        let layouts = archive_repository_layouts(&entries)?;
        let strict_layout_restore = layouts.values().any(|depth| *depth > 0);

        // Phase 2: Async restore from extracted data
        let mut result = RestoreResult::empty(integrity_anchor);

        // A restore that could not be checked against the server's own record
        // must not look identical to one that was. The `manifest` anchor only
        // proves the archive agrees with itself, and `waived` proves nothing at
        // all -- and until operators re-run their backups, EVERY pre-existing
        // archive is on the `manifest` anchor, which is exactly where the
        // original #3373 exploit still produces a clean-looking 200. Same
        // treatment the `artifacts_unreadable` case below gets: it does not fail
        // the restore, it refuses to let it report itself clean.
        match integrity_anchor {
            IntegrityAnchor::Recorded => {}
            IntegrityAnchor::Manifest => {
                tracing::warn!(
                    backup_id = %backup.id,
                    "restoring an archive verified only against its own manifest"
                );
                result.errors.push(format!(
                    "archive integrity was checked only against the archive's own manifest \
                     (backup {} has no recorded payload checksum, so it predates #3373). That \
                     detects corruption but not tampering: whoever could rewrite the payload \
                     could rewrite the manifest with it. Re-run this backup to capture an \
                     archive whose digest is recorded outside it.",
                    backup.id
                ));
            }
            IntegrityAnchor::Waived => {
                tracing::warn!(
                    backup_id = %backup.id,
                    "restoring an archive whose integrity could not be established \
                     (allow_unverified_archive)"
                );
                result.errors.push(format!(
                    "archive integrity was NOT verified: backup {} has no recorded payload \
                     checksum and the archive carries no manifest checksum, and the caller set \
                     allow_unverified_archive. Every row below was ingested from an \
                     unauthenticated archive.",
                    backup.id
                ));
            }
        }

        // An archive whose manifest records unreadable artifacts is known to be
        // missing content. Surface that as a restore error so the restore can
        // never report `errors=[]` over an incomplete archive (#3170). This is
        // the second half of the honesty guarantee: the backup fails loudly at
        // capture time, and if a partial archive was deliberately opted in to,
        // the restore still refuses to call it clean.
        if let Some(manifest) = manifest.as_ref() {
            if manifest.artifacts_unreadable > 0 {
                result.errors.push(format!(
                    "archive is incomplete: its manifest records {} artifact object(s) that were \
                     unreadable at backup time and are absent from this archive (backup {}). \
                     {} artifact object(s) were captured.",
                    manifest.artifacts_unreadable, manifest.backup_id, manifest.artifact_count
                ));
            }
        }

        // What no backup carries is not restored either, and the restore must
        // say so rather than answer `errors: []` (#5654).
        result.excluded = match manifest.as_ref() {
            Some(m) if !m.contents.excluded.is_empty() => m
                .contents
                .excluded
                .iter()
                .map(|c| c.category.clone())
                .collect(),
            // Archives written before the manifest recorded this lack the same
            // things: the exporter has never captured these categories.
            _ => {
                let mut categories: Vec<String> = Vec::new();
                if !backup_includes_artifact_bytes(backup.backup_type) {
                    categories.push(ARTIFACT_BYTES_CATEGORY.to_string());
                }
                categories.extend(LEGACY_EXCLUDED_CATEGORIES.iter().map(|c| c.to_string()));
                categories.extend(EXCLUDED_CATEGORIES.iter().map(|(c, _, _)| c.to_string()));
                categories
            }
        };
        let oci_repositories = archive_oci_repositories(&entries, manifest.as_ref());
        if !oci_repositories.is_empty() {
            result.errors.push(format!(
                "archive does not contain the Docker/OCI images of {} repositor{}: {}. A backup \
                 captures their manifest rows but not their layer blobs, tags or manifest index \
                 (#5654), so their images will not be pullable after this restore unless those \
                 blobs and tags still exist on this server.",
                oci_repositories.len(),
                if oci_repositories.len() == 1 {
                    "y"
                } else {
                    "ies"
                },
                capped_list(&oci_repositories, 10)
            ));
        }
        if backup_includes_artifact_bytes(backup.backup_type) {
            let missing = archive_missing_artifact_bytes(&entries, &scanned.artifact_keys);
            if !missing.is_empty() {
                result.errors.push(format!(
                    "archive is missing the bytes of {} artifact object(s) its own artifact rows \
                     reference: {}. Those artifacts will not be downloadable after this restore.",
                    missing.len(),
                    capped_list(&missing, 5)
                ));
            }
        }

        // A depth-bearing archive whose layout conflicts with a live
        // repository is refused before a single object is written.
        if options.restore_database {
            let mut conn = self.db.acquire().await?;
            validate_restore_layouts(&mut conn, &layouts, false).await?;
        }

        // Artifact files are restored first and the tables after them
        // (#5857). If this pass stops (the archive changed after it was
        // verified, the store went away), no row has been written yet: the
        // server is never left with rows whose bytes did not arrive, and a
        // re-run rewrites the objects already written and then restores the
        // tables. The archive's own artifact rows say which repositories own
        // each key, and each owner's repository row (the live one, or else the
        // archived one) says where its bytes go, so filesystem repositories get
        // their bytes back under their own storage path instead of the global
        // root, and a key shared by several repositories is restored to every
        // one of them (#5053). Legacy archives with no such rows, and services
        // without a registry, keep the historical global-handle behavior. An
        // object whose live row no longer has the checksum the archive
        // recorded for it changed since the backup, and is kept as it is
        // (#6976).
        let mut restored_objects = std::collections::HashSet::new();
        if options.restore_artifacts {
            if let Err(e) = self
                .restore_objects(
                    storage_path,
                    &entries,
                    &scanned.artifact_digests,
                    (limits, archive_len),
                    options.restore_database,
                    &mut restored_objects,
                    &mut result,
                )
                .await
            {
                return Err(object_pass_failed(e, result.artifacts_restored));
            }
        }

        // Restore database tables in dependency order. There is deliberately
        // no catch-all pass for other `database/*.json` entries:
        // RESTORE_TABLE_ORDER already covers every table in
        // ALLOWED_EXPORT_TABLES, and `restore_table` rejects anything outside
        // the allowlist (GHSA-95fx-g94v-8jqg), so unknown entries are ignored
        // rather than inserted into attacker-chosen tables.
        if options.restore_database {
            if strict_layout_restore {
                // A depth-bearing archive restores atomically: the layout is
                // installed before the artifacts it admits, and any failure
                // rolls back every table (#4216).
                //
                // That one transaction writes every archived repository's
                // artifacts. Since migration 446 the usage-ledger triggers
                // take its `repository_usage_ledger` rows at commit, in
                // repository-id order, so it cannot cycle on those rows with
                // another trigger-only writer (#5084). A quota admission
                // still locks a ledger row in statement order, so a deadlock
                // against one (or any other lock cycle) remains possible.
                // Postgres aborts the whole transaction, so the whole unit is
                // retried, each attempt reporting into a fresh result; the
                // objects were already written above and are not touched
                // again.
                let (db, entries, layouts) = (&self.db, &entries, &layouts);
                let anchor = result.integrity_anchor;
                let rebind = options.rebind_identities_by_name;
                let tables = crate::db::retry_on_deadlock("strict backup restore", || async move {
                    let mut attempt = RestoreResult::empty(anchor);
                    let mut tx = db.begin().await?;
                    validate_restore_layouts(&mut tx, layouts, true).await?;
                    Self::restore_tables(&mut tx, entries, layouts, true, rebind, &mut attempt)
                        .await?;
                    tx.commit().await?;
                    Ok::<_, AppError>(attempt)
                })
                .await?;
                result.tables_restored.extend(tables.tables_restored);
                result.errors.extend(tables.errors);
                result
                    .identity_rows_skipped
                    .extend(tables.identity_rows_skipped);
            } else {
                // A depth-zero (legacy) archive restores exactly as before
                // #4216: row by row in autocommit, collecting failures. One
                // transaction with a savepoint per row would hold every table
                // for the whole restore and overflow the subtransaction cache
                // on large archives, slowing every other session.
                let mut conn = self.db.acquire().await?;
                validate_restore_layouts(&mut conn, &layouts, false).await?;
                Self::restore_tables(
                    &mut conn,
                    &entries,
                    &layouts,
                    false,
                    options.rebind_identities_by_name,
                    &mut result,
                )
                .await?;
            }
            // #5793: an archive from before migration 363 carries no
            // per-image links. Its repositories go back to the
            // repository-wide digest rule until the next `oci_manifests`
            // maintenance pass re-runs their first backfill, instead of
            // answering 404 for every restored digest no tag names.
            if backup_table(&entries, "oci_image_scope_backfill").is_none() {
                let ids: Vec<Uuid> = archive_table_rows(&entries, "repositories")
                    .iter()
                    .filter_map(|row| row.get("id")?.as_str()?.parse().ok())
                    .collect();
                if !ids.is_empty() {
                    if let Err(e) =
                        crate::services::oci_image_scope::reset_backfill(&self.db, &ids).await
                    {
                        result.errors.push(format!(
                            "failed to reset the OCI image-scope backfill of the restored \
                             repositories: {e}"
                        ));
                    }
                }
            }
        }

        // #6969 RS2: a GC claim that ran between the object and table passes
        // could have deleted bytes while no row named them. Now that the rows
        // are committed, re-check each restored object behind the GC commit
        // guard and rewrite any that GC removed from the archive.
        if options.restore_artifacts && options.restore_database && !restored_objects.is_empty() {
            self.verify_restored_objects(
                storage_path,
                (limits, archive_len),
                &scanned.artifact_digests,
                restored_objects,
                &mut result,
            )
            .await?;
        }

        // Any error above means part of the archive, or part of what the
        // operator may have expected it to hold, did not come back (#5654).
        if !result.errors.is_empty() {
            result.status = RestoreStatus::Partial;
        }
        Ok(result)
    }

    /// Restore pass two: stream every archived object to the locations
    /// [`Self::resolve_restore_locations`] gives it. A per-object write
    /// failure is collected into `result`; an archive that differs from what
    /// pass one verified, or that cannot be read, ends the pass with an error.
    ///
    /// An object is not written where a live `artifacts` row reads it with a
    /// checksum the archive did not record for it ([`rows_changed_since_backup`],
    /// #6976): the artifact changed since the backup, and the table pass
    /// keeps that newer row.
    /// Such objects are kept as they are, are not counted as restored, and
    /// are reported in one `result.errors` entry.
    #[allow(clippy::too_many_arguments)]
    async fn restore_objects(
        &self,
        storage_path: &str,
        entries: &[(std::path::PathBuf, Vec<u8>)],
        artifact_digests: &[[u8; 32]],
        (limits, archive_len): (ExtractLimits, u64),
        restores_rows: bool,
        restored_objects: &mut std::collections::HashSet<(StorageLocation, String)>,
        result: &mut RestoreResult,
    ) -> Result<()> {
        let mut owners = archive_artifact_owners(entries);
        let archived_checksums = std::mem::take(&mut owners.checksums);
        let artifact_locations = match &self.storage_registry {
            Some(registry) => {
                self.resolve_restore_locations(registry, owners, restores_rows, result)
                    .await?
            }
            None => std::collections::HashMap::new(),
        };
        let bucket_root = self
            .storage_registry
            .as_ref()
            .is_some_and(|registry| registry.filesystem_bucket_root().is_some());
        // Objects left as they are because they changed since the backup.
        let mut kept: Vec<String> = Vec::new();
        // Pass two streams each artifact from the archive to its locations.
        // A restore is exempt from the disk usage threshold (#5191): an
        // operator restoring from a backup needs it to complete. It is logged.
        if !artifact_digests.is_empty() && crate::services::quota::disk::refusal(None).is_some() {
            tracing::warn!(
                artifacts = artifact_digests.len(),
                "restoring artifacts while the storage volume is at its disk block threshold; \
                 restores are exempt, but the volume may fill"
            );
        }
        if !artifact_digests.is_empty() {
            let compressed = self.archive_storage.get_stream(storage_path).await?;
            let digests = artifact_digests.to_vec();
            let (tx, mut restored) = mpsc::channel(1);
            let reader = tokio::task::spawn_blocking(move || {
                let compressed = blocking_reader(compressed);
                stream_artifact_entries(compressed, limits, archive_len, &digests, tx)
            });
            while let Some(RestoreEntry { storage_key, body }) = restored.recv().await {
                // A dropped body is fine: the reader keeps reading and
                // checking the entry. The live rows are read here, just
                // before this object's writes, rather than once for the
                // whole pass; a redeploy landing between this read and the
                // write is not covered (restore races, #6969).
                let archived = archived_checksums
                    .get(&storage_key)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let live = match self.live_object_rows(&storage_key, archived).await {
                    Ok(live) => live,
                    Err(e) => {
                        result.errors.push(format!(
                            "Failed to restore {storage_key}: could not compare it with the live \
                             artifact rows: {e}"
                        ));
                        continue;
                    }
                };
                let (Some(registry), Some(locations)) =
                    (&self.storage_registry, artifact_locations.get(&storage_key))
                else {
                    // Where the global handle writes cannot be matched to a
                    // repository's location, so every live row counts.
                    if let Some(row) = rows_changed_since_backup(archived, &live).first() {
                        kept.push(row.describe(&storage_key));
                        continue;
                    }
                    match self.storage.put_stream(&storage_key, body).await {
                        Ok(_) => result.artifacts_restored += 1,
                        Err(e) => result
                            .errors
                            .push(format!("Failed to restore {}: {}", storage_key, e)),
                    }
                    continue;
                };
                // Every owner was refused above (and reported there).
                if locations.is_empty() {
                    continue;
                }
                let mut body = Some(body);
                let mut copy_from = None;
                let mut restored_everywhere = true;
                for location in locations {
                    let here = live.iter().filter(|row| {
                        same_stored_object(location, &row.location, &storage_key, bucket_root)
                    });
                    // Skipped before the stream is taken, so a later
                    // location still receives it.
                    if let Some(row) = rows_changed_since_backup(archived, here).first() {
                        restored_everywhere = false;
                        kept.push(row.describe(&storage_key));
                        continue;
                    }
                    let write = match registry.backend_for(location) {
                        Ok(backend) => {
                            restore_to(
                                &self.db,
                                backend,
                                location,
                                &storage_key,
                                body.take(),
                                copy_from.as_ref(),
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    };
                    match write {
                        Ok(backend) => {
                            copy_from.get_or_insert(backend);
                            restored_objects.insert((location.clone(), storage_key.clone()));
                        }
                        Err(e) => {
                            if crate::services::artifact_service::is_cas_key_busy(&e) {
                                // A GC delete lease outlasted the guard wait:
                                // stopping the object pass here keeps the table
                                // pass from committing a row without bytes.
                                return Err(AppError::ServiceUnavailable(format!(
                                    "Storage garbage collection is still deleting {storage_key} \
                                     in {} '{}'; retry the restore once its delete finishes \
                                     or its lease expires",
                                    location.backend, location.path
                                )));
                            }
                            restored_everywhere = false;
                            result.errors.push(format!(
                                "Failed to restore {} to {} '{}': {}",
                                storage_key, location.backend, location.path, e
                            ));
                        }
                    }
                }
                if restored_everywhere {
                    result.artifacts_restored += 1;
                }
            }
            reader
                .await
                .map_err(|e| AppError::Internal(format!("restore write pass: {e}")))??;
        }
        if !kept.is_empty() {
            tracing::warn!(
                objects = kept.len(),
                "restore kept stored artifact objects that changed since the backup: {}",
                capped_list(&kept, 5)
            );
            result.errors.push(format!(
                "kept {} stored artifact object(s) as they are because they changed since this \
                 backup: {}. Their archived versions were not restored: a restore does not \
                 replace existing artifact rows, so writing the older bytes under the newer rows \
                 would make every download of those artifacts fail its integrity check.",
                kept.len(),
                capped_list(&kept, 5)
            ));
        }
        Ok(())
    }

    /// #6969 RS2: re-check every restored object behind the upload commit
    /// guard once the restored rows have been committed. GC's orphan-key
    /// re-check now sees the live row, so an object still present is safe;
    /// one deleted in the window between the object and table passes is
    /// rewritten from the archive. A fresh GC delete lease that outlasts the
    /// guard wait is reported in `result.errors` rather than passed off as a
    /// clean restore.
    async fn verify_restored_objects(
        &self,
        storage_path: &str,
        (limits, archive_len): (ExtractLimits, u64),
        artifact_digests: &[[u8; 32]],
        restored: std::collections::HashSet<(StorageLocation, String)>,
        result: &mut RestoreResult,
    ) -> Result<()> {
        use crate::services::artifact_service::{begin_guarded_cas_commit, GuardedCasCommit};

        let Some(registry) = &self.storage_registry else {
            return Ok(());
        };
        let mut pending: Vec<_> = restored.into_iter().collect();
        let mut rewrites = 0;
        while !pending.is_empty() {
            let mut missing = Vec::new();
            for (location, key) in pending {
                let outcome = match registry.backend_for(&location) {
                    Ok(backend) => {
                        begin_guarded_cas_commit(&self.db, backend.as_ref(), &location, &key).await
                    }
                    Err(e) => Err(e),
                };
                match outcome {
                    Ok(GuardedCasCommit::Ready(tx)) => {
                        tx.rollback()
                            .await
                            .map_err(|e| AppError::Database(e.to_string()))?;
                    }
                    Ok(GuardedCasCommit::Missing) => missing.push((location, key)),
                    Err(e) => result.errors.push(format!(
                        "Could not verify restored object {key} in {} '{}': {e}",
                        location.backend, location.path
                    )),
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            if rewrites >= 3 {
                for (location, key) in missing {
                    result.errors.push(format!(
                        "Restored object {key} in {} '{}' is still absent after rewriting it from \
                         the archive: its row was restored but its bytes were removed by storage \
                         garbage collection",
                        location.backend, location.path
                    ));
                }
                return Ok(());
            }
            rewrites += 1;
            tracing::warn!(
                objects = missing.len(),
                "restored objects were deleted by storage GC before their rows committed; \
                 rewriting them from the archive"
            );
            self.rewrite_missing_objects(
                registry,
                storage_path,
                (limits, archive_len),
                artifact_digests,
                &missing,
                result,
            )
            .await?;
            pending = missing;
        }
        Ok(())
    }

    /// Rewrite the given `(location, key)` pairs from the verified archive.
    /// Each one is streamed to its first location and copied from there to any
    /// other, as in the object pass; every entry is still verified by the
    /// archive reader.
    async fn rewrite_missing_objects(
        &self,
        registry: &StorageRegistry,
        storage_path: &str,
        (limits, archive_len): (ExtractLimits, u64),
        artifact_digests: &[[u8; 32]],
        missing: &[(StorageLocation, String)],
        result: &mut RestoreResult,
    ) -> Result<()> {
        let wanted: std::collections::HashSet<&str> =
            missing.iter().map(|(_, key)| key.as_str()).collect();
        let compressed = self.archive_storage.get_stream(storage_path).await?;
        let digests = artifact_digests.to_vec();
        let (tx, mut restored) = mpsc::channel(1);
        let reader = tokio::task::spawn_blocking(move || {
            stream_artifact_entries(
                blocking_reader(compressed),
                limits,
                archive_len,
                &digests,
                tx,
            )
        });
        let mut rewritten = std::collections::HashSet::new();
        while let Some(RestoreEntry { storage_key, body }) = restored.recv().await {
            if !wanted.contains(storage_key.as_str()) {
                continue;
            }
            let mut body = Some(body);
            let mut copy_from = None;
            for (location, key) in missing.iter().filter(|(_, k)| k == &storage_key) {
                let write = match registry.backend_for(location) {
                    Ok(backend) => {
                        restore_to(
                            &self.db,
                            backend,
                            location,
                            key,
                            body.take(),
                            copy_from.as_ref(),
                        )
                        .await
                    }
                    Err(e) => Err(e),
                };
                match write {
                    Ok(backend) => {
                        copy_from.get_or_insert(backend);
                    }
                    Err(e) => result.errors.push(format!(
                        "Failed to rewrite restored object {key} in {} '{}': {e}",
                        location.backend, location.path
                    )),
                }
            }
            rewritten.insert(storage_key);
        }
        reader
            .await
            .map_err(|e| AppError::Internal(format!("restore rewrite pass: {e}")))??;
        for (location, key) in missing {
            if !rewritten.contains(key.as_str()) {
                result.errors.push(format!(
                    "Could not rewrite restored object {key} in {} '{}': it is no longer in the \
                     archive",
                    location.backend, location.path
                ));
            }
        }
        Ok(())
    }

    /// The live `artifacts` rows, trashed ones included (one restored from
    /// the trash must still match its bytes), that point at `storage_key`,
    /// with where each one's repository reads it (#6976). None are read when
    /// the archive recorded no checksum for the key (`archived` is empty):
    /// there is nothing to compare them with.
    async fn live_object_rows(
        &self,
        storage_key: &str,
        archived: &[(Uuid, String)],
    ) -> Result<Vec<LiveObjectRow>> {
        if archived.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<(Uuid, String, String, String, String, String)> = sqlx::query_as(
            "SELECT r.id, r.key, a.path, a.checksum_sha256::text, r.storage_backend, \
             r.storage_path \
             FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
             WHERE a.storage_key = $1",
        )
        .bind(storage_key)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(
                |(repository_id, repository_key, path, checksum, backend, location_path)| {
                    LiveObjectRow {
                        repository_id,
                        repository_key,
                        path,
                        checksum,
                        location: StorageLocation {
                            backend,
                            path: location_path,
                        },
                    }
                },
            )
            .collect())
    }

    /// Parse `manifest.json` out of already-extracted archive entries.
    ///
    /// Returns `None` when the archive has no manifest or it does not parse —
    /// both are tolerated so a malformed manifest never blocks an otherwise
    /// usable restore. Archives written before #3170 simply report
    /// `artifacts_unreadable = 0` via the field's serde default.
    fn read_manifest(entries: &[(std::path::PathBuf, Vec<u8>)]) -> Option<BackupManifest> {
        entries
            .iter()
            .find(|(path, _)| path.file_name().and_then(|n| n.to_str()) == Some("manifest.json"))
            .and_then(|(_, content)| serde_json::from_slice::<BackupManifest>(content).ok())
    }

    #[cfg(test)]
    fn extract_entries(tar_data: &[u8]) -> Result<Vec<(std::path::PathBuf, Vec<u8>)>> {
        Self::extract_entries_bounded(tar_data, ExtractLimits::for_archive(tar_data.len() as u64))
    }

    #[cfg(test)]
    fn extract_entries_bounded(
        tar_data: &[u8],
        limits: ExtractLimits,
    ) -> Result<Vec<(std::path::PathBuf, Vec<u8>)>> {
        let mut entries = Vec::new();
        Self::walk_archive(tar_data, limits, tar_data.len() as u64, |path, _, body| {
            let mut content = Vec::new();
            body.read_to_end(&mut content)?;
            entries.push((path.to_path_buf(), content));
            Ok(())
        })?;
        Ok(entries)
    }

    /// Walk a tar.gz archive under explicit bounds (#3373), handing each entry
    /// with its size to `visit`. Both restore passes go through here.
    ///
    /// Without a bound the archive is a decompression-bomb surface: the
    /// compressed bytes are attacker-controlled in the same threat model that
    /// motivates the checksum ([`verify_archive_integrity`]), and a few hundred
    /// kilobytes of zeros expand to gigabytes.
    ///
    /// **The budget wraps the decoded stream BEFORE `tar::Archive::new`, and it
    /// has to.** A bound applied after the entry iterator yields cannot be
    /// complete, because `tar` consumes GNU LongName/LongLink and PAX extended
    /// headers *inside* `entries().next()` — `EntryFields::read_all`
    /// (`tar-0.4.46/src/entry.rs:297`, from `src/archive.rs:418/429/440`) caps
    /// only its preallocation at 128 KiB and then reads the full declared size.
    /// An entry-count check, a path guard and a per-entry `take` all run after
    /// that has already happened, so a 12 GiB extension record sails past every
    /// one of them. `build_backup_tar` emits GNU LongLink for any path over 100
    /// characters (#758), so these records are in ordinary archives, not just
    /// crafted ones. Wrapping the reader is also what `util::bounded_archive`
    /// has done for the ~20 other extractors in this codebase; this function
    /// now uses the same `BudgetReader` rather than a second, weaker scheme.
    ///
    /// Charging every byte the tar reader pulls means the budget covers entry
    /// bodies, extension records, the 512-byte header of every member and the
    /// padding between them — so an archive of a million empty entries is
    /// bounded by the same number as an archive of one huge file, and no
    /// allocation can outrun the budget because the reader stops supplying
    /// bytes at it.
    ///
    /// Entry count is bounded separately, and path shapes are rejected here
    /// rather than downstream so the guarantee does not depend on which storage
    /// backend happens to be configured: an entry whose path is absolute, or
    /// contains a `..` component, or has a root/prefix component, is refused.
    fn walk_archive(
        compressed: impl Read,
        limits: ExtractLimits,
        compressed_len: u64,
        mut visit: impl FnMut(&std::path::Path, u64, &mut dyn Read) -> Result<()>,
    ) -> Result<()> {
        let decoder = GzDecoder::new(compressed);
        let budgeted = bounded_archive::budgeted_to(decoder, limits.max_total_bytes);
        let mut archive = Archive::new(budgeted);

        let read_err = |what: &str, e: &std::io::Error| -> AppError {
            if bounded_archive::is_decompression_budget_breach(e) {
                bomb_error(&limits, compressed_len)
            } else {
                AppError::Internal(format!("Failed to {}: {}", what, e))
            }
        };

        for (seen, entry) in archive
            .entries()
            .map_err(|e| read_err("read archive entries", &e))?
            .enumerate()
        {
            let mut entry = entry.map_err(|e| read_err("read entry", &e))?;
            let path = entry
                .path()
                .map_err(|e| read_err("read entry path", &e))?
                .to_path_buf();

            if seen >= limits.max_entries {
                return Err(AppError::Validation(format!(
                    "archive rejected: it holds more than {} entries, which is past the limit \
                     this restore will decompress",
                    limits.max_entries
                )));
            }
            reject_unsafe_entry_path(&path)?;

            let size = entry.size();
            visit(&path, size, &mut entry).map_err(|e| match e {
                AppError::Io(e) => read_err("read entry data", &e),
                other => other,
            })?;
        }

        Ok(())
    }

    /// Restore the allowlisted tables of `entries` in dependency order over
    /// `conn`. `strict` (a depth-bearing archive, `conn` inside one
    /// transaction) turns any failure into an error; otherwise failures are
    /// collected into `result` and the restore continues.
    ///
    /// Archived user, role and group ids that exist here under another id
    /// are mapped onto the live rows first (#5856), so a restore into a
    /// server with its own bootstrap admin and seeded roles keeps the rows
    /// that refer to them. The rows that grant such a remapped user access
    /// are held back unless `rebind` (GHSA-mchp-g5mw-mfrx); see
    /// [`IdentityRemap::hold_back`].
    async fn restore_tables(
        conn: &mut sqlx::PgConnection,
        entries: &[(std::path::PathBuf, Vec<u8>)],
        layouts: &std::collections::BTreeMap<Uuid, u32>,
        strict: bool,
        rebind: bool,
        result: &mut RestoreResult,
    ) -> Result<()> {
        let remap = IdentityRemap::build(&mut *conn, |table| {
            backup_table(entries, table)
                .map(|content| validated_restore_rows(table, content))
                .transpose()
        })
        .await?;
        let mut held = HeldBack::new(rebind);
        for table_name in RESTORE_TABLE_ORDER
            .iter()
            .copied()
            .chain(content_tables::restore_order())
        {
            let Some(content) = backup_table(entries, table_name) else {
                continue;
            };
            match Self::restore_table_in(&mut *conn, table_name, content, strict, &remap, &mut held)
                .await
            {
                Ok(table) => {
                    tracing::info!(
                        "Restored {} rows into table '{}'",
                        table.restored,
                        table_name
                    );
                    result.tables_restored.push(table_name.to_string());
                    // Every row that did not go in is part of the archive that
                    // did not come back, so the restore cannot be `completed`.
                    if !table.failed.is_empty() {
                        result.errors.push(format!(
                            "Failed to restore {} of {} row(s) into '{}': {}",
                            table.failed.len(),
                            table.rows,
                            table_name,
                            capped_list(&table.failed, 5)
                        ));
                    }
                }
                Err(e) => {
                    if strict
                        || crate::services::rpm_layout::database_error(&e.to_string()).is_some()
                    {
                        return Err(e);
                    }
                    result
                        .errors
                        .push(format!("Failed to restore {}: {}", table_name, e));
                }
            }
            if table_name == "repositories" {
                for (&id, &depth) in layouts {
                    if depth > 0 {
                        crate::services::rpm_layout::set_depth(&mut *conn, id, depth).await?;
                    }
                }
            }
        }
        result.identity_rows_skipped.extend(held.into_skipped());
        for skipped in &result.identity_rows_skipped {
            tracing::warn!(
                table = %skipped.table,
                rows = skipped.rows,
                "restore left out access-granting rows of users or groups that exist here only \
                 as a namesake; set rebind_identities_by_name to carry them"
            );
        }
        Ok(())
    }

    /// Restore a single database table from JSON data.
    /// Uses jsonb_populate_record for proper type coercion.
    #[cfg(test)]
    async fn restore_table(&self, table: &str, content: &[u8]) -> Result<TableRestore> {
        // Validate (allowlist, JSON) before touching the pool.
        if validated_restore_rows(table, content)?.is_empty() {
            return Ok(TableRestore::default());
        }
        let mut conn = self.db.acquire().await?;
        Self::restore_table_in(
            &mut conn,
            table,
            content,
            false,
            &IdentityRemap::default(),
            &mut HeldBack::new(false),
        )
        .await
    }

    async fn restore_table_in(
        conn: &mut sqlx::PgConnection,
        table: &str,
        content: &[u8],
        strict: bool,
        remap: &IdentityRemap,
        held: &mut HeldBack,
    ) -> Result<TableRestore> {
        let mut rows = validated_restore_rows(table, content)?;
        let mut outcome = TableRestore {
            rows: rows.len(),
            ..TableRestore::default()
        };
        // Read only once a row fails, to name it by its key.
        let mut primary_key: Option<Vec<String>> = None;

        // Use jsonb_populate_record to let Postgres handle type coercion
        let query = format!(
            "INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, $1) ON CONFLICT DO NOTHING"
        );
        for (index, row) in rows.iter_mut().enumerate() {
            // Decided on the archived ids, before they are rewritten.
            if remap.hold_back(held, table, row) {
                continue;
            }
            held.unlink_parent(table, row);
            remap.apply(table, row);
            let insert = sqlx::query(sqlx::AssertSqlSafe(&*query)).bind(&*row);
            if strict {
                // `conn` is the restore's one transaction and any failure
                // aborts all of it, so a per-row savepoint would only add a
                // subtransaction per row.
                outcome.restored += insert.execute(&mut *conn).await?.rows_affected() as usize;
                continue;
            }
            // `conn` is not in a transaction: each row commits on its own.
            match insert.execute(&mut *conn).await {
                Ok(result) => {
                    outcome.restored += result.rows_affected() as usize;
                }
                Err(e) => {
                    if crate::services::rpm_layout::database_error(&e.to_string()).is_some() {
                        return Err(e.into());
                    }
                    if primary_key.is_none() {
                        primary_key = Some(primary_key_columns(&mut *conn, table).await);
                    }
                    let key = row_label(row, primary_key.as_deref().unwrap_or_default(), index);
                    let error = row_error(&e);
                    // The row itself can hold token hashes or encrypted
                    // secrets, so only its key is logged (#5856).
                    tracing::warn!(table, row = %key, error = %error, "Failed to restore row");
                    outcome.failed.push(format!("{key} ({error})"));
                }
            }
        }

        Ok(outcome)
    }

    /// Delete a backup
    pub async fn delete(&self, backup_id: Uuid) -> Result<()> {
        let backup = self.get_by_id(backup_id).await?;

        // Delete the archive from the (optionally separate) backup bucket.
        if let Some(storage_path) = &backup.storage_path {
            if self.archive_storage.exists(storage_path).await? {
                self.archive_storage.delete(storage_path).await?;
            }
        }

        // Delete from database
        sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }

    /// Cancel a running backup
    pub async fn cancel(&self, backup_id: Uuid) -> Result<()> {
        let backup = self.get_by_id(backup_id).await?;

        if backup.status != BackupStatus::InProgress && backup.status != BackupStatus::Pending {
            // A backup in a terminal state (completed/failed/cancelled) cannot be
            // cancelled. This is a state conflict, not a malformed request, so it
            // maps to HTTP 409 rather than 400. The executor for an empty backup
            // can finish before the cancel call lands, so callers (and the E2E
            // lifecycle test) must be able to distinguish "too late to cancel"
            // (409) from "bad input" (400).
            return Err(AppError::Conflict(format!(
                "Cannot cancel backup in '{}' state; only pending or in-progress backups can be cancelled",
                backup.status
            )));
        }

        self.update_status(backup_id, BackupStatus::Cancelled, None)
            .await?;

        Ok(())
    }

    /// Clean up old backups based on retention policy.
    ///
    /// Removes the backup archive from storage in addition to the database row.
    /// Selecting the eligible rows first (rather than issuing a bare `DELETE`)
    /// is deliberate: once the row is gone its `storage_path` — the only handle
    /// to the archive — is lost, so a row-only delete would strand the
    /// `.tar.gz` in object storage forever, the opposite of what a
    /// space-reclaiming retention job should do (#2787).
    pub async fn cleanup(&self, keep_count: i32, keep_days: i32) -> Result<u64> {
        // Keep the most recent N completed backups; among the rest, remove those
        // older than the retention window.
        let doomed: Vec<(Uuid, Option<String>)> = sqlx::query_as(
            r#"
            SELECT id, storage_path FROM backups
            WHERE id NOT IN (
                SELECT id FROM backups
                WHERE status = 'completed'
                ORDER BY created_at DESC
                LIMIT $1
            )
            AND created_at < NOW() - make_interval(days => $2)
            AND status = 'completed'
            "#,
        )
        .bind(keep_count as i64)
        .bind(keep_days)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let mut deleted = 0u64;
        for (id, storage_path) in doomed {
            // Best-effort delete the archive before dropping the row. If storage
            // removal fails, keep the row so a later retention run retries
            // rather than silently orphaning the archive.
            if let Some(path) = storage_path.as_deref() {
                match self.archive_storage.exists(path).await {
                    Ok(true) => {
                        if let Err(e) = self.archive_storage.delete(path).await {
                            tracing::warn!(
                                backup_id = %id,
                                storage_path = path,
                                "backup retention: failed to delete archive, retaining row for retry: {}",
                                e
                            );
                            continue;
                        }
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(
                            backup_id = %id,
                            storage_path = path,
                            "backup retention: failed to stat archive, retaining row for retry: {}",
                            e
                        );
                        continue;
                    }
                }
            }

            sqlx::query("DELETE FROM backups WHERE id = $1")
                .bind(id)
                .execute(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            deleted += 1;
        }

        Ok(deleted)
    }
}

/// Options for restore operation
#[derive(Debug, Default)]
pub struct RestoreOptions {
    pub restore_database: bool,
    pub restore_artifacts: bool,
    pub target_repository_id: Option<Uuid>,
    /// Accept an archive whose integrity cannot be established (#3373).
    ///
    /// Only reachable for archives captured before `backups.payload_checksum`
    /// existed *and* carrying no manifest checksum either. It never waives a
    /// checksum that is present and does not match. Defaults to `false`, is
    /// recorded on the `RestoreStarted` audit event, and is an affirmative
    /// operator decision -- rewriting the archive cannot produce it.
    pub allow_unverified_archive: bool,
    /// The user who requested the restore, recorded on the `RESTORE_*` audit
    /// events (#3011). `None` for system-initiated restores.
    pub actor: Option<Uuid>,
    /// Hand an archived user's role, group and permission rows to the live
    /// account that now holds the same username, and their API tokens when
    /// the email matches too; and an archived group's memberships and
    /// permissions to the live group with the same name
    /// (GHSA-mchp-g5mw-mfrx). Off by default: such rows are then left out and
    /// named in [`RestoreResult::identity_rows_skipped`], because a name
    /// alone does not prove the live row is the archived one. Recorded on the
    /// `RestoreStarted` audit event.
    pub rebind_identities_by_name: bool,
}

/// Result of restore operation
#[derive(Debug, Serialize)]
pub struct RestoreResult {
    pub tables_restored: Vec<String>,
    pub artifacts_restored: i32,
    pub errors: Vec<String>,
    /// What the archive's contents were checked against (#3373). Reported so a
    /// restore verified against the server's own record is distinguishable from
    /// one verified only against the archive's own manifest.
    pub integrity_anchor: IntegrityAnchor,
    /// `completed` only when `errors` is empty; `partial` otherwise (#5654).
    pub status: RestoreStatus,
    /// The categories of data the archive does not carry and this restore
    /// therefore did not restore (#5654), e.g. `webhook_deliveries`.
    pub excluded: Vec<String>,
    /// Archived rows that grant access (API tokens, roles, group memberships,
    /// permissions) and were left out because the user or group they belong
    /// to exists here only as another row with the same name
    /// (GHSA-mchp-g5mw-mfrx). A deliberate omission, not an error: it does
    /// not make the restore `partial`.
    pub identity_rows_skipped: Vec<SkippedIdentityRows>,
}

/// The access-granting rows of one table a restore left out, and the
/// usernames and group names they were archived under (GHSA-mchp-g5mw-mfrx).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedIdentityRows {
    pub table: String,
    pub rows: usize,
    pub usernames: Vec<String>,
    pub groups: Vec<String>,
}

impl RestoreResult {
    /// An empty result: the start of a restore, and of each attempt of the
    /// strict table restore (#5084), which is merged into the restore's
    /// result once it commits.
    fn empty(integrity_anchor: IntegrityAnchor) -> Self {
        Self {
            tables_restored: Vec::new(),
            artifacts_restored: 0,
            errors: Vec::new(),
            integrity_anchor,
            status: RestoreStatus::Completed,
            excluded: Vec::new(),
            identity_rows_skipped: Vec::new(),
        }
    }
}

/// How a restore ended (#5654).
///
/// `Partial` is not a transport error: the restore ran, and `errors` names
/// what did not come back (images of an archive from before 1.12.0, artifact
/// or blob bytes it does not carry, an archive verified only against itself,
/// ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreStatus {
    Completed,
    Partial,
}

impl std::fmt::Display for RestoreStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RestoreStatus::Completed => write!(f, "completed"),
            RestoreStatus::Partial => write!(f, "partial"),
        }
    }
}

mod content_tables;
mod identity_remap;
use identity_remap::{HeldBack, IdentityRemap};

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod restore_identity_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod archive_feed_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod object_pass_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod changed_object_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod rpm_depth_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod scope_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod api_token_order_tests;

#[cfg(test)]
mod test_archives;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod disk_threshold_tests {
    use super::*;

    #[test]
    fn a_filesystem_archive_is_refused_at_the_disk_block_threshold_5191() {
        let dir = tempfile::tempdir().unwrap();
        let fs = StorageService::new(Arc::new(
            crate::services::storage_service::FilesystemBackend::new(dir.path().to_path_buf()),
        ))
        .with_kind("filesystem");
        let bucket = StorageService::new(Arc::new(
            crate::services::storage_service::FilesystemBackend::new(dir.path().to_path_buf()),
        ))
        .with_kind("s3");
        crate::services::quota::disk::block_for_tests(true);
        let refusal = archive_disk_refusal(&fs).expect("a filesystem archive is refused");
        assert_eq!(refusal.code(), "DISK_THRESHOLD_EXCEEDED");
        // An archive in a separate bucket does not land on the volume.
        assert!(archive_disk_refusal(&bucket).is_none());
        crate::services::quota::disk::block_for_tests(false);
        assert!(archive_disk_refusal(&fs).is_none());
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use chrono::Utc;
    #[allow(unused_imports)]
    use flate2::write::GzEncoder;
    #[allow(unused_imports)]
    use flate2::Compression;
    #[allow(unused_imports)]
    use tar::Builder;

    // -----------------------------------------------------------------------
    // Backup storage key / BACKUP_S3_PREFIX tests (#2508)
    // -----------------------------------------------------------------------

    #[test]
    fn backup_key_without_prefix_keeps_legacy_root() {
        // Existing deployments (no BACKUP_S3_PREFIX) must keep writing the
        // exact key shape they always have.
        assert_eq!(
            backup_storage_key(None, "backups/2026/07/20/abc.tar.gz"),
            "backups/2026/07/20/abc.tar.gz"
        );
    }

    #[test]
    fn backup_key_prepends_configured_prefix() {
        assert_eq!(
            backup_storage_key(Some("team-a/registry"), "backups/2026/07/20/abc.tar.gz"),
            "team-a/registry/backups/2026/07/20/abc.tar.gz"
        );
    }

    #[test]
    fn backup_prefix_is_normalized() {
        // Leading/trailing/duplicate slashes collapse.
        assert_eq!(
            normalize_backup_prefix("/team-a//registry/").as_deref(),
            Some("team-a/registry")
        );
        // Dot and traversal segments are dropped: the key is joined into a
        // filesystem path on the filesystem backend, so `..` must not survive.
        assert_eq!(
            normalize_backup_prefix("../escape/./x").as_deref(),
            Some("escape/x")
        );
    }

    #[test]
    fn empty_or_degenerate_prefix_behaves_like_unset() {
        for raw in ["", "/", "//", ".", "..", "././.."] {
            assert!(normalize_backup_prefix(raw).is_none(), "raw = {raw:?}");
            assert_eq!(
                backup_storage_key(Some(raw), "backups/x.tar.gz"),
                "backups/x.tar.gz",
                "raw = {raw:?}"
            );
        }
    }

    #[test]
    fn prefixed_backup_key_cannot_collide_with_repo_scoped_artifact_keys() {
        // #2624/#2728 artifact keys on shared cloud namespaces are
        // `{format}/{repository_uuid}/{path}`. Even with an adversarial
        // BACKUP_S3_PREFIX that mimics a format/repo segment, the backup key
        // always continues with the `backups/` root plus a fresh UUIDv4
        // archive name, so it can never equal a scoped artifact key for any
        // artifact path an existing repository has recorded.
        let repo = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
        let scoped = crate::storage::StorageKeyScheme::RepoScoped.write_key(
            "s3",
            "maven",
            repo,
            "backups/2026/07/20/abc.tar.gz",
        );
        let backup = backup_storage_key(
            Some(&format!("maven/{repo}")),
            &format!("backups/2026/07/20/{}.tar.gz", Uuid::new_v4()),
        );
        assert_ne!(scoped, backup);
        // The repo-scoped segment stays intact in artifact keys regardless of
        // any backup prefix configuration.
        assert!(scoped.starts_with(&format!("maven/{repo}/")));
    }

    // -----------------------------------------------------------------------
    // BackupStatus Display tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_status_display_pending() {
        assert_eq!(BackupStatus::Pending.to_string(), "pending");
    }

    #[test]
    fn test_backup_status_display_in_progress() {
        assert_eq!(BackupStatus::InProgress.to_string(), "in_progress");
    }

    #[test]
    fn test_backup_status_display_completed() {
        assert_eq!(BackupStatus::Completed.to_string(), "completed");
    }

    #[test]
    fn test_backup_status_display_failed() {
        assert_eq!(BackupStatus::Failed.to_string(), "failed");
    }

    #[test]
    fn test_backup_status_display_cancelled() {
        assert_eq!(BackupStatus::Cancelled.to_string(), "cancelled");
    }

    // -----------------------------------------------------------------------
    // BackupStatus equality tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_status_equality() {
        assert_eq!(BackupStatus::Pending, BackupStatus::Pending);
        assert_ne!(BackupStatus::Pending, BackupStatus::InProgress);
        assert_ne!(BackupStatus::Completed, BackupStatus::Failed);
    }

    // -----------------------------------------------------------------------
    // BackupType serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_type_serialization() {
        let full = serde_json::to_string(&BackupType::Full).unwrap();
        assert_eq!(full, "\"full\"");

        let incremental = serde_json::to_string(&BackupType::Incremental).unwrap();
        assert_eq!(incremental, "\"incremental\"");

        let metadata = serde_json::to_string(&BackupType::Metadata).unwrap();
        assert_eq!(metadata, "\"metadata\"");
    }

    #[test]
    fn test_backup_type_deserialization() {
        let full: BackupType = serde_json::from_str("\"full\"").unwrap();
        assert_eq!(full, BackupType::Full);

        let incremental: BackupType = serde_json::from_str("\"incremental\"").unwrap();
        assert_eq!(incremental, BackupType::Incremental);

        let metadata: BackupType = serde_json::from_str("\"metadata\"").unwrap();
        assert_eq!(metadata, BackupType::Metadata);
    }

    // -----------------------------------------------------------------------
    // BackupStatus serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_status_serialization() {
        assert_eq!(
            serde_json::to_string(&BackupStatus::Pending).unwrap(),
            "\"pending\""
        );
        assert_eq!(
            serde_json::to_string(&BackupStatus::InProgress).unwrap(),
            "\"in_progress\""
        );
        assert_eq!(
            serde_json::to_string(&BackupStatus::Completed).unwrap(),
            "\"completed\""
        );
        assert_eq!(
            serde_json::to_string(&BackupStatus::Failed).unwrap(),
            "\"failed\""
        );
        assert_eq!(
            serde_json::to_string(&BackupStatus::Cancelled).unwrap(),
            "\"cancelled\""
        );
    }

    #[test]
    fn test_backup_status_deserialization() {
        let pending: BackupStatus = serde_json::from_str("\"pending\"").unwrap();
        assert_eq!(pending, BackupStatus::Pending);

        let completed: BackupStatus = serde_json::from_str("\"completed\"").unwrap();
        assert_eq!(completed, BackupStatus::Completed);
    }

    // -----------------------------------------------------------------------
    // BackupManifest serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_manifest_serialization_roundtrip() {
        let manifest = BackupManifest {
            version: "1.0".to_string(),
            backup_id: Uuid::nil(),
            backup_type: BackupType::Full,
            created_at: Utc::now(),
            database_tables: vec!["users".to_string(), "artifacts".to_string()],
            artifact_count: 42,
            artifacts_unreadable: 0,
            total_size_bytes: 1024 * 1024,
            checksum: "abc123".to_string(),
            contents: BackupContents::default(),
        };

        let json = serde_json::to_string(&manifest).unwrap();
        let deserialized: BackupManifest = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.version, "1.0");
        assert_eq!(deserialized.backup_id, Uuid::nil());
        assert_eq!(deserialized.backup_type, BackupType::Full);
        assert_eq!(deserialized.database_tables.len(), 2);
        assert_eq!(deserialized.artifact_count, 42);
        assert_eq!(deserialized.artifacts_unreadable, 0);
        assert_eq!(deserialized.total_size_bytes, 1024 * 1024);
        assert_eq!(deserialized.checksum, "abc123");
    }

    // -----------------------------------------------------------------------
    // RestoreOptions tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_restore_options_default() {
        let opts = RestoreOptions::default();
        assert!(!opts.restore_database);
        assert!(!opts.restore_artifacts);
        assert!(opts.target_repository_id.is_none());
        assert!(
            !opts.allow_unverified_archive,
            "archive verification must be on unless a caller deliberately turns it off (#3373)"
        );
    }

    // -----------------------------------------------------------------------
    // RestoreResult serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_restore_result_serialization() {
        let result = RestoreResult {
            tables_restored: vec!["users".to_string()],
            artifacts_restored: 5,
            errors: vec!["some error".to_string()],
            integrity_anchor: IntegrityAnchor::Recorded,
            status: RestoreStatus::Partial,
            excluded: vec!["oci_images".to_string()],
            identity_rows_skipped: vec![],
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"tables_restored\":[\"users\"]"));
        assert!(json.contains("\"artifacts_restored\":5"));
        assert!(json.contains("\"errors\":[\"some error\"]"));
        assert!(json.contains("\"status\":\"partial\""));
        assert!(json.contains("\"excluded\":[\"oci_images\"]"));
    }

    // -----------------------------------------------------------------------
    // #5654: a backup states what it leaves out, and a restore of an archive
    // that lacks something cannot report itself complete.
    // -----------------------------------------------------------------------

    fn catalog(tables: &[&str]) -> Vec<String> {
        tables.iter().map(|t| t.to_string()).collect()
    }

    #[test]
    fn full_backup_contents_capture_images_groups_webhooks_settings_and_scans_5654() {
        let catalog = catalog(&[
            "users",
            "repositories",
            "artifacts",
            "oci_blobs",
            "oci_tags",
            "groups",
            "user_group_members",
            "webhooks",
            "webhook_deliveries",
            "system_settings",
            "scan_results",
            "proxy_scan_results",
            "audit_log",
        ]);
        let excluded = excluded_content(&catalog, BackupType::Full);
        let categories: Vec<&str> = excluded.iter().map(|c| c.category.as_str()).collect();
        assert_eq!(
            categories,
            ["webhook_deliveries", "proxy_scan_data"],
            "a full backup names only what it still omits; categories with no table on the \
             server are dropped"
        );
        assert_eq!(
            excluded[1].tables,
            ["proxy_scan_results"],
            "only tables that exist"
        );
        assert!(
            !categories.contains(&ARTIFACT_BYTES_CATEGORY),
            "a full backup carries artifact bytes"
        );

        let tables = excluded_tables(&catalog);
        assert!(tables.contains(&"audit_log".to_string()), "{tables:?}");
        for captured in [
            "oci_blobs",
            "oci_tags",
            "groups",
            "user_group_members",
            "webhooks",
            "system_settings",
            "scan_results",
        ]
        .iter()
        .chain(ALLOWED_EXPORT_TABLES)
        {
            assert!(
                !tables.contains(&captured.to_string()),
                "a captured table is not excluded: {captured}"
            );
        }
    }

    #[test]
    fn metadata_backup_contents_report_missing_artifact_bytes_5654() {
        let excluded = excluded_content(&catalog(&["users"]), BackupType::Metadata);
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].category, ARTIFACT_BYTES_CATEGORY);
    }

    #[test]
    fn excluded_categories_never_name_an_exported_table_5654() {
        for (category, _, tables) in EXCLUDED_CATEGORIES {
            for table in *tables {
                assert!(
                    !ALLOWED_EXPORT_TABLES.contains(table)
                        && !content_tables::is_content_table(table),
                    "{category} claims '{table}' is excluded, but the backup exports it"
                );
            }
        }
    }

    #[test]
    fn legacy_manifest_without_contents_still_parses_5654() {
        let legacy = serde_json::json!({
            "version": "1.0",
            "backup_id": Uuid::nil(),
            "backup_type": "full",
            "created_at": "2026-01-01T00:00:00Z",
            "database_tables": ["users"],
            "artifact_count": 0,
            "total_size_bytes": 0,
            "checksum": "",
        });
        let manifest: BackupManifest = serde_json::from_value(legacy).unwrap();
        assert_eq!(manifest.contents, BackupContents::default());
    }

    use std::path::PathBuf;

    /// The archived rows of one Docker repository whose manifest row (and
    /// manifest bytes) a backup captured. Nothing else of the image is there.
    fn archived_keys(entries: &[(PathBuf, Vec<u8>)]) -> std::collections::HashSet<String> {
        entries
            .iter()
            .filter_map(|(path, _)| artifact_storage_key(path))
            .collect()
    }

    fn oci_archive_entries(repo_id: Uuid, with_manifest_bytes: bool) -> Vec<(PathBuf, Vec<u8>)> {
        let repositories = serde_json::json!([{ "id": repo_id, "key": "docker-local" }]);
        let artifacts = serde_json::json!([
            {
                "repository_id": repo_id,
                "path": "v2/library/alpine/manifests/latest",
                "storage_key": "oci-manifests/sha256/ab/abcdef",
            },
            {
                "repository_id": repo_id,
                "path": "generic/readme.txt",
                "storage_key": "generic/readme",
            },
        ]);
        let mut entries = vec![
            (
                PathBuf::from("database/repositories.json"),
                serde_json::to_vec(&repositories).unwrap(),
            ),
            (
                PathBuf::from("database/artifacts.json"),
                serde_json::to_vec(&artifacts).unwrap(),
            ),
            (PathBuf::from("artifacts/generic/readme"), b"x".to_vec()),
        ];
        if with_manifest_bytes {
            entries.push((
                PathBuf::from("artifacts/oci-manifests/sha256/ab/abcdef"),
                b"{}".to_vec(),
            ));
        }
        entries
    }

    #[test]
    fn archive_with_oci_manifest_rows_names_the_repository_5654() {
        let repo_id = Uuid::new_v4();
        let entries = oci_archive_entries(repo_id, true);
        assert_eq!(
            archive_oci_repositories(&entries, None),
            ["docker-local"],
            "a legacy archive (no manifest contents) is caught from its own rows"
        );
        assert!(archive_missing_artifact_bytes(&entries, &archived_keys(&entries)).is_empty());

        let mut manifest: BackupManifest = serde_json::from_value(serde_json::json!({
            "version": "1.0", "backup_id": Uuid::nil(), "backup_type": "full",
            "created_at": "2026-01-01T00:00:00Z", "database_tables": [],
            "artifact_count": 0, "total_size_bytes": 0, "checksum": "",
        }))
        .unwrap();
        manifest.contents.oci_repositories = vec!["tags-only".to_string()];
        assert_eq!(
            archive_oci_repositories(&entries, Some(&manifest)),
            ["docker-local", "tags-only"]
        );

        // An archive that carries the image tables restores the images, so it
        // names nothing; its blob rows' bytes are checked like artifact bytes.
        let mut with_images = entries.clone();
        let blob_key = format!("oci-blobs/sha256:{}", "e".repeat(64));
        for (table, rows) in [
            (
                "oci_blobs",
                serde_json::json!([{ "repository_id": repo_id, "storage_key": blob_key }]),
            ),
            ("oci_tags", serde_json::json!([])),
            ("oci_manifests", serde_json::json!([])),
        ] {
            with_images.push((
                PathBuf::from(format!("database/{table}.json")),
                serde_json::to_vec(&rows).unwrap(),
            ));
        }
        assert!(archive_oci_repositories(&with_images, Some(&manifest)).is_empty());
        assert_eq!(
            archive_missing_artifact_bytes(&with_images, &archived_keys(&with_images)),
            std::slice::from_ref(&blob_key)
        );
        with_images.push((
            PathBuf::from(format!("artifacts/{blob_key}")),
            b"x".to_vec(),
        ));
        assert!(
            archive_missing_artifact_bytes(&with_images, &archived_keys(&with_images)).is_empty()
        );
        let owners = archive_artifact_owners(&with_images);
        assert_eq!(owners.owners[&blob_key], vec![repo_id]);
    }

    #[test]
    fn archive_rows_without_bytes_are_reported_missing_5654() {
        let entries = oci_archive_entries(Uuid::new_v4(), false);
        assert_eq!(
            archive_missing_artifact_bytes(&entries, &archived_keys(&entries)),
            ["oci-manifests/sha256/ab/abcdef"]
        );
    }

    #[test]
    fn capped_list_counts_the_overflow_5654() {
        let items: Vec<String> = (0..4).map(|i| i.to_string()).collect();
        assert_eq!(capped_list(&items, 2), "0, 1 and 2 more");
        assert_eq!(capped_list(&items, 10), "0, 1, 2, 3");
    }

    // -----------------------------------------------------------------------
    // count_artifacts_in_backup tests (via extract_entries + tar creation)
    // -----------------------------------------------------------------------

    /// Helper: create a tar.gz archive in memory with the given entries.
    fn create_test_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buffer = Vec::new();
        {
            let encoder = GzEncoder::new(&mut tar_buffer, Compression::default());
            let mut tar = Builder::new(encoder);

            for (path, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_mtime(0);
                header.set_cksum();
                tar.append_data(&mut header, path, *data).unwrap();
            }

            tar.into_inner().unwrap().finish().unwrap();
        }
        tar_buffer
    }

    #[test]
    fn test_extract_entries_empty_archive() {
        let tar_data = create_test_tar_gz(&[]);
        let entries = BackupService::extract_entries(&tar_data).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn test_extract_entries_with_entries() {
        let tar_data = create_test_tar_gz(&[
            ("manifest.json", b"{}"),
            ("database/users.json", b"[]"),
            ("artifacts/key1", b"binary data"),
        ]);
        let entries = BackupService::extract_entries(&tar_data).unwrap();
        assert_eq!(entries.len(), 3);

        let paths: Vec<String> = entries
            .iter()
            .map(|(p, _)| p.to_string_lossy().to_string())
            .collect();
        assert!(paths.contains(&"manifest.json".to_string()));
        assert!(paths.contains(&"database/users.json".to_string()));
        assert!(paths.contains(&"artifacts/key1".to_string()));
    }

    #[test]
    fn test_extract_entries_preserves_content() {
        let tar_data = create_test_tar_gz(&[("test.txt", b"hello world")]);
        let entries = BackupService::extract_entries(&tar_data).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1, b"hello world");
    }

    #[test]
    fn test_extract_entries_invalid_data() {
        let result = BackupService::extract_entries(b"not a tar gz");
        assert!(result.is_err());
    }

    /// Regression test for #758: paths longer than 100 characters caused
    /// `set_path` to fail with "provided value is too long". Using
    /// `append_data` writes GNU LongLink extensions for long paths.
    #[test]
    fn test_tar_long_path_roundtrip() {
        let long_key = "proxy-cache/maven-test/org/springframework/boot/\
            spring-boot-starter-parent/4.0.5/\
            spring-boot-starter-parent-4.0.5.pom";
        let long_path = format!("artifacts/{}", long_key);
        assert!(
            long_path.len() > 100,
            "test path must exceed the 100-char POSIX tar limit"
        );

        let content = b"<project>pom content</project>";
        let tar_data = create_test_tar_gz(&[(&long_path, content.as_slice())]);

        let entries = BackupService::extract_entries(&tar_data).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.to_string_lossy(), long_path);
        assert_eq!(entries[0].1, content);
    }

    // -----------------------------------------------------------------------
    // build_backup_tar tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_backup_tar_empty() {
        let manifest = b"{}";
        let tar_data = build_backup_tar(&[], &[], manifest).unwrap();

        let entries = BackupService::extract_entries(&tar_data).unwrap();
        // Only the manifest entry
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.to_string_lossy(), "manifest.json");
        assert_eq!(entries[0].1, b"{}");
    }

    #[test]
    fn test_build_backup_tar_with_tables_and_artifacts() {
        let table_data = b"[{\"id\":1}]";
        let artifact_data = b"binary content here";
        let manifest = b"{\"version\":\"1.0\"}";

        let tar_data = build_backup_tar(
            &[("users", table_data.as_slice())],
            &[("repo/pkg-1.0.tar.gz", artifact_data.as_slice())],
            manifest,
        )
        .unwrap();

        let entries = BackupService::extract_entries(&tar_data).unwrap();
        assert_eq!(entries.len(), 3);

        let paths: Vec<String> = entries
            .iter()
            .map(|(p, _)| p.to_string_lossy().to_string())
            .collect();
        assert!(paths.contains(&"database/users.json".to_string()));
        assert!(paths.contains(&"artifacts/repo/pkg-1.0.tar.gz".to_string()));
        assert!(paths.contains(&"manifest.json".to_string()));

        // Verify content matches
        let users_entry = entries
            .iter()
            .find(|(p, _)| p.to_string_lossy() == "database/users.json")
            .unwrap();
        assert_eq!(users_entry.1, table_data);
    }

    #[test]
    fn test_build_backup_tar_with_long_artifact_paths() {
        let long_key = "proxy-cache/maven-central/org/springframework/boot/\
            spring-boot-starter-parent/4.0.5/\
            spring-boot-starter-parent-4.0.5.pom";
        let expected_path = format!("artifacts/{}", long_key);
        assert!(
            expected_path.len() > 100,
            "path must exceed 100-char POSIX limit"
        );

        let content = b"<project>long-path pom</project>";
        let manifest = b"{\"version\":\"1.0\"}";

        let tar_data = build_backup_tar(&[], &[(long_key, content.as_slice())], manifest).unwrap();

        let entries = BackupService::extract_entries(&tar_data).unwrap();
        assert_eq!(entries.len(), 2); // artifact + manifest

        let artifact = entries
            .iter()
            .find(|(p, _)| p.starts_with("artifacts/"))
            .unwrap();
        assert_eq!(artifact.0.to_string_lossy(), expected_path);
        assert_eq!(artifact.1, content);
    }

    #[test]
    fn test_build_backup_tar_multiple_tables() {
        let manifest = b"{}";
        let tar_data = build_backup_tar(
            &[
                ("users", b"[]".as_slice()),
                ("roles", b"[]".as_slice()),
                ("artifacts", b"[{\"id\":1}]".as_slice()),
                ("repositories", b"[{\"name\":\"test\"}]".as_slice()),
            ],
            &[],
            manifest,
        )
        .unwrap();

        let entries = BackupService::extract_entries(&tar_data).unwrap();
        // 4 tables + 1 manifest
        assert_eq!(entries.len(), 5);

        let db_entries: Vec<_> = entries
            .iter()
            .filter(|(p, _)| p.starts_with("database/"))
            .collect();
        assert_eq!(db_entries.len(), 4);
    }

    #[test]
    fn test_build_backup_tar_multiple_long_path_artifacts() {
        let keys: Vec<String> = (0..5)
            .map(|i| {
                format!(
                    "proxy-cache/maven/org/example/deeply/nested/package/name/\
                     artifact-with-very-long-classifier-{}/1.0.0/\
                     artifact-with-very-long-classifier-{}-1.0.0.jar",
                    i, i
                )
            })
            .collect();

        // Verify all paths exceed the 100-char limit
        for key in &keys {
            let full_path = format!("artifacts/{}", key);
            assert!(
                full_path.len() > 100,
                "expected path > 100 chars: {}",
                full_path
            );
        }

        let artifacts: Vec<(&str, &[u8])> = keys
            .iter()
            .map(|k| (k.as_str(), b"jar-content".as_slice()))
            .collect();
        let manifest = b"{}";

        let tar_data = build_backup_tar(&[], &artifacts, manifest).unwrap();

        let entries = BackupService::extract_entries(&tar_data).unwrap();
        // 5 artifacts + 1 manifest
        assert_eq!(entries.len(), 6);

        let artifact_entries: Vec<_> = entries
            .iter()
            .filter(|(p, _)| p.starts_with("artifacts/"))
            .collect();
        assert_eq!(artifact_entries.len(), 5);

        // Verify all content is preserved
        for (_, content) in &artifact_entries {
            assert_eq!(content.as_slice(), b"jar-content");
        }
    }

    // -----------------------------------------------------------------------
    // count_artifacts_in_tar tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_count_artifacts_in_tar_empty_archive() {
        let tar_data = create_test_tar_gz(&[]);
        assert_eq!(count_artifacts_in_tar(&tar_data).unwrap(), 0);
    }

    #[test]
    fn test_count_artifacts_in_tar_no_artifacts() {
        let tar_data =
            create_test_tar_gz(&[("manifest.json", b"{}"), ("database/users.json", b"[]")]);
        assert_eq!(count_artifacts_in_tar(&tar_data).unwrap(), 0);
    }

    #[test]
    fn test_count_artifacts_in_tar_with_artifacts() {
        let tar_data = create_test_tar_gz(&[
            ("manifest.json", b"{}"),
            ("database/users.json", b"[]"),
            ("artifacts/repo/pkg-1.0.tar.gz", b"data1"),
            ("artifacts/repo/pkg-2.0.tar.gz", b"data2"),
            ("artifacts/other/file.bin", b"data3"),
        ]);
        assert_eq!(count_artifacts_in_tar(&tar_data).unwrap(), 3);
    }

    #[test]
    fn test_count_artifacts_in_tar_with_long_paths() {
        let long_key = "proxy-cache/maven-central/org/springframework/boot/\
            spring-boot-starter-parent/4.0.5/\
            spring-boot-starter-parent-4.0.5.pom";
        let long_path = format!("artifacts/{}", long_key);
        assert!(long_path.len() > 100);

        let tar_data = create_test_tar_gz(&[
            ("manifest.json", b"{}"),
            (&long_path, b"pom-content"),
            ("artifacts/short-key", b"other"),
        ]);
        assert_eq!(count_artifacts_in_tar(&tar_data).unwrap(), 2);
    }

    #[test]
    fn test_count_artifacts_in_tar_invalid_data() {
        let result = count_artifacts_in_tar(b"not valid tar gz data");
        assert!(result.is_err());
    }

    #[test]
    fn test_count_artifacts_in_tar_from_build_backup_tar() {
        let manifest = b"{\"version\":\"1.0\"}";
        let tar_data = build_backup_tar(
            &[("users", b"[]".as_slice()), ("roles", b"[]".as_slice())],
            &[
                ("repo/artifact-1.jar", b"jar1".as_slice()),
                ("repo/artifact-2.jar", b"jar2".as_slice()),
                ("other/file.txt", b"txt".as_slice()),
            ],
            manifest,
        )
        .unwrap();

        // 3 artifacts should be counted (database entries and manifest excluded)
        assert_eq!(count_artifacts_in_tar(&tar_data).unwrap(), 3);
    }

    // -----------------------------------------------------------------------
    // Streamed archive writer (#5336)
    // -----------------------------------------------------------------------

    fn archive_piece(name: &str, path: &str, size: u64, chunks: &[&'static [u8]]) -> ArchivePiece {
        let chunks: Vec<Result<Bytes>> = chunks.iter().map(|c| Ok(Bytes::from_static(c))).collect();
        ArchivePiece::Entry(ArchiveEntry {
            name: name.to_string(),
            path: path.to_string(),
            size,
            body: futures::stream::iter(chunks).boxed(),
        })
    }

    fn unsealed_manifest() -> BackupManifest {
        BackupManifest {
            version: "1.0".to_string(),
            backup_id: Uuid::new_v4(),
            backup_type: BackupType::Full,
            created_at: Utc::now(),
            database_tables: vec!["users".to_string()],
            artifact_count: 1,
            artifacts_unreadable: 0,
            total_size_bytes: 0,
            checksum: String::new(),
            contents: BackupContents::default(),
        }
    }

    async fn write_pieces(pieces: Vec<ArchivePiece>) -> (Result<BackupManifest>, Vec<u8>) {
        let (tx, rx) = mpsc::channel(ARCHIVE_QUEUE_DEPTH);
        let writer = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let written = write_archive(rx, &mut out, watch::channel(0).0);
            (written, out)
        });
        for piece in pieces {
            let _ = tx.send(piece).await;
        }
        drop(tx);
        writer.await.unwrap()
    }

    /// The payload checksum of extracted entries, as the verify pass computes it
    fn archive_digest(entries: &[(std::path::PathBuf, Vec<u8>)]) -> String {
        let payload = archive_payload_entries(entries);
        payload_summary(payload.iter().map(|(n, b)| (n.as_str(), *b))).1
    }

    #[tokio::test]
    async fn streamed_archive_restores_like_the_in_memory_one_5336() {
        let key = format!("proxy-cache/{}/{}", "deep/".repeat(25), "artifact.jar");
        let (manifest, archive) = write_pieces(vec![
            archive_piece("users", "database/users.json", 5, &[b"[1,", b"2]"]),
            archive_piece(&key, &format!("artifacts/{key}"), 6, &[b"ab", b"cd", b"ef"]),
            ArchivePiece::Seal(unsealed_manifest()),
        ])
        .await;
        let manifest = manifest.expect("sealed archive");
        let expected =
            payload_summary([("users", &b"[1,2]"[..]), (key.as_str(), &b"abcdef"[..])].into_iter());
        assert_eq!(
            (manifest.total_size_bytes, manifest.checksum.clone()),
            expected
        );

        let entries = BackupService::extract_entries(&archive).expect("extract");
        let content = |path: &str| {
            entries
                .iter()
                .find(|(p, _)| p == std::path::Path::new(path))
                .map(|(_, c)| c.clone())
        };
        assert_eq!(content("database/users.json").unwrap(), b"[1,2]");
        assert_eq!(content(&format!("artifacts/{key}")).unwrap(), b"abcdef");
        let parsed = BackupService::read_manifest(&entries).expect("manifest entry");
        assert_eq!(parsed.checksum, expected.1);
        assert_eq!(
            verify_archive_integrity(
                Some(&expected.1),
                Some(&parsed),
                &archive_digest(&entries),
                false
            ),
            Ok(IntegrityAnchor::Recorded)
        );
    }

    #[tokio::test]
    async fn streamed_archive_refuses_a_body_that_does_not_match_its_stored_size_5336() {
        for (size, chunks) in [
            (10, &[&b"short"[..]][..]),
            (3, &[&b"lo"[..], &b"ng"[..]][..]),
        ] {
            let (written, _) = write_pieces(vec![
                archive_piece("k", "artifacts/k", size, chunks),
                ArchivePiece::Seal(unsealed_manifest()),
            ])
            .await;
            let err =
                written.expect_err("a body that is not its stored size must fail the archive");
            assert!(err.to_string().contains("stored size"), "{err}");
        }
    }

    #[tokio::test]
    async fn streamed_archive_is_not_finished_without_its_seal_5336() {
        let (written, _) = write_pieces(vec![archive_piece("k", "artifacts/k", 1, &[b"x"])]).await;
        let err = written.expect_err("an archive the backup never sealed is not an archive");
        assert!(err.to_string().contains("sealed"), "{err}");
    }

    #[tokio::test]
    async fn the_upload_only_completes_once_the_archive_is_sealed_5336() {
        for sealed in [true, false] {
            let (mut sink, pipe) = tokio::io::duplex(ARCHIVE_CHUNK);
            let (sealed_tx, sealed_rx) = oneshot::channel();
            let upload = sealed_archive_stream(pipe, sealed_rx);
            tokio::io::AsyncWriteExt::write_all(&mut sink, b"partial")
                .await
                .unwrap();
            drop(sink);
            if sealed {
                sealed_tx.send(true).unwrap();
            } else {
                drop(sealed_tx);
            }
            let items: Vec<Result<Bytes>> = upload.collect().await;
            assert_eq!(items[0].as_ref().unwrap(), &Bytes::from_static(b"partial"));
            assert_eq!(items.len(), if sealed { 1 } else { 2 });
            assert_eq!(items.last().unwrap().is_err(), !sealed);
        }
    }

    type Streamed = Vec<(String, Vec<Result<Bytes>>)>;

    async fn write_pass(archive: Vec<u8>, digests: Vec<[u8; 32]>) -> (Result<()>, Streamed) {
        let (tx, mut rx) = mpsc::channel(1);
        let len = archive.len() as u64;
        let reader = tokio::task::spawn_blocking(move || {
            let limits = ExtractLimits::for_archive(len);
            stream_artifact_entries(archive.as_slice(), limits, len, &digests, tx)
        });
        let mut seen = Vec::new();
        while let Some(entry) = rx.recv().await {
            seen.push((entry.storage_key, entry.body.collect().await));
        }
        (reader.await.unwrap(), seen)
    }

    fn scan(archive: &[u8], max_buffered: u64) -> Result<ScannedArchive> {
        let len = archive.len() as u64;
        scan_archive(archive, ExtractLimits::for_archive(len), len, max_buffered)
    }

    #[tokio::test]
    async fn restore_verifies_the_archive_then_streams_each_artifact_5336() {
        let artifacts = [("a/1", &b"one"[..]), ("a/2", &b"two"[..])];
        let archive = build_backup_tar(&[("users", b"[]")], &artifacts, b"{}").unwrap();
        let scanned = scan(&archive, MAX_BUFFERED_BYTES).unwrap();
        let entries = BackupService::extract_entries(&archive).unwrap();
        assert_eq!(scanned.checksum, archive_digest(&entries));
        let held: Vec<String> = scanned
            .entries
            .iter()
            .map(|(p, _)| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(held, ["database/users.json", "manifest.json"]);

        let (written, seen) = write_pass(archive, scanned.artifact_digests).await;
        written.expect("an unchanged archive streams cleanly");
        let bodies: Vec<(String, Vec<u8>)> = seen
            .into_iter()
            .map(|(key, chunks)| {
                let bytes = chunks.into_iter().flat_map(|c| c.unwrap().to_vec());
                (key, bytes.collect())
            })
            .collect();
        let expected: Vec<(String, Vec<u8>)> = artifacts
            .iter()
            .map(|(k, c)| (k.to_string(), c.to_vec()))
            .collect();
        assert_eq!(bodies, expected);
    }

    #[test]
    fn pass_one_keeps_the_archived_keys_for_the_missing_bytes_check_5336() {
        let rows = serde_json::to_vec(&serde_json::json!([
            { "storage_key": "a/1" },
            { "storage_key": "a/2" },
        ]))
        .unwrap();
        let archive =
            build_backup_tar(&[("artifacts", rows.as_slice())], &[("a/1", b"one")], b"{}").unwrap();
        let scanned = scan(&archive, MAX_BUFFERED_BYTES).unwrap();
        assert_eq!(
            archive_missing_artifact_bytes(&scanned.entries, &scanned.artifact_keys),
            ["a/2"]
        );
    }

    #[tokio::test]
    async fn the_write_pass_refuses_an_archive_that_changed_after_it_was_verified_5336() {
        let honest = build_backup_tar(&[], &[("a/1", b"one"), ("a/2", b"two")], b"{}").unwrap();
        let digests = scan(&honest, MAX_BUFFERED_BYTES).unwrap().artifact_digests;

        let swapped = build_backup_tar(&[], &[("a/1", b"one"), ("a/2", b"TWO")], b"{}").unwrap();
        let (written, seen) = write_pass(swapped, digests.clone()).await;
        let err = written.expect_err("a changed entry must stop the restore");
        assert!(
            err.to_string().contains("changed after it was verified"),
            "{err}"
        );
        assert!(seen[0].1.iter().all(|c| c.is_ok()));
        assert!(
            seen[1].1.last().unwrap().is_err(),
            "the changed entry ends in an error, so storage never publishes it"
        );

        let fewer = [("a/1", &b"one"[..])];
        let more = [("a/1", &b"one"[..]), ("a/2", b"two"), ("a/3", b"new")];
        for artifacts in [&fewer[..], &more[..]] {
            let archive = build_backup_tar(&[], artifacts, b"{}").unwrap();
            let (written, _) = write_pass(archive, digests.clone()).await;
            assert!(
                written.is_err(),
                "a different set of artifacts must be refused"
            );
        }
    }

    #[test]
    fn the_verify_pass_caps_what_it_holds_in_memory_5336() {
        let table = vec![b'x'; 2048];
        let artifact = vec![0u8; 8192];
        let archive = build_backup_tar(
            &[("users", table.as_slice())],
            &[("a/1", artifact.as_slice())],
            b"{}",
        )
        .unwrap();
        assert!(
            scan(&archive, 4096).is_ok(),
            "an artifact past the cap is only hashed, never held"
        );
        let err = scan(&archive, 1024)
            .err()
            .expect("table dumps past the cap are refused");
        assert!(err.to_string().contains("holds in memory"), "{err}");
    }

    // -----------------------------------------------------------------------
    // CreateBackupRequest construction tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_backup_request_construction() {
        let req = CreateBackupRequest {
            backup_type: BackupType::Full,
            repository_ids: Some(vec![Uuid::new_v4()]),
            exclude_repository_ids: None,
            since: None,
            created_by: Some(Uuid::new_v4()),
            name: None,
        };
        assert_eq!(req.backup_type, BackupType::Full);
        assert!(req.repository_ids.is_some());
        assert!(req.created_by.is_some());
        assert!(req.since.is_none());
    }

    #[test]
    fn test_create_backup_request_no_optional_fields() {
        let req = CreateBackupRequest {
            backup_type: BackupType::Metadata,
            repository_ids: None,
            exclude_repository_ids: None,
            since: None,
            created_by: None,
            name: None,
        };
        assert_eq!(req.backup_type, BackupType::Metadata);
        assert!(req.repository_ids.is_none());
        assert!(req.created_by.is_none());
    }

    #[test]
    fn test_create_backup_request_with_since_cutoff() {
        // #2789: an incremental "changes since" backup carries an RFC3339 cutoff.
        let cutoff = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let req = CreateBackupRequest {
            backup_type: BackupType::Incremental,
            repository_ids: None,
            exclude_repository_ids: None,
            since: Some(cutoff),
            created_by: None,
            name: None,
        };
        assert_eq!(req.backup_type, BackupType::Incremental);
        assert_eq!(req.since, Some(cutoff));
    }

    // -----------------------------------------------------------------------
    // resolve_backup_filename tests (#2790)
    // -----------------------------------------------------------------------

    #[test]
    fn test_resolve_backup_filename_default_preserves_uuid_name() {
        let id = Uuid::new_v4();
        let name = resolve_backup_filename(None, id).unwrap();
        // Default (no custom name) preserves the historical `{uuid}.tar.gz`.
        assert_eq!(name, format!("{}.tar.gz", id));
    }

    #[test]
    fn test_resolve_backup_filename_custom_name_honored() {
        let id = Uuid::new_v4();
        let name = resolve_backup_filename(Some("nightly-prod"), id).unwrap();
        assert!(
            name.starts_with("nightly-prod-"),
            "custom label should lead the filename: {name}"
        );
        assert!(name.ends_with(".tar.gz"), "must keep the extension: {name}");
        // A unique suffix is appended so distinct backups never collide.
        let suffix = id.simple().to_string();
        assert_eq!(name, format!("nightly-prod-{}.tar.gz", &suffix[..8]));
    }

    #[test]
    fn test_resolve_backup_filename_trims_whitespace() {
        let id = Uuid::new_v4();
        let name = resolve_backup_filename(Some("  release  "), id).unwrap();
        assert!(name.starts_with("release-"), "should be trimmed: {name}");
    }

    #[test]
    fn test_resolve_backup_filename_unique_per_id() {
        let a = resolve_backup_filename(Some("weekly"), Uuid::new_v4()).unwrap();
        let b = resolve_backup_filename(Some("weekly"), Uuid::new_v4()).unwrap();
        assert_ne!(a, b, "same label + different id must not collide");
    }

    #[test]
    fn test_resolve_backup_filename_rejects_path_separator() {
        let id = Uuid::new_v4();
        assert!(resolve_backup_filename(Some("a/b"), id).is_err());
        assert!(resolve_backup_filename(Some("a\\b"), id).is_err());
    }

    #[test]
    fn test_resolve_backup_filename_rejects_traversal() {
        let id = Uuid::new_v4();
        assert!(resolve_backup_filename(Some(".."), id).is_err());
        assert!(resolve_backup_filename(Some("../etc/passwd"), id).is_err());
        assert!(resolve_backup_filename(Some("."), id).is_err());
    }

    #[test]
    fn test_resolve_backup_filename_rejects_empty_and_blank() {
        let id = Uuid::new_v4();
        assert!(resolve_backup_filename(Some(""), id).is_err());
        assert!(resolve_backup_filename(Some("   "), id).is_err());
    }

    #[test]
    fn test_resolve_backup_filename_rejects_unsafe_chars() {
        let id = Uuid::new_v4();
        // Spaces, control chars, and shell/path metacharacters are rejected.
        assert!(resolve_backup_filename(Some("my backup"), id).is_err());
        assert!(resolve_backup_filename(Some("name;rm -rf"), id).is_err());
        assert!(resolve_backup_filename(Some("null\0byte"), id).is_err());
    }

    #[test]
    fn test_resolve_backup_filename_rejects_overlong() {
        let id = Uuid::new_v4();
        let long = "a".repeat(MAX_BACKUP_NAME_LEN + 1);
        assert!(resolve_backup_filename(Some(&long), id).is_err());
        let ok = "a".repeat(MAX_BACKUP_NAME_LEN);
        assert!(resolve_backup_filename(Some(&ok), id).is_ok());
    }

    // -----------------------------------------------------------------------
    // BackupType Copy/Clone tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_type_clone_and_copy() {
        let bt = BackupType::Full;
        let bt2 = bt; // Copy
        let bt3 = bt; // Clone
        assert_eq!(bt, bt2);
        assert_eq!(bt, bt3);
    }

    #[test]
    fn test_backup_status_clone_and_copy() {
        let bs = BackupStatus::Completed;
        let bs2 = bs; // Copy
        let bs3 = bs; // Clone
        assert_eq!(bs, bs2);
        assert_eq!(bs, bs3);
    }

    // -----------------------------------------------------------------------
    // export_table allowlist validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_export_table_allowed_tables() {
        for table in ALLOWED_EXPORT_TABLES {
            assert!(
                validate_export_table(table).is_ok(),
                "expected '{}' to be allowed",
                table
            );
        }
    }

    #[test]
    fn test_validate_export_table_rejects_unknown() {
        assert!(validate_export_table("admin_secrets").is_err());
    }

    #[test]
    fn test_validate_export_table_rejects_sql_injection() {
        assert!(validate_export_table("users; DROP TABLE users").is_err());
    }

    #[test]
    fn test_validate_export_table_rejects_empty() {
        assert!(validate_export_table("").is_err());
    }

    #[test]
    fn test_validate_export_table_case_sensitive() {
        // "Users" (capital) should not match "users"
        assert!(validate_export_table("Users").is_err());
    }

    /// Regression test for #736: the table is "download_statistics", not "download_stats".
    #[test]
    fn test_allowed_tables_uses_download_statistics() {
        assert!(
            ALLOWED_EXPORT_TABLES.contains(&"download_statistics"),
            "ALLOWED_EXPORT_TABLES must reference 'download_statistics' (the actual table name)"
        );
        assert!(
            !ALLOWED_EXPORT_TABLES.contains(&"download_stats"),
            "ALLOWED_EXPORT_TABLES must not reference 'download_stats' (incorrect table name)"
        );
    }

    /// Regression test for #742: the table is "permission_grants" (migration 002),
    /// not "repository_permissions" which does not exist in any migration.
    #[test]
    fn test_allowed_tables_uses_permission_grants() {
        assert!(
            ALLOWED_EXPORT_TABLES.contains(&"permission_grants"),
            "ALLOWED_EXPORT_TABLES must reference 'permission_grants' (the actual table name from migration 002)"
        );
        assert!(
            !ALLOWED_EXPORT_TABLES.contains(&"repository_permissions"),
            "ALLOWED_EXPORT_TABLES must not reference 'repository_permissions' (non-existent table)"
        );
    }

    // -----------------------------------------------------------------------
    // GHSA-95fx-g94v-8jqg: restore must never ingest non-allowlisted tables.
    //
    // The restore path used to have a catch-all second pass that fed EVERY
    // `database/*.json` entry in an archive to `restore_table`, which only
    // character-validated the derived table name before interpolating it into
    // `INSERT INTO {table} ... jsonb_populate_record(NULL::{table}, ...)`. A
    // crafted archive could therefore insert attacker-controlled rows into any
    // alphanumeric-named table (`signing_keys`, `audit_log`, ...). The export
    // allowlist is now enforced on restore as well, and the catch-all pass is
    // gone.
    // -----------------------------------------------------------------------

    /// The restore order must cover the whole allowlist; an allowlisted table
    /// missing from it would silently never be restored now that the catch-all
    /// second pass is gone.
    #[test]
    fn test_restore_table_order_covers_allowlist() {
        for table in ALLOWED_EXPORT_TABLES {
            assert!(
                RESTORE_TABLE_ORDER.contains(table),
                "allowlisted table '{}' is missing from RESTORE_TABLE_ORDER and would never be restored",
                table
            );
        }
        assert_eq!(
            RESTORE_TABLE_ORDER.len(),
            ALLOWED_EXPORT_TABLES.len(),
            "RESTORE_TABLE_ORDER must not contain non-allowlisted tables"
        );
    }

    /// `restore_table` rejects tables outside the export allowlist before any
    /// database access, so a lazy pool (which never connects) is enough.
    #[tokio::test]
    async fn test_restore_table_rejects_non_allowlisted_tables() {
        let pool = PgPool::connect_lazy("postgres://fake:fake@localhost/fake")
            .expect("connect_lazy should not contact the database");
        let service = service_for(pool);

        // Real tables that are NOT in the export allowlist.
        for table in ["audit_log", "signing_keys", "webhook_deliveries"] {
            let err = service
                .restore_table(table, br#"[{"id": 1}]"#)
                .await
                .expect_err("non-allowlisted table must be rejected");
            assert!(
                matches!(err, AppError::Validation(_)),
                "expected Validation error for '{}', got {:?}",
                table,
                err
            );
        }

        // Sanity: an allowlisted table still passes validation (an empty row
        // set issues no queries, so the lazy pool is never touched).
        assert_eq!(
            service
                .restore_table("users", b"[]")
                .await
                .expect("allowlisted table passes validation")
                .rows,
            0
        );
    }

    /// End-to-end GHSA-95fx-g94v-8jqg regression: a crafted archive carrying a
    /// `database/audit_log.json` entry (`audit_log` is a real table, but not
    /// in the export allowlist) must be skipped entirely — never attempted,
    /// never reported restored, no rows inserted. Skips cleanly when
    /// `DATABASE_URL` is unset, like the other DB-backed tests.
    #[tokio::test]
    async fn test_restore_skips_non_allowlisted_table_entries() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("bk-ghsa95fx-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let backend = Arc::new(FilesystemBackend::new(dir.clone()));
        let storage = Arc::new(StorageService::new(backend));
        let service = BackupService::new(pool.clone(), storage);

        // Crafted archive: one legitimate allowlisted table, one rogue table
        // with attacker-controlled rows.
        let users: &[u8] = b"[]";
        let rogue: &[u8] = br#"[{"action": "privilege-escalation"}]"#;
        // The archive carries a real, matching payload digest, recorded on the
        // row the way a genuine backup does (#3373). The allowlist is what is
        // under test here, so the archive must clear the integrity gate on its
        // own rather than lean on a waiver.
        let (_, checksum) = payload_summary([("users", users), ("audit_log", rogue)].into_iter());
        let manifest = serde_json::to_vec(&serde_json::json!({
            "version": "1.0",
            "backup_id": Uuid::new_v4(),
            "backup_type": "full",
            "created_at": Utc::now(),
            "database_tables": ["users", "audit_log"],
            "artifact_count": 0,
            "total_size_bytes": 0,
            "checksum": checksum
        }))
        .expect("manifest serializes");
        let archive = build_backup_tar(&[("users", users), ("audit_log", rogue)], &[], &manifest)
            .expect("build crafted archive");
        let archive_len = archive.len() as i64;

        let storage_path = format!("backups/ghsa95fx/{}.tar.gz", Uuid::new_v4());
        service
            .archive_storage
            .put(&storage_path, Bytes::from(archive))
            .await
            .expect("write archive to storage");

        let backup_id: Uuid = sqlx::query_scalar(
            "INSERT INTO backups (backup_type, status, storage_path, completed_at, \
             payload_checksum, size_bytes) \
             VALUES ('full', 'completed', $1, now(), $2, $3) RETURNING id",
        )
        .bind(&storage_path)
        .bind(&checksum)
        .bind(archive_len)
        .fetch_one(&pool)
        .await
        .expect("insert completed backup row");

        let result = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("restore runs");
        assert_eq!(
            result.integrity_anchor,
            IntegrityAnchor::Recorded,
            "this archive must pass the integrity gate on its own merits"
        );

        assert!(
            result.tables_restored.iter().any(|t| t == "users"),
            "the allowlisted table is restored normally"
        );
        assert!(
            !result.tables_restored.iter().any(|t| t == "audit_log"),
            "GHSA-95fx-g94v-8jqg: non-allowlisted table must never be restored"
        );
        assert!(
            !result.errors.iter().any(|e| e.contains("audit_log")),
            "the rogue entry is skipped, not attempted; got {:?}",
            result.errors
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // resolve_effective_repository_ids tests (#2772 exclude repositories)
    // -----------------------------------------------------------------------

    /// Sort a repository-id vec so set comparisons are order-independent.
    fn sorted(mut v: Vec<Uuid>) -> Vec<Uuid> {
        v.sort();
        v
    }

    #[test]
    fn test_effective_repos_default_is_none() {
        // No include and no exclude: back up everything (None => no filter),
        // identical to pre-#2772 behavior.
        assert!(resolve_effective_repository_ids(None, None, &[]).is_none());
    }

    #[test]
    fn test_effective_repos_empty_exclude_is_noop() {
        // An empty exclude list must behave exactly like "no exclusions".
        let all = vec![Uuid::new_v4(), Uuid::new_v4()];
        assert!(resolve_effective_repository_ids(None, Some(vec![]), &all).is_none());

        let include = vec![all[0]];
        let out = resolve_effective_repository_ids(Some(include.clone()), Some(vec![]), &all);
        assert_eq!(out, Some(include));
    }

    #[test]
    fn test_effective_repos_include_only_passthrough() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let out = resolve_effective_repository_ids(Some(vec![a, b]), None, &[]);
        assert_eq!(out, Some(vec![a, b]));
    }

    #[test]
    fn test_effective_repos_exclude_only_removes_from_all() {
        let keep = Uuid::new_v4();
        let drop = Uuid::new_v4();
        let all = vec![keep, drop];
        let out = resolve_effective_repository_ids(None, Some(vec![drop]), &all);
        // The excluded repo is absent, the other repo is present.
        assert_eq!(out, Some(vec![keep]));
        let out = out.unwrap();
        assert!(!out.contains(&drop));
        assert!(out.contains(&keep));
    }

    #[test]
    fn test_effective_repos_include_minus_exclude() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        // Explicit include of {a,b,c}, exclude {b}: result is {a,c}.
        let out = resolve_effective_repository_ids(Some(vec![a, b, c]), Some(vec![b]), &[]);
        assert_eq!(sorted(out.unwrap()), sorted(vec![a, c]));
    }

    #[test]
    fn test_effective_repos_exclude_non_member_is_noop() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let stranger = Uuid::new_v4();
        // Excluding an id that is not in the include list changes nothing.
        let out = resolve_effective_repository_ids(Some(vec![a, b]), Some(vec![stranger]), &[]);
        assert_eq!(sorted(out.unwrap()), sorted(vec![a, b]));
    }

    #[test]
    fn test_effective_repos_exclude_all_yields_empty_set() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let all = vec![a, b];
        // Excluding every repository yields an explicit empty set (Some([]))
        // -> the `= ANY(empty)` query backs up no artifacts, NOT all of them.
        let out = resolve_effective_repository_ids(None, Some(all.clone()), &all);
        assert_eq!(out, Some(vec![]));
    }

    // -----------------------------------------------------------------------
    // parse_since_filter tests (#2789 incremental "changes since" cutoff)
    // -----------------------------------------------------------------------

    /// Build the same metadata JSON that `create()` persists for a backup.
    fn backup_metadata(since: Option<DateTime<Utc>>) -> serde_json::Value {
        serde_json::json!({
            "repository_ids": Option::<Vec<Uuid>>::None,
            "exclude_repository_ids": Option::<Vec<Uuid>>::None,
            "since": since,
            "name": Option::<String>::None,
        })
    }

    #[test]
    fn test_parse_since_absent_metadata_is_none() {
        // No metadata at all => no cutoff, back up every artifact (unchanged).
        assert!(parse_since_filter(None).is_none());
    }

    #[test]
    fn test_parse_since_unset_is_none() {
        // A backup created without `since` stores JSON null => no cutoff.
        let meta = backup_metadata(None);
        assert!(parse_since_filter(Some(&meta)).is_none());
    }

    #[test]
    fn test_parse_since_roundtrips_through_create_metadata() {
        // The cutoff persisted by create() is read back verbatim by do_backup.
        let cutoff = DateTime::parse_from_rfc3339("2026-01-15T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let meta = backup_metadata(Some(cutoff));
        assert_eq!(parse_since_filter(Some(&meta)), Some(cutoff));
    }

    #[test]
    fn test_parse_since_malformed_is_treated_as_none() {
        // A non-timestamp value must not fail the backup; it means "no cutoff".
        let meta = serde_json::json!({ "since": "not-a-timestamp" });
        assert!(parse_since_filter(Some(&meta)).is_none());
    }

    /// Verify every table in ALLOWED_EXPORT_TABLES is a known migration table.
    /// This prevents future mismatches by listing all valid tables.
    #[test]
    fn test_allowed_tables_are_all_known_migration_tables() {
        // Tables created by migrations (only those relevant to backup)
        let known_migration_tables: &[&str] = &[
            "users",
            "roles",
            "user_roles",
            "permission_grants",
            "role_assignments",
            "repositories",
            "artifacts",
            "artifact_metadata",
            "download_statistics",
            "audit_log",
            "api_tokens",
            "backups",
            "plugins",
            "webhooks",
            "permissions",
            "groups",
        ];

        for table in ALLOWED_EXPORT_TABLES {
            assert!(
                known_migration_tables.contains(table),
                "ALLOWED_EXPORT_TABLES entry '{}' is not a known migration table",
                table
            );
        }
    }

    // -----------------------------------------------------------------------
    // #2789: end-to-end "changes since" filtering against a real database.
    // Skips cleanly when `DATABASE_URL` is unset (the CI coverage job seeds
    // Postgres, so it is exercised there). Everything is scoped to a unique
    // repository id so parallel test processes never see each other's rows.
    // -----------------------------------------------------------------------

    /// Build a backup service backed by `pool` with a throwaway filesystem
    /// storage handle (the artifact-enumeration paths under test never read
    /// bytes, so the backend is only needed to satisfy the constructor).
    fn service_for(pool: PgPool) -> BackupService {
        use crate::services::storage_service::FilesystemBackend;
        let dir = std::env::temp_dir().join(format!("bk-since-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let backend = Arc::new(FilesystemBackend::new(dir));
        let storage = Arc::new(StorageService::new(backend));
        BackupService::new(pool, storage)
    }

    /// Insert an artifact row with an explicit `updated_at` and return its key.
    async fn insert_artifact_at(
        pool: &PgPool,
        repo_id: Uuid,
        label: &str,
        updated_at: DateTime<Utc>,
    ) -> String {
        let key = format!("since-test/{}-{}", label, Uuid::new_v4());
        sqlx::query(
            r#"
            INSERT INTO artifacts
                (repository_id, path, name, size_bytes, checksum_sha256,
                 content_type, storage_key, updated_at)
            VALUES ($1, $2, $3, 10, $4, 'application/octet-stream', $5, $6)
            "#,
        )
        .bind(repo_id)
        .bind(format!("path/{}", key))
        .bind(label)
        .bind("0".repeat(64))
        .bind(&key)
        .bind(updated_at)
        .execute(pool)
        .await
        .expect("insert artifact");
        key
    }

    /// The storage keys of the objects the backup read path would capture.
    fn object_keys(objects: Vec<ArtifactObject>) -> Vec<String> {
        objects.into_iter().map(|o| o.storage_key).collect()
    }

    /// GHSA-g5cx-gp8x-3whr: a restored scan row that names no bytes and is
    /// older than the artifact's last write is not attributed to the bytes
    /// the artifact holds now (the rule migration 492 applies to such rows),
    /// so under `block_unscanned` the artifact still reads as unscanned. A
    /// restored row written after the artifact's last write is stamped.
    #[tokio::test]
    async fn backup_restore_keeps_an_unknown_bytes_scan_unbound() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let _ = std::fs::remove_dir_all(dir);
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
                                    content_type, storage_key) \
             VALUES ($1, $2, 'restored', 10, $3, 'application/octet-stream', $2) RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("restore-scan/{}", Uuid::new_v4()))
        .bind(format!("{:064x}", Uuid::new_v4().as_u128()))
        .fetch_one(&pool)
        .await
        .expect("insert artifact");
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("restore-scan-{repo_id}"))
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("policy");
        // A backup's row: shaped by the table itself, then made to name no
        // bytes. `old` was created a day before the artifact's last write.
        let backup_row = |created: &'static str| {
            let pool = pool.clone();
            async move {
                let id: Uuid = sqlx::query_scalar(
                    "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                               findings_count, completed_at) \
                     VALUES ($1, $2, 'external', 'completed', 0, NOW()) RETURNING id",
                )
                .bind(artifact_id)
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("shape a scan row");
                let row: serde_json::Value = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT to_jsonb(sr) || jsonb_build_object('checksum_sha256', NULL, \
                                                               'created_at', {created}) \
                     FROM scan_results sr WHERE id = $1"
                )))
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("row as json");
                sqlx::query("DELETE FROM scan_results WHERE id = $1")
                    .bind(id)
                    .execute(&pool)
                    .await
                    .expect("delete the shaped row");
                (id, row)
            }
        };
        let (old_id, old_row) = backup_row("NOW() - interval '1 day'").await;
        let service = service_for(pool.clone());
        let restored = service
            .restore_table(
                "scan_results",
                serde_json::to_vec(&serde_json::json!([old_row]))
                    .unwrap()
                    .as_slice(),
            )
            .await
            .expect("restore the old row");
        let old_stamp: Option<String> =
            sqlx::query_scalar("SELECT checksum_sha256 FROM scan_results WHERE id = $1")
                .bind(old_id)
                .fetch_one(&pool)
                .await
                .expect("old row");
        let allowed_after_old = crate::services::policy_service::PolicyService::new(pool.clone())
            .evaluate_artifact(artifact_id, repo_id)
            .await
            .expect("evaluate")
            .allowed;

        let (new_id, new_row) = backup_row("NOW() + interval '1 second'").await;
        service
            .restore_table(
                "scan_results",
                serde_json::to_vec(&serde_json::json!([new_row]))
                    .unwrap()
                    .as_slice(),
            )
            .await
            .expect("restore the newer row");
        let new_stamped: bool = sqlx::query_scalar(
            "SELECT sr.checksum_sha256 = a.checksum_sha256 FROM scan_results sr \
             JOIN artifacts a ON a.id = sr.artifact_id WHERE sr.id = $1",
        )
        .bind(new_id)
        .fetch_one(&pool)
        .await
        .expect("new row");

        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM scan_results WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM artifacts WHERE id = $1")
            .bind(artifact_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert_eq!(restored.restored, 1, "control: the old row was restored");
        assert_eq!(
            old_stamp, None,
            "a restored scan of unknown bytes was attributed to the current bytes"
        );
        assert!(
            !allowed_after_old,
            "block_unscanned served the current bytes on a scan of unknown bytes"
        );
        assert!(
            new_stamped,
            "control: a restored scan written after the artifact's last write is stamped"
        );
    }

    #[tokio::test]
    async fn test_since_filter_excludes_older_includes_newer_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;

        let old_at = DateTime::parse_from_rfc3339("2020-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let new_at = DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cutoff = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let old_key = insert_artifact_at(&pool, repo_id, "old", old_at).await;
        let new_key = insert_artifact_at(&pool, repo_id, "new", new_at).await;

        let service = service_for(pool.clone());
        let mut conn = service.db.acquire().await.unwrap();
        let repo_filter = [repo_id];

        // With a `since` cutoff only the artifact modified after it is included.
        let keys = object_keys(
            BackupService::artifact_objects(&mut conn, Some(&repo_filter), Some(cutoff))
                .await
                .expect("storage keys with since"),
        );
        assert_eq!(
            keys,
            vec![new_key.clone()],
            "since keeps only the newer key"
        );
        assert!(!keys.contains(&old_key), "older artifact is excluded");

        // The exported metadata rows honor the same cutoff.
        let exported = BackupService::export_artifacts(&mut conn, Some(&repo_filter), Some(cutoff))
            .await
            .expect("export with since");
        let rows = exported.as_array().expect("array");
        assert_eq!(rows.len(), 1, "only the newer artifact row is exported");
        assert_eq!(rows[0]["storage_key"], serde_json::json!(new_key));

        // Boundary: an artifact modified exactly at the cutoff is included
        // (predicate is `updated_at >= since`).
        let edge_key = insert_artifact_at(&pool, repo_id, "edge", cutoff).await;
        let keys_edge = object_keys(
            BackupService::artifact_objects(&mut conn, Some(&repo_filter), Some(cutoff))
                .await
                .expect("storage keys with since (edge)"),
        );
        assert!(
            keys_edge.contains(&edge_key),
            "artifact at exactly the cutoff is included"
        );

        // No cutoff (`None`) => every artifact in the repo, unchanged behavior.
        let keys_all = object_keys(
            BackupService::artifact_objects(&mut conn, Some(&repo_filter), None)
                .await
                .expect("storage keys without since"),
        );
        assert_eq!(keys_all.len(), 3, "unset since includes every artifact");

        // Cleanup: dropping the repo cascades to its artifacts.
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // #3170: a backup that cannot read an artifact's bytes must not report a
    // clean success. Historically the collect loop was
    //
    //     if let Ok(content) = self.storage.get(&key).await { ... }
    //
    // so a failed read was discarded entirely: not counted, not logged, not in
    // the manifest, not in the job status. The job reported `completed` with
    // `artifact_count=0` and the restore reported `errors=[]` while restoring
    // nothing — an operator got no signal at any point that the archive held
    // no content. These tests assert on honesty (the miss is surfaced), not on
    // any particular storage-path resolution, so they keep passing after the
    // #2863 root-resolution fix lands.
    // -----------------------------------------------------------------------

    /// Build a backup service whose primary storage is an **empty** directory,
    /// so every artifact key enumerated from the database is unreadable. This
    /// is the in-process stand-in for the real-world condition in #3170/#3171:
    /// the row says the bytes exist, the handle the backup reads through
    /// cannot find them.
    fn service_with_empty_storage(pool: PgPool) -> (BackupService, std::path::PathBuf) {
        use crate::services::storage_service::FilesystemBackend;
        let dir = std::env::temp_dir().join(format!("bk-3170-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let backend = Arc::new(FilesystemBackend::new(dir.clone()));
        let storage = Arc::new(StorageService::new(backend));
        (BackupService::new(pool, storage), dir)
    }

    fn full_backup_of(repo_id: Uuid) -> CreateBackupRequest {
        CreateBackupRequest {
            backup_type: BackupType::Full,
            repository_ids: Some(vec![repo_id]),
            exclude_repository_ids: None,
            since: None,
            created_by: None,
            name: None,
        }
    }

    /// Bytes read from the source but not yet written to the sink, the most a run holds at once
    #[derive(Default)]
    struct Meter {
        read: std::sync::atomic::AtomicU64,
        written: std::sync::atomic::AtomicU64,
        peak: std::sync::atomic::AtomicU64,
    }

    impl Meter {
        fn read(&self, n: usize) {
            self.read
                .fetch_add(n as u64, std::sync::atomic::Ordering::SeqCst);
        }

        fn wrote(&self, n: usize) {
            use std::sync::atomic::Ordering::SeqCst;
            let written_before = self.written.fetch_add(n as u64, SeqCst);
            let held = self.read.load(SeqCst).saturating_sub(written_before);
            self.peak.fetch_max(held, SeqCst);
        }

        fn peak(&self) -> u64 {
            self.peak.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn restart(&self) {
            self.read.store(0, std::sync::atomic::Ordering::SeqCst);
            self.written.store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// In-memory storage that streams in 64 KiB chunks and reports every byte to a [`Meter`]
    struct MeteredStorage {
        objects: std::sync::Mutex<std::collections::HashMap<String, Bytes>>,
        meter: Arc<Meter>,
        /// Restart the meter on every read, so only the latest pass over an archive counts
        restarts: bool,
    }

    impl MeteredStorage {
        fn new(
            meter: &Arc<Meter>,
            objects: std::collections::HashMap<String, Bytes>,
            restarts: bool,
        ) -> Arc<Self> {
            Arc::new(Self {
                objects: std::sync::Mutex::new(objects),
                meter: meter.clone(),
                restarts,
            })
        }

        fn open(&self, key: &str) -> Result<Bytes> {
            if self.restarts {
                self.meter.restart();
            }
            self.object(key)
        }

        fn object(&self, key: &str) -> Result<Bytes> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| AppError::NotFound(key.to_string()))
        }
    }

    #[async_trait::async_trait]
    impl crate::services::storage_service::StorageBackend for MeteredStorage {
        async fn put(&self, key: &str, content: Bytes) -> Result<()> {
            self.meter.wrote(content.len());
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), content);
            Ok(())
        }
        async fn get(&self, key: &str) -> Result<Bytes> {
            let bytes = self.open(key)?;
            self.meter.read(bytes.len());
            Ok(bytes)
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            Ok(self.objects.lock().unwrap().contains_key(key))
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
        async fn list(&self, _prefix: Option<&str>) -> Result<Vec<String>> {
            Ok(self.objects.lock().unwrap().keys().cloned().collect())
        }
        async fn copy(&self, source: &str, dest: &str) -> Result<()> {
            let bytes = self.object(source)?;
            self.objects.lock().unwrap().insert(dest.to_string(), bytes);
            Ok(())
        }
        async fn size(&self, key: &str) -> Result<u64> {
            Ok(self.object(key)?.len() as u64)
        }
        async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
            let bytes = self.open(key)?;
            let chunks: Vec<Bytes> = bytes
                .chunks(64 * 1024)
                .map(|c| bytes.slice_ref(c))
                .collect();
            let meter = self.meter.clone();
            Ok(futures::stream::iter(chunks)
                .map(move |chunk| {
                    meter.read(chunk.len());
                    Ok(chunk)
                })
                .boxed())
        }
        async fn put_stream(
            &self,
            key: &str,
            mut stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<crate::services::storage_service::PutStreamResult> {
            let mut stored = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                self.meter.wrote(chunk.len());
                stored.extend_from_slice(&chunk);
            }
            let bytes_written = stored.len() as u64;
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), Bytes::from(stored));
            Ok(crate::services::storage_service::PutStreamResult {
                checksum_sha256: String::new(),
                bytes_written,
            })
        }
    }

    /// Random bytes don't compress, so archive bytes track artifact bytes
    const METERED_ARTIFACTS: usize = 16;
    const METERED_ARTIFACT_BYTES: usize = 1024 * 1024;
    /// Well above a streamed run's few chunks, well below the 16 MiB a buffering run holds
    const METERED_PEAK_LIMIT: u64 = 4 * 1024 * 1024;

    async fn metered_backup(pool: &PgPool) -> (Uuid, Backup, Arc<Meter>, Arc<MeteredStorage>) {
        use crate::api::handlers::test_db_helpers as tdh;
        use rand08::RngCore;

        let (repo_id, _, repo_dir) = tdh::create_repo(pool, "local", "generic").await;
        let _ = std::fs::remove_dir_all(repo_dir);
        let mut objects = std::collections::HashMap::new();
        for _ in 0..METERED_ARTIFACTS {
            let key = format!("ab/cd/{}", Uuid::new_v4().simple());
            let mut bytes = vec![0u8; METERED_ARTIFACT_BYTES];
            rand08::thread_rng().fill_bytes(&mut bytes);
            insert_artifact_with_key(pool, repo_id, &key, bytes.len()).await;
            objects.insert(key, Bytes::from(bytes));
        }
        let meter = Arc::new(Meter::default());
        let source = MeteredStorage::new(&meter, objects, false);
        let archive = MeteredStorage::new(&meter, Default::default(), false);
        let service = BackupService::with_archive_storage(
            pool.clone(),
            Arc::new(StorageService::new(source)),
            Arc::new(StorageService::new(archive.clone())),
        );
        let job = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");
        let run = service.execute_run(job.id).await.expect("execute backup");
        assert!(run.failure.is_none(), "{:?}", run.failure);
        (repo_id, run.backup, meter, archive)
    }

    /// #5336. FAILS ON MAIN: every artifact was read into memory before a byte of the archive was written
    #[tokio::test]
    async fn backup_streams_artifacts_into_the_archive_5336() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, backup, meter, archive) = metered_backup(&pool).await;

        assert_eq!(backup.status, BackupStatus::Completed);
        assert_eq!(backup.artifact_count, Some(METERED_ARTIFACTS as i64));
        let read = meter.read.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(read, (METERED_ARTIFACTS * METERED_ARTIFACT_BYTES) as u64);
        assert!(
            meter.peak() < METERED_PEAK_LIMIT,
            "the backup held {} bytes at once",
            meter.peak()
        );
        let stored = archive
            .object(backup.storage_path.as_deref().unwrap())
            .unwrap();
        assert_eq!(backup.size_bytes, Some(stored.len() as i64));
        assert_eq!(
            count_artifacts_in_tar(&stored).unwrap(),
            METERED_ARTIFACTS as i64
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
    }

    /// #5336. FAILS ON MAIN: the archive and every entry were in memory before the first artifact was written
    #[tokio::test]
    async fn restore_streams_artifacts_out_of_the_archive_5336() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, backup, _, archive) = metered_backup(&pool).await;
        let archived = archive.objects.lock().unwrap().clone();
        let stored = archived[backup.storage_path.as_deref().unwrap()].clone();

        let meter = Arc::new(Meter::default());
        let dest = MeteredStorage::new(&meter, Default::default(), false);
        let service = BackupService::with_archive_storage(
            pool.clone(),
            Arc::new(StorageService::new(dest.clone())),
            Arc::new(StorageService::new(MeteredStorage::new(
                &meter, archived, true,
            ))),
        );
        let result = service
            .restore(backup.id, artifacts_only_restore())
            .await
            .expect("restore archive");

        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.artifacts_restored, METERED_ARTIFACTS as i32);
        assert!(
            meter.peak() < METERED_PEAK_LIMIT,
            "the restore held {} bytes at once",
            meter.peak()
        );
        for (path, content) in BackupService::extract_entries(&stored).unwrap() {
            if let Some(key) = artifact_storage_key(&path) {
                assert_eq!(dest.object(&key).unwrap(), content, "{key}");
            }
        }

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
    }

    /// #5336: the verify pass refuses a tampered artifact before a row or a byte is written
    #[tokio::test]
    async fn a_tampered_artifact_is_refused_before_anything_is_written_5336() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let storage = MeteredStorage::new(&Arc::new(Meter::default()), Default::default(), false);
        let service =
            BackupService::new(pool.clone(), Arc::new(StorageService::new(storage.clone())));
        let username = format!("tampered-{}", Uuid::new_v4().simple());
        let users = serde_json::to_vec(&[crafted_admin_user_row(&username)]).unwrap();
        let key = format!("ab/cd/{}", Uuid::new_v4().simple());
        let honest = [("users", users.as_slice()), (key.as_str(), &b"honest"[..])];
        let (_, recorded) = payload_summary(honest.into_iter());
        let manifest = manifest_bytes_with_checksum(&["users"], &recorded);
        let archive = build_backup_tar(
            &[("users", users.as_slice())],
            &[(key.as_str(), &b"forged"[..])],
            &manifest,
        )
        .unwrap();
        let backup_id =
            seed_archive_as_backup(&pool, &service, archive, Some(&recorded), true).await;

        let options = RestoreOptions {
            restore_database: true,
            restore_artifacts: true,
            ..Default::default()
        };
        let err = service
            .restore(backup_id, options)
            .await
            .expect_err("a tampered artifact must fail verification");
        assert!(err.to_string().contains("integrity"), "{err}");
        assert!(
            storage.object(&key).is_err(),
            "no artifact byte reaches storage"
        );
        assert_eq!(
            user_rows_named(&pool, &username).await,
            0,
            "no row is ingested"
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&pool)
            .await;
    }

    /// Streams that fail after their first chunk, uploads that fail outright
    struct BrokenStorage(Arc<dyn crate::services::storage_service::StorageBackend>);

    #[async_trait::async_trait]
    impl crate::services::storage_service::StorageBackend for BrokenStorage {
        async fn put(&self, key: &str, content: Bytes) -> Result<()> {
            self.0.put(key, content).await
        }
        async fn get(&self, key: &str) -> Result<Bytes> {
            self.0.get(key).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.0.exists(key).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.0.delete(key).await
        }
        async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
            self.0.list(prefix).await
        }
        async fn copy(&self, source: &str, dest: &str) -> Result<()> {
            self.0.copy(source, dest).await
        }
        async fn size(&self, key: &str) -> Result<u64> {
            self.0.size(key).await
        }
        async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
            let failure = futures::stream::once(async {
                Err::<Bytes, AppError>(AppError::Storage("injected read failure".to_string()))
            });
            Ok(self.0.get_stream(key).await?.take(1).chain(failure).boxed())
        }
        async fn put_stream(
            &self,
            _key: &str,
            mut stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<crate::services::storage_service::PutStreamResult> {
            let _ = stream.next().await;
            Err(AppError::Storage("injected upload failure".to_string()))
        }
    }

    /// Back up one random 1 MiB artifact with a broken source or a broken
    /// archive store, returning the run's failure and whether an archive landed
    async fn backup_with_a_fault(pool: &PgPool, broken_source: bool) -> (String, bool) {
        use crate::api::handlers::test_db_helpers as tdh;
        let (repo_id, _, repo_dir) = tdh::create_repo(pool, "local", "generic").await;
        let _ = std::fs::remove_dir_all(repo_dir);
        let key = format!("ab/cd/{}", Uuid::new_v4().simple());
        let mut bytes = vec![0u8; 1024 * 1024];
        rand08::RngCore::fill_bytes(&mut rand08::thread_rng(), &mut bytes);
        insert_artifact_with_key(pool, repo_id, &key, bytes.len()).await;
        let meter = Arc::new(Meter::default());
        let source = MeteredStorage::new(&meter, [(key, Bytes::from(bytes))].into(), false);
        let archive = MeteredStorage::new(&meter, Default::default(), false);
        let wrap = |storage: Arc<MeteredStorage>, broken: bool| {
            let backend: Arc<dyn crate::services::storage_service::StorageBackend> = if broken {
                Arc::new(BrokenStorage(storage))
            } else {
                storage
            };
            Arc::new(StorageService::new(backend))
        };
        let service = BackupService::with_archive_storage(
            pool.clone(),
            wrap(source, broken_source),
            wrap(archive.clone(), !broken_source),
        );
        let job = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");
        let run = service.execute_run(job.id).await.expect("execute backup");
        let published = !archive.objects.lock().unwrap().is_empty();
        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(job.id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
        (
            run.failure.expect("a fault must fail the backup"),
            published,
        )
    }

    /// #5336: a read failing partway fails the run, its header is already in the
    /// archive. Either fault reports its own cause, not the broken pipe it leaves
    #[tokio::test]
    async fn a_fault_mid_backup_fails_the_run_and_publishes_nothing_5336() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (failure, published) = backup_with_a_fault(&pool, true).await;
        assert!(failure.contains("injected read failure"), "{failure}");
        assert!(!published, "a failed backup publishes no archive");
        let (failure, published) = backup_with_a_fault(&pool, false).await;
        assert!(failure.contains("injected upload failure"), "{failure}");
        assert!(!published, "a failed backup publishes no archive");
    }

    /// #5053: a filesystem repository stores artifact bytes under its own
    /// `storage_path` (`<STORAGE_PATH>/<repo_key>`), not under the
    /// deployment-global storage root. A full backup must resolve each
    /// artifact through its repository's configured location.
    ///
    /// FAILS ON MAIN: the backup read every key through one global handle, so
    /// this object was reported unreadable and the run failed with
    /// "backup is missing artifact content".
    #[tokio::test]
    async fn full_backup_reads_filesystem_artifacts_from_repository_storage_path_5053() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;

        // Deliberately DIFFERENT from the repository's own directory: the
        // fixture used by most tests points both at the same tempdir, which
        // hides exactly this bug.
        let global_root = std::env::temp_dir().join(format!("bk-5053-global-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&global_root).expect("create global storage dir");
        let global_storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            global_root.clone(),
        ))));
        let registry = Arc::new(
            StorageRegistry::new(std::collections::HashMap::new(), "filesystem".to_string())
                .with_filesystem_bucket_root(global_root.clone()),
        );
        let repo_storage = registry
            .backend_for(&StorageLocation {
                backend: "filesystem".to_string(),
                path: repo_dir.to_string_lossy().into_owned(),
            })
            .expect("resolve repository storage");

        let storage_key = format!("00/00/{}", "a".repeat(64));
        let content = b"repository-rooted-artifact-bytes";
        repo_storage
            .put(&storage_key, Bytes::from_static(content))
            .await
            .expect("write artifact below the repository root");
        // The same key must NOT exist at the global root, or this test would
        // not distinguish the two locations.
        assert!(
            global_storage.get(&storage_key).await.is_err(),
            "test setup must keep the bytes only under the repository root"
        );

        sqlx::query(
            r#"
            INSERT INTO artifacts
                (repository_id, path, name, size_bytes, checksum_sha256,
                 content_type, storage_key, updated_at)
            VALUES ($1, $2, $3, $4, $5, 'application/octet-stream', $6, NOW())
            "#,
        )
        .bind(repo_id)
        .bind(format!("path/{storage_key}"))
        .bind("5053-artifact")
        .bind(content.len() as i64)
        .bind("a".repeat(64))
        .bind(&storage_key)
        .execute(&pool)
        .await
        .expect("insert artifact row");

        let service = BackupService::new(pool.clone(), global_storage)
            .with_storage_registry(registry.clone());
        let backup = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");
        let run = service
            .execute_run(backup.id)
            .await
            .expect("execute backup");

        assert!(
            run.failure.is_none(),
            "backup must read repository-rooted bytes: {:?}",
            run.failure
        );
        assert_eq!(run.backup.status, BackupStatus::Completed);
        assert_eq!(run.backup.artifact_count, Some(1));

        let archive = service
            .archive_storage
            .get(backup.storage_path.as_ref().unwrap())
            .await
            .expect("read backup archive");
        let entries = BackupService::extract_entries(&archive).expect("extract archive");
        let expected_path = std::path::PathBuf::from(format!("artifacts/{storage_key}"));
        let (_, captured) = entries
            .iter()
            .find(|(path, _)| path == &expected_path)
            .expect("archive must carry the repository-rooted artifact");
        assert_eq!(captured, content);

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        let _ = std::fs::remove_dir_all(&global_root);
    }

    /// #5053 restore half: bytes must land under the owning repository's
    /// storage path, not the deployment-global root. Uses a scoped archive
    /// carrying only this repository's rows so no sibling test's repositories
    /// are touched.
    #[tokio::test]
    async fn restore_writes_filesystem_artifacts_to_repository_storage_path_5053() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let storage_key = insert_artifact_at(&pool, repo_id, "5053", Utc::now()).await;
        let content = b"restored-below-the-repository-root";

        let global_root = std::env::temp_dir().join(format!("bk-5053-restore-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&global_root).expect("create global storage dir");
        let global_storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            global_root.clone(),
        ))));
        let registry = Arc::new(
            StorageRegistry::new(std::collections::HashMap::new(), "filesystem".to_string())
                .with_filesystem_bucket_root(global_root.clone()),
        );
        let service = BackupService::new(pool.clone(), global_storage.clone())
            .with_storage_registry(registry.clone());
        let job = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");

        // Export only this repository's rows, then build the archive the same
        // way `do_backup` would.
        let mut conn = pool.acquire().await.expect("acquire connection");
        let all_repositories = BackupService::export_table(&mut conn, "repositories")
            .await
            .expect("export repositories");
        let repositories = serde_json::Value::Array(vec![all_repositories
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == repo_id.to_string())
            .expect("fixture repository row")
            .clone()]);
        let artifacts = BackupService::export_artifacts(&mut conn, Some(&[repo_id]), None)
            .await
            .expect("export artifacts");
        drop(conn);

        let repositories_bytes = serde_json::to_vec(&repositories).unwrap();
        let artifacts_bytes = serde_json::to_vec(&artifacts).unwrap();
        let tables = [
            ("repositories", repositories_bytes.as_slice()),
            ("artifacts", artifacts_bytes.as_slice()),
        ];
        let contents = [(storage_key.as_str(), content.as_slice())];
        let (size, checksum) =
            payload_summary(tables.iter().copied().chain(contents.iter().copied()));
        let manifest = BackupManifest {
            version: "1.0".to_string(),
            backup_id: job.id,
            backup_type: BackupType::Full,
            created_at: Utc::now(),
            database_tables: vec!["repositories".to_string(), "artifacts".to_string()],
            artifact_count: 1,
            artifacts_unreadable: 0,
            total_size_bytes: size,
            checksum: checksum.clone(),
            contents: BackupContents::default(),
        };
        let archive = build_backup_tar(&tables, &contents, &serde_json::to_vec(&manifest).unwrap())
            .expect("build archive");
        let archive_len = archive.len() as i64;
        service
            .archive_storage
            .put(job.storage_path.as_ref().unwrap(), Bytes::from(archive))
            .await
            .expect("write archive");
        sqlx::query(
            "UPDATE backups SET status = 'completed', size_bytes = $2, payload_checksum = $3 \
             WHERE id = $1",
        )
        .bind(job.id)
        .bind(archive_len)
        .bind(checksum)
        .execute(&pool)
        .await
        .expect("mark backup completed");

        let result = service
            .restore(
                job.id,
                RestoreOptions {
                    restore_database: false,
                    restore_artifacts: true,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("restore archive");
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.artifacts_restored, 1);

        let repo_storage = registry
            .backend_for(&StorageLocation {
                backend: "filesystem".to_string(),
                path: repo_dir.to_string_lossy().into_owned(),
            })
            .expect("resolve repository storage");
        assert_eq!(
            repo_storage
                .get(&storage_key)
                .await
                .expect("restored bytes live under the repository root"),
            Bytes::from_static(content)
        );
        assert!(
            global_storage.get(&storage_key).await.is_err(),
            "restore must not deposit the artifact at the deployment-global root"
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(job.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        let _ = std::fs::remove_dir_all(&global_root);
    }

    /// Insert an artifact row for `repo_id` under an explicit `storage_key`.
    async fn insert_artifact_with_key(
        pool: &PgPool,
        repo_id: Uuid,
        storage_key: &str,
        size: usize,
    ) {
        sqlx::query(
            r#"
            INSERT INTO artifacts
                (repository_id, path, name, size_bytes, checksum_sha256,
                 content_type, storage_key, updated_at)
            VALUES ($1, $2, $3, $4, $5, 'application/octet-stream', $6, NOW())
            "#,
        )
        .bind(repo_id)
        .bind(format!("path/{}/{storage_key}", Uuid::new_v4()))
        .bind("5053-shared-artifact")
        .bind(size as i64)
        .bind("b".repeat(64))
        .bind(storage_key)
        .execute(pool)
        .await
        .expect("insert artifact row");
    }

    /// A filesystem registry anchored at a fresh `STORAGE_PATH` stand-in.
    fn registry_rooted_at_temp(label: &str) -> (Arc<StorageRegistry>, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("bk-5053-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create storage root");
        let registry = Arc::new(
            StorageRegistry::new(std::collections::HashMap::new(), "filesystem".to_string())
                .with_filesystem_bucket_root(root.clone()),
        );
        (registry, root)
    }

    fn filesystem_at(
        registry: &StorageRegistry,
        dir: &std::path::Path,
    ) -> Arc<dyn crate::storage::StorageBackend> {
        registry
            .backend_for(&StorageLocation {
                backend: "filesystem".to_string(),
                path: dir.to_string_lossy().into_owned(),
            })
            .expect("resolve filesystem storage")
    }

    fn artifacts_only_restore() -> RestoreOptions {
        RestoreOptions {
            restore_database: false,
            restore_artifacts: true,
            target_repository_id: None,
            allow_unverified_archive: false,
            actor: None,
            rebind_identities_by_name: false,
        }
    }

    /// #5053: a content-addressed key legitimately exists in several
    /// filesystem repositories (promotion copies the bytes under the same
    /// key). The backup must capture the object once, and the restore must put
    /// it back into EVERY repository that references it.
    ///
    /// FAILS WITHOUT THE FIX: the restore mapped each key to the first owning
    /// repository only, so the second repository lost its copy; the backup also
    /// archived the object twice and reported `artifact_count = 2`.
    #[tokio::test]
    async fn shared_storage_key_is_backed_up_once_and_restored_to_every_repository_5053() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, dir_a) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, _, dir_b) = tdh::create_repo(&pool, "local", "generic").await;
        let (registry, global_root) = registry_rooted_at_temp("shared");
        let storage_a = filesystem_at(&registry, &dir_a);
        let storage_b = filesystem_at(&registry, &dir_b);

        let storage_key = format!("ab/cd/{}", Uuid::new_v4().simple());
        let content = b"one-object-two-repositories";
        for (repo, storage) in [(repo_a, &storage_a), (repo_b, &storage_b)] {
            storage
                .put(&storage_key, Bytes::from_static(content))
                .await
                .expect("seed repository copy");
            insert_artifact_with_key(&pool, repo, &storage_key, content.len()).await;
        }

        let global_storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            global_root.clone(),
        ))));
        let service = BackupService::new(pool.clone(), global_storage.clone())
            .with_storage_registry(registry.clone());
        let mut request = full_backup_of(repo_a);
        request.repository_ids = Some(vec![repo_a, repo_b]);
        let job = service.create(request).await.expect("create backup job");
        let run = service.execute_run(job.id).await.expect("execute backup");
        assert!(run.failure.is_none(), "{:?}", run.failure);
        assert_eq!(run.backup.status, BackupStatus::Completed);
        assert_eq!(
            run.backup.artifact_count,
            Some(1),
            "a shared object is one object, not one per referencing repository"
        );
        let archive = service
            .archive_storage
            .get(job.storage_path.as_ref().unwrap())
            .await
            .expect("read backup archive");
        let entries = BackupService::extract_entries(&archive).expect("extract archive");
        let expected_path = std::path::PathBuf::from(format!("artifacts/{storage_key}"));
        assert_eq!(
            entries.iter().filter(|(p, _)| p == &expected_path).count(),
            1,
            "the shared object is archived exactly once"
        );

        // Wipe both copies, then restore the bytes.
        storage_a.delete(&storage_key).await.expect("wipe copy a");
        storage_b.delete(&storage_key).await.expect("wipe copy b");
        let result = service
            .restore(job.id, artifacts_only_restore())
            .await
            .expect("restore archive");
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.artifacts_restored, 1);
        for (label, storage) in [("a", &storage_a), ("b", &storage_b)] {
            assert_eq!(
                storage
                    .get(&storage_key)
                    .await
                    .unwrap_or_else(|e| panic!("repository {label} lost its copy: {e}")),
                Bytes::from_static(content)
            );
        }
        assert!(
            global_storage.get(&storage_key).await.is_err(),
            "nothing is deposited at the deployment-global root"
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(job.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![repo_a, repo_b])
            .execute(&pool)
            .await;
        for dir in [&dir_a, &dir_b, &global_root] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// #5053: the restore writes to the LIVE repository's storage location,
    /// not the one recorded in the archive. An existing repository keeps its
    /// own row (`ON CONFLICT DO NOTHING`) and a new host may mount
    /// `STORAGE_PATH` elsewhere, so the archived path can be stale. The
    /// archived location is used only for a repository that does not exist,
    /// and only when it stays below the configured storage root.
    ///
    /// FAILS WITHOUT THE FIX: the restore wrote to whatever `storage_path` the
    /// archive named, including a directory outside the storage root.
    #[tokio::test]
    async fn restore_resolves_live_repository_location_and_confines_archived_paths_5053() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _, live_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (registry, global_root) = registry_rooted_at_temp("live");
        let live_key = insert_artifact_at(&pool, repo_id, "5053-live", Utc::now()).await;

        // The archive's copy of the live repository names a stale directory
        // (valid, below the root, so only the live-row lookup can reject it).
        let stale_dir = global_root.join("stale-mount");
        // Two repositories that do not exist here: one recorded below the
        // storage root (accepted), one outside it (refused).
        let ghost_inside = Uuid::new_v4();
        let ghost_inside_dir = global_root.join(format!("ghost-{ghost_inside}"));
        let ghost_outside = Uuid::new_v4();
        let ghost_outside_dir =
            std::env::temp_dir().join(format!("bk-5053-outside-{}", Uuid::new_v4()));
        let inside_key = format!("since-test/ghost-inside-{}", Uuid::new_v4());
        let outside_key = format!("since-test/ghost-outside-{}", Uuid::new_v4());

        let mut conn = pool.acquire().await.expect("acquire connection");
        let all_repositories = BackupService::export_table(&mut conn, "repositories")
            .await
            .expect("export repositories");
        let artifacts = BackupService::export_artifacts(&mut conn, Some(&[repo_id]), None)
            .await
            .expect("export artifacts");
        drop(conn);
        let live_row = all_repositories
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == repo_id.to_string())
            .expect("fixture repository row")
            .clone();
        let repository_row = |id: Uuid, dir: &std::path::Path| {
            let mut row = live_row.clone();
            row["id"] = serde_json::json!(id);
            row["key"] = serde_json::json!(format!("ghost-{id}"));
            row["storage_path"] = serde_json::json!(dir.to_string_lossy());
            row
        };
        let live_artifact = artifacts.as_array().unwrap()[0].clone();
        let artifact_row = |repository: Uuid, key: &str| {
            let mut row = live_artifact.clone();
            row["id"] = serde_json::json!(Uuid::new_v4());
            row["repository_id"] = serde_json::json!(repository);
            row["storage_key"] = serde_json::json!(key);
            row
        };
        let repositories = serde_json::json!([
            repository_row(repo_id, &stale_dir),
            repository_row(ghost_inside, &ghost_inside_dir),
            repository_row(ghost_outside, &ghost_outside_dir),
        ]);
        let artifacts = serde_json::json!([
            live_artifact,
            artifact_row(ghost_inside, &inside_key),
            artifact_row(ghost_outside, &outside_key),
        ]);

        let global_storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            global_root.clone(),
        ))));
        let service = BackupService::new(pool.clone(), global_storage.clone())
            .with_storage_registry(registry.clone());
        let job = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");
        let repositories_bytes = serde_json::to_vec(&repositories).unwrap();
        let artifacts_bytes = serde_json::to_vec(&artifacts).unwrap();
        let tables = [
            ("repositories", repositories_bytes.as_slice()),
            ("artifacts", artifacts_bytes.as_slice()),
        ];
        let contents = [
            (live_key.as_str(), b"live".as_slice()),
            (inside_key.as_str(), b"inside".as_slice()),
            (outside_key.as_str(), b"outside".as_slice()),
        ];
        let (size, checksum) =
            payload_summary(tables.iter().copied().chain(contents.iter().copied()));
        let manifest = BackupManifest {
            version: "1.0".to_string(),
            backup_id: job.id,
            backup_type: BackupType::Full,
            created_at: Utc::now(),
            database_tables: vec!["repositories".to_string(), "artifacts".to_string()],
            artifact_count: contents.len() as i64,
            artifacts_unreadable: 0,
            total_size_bytes: size,
            checksum: checksum.clone(),
            contents: BackupContents::default(),
        };
        let archive = build_backup_tar(&tables, &contents, &serde_json::to_vec(&manifest).unwrap())
            .expect("build archive");
        let archive_len = archive.len() as i64;
        service
            .archive_storage
            .put(job.storage_path.as_ref().unwrap(), Bytes::from(archive))
            .await
            .expect("write archive");
        sqlx::query(
            "UPDATE backups SET status = 'completed', size_bytes = $2, payload_checksum = $3 \
             WHERE id = $1",
        )
        .bind(job.id)
        .bind(archive_len)
        .bind(checksum)
        .execute(&pool)
        .await
        .expect("mark backup completed");

        let result = service
            .restore(job.id, artifacts_only_restore())
            .await
            .expect("restore archive");

        assert_eq!(
            filesystem_at(&registry, &live_dir)
                .get(&live_key)
                .await
                .expect("bytes go to the live repository's storage path"),
            Bytes::from_static(b"live")
        );
        assert!(
            filesystem_at(&registry, &stale_dir)
                .get(&live_key)
                .await
                .is_err(),
            "the archived storage_path of an existing repository is ignored"
        );
        assert_eq!(
            filesystem_at(&registry, &ghost_inside_dir)
                .get(&inside_key)
                .await
                .expect("a missing repository falls back to its archived path below the root"),
            Bytes::from_static(b"inside")
        );
        assert!(
            !ghost_outside_dir.exists(),
            "an archived path outside the storage root is never written"
        );
        assert_eq!(result.artifacts_restored, 2);
        assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
        assert!(
            result.errors[0].contains(&ghost_outside.to_string())
                && result.errors[0].contains("not below the configured storage root"),
            "{:?}",
            result.errors
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(job.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        for dir in [&live_dir, &global_root, &ghost_outside_dir] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn archived_filesystem_location_must_stay_below_storage_root_5053() {
        let root = std::path::Path::new("/var/lib/artifact-keeper/artifacts");
        let fs = |path: &str| StorageLocation {
            backend: "filesystem".to_string(),
            path: path.to_string(),
        };
        assert!(validate_archived_location(
            &fs("/var/lib/artifact-keeper/artifacts/maven"),
            Some(root)
        )
        .is_ok());
        for refused in [
            "/etc",
            "/var/lib/artifact-keeper/artifacts",
            "/var/lib/artifact-keeper/artifacts/../../../../etc",
            "/var/lib/artifact-keeper/artifacts-evil/maven",
            "relative/maven",
        ] {
            assert!(
                validate_archived_location(&fs(refused), Some(root)).is_err(),
                "{refused} must be refused"
            );
        }
        assert!(
            validate_archived_location(&fs("/var/lib/artifact-keeper/artifacts/maven"), None)
                .is_err(),
            "an unverifiable filesystem path is refused"
        );
        let cloud = StorageLocation {
            backend: "s3".to_string(),
            path: "/anything".to_string(),
        };
        assert!(validate_archived_location(&cloud, Some(root)).is_ok());
    }

    #[tokio::test]
    async fn backup_with_unreadable_artifact_bytes_does_not_report_success() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;

        // One artifact row whose bytes are NOT present at the resolved root.
        let missing_key = insert_artifact_at(&pool, repo_id, "unreadable", Utc::now()).await;

        let (service, storage_dir) = service_with_empty_storage(pool.clone());
        let backup = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");

        let result = service.execute(backup.id).await;

        // The core assertion: the job must NOT succeed while the archive is
        // missing artifact content.
        assert!(
            result.is_err(),
            "backup whose artifact bytes are unreadable must not report success"
        );

        let row = service
            .get_by_id(backup.id)
            .await
            .expect("reload backup row");
        assert_ne!(
            row.status,
            BackupStatus::Completed,
            "a backup missing artifact content must not present as completed"
        );
        let message = row.error_message.unwrap_or_default();
        assert!(
            message.contains(&missing_key),
            "the unreadable key must be named in the job error; got {message:?}"
        );

        // A failed backup is not restorable, so the missing bytes can never be
        // silently "restored" as a clean run.
        let restore = service
            .restore(
                backup.id,
                RestoreOptions {
                    restore_database: false,
                    restore_artifacts: true,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await;
        assert!(
            restore.is_err(),
            "restore must refuse an archive whose backup did not complete cleanly"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn opt_in_partial_backup_records_misses_and_restore_refuses_them() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let missing_key = insert_artifact_at(&pool, repo_id, "unreadable", Utc::now()).await;

        let (service, storage_dir) = service_with_empty_storage(pool.clone());
        let backup = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");

        // Operators who genuinely want a best-effort archive opt in explicitly.
        sqlx::query("UPDATE backups SET metadata = metadata || $2::jsonb WHERE id = $1")
            .bind(backup.id)
            .bind(serde_json::json!({ "allow_partial_artifacts": true }))
            .execute(&pool)
            .await
            .expect("set allow_partial_artifacts");

        service
            .execute(backup.id)
            .await
            .expect("opt-in partial backup completes");

        let row = service
            .get_by_id(backup.id)
            .await
            .expect("reload backup row");
        assert_eq!(
            row.status,
            BackupStatus::Completed,
            "an explicitly opted-in partial backup may complete"
        );

        // ...but the archive must record the miss so it can be audited without
        // re-running, and so the restore path can refuse it.
        let manifest = read_manifest_from_backup(&service, &row).await;
        assert_eq!(
            manifest.artifacts_unreadable, 1,
            "the manifest must record the unreadable artifact"
        );
        assert_eq!(
            manifest.artifact_count, 0,
            "the unreadable artifact must not be counted as captured"
        );

        let restore = service
            .restore(
                backup.id,
                RestoreOptions {
                    restore_database: false,
                    restore_artifacts: true,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("restore of a partial archive runs");
        assert!(
            restore
                .errors
                .iter()
                .any(|e| e.contains("unreadable") || e.contains(&missing_key)),
            "restore must not report errors=[] for an archive with recorded misses; got {:?}",
            restore.errors
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Pull `backup/manifest.json` back out of a written archive.
    async fn read_manifest_from_backup(service: &BackupService, row: &Backup) -> BackupManifest {
        let path = row.storage_path.as_ref().expect("archive path");
        let bytes = service
            .archive_storage
            .get(path)
            .await
            .expect("archive readable");
        let entries = BackupService::extract_entries(&bytes).expect("extract archive");
        let (_, content) = entries
            .iter()
            .find(|(p, _)| p.to_string_lossy().contains("manifest.json"))
            .expect("archive contains a manifest");
        serde_json::from_slice(content).expect("manifest parses")
    }

    #[test]
    fn manifest_without_unreadable_field_defaults_to_zero() {
        // Archives written before #3170 have no `artifacts_unreadable` key;
        // they must still deserialize (as 0) so old backups stay auditable.
        let legacy = serde_json::json!({
            "version": "1.0",
            "backup_id": Uuid::nil(),
            "backup_type": "full",
            "created_at": "2026-01-01T00:00:00Z",
            "database_tables": ["users"],
            "artifact_count": 3,
            "total_size_bytes": 0,
            "checksum": ""
        });
        let manifest: BackupManifest =
            serde_json::from_value(legacy).expect("legacy manifest deserializes");
        assert_eq!(manifest.artifacts_unreadable, 0);
        assert_eq!(manifest.artifact_count, 3);
    }

    // -----------------------------------------------------------------------
    // #3011 — BackupType is honored, not just stored
    // -----------------------------------------------------------------------

    #[test]
    fn incremental_backup_without_since_is_rejected() {
        let err = validate_backup_request(BackupType::Incremental, None)
            .expect_err("an incremental backup without a cutoff must be refused");
        assert!(
            matches!(err, AppError::Validation(_)),
            "must be a validation error, got {err:?}"
        );
        assert!(err.to_string().contains("since"));
    }

    #[test]
    fn full_metadata_and_anchored_incremental_requests_are_accepted() {
        assert!(validate_backup_request(BackupType::Full, None).is_ok());
        assert!(validate_backup_request(BackupType::Metadata, None).is_ok());
        assert!(validate_backup_request(BackupType::Incremental, Some(Utc::now())).is_ok());
        // A full backup MAY carry a cutoff (#2789); that is not incremental's
        // missing-anchor problem.
        assert!(validate_backup_request(BackupType::Full, Some(Utc::now())).is_ok());
    }

    #[test]
    fn only_metadata_backups_skip_artifact_bytes() {
        assert!(backup_includes_artifact_bytes(BackupType::Full));
        assert!(backup_includes_artifact_bytes(BackupType::Incremental));
        assert!(!backup_includes_artifact_bytes(BackupType::Metadata));
    }

    // -----------------------------------------------------------------------
    // #3011 — the manifest carries a real checksum and total size,
    //          and restore verifies it
    // -----------------------------------------------------------------------

    type Payload = Vec<(&'static str, &'static [u8])>;

    fn sample_payload() -> (Payload, Payload) {
        let tables: Vec<(&str, &[u8])> = vec![
            ("users", br#"[{"id":1}]"# as &[u8]),
            ("artifacts", br#"[]"# as &[u8]),
        ];
        let artifacts: Vec<(&str, &[u8])> = vec![(
            "repo-a/some/deep/path/artifact.bin",
            b"artifact-bytes" as &[u8],
        )];
        (tables, artifacts)
    }

    fn manifest_for(
        tables_len: usize,
        artifacts_len: usize,
        summary: (i64, String),
    ) -> BackupManifest {
        BackupManifest {
            version: "1.0".to_string(),
            backup_id: Uuid::nil(),
            backup_type: BackupType::Full,
            created_at: Utc::now(),
            database_tables: (0..tables_len).map(|i| format!("t{i}")).collect(),
            artifact_count: artifacts_len as i64,
            artifacts_unreadable: 0,
            total_size_bytes: summary.0,
            checksum: summary.1,
            contents: BackupContents::default(),
        }
    }

    #[test]
    fn payload_summary_is_deterministic_and_orders_and_names_matter() {
        let (tables, artifacts) = sample_payload();
        let all = || tables.iter().copied().chain(artifacts.iter().copied());
        let (total, checksum) = payload_summary(all());
        assert_eq!(
            total,
            (br#"[{"id":1}]"#.len() + br#"[]"#.len() + b"artifact-bytes".len()) as i64,
            "total must be the sum of payload entry sizes"
        );
        assert!(!checksum.is_empty());
        assert_eq!(payload_summary(all()), (total, checksum.clone()));

        // Reordering or renaming an entry must not collide with the original.
        let (_, reordered) =
            payload_summary(artifacts.iter().copied().chain(tables.iter().copied()));
        assert_ne!(reordered, checksum);
        let renamed: Vec<(&str, &[u8])> = vec![("users2", br#"[{"id":1}]"# as &[u8])];
        let (_, a) = payload_summary(renamed.iter().copied());
        let one: Vec<(&str, &[u8])> = vec![("users", br#"[{"id":1}]"# as &[u8])];
        let (_, b) = payload_summary(one.iter().copied());
        assert_ne!(a, b);
    }

    #[test]
    fn archive_checksum_roundtrips_through_the_tar() {
        let (tables, artifacts) = sample_payload();
        let summary = payload_summary(tables.iter().copied().chain(artifacts.iter().copied()));
        let manifest = manifest_for(tables.len(), artifacts.len(), summary);
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();

        let tar = build_backup_tar(&tables, &artifacts, &manifest_bytes).unwrap();
        let entries = BackupService::extract_entries(&tar).unwrap();
        let parsed = BackupService::read_manifest(&entries).expect("manifest present");
        assert!(
            !parsed.checksum.is_empty() && parsed.total_size_bytes > 0,
            "a written manifest must carry a real checksum and size (#3011)"
        );
        assert_eq!(
            verify_archive_integrity(None, Some(&parsed), &archive_digest(&entries), false),
            Ok(IntegrityAnchor::Manifest),
            "an untampered archive must verify against its manifest"
        );
    }

    #[test]
    fn archive_checksum_catches_tampered_content() {
        let (tables, artifacts) = sample_payload();
        let summary = payload_summary(tables.iter().copied().chain(artifacts.iter().copied()));
        let manifest = manifest_for(tables.len(), artifacts.len(), summary);
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();

        let tampered_tables: Vec<(&str, &[u8])> = vec![
            ("users", br#"[{"id":2}]"# as &[u8]), // flipped content, same size
            ("artifacts", br#"[]"# as &[u8]),
        ];
        let tar = build_backup_tar(&tampered_tables, &artifacts, &manifest_bytes).unwrap();
        let entries = BackupService::extract_entries(&tar).unwrap();
        let parsed = BackupService::read_manifest(&entries).unwrap();
        let err = verify_archive_integrity(None, Some(&parsed), &archive_digest(&entries), false)
            .expect_err("tampered payload must fail verification");
        assert!(err.contains("integrity"), "got: {err}");

        // The waiver accepts an archive that cannot be checked; it never
        // accepts one that provably fails its check (#3373).
        let err = verify_archive_integrity(None, Some(&parsed), &archive_digest(&entries), true)
            .expect_err("allow_unverified_archive must not waive a FAILED checksum");
        assert!(err.contains("integrity"), "got: {err}");
    }

    /// #3373: an empty manifest checksum used to SKIP verification, which made
    /// the control switch itself off for anyone who could blank one JSON field.
    /// An archive with nothing to check against is now refused, and the only
    /// way past that is an explicit caller opt-in the archive cannot forge.
    #[test]
    fn archives_with_no_checkable_digest_are_refused_unless_the_caller_waives_it() {
        let (tables, artifacts) = sample_payload();
        let manifest = manifest_for(tables.len(), artifacts.len(), (0, String::new()));
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let tar = build_backup_tar(&tables, &artifacts, &manifest_bytes).unwrap();
        let entries = BackupService::extract_entries(&tar).unwrap();
        let parsed = BackupService::read_manifest(&entries).unwrap();

        let err = verify_archive_integrity(None, Some(&parsed), &archive_digest(&entries), false)
            .expect_err("a blank checksum must not disable the check");
        assert!(
            err.contains("cannot be established") && err.contains("allow_unverified_archive"),
            "the refusal must say what happened and what the operator can do; got: {err}"
        );

        assert_eq!(
            verify_archive_integrity(None, Some(&parsed), &archive_digest(&entries), true),
            Ok(IntegrityAnchor::Waived),
            "an operator may still deliberately restore a pre-#3011 archive"
        );

        // A missing manifest is the same situation as a blanked field, and was
        // the second way to reach the old skip: `read_manifest` returned None
        // and no verification ran at all.
        let err = verify_archive_integrity(None, None, &archive_digest(&entries), false)
            .expect_err("an archive with no manifest at all must not skip the check either");
        assert!(err.contains("cannot be established"), "got: {err}");
    }

    /// A restore verified only against the archive's own manifest, or not
    /// verified at all, must not be reportable as clean (#3373 review F5).
    /// Until operators re-run their backups every existing archive is on the
    /// `manifest` anchor, which is precisely where the original exploit still
    /// yields a 200.
    #[tokio::test]
    async fn a_manifest_only_restore_reports_that_it_could_not_be_fully_verified_3373() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("bk-3373-weak-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            dir.clone(),
        ))));
        let service = BackupService::new(pool.clone(), storage);

        let honest: &[u8] = b"[]";
        let (_, checksum) = payload_summary([("users", honest)].into_iter());
        let archive = build_backup_tar(
            &[("users", honest)],
            &[],
            &manifest_bytes_with_checksum(&["users"], &checksum),
        )
        .expect("build archive");
        // No recorded digest: a pre-#3373 archive, which is what every existing
        // backup looks like after this upgrade.
        let backup_id = seed_archive_as_backup(&pool, &service, archive, None, true).await;

        let result = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("a pre-#3373 archive with a valid manifest checksum still restores");
        assert_eq!(result.integrity_anchor, IntegrityAnchor::Manifest);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("only against the archive's own manifest")),
            "the weaker anchor must be reported, not silently accepted; got {:?}",
            result.errors
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The point of #3373: the expected digest recorded on the `backups` row
    /// is not reachable from the archive, so rewriting the archive — manifest
    /// and all — cannot disable or satisfy the check.
    #[test]
    fn a_recorded_digest_survives_a_self_consistent_rewrite_of_the_archive() {
        let (tables, artifacts) = sample_payload();
        let summary = payload_summary(tables.iter().copied().chain(artifacts.iter().copied()));
        let recorded = summary.1.clone();

        // Honest archive: verifies against the recorded digest, and the
        // recorded digest is what is used (not the manifest's).
        let manifest = manifest_for(tables.len(), artifacts.len(), summary);
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let tar = build_backup_tar(&tables, &artifacts, &manifest_bytes).unwrap();
        let entries = BackupService::extract_entries(&tar).unwrap();
        let parsed = BackupService::read_manifest(&entries).unwrap();
        assert_eq!(
            verify_archive_integrity(
                Some(&recorded),
                Some(&parsed),
                &archive_digest(&entries),
                false
            ),
            Ok(IntegrityAnchor::Recorded)
        );

        // Tampered archive, rewritten to be internally consistent: the payload
        // is changed AND the manifest is regenerated over the new payload, so
        // every check that lives inside the archive passes.
        let tampered: Vec<(&str, &[u8])> = vec![
            ("users", br#"[{"id":2,"is_admin":true}]"# as &[u8]),
            ("artifacts", br#"[]"# as &[u8]),
        ];
        let new_summary =
            payload_summary(tampered.iter().copied().chain(artifacts.iter().copied()));
        let new_manifest = manifest_for(tampered.len(), artifacts.len(), new_summary);
        let new_manifest_bytes = serde_json::to_vec_pretty(&new_manifest).unwrap();
        let tampered_tar = build_backup_tar(&tampered, &artifacts, &new_manifest_bytes).unwrap();
        let tampered_entries = BackupService::extract_entries(&tampered_tar).unwrap();
        let tampered_manifest = BackupService::read_manifest(&tampered_entries).unwrap();

        // Self-consistent, so the manifest anchor alone accepts it...
        assert_eq!(
            verify_archive_integrity(
                None,
                Some(&tampered_manifest),
                &archive_digest(&tampered_entries),
                false
            ),
            Ok(IntegrityAnchor::Manifest),
            "a manifest checksum only ever proves the archive agrees with itself"
        );
        // ...and the recorded anchor does not.
        let err = verify_archive_integrity(
            Some(&recorded),
            Some(&tampered_manifest),
            &archive_digest(&tampered_entries),
            false,
        )
        .expect_err("the recorded digest must refuse a rewritten archive");
        assert!(err.contains("recorded"), "got: {err}");

        // Blanking the manifest checksum does not fall back to "unverifiable"
        // when a recorded digest exists — the recorded one still applies.
        let blanked = manifest_for(tampered.len(), artifacts.len(), (0, String::new()));
        let err = verify_archive_integrity(
            Some(&recorded),
            Some(&blanked),
            &archive_digest(&tampered_entries),
            false,
        )
        .expect_err("blanking the manifest must not downgrade to no check");
        assert!(err.contains("recorded"), "got: {err}");

        // Nor does the waiver reach it: the check is possible and it fails.
        let err = verify_archive_integrity(
            Some(&recorded),
            None,
            &archive_digest(&tampered_entries),
            true,
        )
        .expect_err("allow_unverified_archive must not waive a recorded-digest mismatch");
        assert!(err.contains("recorded"), "got: {err}");
    }

    // -----------------------------------------------------------------------
    // #3084 — a lost run claim aborts the in-flight backup between chunks
    // -----------------------------------------------------------------------

    #[test]
    fn backup_proceeds_while_its_claim_is_held() {
        let cancel = CancellationToken::new();
        assert!(ensure_backup_not_cancelled(&cancel).is_ok());
    }

    #[test]
    fn backup_aborts_once_its_claim_is_lost() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = ensure_backup_not_cancelled(&cancel)
            .expect_err("a lost claim must abort the in-flight backup");
        assert!(
            err.to_string().contains("claim"),
            "the abort must name the lost claim; got {err}"
        );
    }

    // -----------------------------------------------------------------------
    // #3373 — the archive is untrusted input: bound what it can decompress to,
    // reject the paths it can name, and anchor its expected digest OUTSIDE it
    // -----------------------------------------------------------------------

    /// Build a tar (uncompressed) with one member whose path is written
    /// verbatim, bypassing the writer-side checks.
    ///
    /// `tar::Builder::append_data` refuses a path containing `..` ("paths in
    /// archives must not have `..`"), so no archive this product writes can
    /// carry one — but nothing stops a hand-rolled archive from doing so, and
    /// the READER surfaces whatever bytes are in the header. Hand-rolling the
    /// header is the only way to make the extractor's path guard falsifiable.
    fn raw_tar_member(name: &str, typeflag: u8, content: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() < 100, "test name must fit the ustar field");
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..107].copy_from_slice(b"0000644"); // mode
        header[108..115].copy_from_slice(b"0000000"); // uid
        header[116..123].copy_from_slice(b"0000000"); // gid
        header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
        header[136..147].copy_from_slice(b"00000000000"); // mtime
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        // Checksum is computed with the checksum field itself read as spaces.
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|b| *b as u32).sum();
        let chk = format!("{:06o}\0 ", sum);
        header[148..156].copy_from_slice(chk.as_bytes());

        let mut out = header.to_vec();
        out.extend_from_slice(content);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    /// Two zero blocks terminate a tar.
    fn tar_end(mut members: Vec<u8>) -> Vec<u8> {
        members.extend_from_slice(&[0u8; 1024]);
        members
    }

    fn raw_tar_with_entry_name(name: &str, content: &[u8]) -> Vec<u8> {
        tar_end(raw_tar_member(name, b'0', content))
    }

    /// One PAX extended-header record: `"<len> <key>=<value>\n"`, where `<len>`
    /// counts its own decimal digits. Solved by iterating to a fixed point.
    fn pax_record(key: &str, value_len: usize) -> Vec<u8> {
        let body = key.len() + 1 + value_len + 2; // key + '=' + value + ' ' + '\n'
        let mut total = body + 1;
        loop {
            let next = body + total.to_string().len();
            if next == total {
                break;
            }
            total = next;
        }
        let mut out = format!("{} {}=", total, key).into_bytes();
        out.extend(std::iter::repeat_n(b'a', value_len));
        out.push(b'\n');
        assert_eq!(
            out.len(),
            total,
            "pax record length must be self-consistent"
        );
        out
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn extract_limits_scale_with_the_archive_and_never_fall_below_the_floor() {
        // A tiny archive still gets the floor, so a small legitimate backup is
        // not refused for being small.
        let small = ExtractLimits::for_archive(1024);
        assert_eq!(small.max_total_bytes, MIN_DECOMPRESSED_BYTES);

        // A large archive gets a budget proportional to itself, so a large
        // legitimate backup is not refused for being large.
        let big = ExtractLimits::for_archive(64 * 1024 * 1024);
        assert_eq!(
            big.max_total_bytes,
            64 * 1024 * 1024 * MAX_DECOMPRESSION_RATIO
        );
        assert!(big.max_total_bytes > MIN_DECOMPRESSED_BYTES);

        // No absolute ceiling: the restore streams, so a budget past 8 GiB
        // costs time, not memory (#5336)
        let padded = ExtractLimits::for_archive(2 * 1024 * 1024 * 1024);
        assert_eq!(
            padded.max_total_bytes,
            2 * 1024 * 1024 * 1024 * MAX_DECOMPRESSION_RATIO
        );

        // No overflow panic on an absurd input.
        let huge = ExtractLimits::for_archive(u64::MAX);
        assert_eq!(huge.max_total_bytes, u64::MAX);
        assert_eq!(huge.max_entries, MAX_ARCHIVE_ENTRIES);
    }

    /// #3373: `extract_entries` decompressed an archive with no cap at all.
    /// Measured on the parent commit: a 521,905-byte archive expanded to
    /// 536,870,912 bytes (1028x) and was returned in full, so a few megabytes
    /// of attacker-controlled archive is gigabytes of resident memory.
    #[test]
    fn extract_entries_refuses_a_decompression_bomb() {
        // 16 MiB of zeros; compresses to ~16 KiB.
        let payload = vec![0u8; 16 * 1024 * 1024];
        let tar = create_test_tar_gz(&[("artifacts/bomb", payload.as_slice())]);
        assert!(
            tar.len() * 100 < payload.len(),
            "the test archive must actually be bomb-shaped; got {} compressed for {} raw",
            tar.len(),
            payload.len()
        );

        // Explicit small budget so the assertion is about the bound, not about
        // allocating gigabytes in a test process.
        let limits = ExtractLimits {
            max_entries: 16,
            max_total_bytes: 1024 * 1024,
        };
        let err = BackupService::extract_entries_bounded(&tar, limits)
            .expect_err("a bomb must be refused, not decompressed");
        assert!(err.to_string().contains("decompression bomb"), "got: {err}");

        // And the same archive is refused under the DEFAULT limits, because
        // 16 MiB from ~16 KiB is far past the ratio ceiling... except the floor
        // is what actually applies at this size, so bump past it to be sure the
        // real code path refuses a real bomb.
        let big = vec![0u8; (MIN_DECOMPRESSED_BYTES + 1) as usize];
        let big_tar = create_test_tar_gz(&[("artifacts/bomb", big.as_slice())]);
        let err = BackupService::extract_entries(&big_tar)
            .expect_err("the default limits must refuse a real bomb too");
        assert!(err.to_string().contains("decompression bomb"), "got: {err}");
    }

    /// The byte budget must be spent by entry HEADERS too, or an archive of
    /// millions of empty members costs nothing against it. Charging them falls
    /// out of bounding the reader rather than the entries: the 512-byte headers
    /// are bytes the tar reader pulls from the budgeted stream like any other.
    #[test]
    fn extract_entries_charges_entry_headers_against_the_budget() {
        const TAR_BLOCK: u64 = 512;
        let empty: &[u8] = b"";
        let entries: Vec<(&str, &[u8])> = vec![
            ("a", empty),
            ("b", empty),
            ("c", empty),
            ("d", empty),
            ("e", empty),
        ];
        let tar = create_test_tar_gz(&entries);

        // Five zero-length members still cost five header blocks, so a budget
        // of four must refuse them even though their content is zero bytes.
        let err = BackupService::extract_entries_bounded(
            &tar,
            ExtractLimits {
                max_entries: 1000,
                max_total_bytes: TAR_BLOCK * 4,
            },
        )
        .expect_err("empty entries must still cost their header block");
        assert!(err.to_string().contains("decompression bomb"), "got: {err}");

        // With room for the headers, the padding and the end-of-archive blocks,
        // all five extract — the cap bounds, it does not reject.
        let got = BackupService::extract_entries_bounded(
            &tar,
            ExtractLimits {
                max_entries: 1000,
                max_total_bytes: 64 * 1024,
            },
        )
        .expect("a real budget must extract all five");
        assert_eq!(got.len(), 5);
    }

    #[test]
    fn extract_entries_refuses_more_entries_than_the_limit() {
        let empty: &[u8] = b"";
        let entries: Vec<(&str, &[u8])> = vec![("a", empty), ("b", empty), ("c", empty)];
        let tar = create_test_tar_gz(&entries);
        let limits = ExtractLimits {
            max_entries: 2,
            max_total_bytes: u64::MAX,
        };
        let err = BackupService::extract_entries_bounded(&tar, limits)
            .expect_err("the entry count must be bounded independently of bytes");
        assert!(
            err.to_string().contains("more than 2 entries"),
            "got: {err}"
        );
    }

    /// A normal archive must still extract under the default limits — the cap
    /// must not be so tight that it breaks restore, which is the failure mode
    /// a limit like this introduces.
    #[test]
    fn extract_entries_default_limits_accept_a_normal_archive() {
        let tar = create_test_tar_gz(&[
            ("manifest.json", b"{}"),
            ("database/users.json", b"[{\"id\":1}]"),
            ("artifacts/some/deep/key", b"artifact bytes"),
        ]);
        let entries = BackupService::extract_entries(&tar).expect("a normal archive extracts");
        assert_eq!(entries.len(), 3);
    }

    /// #3373: entry paths choose where restored artifact bytes land.
    ///
    /// This is defence in depth rather than a live escape — `FilesystemBackend::
    /// key_to_path` already drops `..` and root components, so on that backend a
    /// traversal entry lands sanitised rather than outside the storage root, and
    /// `tar::Builder` will not write such a path in the first place. The guard
    /// is here so the property does not depend on which backend is configured,
    /// and so a hand-rolled archive is refused rather than partly applied.
    #[test]
    fn extract_entries_refuses_traversal_and_absolute_paths() {
        for name in [
            "artifacts/../../../../etc/cron.d/pwn",
            "../escape",
            "/etc/shadow",
            "database/../../x.json",
        ] {
            let tar = gzip(&raw_tar_with_entry_name(name, b"payload"));
            let err = BackupService::extract_entries(&tar)
                .err()
                .unwrap_or_else(|| panic!("{name:?} must be refused"));
            assert!(
                err.to_string().contains("plain relative path"),
                "{name:?} got: {err}"
            );
        }
    }

    /// F1: the tar reader consumes GNU LongName / LongLink and PAX extended
    /// headers **inside `entries().next()`**, via `EntryFields::read_all()`
    /// (`tar-0.4.46/src/entry.rs:297`, called from `src/archive.rs:418/429/440`).
    /// `read_all` caps only its *preallocation* at 128 KiB and then reads the
    /// full declared size. Any bound applied after the iterator yields — an
    /// entry-count check, a path guard, a per-entry `take` — never sees those
    /// bytes.
    ///
    /// This is not an exotic shape: `build_backup_tar` uses `append_data`
    /// precisely so paths over 100 characters are written as GNU LongLink
    /// (#758), so every real backup holding a long artifact key contains these
    /// records.
    ///
    /// The budget therefore has to wrap the decoded stream *before*
    /// `tar::Archive::new`, which is what `util::bounded_archive` has done for
    /// ~20 other extractors all along.
    #[test]
    fn extract_entries_bounds_tar_extension_records() {
        // 1 MiB declared inside an extension record, against a 1 KiB budget.
        // Small enough to be cheap either way; the mechanism is what is under
        // test, and it is the same mechanism at any size.
        const BOMB: usize = 1024 * 1024;
        let tiny = ExtractLimits {
            max_entries: 16,
            max_total_bytes: 1024,
        };

        let long_name = vec![b'a'; BOMB];
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "GNU LongName",
                [
                    raw_tar_member("././@LongName", b'L', &long_name),
                    raw_tar_member("short", b'0', b"payload"),
                ]
                .concat(),
            ),
            (
                "GNU LongLink",
                [
                    raw_tar_member("././@LongLink", b'K', &long_name),
                    raw_tar_member("short", b'0', b"payload"),
                ]
                .concat(),
            ),
            (
                "PAX extended header",
                [
                    raw_tar_member("PaxHeader/short", b'x', &pax_record("comment", BOMB)),
                    raw_tar_member("short", b'0', b"payload"),
                ]
                .concat(),
            ),
        ];

        for (label, members) in &cases {
            let tar = gzip(&tar_end(members.clone()));
            let err = BackupService::extract_entries_bounded(&tar, tiny)
                .err()
                .unwrap_or_else(|| {
                    panic!("{label}: {BOMB} bytes must not be decompressed under a 1 KiB budget")
                });
            assert!(
                err.to_string().contains("decompression bomb"),
                "{label} got: {err}"
            );
        }

        // Control: the identical payload in a plain regular-file entry was
        // already refused, which is exactly why the extension-record escape was
        // invisible — the shape the tests covered was the shape that was bound.
        let plain = gzip(&raw_tar_with_entry_name("short", &long_name));
        assert!(
            BackupService::extract_entries_bounded(&plain, tiny).is_err(),
            "control: a plain entry of the same size must also be refused"
        );

        // And through the real entry point, at the DEFAULT limits, which is the
        // shape measured at 12.10 GiB on the first version of this fix.
        let over_floor = vec![b'a'; (MIN_DECOMPRESSED_BYTES + 1) as usize];
        let headline = gzip(&tar_end(
            [
                raw_tar_member("././@LongName", b'L', &over_floor),
                raw_tar_member("short", b'0', b"payload"),
            ]
            .concat(),
        ));
        let err = BackupService::extract_entries(&headline)
            .expect_err("the default limits must bound an extension record too");
        assert!(err.to_string().contains("decompression bomb"), "got: {err}");
    }

    /// A long path still round-trips: the budget bounds extension records, it
    /// does not reject them. `build_backup_tar` emits GNU LongLink for any
    /// artifact key over 100 characters (#758), so refusing the record type
    /// outright would break every backup that holds one.
    #[test]
    fn extract_entries_still_reads_a_long_path_written_as_an_extension_record() {
        let long_key = format!("artifacts/{}", "a/".repeat(70));
        assert!(
            long_key.len() > 100,
            "the test key must exceed the 100-char ustar name field"
        );
        let tar = create_test_tar_gz(&[(long_key.as_str(), b"artifact bytes")]);
        let entries = BackupService::extract_entries(&tar).expect("a long path must still extract");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.to_string_lossy(), long_key);
        assert_eq!(entries[0].1, b"artifact bytes");
    }

    #[test]
    fn extract_entries_accepts_a_plain_relative_path() {
        let tar = gzip(&raw_tar_with_entry_name("artifacts/normal/key", b"payload"));
        let entries = BackupService::extract_entries(&tar).expect("a plain path extracts");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1, b"payload");
    }

    /// A `users` row shaped so `jsonb_populate_record` can insert it: every
    /// NOT NULL column is present. This is the row the issue describes — a
    /// crafted `database/users.json` carrying `is_admin: true`.
    fn crafted_admin_user_row(username: &str) -> serde_json::Value {
        serde_json::json!({
            "id": Uuid::new_v4(),
            "username": username,
            "email": format!("{username}@invalid.test"),
            "password_hash": "$2b$12$placeholder.not.a.real.hash.value.for.tests",
            "auth_provider": "local",
            "is_active": true,
            "is_admin": true,
            "created_at": Utc::now(),
            "updated_at": Utc::now(),
            "must_change_password": false,
            "totp_enabled": false,
            "is_service_account": false,
            "failed_login_attempts": 0,
            "password_changed_at": Utc::now(),
            "privileges_changed_at": Utc::now(),
        })
    }

    fn manifest_bytes_with_checksum(tables: &[&str], checksum: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "version": "1.0",
            "backup_id": Uuid::new_v4(),
            "backup_type": "full",
            "created_at": Utc::now(),
            "database_tables": tables,
            "artifact_count": 0,
            "total_size_bytes": 0,
            "checksum": checksum,
        }))
        .expect("manifest serializes")
    }

    /// Register a crafted archive as a completed backup and return its id.
    async fn seed_archive_as_backup(
        pool: &PgPool,
        service: &BackupService,
        archive: Vec<u8>,
        payload_checksum: Option<&str>,
        record_size: bool,
    ) -> Uuid {
        let storage_path = format!("backups/3373/{}.tar.gz", Uuid::new_v4());
        let len = archive.len() as i64;
        service
            .archive_storage
            .put(&storage_path, Bytes::from(archive))
            .await
            .expect("write archive to storage");
        sqlx::query_scalar(
            "INSERT INTO backups (backup_type, status, storage_path, completed_at, \
             payload_checksum, size_bytes) \
             VALUES ('full', 'completed', $1, now(), $2, $3) RETURNING id",
        )
        .bind(&storage_path)
        .bind(payload_checksum)
        .bind(record_size.then_some(len))
        .fetch_one(pool)
        .await
        .expect("insert completed backup row")
    }

    async fn user_rows_named(pool: &PgPool, username: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1")
            .bind(username)
            .fetch_one(pool)
            .await
            .expect("count users")
    }

    /// The #3373 gap, end to end.
    ///
    /// On the parent commit this exact archive restored cleanly — `Ok`,
    /// `tables_restored = ["users"]`, `errors = []`, and the crafted
    /// `is_admin: true` row landed in `users`. Blanking one JSON field turned
    /// the integrity control off, which means the control did not meet its own
    /// threat model: the archive is the untrusted input, so it cannot also be
    /// the authority on whether it should be checked.
    #[tokio::test]
    async fn restore_refuses_an_archive_whose_manifest_checksum_was_blanked_3373() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("bk-3373-blank-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            dir.clone(),
        ))));
        let service = BackupService::new(pool.clone(), storage);

        let username = format!("ak3373-tamper-{}", Uuid::new_v4());
        let users_json = serde_json::to_vec(&vec![crafted_admin_user_row(&username)])
            .expect("users payload serializes");
        let archive = build_backup_tar(
            &[("users", users_json.as_slice())],
            &[],
            &manifest_bytes_with_checksum(&["users"], ""),
        )
        .expect("build crafted archive");

        // No recorded digest either: the row predates `payload_checksum`, which
        // is the weakest position the fix has to hold in.
        let backup_id = seed_archive_as_backup(&pool, &service, archive, None, false).await;

        let err = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect_err("an archive with no checkable digest must be refused");
        assert!(
            err.to_string().contains("integrity cannot be established"),
            "got: {err}"
        );
        assert_eq!(
            user_rows_named(&pool, &username).await,
            0,
            "the refusal must happen BEFORE any row is ingested"
        );

        // The operator can still restore it deliberately — that is an
        // affirmative decision recorded on the audit event, and it is not
        // something the archive can arrange for itself.
        let result = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: true,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("an explicit waiver still restores");
        assert_eq!(result.integrity_anchor, IntegrityAnchor::Waived);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("integrity was NOT verified")),
            "a waived restore must not report itself clean; got {:?}",
            result.errors
        );
        assert_eq!(user_rows_named(&pool, &username).await, 1);

        let _ = sqlx::query("DELETE FROM users WHERE username = $1")
            .bind(&username)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The digest recorded on the `backups` row is the anchor a tamperer cannot
    /// reach: rewriting the archive so that it is internally consistent — new
    /// payload, new manifest checksum over that payload — passes every check
    /// that lives inside the archive and still fails this one.
    #[tokio::test]
    async fn restore_verifies_against_the_recorded_digest_not_the_archives_own_3373() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("bk-3373-anchor-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            dir.clone(),
        ))));
        let service = BackupService::new(pool.clone(), storage);

        // What the server captured: an empty `users` dump, and the digest it
        // recorded on the row for it.
        let honest: &[u8] = b"[]";
        let (_, recorded) = payload_summary([("users", honest)].into_iter());

        // What is on disk when the restore runs: a rewritten payload with a
        // manifest regenerated over it, so the archive agrees with itself.
        let username = format!("ak3373-anchor-{}", Uuid::new_v4());
        let rogue = serde_json::to_vec(&vec![crafted_admin_user_row(&username)])
            .expect("users payload serializes");
        let (_, self_consistent) = payload_summary([("users", rogue.as_slice())].into_iter());
        let tampered = build_backup_tar(
            &[("users", rogue.as_slice())],
            &[],
            &manifest_bytes_with_checksum(&["users"], &self_consistent),
        )
        .expect("build rewritten archive");

        // `size_bytes` left unrecorded so this test exercises the DIGEST anchor
        // specifically; the archive-length anchor has its own test below.
        let backup_id =
            seed_archive_as_backup(&pool, &service, tampered, Some(&recorded), false).await;

        let err = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect_err("the recorded digest must refuse a rewritten archive");
        assert!(err.to_string().contains("recorded"), "got: {err}");
        assert_eq!(user_rows_named(&pool, &username).await, 0);

        // The waiver does not reach a check that is possible and fails.
        let err = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: true,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect_err("allow_unverified_archive must not waive a recorded-digest mismatch");
        assert!(err.to_string().contains("recorded"), "got: {err}");
        assert_eq!(user_rows_named(&pool, &username).await, 0);

        // Control: the archive the digest was recorded for still restores.
        let honest_archive = build_backup_tar(
            &[("users", honest)],
            &[],
            &manifest_bytes_with_checksum(&["users"], &recorded),
        )
        .expect("build honest archive");
        let honest_id =
            seed_archive_as_backup(&pool, &service, honest_archive, Some(&recorded), true).await;
        let result = service
            .restore(
                honest_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("an untampered archive must still restore");
        assert_eq!(result.integrity_anchor, IntegrityAnchor::Recorded);
        assert!(result.tables_restored.iter().any(|t| t == "users"));

        let _ = sqlx::query("DELETE FROM users WHERE username = $1")
            .bind(&username)
            .execute(&pool)
            .await;
        for id in [backup_id, honest_id] {
            let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The archive's own length is recorded on the row too, so a swapped
    /// archive is refused before a byte of it is decompressed — which is what
    /// makes the bomb defence cheap for the normal case.
    #[tokio::test]
    async fn restore_refuses_an_archive_whose_length_does_not_match_the_record_3373() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("bk-3373-len-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            dir.clone(),
        ))));
        let service = BackupService::new(pool.clone(), storage);

        let honest: &[u8] = b"[]";
        let (_, checksum) = payload_summary([("users", honest)].into_iter());
        let archive = build_backup_tar(
            &[("users", honest)],
            &[],
            &manifest_bytes_with_checksum(&["users"], &checksum),
        )
        .expect("build archive");
        let backup_id =
            seed_archive_as_backup(&pool, &service, archive, Some(&checksum), true).await;

        // Someone swaps the object at rest for a longer one.
        let storage_path: String =
            sqlx::query_scalar("SELECT storage_path FROM backups WHERE id = $1")
                .bind(backup_id)
                .fetch_one(&pool)
                .await
                .expect("read storage path");
        let bomb = vec![0u8; 4 * 1024 * 1024];
        let swapped = create_test_tar_gz(&[("artifacts/bomb", bomb.as_slice())]);
        service
            .archive_storage
            .put(&storage_path, Bytes::from(swapped))
            .await
            .expect("swap the archive");

        let err = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: true,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect_err("a length that disagrees with the record must be refused");
        assert!(
            err.to_string()
                .contains("bytes were read back from storage"),
            "got: {err}"
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real backup must record its payload digest on the row, or the anchor
    /// above never exists in production.
    #[tokio::test]
    async fn a_completed_backup_records_its_payload_checksum_on_the_row_3373() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;

        let (service, storage_dir) = service_with_empty_storage(pool.clone());
        let backup = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");
        assert!(
            backup.payload_checksum.is_none(),
            "nothing is recorded before the archive exists"
        );

        service.execute(backup.id).await.expect("backup completes");

        let row = service.get_by_id(backup.id).await.expect("reload row");
        let recorded = row
            .payload_checksum
            .expect("a completed backup must record its payload digest (#3373)");
        assert_eq!(recorded.len(), 64, "a SHA-256 hex digest; got {recorded:?}");

        // And it must be the digest of what is actually in the archive, not
        // just some digest: restoring resolves against it and succeeds.
        let result = service
            .restore(
                backup.id,
                RestoreOptions {
                    restore_database: false,
                    restore_artifacts: true,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("the archive this backup wrote must verify against its own record");
        assert_eq!(
            result.integrity_anchor,
            IntegrityAnchor::Recorded,
            "the row's digest, not the manifest's, must be the anchor used"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// #3373: `target_repository_id` was accepted, stored on `RestoreOptions`
    /// and read by nothing, so a caller who scoped a restore to one repository
    /// got a full global ingest of the identity tables and a 200.
    #[tokio::test]
    async fn restore_refuses_the_target_repository_id_it_never_honored_3373() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("bk-3373-scope-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp storage dir");
        let storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            dir.clone(),
        ))));
        let service = BackupService::new(pool.clone(), storage);

        let honest: &[u8] = b"[]";
        let (_, checksum) = payload_summary([("users", honest)].into_iter());
        let archive = build_backup_tar(
            &[("users", honest)],
            &[],
            &manifest_bytes_with_checksum(&["users"], &checksum),
        )
        .expect("build archive");
        let backup_id =
            seed_archive_as_backup(&pool, &service, archive, Some(&checksum), true).await;

        let err = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: Some(Uuid::new_v4()),
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect_err("a scope this operation does not honor must not be accepted");
        assert!(
            err.to_string().contains("target_repository_id"),
            "got: {err}"
        );

        // Without it, the same restore runs.
        service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: false,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("omitting the field restores normally");

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #5654 end to end: an image pushed through the real OCI routes, a group
    /// with a member and a permission, a webhook and an admin setting are
    /// backed up, the repository and those rows are deleted (bytes too), and
    /// a restore brings everything back: the image pulls by tag with the same
    /// manifest and blob bytes, and the group, its member, the permission,
    /// the webhook and the setting exist again. The restore reports
    /// `completed`.
    ///
    /// FAILS ON MAIN: the backup carried only the manifest row and bytes, so
    /// after the restore the tag 404s, and the group, webhook and setting are
    /// gone.
    #[tokio::test]
    async fn full_backup_restores_a_deleted_docker_repository_group_and_webhook_5654() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_service::AuthService;
        use crate::services::storage_service::FilesystemBackend;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use base64::Engine;
        use sha2::Digest;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fx.pool.clone();
        let token = AuthService::new(pool.clone(), Arc::new(fx.state.config.clone()))
            .generate_api_token(fx.user_id, "bk-5654", vec!["*".to_string()], None)
            .await
            .expect("api token")
            .0;
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{token}", fx.username))
        );
        let app = || crate::api::handlers::oci_v2::router(None).with_state(fx.state.clone());
        let send = |req: Request<Body>| async move { tdh::send(app(), req).await };
        let digest_of = |b: &[u8]| format!("sha256:{}", hex::encode(sha2::Sha256::digest(b)));

        // Push an image: a config blob, a layer blob and a tagged manifest.
        let config_body = b"{\"architecture\":\"amd64\",\"os\":\"linux\"}".to_vec();
        let layer_body = b"layer-bytes-for-5654".to_vec();
        for body in [&config_body, &layer_body] {
            let (status, resp) = send(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/{}/app/blobs/uploads/?digest={}",
                        fx.repo_key,
                        digest_of(body)
                    ))
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/octet-stream")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "blob push: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        let manifest_body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest_of(&config_body),
                "size": config_body.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest_of(&layer_body),
                "size": layer_body.len(),
            }],
        })
        .to_string();
        let (status, resp) = send(
            Request::builder()
                .method("PUT")
                .uri(format!("/{}/app/manifests/v1", fx.repo_key))
                .header("Authorization", &auth)
                .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
                .body(Body::from(manifest_body.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "manifest push: {}",
            String::from_utf8_lossy(&resp)
        );

        let pull = |path: String| {
            let auth = auth.clone();
            let repo_key = fx.repo_key.clone();
            async move {
                send(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/{repo_key}/app/{path}"))
                        .header("Authorization", auth)
                        .header(
                            "Accept",
                            "application/vnd.oci.image.manifest.v1+json, \
                             application/vnd.docker.distribution.manifest.v2+json",
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
            }
        };
        let pulls = || {
            let paths = vec![
                (
                    "manifests/v1".to_string(),
                    manifest_body.as_bytes().to_vec(),
                ),
                (
                    format!("blobs/{}", digest_of(&config_body)),
                    config_body.clone(),
                ),
                (
                    format!("blobs/{}", digest_of(&layer_body)),
                    layer_body.clone(),
                ),
            ];
            async move {
                let mut out = Vec::new();
                for (path, want) in paths {
                    let (status, body) = pull(path.clone()).await;
                    out.push((path, status, body.to_vec() == want));
                }
                out
            }
        };
        for (path, status, same) in pulls().await {
            assert_eq!(status, StatusCode::OK, "pull {path} before the backup");
            assert!(same, "{path} bytes before the backup");
        }

        // A group with a member and a permission, a webhook, an admin setting.
        let group_name = format!("bk-5654-{}", Uuid::new_v4());
        let group_id: Uuid =
            sqlx::query_scalar("INSERT INTO groups (name) VALUES ($1) RETURNING id")
                .bind(&group_name)
                .fetch_one(&pool)
                .await
                .expect("insert group");
        sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(fx.user_id)
            .bind(group_id)
            .execute(&pool)
            .await
            .expect("insert member");
        let permission_id: Uuid = sqlx::query_scalar(
            "INSERT INTO permissions (principal_type, principal_id, target_type, target_id, actions) \
             VALUES ('group', $1, 'repository', $2, ARRAY['read']) RETURNING id",
        )
        .bind(group_id)
        .bind(fx.repo_id)
        .fetch_one(&pool)
        .await
        .expect("insert permission");
        let webhook_id: Uuid = sqlx::query_scalar(
            "INSERT INTO webhooks (name, url, events, repository_id) \
             VALUES ('bk-5654', 'https://example.invalid/hook', ARRAY['artifact.uploaded'], $1) \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .fetch_one(&pool)
        .await
        .expect("insert webhook");
        let setting_key = format!("bk_5654_{}", Uuid::new_v4().simple());
        sqlx::query("INSERT INTO system_settings (key, value) VALUES ($1, '\"kept\"'::jsonb)")
            .bind(&setting_key)
            .execute(&pool)
            .await
            .expect("insert setting");

        let archive_root = std::env::temp_dir().join(format!("bk-5654-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&archive_root).expect("create archive dir");
        let service = BackupService::new(
            pool.clone(),
            Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
                archive_root.clone(),
            )))),
        )
        .with_storage_registry(fx.state.storage_registry.clone());
        let backup = service
            .create(full_backup_of(fx.repo_id))
            .await
            .expect("create backup job");
        let run = service
            .execute_run(backup.id)
            .await
            .expect("execute backup");
        assert!(run.failure.is_none(), "{:?}", run.failure);
        let manifest = read_manifest_from_backup(&service, &run.backup).await;
        for table in [
            "oci_blobs",
            "oci_tags",
            "oci_manifests",
            // #5793: the per-image links and the scope marker travel too.
            "oci_image_manifests",
            "oci_image_blobs",
            "oci_image_scope_backfill",
            "groups",
            "webhooks",
        ] {
            assert!(
                manifest.database_tables.iter().any(|t| t == table),
                "the archive must carry {table}: {:?}",
                manifest.database_tables
            );
        }
        assert_eq!(
            manifest.contents.oci_repositories,
            vec![fx.repo_key.clone()]
        );
        // Restore this test's rows only (#5934): see keep_only_rows_of_this_test.
        super::test_archives::keep_only_rows_of_this_test(
            &service,
            &run.backup,
            &[
                fx.repo_id.to_string(),
                fx.user_id.to_string(),
                group_id.to_string(),
                permission_id.to_string(),
                webhook_id.to_string(),
                setting_key.clone(),
            ],
        )
        .await;

        // Lose it all: the repository (its rows cascade), its bytes, the group,
        // the permission, the webhook and the setting.
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&pool)
            .await
            .expect("delete repository");
        let _ = std::fs::remove_dir_all(&fx.storage_dir);
        std::fs::create_dir_all(&fx.storage_dir).expect("recreate storage dir");
        sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&pool)
            .await
            .expect("delete group");
        sqlx::query("DELETE FROM permissions WHERE id = $1")
            .bind(permission_id)
            .execute(&pool)
            .await
            .expect("delete permission");
        sqlx::query("DELETE FROM system_settings WHERE key = $1")
            .bind(&setting_key)
            .execute(&pool)
            .await
            .expect("delete setting");
        let gone: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webhooks WHERE id = $1")
            .bind(webhook_id)
            .fetch_one(&pool)
            .await
            .expect("count webhooks");
        assert_eq!(gone, 0, "the webhook goes with its repository");

        let result = service
            .restore(
                backup.id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: true,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("restore runs");
        let after_pulls = pulls().await;
        // #5793: the restored repository is still scoped to its image names,
        // so a name that never held the layer still answers 404.
        let (foreign_layer_status, _) = send(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/{}/nobody/blobs/{}",
                    fx.repo_key,
                    digest_of(&layer_body)
                ))
                .header("Authorization", &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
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
        let groups = count("SELECT COUNT(*) FROM groups WHERE id = $1", group_id).await;
        let members = count(
            "SELECT COUNT(*) FROM user_group_members WHERE group_id = $1",
            group_id,
        )
        .await;
        let permissions = count(
            "SELECT COUNT(*) FROM permissions WHERE id = $1",
            permission_id,
        )
        .await;
        let webhooks = count("SELECT COUNT(*) FROM webhooks WHERE id = $1", webhook_id).await;
        let scope_marker = count(
            "SELECT COUNT(*) FROM oci_image_scope_backfill WHERE repository_id = $1",
            fx.repo_id,
        )
        .await;
        let manifest_links = count(
            "SELECT COUNT(*) FROM oci_image_manifests WHERE repository_id = $1 AND image = 'app'",
            fx.repo_id,
        )
        .await;
        let setting: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM system_settings WHERE key = $1")
                .bind(&setting_key)
                .fetch_optional(&pool)
                .await
                .expect("read setting");

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM permissions WHERE id = $1")
            .bind(permission_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM system_settings WHERE key = $1")
            .bind(&setting_key)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&archive_root);
        fx.teardown().await;

        for (path, status, same) in after_pulls {
            assert_eq!(status, StatusCode::OK, "pull {path} after the restore");
            assert!(same, "{path} bytes after the restore");
        }
        assert_eq!(
            scope_marker, 1,
            "the repository's scope marker is restored (#5793)"
        );
        assert!(
            manifest_links >= 1,
            "the image's manifest link is restored (#5793)"
        );
        assert_eq!(
            foreign_layer_status,
            StatusCode::NOT_FOUND,
            "after the restore the layer still resolves only under the image that holds it"
        );
        assert_eq!(groups, 1, "the group is restored");
        assert_eq!(members, 1, "the group member is restored");
        assert_eq!(permissions, 1, "the group's permission is restored");
        assert_eq!(webhooks, 1, "the webhook is restored");
        assert_eq!(
            setting,
            Some(serde_json::json!("kept")),
            "the setting is restored"
        );
        assert_eq!(
            result.status,
            RestoreStatus::Completed,
            "{:?}",
            result.errors
        );
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        for category in ["oci_images", "groups", "webhooks", "settings", "scan_data"] {
            assert!(
                !result.excluded.iter().any(|c| c == category),
                "{category} is captured now: {:?}",
                result.excluded
            );
        }
    }

    /// #5654: a generic-only full backup that carries every byte it
    /// references still restores as `completed`, so `partial` keeps meaning
    /// something.
    #[tokio::test]
    async fn full_backup_without_oci_content_restores_as_completed_5654() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let storage_key = format!("00/00/{}", "e".repeat(64));
        let content = b"generic-bytes-5654";

        let global_root = std::env::temp_dir().join(format!("bk-5654-ok-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&global_root).expect("create global storage dir");
        let global_storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            global_root.clone(),
        ))));
        let registry = Arc::new(
            StorageRegistry::new(std::collections::HashMap::new(), "filesystem".to_string())
                .with_filesystem_bucket_root(global_root.clone()),
        );
        registry
            .backend_for(&StorageLocation {
                backend: "filesystem".to_string(),
                path: repo_dir.to_string_lossy().into_owned(),
            })
            .expect("resolve repository storage")
            .put(&storage_key, Bytes::from_static(content))
            .await
            .expect("write artifact bytes");
        insert_artifact_with_key(&pool, repo_id, &storage_key, content.len()).await;

        let service = BackupService::new(pool.clone(), global_storage)
            .with_storage_registry(registry.clone());
        let backup = service
            .create(full_backup_of(repo_id))
            .await
            .expect("create backup job");
        service.execute(backup.id).await.expect("execute backup");
        let row = service.get_by_id(backup.id).await.expect("reload");
        let manifest = read_manifest_from_backup(&service, &row).await;
        assert!(manifest.contents.oci_repositories.is_empty());

        let result = service
            .restore(
                backup.id,
                RestoreOptions {
                    restore_database: false,
                    restore_artifacts: true,
                    target_repository_id: None,
                    allow_unverified_archive: false,
                    actor: None,
                    rebind_identities_by_name: false,
                },
            )
            .await
            .expect("restore runs");
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.status, RestoreStatus::Completed);
        assert!(
            result.excluded.iter().any(|c| c == "package_metadata"),
            "the categories no backup carries are still reported: {:?}",
            result.excluded
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        let _ = std::fs::remove_dir_all(&global_root);
    }

    /// Craft a completed full backup carrying one archived artifact row and
    /// its payload, owned by `repo_id` (whose live repository row supplies the
    /// storage location for the restore).
    async fn seed_single_artifact_backup(
        pool: &PgPool,
        service: &BackupService,
        repo_id: Uuid,
        key: &str,
        content: &[u8],
    ) -> Uuid {
        let artifacts = serde_json::json!([{
            "id": Uuid::new_v4(),
            "repository_id": repo_id,
            "path": format!("path/{key}"),
            "name": "6969-race",
            "size_bytes": content.len(),
            "checksum_sha256": "0".repeat(64),
            "content_type": "application/octet-stream",
            "storage_key": key,
            "is_deleted": false,
            "index_pending": false,
            "created_at": Utc::now(),
            "updated_at": Utc::now(),
        }]);
        let artifacts_bytes = serde_json::to_vec(&artifacts).unwrap();
        let tables = [("artifacts", artifacts_bytes.as_slice())];
        let contents = [(key, content)];
        let (_, recorded) = payload_summary(
            tables
                .iter()
                .copied()
                .chain(contents.iter().map(|(n, b)| (*n, *b))),
        );
        let manifest = manifest_bytes_with_checksum(&["artifacts"], &recorded);
        let archive = build_backup_tar(&tables, &contents, &manifest).expect("build archive");
        seed_archive_as_backup(pool, service, archive, Some(&recorded), false).await
    }

    /// #6969 blocker 2: a GC delete lease that outlasts the guard wait must
    /// stop the object pass before any restored row is committed, so a retry
    /// can write the bytes instead of leaving a live row with no object.
    ///
    /// FAILS ON `963ff84`: that version skipped the leased object, recorded a
    /// per-object error, and went on to insert the archived row.
    #[tokio::test]
    async fn restore_refuses_to_commit_a_row_for_a_leased_key_6969() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let archive_dir = std::env::temp_dir().join(format!("bk-6969-lease-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&archive_dir).expect("create archive dir");
        let service = BackupService::new(
            fx.pool.clone(),
            Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
                archive_dir.clone(),
            )))),
        )
        .with_storage_registry(fx.state.storage_registry.clone());
        let key = format!("generic/6969-leased/{}.bin", Uuid::new_v4().simple());
        let content = b"leased-restore-bytes";
        let backup_id =
            seed_single_artifact_backup(&fx.pool, &service, fx.repo_id, &key, content).await;
        let location = StorageLocation {
            backend: "filesystem".into(),
            path: fx.storage_dir.to_string_lossy().into_owned(),
        };
        let scope = crate::services::storage_gc_service::oci_gc_candidate_scope(&location);
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path, leased_at) \
             VALUES ($1, $2, $3, NOW())",
        )
        .bind(&key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .execute(&fx.pool)
        .await
        .expect("seed gc delete lease");

        let options = RestoreOptions {
            restore_database: true,
            restore_artifacts: true,
            ..Default::default()
        };
        let err = service
            .restore(backup_id, options)
            .await
            .expect_err("a fresh GC delete lease outlasting the guard wait stops the restore");
        assert!(err.to_string().contains("garbage collection"), "{err}");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE storage_key = $1")
            .bind(&key)
            .fetch_one(&fx.pool)
            .await
            .unwrap();
        assert_eq!(
            rows, 0,
            "no row is committed while the delete may still land"
        );
        assert!(
            !crate::storage::StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".into()
            )
            .backend_for(&location)
            .expect("backend")
            .exists_at_exact_key(&key)
            .await
            .expect("exists"),
            "no object is written while the delete may still land"
        );

        sqlx::query(
            "UPDATE oci_gc_candidates SET leased_at = NULL \
             WHERE storage_key = $1 AND storage_backend = $2 AND storage_path = $3",
        )
        .bind(&key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .execute(&fx.pool)
        .await
        .expect("release gc delete lease");
        let result = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: true,
                    ..Default::default()
                },
            )
            .await
            .expect("retry once the lease clears");
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.artifacts_restored, 1);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE storage_key = $1")
            .bind(&key)
            .fetch_one(&fx.pool)
            .await
            .unwrap();
        assert_eq!(rows, 1);
        assert_eq!(
            fx.state
                .storage_for_repo(&location)
                .expect("backend")
                .get(&key)
                .await
                .expect("restored bytes"),
            Bytes::from_static(content)
        );

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        let _ = std::fs::remove_dir_all(&archive_dir);
    }

    /// A backend that runs a full storage GC for `repo_id` right after its
    /// first `put_stream`, forcing the #6969 RS2 interleaving: the restore
    /// writes the object, GC reclaims the soft-deleted row and deletes that
    /// object, and only then does the restore's table pass insert the row.
    struct GcAfterFirstPut {
        inner: Arc<crate::storage::filesystem::FilesystemStorage>,
        gc: crate::services::storage_gc_service::StorageGcService,
        repo_id: Uuid,
        fired: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for GcAfterFirstPut {
        /// A restore streams: this would hold a whole object in memory.
        async fn put(&self, key: &str, _content: Bytes) -> Result<()> {
            Err(AppError::Storage(format!("{key} was not streamed")))
        }
        async fn get(&self, key: &str) -> Result<Bytes> {
            crate::storage::StorageBackend::get(self.inner.as_ref(), key).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            crate::storage::StorageBackend::exists(self.inner.as_ref(), key).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            crate::storage::StorageBackend::delete(self.inner.as_ref(), key).await
        }
        async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
            crate::storage::StorageBackend::get_stream(self.inner.as_ref(), key).await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: BoxStream<'static, Result<Bytes>>,
        ) -> Result<crate::storage::PutStreamResult> {
            let result =
                crate::storage::StorageBackend::put_stream(self.inner.as_ref(), key, stream)
                    .await?;
            if !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let gc = self
                    .gc
                    .run_gc_for_repository(self.repo_id, false)
                    .await
                    .expect("GC runs between the restore's object and table passes");
                assert_eq!(gc.storage_keys_deleted, 1, "{gc:?}");
            }
            Ok(result)
        }
    }

    /// #6969 blocker 1: when GC claims and deletes a restored object between
    /// the object pass and the table pass, the post-commit verification
    /// rewrites it from the archive instead of leaving a live row with no bytes.
    ///
    /// FAILS ON MAIN: no verification runs after the table pass, so the object
    /// deleted by GC stays gone while the restored row reports it as live.
    #[tokio::test]
    async fn restore_rewrites_an_object_deleted_by_gc_between_passes_6969() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_service::FilesystemBackend;

        let _gc_guard = crate::services::storage_gc_service::storage_gc_test_guard().await;
        let _blob_gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let backend_name = format!("gc-race-{}", &Uuid::new_v4().simple().to_string()[..12]);
        sqlx::query("UPDATE repositories SET storage_backend = $1 WHERE id = $2")
            .bind(&backend_name)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("probe-backed repository");
        let key = format!("generic/6969-rs2/{}.bin", Uuid::new_v4().simple());
        let content = b"rs2-rewritten-bytes";
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, size_bytes, checksum_sha256, content_type, \
              storage_key, updated_at, is_deleted, deleted_at) \
             VALUES ($1, $2, 'trashed', $3, $4, 'application/octet-stream', $5, NOW(), true, \
                     NOW() - INTERVAL '2 days')",
        )
        .bind(fx.repo_id)
        .bind(format!("path/{key}"))
        .bind(content.len() as i64)
        .bind("0".repeat(64))
        .bind(&key)
        .execute(&fx.pool)
        .await
        .expect("seed trashed artifact row");
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path) \
             VALUES ($1, 'filesystem', $2)",
        )
        .bind(&key)
        .bind(fx.storage_dir.to_string_lossy().into_owned())
        .execute(&fx.pool)
        .await
        .expect("seed gc journal row");

        let inner = Arc::new(crate::storage::filesystem::FilesystemStorage::new(
            fx.storage_dir.clone(),
        ));
        let archive_dir = std::env::temp_dir().join(format!("bk-6969-rs2-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&archive_dir).expect("create archive dir");
        let gc_registry = Arc::new(StorageRegistry::new(
            [(
                backend_name.clone(),
                inner.clone() as Arc<dyn crate::storage::StorageBackend>,
            )]
            .into_iter()
            .collect(),
            "filesystem".into(),
        ));
        let gc = crate::services::storage_gc_service::StorageGcService::new(
            fx.pool.clone(),
            gc_registry.clone(),
        );
        let racing = Arc::new(GcAfterFirstPut {
            inner: inner.clone(),
            gc,
            repo_id: fx.repo_id,
            fired: std::sync::atomic::AtomicBool::new(false),
        });
        let registry = Arc::new(StorageRegistry::new(
            [(
                backend_name,
                racing as Arc<dyn crate::storage::StorageBackend>,
            )]
            .into_iter()
            .collect(),
            "filesystem".into(),
        ));
        let service = BackupService::new(
            fx.pool.clone(),
            Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
                archive_dir.clone(),
            )))),
        )
        .with_storage_registry(registry.clone());
        let backup_id =
            seed_single_artifact_backup(&fx.pool, &service, fx.repo_id, &key, content).await;

        let result = service
            .restore(
                backup_id,
                RestoreOptions {
                    restore_database: true,
                    restore_artifacts: true,
                    ..Default::default()
                },
            )
            .await
            .expect("restore survives GC between its passes");
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.artifacts_restored, 1);
        let bytes = crate::storage::StorageBackend::get(inner.as_ref(), &key)
            .await
            .expect("restored object survived the GC claim");
        assert_eq!(bytes, Bytes::from_static(content));
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE storage_key = $1 AND is_deleted = false",
        )
        .bind(&key)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        assert_eq!(live, 1, "the archived row was restored");

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        let _ = std::fs::remove_dir_all(&archive_dir);
    }
}
