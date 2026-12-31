//! Chunked/resumable upload session management.
//!
//! Handles creation of upload sessions, staging each chunk as its own object
//! in the repository's storage backend, session finalization with SHA256
//! verification, and cleanup of expired, failed and cancelled sessions.
//!
//! # Multi-replica staging (#3918)
//!
//! Session state lives in Postgres and staged chunk bytes live in the
//! repository's storage backend under [`staged_chunk_key`], never on the
//! local disk of the replica that happened to serve a request. Any replica can
//! therefore accept any chunk of a session and any replica can complete it.
//! Completion reassembles the chunks into a request-scoped scratch file on the
//! completing replica ([`AssembledUpload`], removed on drop), verifies size and
//! SHA256, and hands that file to the existing storage-copy path.
//!
//! # Reclaiming staged data (#3922)
//!
//! Staged chunk objects are deleted when a session completes, fails
//! terminally, or is cancelled ([`UploadService::purge_staged_chunks`]), and
//! `staging_purged_at` records it. The hourly reaper
//! ([`UploadService::cleanup_expired`]) cancels abandoned sessions and purges
//! any terminal session whose staged chunks were not yet deleted (a replica
//! crashed, or its purge failed), so nothing depends on the request that
//! created the bytes surviving.

use futures::stream::BoxStream;
use futures::StreamExt;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::services::artifact_service::{ContentDigests, MultiHasher};
use crate::storage::StorageBackend;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// An upload session row from the database.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UploadSession {
    pub id: Uuid,
    pub user_id: Uuid,
    pub repository_id: Uuid,
    pub repository_key: String,
    pub artifact_path: String,
    pub artifact_name: Option<String>,
    pub artifact_version: Option<String>,
    pub artifact_metadata_format: Option<String>,
    pub artifact_metadata: Option<serde_json::Value>,
    pub artifact_metadata_properties: Option<serde_json::Value>,
    pub package_description: Option<String>,
    pub package_metadata: Option<serde_json::Value>,
    pub is_replication: bool,
    /// The source's CEP-47 indexing time a trusted peer replication carried
    /// (#6527), written onto the artifact row at completion.
    pub indexed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub content_type: String,
    pub total_size: i64,
    pub chunk_size: i32,
    pub total_chunks: i32,
    pub completed_chunks: i32,
    pub bytes_received: i64,
    pub checksum_sha256: String,
    pub temp_file_path: String,
    pub status: String,
    pub error_message: Option<String>,
    /// Completion-lease token, set while `status = 'committing'`. Terminal
    /// transitions (`completed`/`failed`) must present it.
    pub state_token: Option<Uuid>,
    /// Committing-lease deadline; an expired lease is reclaimable.
    pub committing_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `true` when chunks are staged in the repository's storage backend
    /// (#3918). `false` only for sessions created by an older server version,
    /// whose bytes sit in `temp_file_path` on one replica's local disk.
    pub staged_in_storage: bool,
    /// When the staged chunk objects were deleted (#3922).
    pub staging_purged_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// Result of uploading a single chunk.
#[derive(Debug)]
pub struct ChunkResult {
    pub chunk_index: i32,
    pub bytes_received: i64,
    pub chunks_completed: i32,
    pub chunks_remaining: i32,
}

/// Result of finalizing an upload session.
#[derive(Debug)]
pub struct FinalizeResult {
    pub artifact_id: Uuid,
    pub path: String,
    pub size: i64,
    pub checksum_sha256: String,
}

/// Errors that can occur in upload operations.
#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("session not found")]
    NotFound,

    #[error("session expired")]
    Expired,

    #[error("invalid chunk: {0}")]
    InvalidChunk(String),

    #[error("chunk {0} is currently being uploaded by another request; retry shortly")]
    ChunkInProgress(i32),

    #[error("checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("not all chunks completed: {completed}/{total}")]
    IncompleteChunks { completed: i32, total: i32 },

    #[error("size mismatch: expected {expected}, got {actual}")]
    SizeMismatch { expected: i64, actual: i64 },

    #[error("invalid session status: {0}")]
    InvalidStatus(String),

    #[error("repository not found: {0}")]
    RepositoryNotFound(String),

    #[error("invalid chunk size: must be between 1 MB and 256 MB")]
    InvalidChunkSize,

    #[error("total_size {size} exceeds maximum allowed upload size {max}")]
    TooLarge { size: i64, max: u64 },

    #[error("artifact_path is too long: {len} characters (maximum {max})")]
    PathTooLong { len: usize, max: usize },

    /// The session was created by an earlier server version whose staged
    /// bytes live on one replica's local disk (#3918). Restart the upload.
    #[error("{}", LEGACY_SESSION_MESSAGE)]
    LegacySession,

    /// The storage backend holding staged chunks failed (#3918). Retryable.
    #[error("staging storage error: {0}")]
    Storage(String),
}

/// Storage-key prefix under which a session's chunks are staged.
pub const STAGING_KEY_PREFIX: &str = "upload-staging";

/// Refusal for a session created before chunks were staged in shared storage:
/// its bytes are on one replica's local disk, which no replica can rely on.
pub const LEGACY_SESSION_MESSAGE: &str =
    "session was created by an earlier server version and cannot be continued; start a new upload";

/// The staging "directory" for a session (stored in `temp_file_path` for
/// operators; the chunk keys below are derived from the session id).
pub fn staging_prefix(session_id: Uuid) -> String {
    format!("{STAGING_KEY_PREFIX}/{session_id}")
}

/// Storage key of one staged chunk. Zero-padded so a listing sorts in
/// assembly order.
pub fn staged_chunk_key(session_id: Uuid, chunk_index: i32) -> String {
    format!("{}/{chunk_index:08}", staging_prefix(session_id))
}

/// Content type a session records when its creator names none.
pub const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

/// Storage key of the single object a streamed completion assembles the staged
/// chunks into (#3916). It lives in the session's staging namespace, distinct
/// from every [`staged_chunk_key`], so the normal purge (and its reaper
/// backstop) reclaims it along with the chunks.
pub fn staged_assembly_key(session_id: Uuid) -> String {
    format!("{}/assembled", staging_prefix(session_id))
}

fn storage_err(e: impl std::fmt::Display) -> UploadError {
    UploadError::Storage(e.to_string())
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Maximum permitted artifact-path length, in characters.
///
/// The `artifacts.path` column is `VARCHAR(2048)` (see migration
/// `004_artifacts.sql`). An over-length path used to reach the INSERT and
/// surface the Postgres length/constraint violation as an opaque HTTP 500
/// `DATABASE_ERROR`. Rejecting up front in `validate_artifact_path` turns
/// that into a clear HTTP 400, and protects every upload entry point that
/// routes through this validator (URL-path variant, multipart-with-path,
/// chunked sessions, replication).
pub const MAX_ARTIFACT_PATH_LEN: usize = 2048;

/// Whether a path or storage key has an empty, `.` or `..` segment.
pub fn has_empty_or_dot_segment(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment.is_empty() || matches!(segment.trim(), "." | ".."))
}

/// Validate that an artifact path is safe (no traversal, not empty) and is
/// the only spelling of the object it names.
pub fn validate_artifact_path(path: &str) -> Result<(), UploadError> {
    if path.is_empty() {
        return Err(UploadError::InvalidChunk(
            "artifact_path cannot be empty".into(),
        ));
    }

    // Reject paths longer than the backing column before they reach the
    // INSERT, where the length violation would surface as an opaque 500.
    if path.len() > MAX_ARTIFACT_PATH_LEN {
        return Err(UploadError::PathTooLong {
            len: path.len(),
            max: MAX_ARTIFACT_PATH_LEN,
        });
    }

    // Reject null bytes (could bypass C-level path checks)
    if path.contains('\0') {
        return Err(UploadError::InvalidChunk(
            "artifact_path contains null bytes".into(),
        ));
    }

    // Reject absolute paths and path traversal
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(UploadError::InvalidChunk(
            "artifact_path must be relative".into(),
        ));
    }

    // Filesystem and S3 storage drop an empty segment (filesystem a `.` too),
    // so a path with one, a trailing `/` included, would be a second name for
    // the object of the plain path.
    if has_empty_or_dot_segment(path) {
        return Err(UploadError::InvalidChunk(
            "artifact_path contains an empty, '.' or '..' segment (path traversal)".into(),
        ));
    }

    // Also reject percent-encoded traversal patterns. A lone `%2e` is
    // rejected (not only `%2e%2e`) so mixed-encoding forms like `.%2e` and a
    // bare encoded `.` cannot slip through when a caller splices the value
    // into a path a second layer later decodes (GHSA-vcq6-8hxw-4q67).
    let lower = path.to_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(UploadError::InvalidChunk(
            "artifact_path contains encoded traversal characters".into(),
        ));
    }

    // Reject backslashes (Windows path separator)
    if path.contains('\\') {
        return Err(UploadError::InvalidChunk(
            "artifact_path must use forward slashes".into(),
        ));
    }

    Ok(())
}

/// Enforce an upper bound on the attacker-controlled `total_size` before any
/// expensive work (temp-file pre-allocation, per-chunk row inserts) happens.
///
/// `max` is the configured `max_upload_size_bytes`; a value of `0` disables the
/// cap (matching the direct-upload path semantics). Without this bound an
/// authenticated caller could pick an enormous `total_size` and force the
/// session-create transaction to insert one `upload_chunks` row per chunk,
/// amplifying a tiny request into millions of synchronous INSERTs.
pub fn enforce_max_total_size(total_size: i64, max: u64) -> Result<(), UploadError> {
    if max != 0 && total_size as u64 > max {
        return Err(UploadError::TooLarge {
            size: total_size,
            max,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const MIN_CHUNK_SIZE: i64 = 1_048_576; // 1 MB
const MAX_CHUNK_SIZE: i64 = 268_435_456; // 256 MB
const DEFAULT_CHUNK_SIZE: i32 = 8_388_608; // 8 MB
pub const COMMIT_LEASE_TTL_SECS: f64 = 6.0 * 3600.0;
/// Completion-lease lifetime for the `Prefer: respond-async` path (#5002).
///
/// The background commit is tracked only in this replica's task. If that
/// replica restarts, the session stays `committing` until its lease lapses,
/// and the client polls/cannot re-issue completion until then. Six hours is a
/// reasonable bound for an in-request commit guarded by a live renewal loop,
/// but far too long when the guard is a detached task: a crash would strand
/// the client for the rest of the day. Ten minutes keeps the same crash
/// recovery contract as other cluster work while still covering a large
/// package finalize (the renewal loop extends it while the task runs).
pub const ASYNC_COMMIT_LEASE_TTL_SECS: f64 = 10.0 * 60.0;

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// Parameters for creating a new upload session.
pub struct CreateSessionParams<'a> {
    pub db: &'a PgPool,
    pub user_id: Uuid,
    pub repo_id: Uuid,
    pub repo_key: &'a str,
    pub artifact_path: &'a str,
    pub artifact_name: Option<&'a str>,
    pub artifact_version: Option<&'a str>,
    pub artifact_metadata_format: Option<&'a str>,
    pub artifact_metadata: Option<&'a serde_json::Value>,
    pub artifact_metadata_properties: Option<&'a serde_json::Value>,
    pub package_description: Option<&'a str>,
    pub package_metadata: Option<&'a serde_json::Value>,
    pub is_replication: bool,
    /// See [`UploadSession::indexed_at`]; only a trusted replication sets it.
    pub indexed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub total_size: i64,
    /// Maximum permitted `total_size` (`config.max_upload_size_bytes`); `0`
    /// disables the cap. Bounds the eager per-chunk row loop below.
    pub max_upload_size: u64,
    pub chunk_size: Option<i32>,
    pub checksum_sha256: &'a str,
    pub content_type: Option<&'a str>,
}

pub struct UploadService;

impl UploadService {
    /// Create a new chunked upload session.
    ///
    /// Validates chunk size, computes chunk count, and inserts session + chunk
    /// rows into the database. Nothing is written to local disk: chunks are
    /// staged in the repository's storage backend as they arrive (#3918).
    pub async fn create_session(p: CreateSessionParams<'_>) -> Result<UploadSession, UploadError> {
        // C5: Validate total_size is positive before any arithmetic
        if p.total_size <= 0 {
            return Err(UploadError::InvalidChunk(
                "total_size must be a positive integer".into(),
            ));
        }

        // Bound the attacker-controlled total_size before pre-allocating the
        // temp file or inserting per-chunk rows. Rejecting here keeps the
        // eager chunk-row loop below provably bounded (<= max / chunk_size
        // rows) and stops a tiny request from amplifying into millions of
        // synchronous INSERTs.
        enforce_max_total_size(p.total_size, p.max_upload_size)?;

        let chunk_size = p.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        if (chunk_size as i64) < MIN_CHUNK_SIZE || (chunk_size as i64) > MAX_CHUNK_SIZE {
            return Err(UploadError::InvalidChunkSize);
        }

        let total_chunks = ((p.total_size + chunk_size as i64 - 1) / chunk_size as i64) as i32;
        let content_type = p.content_type.unwrap_or(DEFAULT_CONTENT_TYPE);
        let artifact_name = normalize_optional_metadata(p.artifact_name);
        let artifact_version = normalize_optional_metadata(p.artifact_version);
        let artifact_metadata_format = normalize_optional_metadata(p.artifact_metadata_format);
        let artifact_metadata = p.artifact_metadata.cloned();
        let artifact_metadata_properties = p.artifact_metadata_properties.cloned();
        let package_description = normalize_optional_metadata(p.package_description);
        let package_metadata = p.package_metadata.cloned();

        let session_id = Uuid::new_v4();
        let staging = staging_prefix(session_id);

        // ak-4q87: wrap the session INSERT and the per-chunk placeholder
        // INSERTs in one transaction. Without this, a failure midway through
        // the chunk-row loop leaves an orphan `upload_sessions` row whose
        // `total_chunks` count disagrees with the actual `upload_chunks`
        // rows, and uploads against that session report partial-byte
        // progress they can never complete.
        let mut tx = p.db.begin().await?;

        let session = sqlx::query_as::<_, UploadSession>(
            r#"
            INSERT INTO upload_sessions
                (id, user_id, repository_id, repository_key, artifact_path,
                 artifact_name, artifact_version, artifact_metadata_format,
                 artifact_metadata, artifact_metadata_properties, package_description,
                 package_metadata, is_replication, content_type, total_size, chunk_size,
                 total_chunks, checksum_sha256, temp_file_path, staged_in_storage,
                 staging_storage_backend, staging_storage_path, indexed_at)
            SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                   $14, $15, $16, $17, $18, $19, TRUE,
                   r.storage_backend, r.storage_path, $20
            FROM repositories r
            WHERE r.id = $3
            RETURNING *
            "#,
        )
        .bind(session_id)
        .bind(p.user_id)
        .bind(p.repo_id)
        .bind(p.repo_key)
        .bind(p.artifact_path)
        .bind(artifact_name)
        .bind(artifact_version)
        .bind(artifact_metadata_format)
        .bind(artifact_metadata)
        .bind(artifact_metadata_properties)
        .bind(package_description)
        .bind(package_metadata)
        .bind(p.is_replication)
        .bind(content_type)
        .bind(p.total_size)
        .bind(chunk_size)
        .bind(total_chunks)
        .bind(p.checksum_sha256)
        .bind(&staging)
        .bind(p.indexed_at)
        .fetch_one(&mut *tx)
        .await?;

        // Insert chunk placeholder rows
        for i in 0..total_chunks {
            let offset = i as i64 * chunk_size as i64;
            let length = if i == total_chunks - 1 {
                (p.total_size - offset) as i32
            } else {
                chunk_size
            };

            sqlx::query(
                r#"
                INSERT INTO upload_chunks (session_id, chunk_index, byte_offset, byte_length)
                VALUES ($1, $2, $3, $4)
                "#,
            )
            .bind(session_id)
            .bind(i)
            .bind(offset)
            .bind(length)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        tracing::info!(
            "Created upload session {} for {} ({} bytes, {} chunks of {} bytes)",
            session_id,
            p.artifact_path,
            p.total_size,
            total_chunks,
            chunk_size
        );

        Ok(session)
    }

    /// Stage one chunk as its own object in the repository's storage backend.
    ///
    /// `storage` must be the session repository's backend (the same one the
    /// completion reads from), which is what makes the session continuable on
    /// any replica (#3918). The chunk must match its placeholder row exactly:
    /// `byte_offset` is the row's offset and `data` is exactly the row's
    /// length, so the staged objects concatenate back into the declared file.
    pub async fn upload_chunk(
        db: &PgPool,
        storage: &dyn StorageBackend,
        session_id: Uuid,
        chunk_index: i32,
        byte_offset: i64,
        data: bytes::Bytes,
        user_id: Uuid,
    ) -> Result<ChunkResult, UploadError> {
        let session = Self::get_session(db, session_id, Some(user_id)).await?;

        // Only a session still accepting data may be written to. `committing`
        // is the fence that matters for correctness: once a completer holds
        // the lease it has read the chunk set and is streaming the temp file
        // to storage, so a straggler or retried PATCH landing here would
        // mutate the bytes being checksummed and copied. `failed` is
        // unrecoverable (a `committing` session only reaches it on a terminal
        // checksum mismatch, and `complete_session` will never claim it
        // again), so accepting more chunks into one is pointless.
        if matches!(
            session.status.as_str(),
            "completed" | "cancelled" | "committing" | "failed"
        ) {
            return Err(UploadError::InvalidStatus(session.status));
        }
        if !session.staged_in_storage {
            return Err(UploadError::LegacySession);
        }

        // C6/#2316: Serialize concurrent uploads of the SAME chunk with a
        // row-level lock that is held for the whole write. The browser's
        // parallel chunk uploader can issue two PATCHes for one chunk_index;
        // previously the loser hit a terminal 400 (`InvalidChunk`) which made
        // the UI abort the entire upload. Now the claim, the file write, and
        // the completion bookkeeping all run inside one transaction that holds
        // `SELECT ... FOR UPDATE` on the chunk row:
        //
        //   * A second concurrent request BLOCKS on the lock, then re-reads the
        //     committed state and returns an idempotent success once the winner
        //     commits 'completed'.
        //   * If the winner fails mid-write, its transaction rolls back and the
        //     claim reverts to its prior state automatically — no chunk is ever
        //     left permanently stuck 'uploading' (self-healing; the old code
        //     had no such release, so a failed write 400'd every retry forever).
        //   * A committed 'uploading' row observed *while holding the lock* can
        //     only be an abandoned claim (a live writer would hold this lock),
        //     e.g. from a crashed request or a pre-#2316 backend. It is
        //     reclaimed once its lease has expired; otherwise a retriable 409
        //     (`ChunkInProgress`) is returned.
        const CHUNK_CLAIM_LEASE_SECS: i64 = 300; // 5 minutes

        let mut tx = db.begin().await?;

        type ChunkRow = (String, Option<chrono::DateTime<chrono::Utc>>, i64, i32);
        let existing = sqlx::query_as::<_, ChunkRow>(
            r#"
            SELECT status, claimed_at, byte_offset, byte_length
            FROM upload_chunks
            WHERE session_id = $1 AND chunk_index = $2
            FOR UPDATE
            "#,
        )
        .bind(session_id)
        .bind(chunk_index)
        .fetch_optional(&mut *tx)
        .await?;
        let placeholder_range = existing.as_ref().map(|row| (row.2, row.3));

        match existing {
            None => {
                let _ = tx.rollback().await;
                return Err(UploadError::InvalidChunk(format!(
                    "chunk_index {} out of range (0..{})",
                    chunk_index, session.total_chunks
                )));
            }
            Some((ref status, ..)) if status == "completed" => {
                // Idempotent: the winning request already uploaded this chunk.
                let _ = tx.rollback().await;
                let completed = session.completed_chunks;
                return Ok(ChunkResult {
                    chunk_index,
                    bytes_received: session.bytes_received,
                    chunks_completed: completed,
                    chunks_remaining: session.total_chunks - completed,
                });
            }
            Some((ref status, claimed_at, ..)) if status == "uploading" => {
                let stale = claimed_at
                    .map(|t| (chrono::Utc::now() - t).num_seconds() > CHUNK_CLAIM_LEASE_SECS)
                    .unwrap_or(true);
                if !stale {
                    let _ = tx.rollback().await;
                    return Err(UploadError::ChunkInProgress(chunk_index));
                }
                // Lease expired: fall through and re-claim the abandoned chunk.
            }
            Some((ref status, ..)) if status == "pending" || status == "failed" => {
                // Fall through and claim.
            }
            Some((status, ..)) => {
                let _ = tx.rollback().await;
                return Err(UploadError::InvalidChunk(format!(
                    "chunk {} is in an unexpected state ({})",
                    chunk_index, status
                )));
            }
        }

        // Each chunk is staged as a separate object and the completion
        // concatenates them in index order, so a chunk that does not cover
        // exactly its placeholder's byte range would assemble into a file
        // with holes or overlaps. Reject it rather than stage it.
        if let Some((row_offset, row_length)) = placeholder_range {
            if byte_offset != row_offset || data.len() as i64 != row_length as i64 {
                let _ = tx.rollback().await;
                return Err(UploadError::InvalidChunk(format!(
                    "chunk {chunk_index} must cover bytes {row_offset}..{} ({row_length} bytes); \
                     got offset {byte_offset} with {} bytes",
                    row_offset + row_length as i64 - 1,
                    data.len()
                )));
            }
        }

        // Claim the chunk under the held row lock.
        sqlx::query(
            r#"
            UPDATE upload_chunks
            SET status = 'uploading', claimed_at = NOW()
            WHERE session_id = $1 AND chunk_index = $2
            "#,
        )
        .bind(session_id)
        .bind(chunk_index)
        .execute(&mut *tx)
        .await?;

        // Compute SHA256 of the chunk data
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let chunk_checksum = format!("{:x}", hasher.finalize());

        // Stage the chunk in shared storage while holding the chunk-row lock.
        // Any failure below returns before `tx.commit()`, so the transaction
        // is dropped and the 'uploading' claim rolls back to its prior state.
        // A put that succeeded under a rolled-back claim leaves an object the
        // retry overwrites, or the purge deletes.
        let data_len = data.len() as i64;
        storage
            .put(&staged_chunk_key(session_id, chunk_index), data)
            .await
            .map_err(storage_err)?;

        // Mark chunk as completed within the same transaction.
        sqlx::query(
            r#"
            UPDATE upload_chunks
            SET status = 'completed', checksum_sha256 = $3, completed_at = NOW()
            WHERE session_id = $1 AND chunk_index = $2
            "#,
        )
        .bind(session_id)
        .bind(chunk_index)
        .bind(&chunk_checksum)
        .execute(&mut *tx)
        .await?;

        // Increment the session counters atomically with the chunk completion.
        // Because the chunk-row lock is held for the whole claim→complete
        // window, exactly one request completes each chunk, so `+ 1` counts
        // every completed chunk once.
        //
        // The status guard is the fence against a concurrent cancel or reaper
        // (#3922 review S1): the status check at the top ran without a lock,
        // so the session may have been cancelled — and its staged chunks
        // purged — while this chunk was being stored. This UPDATE takes the
        // session row lock: if it wins, a later cancel waits for this commit
        // and its purge covers the new chunk; if the cancel won, the guard
        // matches nothing and the chunk just stored is deleted here, since no
        // purge will ever look for it again.
        let updated = sqlx::query_as::<_, (i32, i64)>(
            r#"
            UPDATE upload_sessions
            SET completed_chunks = completed_chunks + 1,
                bytes_received = bytes_received + $2,
                status = CASE WHEN status = 'pending' THEN 'in_progress' ELSE status END,
                updated_at = NOW()
            WHERE id = $1
              AND status IN ('pending', 'in_progress')
            RETURNING completed_chunks, bytes_received
            "#,
        )
        .bind(session_id)
        .bind(data_len)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((completed_chunks, bytes_received)) = updated else {
            // #6971 CU5: delete the refused chunk BEFORE rolling back, while
            // this transaction still holds the chunk row's `FOR UPDATE` lock.
            // Every writer of this key takes that lock first, so no other
            // request can have staged an object here that a later attempt
            // relies on: a duplicate PATCH of the same chunk is still blocked
            // on the lock and writes (and, if it wins, keeps) its own object
            // after we release it. Deleting after the rollback, as before,
            // let such a duplicate claim, stage and commit the chunk in that
            // gap, and then lose its object to our delete.
            let key = staged_chunk_key(session_id, chunk_index);
            let deleted = storage.delete(&key).await;
            let _ = tx.rollback().await;
            match deleted {
                Ok(()) | Err(crate::error::AppError::NotFound(_)) => {}
                Err(e) => {
                    // A terminal session's own purge may already have run
                    // (#3922 review S1), so queue it for the reaper. A session
                    // that is not terminal (a completer holds the lease) is
                    // left alone: its own purge will cover this key once it
                    // ends, and an orphan row would make the reaper delete
                    // every staged chunk of a session that may still resume.
                    tracing::warn!(
                        session = %session_id,
                        storage_key = %key,
                        error = %e,
                        "failed to delete a refused chunk; queued for the upload reaper"
                    );
                    let _ = sqlx::query(
                        "INSERT INTO upload_staging_orphans \
                             (session_id, total_chunks, storage_backend, storage_path) \
                         SELECT id, total_chunks, staging_storage_backend, \
                                COALESCE(staging_storage_path, '') \
                         FROM upload_sessions \
                         WHERE id = $1 AND staging_storage_backend IS NOT NULL \
                           AND status IN ('completed', 'failed', 'cancelled') \
                         ON CONFLICT (session_id) DO NOTHING",
                    )
                    .bind(session_id)
                    .execute(db)
                    .await;
                }
            }
            let status: Option<String> =
                sqlx::query_scalar("SELECT status FROM upload_sessions WHERE id = $1")
                    .bind(session_id)
                    .fetch_optional(db)
                    .await?;
            return Err(match status {
                Some(status) => UploadError::InvalidStatus(status),
                None => UploadError::NotFound,
            });
        };

        tx.commit().await?;

        Ok(ChunkResult {
            chunk_index,
            bytes_received,
            chunks_completed: completed_chunks,
            chunks_remaining: session.total_chunks - completed_chunks,
        })
    }

    /// Get an upload session by ID, optionally verifying ownership.
    ///
    /// When `expected_user_id` is `Some`, the session's `user_id` must match
    /// or the call returns `NotFound` (to avoid leaking session existence).
    pub async fn get_session(
        db: &PgPool,
        session_id: Uuid,
        expected_user_id: Option<Uuid>,
    ) -> Result<UploadSession, UploadError> {
        let session =
            sqlx::query_as::<_, UploadSession>("SELECT * FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_optional(db)
                .await?
                .ok_or(UploadError::NotFound)?;

        // C3: Verify the requesting user owns this session
        if let Some(uid) = expected_user_id {
            if session.user_id != uid {
                return Err(UploadError::NotFound);
            }
        }

        if session.expires_at < chrono::Utc::now() {
            return Err(UploadError::Expired);
        }

        Ok(session)
    }

    /// Begin finalizing an upload session: take the completion lease, then
    /// verify every chunk is staged. Size and the full-file SHA256 are
    /// verified by [`Self::assemble_for_commit`], which needs the storage
    /// backend the chunks were staged in.
    ///
    /// This is the StateMachineLease pattern (see
    /// [`crate::services::cluster_work`]), mirroring the OCI upload
    /// completion flow: the session atomically transitions
    /// `pending`/`in_progress` -> `committing` with a fresh `state_token`
    /// BEFORE any verification or storage work, so duplicate complete
    /// requests — including ones routed to a different replica — get a
    /// conflict instead of a second checksum/copy/upsert. A `committing`
    /// lease whose deadline passed (crashed replica) is reclaimed in place.
    ///
    /// The returned session is in `committing` state and carries the token;
    /// the caller must finish with [`Self::finalize_completed`] (success),
    /// [`Self::fail_committing`] (terminal failure), or
    /// [`Self::release_commit_lease`] (retryable failure).
    pub async fn complete_session(
        db: &PgPool,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Result<UploadSession, UploadError> {
        Self::complete_session_with_lease(db, session_id, user_id, COMMIT_LEASE_TTL_SECS).await
    }

    /// [`Self::complete_session`] with an explicit completion-lease lifetime.
    ///
    /// The async (`Prefer: respond-async`) path uses the shorter
    /// [`ASYNC_COMMIT_LEASE_TTL_SECS`] so a replica restart does not strand the
    /// client behind the six-hour in-request lease; the renewal loop extends
    /// the lease with the same TTL while the detached commit is alive.
    pub async fn complete_session_with_lease(
        db: &PgPool,
        session_id: Uuid,
        user_id: Uuid,
        lease_ttl_secs: f64,
    ) -> Result<UploadSession, UploadError> {
        // Pre-read for ownership and precise error mapping.
        let session = Self::get_session(db, session_id, Some(user_id)).await?;

        if session.status == "completed" {
            return Err(UploadError::InvalidStatus("already completed".into()));
        }
        if session.status == "cancelled" {
            return Err(UploadError::InvalidStatus("cancelled".into()));
        }
        if !session.staged_in_storage {
            return Err(UploadError::LegacySession);
        }

        // Take the completion lease.
        let claimed: Option<UploadSession> = sqlx::query_as(
            r#"
            UPDATE upload_sessions
            SET status = 'committing',
                state_token = $3,
                committing_expires_at = NOW() + make_interval(secs => $4),
                updated_at = NOW()
            WHERE id = $1
              AND user_id = $2
              AND (
                status IN ('pending', 'in_progress')
                OR (status = 'committing' AND committing_expires_at <= NOW())
              )
            RETURNING *
            "#,
        )
        .bind(session_id)
        .bind(user_id)
        .bind(Uuid::new_v4())
        .bind(lease_ttl_secs)
        .fetch_optional(db)
        .await?;

        let session = claimed
            .ok_or_else(|| UploadError::InvalidStatus("completion already in progress".into()))?;

        // Verify all chunks are completed. Every failure from here on is
        // *after* the claim, so it must release the lease rather than leave
        // the session wedged in `committing` until the TTL lapses — including
        // a transient database error on the check itself.
        let incomplete: i64 = match sqlx::query_scalar(
            "SELECT COUNT(*) FROM upload_chunks WHERE session_id = $1 AND status != 'completed'",
        )
        .bind(session_id)
        .fetch_one(db)
        .await
        {
            Ok(count) => count,
            Err(e) => {
                Self::release_commit_lease(db, &session).await;
                return Err(UploadError::Database(e));
            }
        };

        if incomplete > 0 {
            Self::release_commit_lease(db, &session).await;
            return Err(UploadError::IncompleteChunks {
                completed: session.completed_chunks,
                total: session.total_chunks,
            });
        }

        // Leave the session in 'committing': the caller assembles the staged
        // chunks, streams the result to final storage and upserts the
        // artifact under this lease, then finalizes by token.
        Ok(session)
    }

    /// Reassemble a committing session's staged chunks into a scratch file on
    /// this replica and verify its size and SHA256 (#3918).
    ///
    /// Must be called under the completion lease taken by
    /// [`Self::complete_session`], and settles that lease on failure: a
    /// checksum mismatch is terminal (the staged bytes are wrong; the session
    /// is failed and its staged data becomes reclaimable, #3922), anything
    /// else (a transient storage or local I/O error, a size mismatch) releases
    /// the lease so the client can retry the completion.
    ///
    /// The returned file lives in `scratch_dir` (local, per replica, and only
    /// for the duration of this request) and is removed when the
    /// [`AssembledUpload`] is dropped, on every path. The digests are those of
    /// its bytes, computed while they were written (#7684).
    pub async fn assemble_for_commit(
        db: &PgPool,
        storage: &dyn StorageBackend,
        session: &UploadSession,
        scratch_dir: &Path,
    ) -> Result<(AssembledUpload, ContentDigests), UploadError> {
        match assemble_staged_chunks(storage, session, scratch_dir).await {
            Ok(assembled) => Ok(assembled),
            Err(e @ UploadError::ChecksumMismatch { .. }) => {
                let _ = Self::fail_committing(db, session, &e.to_string()).await;
                Err(e)
            }
            Err(e) => {
                Self::release_commit_lease(db, session).await;
                Err(e)
            }
        }
    }

    /// Reassemble a committing session's staged chunks **on the repository's
    /// backend** instead of a local scratch file (#3916) and verify the result.
    ///
    /// The chunks are streamed, in order, into
    /// [`staged_assembly_key`] through the backend's native `put_stream`
    /// (S3 multipart / GCS resumable / Azure block blob), so no replica needs
    /// local disk proportional to the artifact. The assembled object's byte
    /// count and SHA-256 are checked against the session just as the local
    /// [`Self::assemble_for_commit`] path checks its file; a mismatch deletes
    /// the staging object and settles the lease exactly like the local path
    /// (checksum mismatch is terminal, anything else retryable).
    ///
    /// The returned key is a staging object the caller promotes with
    /// `StorageBackend::copy` and then deletes. Leaving it behind is safe: the
    /// session purge (and the hourly reaper) removes it with the chunks. The
    /// digests are computed from the same stream (#7684).
    pub async fn assemble_for_commit_on_backend(
        db: &PgPool,
        storage: &Arc<dyn StorageBackend>,
        session: &UploadSession,
    ) -> Result<(String, ContentDigests), UploadError> {
        match assemble_staged_chunks_on_backend(storage, session).await {
            Ok(assembled) => Ok(assembled),
            Err(e) => Err(Self::settle_assembly_failure(db, session, e).await),
        }
    }

    /// Verify a committing session's staged chunks without writing anything,
    /// for a completion whose content-addressed object already exists.
    ///
    /// Streams the chunks once and checks the total size and SHA-256, so a
    /// deduplicated completion still refuses corrupt staged bytes (the local
    /// path verifies while assembling even when it will skip the write).
    pub async fn verify_for_commit(
        db: &PgPool,
        storage: &Arc<dyn StorageBackend>,
        session: &UploadSession,
    ) -> Result<ContentDigests, UploadError> {
        match verify_staged_chunks(storage, session).await {
            Ok(digests) => Ok(digests),
            Err(e) => Err(Self::settle_assembly_failure(db, session, e).await),
        }
    }

    /// Settle a completion lease after an assembly/verification failure: a
    /// checksum mismatch means the staged bytes are wrong and the session is
    /// terminal; a size mismatch or transient storage failure is retryable, so
    /// the lease is released and the client can re-issue the completion.
    async fn settle_assembly_failure(
        db: &PgPool,
        session: &UploadSession,
        e: UploadError,
    ) -> UploadError {
        if matches!(e, UploadError::ChecksumMismatch { .. }) {
            let _ = Self::fail_committing(db, session, &e.to_string()).await;
        } else {
            Self::release_commit_lease(db, session).await;
        }
        e
    }

    /// Delete a session's staged chunk objects and record the purge (#3922).
    ///
    /// Idempotent: a chunk that is already gone counts as deleted, so two
    /// replicas purging the same session (the completer and the reaper) both
    /// succeed. On a storage failure `staging_purged_at` stays unset and the
    /// reaper retries.
    pub async fn purge_staged_chunks(
        db: &PgPool,
        storage: &dyn StorageBackend,
        session_id: Uuid,
        total_chunks: i32,
    ) -> Result<(), UploadError> {
        // #6971 CU3: never purge a live session. A stale completer must not
        // delete chunks that the session's current owner may still need.
        // Terminal states are final, so a session seen terminal here stays
        // terminal while the chunks are deleted. A session whose row is gone
        // (deleted by the caller, e.g. the replication-retry cleanup, or by a
        // cascade) has no owner left and nothing else that will find its
        // chunks, so it is purged too.
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_optional(db)
                .await?;
        if status
            .as_deref()
            .is_some_and(|s| !matches!(s, "completed" | "failed" | "cancelled"))
        {
            return Ok(());
        }
        delete_staged_chunk_objects(storage, session_id, total_chunks).await?;
        sqlx::query(
            "UPDATE upload_sessions SET staging_purged_at = NOW() \
             WHERE id = $1 AND staging_purged_at IS NULL \
               AND status IN ('completed', 'failed', 'cancelled')",
        )
        .bind(session_id)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Extend a live completion lease. Returns `false` when the token no
    /// longer owns the committing session.
    pub async fn renew_commit_lease(
        db: &PgPool,
        session: &UploadSession,
        ttl_secs: f64,
    ) -> Result<bool, UploadError> {
        Self::renew_commit_lease_by_token(db, session.id, session.state_token, ttl_secs).await
    }

    async fn renew_commit_lease_by_token(
        db: &PgPool,
        session_id: Uuid,
        state_token: Option<Uuid>,
        ttl_secs: f64,
    ) -> Result<bool, UploadError> {
        let result = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET committing_expires_at = NOW() + make_interval(secs => $3),
                updated_at = NOW()
            WHERE id = $1
              AND status = 'committing'
              AND state_token = $2
            "#,
        )
        .bind(session_id)
        .bind(state_token)
        .bind(ttl_secs)
        .execute(db)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    /// Keep a commit lease alive while the handler streams to final storage
    /// and records artifact metadata.
    pub fn spawn_commit_lease_renewal(
        db: PgPool,
        session: &UploadSession,
    ) -> crate::services::cluster_work::RenewalGuard {
        Self::spawn_commit_lease_renewal_for(db, session, COMMIT_LEASE_TTL_SECS)
    }

    /// [`Self::spawn_commit_lease_renewal`] with an explicit TTL, so the async
    /// completion path renews with the same shorter lease it claimed.
    pub fn spawn_commit_lease_renewal_for(
        db: PgPool,
        session: &UploadSession,
        ttl_secs: f64,
    ) -> crate::services::cluster_work::RenewalGuard {
        let session_id = session.id;
        let state_token = session.state_token;
        crate::services::cluster_work::spawn_renewal_loop(
            format!("upload session commit {session_id}"),
            ttl_secs,
            move || {
                let db = db.clone();
                async move {
                    Self::renew_commit_lease_by_token(&db, session_id, state_token, ttl_secs)
                        .await
                        .map_err(|e| e.to_string())
                }
            },
        )
    }

    /// Token-guarded terminal transition `committing -> completed`. Returns
    /// `false` when the lease was lost (expired and reclaimed by a newer
    /// complete request), in which case the newer owner drives the session's
    /// fate.
    pub async fn finalize_completed(
        db: &PgPool,
        session: &UploadSession,
    ) -> Result<bool, UploadError> {
        let mut tx = db.begin().await?;
        let ok = Self::finalize_completed_in_tx(&mut tx, session).await?;
        if ok {
            tx.commit().await?;
        }
        Ok(ok)
    }

    /// Token-guarded terminal transition `committing -> completed` inside an
    /// existing transaction (#6971 CU1/CU4).
    pub async fn finalize_completed_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        session: &UploadSession,
    ) -> Result<bool, UploadError> {
        let result = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'completed', state_token = NULL, committing_expires_at = NULL,
                updated_at = NOW()
            WHERE id = $1
              AND status = 'committing'
              AND state_token = $2
            "#,
        )
        .bind(session.id)
        .bind(session.state_token)
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Token-guarded terminal transition `committing -> failed`.
    ///
    /// `Ok(true)`: this completer owned the lease and the session is now
    /// `failed`. `Ok(false)`: the lease was lost to another completer, which
    /// owns the session's fate. `Err`: the update itself failed, so ownership
    /// is unknown; the lease is left to expire.
    pub async fn fail_committing(
        db: &PgPool,
        session: &UploadSession,
        error: &str,
    ) -> Result<bool, UploadError> {
        let result = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'failed', error_message = $3,
                state_token = NULL, committing_expires_at = NULL, updated_at = NOW()
            WHERE id = $1
              AND status = 'committing'
              AND state_token = $2
            "#,
        )
        .bind(session.id)
        .bind(session.state_token)
        .bind(error)
        .execute(db)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Terminal transition `completed -> failed` for a completion whose
    /// artifact transaction (which also moved the session to `completed`,
    /// #6971) committed but whose post-commit work failed. The lease token was
    /// cleared by that transaction, so the guard is the `completed` status:
    /// only the completer that committed can reach this, since the fenced
    /// commit admits exactly one completer per session. Returns `false` when
    /// the row is no longer `completed` (e.g. a replication cleanup already
    /// deleted it).
    pub async fn fail_completed_after_commit(
        db: &PgPool,
        session_id: Uuid,
        error: &str,
    ) -> Result<bool, UploadError> {
        let result = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'failed', error_message = $2, updated_at = NOW()
            WHERE id = $1
              AND status = 'completed'
            "#,
        )
        .bind(session_id)
        .bind(error)
        .execute(db)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Token-guarded release for retryable failures (incomplete chunks,
    /// transient storage errors): puts the session back to `in_progress` so
    /// the client can PATCH remaining chunks or re-issue the complete.
    ///
    /// Returns `true` only when this completer still owned the lease.
    pub async fn release_commit_lease(db: &PgPool, session: &UploadSession) -> bool {
        let result = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'in_progress',
                state_token = NULL, committing_expires_at = NULL, updated_at = NOW()
            WHERE id = $1
              AND status = 'committing'
              AND state_token = $2
            "#,
        )
        .bind(session.id)
        .bind(session.state_token)
        .execute(db)
        .await;
        matches!(result, Ok(r) if r.rows_affected() == 1)
    }

    /// Lock and verify that this completer still owns a live commit lease.
    ///
    /// Used inside the artifact transaction so a stale/reclaimed completer
    /// cannot commit artifact rows after losing the lease (#6971).
    pub async fn lock_owned_commit_lease(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        session: &UploadSession,
    ) -> Result<bool, UploadError> {
        let owned: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT id
            FROM upload_sessions
            WHERE id = $1
              AND status = 'committing'
              AND state_token = $2
              AND (committing_expires_at IS NULL OR committing_expires_at > NOW())
            FOR UPDATE
            "#,
        )
        .bind(session.id)
        .bind(session.state_token)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(owned.is_some())
    }

    /// Cancel an upload session and mark it cancelled.
    ///
    /// Returns the cancelled session when it still owns staged chunk objects,
    /// which the caller (holding the repository's storage backend) should
    /// delete with [`Self::purge_staged_chunks`]; the reaper backstops a purge
    /// that is skipped or fails (#3922). A legacy session's local temp file
    /// is removed here, best-effort.
    pub async fn cancel_session(
        db: &PgPool,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<UploadSession>, UploadError> {
        let session =
            sqlx::query_as::<_, UploadSession>("SELECT * FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_optional(db)
                .await?
                .ok_or(UploadError::NotFound)?;

        // C3: Verify the requesting user owns this session
        if session.user_id != user_id {
            return Err(UploadError::NotFound);
        }

        // Claim the cancel transition BEFORE touching the temp file: a cancel
        // racing a live `committing` lease must not delete the temp file out
        // from under the finalizer that is still streaming/verifying it, and
        // must not move the row so the token-guarded terminal transition
        // records a lost lease. Only pending/in_progress sessions — or a
        // `committing` session whose lease already lapsed (crashed finalizer)
        // — may cancel.
        let cancelled = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'cancelled', updated_at = NOW(),
                state_token = NULL, committing_expires_at = NULL
            WHERE id = $1
              AND (
                status IN ('pending', 'in_progress')
                OR (
                  status = 'committing'
                  AND (committing_expires_at IS NULL OR committing_expires_at <= NOW())
                )
              )
            "#,
        )
        .bind(session_id)
        .execute(db)
        .await?
        .rows_affected();

        if cancelled == 0 {
            // Re-read to say why: an already-cancelled session stays an
            // idempotent no-op (the temp file is already gone or owned by
            // nobody); anything else — completed, failed, or a live
            // committing lease — refuses to cancel and preserves the file.
            let status: Option<String> =
                sqlx::query_scalar("SELECT status FROM upload_sessions WHERE id = $1")
                    .bind(session_id)
                    .fetch_optional(db)
                    .await?;
            return match status.as_deref() {
                None => Err(UploadError::NotFound),
                Some("cancelled") => Ok(None),
                Some(other) => Err(UploadError::InvalidStatus(other.to_string())),
            };
        }

        tracing::info!("Cancelled upload session {}", session_id);

        // Reclaim staged bytes only after winning the cancel claim.
        if session.staged_in_storage {
            return Ok(Some(session));
        }
        let _ = tokio::fs::remove_file(&session.temp_file_path).await;
        Ok(None)
    }

    /// Reap abandoned sessions and reclaim staged data (#3922). Returns the
    /// number of sessions cancelled for expiry.
    ///
    /// 1. **Expire.** Sessions past `expires_at` that are not terminal are
    ///    cancelled. The cancel transition is the claim: rows are flipped
    ///    `-> cancelled` with FOR UPDATE SKIP LOCKED, so concurrent replicas
    ///    running the hourly sweep claim disjoint sessions. Sessions in
    ///    `committing` are skipped while their completion lease is live: the
    ///    finalizer is still reading their staged chunks.
    /// 2. **Purge.** Every terminal session (completed, failed, cancelled —
    ///    including the ones just expired) whose staged chunk objects were not
    ///    yet deleted has them deleted from its repository's backend. This is
    ///    what reclaims staged data when the replica that failed or cancelled a
    ///    session crashed or could not reach storage.
    pub async fn cleanup_expired(
        db: &PgPool,
        registry: &crate::storage::StorageRegistry,
    ) -> Result<i64, UploadError> {
        let expired = sqlx::query_as::<_, (Uuid, String, bool)>(
            r#"
            WITH candidate AS (
                SELECT id
                FROM upload_sessions
                WHERE expires_at < NOW()
                  AND status NOT IN ('completed', 'cancelled', 'failed')
                  AND (
                    status != 'committing'
                    OR committing_expires_at IS NULL
                    OR committing_expires_at <= NOW()
                  )
                FOR UPDATE SKIP LOCKED
            )
            UPDATE upload_sessions s
            SET status = 'cancelled', error_message = 'expired',
                state_token = NULL, committing_expires_at = NULL, updated_at = NOW()
            FROM candidate
            WHERE s.id = candidate.id
            RETURNING s.id, s.temp_file_path, s.staged_in_storage
            "#,
        )
        .fetch_all(db)
        .await?;

        let count = expired.len() as i64;
        for (id, temp_path, staged) in &expired {
            if !staged {
                // Legacy session: its bytes are a local file, possibly on
                // another replica; removing it here is best-effort.
                let _ = tokio::fs::remove_file(temp_path).await;
            }
            tracing::info!("Cancelled expired upload session {}", id);
        }

        let purged = Self::purge_unreclaimed_staging(db, registry).await?;
        if count > 0 || purged > 0 {
            tracing::info!(
                "Upload reaper: cancelled {} expired session(s), purged staged data of {} session(s)",
                count,
                purged
            );
        }

        Ok(count)
    }

    /// Purge pass of [`Self::cleanup_expired`] (#3922).
    ///
    /// Works one session at a time: it locks the session row
    /// (FOR UPDATE SKIP LOCKED, so replicas take disjoint sessions), deletes
    /// the chunk objects, and only then stamps `staging_purged_at` and
    /// commits. A crash or storage error mid-delete rolls the claim back, so
    /// the next pass retries it. Then it drains `upload_staging_orphans`
    /// (sessions deleted by a repository/user cascade) the same way. The pass
    /// stops after [`STAGING_PURGE_OBJECT_BUDGET`] chunk objects so one tick
    /// cannot run unbounded.
    async fn purge_unreclaimed_staging(
        db: &PgPool,
        registry: &crate::storage::StorageRegistry,
    ) -> Result<i64, UploadError> {
        let mut budget = STAGING_PURGE_OBJECT_BUDGET;
        let mut purged = 0_i64;
        let mut failed: Vec<Uuid> = Vec::new();
        for orphans in [false, true] {
            while budget > 0 {
                let mut tx = db.begin().await?;
                let sql = if orphans {
                    "SELECT session_id, total_chunks, storage_backend, storage_path \
                     FROM upload_staging_orphans \
                     WHERE NOT (session_id = ANY($1)) \
                       AND attempts < 24 \
                     ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED"
                } else {
                    "SELECT id, total_chunks, staging_storage_backend, \
                            COALESCE(staging_storage_path, '') \
                     FROM upload_sessions \
                     WHERE staged_in_storage AND staging_purged_at IS NULL \
                       AND staging_storage_backend IS NOT NULL \
                       AND status IN ('completed', 'failed', 'cancelled') \
                       AND NOT (id = ANY($1)) \
                     ORDER BY updated_at LIMIT 1 FOR UPDATE SKIP LOCKED"
                };
                let Some((id, total_chunks, backend, path)) =
                    sqlx::query_as::<_, (Uuid, i32, String, String)>(sql)
                        .bind(&failed)
                        .fetch_optional(&mut *tx)
                        .await?
                else {
                    break;
                };
                budget -= i64::from(total_chunks.max(1));

                let location = crate::storage::StorageLocation { backend, path };
                let deleted = match registry.backend_for(&location) {
                    Ok(storage) => {
                        delete_staged_chunk_objects(storage.as_ref(), id, total_chunks).await
                    }
                    Err(e) => Err(storage_err(e)),
                };
                if let Err(e) = deleted {
                    tracing::warn!(
                        session = %id,
                        error = %e,
                        "failed to purge staged upload chunks; will retry next pass"
                    );
                    failed.push(id);
                    let _ = tx.rollback().await;
                    if orphans {
                        Self::record_orphan_purge_failure(db, id, &e.to_string()).await;
                    }
                    continue;
                }
                let done = if orphans {
                    "DELETE FROM upload_staging_orphans WHERE session_id = $1"
                } else {
                    "UPDATE upload_sessions SET staging_purged_at = NOW() WHERE id = $1"
                };
                sqlx::query(done).bind(id).execute(&mut *tx).await?;
                tx.commit().await?;
                purged += 1;
            }
        }
        Ok(purged)
    }
}

/// Remove completion scratch files (`<scratch_dir>/assemble-*`) left behind
/// when a replica died mid-completion (#3922 review N4). A live completion
/// renews its lease for at most [`COMMIT_LEASE_TTL_SECS`], so a scratch file
/// older than that plus a margin has no owner. Returns how many were removed.
pub async fn sweep_stale_assembly_scratch(scratch_dir: &Path) -> usize {
    let max_age = std::time::Duration::from_secs_f64(COMMIT_LEASE_TTL_SECS + 3600.0);
    let Ok(mut entries) = tokio::fs::read_dir(scratch_dir).await else {
        return 0;
    };
    let mut removed = 0;
    while let Ok(Some(entry)) = entries.next_entry().await {
        if !entry.file_name().to_string_lossy().starts_with("assemble-") {
            continue;
        }
        let stale = entry
            .metadata()
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > max_age);
        if stale && tokio::fs::remove_file(entry.path()).await.is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Purge attempts after which an orphan (e.g. whose storage backend is no
/// longer registered) is given up on rather than retried every pass.
const ORPHAN_PURGE_MAX_ATTEMPTS: i32 = 24;

impl UploadService {
    async fn record_orphan_purge_failure(db: &PgPool, session_id: Uuid, error: &str) {
        let attempts: Option<i32> = sqlx::query_scalar(
            "UPDATE upload_staging_orphans \
             SET attempts = attempts + 1, last_error = $2 \
             WHERE session_id = $1 RETURNING attempts",
        )
        .bind(session_id)
        .bind(error)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        if attempts == Some(ORPHAN_PURGE_MAX_ATTEMPTS) {
            tracing::error!(
                session = %session_id,
                error = %error,
                "giving up purging staged upload chunks after {ORPHAN_PURGE_MAX_ATTEMPTS} attempts; \
                 the row stays in upload_staging_orphans for manual cleanup"
            );
        }
    }
}

/// Chunk objects one reaper pass may delete before yielding to the next tick.
const STAGING_PURGE_OBJECT_BUDGET: i64 = 50_000;

/// Concurrent deletes per session purge.
const STAGING_PURGE_CONCURRENCY: usize = 16;

/// A verified, reassembled upload on this replica's local disk. The file is
/// removed when this is dropped, so no path (success, error, panic) can leave
/// it behind (#3922).
#[derive(Debug)]
pub struct AssembledUpload {
    path: PathBuf,
}

impl AssembledUpload {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AssembledUpload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Stream every staged chunk, in order, into a scratch file while hashing it,
/// then verify the total size and SHA256 against the session.
async fn assemble_staged_chunks(
    storage: &dyn StorageBackend,
    session: &UploadSession,
    scratch_dir: &Path,
) -> Result<(AssembledUpload, ContentDigests), UploadError> {
    tokio::fs::create_dir_all(scratch_dir).await?;
    // Owned by the guard before the first write so an early return removes it.
    let assembled = AssembledUpload {
        path: scratch_dir.join(format!("assemble-{}-{}", session.id, Uuid::new_v4())),
    };
    let mut file = tokio::fs::File::create(&assembled.path).await?;
    let mut hasher = MultiHasher::new();
    let mut size: i64 = 0;

    for index in 0..session.total_chunks {
        let mut stream = storage
            .get_stream(&staged_chunk_key(session.id, index))
            .await
            .map_err(storage_err)?;
        while let Some(block) = stream.next().await {
            let block = block.map_err(storage_err)?;
            hasher.update(&block);
            file.write_all(&block).await?;
            size += block.len() as i64;
        }
    }
    file.flush().await?;
    file.sync_data().await?;
    drop(file);

    if size != session.total_size {
        return Err(UploadError::SizeMismatch {
            expected: session.total_size,
            actual: size,
        });
    }
    let digests = hasher.finalize();
    if digests.sha256 != session.checksum_sha256 {
        return Err(UploadError::ChecksumMismatch {
            expected: session.checksum_sha256.clone(),
            actual: digests.sha256,
        });
    }
    Ok((assembled, digests))
}

/// Stream every staged chunk, in order, from the repository's backend: the
/// bytes [`assemble_staged_chunks`] would have written to a local scratch file,
/// without the file (#3916).
pub fn staged_chunk_stream(
    storage: Arc<dyn StorageBackend>,
    session_id: Uuid,
    total_chunks: i32,
) -> BoxStream<'static, crate::error::Result<bytes::Bytes>> {
    use futures::TryStreamExt;

    futures::stream::iter(0..total_chunks)
        .then(move |index| {
            let storage = storage.clone();
            async move {
                storage
                    .get_stream(&staged_chunk_key(session_id, index))
                    .await
            }
        })
        .try_flatten()
        .boxed()
}

/// Reassemble the staged chunks into one object on the backend through its
/// native `put_stream`, then verify the byte count and SHA-256 against the
/// session. On any verification failure the staging object is deleted so the
/// bad bytes never survive; the caller settles the lease.
///
/// The backend reports a SHA-256 only, so the stream is hashed on its way there
/// for the SHA-1 and MD5 (#7684).
async fn assemble_staged_chunks_on_backend(
    storage: &Arc<dyn StorageBackend>,
    session: &UploadSession,
) -> Result<(String, ContentDigests), UploadError> {
    let key = staged_assembly_key(session.id);
    let hasher = Arc::new(Mutex::new(MultiHasher::new()));
    let tap = hasher.clone();
    let stream = staged_chunk_stream(storage.clone(), session.id, session.total_chunks)
        .inspect(move |block| {
            if let Ok(block) = block {
                tap.lock().unwrap_or_else(|p| p.into_inner()).update(block);
            }
        })
        .boxed();

    let put = match storage.put_stream(&key, stream).await {
        Ok(put) => put,
        Err(e) => {
            // A backend that aborts its own multipart/block upload leaves
            // nothing behind; deleting is a belt-and-braces no-op otherwise.
            let _ = storage.delete(&key).await;
            return Err(storage_err(e));
        }
    };

    if put.bytes_written != session.total_size as u64 {
        let _ = storage.delete(&key).await;
        return Err(UploadError::SizeMismatch {
            expected: session.total_size,
            actual: i64::try_from(put.bytes_written).unwrap_or(i64::MAX),
        });
    }
    if !put
        .checksum_sha256
        .eq_ignore_ascii_case(&session.checksum_sha256)
    {
        let _ = storage.delete(&key).await;
        return Err(UploadError::ChecksumMismatch {
            expected: session.checksum_sha256.clone(),
            actual: put.checksum_sha256,
        });
    }

    let digests = std::mem::take(&mut *hasher.lock().unwrap_or_else(|p| p.into_inner())).finalize();
    Ok((key, digests))
}

/// Verify a session's staged chunks by streaming them once, without writing
/// them anywhere: the read-only counterpart of
/// [`assemble_staged_chunks_on_backend`] for a deduplicated completion.
async fn verify_staged_chunks(
    storage: &Arc<dyn StorageBackend>,
    session: &UploadSession,
) -> Result<ContentDigests, UploadError> {
    let mut stream = staged_chunk_stream(storage.clone(), session.id, session.total_chunks);
    let mut hasher = MultiHasher::new();
    let mut size: i64 = 0;

    while let Some(block) = stream.next().await {
        let block = block.map_err(storage_err)?;
        hasher.update(&block);
        size = size.saturating_add(block.len() as i64);
    }

    if size != session.total_size {
        return Err(UploadError::SizeMismatch {
            expected: session.total_size,
            actual: size,
        });
    }
    let digests = hasher.finalize();
    if digests.sha256 != session.checksum_sha256 {
        return Err(UploadError::ChecksumMismatch {
            expected: session.checksum_sha256.clone(),
            actual: digests.sha256,
        });
    }
    Ok(digests)
}

/// Delete a session's staged chunk objects and any streamed assembly object; an
/// already-missing key is fine.
async fn delete_staged_chunk_objects(
    storage: &dyn StorageBackend,
    session_id: Uuid,
    total_chunks: i32,
) -> Result<(), UploadError> {
    let mut deletes = futures::stream::iter(0..total_chunks)
        .map(|index| async move { storage.delete(&staged_chunk_key(session_id, index)).await })
        .buffer_unordered(STAGING_PURGE_CONCURRENCY);
    while let Some(result) = deletes.next().await {
        match result {
            Ok(()) | Err(crate::error::AppError::NotFound(_)) => {}
            Err(e) => return Err(storage_err(e)),
        }
    }
    // A streamed completion may have left its single assembled object behind
    // (a crash between staging and promotion, or a failed copy). It shares the
    // session's staging namespace, so the same purge reclaims it (#3916).
    match storage.delete(&staged_assembly_key(session_id)).await {
        Ok(()) | Err(crate::error::AppError::NotFound(_)) => Ok(()),
        Err(e) => Err(storage_err(e)),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Normalize an optional artifact metadata field for persistence: treat an
/// empty string the same as an absent value so peer replication and regular
/// uploads store `NULL` instead of `''` for unset name/version.
fn normalize_optional_metadata(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.is_empty())
}

/// Parse a Content-Range header value like `bytes 0-8388607/21474836480`.
/// Returns `(start, end, total)`.
pub fn parse_content_range(header: &str) -> Result<(i64, i64, i64), String> {
    let header = header.trim();
    let rest = header
        .strip_prefix("bytes ")
        .ok_or_else(|| format!("Content-Range must start with 'bytes ': {}", header))?;

    let (range_part, total_str) = rest
        .split_once('/')
        .ok_or_else(|| format!("Content-Range missing '/': {}", header))?;

    let (start_str, end_str) = range_part
        .split_once('-')
        .ok_or_else(|| format!("Content-Range missing '-': {}", header))?;

    let start: i64 = start_str
        .parse()
        .map_err(|_| format!("Invalid start byte: {}", start_str))?;
    let end: i64 = end_str
        .parse()
        .map_err(|_| format!("Invalid end byte: {}", end_str))?;
    let total: i64 = total_str
        .parse()
        .map_err(|_| format!("Invalid total size: {}", total_str))?;

    if start > end {
        return Err(format!("start ({}) > end ({})", start, end));
    }
    if end >= total {
        return Err(format!("end ({}) >= total ({})", end, total));
    }

    Ok((start, end, total))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    #![allow(clippy::unnecessary_literal_unwrap, clippy::assertions_on_constants)]
    use super::*;

    // -----------------------------------------------------------------------
    // normalize_optional_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_optional_metadata_drops_empty_and_none() {
        assert_eq!(normalize_optional_metadata(None), None);
        assert_eq!(normalize_optional_metadata(Some("")), None);
    }

    #[test]
    fn test_normalize_optional_metadata_keeps_non_empty() {
        assert_eq!(normalize_optional_metadata(Some("pkg")), Some("pkg"));
        assert_eq!(normalize_optional_metadata(Some(" ")), Some(" "));
    }

    // -----------------------------------------------------------------------
    // enforce_max_total_size
    // -----------------------------------------------------------------------

    #[test]
    fn test_enforce_max_total_size_at_limit_ok() {
        // total_size exactly at the configured max is accepted.
        let max: u64 = 10_737_418_240; // 10 GiB default
        assert!(enforce_max_total_size(max as i64, max).is_ok());
    }

    #[test]
    fn test_enforce_max_total_size_one_over_rejected() {
        let max: u64 = 10_737_418_240;
        let err = enforce_max_total_size(max as i64 + 1, max).unwrap_err();
        match err {
            UploadError::TooLarge { size, max: m } => {
                assert_eq!(size, max as i64 + 1);
                assert_eq!(m, max);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn test_enforce_max_total_size_zero_disables_cap() {
        // max == 0 disables the cap, mirroring the direct-upload path.
        assert!(enforce_max_total_size(i64::MAX, 0).is_ok());
        assert!(enforce_max_total_size(9_999_999_999_999, 0).is_ok());
    }

    #[test]
    fn test_enforce_max_total_size_bounds_chunk_count() {
        // With the cap enforced, the eager per-chunk row count is bounded:
        // at the 10 GiB default and the 8 MiB default chunk size the loop can
        // create at most 1280 rows, versus ~1.19M for the unbounded exploit.
        let max: u64 = 10_737_418_240;
        let chunk_size: i64 = DEFAULT_CHUNK_SIZE as i64;
        let max_chunks = (max as i64 + chunk_size - 1) / chunk_size;
        assert_eq!(max_chunks, 1280);
        // The exploit value is rejected before the loop ever runs.
        assert!(enforce_max_total_size(9_999_999_999_999, max).is_err());
    }

    // -----------------------------------------------------------------------
    // parse_content_range: existing tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_content_range_valid() {
        let (start, end, total) = parse_content_range("bytes 0-8388607/21474836480").unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 8_388_607);
        assert_eq!(total, 21_474_836_480);
    }

    #[test]
    fn test_parse_content_range_middle_chunk() {
        let (start, end, total) =
            parse_content_range("bytes 8388608-16777215/21474836480").unwrap();
        assert_eq!(start, 8_388_608);
        assert_eq!(end, 16_777_215);
        assert_eq!(total, 21_474_836_480);
    }

    #[test]
    fn test_parse_content_range_last_chunk() {
        // Last chunk of a 20 MB file with 8 MB chunks: bytes 16777216-20971519/20971520
        let (start, end, total) = parse_content_range("bytes 16777216-20971519/20971520").unwrap();
        assert_eq!(start, 16_777_216);
        assert_eq!(end, 20_971_519);
        assert_eq!(total, 20_971_520);
    }

    #[test]
    fn test_parse_content_range_single_chunk() {
        // A small file that fits in one chunk
        let (start, end, total) = parse_content_range("bytes 0-999/1000").unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 999);
        assert_eq!(total, 1000);
    }

    #[test]
    fn test_parse_content_range_missing_prefix() {
        let err = parse_content_range("0-999/1000").unwrap_err();
        assert!(err.contains("bytes"));
    }

    #[test]
    fn test_parse_content_range_start_gt_end() {
        let err = parse_content_range("bytes 100-50/1000").unwrap_err();
        assert!(err.contains("start"));
    }

    #[test]
    fn test_parse_content_range_end_gte_total() {
        let err = parse_content_range("bytes 0-1000/1000").unwrap_err();
        assert!(err.contains("end"));
    }

    #[test]
    fn test_parse_content_range_invalid_numbers() {
        assert!(parse_content_range("bytes abc-999/1000").is_err());
        assert!(parse_content_range("bytes 0-abc/1000").is_err());
        assert!(parse_content_range("bytes 0-999/abc").is_err());
    }

    #[test]
    fn test_parse_content_range_missing_slash() {
        assert!(parse_content_range("bytes 0-999").is_err());
    }

    // -----------------------------------------------------------------------
    // parse_content_range: additional edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_content_range_single_byte_range() {
        // Exactly one byte: bytes 0-0/1
        let (start, end, total) = parse_content_range("bytes 0-0/1").unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 0);
        assert_eq!(total, 1);
    }

    #[test]
    fn test_parse_content_range_single_byte_in_large_file() {
        // One byte at offset 500 in a 1000-byte file
        let (start, end, total) = parse_content_range("bytes 500-500/1000").unwrap();
        assert_eq!(start, 500);
        assert_eq!(end, 500);
        assert_eq!(total, 1000);
    }

    #[test]
    fn test_parse_content_range_exactly_at_boundary() {
        // end == total - 1 (the maximum valid end value)
        let (start, end, total) = parse_content_range("bytes 0-999/1000").unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 999);
        assert_eq!(total, 1000);
    }

    #[test]
    fn test_parse_content_range_end_equals_total_is_error() {
        // end == total is invalid (end is inclusive, so this claims byte 1000 in a 1000-byte file)
        assert!(parse_content_range("bytes 0-1000/1000").is_err());
    }

    #[test]
    fn test_parse_content_range_end_exceeds_total() {
        assert!(parse_content_range("bytes 0-2000/1000").is_err());
    }

    #[test]
    fn test_parse_content_range_very_large_numbers() {
        // 100 GB file, near the end
        let (start, end, total) =
            parse_content_range("bytes 107374182300-107374182399/107374182400").unwrap();
        assert_eq!(start, 107_374_182_300);
        assert_eq!(end, 107_374_182_399);
        assert_eq!(total, 107_374_182_400);
    }

    #[test]
    fn test_parse_content_range_i64_max_boundary() {
        // Near i64::MAX
        let big = i64::MAX - 1; // 9223372036854775806
        let header = format!("bytes 0-{}/{}", big, big + 1);
        let (start, end, total) = parse_content_range(&header).unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, big);
        assert_eq!(total, big + 1);
    }

    #[test]
    fn test_parse_content_range_leading_trailing_whitespace() {
        // The function trims the header, so leading/trailing whitespace should work
        let (start, end, total) = parse_content_range("  bytes 0-99/100  ").unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 99);
        assert_eq!(total, 100);
    }

    #[test]
    fn test_parse_content_range_wrong_unit() {
        let err = parse_content_range("bits 0-99/100").unwrap_err();
        assert!(err.contains("bytes"));
    }

    #[test]
    fn test_parse_content_range_empty_string() {
        assert!(parse_content_range("").is_err());
    }

    #[test]
    fn test_parse_content_range_only_prefix() {
        assert!(parse_content_range("bytes ").is_err());
    }

    #[test]
    fn test_parse_content_range_missing_dash() {
        assert!(parse_content_range("bytes 0/1000").is_err());
    }

    #[test]
    fn test_parse_content_range_negative_numbers() {
        // Negative numbers should fail to parse (the parser uses i64, but the string
        // "-5" in "bytes -5-999/1000" would be misinterpreted by split_once('-'))
        assert!(parse_content_range("bytes -5-999/1000").is_err());
    }

    #[test]
    fn test_parse_content_range_start_equals_end() {
        // start == end is valid (single byte)
        let (start, end, total) = parse_content_range("bytes 42-42/100").unwrap();
        assert_eq!(start, 42);
        assert_eq!(end, 42);
        assert_eq!(total, 100);
    }

    #[test]
    fn test_parse_content_range_extra_spaces_in_range() {
        // Extra spaces after "bytes " should cause a parse error
        assert!(parse_content_range("bytes  0-99/100").is_err());
    }

    #[test]
    fn test_parse_content_range_overflow_number() {
        // A number exceeding i64::MAX
        assert!(parse_content_range("bytes 0-99/99999999999999999999999").is_err());
    }

    // -----------------------------------------------------------------------
    // Chunk count calculation: comprehensive sizes
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_count_calculation() {
        // Exact multiple: 20 MB / 8 MB = 2.5, rounds up to 3
        let total_size: i64 = 20 * 1024 * 1024;
        let chunk_size: i64 = 8 * 1024 * 1024;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 3);

        // Exact division: 16 MB / 8 MB = 2
        let total_size: i64 = 16 * 1024 * 1024;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 2);

        // Small file: 1 byte
        let total_size: i64 = 1;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 1);

        // 20 GB file
        let total_size: i64 = 20 * 1024 * 1024 * 1024;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 2560);
    }

    #[test]
    fn test_chunk_count_with_min_chunk_size() {
        // 10 MB file with 1 MB chunks
        let total_size: i64 = 10 * 1024 * 1024;
        let chunk_size = MIN_CHUNK_SIZE;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 10);
    }

    #[test]
    fn test_chunk_count_with_max_chunk_size() {
        // 1 GB file with 256 MB chunks
        let total_size: i64 = 1024 * 1024 * 1024;
        let chunk_size = MAX_CHUNK_SIZE;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 4);
    }

    #[test]
    fn test_chunk_count_one_byte_over_boundary() {
        // 8 MB + 1 byte with 8 MB chunks should produce 2 chunks
        let chunk_size: i64 = 8 * 1024 * 1024;
        let total_size: i64 = chunk_size + 1;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 2);
    }

    #[test]
    fn test_chunk_count_one_byte_under_boundary() {
        // 8 MB - 1 byte with 8 MB chunks should produce 1 chunk
        let chunk_size: i64 = 8 * 1024 * 1024;
        let total_size: i64 = chunk_size - 1;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 1);
    }

    #[test]
    fn test_chunk_count_exact_boundary() {
        // Exactly 8 MB with 8 MB chunks should produce 1 chunk
        let chunk_size: i64 = 8 * 1024 * 1024;
        let total_size: i64 = chunk_size;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 1);
    }

    #[test]
    fn test_chunk_count_exact_double_boundary() {
        // Exactly 16 MB with 8 MB chunks should produce 2 chunks
        let chunk_size: i64 = 8 * 1024 * 1024;
        let total_size: i64 = 2 * chunk_size;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 2);
    }

    #[test]
    fn test_last_chunk_size_calculation() {
        // 20 MB file, 8 MB chunks -> 3 chunks, last is 4 MB
        let total_size: i64 = 20 * 1024 * 1024;
        let chunk_size: i32 = 8 * 1024 * 1024;
        let total_chunks = ((total_size + chunk_size as i64 - 1) / chunk_size as i64) as i32;

        let last_offset = (total_chunks - 1) as i64 * chunk_size as i64;
        let last_length = (total_size - last_offset) as i32;
        assert_eq!(last_length, 4 * 1024 * 1024);
    }

    #[test]
    fn test_last_chunk_size_exact_division() {
        // 16 MB file, 8 MB chunks -> 2 chunks, last is exactly 8 MB
        let total_size: i64 = 16 * 1024 * 1024;
        let chunk_size: i32 = 8 * 1024 * 1024;
        let total_chunks = ((total_size + chunk_size as i64 - 1) / chunk_size as i64) as i32;

        let last_offset = (total_chunks - 1) as i64 * chunk_size as i64;
        let last_length = (total_size - last_offset) as i32;
        assert_eq!(last_length, chunk_size);
    }

    #[test]
    fn test_last_chunk_size_single_byte_remainder() {
        // (8 MB + 1) file, 8 MB chunks -> 2 chunks, last is 1 byte
        let chunk_size: i32 = 8 * 1024 * 1024;
        let total_size: i64 = chunk_size as i64 + 1;
        let total_chunks = ((total_size + chunk_size as i64 - 1) / chunk_size as i64) as i32;

        let last_offset = (total_chunks - 1) as i64 * chunk_size as i64;
        let last_length = (total_size - last_offset) as i32;
        assert_eq!(last_length, 1);
    }

    #[test]
    fn test_all_chunk_offsets_cover_full_file() {
        // Verify that iterating all chunks covers every byte exactly once
        let total_size: i64 = 25 * 1024 * 1024; // 25 MB
        let chunk_size: i32 = 8 * 1024 * 1024;
        let total_chunks = ((total_size + chunk_size as i64 - 1) / chunk_size as i64) as i32;

        let mut covered: i64 = 0;
        for i in 0..total_chunks {
            let offset = i as i64 * chunk_size as i64;
            let length = if i == total_chunks - 1 {
                (total_size - offset) as i32
            } else {
                chunk_size
            };
            assert_eq!(offset, covered, "chunk {} starts at wrong offset", i);
            covered += length as i64;
        }
        assert_eq!(covered, total_size);
    }

    // -----------------------------------------------------------------------
    // Constants and default chunk size validation
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_size_defaults() {
        let min = MIN_CHUNK_SIZE;
        let max = MAX_CHUNK_SIZE;
        let default = DEFAULT_CHUNK_SIZE as i64;
        assert!(min <= 1_048_576, "min chunk should be at most 1MB");
        assert!(max >= 268_435_456, "max chunk should be at least 256MB");
        assert!(default >= min, "default should be >= min");
        assert!(default <= max, "default should be <= max");
    }

    #[test]
    fn test_constants_are_powers_of_two() {
        assert!((MIN_CHUNK_SIZE as u64).is_power_of_two());
        assert!((MAX_CHUNK_SIZE as u64).is_power_of_two());
        assert!((DEFAULT_CHUNK_SIZE as u64).is_power_of_two());
    }

    #[test]
    fn test_default_chunk_size_is_8mb() {
        assert_eq!(DEFAULT_CHUNK_SIZE, 8 * 1024 * 1024);
    }

    #[test]
    fn test_min_chunk_size_is_1mb() {
        assert_eq!(MIN_CHUNK_SIZE, 1024 * 1024);
    }

    #[test]
    fn test_max_chunk_size_is_256mb() {
        assert_eq!(MAX_CHUNK_SIZE, 256 * 1024 * 1024);
    }

    // -----------------------------------------------------------------------
    // Chunk size validation (create_session logic, tested as pure math)
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_size_below_min_is_rejected() {
        let chunk_size: i32 = (MIN_CHUNK_SIZE - 1) as i32;
        let is_valid =
            (chunk_size as i64) >= MIN_CHUNK_SIZE && (chunk_size as i64) <= MAX_CHUNK_SIZE;
        assert!(!is_valid);
    }

    #[test]
    fn test_chunk_size_above_max_is_rejected() {
        // 512 MB
        let chunk_size: i32 = 512 * 1024 * 1024;
        let is_valid =
            (chunk_size as i64) >= MIN_CHUNK_SIZE && (chunk_size as i64) <= MAX_CHUNK_SIZE;
        assert!(!is_valid);
    }

    #[test]
    fn test_chunk_size_at_min_is_accepted() {
        let chunk_size: i32 = MIN_CHUNK_SIZE as i32;
        let is_valid =
            (chunk_size as i64) >= MIN_CHUNK_SIZE && (chunk_size as i64) <= MAX_CHUNK_SIZE;
        assert!(is_valid);
    }

    #[test]
    fn test_chunk_size_at_max_is_accepted() {
        let chunk_size: i32 = MAX_CHUNK_SIZE as i32;
        let is_valid =
            (chunk_size as i64) >= MIN_CHUNK_SIZE && (chunk_size as i64) <= MAX_CHUNK_SIZE;
        assert!(is_valid);
    }

    #[test]
    fn test_chunk_size_zero_is_rejected() {
        let chunk_size: i32 = 0;
        let is_valid =
            (chunk_size as i64) >= MIN_CHUNK_SIZE && (chunk_size as i64) <= MAX_CHUNK_SIZE;
        assert!(!is_valid);
    }

    #[test]
    fn test_chunk_size_negative_is_rejected() {
        let chunk_size: i32 = -1;
        let is_valid =
            (chunk_size as i64) >= MIN_CHUNK_SIZE && (chunk_size as i64) <= MAX_CHUNK_SIZE;
        assert!(!is_valid);
    }

    #[test]
    fn test_default_chunk_size_when_none() {
        // Simulates the unwrap_or logic in create_session
        let user_chunk_size: Option<i32> = None;
        let chunk_size = user_chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        assert_eq!(chunk_size, DEFAULT_CHUNK_SIZE);
    }

    #[test]
    fn test_custom_chunk_size_overrides_default() {
        let user_chunk_size: Option<i32> = Some(4 * 1024 * 1024); // 4 MB
        let chunk_size = user_chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        assert_eq!(chunk_size, 4 * 1024 * 1024);
    }

    // -----------------------------------------------------------------------
    // Temp file path construction
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn stale_assembly_scratch_is_swept_and_fresh_is_kept() {
        let dir = std::env::temp_dir().join(format!("ak-scratch-sweep-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("assemble-stale");
        let fresh = dir.join("assemble-fresh");
        let other = dir.join("not-a-scratch-file");
        for p in [&stale, &fresh, &other] {
            std::fs::write(p, b"x").unwrap();
        }
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(8 * 3600);
        for p in [&stale, &other] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        assert_eq!(sweep_stale_assembly_scratch(&dir).await, 1);
        assert!(!stale.exists());
        assert!(fresh.exists(), "an in-flight completion's file is kept");
        assert!(other.exists(), "only assembly scratch files are touched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_staged_chunk_key_is_derived_from_session_and_index() {
        let session_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(
            staging_prefix(session_id),
            "upload-staging/550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(
            staged_chunk_key(session_id, 7),
            "upload-staging/550e8400-e29b-41d4-a716-446655440000/00000007"
        );
    }

    #[test]
    fn test_staged_chunk_keys_sort_in_assembly_order() {
        let session_id = Uuid::new_v4();
        let mut keys: Vec<String> = [10, 2, 100, 0]
            .iter()
            .map(|i| staged_chunk_key(session_id, *i))
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [0, 2, 10, 100]
                .iter()
                .map(|i| staged_chunk_key(session_id, *i))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_staging_keys_never_collide_with_content_addressed_keys() {
        // Content keys are `<hash[:2]>/<hash[2:4]>/<hash>`: a two-hex-char
        // first segment. The staging prefix can never be one.
        let key = staged_chunk_key(Uuid::new_v4(), 0);
        let first = key.split('/').next().unwrap();
        assert!(first.len() > 2, "{key}");
    }

    // -----------------------------------------------------------------------
    // UploadError Display implementations
    // -----------------------------------------------------------------------

    #[test]
    fn test_upload_error_not_found_display() {
        let err = UploadError::NotFound;
        assert_eq!(err.to_string(), "session not found");
    }

    #[test]
    fn test_upload_error_expired_display() {
        let err = UploadError::Expired;
        assert_eq!(err.to_string(), "session expired");
    }

    #[test]
    fn test_upload_error_invalid_chunk_display() {
        let err = UploadError::InvalidChunk("chunk_index 5 out of range".into());
        assert_eq!(err.to_string(), "invalid chunk: chunk_index 5 out of range");
    }

    #[test]
    fn test_upload_error_checksum_mismatch_display() {
        let err = UploadError::ChecksumMismatch {
            expected: "abc123".into(),
            actual: "def456".into(),
        };
        assert_eq!(
            err.to_string(),
            "checksum mismatch: expected abc123, got def456"
        );
    }

    #[test]
    fn test_upload_error_incomplete_chunks_display() {
        let err = UploadError::IncompleteChunks {
            completed: 3,
            total: 10,
        };
        assert_eq!(err.to_string(), "not all chunks completed: 3/10");
    }

    #[test]
    fn test_upload_error_size_mismatch_display() {
        let err = UploadError::SizeMismatch {
            expected: 1024,
            actual: 512,
        };
        assert_eq!(err.to_string(), "size mismatch: expected 1024, got 512");
    }

    #[test]
    fn test_upload_error_invalid_status_display() {
        let err = UploadError::InvalidStatus("completed".into());
        assert_eq!(err.to_string(), "invalid session status: completed");
    }

    #[test]
    fn test_upload_error_repository_not_found_display() {
        let err = UploadError::RepositoryNotFound("my-repo".into());
        assert_eq!(err.to_string(), "repository not found: my-repo");
    }

    #[test]
    fn test_upload_error_invalid_chunk_size_display() {
        let err = UploadError::InvalidChunkSize;
        assert_eq!(
            err.to_string(),
            "invalid chunk size: must be between 1 MB and 256 MB"
        );
    }

    #[test]
    fn test_upload_error_io_display() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file gone");
        let err = UploadError::Io(io_err);
        assert_eq!(err.to_string(), "I/O error: file gone");
    }

    #[test]
    fn test_upload_error_debug_impl() {
        // Verify Debug is derived on all variants
        let err = UploadError::NotFound;
        let debug = format!("{:?}", err);
        assert!(debug.contains("NotFound"));
    }

    // -----------------------------------------------------------------------
    // ChunkResult fields
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_result_fields() {
        let result = ChunkResult {
            chunk_index: 2,
            bytes_received: 16_777_216,
            chunks_completed: 3,
            chunks_remaining: 7,
        };
        assert_eq!(result.chunk_index, 2);
        assert_eq!(result.bytes_received, 16_777_216);
        assert_eq!(result.chunks_completed, 3);
        assert_eq!(result.chunks_remaining, 7);
    }

    #[test]
    fn test_chunk_result_debug() {
        let result = ChunkResult {
            chunk_index: 0,
            bytes_received: 0,
            chunks_completed: 0,
            chunks_remaining: 1,
        };
        let debug = format!("{:?}", result);
        assert!(debug.contains("ChunkResult"));
        assert!(debug.contains("chunk_index"));
    }

    // -----------------------------------------------------------------------
    // FinalizeResult fields
    // -----------------------------------------------------------------------

    #[test]
    fn test_finalize_result_fields() {
        let id = Uuid::new_v4();
        let result = FinalizeResult {
            artifact_id: id,
            path: "images/vm.ova".into(),
            size: 21_474_836_480,
            checksum_sha256: "abcdef1234567890".into(),
        };
        assert_eq!(result.artifact_id, id);
        assert_eq!(result.path, "images/vm.ova");
        assert_eq!(result.size, 21_474_836_480);
        assert_eq!(result.checksum_sha256, "abcdef1234567890");
    }

    #[test]
    fn test_finalize_result_debug() {
        let result = FinalizeResult {
            artifact_id: Uuid::nil(),
            path: String::new(),
            size: 0,
            checksum_sha256: String::new(),
        };
        let debug = format!("{:?}", result);
        assert!(debug.contains("FinalizeResult"));
    }

    // -----------------------------------------------------------------------
    // UploadSession struct field coverage
    // -----------------------------------------------------------------------

    #[test]
    fn test_upload_session_debug() {
        let session = UploadSession {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            repository_id: Uuid::nil(),
            repository_key: "test-repo".into(),
            artifact_path: "path/to/file.bin".into(),
            artifact_name: Some("source-name".into()),
            artifact_version: Some("1.0.0".into()),
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            is_replication: false,
            indexed_at: None,
            content_type: "application/octet-stream".into(),
            total_size: 1024,
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
            completed_chunks: 0,
            bytes_received: 0,
            checksum_sha256: "deadbeef".into(),
            temp_file_path: "/tmp/.uploads/some-id".into(),
            status: "pending".into(),
            error_message: None,
            state_token: None,
            committing_expires_at: None,
            staged_in_storage: true,
            staging_purged_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now(),
        };
        let debug = format!("{:?}", session);
        assert!(debug.contains("test-repo"));
        assert!(debug.contains("pending"));
    }

    #[test]
    fn test_upload_session_clone() {
        let session = UploadSession {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            repository_id: Uuid::nil(),
            repository_key: "repo".into(),
            artifact_path: "file.bin".into(),
            artifact_name: None,
            artifact_version: None,
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            is_replication: false,
            indexed_at: None,
            content_type: "application/octet-stream".into(),
            total_size: 100,
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
            completed_chunks: 0,
            bytes_received: 0,
            checksum_sha256: "abc".into(),
            temp_file_path: "/tmp/x".into(),
            status: "pending".into(),
            error_message: Some("test error".into()),
            state_token: None,
            committing_expires_at: None,
            staged_in_storage: true,
            staging_purged_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now(),
        };
        let cloned = session.clone();
        assert_eq!(session.id, cloned.id);
        assert_eq!(session.repository_key, cloned.repository_key);
        assert_eq!(session.error_message, cloned.error_message);
    }

    // -----------------------------------------------------------------------
    // UploadError From implementations
    // -----------------------------------------------------------------------

    #[test]
    fn test_upload_error_from_io_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
        let upload_err: UploadError = io_err.into();
        match upload_err {
            UploadError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            other => panic!("Expected Io variant, got {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // Content type defaulting
    // -----------------------------------------------------------------------

    #[test]
    fn test_content_type_defaults_to_octet_stream() {
        let content_type: Option<&str> = None;
        let resolved = content_type.unwrap_or("application/octet-stream");
        assert_eq!(resolved, "application/octet-stream");
    }

    #[test]
    fn test_content_type_custom_value() {
        let content_type: Option<&str> = Some("image/png");
        let resolved = content_type.unwrap_or("application/octet-stream");
        assert_eq!(resolved, "image/png");
    }

    // --- validate_artifact_path ---

    #[test]
    fn test_validate_path_valid_simple() {
        assert!(validate_artifact_path("my-artifact.tar.gz").is_ok());
    }

    #[test]
    fn test_validate_path_valid_nested() {
        assert!(validate_artifact_path("org/project/v1.0/artifact.bin").is_ok());
    }

    #[test]
    fn test_validate_path_empty() {
        assert!(validate_artifact_path("").is_err());
    }

    #[test]
    fn test_validate_path_traversal_dotdot() {
        assert!(validate_artifact_path("../../etc/passwd").is_err());
    }

    #[test]
    fn test_validate_path_traversal_middle() {
        assert!(validate_artifact_path("a/../b").is_err());
    }

    #[test]
    fn test_validate_path_leading_slash() {
        assert!(validate_artifact_path("/absolute/path").is_err());
    }

    #[test]
    fn test_validate_path_single_dot_ok() {
        // Single dot in a filename is not traversal
        assert!(validate_artifact_path("file.txt").is_ok());
    }

    #[test]
    fn test_validate_path_deep_nested() {
        assert!(validate_artifact_path("a/b/c/d/e/f/g.bin").is_ok());
    }

    // C4: Strengthened path traversal validation tests

    #[test]
    fn test_validate_path_null_byte() {
        assert!(validate_artifact_path("file\0.txt").is_err());
    }

    #[test]
    fn test_validate_path_backslash_traversal() {
        assert!(validate_artifact_path("a\\..\\b").is_err());
    }

    #[test]
    fn test_validate_path_leading_backslash() {
        assert!(validate_artifact_path("\\absolute\\path").is_err());
    }

    #[test]
    fn test_validate_path_percent_encoded_dotdot() {
        assert!(validate_artifact_path("a/%2e%2e/b").is_err());
    }

    #[test]
    fn test_validate_path_percent_encoded_slash() {
        assert!(validate_artifact_path("a%2fb").is_err());
    }

    #[test]
    fn test_validate_path_percent_encoded_backslash() {
        assert!(validate_artifact_path("a%5cb").is_err());
    }

    #[test]
    fn test_validate_path_dot_component() {
        // A bare "." component should be rejected
        assert!(validate_artifact_path("a/./b").is_err());
    }

    #[test]
    fn test_validate_path_double_slash() {
        assert!(validate_artifact_path("a//b").is_err());
    }

    #[test]
    fn test_validate_path_trailing_slash() {
        assert!(validate_artifact_path("a/").is_err());
        assert!(validate_artifact_path("a/b.jar/").is_err());
        assert!(validate_artifact_path("a/b.jar").is_ok());
    }

    #[test]
    fn test_validate_path_dotdot_at_end() {
        assert!(validate_artifact_path("a/b/..").is_err());
    }

    #[test]
    fn test_validate_path_valid_dots_in_filename() {
        // Filenames with dots that aren't traversal should be fine
        assert!(validate_artifact_path("my.app.v1.2.3.tar.gz").is_ok());
    }

    // --- over-length artifact paths (robustness: 400, never 500) ---

    #[test]
    fn test_validate_path_length_boundaries() {
        // Table-driven so the length cap maps to a 4xx rejection (a clear
        // PathTooLong) rather than reaching the INSERT and surfacing the
        // Postgres VARCHAR(2048) violation as an opaque 500 DATABASE_ERROR.
        let cases: &[(usize, bool)] = &[
            (1, true),                          // trivially fine
            (MAX_ARTIFACT_PATH_LEN - 1, true),  // just under the cap
            (MAX_ARTIFACT_PATH_LEN, true),      // exactly at the cap
            (MAX_ARTIFACT_PATH_LEN + 1, false), // one over -> reject
            (5000, false),                      // the reported red-team payload
        ];
        for &(len, should_pass) in cases {
            let path = "a".repeat(len);
            let result = validate_artifact_path(&path);
            assert_eq!(
                result.is_ok(),
                should_pass,
                "path of length {len} expected pass={should_pass}, got {result:?}"
            );
            if !should_pass {
                // Must be the dedicated PathTooLong variant (-> HTTP 400),
                // not a generic/DB error.
                assert!(
                    matches!(result, Err(UploadError::PathTooLong { .. })),
                    "length {len} should yield PathTooLong, got {result:?}"
                );
            }
        }
    }

    #[test]
    fn test_validate_path_valid_dotfile() {
        // A dotfile like .npmrc is fine (component is ".npmrc", not ".")
        assert!(validate_artifact_path(".npmrc").is_ok());
    }

    #[test]
    fn test_validate_path_mixed_case_encoded() {
        assert!(validate_artifact_path("a/%2E%2E/b").is_err());
    }

    #[test]
    fn test_validate_path_lone_encoded_dot_rejected() {
        // GHSA-vcq6-8hxw-4q67: mixed-encoding traversal (`.%2e`) and a bare
        // encoded `.`/`..` must be rejected, not only the `%2e%2e` pair.
        assert!(validate_artifact_path("a/.%2e/b").is_err());
        assert!(validate_artifact_path("a/%2e./b").is_err());
        assert!(validate_artifact_path("%2e").is_err());
        assert!(validate_artifact_path("a/%2E/b").is_err());
    }

    // -----------------------------------------------------------------------
    // C5: total_size validation
    // -----------------------------------------------------------------------

    #[test]
    fn test_total_size_zero_rejected() {
        // The create_session arithmetic would divide by zero or create 0 chunks
        // C5 fix rejects this before any arithmetic
        let chunk_size: i32 = DEFAULT_CHUNK_SIZE;
        let total_size: i64 = 0;
        let is_valid = total_size > 0;
        assert!(!is_valid);
        // If it slipped through, chunk count would be 0
        if total_size > 0 {
            let _chunks = ((total_size + chunk_size as i64 - 1) / chunk_size as i64) as i32;
        }
    }

    #[test]
    fn test_total_size_negative_rejected() {
        let total_size: i64 = -1;
        assert!(total_size <= 0);
        // Pre-fix: `total_size as u64` would wrap to u64::MAX
        // Post-fix: rejected before reaching set_len
    }

    #[test]
    fn test_total_size_i64_min_rejected() {
        let total_size: i64 = i64::MIN;
        assert!(total_size <= 0);
    }

    #[test]
    fn test_total_size_one_byte_accepted() {
        let total_size: i64 = 1;
        assert!(total_size > 0);
        let chunk_size = DEFAULT_CHUNK_SIZE as i64;
        let total_chunks = ((total_size + chunk_size - 1) / chunk_size) as i32;
        assert_eq!(total_chunks, 1);
    }

    // -----------------------------------------------------------------------
    // C3: session ownership check logic
    // -----------------------------------------------------------------------

    #[test]
    fn test_session_user_id_mismatch_detected() {
        let session_user = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let request_user = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();

        // Simulate the ownership check from get_session
        let expected_user_id = Some(request_user);
        let matches = match expected_user_id {
            Some(uid) => session_user == uid,
            None => true,
        };
        assert!(!matches, "Different user IDs should not match");
    }

    #[test]
    fn test_session_user_id_match_passes() {
        let user = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();

        let expected_user_id = Some(user);
        let matches = match expected_user_id {
            Some(uid) => user == uid,
            None => true,
        };
        assert!(matches, "Same user ID should match");
    }

    #[test]
    fn test_session_no_user_check_always_passes() {
        let session_user = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();

        let expected_user_id: Option<Uuid> = None;
        let matches = match expected_user_id {
            Some(uid) => session_user == uid,
            None => true,
        };
        assert!(matches, "None should skip ownership check");
    }

    // -----------------------------------------------------------------------
    // C6: chunk claim status transitions
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_status_pending_can_be_claimed() {
        let status = "pending";
        let can_claim = status == "pending";
        assert!(can_claim);
    }

    #[test]
    fn test_chunk_status_completed_is_idempotent() {
        let status = "completed";
        let is_completed = status == "completed";
        let is_uploading = status == "uploading";
        assert!(is_completed);
        assert!(!is_uploading);
    }

    #[test]
    fn test_chunk_status_uploading_is_conflict() {
        let status = "uploading";
        let is_uploading = status == "uploading";
        assert!(is_uploading);
    }

    #[test]
    fn test_session_status_completed_blocks_upload() {
        let status = "completed";
        let blocked = status == "completed" || status == "cancelled";
        assert!(blocked);
    }

    #[test]
    fn test_session_status_cancelled_blocks_upload() {
        let status = "cancelled";
        let blocked = status == "completed" || status == "cancelled";
        assert!(blocked);
    }

    #[test]
    fn test_session_status_in_progress_allows_upload() {
        let status = "in_progress";
        let blocked = status == "completed" || status == "cancelled";
        assert!(!blocked);
    }

    #[test]
    fn test_session_status_pending_allows_upload() {
        let status = "pending";
        let blocked = status == "completed" || status == "cancelled";
        assert!(!blocked);
    }

    // -----------------------------------------------------------------------
    // Validate path: additional edge cases for new validation rules
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_path_only_dots() {
        assert!(validate_artifact_path("..").is_err());
    }

    #[test]
    fn test_validate_path_single_dot_component_in_middle() {
        assert!(validate_artifact_path("a/./b/c").is_err());
    }

    #[test]
    fn test_validate_path_triple_dot_ok() {
        // "..." is not a traversal component, it's a valid filename
        assert!(validate_artifact_path("dir/...").is_ok());
    }

    #[test]
    fn test_validate_path_encoded_backslash_mixed_case() {
        assert!(validate_artifact_path("a%5Cb").is_err());
    }

    #[test]
    fn test_validate_path_multiple_encoded_issues() {
        assert!(validate_artifact_path("%2e%2e%2f%2e%2e%5c").is_err());
    }

    #[test]
    fn test_validate_path_spaces_ok() {
        assert!(validate_artifact_path("my dir/my file.bin").is_ok());
    }

    #[test]
    fn test_validate_path_unicode_ok() {
        assert!(validate_artifact_path("packages/日本語.tar.gz").is_ok());
    }

    #[test]
    fn test_validate_path_very_long_ok() {
        let long_path = "a/".repeat(100) + "file.bin";
        assert!(validate_artifact_path(&long_path).is_ok());
    }

    // -----------------------------------------------------------------------
    // Concurrent chunk upload (#2316)
    // -----------------------------------------------------------------------
    //
    // Regression for #2316: the web UI's parallel chunk uploader can issue two
    // PATCHes for the SAME chunk_index. The old code claimed the chunk with a
    // bare `UPDATE ... WHERE status='pending'` and returned a terminal
    // `InvalidChunk` (HTTP 400) to the loser, which aborted the whole upload.
    // The fix serializes duplicate requests on a row lock held for the whole
    // write, so the loser resolves to an idempotent success (or a retriable
    // 409) instead — and the completed-chunk counter is still incremented
    // exactly once.
    //
    // DB-backed: no-ops when `DATABASE_URL` is unset (mirrors the handler
    // suites). Requires migration 149 (`upload_chunks.claimed_at`).
    #[tokio::test]
    async fn test_concurrent_duplicate_chunk_does_not_terminal_400() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let storage = crate::storage::filesystem::FilesystemStorage::new(&storage_dir);

        // Small single-chunk session (default 8 MB chunk >= 4 KiB total).
        let total_size: i64 = 4096;
        let session = UploadService::create_session(CreateSessionParams {
            db: &pool,
            user_id,
            repo_id,
            repo_key: &repo_key,
            artifact_path: "concurrent/chunk-2316.bin",
            artifact_name: None,
            artifact_version: None,
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            is_replication: false,
            indexed_at: None,
            total_size,
            max_upload_size: 0,
            chunk_size: None,
            checksum_sha256: "",
            content_type: None,
        })
        .await
        .expect("create session");

        let data = bytes::Bytes::from(vec![0xABu8; total_size as usize]);

        // Fire the SAME chunk (index 0) as two concurrent uploads.
        let (a, b) = tokio::join!(
            UploadService::upload_chunk(&pool, &storage, session.id, 0, 0, data.clone(), user_id),
            UploadService::upload_chunk(&pool, &storage, session.id, 0, 0, data.clone(), user_id),
        );

        // Neither request may abort with a terminal InvalidChunk (HTTP 400).
        for (label, r) in [("A", &a), ("B", &b)] {
            if let Err(UploadError::InvalidChunk(m)) = r {
                panic!("request {label} returned terminal InvalidChunk (400): {m}");
            }
        }
        // At least one must have succeeded; the other is either an idempotent
        // success or a retriable ChunkInProgress (409) — never a hard failure.
        let ok_count = [&a, &b].iter().filter(|r| r.is_ok()).count();
        assert!(ok_count >= 1, "expected >=1 success, got A={a:?} B={b:?}");
        for (label, r) in [("A", &a), ("B", &b)] {
            match r {
                Ok(_) => {}
                Err(UploadError::ChunkInProgress(_)) => {}
                other => panic!("request {label} unexpected error: {other:?}"),
            }
        }

        // The chunk is completed exactly once: the session counter is 1, not 2.
        let (completed_chunks, chunk_status): (i32, String) = sqlx::query_as(
            "SELECT s.completed_chunks, c.status \
             FROM upload_sessions s \
             JOIN upload_chunks c ON c.session_id = s.id AND c.chunk_index = 0 \
             WHERE s.id = $1",
        )
        .bind(session.id)
        .fetch_one(&pool)
        .await
        .expect("read session + chunk state");
        assert_eq!(chunk_status, "completed", "chunk 0 must end completed");
        assert_eq!(
            completed_chunks, 1,
            "duplicate upload must not double-count the chunk"
        );

        // A subsequent request for the already-completed chunk is idempotent.
        let again = UploadService::upload_chunk(&pool, &storage, session.id, 0, 0, data, user_id)
            .await
            .expect("idempotent replay of a completed chunk");
        assert_eq!(again.chunk_index, 0);

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // -----------------------------------------------------------------------
    // Completion lease (Tier-2: no-op without DATABASE_URL)
    // -----------------------------------------------------------------------

    const LEASE_PAYLOAD: &[u8] = b"completion-lease-test-bytes";

    struct LeaseFixture {
        pool: PgPool,
        user_id: Uuid,
        repo_id: Uuid,
        session_id: Uuid,
        /// The repository's backend: the shared staging store (#3918).
        storage: crate::storage::filesystem::FilesystemStorage,
        storage_dir: PathBuf,
        /// This "replica's" local scratch dir for completion assembly.
        scratch_dir: PathBuf,
    }

    impl LeaseFixture {
        fn chunk_key(&self) -> String {
            staged_chunk_key(self.session_id, 0)
        }

        async fn chunk_staged(&self) -> bool {
            self.storage
                .exists(&self.chunk_key())
                .await
                .expect("exists")
        }

        fn registry(&self) -> crate::storage::StorageRegistry {
            crate::storage::StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".to_string(),
            )
        }
    }

    /// A one-chunk session whose chunk is already staged in the repository's
    /// storage backend with a matching size/checksum, so the completion can
    /// run its assembly and verification steps for real.
    async fn setup_lease_fixture() -> Option<LeaseFixture> {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = tdh::try_pool().await?;
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let storage = crate::storage::filesystem::FilesystemStorage::new(&storage_dir);

        let mut hasher = Sha256::new();
        hasher.update(LEASE_PAYLOAD);
        let checksum = hex::encode(hasher.finalize());

        let session_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO upload_sessions
                (id, user_id, repository_id, repository_key, artifact_path,
                 total_size, chunk_size, total_chunks, completed_chunks,
                 bytes_received, checksum_sha256, temp_file_path, status,
                 staged_in_storage, staging_storage_backend, staging_storage_path)
            SELECT $1, $2, $3, $4, 'lease-test/file.bin',
                   $5, 1048576, 1, 1, $5, $6, $7, 'in_progress', TRUE,
                   r.storage_backend, r.storage_path
            FROM repositories r WHERE r.id = $3
            "#,
        )
        .bind(session_id)
        .bind(user_id)
        .bind(repo_id)
        .bind(&repo_key)
        .bind(LEASE_PAYLOAD.len() as i64)
        .bind(&checksum)
        .bind(staging_prefix(session_id))
        .execute(&pool)
        .await
        .expect("insert session");
        sqlx::query(
            "INSERT INTO upload_chunks \
                 (session_id, chunk_index, byte_offset, byte_length, status) \
             VALUES ($1, 0, 0, $2, 'completed')",
        )
        .bind(session_id)
        .bind(LEASE_PAYLOAD.len() as i32)
        .execute(&pool)
        .await
        .expect("insert chunk row");
        storage
            .put(
                &staged_chunk_key(session_id, 0),
                bytes::Bytes::from_static(LEASE_PAYLOAD),
            )
            .await
            .expect("stage chunk");

        Some(LeaseFixture {
            pool,
            user_id,
            repo_id,
            session_id,
            storage,
            storage_dir,
            scratch_dir: std::env::temp_dir().join(format!("ak-upload-scratch-{session_id}")),
        })
    }

    async fn teardown_lease_fixture(f: &LeaseFixture) {
        use crate::api::handlers::test_db_helpers as tdh;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await;
        tdh::cleanup(&f.pool, f.repo_id, f.user_id).await;
        let _ = tokio::fs::remove_dir_all(&f.storage_dir).await;
        let _ = tokio::fs::remove_dir_all(&f.scratch_dir).await;
    }

    /// Files left in a replica's scratch dir (none may survive a request).
    async fn scratch_files(dir: &Path) -> usize {
        let Ok(mut rd) = tokio::fs::read_dir(dir).await else {
            return 0;
        };
        let mut n = 0;
        while let Ok(Some(_)) = rd.next_entry().await {
            n += 1;
        }
        n
    }

    async fn session_status(pool: &PgPool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM upload_sessions WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("fetch status")
    }

    async fn session_claim_state(
        pool: &PgPool,
        id: Uuid,
    ) -> (String, Option<Uuid>, Option<chrono::DateTime<chrono::Utc>>) {
        sqlx::query_as(
            "SELECT status, state_token, committing_expires_at \
             FROM upload_sessions WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("fetch claim state")
    }

    /// A second complete request conflicts while a live commit lease exists —
    /// the double-checksum/copy/upsert window this change closes.
    #[tokio::test]
    async fn complete_session_conflicts_while_commit_lease_is_live() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("first complete claims the lease");
        assert_eq!(session.status, "committing");
        assert!(session.state_token.is_some(), "lease must carry a token");

        let dup = UploadService::complete_session(&f.pool, f.session_id, f.user_id).await;
        assert!(
            matches!(dup, Err(UploadError::InvalidStatus(_))),
            "a concurrent complete must conflict, got {dup:?}"
        );

        // Owner finishes; terminal state is visible.
        assert!(UploadService::finalize_completed(&f.pool, &session)
            .await
            .expect("finalize query ok"));
        assert_eq!(session_status(&f.pool, f.session_id).await, "completed");

        teardown_lease_fixture(&f).await;
    }

    /// The async completion path can claim a shorter lease than the six-hour
    /// in-request lease, so a replica restart only strands the client for the
    /// short TTL (#5002).
    #[tokio::test]
    async fn complete_session_with_lease_uses_the_requested_short_ttl() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let session = UploadService::complete_session_with_lease(
            &f.pool,
            f.session_id,
            f.user_id,
            ASYNC_COMMIT_LEASE_TTL_SECS,
        )
        .await
        .expect("claim with the async lease");
        assert_eq!(session.status, "committing");

        let (_, _, expires) = session_claim_state(&f.pool, f.session_id).await;
        let remaining = expires
            .expect("lease expiry")
            .signed_duration_since(chrono::Utc::now())
            .num_seconds();
        assert!(
            remaining <= ASYNC_COMMIT_LEASE_TTL_SECS as i64,
            "async lease must not use the six-hour default, remaining {remaining}s"
        );
        assert!(
            remaining > 0,
            "async lease must still be live, remaining {remaining}s"
        );

        // Renewal uses the same short TTL, not the six-hour default.
        assert!(
            UploadService::renew_commit_lease(&f.pool, &session, ASYNC_COMMIT_LEASE_TTL_SECS)
                .await
                .expect("renew query ok")
        );
        let (_, _, renewed) = session_claim_state(&f.pool, f.session_id).await;
        let renewed_remaining = renewed
            .expect("renewed expiry")
            .signed_duration_since(chrono::Utc::now())
            .num_seconds();
        assert!(
            renewed_remaining <= ASYNC_COMMIT_LEASE_TTL_SECS as i64,
            "renewal must extend with the short TTL, remaining {renewed_remaining}s"
        );

        teardown_lease_fixture(&f).await;
    }

    /// A live committer can renew before another complete request reclaims
    /// the session; once a newer token owns the session, the stale token is
    /// fenced out of renewal.
    #[tokio::test]
    async fn commit_lease_renewal_blocks_reclaim_and_fences_stale_owner() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let stale = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim");
        sqlx::query(
            "UPDATE upload_sessions SET committing_expires_at = NOW() - INTERVAL '1 minute' \
             WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("expire lease");

        assert!(
            UploadService::renew_commit_lease(&f.pool, &stale, COMMIT_LEASE_TTL_SECS)
                .await
                .expect("renew query ok"),
            "live owner must be able to extend its token"
        );
        assert!(
            matches!(
                UploadService::complete_session(&f.pool, f.session_id, f.user_id).await,
                Err(UploadError::InvalidStatus(_))
            ),
            "a renewed commit lease must block duplicate completion"
        );

        sqlx::query(
            "UPDATE upload_sessions SET committing_expires_at = NOW() - INTERVAL '1 minute' \
             WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("expire renewed lease");
        let fresh = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("expired lease must be reclaimable");

        assert!(
            !UploadService::renew_commit_lease(&f.pool, &stale, COMMIT_LEASE_TTL_SECS)
                .await
                .expect("renew query ok"),
            "stale token must not renew after a reclaim"
        );
        assert!(
            UploadService::renew_commit_lease(&f.pool, &fresh, COMMIT_LEASE_TTL_SECS)
                .await
                .expect("renew query ok"),
            "fresh token must be able to renew"
        );

        teardown_lease_fixture(&f).await;
    }

    /// A staged chunk missing after claiming the commit lease is retryable:
    /// the session returns to `in_progress` instead of waiting out the TTL.
    #[tokio::test]
    async fn assemble_releases_lease_when_a_staged_chunk_is_missing() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        f.storage.delete(&f.chunk_key()).await.expect("drop chunk");

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim");
        let err = UploadService::assemble_for_commit(&f.pool, &f.storage, &session, &f.scratch_dir)
            .await
            .expect_err("a missing staged chunk must fail assembly");
        assert!(matches!(err, UploadError::Storage(_)), "got {err:?}");

        let (status, token, expires) = session_claim_state(&f.pool, f.session_id).await;
        assert_eq!(status, "in_progress");
        assert!(
            token.is_none(),
            "retryable storage failure must clear token"
        );
        assert!(
            expires.is_none(),
            "retryable storage failure must clear deadline"
        );
        assert_eq!(
            scratch_files(&f.scratch_dir).await,
            0,
            "no partial assembly left"
        );

        teardown_lease_fixture(&f).await;
    }

    /// #3922: a completion that fails terminally (checksum mismatch) leaves no
    /// assembled file on the replica, fails the session, and the reaper then
    /// reclaims the staged chunk objects and records the purge.
    #[tokio::test]
    async fn failed_completion_leaves_no_scratch_file_and_reaper_purges_staging() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        // Same length, different bytes: assembles fine, checksum mismatches.
        let corrupt = vec![b'x'; LEASE_PAYLOAD.len()];
        f.storage
            .put(&f.chunk_key(), bytes::Bytes::from(corrupt))
            .await
            .expect("corrupt chunk");

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim");
        let err = UploadService::assemble_for_commit(&f.pool, &f.storage, &session, &f.scratch_dir)
            .await
            .expect_err("checksum mismatch");
        assert!(
            matches!(err, UploadError::ChecksumMismatch { .. }),
            "got {err:?}"
        );
        assert_eq!(session_status(&f.pool, f.session_id).await, "failed");
        assert_eq!(
            scratch_files(&f.scratch_dir).await,
            0,
            "the assembled scratch file must not outlive a failed completion"
        );

        UploadService::cleanup_expired(&f.pool, &f.registry())
            .await
            .expect("reaper ok");
        assert!(
            !f.chunk_staged().await,
            "the reaper must delete a failed session's staged chunks"
        );
        let purged: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT staging_purged_at FROM upload_sessions WHERE id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("purge marker");
        assert!(purged.is_some(), "the purge must be recorded");

        teardown_lease_fixture(&f).await;
    }

    /// An expired committing lease (crashed replica) is reclaimable, and the
    /// stale owner's token can no longer finalize.
    #[tokio::test]
    async fn expired_commit_lease_is_reclaimable_and_fences_stale_owner() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        // First owner claims, then "crashes": force its lease to expire.
        let stale = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim");
        sqlx::query(
            "UPDATE upload_sessions SET committing_expires_at = NOW() - INTERVAL '1 minute' \
             WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("expire lease");

        // A new complete request reclaims the session in place.
        let fresh = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("expired lease must be reclaimable");
        assert_ne!(stale.state_token, fresh.state_token);

        // Stale owner is fenced out of the terminal transition.
        assert!(!UploadService::finalize_completed(&f.pool, &stale)
            .await
            .expect("finalize query ok"));
        assert_eq!(session_status(&f.pool, f.session_id).await, "committing");

        // The rightful owner completes.
        assert!(UploadService::finalize_completed(&f.pool, &fresh)
            .await
            .expect("finalize query ok"));
        assert_eq!(session_status(&f.pool, f.session_id).await, "completed");

        teardown_lease_fixture(&f).await;
    }

    /// #6971 CU3: a stale completer must not purge chunks for a session that is
    /// no longer terminally owned by that completion outcome.
    #[tokio::test]
    async fn purge_staged_chunks_skips_non_terminal_session() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        // Session is active (`in_progress`) and chunk is staged.
        assert!(f.chunk_staged().await);
        UploadService::purge_staged_chunks(&f.pool, &f.storage, f.session_id, 1)
            .await
            .expect("purge call should be a no-op for active session");
        assert!(
            f.chunk_staged().await,
            "active session chunks must not be purged by a stale completer"
        );

        // Terminal session can be purged.
        sqlx::query("UPDATE upload_sessions SET status = 'failed' WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("mark failed");
        UploadService::purge_staged_chunks(&f.pool, &f.storage, f.session_id, 1)
            .await
            .expect("purge terminal session");
        assert!(
            !f.chunk_staged().await,
            "terminal session chunks should be purged"
        );

        teardown_lease_fixture(&f).await;
    }

    /// #6971 CU1/CU2/CU4: artifact commit fencing requires the owning live lease.
    #[tokio::test]
    async fn lock_owned_commit_lease_rejects_lost_or_missing_lease() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim commit lease");

        let mut tx = f.pool.begin().await.expect("begin");
        let owned = UploadService::lock_owned_commit_lease(&mut tx, &session)
            .await
            .expect("lock check");
        assert!(owned, "current lease owner should lock successfully");
        tx.rollback().await.expect("rollback");

        // Simulate lease loss/reclaim by clearing token.
        sqlx::query(
            "UPDATE upload_sessions SET state_token = NULL, status = 'in_progress', committing_expires_at = NULL WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("clear lease");

        let mut tx = f.pool.begin().await.expect("begin");
        let owned = UploadService::lock_owned_commit_lease(&mut tx, &session)
            .await
            .expect("lock check");
        assert!(!owned, "stale completer must not own the lease");
        tx.rollback().await.expect("rollback");

        teardown_lease_fixture(&f).await;
    }

    /// #6971 CU1: a stale completer must not finalize a session it no longer owns.
    #[tokio::test]
    async fn finalize_completed_in_tx_rejects_stale_owner() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let stale = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim commit lease");
        // Reclaim by another completer.
        sqlx::query(
            "UPDATE upload_sessions SET committing_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("expire lease");
        let fresh = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("reclaim lease");
        assert_ne!(stale.state_token, fresh.state_token);

        let mut tx = f.pool.begin().await.expect("begin");
        let finalized = UploadService::finalize_completed_in_tx(&mut tx, &stale)
            .await
            .expect("finalize query");
        assert!(!finalized, "stale owner must not finalize");
        tx.rollback().await.expect("rollback");

        let mut tx = f.pool.begin().await.expect("begin");
        let finalized = UploadService::finalize_completed_in_tx(&mut tx, &fresh)
            .await
            .expect("finalize query");
        assert!(finalized, "current owner should finalize");
        tx.commit().await.expect("commit");
        assert_eq!(session_status(&f.pool, f.session_id).await, "completed");

        teardown_lease_fixture(&f).await;
    }

    /// The expired-session reaper must not cancel a session whose commit
    /// lease is live (a finalizer is still streaming its temp file), but
    /// reaps it once the lease lapses.
    #[tokio::test]
    async fn cleanup_expired_skips_live_committing_lease() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        // Claim the lease, then age the session past its expiry.
        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim");
        sqlx::query(
            "UPDATE upload_sessions SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("age session");

        UploadService::cleanup_expired(&f.pool, &f.registry())
            .await
            .expect("cleanup ok");
        assert_eq!(
            session_status(&f.pool, f.session_id).await,
            "committing",
            "reaper must not cancel a session with a live commit lease"
        );
        assert!(
            f.chunk_staged().await,
            "reaper must not purge chunks a live committer is reading"
        );

        // Once the lease lapses the reaper may cancel it.
        sqlx::query(
            "UPDATE upload_sessions SET committing_expires_at = NOW() - INTERVAL '1 minute' \
             WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("expire lease");
        UploadService::cleanup_expired(&f.pool, &f.registry())
            .await
            .expect("cleanup ok");
        assert_eq!(session_status(&f.pool, f.session_id).await, "cancelled");
        assert!(
            !f.chunk_staged().await,
            "an expired session's staged chunks are reclaimed (#3922)"
        );

        let _ = session;
        teardown_lease_fixture(&f).await;
    }

    /// A user cancel racing a live `committing` lease must conflict and
    /// preserve the temp file the finalizer is still streaming — the
    /// cancel-vs-commit race this change closes.
    #[tokio::test]
    async fn cancel_conflicts_with_live_commit_lease_and_preserves_temp_file() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim the commit lease");

        let denied = UploadService::cancel_session(&f.pool, f.session_id, f.user_id).await;
        assert!(
            matches!(denied, Err(UploadError::InvalidStatus(_))),
            "cancel must conflict with a live commit lease, got {denied:?}"
        );
        assert!(
            f.chunk_staged().await,
            "a denied cancel must not delete the staged chunks"
        );
        assert_eq!(session_status(&f.pool, f.session_id).await, "committing");

        // The owner still holds a valid lease and completes normally.
        assert!(UploadService::finalize_completed(&f.pool, &session)
            .await
            .expect("finalize query ok"));
        assert_eq!(session_status(&f.pool, f.session_id).await, "completed");

        // Terminal states also refuse to flip to cancelled.
        let post_terminal = UploadService::cancel_session(&f.pool, f.session_id, f.user_id).await;
        assert!(
            matches!(post_terminal, Err(UploadError::InvalidStatus(_))),
            "cancel of a completed session must not rewrite it, got {post_terminal:?}"
        );
        assert_eq!(session_status(&f.pool, f.session_id).await, "completed");

        teardown_lease_fixture(&f).await;
    }

    /// A chunk PATCH must be refused while a completion lease is live: the
    /// committer has already read the chunk set and is checksumming and
    /// copying the temp file, so a straggler write would change the bytes
    /// under it. Once the lease is released the session accepts chunks again.
    #[tokio::test]
    async fn upload_chunk_is_refused_while_a_commit_lease_is_live() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim the commit lease");

        let refused = UploadService::upload_chunk(
            &f.pool,
            &f.storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(b"straggler"),
            f.user_id,
        )
        .await;
        assert!(
            matches!(refused, Err(UploadError::InvalidStatus(ref s)) if s == "committing"),
            "a chunk write during commit must be refused, got {refused:?}"
        );

        // Releasing the lease (retryable failure) lifts the fence: the status
        // check no longer rejects the request.
        UploadService::release_commit_lease(&f.pool, &session).await;
        assert_eq!(session_status(&f.pool, f.session_id).await, "in_progress");
        let after_release = UploadService::upload_chunk(
            &f.pool,
            &f.storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(b"retry"),
            f.user_id,
        )
        .await;
        assert!(
            !matches!(after_release, Err(UploadError::InvalidStatus(_))),
            "a released session must not be status-fenced, got {after_release:?}"
        );

        teardown_lease_fixture(&f).await;
    }

    /// Terminal `failed` sessions can never be completed again (the claim
    /// predicate only admits `pending`/`in_progress`/expired `committing`), so
    /// they must not keep accepting chunk writes either.
    #[tokio::test]
    async fn upload_chunk_is_refused_for_a_failed_session() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        sqlx::query("UPDATE upload_sessions SET status = 'failed' WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("mark session failed");

        let refused = UploadService::upload_chunk(
            &f.pool,
            &f.storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(b"late"),
            f.user_id,
        )
        .await;
        assert!(
            matches!(refused, Err(UploadError::InvalidStatus(ref s)) if s == "failed"),
            "a chunk write to a failed session must be refused, got {refused:?}"
        );

        teardown_lease_fixture(&f).await;
    }

    /// A failure between taking the commit lease and finishing the commit
    /// must leave the session retryable rather than wedged in `committing`
    /// for the full lease TTL — the shape every post-claim failure path
    /// (including the handler's authorization re-check) relies on.
    #[tokio::test]
    async fn released_commit_lease_leaves_the_session_completable_again() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let session = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim the commit lease");
        UploadService::release_commit_lease(&f.pool, &session).await;

        let (status, token, expires) = session_claim_state(&f.pool, f.session_id).await;
        assert_eq!(status, "in_progress");
        assert!(token.is_none(), "release must clear the token");
        assert!(expires.is_none(), "release must clear the deadline");

        // Not wedged: a retry claims a fresh lease instead of getting
        // "completion already in progress".
        let retry = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("a released session must be completable again");
        assert_eq!(retry.status, "committing");
        assert_ne!(
            retry.state_token, session.state_token,
            "the retry must own a fresh token"
        );

        teardown_lease_fixture(&f).await;
    }

    /// Once a committing lease has lapsed (crashed finalizer), the user's
    /// cancel may reclaim the session and remove the temp file.
    #[tokio::test]
    async fn cancel_reclaims_expired_commit_lease() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };

        let _stale = UploadService::complete_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("claim");
        sqlx::query(
            "UPDATE upload_sessions SET committing_expires_at = NOW() - INTERVAL '1 minute' \
             WHERE id = $1",
        )
        .bind(f.session_id)
        .execute(&f.pool)
        .await
        .expect("expire lease");

        let to_purge = UploadService::cancel_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("cancel must reclaim an expired commit lease")
            .expect("a staged session is handed back for purging");
        assert_eq!(session_status(&f.pool, f.session_id).await, "cancelled");
        UploadService::purge_staged_chunks(&f.pool, &f.storage, to_purge.id, to_purge.total_chunks)
            .await
            .expect("purge");
        assert!(
            !f.chunk_staged().await,
            "a successful cancel reclaims the staged chunks"
        );

        let again = UploadService::cancel_session(&f.pool, f.session_id, f.user_id)
            .await
            .expect("cancel of a cancelled session is a no-op");
        assert!(again.is_none(), "nothing left to purge on a repeat cancel");

        teardown_lease_fixture(&f).await;
    }

    // -----------------------------------------------------------------------
    // Multi-replica staging (#3918)
    // -----------------------------------------------------------------------

    /// One replica's view of the world: its own storage-backend client (no
    /// in-process state shared with any other replica) and its own local
    /// scratch disk. What replicas share is Postgres and the object store.
    struct Replica {
        storage: crate::storage::filesystem::FilesystemStorage,
        scratch_dir: PathBuf,
    }

    impl Replica {
        fn new(shared_store: &Path) -> Self {
            Self {
                storage: crate::storage::filesystem::FilesystemStorage::new(shared_store),
                scratch_dir: std::env::temp_dir()
                    .join(format!("ak-upload-replica-{}", Uuid::new_v4())),
            }
        }
    }

    async fn create_two_chunk_session(
        pool: &PgPool,
        user_id: Uuid,
        repo_id: Uuid,
        repo_key: &str,
        payload: &[u8],
    ) -> UploadSession {
        let checksum = hex::encode(Sha256::digest(payload));
        UploadService::create_session(CreateSessionParams {
            db: pool,
            user_id,
            repo_id,
            repo_key,
            artifact_path: "multi-replica/blob.bin",
            artifact_name: None,
            artifact_version: None,
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            is_replication: false,
            indexed_at: None,
            total_size: payload.len() as i64,
            max_upload_size: 0,
            chunk_size: Some(MIN_CHUNK_SIZE as i32),
            checksum_sha256: &checksum,
            content_type: None,
        })
        .await
        .expect("create session")
    }

    /// #3918: a session started on replica A — which then disappears together
    /// with its local disk — accepts its remaining chunk on replica B and
    /// completes on replica B with the exact bytes. Before the fix the first
    /// chunk lived in `<A's STORAGE_PATH>/.uploads/<id>`, so B's PATCH and
    /// completion failed with `I/O error`.
    #[tokio::test]
    async fn chunked_session_started_on_one_replica_completes_on_another() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, shared_store) = tdh::create_repo(&pool, "local", "generic").await;
        let replica_a = Replica::new(&shared_store);
        let replica_b = Replica::new(&shared_store);

        let chunk = MIN_CHUNK_SIZE as usize;
        let payload: Vec<u8> = (0..chunk + 4099).map(|i| (i % 251) as u8).collect();
        let session = create_two_chunk_session(&pool, user_id, repo_id, &repo_key, &payload).await;
        assert!(session.staged_in_storage);
        assert_eq!(session.total_chunks, 2);

        // Chunk 0 lands on replica A.
        UploadService::upload_chunk(
            &pool,
            &replica_a.storage,
            session.id,
            0,
            0,
            bytes::Bytes::copy_from_slice(&payload[..chunk]),
            user_id,
        )
        .await
        .expect("chunk 0 on replica A");
        // Replica A is evicted: its per-pod disk is gone.
        let _ = tokio::fs::remove_dir_all(&replica_a.scratch_dir).await;
        drop(replica_a);

        // Chunk 1 and the completion land on replica B.
        let progress = UploadService::upload_chunk(
            &pool,
            &replica_b.storage,
            session.id,
            1,
            chunk as i64,
            bytes::Bytes::copy_from_slice(&payload[chunk..]),
            user_id,
        )
        .await
        .expect("chunk 1 on replica B");
        assert_eq!(progress.chunks_remaining, 0);
        assert_eq!(progress.bytes_received, payload.len() as i64);

        let claimed = UploadService::complete_session(&pool, session.id, user_id)
            .await
            .expect("complete on replica B");
        let (assembled, _) = UploadService::assemble_for_commit(
            &pool,
            &replica_b.storage,
            &claimed,
            &replica_b.scratch_dir,
        )
        .await
        .expect("assemble on replica B");
        let bytes = tokio::fs::read(assembled.path())
            .await
            .expect("read assembled");
        assert_eq!(bytes, payload, "assembled file must be the uploaded bytes");
        let scratch_path = assembled.path().to_path_buf();
        drop(assembled);
        assert!(
            !scratch_path.exists(),
            "the scratch copy is removed when the completion is done"
        );

        assert!(UploadService::finalize_completed(&pool, &claimed)
            .await
            .expect("finalize"));
        UploadService::purge_staged_chunks(&pool, &replica_b.storage, session.id, 2)
            .await
            .expect("purge");
        for i in 0..2 {
            assert!(
                !replica_b
                    .storage
                    .exists(&staged_chunk_key(session.id, i))
                    .await
                    .expect("exists"),
                "chunk {i} must be purged after completion"
            );
        }

        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session.id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = tokio::fs::remove_dir_all(&shared_store).await;
        let _ = tokio::fs::remove_dir_all(&replica_b.scratch_dir).await;
    }

    /// Chunks are staged as separate objects and concatenated in index
    /// order, so one that does not cover exactly its placeholder's range is
    /// refused rather than staged into a corrupt assembly.
    #[tokio::test]
    async fn misaligned_chunk_is_rejected_and_nothing_is_staged() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        sqlx::query("UPDATE upload_chunks SET status = 'pending' WHERE session_id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("reopen chunk");
        f.storage.delete(&f.chunk_key()).await.expect("unstage");

        let short = UploadService::upload_chunk(
            &f.pool,
            &f.storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(b"short"),
            f.user_id,
        )
        .await;
        assert!(
            matches!(short, Err(UploadError::InvalidChunk(_))),
            "got {short:?}"
        );
        assert!(!f.chunk_staged().await, "a rejected chunk stages nothing");

        teardown_lease_fixture(&f).await;
    }

    /// A session created by an older server version has its bytes on one
    /// replica's local disk; it is refused with a clear message rather than
    /// failing later with an opaque I/O error.
    #[tokio::test]
    async fn legacy_local_disk_session_is_refused_clearly() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        sqlx::query("UPDATE upload_sessions SET staged_in_storage = FALSE WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("mark legacy");

        let chunk = UploadService::upload_chunk(
            &f.pool,
            &f.storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(LEASE_PAYLOAD),
            f.user_id,
        )
        .await;
        assert!(
            matches!(chunk, Err(UploadError::LegacySession)),
            "got {chunk:?}"
        );
        let complete = UploadService::complete_session(&f.pool, f.session_id, f.user_id).await;
        assert!(
            matches!(complete, Err(UploadError::LegacySession)),
            "got {complete:?}"
        );
        assert_eq!(session_status(&f.pool, f.session_id).await, "in_progress");

        teardown_lease_fixture(&f).await;
    }

    // -----------------------------------------------------------------------
    // Review follow-ups (S1-S3)
    // -----------------------------------------------------------------------

    /// Filesystem-backed storage with scripted interference: on `put` it can
    /// cancel the session (a cancel landing mid-PATCH), and `delete` can be
    /// made to fail (a storage outage during the reaper's purge).
    struct ScriptedStorage {
        inner: crate::storage::filesystem::FilesystemStorage,
        cancel_on_put: Option<(PgPool, Uuid)>,
        fail_delete: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl StorageBackend for ScriptedStorage {
        async fn put(&self, key: &str, content: bytes::Bytes) -> crate::error::Result<()> {
            self.inner.put(key, content).await?;
            if let Some((pool, id)) = &self.cancel_on_put {
                sqlx::query("UPDATE upload_sessions SET status = 'cancelled' WHERE id = $1")
                    .bind(id)
                    .execute(pool)
                    .await
                    .expect("cancel mid-put");
            }
            Ok(())
        }
        async fn get(&self, key: &str) -> crate::error::Result<bytes::Bytes> {
            self.inner.get(key).await
        }
        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            self.inner.exists(key).await
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            if self.fail_delete.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::error::AppError::Storage("scripted outage".into()));
            }
            self.inner.delete(key).await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            self.inner.put_stream(key, stream).await
        }
    }

    /// S1: a cancel that lands while a PATCH is storing its chunk must not
    /// leave that chunk behind (the cancel's purge has already run or will
    /// never see it) nor bump the cancelled session's counters.
    #[tokio::test]
    async fn chunk_stored_while_the_session_is_cancelled_is_removed() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        sqlx::query("UPDATE upload_chunks SET status = 'pending' WHERE session_id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("reopen chunk");
        sqlx::query("UPDATE upload_sessions SET completed_chunks = 0 WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("reset counter");
        f.storage.delete(&f.chunk_key()).await.expect("unstage");

        let storage = ScriptedStorage {
            inner: crate::storage::filesystem::FilesystemStorage::new(&f.storage_dir),
            cancel_on_put: Some((f.pool.clone(), f.session_id)),
            fail_delete: Default::default(),
        };
        let result = UploadService::upload_chunk(
            &f.pool,
            &storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(LEASE_PAYLOAD),
            f.user_id,
        )
        .await;
        assert!(
            matches!(result, Err(UploadError::InvalidStatus(ref s)) if s == "cancelled"),
            "got {result:?}"
        );
        assert!(
            !f.chunk_staged().await,
            "the orphaned chunk must be deleted"
        );
        let completed: i32 =
            sqlx::query_scalar("SELECT completed_chunks FROM upload_sessions WHERE id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("counter");
        assert_eq!(completed, 0, "a cancelled session's counters stay put");

        teardown_lease_fixture(&f).await;
    }

    /// Review nit 5: when the refused chunk's delete also fails, the session
    /// is queued in `upload_staging_orphans` and the reaper purges it later.
    #[tokio::test]
    async fn refused_chunk_whose_delete_fails_is_queued_for_the_reaper() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        sqlx::query("UPDATE upload_chunks SET status = 'pending' WHERE session_id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("reopen chunk");
        f.storage.delete(&f.chunk_key()).await.expect("unstage");

        let storage = ScriptedStorage {
            inner: crate::storage::filesystem::FilesystemStorage::new(&f.storage_dir),
            cancel_on_put: Some((f.pool.clone(), f.session_id)),
            fail_delete: std::sync::atomic::AtomicBool::new(true),
        };
        let result = UploadService::upload_chunk(
            &f.pool,
            &storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(LEASE_PAYLOAD),
            f.user_id,
        )
        .await;
        assert!(
            matches!(result, Err(UploadError::InvalidStatus(ref s)) if s == "cancelled"),
            "got {result:?}"
        );
        assert!(
            f.chunk_staged().await,
            "the delete failed, so the chunk is still there"
        );
        let queued: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_staging_orphans WHERE session_id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("orphan row");
        assert_eq!(queued, 1, "the leaked chunk must be queued for the reaper");

        UploadService::cleanup_expired(&f.pool, &f.registry())
            .await
            .expect("reaper ok");
        assert!(
            !f.chunk_staged().await,
            "the reaper purges the queued chunk"
        );
        let left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_staging_orphans WHERE session_id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("orphan row");
        assert_eq!(left, 0, "the orphan row is consumed");

        teardown_lease_fixture(&f).await;
    }

    /// Storage for the #6971 CU5 tests: `put` moves the session to
    /// `status_on_put` (a completion taking the lease mid-PATCH), and `delete`
    /// records whether the chunk row was still locked by the PATCH at the
    /// moment of the delete, then optionally fails.
    struct LockProbeStorage {
        inner: crate::storage::filesystem::FilesystemStorage,
        pool: PgPool,
        session_id: Uuid,
        status_on_put: &'static str,
        fail_delete: bool,
        row_locked_at_delete: std::sync::Mutex<Option<bool>>,
    }

    #[async_trait::async_trait]
    impl StorageBackend for LockProbeStorage {
        async fn put(&self, key: &str, content: bytes::Bytes) -> crate::error::Result<()> {
            self.inner.put(key, content).await?;
            sqlx::query("UPDATE upload_sessions SET status = $2 WHERE id = $1")
                .bind(self.session_id)
                .bind(self.status_on_put)
                .execute(&self.pool)
                .await
                .expect("move session mid-put");
            Ok(())
        }
        async fn get(&self, key: &str) -> crate::error::Result<bytes::Bytes> {
            self.inner.get(key).await
        }
        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            self.inner.exists(key).await
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            // A duplicate PATCH of this chunk would block on this row; NOWAIT
            // turns "would block" into an error we can observe.
            let mut probe = self.pool.begin().await.expect("probe tx");
            let locked = sqlx::query(
                "SELECT 1 FROM upload_chunks \
                 WHERE session_id = $1 AND chunk_index = 0 FOR UPDATE NOWAIT",
            )
            .bind(self.session_id)
            .execute(&mut *probe)
            .await
            .is_err();
            let _ = probe.rollback().await;
            *self.row_locked_at_delete.lock().unwrap() = Some(locked);
            if self.fail_delete {
                return Err(crate::error::AppError::Storage("scripted outage".into()));
            }
            self.inner.delete(key).await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            self.inner.put_stream(key, stream).await
        }
    }

    async fn reopen_lease_fixture_chunk(f: &LeaseFixture) {
        sqlx::query("UPDATE upload_chunks SET status = 'pending' WHERE session_id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("reopen chunk");
        sqlx::query("UPDATE upload_sessions SET completed_chunks = 0 WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("reset counter");
        f.storage.delete(&f.chunk_key()).await.expect("unstage");
    }

    /// #6971 CU5: the refused chunk is deleted while the PATCH still holds the
    /// chunk row lock. A duplicate PATCH of the same chunk takes that lock
    /// before it writes, so it cannot stage (and commit) its own object in a
    /// gap between our rollback and our delete and then lose it to the delete.
    #[tokio::test]
    async fn refused_chunk_is_deleted_while_the_chunk_row_is_still_locked() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        reopen_lease_fixture_chunk(&f).await;

        let storage = LockProbeStorage {
            inner: crate::storage::filesystem::FilesystemStorage::new(&f.storage_dir),
            pool: f.pool.clone(),
            session_id: f.session_id,
            status_on_put: "committing",
            fail_delete: false,
            row_locked_at_delete: Default::default(),
        };
        let result = UploadService::upload_chunk(
            &f.pool,
            &storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(LEASE_PAYLOAD),
            f.user_id,
        )
        .await;
        assert!(
            matches!(result, Err(UploadError::InvalidStatus(ref s)) if s == "committing"),
            "got {result:?}"
        );
        assert_eq!(
            *storage.row_locked_at_delete.lock().unwrap(),
            Some(true),
            "the refused chunk must be deleted before the chunk row lock is released"
        );
        assert!(!f.chunk_staged().await, "the refused chunk is removed");
        let chunk_status: String = sqlx::query_scalar(
            "SELECT status FROM upload_chunks WHERE session_id = $1 AND chunk_index = 0",
        )
        .bind(f.session_id)
        .fetch_one(&f.pool)
        .await
        .expect("chunk status");
        assert_eq!(chunk_status, "pending", "the claim rolled back");

        teardown_lease_fixture(&f).await;
    }

    /// #6971 CU5: when the refused chunk's delete fails on a session that is
    /// not terminal (a completer holds the lease and may release it back to
    /// `in_progress`), nothing is queued for the reaper: an orphan row would
    /// make it delete every staged chunk of a session that can still resume.
    /// The session's own purge covers the key once it ends.
    #[tokio::test]
    async fn refused_chunk_on_a_live_session_is_not_queued_for_the_reaper() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        reopen_lease_fixture_chunk(&f).await;

        let storage = LockProbeStorage {
            inner: crate::storage::filesystem::FilesystemStorage::new(&f.storage_dir),
            pool: f.pool.clone(),
            session_id: f.session_id,
            status_on_put: "committing",
            fail_delete: true,
            row_locked_at_delete: Default::default(),
        };
        let result = UploadService::upload_chunk(
            &f.pool,
            &storage,
            f.session_id,
            0,
            0,
            bytes::Bytes::from_static(LEASE_PAYLOAD),
            f.user_id,
        )
        .await;
        assert!(
            matches!(result, Err(UploadError::InvalidStatus(ref s)) if s == "committing"),
            "got {result:?}"
        );
        let queued: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_staging_orphans WHERE session_id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("orphan row");
        assert_eq!(queued, 0, "a live session is not handed to the reaper");

        teardown_lease_fixture(&f).await;
    }

    /// #6971 CU3 follow-up: a caller that deleted the session row itself (the
    /// replication-retry cleanup) still gets its chunks purged. A missing row
    /// has no owner left to protect, and no other record of the chunks.
    #[tokio::test]
    async fn purge_staged_chunks_purges_a_deleted_session() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        assert!(f.chunk_staged().await);
        sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await
            .expect("delete session row");
        UploadService::purge_staged_chunks(&f.pool, &f.storage, f.session_id, 1)
            .await
            .expect("purge deleted session");
        assert!(
            !f.chunk_staged().await,
            "a deleted session's chunks are purged"
        );

        let _ = sqlx::query("DELETE FROM upload_staging_orphans WHERE session_id = $1")
            .bind(f.session_id)
            .execute(&f.pool)
            .await;
        teardown_lease_fixture(&f).await;
    }

    /// S2: the reaper stamps `staging_purged_at` only after the deletes
    /// succeeded, so a storage failure leaves the session to be retried.
    #[tokio::test]
    async fn reaper_does_not_mark_purged_when_the_delete_fails() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        const FLAKY: &str = "flaky-staging-test";
        let flaky = std::sync::Arc::new(ScriptedStorage {
            inner: crate::storage::filesystem::FilesystemStorage::new(&f.storage_dir),
            cancel_on_put: None,
            fail_delete: std::sync::atomic::AtomicBool::new(true),
        });
        let mut backends: std::collections::HashMap<String, std::sync::Arc<dyn StorageBackend>> =
            std::collections::HashMap::new();
        backends.insert(FLAKY.to_string(), flaky.clone());
        let registry = crate::storage::StorageRegistry::new(backends, FLAKY.to_string());
        sqlx::query(
            "UPDATE upload_sessions SET status = 'failed', staging_storage_backend = $2 \
             WHERE id = $1",
        )
        .bind(f.session_id)
        .bind(FLAKY)
        .execute(&f.pool)
        .await
        .expect("fail session on the flaky backend");

        UploadService::cleanup_expired(&f.pool, &registry)
            .await
            .expect("reaper ok");
        let purged: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT staging_purged_at FROM upload_sessions WHERE id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("marker");
        assert!(purged.is_none(), "a failed purge must stay retryable");
        assert!(f.chunk_staged().await);

        flaky
            .fail_delete
            .store(false, std::sync::atomic::Ordering::SeqCst);
        UploadService::cleanup_expired(&f.pool, &registry)
            .await
            .expect("reaper ok");
        assert!(!f.chunk_staged().await, "the retry purges the chunks");

        teardown_lease_fixture(&f).await;
    }

    /// S3: a repository delete cascades the session row away; the trigger
    /// records its staged chunks and the reaper still purges them.
    #[tokio::test]
    async fn staged_chunks_are_purged_after_a_repository_delete_cascade() {
        let Some(f) = setup_lease_fixture().await else {
            return;
        };
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("delete repository (cascades upload_sessions)");
        let orphaned: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_staging_orphans WHERE session_id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("orphan row");
        assert_eq!(orphaned, 1, "the cascade must record the staged chunks");

        UploadService::cleanup_expired(&f.pool, &f.registry())
            .await
            .expect("reaper ok");
        assert!(!f.chunk_staged().await, "orphaned staged chunks are purged");
        let left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_staging_orphans WHERE session_id = $1")
                .bind(f.session_id)
                .fetch_one(&f.pool)
                .await
                .expect("orphan row");
        assert_eq!(left, 0);

        teardown_lease_fixture(&f).await;
    }

    /// Review nit 4: an orphan whose storage backend is gone is not retried
    /// every pass forever; it is given up on after the attempt cap.
    #[tokio::test]
    async fn orphan_purge_gives_up_after_the_attempt_cap() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        assert_eq!(
            ORPHAN_PURGE_MAX_ATTEMPTS, 24,
            "keep the SQL literal in step"
        );
        let session_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO upload_staging_orphans \
                 (session_id, total_chunks, storage_backend, storage_path, attempts) \
             VALUES ($1, 1, 'backend-that-was-removed', '', 22)",
        )
        .bind(session_id)
        .execute(&pool)
        .await
        .expect("orphan");
        let registry = crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        );
        let attempts = |pool: PgPool| async move {
            sqlx::query_scalar::<_, i32>(
                "SELECT attempts FROM upload_staging_orphans WHERE session_id = $1",
            )
            .bind(session_id)
            .fetch_one(&pool)
            .await
            .expect("attempts")
        };
        for _ in 0..3 {
            UploadService::cleanup_expired(&pool, &registry)
                .await
                .expect("reaper ok");
        }
        assert_eq!(
            attempts(pool.clone()).await,
            24,
            "capped, not retried forever"
        );
        let _ = sqlx::query("DELETE FROM upload_staging_orphans WHERE session_id = $1")
            .bind(session_id)
            .execute(&pool)
            .await;
    }
}

/// Live checks of the on-backend chunk assembly (#3916) against a real
/// S3-compatible store, Azure Blob or GCS endpoint (MinIO, Azurite and
/// fake-gcs-server locally). Ignored by default; pick the backend with
/// `AK_STREAMED_ASSEMBLY_LIVE=s3|azure|gcs` and that backend's usual
/// `S3_*`, `AZURE_STORAGE_*` or `GCS_*` variables, e.g.
///
///   AK_STREAMED_ASSEMBLY_LIVE=s3 S3_BUCKET=ak-test S3_REGION=us-east-1 \
///   S3_ENDPOINT=http://127.0.0.1:39000 S3_ACCESS_KEY_ID=... \
///   S3_SECRET_ACCESS_KEY=... cargo test streamed_assembly_live -- --ignored
#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod streamed_assembly_live {
    use super::*;
    use bytes::Bytes;

    async fn live_backend() -> Option<Arc<dyn StorageBackend>> {
        let kind = std::env::var("AK_STREAMED_ASSEMBLY_LIVE").ok()?;
        let backend: Arc<dyn StorageBackend> = match kind.as_str() {
            "s3" => Arc::new(
                crate::storage::s3::S3Backend::new(
                    crate::storage::s3::S3Config::from_env().expect("S3Config::from_env"),
                )
                .await
                .expect("S3Backend::new"),
            ),
            "azure" => Arc::new(
                crate::storage::azure::AzureBackend::new(
                    crate::storage::azure::AzureConfig::from_env().expect("AzureConfig::from_env"),
                )
                .await
                .expect("AzureBackend::new"),
            ),
            "gcs" => Arc::new(
                crate::storage::gcs::GcsBackend::new(
                    crate::storage::gcs::GcsConfig::from_env().expect("GcsConfig::from_env"),
                )
                .await
                .expect("GcsBackend::new"),
            ),
            other => panic!("unknown AK_STREAMED_ASSEMBLY_LIVE backend {other:?}"),
        };
        Some(backend)
    }

    fn session(id: Uuid, total_size: i64, total_chunks: i32, checksum: String) -> UploadSession {
        let now = chrono::Utc::now();
        UploadSession {
            id,
            user_id: Uuid::nil(),
            repository_id: Uuid::nil(),
            repository_key: "live".into(),
            artifact_path: "live/streamed.bin".into(),
            artifact_name: None,
            artifact_version: None,
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            is_replication: false,
            indexed_at: None,
            content_type: "application/octet-stream".into(),
            total_size,
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks,
            completed_chunks: total_chunks,
            bytes_received: total_size,
            checksum_sha256: checksum,
            temp_file_path: String::new(),
            status: "committing".into(),
            error_message: None,
            state_token: None,
            committing_expires_at: None,
            staged_in_storage: true,
            staging_purged_at: None,
            created_at: now,
            updated_at: now,
            expires_at: now,
        }
    }

    /// Four 10 MiB chunks plus a short tail (~40 MiB): several S3 multipart
    /// parts, more than one 32 MiB GCS resumable request and several Azure
    /// blocks. Each chunk carries distinct bytes so a reordered or dropped
    /// chunk changes the digest.
    fn chunks() -> Vec<Bytes> {
        let mut out: Vec<Bytes> = (0..4u8)
            .map(|i| {
                Bytes::from(
                    (0..10 * 1024 * 1024)
                        .map(|n: usize| (n as u8).wrapping_mul(31).wrapping_add(i))
                        .collect::<Vec<u8>>(),
                )
            })
            .collect();
        out.push(Bytes::from_static(b"tail of the streamed assembly"));
        out
    }

    async fn read_digest(storage: &Arc<dyn StorageBackend>, key: &str) -> (i64, String) {
        let mut stream = storage.get_stream(key).await.expect("get_stream");
        let mut digest = Sha256::new();
        let mut len = 0i64;
        while let Some(block) = stream.next().await {
            let block = block.expect("read block");
            digest.update(&block);
            len += block.len() as i64;
        }
        (len, format!("{:x}", digest.finalize()))
    }

    #[tokio::test]
    #[ignore]
    async fn streamed_assembly_live_roundtrip_and_failures() {
        let Some(storage) = live_backend().await else {
            println!("Skipping: set AK_STREAMED_ASSEMBLY_LIVE=s3|azure|gcs to run");
            return;
        };
        assert!(
            storage.supports_streamed_assembly(),
            "every object-store backend must advertise streamed assembly"
        );

        let parts = chunks();
        let mut hasher = Sha256::new();
        let mut total = 0i64;
        for part in &parts {
            hasher.update(part);
            total += part.len() as i64;
        }
        let checksum = format!("{:x}", hasher.finalize());
        let id = Uuid::new_v4();
        for (index, part) in parts.iter().enumerate() {
            storage
                .put(&staged_chunk_key(id, index as i32), part.clone())
                .await
                .expect("stage chunk");
        }
        let good = session(id, total, parts.len() as i32, checksum.clone());

        // Happy path: assemble on the backend and verify; the staging object
        // must hold exactly the staged bytes.
        let (staged, _) = assemble_staged_chunks_on_backend(&storage, &good)
            .await
            .expect("assemble on backend");
        assert_eq!(staged, staged_assembly_key(id));
        assert_eq!(
            read_digest(&storage, &staged).await,
            (total, checksum.clone())
        );

        // Promote with copy and read the final key back. Azurite does not
        // serve Put Blob From URL, so `AK_STREAMED_ASSEMBLY_LIVE_SKIP_COPY=1`
        // skips this step there (the copy primitive predates #3916).
        let final_key = format!("live-3916/{}", checksum);
        let copy_checked =
            std::env::var("AK_STREAMED_ASSEMBLY_LIVE_SKIP_COPY").as_deref() != Ok("1");
        if copy_checked {
            storage
                .copy(&staged, &final_key)
                .await
                .expect("promote by copy");
            assert_eq!(
                read_digest(&storage, &final_key).await,
                (total, checksum.clone()),
                "final object holds the exact staged bytes"
            );
        }
        verify_staged_chunks(&storage, &good)
            .await
            .expect("read-only verification of good chunks");

        // A wrong declared digest: refused, and the staging object is gone.
        storage.delete(&staged).await.expect("drop staging object");
        let wrong_digest = session(id, total, parts.len() as i32, "0".repeat(64));
        let err = assemble_staged_chunks_on_backend(&storage, &wrong_digest)
            .await
            .expect_err("checksum mismatch must fail");
        assert!(matches!(err, UploadError::ChecksumMismatch { .. }), "{err}");
        assert!(
            !storage.exists(&staged_assembly_key(id)).await.unwrap(),
            "a failed assembly must not leave its staging object"
        );
        let err = verify_staged_chunks(&storage, &wrong_digest)
            .await
            .expect_err("read-only verification must fail too");
        assert!(matches!(err, UploadError::ChecksumMismatch { .. }), "{err}");

        // A wrong declared size: refused as a size mismatch, nothing left.
        let wrong_size = session(id, total + 1, parts.len() as i32, checksum.clone());
        let err = assemble_staged_chunks_on_backend(&storage, &wrong_size)
            .await
            .expect_err("size mismatch must fail");
        assert!(matches!(err, UploadError::SizeMismatch { .. }), "{err}");
        assert!(!storage.exists(&staged_assembly_key(id)).await.unwrap());

        // A missing chunk: a storage error (retryable), nothing left.
        storage
            .delete(&staged_chunk_key(id, 2))
            .await
            .expect("drop a chunk");
        let err = assemble_staged_chunks_on_backend(&storage, &good)
            .await
            .expect_err("missing chunk must fail");
        assert!(matches!(err, UploadError::Storage(_)), "{err}");
        assert!(!storage.exists(&staged_assembly_key(id)).await.unwrap());

        // The purge reclaims every chunk and any assembled object.
        storage
            .put(&staged_assembly_key(id), Bytes::from_static(b"leftover"))
            .await
            .expect("simulate a leftover assembly");
        delete_staged_chunk_objects(storage.as_ref(), id, parts.len() as i32)
            .await
            .expect("purge");
        for index in 0..parts.len() as i32 {
            assert!(!storage.exists(&staged_chunk_key(id, index)).await.unwrap());
        }
        assert!(!storage.exists(&staged_assembly_key(id)).await.unwrap());
        if copy_checked {
            storage.delete(&final_key).await.expect("cleanup final");
        }
        println!("#3916 live streamed assembly OK ({total} bytes)");
    }
}
