//! Where in-progress uploads are staged, and the sweep of orphaned ones.

use std::path::PathBuf;

use sqlx::PgPool;

use crate::error::AppError;
use crate::storage::StorageLocation;

/// Prefix shared by every staged upload temp file. Used both to name new
/// staging files and to recognise crash-orphans during the age-based sweep.
pub(crate) const STAGING_FILE_PREFIX: &str = "ak-incus-upload-";

/// Prefix for a temporary local copy a format parser materializes from a
/// backend-staged upload (#5002). Same staging volume as the upload spools, and
/// recognised by [`is_staging_file`] so a crash-orphaned copy is reaped by the
/// age-based sweep.
pub(crate) const STAGED_PARSE_FILE_PREFIX: &str = "ak-staged-parse-";

/// Resolve the base directory used to stage in-progress uploads (#1573).
///
/// Resolution order:
///   1. `$AK_UPLOAD_STAGING_DIR` — explicit operator override.
///   2. `$AK_INCUS_UPLOAD_TMP_DIR` — legacy per-format override, kept for
///      backward compatibility with existing deployments.
///   3. `<storage_path>/.incoming` — the default.
///
/// The default deliberately lives under the configured `STORAGE_PATH`
/// rather than `std::env::temp_dir()` (`/tmp`). On Kubernetes `/tmp` is
/// typically a small `emptyDir`, so multi-GiB uploads overrun it and the
/// kubelet evicts the pod mid-receive. `STORAGE_PATH` is a real, writable,
/// deployment-sized local mount on every backend (it already holds
/// filesystem artifacts, plugins, and backups), so staging inherits the
/// same sizing as the artifacts it stages — even when the repo's storage
/// backend is S3/GCS, since `STORAGE_PATH` is still a local disk path.
///
/// The `.incoming` subdir is dot-prefixed so it can never collide with a
/// repository key prefix in the filesystem backend's `<base>/<prefix>/<key>`
/// layout.
pub(crate) fn staging_root(storage_path: &str) -> PathBuf {
    if let Ok(dir) = std::env::var("AK_UPLOAD_STAGING_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(dir) = std::env::var("AK_INCUS_UPLOAD_TMP_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(storage_path).join(".incoming")
}

/// Whether `file_name` belongs to the upload staging scheme — used by the
/// orphan sweep so it only ever reaps files this handler created, never
/// anything else that may share the staging volume.
pub(crate) fn is_staging_file(file_name: &str) -> bool {
    file_name.starts_with(STAGING_FILE_PREFIX) || file_name.starts_with(STAGED_PARSE_FILE_PREFIX)
}

/// Age-based sweep of crash-orphaned staging files (#1573).
///
/// The DB-tracked session reaper above only covers chunked uploads that
/// reached the point of inserting a session row. A monolithic upload — or a
/// chunked upload killed before its `INSERT` — stages bytes to a file with no
/// DB row, so a receive cut short by OOM / eviction / restart leaves an
/// orphan that nothing reaps. This walks the staging directory and deletes
/// any [`is_staging_file`] entry older than `max_age_hours`, on the same
/// threshold as the session reaper. Returns the number of files removed.
pub async fn sweep_orphan_staging_files(storage_path: &str, max_age_hours: i64) -> i64 {
    let dir = staging_root(storage_path);
    let mut entries = match tokio::fs::read_dir(&dir).await {
        Ok(e) => e,
        // Missing dir is normal before the first upload — nothing to sweep.
        Err(_) => return 0,
    };

    let cutoff = std::time::Duration::from_secs((max_age_hours.max(0) as u64) * 3600);
    let mut removed = 0_i64;

    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_staging_file(name) {
            continue;
        }
        let is_old = entry
            .metadata()
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mtime| mtime.elapsed().ok())
            .map(|age| age >= cutoff)
            .unwrap_or(false);
        if is_old && tokio::fs::remove_file(entry.path()).await.is_ok() {
            removed += 1;
            tracing::info!("Reaped orphan staging file {}", entry.path().display());
        }
    }

    removed
}

/// Key namespace for generic upload bodies staged directly on a repository's
/// object-storage backend instead of local scratch (#3916). Deliberately
/// distinct from the chunked-session namespace
/// ([`crate::services::upload_service::STAGING_KEY_PREFIX`]) so the two
/// reapers can never claim each other's objects.
pub const GENERIC_UPLOAD_STAGING_PREFIX: &str = "generic-upload-staging/";

/// Age after which a tracked generic staging object has no live owner: the
/// upload that wrote it was killed (crash, eviction, shutdown) before it could
/// promote or delete it. Generous, so no in-flight multi-GiB upload is reaped.
pub const GENERIC_UPLOAD_STAGING_MAX_AGE_HOURS: i64 = 24;

/// Rows reaped per sweep pass, so one pass stays bounded.
const GENERIC_UPLOAD_STAGING_SWEEP_BATCH: i64 = 500;

/// Delete one generic staging object, then its tracking row. The row is kept
/// when the object delete fails so the sweep retries it.
pub(crate) async fn delete_generic_staging(
    db: &PgPool,
    storage: &dyn crate::storage::StorageBackend,
    key: &str,
) -> bool {
    match storage.delete(key).await {
        Ok(()) | Err(AppError::NotFound(_)) => {}
        Err(e) => {
            tracing::warn!(key = %key, error = %e, "Failed to delete staged upload object");
            return false;
        }
    }
    let _ = sqlx::query("DELETE FROM generic_upload_staging WHERE storage_key = $1")
        .bind(key)
        .execute(db)
        .await;
    true
}

/// Reclaim generic staging objects (#3916) whose upload died before it could
/// promote or delete them: every tracked object older than `max_age_hours`,
/// oldest first, at most one bounded batch per call. A row whose backend is no
/// longer registered is dropped (nothing can reach its object). Returns how
/// many objects were reclaimed.
pub async fn sweep_stale_generic_upload_staging(
    db: &PgPool,
    registry: &crate::storage::StorageRegistry,
    max_age_hours: i64,
) -> usize {
    let rows: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT storage_key, storage_backend, storage_path FROM generic_upload_staging \
         WHERE created_at < NOW() - make_interval(hours => $1::int) \
         ORDER BY created_at LIMIT $2",
    )
    .bind(max_age_hours as i32)
    .bind(GENERIC_UPLOAD_STAGING_SWEEP_BATCH)
    .fetch_all(db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "Generic upload staging sweep query failed");
            return 0;
        }
    };
    let mut reclaimed = 0;
    for (key, backend, path) in rows {
        match registry.backend_for(&StorageLocation { backend, path }) {
            Ok(storage) => {
                if delete_generic_staging(db, storage.as_ref(), &key).await {
                    reclaimed += 1;
                }
            }
            Err(e) => {
                tracing::warn!(key = %key, error = %e, "Dropping generic staging row for an unregistered backend");
                let _ = sqlx::query("DELETE FROM generic_upload_staging WHERE storage_key = $1")
                    .bind(&key)
                    .execute(db)
                    .await;
            }
        }
    }
    reclaimed
}
