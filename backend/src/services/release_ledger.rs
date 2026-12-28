//! The releases storage GC reclaimed (GHSA-2f3m-rx6c-qp6f), in
//! `released_artifact_ledger` (migration 494).
//!
//! A trashed release keeps its coordinate: the publish checks refuse other
//! bytes while the trash row exists. Storage GC hard-deletes trash rows, at
//! once with the default `GC_TRASH_RETENTION_DAYS=0`, and the row was the
//! only record of the release. So GC records each release row it deletes
//! here, in the same transaction, and so does a republish of the original
//! bytes, which removes the trash row before it has stored anything
//! ([`purge_deleted_row`]). The checks read the entry when the coordinate has
//! no row at all. The recorded bytes may come back; other
//! bytes are refused until an admin frees the entry with a permanent delete
//! or a trash purge of its path.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::models::repository::RepositoryFormat;
use crate::services::cache_classifier;

/// The refusal of a publish over a reserved release.
pub const RESERVED_RELEASE_MESSAGE: &str = "This version was deleted and stays reserved: \
     publish its original bytes, or ask an administrator to free it with a permanent delete";

/// [`RESERVED_RELEASE_MESSAGE`] with the reserved path, which an administrator
/// needs to free it: it can differ from the path of the refused publish (a
/// case variant, a Composer path with another sha256). For callers that may
/// write to the repository; every check that answers it runs after that gate.
pub fn reserved_release_message(path: &str) -> String {
    format!("{RESERVED_RELEASE_MESSAGE} (reserved path: {path})")
}

/// Whether a row at `path` is a release the trash guard keeps immutable:
/// not a format's mutable index file, and versioned or at a structurally
/// immutable path. The same rule as `refuse_trashed_release_swap` and
/// `enforce_path_immutability_with`, so GC records exactly the rows whose
/// trash entry was refusing other bytes.
pub fn is_release_row(format: &RepositoryFormat, path: &str, version: Option<&str>) -> bool {
    !cache_classifier::is_explicitly_mutable_index(format, path)
        && (version.is_some() || cache_classifier::classify_stored(format, path).is_immutable())
}

/// A trash row deleted by storage GC or by [`purge_deleted_row`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReclaimedRow {
    pub repository_id: Uuid,
    pub path: String,
    pub name: String,
    pub version: Option<String>,
    pub checksum_sha256: String,
    pub format: RepositoryFormat,
}

/// Record the release rows among `rows` (see [`is_release_row`]) in `tx`,
/// the transaction that deletes them. The last release removed from a path is
/// the one that counts: an entry already there is replaced. Only a row that
/// was accepted at the path reaches this, so a writer cannot replace an entry
/// whose release refuses their bytes; the two differ where the check does not
/// apply (a repository that keeps versions of a path).
pub async fn record_reclaimed(
    tx: &mut PgConnection,
    rows: &[ReclaimedRow],
) -> Result<(), sqlx::Error> {
    for row in rows
        .iter()
        .filter(|r| is_release_row(&r.format, &r.path, r.version.as_deref()))
    {
        sqlx::query(
            "INSERT INTO released_artifact_ledger \
                 (repository_id, path, name, version, checksum_sha256) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (repository_id, path) DO UPDATE SET \
                 name = EXCLUDED.name, version = EXCLUDED.version, \
                 checksum_sha256 = EXCLUDED.checksum_sha256, reclaimed_at = NOW()",
        )
        .bind(row.repository_id)
        .bind(&row.path)
        .bind(&row.name)
        .bind(&row.version)
        .bind(&row.checksum_sha256)
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

/// Lock the trash row at `(repository_id, path)`, if any, for the rest of
/// `tx`. Returns its storage key.
pub async fn lock_deleted_row(
    tx: &mut PgConnection,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT storage_key FROM artifacts \
         WHERE repository_id = $1 AND path = $2 AND is_deleted = true FOR UPDATE",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(tx)
    .await
}

/// Delete the trash row at `(repository_id, path)`, if any, and record it here
/// when it is a release, in `tx`. For a republish that commits this before its
/// own row: if the publish then fails, the entry still refuses other bytes.
/// `format` is the format the caller checked the path with; the repository's
/// own without it. Returns the row removed.
pub async fn purge_deleted_row(
    tx: &mut PgConnection,
    format: Option<&RepositoryFormat>,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<ReclaimedRow>, sqlx::Error> {
    // The row lock first, then what hangs off the row, as storage GC does.
    lock_deleted_row(tx, repository_id, path).await?;
    let row: Option<ReclaimedRow> = sqlx::query_as(
        "DELETE FROM artifacts a USING repositories r \
         WHERE r.id = a.repository_id AND a.repository_id = $1 AND a.path = $2 \
           AND a.is_deleted = true \
         RETURNING a.repository_id, a.path, a.name, a.version, a.checksum_sha256, r.format",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    if let Some(format) = format {
        row.format = format.clone();
    }
    record_reclaimed(tx, std::slice::from_ref(&row)).await?;
    Ok(Some(row))
}

/// The recorded checksum of the release reserved at `(repository_id,
/// path)`, when the coordinate has no row, live or trashed. A row at the
/// path speaks for itself, so the entry is read only when there is none.
pub async fn reserved_checksum(
    db: impl sqlx::PgExecutor<'_>,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT l.checksum_sha256 FROM released_artifact_ledger l \
         WHERE l.repository_id = $1 AND l.path = $2 \
           AND NOT EXISTS (SELECT 1 FROM artifacts a \
                           WHERE a.repository_id = $1 AND a.path = $2)",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(db)
    .await
}

/// `Conflict` with [`RESERVED_RELEASE_MESSAGE`] when a release is reserved
/// at `(repository_id, path)` with a checksum other than `checksum_sha256`.
pub async fn refuse_other_bytes(
    db: impl sqlx::PgExecutor<'_>,
    repository_id: Uuid,
    path: &str,
    checksum_sha256: &str,
) -> crate::error::Result<()> {
    let reserved = reserved_checksum(db, repository_id, path)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    refuse_unless_recorded(reserved, path, checksum_sha256)
}

/// [`refuse_other_bytes`] for a write that has just stored its row at
/// `(repository_id, path)`, in its own transaction, before the commit. A
/// storage GC pass that removed the trash row there committed before the
/// write's upsert could take the path (the upsert waits on GC's row lock),
/// so its entry is visible here even though the preflight did not see it.
pub async fn refuse_other_bytes_after_write(
    tx: &mut PgConnection,
    repository_id: Uuid,
    path: &str,
    checksum_sha256: &str,
) -> crate::error::Result<()> {
    let recorded: Option<String> = sqlx::query_scalar(
        "SELECT checksum_sha256 FROM released_artifact_ledger \
         WHERE repository_id = $1 AND path = $2",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    refuse_unless_recorded(recorded, path, checksum_sha256)
}

fn refuse_unless_recorded(
    recorded: Option<String>,
    path: &str,
    checksum_sha256: &str,
) -> crate::error::Result<()> {
    match recorded {
        Some(sha) if !sha.trim().eq_ignore_ascii_case(checksum_sha256) => Err(
            crate::error::AppError::Conflict(reserved_release_message(path)),
        ),
        _ => Ok(()),
    }
}

/// A freed ledger entry.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FreedRelease {
    pub name: String,
    pub version: Option<String>,
    pub checksum_sha256: String,
}

/// Free the release reserved at `(repository_id, path)`: an admin's
/// permanent delete or trash purge of the path. Returns the entry removed.
pub async fn free(
    db: impl sqlx::PgExecutor<'_>,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<FreedRelease>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM released_artifact_ledger WHERE repository_id = $1 AND path = $2 \
         RETURNING name, version, checksum_sha256",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(db)
    .await
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_rows_are_versioned_or_immutable_paths_and_never_mutable_indexes() {
        let f = RepositoryFormat::Maven;
        assert!(is_release_row(
            &f,
            "com/example/app/1.0/app-1.0.jar",
            Some("1.0")
        ));
        assert!(!is_release_row(
            &f,
            "com/example/app/maven-metadata.xml",
            Some("1.0")
        ));
        assert!(!is_release_row(
            &f,
            "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
            Some("1.0-SNAPSHOT")
        ));
        assert!(is_release_row(
            &RepositoryFormat::Generic,
            "app/1.0.0/app-1.0.0.bin",
            Some("1.0.0")
        ));
    }
}
