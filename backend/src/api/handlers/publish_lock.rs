//! The per-object publish lock shared by hosted format handlers whose storage
//! key is derived from the artifact path (#4837, #4892, #5399).
//!
//! Every publish of one coordinate writes the same object. Without a lock that
//! covers the storage write, a request that loses the `artifacts` row insert
//! has already replaced the winner's bytes, and the committed row then names
//! bytes that are not in storage. A handler therefore takes
//! [`lock_publish_key`] inside its publishing transaction, re-checks for a
//! live row under it, writes, inserts and commits while holding it; a failed
//! publish removes its object through [`discard_unreferenced_publish_object`],
//! which decides under the same lock.

use std::sync::Arc;

use sqlx::{PgConnection, PgPool};
use tracing::warn;
use uuid::Uuid;

/// Lock-name namespace of the hosted Maven publish (#4837).
pub(crate) const MAVEN_PUBLISH_LOCK_NAMESPACE: &str = "maven-publish";

/// Lock-name namespace of the hosted npm publish (#5399).
pub(crate) const NPM_PUBLISH_LOCK_NAMESPACE: &str = "npm-publish";

/// Lock-name namespace of a promotion copy into a format whose hosted publish
/// takes no [`lock_publish_key`] (GHSA-6vhh-x2pp-j3q8).
pub(crate) const PROMOTION_COPY_LOCK_NAMESPACE: &str = "promotion-copy";

/// The namespace under which a write into a repository of `format` takes
/// [`lock_publish_key`]: the hosted publish lock of the handler that serves
/// the format (`handler_key()`), where it has one, so a promotion copy and a
/// hosted publish of one object serialise.
pub(crate) fn publish_lock_namespace(
    format: &crate::models::repository::RepositoryFormat,
) -> &'static str {
    match format.handler_key() {
        "maven" => MAVEN_PUBLISH_LOCK_NAMESPACE,
        "npm" => NPM_PUBLISH_LOCK_NAMESPACE,
        _ => PROMOTION_COPY_LOCK_NAMESPACE,
    }
}

/// Take the transaction-scoped advisory lock that serialises every decision
/// about the object at one storage key.
///
/// `namespace` keeps the lock names of different handlers apart. The name is
/// the physical object: backend plus key, plus the repository id on
/// repo-isolated backends (filesystem), where the same key string in two
/// repositories names two different objects. A hash collision between two
/// names only serialises two unrelated publishes; it never lets two holders
/// of one name overlap.
pub(crate) async fn lock_publish_key(
    conn: &mut PgConnection,
    namespace: &str,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<(), sqlx::Error> {
    let scope = if crate::storage::registry::backend_is_repo_isolated(storage_backend) {
        repository_id.to_string()
    } else {
        String::new()
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "{namespace}\u{1f}{storage_backend}\u{1f}{scope}\u{1f}{storage_key}"
        ))
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether an `artifacts` row names the object at `storage_key`: a live row,
/// or with `count_trashed` any row.
///
/// On a repo-isolated backend the same key string in another repository is a
/// different object, so only this repository's rows count there. On a shared
/// namespace any row naming the key shares the object.
async fn object_referenced(
    conn: &mut PgConnection,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
    count_trashed: bool,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM artifacts \
         WHERE storage_key = $1 AND ($4 OR is_deleted = false) \
           AND (repository_id = $2 OR NOT $3))",
    )
    .bind(storage_key)
    .bind(repository_id)
    .bind(crate::storage::registry::backend_is_repo_isolated(
        storage_backend,
    ))
    .bind(count_trashed)
    .fetch_one(conn)
    .await
}

/// Whether a live `artifacts` row names the object at `storage_key`.
///
/// On a repo-isolated backend the same key string in another repository is a
/// different object, so only this repository's rows count there. On a shared
/// namespace any live row naming the key shares the object.
pub(crate) async fn object_still_published(
    conn: &mut PgConnection,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<bool, sqlx::Error> {
    object_referenced(conn, repository_id, storage_backend, storage_key, false).await
}

/// Remove the object a publish wrote when that publish never committed, unless
/// a committed row references it.
///
/// Runs under [`lock_publish_key`] for the same `namespace`, so it waits for an
/// in-flight publish of the key and then sees its committed row (and keeps the
/// object) or its rollback. Best-effort: the caller is already returning the
/// failure that triggered this, so an error before the delete keeps the
/// object (fail closed) and is only logged.
pub(crate) async fn discard_unreferenced_publish_object(
    db: &PgPool,
    storage: &Arc<dyn crate::storage::StorageBackend>,
    namespace: &str,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) {
    discard_publish_object(
        db,
        storage,
        namespace,
        (repository_id, storage_backend, storage_key),
        false,
    )
    .await;
}

/// [`discard_unreferenced_publish_object`], keeping the object when a live
/// row names it or, with `count_trashed`, any row: a trashed row's object is
/// what a trash restore serves, and the trash keeps it until the GC purges
/// the row (GHSA-2mmv-j8j3-cg5p).
pub(crate) async fn discard_publish_object(
    db: &PgPool,
    storage: &Arc<dyn crate::storage::StorageBackend>,
    namespace: &str,
    (repository_id, storage_backend, storage_key): (Uuid, &str, &str),
    count_trashed: bool,
) {
    let result: Result<(), String> = async {
        let mut tx = db.begin().await.map_err(|e| e.to_string())?;
        lock_publish_key(
            &mut tx,
            namespace,
            repository_id,
            storage_backend,
            storage_key,
        )
        .await
        .map_err(|e| e.to_string())?;
        if object_referenced(
            &mut tx,
            repository_id,
            storage_backend,
            storage_key,
            count_trashed,
        )
        .await
        .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        if let Err(e) = storage.delete(storage_key).await {
            warn!(
                error = %e,
                storage_key = %storage_key,
                namespace = %namespace,
                "failed to remove the object of an uncommitted publish; it stays \
                 unreferenced in storage and needs manual cleanup"
            );
        }
        tx.commit().await.map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = result {
        warn!(
            error = %e,
            storage_key = %storage_key,
            namespace = %namespace,
            "could not decide whether the object of an uncommitted publish is \
             unreferenced; it was kept"
        );
    }
}
