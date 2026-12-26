//! Removes stored `maven-metadata.xml` documents that a delete made stale.
//!
//! The in-memory caches are dropped separately, by
//! [`invalidate_maven_caches_after_delete`](crate::services::cache_invalidation::invalidate_maven_caches_after_delete).

use uuid::Uuid;

/// Storage path (relative to the `maven/` format prefix) of the group/artifact
/// `maven-metadata.xml` for one GAV, e.g.
/// `com/example/my-lib/maven-metadata.xml`.
pub(crate) fn maven_metadata_object_path(group_id: &str, artifact_id: &str) -> String {
    format!(
        "{}/{}/maven-metadata.xml",
        group_id.replace('.', "/"),
        artifact_id
    )
}

/// [`clear_stored_maven_metadata`] against an already-resolved storage
/// backend, for callers without a [`SharedState`] such as the lifecycle
/// sweep (#6469). `None` means the storage is unavailable.
///
/// This removes the stored documents only. The caller then drops the caches,
/// on this replica and the others, with [`invalidate_maven_caches_after_delete`]
/// (#6606); both delete paths do, after the documents are gone, so a read in
/// between cannot re-cache the removed version.
pub async fn clear_stored_maven_metadata_in(
    storage: Option<&dyn crate::storage::StorageBackend>,
    repo_id: Uuid,
    storage_backend: &str,
    group_id: &str,
    artifact_id: &str,
) {
    let Some(storage) = storage else {
        return;
    };
    let meta_path = maven_metadata_object_path(group_id, artifact_id);
    delete_stored_metadata_document(storage, repo_id, storage_backend, &meta_path).await;
}

/// Remove one stored `maven-metadata.xml` (relative to the `maven/` prefix)
/// and the checksum sidecars Maven stores beside it, under both the
/// repo-scoped (#2624) and the legacy flat key. Best-effort: a miss or a
/// storage error is logged at debug and otherwise ignored.
async fn delete_stored_metadata_document(
    storage: &dyn crate::storage::StorageBackend,
    repo_id: Uuid,
    storage_backend: &str,
    meta_path: &str,
) {
    let scheme = crate::storage::StorageKeyScheme::from_env();

    // Base keys: repo-scoped candidate (cloud RepoScoped) first, then legacy flat.
    let mut base_keys = Vec::with_capacity(2);
    if let Some(scoped) = scheme.scoped_read_key(storage_backend, "maven", repo_id, meta_path) {
        base_keys.push(scoped);
    }
    base_keys.push(format!("maven/{}", meta_path));

    // Remove the document itself plus the checksum sidecars Maven stores beside it.
    for base in &base_keys {
        for key in [
            base.clone(),
            format!("{}.md5", base),
            format!("{}.sha1", base),
            format!("{}.sha256", base),
            format!("{}.sha512", base),
        ] {
            if let Err(e) = storage.delete(&key).await {
                // A missing object is the common case (never uploaded); log at
                // debug so it doesn't look like a failure.
                tracing::debug!(error = %e, key = %key, "clear_stored_maven_metadata: delete miss");
            }
        }
    }
}

/// The version-level `maven-metadata.xml` path of a file deleted from a
/// `-SNAPSHOT` version directory
/// (`g/a/1.0-SNAPSHOT/a-1.0-20260101.120000-2.jar` ->
/// `g/a/1.0-SNAPSHOT/maven-metadata.xml`), or `None` when the file is not in
/// a `-SNAPSHOT` directory or is that metadata document itself.
pub(crate) fn snapshot_version_metadata_path(artifact_path: &str) -> Option<String> {
    let path = artifact_path.trim_start_matches('/');
    let (dir, filename) = path.rsplit_once('/')?;
    let version = dir.rsplit('/').next()?;
    if !version.ends_with("-SNAPSHOT") || filename.starts_with("maven-metadata.xml") {
        return None;
    }
    Some(format!("{dir}/maven-metadata.xml"))
}

/// [`clear_stored_snapshot_version_metadata`] against an already-resolved
/// storage backend (#6469), for the lifecycle sweep.
pub async fn clear_stored_snapshot_version_metadata_in(
    storage: &dyn crate::storage::StorageBackend,
    repo_id: Uuid,
    storage_backend: &str,
    artifact_path: &str,
) {
    let Some(meta_path) = snapshot_version_metadata_path(artifact_path) else {
        return;
    };
    delete_stored_metadata_document(storage, repo_id, storage_backend, &meta_path).await;
}

/// The version-level `maven-metadata.xml` a deleted file's SNAPSHOT
/// directory holds, as [`clear_stored_snapshot_version_metadata_in`] would
/// clear it, so a sweep that removes many builds of one SNAPSHOT clears its
/// document once (#6469).
pub fn snapshot_version_metadata_dir_key(artifact_path: &str) -> Option<String> {
    snapshot_version_metadata_path(artifact_path)
}
