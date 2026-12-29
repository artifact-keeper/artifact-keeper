//! A restore keeps the stored objects that changed since the backup (#6976).
//!
//! A restore never replaces an existing `artifacts` row (`ON CONFLICT DO
//! NOTHING`), so writing the archived bytes of an object whose live row was
//! redeployed since the backup left the newer row over the older bytes, and
//! every download of it failed its integrity check.

use super::restore_identity_tests::archive_tables;
use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use crate::services::artifact_service::ArtifactService;
use crate::services::storage_service::FilesystemBackend;
use crate::storage::filesystem::FilesystemStorage;

const BACKED_UP: &[u8] = b"bytes deployed before the backup";
const REDEPLOYED: &[u8] = b"bytes redeployed after the backup";

/// Filesystem repositories, a backup service over them, and the global
/// storage root it falls back to.
struct Rig {
    pool: PgPool,
    service: BackupService,
    registry: Option<Arc<StorageRegistry>>,
    root: std::path::PathBuf,
    repos: Vec<(Uuid, String, std::path::PathBuf)>,
}

impl Rig {
    /// `None` without a database. With `with_registry: false` the service
    /// writes every object through its global handle (the legacy path).
    async fn setup(repositories: usize, with_registry: bool) -> Option<Self> {
        let pool = tdh::try_pool().await?;
        let mut repos = Vec::new();
        for _ in 0..repositories {
            repos.push(tdh::create_repo(&pool, "local", "generic").await);
        }
        let root = std::env::temp_dir().join(format!("bk-6976-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create storage root");
        let global = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
            root.clone(),
        ))));
        let registry = with_registry.then(|| {
            Arc::new(
                StorageRegistry::new(std::collections::HashMap::new(), "filesystem".into())
                    .with_filesystem_bucket_root(root.clone()),
            )
        });
        let mut service = BackupService::new(pool.clone(), global);
        if let Some(registry) = &registry {
            service = service.with_storage_registry(registry.clone());
        }
        Some(Self {
            pool,
            service,
            registry,
            root,
            repos,
        })
    }

    /// Where repository `repo` reads its bytes.
    fn store(&self, repo: usize) -> Arc<dyn crate::storage::StorageBackend> {
        match &self.registry {
            Some(registry) => registry
                .backend_for(&StorageLocation {
                    backend: "filesystem".into(),
                    path: self.repos[repo].2.to_string_lossy().into_owned(),
                })
                .expect("resolve repository storage"),
            None => Arc::new(FilesystemStorage::new(&self.root)),
        }
    }

    /// Deploy `bytes` at `path` of repository `repo` under `key`, replacing
    /// the row's checksum the way a redeploy of a path-keyed object does.
    async fn deploy(&self, repo: usize, path: &str, key: &str, bytes: &[u8]) {
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key) VALUES ($1, $2, $2, $3, $4, 'application/java-archive', $5) \
             ON CONFLICT (repository_id, path) DO UPDATE \
             SET size_bytes = EXCLUDED.size_bytes, checksum_sha256 = EXCLUDED.checksum_sha256",
        )
        .bind(self.repos[repo].0)
        .bind(path)
        .bind(bytes.len() as i64)
        .bind(ArtifactService::calculate_sha256(bytes))
        .bind(key)
        .execute(&self.pool)
        .await
        .expect("deploy artifact row");
        self.store(repo)
            .put(key, Bytes::copy_from_slice(bytes))
            .await
            .expect("deploy artifact bytes");
    }

    /// A completed full backup of the rig's repositories and their artifact
    /// rows, carrying `objects` as its artifact entries.
    async fn backup(&self, objects: &[(&str, &[u8])]) -> Uuid {
        let ids: Vec<Uuid> = self.repos.iter().map(|(id, _, _)| *id).collect();
        let mut conn = self.pool.acquire().await.expect("acquire connection");
        let repositories: Vec<serde_json::Value> =
            BackupService::export_table(&mut conn, "repositories")
                .await
                .expect("export repositories")
                .as_array()
                .expect("rows")
                .iter()
                .filter(|row| ids.iter().any(|id| row["id"] == id.to_string()))
                .cloned()
                .collect();
        let mut artifacts: Vec<serde_json::Value> =
            BackupService::export_artifacts(&mut conn, Some(&ids), None)
                .await
                .expect("export artifacts")
                .as_array()
                .expect("rows")
                .clone();
        drop(conn);
        // In the rig's repository order, which is the order the restore
        // writes a shared key's destinations in.
        artifacts.sort_by_key(|row| {
            ids.iter()
                .position(|id| row["repository_id"] == id.to_string())
        });
        let objects: Vec<(String, Vec<u8>)> = objects
            .iter()
            .map(|(key, bytes)| (key.to_string(), bytes.to_vec()))
            .collect();
        archive_tables(
            &self.service,
            &[
                ("repositories", repositories.into()),
                ("artifacts", artifacts.into()),
            ],
            &objects,
        )
        .await
    }

    async fn restore(&self, backup: Uuid, restore_database: bool) -> RestoreResult {
        let options = RestoreOptions {
            restore_database,
            restore_artifacts: true,
            target_repository_id: None,
            allow_unverified_archive: false,
            actor: None,
            rebind_identities_by_name: false,
        };
        self.service
            .restore(backup, options)
            .await
            .expect("restore runs")
    }

    async fn bytes(&self, repo: usize, key: &str) -> Option<Vec<u8>> {
        self.store(repo).get(key).await.ok().map(|b| b.to_vec())
    }

    /// The live row's checksum at `path`, `None` when there is no row.
    async fn checksum(&self, repo: usize, path: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT checksum_sha256::text FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(self.repos[repo].0)
        .bind(path)
        .fetch_optional(&self.pool)
        .await
        .expect("read artifact row")
    }

    async fn teardown(self) {
        let ids: Vec<Uuid> = self.repos.iter().map(|(id, _, _)| *id).collect();
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&self.pool)
            .await;
        for (_, _, dir) in &self.repos {
            let _ = std::fs::remove_dir_all(dir);
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn object_key(name: &str) -> String {
    format!("bk-6976/{}/{name}", Uuid::new_v4())
}

fn sha(bytes: &[u8]) -> Option<String> {
    Some(ArtifactService::calculate_sha256(bytes))
}

/// The restore kept exactly the objects at `kept` (`(repository key, path)`)
/// and reported them in one error, so it ends `partial`.
fn assert_kept(result: &RestoreResult, kept: &[(&str, &str)], restored: i32) {
    assert_eq!(result.artifacts_restored, restored, "{:?}", result.errors);
    if kept.is_empty() {
        assert_eq!(
            result.status,
            RestoreStatus::Completed,
            "{:?}",
            result.errors
        );
        return;
    }
    assert_eq!(result.status, RestoreStatus::Partial);
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let error = &result.errors[0];
    assert!(
        error.contains(&format!("kept {} stored artifact object(s)", kept.len()))
            && error.contains("changed since this backup")
            && error.contains("does not replace existing artifact rows"),
        "{error}"
    );
    for (repository, path) in kept {
        assert!(
            error.contains(repository) && error.contains(path),
            "{error}"
        );
    }
}

/// The issue's reproduction: bytes A deployed, backed up, bytes B
/// redeployed at the same path, then the backup restored.
async fn redeployed_object_is_kept(with_registry: bool, restore_database: bool, trashed: bool) {
    let Some(rig) = Rig::setup(1, with_registry).await else {
        return;
    };
    let (path, key) = ("com/example/lib/1.0/lib-1.0.jar", object_key("lib-1.0.jar"));
    rig.deploy(0, path, &key, BACKED_UP).await;
    let backup = rig.backup(&[(&key, BACKED_UP)]).await;
    rig.deploy(0, path, &key, REDEPLOYED).await;
    if trashed {
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE storage_key = $1")
            .bind(&key)
            .execute(&rig.pool)
            .await
            .expect("trash the artifact");
    }

    let result = rig.restore(backup, restore_database).await;
    let stored = rig.bytes(0, &key).await;
    let checksum = rig.checksum(0, path).await;
    let repository = rig.repos[0].1.clone();
    rig.teardown().await;

    assert_eq!(
        stored.as_deref(),
        Some(REDEPLOYED),
        "the restore overwrote an object that changed since the backup"
    );
    assert_eq!(checksum, sha(REDEPLOYED), "the live row is never replaced");
    assert_kept(&result, &[(&repository, path)], 0);
}

#[tokio::test]
async fn a_restore_keeps_an_object_redeployed_since_the_backup_6976() {
    redeployed_object_is_kept(true, true, false).await;
}

#[tokio::test]
async fn a_bytes_only_restore_keeps_an_object_redeployed_since_the_backup_6976() {
    redeployed_object_is_kept(true, false, false).await;
}

#[tokio::test]
async fn the_global_handle_keeps_an_object_redeployed_since_the_backup_6976() {
    redeployed_object_is_kept(false, true, false).await;
}

/// A trashed artifact can be restored from trash later, so its row must
/// still describe its bytes.
#[tokio::test]
async fn a_restore_keeps_a_trashed_object_redeployed_since_the_backup_6976() {
    redeployed_object_is_kept(true, true, true).await;
}

/// An object whose row is unchanged but whose bytes were lost is written
/// back: repairing that is what a restore is for.
#[tokio::test]
async fn a_restore_rewrites_lost_bytes_of_an_unchanged_object_6976() {
    let Some(rig) = Rig::setup(1, true).await else {
        return;
    };
    let (path, key) = ("lost/lib.jar", object_key("lib.jar"));
    rig.deploy(0, path, &key, BACKED_UP).await;
    let backup = rig.backup(&[(&key, BACKED_UP)]).await;
    rig.store(0).delete(&key).await.expect("lose the bytes");

    let result = rig.restore(backup, true).await;
    let stored = rig.bytes(0, &key).await;
    rig.teardown().await;

    assert_eq!(stored.as_deref(), Some(BACKED_UP));
    assert_kept(&result, &[], 1);
}

/// An object no live row describes comes back exactly as before: row and
/// bytes.
#[tokio::test]
async fn a_restore_brings_back_an_object_with_no_existing_row_6976() {
    let Some(rig) = Rig::setup(1, true).await else {
        return;
    };
    let (path, key) = ("gone/lib.jar", object_key("lib.jar"));
    rig.deploy(0, path, &key, BACKED_UP).await;
    let backup = rig.backup(&[(&key, BACKED_UP)]).await;
    sqlx::query("DELETE FROM artifacts WHERE storage_key = $1")
        .bind(&key)
        .execute(&rig.pool)
        .await
        .expect("delete the row");
    rig.store(0).delete(&key).await.expect("delete the bytes");

    let result = rig.restore(backup, true).await;
    let stored = rig.bytes(0, &key).await;
    let checksum = rig.checksum(0, path).await;
    rig.teardown().await;

    assert_eq!(stored.as_deref(), Some(BACKED_UP));
    assert_eq!(checksum, sha(BACKED_UP));
    assert_kept(&result, &[], 1);
}

/// Of two archived objects only the one that changed is kept.
#[tokio::test]
async fn a_restore_keeps_only_the_objects_that_changed_6976() {
    let Some(rig) = Rig::setup(1, true).await else {
        return;
    };
    let (changed_path, changed) = ("mixed/changed.jar", object_key("changed.jar"));
    let (same_path, same) = ("mixed/same.jar", object_key("same.jar"));
    rig.deploy(0, changed_path, &changed, BACKED_UP).await;
    rig.deploy(0, same_path, &same, BACKED_UP).await;
    let backup = rig
        .backup(&[(&changed, BACKED_UP), (&same, BACKED_UP)])
        .await;
    rig.deploy(0, changed_path, &changed, REDEPLOYED).await;
    rig.store(0).delete(&same).await.expect("lose the bytes");

    let result = rig.restore(backup, true).await;
    let (changed_bytes, same_bytes) = (rig.bytes(0, &changed).await, rig.bytes(0, &same).await);
    let repository = rig.repos[0].1.clone();
    rig.teardown().await;

    assert_eq!(changed_bytes.as_deref(), Some(REDEPLOYED));
    assert_eq!(same_bytes.as_deref(), Some(BACKED_UP));
    assert_kept(&result, &[(&repository, changed_path)], 1);
    assert!(!result.errors[0].contains(same_path), "{:?}", result.errors);
}

/// One key in two filesystem repositories, each under its own storage path:
/// only the copy whose own row changed is kept, and the other repository's
/// lost copy is still written back. The changed repository is the key's
/// first destination, so the archive stream must reach the second one.
#[tokio::test]
async fn a_restore_compares_each_repository_directory_on_its_own_6976() {
    let Some(rig) = Rig::setup(2, true).await else {
        return;
    };
    let (path, key) = ("shared/lib.jar", object_key("lib.jar"));
    rig.deploy(0, path, &key, BACKED_UP).await;
    rig.deploy(1, path, &key, BACKED_UP).await;
    let backup = rig.backup(&[(&key, BACKED_UP)]).await;
    rig.deploy(0, path, &key, REDEPLOYED).await;
    rig.store(1)
        .delete(&key)
        .await
        .expect("lose the second copy");

    let result = rig.restore(backup, true).await;
    let (first, second) = (rig.bytes(0, &key).await, rig.bytes(1, &key).await);
    let repository = rig.repos[0].1.clone();
    rig.teardown().await;

    assert_eq!(
        first.as_deref(),
        Some(REDEPLOYED),
        "the changed repository's copy is kept"
    );
    assert_eq!(
        second.as_deref(),
        Some(BACKED_UP),
        "the unchanged repository's lost copy is restored"
    );
    // Not restored to every destination, so not counted.
    assert_kept(&result, &[(&repository, path)], 0);
}

/// Two filesystem repositories hold different content under one coordinate
/// key, each in its own directory, and the archive carries one object for
/// the key. After the backup the second repository is redeployed with the
/// first one's content (a promotion). Its row changed since the backup, so
/// its copy is kept even though its new checksum is one the archive
/// recorded, for the other repository: the archive's one object for the key
/// need not be the bytes that row describes.
#[tokio::test]
async fn a_restore_compares_a_row_with_its_own_repositorys_archived_row_6976() {
    let Some(rig) = Rig::setup(2, true).await else {
        return;
    };
    let (path, key) = ("promoted/lib.jar", object_key("lib.jar"));
    rig.deploy(0, path, &key, BACKED_UP).await;
    rig.deploy(1, path, &key, b"what the second repository held")
        .await;
    let backup = rig.backup(&[(&key, BACKED_UP)]).await;
    rig.deploy(1, path, &key, BACKED_UP).await;

    let result = rig.restore(backup, true).await;
    let (first, second) = (rig.bytes(0, &key).await, rig.bytes(1, &key).await);
    let repository = rig.repos[1].1.clone();
    rig.teardown().await;

    assert_eq!(first.as_deref(), Some(BACKED_UP));
    assert_eq!(second.as_deref(), Some(BACKED_UP));
    assert_kept(&result, &[(&repository, path)], 0);
}

fn location(backend: &str, path: &str) -> StorageLocation {
    StorageLocation {
        backend: backend.into(),
        path: path.into(),
    }
}

fn live_row(repository: u128, checksum: &str) -> LiveObjectRow {
    LiveObjectRow {
        repository_id: Uuid::from_u128(repository),
        repository_key: "libs".into(),
        path: "a/b.jar".into(),
        checksum: checksum.into(),
        location: location("filesystem", "/data/libs"),
    }
}

#[test]
fn an_object_is_kept_only_when_a_live_row_has_a_checksum_the_archive_lacks_6976() {
    // Repository 1 held `a` and repository 2 held `b` under the key.
    let archived = vec![
        (Uuid::from_u128(1), "a".repeat(64)),
        (Uuid::from_u128(2), "b".repeat(64)),
    ];
    let (a, b, c) = (
        live_row(1, &"a".repeat(64)),
        live_row(2, &"b".repeat(64)),
        live_row(1, &"c".repeat(64)),
    );

    // Nothing reads it here: written.
    assert!(rows_changed_since_backup(&archived, []).is_empty());
    // Every live row matches the archive: written, which repairs the bytes.
    assert!(rows_changed_since_backup(&archived, [&a, &b]).is_empty());
    // Case and the padding of a `CHAR(64)` do not make a row differ.
    let upper = live_row(1, &format!(" {} ", "A".repeat(64)));
    assert!(rows_changed_since_backup(&archived, [&upper]).is_empty());
    // One live row changed since the backup: kept, and that row is named.
    assert_eq!(rows_changed_since_backup(&archived, [&a, &c]), vec![&c]);
    // A row is compared with its own repository's archived rows: repository
    // 2 now holding what the archive recorded for repository 1 has changed.
    let promoted = live_row(2, &"a".repeat(64));
    assert_eq!(
        rows_changed_since_backup(&archived, [&a, &promoted]),
        vec![&promoted]
    );
    // A repository the archive has no row for is compared with every
    // archived checksum of the object.
    let (outside_same, outside_other) =
        (live_row(3, &"b".repeat(64)), live_row(3, &"c".repeat(64)));
    assert_eq!(
        rows_changed_since_backup(&archived, [&outside_same, &outside_other]),
        vec![&outside_other]
    );
    // The archive recorded no checksum for the key: nothing to compare.
    assert!(rows_changed_since_backup(&[], [&c]).is_empty());
}

#[test]
fn only_locations_resolving_to_the_same_object_are_compared_6976() {
    let key = "maven/com/example/lib.jar";
    let libs = location("filesystem", "/data/libs");
    // Filesystem repositories each have their own directory.
    assert!(same_stored_object(
        &libs,
        &location("filesystem", "/data/libs/"),
        key,
        true
    ));
    assert!(!same_stored_object(
        &libs,
        &location("filesystem", "/data/other"),
        key,
        true
    ));
    // Bucket-root namespaces resolve at the global root for every
    // filesystem repository, when the registry has one.
    let cached = "proxy-cache/remote/lib.jar";
    let other = location("filesystem", "/data/other");
    assert!(same_stored_object(&libs, &other, cached, true));
    assert!(!same_stored_object(&libs, &other, cached, false));
    // A shared object store ignores the path; a different backend is a
    // different store.
    let s3 = location("s3", "repo/libs");
    assert!(same_stored_object(
        &s3,
        &location("s3", "repo/other"),
        key,
        false
    ));
    assert!(!same_stored_object(
        &s3,
        &location("gcs", "repo/libs"),
        key,
        false
    ));
    assert!(!same_stored_object(
        &s3,
        &location("filesystem", "repo/libs"),
        key,
        true
    ));
}

#[test]
fn a_kept_object_is_named_by_repository_and_path_6976() {
    assert_eq!(
        live_row(1, "x").describe("k/1"),
        "a/b.jar in repository libs (storage key k/1)"
    );
}
