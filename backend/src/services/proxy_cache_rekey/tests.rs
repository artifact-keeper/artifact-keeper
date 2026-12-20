//! A repository key changing hands, end to end through the repository
//! handlers, against a real database and a filesystem cache.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{Extension, Path, State};
use bytes::Bytes;
use futures::stream::BoxStream;
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::extractors::Json;
use crate::api::handlers::repositories::{
    create_repository, update_repository, UpdateRepositoryRequest,
};
use crate::api::handlers::test_db_helpers as tdh;
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::proxy_cache_scope::ProxyCacheScope;
use crate::services::proxy_service::ProxyService;
use crate::services::storage_service::{
    FilesystemBackend, KeyPage, PutStreamResult, StorageBackend, StorageService,
};

const PATH: &str = "pkgs/widget/widget-1.0.tar.gz";
const BODY: &[u8] = b"bytes repository A fetched from its own upstream";

/// A filesystem cache whose duplicates and deletes can be made to fail.
struct FlakyFs {
    inner: FilesystemBackend,
    fail_duplicate: AtomicBool,
    fail_delete: AtomicBool,
}

#[async_trait]
impl StorageBackend for FlakyFs {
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
        if self.fail_delete.load(Ordering::SeqCst) {
            return Err(AppError::Storage("injected delete failure".to_string()));
        }
        self.inner.delete(key).await
    }
    async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
        self.inner.list(prefix).await
    }
    async fn list_page(&self, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<KeyPage> {
        self.inner.list_page(prefix, cursor, limit).await
    }
    async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        self.inner.copy(source, dest).await
    }
    async fn duplicate(&self, source: &str, dest: &str) -> Result<()> {
        if self.fail_duplicate.load(Ordering::SeqCst) {
            return Err(AppError::Storage("injected copy failure".to_string()));
        }
        self.inner.duplicate(source, dest).await
    }
    async fn size(&self, key: &str) -> Result<u64> {
        self.inner.size(key).await
    }
    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        self.inner.put_stream(key, stream).await
    }
}

struct Rig {
    pool: PgPool,
    state: SharedState,
    proxy: Arc<ProxyService>,
    fs: Arc<FlakyFs>,
    dir: PathBuf,
    user_id: Uuid,
    admin: AuthExtension,
    repos: Vec<Uuid>,
}

impl Rig {
    async fn new() -> Option<Self> {
        let pool = tdh::try_pool().await?;
        let (user_id, username) = tdh::create_user(&pool).await;
        let dir = std::env::temp_dir().join(format!("ak-rekey-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let fs = Arc::new(FlakyFs {
            inner: FilesystemBackend::new(dir.clone()),
            fail_duplicate: AtomicBool::new(false),
            fail_delete: AtomicBool::new(false),
        });
        let proxy = Arc::new(ProxyService::new(
            pool.clone(),
            Arc::new(StorageService::new(fs.clone())),
            ProxyCacheScope::from_deployment_id(Uuid::new_v4()),
        ));
        let state = tdh::build_state(pool.clone(), dir.to_str().expect("utf-8 dir"));
        let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| unreachable!("fresh state"));
        state.set_proxy_service(proxy.clone());
        let mut admin = tdh::make_auth(user_id, &username);
        admin.is_admin = true;
        Some(Self {
            pool,
            state: Arc::new(state),
            proxy,
            fs,
            dir,
            user_id,
            admin,
            repos: Vec::new(),
        })
    }

    fn fresh_key(label: &str) -> String {
        format!("rekey-{label}-{}", Uuid::new_v4().simple())
    }

    async fn create(&mut self, key: &str) -> Result<Uuid> {
        let body = serde_json::json!({
            "key": key,
            "name": key,
            "format": "generic",
            "repo_type": "remote",
            "upstream_url": "https://example.com/files",
        });
        let (_, _, Json(repo)) = create_repository(
            State(self.state.clone()),
            Extension(Some(self.admin.clone())),
            Bytes::from(body.to_string()),
        )
        .await?;
        self.repos.push(repo.id);
        Ok(repo.id)
    }

    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let patch: UpdateRepositoryRequest =
            serde_json::from_value(serde_json::json!({ "key": to })).expect("rename body");
        update_repository(
            State(self.state.clone()),
            Extension(Some(self.admin.clone())),
            Path(from.to_string()),
            Json(patch),
        )
        .await
        .map(|_| ())
    }

    async fn cached(&self, key: &str) -> Option<Bytes> {
        self.proxy
            .get_cached_artifact_by_path(key, PATH)
            .await
            .expect("cache read")
            .map(|body| body.content)
    }

    /// Every object stored under `key`'s scoped and legacy roots.
    async fn objects_under(&self, key: &str) -> Vec<String> {
        let mut keys = Vec::new();
        for root in self.proxy.cache_scope().repo_roots(key) {
            keys.extend(self.fs.list(Some(&root)).await.expect("list"));
        }
        keys
    }

    async fn repo_key(&self, id: Uuid) -> String {
        sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .expect("repository key")
    }

    async fn cleanup(self) {
        for id in &self.repos {
            let _ = sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
            tdh::cleanup_member_repo(&self.pool, *id, &self.dir).await;
        }
        tdh::cleanup_user(&self.pool, self.user_id).await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A renamed repository keeps its cache under its new key, its catalog rows
/// follow, and a repository created with the old key sees none of it.
#[tokio::test]
async fn a_rename_moves_the_cache_and_a_reuse_of_the_old_key_sees_none_of_it() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let old_key = Rig::fresh_key("a");
    let new_key = Rig::fresh_key("a-renamed");
    let a = rig.create(&old_key).await.expect("create A");
    rig.proxy
        .cache_bytes_for_test(a, &old_key, PATH, BODY)
        .await
        .expect("cache A's file");
    assert_eq!(rig.cached(&old_key).await.as_deref(), Some(BODY));

    rig.rename(&old_key, &new_key).await.expect("rename A");

    assert_eq!(
        rig.cached(&new_key).await.as_deref(),
        Some(BODY),
        "the renamed repository serves its cache under its new key"
    );
    assert!(
        rig.objects_under(&old_key).await.is_empty(),
        "nothing is left under the old key: {:?}",
        rig.objects_under(&old_key).await
    );
    let (storage_key, metadata_key): (String, String) = sqlx::query_as(
        "SELECT storage_key, metadata_key FROM proxy_cache_artifacts WHERE repository_id = $1",
    )
    .bind(a)
    .fetch_one(&rig.pool)
    .await
    .expect("catalog row");
    let new_root = rig.proxy.cache_scope().repo_root(&new_key);
    assert!(storage_key.starts_with(&new_root), "{storage_key}");
    assert!(metadata_key.starts_with(&new_root), "{metadata_key}");

    let b = rig
        .create(&old_key)
        .await
        .expect("create B with A's old key");
    assert_ne!(a, b);
    assert_eq!(
        rig.cached(&old_key).await,
        None,
        "a repository reusing the key must not see A's cached files"
    );
    assert!(rig.proxy.list_cached_paths(&old_key).await.is_empty());
    rig.cleanup().await;
}

/// Content left under a key (a delete whose purge failed or has not run, or
/// a write that landed late) is purged when the key is claimed again.
#[tokio::test]
async fn a_create_purges_leftovers_of_a_deleted_repository() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let key = Rig::fresh_key("deleted");
    let a = rig.create(&key).await.expect("create A");
    rig.proxy
        .cache_bytes_for_test(a, &key, PATH, BODY)
        .await
        .expect("cache A's file");
    // A legacy (pre-scope) object of the same key, never served, still purged.
    let legacy = format!(
        "{}{PATH}/__content__",
        ProxyCacheScope::unscoped().repo_root(&key)
    );
    rig.fs
        .put(&legacy, Bytes::from_static(BODY))
        .await
        .expect("legacy object");
    // What a delete request does at once: the row leaves the key. Its job
    // (which would purge) has not run.
    sqlx::query("UPDATE repositories SET key = $2 WHERE id = $1")
        .bind(a)
        .bind(format!("~deleting~{}", Uuid::new_v4()))
        .execute(&rig.pool)
        .await
        .expect("delete-rename A");
    crate::services::proxy_service::forget_repository_keys(&[&key]).await;

    // While the leftovers cannot be removed, the key cannot be claimed.
    rig.fs.fail_delete.store(true, Ordering::SeqCst);
    let refused = rig.create(&key).await;
    assert!(
        matches!(refused, Err(AppError::ServiceUnavailable(_))),
        "{refused:?}"
    );
    rig.fs.fail_delete.store(false, Ordering::SeqCst);

    rig.create(&key).await.expect("create B with A's key");
    assert_eq!(rig.cached(&key).await, None);
    assert!(
        rig.objects_under(&key).await.is_empty(),
        "{:?}",
        rig.objects_under(&key).await
    );

    // A's fill that was still running when A lost the key commits nothing.
    rig.proxy
        .cache_bytes_for_test(a, &key, PATH, BODY)
        .await
        .expect("late fill");
    assert_eq!(
        rig.cached(&key).await,
        None,
        "a late fill of A must not land"
    );
    rig.cleanup().await;
}

/// A tree that cannot be duplicated refuses the rename: the repository keeps
/// its key and its cache, and nothing is left under the new key.
#[tokio::test]
async fn a_failed_move_refuses_the_rename_and_leaves_nothing_behind() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let old_key = Rig::fresh_key("stuck");
    let new_key = Rig::fresh_key("stuck-target");
    let a = rig.create(&old_key).await.expect("create A");
    rig.proxy
        .cache_bytes_for_test(a, &old_key, PATH, BODY)
        .await
        .expect("cache A's file");

    rig.fs.fail_duplicate.store(true, Ordering::SeqCst);
    let refused = rig.rename(&old_key, &new_key).await;
    rig.fs.fail_duplicate.store(false, Ordering::SeqCst);
    assert!(
        matches!(refused, Err(AppError::ServiceUnavailable(_))),
        "{refused:?}"
    );
    assert_eq!(rig.repo_key(a).await, old_key, "the rename did not happen");
    assert_eq!(rig.cached(&old_key).await.as_deref(), Some(BODY));
    assert!(
        rig.objects_under(&new_key).await.is_empty(),
        "{:?}",
        rig.objects_under(&new_key).await
    );

    // With storage healthy again the rename goes through.
    rig.rename(&old_key, &new_key).await.expect("rename A");
    assert_eq!(rig.cached(&new_key).await.as_deref(), Some(BODY));
    rig.cleanup().await;
}

/// When the old tree cannot be purged after the rename committed, what stays
/// there is purged by the next claim of the old key, before it can serve.
#[tokio::test]
async fn an_old_tree_left_by_a_failed_purge_is_removed_by_the_next_claim() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let old_key = Rig::fresh_key("left");
    let new_key = Rig::fresh_key("left-renamed");
    let a = rig.create(&old_key).await.expect("create A");
    rig.proxy
        .cache_bytes_for_test(a, &old_key, PATH, BODY)
        .await
        .expect("cache A's file");

    rig.fs.fail_delete.store(true, Ordering::SeqCst);
    rig.rename(&old_key, &new_key)
        .await
        .expect("a purge failure after the commit does not fail the rename");
    rig.fs.fail_delete.store(false, Ordering::SeqCst);
    assert_eq!(rig.repo_key(a).await, new_key);
    assert_eq!(rig.cached(&new_key).await.as_deref(), Some(BODY));
    assert!(
        !rig.objects_under(&old_key).await.is_empty(),
        "the injected failure left the old tree in place"
    );

    rig.create(&old_key)
        .await
        .expect("create B with A's old key");
    assert_eq!(rig.cached(&old_key).await, None);
    assert!(rig.objects_under(&old_key).await.is_empty());
    assert_eq!(rig.cached(&new_key).await.as_deref(), Some(BODY));
    rig.cleanup().await;
}

/// Renaming into a key purges what a previous holder left under it, so the
/// renamed repository serves only its own cache there.
#[tokio::test]
async fn a_rename_into_a_key_purges_what_was_left_under_it() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let key_a = Rig::fresh_key("into-a");
    let target = Rig::fresh_key("into-target");
    let a = rig.create(&key_a).await.expect("create A");
    let other = format!(
        "{}{}/__content__",
        rig.proxy.cache_scope().repo_root(&target),
        "pkgs/foreign/foreign-9.9.tar.gz"
    );
    rig.fs
        .put(&other, Bytes::from_static(b"a previous holder's bytes"))
        .await
        .expect("leftover");
    rig.proxy
        .cache_bytes_for_test(a, &key_a, PATH, BODY)
        .await
        .expect("cache A's file");

    rig.rename(&key_a, &target).await.expect("rename A");
    let left: Vec<String> = rig.objects_under(&target).await;
    assert!(!left.contains(&other), "{left:?}");
    assert_eq!(rig.cached(&target).await.as_deref(), Some(BODY));
    rig.cleanup().await;
}
