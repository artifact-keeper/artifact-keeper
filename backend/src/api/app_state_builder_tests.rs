//! One AppState builder, and the identity of what it shares (#6740).
//!
//! Every handler, middleware and background task reaches the application's
//! shared components through clones of one `AppState`, and the bcrypt cap
//! through a process-wide static that `AppState::new` installs. Both are
//! identities, not values: a second instance of the event bus, a cache or
//! the cap compiles and type-checks and is still a bug (events nobody
//! receives, a cache never invalidated, two caps). The coarse crate split
//! (#6741) moves these types and statics across crate boundaries, where a
//! duplicated static or a second builder is easy to introduce, so the
//! identities are pinned here with `Arc::ptr_eq`.

use std::sync::Arc;

use sqlx::PgPool;

use crate::api::AppState;
use crate::config::Config;
use crate::storage::filesystem::FilesystemStorage;
use crate::storage::{StorageBackend, StorageRegistry};

fn build(config: Config) -> AppState {
    let pool = PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake")
        .expect("connect_lazy does not connect");
    let storage: Arc<dyn StorageBackend> =
        Arc::new(FilesystemStorage::new("/tmp/ak-app-state-builder-test"));
    let registry = Arc::new(StorageRegistry::new(
        std::collections::HashMap::new(),
        "filesystem".to_string(),
    ));
    AppState::new(config, pool, storage, registry)
}

#[tokio::test]
async fn clones_share_every_component() {
    let a = build(Config::test_config());
    let b = a.clone();
    assert!(Arc::ptr_eq(&a.storage, &b.storage));
    assert!(Arc::ptr_eq(&a.storage_registry, &b.storage_registry));
    assert!(Arc::ptr_eq(&a.auth_service, &b.auth_service));
    assert!(Arc::ptr_eq(&a.permission_service, &b.permission_service));
    assert!(Arc::ptr_eq(&a.setup_required, &b.setup_required));
    assert!(Arc::ptr_eq(&a.event_bus, &b.event_bus));
    assert!(Arc::ptr_eq(&a.repo_cache, &b.repo_cache));
    assert!(Arc::ptr_eq(&a.repo_miss_cache, &b.repo_miss_cache));
    assert!(Arc::ptr_eq(&a.index_cache, &b.index_cache));
    assert!(Arc::ptr_eq(
        &a.upstream_feed_status,
        &b.upstream_feed_status
    ));
    assert!(Arc::ptr_eq(
        &a.signed_release_cache,
        &b.signed_release_cache
    ));
    assert!(Arc::ptr_eq(
        &a.signed_release_cache_index,
        &b.signed_release_cache_index
    ));
    assert!(Arc::ptr_eq(&a.rpm_repodata_cache, &b.rpm_repodata_cache));
    assert!(Arc::ptr_eq(&a.guest_access_policy, &b.guest_access_policy));
    assert!(Arc::ptr_eq(&a.transfer_meter, &b.transfer_meter));
}

#[tokio::test]
async fn each_build_owns_its_components_but_the_auth_cap_is_process_wide() {
    // nextest runs each test in a process of its own; under a shared-process
    // runner another test may have installed the cap first (first-wins), and
    // then there is nothing this test can pin.
    if crate::services::auth_service::installed_global_auth_semaphore().is_some() {
        eprintln!("skipped: a process-wide auth cap was installed before this test");
        return;
    }
    let mut config = Config::test_config();
    config.auth_max_concurrency = 3;
    let a = build(config.clone());
    let cap = a
        .auth_semaphore
        .clone()
        .expect("auth_max_concurrency 3 sets a cap");
    let installed = crate::services::auth_service::installed_global_auth_semaphore()
        .expect("AppState::new installs the process-wide cap");
    assert!(
        Arc::ptr_eq(&cap, &installed),
        "the cap AppState holds must be the one auth_service enforces"
    );

    // A second build has caches and a bus of its own; the process-wide cap
    // stays the first one (install is first-wins).
    let b = build(config);
    assert!(!Arc::ptr_eq(&a.event_bus, &b.event_bus));
    assert!(!Arc::ptr_eq(&a.repo_cache, &b.repo_cache));
    assert!(!Arc::ptr_eq(&a.auth_service, &b.auth_service));
    assert!(!Arc::ptr_eq(&a.permission_service, &b.permission_service));
    let still =
        crate::services::auth_service::installed_global_auth_semaphore().expect("still installed");
    assert!(Arc::ptr_eq(&cap, &still));
}
