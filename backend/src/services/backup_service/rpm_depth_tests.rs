use super::*;
use crate::api::handlers::{rpm, test_db_helpers as tdh};
use crate::services::rpm_layout;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};

fn options() -> RestoreOptions {
    RestoreOptions {
        restore_database: true,
        restore_artifacts: true,
        target_repository_id: None,
        allow_unverified_archive: false,
        actor: None,
        rebind_identities_by_name: false,
    }
}

async fn native(
    f: &tdh::Fixture,
    method: &str,
    path: &str,
    body: &'static str,
) -> (StatusCode, Bytes) {
    tdh::send(
        f.router_with_auth(rpm::router()),
        Request::builder()
            .method(method)
            .uri(format!("/{}/{path}", f.repo_key))
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

async fn archive(
    service: &BackupService,
    repositories: &serde_json::Value,
    artifacts: &serde_json::Value,
    contents: &[(String, Vec<u8>)],
) -> Uuid {
    super::restore_identity_tests::archive_tables(
        service,
        &[
            ("repositories", repositories.clone()),
            ("artifacts", artifacts.clone()),
        ],
        contents,
    )
    .await
}

#[tokio::test]
async fn depth_archive_roundtrip_preserves_content_and_refuses_conflicts_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let storage = Arc::new(StorageService::new(Arc::new(
        crate::services::storage_service::FilesystemBackend::new(f.storage_dir.clone()),
    )));
    let service = BackupService::new(f.pool.clone(), storage);
    let mut conn = f.pool.acquire().await.unwrap();
    let plain = BackupService::export_table(&mut conn, "repositories")
        .await
        .unwrap();
    assert!(plain
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == f.repo_id.to_string())
        .unwrap()
        .get("repodata_depth")
        .is_none());
    rpm_layout::set_depth(&mut conn, f.repo_id, 1)
        .await
        .unwrap();
    sqlx::query("INSERT INTO repository_config(repository_id,key,value) VALUES($1,'not-for-backups','secret-test-value')")
        .bind(f.repo_id).execute(&mut *conn).await.unwrap();
    for (path, body) in [
        ("a/pkg-1-1.noarch.rpm", "first"),
        ("b/pkg-1-1.noarch.rpm", "second"),
    ] {
        let (status, response) = native(&f, "PUT", path, body).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&response)
        );
    }
    // Use production exporters and codec, scoped to this fixture so a restore
    // cannot recreate repositories belonging to concurrently running tests.
    let exported = BackupService::export_table(&mut conn, "repositories")
        .await
        .unwrap();
    let repositories = serde_json::json!([exported
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.repo_id.to_string())
        .unwrap()
        .clone()]);
    assert_eq!(repositories[0]["repodata_depth"], 1);
    assert!(!repositories.to_string().contains("secret-test-value"));
    let artifacts = BackupService::export_artifacts(&mut conn, Some(&[f.repo_id]), None)
        .await
        .unwrap();
    let mut contents = Vec::new();
    for row in artifacts.as_array().unwrap() {
        let key = row["storage_key"].as_str().unwrap().to_string();
        contents.push((
            key.clone(),
            service.storage.get(&key).await.unwrap().to_vec(),
        ));
    }
    drop(conn);
    let good = archive(&service, &repositories, &artifacts, &contents).await;
    let mut backups = vec![good];
    sqlx::query("DELETE FROM repositories WHERE id=$1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
    for (key, _) in &contents {
        f.state.storage.delete(key).await.unwrap();
    }
    let restored = service.restore(good, options()).await.unwrap();
    assert!(restored.errors.is_empty(), "{:?}", restored.errors);
    assert_eq!(rpm_layout::depth(&f.pool, f.repo_id).await.unwrap(), 1);
    for (root, expected) in [("a", "first"), ("b", "second")] {
        let (status, bytes) = native(&f, "GET", &format!("{root}/pkg-1-1.noarch.rpm"), "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, expected);
        let (status, xml) = native(&f, "GET", &format!("{root}/repodata/repomd.xml"), "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&xml).contains("-primary.xml.gz\"/>"));
        let (status, primary) =
            native(&f, "GET", &format!("{root}/repodata/primary.xml.gz"), "").await;
        assert_eq!(status, StatusCode::OK);
        use std::io::Read;
        let mut primary_xml = String::new();
        flate2::read::GzDecoder::new(primary.as_ref())
            .read_to_string(&mut primary_xml)
            .unwrap();
        assert!(primary_xml.contains("href=\"pkg-1-1.noarch.rpm\""));
        assert!(primary_xml.contains(
            &crate::services::artifact_service::ArtifactService::calculate_sha256(
                expected.as_bytes()
            )
        ));
    }
    assert_eq!(
        native(&f, "GET", "repodata/repomd.xml", "").await.0,
        StatusCode::NOT_FOUND
    );
    assert!(service
        .restore(good, options())
        .await
        .unwrap()
        .errors
        .is_empty());
    for value in [
        Some(serde_json::json!(2)),
        None,
        Some(serde_json::Value::Null),
    ] {
        let mut conflicting = repositories.clone();
        if let Some(value) = value {
            conflicting[0]["repodata_depth"] = value;
        } else {
            conflicting[0]
                .as_object_mut()
                .unwrap()
                .remove("repodata_depth");
        }
        let bad = archive(&service, &conflicting, &artifacts, &contents).await;
        backups.push(bad);
        assert!(service.restore(bad, options()).await.is_err());
        assert_eq!(rpm_layout::depth(&f.pool, f.repo_id).await.unwrap(), 1);
    }
    let mut invalid_artifacts = artifacts.clone();
    invalid_artifacts[0]["path"] = "pkg.rpm".into();
    let bad = archive(&service, &repositories, &invalid_artifacts, &contents).await;
    backups.push(bad);
    sqlx::query("DELETE FROM repositories WHERE id=$1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(service.restore(bad, options()).await.is_err());
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM repositories WHERE id=$1)")
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert!(
        !exists,
        "layout failure must roll back the repository and every artifact"
    );
    service.restore(good, options()).await.unwrap();
    sqlx::query("DELETE FROM backups WHERE id=ANY($1)")
        .bind(backups)
        .execute(&f.pool)
        .await
        .unwrap();
    f.teardown().await;
}

#[tokio::test]
async fn depth_restore_waits_for_an_in_flight_layout_writer_6391() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let storage = Arc::new(StorageService::new(Arc::new(
        crate::services::storage_service::FilesystemBackend::new(f.storage_dir.clone()),
    )));
    let service = BackupService::new(f.pool.clone(), storage);
    let mut conn = f.pool.acquire().await.unwrap();
    let exported = BackupService::export_table(&mut conn, "repositories")
        .await
        .unwrap();
    let mut repositories = serde_json::json!([exported
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.repo_id.to_string())
        .unwrap()
        .clone()]);
    repositories[0]["repodata_depth"] = serde_json::json!(1);
    rpm_layout::set_depth(&mut conn, f.repo_id, 1)
        .await
        .unwrap();
    drop(conn);
    let backup = archive(&service, &repositories, &serde_json::json!([]), &[]).await;
    sqlx::query("DELETE FROM repositories WHERE id=$1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();

    // An artifact writer holds the repository's shared layout lock while its
    // transaction commits. The restore must wait for it, not report a conflict.
    let writer = hold_shared_layout_lock(&f.pool, f.repo_id).await;
    let restore = service.restore(backup, options());
    tokio::pin!(restore);
    tokio::select! {
        result = &mut restore => panic!("restore must wait for the layout writer: {result:?}"),
        _ = wait_for_queued_layout_lock(&f.pool, f.repo_id) => {}
    }
    writer.rollback().await.unwrap();
    let restored = tokio::time::timeout(std::time::Duration::from_secs(10), restore)
        .await
        .expect("restore must finish once the writer commits")
        .unwrap();
    assert!(restored.errors.is_empty(), "{:?}", restored.errors);
    assert_eq!(rpm_layout::depth(&f.pool, f.repo_id).await.unwrap(), 1);
    sqlx::query("DELETE FROM backups WHERE id=$1")
        .bind(backup)
        .execute(&f.pool)
        .await
        .unwrap();
    f.teardown().await;
}

#[test]
fn archived_depth_values_are_strict_and_legacy_absence_means_zero_4216() {
    let id = Uuid::new_v4();
    let row =
        serde_json::json!({"id":id,"format":"rpm","repo_type":"local","curation_enabled":false});
    let entries = |row| {
        vec![(
            "database/repositories.json".into(),
            serde_json::to_vec(&vec![row]).unwrap(),
        )]
    };
    assert_eq!(
        archive_repository_layouts(&entries(row.clone())).unwrap()[&id],
        0
    );
    for value in [
        serde_json::json!(null),
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::json!("1"),
        serde_json::json!(1024),
    ] {
        let mut invalid = row.clone();
        invalid["repodata_depth"] = value;
        assert!(archive_repository_layouts(&entries(invalid)).is_err());
    }
    let mut valid = row;
    valid["repodata_depth"] = 2.into();
    assert_eq!(
        archive_repository_layouts(&entries(valid.clone())).unwrap()[&id],
        2
    );
    valid["repo_type"] = "virtual".into();
    assert!(archive_repository_layouts(&entries(valid)).is_err());
}

/// The layout lock an in-flight artifact write holds on `repo_id`.
async fn hold_shared_layout_lock(
    pool: &sqlx::PgPool,
    repo_id: Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('rpm-depth:' || $1::text, 0))",
    )
    .bind(repo_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx
}

/// Resolves once some session is waiting (not granted) on `repo_id`'s layout
/// lock, so a test releases the holder only after the waiter is queued.
/// Panics after 5 seconds.
async fn wait_for_queued_layout_lock(pool: &sqlx::PgPool, repo_id: Uuid) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks \
             WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1 \
               AND ((classid::bigint << 32) | objid::bigint) \
                   = hashtextextended('rpm-depth:' || $1::text, 0)",
        )
        .bind(repo_id)
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no session queued on the layout lock within 5s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[test]
fn restore_lock_wait_cancellations_map_to_conflict_6517() {
    assert!(super::is_lock_wait_cancelled_code("55P03"));
    assert!(super::is_lock_wait_cancelled_code("57014"));
    assert!(!super::is_lock_wait_cancelled_code("40P01"));
    assert!(!super::is_lock_wait_cancelled_code("25P02"));
}

#[tokio::test]
async fn depth_restore_statement_timeout_maps_to_conflict_6517() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let mut conn = f.pool.acquire().await.unwrap();
    rpm_layout::set_depth(&mut conn, f.repo_id, 1)
        .await
        .unwrap();
    drop(conn);

    let writer = hold_shared_layout_lock(&f.pool, f.repo_id).await;
    let mut tx = f.pool.begin().await.unwrap();
    sqlx::query("SET LOCAL statement_timeout = '100ms'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut layouts = std::collections::BTreeMap::new();
    layouts.insert(f.repo_id, 1u32);
    let err = super::validate_restore_layouts_with_timeout(&mut tx, &layouts, true, "5s")
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::Conflict(ref message) if message == "Repository layout is being changed; retry the operation"),
        "statement timeout should map to the existing Conflict: {err:?}"
    );
    tx.rollback().await.unwrap();
    writer.rollback().await.unwrap();
    f.teardown().await;
}

#[tokio::test]
async fn depth_restore_layout_lock_timeout_maps_to_conflict_6517() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let mut conn = f.pool.acquire().await.unwrap();
    rpm_layout::set_depth(&mut conn, f.repo_id, 1)
        .await
        .unwrap();
    drop(conn);

    let writer = hold_shared_layout_lock(&f.pool, f.repo_id).await;
    let mut tx = f.pool.begin().await.unwrap();
    let mut layouts = std::collections::BTreeMap::new();
    layouts.insert(f.repo_id, 1u32);
    let err = super::validate_restore_layouts_with_timeout(&mut tx, &layouts, true, "100ms")
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::Conflict(ref message) if message == "Repository layout is being changed; retry the operation"),
        "lock timeout should map to the existing Conflict: {err:?}"
    );
    // The timeout aborts the transaction, so the caller rolls it back;
    // lock_timeout is LOCAL and cannot be read/reset on the aborted tx.
    tx.rollback().await.unwrap();
    writer.rollback().await.unwrap();
    f.teardown().await;
}

#[tokio::test]
async fn depth_restore_layout_lock_success_restores_lock_timeout_6517() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let mut conn = f.pool.acquire().await.unwrap();
    rpm_layout::set_depth(&mut conn, f.repo_id, 1)
        .await
        .unwrap();
    drop(conn);

    let mut tx = f.pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '7s'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut layouts = std::collections::BTreeMap::new();
    layouts.insert(f.repo_id, 1u32);
    super::validate_restore_layouts_with_timeout(&mut tx, &layouts, true, "100ms")
        .await
        .expect("layout validation should succeed without lock contention");
    let lock_timeout: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        lock_timeout, "7s",
        "restore lock timeout must be restored after successful validation"
    );
    tx.rollback().await.unwrap();
    f.teardown().await;
}

#[tokio::test]
async fn legacy_archive_restores_row_by_row_without_layout_locks_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let storage = Arc::new(StorageService::new(Arc::new(
        crate::services::storage_service::FilesystemBackend::new(f.storage_dir.clone()),
    )));
    let service = BackupService::new(f.pool.clone(), storage);
    let mut conn = f.pool.acquire().await.unwrap();
    let exported = BackupService::export_table(&mut conn, "repositories")
        .await
        .unwrap();
    drop(conn);
    let repositories = serde_json::json!([exported
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.repo_id.to_string())
        .unwrap()
        .clone()]);
    assert!(repositories[0].get("repodata_depth").is_none());
    let legacy = archive(&service, &repositories, &serde_json::json!([]), &[]).await;
    // A depth-zero archive installs no layout, so an upload in flight on one
    // of its repositories must not make the whole restore fail (it did while
    // every restore ran in one transaction holding exclusive layout locks).
    let upload = hold_shared_layout_lock(&f.pool, f.repo_id).await;
    let restored = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        service.restore(legacy, options()),
    )
    .await
    .expect("restore must not wait on the layout lock")
    .expect("legacy restore succeeds while an upload is in flight");
    assert!(restored.errors.is_empty(), "{:?}", restored.errors);
    upload.rollback().await.unwrap();
    sqlx::query("DELETE FROM backups WHERE id=$1")
        .bind(legacy)
        .execute(&f.pool)
        .await
        .unwrap();
    f.teardown().await;
}

#[tokio::test]
async fn strict_restore_adds_no_subtransaction_per_row_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let mut conn = f.pool.acquire().await.unwrap();
    let exported = BackupService::export_table(&mut conn, "repositories")
        .await
        .unwrap();
    drop(conn);
    let template = exported
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.repo_id.to_string())
        .unwrap()
        .clone();
    // More rows than PostgreSQL's per-backend subtransaction cache (64).
    let rows: Vec<serde_json::Value> = (0..80)
        .map(|i| {
            let mut row = template.clone();
            row["id"] = serde_json::json!(Uuid::new_v4());
            row["key"] = serde_json::json!(format!("{}-strict-{i}", f.repo_key));
            row
        })
        .collect();
    let content = serde_json::to_vec(&rows).unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    let restored = BackupService::restore_table_in(
        &mut tx,
        "repositories",
        &content,
        true,
        &IdentityRemap::default(),
        &mut HeldBack::new(false),
    )
    .await
    .unwrap();
    assert_eq!(restored.restored, rows.len());
    assert!(restored.failed.is_empty());
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&mut *tx)
        .await
        .unwrap();
    let (subxacts, overflowed): (i32, bool) = sqlx::query_as(
        "SELECT s.subxact_count, s.subxact_overflowed \
         FROM pg_stat_get_backend_idset() b, LATERAL pg_stat_get_backend_subxact(b) s \
         WHERE pg_stat_get_backend_pid(b) = pg_backend_pid()",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        subxacts, 0,
        "strict restore must not open a savepoint per row"
    );
    assert!(!overflowed);
    tx.rollback().await.unwrap();
    f.teardown().await;
}

#[tokio::test]
async fn bytes_only_restore_is_not_refused_over_a_layout_it_does_not_install_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let storage = Arc::new(StorageService::new(Arc::new(
        crate::services::storage_service::FilesystemBackend::new(f.storage_dir.clone()),
    )));
    let service = BackupService::new(f.pool.clone(), storage);
    let mut conn = f.pool.acquire().await.unwrap();
    let exported = BackupService::export_table(&mut conn, "repositories")
        .await
        .unwrap();
    let repositories = serde_json::json!([exported
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.repo_id.to_string())
        .unwrap()
        .clone()]);
    let legacy = archive(&service, &repositories, &serde_json::json!([]), &[]).await;
    // The repository gains a layout after the (depth-zero) backup was taken.
    rpm_layout::set_depth(&mut conn, f.repo_id, 1)
        .await
        .unwrap();
    drop(conn);
    let bytes_only = RestoreOptions {
        restore_database: false,
        ..options()
    };
    let restored = service
        .restore(legacy, bytes_only)
        .await
        .expect("a bytes-only restore installs no layout and must not be refused over one");
    assert!(restored.errors.is_empty(), "{:?}", restored.errors);
    // Restoring the rows is still refused: the legacy record would describe
    // the repository at depth zero.
    assert!(matches!(
        service.restore(legacy, options()).await,
        Err(AppError::Conflict(_))
    ));
    assert_eq!(rpm_layout::depth(&f.pool, f.repo_id).await.unwrap(), 1);
    sqlx::query("DELETE FROM backups WHERE id=$1")
        .bind(legacy)
        .execute(&f.pool)
        .await
        .unwrap();
    f.teardown().await;
}
