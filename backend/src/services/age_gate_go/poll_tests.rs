use super::*;

pub(super) async fn enable_test_policy(db: &PgPool) {
    sqlx::query("CREATE TEMP TABLE repositories (LIKE public.repositories INCLUDING ALL)")
        .execute(db)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TEMP TABLE repository_config (LIKE public.repository_config INCLUDING ALL)",
    )
    .execute(db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO repositories (key, name, format, repo_type, visibility, storage_path, upstream_url,
             age_gate_enabled, age_gate_mode, age_gate_min_age_days)
         VALUES ('online', 'online', 'go', 'remote', 'private', 'online', $1, true, 'upstream_publish_time', 7)",
    )
    .bind(PROXY)
    .execute(db)
    .await
    .unwrap();
}

async fn test_pool() -> Option<PgPool> {
    let db = crate::testing::try_pool_with(1).await?;
    enable_test_policy(&db).await;
    sqlx::query(
        "CREATE TEMP TABLE go_module_index_window (LIKE public.go_module_index_window INCLUDING ALL)",
    )
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("CREATE TEMP TABLE go_module_index (LIKE public.go_module_index INCLUDING ALL)")
        .execute(&db)
        .await
        .unwrap();
    Some(db)
}

async fn page(db: &PgPool) -> (Time, Time, [Entry; 1]) {
    let end: Time = sqlx::query_scalar("SELECT now()")
        .fetch_one(db)
        .await
        .unwrap();
    let floor = end - TimeDelta::days(8);
    let entries = [Entry {
        path: "example.org/M".into(),
        version: "v1.0.0".into(),
        timestamp: end,
    }];
    (floor, end, entries)
}

async fn index_state(db: &PgPool) -> (Option<Window>, i64) {
    let mut conn = db.acquire().await.unwrap();
    let window = read_window(&mut conn).await.unwrap();
    let row_count = sqlx::query_scalar("SELECT count(*) FROM go_module_index")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    (window, row_count)
}

#[tokio::test]
async fn cache_only_remotes_keep_evidence_without_polling_or_setting_the_horizon() {
    let Some(db) = test_pool().await else {
        return;
    };
    sqlx::query(
        "INSERT INTO repositories (key, name, format, repo_type, visibility, storage_path, upstream_url,
             age_gate_enabled, age_gate_mode, age_gate_min_age_days)
         VALUES ('offline', 'offline', 'go', 'remote', 'private', 'offline', $1 || '/', true, 'upstream_publish_time', 365),
                ('private', 'private', 'go', 'remote', 'private', 'private', 'https://private.example', true, 'upstream_publish_time', 90)",
    )
    .bind(PROXY)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO repository_config (repository_id, key, value)
         SELECT id, $1, ' Cache-Only ' FROM repositories WHERE key = 'offline'",
    )
    .bind(UpstreamMode::CONFIG_KEY)
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(prepare_poll(&db, false).await.unwrap(), Some((7, None)));

    let (floor, end, entries) = page(&db).await;
    store_page(&db, None, floor, floor, end, &entries)
        .await
        .unwrap();
    assert_eq!(prepare_poll(&db, true).await.unwrap(), None);
    assert_eq!(index_state(&db).await, (Some((floor, end)), 1));

    sqlx::query(
        "INSERT INTO repository_config (repository_id, key, value)
         SELECT id, $1, 'cache_only' FROM repositories WHERE key = 'online'",
    )
    .bind(UpstreamMode::CONFIG_KEY)
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(prepare_poll(&db, false).await.unwrap(), None);
    assert_eq!(index_state(&db).await, (Some((floor, end)), 1));
    let later = end + TimeDelta::seconds(1);
    store_page(&db, Some((floor, end)), floor, end, later, &entries)
        .await
        .unwrap();
    assert_eq!(index_state(&db).await, (Some((floor, end)), 1));
}

#[tokio::test]
async fn losing_the_last_eligible_policy_clears_the_index_and_rejects_stale_pages() {
    let Some(db) = test_pool().await else {
        return;
    };
    let (floor, end, entries) = page(&db).await;
    for (enabled, mode, days) in [
        (false, "upstream_publish_time", 7),
        (true, "first_seen", 7),
        (true, "upstream_publish_time", 0),
    ] {
        let (_, initial_window) = prepare_poll(&db, false).await.unwrap().unwrap();
        assert_eq!(initial_window, None);
        store_page(&db, initial_window, floor, floor, end, &entries)
            .await
            .unwrap();
        assert_eq!(index_state(&db).await, (Some((floor, end)), 1));

        sqlx::query(
            "UPDATE repositories SET age_gate_enabled = $1, age_gate_mode = $2, age_gate_min_age_days = $3",
        )
        .bind(enabled)
        .bind(mode)
        .bind(days)
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(prepare_poll(&db, false).await.unwrap(), None);
        assert_eq!(index_state(&db).await, (None, 0));

        // A replica that fetched from the original empty window must not
        // repopulate it after another replica has cleared the last policy.
        store_page(&db, initial_window, floor, floor, end, &entries)
            .await
            .unwrap();
        assert_eq!(index_state(&db).await, (None, 0));

        sqlx::query(
            "UPDATE repositories SET age_gate_enabled = true, age_gate_mode = 'upstream_publish_time',
                 age_gate_min_age_days = 7",
        )
        .execute(&db)
        .await
        .unwrap();
    }
}
