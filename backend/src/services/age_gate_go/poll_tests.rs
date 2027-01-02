use super::*;

pub(super) async fn enable_test_policy(db: &PgPool) {
    sqlx::query("CREATE TEMP TABLE scheduler_leases (LIKE public.scheduler_leases INCLUDING ALL)")
        .execute(db)
        .await
        .unwrap();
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

async fn expire_poll(db: &PgPool) {
    let updated =
        sqlx::query("UPDATE scheduler_leases SET lease_expires_at = now() WHERE job_name = $1")
            .bind(POLL_JOB)
            .execute(db)
            .await
            .unwrap();
    assert_eq!(updated.rows_affected(), 1);
}

async fn unexpected_fetch(_: Time) -> anyhow::Result<Vec<Entry>> {
    panic!("a second poller contacted the public index")
}

#[tokio::test]
async fn concurrent_and_staggered_pollers_share_the_idle_interval() {
    let Some(db) = test_pool().await else {
        return;
    };
    let (_, end, entries) = page(&db).await;
    let (started, waiting) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    let first = poll(&db, |_| async move {
        started.send(()).unwrap();
        paused.await.unwrap();
        Ok(entries.into())
    });
    let second = async {
        waiting.await.unwrap();
        // Even a single-connection pool must be free while HTTP is in flight.
        assert_eq!(index_state(&db).await, (None, 0));
        assert!(!poll(&db, unexpected_fetch).await.unwrap());
        resume.send(()).unwrap();
    };
    let (stored, ()) = tokio::join!(first, second);
    assert!(!stored.unwrap());
    assert_eq!(index_state(&db).await.0.unwrap().1, end);
    assert!(!poll(&db, unexpected_fetch).await.unwrap());

    expire_poll(&db).await;
    assert!(!poll(&db, |since| async move {
        assert_eq!(since, end);
        Ok(Vec::new())
    })
    .await
    .unwrap());
    assert!(!poll(&db, unexpected_fetch).await.unwrap());
}

#[tokio::test]
async fn full_page_with_one_timestamp_preserves_coverage_and_retries_from_same_cursor() {
    let Some(db) = test_pool().await else {
        return;
    };
    let (_, end, entries) = page(&db).await;
    assert!(!poll(&db, |_| async { Ok(entries.into()) }).await.unwrap());
    let before = index_state(&db).await;
    expire_poll(&db).await;
    assert!(!poll(&db, |since| async move {
        assert_eq!(since, end);
        Ok((0..PAGE)
            .map(|i| Entry {
                path: "example.org/M".into(),
                version: format!("v1.1.{i}"),
                timestamp: end + TimeDelta::microseconds(1),
            })
            .collect())
    })
    .await
    .unwrap());
    assert_eq!(index_state(&db).await, before);
    assert!(!poll(&db, unexpected_fetch).await.unwrap());

    expire_poll(&db).await;
    assert!(!poll(&db, |since| async move {
        assert_eq!(since, end);
        Ok(Vec::new())
    })
    .await
    .unwrap());
}

#[tokio::test]
async fn failed_and_cancelled_polls_expire_and_late_results_cannot_commit() {
    let Some(db) = test_pool().await else {
        return;
    };
    assert!(poll(&db, |_| async { anyhow::bail!("index unavailable") })
        .await
        .is_err());
    assert!(!poll(&db, unexpected_fetch).await.unwrap());
    expire_poll(&db).await;

    let (started, waiting) = tokio::sync::oneshot::channel();
    tokio::select! {
        _ = poll(&db, |_| async move {
            started.send(()).unwrap();
            std::future::pending().await
        }) => panic!("expected an in-flight poll"),
        result = waiting => result.unwrap(),
    }
    assert!(!poll(&db, unexpected_fetch).await.unwrap());
    expire_poll(&db).await;

    let (_, _, entries) = page(&db).await;
    poll(&db, |_| async {
        expire_poll(&db).await;
        // The successor claimed the same empty window but saw no new rows.
        poll(&db, |_| async { Ok(Vec::new()) }).await?;
        Ok(entries.into())
    })
    .await
    .unwrap();
    assert_eq!(index_state(&db).await, (None, 0));
    expire_poll(&db).await;
    let (_, _, entries) = page(&db).await;
    poll(&db, |_| async { Ok(entries.into()) }).await.unwrap();
    assert_eq!(index_state(&db).await.1, 1);
}

#[tokio::test]
async fn full_page_shortens_the_shared_wait_and_larger_policies_replay_history() {
    let Some(db) = test_pool().await else {
        return;
    };
    let end = Utc::now();
    let full = poll(&db, |_| async {
        Ok((0..PAGE)
            .map(|i| Entry {
                path: "example.org/M".into(),
                version: format!("v1.0.{i}"),
                timestamp: end - TimeDelta::seconds((PAGE - i) as i64),
            })
            .collect())
    })
    .await
    .unwrap();
    assert!(full);
    let backfilling: bool = sqlx::query_scalar(
        "SELECT lease_expires_at - updated_at = interval '1 second'
         FROM scheduler_leases WHERE job_name = $1",
    )
    .bind(POLL_JOB)
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(backfilling);
    expire_poll(&db).await;
    // Change the horizon exactly as the next poller takes over. The
    // pre-claim snapshot would resume from the old cursor.
    sqlx::raw_sql(
        "CREATE FUNCTION pg_temp.extend_policy() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             UPDATE repositories SET age_gate_min_age_days = 30;
             RETURN NEW;
         END; $$;
         CREATE TRIGGER extend_policy AFTER UPDATE ON scheduler_leases
         FOR EACH ROW EXECUTE FUNCTION pg_temp.extend_policy();",
    )
    .execute(&db)
    .await
    .unwrap();
    poll(&db, |since| async move {
        assert!(since < end - TimeDelta::days(30));
        Ok(Vec::new())
    })
    .await
    .unwrap();
    assert!(!poll(&db, unexpected_fetch).await.unwrap());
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
    let lease = claim_poll(&db).await.unwrap().unwrap();
    store_page(&db, &lease, None, floor, floor, end, &entries)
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
    store_page(&db, &lease, Some((floor, end)), floor, end, later, &entries)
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
    let lease = claim_poll(&db).await.unwrap().unwrap();
    for (enabled, mode, days) in [
        (false, "upstream_publish_time", 7),
        (true, "first_seen", 7),
        (true, "upstream_publish_time", 0),
    ] {
        let (_, initial_window) = prepare_poll(&db, false).await.unwrap().unwrap();
        assert_eq!(initial_window, None);
        store_page(&db, &lease, initial_window, floor, floor, end, &entries)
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
        store_page(&db, &lease, initial_window, floor, floor, end, &entries)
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
