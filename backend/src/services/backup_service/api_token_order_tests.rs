//! `api_tokens.parent_token_id` references another row of the same table
//! (GHSA-756c-4f93-5cmr), and a restore inserts rows one by one in export
//! order. A child token whose row sits physically before its parent's (the
//! parent was updated after the child was minted) must still come back.

use super::*;
use crate::api::handlers::test_db_helpers as tdh;

async fn seed(pool: &PgPool, user_id: Uuid, parent: Option<Uuid>) -> Uuid {
    let prefix = Uuid::new_v4().simple().to_string()[..8].to_string();
    sqlx::query_scalar(
        "INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, scopes, parent_token_id) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(user_id)
    .bind(format!("order-{prefix}"))
    .bind(format!("placeholder-hash-{prefix}"))
    .bind(&prefix)
    .bind(vec!["read:artifacts".to_string()])
    .bind(parent)
    .fetch_one(pool)
    .await
    .expect("seed api token")
}

/// Physical order of `ids` in a sequential scan.
async fn heap_order(conn: &mut sqlx::PgConnection, ids: &[Uuid]) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM api_tokens WHERE id = ANY($1) ORDER BY ctid")
        .bind(ids)
        .fetch_all(conn)
        .await
        .expect("heap order")
}

#[tokio::test]
async fn restore_keeps_a_child_token_stored_before_its_parent() {
    let Some(pool) = tdh::try_pool().await else {
        return;
    };
    let (user_id, _) = tdh::create_user(&pool).await;
    let parent = seed(&pool, user_id, None).await;
    let child = seed(&pool, user_id, Some(parent)).await;
    let grandchild = seed(&pool, user_id, Some(child)).await;
    let ids = [parent, child, grandchild];

    // Using or revoking a parent writes a new row version; push the parent's
    // and then the child's after the grandchild's, so the heap holds the
    // generations in reverse. One transaction, because the row versions it
    // leaves behind cannot be cleaned up before it ends: no update gets an
    // earlier slot of the page back.
    let mut tx = pool.begin().await.expect("begin");
    for _ in 0..200 {
        if heap_order(&mut tx, &ids).await == [grandchild, child, parent] {
            break;
        }
        for id in [child, parent] {
            sqlx::query("UPDATE api_tokens SET last_used_at = clock_timestamp() WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .expect("touch token");
        }
    }
    let stored = heap_order(&mut tx, &ids).await;
    tx.commit().await.expect("commit");

    let mut conn = pool.acquire().await.expect("acquire");
    let exported = BackupService::export_table(&mut conn, "api_tokens")
        .await
        .expect("export api_tokens");
    let ours: Vec<serde_json::Value> = exported
        .as_array()
        .expect("array")
        .iter()
        .filter(|row| ids.iter().any(|id| row["id"] == id.to_string()))
        .cloned()
        .collect();
    let exported_order: Vec<String> = ours
        .iter()
        .map(|row| row["id"].as_str().unwrap_or_default().to_string())
        .collect();
    let content = serde_json::to_vec(&ours).expect("serialize");

    let restore = |strict: bool| {
        let pool = pool.clone();
        let content = content.clone();
        async move {
            sqlx::query("DELETE FROM api_tokens WHERE id = ANY($1)")
                .bind(&ids[..])
                .execute(&pool)
                .await
                .expect("clear tokens");
            let mut conn = pool.acquire().await.expect("acquire");
            let outcome = if strict {
                let mut tx = pool.begin().await.expect("begin");
                let outcome = BackupService::restore_table_in(
                    &mut tx,
                    "api_tokens",
                    &content,
                    true,
                    &IdentityRemap::default(),
                    &mut HeldBack::new(false),
                )
                .await;
                if outcome.is_ok() {
                    tx.commit().await.expect("commit");
                }
                outcome
            } else {
                BackupService::restore_table_in(
                    &mut conn,
                    "api_tokens",
                    &content,
                    false,
                    &IdentityRemap::default(),
                    &mut HeldBack::new(false),
                )
                .await
            };
            let parents: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
                "SELECT id, parent_token_id FROM api_tokens WHERE id = ANY($1) ORDER BY created_at",
            )
            .bind(&ids[..])
            .fetch_all(&pool)
            .await
            .expect("read restored");
            (
                outcome
                    .map(|o| (o.restored, o.failed))
                    .map_err(|e| e.to_string()),
                parents,
            )
        }
    };
    let (lenient, lenient_rows) = restore(false).await;
    let (strict, strict_rows) = restore(true).await;

    let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await;

    assert_eq!(
        stored,
        [grandchild, child, parent],
        "precondition: the heap stores the generations in reverse"
    );
    let expected = vec![
        (parent, None),
        (child, Some(parent)),
        (grandchild, Some(child)),
    ];
    assert_eq!(
        lenient,
        Ok((3, Vec::new())),
        "row-by-row restore: {lenient:?}"
    );
    assert_eq!(lenient_rows, expected);
    assert_eq!(
        strict,
        Ok((3, Vec::new())),
        "single-transaction restore: {strict:?}"
    );
    assert_eq!(strict_rows, expected);
    assert_eq!(
        exported_order,
        [parent, child, grandchild].map(|id| id.to_string()),
        "the export lists every parent before the tokens it minted"
    );
}

/// A row the generation walk cannot reach from a root (only a hand-made
/// cycle of links can be one) is exported, after every reachable row,
/// instead of being dropped from the backup.
#[tokio::test]
async fn export_keeps_tokens_on_a_hand_made_cycle() {
    let Some(pool) = tdh::try_pool().await else {
        return;
    };
    let (user_id, _) = tdh::create_user(&pool).await;
    let first = seed(&pool, user_id, None).await;
    let second = seed(&pool, user_id, Some(first)).await;
    sqlx::query("UPDATE api_tokens SET parent_token_id = $2 WHERE id = $1")
        .bind(first)
        .bind(second)
        .execute(&pool)
        .await
        .expect("close the cycle");

    let mut conn = pool.acquire().await.expect("acquire");
    let exported = BackupService::export_table(&mut conn, "api_tokens").await;
    drop(conn);

    let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await;

    let exported = exported.expect("export api_tokens");
    let ids: Vec<String> = exported
        .as_array()
        .expect("array")
        .iter()
        .map(|row| row["id"].as_str().unwrap_or_default().to_string())
        .collect();
    let tail: Vec<&String> = ids.iter().rev().take(2).collect();
    for id in [first, second] {
        assert!(
            tail.contains(&&id.to_string()),
            "{id} is missing from the end of the export: {tail:?} of {} rows",
            ids.len()
        );
    }
}
