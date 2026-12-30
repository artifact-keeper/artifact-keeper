//! GHSA-c6hx-4pc8-v967: a manifest pull is refused when the quarantine gate
//! cannot read the rows that would hold it.
#![allow(clippy::disallowed_methods)]

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use tower::ServiceExt;

/// A pool on the test database whose sessions see `table` without `column`,
/// so exactly the statements that read that column fail and every other one
/// answers as usual. Returns the schema holding the view, to drop at the end.
async fn pool_without_column(pool: &PgPool, table: &str, column: &str) -> (PgPool, String) {
    let schema = format!("ph_test_{}", Uuid::new_v4().simple());
    let (base, columns): (String, String) = sqlx::query_as(
        "SELECT current_schema()::text, string_agg(quote_ident(column_name), ', ') \
         FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = $1 AND column_name <> $2",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
    .expect("columns");
    for sql in [
        format!("CREATE SCHEMA {schema}"),
        format!("CREATE VIEW {schema}.{table} AS SELECT {columns} FROM {base}.{table}"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .expect("shadow view");
    }
    let options = pool
        .connect_options()
        .as_ref()
        .clone()
        .options([("search_path", format!("{schema},{base}"))]);
    let shadowed = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect_with(options)
        .await
        .expect("shadowed pool");
    (shadowed, schema)
}

/// Push `body` as `app:1.0` the way a manifest PUT records it.
async fn seed_image(fx: &tdh::Fixture, body: &Bytes) -> String {
    let digest = compute_sha256(body);
    fx.state
        .storage_for_repo(&crate::storage::StorageLocation {
            backend: "filesystem".to_string(),
            path: fx.storage_dir.to_string_lossy().into_owned(),
        })
        .expect("storage")
        .put(&manifest_storage_key(&digest), body.clone())
        .await
        .expect("put manifest");
    persist_tag_and_refs(
        &fx.pool,
        fx.repo_id,
        "app",
        "1.0",
        &digest,
        OCI_IMAGE_MEDIA_TYPE,
        &ManifestClass::Image,
        body,
    )
    .await
    .expect("persist tag");
    upsert_manifest_artifact(
        &fx.pool,
        fx.repo_id,
        "app",
        "1.0",
        &digest,
        OCI_IMAGE_MEDIA_TYPE,
        &manifest_storage_key(&digest),
        body.len() as i64,
        None,
        None,
    )
    .await
    .expect("manifest row");
    digest
}

async fn pull(
    state: &SharedState,
    bearer: &str,
    method: Method,
    repo_key: &str,
) -> (StatusCode, Bytes) {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(format!("/{repo_key}/app/manifests/1.0"))
        .header(AUTHORIZATION, bearer)
        .body(Body::empty())
        .unwrap();
    let response = router(None)
        .with_state(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, body)
}

/// GET and HEAD, on the hosted repository and through a Virtual over it.
#[tokio::test]
async fn a_pull_is_refused_when_the_gate_rows_cannot_be_read() {
    let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
        return;
    };
    let (virtual_id, virtual_key, virtual_dir) =
        tdh::create_repo(&fx.pool, "virtual", "docker").await;
    tdh::link_virtual_member(&fx.pool, virtual_id, fx.repo_id, 1).await;
    // Read only: a caller who may push is answered a held manifest's HEAD.
    let (reader, _) = tdh::create_user(&fx.pool).await;
    for repo in [fx.repo_id, virtual_id] {
        tdh::grant_repo_actions(&fx.pool, repo, reader, &["read"]).await;
    }
    let bearer = tdh::bearer_for(&fx.state, reader).await;
    let manifest = Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": compute_sha256(fx.repo_id.as_bytes()),
                "size": 16,
            },
            "layers": [],
        }))
        .unwrap(),
    );
    seed_image(&fx, &manifest).await;

    let (shadowed, schema) = pool_without_column(&fx.pool, "artifacts", "quarantine_until").await;
    let broken = tdh::build_state(shadowed.clone(), fx.storage_dir.to_str().unwrap());
    let mut answers = Vec::new();
    for repo_key in [&fx.repo_key, &virtual_key] {
        for method in [Method::GET, Method::HEAD] {
            let healthy = pull(&fx.state, &bearer, method.clone(), repo_key).await;
            let faulted = pull(&broken, &bearer, method.clone(), repo_key).await;
            answers.push((format!("{method} {repo_key}"), healthy.0, faulted));
        }
    }

    shadowed.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&fx.pool)
        .await
        .expect("drop shadow schema");
    tdh::cleanup_member_repo(&fx.pool, virtual_id, &virtual_dir).await;
    tdh::cleanup_user(&fx.pool, reader).await;
    fx.teardown().await;

    for (request, healthy, (status, body)) in answers {
        assert_eq!(healthy, StatusCode::OK, "control: {request}");
        assert!(
            status.is_server_error() && body != manifest,
            "{request}: the gate could not read its rows, got {status}"
        );
    }
}
