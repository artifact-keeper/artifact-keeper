//! GHSA-qchq-8492-m8vr on `/v2`: a `promotion_only` repository takes no direct
//! blob, and a flag that cannot be read refuses the write.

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

struct Rig {
    fx: tdh::Fixture,
    bearer: String,
}

impl Rig {
    async fn setup() -> Option<Self> {
        let fx = tdh::Fixture::setup("local", "docker").await?;
        tdh::grant_repo_actions(
            &fx.pool,
            fx.repo_id,
            fx.user_id,
            &["read", "write", "delete"],
        )
        .await;
        let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;
        Some(Self { fx, bearer })
    }

    /// `rest` is the path under `/<repo key>/`. Returns the status and the
    /// `Location` header.
    async fn send(
        &self,
        state: &SharedState,
        method: Method,
        rest: &str,
        content_type: &str,
        body: Bytes,
    ) -> (StatusCode, Option<String>) {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(format!("/{}/{rest}", self.fx.repo_key))
            .header(AUTHORIZATION, self.bearer.clone())
            .header(CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap();
        let response = router(None)
            .with_state(state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        (response.status(), location)
    }

    async fn post_blob(&self, state: &SharedState, bytes: &Bytes) -> StatusCode {
        let rest = format!("app/blobs/uploads/?digest={}", compute_sha256(bytes));
        self.send(state, Method::POST, &rest, OCTETS, bytes.clone())
            .await
            .0
    }

    async fn holds_blob(&self, image: &str, bytes: &Bytes) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM oci_image_blobs \
             WHERE repository_id = $1 AND image = $2 AND digest = $3)",
        )
        .bind(self.fx.repo_id)
        .bind(image)
        .bind(compute_sha256(bytes))
        .fetch_one(&self.fx.pool)
        .await
        .unwrap()
    }

    async fn tags(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT tag FROM oci_tags WHERE repository_id = $1 ORDER BY tag")
            .bind(self.fx.repo_id)
            .fetch_all(&self.fx.pool)
            .await
            .unwrap()
    }

    async fn teardown(self) {
        for table in [
            "manifest_blob_refs",
            "oci_tags",
            "oci_manifests",
            "oci_upload_sessions",
            "oci_blobs",
        ] {
            let sql = format!("DELETE FROM {table} WHERE repository_id = $1");
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(self.fx.repo_id)
                .execute(&self.fx.pool)
                .await;
        }
        self.fx.teardown().await;
    }
}

const OCTETS: &str = "application/octet-stream";

/// Bytes no other test shares.
fn unique(label: &str) -> Bytes {
    Bytes::from(format!("{label}-{}", Uuid::new_v4()))
}

fn manifest_of(config: &Bytes) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": compute_sha256(config),
                "size": config.len(),
            },
            "layers": [],
        }))
        .unwrap(),
    )
}

/// The upload routes that commit a blob in one request, and the opening of a
/// session, follow the flag.
#[tokio::test]
async fn single_request_blob_writes_follow_promotion_only() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let state = rig.fx.state.clone();
    let held = unique("held");
    let seeded = rig.post_blob(&state, &held).await;
    let mount = format!(
        "other/blobs/uploads/?mount={}&from={}/app",
        compute_sha256(&held),
        rig.fx.repo_key
    );
    let single = unique("single");

    rig.fx.set_promotion_only(true).await;
    let refused = [
        rig.post_blob(&state, &single).await,
        rig.send(&state, Method::POST, &mount, OCTETS, Bytes::new())
            .await
            .0,
        rig.send(
            &state,
            Method::POST,
            "app/blobs/uploads/",
            OCTETS,
            Bytes::new(),
        )
        .await
        .0,
    ];
    let stored = (
        rig.holds_blob("app", &single).await,
        rig.holds_blob("other", &held).await,
    );

    rig.fx.set_promotion_only(false).await;
    let accepted = [
        rig.post_blob(&state, &single).await,
        rig.send(&state, Method::POST, &mount, OCTETS, Bytes::new())
            .await
            .0,
        rig.send(
            &state,
            Method::POST,
            "app/blobs/uploads/",
            OCTETS,
            Bytes::new(),
        )
        .await
        .0,
    ];
    rig.teardown().await;

    assert_eq!(seeded, StatusCode::CREATED, "precondition");
    assert_eq!(refused, [StatusCode::CONFLICT; 3], "single, mount, session");
    assert_eq!(stored, (false, false), "a refused write stores nothing");
    assert_eq!(
        accepted,
        [
            StatusCode::CREATED,
            StatusCode::CREATED,
            StatusCode::ACCEPTED
        ],
        "control: the same requests once the flag is cleared"
    );
}

/// A session that was open before the flag was set takes neither a chunk nor
/// the completion. It can still be cancelled.
#[tokio::test]
async fn an_open_session_follows_promotion_only() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let state = rig.fx.state.clone();
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let (_, location) = rig
            .send(
                &state,
                Method::POST,
                "app/blobs/uploads/",
                OCTETS,
                Bytes::new(),
            )
            .await;
        let location = location.expect("session location");
        let id = location
            .split('?')
            .next()
            .and_then(|p| p.rsplit('/').next());
        sessions.push(format!("app/blobs/uploads/{}", id.expect("session id")));
    }
    let bytes = unique("chunk");
    let finish = format!("{}?digest={}", sessions[0], compute_sha256(&bytes));
    let patch = |rest: &str| {
        let rest = rest.to_string();
        let (rig, state, bytes) = (&rig, &state, bytes.clone());
        async move { rig.send(state, Method::PATCH, &rest, OCTETS, bytes).await.0 }
    };

    rig.fx.set_promotion_only(true).await;
    let chunk_refused = patch(&sessions[0]).await;
    let received: i64 = sqlx::query_scalar(
        "SELECT SUM(bytes_received)::bigint FROM oci_upload_sessions \
         WHERE repository_id = $1",
    )
    .bind(rig.fx.repo_id)
    .fetch_one(&rig.fx.pool)
    .await
    .unwrap();
    let finish_refused = rig
        .send(&state, Method::PUT, &finish, OCTETS, bytes.clone())
        .await
        .0;
    let cancelled = rig
        .send(&state, Method::DELETE, &sessions[1], OCTETS, Bytes::new())
        .await
        .0;

    rig.fx.set_promotion_only(false).await;
    let chunk_taken = patch(&sessions[0]).await;
    let finished = rig
        .send(&state, Method::PUT, &finish, OCTETS, Bytes::new())
        .await
        .0;
    let stored = rig.holds_blob("app", &bytes).await;
    rig.teardown().await;

    assert_eq!(chunk_refused, StatusCode::CONFLICT, "chunk");
    assert_eq!(received, 0, "a refused chunk stores nothing");
    assert_eq!(finish_refused, StatusCode::CONFLICT, "completion");
    assert!(cancelled.is_success(), "cancel: {cancelled}");
    assert_eq!(chunk_taken, StatusCode::ACCEPTED, "control: flag cleared");
    assert_eq!(finished, StatusCode::CREATED, "control: flag cleared");
    assert!(stored, "control: the same session completes");
}

/// Blob completion, manifest PUT and manifest DELETE are refused when the
/// flag's own query fails.
#[tokio::test]
async fn writes_are_refused_when_the_flag_cannot_be_read() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let state = rig.fx.state.clone();
    let config = unique("config");
    let manifest = manifest_of(&config);
    let seeded = (
        rig.post_blob(&state, &config).await,
        rig.send(
            &state,
            Method::PUT,
            "app/manifests/kept",
            OCI_IMAGE_MEDIA_TYPE,
            manifest.clone(),
        )
        .await
        .0,
    );
    let late = unique("late");
    let (_, location) = rig
        .send(
            &state,
            Method::POST,
            "app/blobs/uploads/",
            OCTETS,
            Bytes::new(),
        )
        .await;
    let location = location.expect("session location");
    let session = location
        .split('?')
        .next()
        .and_then(|path| path.rsplit('/').next())
        .expect("session id");
    let complete = format!(
        "app/blobs/uploads/{session}?digest={}",
        compute_sha256(&late)
    );

    // The repository is flagged; only the flag's own lookup fails.
    rig.fx.set_promotion_only(true).await;
    let (shadowed, schema) =
        pool_without_column(&rig.fx.pool, "repositories", "promotion_only").await;
    let broken = tdh::build_state(shadowed.clone(), rig.fx.storage_dir.to_str().unwrap());
    let answers = [
        rig.send(&broken, Method::PUT, &complete, OCTETS, late.clone())
            .await
            .0,
        rig.send(
            &broken,
            Method::PUT,
            "app/manifests/pushed",
            OCI_IMAGE_MEDIA_TYPE,
            manifest,
        )
        .await
        .0,
        rig.send(
            &broken,
            Method::DELETE,
            "app/manifests/kept",
            OCTETS,
            Bytes::new(),
        )
        .await
        .0,
    ];
    let late_stored = rig.holds_blob("app", &late).await;
    let tags = rig.tags().await;

    shadowed.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&rig.fx.pool)
        .await
        .expect("drop shadow schema");
    rig.teardown().await;

    assert_eq!(
        seeded,
        (StatusCode::CREATED, StatusCode::CREATED),
        "precondition"
    );
    assert!(
        answers.iter().all(|status| status.is_server_error()),
        "completion, manifest PUT, manifest DELETE: {answers:?}"
    );
    assert!(!late_stored, "the blob was not committed");
    assert_eq!(tags, ["kept"], "no tag was added or removed");
}
