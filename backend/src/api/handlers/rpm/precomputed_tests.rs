//! #4544: the rebuild endpoint and the per-repository `repodata_mode`.

use super::*;
use crate::api::handlers::proxy_scan_archive::test_support::minimal_rpm;
use crate::api::handlers::{repositories, test_db_helpers as tdh};
use axum::http::Request;

fn app(f: &tdh::Fixture) -> Router {
    tdh::router_with_auth_ext(
        Router::new().nest("/rpm", super::router()).nest(
            "/api/v1/repositories",
            repositories::router().merge(super::repo_router()),
        ),
        f.state.clone(),
        tdh::admin_auth(f.user_id, &f.username),
    )
}

async fn request(
    f: &tdh::Fixture,
    method: &str,
    path: &str,
    body: impl Into<Body>,
) -> (StatusCode, Bytes) {
    tdh::send(
        app(f),
        Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .body(body.into())
            .unwrap(),
    )
    .await
}

fn json(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).unwrap_or_else(|_| {
        panic!("not JSON: {}", String::from_utf8_lossy(bytes));
    })
}

async fn upload(f: &tdh::Fixture, name: &str) {
    let body = minimal_rpm(name, None, "1.0", "1", "noarch", &[]);
    let (status, resp) = request(
        f,
        "PUT",
        &format!("/rpm/{}/packages/{name}-1.0-1.noarch.rpm", f.repo_key),
        body,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&resp)
    );
}

async fn documents(f: &tdh::Fixture) -> Vec<Bytes> {
    let mut out = Vec::new();
    for doc in [
        "repomd.xml",
        "primary.xml.gz",
        "filelists.xml.gz",
        "other.xml.gz",
    ] {
        let (status, body) = request(
            f,
            "GET",
            &format!("/rpm/{}/repodata/{doc}", f.repo_key),
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        out.push(body);
    }
    out
}

async fn rebuild(f: &tdh::Fixture, query: &str) -> (StatusCode, serde_json::Value) {
    let (status, body) = request(
        f,
        "POST",
        &format!(
            "/api/v1/repositories/{}/rpm/repodata/rebuild{query}",
            f.repo_key
        ),
        Body::empty(),
    )
    .await;
    (status, json(&body))
}

async fn patch_mode(f: &tdh::Fixture, mode: &str) -> (StatusCode, serde_json::Value) {
    let (status, body) = request(
        f,
        "PATCH",
        &format!("/api/v1/repositories/{}", f.repo_key),
        format!(r#"{{"repodata_mode":"{mode}"}}"#),
    )
    .await;
    (status, json(&body))
}

/// `rebuild?wait=true` gives read-your-writes: after it returns, the stored
/// revision lists the package just published, and its bytes equal the
/// on-request render of the same state (`repodata_mode: on_request`).
#[tokio::test]
async fn rebuild_wait_serves_the_write_and_matches_on_request_bytes_4544() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    upload(&f, "alpha").await;
    let (status, body) = rebuild(&f, "?wait=true").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "built");
    assert_eq!(body["revision"], 1);
    assert_eq!(body["packages"], 1);

    upload(&f, "beta").await;
    let stale = documents(&f).await;
    let (status, body) = rebuild(&f, "?wait=true").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 2);
    assert_eq!(body["packages"], 2);
    let precomputed = documents(&f).await;
    assert_ne!(precomputed[1], stale[1], "the rebuild includes beta");
    let (status, body) = rebuild(&f, "?wait=true").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 2, "nothing changed: no second build");
    assert!(
        crate::services::rpm_repodata_builder::stored_revision(&f.pool, f.repo_id, "")
            .await
            .unwrap()
            .is_some()
    );

    let (status, body) = patch_mode(&f, "on_request").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["repodata_mode"], "on_request");
    assert_eq!(
        documents(&f).await,
        precomputed,
        "byte-identical to the render"
    );
    let (status, _) = rebuild(&f, "?wait=true").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "nothing to rebuild on request"
    );

    let (status, body) = patch_mode(&f, "precomputed").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["repodata_mode"], "precomputed");
    let (status, body) = request(
        &f,
        "GET",
        &format!("/api/v1/repositories/{}", f.repo_key),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["repodata_mode"], "precomputed");
    f.teardown().await;
}

/// A mark a concurrent fold read before the build's claim cleared the queue,
/// but applied after the swap, predates the revision's snapshot. It must not
/// make `rebuild?wait=true` build a redundant revision (#5128).
#[tokio::test]
async fn rebuild_wait_ignores_a_mark_predating_the_build_5128() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    upload(&f, "alpha").await;
    let (status, body) = rebuild(&f, "?wait=true").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 1);

    // The upload's mark was consumed by the build. Put back an equivalent
    // one, as the racing fold would have read it before the claim, and fold
    // it after the swap.
    sqlx::query(
        "INSERT INTO rpm_repodata_dirty (repository_id, root, marked_at) \
         VALUES ($1, '', now() - interval '1 hour')",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    crate::services::rpm_repodata_builder::fold_marks_waiting(&f.pool)
        .await
        .unwrap();
    let dirty: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT dirty_since FROM rpm_repodata_roots WHERE repository_id = $1 AND root = ''",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(dirty, None, "a mark predating the claim is in the snapshot");

    let (status, body) = rebuild(&f, "?wait=true").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 1, "nothing changed: no redundant build");
    f.teardown().await;
    // The root row outlives the repository for the GC; drop it so this
    // test's orphan does not crowd the GC's LIMIT 64 for other tests.
    sqlx::query("DELETE FROM rpm_repodata_dirty WHERE repository_id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM rpm_repodata_roots WHERE repository_id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
}

/// Without `wait` the build is only requested (202), and the next builder
/// tick picks the root up without the debounce. Bad roots are refused.
#[tokio::test]
async fn rebuild_without_wait_queues_and_validates_the_root_4544() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    upload(&f, "alpha").await;
    let (status, body) = rebuild(&f, "").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "queued");
    let dirty: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT dirty_since FROM rpm_repodata_roots WHERE repository_id = $1 AND root = ''",
    )
    .bind(f.repo_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(dirty.is_some());
    let patient = crate::services::rpm_repodata_builder::BuilderSettings {
        quiet: std::time::Duration::from_secs(3600),
        max_delay: std::time::Duration::from_secs(3600),
        ..Default::default()
    };
    assert!(crate::services::rpm_repodata_builder::run_tick(&f.state, &patient).await >= 1);
    assert!(
        crate::services::rpm_repodata_builder::stored_revision(&f.pool, f.repo_id, "")
            .await
            .unwrap()
            .is_some()
    );
    let (status, _) = rebuild(&f, "?root=el9&wait=true").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no roots at depth zero");
    sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
    let (status, body) = rebuild(&f, "?wait=true").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an emptied root can be rebuilt: {body}"
    );
    assert_eq!(body["status"], "empty");
    f.teardown().await;
}

/// `repodata_mode` is for local RPM repositories only, and is omitted from
/// other repositories' responses.
#[tokio::test]
async fn repodata_mode_is_rejected_outside_local_rpm_4544() {
    let Some(f) = tdh::Fixture::setup("local", "generic").await else {
        return;
    };
    let (status, body) = patch_mode(&f, "on_request").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = request(
        &f,
        "GET",
        &format!("/api/v1/repositories/{}", f.repo_key),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(json(&body).get("repodata_mode").is_none());
    let (status, _) = rebuild(&f, "?wait=true").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = patch_mode(&f, "sometimes").await;
    assert!(status.is_client_error(), "{body}");
    f.teardown().await;
}

#[test]
fn rebuild_endpoint_and_mode_are_documented_4544() {
    use utoipa::OpenApi;
    let doc = serde_json::to_value(super::RpmRepodataApiDoc::openapi()).unwrap();
    assert!(doc["paths"]
        .get("/api/v1/repositories/{key}/rpm/repodata/rebuild")
        .is_some());
    let repos = serde_json::to_value(crate::api::openapi::build_openapi()).unwrap();
    let schemas = &repos["components"]["schemas"];
    assert!(schemas["RepodataMode"].is_object(), "RepodataMode schema");
    assert!(schemas["CreateRepositoryRequest"]["properties"]["repodata_mode"].is_object());
    assert!(schemas["UpdateRepositoryRequest"]["properties"]["repodata_mode"].is_object());
}

/// A rebuild needs the repository `write` permission: a reader of a private
/// repository and a non-member of a public one are refused, a member with
/// write is not (#4544).
#[tokio::test]
async fn rebuild_requires_repository_write_permission_4544() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    upload(&f, "alpha").await;
    let as_user = |user_id, username: String| {
        tdh::router_with_auth_ext(
            Router::new().nest("/api/v1/repositories", super::repo_router()),
            f.state.clone(),
            tdh::make_auth(user_id, &username),
        )
    };
    let post = || {
        Request::builder()
            .method("POST")
            .uri(format!(
                "/api/v1/repositories/{}/rpm/repodata/rebuild?wait=true",
                f.repo_key
            ))
            .body(Body::empty())
            .unwrap()
    };
    let (reader, reader_name) = tdh::create_user(&f.pool).await;
    tdh::grant_repo_role(&f.pool, f.repo_id, reader, "reader").await;
    let (status, body) = tdh::send(as_user(reader, reader_name.clone()), post()).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&body)
    );

    sqlx::query("UPDATE repositories SET is_public = true, visibility = 'public' WHERE id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
    let (stranger, stranger_name) = tdh::create_user(&f.pool).await;
    let (status, _) = tdh::send(as_user(stranger, stranger_name), post()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "public is not writable");

    // The fixture user is a developer of the repository.
    let (status, body) = tdh::send(as_user(f.user_id, f.username.clone()), post()).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    for user in [reader, stranger] {
        sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
            .bind(user)
            .execute(&f.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    f.teardown().await;
}

/// The checksum names of the documents `repomd` describes. It must list them
/// under their fixed names, the only ones the previous release serves.
fn listed(repomd: &[u8]) -> Vec<String> {
    let xml = std::str::from_utf8(repomd).unwrap();
    ["primary", "filelists", "other"]
        .into_iter()
        .map(|kind| {
            let entry = xml
                .split(&format!("<data type=\"{kind}\">"))
                .nth(1)
                .unwrap()
                .split("</data>")
                .next()
                .unwrap();
            assert!(
                entry.contains(&format!("<location href=\"repodata/{kind}.xml.gz\"/>")),
                "{entry}"
            );
            let checksum = entry
                .split("<checksum type=\"sha256\">")
                .nth(1)
                .unwrap()
                .split('<')
                .next()
                .unwrap();
            format!("{checksum}-{kind}.xml.gz")
        })
        .collect()
}

async fn repodata(f: &tdh::Fixture, file: &str) -> (StatusCode, Bytes) {
    request(
        f,
        "GET",
        &format!("/rpm/{}/repodata/{file}", f.repo_key),
        Body::empty(),
    )
    .await
}

/// Every document `repomd` describes is served by checksum, with the bytes its name and its
/// checksum promise.
async fn assert_consistent(f: &tdh::Fixture, repomd: &[u8], when: &str) {
    let xml = std::str::from_utf8(repomd).unwrap();
    for file in listed(repomd) {
        let (status, body) = repodata(f, &file).await;
        assert_eq!(status, StatusCode::OK, "{when}: {file}");
        let checksum = sha256_hex(&body);
        assert!(
            xml.contains(&format!("<checksum type=\"sha256\">{checksum}</checksum>")),
            "{when}: {file} is not the document this repomd.xml describes"
        );
        assert!(file.starts_with(&checksum), "{when}: {file}");
    }
}

async fn assert_gone(f: &tdh::Fixture, repomd: &[u8]) {
    for file in listed(repomd) {
        assert_eq!(repodata(f, &file).await.0, StatusCode::NOT_FOUND, "{file}");
    }
}

/// A client that read `repomd.xml` just before a rebuild and asks by checksum
/// gets the documents it describes, not the next revision's. Once the revision
/// is gone they are a 404, never other bytes (#6975).
#[tokio::test]
async fn a_rebuild_between_repomd_and_its_documents_is_consistent_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    upload(&f, "alpha").await;
    assert_eq!(rebuild(&f, "?wait=true").await.0, StatusCode::OK);
    let (_, first) = repodata(&f, "repomd.xml").await;
    assert_consistent(&f, &first, "current revision").await;

    upload(&f, "beta").await;
    assert_eq!(rebuild(&f, "?wait=true").await.0, StatusCode::OK);
    let (_, second) = repodata(&f, "repomd.xml").await;
    assert_ne!(first, second, "control: the rebuild changed the metadata");
    assert_consistent(&f, &first, "previous revision").await;
    assert_consistent(&f, &second, "current revision").await;

    // The fixed names stay, and always mean the current revision.
    let fixed = documents(&f).await;
    for (file, fixed) in listed(&second).iter().zip(&fixed[1..]) {
        assert_eq!(&repodata(&f, file).await.1, fixed, "{file}");
    }

    upload(&f, "gamma").await;
    assert_eq!(rebuild(&f, "?wait=true").await.0, StatusCode::OK);
    assert_gone(&f, &first).await;
    assert_consistent(&f, &second, "previous revision").await;
    f.teardown().await;
}

/// The same for metadata rendered on request, where an upload is visible on
/// the next read (#6975).
#[tokio::test]
async fn an_upload_between_on_request_repomd_and_its_documents_is_consistent_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    assert_eq!(patch_mode(&f, "on_request").await.0, StatusCode::OK);
    upload(&f, "alpha").await;
    let (_, first) = repodata(&f, "repomd.xml").await;
    // An upload before every document request: the client's own requests must
    // not push out the revision it is reading.
    for (file, package) in listed(&first).iter().zip(["beta", "bravo", "bolt"]) {
        upload(&f, package).await;
        let (status, body) = repodata(&f, file).await;
        assert_eq!(status, StatusCode::OK, "{file} after {package}");
        assert!(file.starts_with(&sha256_hex(&body)), "{file}");
    }
    let (_, second) = repodata(&f, "repomd.xml").await;
    assert_ne!(first, second, "control: the uploads changed the metadata");
    assert_consistent(&f, &first, "replaced render").await;
    assert_consistent(&f, &second, "current render").await;

    upload(&f, "gamma").await;
    let (_, third) = repodata(&f, "repomd.xml").await;
    assert_consistent(&f, &third, "current render").await;
    assert_consistent(&f, &second, "replaced render").await;
    assert_gone(&f, &first).await;
    f.teardown().await;
}

/// A virtual repository serves its documents by checksum too, and only to a
/// caller who may read every member they describe: a render held for a wider
/// caller is a 404 for the others (#6975, #4346).
#[tokio::test]
async fn a_virtual_serves_checksum_names_only_for_the_callers_members_6975() {
    let Some(f) = tdh::Fixture::setup("virtual", "rpm").await else {
        return;
    };
    tdh::publish_repo(&f.pool, f.repo_id).await;
    let mut members = Vec::new();
    for (label, visibility) in [("pubpkg", "public"), ("privpkg", "private")] {
        let (id, key, _dir) = tdh::create_repo(&f.pool, "local", "rpm").await;
        sqlx::query("UPDATE repositories SET visibility = $2::repository_visibility WHERE id = $1")
            .bind(id)
            .bind(visibility)
            .execute(&f.pool)
            .await
            .expect("set member visibility");
        let info = tdh::make_repo_info(id, &key, &f.storage_dir, "local", None);
        tdh::seed_artifact(
            &f.state,
            &f.pool,
            &info,
            &format!("rpm/{label}/{label}-1.0-1.x86_64.rpm"),
            &format!("packages/{label}-1.0-1.x86_64.rpm"),
            label,
            "1.0-1",
            "application/x-rpm",
            Bytes::from(format!("{label}-bytes")),
            f.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(f.repo_id)
        .bind(id)
        .execute(&f.pool)
        .await
        .expect("insert virtual member");
        members.push(id);
    }
    tdh::grant_repo_access(&f.pool, members[1], f.user_id).await;

    let get = |insider: bool, file: String| {
        let router = if insider {
            f.router_with_auth(super::router())
        } else {
            f.router_anon(super::router())
        };
        let uri = format!("/{}/repodata/{file}", f.repo_key);
        async move { tdh::send_with_headers(router, tdh::get(uri)).await }
    };
    let repomd = "repomd.xml".to_string();
    // The wider render first, so that it is held when the anonymous caller asks.
    let (_, wide, _) = get(true, repomd.clone()).await;
    let mut refused = Vec::new();
    for file in listed(&wide) {
        refused.push(get(false, file).await.0);
    }
    let mut served = Vec::new();
    for file in listed(&wide) {
        served.push((get(true, file.clone()).await, file));
    }
    let (_, narrow, _) = get(false, repomd).await;
    for file in listed(&narrow) {
        served.push((get(false, file.clone()).await, file));
    }

    // Clean up before asserting.
    for id in &members {
        for sql in [
            "DELETE FROM virtual_repo_members WHERE member_repo_id = $1",
            "DELETE FROM artifacts WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            sqlx::query(sql).bind(id).execute(&f.pool).await.ok();
        }
    }
    f.teardown().await;

    assert!(
        listed(&wide)
            .iter()
            .all(|file| !listed(&narrow).contains(file)),
        "control: the two callers see different documents"
    );
    assert_eq!(refused, [StatusCode::NOT_FOUND; 3]);
    for ((status, body, headers), file) in &served {
        assert_eq!(*status, StatusCode::OK, "{file}");
        assert!(file.starts_with(&sha256_hex(body)), "{file}");
        let cache_control = headers
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(cache_control.contains("private"), "{file}: {cache_control}");
    }
}
