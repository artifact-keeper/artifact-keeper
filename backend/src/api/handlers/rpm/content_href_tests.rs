//! #6975: `repomd.xml` names its documents by checksum, so a client that
//! read it before a rebuild gets the documents it describes (or a 404),
//! never the next revision's. Every case goes through the router and only
//! through routes, so it runs unchanged against older code.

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
    router: Router,
    method: &str,
    path: &str,
    body: impl Into<Body>,
) -> (StatusCode, Bytes) {
    tdh::send(
        router,
        Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .body(body.into())
            .unwrap(),
    )
    .await
}

async fn get(f: &tdh::Fixture, path: &str) -> (StatusCode, Bytes) {
    request(app(f), "GET", path, Body::empty()).await
}

async fn ok(f: &tdh::Fixture, path: &str) -> Bytes {
    let (status, body) = get(f, path).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{path}: {}",
        String::from_utf8_lossy(&body)
    );
    body
}

async fn put_rpm(f: &tdh::Fixture, repo_key: &str, path: &str, name: &str) {
    let body = minimal_rpm(name, None, "1.0", "1", "noarch", &[]);
    let (status, resp) = request(app(f), "PUT", &format!("/rpm/{repo_key}/{path}"), body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&resp)
    );
}

async fn upload(f: &tdh::Fixture, name: &str) {
    put_rpm(
        f,
        &f.repo_key,
        &format!("packages/{name}-1.0-1.noarch.rpm"),
        name,
    )
    .await;
}

async fn on_request(f: &tdh::Fixture) {
    let (status, body) = request(
        app(f),
        "PATCH",
        &format!("/api/v1/repositories/{}", f.repo_key),
        r#"{"repodata_mode":"on_request"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

async fn rebuild(f: &tdh::Fixture) {
    let (status, body) = request(
        app(f),
        "POST",
        &format!(
            "/api/v1/repositories/{}/rpm/repodata/rebuild?wait=true",
            f.repo_key
        ),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

fn sha256_of(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// `(href, sha256)` of every `<data>` entry of `repomd`.
fn documents(repomd: &[u8]) -> Vec<(String, String)> {
    let repomd = std::str::from_utf8(repomd).unwrap();
    let between = |s: &str, start: &str, end: &str| -> String {
        let from = s.find(start).unwrap_or_else(|| panic!("{start} in {s}")) + start.len();
        s[from..from + s[from..].find(end).unwrap()].to_string()
    };
    let docs: Vec<(String, String)> = repomd
        .split("<data ")
        .skip(1)
        .map(|data| {
            (
                between(data, "<location href=\"", "\""),
                between(data, "<checksum type=\"sha256\">", "<"),
            )
        })
        .collect();
    assert_eq!(docs.len(), 4, "{repomd}");
    docs
}

/// Every document `repomd` names, fetched under `base`, has the checksum
/// `repomd` gives for it.
async fn assert_documents_match(f: &tdh::Fixture, base: &str, repomd: &[u8]) {
    for (href, sha256) in documents(repomd) {
        let body = ok(f, &format!("{base}/{href}")).await;
        assert_eq!(
            sha256_of(&body),
            sha256,
            "{base}/{href} is not the document repomd.xml describes"
        );
    }
}

/// The on-request render (virtual repositories, `repodata_mode:
/// on_request`, roots not built yet): a package published between a
/// client's `repomd.xml` and its documents.
#[tokio::test]
async fn documents_of_the_previous_render_stay_servable_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    on_request(&f).await;
    let base = format!("/rpm/{}", f.repo_key);
    upload(&f, "alpha").await;
    let first = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    upload(&f, "beta").await;
    let second = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    assert_ne!(first, second, "beta changes the render");

    assert_documents_match(&f, &base, &first).await;
    assert_documents_match(&f, &base, &second).await;

    // The fixed names stay, serving the current render.
    let primary = ok(&f, &format!("{base}/repodata/primary.xml.gz")).await;
    assert!(documents(&second)
        .iter()
        .any(|(_, sha256)| *sha256 == sha256_of(&primary)));
    let (status, _) = get(
        &f,
        &format!("{base}/repodata/{}-primary.xml.gz", "0".repeat(64)),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a name no render holds");
    f.teardown().await;
}

/// Precomputed revisions: the previous stored revision serves the documents
/// its `repomd.xml` names, an older one is gone (404), never another
/// revision's bytes.
#[tokio::test]
async fn documents_of_the_previous_stored_revision_stay_servable_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let base = format!("/rpm/{}", f.repo_key);
    upload(&f, "alpha").await;
    rebuild(&f).await;
    let first = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    upload(&f, "beta").await;
    rebuild(&f).await;
    let second = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    assert_ne!(first, second, "revision 2 lists beta");

    assert_documents_match(&f, &base, &first).await;
    assert_documents_match(&f, &base, &second).await;

    upload(&f, "gamma").await;
    rebuild(&f).await;
    let third = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    assert_documents_match(&f, &base, &second).await;
    assert_documents_match(&f, &base, &third).await;
    for (href, sha256) in documents(&first) {
        let (status, body) = get(&f, &format!("{base}/{href}")).await;
        if status == StatusCode::OK {
            assert_eq!(sha256_of(&body), sha256, "{href}");
        } else {
            assert_eq!(status, StatusCode::NOT_FOUND, "{href}");
        }
    }
    f.teardown().await;
}

/// A root at depth 1 takes the same names under `<root>/repodata/`.
#[tokio::test]
async fn documents_of_a_depth_root_stay_servable_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    on_request(&f).await;
    let (status, body) = request(
        app(&f),
        "PATCH",
        &format!("/api/v1/repositories/{}", f.repo_key),
        r#"{"repodata_depth":1}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let base = format!("/rpm/{}/el9", f.repo_key);
    put_rpm(&f, &f.repo_key, "el9/alpha-1.0-1.noarch.rpm", "alpha").await;
    let first = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    put_rpm(&f, &f.repo_key, "el9/beta-1.0-1.noarch.rpm", "beta").await;
    let second = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    assert_ne!(first, second);
    assert_documents_match(&f, &base, &first).await;
    assert_documents_match(&f, &base, &second).await;
    f.teardown().await;
}

/// A virtual repository renders per caller: the previous render is kept per
/// member set, and a caller whose set differs gets none of another set's
/// documents.
#[tokio::test]
async fn virtual_documents_follow_the_callers_member_set_6975() {
    let Some(f) = tdh::Fixture::setup("virtual", "rpm").await else {
        return;
    };
    tdh::publish_repo(&f.pool, f.repo_id).await;
    let (member_id, member_key, _dir) = tdh::create_repo(&f.pool, "local", "rpm").await;
    sqlx::query(
        "UPDATE repositories SET visibility = 'private'::repository_visibility WHERE id = $1",
    )
    .bind(member_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
         VALUES ($1, $2, 0)",
    )
    .bind(f.repo_id)
    .bind(member_id)
    .execute(&f.pool)
    .await
    .unwrap();
    // A second, public member, so an anonymous caller may read the virtual
    // repository but not the first member.
    let (public_id, _public_key, _public_dir) = tdh::create_repo(&f.pool, "local", "rpm").await;
    tdh::publish_repo(&f.pool, public_id).await;
    tdh::link_virtual_member(&f.pool, f.repo_id, public_id, 1).await;
    let base = format!("/rpm/{}", f.repo_key);
    put_rpm(&f, &member_key, "packages/alpha-1.0-1.noarch.rpm", "alpha").await;
    let first = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    put_rpm(&f, &member_key, "packages/beta-1.0-1.noarch.rpm", "beta").await;
    let second = ok(&f, &format!("{base}/repodata/repomd.xml")).await;
    assert_ne!(first, second);
    assert_documents_match(&f, &base, &first).await;
    assert_documents_match(&f, &base, &second).await;

    // Anonymous callers do not see the private member.
    for (href, _) in documents(&second) {
        if href.ends_with("-updateinfo.xml.gz") {
            continue;
        }
        let (status, _) = request(
            f.router_anon(super::router()),
            "GET",
            &format!("/{}/{href}", f.repo_key),
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{href}");
    }

    sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .ok();
    tdh::cleanup(&f.pool, public_id, f.user_id).await;
    tdh::cleanup(&f.pool, member_id, f.user_id).await;
    f.teardown().await;
}

/// Published snapshots: the active publication and `@N` serve the documents
/// their own `repomd.xml` names, and after the active one switches, the
/// previous one's names still resolve.
#[tokio::test]
async fn publication_documents_resolve_by_name_across_a_switch_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let info = tdh::make_repo_info(f.repo_id, &f.repo_key, &f.storage_dir, "local", None);
    let storage = f.state.storage_for_repo(&info.storage_location()).unwrap();
    let mut versions = Vec::new();
    for n in 1..=2i64 {
        let primary = gzip_bytes(format!("<metadata revision=\"{n}\"/>").as_bytes());
        let sha256 = sha256_of(&primary);
        let prefix = format!("curation/{}/publications/{n}", f.repo_id);
        let repomd = format!(
            "<repomd><data type=\"primary\"><location href=\"repodata/{sha256}-primary.xml.gz\"/>\
             <checksum type=\"sha256\">{sha256}</checksum></data></repomd>"
        );
        storage
            .put(
                &format!("{prefix}/repodata/primary.xml.gz"),
                Bytes::from(primary),
            )
            .await
            .unwrap();
        storage
            .put(
                &format!("{prefix}/repodata/repomd.xml"),
                Bytes::from(repomd),
            )
            .await
            .unwrap();
        let id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO repository_versions \
             (repository_id, version_number, published_at, storage_prefix) \
             VALUES ($1, $2, now(), $3) RETURNING id",
        )
        .bind(f.repo_id)
        .bind(n)
        .bind(&prefix)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        versions.push((id, sha256));
    }
    sqlx::query("UPDATE repositories SET active_publication_id = $2 WHERE id = $1")
        .bind(f.repo_id)
        .bind(versions[1].0)
        .execute(&f.pool)
        .await
        .unwrap();

    let base = format!("/rpm/{}", f.repo_key);
    for (_, sha256) in &versions {
        let body = ok(&f, &format!("{base}/repodata/{sha256}-primary.xml.gz")).await;
        assert_eq!(&sha256_of(&body), sha256);
    }
    let first = &versions[0].1;
    let body = ok(&f, &format!("{base}/@1/repodata/{first}-primary.xml.gz")).await;
    assert_eq!(&sha256_of(&body), first);
    let (status, _) = get(
        &f,
        &format!("{base}/@1/repodata/{}-primary.xml.gz", versions[1].1),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "@1 does not name @2's");

    sqlx::query("UPDATE repositories SET active_publication_id = NULL WHERE id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .ok();
    sqlx::query("DELETE FROM repository_versions WHERE repository_id = $1")
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .ok();
    f.teardown().await;
}

/// FC1: `updated_at` is the writing transaction's start time, so an
/// overwrite that commits after a later-started write moves neither the
/// count nor `MAX(updated_at)`. The render must still follow it.
#[tokio::test]
async fn an_out_of_order_overwrite_reaches_the_cached_render_6975() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    on_request(&f).await;
    let base = format!("/rpm/{}", f.repo_key);
    upload(&f, "alpha").await;
    upload(&f, "beta").await;
    sqlx::query(
        "UPDATE artifacts SET updated_at = now() + interval '1 hour' \
         WHERE repository_id = $1 AND name = 'beta'",
    )
    .bind(f.repo_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let before = ok(&f, &format!("{base}/repodata/primary.xml.gz")).await;

    // Alpha's overwrite lands with its own (earlier) start time.
    let replaced = "ab".repeat(32);
    sqlx::query(
        "UPDATE artifacts SET checksum_sha256 = $2, updated_at = updated_at \
         WHERE repository_id = $1 AND name = 'alpha'",
    )
    .bind(f.repo_id)
    .bind(&replaced)
    .execute(&f.pool)
    .await
    .unwrap();
    let after = ok(&f, &format!("{base}/repodata/primary.xml.gz")).await;
    assert_ne!(
        before, after,
        "the cached render was served after the overwrite"
    );
    let mut xml = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&after[..]), &mut xml).unwrap();
    assert!(xml.contains(&replaced), "{xml}");
    f.teardown().await;
}
