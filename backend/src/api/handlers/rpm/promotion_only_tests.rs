//! GHSA-qchq-8492-m8vr: a `promotion_only` repository takes packages through
//! promotion only, on the native RPM upload routes as on the REST one.

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use axum::http::Request;

const REFUSAL: &str = "Direct uploads are disabled for this repository; publish via promotion";

/// Send through the full application router, so the auth middleware runs.
/// `bearer` is the whole header value, as `tdh::bearer_for` returns it.
async fn send(
    f: &tdh::Fixture,
    bearer: &str,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> (StatusCode, Bytes) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", bearer);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    tdh::send(
        crate::api::routes::create_router(f.state.clone()),
        request.body(body.into()).unwrap(),
    )
    .await
}

async fn paths(f: &tdh::Fixture) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT path FROM artifacts WHERE repository_id = $1 AND is_deleted = false ORDER BY path",
    )
    .bind(f.repo_id)
    .fetch_all(&f.pool)
    .await
    .unwrap()
}

async fn set_depth(f: &tdh::Fixture, depth: u32) {
    let mut conn = f.pool.acquire().await.unwrap();
    rpm_layout::set_depth(&mut conn, f.repo_id, depth)
        .await
        .unwrap();
}

async fn make_admin(f: &tdh::Fixture) {
    sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
        .bind(f.user_id)
        .execute(&f.pool)
        .await
        .unwrap();
}

/// Upload `name` through one native route.
async fn upload(
    f: &tdh::Fixture,
    bearer: &str,
    method: &str,
    route: &str,
    name: &str,
) -> (StatusCode, Bytes) {
    let file = format!("{name}-1.0-1.x86_64.rpm");
    let uri = match method {
        "POST" => format!("/rpm/{}/{route}", f.repo_key),
        _ => format!("/rpm/{}/{route}/{file}", f.repo_key),
    };
    let disposition = format!("attachment; filename=\"{file}\"");
    send(
        f,
        bearer,
        method,
        &uri,
        &[
            ("content-type", "application/x-rpm"),
            ("content-disposition", &disposition),
        ],
        name.to_string(),
    )
    .await
}

/// Every `(method, route)` is refused while the flag is set, for a repository
/// writer and for an administrator, and stores nothing. The same requests are
/// accepted once the flag is cleared.
async fn assert_routes_follow_the_flag(depth: u32, routes: &[(&str, &str)], stored: &[&str]) {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    set_depth(&f, depth).await;
    f.set_promotion_only(true).await;

    let mut refusals = Vec::new();
    for admin in [false, true] {
        if admin {
            make_admin(&f).await;
        }
        let bearer = tdh::bearer_for(&f.state, f.user_id).await;
        for (i, (method, route)) in routes.iter().enumerate() {
            let name = format!("pkg{i}{admin}");
            let (status, body) = upload(&f, &bearer, method, route, &name).await;
            refusals.push((
                format!("{method} {route} admin={admin}"),
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
    }
    let while_flagged = paths(&f).await;

    f.set_promotion_only(false).await;
    let bearer = tdh::bearer_for(&f.state, f.user_id).await;
    let mut accepted = Vec::new();
    for (i, (method, route)) in routes.iter().enumerate() {
        let (status, body) = upload(&f, &bearer, method, route, &format!("open{i}")).await;
        accepted.push((status, String::from_utf8_lossy(&body).into_owned()));
    }
    let after_clear = paths(&f).await;
    f.teardown().await;

    for (request, status, body) in &refusals {
        assert_eq!(
            (*status, body.as_str()),
            (StatusCode::CONFLICT, REFUSAL),
            "{request}; all: {refusals:?}"
        );
    }
    assert!(while_flagged.is_empty(), "stored: {while_flagged:?}");
    for (status, body) in &accepted {
        assert_eq!(*status, StatusCode::CREATED, "{body}");
    }
    assert_eq!(after_clear, stored);
}

#[tokio::test]
async fn native_uploads_follow_promotion_only_at_depth_zero() {
    assert_routes_follow_the_flag(
        0,
        &[("PUT", "packages"), ("POST", "upload")],
        &[
            "packages/open0-1.0-1.x86_64.rpm",
            "packages/open1-1.0-1.x86_64.rpm",
        ],
    )
    .await;
}

#[tokio::test]
async fn native_uploads_follow_promotion_only_at_depth_one() {
    assert_routes_follow_the_flag(
        1,
        &[("PUT", "el9"), ("PUT", "packages")],
        &[
            "el9/open0-1.0-1.x86_64.rpm",
            "packages/open1-1.0-1.x86_64.rpm",
        ],
    )
    .await;
}

/// Promotion is the supported way in: a package uploaded natively to a staging
/// repository still lands in the `promotion_only` one and is served from it.
#[tokio::test]
async fn promotion_into_a_promotion_only_repository_still_works() {
    let Some(source) = tdh::Fixture::setup("staging", "rpm").await else {
        return;
    };
    let target = tdh::Fixture::setup("local", "rpm").await.unwrap();
    target.set_promotion_only(true).await;
    make_admin(&source).await;
    // An administrator needs a grant on the target of a promotion too.
    tdh::grant_repo_access(&target.pool, target.repo_id, source.user_id).await;
    let bearer = tdh::bearer_for(&source.state, source.user_id).await;

    let (uploaded, upload_body) = upload(&source, &bearer, "PUT", "packages", "hello").await;
    let artifact: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1")
            .bind(source.repo_id)
            .fetch_optional(&source.pool)
            .await
            .unwrap();
    let (promoted, promote_body) = send(
        &source,
        &bearer,
        "POST",
        &format!(
            "/api/v1/promotion/repositories/{}/artifacts/{}/promote",
            source.repo_key,
            artifact.unwrap_or_default()
        ),
        &[("content-type", "application/json")],
        serde_json::json!({
            "target_repository": target.repo_key,
            "skip_policy_check": true,
        })
        .to_string(),
    )
    .await;
    let landed = paths(&target).await;
    let (served, bytes) = send(
        &target,
        &bearer,
        "GET",
        &format!("/rpm/{}/packages/hello-1.0-1.x86_64.rpm", target.repo_key),
        &[],
        Body::empty(),
    )
    .await;
    source.teardown().await;
    target.teardown().await;

    assert_eq!(uploaded, StatusCode::CREATED, "{upload_body:?}");
    assert_eq!(promoted, StatusCode::OK, "{promote_body:?}");
    let outcome: serde_json::Value = serde_json::from_slice(&promote_body).unwrap();
    assert_eq!(outcome["promoted"], true, "{outcome}");
    assert_eq!(landed, ["packages/hello-1.0-1.x86_64.rpm"]);
    assert_eq!(served, StatusCode::OK, "{bytes:?}");
    assert_eq!(bytes, "hello".as_bytes());
}
