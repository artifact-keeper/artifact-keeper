//! GHSA-34wp-89ww-mq7v: the remote-instance relay checks the path the URL parser
//! sends, not only the text the caller typed. Requests go through the relay's
//! router to a mock remote.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

use crate::api::handlers::test_db_helpers as tdh;
use crate::services::remote_instance_service::RemoteInstanceService;

/// Relay `GET` each of `paths` to a remote registered as `<mock>{base}`; the
/// status of each, and every path and query the remote received.
async fn relay(base: &str, paths: &[&str]) -> Option<(Vec<StatusCode>, Vec<String>)> {
    let fx = tdh::Fixture::setup("local", "generic").await?;
    let remote = MockServer::start().await;
    Mock::given(matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&remote)
        .await;
    let instance = RemoteInstanceService::create(
        &fx.pool,
        fx.user_id,
        "peer",
        &format!("{}{base}", remote.uri()),
        "peer-key",
    )
    .await
    .expect("create remote instance");

    let mut statuses = Vec::new();
    for path in paths {
        let app = tdh::router_with_auth_ext(
            super::remote_instances::router(),
            fx.state.clone(),
            tdh::make_auth(fx.user_id, &fx.username),
        );
        let request = Request::builder()
            .uri(format!("/{}/proxy/{path}", instance.id))
            .body(Body::empty())
            .expect("request");
        statuses.push(tdh::send(app, request).await.0);
    }
    let received = remote
        .received_requests()
        .await
        .expect("recorded requests")
        .iter()
        .map(|r| match r.url.query() {
            Some(q) => format!("{}?{q}", r.url.path()),
            None => r.url.path().to_string(),
        })
        .collect();
    fx.teardown().await;
    Some((statuses, received))
}

/// Every form the parser turns into a path outside the allow-list is refused
/// with 400, and the remote receives nothing.
#[tokio::test]
async fn a_path_the_url_parser_rewrites_out_of_the_allow_list_is_refused() {
    let paths = [
        // Dot segments, encoded once more than the router decodes.
        "api/%252e%252e/v2/_catalog",
        "api/%252e%252e/api/v1/instances/x/proxy/api/v1/repositories",
        "api/.%252e/v2/_catalog",
        // A tab the parser removes.
        "api/.%09./v2/_catalog",
        "api/v1/inst%09ances/x",
        // A literal dot segment, a backslash, a trailing space.
        "api/./v1/instances/x/proxy/api/v1/repositories",
        "api/v1%5Cinstances/x/proxy/api/v1/repositories",
        "api/v1/instances%20",
        // The path ends at a query or fragment delimiter.
        "api/v1/instances%3F",
        "api/v1/instances%23",
        // Escapes the parser keeps and a proxy at the remote may decode.
        "api/v1%252Finstances/x",
        "api/v1/%2569nstances/x",
        "api/%25252e%25252e/v2/_catalog",
    ];
    let Some((statuses, received)) = relay("", &paths).await else {
        return;
    };
    let accepted: Vec<_> = paths
        .iter()
        .zip(&statuses)
        .filter(|(_, status)| **status != StatusCode::BAD_REQUEST)
        .collect();
    assert!(accepted.is_empty(), "not refused: {accepted:?}");
    assert!(received.is_empty(), "the remote received {received:?}");
}

/// A request stays under the path the remote was registered with.
#[tokio::test]
async fn a_path_cannot_leave_the_registered_base_path() {
    let paths = [
        "api/.%252e/.%252e/admin",
        "api/.%252e/.%252e/api/v1/repositories",
        "api/v1/repositories",
    ];
    let Some((statuses, received)) = relay("/prefix", &paths).await else {
        return;
    };
    assert_eq!(
        statuses,
        [
            StatusCode::BAD_REQUEST,
            StatusCode::BAD_REQUEST,
            StatusCode::OK
        ]
    );
    assert_eq!(received, ["/prefix/api/v1/repositories"]);
}

/// Unchanged: ordinary paths, escapes inside a name and the caller's query
/// string reach the remote.
#[tokio::test]
async fn ordinary_paths_still_reach_the_remote() {
    let paths = [
        "api/v1/repositories?page=2&q=a%20b",
        "api/v1/repositories/npm/artifacts/@scope%252Fname",
        "api/v1/repositories/r/artifacts/with%20space.txt",
        "api/v1/instances-report",
        "health",
    ];
    let Some((statuses, received)) = relay("", &paths).await else {
        return;
    };
    assert_eq!(statuses, vec![StatusCode::OK; paths.len()]);
    assert_eq!(
        received,
        [
            "/api/v1/repositories?page=2&q=a%20b",
            "/api/v1/repositories/npm/artifacts/@scope%2Fname",
            "/api/v1/repositories/r/artifacts/with%20space.txt",
            "/api/v1/instances-report",
            "/health",
        ]
    );
}
