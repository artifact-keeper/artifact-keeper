//! Prometheus metrics middleware.
//!
//! Records per-request counters, histograms, and in-flight gauges using the
//! `metrics` crate. Path labels are taken from axum's `MatchedPath` when
//! available, which gives the route pattern (e.g. `/api/v1/repositories/:key`)
//! instead of the concrete URL. This avoids high-cardinality label explosion.
//! When no matched path is available (scanner traffic, 404s, fallback routes),
//! the label is collapsed to the fixed string `"unmatched"`.
//!
//! The OCI Distribution API is the exception (#4676): `/v2/*` is served by one
//! fallback handler that parses the path itself, so axum has no pattern for
//! it. Those requests are labelled with the distribution-spec template
//! (`/v2/{name}/manifests/{reference}`, `/v2/{name}/blobs/{digest}`, ...)
//! parsed by the same function the handler uses, so repository names, tags
//! and digests never become label values.

use crate::formats::oci::OciErrorCode;
use std::time::Instant;

use axum::{
    extract::{MatchedPath, Request},
    middleware::Next,
    response::Response,
};
use metrics::{counter, gauge, histogram};

/// RAII guard that decrements the in-flight gauge on drop.
///
/// When a client disconnects mid-request, hyper cancels (drops) the response
/// future. Any code after the `.await` point is skipped, so a plain
/// `gauge!(...).decrement(1.0)` call would never execute. By putting the
/// decrement in a `Drop` impl we guarantee it runs regardless of how the
/// future completes — normal return *or* cancellation.
struct InFlightGuard {
    method: String,
    path: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        gauge!("ak_http_requests_in_flight",
               "method" => self.method.clone(),
               "path" => self.path.clone())
        .decrement(1.0);
    }
}

/// Axum middleware that records HTTP request metrics.
///
/// Emits the following metrics (all prefixed with `ak_`):
///
/// - `ak_http_requests_total` (counter): incremented when a request arrives.
///   Labels: `method`, `path`.
/// - `ak_http_responses_total` (counter): incremented after the response is
///   produced. Labels: `method`, `path`, `status`.
/// - `ak_oci_error_responses_total` (counter): final OCI 4xx/5xx responses.
///   Labels: `method`, `path`, `code`.
/// - `ak_http_request_duration_seconds` (histogram): request latency in
///   seconds. Labels: `method`, `path`, `status`. Exported with `_bucket`
///   series (bounds in `metrics_service::HTTP_REQUEST_DURATION_BUCKETS`), not
///   as a summary, so `histogram_quantile()` works across replicas (#3954).
/// - `ak_http_requests_in_flight` (gauge): number of requests currently being
///   processed. Labels: `method`, `path`.
///
/// The `path` label uses axum's `MatchedPath` (the route pattern) when
/// available. When no route matched (scanner probes, 404s, fallback routes),
/// it collapses to `"unmatched"` to prevent high-cardinality label explosion.
pub async fn metrics_middleware(request: Request, next: Next) -> Response {
    let method = request.method().to_string();

    // Prefer the matched route pattern for low-cardinality labels. When no
    // route matched, collapse to "unmatched" to avoid per-URL label explosion
    // from scanner traffic (which accounts for >99% of unmatched requests).
    let path = path_label(
        request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
        request.uri().path(),
    );

    let start = Instant::now();

    counter!("ak_http_requests_total", "method" => method.clone(), "path" => path.clone())
        .increment(1);
    gauge!("ak_http_requests_in_flight", "method" => method.clone(), "path" => path.clone())
        .increment(1.0);

    // Guard ensures decrement happens even if the future is cancelled.
    let _guard = InFlightGuard {
        method: method.clone(),
        path: path.clone(),
    };

    let response = next.run(request).await;

    let duration = start.elapsed().as_secs_f64();

    // A virtual member's error may be discarded before the handler returns.
    // Count only the final response, before any body is sent to the client.
    if response.status().is_client_error() || response.status().is_server_error() {
        if let Some(code) = response.extensions().get::<OciErrorCode>() {
            let method = match method.as_str() {
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE"
                | "PATCH" => method.clone(),
                _ => "OTHER".to_owned(),
            };
            counter!("ak_oci_error_responses_total",
                "method" => method, "path" => path.clone(), "code" => code.label())
            .increment(1);
        }
    }

    let status = response.status().as_u16().to_string();

    histogram!(
        crate::services::metrics_service::HTTP_REQUEST_DURATION_METRIC,
        "method" => method.clone(),
        "path" => path.clone(),
        "status" => status.clone(),
    )
    .record(duration);
    counter!(
        "ak_http_responses_total",
        "method" => method,
        "path" => path,
        "status" => status,
    )
    .increment(1);

    // _guard drops here, firing exactly one decrement in all cases:
    // normal completion and future cancellation.
    response
}

/// Prefer a recognized OCI template, then the matched pattern, then a fixed fallback.
fn path_label(matched: Option<&str>, uri_path: &str) -> String {
    oci_route_template(uri_path)
        .or(matched)
        .unwrap_or("unmatched")
        .to_string()
}

/// The distribution-spec route template for an OCI `/v2/...` request path,
/// or `None` when the path is not under `/v2/` or is not an OCI operation
/// the handler recognises (those stay `"unmatched"`).
fn oci_route_template(uri_path: &str) -> Option<&'static str> {
    let rest = uri_path.strip_prefix("/v2/")?;
    let (name, operation, reference) = crate::api::handlers::oci_v2::parse_oci_path(rest)?;
    if name.is_empty() {
        return None;
    }
    let has_reference = reference.is_some_and(|r| !r.is_empty());
    Some(match (operation.as_str(), has_reference) {
        ("manifests", _) => "/v2/{name}/manifests/{reference}",
        ("blobs", _) => "/v2/{name}/blobs/{digest}",
        ("uploads", true) => "/v2/{name}/blobs/uploads/{uuid}",
        ("uploads", false) => "/v2/{name}/blobs/uploads/",
        ("tags", _) => "/v2/{name}/tags/list",
        ("referrers", _) => "/v2/{name}/referrers/{digest}",
        _ => return None,
    })
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware, routing::get, Router};
    use http_body_util::BodyExt;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use tower::ServiceExt;

    /// A captured metric: (name, labels, value).
    type CapturedMetric = (String, Vec<(String, String)>, DebugValue);

    async fn scrape(app: &Router) -> String {
        let request = Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn sample(scrape: &str, series: &str) -> u64 {
        scrape
            .lines()
            .find_map(|line| {
                let (key, value) = line.rsplit_once(' ')?;
                (key == series).then(|| value.parse().unwrap())
            })
            .unwrap_or(0)
    }

    // Keep requests and scrapes on the thread with the test-local recorder.
    #[tokio::test(flavor = "current_thread")]
    async fn oci_error_scrapes_distinguish_blob_methods_and_group_tags() {
        use crate::api::handlers::{health, oci_v2, test_db_helpers::Fixture};
        use metrics_exporter_prometheus::PrometheusBuilder;
        use std::sync::Arc;

        let Some(mut fx) = Fixture::setup("local", "docker").await else {
            return;
        };
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let recorder = PrometheusBuilder::new().build_recorder();
        let _guard = metrics::set_default_local_recorder(&recorder);
        Arc::get_mut(&mut fx.state)
            .unwrap()
            .set_metrics_handle(recorder.handle());
        let app = Router::new()
            .nest("/v2", oci_v2::router(None))
            .route("/metrics", get(health::metrics))
            .layer(middleware::from_fn(metrics_middleware))
            .with_state(fx.state.clone());

        let blob = format!("blobs/sha256:{}", "a".repeat(64));
        for (method, resources, path, code) in [
            (
                "GET",
                vec![blob.as_str()],
                "/v2/{name}/blobs/{digest}",
                "BLOB_UNKNOWN",
            ),
            (
                "HEAD",
                vec![blob.as_str()],
                "/v2/{name}/blobs/{digest}",
                "BLOB_UNKNOWN",
            ),
            (
                "GET",
                vec!["manifests/alpha", "manifests/beta"],
                "/v2/{name}/manifests/{reference}",
                "MANIFEST_UNKNOWN",
            ),
        ] {
            let before = scrape(&app).await;
            for resource in &resources {
                let request = Request::builder()
                    .method(method)
                    .uri(format!("/v2/{}/image/{resource}", fx.repo_key))
                    .header("Authorization", "Bearer anonymous")
                    .body(Body::empty())
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), 404, "{method} {resource}");
                if method != "HEAD" {
                    let bytes = response.into_body().collect().await.unwrap().to_bytes();
                    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(json["errors"][0]["code"], code);
                }
            }
            let after = scrape(&app).await;
            let labels = format!(r#"method="{method}",path="{path}""#);
            for series in [
                format!(r#"ak_http_responses_total{{{labels},status="404"}}"#),
                format!(r#"ak_oci_error_responses_total{{{labels},code="{code}"}}"#),
            ] {
                assert_eq!(
                    sample(&after, &series) - sample(&before, &series),
                    resources.len() as u64,
                    "{series}"
                );
            }
        }
        fx.teardown().await;
    }

    #[test]
    fn quota_envelope_counts_the_final_oci_refusal_once() {
        use crate::api::handlers::test_db_helpers::{capture_metrics, captured_metric};
        use crate::services::quota::{http::quota_envelope, QuotaRefusal};
        use axum::routing::put;

        let path = "/v2/test/manifests/latest";
        let app = Router::new()
            .route(
                path,
                put(|| async { QuotaRefusal::upload_size(1, Some(2)).into_oci_response() }),
            )
            .layer(middleware::from_fn_with_state(1_u64, quota_envelope))
            .layer(middleware::from_fn(metrics_middleware));
        let (response, metrics) = capture_metrics(|| async {
            let request = Request::builder()
                .method("PUT")
                .uri(path)
                .body(Body::empty())
                .unwrap();
            app.oneshot(request).await.unwrap()
        });
        assert_eq!(response.status(), 413);
        assert_eq!(response.headers()["connection"], "close");
        assert_eq!(
            captured_metric(
                &metrics,
                "ak_quota_refusals_total",
                &[("kind", "upload_size")]
            ),
            Some(&DebugValue::Counter(1))
        );
        assert_eq!(
            captured_metric(
                &metrics,
                "ak_oci_error_responses_total",
                &[
                    ("method", "PUT"),
                    ("path", "/v2/{name}/manifests/{reference}"),
                    ("code", "SIZE_INVALID")
                ]
            ),
            Some(&DebugValue::Counter(1))
        );
    }

    #[test]
    fn unmatched_oci_guard_error_bounds_method_and_code() {
        use crate::api::handlers::test_db_helpers::{capture_metrics, captured_metric};
        use crate::api::middleware::oci_errors::oci_denied_response;
        use axum::http::StatusCode;

        let app = Router::new()
            .fallback(|| async {
                oci_denied_response(StatusCode::FORBIDDEN, "unexpected", "private")
            })
            .layer(middleware::from_fn(metrics_middleware));
        let (response, metrics) = capture_metrics(|| async {
            let request = Request::builder()
                .method("CUSTOM")
                .uri("/v2/private")
                .body(Body::empty())
                .unwrap();
            app.oneshot(request).await.unwrap()
        });
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            captured_metric(
                &metrics,
                "ak_oci_error_responses_total",
                &[
                    ("method", "OTHER"),
                    ("path", "unmatched"),
                    ("code", "OTHER")
                ]
            ),
            Some(&DebugValue::Counter(1))
        );
    }

    async fn test_handler() -> &'static str {
        "OK"
    }

    /// Run the middleware against `app` with a `DebuggingRecorder` and return
    /// the captured counter values keyed by (name, labels).
    fn run_with_recorder(app: Router, uri: &str) -> Vec<CapturedMetric> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
                    let _ = app.oneshot(request).await.unwrap();
                });
        });

        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(ck, _, _, value)| {
                let (_kind, key) = ck.into_parts();
                let name = key.name().to_string();
                let labels: Vec<(String, String)> = key
                    .into_parts()
                    .1
                    .into_iter()
                    .map(|l| (l.key().to_string(), l.value().to_string()))
                    .collect();
                (name, labels, value)
            })
            .collect()
    }

    #[test]
    fn test_middleware_returns_response() {
        // Install a no-op recorder so the metrics macros don't panic when no
        // global recorder is set. In production, init_metrics() sets one up.
        let _ = metrics::NoopRecorder;

        let app = Router::new()
            .route("/test", get(test_handler))
            .layer(middleware::from_fn(metrics_middleware));

        let request = Request::builder().uri("/test").body(Body::empty()).unwrap();

        let response = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async { app.oneshot(request).await.unwrap() });
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn test_middleware_handles_not_found() {
        let _ = metrics::NoopRecorder;

        let app = Router::new()
            .route("/exists", get(test_handler))
            .layer(middleware::from_fn(metrics_middleware));

        let request = Request::builder()
            .uri("/does-not-exist")
            .body(Body::empty())
            .unwrap();

        let response = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async { app.oneshot(request).await.unwrap() });
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    /// Find a captured metric by name and return its labels.
    fn find_labels<'a>(metrics: &'a [CapturedMetric], name: &str) -> &'a [(String, String)] {
        metrics
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, labels, _)| labels.as_slice())
            .unwrap_or(&[])
    }

    #[test]
    fn test_matched_route_uses_route_pattern_label() {
        let app = Router::new()
            .route("/exists", get(test_handler))
            .layer(middleware::from_fn(metrics_middleware));

        let metrics = run_with_recorder(app, "/exists");

        let labels = find_labels(&metrics, "ak_http_requests_total");
        let path = labels
            .iter()
            .find(|(k, _)| k == "path")
            .map(|(_, v)| v.as_str())
            .expect("path label should exist");
        assert_eq!(path, "/exists");
    }

    #[test]
    fn test_unmatched_route_collapses_to_unmatched_label() {
        let app = Router::new()
            .route("/exists", get(test_handler))
            .layer(middleware::from_fn(metrics_middleware));

        // A scanner-style URL that doesn't match any route.
        let metrics = run_with_recorder(app, "/scanner-probe/.env");

        let labels = find_labels(&metrics, "ak_http_requests_total");
        let path = labels
            .iter()
            .find(|(k, _)| k == "path")
            .map(|(_, v)| v.as_str())
            .expect("path label should exist");
        assert_eq!(path, "unmatched");
    }

    fn path_label_of(metrics: &[CapturedMetric]) -> String {
        find_labels(metrics, "ak_http_requests_total")
            .iter()
            .find(|(k, _)| k == "path")
            .map(|(_, v)| v.clone())
            .expect("path label should exist")
    }

    /// The production shape of the OCI surface (#4676): `/v2` is a nested
    /// router whose concrete routes are `/token` and `/_catalog`, with every
    /// content operation served by its fallback, and the metrics layer on the
    /// outer router as in `main.rs`.
    fn oci_shaped_app() -> Router {
        let v2 = Router::new()
            .route("/token", get(test_handler))
            .route("/_catalog", get(test_handler))
            .fallback(test_handler);
        Router::new()
            .route("/v2/", get(test_handler))
            .nest("/v2", v2)
            .route("/api/v1/repositories/:key", get(test_handler))
            .layer(middleware::from_fn(metrics_middleware))
    }

    #[test]
    fn test_oci_requests_are_labelled_with_route_templates_4676() {
        let cases = [
            (
                "/v2/library/alpine/manifests/3.20",
                "/v2/{name}/manifests/{reference}",
            ),
            (
                "/v2/team/app/manifests/sha256:0123abcd",
                "/v2/{name}/manifests/{reference}",
            ),
            ("/v2/app/blobs/sha256:0123abcd", "/v2/{name}/blobs/{digest}"),
            ("/v2/a/b/c/blobs/uploads/", "/v2/{name}/blobs/uploads/"),
            (
                "/v2/app/blobs/uploads/5f0c6c1e-1b1a-4a8e-9f0e-2d1d2c3b4a59",
                "/v2/{name}/blobs/uploads/{uuid}",
            ),
            ("/v2/library/alpine/tags/list", "/v2/{name}/tags/list"),
            (
                "/v2/app/referrers/sha256:0123abcd",
                "/v2/{name}/referrers/{digest}",
            ),
        ];
        for (uri, template) in cases {
            let metrics = run_with_recorder(oci_shaped_app(), uri);
            assert_eq!(path_label_of(&metrics), template, "{uri}");
        }
    }

    #[test]
    fn test_oci_concrete_routes_and_other_paths_keep_their_labels_4676() {
        for (uri, label) in [
            ("/v2/token", "/v2/token"),
            ("/v2/_catalog", "/v2/_catalog"),
            ("/v2/", "/v2/"),
            (
                "/api/v1/repositories/maven-local",
                "/api/v1/repositories/:key",
            ),
            // Under /v2 but not an OCI operation: bounded, not the raw path.
            ("/v2/not/an/oci/operation", "unmatched"),
            ("/scanner-probe/.env", "unmatched"),
        ] {
            let metrics = run_with_recorder(oci_shaped_app(), uri);
            assert_eq!(path_label_of(&metrics), label, "{uri}");
        }
    }

    #[test]
    fn test_unmatched_routes_share_single_label_value() {
        // Two different unmatched URLs must produce the same "unmatched" path
        // label, proving cardinality is bounded.
        let app = Router::new()
            .route("/exists", get(test_handler))
            .layer(middleware::from_fn(metrics_middleware));

        let metrics1 = run_with_recorder(app.clone(), "/scanner/.git/config");
        let metrics2 = run_with_recorder(app, "/artifactory/libs-release/com/example");

        for metrics in [metrics1, metrics2] {
            let labels = find_labels(&metrics, "ak_http_requests_total");
            let path = labels
                .iter()
                .find(|(k, _)| k == "path")
                .map(|(_, v)| v.as_str())
                .expect("path label should exist");
            assert_eq!(path, "unmatched");
        }
    }
}
