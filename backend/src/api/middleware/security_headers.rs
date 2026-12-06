//! Security headers middleware.
//!
//! Adds standard security headers to all HTTP responses, and keeps stored or
//! proxied artifact bytes from running as active content in the instance
//! origin.
//!
//! The backend answers on the same origin as the web UI (the shipped Caddy
//! configuration routes `/api`, `/v2` and every format prefix to it), so a
//! file a user uploads, or a Remote repository caches, that a browser renders
//! as HTML, SVG or XML would run its script with the signed-in user's session.
//! Every response except the few pages the backend itself renders for
//! browsers ([`is_trusted_page`]) therefore gets:
//!
//! * a `sandbox` CSP: the document gets an opaque origin and no script, even
//!   if it renders;
//! * `Content-Disposition: attachment` when its type can carry script
//!   ([`is_active_document_type`]), unless the handler marked it
//!   [`SandboxedInlinePage`];
//! * `Content-Type: text/plain` instead of a JavaScript type, so that with
//!   `nosniff` no page on the origin can load it with `<script src>`.
//!
//! Doing this once here, rather than in each handler, covers every route that
//! returns artifact bytes, including ones added later.

use axum::{
    extract::Request,
    http::{header, HeaderMap, HeaderValue},
    middleware::Next,
    response::Response,
};

/// The CSP of a response that is not a trusted page and did not set its own.
///
/// `sandbox` without `allow-scripts` stops script and gives the document an
/// opaque origin, so it cannot read the instance's cookies or make
/// credentialed same-origin requests.
pub const SANDBOX_CSP: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";

/// The CSP of a trusted page that did not set its own.
const TRUSTED_PAGE_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Response extension: an HTML page the handler builds itself and means to
/// render inline in a browser (the PyPI simple index). It is still sandboxed;
/// the marker only keeps it from being sent as an attachment.
#[derive(Clone, Copy, Debug)]
pub struct SandboxedInlinePage;

/// Pages the backend renders for browsers, whose script must run: the device
/// approval page (which sends its own CSP) and Swagger UI. Nothing on these
/// paths serves stored bytes.
pub fn is_trusted_page(path: &str) -> bool {
    matches!(path, "/device" | "/device/app.js" | "/device/app.css")
        || path == "/swagger-ui"
        || path.starts_with("/swagger-ui/")
}

/// The lowercased MIME essence of a `Content-Type` value (no parameters).
fn mime_essence(value: &HeaderValue) -> Option<String> {
    let s = value.to_str().ok()?;
    let essence = s.split(';').next().unwrap_or("").trim();
    (!essence.is_empty()).then(|| essence.to_ascii_lowercase())
}

/// Types a browser renders as a document that can run script: HTML, XHTML,
/// SVG, and XML in general (an XML document can carry XHTML `<script>`
/// elements or an XSLT stylesheet that emits them).
pub fn is_active_document_type(essence: &str) -> bool {
    matches!(
        essence,
        "text/html"
            | "application/xhtml+xml"
            | "text/xml"
            | "application/xml"
            | "text/xsl"
            | "image/svg+xml"
            | "multipart/x-mixed-replace"
    ) || essence.ends_with("+xml")
}

/// JavaScript MIME types (the WHATWG MIME Sniffing list): a response with one
/// of these can be loaded with `<script src>` even under `nosniff`.
pub fn is_javascript_type(essence: &str) -> bool {
    matches!(
        essence,
        "application/ecmascript"
            | "application/javascript"
            | "application/x-ecmascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "text/javascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
            | "text/jscript"
            | "text/livescript"
            | "text/x-ecmascript"
            | "text/x-javascript"
    )
}

/// Whether one CSP header value has a `sandbox` directive.
fn has_sandbox_directive(value: &HeaderValue) -> bool {
    value.to_str().is_ok_and(|s| {
        s.split(';').any(|d| {
            d.split_ascii_whitespace()
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("sandbox"))
        })
    })
}

/// Keep a response that is not a trusted page from running as active content.
fn confine(headers: &mut HeaderMap, inline_page: bool) {
    let csp = header::CONTENT_SECURITY_POLICY;
    if headers.get(&csp).is_none() {
        headers.insert(csp, HeaderValue::from_static(SANDBOX_CSP));
    } else if !headers.get_all(&csp).iter().any(has_sandbox_directive) {
        // A handler's own policy stays, and a second policy adds the sandbox:
        // a browser enforces every CSP header, so the result is the stricter.
        headers.append(csp, HeaderValue::from_static("sandbox"));
    }

    let Some(essence) = headers.get(header::CONTENT_TYPE).and_then(mime_essence) else {
        return;
    };
    if is_javascript_type(&essence) {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    } else if is_active_document_type(&essence) && !inline_page {
        let already_attachment = headers
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.trim_start()
                    .get(..10)
                    .is_some_and(|t| t.eq_ignore_ascii_case("attachment"))
            });
        if !already_attachment {
            headers.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment"),
            );
        }
    }
}

pub async fn security_headers_middleware(request: Request, next: Next) -> Response {
    let trusted_page = is_trusted_page(request.uri().path());
    let mut response = next.run(request).await;
    let inline_page = response.extensions().get::<SandboxedInlinePage>().is_some();
    let headers = response.headers_mut();

    headers.insert("x-frame-options", "DENY".parse().unwrap());
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert(
        "strict-transport-security",
        "max-age=31536000; includeSubDomains".parse().unwrap(),
    );
    // Like the CSP below, only fill in the default Referrer-Policy when the
    // route did not set its own. The Agent Plugins token routes
    // (`/agentplugins/t/{token}/...`) carry a credential in the URL and send
    // `no-referrer`; an unconditional `insert()` here replaced that with the
    // looser default, so a route could not tighten the policy (#5259).
    headers
        .entry("referrer-policy")
        .or_insert("strict-origin-when-cross-origin".parse().unwrap());
    headers.insert(
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()".parse().unwrap(),
    );
    if trusted_page {
        // A trusted page keeps the CSP its handler set (the device page sends
        // a tighter one, #1773), or gets the `'self'` default its script
        // needs.
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static(TRUSTED_PAGE_CSP));
    } else {
        confine(headers, inline_page);
    }

    response
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware, routing::get, Router};
    use tower::ServiceExt;

    async fn test_handler() -> &'static str {
        "OK"
    }

    async fn build_response() -> axum::response::Response {
        let app = Router::new()
            .route("/test", get(test_handler))
            .layer(middleware::from_fn(security_headers_middleware));

        let request = Request::builder().uri("/test").body(Body::empty()).unwrap();

        app.oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn test_security_headers_x_frame_options() {
        let resp = build_response().await;
        assert_eq!(
            resp.headers()
                .get("x-frame-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "DENY"
        );
    }

    #[tokio::test]
    async fn test_security_headers_x_content_type_options() {
        let resp = build_response().await;
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
    }

    #[tokio::test]
    async fn test_security_headers_strict_transport_security() {
        let resp = build_response().await;
        assert_eq!(
            resp.headers()
                .get("strict-transport-security")
                .unwrap()
                .to_str()
                .unwrap(),
            "max-age=31536000; includeSubDomains"
        );
    }

    #[tokio::test]
    async fn test_security_headers_referrer_policy() {
        let resp = build_response().await;
        assert_eq!(
            resp.headers()
                .get("referrer-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "strict-origin-when-cross-origin"
        );
    }

    #[tokio::test]
    async fn test_security_headers_permissions_policy() {
        let resp = build_response().await;
        assert_eq!(
            resp.headers()
                .get("permissions-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "camera=(), microphone=(), geolocation=()"
        );
    }

    #[tokio::test]
    async fn test_security_headers_content_security_policy() {
        let resp = build_response().await;
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(csp, SANDBOX_CSP);
    }

    #[tokio::test]
    async fn test_security_headers_response_body_preserved() {
        let resp = build_response().await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        // We verify the status code is OK, which confirms the handler ran.
        // Body consumption requires http-body-util which is not a direct dependency.
    }

    #[tokio::test]
    async fn test_security_headers_preserves_handler_set_csp() {
        // Regression for #1773: a handler that sets its own (tighter) CSP must
        // not have it clobbered by the global default. The middleware should
        // only fill in the default CSP when none is already present.
        async fn tight_csp_handler() -> axum::response::Response {
            axum::response::Response::builder()
                .header(
                    "content-security-policy",
                    "default-src 'none'; style-src 'unsafe-inline'",
                )
                .body(Body::from("OK"))
                .unwrap()
        }

        let app = Router::new()
            .route("/tight", get(tight_csp_handler))
            .layer(middleware::from_fn(security_headers_middleware));
        let request = Request::builder()
            .uri("/tight")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(request).await.unwrap();

        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(csp, "default-src 'none'; style-src 'unsafe-inline'");
        // A second policy adds the sandbox; the browser enforces both.
        let all: Vec<_> = resp
            .headers()
            .get_all("content-security-policy")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(
            all,
            vec![
                "default-src 'none'; style-src 'unsafe-inline'".to_string(),
                "sandbox".to_string()
            ]
        );
        // The other security headers must still be applied.
        assert!(resp.headers().get("x-frame-options").is_some());
    }

    #[tokio::test]
    async fn test_security_headers_preserves_handler_set_referrer_policy() {
        // Regression for #5259: a route that sends a stricter Referrer-Policy
        // (the Agent Plugins token routes send `no-referrer` because the URL
        // carries a credential) must keep it; the global default only fills
        // in a missing header.
        async fn no_referrer_handler() -> axum::response::Response {
            axum::response::Response::builder()
                .header("referrer-policy", "no-referrer")
                .body(Body::from("OK"))
                .unwrap()
        }

        let app = Router::new()
            .route("/no-referrer", get(no_referrer_handler))
            .layer(middleware::from_fn(security_headers_middleware));
        let request = Request::builder()
            .uri("/no-referrer")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(request).await.unwrap();

        let values: Vec<_> = resp
            .headers()
            .get_all("referrer-policy")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(values, vec!["no-referrer".to_string()]);
        // The other security headers must still be applied.
        assert!(resp.headers().get("x-frame-options").is_some());
    }

    #[tokio::test]
    async fn test_security_headers_all_six_present() {
        let resp = build_response().await;
        let headers = resp.headers();
        assert!(headers.get("x-frame-options").is_some());
        assert!(headers.get("x-content-type-options").is_some());
        assert!(headers.get("strict-transport-security").is_some());
        assert!(headers.get("referrer-policy").is_some());
        assert!(headers.get("permissions-policy").is_some());
        assert!(headers.get("content-security-policy").is_some());
    }

    /// Serve `body` at `path` with the given response headers, through the
    /// middleware, and return the response headers.
    async fn headers_for(
        path: &str,
        set: &'static [(&'static str, &'static str)],
        inline_page: bool,
    ) -> axum::http::HeaderMap {
        let handler = move || async move {
            let mut b = axum::response::Response::builder();
            for (k, v) in set {
                b = b.header(*k, *v);
            }
            let mut r = b.body(Body::from("x")).unwrap();
            if inline_page {
                r.extensions_mut().insert(SandboxedInlinePage);
            }
            r
        };
        let app = Router::new()
            .fallback(handler)
            .layer(middleware::from_fn(security_headers_middleware));
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        app.oneshot(request).await.unwrap().headers().clone()
    }

    fn hv<'a>(h: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
        h.get(name).map(|v| v.to_str().unwrap())
    }

    #[tokio::test]
    async fn active_document_types_are_sent_as_attachments() {
        for ct in [
            "text/html; charset=utf-8",
            "TEXT/HTML",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/xml",
            "application/xml",
            "application/atom+xml",
            "text/xsl",
        ] {
            let set: &'static [(&str, &str)] = Box::leak(Box::new([("content-type", ct)]));
            let h = headers_for("/api/v1/tree/content", set, false).await;
            assert_eq!(hv(&h, "content-disposition"), Some("attachment"), "{ct}");
            assert_eq!(hv(&h, "content-type"), Some(ct), "{ct}: type is kept");
            assert_eq!(hv(&h, "content-security-policy"), Some(SANDBOX_CSP));
            assert_eq!(hv(&h, "x-content-type-options"), Some("nosniff"));
        }
    }

    #[tokio::test]
    async fn an_attachment_keeps_its_filename_and_inline_becomes_attachment() {
        let h = headers_for(
            "/maven/r/a.pom",
            &[
                ("content-type", "text/xml"),
                ("content-disposition", "attachment; filename=\"a.pom\""),
            ],
            false,
        )
        .await;
        assert_eq!(
            hv(&h, "content-disposition"),
            Some("attachment; filename=\"a.pom\"")
        );
        let h = headers_for(
            "/maven/r/a.html",
            &[
                ("content-type", "text/html"),
                ("content-disposition", "inline; filename=\"a.html\""),
            ],
            false,
        )
        .await;
        assert_eq!(hv(&h, "content-disposition"), Some("attachment"));
    }

    #[tokio::test]
    async fn javascript_types_are_relabelled_text_plain() {
        for ct in [
            "application/javascript",
            "text/javascript; charset=utf-8",
            "application/x-javascript",
            "text/ecmascript",
        ] {
            let set: &'static [(&str, &str)] = Box::leak(Box::new([("content-type", ct)]));
            let h = headers_for("/general/r/x.js", set, false).await;
            assert_eq!(hv(&h, "content-type"), Some("text/plain"), "{ct}");
            assert_eq!(hv(&h, "x-content-type-options"), Some("nosniff"));
        }
    }

    #[tokio::test]
    async fn inert_types_are_not_changed() {
        for ct in [
            "application/json",
            "application/octet-stream",
            "image/png",
            "text/plain",
            "application/java-archive",
        ] {
            let set: &'static [(&str, &str)] = Box::leak(Box::new([("content-type", ct)]));
            let h = headers_for("/general/r/x", set, false).await;
            assert_eq!(hv(&h, "content-type"), Some(ct));
            assert_eq!(hv(&h, "content-disposition"), None, "{ct}");
            assert_eq!(hv(&h, "content-security-policy"), Some(SANDBOX_CSP));
        }
    }

    #[tokio::test]
    async fn a_sandboxed_inline_page_renders_inline_but_sandboxed() {
        let h = headers_for(
            "/pypi/r/simple/",
            &[
                ("content-type", "text/html; charset=utf-8"),
                (
                    "content-security-policy",
                    "default-src 'none'; style-src 'unsafe-inline'",
                ),
            ],
            true,
        )
        .await;
        assert_eq!(hv(&h, "content-disposition"), None);
        assert!(h
            .get_all("content-security-policy")
            .iter()
            .any(|v| v == "sandbox"));
    }

    #[tokio::test]
    async fn a_handler_sandbox_is_not_doubled() {
        let h = headers_for(
            "/x",
            &[("content-security-policy", "sandbox; default-src 'none'")],
            false,
        )
        .await;
        assert_eq!(h.get_all("content-security-policy").iter().count(), 1);
    }

    #[tokio::test]
    async fn trusted_pages_keep_their_policy_and_type() {
        // Swagger UI: the `'self'` default its script needs, JS stays JS.
        let h = headers_for(
            "/swagger-ui/swagger-initializer.js",
            &[("content-type", "application/javascript")],
            false,
        )
        .await;
        assert_eq!(hv(&h, "content-type"), Some("application/javascript"));
        assert_eq!(hv(&h, "content-security-policy"), Some(TRUSTED_PAGE_CSP));
        let h = headers_for("/swagger-ui/", &[("content-type", "text/html")], false).await;
        assert_eq!(hv(&h, "content-disposition"), None);
        // The device page keeps its own CSP, unsandboxed.
        let h = headers_for(
            "/device",
            &[
                ("content-type", "text/html; charset=utf-8"),
                (
                    "content-security-policy",
                    "default-src 'none'; script-src 'self'",
                ),
            ],
            false,
        )
        .await;
        assert_eq!(
            h.get_all("content-security-policy")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["default-src 'none'; script-src 'self'"]
        );
        assert_eq!(hv(&h, "content-disposition"), None);
        // A path that only starts like a trusted one is not trusted.
        assert!(!is_trusted_page("/devicex"));
        assert!(!is_trusted_page("/swagger-uix/a.js"));
        assert!(!is_trusted_page("/general/r/device"));
    }
}
