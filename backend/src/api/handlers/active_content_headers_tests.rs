//! Stored artifact bytes must not run as active content in the instance
//! origin.
//!
//! Router-level: every request goes through `create_router` with the global
//! `security_headers_middleware` outermost, as `main.rs` composes them, so the
//! headers asserted are the ones a browser receives. A user uploads HTML, SVG,
//! XML and JavaScript to a Generic and a Maven repository, then reads them
//! back through `/api/v1/tree/content` (the web UI preview), the generic
//! download routes and the Maven route. Every answer must be sandboxed, keep
//! `nosniff`, send a type that can carry script as an attachment, and never
//! send a JavaScript type (which `<script src>` would load). The bytes
//! themselves are unchanged, so the web UI preview, which reads them with
//! `fetch`, still works.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{header, HeaderMap, Request, StatusCode};
    use axum::Router;
    use bytes::Bytes;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;

    const HTML: &[u8] =
        b"<!DOCTYPE html><html><body><script src=\"evil.js\"></script><script>fetch('/api/v1/users')</script></body></html>";
    const SVG: &[u8] =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>fetch('/api/v1/users')</script></svg>";
    const XML: &[u8] = b"<?xml version=\"1.0\"?><root><h:script xmlns:h=\"http://www.w3.org/1999/xhtml\">fetch('/api/v1/users')</h:script></root>";
    const POM: &[u8] = b"<?xml version=\"1.0\"?><project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>x</artifactId><version>1.0</version><h:script xmlns:h=\"http://www.w3.org/1999/xhtml\">fetch('/api/v1/users')</h:script></project>";
    const JS: &[u8] = b"fetch('/api/v1/users')";

    /// Generic uploads: (path, declared Content-Type, bytes). The last two
    /// are declared `application/octet-stream`, so `tree/content` falls back to
    /// `mime_guess` on the path.
    const GENERIC: &[(&str, &str, &[u8])] = &[
        ("web/evil.html", "text/html", HTML),
        ("web/evil.svg", "image/svg+xml", SVG),
        ("web/evil.xml", "application/xml", XML),
        ("web/evil.js", "application/javascript", JS),
        ("web/guess.html", "application/octet-stream", HTML),
        ("web/guess.js", "application/octet-stream", JS),
        // A browser uses the last valid type of a comma list.
        ("web/list.txt", "text/plain, text/html", HTML),
    ];

    /// Maven uploads: the handler picks the type from the extension.
    const MAVEN: &[(&str, &[u8])] = &[
        ("com/acme/x/1.0/x-1.0.pom", POM),
        ("com/acme/x/1.0/x-1.0-site.xml", XML),
        ("com/acme/x/1.0/x-1.0.html", HTML),
        ("com/acme/x/1.0/x-1.0.svg", SVG),
        ("com/acme/x/1.0/x-1.0.js", JS),
    ];

    /// Independent of the production classifier on purpose: types a browser
    /// renders as a document that can run script.
    fn renders_script(essence: &str) -> bool {
        matches!(
            essence,
            "text/html"
                | "application/xhtml+xml"
                | "image/svg+xml"
                | "text/xml"
                | "application/xml"
                | "text/xsl"
        ) || essence.ends_with("+xml")
    }

    /// Types `<script src>` executes under `nosniff`.
    fn loads_as_script(essence: &str) -> bool {
        essence.contains("javascript")
            || essence.contains("ecmascript")
            || essence == "text/jscript"
    }

    /// Whether some enforced CSP of `h` sandboxes without granting script or
    /// the origin back. Independent of the production check on purpose, and
    /// as a browser reads it: each header line and each comma-separated
    /// policy is enforced on its own, and within a policy only the first
    /// `sandbox` directive counts.
    fn strictly_sandboxed(h: &HeaderMap) -> bool {
        h.get_all(header::CONTENT_SECURITY_POLICY)
            .iter()
            .flat_map(|v| {
                v.to_str()
                    .unwrap()
                    .to_ascii_lowercase()
                    .split(',')
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .any(|policy| {
                let first_sandbox = policy
                    .split(';')
                    .find(|d| d.split_ascii_whitespace().next() == Some("sandbox"));
                first_sandbox.is_some_and(|d| {
                    !d.split_ascii_whitespace()
                        .any(|w| w == "allow-scripts" || w == "allow-same-origin")
                })
            })
    }

    fn essence(h: &HeaderMap) -> String {
        h.get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_ascii_lowercase()
    }

    /// The headers that keep a response from running as active content.
    /// Returns a description of every way it falls short (empty when inert).
    fn shortfalls(h: &HeaderMap) -> Vec<String> {
        let mut out = Vec::new();
        if h.get(header::X_CONTENT_TYPE_OPTIONS)
            .is_none_or(|v| v != "nosniff")
        {
            out.push("no X-Content-Type-Options: nosniff".into());
        }
        if !strictly_sandboxed(h) {
            let csps: Vec<_> = h.get_all(header::CONTENT_SECURITY_POLICY).iter().collect();
            out.push(format!("CSP is not sandboxed: {csps:?}"));
        }
        // Every item of every Content-Type line: a browser reads them as one
        // list and uses the last valid type.
        let types: Vec<String> = h
            .get_all(header::CONTENT_TYPE)
            .iter()
            .flat_map(|v| {
                v.to_str()
                    .unwrap()
                    .split(',')
                    .map(|i| i.split(';').next().unwrap().trim().to_ascii_lowercase())
                    .collect::<Vec<_>>()
            })
            .collect();
        if let Some(ct) = types.iter().find(|t| loads_as_script(t)) {
            out.push(format!("Content-Type {ct} loads with <script src>"));
        }
        let attachment = h
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("attachment")
            });
        if let Some(ct) = types.iter().find(|t| renders_script(t)) {
            if !attachment {
                out.push(format!(
                    "Content-Type {ct} renders inline (Content-Disposition {:?})",
                    h.get(header::CONTENT_DISPOSITION)
                ));
            }
        }
        out
    }

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user: Uuid,
        bearer: String,
        repos: Vec<(Uuid, String)>,
    }

    impl Rig {
        async fn new(pool: sqlx::PgPool) -> Self {
            let (user, _) = tdh::create_user(&pool).await;
            let dir = std::env::temp_dir().join(format!("ph-active-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("storage dir");
            let state = tdh::build_state(pool.clone(), dir.to_str().expect("utf8"));
            let bearer = tdh::bearer_for(&state, user).await;
            Self {
                pool,
                state,
                user,
                bearer,
                repos: Vec::new(),
            }
        }

        async fn repo(&mut self, format: &str) -> String {
            let (id, key, _) = tdh::create_repo(&self.pool, "local", format).await;
            tdh::grant_repo_access(&self.pool, id, self.user).await;
            self.repos.push((id, key.clone()));
            key
        }

        /// The application as `main.rs` serves it.
        fn app(&self) -> Router {
            crate::api::routes::create_router(self.state.clone()).layer(axum::middleware::from_fn(
                crate::api::middleware::security_headers::security_headers_middleware,
            ))
        }

        async fn put(&self, uri: String, content_type: &str, body: &'static [u8]) {
            let req = Request::builder()
                .method("PUT")
                .uri(&uri)
                .header("authorization", &self.bearer)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(Bytes::from_static(body)))
                .unwrap();
            let (status, body) = tdh::send(self.app(), req).await;
            assert!(
                status.is_success(),
                "PUT {uri}: {status} {}",
                String::from_utf8_lossy(&body)
            );
        }

        async fn get(&self, uri: &str) -> (StatusCode, Bytes, HeaderMap) {
            let req = Request::builder()
                .uri(uri)
                .header("authorization", &self.bearer)
                .header(header::ACCEPT, "text/html,*/*;q=0.8")
                .body(Body::empty())
                .unwrap();
            tdh::send_with_headers(self.app(), req).await
        }

        async fn teardown(self) {
            for (id, _) in &self.repos {
                sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                    .bind(id)
                    .execute(&self.pool)
                    .await
                    .ok();
                sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(id)
                    .execute(&self.pool)
                    .await
                    .ok();
            }
            tdh::cleanup_user(&self.pool, self.user).await;
        }
    }

    fn tree_content(key: &str, path: &str, max_bytes: Option<usize>) -> String {
        let mut uri = format!(
            "/api/v1/tree/content?repository_key={}&path={}",
            urlencoding::encode(key),
            urlencoding::encode(path)
        );
        if let Some(n) = max_bytes {
            uri.push_str(&format!("&max_bytes={n}"));
        }
        uri
    }

    /// GET `uri` and record how it falls short, after checking the bytes come
    /// back unchanged (the preview depends on them).
    async fn check(rig: &Rig, uri: &str, bytes: &[u8], failures: &mut Vec<String>) {
        let (status, body, headers) = rig.get(uri).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "GET {uri}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], bytes, "GET {uri}: body changed");
        for s in shortfalls(&headers) {
            failures.push(format!("GET {uri}: {s}"));
        }
    }

    #[tokio::test]
    async fn stored_active_content_is_inert_on_every_read_route() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut rig = Rig::new(pool).await;
        let generic = rig.repo("generic").await;
        let maven = rig.repo("maven").await;

        for (path, ct, bytes) in GENERIC {
            rig.put(
                format!("/api/v1/repositories/{generic}/artifacts/{path}"),
                ct,
                bytes,
            )
            .await;
        }
        for (path, bytes) in MAVEN {
            rig.put(
                format!("/maven/{maven}/{path}"),
                "application/octet-stream",
                bytes,
            )
            .await;
        }

        let mut failures = Vec::new();
        for (path, _, bytes) in GENERIC {
            check(
                &rig,
                &tree_content(&generic, path, None),
                bytes,
                &mut failures,
            )
            .await;
            check(
                &rig,
                &tree_content(&generic, path, Some(bytes.len() - 1)),
                &bytes[..bytes.len() - 1],
                &mut failures,
            )
            .await;
            check(
                &rig,
                &format!("/api/v1/repositories/{generic}/download/{path}"),
                bytes,
                &mut failures,
            )
            .await;
            check(
                &rig,
                &format!("/general/{generic}/{path}"),
                bytes,
                &mut failures,
            )
            .await;
        }
        for (path, bytes) in MAVEN {
            check(
                &rig,
                &format!("/maven/{maven}/{path}"),
                bytes,
                &mut failures,
            )
            .await;
            check(
                &rig,
                &tree_content(&maven, path, None),
                bytes,
                &mut failures,
            )
            .await;
        }

        rig.teardown().await;
        assert!(
            failures.is_empty(),
            "{} responses can run stored content as active content:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    /// The control: the PyPI simple index is an HTML page AK builds to be
    /// browsable, so it still renders inline, but sandboxed.
    #[tokio::test]
    async fn pypi_simple_index_renders_inline_but_sandboxed() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut rig = Rig::new(pool).await;
        let pypi = rig.repo("pypi").await;
        let (status, body, headers) = rig.get(&format!("/pypi/{pypi}/simple/")).await;
        rig.teardown().await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(essence(&headers), "text/html");
        assert_eq!(headers.get(header::CONTENT_DISPOSITION), None);
        assert!(strictly_sandboxed(&headers), "{headers:?}");
    }

    /// OCI and format-route answers, including errors, carry the sandbox
    /// too: the middleware covers every route, not only the read routes
    /// above.
    #[tokio::test]
    async fn oci_and_format_route_responses_are_sandboxed() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut rig = Rig::new(pool).await;
        let npm = rig.repo("npm").await;
        let oci = rig.repo("docker").await;
        let mut answers = Vec::new();
        for uri in [
            "/v2/".to_string(),
            "/v2/_catalog".to_string(),
            format!("/v2/{oci}/x/manifests/latest"),
            format!("/v2/{oci}/x/blobs/sha256:{}", "0".repeat(64)),
            format!("/npm/{npm}/left-pad"),
            format!("/pypi/{npm}/simple/"),
        ] {
            let (status, _, headers) = rig.get(&uri).await;
            answers.push((uri, status, headers));
        }
        rig.teardown().await;
        // The probes must reach the handlers, not stop at auth.
        assert_eq!(answers[0].1, StatusCode::OK, "{:?}", answers[0].0);
        let unsandboxed: Vec<_> = answers
            .iter()
            .filter(|(_, _, h)| !strictly_sandboxed(h))
            .map(|(uri, status, h)| format!("GET {uri}: {status} {h:?}"))
            .collect();
        assert!(unsandboxed.is_empty(), "{}", unsandboxed.join("\n"));
    }
}
