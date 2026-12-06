//! The web-UI CSRF contract (#3065, GHSA-w5vm-m86f-xwmj) driven through
//! `create_router`, with a real session JWT in the `ak_access_token` cookie
//! and a real database behind it.
//!
//! The unit tests in `middleware::auth` pin the predicate; these pin the
//! wiring: that `csrf_middleware` covers the `/api/v1` nest (the cookie-writing
//! `/auth/*` routes included), that the guard in `repo_visibility_middleware`
//! covers the native format routes, and that the SAML ACS exemption holds.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;

    fn form(boundary: &str, fields: &[(&str, Option<&str>, &str)]) -> Bytes {
        let mut s = String::new();
        for (name, filename, value) in fields {
            s.push_str(&format!("--{boundary}\r\n"));
            match filename {
                Some(f) => s.push_str(&format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )),
                None => s.push_str(&format!(
                    "Content-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                )),
            }
            s.push_str(value);
            s.push_str("\r\n");
        }
        s.push_str(&format!("--{boundary}--\r\n"));
        Bytes::from(s)
    }

    struct Case {
        name: &'static str,
        method: &'static str,
        uri: String,
        headers: Vec<(&'static str, Vec<u8>)>,
        body: Bytes,
        expect_csrf_refused: bool,
    }

    fn headers(v: &[(&'static str, &[u8])]) -> Vec<(&'static str, Vec<u8>)> {
        v.iter().map(|(k, v)| (*k, v.to_vec())).collect()
    }

    /// Whether the response is the CSRF refusal (not some other 403).
    fn is_csrf_refusal(status: StatusCode, body: &[u8]) -> bool {
        status == StatusCode::FORBIDDEN && String::from_utf8_lossy(body).contains("CSRF protection")
    }

    /// Send every case through a fresh `create_router` and fail with a report
    /// listing each case whose CSRF outcome differs from the expectation.
    async fn run_cases(state: &crate::api::SharedState, cases: Vec<Case>) {
        let mut report = String::new();
        let mut mismatches = Vec::new();
        for case in cases {
            let mut b = Request::builder().method(case.method).uri(&case.uri);
            for (k, v) in &case.headers {
                b = b.header(*k, axum::http::HeaderValue::from_bytes(v).unwrap());
            }
            let app = crate::api::routes::create_router(state.clone());
            let (status, body) = tdh::send(app, b.body(Body::from(case.body)).unwrap()).await;
            let refused = is_csrf_refusal(status, &body);
            let ok = refused == case.expect_csrf_refused;
            report.push_str(&format!(
                "[{}] {:<60} status={} csrf_refused={} expected={}\n",
                if ok { "ok" } else { "MISMATCH" },
                case.name,
                status.as_u16(),
                refused,
                case.expect_csrf_refused,
            ));
            if !ok {
                mismatches.push(case.name);
            }
        }
        assert!(
            mismatches.is_empty(),
            "mismatches: {mismatches:?}\n{report}"
        );
    }

    async fn drop_repo(pool: &PgPool, id: Uuid) {
        let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
            .bind(id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn csrf_contract_through_create_router() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (gen_id, gen_key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (pypi_id, pypi_key, _d2) = tdh::create_repo(&pool, "local", "pypi").await;
        let (mcp_id, mcp_key, _d3) = tdh::create_repo(&pool, "local", "mcp").await;
        let (user, _) = tdh::create_user(&pool).await;
        for r in [gen_id, pypi_id, mcp_id] {
            tdh::grant_repo_role(&pool, r, user, "developer").await;
        }
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let bearer = tdh::bearer_for(&state, user).await;
        let jwt = bearer.trim_start_matches("Bearer ").to_string();
        let cookie = format!("ak_access_token={jwt}").into_bytes();
        let both_cookies = format!("ak_access_token={jwt}; ak_refresh_token=bogus").into_bytes();
        let mp = b"multipart/form-data; boundary=XB".to_vec();
        let upload = |tag: &str| {
            form(
                "XB",
                &[("file", Some("tool.bin"), tag), ("path", None, "ignored")],
            )
        };
        let art = |p: &str| format!("/api/v1/repositories/{gen_key}/artifacts/{p}");
        let repo = format!("/api/v1/repositories/{gen_key}");
        let acs = || format!("/api/v1/auth/sso/saml/{}/acs", Uuid::new_v4());

        let cases = vec![
            // The advisory: a `no-cors` multipart upload to a plain-HTTP
            // origin, so no Fetch Metadata and `Accept: */*`.
            Case {
                name: "advisory no-cors multipart, cookie only",
                method: "POST",
                uri: art("a/1/a.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("accept", b"*/*"),
                ]),
                body: upload("a"),
                expect_csrf_refused: true,
            },
            Case {
                name: "multipart + X-Requested-With",
                method: "POST",
                uri: art("b/1/b.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("x-requested-with", b"XMLHttpRequest"),
                ]),
                body: upload("b"),
                expect_csrf_refused: false,
            },
            Case {
                name: "multipart + Sec-Fetch-Site same-origin",
                method: "POST",
                uri: art("c/1/c.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("sec-fetch-site", b"same-origin"),
                    ("sec-fetch-mode", b"cors"),
                ]),
                body: upload("c"),
                expect_csrf_refused: false,
            },
            Case {
                name: "multipart + Sec-Fetch-Site same-site",
                method: "POST",
                uri: art("d/1/d.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("sec-fetch-site", b"same-site"),
                    ("sec-fetch-mode", b"no-cors"),
                ]),
                body: upload("d"),
                expect_csrf_refused: true,
            },
            Case {
                name: "unreadable X-API-Key + cookie, cross-site",
                method: "POST",
                uri: art("e/1/e.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("x-api-key", b"\xff"),
                    ("sec-fetch-site", b"cross-site"),
                    ("sec-fetch-mode", b"cors"),
                ]),
                body: upload("e"),
                expect_csrf_refused: true,
            },
            Case {
                name: "unreadable X-API-Key + cookie, no Fetch Metadata",
                method: "POST",
                uri: art("e2/1/e.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("x-api-key", b"\xff"),
                ]),
                body: upload("e2"),
                expect_csrf_refused: true,
            },
            Case {
                name: "Bearer header + cookie, no proof",
                method: "POST",
                uri: art("f/1/f.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("authorization", bearer.as_bytes()),
                ]),
                body: upload("f"),
                expect_csrf_refused: false,
            },
            Case {
                name: "text/plain POST, cookie only",
                method: "POST",
                uri: art("g/1/g.bin"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", b"text/plain;charset=UTF-8"),
                ]),
                body: Bytes::from_static(b"x"),
                expect_csrf_refused: true,
            },
            // Without Fetch Metadata a preflighted mutation is left to CORS.
            Case {
                name: "JSON POST, cookie only, no Fetch Metadata",
                method: "POST",
                uri: "/api/v1/repositories".into(),
                headers: headers(&[("cookie", &cookie), ("content-type", b"application/json")]),
                body: Bytes::from_static(b"{}"),
                expect_csrf_refused: false,
            },
            Case {
                name: "PUT raw, cookie only, no Fetch Metadata",
                method: "PUT",
                uri: art("h/1/h.bin"),
                headers: headers(&[("cookie", &cookie)]),
                body: Bytes::from_static(b"h"),
                expect_csrf_refused: false,
            },
            Case {
                name: "PATCH JSON, cookie only, no Fetch Metadata",
                method: "PATCH",
                uri: repo.clone(),
                headers: headers(&[("cookie", &cookie), ("content-type", b"application/json")]),
                body: Bytes::from_static(b"{}"),
                expect_csrf_refused: false,
            },
            Case {
                name: "DELETE, cookie only, no Fetch Metadata",
                method: "DELETE",
                uri: art("b/1/b.bin"),
                headers: headers(&[("cookie", &cookie)]),
                body: Bytes::new(),
                expect_csrf_refused: false,
            },
            // With a foreign Fetch Metadata stamp every mutation is refused.
            Case {
                name: "JSON POST, cookie, Sec-Fetch-Site same-site",
                method: "POST",
                uri: "/api/v1/repositories".into(),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", b"application/json"),
                    ("sec-fetch-site", b"same-site"),
                    ("sec-fetch-mode", b"cors"),
                ]),
                body: Bytes::from_static(b"{}"),
                expect_csrf_refused: true,
            },
            Case {
                name: "PUT, cookie, Sec-Fetch-Site cross-site",
                method: "PUT",
                uri: art("i/1/i.bin"),
                headers: headers(&[("cookie", &cookie), ("sec-fetch-site", b"cross-site")]),
                body: Bytes::from_static(b"i"),
                expect_csrf_refused: true,
            },
            Case {
                name: "DELETE, cookie, Sec-Fetch-Site same-site",
                method: "DELETE",
                uri: art("b/1/b.bin"),
                headers: headers(&[("cookie", &cookie), ("sec-fetch-site", b"same-site")]),
                body: Bytes::new(),
                expect_csrf_refused: true,
            },
            Case {
                name: "DELETE, cookie, Sec-Fetch-Site same-origin",
                method: "DELETE",
                uri: art("b/1/b.bin"),
                headers: headers(&[("cookie", &cookie), ("sec-fetch-site", b"same-origin")]),
                body: Bytes::new(),
                expect_csrf_refused: false,
            },
            Case {
                name: "GET, cookie, Sec-Fetch-Site cross-site",
                method: "GET",
                uri: repo.clone(),
                headers: headers(&[("cookie", &cookie), ("sec-fetch-site", b"cross-site")]),
                body: Bytes::new(),
                expect_csrf_refused: false,
            },
            Case {
                name: "HEAD, cookie only",
                method: "HEAD",
                uri: repo.clone(),
                headers: headers(&[("cookie", &cookie)]),
                body: Bytes::new(),
                expect_csrf_refused: false,
            },
            // The cookie-writing `/auth/*` routes mount no auth middleware;
            // `csrf_middleware` on the `/api/v1` nest covers them.
            Case {
                name: "logout, bodyless, cookie only",
                method: "POST",
                uri: "/api/v1/auth/logout".into(),
                headers: headers(&[("cookie", &cookie), ("accept", b"*/*")]),
                body: Bytes::new(),
                expect_csrf_refused: true,
            },
            Case {
                name: "refresh, access + refresh cookie, bodyless",
                method: "POST",
                uri: "/api/v1/auth/refresh".into(),
                headers: headers(&[("cookie", &both_cookies)]),
                body: Bytes::new(),
                expect_csrf_refused: true,
            },
            // No session cookie, so the contract does not apply; the refresh
            // cookie alone is not a credential `extract_token` reads.
            Case {
                name: "refresh, refresh cookie only, bodyless",
                method: "POST",
                uri: "/api/v1/auth/refresh".into(),
                headers: headers(&[("cookie", b"ak_refresh_token=bogus")]),
                body: Bytes::new(),
                expect_csrf_refused: false,
            },
            // The SAML ACS form POST is exempt: the handler reads neither the
            // cookie nor any header, and an IdP on a sibling subdomain is
            // same-site, so a signed-in user's cookie rides along.
            Case {
                name: "SAML ACS form POST, cookie, cross-site navigate",
                method: "POST",
                uri: acs(),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", b"application/x-www-form-urlencoded"),
                    ("sec-fetch-site", b"cross-site"),
                    ("sec-fetch-mode", b"navigate"),
                    ("accept", b"text/html"),
                ]),
                body: Bytes::from_static(b"SAMLResponse=x&RelayState=y"),
                expect_csrf_refused: false,
            },
            Case {
                name: "SAML ACS form POST, cookie, same-site navigate",
                method: "POST",
                uri: acs(),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", b"application/x-www-form-urlencoded"),
                    ("sec-fetch-site", b"same-site"),
                    ("sec-fetch-mode", b"navigate"),
                ]),
                body: Bytes::from_static(b"SAMLResponse=x&RelayState=y"),
                expect_csrf_refused: false,
            },
            Case {
                name: "SAML ACS form POST, no cookie (fresh jar)",
                method: "POST",
                uri: acs(),
                headers: headers(&[("content-type", b"application/x-www-form-urlencoded")]),
                body: Bytes::from_static(b"SAMLResponse=x&RelayState=y"),
                expect_csrf_refused: false,
            },
            // Native format routes, guarded in `repo_visibility_middleware`.
            Case {
                name: "pypi multipart upload, cookie only",
                method: "POST",
                uri: format!("/pypi/{pypi_key}/"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("accept", b"*/*"),
                ]),
                body: form(
                    "XB",
                    &[
                        (":action", None, "file_upload"),
                        ("name", None, "csrfdemo"),
                        ("version", None, "1.0"),
                        (
                            "content",
                            Some("csrfdemo-1.0.tar.gz"),
                            "not really a tarball",
                        ),
                    ],
                ),
                expect_csrf_refused: true,
            },
            Case {
                name: "pypi multipart upload, cookie, same-site",
                method: "POST",
                uri: format!("/pypi/{pypi_key}/"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("sec-fetch-site", b"same-site"),
                ]),
                body: form("XB", &[(":action", None, "file_upload")]),
                expect_csrf_refused: true,
            },
            Case {
                name: "pypi multipart upload, Bearer",
                method: "POST",
                uri: format!("/pypi/{pypi_key}/"),
                headers: headers(&[
                    ("cookie", &cookie),
                    ("content-type", &mp),
                    ("authorization", bearer.as_bytes()),
                ]),
                body: form("XB", &[(":action", None, "file_upload")]),
                expect_csrf_refused: false,
            },
            Case {
                name: "mcp publish text/plain, cookie only",
                method: "POST",
                uri: format!("/mcp/{mcp_key}/v0/publish"),
                headers: headers(&[("cookie", &cookie), ("content-type", b"text/plain")]),
                body: Bytes::from_static(b"{\"name\":\"io.example/csrf\",\"version\":\"1.0.0\"}"),
                expect_csrf_refused: true,
            },
        ];
        run_cases(&state, cases).await;

        drop_repo(&pool, pypi_id).await;
        drop_repo(&pool, mcp_id).await;
        tdh::cleanup(&pool, gen_id, user).await;
    }

    /// A cookie-only bodyless logout is the forged sign-out an attacker page
    /// can send with `fetch(..., {method: "POST", mode: "no-cors",
    /// credentials: "include"})`. It is refused and the session survives; the
    /// web UI's logout, which sends `X-Requested-With`, is not refused.
    #[tokio::test]
    async fn cookie_only_bodyless_logout_is_refused() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user, _) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let bearer = tdh::bearer_for(&state, user).await;
        let cookie = format!("ak_access_token={}", bearer.trim_start_matches("Bearer "));

        let send = |method: &str, uri: &str, proof: bool| {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("cookie", &cookie)
                .header("accept", "*/*");
            if proof {
                b = b.header("x-requested-with", "XMLHttpRequest");
            }
            let app = crate::api::routes::create_router(state.clone());
            tdh::send(app, b.body(Body::empty()).unwrap())
        };

        let (status, body) = send("POST", "/api/v1/auth/logout", false).await;
        assert!(
            is_csrf_refusal(status, &body),
            "cookie-only logout must be refused, got {status}: {}",
            String::from_utf8_lossy(&body)
        );
        let (status, _) = send("GET", "/api/v1/auth/me", false).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the refused logout left the session alone"
        );

        let (status, body) = send("POST", "/api/v1/auth/logout", true).await;
        assert!(
            !is_csrf_refusal(status, &body) && status.is_success(),
            "logout with X-Requested-With must succeed, got {status}: {}",
            String::from_utf8_lossy(&body)
        );

        tdh::cleanup(&pool, repo_id, user).await;
    }

    /// `ENVIRONMENT=development` makes the CORS layer (`main.rs`) allow
    /// credentials for any private-network or loopback origin, so a page on
    /// another port of the same host can get a credentialed preflight
    /// through. The browser stamps such a request `Sec-Fetch-Site: same-site`,
    /// and the contract refuses it whatever the method or `Content-Type`.
    #[tokio::test]
    async fn dev_mode_same_site_json_post_and_delete_are_refused() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let previous = std::env::var("ENVIRONMENT").ok();
        std::env::set_var("ENVIRONMENT", "development");
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user, _) = tdh::create_user(&pool).await;
        tdh::grant_repo_role(&pool, repo_id, user, "developer").await;
        let state = tdh::build_state_with(pool.clone(), dir.to_str().unwrap(), |c| {
            c.environment = "development".into();
        });
        assert_eq!(state.config.environment, "development");
        let bearer = tdh::bearer_for(&state, user).await;
        let cookie =
            format!("ak_access_token={}", bearer.trim_start_matches("Bearer ")).into_bytes();
        let same_site = |extra: &[(&'static str, &[u8])]| {
            let mut v = headers(&[
                ("cookie", &cookie),
                ("origin", b"http://localhost:5173"),
                ("sec-fetch-site", b"same-site"),
                ("sec-fetch-mode", b"cors"),
            ]);
            v.extend(headers(extra));
            v
        };
        let cases = vec![
            Case {
                name: "dev: token mint, JSON POST, same-site",
                method: "POST",
                uri: "/api/v1/auth/tokens".into(),
                headers: same_site(&[("content-type", b"application/json")]),
                body: Bytes::from_static(b"{\"name\":\"csrf\",\"scopes\":[\"read:artifacts\"]}"),
                expect_csrf_refused: true,
            },
            Case {
                name: "dev: create repository, JSON POST, same-site",
                method: "POST",
                uri: "/api/v1/repositories".into(),
                headers: same_site(&[("content-type", b"application/json")]),
                body: Bytes::from_static(b"{}"),
                expect_csrf_refused: true,
            },
            Case {
                name: "dev: DELETE, same-site",
                method: "DELETE",
                uri: format!("/api/v1/repositories/{key}/artifacts/x/1/x.bin"),
                headers: same_site(&[]),
                body: Bytes::new(),
                expect_csrf_refused: true,
            },
            Case {
                name: "dev: DELETE, same-site, with X-Requested-With",
                method: "DELETE",
                uri: format!("/api/v1/repositories/{key}/artifacts/x/1/x.bin"),
                headers: same_site(&[("x-requested-with", b"XMLHttpRequest")]),
                body: Bytes::new(),
                expect_csrf_refused: false,
            },
        ];
        run_cases(&state, cases).await;

        match previous {
            Some(v) => std::env::set_var("ENVIRONMENT", v),
            None => std::env::remove_var("ENVIRONMENT"),
        }
        tdh::cleanup(&pool, repo_id, user).await;
    }
}
