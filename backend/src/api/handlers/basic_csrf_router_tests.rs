//! The `Basic` half of the CSRF contract (GHSA-755g-4f83-vxj7) driven through
//! `create_router`, with a real password credential and a real database.
//!
//! A browser that once answered the native prompt the format routes raise
//! (`WWW-Authenticate: Basic`) re-sends that credential on a cross-site form
//! `POST`. These tests send the request the browser sends, a twine-shaped
//! multipart upload to `POST /pypi/<repo>/` with `Authorization: Basic`, once
//! with the headers a browser adds and once without them, as a native client
//! sends it. The same is done for a Maven `PUT` and for the OCI distribution
//! API (`/v2`, which reads `Basic` itself, outside both CSRF layers). The unit
//! tests in `middleware::auth` pin the predicate; these pin the wiring in
//! `repo_visibility_middleware`, `csrf_middleware` and the `/v2` layer
//! (`basic_csrf_middleware`). A case expected to publish must also leave a
//! new row behind, and a refused one must not.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;

    const PASSWORD: &str = "basic-csrf-755g-password";
    const HOST: &str = "ak.test";

    /// A twine `file_upload` body for `<project>==<version>`.
    fn twine_upload(project: &str, version: &str) -> (String, Bytes) {
        let boundary = "ak-basic-csrf-755g";
        // An empty zip archive: the end-of-central-directory record alone.
        let mut content = b"PK\x05\x06".to_vec();
        content.extend_from_slice(&[0u8; 18]);
        let sha256 = format!("{:x}", Sha256::digest(&content));
        let filename = format!("{}-{version}-py3-none-any.whl", project.replace('-', "_"));
        let fields = [
            (":action", "file_upload"),
            ("protocol_version", "1"),
            ("metadata_version", "2.1"),
            ("name", project),
            ("version", version),
            ("sha256_digest", sha256.as_str()),
            ("filetype", "bdist_wheel"),
            ("pyversion", "py3"),
        ];
        let mut body = Vec::new();
        for (name, value) in fields {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"content\"; filename=\"{filename}\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&content);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        (
            format!("multipart/form-data; boundary={boundary}"),
            Bytes::from(body),
        )
    }

    /// What a case must produce.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Expect {
        /// The Basic CSRF refusal, and nothing stored.
        Refused,
        /// A 2xx, and a new row in the case's table: the upload is stored.
        Published,
        /// A 401 challenge (the browser's first, uncredentialed attempt).
        Challenged,
    }

    /// Where a case's upload lands, to count rows before and after it.
    #[derive(Debug, Clone, Copy)]
    enum Store {
        /// `artifacts` rows of this repository.
        Artifacts(Uuid),
        /// `oci_blobs` rows of this repository.
        OciBlobs(Uuid),
        /// Not an upload route.
        None,
    }

    struct Case {
        name: &'static str,
        method: &'static str,
        uri: String,
        basic: bool,
        headers: Vec<(&'static str, &'static str)>,
        content_type: String,
        body: Bytes,
        store: Store,
        expect: Expect,
    }

    /// Only the Basic refusal says this; the cookie refusal does not.
    fn is_basic_csrf_refusal(status: StatusCode, body: &[u8]) -> bool {
        status == StatusCode::FORBIDDEN
            && String::from_utf8_lossy(body).contains("HTTP Basic credentials")
    }

    async fn rows(pool: &PgPool, store: Store) -> i64 {
        let (sql, id) = match store {
            Store::Artifacts(id) => (
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                id,
            ),
            Store::OciBlobs(id) => (
                "SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1",
                id,
            ),
            Store::None => return 0,
        };
        sqlx::query_scalar(sql)
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("count rows")
    }

    async fn set_password(pool: &PgPool, user: Uuid) {
        let hash = bcrypt::hash(PASSWORD, 4).expect("hash password");
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(hash)
            .bind(user)
            .execute(pool)
            .await
            .expect("set password");
    }

    async fn drop_repo(pool: &PgPool, id: Uuid) {
        for sql in [
            "DELETE FROM role_assignments WHERE repository_id = $1",
            "DELETE FROM artifacts WHERE repository_id = $1",
            "DELETE FROM oci_blobs WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            let _ = sqlx::query(sql).bind(id).execute(pool).await;
        }
    }

    #[tokio::test]
    async fn basic_csrf_contract_through_create_router() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (pypi_id, pypi_key, dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let (maven_id, maven_key, _d2) = tdh::create_repo(&pool, "local", "maven").await;
        let (oci_id, oci_key, _d3) = tdh::create_repo(&pool, "local", "docker").await;
        let (user, username) = tdh::create_user(&pool).await;
        set_password(&pool, user).await;
        for repo in [pypi_id, maven_id, oci_id] {
            tdh::grant_repo_role(&pool, repo, user, "developer").await;
        }
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let basic = tdh::basic_auth(&username, PASSWORD);
        let upload_uri = format!("/pypi/{pypi_key}/");

        // The headers a browser adds to a form submission from another site.
        const CROSS_SITE_FORM: [(&str, &str); 4] = [
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("origin", "https://attacker.example"),
            ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ];
        let pypi = |name, headers: &[(&'static str, &'static str)], version, expect| {
            let (content_type, body) = twine_upload("basic-csrf-755g", version);
            Case {
                name,
                method: "POST",
                uri: upload_uri.clone(),
                basic: true,
                headers: headers.to_vec(),
                content_type,
                body,
                store: Store::Artifacts(pypi_id),
                expect,
            }
        };
        let maven = |name, headers: &[(&'static str, &'static str)], version: &str, expect| Case {
            name,
            method: "PUT",
            uri: format!("/maven/{maven_key}/com/example/evil/{version}/evil-{version}.jar"),
            basic: true,
            headers: headers.to_vec(),
            content_type: "application/java-archive".into(),
            body: Bytes::from(format!("jar {version}")),
            store: Store::Artifacts(maven_id),
            expect,
        };
        let oci = |name, headers: &[(&'static str, &'static str)], content: &str, expect| {
            let body = Bytes::from(content.to_owned());
            let digest = format!("sha256:{:x}", Sha256::digest(&body));
            Case {
                name,
                method: "POST",
                uri: format!("/v2/{oci_key}/img/blobs/uploads/?digest={digest}"),
                basic: true,
                headers: headers.to_vec(),
                content_type: "text/plain".into(),
                body,
                store: Store::OciBlobs(oci_id),
                expect,
            }
        };
        let cases = vec![
            // The advisory: a cross-site form POST the browser authenticated
            // with the Basic credential it cached from the native prompt.
            pypi(
                "cross-site form POST, cached Basic",
                &CROSS_SITE_FORM,
                "1.0.1",
                Expect::Refused,
            ),
            pypi(
                "same-site form POST, cached Basic",
                &[
                    ("sec-fetch-site", "same-site"),
                    ("sec-fetch-mode", "navigate"),
                    ("origin", "https://sibling.ak.test"),
                ],
                "1.0.2",
                Expect::Refused,
            ),
            // A plain-HTTP origin: the browser sends no Fetch Metadata, but
            // still sends `Origin` on a POST.
            pypi(
                "plain-HTTP cross-site form POST (Origin only)",
                &[("origin", "http://attacker.example")],
                "1.0.3",
                Expect::Refused,
            ),
            pypi(
                "Origin: null (sandboxed or no-referrer page)",
                &[("origin", "null")],
                "1.0.4",
                Expect::Refused,
            ),
            pypi(
                "Sec-Fetch-Site: none with a foreign Origin",
                &[
                    ("sec-fetch-site", "none"),
                    ("origin", "https://attacker.example"),
                ],
                "1.0.10",
                Expect::Refused,
            ),
            // Native clients send neither header and keep working.
            pypi(
                "twine upload (native client)",
                &[],
                "1.0.5",
                Expect::Published,
            ),
            pypi(
                "Node fetch upload (Sec-Fetch-Mode only)",
                &[("sec-fetch-mode", "cors")],
                "1.0.6",
                Expect::Published,
            ),
            // A browser on the instance's own origin is not refused.
            pypi(
                "same-origin browser POST",
                &[
                    ("sec-fetch-site", "same-origin"),
                    ("sec-fetch-mode", "cors"),
                    ("origin", "https://ak.test"),
                ],
                "1.0.7",
                Expect::Published,
            ),
            pypi(
                "plain-HTTP same-origin browser POST",
                &[("origin", "http://ak.test")],
                "1.0.8",
                Expect::Published,
            ),
            // The browser's first attempt carries no credential: it gets the
            // 401, not the refusal, and only its credentialed retry is refused.
            Case {
                basic: false,
                headers: CROSS_SITE_FORM.to_vec(),
                ..pypi(
                    "cross-site form POST, first attempt without credentials",
                    &[],
                    "1.0.9",
                    Expect::Challenged,
                )
            },
            // A preflighted method (the development-mode CORS layer lets a
            // private-network origin preflight with credentials).
            maven(
                "cross-site maven PUT, cached Basic",
                &[
                    ("sec-fetch-site", "cross-site"),
                    ("origin", "http://10.0.0.5:3000"),
                ],
                "1.0",
                Expect::Refused,
            ),
            maven("maven PUT (native client)", &[], "1.1", Expect::Published),
            // `/v2` reads Basic itself, outside both CSRF layers.
            oci(
                "/v2 cross-site blob upload, cached Basic",
                &CROSS_SITE_FORM,
                "blob from another site",
                Expect::Refused,
            ),
            oci(
                "/v2 blob upload (docker, native client)",
                &[],
                "blob from docker",
                Expect::Published,
            ),
            // The management API: `csrf_middleware` applies the same rule.
            Case {
                name: "/api/v1 cross-site POST, cached Basic",
                method: "POST",
                uri: "/api/v1/auth/tokens".into(),
                basic: true,
                headers: CROSS_SITE_FORM.to_vec(),
                content_type: "application/x-www-form-urlencoded".into(),
                body: Bytes::from_static(b"name=csrf"),
                store: Store::None,
                expect: Expect::Refused,
            },
        ];

        let mut report = String::new();
        let mut mismatches = Vec::new();
        for case in cases {
            let mut b = Request::builder()
                .method(case.method)
                .uri(&case.uri)
                .header("host", HOST)
                .header("content-type", &case.content_type);
            if case.basic {
                b = b.header("authorization", &basic);
            }
            for (k, v) in &case.headers {
                b = b.header(*k, *v);
            }
            let before = rows(&pool, case.store).await;
            let app = crate::api::routes::create_router(state.clone());
            let (status, rbody) = tdh::send(app, b.body(Body::from(case.body)).unwrap()).await;
            let stored = rows(&pool, case.store).await - before;
            let got = if is_basic_csrf_refusal(status, &rbody) && stored == 0 {
                Some(Expect::Refused)
            } else if status.is_success() && stored > 0 {
                Some(Expect::Published)
            } else if status == StatusCode::UNAUTHORIZED && stored == 0 {
                Some(Expect::Challenged)
            } else {
                None
            };
            let ok = got == Some(case.expect);
            report.push_str(&format!(
                "[{}] {:<55} status={} stored={} got={:?} expected={:?} body={}\n",
                if ok { "ok" } else { "MISMATCH" },
                case.name,
                status.as_u16(),
                stored,
                got,
                case.expect,
                String::from_utf8_lossy(&rbody)
                    .chars()
                    .take(120)
                    .collect::<String>(),
            ));
            if !ok {
                mismatches.push(case.name);
            }
        }
        println!("BASIC CSRF REPORT\n{report}");
        for repo in [pypi_id, maven_id, oci_id] {
            drop_repo(&pool, repo).await;
        }
        assert!(
            mismatches.is_empty(),
            "mismatches: {mismatches:?}\n{report}"
        );
    }
}
