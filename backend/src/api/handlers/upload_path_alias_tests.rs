//! The duplicate check compares the path as sent, while filesystem and S3
//! storage drop empty segments (filesystem `.` segments too). An upload to a
//! second spelling of a published path has to be refused, or it is a new row
//! that overwrites the published object.

use crate::api::handlers::test_db_helpers as tdh;
use crate::api::handlers::{
    alpine, chef, hex, maven, protobuf, pub_registry, puppet, rpm, sbt, swift,
};
use crate::api::SharedState;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use bytes::Bytes;

/// A repository format, its router and a path to upload to.
type RouteCase = (&'static str, fn() -> Router<SharedState>, &'static str);

const RELEASED: &[u8] = b"released-bytes-AAAAAAAAAAAAAAAAA";
const OTHER: &[u8] = b"replaced-bytes-BBBBBBBBBBBBBBBBB";

fn multipart(fields: &[(&str, &[u8])]) -> Bytes {
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(b"--XX\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(b"\"\r\n\r\n");
        body.extend_from_slice(value);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--XX--\r\n");
    Bytes::from(body)
}

fn post_multipart(uri: String, fields: &[(&str, &[u8])]) -> Request<Body> {
    tdh::post(uri, "multipart/form-data; boundary=XX", multipart(fields))
}

fn tar_of(name: &str, content: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, name, content.as_bytes())
        .unwrap();
    tar.into_inner().unwrap()
}

fn pub_archive(name: &str, note: &str) -> Vec<u8> {
    use std::io::Write;
    let yaml = format!("name: {name}\nversion: 1.0.0\ndescription: {note}\n");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_of("pubspec.yaml", &yaml)).unwrap();
    gz.finish().unwrap()
}

async fn row_count(fx: &tdh::Fixture) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count rows")
}

/// Publish `released`, send every request in `aliases`, and check that each is
/// a 400 that leaves no row, and that `get_path` still serves `want`.
async fn check_aliases_refused(
    fx: &tdh::Fixture,
    router: fn() -> Router<SharedState>,
    released: Request<Body>,
    aliases: Vec<(String, Request<Body>)>,
    get_path: &str,
    want: &[u8],
) {
    let send = |req| tdh::send(fx.router_with_auth(router()), req);
    let (published, body) = send(released).await;
    let text = String::from_utf8_lossy(&body);
    assert!(published.is_success(), "publish: {published} {text}");
    for (label, alias) in aliases {
        let (status, _) = send(alias).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
    }
    let (status, served) = send(tdh::get(format!("/{}/{get_path}", fx.repo_key))).await;
    assert_eq!(status, StatusCode::OK, "{get_path}");
    assert_eq!(served, want, "{get_path}");
    assert_eq!(row_count(fx).await, 1, "a refused upload leaves no row");
}

type PathCase = (
    &'static str,
    fn() -> Router<SharedState>,
    &'static str,
    &'static str,
    &'static [&'static str],
);

#[tokio::test]
async fn an_aliased_upload_path_is_refused_and_the_release_is_untouched() {
    let cases: [PathCase; 5] = [
        (
            "sbt",
            sbt::router,
            "org.acme/app/1.0/jars/app-1.0.jar",
            "org.acme/app/1.0/jars/app-1.0.jar",
            &[
                "org.acme/app/1.0/jars/app-1.0.jar/",
                "org.acme/app/1.0/jars/app-1.0.jar%2F",
            ],
        ),
        (
            "sbt",
            sbt::router,
            "org.acme/app/1.0/ivy-1.0.xml",
            "org.acme/app/1.0/ivy-1.0.xml",
            &[
                "org.acme/app/1.0//ivy-1.0.xml",
                "org.acme/app/1.0/./ivy-1.0.xml",
            ],
        ),
        (
            "maven",
            maven::router,
            "com/acme/app/1.0/app-1.0.jar",
            "com/acme/app/1.0/app-1.0.jar",
            &[
                "com//acme/app/1.0/app-1.0.jar",
                "/com/acme/app/1.0/app-1.0.jar",
                "com/./acme/app/1.0/app-1.0.jar",
            ],
        ),
        (
            "swift",
            swift::router,
            "acme/LibA/1.0.0",
            "acme/LibA/1.0.0.zip",
            &["acme/LibA/1.0.0%2F", "acme%2F/LibA/1.0.0"],
        ),
        (
            "alpine",
            alpine::router,
            "v3.21/main/x86_64/app-1.0-r0.apk",
            "v3.21/main/x86_64/app-1.0-r0.apk",
            &[
                "v3.21/main/x86_64%2F/app-1.0-r0.apk",
                "%2Fv3.21/main/x86_64/app-1.0-r0.apk",
                "v3.21/main/.%2Fx86_64/app-1.0-r0.apk",
            ],
        ),
    ];
    for (format, router, upload, download, aliases) in cases {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        let put = |path: &str, body: &'static [u8]| {
            tdh::put(format!("/{}/{path}", fx.repo_key), Bytes::from_static(body))
        };
        let aliases = aliases
            .iter()
            .map(|&a| (format!("{format} {a}"), put(a, OTHER)))
            .collect();
        check_aliases_refused(
            &fx,
            router,
            put(upload, RELEASED),
            aliases,
            download,
            RELEASED,
        )
        .await;
        let (same_path, _) = tdh::send(fx.router_with_auth(router()), put(upload, OTHER)).await;
        assert_eq!(same_path, StatusCode::CONFLICT, "{format} control");
        fx.teardown().await;
    }
}

/// The `POST /upload` routes of Alpine and RPM take the segments and the file
/// name from headers.
#[tokio::test]
async fn an_upload_header_cannot_alias_a_published_package() {
    type Case = (
        &'static str,
        fn() -> Router<SharedState>,
        &'static str,
        &'static [(&'static str, &'static str)],
    );
    let cases: [Case; 3] = [
        (
            "alpine",
            alpine::router,
            "v3.21/main/x86_64/app-1.0-r0.apk",
            &[
                ("X-Alpine-Branch", "v3.21"),
                ("X-Alpine-Arch", "x86_64/"),
                ("X-Package-Filename", "app-1.0-r0.apk"),
            ],
        ),
        (
            "rpm",
            rpm::router,
            "packages/app-1.0-1.x86_64.rpm",
            &[("X-Package-Filename", "./app-1.0-1.x86_64.rpm")],
        ),
        (
            "rpm",
            rpm::router,
            "packages/app-1.0-1.x86_64.rpm",
            &[("X-Package-Filename", "/app-1.0-1.x86_64.rpm")],
        ),
    ];
    for (format, router, path, headers) in cases {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        let mut alias = tdh::post(
            format!("/{}/upload", fx.repo_key),
            "application/octet-stream",
            Bytes::from_static(OTHER),
        );
        for (name, value) in headers {
            alias.headers_mut().insert(*name, value.parse().unwrap());
        }
        let released = tdh::put(
            format!("/{}/{path}", fx.repo_key),
            Bytes::from_static(RELEASED),
        );
        let aliases = vec![(format!("{format} {headers:?}"), alias)];
        check_aliases_refused(&fx, router, released, aliases, path, RELEASED).await;
        fx.teardown().await;
    }
}

#[tokio::test]
async fn a_pubspec_name_cannot_alias_a_published_package() {
    let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
        return;
    };
    let released = pub_archive("foo", "released");
    let upload = |archive: &[u8]| {
        post_multipart(
            format!("/{}/api/packages/versions/newUpload", fx.repo_key),
            &[("file", archive)],
        )
    };
    let aliases = ["/foo", "./foo"]
        .map(|name| (name.to_string(), upload(&pub_archive(name, "other"))))
        .into();
    check_aliases_refused(
        &fx,
        pub_registry::router,
        upload(&released),
        aliases,
        "packages/foo/versions/1.0.0.tar.gz",
        &released,
    )
    .await;
    fx.teardown().await;
}

/// A Buf module name is part of the bundle's storage key.
#[tokio::test]
async fn a_protobuf_module_name_cannot_alias_a_published_module() {
    use base64::Engine;

    let Some(fx) = tdh::Fixture::setup("local", "protobuf").await else {
        return;
    };
    let push = |owner: &str, module: &str| {
        let content = base64::engine::general_purpose::STANDARD.encode("syntax = \"proto3\";\n");
        let body = serde_json::json!({
            "contents": [{
                "moduleRef": { "owner": owner, "module": module },
                "files": [{ "path": "v1/api.proto", "content": content }],
            }],
        });
        tdh::send(
            fx.router_with_auth(protobuf::router()),
            tdh::post(
                format!(
                    "/{}/buf.registry.module.v1beta1.UploadService/Upload",
                    fx.repo_key
                ),
                "application/json",
                Bytes::from(body.to_string()),
            ),
        )
    };
    let (published, _) = push("acme", "x").await;
    assert!(published.is_success(), "{published}");
    let rows = row_count(&fx).await;
    for (owner, module) in [("/acme", "x"), ("acme/", "x"), ("acme", "./x")] {
        let (status, _) = push(owner, module).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{owner} {module}");
    }
    assert_eq!(row_count(&fx).await, rows, "a refused push leaves no row");
    fx.teardown().await;
}

/// Chef, Puppet and Hex take name and version from the uploaded metadata and
/// build the storage key from them.
#[tokio::test]
async fn uploaded_metadata_cannot_put_a_dot_segment_into_the_storage_key() {
    type Upload = fn(&str, &str, &str) -> Request<Body>;
    let chef_upload: Upload = |key, name, version| {
        let meta = serde_json::json!({ "cookbook_name": name, "cookbook_version": version });
        post_multipart(
            format!("/{key}/api/v1/cookbooks"),
            &[
                ("cookbook", meta.to_string().as_bytes()),
                ("tarball", RELEASED),
            ],
        )
    };
    let puppet_upload: Upload = |key, name, version| {
        let meta = serde_json::json!({ "owner": "acme", "name": name, "version": version });
        post_multipart(
            format!("/{key}/v3/releases"),
            &[("module", meta.to_string().as_bytes()), ("file", RELEASED)],
        )
    };
    // Without the check this tarball is refused later, with a 422, for its
    // missing CHECKSUM.
    let hex_upload: Upload = |key, name, version| {
        let config = format!(
            "{{<<\"name\">>,<<\"{name}\">>}}.\n{{<<\"version\">>,<<\"{version}\">>}}.\n"
        );
        tdh::post(
            format!("/{key}/publish"),
            "application/octet-stream",
            Bytes::from(tar_of("metadata.config", &config)),
        )
    };
    type Case = (
        &'static str,
        fn() -> Router<SharedState>,
        Upload,
        (&'static str, &'static str),
        StatusCode,
    );
    let cases: [Case; 3] = [
        (
            "chef",
            chef::router,
            chef_upload,
            ("..", "1.0.0"),
            StatusCode::CREATED,
        ),
        (
            "puppet",
            puppet::router,
            puppet_upload,
            ("app", "1.0.0/../../x"),
            StatusCode::CREATED,
        ),
        (
            "hex",
            hex::router,
            hex_upload,
            ("app", "1.0.0/../../x"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ];
    for (format, router, upload, (name, version), ordinary) in cases {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        let send = |req| tdh::send(fx.router_with_auth(router()), req);
        let (status, _) = send(upload(&fx.repo_key, name, version)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{format}");
        assert_eq!(row_count(&fx).await, 0, "{format}");
        let (status, _) = send(upload(&fx.repo_key, "app", "1.0.0")).await;
        assert_eq!(status, ordinary, "{format} control");
        fx.teardown().await;
    }
}

/// A sidecar is compared with the artifact row at its own path as sent, so an
/// aliased `.sha1` found no row and skipped the #5665 checks.
#[tokio::test]
async fn an_aliased_maven_sidecar_cannot_replace_the_released_one() {
    use sha1::Digest;

    let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
        return;
    };
    let jar = "com/acme/app/1.0/app-1.0.jar";
    let sha1 = hex_of(&sha1::Sha1::digest(RELEASED));
    let put = |path: &str, body: Vec<u8>| {
        tdh::send(
            fx.router_with_auth(maven::router()),
            tdh::put(format!("/{}/{path}", fx.repo_key), Bytes::from(body)),
        )
    };
    let (jar_status, _) = put(jar, RELEASED.to_vec()).await;
    let (sidecar, _) = put(&format!("{jar}.sha1"), sha1.clone().into_bytes()).await;
    let alias = "com//acme/app/1.0/app-1.0.jar.sha1";
    let (refused, _) = put(alias, "0".repeat(40).into_bytes()).await;
    let (_, served) = tdh::send(
        fx.router_with_auth(maven::router()),
        tdh::get(format!("/{}/{jar}.sha1", fx.repo_key)),
    )
    .await;
    fx.teardown().await;
    assert_eq!(jar_status, StatusCode::CREATED);
    assert_eq!(sidecar, StatusCode::CREATED);
    assert_eq!(refused, StatusCode::BAD_REQUEST);
    assert_eq!(served, sha1.as_bytes());
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Control: names real clients send are still accepted. sbt trims a leading
/// slash, as before.
#[tokio::test]
async fn ordinary_names_are_still_accepted() {
    let cases: [RouteCase; 5] = [
        (
            "maven",
            maven::router,
            "com/acme/app/1.0%2Bb~1/app-1.0%2Bb~1.jar",
        ),
        (
            "maven",
            maven::router,
            "com/acme/app/1.0-SNAPSHOT/app-1.0-20260101.120000-1.jar",
        ),
        ("sbt", sbt::router, "/org.acme/app_2.13/1.0/jars/app.jar"),
        ("swift", swift::router, "acme/LibA/1.0.0-beta.1+b5"),
        (
            "alpine",
            alpine::router,
            "v3.21/main/x86_64/libstdc++-13.2-r0.apk",
        ),
    ];
    for (format, router, path) in cases {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        let (status, body) = tdh::send(
            fx.router_with_auth(router()),
            tdh::put(
                format!("/{}/{path}", fx.repo_key),
                Bytes::from_static(RELEASED),
            ),
        )
        .await;
        fx.teardown().await;
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::CREATED, "{format} {path}: {text}");
    }
}

/// Only uploads are checked: a row stored under an odd spelling earlier can
/// still be downloaded.
#[tokio::test]
async fn a_row_already_stored_under_an_odd_path_is_still_served() {
    let cases: [RouteCase; 2] = [
        ("sbt", sbt::router, "org.acme/app/1.0//ivy-1.0.xml"),
        ("maven", maven::router, "com//acme/app/1.0/app-1.0.jar"),
    ];
    for (format, router, path) in cases {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            &format!("{format}/{path}"),
            path,
            "app",
            "1.0",
            "application/octet-stream",
            Bytes::from_static(RELEASED),
            fx.user_id,
        )
        .await;
        let (status, served) = tdh::send(
            fx.router_with_auth(router()),
            tdh::get(format!("/{}/{path}", fx.repo_key)),
        )
        .await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::OK, "{format}");
        assert_eq!(served, RELEASED, "{format}");
    }
}
