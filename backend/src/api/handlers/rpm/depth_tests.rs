use super::*;
use crate::api::handlers::{repositories, test_db_helpers as tdh};
use axum::http::Request;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::io::Read;

const RPM: &str = "pkg-1.2.3-1.noarch.rpm";

fn app(f: &tdh::Fixture) -> Router {
    tdh::router_with_auth_ext(
        Router::new()
            .nest("/rpm", super::router())
            .nest("/api/v1/repositories", repositories::router())
            .nest("/api/v1/uploads", crate::api::handlers::upload::router()),
        f.state.clone(),
        tdh::admin_auth(f.user_id, &f.username),
    )
}

async fn request(
    f: &tdh::Fixture,
    method: &str,
    path: &str,
    content_type: &str,
    body: impl Into<Body>,
) -> (StatusCode, Bytes) {
    tdh::send(
        app(f),
        Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, content_type)
            .body(body.into())
            .unwrap(),
    )
    .await
}

/// Mint a GPG signing key and attach it to the fixture repo for metadata
/// signing. Local to this module so it does not depend on `rpm::tests`,
/// which is compiled in a different test shard.
async fn attach_signing_key(f: &tdh::Fixture) {
    let svc = SigningService::new(f.pool.clone(), &f.state.config.jwt_secret);
    let key = svc
        .create_key(crate::services::signing_service::CreateKeyRequest {
            repository_id: Some(f.repo_id),
            name: format!("rpm-sign-{}", f.repo_key),
            key_type: "gpg".to_string(),
            algorithm: "rsa2048".to_string(),
            uid_name: Some("AK RPM".to_string()),
            uid_email: Some("rpm@example.com".to_string()),
            created_by: None,
        })
        .await
        .expect("create signing key");
    svc.update_signing_config(f.repo_id, Some(key.id), true, false, false)
        .await
        .expect("attach signing key");
}

async fn get(f: &tdh::Fixture, path: &str) -> (StatusCode, Bytes) {
    request(f, "GET", path, "application/octet-stream", Body::empty()).await
}

fn text(bytes: &[u8]) -> String {
    let mut xml = String::new();
    GzDecoder::new(bytes).read_to_string(&mut xml).unwrap();
    xml
}

async fn depth(f: &tdh::Fixture, value: u32, expected: StatusCode) -> serde_json::Value {
    let (status, bytes) = request(
        f,
        "PATCH",
        &format!("/api/v1/repositories/{}", f.repo_key),
        "application/json",
        format!(r#"{{"repodata_depth":{value}}}"#),
    )
    .await;
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    serde_json::from_slice(&bytes).unwrap()
}

async fn upload(f: &tdh::Fixture, path: &str, content: &'static str) {
    let (status, body) = request(
        f,
        "PUT",
        &format!("/rpm/{}/{}", f.repo_key, rpm_layout::location_href(path)),
        "application/x-rpm",
        content,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
}

/// A package served by its full path is compared with its row, as on the
/// `packages/` route.
#[tokio::test]
async fn full_path_download_refuses_a_changed_package() {
    const CHANGED: &[u8] = b"the replaced package";
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    upload(&f, &format!("intact/{RPM}"), "an intact package").await;
    let changed = format!("changed/{RPM}");
    // At a depth above 0 a row is only accepted under its content-addressed key.
    let recorded = hex::encode(Sha256::digest(b"the recorded package"));
    tdh::seed_artifact_with_checksum(
        &f.state,
        &f.pool,
        &f.repo_info("local", None),
        &format!("{}/{}/{recorded}", &recorded[..2], &recorded[2..4]),
        &changed,
        "pkg",
        "1.2.3",
        "application/x-rpm",
        Bytes::from_static(CHANGED),
        f.user_id,
        &recorded,
    )
    .await;
    let base = format!("/rpm/{}", f.repo_key);
    let intact = get(&f, &format!("{base}/intact/{RPM}")).await;
    let refused = get(&f, &format!("{base}/{changed}")).await;
    f.teardown().await;

    assert_eq!(intact.0, StatusCode::OK, "control: an intact package");
    assert_eq!(&intact.1[..], b"an intact package");
    tdh::assert_integrity_refusal(refused.0, &refused.1, CHANGED);
}

#[tokio::test]
async fn roots_isolate_identical_nevra_bytes_and_all_metadata_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let configured = depth(&f, 1, StatusCode::OK).await;
    assert_eq!(configured["repodata_depth"], 1);
    assert_eq!(configured["repodata_depth_editable"], true);
    let mut events = f.state.event_bus.subscribe();
    let base = format!("/rpm/{}", f.repo_key);
    for endpoint in [
        "repomd.xml",
        "primary.xml.gz",
        "filelists.xml.gz",
        "other.xml.gz",
        "updateinfo.xml.gz",
    ] {
        assert_eq!(
            get(&f, &format!("{base}/repodata/{endpoint}")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get(&f, &format!("{base}/empty/repodata/{endpoint}"))
                .await
                .0,
            StatusCode::OK
        );
    }
    for (path, content) in [
        (format!("a/{RPM}"), "root-a"),
        (format!("b/{RPM}"), "root-b"),
        ("a/nested/extra-1-1.noarch.rpm".to_string(), "descendant"),
        (format!("a-other/{RPM}"), "boundary"),
        (format!("packages/{RPM}"), "reserved-route"),
        (format!("upload/{RPM}"), "upload-route"),
        ("a &%_/special &%?#-1-1.noarch.rpm".to_string(), "escaped"),
    ] {
        upload(&f, &path, content).await;
        let (status, bytes) =
            get(&f, &format!("{base}/{}", rpm_layout::location_href(&path))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, content.as_bytes());
    }
    let published = std::iter::from_fn(|| events.try_recv().ok())
        .filter(|event| event.event_type == "artifact.uploaded")
        .count();
    assert_eq!(
        published, 7,
        "each native upload emits exactly one publish event"
    );
    let (status, a) = get(&f, &format!("{base}/a/repodata/primary.xml.gz")).await;
    assert_eq!(status, StatusCode::OK);
    let primary = text(&a);
    assert!(primary.contains("packages=\"2\""));
    assert!(primary.contains(&format!("href=\"{RPM}\"")));
    assert!(primary.contains("href=\"nested/extra-1-1.noarch.rpm\""));
    assert!(primary.contains(&sha256_hex(b"root-a")));
    assert!(!primary.contains(&sha256_hex(b"root-b")));
    assert!(!primary.contains(&sha256_hex(b"boundary")));
    let (_, b) = get(&f, &format!("{base}/b/repodata/primary.xml.gz")).await;
    assert!(text(&b).contains("packages=\"1\""));
    assert!(text(&b).contains(&sha256_hex(b"root-b")));
    for path in [
        RPM.to_string(),
        format!("missing/{RPM}"),
        "a/nested/repodata/repomd.xml".into(),
        "@1/repodata/repomd.xml".into(),
    ] {
        assert_eq!(
            get(&f, &format!("{base}/{path}")).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let (_, special) = get(&f, &format!("{base}/a%20%26%25_/repodata/primary.xml.gz")).await;
    assert!(text(&special).contains("special%20&amp;%25%3F%23-1-1.noarch.rpm"));
    let (_, before) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    let (_, again) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_eq!(before, again);
    let (_, sibling) = get(&f, &format!("{base}/b/repodata/repomd.xml")).await;
    let (status, body) = request(
        &f,
        "DELETE",
        &format!("/api/v1/repositories/{}/artifacts/a/{RPM}", f.repo_key),
        "application/json",
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (_, after) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_ne!(before, after);
    assert_eq!(
        get(&f, &format!("{base}/b/repodata/repomd.xml")).await.1,
        sibling
    );
    sqlx::query("UPDATE artifacts SET is_deleted = false WHERE repository_id=$1 AND path=$2")
        .bind(f.repo_id)
        .bind(format!("a/{RPM}"))
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(get(&f, &format!("{base}/a/{RPM}")).await.1, "root-a");
    let (_, restored) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_ne!(after, restored);
    sqlx::query("UPDATE artifact_metadata SET metadata = metadata || '{\"summary\":\"enriched after upload\"}'::jsonb \
        WHERE artifact_id=(SELECT id FROM artifacts WHERE repository_id=$1 AND path=$2)")
        .bind(f.repo_id).bind(format!("a/{RPM}")).execute(&f.pool).await.unwrap();
    let (_, enriched) = get(&f, &format!("{base}/a/repodata/primary.xml.gz")).await;
    assert!(text(&enriched).contains("enriched after upload"));
    assert_eq!(
        get(&f, &format!("{base}/b/repodata/repomd.xml")).await.1,
        sibling
    );
    let populated = depth(&f, 1, StatusCode::OK).await;
    assert_eq!(populated["repodata_depth_editable"], false);
    assert_eq!(depth(&f, 2, StatusCode::CONFLICT).await["code"], "CONFLICT");
    f.teardown().await;
}

#[tokio::test]
async fn depth_two_rejects_shallow_native_generic_multipart_and_chunked_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 2, StatusCode::OK).await;
    let base = format!("/api/v1/repositories/{}/artifacts", f.repo_key);
    let native = format!("/rpm/{}", f.repo_key);
    for path in [RPM.to_string(), format!("el9/{RPM}")] {
        for url in [format!("{native}/{path}"), format!("{base}/{path}")] {
            let (status, bytes) = request(&f, "PUT", &url, "application/x-rpm", "shallow").await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{url}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }
    let path = format!("el9/x86_64/deeper/{RPM}");
    let multipart = |path: &str| {
        format!(
        "--rpm-depth\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\n{path}\r\n--rpm-depth\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{RPM}\"\r\nContent-Type: application/x-rpm\r\n\r\nmultipart\r\n--rpm-depth--\r\n"
    )
    };
    for (path, expected) in [
        (RPM, StatusCode::BAD_REQUEST),
        (path.as_str(), StatusCode::CREATED),
    ] {
        let (status, bytes) = request(
            &f,
            "POST",
            &base,
            "multipart/form-data; boundary=rpm-depth",
            multipart(path),
        )
        .await;
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    }
    let (status, bytes) = request(&f, "POST", "/api/v1/uploads", "application/json",
        serde_json::json!({"repository_key":f.repo_key,"artifact_path":RPM,"total_size":4,"checksum_sha256":sha256_hex(b"test"),"content_type":"application/x-rpm"}).to_string()).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let (status, primary) = get(&f, &format!("{native}/el9/x86_64/repodata/primary.xml.gz")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text(&primary).contains(&format!("href=\"deeper/{RPM}\"")));
    for root in ["", "el9", "el9/x86_64/deeper"] {
        let url = if root.is_empty() {
            format!("{native}/repodata/repomd.xml")
        } else {
            format!("{native}/{root}/repodata/repomd.xml")
        };
        assert_eq!(get(&f, &url).await.0, StatusCode::NOT_FOUND);
    }
    let post = Request::builder()
        .method("POST")
        .uri(format!("{native}/upload"))
        .header("X-Package-Filename", format!("el9/aarch64/{RPM}"))
        .body(Body::from("post"))
        .unwrap();
    assert_eq!(tdh::send(app(&f), post).await.0, StatusCode::CREATED);
    assert_eq!(
        get(&f, &format!("{native}/el9/aarch64/{RPM}")).await.1,
        "post"
    );
    f.teardown().await;
}

#[test]
fn repository_openapi_describes_depth_contract_4216() {
    use utoipa::OpenApi;
    let document =
        serde_json::to_value(super::super::repositories::RepositoriesApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    for name in ["CreateRepositoryRequest", "UpdateRepositoryRequest"] {
        let schema = &schemas[name];
        let field = &schema["properties"]["repodata_depth"];
        assert_eq!(field["type"], "integer");
        assert_eq!(field["minimum"].as_f64(), Some(0.0));
        assert_eq!(field["maximum"].as_f64(), Some(1023.0));
        assert_ne!(field["nullable"], true);
        assert!(!schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|name| name == "repodata_depth"));
    }
    let required = schemas["RepositoryResponse"]["required"]
        .as_array()
        .unwrap();
    for field in ["repodata_depth", "repodata_depth_editable"] {
        assert!(required.iter().any(|name| name == field));
    }
    assert_eq!(
        document["paths"]["/api/v1/repositories/_/capabilities"]["get"]["responses"]["200"]
            ["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/RepositoryCapabilities"
    );
    assert_eq!(
        schemas["RepositoryCapabilities"]["properties"]["rpm_repodata_depth"]["$ref"],
        "#/components/schemas/RpmRepodataDepthCapability"
    );
    for field in ["supported", "min", "max", "default"] {
        assert!(schemas["RpmRepodataDepthCapability"]["properties"]
            .get(field)
            .is_some());
    }
    for (path, method) in [
        ("/api/v1/repositories", "post"),
        ("/api/v1/repositories/{key}", "patch"),
    ] {
        for status in ["400", "409", "422"] {
            assert!(document["paths"][path][method]["responses"]
                .get(status)
                .is_some());
        }
    }
}

#[tokio::test]
async fn positive_detection_and_configuration_responses_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    let (_, bytes) = get(&f, "/api/v1/repositories/_/capabilities").await;
    let capability: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        capability["rpm_repodata_depth"],
        serde_json::json!({"supported":true,"min":0,"max":1023,"default":0})
    );
    let url = format!("/api/v1/repositories/{}", f.repo_key);
    for value in ["null", "-1", "1.1", "1024", "\"1\""] {
        assert_eq!(
            request(
                &f,
                "PATCH",
                &url,
                "application/json",
                format!(r#"{{"repodata_depth":{value}}}"#)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    depth(&f, 1, StatusCode::OK).await;
    let (_, bytes) = get(&f, &format!("/api/v1/repositories?q={}", f.repo_key)).await;
    let listing: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(listing["items"][0]["repodata_depth"], 1);
    assert_eq!(listing["items"][0]["repodata_depth_editable"], true);
    let (_, bytes) = get(&f, &url).await;
    let detail: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(detail["repodata_depth"], 1);
    let (status, _) = request(
        &f,
        "PATCH",
        &url,
        "application/json",
        r#"{"name":"still-scoped"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rpm_layout::depth(&f.pool, f.repo_id).await.unwrap(), 1);
    let (_, bytes) = request(
        &f,
        "PATCH",
        &url,
        "application/json",
        r#"{"curation_enabled":true}"#,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["code"],
        "UNPROCESSABLE_ENTITY"
    );
    f.teardown().await;
}

#[tokio::test]
async fn each_root_signature_verifies_only_its_own_cached_manifest_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    attach_signing_key(&f).await;
    upload(&f, &format!("a/{RPM}"), "a").await;
    upload(&f, &format!("b/{RPM}"), "b").await;
    let base = format!("/rpm/{}", f.repo_key);
    let (_, a) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    let (_, b) = get(&f, &format!("{base}/b/repodata/repomd.xml")).await;
    let (status, signature) = get(&f, &format!("{base}/a/repodata/repomd.xml.asc")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, key) = get(&f, &format!("{base}/a/repodata/repomd.xml.key")).await;
    assert_eq!(status, StatusCode::OK);
    let signature = String::from_utf8(signature.to_vec()).unwrap();
    let key = String::from_utf8(key.to_vec()).unwrap();
    crate::services::signing_service::verify_detached(&key, &a, &signature).unwrap();
    assert!(crate::services::signing_service::verify_detached(&key, &b, &signature).is_err());
    for file in ["repomd.xml.asc", "repomd.xml.key"] {
        assert_eq!(
            get(&f, &format!("{base}/repodata/{file}")).await.0,
            StatusCode::NOT_FOUND
        );
    }
    f.teardown().await;
}

#[tokio::test]
async fn chunk_completion_keeps_full_path_and_rechecks_layout_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    for (path, change_depth, expected) in [
        (format!("a/{RPM}"), true, StatusCode::BAD_REQUEST),
        (format!("el9/x86_64/{RPM}"), false, StatusCode::OK),
    ] {
        let payload = "chunked";
        let (status, body) = request(
            &f,
            "POST",
            "/api/v1/uploads",
            "application/json",
            serde_json::json!({"repository_key":f.repo_key, "artifact_path":path,
                "total_size":payload.len(), "checksum_sha256":sha256_hex(payload.as_bytes())})
            .to_string(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let session = created["session_id"].as_str().unwrap();
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/uploads/{session}"))
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(
                "content-range",
                format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
            )
            .body(Body::from(payload))
            .unwrap();
        assert_eq!(tdh::send(app(&f), req).await.0, StatusCode::OK);
        if change_depth {
            depth(&f, 2, StatusCode::OK).await;
        }
        let (status, body) = request(
            &f,
            "PUT",
            &format!("/api/v1/uploads/{session}/complete"),
            "application/json",
            Body::empty(),
        )
        .await;
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
        let (status, bytes) = get(&f, &format!("/rpm/{}/{}", f.repo_key, path)).await;
        if expected == StatusCode::OK {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(bytes, payload);
        } else {
            assert_eq!(status, StatusCode::NOT_FOUND);
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM artifacts WHERE repository_id=$1")
                    .bind(f.repo_id)
                    .fetch_one(&f.pool)
                    .await
                    .unwrap();
            assert_eq!(count, 0);
        }
    }
    f.teardown().await;
}

#[tokio::test]
async fn held_configuration_lock_returns_conflict_without_partial_artifacts_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    let mut config = f.pool.begin().await.unwrap();
    rpm_layout::set_depth(&mut config, f.repo_id, 2)
        .await
        .unwrap();
    for url in [
        format!("/rpm/{}/a/b/{RPM}", f.repo_key),
        format!("/api/v1/repositories/{}/artifacts/a/b/{RPM}", f.repo_key),
    ] {
        let (status, body) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            request(&f, "PUT", &url, "application/x-rpm", "held-lock"),
        )
        .await
        .unwrap();
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    config.commit().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM artifacts WHERE repository_id=$1")
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    f.teardown().await;
}

#[tokio::test]
async fn create_contract_permissions_and_unsupported_settings_are_atomic_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    for (format, kind, expected) in [
        ("rpm", "hosted", StatusCode::CREATED),
        ("generic", "local", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let key = format!("depth-{}", uuid::Uuid::new_v4().simple());
        let (status, body) = request(&f, "POST",         "/api/v1/repositories", "application/json",
            serde_json::json!({"key":key,"name":key,"format":format,"repo_type":kind,"repodata_depth":2}).to_string()).await;
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
        let row: Option<uuid::Uuid> =
            sqlx::query_scalar("SELECT id FROM repositories WHERE key=$1")
                .bind(&key)
                .fetch_optional(&f.pool)
                .await
                .unwrap();
        if expected == StatusCode::CREATED {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["repodata_depth"], 2);
            assert_eq!(body["repodata_depth_editable"], true);
            assert_eq!(body["repo_type"], "local");
            sqlx::query("DELETE FROM repositories WHERE id=$1")
                .bind(row.unwrap())
                .execute(&f.pool)
                .await
                .unwrap();
        } else {
            assert!(
                row.is_none(),
                "unsupported create must not leave a repository"
            );
        }
    }
    let req = Request::builder()
        .method("PATCH")
        .uri(format!("/{}", f.repo_key))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"repodata_depth":1}"#))
        .unwrap();
    assert_eq!(
        tdh::send(f.router_with_auth(repositories::router()), req)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(rpm_layout::depth(&f.pool, f.repo_id).await.unwrap(), 0);
    depth(&f, 1, StatusCode::OK).await;
    let (status, body) = request(
        &f,
        "PATCH",
        &format!("/api/v1/repositories/{}", f.repo_key),
        "application/json",
        r#"{"curation_enabled":true,"name":"must-roll-back"}"#,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (name, curated): (String, bool) =
        sqlx::query_as("SELECT name,curation_enabled FROM repositories WHERE id=$1")
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_ne!(name, "must-roll-back");
    assert!(!curated);
    f.teardown().await;
}

#[tokio::test]
async fn production_router_loopback_http_contract_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    sqlx::query("UPDATE users SET is_admin=true,must_change_password=false WHERE id=$1")
        .bind(f.user_id)
        .execute(&f.pool)
        .await
        .unwrap();
    let auth = tdh::bearer_for(&f.state, f.user_id).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let router = crate::api::routes::create_router(f.state.clone());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stopped.await;
        })
        .await
        .unwrap();
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let capability = client
        .get(format!("{base}/api/v1/repositories/_/capabilities"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(capability.status(), StatusCode::OK);
    assert_eq!(
        capability.json::<serde_json::Value>().await.unwrap()["rpm_repodata_depth"]["supported"],
        true
    );
    let saved = client
        .patch(format!("{base}/api/v1/repositories/{}", f.repo_key))
        .header("Authorization", &auth)
        .json(&serde_json::json!({"repodata_depth":1}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        saved.status(),
        StatusCode::OK,
        "{}",
        saved.text().await.unwrap()
    );
    let path = format!("{base}/rpm/{}/build-a/{RPM}", f.repo_key);
    let uploaded = client
        .put(&path)
        .header("Authorization", &auth)
        .body("over TCP")
        .send()
        .await
        .unwrap();
    assert_eq!(
        uploaded.status(),
        StatusCode::CREATED,
        "{}",
        uploaded.text().await.unwrap()
    );
    let downloaded = client
        .get(&path)
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(downloaded.status(), StatusCode::OK);
    assert_eq!(downloaded.text().await.unwrap(), "over TCP");
    let metadata = client
        .get(format!(
            "{base}/rpm/{}/build-a/repodata/repomd.xml",
            f.repo_key
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::OK);
    assert!(metadata
        .text()
        .await
        .unwrap()
        .contains("repodata/primary.xml.gz"));
    // The repository is private: without credentials neither the per-root
    // metadata nor the package is served, and nothing can be written.
    for url in [
        path.clone(),
        format!("{base}/rpm/{}/build-a/repodata/repomd.xml", f.repo_key),
        format!("{base}/rpm/{}/build-a/repodata/primary.xml.gz", f.repo_key),
        format!("{base}/rpm/{}/build-a/repodata/repomd.xml.asc", f.repo_key),
        format!("{base}/rpm/{}/other/repodata/repomd.xml", f.repo_key),
    ] {
        let anonymous = client.get(&url).send().await.unwrap();
        assert!(
            matches!(anonymous.status().as_u16(), 401 | 403 | 404),
            "anonymous GET {url} -> {}",
            anonymous.status()
        );
        let body = anonymous.text().await.unwrap();
        assert!(
            !body.contains("over TCP") && !body.contains("<repomd"),
            "{url}: {body}"
        );
    }
    let anonymous_put = client
        .put(format!("{base}/rpm/{}/build-b/{RPM}", f.repo_key))
        .body("anonymous")
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous_put.status(), StatusCode::UNAUTHORIZED);

    // Optional task-local browser smoke: no production main, scheduler, or gRPC.
    if let Ok(info_path) = std::env::var("AK_RPM_DEPTH_LIVE_INFO") {
        use std::io::Write as _;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let info_path = std::path::PathBuf::from(info_path);
        let stop_path = info_path.with_extension("stop");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut info = options.open(&info_path).unwrap();
        info.write_all(
            &serde_json::to_vec_pretty(&serde_json::json!({
                "base_url":base, "authorization":auth, "repository_key":f.repo_key,
                "repository_id":f.repo_id, "user_id":f.user_id, "username":f.username,
            }))
            .unwrap(),
        )
        .unwrap();
        drop(info);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
        while tokio::time::Instant::now() < deadline && !stop_path.exists() {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        std::fs::remove_file(info_path).unwrap();
        if stop_path.exists() {
            std::fs::remove_file(stop_path).unwrap();
        }
    }
    stop.send(()).unwrap();
    server.await.unwrap();
    f.teardown().await;
}

#[test]
fn only_populated_or_root_renders_are_cacheable_4216() {
    let fp = |live_rpm_count| RepodataFingerprint {
        repo_ids: vec![uuid::Uuid::nil()],
        live_rpm_count,
        latest_update: None,
    };
    assert!(
        cache_root_render("", &fp(0)),
        "depth-zero root keeps caching"
    );
    assert!(cache_root_render("", &fp(3)));
    assert!(cache_root_render("build-a", &fp(1)));
    assert!(
        !cache_root_render("made-up", &fp(0)),
        "an empty positive-depth root must not take a cache slot"
    );
}

#[tokio::test]
async fn made_up_empty_roots_do_not_evict_populated_roots_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    upload(&f, &format!("a/{RPM}"), "root-a").await;
    let base = format!("/rpm/{}", f.repo_key);
    let (status, warm) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_eq!(status, StatusCode::OK);
    let renders = f.state.rpm_repodata_cache.renders();
    // More distinct roots than the cache has entries: each must still get
    // (empty) metadata, without displacing root `a`.
    for i in 0..(crate::services::rpm_repodata_cache::RPM_REPODATA_CACHE_MAX_ENTRIES + 8) {
        let (status, body) = get(&f, &format!("{base}/nope-{i}/repodata/primary.xml.gz")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text(&body).contains("packages=\"0\""));
    }
    assert_eq!(
        f.state.rpm_repodata_cache.renders(),
        renders,
        "empty roots are rendered per request, never cached"
    );
    let (status, again) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, warm);
    assert_eq!(
        f.state.rpm_repodata_cache.renders(),
        renders,
        "the populated root is still served from the cache"
    );
    f.teardown().await;
}

#[tokio::test]
async fn resending_the_current_depth_does_not_contend_with_uploads_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    // An in-flight artifact write holds the shared layout lock until commit.
    let mut upload = f.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('rpm-depth:' || $1::text, 0))",
    )
    .bind(f.repo_id)
    .execute(&mut *upload)
    .await
    .unwrap();
    let unchanged = depth(&f, 1, StatusCode::OK).await;
    assert_eq!(unchanged["repodata_depth"], 1);
    let (status, body) = request(
        &f,
        "PATCH",
        &format!("/api/v1/repositories/{}", f.repo_key),
        "application/json",
        r#"{"description":"edited while uploading","repodata_depth":1}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    // A real change still needs the exclusive lock and is refused, not queued.
    assert_eq!(depth(&f, 2, StatusCode::CONFLICT).await["code"], "CONFLICT");
    upload.rollback().await.unwrap();
    assert_eq!(depth(&f, 2, StatusCode::OK).await["repodata_depth"], 2);
    f.teardown().await;
}

#[tokio::test]
async fn special_filename_characters_are_listed_like_createrepo_c_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    let base = format!("/rpm/{}", f.repo_key);
    let packages = [
        ("gcc-c++-11.4.1-3.el9.x86_64.rpm", "plus"),
        ("pkg-1.0~rc1^20240101-1.noarch.rpm", "tilde-caret"),
    ];
    for (file, content) in packages {
        upload(&f, &format!("el9/{file}"), content).await;
    }
    let (status, primary) = get(&f, &format!("{base}/el9/repodata/primary.xml.gz")).await;
    assert_eq!(status, StatusCode::OK);
    let primary = text(&primary);
    for (file, content) in packages {
        // Verbatim, as createrepo_c writes it: dnf/librepo/reposync name the
        // local file after the href, so `+` must not become `%2B`.
        assert!(
            primary.contains(&format!("<location href=\"{file}\"/>")),
            "{file} not listed verbatim:\n{primary}"
        );
        let (status, body, headers) = tdh::send_with_headers(
            app(&f),
            Request::builder()
                .uri(format!("{base}/el9/{file}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "download via the href {file}");
        assert_eq!(body, content.as_bytes());
        assert_eq!(
            headers[axum::http::header::CONTENT_DISPOSITION],
            format!("attachment; filename=\"{file}\"").as_str(),
            "the disposition names the stored file, not its URL form"
        );
    }
    f.teardown().await;
}

#[tokio::test]
async fn transient_heal_failures_do_not_rotate_a_depth_root_4216() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    let path = format!("a/{RPM}");
    upload(&f, &path, "heal-me").await;
    // A package without a current repodata block whose stored object cannot
    // be read: every heal attempt is a transient failure (#3801).
    let (id, storage_key): (uuid::Uuid, String) =
        sqlx::query_as("SELECT id, storage_key FROM artifacts WHERE repository_id=$1 AND path=$2")
            .bind(f.repo_id)
            .bind(&path)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    sqlx::query(
        "UPDATE artifact_metadata SET metadata = metadata - 'repodata' WHERE artifact_id=$1",
    )
    .bind(id)
    .execute(&f.pool)
    .await
    .unwrap();
    let repo = resolve_rpm_repo(&f.pool, &f.repo_key).await.unwrap();
    f.state
        .storage_for_repo(&repo.storage_location())
        .unwrap()
        .delete(&storage_key)
        .await
        .unwrap();
    let base = format!("/rpm/{}", f.repo_key);
    let (status, first) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_eq!(status, StatusCode::OK);
    let renders = f.state.rpm_repodata_cache.renders();
    let failures = |pool: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT (metadata ->> 'repodata_heal_failures')::bigint FROM artifact_metadata \
             WHERE artifact_id=$1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(
        failures(f.pool.clone()).await,
        Some(1),
        "the heal failed once"
    );
    for _ in 0..3 {
        let (status, again) = get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(again, first);
    }
    assert_eq!(
        f.state.rpm_repodata_cache.renders(),
        renders,
        "within the incomplete-render TTL the failed render is served, not redone"
    );
    assert_eq!(failures(f.pool.clone()).await, Some(1));
    // A real metadata change still moves the root.
    sqlx::query("UPDATE artifact_metadata SET metadata = metadata || '{\"summary\":\"changed\"}'::jsonb WHERE artifact_id=$1")
        .bind(id)
        .execute(&f.pool)
        .await
        .unwrap();
    get(&f, &format!("{base}/a/repodata/repomd.xml")).await;
    assert_eq!(f.state.rpm_repodata_cache.renders(), renders + 1);
    f.teardown().await;
}

/// #4346: the caller now reaches the depth path. A hosted depth root is not
/// caller-dependent: an anonymous caller, a grant-holding non-admin and an
/// admin get the same bytes for every generated document, from one render,
/// with no caller-dependent cache headers.
#[tokio::test]
async fn depth_root_repodata_is_caller_independent_4346() {
    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    upload(&f, &format!("a/{RPM}"), "a").await;
    let base = format!("/rpm/{}", f.repo_key);
    let routers = || {
        [
            tdh::router_anon(Router::new().nest("/rpm", super::router()), f.state.clone()),
            tdh::router_with_auth(
                Router::new().nest("/rpm", super::router()),
                f.state.clone(),
                tdh::make_auth(f.user_id, &f.username),
            ),
            app(&f),
        ]
    };
    let renders = f.state.rpm_repodata_cache.renders();
    for file in [
        "repomd.xml",
        "primary.xml.gz",
        "filelists.xml.gz",
        "other.xml.gz",
    ] {
        let mut bodies = Vec::new();
        for router in routers() {
            let (status, body, headers) = tdh::send_with_headers(
                router,
                Request::builder()
                    .uri(format!("{base}/a/repodata/{file}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{file}");
            assert!(headers.get(axum::http::header::VARY).is_none(), "{file}");
            bodies.push(body);
        }
        assert!(
            bodies.windows(2).all(|w| w[0] == w[1]),
            "{file}: every caller gets the same hosted document"
        );
    }
    assert_eq!(
        f.state.rpm_repodata_cache.renders(),
        renders + 1,
        "one render serves every caller of a hosted root"
    );
    assert!(text(
        &get(&f, &format!("{base}/a/repodata/primary.xml.gz"))
            .await
            .1
    )
    .contains("<name>pkg</name>"));
    f.teardown().await;
}

/// #1329 through the RPM handlers: after a rotation repomd.xml.asc carries a
/// signature from each key and repomd.xml.key serves both keys.
#[tokio::test]
async fn rotation_dual_signs_repomd_and_serves_both_keys_1329() {
    use pgp::composed::{Deserializable, SignedPublicKey, StandaloneSignature};

    let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
        return;
    };
    depth(&f, 1, StatusCode::OK).await;
    attach_signing_key(&f).await;
    upload(&f, &format!("a/{RPM}"), "rotate").await;
    let svc = SigningService::new(f.pool.clone(), &f.state.config.jwt_secret);
    let old = svc
        .get_active_key_for_repo(f.repo_id)
        .await
        .unwrap()
        .expect("attached key");
    let base = format!("/rpm/{}/a/repodata", f.repo_key);
    let fetch = |file: &'static str| {
        let path = format!("{base}/{file}");
        let f = &f;
        async move {
            let (status, body) = get(f, &path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            String::from_utf8(body.to_vec()).unwrap()
        }
    };
    let sigs = |text: &str| {
        StandaloneSignature::from_string_many(text)
            .unwrap()
            .0
            .count()
    };
    let keys = |text: &str| SignedPublicKey::from_string_many(text).unwrap().0.count();

    assert_eq!(sigs(&fetch("repomd.xml.asc").await), 1);
    assert_eq!(keys(&fetch("repomd.xml.key").await), 1);

    let new = svc.rotate_key(old.id, None).await.expect("rotate");
    let repomd = fetch("repomd.xml").await;
    let asc = fetch("repomd.xml.asc").await;
    assert_eq!(sigs(&asc), 2);
    assert_eq!(keys(&fetch("repomd.xml.key").await), 2);
    let signatures: Vec<StandaloneSignature> = StandaloneSignature::from_string_many(&asc)
        .unwrap()
        .0
        .collect::<Result<_, _>>()
        .unwrap();
    for pem in [&old.public_key_pem, &new.public_key_pem] {
        let public = SignedPublicKey::from_string(pem).unwrap().0;
        assert!(
            signatures
                .iter()
                .any(|sig| sig.verify(&public, repomd.as_bytes()).is_ok()),
            "each key alone verifies the dual-signed repomd.xml"
        );
    }
    f.teardown().await;
}
