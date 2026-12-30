//! GHSA-2f3m-rx6c-qp6f round 2: a release whose identity is a name and a
//! version is one release however the client spells it. A case variant of
//! the name (Chef, CocoaPods, Pub, JetBrains), a Composer version spelling
//! (`v1.0.0` for `1.0.0`) and Cargo build metadata (`1.0.0+x` for `1.0.0`)
//! are refused over a trashed release or beside a live one, and so is a
//! promotion of other bytes onto a trashed Composer or Swift release.
//! Identical bytes under the original name still bring a trashed release
//! back.

use crate::api::handlers::test_db_helpers as tdh;
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use sha2::Digest;
use sqlx::PgPool;
use std::io::Write;
use uuid::Uuid;

fn sha(b: &[u8]) -> String {
    format!("{:x}", sha2::Sha256::digest(b))
}

async fn trash_all(pool: &PgPool, repo: Uuid) {
    sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
        .bind(repo)
        .execute(pool)
        .await
        .expect("trash");
}

async fn counts(pool: &PgPool, repo: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE NOT is_deleted), count(*) FILTER (WHERE is_deleted) \
         FROM artifacts WHERE repository_id = $1",
    )
    .bind(repo)
    .fetch_one(pool)
    .await
    .expect("counts")
}

async fn tombstone_ids(pool: &PgPool, repo: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted")
        .bind(repo)
        .fetch_all(pool)
        .await
        .expect("tombstones")
}

async fn restore(state: &SharedState, pool: &PgPool, id: Uuid) -> Result<(), String> {
    crate::services::trash_service::TrashService::new(
        pool.clone(),
        state.storage_registry.clone(),
        30,
    )
    .restore(id)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

fn which(body: &[u8], a: &[u8], b: &[u8]) -> &'static str {
    if body == a {
        "A"
    } else if body == b {
        "B"
    } else {
        "other"
    }
}

// ---------------------------------------------------------------------------
// Case variants of the name: Chef, CocoaPods, Pub, JetBrains
// ---------------------------------------------------------------------------

struct Fmt {
    format: &'static str,
    router: fn() -> Router<SharedState>,
    lower: &'static str,
    upper: &'static str,
    bytes: fn(&str, &str) -> Vec<u8>,
    publish: fn(&str, &str, &[u8]) -> Request<Body>,
    download: fn(&str, &str) -> Request<Body>,
}

const V: &str = "1.0.0";

fn chef_bytes(_name: &str, marker: &str) -> Vec<u8> {
    format!("chef cookbook tarball {marker}").into_bytes()
}
fn chef_publish(key: &str, name: &str, tarball: &[u8]) -> Request<Body> {
    let boundary = "CHEFBND";
    let meta = format!("{{\"cookbook_name\":\"{name}\",\"cookbook_version\":\"{V}\"}}");
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"cookbook\"\r\n\r\n");
    body.extend_from_slice(meta.as_bytes());
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"tarball\"; filename=\"{name}-{V}.tar.gz\"\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(b"Content-Type: application/gzip\r\n\r\n");
    body.extend_from_slice(tarball);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    tdh::post(
        format!("/{key}/api/v1/cookbooks"),
        "multipart/form-data; boundary=CHEFBND",
        bytes::Bytes::from(body),
    )
}
fn chef_download(key: &str, name: &str) -> Request<Body> {
    tdh::get(format!(
        "/{key}/api/v1/cookbooks/{name}/versions/{V}/download"
    ))
}

fn targz(entry: &str, content: &[u8]) -> Vec<u8> {
    let mut tar_data = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_data);
        let mut header = tar::Header::new_gnu();
        header.set_path(entry).unwrap();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, content).unwrap();
        builder.finish().unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_data).unwrap();
    gz.finish().unwrap()
}

fn pod_bytes(name: &str, marker: &str) -> Vec<u8> {
    let spec = serde_json::to_vec(&serde_json::json!({
        "name": name, "version": V, "summary": format!("trash pod {marker}"),
    }))
    .unwrap();
    targz(&format!("{name}.podspec.json"), &spec)
}
fn pod_publish(key: &str, _name: &str, body: &[u8]) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/{key}/pods"))
        .body(Body::from(body.to_vec()))
        .unwrap()
}
fn pod_download(key: &str, name: &str) -> Request<Body> {
    tdh::get(format!("/{key}/pods/{name}-{V}.tar.gz"))
}

fn pub_bytes(name: &str, marker: &str) -> Vec<u8> {
    let pubspec = format!("name: {name}\nversion: {V}\ndescription: trash {marker}\n");
    targz("pubspec.yaml", pubspec.as_bytes())
}
fn pub_publish(key: &str, _name: &str, archive: &[u8]) -> Request<Body> {
    let boundary = "aktrashboundary";
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"pkg.tar.gz\"\r\n",
    );
    body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    body.extend_from_slice(archive);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    tdh::post(
        format!("/{key}/api/packages/versions/newUpload"),
        &format!("multipart/form-data; boundary={boundary}"),
        bytes::Bytes::from(body),
    )
}
fn pub_download(key: &str, name: &str) -> Request<Body> {
    tdh::get(format!("/{key}/packages/{name}/versions/{V}.tar.gz"))
}

fn jb_bytes(_name: &str, marker: &str) -> Vec<u8> {
    let mut v = b"PK\x03\x04trash plugin ".to_vec();
    v.extend_from_slice(marker.as_bytes());
    v
}
fn jb_publish(key: &str, name: &str, body: &[u8]) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/{key}/plugin/uploadPlugin"))
        .header("content-type", "application/octet-stream")
        .header("x-plugin-name", name)
        .header("x-plugin-version", V)
        .body(Body::from(body.to_vec()))
        .unwrap()
}
fn jb_download(key: &str, name: &str) -> Request<Body> {
    tdh::get(format!("/{key}/plugin/download/{name}/{V}"))
}

fn chef() -> Fmt {
    Fmt {
        format: "chef",
        router: super::chef::router,
        lower: "trashcb",
        upper: "Trashcb",
        bytes: chef_bytes,
        publish: chef_publish,
        download: chef_download,
    }
}
fn cocoapods() -> Fmt {
    Fmt {
        format: "cocoapods",
        router: super::cocoapods::router,
        lower: "trashpod",
        upper: "Trashpod",
        bytes: pod_bytes,
        publish: pod_publish,
        download: pod_download,
    }
}
fn pubdev() -> Fmt {
    Fmt {
        format: "pub",
        router: super::pub_registry::router,
        lower: "trash_pkg",
        upper: "Trash_pkg",
        bytes: pub_bytes,
        publish: pub_publish,
        download: pub_download,
    }
}
fn jetbrains() -> Fmt {
    Fmt {
        format: "jetbrains",
        router: super::jetbrains::router,
        lower: "trashplugin",
        upper: "Trashplugin",
        bytes: jb_bytes,
        publish: jb_publish,
        download: jb_download,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// `foo` A trashed, publish `Foo` B.
    TrashedVariant,
    /// `foo` A live, publish `Foo` B.
    LiveVariant,
    /// Control: `foo` A trashed, publish `foo` B (expected refused).
    TrashedSameCase,
    /// Control: `foo` A trashed, publish `foo` A (expected accepted).
    TrashedIdentical,
}

async fn run_case(f: Fmt, kind: Kind) {
    let fx = tdh::Fixture::setup("local", f.format)
        .await
        .expect("database required");
    let key = fx.repo_key.clone();
    let send = |req| tdh::send(fx.router_with_auth((f.router)()), req);
    let a = (f.bytes)(f.lower, "original bytes A");
    let second_name = match kind {
        Kind::TrashedVariant | Kind::LiveVariant => f.upper,
        _ => f.lower,
    };
    let b = match kind {
        Kind::TrashedIdentical => a.clone(),
        _ => (f.bytes)(second_name, "swapped bytes B!"),
    };
    let (s1, r1) = send((f.publish)(&key, f.lower, &a)).await;
    assert!(
        s1.is_success(),
        "{} {kind:?}: first publish failed {s1} {}",
        f.format,
        String::from_utf8_lossy(&r1)
    );
    if kind != Kind::LiveVariant {
        trash_all(&fx.pool, fx.repo_id).await;
    }
    let (s2, r2) = send((f.publish)(&key, second_name, &b)).await;
    let (live, dead) = counts(&fx.pool, fx.repo_id).await;
    let (dl_s, dl_b) = send((f.download)(&key, f.lower)).await;
    let served = if dl_s == StatusCode::OK {
        which(&dl_b, &a, &b)
    } else {
        "none"
    };
    // After a variant was accepted over a tombstone: restore the tombstone.
    let mut after_restore = String::new();
    if kind == Kind::TrashedVariant && s2.is_success() {
        let ids = tombstone_ids(&fx.pool, fx.repo_id).await;
        let res = match ids.first() {
            Some(id) => restore(&fx.state, &fx.pool, *id).await,
            None => Err("no tombstone".into()),
        };
        let (live2, dead2) = counts(&fx.pool, fx.repo_id).await;
        let (dl2_s, dl2_b) = send((f.download)(&key, f.lower)).await;
        let served2 = if dl2_s == StatusCode::OK {
            which(&dl2_b, &a, &b)
        } else {
            "none"
        };
        after_restore = format!(
            " restore={res:?} live_after_restore={live2} tombstones_after_restore={dead2} \
             download_after_restore={dl2_s}/{served2}"
        );
    }
    fx.teardown().await;
    eprintln!(
        "{} {kind:?}: second_publish={s2} body={:?} live={live} tombstones={dead} \
         download_{}={dl_s}/{served}{after_restore}",
        f.format,
        String::from_utf8_lossy(&r2)
            .chars()
            .take(160)
            .collect::<String>(),
        f.lower
    );
    match kind {
        Kind::TrashedVariant | Kind::TrashedSameCase => {
            assert_eq!(
                s2,
                StatusCode::CONFLICT,
                "other bytes over a trashed release must be refused"
            );
            assert_ne!(served, "B", "the other bytes must never be served");
        }
        Kind::LiveVariant => {
            assert_eq!(
                s2,
                StatusCode::CONFLICT,
                "a case variant beside a live release must be refused"
            );
            assert_eq!(live, 1, "one live row");
        }
        Kind::TrashedIdentical => {
            assert!(
                s2.is_success(),
                "identical bytes revive the trashed release"
            );
            assert_eq!(served, "A");
        }
    }
}

macro_rules! f1_tests {
    ($fmt:ident) => {
        mod $fmt {
            use super::*;
            #[tokio::test]
            async fn trashed_case_variant_is_refused() {
                run_case(super::$fmt(), Kind::TrashedVariant).await
            }
            #[tokio::test]
            async fn live_case_variant_is_refused() {
                run_case(super::$fmt(), Kind::LiveVariant).await
            }
            #[tokio::test]
            async fn trashed_same_name_other_bytes_is_refused() {
                run_case(super::$fmt(), Kind::TrashedSameCase).await
            }
            #[tokio::test]
            async fn trashed_identical_bytes_republish() {
                run_case(super::$fmt(), Kind::TrashedIdentical).await
            }
        }
    };
}
f1_tests!(chef);
f1_tests!(cocoapods);
f1_tests!(pubdev);
f1_tests!(jetbrains);

// ---------------------------------------------------------------------------
// Composer: `v1.0.0` is `1.0.0`
// ---------------------------------------------------------------------------

fn composer_zip(name: &str, version: &str, description: &str) -> Vec<u8> {
    let composer_json = serde_json::json!({
        "name": name, "version": version, "description": description,
        "type": "library", "license": "MIT",
    });
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let options: zip::write::FileOptions<'_, '_, ()> =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file("composer.json", options).unwrap();
        zip.write_all(serde_json::to_string(&composer_json).unwrap().as_bytes())
            .unwrap();
        zip.finish().unwrap();
    }
    cursor.into_inner()
}

fn composer_put(key: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri(format!("/{key}/api/packages"))
        .header("content-type", "application/zip")
        .body(Body::from(body))
        .unwrap()
}

/// The (version, dist.reference) pairs `p2/<name>.json` lists.
fn p2_versions(body: &[u8], name: &str) -> Vec<(String, String)> {
    let json: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    json["packages"][name]
        .as_array()
        .map(|vs| {
            vs.iter()
                .map(|v| {
                    (
                        v["version"].as_str().unwrap_or("").to_string(),
                        v["dist"]["reference"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn composer_v_prefix(trash: bool) {
    let fx = tdh::Fixture::setup("local", "composer")
        .await
        .expect("database required");
    let key = fx.repo_key.clone();
    let send = |req| tdh::send(fx.router_with_auth(super::composer::router()), req);
    let name = "trashvendor/vpkg";
    let a = composer_zip(name, "1.0.0", "original bytes A");
    let b = composer_zip(name, "v1.0.0", "swapped bytes B!");
    let (s1, _) = send(composer_put(&key, a.clone())).await;
    assert!(s1.is_success(), "first publish {s1}");
    if trash {
        trash_all(&fx.pool, fx.repo_id).await;
    }
    let (s2, r2) = send(composer_put(&key, b.clone())).await;
    let (live, dead) = counts(&fx.pool, fx.repo_id).await;
    let (ms, mb) = send(tdh::get(format!("/{key}/p2/{name}.json"))).await;
    let listed = p2_versions(&mb, name);
    let (sa, sb) = (sha(&a), sha(&b));
    let labelled: Vec<(String, &str)> = listed
        .iter()
        .map(|(v, r)| {
            (
                v.clone(),
                if *r == sa {
                    "A"
                } else if *r == sb {
                    "B"
                } else {
                    "other"
                },
            )
        })
        .collect();
    fx.teardown().await;
    eprintln!(
        "composer trash={trash}: publish_v1.0.0={s2} body={:?} live={live} tombstones={dead} \
         p2_status={ms} p2_lists={labelled:?}",
        String::from_utf8_lossy(&r2)
            .chars()
            .take(160)
            .collect::<String>()
    );
    assert_eq!(
        s2,
        StatusCode::CONFLICT,
        "v1.0.0 over a trashed or beside a live 1.0.0 must be refused"
    );
    assert_eq!((live, dead), if trash { (0, 1) } else { (1, 0) });
    assert!(
        !labelled.iter().any(|(_, w)| *w == "B"),
        "the metadata must not list B for a version Composer reads as 1.0.0"
    );
}

#[tokio::test]
async fn composer_v_prefix_over_trashed_release_is_refused() {
    composer_v_prefix(true).await
}

#[tokio::test]
async fn composer_v_prefix_beside_live_release_is_refused() {
    composer_v_prefix(false).await
}

// ---------------------------------------------------------------------------
// Cargo: `1.0.0+build` is `1.0.0`
// ---------------------------------------------------------------------------

fn cargo_body(name: &str, version: &str, crate_data: &[u8]) -> bytes::Bytes {
    let json = serde_json::to_vec(&serde_json::json!({ "name": name, "vers": version })).unwrap();
    let mut payload = Vec::new();
    payload.extend_from_slice(&(json.len() as u32).to_le_bytes());
    payload.extend_from_slice(&json);
    payload.extend_from_slice(&(crate_data.len() as u32).to_le_bytes());
    payload.extend_from_slice(crate_data);
    bytes::Bytes::from(payload)
}

async fn cargo_case(second_version: &str) {
    let fx = tdh::Fixture::setup("local", "cargo")
        .await
        .expect("database required");
    let key = fx.repo_key.clone();
    let send = |req| tdh::send(fx.router_with_auth(super::cargo::router()), req);
    let name = "bmeta";
    let a: &[u8] = b"original-crate-bytes-A";
    let b: &[u8] = b"swapped-crate-bytes-B!";
    let (s1, r1) = send(tdh::put(
        format!("/{key}/api/v1/crates/new"),
        cargo_body(name, "1.0.0", a),
    ))
    .await;
    assert!(
        s1.is_success(),
        "first publish {s1} {:?}",
        String::from_utf8_lossy(&r1)
    );
    trash_all(&fx.pool, fx.repo_id).await;
    let (s2, r2) = send(tdh::put(
        format!("/{key}/api/v1/crates/new"),
        cargo_body(name, second_version, b),
    ))
    .await;
    let (live, dead) = counts(&fx.pool, fx.repo_id).await;
    let (is, ib) = send(tdh::get(format!("/{key}/index/bm/et/{name}"))).await;
    let req = semver::VersionReq::parse("=1.0.0").unwrap();
    let (sa, sb) = (sha(a), sha(b));
    let entries: Vec<(String, &str, bool)> = String::from_utf8_lossy(&ib)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|e| {
            let vers = e["vers"].as_str().unwrap_or("").to_string();
            let ck = e["cksum"].as_str().unwrap_or("");
            let w = if ck == sa {
                "A"
            } else if ck == sb {
                "B"
            } else {
                "other"
            };
            let matches = semver::Version::parse(&vers)
                .map(|v| req.matches(&v))
                .unwrap_or(false);
            (vers, w, matches)
        })
        .collect();
    fx.teardown().await;
    eprintln!(
        "cargo second={second_version}: publish={s2} body={:?} live={live} tombstones={dead} \
         index_status={is} index_entries(vers,bytes,matches_=1.0.0)={entries:?}",
        String::from_utf8_lossy(&r2)
            .chars()
            .take(160)
            .collect::<String>()
    );
    assert_eq!(
        s2,
        StatusCode::CONFLICT,
        "other bytes for =1.0.0 over a trashed 1.0.0 must be refused"
    );
    assert!(
        !entries.iter().any(|(_, w, m)| *w == "B" && *m),
        "the index must not offer B to `=1.0.0`"
    );
}

#[tokio::test]
async fn cargo_build_metadata_over_trashed_release_is_refused() {
    cargo_case("1.0.0+evil").await
}

#[tokio::test]
async fn cargo_same_version_over_trashed_release_is_refused() {
    cargo_case("1.0.0").await
}

// ---------------------------------------------------------------------------
// Promotion into a target whose release is trashed
// ---------------------------------------------------------------------------

async fn make_admin(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
         VALUES ($1, $2, $3, 'x', 'local', true, true)",
    )
    .bind(id)
    .bind(format!("trashid-{}", &id.to_string()[..8]))
    .bind(format!("trashid-{}@test.local", &id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("insert user");
    sqlx::query(
        "INSERT INTO role_assignments (user_id, role_id) \
         SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("grant admin");
    id
}

fn admin_ext(user_id: Uuid) -> AuthExtension {
    AuthExtension {
        user_id,
        username: "trashid-admin".to_string(),
        email: "trashid-admin@test.local".to_string(),
        is_admin: true,
        is_api_token: false,
        is_service_account: false,
        scopes: None,
        allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
        iat_ms: None,
    }
}

/// Insert a source artifact row with `bytes` stored under `path`.
#[allow(clippy::too_many_arguments)]
async fn seed_source(
    state: &SharedState,
    pool: &PgPool,
    repo: Uuid,
    name: &str,
    version: &str,
    path: &str,
    content_type: &str,
    bytes: &[u8],
) -> Uuid {
    let r = crate::services::repository_service::RepositoryService::new(pool.clone())
        .get_by_id(repo)
        .await
        .expect("repo");
    let storage = state
        .storage_for_repo(&r.storage_location())
        .expect("storage");
    storage
        .put(path, bytes::Bytes::from(bytes.to_vec()))
        .await
        .expect("put");
    tdh::seed_live_row(
        pool,
        repo,
        (name, version, path),
        &sha(bytes),
        bytes.len() as i64,
        content_type,
    )
    .await
}

async fn live_rows(pool: &PgPool, repo: Uuid) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT name, path, TRIM(checksum_sha256) FROM artifacts \
         WHERE repository_id = $1 AND NOT is_deleted ORDER BY path",
    )
    .bind(repo)
    .fetch_all(pool)
    .await
    .expect("live rows")
}

async fn cleanup_promotion(pool: &PgPool, src: Uuid, user: Uuid) {
    for q in [
        "DELETE FROM promotion_approvals WHERE source_repo_id = $1 OR target_repo_id = $1",
        "DELETE FROM promotion_history WHERE source_repo_id = $1 OR target_repo_id = $1",
        "DELETE FROM artifacts WHERE repository_id = $1",
        "DELETE FROM repositories WHERE id = $1",
    ] {
        let _ = sqlx::query(q).bind(src).execute(pool).await;
    }
    let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
        .bind(user)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user)
        .execute(pool)
        .await;
}

struct PromoOutcome {
    single: Result<bool, String>,
    bulk_promoted: Option<i64>,
    live: Vec<(String, String, String)>,
    tombstones: usize,
    served: String,
    restore: Result<(), String>,
    live_after_restore: usize,
}

/// How a copy into the target is made.
#[derive(Clone, Copy, Debug)]
enum CopyRoute {
    Single,
    Bulk,
    Approval,
}

/// Copy `source_id` from the staging repository `src` into the fixture
/// repository by `how`, as the admin `user`; an approval is requested by the
/// fixture user (the requester may not approve). Returns whether the copy
/// went through, and the bulk endpoint's promoted count.
async fn run_copy(
    fx: &tdh::Fixture,
    user: Uuid,
    (src, src_key): (Uuid, &str),
    source_id: Uuid,
    how: CopyRoute,
) -> (Result<bool, String>, Option<i64>) {
    use crate::api::handlers::approval::{approve_promotion, ReviewRequest};
    use crate::api::handlers::promotion::{
        promote_artifact, promote_artifacts_bulk, BulkPromoteRequest, PromoteArtifactRequest,
    };
    use axum::extract::{Json, Path, State};
    use axum::Extension;
    let target_repository = Some(fx.repo_key.clone());
    match how {
        CopyRoute::Single => {
            let r = promote_artifact(
                State(fx.state.clone()),
                Extension(admin_ext(user)),
                Path((src_key.to_string(), source_id)),
                Json(PromoteArtifactRequest {
                    target_repository,
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            (r.map(|j| j.0.promoted).map_err(|e| e.to_string()), None)
        }
        CopyRoute::Bulk => {
            let r = promote_artifacts_bulk(
                State(fx.state.clone()),
                Extension(admin_ext(user)),
                Path(src_key.to_string()),
                Json(BulkPromoteRequest {
                    target_repository,
                    artifact_ids: vec![source_id],
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            match r {
                Ok(j) => (Ok(j.0.promoted > 0), Some(j.0.promoted as i64)),
                Err(e) => (Err(e.to_string()), None),
            }
        }
        CopyRoute::Approval => {
            let approval = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, \
                 target_repo_id, requested_by, status, skip_policy_check) \
                 VALUES ($1, $2, $3, $4, $5, 'pending', true)",
            )
            .bind(approval)
            .bind(source_id)
            .bind(src)
            .bind(fx.repo_id)
            .bind(fx.user_id)
            .execute(&fx.pool)
            .await
            .expect("pending approval");
            let r = approve_promotion(
                State(fx.state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            (r.map(|_| true).map_err(|e| e.to_string()), None)
        }
    }
}

/// `fmt` is "composer" or "swift". The target fixture's release `A` is
/// published through the format handler and trashed; the source staging
/// repository holds `B` for the same name and version (Swift: in another
/// case). `bulk` uses the bulk endpoint instead of the single one.
async fn promote_case(fmt: &str, bulk: bool) -> PromoOutcome {
    let fx = tdh::Fixture::setup("local", fmt)
        .await
        .expect("database required");
    let key = fx.repo_key.clone();
    let user = make_admin(&fx.pool).await;
    let (src, src_key, sdir) = tdh::create_repo(&fx.pool, "staging", fmt).await;

    let (a, b, source_id, download) = if fmt == "composer" {
        let name = "trashvendor/promo";
        let a = composer_zip(name, "1.0.0", "original bytes A");
        let b = composer_zip(name, "1.0.0", "swapped bytes B!");
        let (s, r) = tdh::send(
            fx.router_with_auth(super::composer::router()),
            composer_put(&key, a.clone()),
        )
        .await;
        assert!(
            s.is_success(),
            "target publish {s} {:?}",
            String::from_utf8_lossy(&r)
        );
        let path = format!("{name}/1.0.0/{}.zip", sha(&b));
        let id = seed_source(
            &fx.state,
            &fx.pool,
            src,
            name,
            "1.0.0",
            &path,
            "application/zip",
            &b,
        )
        .await;
        let dl = format!("/{key}/dist/{name}/1.0.0/{}.zip", sha(&b));
        (a, b, id, dl)
    } else {
        let a = swift_zip("original bytes A");
        let b = swift_zip("swapped bytes B!");
        let (s, r) = tdh::send(
            fx.router_with_auth(super::swift::router()),
            Request::builder()
                .method("PUT")
                .uri(format!("/{key}/acme/Foo/1.0.0"))
                .header("content-type", "application/zip")
                .body(Body::from(a.clone()))
                .unwrap(),
        )
        .await;
        assert!(
            s.is_success(),
            "target publish {s} {:?}",
            String::from_utf8_lossy(&r)
        );
        let id = seed_source(
            &fx.state,
            &fx.pool,
            src,
            "acme.foo",
            "1.0.0",
            "acme/foo/1.0.0/foo.zip",
            "application/zip",
            &b,
        )
        .await;
        (a, b, id, format!("/{key}/acme/Foo/1.0.0.zip"))
    };
    trash_all(&fx.pool, fx.repo_id).await;
    let tomb = tombstone_ids(&fx.pool, fx.repo_id).await;

    let how = if bulk {
        CopyRoute::Bulk
    } else {
        CopyRoute::Single
    };
    let (single, bulk_promoted) = run_copy(&fx, user, (src, &src_key), source_id, how).await;
    let live = live_rows(&fx.pool, fx.repo_id).await;
    let tombstones = tombstone_ids(&fx.pool, fx.repo_id).await.len();
    let router = if fmt == "composer" {
        super::composer::router()
    } else {
        super::swift::router()
    };
    let (ds, db) = tdh::send(fx.router_with_auth(router), tdh::get(download)).await;
    let served = format!(
        "{ds}/{}",
        if ds == StatusCode::OK {
            which(&db, &a, &b)
        } else {
            "none"
        }
    );
    let restore_res = match tomb.first() {
        Some(id) => restore(&fx.state, &fx.pool, *id).await,
        None => Err("no tombstone".into()),
    };
    let live_after_restore = live_rows(&fx.pool, fx.repo_id).await.len();
    cleanup_promotion(&fx.pool, src, user).await;
    let _ = sqlx::query("DELETE FROM promotion_history WHERE target_repo_id = $1")
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await;
    fx.teardown().await;
    let _ = std::fs::remove_dir_all(&sdir);
    PromoOutcome {
        single,
        bulk_promoted,
        live,
        tombstones,
        served,
        restore: restore_res,
        live_after_restore,
    }
}

fn swift_zip(marker: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
        writer.start_file("Package.swift", opts).unwrap();
        writer
            .write_all(format!("// swift-tools-version:5.9\n// {marker}\n").as_bytes())
            .unwrap();
        writer.finish().unwrap();
    }
    buf
}

async fn promo_test(fmt: &str, bulk: bool) {
    let o = promote_case(fmt, bulk).await;
    eprintln!(
        "promotion {fmt} bulk={bulk}: promoted={:?} bulk_promoted={:?} live_rows={:?} \
         tombstones={} download_B_path={} restore={:?} live_after_restore={}",
        o.single, o.bulk_promoted, o.live, o.tombstones, o.served, o.restore, o.live_after_restore
    );
    assert!(
        !matches!(o.single, Ok(true)),
        "a promotion of other bytes over a trashed release must be refused"
    );
    assert!(o.live.is_empty(), "no live row for the trashed version");
    assert!(
        o.live_after_restore <= 1,
        "never two live rows for one version"
    );
}

#[tokio::test]
async fn promotion_of_composer_over_trashed_release_is_refused() {
    promo_test("composer", false).await
}

#[tokio::test]
async fn bulk_promotion_of_composer_over_trashed_release_is_refused() {
    promo_test("composer", true).await
}

#[tokio::test]
async fn promotion_of_swift_case_variant_over_trashed_release_is_refused() {
    promo_test("swift", false).await
}

#[tokio::test]
async fn bulk_promotion_of_swift_case_variant_over_trashed_release_is_refused() {
    promo_test("swift", true).await
}

/// Copy `vendor/branch dev-main` bytes B from a staging repository into a
/// Composer target that holds a live `dev-main` with bytes A. Returns whether
/// the copy went through and the target's live rows after it.
async fn copy_over_live_branch(
    how: CopyRoute,
) -> (Result<bool, String>, Vec<(String, String, String)>) {
    let fx = tdh::Fixture::setup("local", "composer")
        .await
        .expect("database required");
    let key = fx.repo_key.clone();
    let user = make_admin(&fx.pool).await;
    let (src, src_key, sdir) = tdh::create_repo(&fx.pool, "staging", "composer").await;
    let name = "vendor/branch";
    let a = composer_zip(name, "dev-main", "branch build A");
    let b = composer_zip(name, "dev-main", "branch build B");
    let (s, r) = tdh::send(
        fx.router_with_auth(super::composer::router()),
        composer_put(&key, a),
    )
    .await;
    assert!(s.is_success(), "target publish {s} {r:?}");
    let path = format!("{name}/dev-main/{}.zip", sha(&b));
    let source_id = seed_source(
        &fx.state,
        &fx.pool,
        src,
        name,
        "dev-main",
        &path,
        "application/zip",
        &b,
    )
    .await;
    let (outcome, _) = run_copy(&fx, user, (src, &src_key), source_id, how).await;
    let live = live_rows(&fx.pool, fx.repo_id).await;
    cleanup_promotion(&fx.pool, src, user).await;
    let _ = sqlx::query("DELETE FROM promotion_history WHERE target_repo_id = $1")
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await;
    fx.teardown().await;
    let _ = std::fs::remove_dir_all(&sdir);
    (outcome, live)
}

/// GHSA-2f3m-rx6c-qp6f round 4: a Composer branch version has no normalized
/// identity, but a live branch still blocks a copy of other bytes under the
/// same branch spelling, by promotion (single and bulk) and by approval, as
/// the upload's own duplicate check does. At b3afeca1 every copy went
/// through and left two live `dev-main` rows.
#[tokio::test]
async fn promotion_of_other_bytes_under_a_live_composer_branch_is_refused() {
    for how in [CopyRoute::Single, CopyRoute::Bulk, CopyRoute::Approval] {
        let (outcome, live) = copy_over_live_branch(how).await;
        assert!(
            !matches!(outcome, Ok(true)),
            "{how:?}: the copy must be refused: {outcome:?} {live:?}"
        );
        assert_eq!(live.len(), 1, "{how:?}: one live dev-main: {live:?}");
    }
}

// ---------------------------------------------------------------------------
// The version keys
// ---------------------------------------------------------------------------

#[test]
fn composer_key_matches_composer_normalize() {
    use super::VersionIdentity::Composer;
    for (a, b) in [
        ("1.0.0", "v1.0.0"),
        ("1.0.0", "1.0"),
        ("1.0.0", "1"),
        ("1.0.0", "1.0.0.0"),
        ("1.0.0", "V1.0.0"),
        ("1.0.0", "1.0.0+build.7"),
        ("1.0.0", "1.0.0-stable"),
        ("1.0.0-beta1", "v1.0.0-beta.1"),
        ("1.0.0-beta1", "1.0.0b1"),
        ("1.0.0-alpha2", "1.0.0-a2"),
        ("1.0.0-patch1", "1.0.0-pl1"),
        ("1.0.0-rc1", "1.0.0RC1"),
    ] {
        assert_eq!(Composer.key(a), Composer.key(b), "{a} vs {b}");
    }
    for (a, b) in [
        ("1.0.0", "1.0.1"),
        ("1.0.0", "1.0.0-beta1"),
        ("1.0.0-beta1", "1.0.0-beta2"),
        ("1.0.0", "1.0.0.0.0"),
        ("dev-main", "dev-master"),
        ("1.x-dev", "1.0.x-dev"),
        ("2.x-dev", "2.0.x-dev"),
        ("dev-Feature", "dev-feature"),
        ("dev-Main", "dev-main"),
    ] {
        assert_ne!(Composer.key(a), Composer.key(b), "{a} vs {b}");
    }
}

#[test]
fn composer_branch_versions_are_not_releases() {
    use super::VersionIdentity::{Composer, Exact};
    for v in ["dev-main", "DEV-feature/x", "1.x-dev", "2.0.x-DEV"] {
        assert!(!Composer.is_release(v), "{v}");
        assert!(
            Exact.is_release(v),
            "only Composer has branch versions: {v}"
        );
    }
    for v in ["1.0.0", "v2.0.0-beta1", "develop-1.0"] {
        assert!(Composer.is_release(v), "{v}");
    }
}

#[test]
fn cargo_key_ignores_build_metadata_only() {
    use super::VersionIdentity::SemverIgnoringBuild as Cargo;
    assert_eq!(Cargo.key("1.0.0+evil"), Cargo.key("1.0.0"));
    assert_eq!(Cargo.key("1.0.0-rc.1+a"), Cargo.key("1.0.0-rc.1+b"));
    assert_ne!(Cargo.key("1.0.0-rc.1"), Cargo.key("1.0.0"));
    assert_ne!(Cargo.key("1.0.1"), Cargo.key("1.0.0"));
}

#[test]
fn exact_key_keeps_the_version() {
    use super::VersionIdentity::Exact;
    assert_eq!(Exact.key("1.0.0"), "1.0.0");
    assert_ne!(Exact.key("1.0.0"), Exact.key("v1.0.0"));
}

#[test]
fn only_name_and_version_formats_have_an_identity() {
    use super::VersionIdentity;
    use crate::models::repository::RepositoryFormat as F;
    assert_eq!(
        VersionIdentity::of_format(&F::Composer),
        Some(VersionIdentity::Composer)
    );
    assert_eq!(
        VersionIdentity::of_format(&F::Cargo),
        Some(VersionIdentity::SemverIgnoringBuild)
    );
    for f in [
        F::Chef,
        F::Cocoapods,
        F::Jetbrains,
        F::Pub,
        F::Swift,
        F::Vscode,
    ] {
        assert_eq!(VersionIdentity::of_format(&f), Some(VersionIdentity::Exact));
    }
    for f in [F::Maven, F::Npm, F::Pypi, F::Generic] {
        assert_eq!(VersionIdentity::of_format(&f), None);
    }
}

/// Record `(name, version)` at `path` the way storage GC does when it
/// removes the trash row.
async fn record_reclaimed(pool: &PgPool, repo: Uuid, (name, version, path): (&str, &str, &str)) {
    let mut conn = pool.acquire().await.expect("connection");
    crate::services::release_ledger::record_reclaimed(
        &mut conn,
        &[crate::services::release_ledger::ReclaimedRow {
            repository_id: repo,
            path: path.to_string(),
            name: name.to_string(),
            version: Some(version.to_string()),
            checksum_sha256: sha(b"reclaimed"),
            format: crate::models::repository::RepositoryFormat::Generic,
        }],
    )
    .await
    .expect("record");
}

/// A release storage GC recorded is taken by name and version under each
/// identity once its trash row is gone, and a row back at the recorded path
/// speaks for itself (live, then trashed). A branch version recorded by GC
/// is not a release and reserves nothing.
#[tokio::test]
async fn reclaimed_release_is_taken_under_every_identity() {
    use super::VersionIdentity::{Composer, Exact, SemverIgnoringBuild};
    use super::VersionTaken::{Live, Reserved, Trashed};
    let fx = tdh::Fixture::setup("local", "generic")
        .await
        .expect("database required");
    let (pool, repo) = (&fx.pool, fx.repo_id);
    let taken = |version: &'static str, identity| async move {
        super::version_taken_at_other_path(pool, repo, ("PKG", version, "elsewhere"), identity)
            .await
            .expect("check")
    };
    record_reclaimed(pool, repo, ("pkg", "1.0.0", "p/1.0.0")).await;
    record_reclaimed(pool, repo, ("pkg", "2.0.0+a", "p/2.0.0+a")).await;
    record_reclaimed(pool, repo, ("pkg", "dev-main", "p/dev-main")).await;
    let reserved = (
        taken("1.0.0", Exact).await,
        taken("2.0.0+b", SemverIgnoringBuild).await,
        taken("v1.0", Composer).await,
        taken("dev-main", Composer).await,
        taken("1.0.1", Exact).await,
    );
    tdh::seed_live_row(
        pool,
        repo,
        ("pkg", "1.0.0", "p/1.0.0"),
        &sha(b"x"),
        1,
        "x/y",
    )
    .await;
    let live = taken("1.0.0", Exact).await;
    trash_all(pool, repo).await;
    let trashed = taken("1.0.0", Exact).await;
    fx.teardown().await;

    assert_eq!(
        reserved,
        (
            Some(Reserved("p/1.0.0".to_string())),
            Some(Reserved("p/2.0.0+a".to_string())),
            Some(Reserved("p/1.0.0".to_string())),
            None,
            None
        )
    );
    assert_eq!(live, Some(Live), "a live row at the recorded path");
    assert_eq!(trashed, Some(Trashed), "a trashed row at the recorded path");
}

// ---------------------------------------------------------------------------
// A republish of the original bytes that fails after the trash row was purged
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// The repository's quota is below the size of the release.
    Quota,
    /// Every write to the repository's storage fails.
    Storage,
}

/// Entries the release ledger holds for `repo`.
async fn entries(pool: &PgPool, repo: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM released_artifact_ledger WHERE repository_id = $1")
        .bind(repo)
        .fetch_one(pool)
        .await
        .expect("entries")
}

/// Publish `a` with `publish`, trash it, publish `a` again under `fault`, then
/// `b`, then `a` without the fault. The failed republish must not free the
/// version: `b` is refused and `a` accepted. `left` is the `(trash rows,
/// ledger entries)` the failed republish leaves, where the test pins it.
async fn failed_republish_case(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: &dyn Fn(&str, &[u8]) -> Request<Body>,
    (a, b): (&[u8], &[u8]),
    fault: Fault,
    left: Option<(i64, i64)>,
) {
    let fx = tdh::Fixture::setup("local", format)
        .await
        .expect("database required");
    let key = fx.repo_key.clone();
    // A state of its own per step: no cached repository row crosses the
    // storage change.
    let fresh = || tdh::build_state(fx.pool.clone(), fx.storage_dir.to_str().unwrap());
    let send = |state: SharedState, body: &[u8]| {
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        tdh::send(
            tdh::router_with_auth(router(), state, auth),
            publish(&key, body),
        )
    };
    let set_quota = |bytes: Option<i64>| {
        sqlx::query("UPDATE repositories SET quota_bytes = $2 WHERE id = $1")
            .bind(fx.repo_id)
            .bind(bytes)
            .execute(&fx.pool)
    };
    let (first, body) = send(fresh(), a).await;
    assert!(
        first.is_success(),
        "{format}: first publish {first} {}",
        String::from_utf8_lossy(&body)
    );
    trash_all(&fx.pool, fx.repo_id).await;

    let (failed, _) = match fault {
        Fault::Quota => {
            set_quota(Some(1)).await.expect("set quota");
            let answer = send(fresh(), a).await;
            set_quota(None).await.expect("clear quota");
            answer
        }
        Fault::Storage => {
            let home: (String, String) = sqlx::query_as(
                "SELECT storage_backend, storage_path FROM repositories WHERE id = $1",
            )
            .bind(fx.repo_id)
            .fetch_one(&fx.pool)
            .await
            .expect("storage");
            let failing = tdh::route_repo_to_failing_storage(
                &fx.pool,
                &fresh(),
                fx.repo_id,
                &tdh::minio_unreachable_error(),
            )
            .await;
            let answer = send(failing, a).await;
            sqlx::query(
                "UPDATE repositories SET storage_backend = $2, storage_path = $3 WHERE id = $1",
            )
            .bind(fx.repo_id)
            .bind(home.0)
            .bind(home.1)
            .execute(&fx.pool)
            .await
            .expect("restore storage");
            answer
        }
    };
    let (live, trashed) = counts(&fx.pool, fx.repo_id).await;
    let recorded = entries(&fx.pool, fx.repo_id).await;
    let (other, other_body) = send(fresh(), b).await;
    let (again, again_body) = send(fresh(), a).await;
    let rows = live_rows(&fx.pool, fx.repo_id).await;
    fx.teardown().await;

    let what = format!("{format} {fault:?}");
    assert!(
        !failed.is_success() && failed != StatusCode::CONFLICT,
        "{what}: the republish must fail on the fault, got {failed}"
    );
    assert_eq!(live, 0, "{what}: nothing was published");
    match left {
        Some(left) => assert_eq!((trashed, recorded), left, "{what}: (trash, entries)"),
        None => assert_eq!(trashed + recorded, 1, "{what}: the release is still known"),
    }
    assert_eq!(
        other,
        StatusCode::CONFLICT,
        "{what}: other bytes after the failed republish: {}",
        String::from_utf8_lossy(&other_body)
    );
    assert!(
        again.is_success(),
        "{what}: the original bytes come back: {again} {}",
        String::from_utf8_lossy(&again_body)
    );
    assert_eq!(rows.len(), 1, "{what}: one live row: {rows:?}");
    assert_eq!(rows[0].2, sha(a), "{what}: the original bytes are live");
}

/// A publish that holds the publish lock deletes the trash row only in the
/// transaction that inserts its bytes again (#6972), so the row itself stays
/// and can still be restored.
#[tokio::test]
async fn a_republish_over_quota_keeps_the_version_reserved() {
    for f in [chef(), jetbrains()] {
        let a = (f.bytes)(f.lower, "original bytes A");
        let b = (f.bytes)(f.lower, "swapped bytes B!");
        failed_republish_case(
            f.format,
            f.router,
            &|key, body| (f.publish)(key, f.lower, body),
            (&a, &b),
            Fault::Quota,
            Some((1, 0)),
        )
        .await;
    }
}

/// Where the quota is checked before the purge, the trash row itself stays
/// and can still be restored.
#[tokio::test]
async fn a_republish_over_quota_keeps_the_trash_row() {
    let name = "trashvendor/quota";
    failed_republish_case(
        "composer",
        super::composer::router,
        &|key, body| composer_put(key, body.to_vec()),
        (
            &composer_zip(name, "1.0.0", "original bytes A"),
            &composer_zip(name, "1.0.0", "swapped bytes B!"),
        ),
        Fault::Quota,
        Some((1, 0)),
    )
    .await;
    type RawCase = (&'static str, fn() -> Router<SharedState>, &'static str);
    let raw: [RawCase; 2] = [
        (
            "maven",
            super::maven::router,
            "com/acme/quota/1.0.0/quota-1.0.0.jar",
        ),
        (
            "sbt",
            super::sbt::router,
            "org.example/quota/1.0/jars/quota-1.0.jar",
        ),
    ];
    for (format, router, path) in raw {
        failed_republish_case(
            format,
            router,
            &|key, body| {
                tdh::put(
                    format!("/{key}/{path}"),
                    bytes::Bytes::copy_from_slice(body),
                )
            },
            (b"original jar bytes A", b"swapped jar bytes B!"),
            Fault::Quota,
            Some((1, 0)),
        )
        .await;
    }
}

#[tokio::test]
async fn a_republish_that_fails_in_storage_keeps_the_version_reserved() {
    let name = "trashvendor/store";
    failed_republish_case(
        "composer",
        super::composer::router,
        &|key, body| composer_put(key, body.to_vec()),
        (
            &composer_zip(name, "1.0.0", "original bytes A"),
            &composer_zip(name, "1.0.0", "swapped bytes B!"),
        ),
        Fault::Storage,
        Some((1, 0)),
    )
    .await;
    // Their upload may already fail while it is staged, before the purge.
    for f in [chef(), jetbrains()] {
        let a = (f.bytes)(f.lower, "original bytes A");
        let b = (f.bytes)(f.lower, "swapped bytes B!");
        failed_republish_case(
            f.format,
            f.router,
            &|key, body| (f.publish)(key, f.lower, body),
            (&a, &b),
            Fault::Storage,
            None,
        )
        .await;
    }
}

/// Race two spellings of one version (#6972): each has a path and a storage
/// key of its own, so only the lock of the version itself stops the second.
/// `publish(repo_key, spelling, marker)` builds the request and its bytes.
async fn race_spellings(
    format: &str,
    router: fn() -> Router<SharedState>,
    [first, second]: [&str; 2],
    publish: impl Fn(&str, &str, &str) -> (Request<Body>, Vec<u8>),
) {
    tdh::assert_publish_race(format, router, |key, publisher| {
        let spelling = if publisher == "first" { first } else { second };
        let (request, body) = publish(key, spelling, publisher);
        (request, vec![body.into()])
    })
    .await;
}

async fn race_name_cases(f: Fmt) {
    race_spellings(
        f.format,
        f.router,
        [f.lower, f.upper],
        |key, name, marker| {
            let body = (f.bytes)(name, marker);
            ((f.publish)(key, name, &body), body)
        },
    )
    .await;
}

#[tokio::test]
async fn racing_uploads_of_two_spellings_of_one_cookbook_6972() {
    race_name_cases(chef()).await;
}

#[tokio::test]
async fn racing_pushes_of_two_spellings_of_one_pod_6972() {
    race_name_cases(cocoapods()).await;
}

#[tokio::test]
async fn racing_uploads_of_two_spellings_of_one_pub_package_6972() {
    race_name_cases(pubdev()).await;
}

#[tokio::test]
async fn racing_uploads_of_two_spellings_of_one_plugin_6972() {
    race_name_cases(jetbrains()).await;
}

#[tokio::test]
async fn racing_uploads_of_two_spellings_of_one_composer_version_6972() {
    let versions = ["v1.0.0", "1.0.0"];
    race_spellings(
        "composer",
        super::composer::router,
        versions,
        |key, version, marker| {
            let zip = composer_zip("trashvendor/race", version, marker);
            (composer_put(key, zip.clone()), zip)
        },
    )
    .await;
}

#[tokio::test]
async fn racing_publishes_of_two_builds_of_one_crate_version_6972() {
    let versions = ["1.0.0+a", "1.0.0+b"];
    race_spellings(
        "cargo",
        super::cargo::router,
        versions,
        |key, version, marker| {
            let crate_file = format!("{marker} crate").into_bytes();
            let body = cargo_body("race", version, &crate_file);
            (
                tdh::put(format!("/{key}/api/v1/crates/new"), body),
                crate_file,
            )
        },
    )
    .await;
}

/// A Swift publish under a case variant of a reserved release says that it is
/// reserved, and at which path, not that it is in the trash.
#[tokio::test]
async fn a_reserved_swift_release_is_named_as_reserved() {
    let fx = tdh::Fixture::setup("local", "swift")
        .await
        .expect("database required");
    let publish = |scope_name: &str, marker: &str| {
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/{}/{scope_name}/1.0.0", fx.repo_key))
            .header("content-type", "application/zip")
            .body(Body::from(swift_zip(marker)))
            .unwrap();
        tdh::send(fx.router_with_auth(super::swift::router()), request)
    };
    let (first, _) = publish("acme/Foo", "original bytes A").await;
    let path: String = sqlx::query_scalar("SELECT path FROM artifacts WHERE repository_id = $1")
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("path");
    trash_all(&fx.pool, fx.repo_id).await;
    tdh::reclaim_trash(&fx).await;
    let (status, body) = publish("acme/foo", "swapped bytes B!").await;
    fx.teardown().await;
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(first.is_success(), "first publish {first}");
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body.contains(&crate::services::release_ledger::reserved_release_message(
            &path
        )),
        "{body}"
    );
}

/// A promotion, bulk promotion or approval of other bytes over a release
/// storage GC removed from the target is refused; the release's own bytes are
/// accepted.
#[tokio::test]
async fn a_copy_over_a_reclaimed_release_needs_its_own_bytes() {
    let fx = tdh::Fixture::setup("local", "generic")
        .await
        .expect("database required");
    let user = make_admin(&fx.pool).await;
    let (src, src_key, sdir) = tdh::create_repo(&fx.pool, "staging", "generic").await;
    let (a, b): (&[u8], &[u8]) = (b"original release bytes A", b"swapped release bytes B!");
    let routes = [CopyRoute::Single, CopyRoute::Bulk, CopyRoute::Approval];
    // Per route, one release the source holds with other bytes and one it
    // holds with the same bytes.
    let mut sources = Vec::new();
    for (i, how) in routes.into_iter().enumerate() {
        for (kind, bytes) in [("other", b), ("same", a)] {
            let name = format!("{kind}{i}");
            let path = format!("{name}/1.0.0/{name}.bin");
            let mut id = Uuid::nil();
            for (repo, bytes) in [(fx.repo_id, a), (src, bytes)] {
                id = seed_source(
                    &fx.state,
                    &fx.pool,
                    repo,
                    &name,
                    "1.0.0",
                    &path,
                    "application/octet-stream",
                    bytes,
                )
                .await;
            }
            sources.push((how, kind, id));
        }
    }
    trash_all(&fx.pool, fx.repo_id).await;
    tdh::reclaim_trash(&fx).await;
    let recorded = entries(&fx.pool, fx.repo_id).await;
    let mut outcomes = Vec::new();
    for (how, kind, id) in sources {
        let (copied, _) = run_copy(&fx, user, (src, &src_key), id, how).await;
        outcomes.push((how, kind, copied));
    }
    let live = live_rows(&fx.pool, fx.repo_id).await;
    cleanup_promotion(&fx.pool, src, user).await;
    let _ = sqlx::query("DELETE FROM promotion_history WHERE target_repo_id = $1")
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await;
    fx.teardown().await;
    let _ = std::fs::remove_dir_all(&sdir);

    assert_eq!(recorded, 6, "storage GC recorded each release");
    for (how, kind, copied) in &outcomes {
        assert_eq!(
            matches!(copied, Ok(true)),
            *kind == "same",
            "{how:?} of {kind} bytes: {copied:?}"
        );
    }
    assert_eq!(live.len(), 3, "{live:?}");
    assert!(live.iter().all(|(_, _, sum)| *sum == sha(a)), "{live:?}");
}

// ---------------------------------------------------------------------------
// A chunked upload completed while the release at its path is being deleted
// ---------------------------------------------------------------------------

/// What another request commits between the completion's gate and its upsert.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Meanwhile {
    /// A release published and trashed.
    Trashed,
    /// The same, and storage GC removed and recorded it.
    Reclaimed,
}

/// Complete a chunked upload of `payload` while another transaction holds the
/// path: the gate sees nothing there, the upsert waits for that transaction,
/// which then commits a deleted release with the bytes `A`. Returns the
/// completion's answer and the live checksums.
async fn chunked_race(
    meanwhile: Meanwhile,
    payload: &[u8],
    versioning: bool,
) -> (StatusCode, String, Vec<String>) {
    let fx = tdh::Fixture::setup("local", "generic")
        .await
        .expect("database required");
    let path = "race/1.0.0/race-1.0.0.bin";
    let original = sha(b"original release bytes A");
    if versioning {
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("versioning");
    }
    let mut other = fx.pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO artifacts (repository_id, name, path, version, size_bytes, \
                                checksum_sha256, content_type, storage_key, is_deleted) \
         VALUES ($1, 'race', $2, '1.0.0', 24, $3, 'application/octet-stream', $2, true)",
    )
    .bind(fx.repo_id)
    .bind(path)
    .bind(&original)
    .execute(&mut *other)
    .await
    .expect("trashed row");
    if meanwhile == Meanwhile::Reclaimed {
        crate::services::release_ledger::purge_deleted_row(&mut other, None, fx.repo_id, path)
            .await
            .expect("reclaim")
            .expect("a row to reclaim");
    }
    let commit_once_waited_for = async move {
        let mut waited = false;
        for _ in 0..200 {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
                 AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
            )
            .fetch_one(&mut *other)
            .await
            .expect("locks");
            if waited {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        other.commit().await.expect("commit");
        waited
    };
    let ((status, body), waited) = tokio::join!(
        fx.chunked_upload(path, payload, serde_json::json!({}), false),
        commit_once_waited_for
    );
    let live = live_rows(&fx.pool, fx.repo_id)
        .await
        .into_iter()
        .map(|(_, _, sum)| sum)
        .collect();
    fx.teardown().await;
    assert!(
        waited,
        "the completion must reach the path while it is held"
    );
    (status, String::from_utf8_lossy(&body).into_owned(), live)
}

#[tokio::test]
async fn a_chunked_upload_does_not_replace_a_release_deleted_since_its_gate() {
    let (a, b): (&[u8], &[u8]) = (b"original release bytes A", b"swapped release bytes B!");
    for meanwhile in [Meanwhile::Trashed, Meanwhile::Reclaimed] {
        let (status, body, live) = chunked_race(meanwhile, b, false).await;
        assert_eq!(status, StatusCode::CONFLICT, "{meanwhile:?}: {body}");
        assert!(live.is_empty(), "{meanwhile:?}: {live:?}");
        assert_eq!(
            body.contains(crate::services::release_ledger::RESERVED_RELEASE_MESSAGE),
            meanwhile == Meanwhile::Reclaimed,
            "{meanwhile:?}: {body}"
        );
        let (status, body, live) = chunked_race(meanwhile, a, false).await;
        assert!(status.is_success(), "{meanwhile:?}, own bytes: {body}");
        assert_eq!(live, [sha(a)], "{meanwhile:?}");
    }
}

/// With artifact versioning on, a path takes new bytes as a new revision, on
/// the chunked route as on the whole-body one.
#[tokio::test]
async fn a_chunked_upload_to_a_versioned_repository_is_not_held_to_a_deleted_release() {
    let b: &[u8] = b"swapped release bytes B!";
    for meanwhile in [Meanwhile::Trashed, Meanwhile::Reclaimed] {
        let (status, body, live) = chunked_race(meanwhile, b, true).await;
        assert!(status.is_success(), "{meanwhile:?}: {body}");
        assert_eq!(live, [sha(b)], "{meanwhile:?}");
    }
}
