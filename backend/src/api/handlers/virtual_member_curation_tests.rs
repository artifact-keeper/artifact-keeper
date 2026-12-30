//! GHSA-hm87-38mh-69vr: a Virtual repository applies the curation rules of
//! each Remote member, as the member itself does, on npm, Cargo, OCI,
//! Maven, NuGet and VS Code.
//!
//! Every request goes through `create_router` with a real `ProxyService` over
//! mock upstreams, so the format handlers and their middleware are the
//! production ones. Curation is off on every Virtual here.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use bytes::Bytes;
use sha2::Digest as _;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::api::handlers::test_db_helpers as tdh;
use crate::api::SharedState;

/// The bearer an anonymous docker client holds after the `/v2/token` round trip.
const ANONYMOUS_TOKEN: &str = "anonymous";
const MANIFEST_MT: &str = "application/vnd.oci.image.manifest.v1+json";

struct Rig {
    pool: sqlx::PgPool,
    state: SharedState,
    user_id: Uuid,
    _cache: tempfile::TempDir,
    repos: Vec<(Uuid, std::path::PathBuf)>,
}

impl Rig {
    async fn new() -> Option<Self> {
        let pool = tdh::try_pool().await?;
        let (user_id, _) = tdh::create_user(&pool).await;
        let cache = tempfile::tempdir().expect("tempdir");
        let dir = cache.path().to_str().expect("utf8").to_string();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), &dir);
        let state = tdh::build_state_with_proxy_and_age_gate(pool.clone(), &dir, proxy);
        Some(Self {
            pool,
            state,
            user_id,
            _cache: cache,
            repos: Vec::new(),
        })
    }

    /// A public Virtual of `format`.
    async fn virt(&mut self, format: &str) -> (Uuid, String) {
        let (id, key, dir) = tdh::create_repo(&self.pool, "virtual", format).await;
        tdh::publish_repo(&self.pool, id).await;
        self.repos.push((id, dir));
        (id, key)
    }

    /// A public Remote of `format` on `upstream`, member of `virt`.
    async fn member(
        &mut self,
        virt: Uuid,
        format: &str,
        upstream: &MockServer,
        priority: i32,
    ) -> (Uuid, String) {
        let (id, key, dir) =
            tdh::attach_remote_member(&self.pool, virt, format, &upstream.uri(), priority).await;
        self.repos.push((id, dir));
        (id, key)
    }

    /// Curation on, default allow, and one rule for `pattern`.
    async fn rule(&self, repo: Uuid, pattern: &str, constraint: &str, action: &str, priority: i32) {
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, curation_default_action = 'allow' \
             WHERE id = $1",
        )
        .bind(repo)
        .execute(&self.pool)
        .await
        .expect("enable curation");
        sqlx::query(
            "INSERT INTO curation_rules (staging_repo_id, package_pattern, version_constraint, \
             architecture, action, priority, reason, created_by) \
             VALUES ($1, $2, $3, '*', $4, $5, 'member rule', $6)",
        )
        .bind(repo)
        .bind(pattern)
        .bind(constraint)
        .bind(action)
        .bind(priority)
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("insert curation rule");
    }

    async fn block(&self, repo: Uuid, pattern: &str) {
        self.rule(repo, pattern, "*", "block", 100).await;
    }

    /// Withhold versions of Remote `repo` younger than 30 days.
    async fn age_gate(&self, repo: Uuid) {
        sqlx::query(
            "UPDATE repositories SET age_gate_enabled = true, age_gate_min_age_days = 30, \
             age_gate_mode = 'upstream_publish_time' WHERE id = $1",
        )
        .bind(repo)
        .execute(&self.pool)
        .await
        .expect("enable the age gate");
    }

    async fn get(&self, uri: String) -> (StatusCode, Bytes) {
        self.send(tdh::get(uri)).await
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, Bytes) {
        tdh::send(crate::api::routes::create_router(self.state.clone()), req).await
    }

    /// An anonymous `/v2` manifest request, as docker makes it.
    async fn manifest(
        &self,
        verb: &str,
        key: &str,
        image: &str,
        reference: &str,
    ) -> (StatusCode, Bytes) {
        self.send(
            Request::builder()
                .method(verb)
                .uri(format!("/v2/{key}/{image}/manifests/{reference}"))
                .header("authorization", format!("Bearer {ANONYMOUS_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
    }

    async fn teardown(self) {
        for (id, dir) in self.repos.iter().rev() {
            for sql in [
                "DELETE FROM curation_rules WHERE staging_repo_id = $1",
                "DELETE FROM age_gate_reviews WHERE repository_id = $1",
                "DELETE FROM proxy_cache_artifacts WHERE repository_id = $1",
                "DELETE FROM oci_tags WHERE repository_id = $1",
                "DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(*id)
                    .execute(&self.pool)
                    .await;
            }
            tdh::cleanup_member_repo(&self.pool, *id, dir).await;
        }
        tdh::cleanup_user(&self.pool, self.user_id).await;
    }
}

fn unique(prefix: &str) -> String {
    format!("{prefix}{}", &Uuid::new_v4().simple().to_string()[..8])
}

fn text(body: &Bytes) -> String {
    String::from_utf8_lossy(body).chars().take(300).collect()
}

fn json(body: &Bytes) -> serde_json::Value {
    serde_json::from_slice(body).unwrap_or_default()
}

async fn mount(server: &MockServer, at: String, body: Vec<u8>, content_type: &str) {
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, content_type))
        .mount(server)
        .await;
}

fn tarball(pkg: &str, version: &str, origin: &str) -> Vec<u8> {
    format!("tgz:{origin}:{pkg}@{version}").into_bytes()
}

/// Serve `pkg` with `versions` from an npm upstream named `origin`.
async fn mount_npm(server: &MockServer, pkg: &str, versions: &[&str], origin: &str) {
    mount_npm_dated(server, pkg, versions, origin, serde_json::json!({})).await;
}

/// [`mount_npm`] whose packument carries `time`.
async fn mount_npm_dated(
    server: &MockServer,
    pkg: &str,
    versions: &[&str],
    origin: &str,
    time: serde_json::Value,
) {
    let mut entries = serde_json::Map::new();
    for version in versions {
        entries.insert(
            version.to_string(),
            serde_json::json!({
                "name": pkg, "version": version, "description": origin,
                "dist": { "tarball": format!("{}/{pkg}/-/{pkg}-{version}.tgz", server.uri()) },
            }),
        );
        mount(
            server,
            format!("/{pkg}/-/{pkg}-{version}.tgz"),
            tarball(pkg, version, origin),
            "application/gzip",
        )
        .await;
    }
    let packument = serde_json::json!({
        "name": pkg,
        "dist-tags": { "latest": versions[versions.len() - 1] },
        "versions": entries,
        "time": time,
    });
    mount(
        server,
        format!("/{pkg}"),
        packument.to_string().into_bytes(),
        "application/json",
    )
    .await;
}

fn npm_tgz(key: &str, pkg: &str, version: &str) -> String {
    format!("/npm/{key}/{pkg}/-/{pkg}-{version}.tgz")
}

fn crate_bytes(name: &str, version: &str, origin: &str) -> Vec<u8> {
    format!("crate:{origin}:{name}@{version}").into_bytes()
}

/// Serve crate `name` with `versions` from a Cargo upstream named `origin`.
async fn mount_cargo(server: &MockServer, name: &str, versions: &[&str], origin: &str) {
    mount_cargo_dated(server, name, versions, origin, serde_json::json!({})).await;
}

/// [`mount_cargo`] whose index lines carry the `pubtime` that `time` gives
/// their version.
async fn mount_cargo_dated(
    server: &MockServer,
    name: &str,
    versions: &[&str],
    origin: &str,
    time: serde_json::Value,
) {
    let mut lines = Vec::new();
    for version in versions {
        let body = crate_bytes(name, version, origin);
        let mut line = serde_json::json!({
            "name": name, "vers": version, "deps": [], "features": {}, "yanked": false,
            "cksum": hex::encode(sha2::Sha256::digest(&body)),
        });
        if let Some(pubtime) = time.get(*version) {
            line["pubtime"] = pubtime.clone();
        }
        lines.push(line.to_string());
        mount(
            server,
            format!("/api/v1/crates/{name}/{version}/download"),
            body,
            "application/x-tar",
        )
        .await;
    }
    mount(
        server,
        format!("/{}/{}/{name}", &name[..2], &name[2..4]),
        lines.join("\n").into_bytes(),
        "text/plain",
    )
    .await;
}

fn crate_dl(key: &str, name: &str, version: &str) -> String {
    format!("/cargo/{key}/api/v1/crates/{name}/{version}/download")
}

fn crate_index(key: &str, name: &str) -> String {
    format!("/cargo/{key}/{}/{}/{name}", &name[..2], &name[2..4])
}

fn index_versions(body: &Bytes) -> Vec<String> {
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|entry| entry["vers"].as_str().map(str::to_string))
        .collect()
}

/// Serve `image:v1` from an OCI upstream; returns the manifest bytes and digest.
async fn mount_image(server: &MockServer, image: &str, origin: &str) -> (Vec<u8>, String) {
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MT,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{}", "a".repeat(64)), "size": 2,
        },
        "layers": [],
        "annotations": { "origin": origin, "image": image },
    })
    .to_string()
    .into_bytes();
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&manifest)));
    for reference in ["v1", digest.as_str()] {
        for prefix in ["", "library/"] {
            mount(
                server,
                format!("/v2/{prefix}{image}/manifests/{reference}"),
                manifest.clone(),
                MANIFEST_MT,
            )
            .await;
        }
    }
    (manifest, digest)
}

/// The Remote refuses the blocked package and so does the Virtual over it; an
/// allowed package on the same member is served, and a Virtual whose member
/// has no rules serves the same name.
#[tokio::test]
async fn npm_virtual_refuses_a_tarball_its_member_blocks() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let (blocked, allowed) = (unique("curblk"), unique("curok"));
    let upstream = MockServer::start().await;
    mount_npm(&upstream, &blocked, &["1.0.0"], "a").await;
    mount_npm(&upstream, &allowed, &["1.0.0"], "a").await;
    let (virt, virt_key) = rig.virt("npm").await;
    let (remote, remote_key) = rig.member(virt, "npm", &upstream, 1).await;
    rig.block(remote, &blocked).await;
    let (open_virt, open_key) = rig.virt("npm").await;
    rig.member(open_virt, "npm", &upstream, 1).await;

    let direct = rig.get(npm_tgz(&remote_key, &blocked, "1.0.0")).await;
    let via = rig.get(npm_tgz(&virt_key, &blocked, "1.0.0")).await;
    let listing = rig.get(format!("/npm/{virt_key}/{blocked}")).await;
    let ok = rig.get(npm_tgz(&virt_key, &allowed, "1.0.0")).await;
    let ok_listing = rig.get(format!("/npm/{virt_key}/{allowed}")).await;
    let open = rig.get(npm_tgz(&open_key, &blocked, "1.0.0")).await;
    let open_listing = rig.get(format!("/npm/{open_key}/{blocked}")).await;
    rig.teardown().await;

    assert_eq!(
        direct.0,
        StatusCode::FORBIDDEN,
        "control: {}",
        text(&direct.1)
    );
    assert_eq!(ok.0, StatusCode::OK, "control: {}", text(&ok.1));
    assert_eq!(&ok.1[..], &tarball(&allowed, "1.0.0", "a")[..]);
    assert!(json(&ok_listing.1)["versions"]["1.0.0"].is_object());
    assert_eq!(open.0, StatusCode::OK, "control: {}", text(&open.1));
    assert!(json(&open_listing.1)["versions"]["1.0.0"].is_object());
    assert_eq!(via.0, StatusCode::FORBIDDEN, "Virtual: {}", text(&via.1));
    assert_eq!(json(&via.1)["error"], "curation_blocked");
    assert_eq!(listing.0, StatusCode::NOT_FOUND, "{}", text(&listing.1));
}

/// Version rules decide per version on both legs, and a rule added after the
/// packument was served applies to the next request (no cached listing).
#[tokio::test]
async fn npm_virtual_applies_member_version_rules_to_listing_and_tarball() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let pkg = unique("curver");
    let upstream = MockServer::start().await;
    mount_npm(&upstream, &pkg, &["1.0.0", "1.5.0", "2.0.0"], "a").await;
    let (virt, virt_key) = rig.virt("npm").await;
    let (remote, _) = rig.member(virt, "npm", &upstream, 1).await;

    let before = rig.get(format!("/npm/{virt_key}/{pkg}")).await;
    // Allow the 1.x line, block everything else.
    rig.rule(remote, &pkg, "< 2.0.0", "allow", 10).await;
    rig.block(remote, &pkg).await;
    let after = rig.get(format!("/npm/{virt_key}/{pkg}")).await;
    let version_doc = rig.get(format!("/npm/{virt_key}/{pkg}/2.0.0")).await;
    let old = rig.get(npm_tgz(&virt_key, &pkg, "1.5.0")).await;
    let new = rig.get(npm_tgz(&virt_key, &pkg, "2.0.0")).await;
    rig.teardown().await;

    assert_eq!(json(&before.1)["dist-tags"]["latest"], "2.0.0", "control");
    assert_eq!(old.0, StatusCode::OK, "control: {}", text(&old.1));
    assert_eq!(new.0, StatusCode::FORBIDDEN, "{}", text(&new.1));
    let after = json(&after.1);
    assert!(after["versions"]["1.5.0"].is_object(), "{after}");
    assert!(after["versions"]["2.0.0"].is_null(), "{after}");
    assert_eq!(after["dist-tags"]["latest"], "1.5.0", "{after}");
    assert!(!version_doc.0.is_success(), "{}", text(&version_doc.1));
}

/// A blocked member is passed over: a sibling that does not block the package
/// serves it, and the listing describes that sibling's version.
#[tokio::test]
async fn npm_virtual_serves_from_a_sibling_that_does_not_block() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let pkg = unique("cursib");
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_npm(&first, &pkg, &["1.0.0"], "first").await;
    mount_npm(&second, &pkg, &["1.0.0"], "second").await;
    let (virt, virt_key) = rig.virt("npm").await;
    let (curated, _) = rig.member(virt, "npm", &first, 1).await;
    rig.member(virt, "npm", &second, 2).await;
    rig.block(curated, &pkg).await;

    let listing = rig.get(format!("/npm/{virt_key}/{pkg}")).await;
    let got = rig.get(npm_tgz(&virt_key, &pkg, "1.0.0")).await;
    rig.teardown().await;

    assert_eq!(got.0, StatusCode::OK, "{}", text(&got.1));
    assert_eq!(text(&got.1), format!("tgz:second:{pkg}@1.0.0"));
    assert_eq!(
        json(&listing.1)["versions"]["1.0.0"]["description"],
        "second"
    );
}

/// 1.0.0 published years ago, 2.0.0 today.
fn old_and_young() -> serde_json::Value {
    let today = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    serde_json::json!({ "1.0.0": "2015-06-01T00:00:00Z", "2.0.0": today })
}

fn assert_too_young(what: &str, (status, body): &(StatusCode, Bytes)) {
    assert_eq!(status.as_u16(), 451, "{what}: {}", text(body));
    assert_eq!(json(body)["error"], "age_gate_blocked", "{what}");
}

/// A member that both gates by age and blocks the package keeps its veto over
/// a version that is too young: no sibling serves it. A version old enough
/// comes from the sibling.
#[tokio::test]
async fn npm_member_age_gate_decides_before_its_curation_rule() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let pkg = unique("curage");
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_npm_dated(&first, &pkg, &["1.0.0", "2.0.0"], "first", old_and_young()).await;
    mount_npm(&second, &pkg, &["1.0.0", "2.0.0"], "second").await;
    let (virt, virt_key) = rig.virt("npm").await;
    let (strict, _) = rig.member(virt, "npm", &first, 1).await;
    rig.member(virt, "npm", &second, 2).await;
    rig.age_gate(strict).await;

    let gated = rig.get(npm_tgz(&virt_key, &pkg, "2.0.0")).await;
    rig.block(strict, &pkg).await;
    let both = rig.get(npm_tgz(&virt_key, &pkg, "2.0.0")).await;
    let old = rig.get(npm_tgz(&virt_key, &pkg, "1.0.0")).await;
    rig.teardown().await;

    assert_too_young("control: the age gate alone", &gated);
    assert_too_young("age gate and block rule", &both);
    assert_eq!(old.0, StatusCode::OK, "{}", text(&old.1));
    assert_eq!(text(&old.1), format!("tgz:second:{pkg}@1.0.0"));
}

/// A gated member answers a version that is too young with its newest old
/// enough one. When its own rule blocks the package it hands out neither.
#[tokio::test]
async fn npm_member_that_blocks_the_package_serves_no_older_version() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let pkg = unique("curlkg");
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_npm_dated(&first, &pkg, &["1.0.0", "2.0.0"], "first", old_and_young()).await;
    mount_npm(&second, &pkg, &["1.0.0", "2.0.0"], "second").await;
    let (virt, virt_key) = rig.virt("npm").await;
    let (strict, strict_key) = rig.member(virt, "npm", &first, 1).await;
    let strict_dir = rig.repos.last().expect("the member").1.clone();
    rig.member(virt, "npm", &second, 2).await;
    rig.age_gate(strict).await;
    let older = tarball(&pkg, "1.0.0", "first");
    tdh::seed_artifact_with_checksum(
        &rig.state,
        &rig.pool,
        &tdh::make_repo_info(strict, &strict_key, &strict_dir, "remote", None),
        &format!("older/{}", Uuid::new_v4()),
        &format!("{pkg}/-/{pkg}-1.0.0.tgz"),
        &pkg,
        "1.0.0",
        "application/gzip",
        Bytes::from(older.clone()),
        rig.user_id,
        &hex::encode(sha2::Sha256::digest(&older)),
    )
    .await;

    let substitute = rig.get(npm_tgz(&virt_key, &pkg, "2.0.0")).await;
    rig.block(strict, &pkg).await;
    let blocked = rig.get(npm_tgz(&virt_key, &pkg, "2.0.0")).await;
    rig.teardown().await;

    assert_eq!(
        substitute.0,
        StatusCode::OK,
        "control: {}",
        text(&substitute.1)
    );
    assert_eq!(&substitute.1[..], &older[..], "control: the older version");
    assert_too_young("age gate and block rule", &blocked);
    assert_eq!(json(&blocked.1)["requested_age_days"], 0);
}

#[tokio::test]
async fn cargo_virtual_refuses_a_crate_its_member_blocks() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let (blocked, allowed) = (unique("curblk"), unique("curok"));
    let upstream = MockServer::start().await;
    mount_cargo(&upstream, &blocked, &["1.0.0"], "a").await;
    mount_cargo(&upstream, &allowed, &["1.0.0"], "a").await;
    let (virt, virt_key) = rig.virt("cargo").await;
    let (remote, remote_key) = rig.member(virt, "cargo", &upstream, 1).await;
    rig.block(remote, &blocked).await;
    let (open_virt, open_key) = rig.virt("cargo").await;
    rig.member(open_virt, "cargo", &upstream, 1).await;

    let direct = rig.get(crate_dl(&remote_key, &blocked, "1.0.0")).await;
    let via = rig.get(crate_dl(&virt_key, &blocked, "1.0.0")).await;
    let listing = rig.get(crate_index(&virt_key, &blocked)).await;
    let ok = rig.get(crate_dl(&virt_key, &allowed, "1.0.0")).await;
    let ok_listing = rig.get(crate_index(&virt_key, &allowed)).await;
    let open = rig.get(crate_dl(&open_key, &blocked, "1.0.0")).await;
    let open_listing = rig.get(crate_index(&open_key, &blocked)).await;
    rig.teardown().await;

    assert_eq!(
        direct.0,
        StatusCode::FORBIDDEN,
        "control: {}",
        text(&direct.1)
    );
    assert_eq!(ok.0, StatusCode::OK, "control: {}", text(&ok.1));
    assert_eq!(&ok.1[..], &crate_bytes(&allowed, "1.0.0", "a")[..]);
    assert_eq!(index_versions(&ok_listing.1), ["1.0.0"], "control");
    assert_eq!(open.0, StatusCode::OK, "control: {}", text(&open.1));
    assert_eq!(index_versions(&open_listing.1), ["1.0.0"], "control");
    assert_eq!(via.0, StatusCode::FORBIDDEN, "Virtual: {}", text(&via.1));
    assert_eq!(json(&via.1)["error"], "curation_blocked");
    assert_eq!(listing.0, StatusCode::NOT_FOUND, "{}", text(&listing.1));
}

/// Version rules decide per version, a rule added after the index was served
/// applies at once, and a sibling that does not block still contributes.
#[tokio::test]
async fn cargo_virtual_applies_member_version_rules_and_falls_to_a_sibling() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let name = unique("curver");
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_cargo(&first, &name, &["1.0.0", "2.0.0"], "first").await;
    mount_cargo(&second, &name, &["1.0.0"], "second").await;
    let (virt, virt_key) = rig.virt("cargo").await;
    let (curated, _) = rig.member(virt, "cargo", &first, 1).await;

    let before = rig.get(crate_index(&virt_key, &name)).await;
    rig.rule(curated, &name, "< 2.0.0", "block", 10).await;
    let after = rig.get(crate_index(&virt_key, &name)).await;
    let blocked = rig.get(crate_dl(&virt_key, &name, "1.0.0")).await;
    let allowed = rig.get(crate_dl(&virt_key, &name, "2.0.0")).await;
    rig.member(virt, "cargo", &second, 2).await;
    let both = rig.get(crate_index(&virt_key, &name)).await;
    let sibling = rig.get(crate_dl(&virt_key, &name, "1.0.0")).await;
    rig.teardown().await;

    assert_eq!(index_versions(&before.1), ["1.0.0", "2.0.0"], "control");
    assert_eq!(allowed.0, StatusCode::OK, "control: {}", text(&allowed.1));
    assert_eq!(index_versions(&after.1), ["2.0.0"]);
    assert_eq!(blocked.0, StatusCode::FORBIDDEN, "{}", text(&blocked.1));
    assert_eq!(index_versions(&both.1), ["2.0.0", "1.0.0"]);
    assert_eq!(sibling.0, StatusCode::OK, "{}", text(&sibling.1));
    assert_eq!(text(&sibling.1), format!("crate:second:{name}@1.0.0"));
}

/// The Cargo half of [`npm_member_age_gate_decides_before_its_curation_rule`].
#[tokio::test]
async fn cargo_member_age_gate_decides_before_its_curation_rule() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let name = unique("curage");
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_cargo_dated(&first, &name, &["1.0.0", "2.0.0"], "first", old_and_young()).await;
    mount_cargo(&second, &name, &["1.0.0", "2.0.0"], "second").await;
    let (virt, virt_key) = rig.virt("cargo").await;
    let (strict, _) = rig.member(virt, "cargo", &first, 1).await;
    rig.member(virt, "cargo", &second, 2).await;
    rig.age_gate(strict).await;

    let gated = rig.get(crate_dl(&virt_key, &name, "2.0.0")).await;
    rig.block(strict, &name).await;
    let both = rig.get(crate_dl(&virt_key, &name, "2.0.0")).await;
    let old = rig.get(crate_dl(&virt_key, &name, "1.0.0")).await;
    rig.teardown().await;

    assert_too_young("control: the age gate alone", &gated);
    assert_too_young("age gate and block rule", &both);
    assert_eq!(old.0, StatusCode::OK, "{}", text(&old.1));
    assert_eq!(text(&old.1), format!("crate:second:{name}@1.0.0"));
}

/// GET and HEAD of a manifest, by tag and by digest, follow the member's
/// rules and answer the OCI error envelope.
#[tokio::test]
async fn oci_virtual_refuses_a_manifest_its_member_blocks() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let (blocked, allowed) = (unique("curblk"), unique("curok"));
    let upstream = MockServer::start().await;
    let (_, digest) = mount_image(&upstream, &blocked, "a").await;
    let (allowed_manifest, _) = mount_image(&upstream, &allowed, "a").await;
    let (virt, virt_key) = rig.virt("docker").await;
    let (remote, remote_key) = rig.member(virt, "docker", &upstream, 1).await;
    rig.block(remote, &blocked).await;
    let (open_virt, open_key) = rig.virt("docker").await;
    rig.member(open_virt, "docker", &upstream, 1).await;

    let direct = rig.manifest("GET", &remote_key, &blocked, "v1").await;
    let direct_head = rig.manifest("HEAD", &remote_key, &blocked, "v1").await;
    let ok = rig.manifest("GET", &virt_key, &allowed, "v1").await;
    let open = rig.manifest("GET", &open_key, &blocked, "v1").await;
    let mut via = Vec::new();
    for reference in ["v1", digest.as_str()] {
        for verb in ["HEAD", "GET"] {
            let (status, body) = rig.manifest(verb, &virt_key, &blocked, reference).await;
            via.push((verb, reference.to_string(), status, body));
        }
    }
    rig.teardown().await;

    assert_eq!(
        direct.0,
        StatusCode::FORBIDDEN,
        "control: {}",
        text(&direct.1)
    );
    assert_eq!(direct_head.0, StatusCode::FORBIDDEN, "control");
    assert_eq!(ok.0, StatusCode::OK, "control: {}", text(&ok.1));
    assert_eq!(&ok.1[..], &allowed_manifest[..], "control");
    assert_eq!(open.0, StatusCode::OK, "control: {}", text(&open.1));
    let served: Vec<_> = via
        .iter()
        .filter(|(_, _, status, _)| *status != StatusCode::FORBIDDEN)
        .map(|(verb, reference, status, _)| format!("{verb} {reference} -> {status}"))
        .collect();
    assert!(served.is_empty(), "served through the Virtual: {served:?}");
    for (verb, _, _, body) in &via {
        if *verb == "GET" {
            assert_eq!(json(body)["errors"][0]["code"], "DENIED", "{}", text(body));
        }
    }
}

/// A blocked member is passed over for a sibling's image, and lifting the
/// rule takes effect at once: the narrowed walk's miss is not remembered.
#[tokio::test]
async fn oci_virtual_falls_to_a_sibling_and_does_not_remember_a_narrowed_miss() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let (shared, only_first) = (unique("cursib"), unique("curone"));
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_image(&first, &shared, "first").await;
    mount_image(&first, &only_first, "first").await;
    let (second_manifest, _) = mount_image(&second, &shared, "second").await;
    let (virt, virt_key) = rig.virt("docker").await;
    let (curated, _) = rig.member(virt, "docker", &first, 1).await;
    rig.member(virt, "docker", &second, 2).await;
    rig.block(curated, "cur*").await;

    let sibling = rig.manifest("GET", &virt_key, &shared, "v1").await;
    let miss = rig.manifest("GET", &virt_key, &only_first, "v1").await;
    sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
        .bind(curated)
        .execute(&rig.pool)
        .await
        .expect("lift the rule");
    let lifted = rig.manifest("GET", &virt_key, &only_first, "v1").await;
    rig.teardown().await;

    assert_eq!(sibling.0, StatusCode::OK, "{}", text(&sibling.1));
    assert_eq!(&sibling.1[..], &second_manifest[..]);
    assert_eq!(miss.0, StatusCode::NOT_FOUND, "{}", text(&miss.1));
    assert_eq!(lifted.0, StatusCode::OK, "{}", text(&lifted.1));
}

/// Curation describes what may be pulled from upstream: a hosted member's own
/// package is served even when a Remote sibling's rule matches its name.
#[tokio::test]
async fn npm_virtual_member_rules_do_not_touch_a_hosted_member() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let pkg = unique("curhost");
    let upstream = MockServer::start().await;
    mount_npm(&upstream, &pkg, &["1.0.0"], "upstream").await;
    let (virt, virt_key) = rig.virt("npm").await;
    let (remote, _) = rig.member(virt, "npm", &upstream, 1).await;
    rig.block(remote, &pkg).await;
    let (local, local_key, local_dir) = tdh::create_repo(&rig.pool, "local", "npm").await;
    tdh::publish_repo(&rig.pool, local).await;
    tdh::link_virtual_member(&rig.pool, virt, local, 2).await;
    rig.repos.push((local, local_dir.clone()));
    let hosted = tarball(&pkg, "1.0.0", "hosted");
    let info = tdh::make_repo_info(local, &local_key, &local_dir, "local", None);
    let at = format!("{pkg}/1.0.0/{pkg}-1.0.0.tgz");
    tdh::seed_artifact_with_checksum(
        &rig.state,
        &rig.pool,
        &info,
        &at,
        &at,
        &pkg,
        "1.0.0",
        "application/gzip",
        Bytes::from(hosted.clone()),
        rig.user_id,
        &hex::encode(sha2::Sha256::digest(&hosted)),
    )
    .await;

    let got = rig.get(npm_tgz(&virt_key, &pkg, "1.0.0")).await;
    rig.teardown().await;

    assert_eq!(got.0, StatusCode::OK, "{}", text(&got.1));
    assert_eq!(&got.1[..], &hosted[..]);
}

/// A format whose Virtual walk is checked by [`member_rule_holds`].
struct FileFormat {
    format: &'static str,
    /// The name a curation rule matches for package `name`.
    rule_name: fn(&str) -> String,
    /// Where the upstream keeps version 1.0.0 of `name`.
    upstream_path: fn(&str) -> String,
    /// The download URLs of that file on repository `key`, for `(key, name)`.
    routes: fn(&str, &str) -> Vec<String>,
}

/// Serve version 1.0.0 of `name` from an upstream named `origin`.
async fn mount_file(server: &MockServer, case: &FileFormat, name: &str, origin: &str) {
    if case.format == "nuget" {
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [{
                "@id": format!("{}/flat/", server.uri()), "@type": "PackageBaseAddress/3.0.0",
            }],
        });
        mount(
            server,
            "/index.json".to_string(),
            index.to_string().into_bytes(),
            "application/json",
        )
        .await;
    }
    mount(
        server,
        (case.upstream_path)(name),
        format!("file:{origin}:{name}").into_bytes(),
        "application/octet-stream",
    )
    .await;
}

/// On every route of `case`: the Remote and the Virtual over it refuse the
/// blocked package, scanned or not; an allowed package is served, a Virtual
/// whose member has no rules serves the same name, and a sibling that does not
/// block it serves its own copy.
async fn member_rule_holds(case: FileFormat) {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let (blocked, allowed) = (unique("curblk"), unique("curok"));
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    mount_file(&first, &case, &blocked, "first").await;
    mount_file(&first, &case, &allowed, "first").await;
    mount_file(&second, &case, &blocked, "second").await;
    let (virt, virt_key) = rig.virt(case.format).await;
    let (remote, remote_key) = rig.member(virt, case.format, &first, 1).await;
    rig.block(remote, &(case.rule_name)(&blocked)).await;
    let (open_virt, open_key) = rig.virt(case.format).await;
    rig.member(open_virt, case.format, &first, 1).await;
    let (pair, pair_key) = rig.virt(case.format).await;
    tdh::link_virtual_member(&rig.pool, pair, remote, 1).await;
    rig.member(pair, case.format, &second, 2).await;

    let on = |key: &str, name: &str| (case.routes)(key, name);
    let mut answers = Vec::new();
    for (i, uri) in on(&virt_key, &blocked).into_iter().enumerate() {
        let direct = rig.get(on(&remote_key, &blocked).remove(i)).await;
        let ok = rig.get(on(&virt_key, &allowed).remove(i)).await;
        let open = rig.get(on(&open_key, &blocked).remove(i)).await;
        let via = rig.get(uri.clone()).await;
        let sibling = rig.get(on(&pair_key, &blocked).remove(i)).await;
        answers.push((uri, direct, ok, open, via, sibling));
    }
    tdh::enable_proxy_scan(&rig.pool, remote, "fail_open").await;
    let mut scanned = Vec::new();
    for uri in on(&virt_key, &blocked) {
        scanned.push((uri.clone(), rig.get(uri).await));
    }
    rig.teardown().await;

    for (uri, direct, ok, open, via, sibling) in answers {
        assert_eq!(direct.0, StatusCode::FORBIDDEN, "control: {uri}");
        assert_eq!(
            (ok.0, text(&ok.1)),
            (StatusCode::OK, format!("file:first:{allowed}")),
            "control: {uri}"
        );
        assert_eq!(
            (open.0, text(&open.1)),
            (StatusCode::OK, format!("file:first:{blocked}")),
            "control: {uri}"
        );
        assert_eq!(via.0, StatusCode::FORBIDDEN, "{uri}: {}", text(&via.1));
        assert_eq!(json(&via.1)["error"], "curation_blocked", "{uri}");
        assert_eq!(
            (sibling.0, text(&sibling.1)),
            (StatusCode::OK, format!("file:second:{blocked}")),
            "sibling: {uri}"
        );
    }
    for (uri, got) in scanned {
        assert_eq!(got.0, StatusCode::FORBIDDEN, "{uri}: {}", text(&got.1));
        assert_eq!(json(&got.1)["error"], "curation_blocked", "scanned: {uri}");
    }
}

#[tokio::test]
async fn maven_virtual_applies_its_members_rules() {
    member_rule_holds(FileFormat {
        format: "maven",
        rule_name: |name| format!("com.acme:{name}"),
        upstream_path: |name| format!("/com/acme/{name}/1.0.0/{name}-1.0.0.jar"),
        routes: |key, name| {
            vec![format!(
                "/maven/{key}/com/acme/{name}/1.0.0/{name}-1.0.0.jar"
            )]
        },
    })
    .await;
}

#[tokio::test]
async fn nuget_virtual_applies_its_members_rules_on_v3_and_v2() {
    member_rule_holds(FileFormat {
        format: "nuget",
        rule_name: |name| name.to_string(),
        upstream_path: |name| format!("/flat/{name}/1.0.0/{name}.1.0.0.nupkg"),
        routes: |key, name| {
            vec![
                format!("/nuget/{key}/v3/flatcontainer/{name}/1.0.0/{name}.1.0.0.nupkg"),
                format!("/nuget/{key}/v2/package/{name}/1.0.0"),
            ]
        },
    })
    .await;
}

#[tokio::test]
async fn vscode_virtual_applies_its_members_rules_on_the_legacy_route() {
    member_rule_holds(FileFormat {
        format: "vscode",
        rule_name: |name| format!("acme.{name}"),
        upstream_path: |name| format!("/extensions/acme/{name}/1.0.0/download"),
        routes: |key, name| {
            vec![format!(
                "/vscode/{key}/extensions/acme/{name}/1.0.0/download"
            )]
        },
    })
    .await;
}

/// A Virtual whose members are one the age gate keeps out and others whose
/// curation blocks the extension: the answer is the block, in either order and
/// scanned or not, and no upstream is asked. The gated member alone is the
/// control, with its own answer.
#[tokio::test]
async fn vscode_virtual_with_a_gated_and_blocked_members_answers_the_block() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let name = unique("gatedblk");
    let upstream = MockServer::start().await;
    mount(
        &upstream,
        format!("/extensions/acme/{name}/1.0.0/download"),
        b"vsix".to_vec(),
        "application/octet-stream",
    )
    .await;
    let (gated_only, gated_only_key) = rig.virt("vscode").await;
    let (gated, _) = rig.member(gated_only, "vscode", &upstream, 1).await;
    rig.age_gate(gated).await;
    let (first, first_key) = rig.virt("vscode").await;
    let (last, last_key) = rig.virt("vscode").await;
    tdh::link_virtual_member(&rig.pool, first, gated, 1).await;
    tdh::link_virtual_member(&rig.pool, last, gated, 9).await;
    for priority in [2, 3] {
        let (blocked, _) = rig.member(first, "vscode", &upstream, priority).await;
        rig.block(blocked, &format!("acme.{name}")).await;
        tdh::link_virtual_member(&rig.pool, last, blocked, priority).await;
        if priority == 3 {
            tdh::enable_proxy_scan(&rig.pool, blocked, "fail_open").await;
        }
    }

    let uri = |key: &str| format!("/vscode/{key}/extensions/acme/{name}/1.0.0/download");
    let control = rig.get(uri(&gated_only_key)).await;
    let mut answers = Vec::new();
    for (order, key) in [("gated first", &first_key), ("gated last", &last_key)] {
        answers.push((order, rig.get(uri(key)).await));
    }
    let asked = upstream.received_requests().await.unwrap_or_default().len();
    rig.teardown().await;

    assert_eq!(control.0, StatusCode::SERVICE_UNAVAILABLE, "control");
    assert_eq!(json(&control.1)["error"], "age_gate_unavailable", "control");
    for (order, got) in answers {
        assert_eq!(got.0, StatusCode::FORBIDDEN, "{order}: {}", text(&got.1));
        assert_eq!(json(&got.1)["error"], "curation_blocked", "{order}");
    }
    assert_eq!(asked, 0, "no upstream was asked");
}

/// A checksum and a signature come from the member that may serve the file:
/// the sibling's, not the blocked member's, and none when no member may.
#[tokio::test]
async fn maven_virtual_takes_sidecars_from_a_member_that_may_serve_the_file() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let name = unique("curside");
    let jar = format!("com/acme/{name}/1.0.0/{name}-1.0.0.jar");
    let (first, second) = (MockServer::start().await, MockServer::start().await);
    for (server, origin) in [(&first, "first"), (&second, "second")] {
        for suffix in ["", ".sha1", ".asc"] {
            mount(
                server,
                format!("/{jar}{suffix}"),
                format!("{origin}{suffix}").into_bytes(),
                "text/plain",
            )
            .await;
        }
    }
    let (virt, virt_key) = rig.virt("maven").await;
    let (curated, _) = rig.member(virt, "maven", &first, 1).await;
    rig.block(curated, &format!("com.acme:{name}")).await;
    let (pair, pair_key) = rig.virt("maven").await;
    tdh::link_virtual_member(&rig.pool, pair, curated, 1).await;
    rig.member(pair, "maven", &second, 2).await;

    let mut got = Vec::new();
    for suffix in ["", ".sha1", ".asc"] {
        let sibling = rig.get(format!("/maven/{pair_key}/{jar}{suffix}")).await;
        let alone = rig.get(format!("/maven/{virt_key}/{jar}{suffix}")).await;
        got.push((suffix, sibling, alone));
    }
    rig.teardown().await;

    for (suffix, sibling, alone) in got {
        assert_eq!(sibling.0, StatusCode::OK, "{suffix}: {}", text(&sibling.1));
        assert_eq!(text(&sibling.1), format!("second{suffix}"));
        assert_eq!(alone.0, StatusCode::FORBIDDEN, "{suffix}");
    }
}

/// A Docker Hub member's rule on either spelling of an official image refuses
/// both through the Virtual. The rule decides, so no upstream is asked; the
/// host does not exist, so a request that should not be made reaches nobody.
#[tokio::test]
async fn oci_virtual_applies_a_docker_hub_members_rule_to_both_spellings() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let upstream = MockServer::start().await;
    let mut got = Vec::new();
    for prefix in ["", "library/"] {
        let image = unique("curhub");
        let (virt, virt_key) = rig.virt("docker").await;
        let (remote, _) = rig.member(virt, "docker", &upstream, 1).await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind("https://ak-curation-test.docker.io")
            .bind(remote)
            .execute(&rig.pool)
            .await
            .expect("point the member at Docker Hub");
        rig.block(remote, &format!("{prefix}{image}")).await;
        for asked in [image.clone(), format!("library/{image}")] {
            let answer = rig.manifest("GET", &virt_key, &asked, "v1").await;
            got.push((format!("rule {prefix}{image}, asked {asked}"), answer));
        }
    }
    rig.teardown().await;

    for (what, (status, body)) in got {
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {}", text(&body));
    }
}
