//! GHSA-7vf3-p4qg-c9fv: an image a curation rule blocks on a Remote or Virtual
//! repository is not readable by digest under another image name, neither its
//! cached manifest nor its layers.

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A Remote on a wiremock upstream that has cached `blocked/img` and
/// `allowed/img`. The two images share one layer.
struct Rig {
    fx: tdh::Fixture,
    state: SharedState,
    upstream: MockServer,
    bearer: String,
    manifest: Bytes,
    digest: String,
    own: Bytes,
    own_layer: String,
    shared_layer: String,
    warm: Vec<StatusCode>,
}

impl Rig {
    async fn setup() -> Option<Self> {
        let fx = tdh::Fixture::setup("remote", "docker").await?;
        let upstream = MockServer::start().await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("point the Remote at the mock upstream");
        tdh::grant_repo_actions(&fx.pool, fx.repo_id, fx.user_id, &["read"]).await;
        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage, proxy);
        let bearer = tdh::bearer_for(&state, fx.user_id).await;

        let shared = Bytes::from(format!("shared-{}", Uuid::new_v4()));
        let own = Bytes::from(format!("own-{}", Uuid::new_v4()));
        let other = Bytes::from(format!("other-{}", Uuid::new_v4()));
        let manifest = image_manifest(&[&own, &shared]);
        let allowed = image_manifest(&[&other, &shared]);
        let mut rig = Self {
            digest: compute_sha256(&manifest),
            own: own.clone(),
            own_layer: compute_sha256(&own),
            shared_layer: compute_sha256(&shared),
            fx,
            state,
            upstream,
            bearer,
            manifest,
            warm: Vec::new(),
        };
        let manifest = rig.manifest.clone();
        rig.mount("blocked/img/manifests/v1", &manifest).await;
        rig.mount("allowed/img/manifests/v1", &allowed).await;
        rig.cache_blob(&own).await;
        rig.cache_blob(&shared).await;
        let key = rig.fx.repo_key.clone();
        for route in [
            "blocked/img/manifests/v1".to_string(),
            "allowed/img/manifests/v1".to_string(),
            format!("blocked/img/blobs/{}", rig.own_layer),
            format!("blocked/img/blobs/{}", rig.shared_layer),
        ] {
            let status = rig.send(Method::GET, &key, &route).await;
            rig.warm.push(status);
        }
        Some(rig)
    }

    /// Hold a layer locally, as the Remote does once a pull has cached it.
    async fn cache_blob(&self, bytes: &Bytes) {
        let digest = compute_sha256(bytes);
        let key = blob_storage_key(&digest);
        self.state
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: self.fx.storage_dir.to_string_lossy().into_owned(),
            })
            .expect("storage")
            .put(&key, bytes.clone())
            .await
            .expect("put blob");
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(self.fx.repo_id)
        .bind(&digest)
        .bind(bytes.len() as i64)
        .bind(&key)
        .execute(&self.fx.pool)
        .await
        .expect("blob row");
    }

    /// Serve a manifest at `/v2/<route>` of the upstream.
    async fn mount(&self, route: &str, manifest: &Bytes) {
        Mock::given(method("GET"))
            .and(path(format!("/v2/{route}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(manifest.to_vec())
                    .insert_header("Content-Type", OCI_IMAGE_MEDIA_TYPE),
            )
            .mount(&self.upstream)
            .await;
    }

    async fn send(&self, verb: Method, repo_key: &str, route: &str) -> StatusCode {
        let request = axum::http::Request::builder()
            .method(verb)
            .uri(format!("/{repo_key}/{route}"))
            .header(AUTHORIZATION, &self.bearer)
            .body(Body::empty())
            .unwrap();
        router(None)
            .with_state(self.state.clone())
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    /// Push an image of one layer to a hosted repository; returns its digest.
    async fn push_hosted(&self, key: &str, image: &str, tag: &str, layer: &Bytes) -> String {
        let manifest = image_manifest(&[layer]);
        let upload = format!(
            "/{key}/{image}/blobs/uploads/?digest={}",
            compute_sha256(layer)
        );
        for (verb, uri, media_type, body) in [
            (
                Method::POST,
                upload,
                "application/octet-stream",
                layer.clone(),
            ),
            (
                Method::PUT,
                format!("/{key}/{image}/manifests/{tag}"),
                OCI_IMAGE_MEDIA_TYPE,
                manifest.clone(),
            ),
        ] {
            let request = axum::http::Request::builder()
                .method(verb)
                .uri(&uri)
                .header(AUTHORIZATION, &self.bearer)
                .header(CONTENT_TYPE, media_type)
                .body(Body::from(body))
                .unwrap();
            let status = router(None)
                .with_state(self.state.clone())
                .oneshot(request)
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::CREATED, "push {uri}");
        }
        compute_sha256(&manifest)
    }

    async fn upstream_was_asked(&self, route: &str) -> bool {
        let wanted = format!("/v2/{route}");
        self.upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|request| request.url.path() == wanted)
    }

    /// Curate `repo_id` with one rule that blocks `blocked/img`.
    async fn block_image_on(&self, repo_id: Uuid) {
        self.add_rule(repo_id, "blocked/img", "block", 10).await;
    }

    /// Curate `repo_id` and add one name rule; the lowest priority goes first.
    async fn add_rule(&self, repo_id: Uuid, pattern: &str, action: &str, priority: i32) {
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, \
             curation_default_action = 'allow' WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&self.fx.pool)
        .await
        .expect("enable curation");
        sqlx::query(
            "INSERT INTO curation_rules \
                 (staging_repo_id, package_pattern, version_constraint, architecture, \
                  action, priority, reason, enabled, created_by) \
             VALUES ($1, $3, '*', '*', $4, $5, 'test rule', true, $2)",
        )
        .bind(repo_id)
        .bind(self.fx.user_id)
        .bind(pattern)
        .bind(action)
        .bind(priority)
        .execute(&self.fx.pool)
        .await
        .expect("insert the rule");
    }

    async fn remove_rules(&self, repo_id: Uuid) {
        let _ = sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
            .bind(repo_id)
            .execute(&self.fx.pool)
            .await;
    }

    /// A Virtual repository over the Remote that the caller can read.
    async fn virtual_over(&self) -> (Uuid, String, std::path::PathBuf) {
        let (id, key, dir) = tdh::create_repo(&self.fx.pool, "virtual", "docker").await;
        tdh::link_virtual_member(&self.fx.pool, id, self.fx.repo_id, 1).await;
        tdh::grant_repo_actions(&self.fx.pool, id, self.fx.user_id, &["read"]).await;
        (id, key, dir)
    }
}

fn image_manifest(layers: &[&Bytes]) -> Bytes {
    let config = Bytes::from(format!("config-{}", Uuid::new_v4()));
    let layers: Vec<serde_json::Value> = layers
        .iter()
        .map(|layer| {
            serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": compute_sha256(layer),
                "size": layer.len(),
            })
        })
        .collect();
    Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": compute_sha256(&config),
                "size": config.len(),
            },
            "layers": layers,
        }))
        .unwrap(),
    )
}

#[tokio::test]
async fn a_blocked_image_is_not_served_by_digest_under_another_name() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let key = rig.fx.repo_key.clone();
    rig.block_image_on(rig.fx.repo_id).await;

    let own = &rig.own_layer;
    let shared = &rig.shared_layer;
    let by_digest = format!("other/name/manifests/{}", rig.digest);
    let blocked_tag = rig
        .send(Method::GET, &key, "blocked/img/manifests/v1")
        .await;
    let blocked_layer = rig
        .send(Method::GET, &key, &format!("blocked/img/blobs/{own}"))
        .await;
    let other_head = rig.send(Method::HEAD, &key, &by_digest).await;
    let other_get = rig.send(Method::GET, &key, &by_digest).await;
    let asked_upstream = rig.upstream_was_asked(&by_digest).await;
    let other_layer = format!("other/name/blobs/{own}");
    let layer_head = rig.send(Method::HEAD, &key, &other_layer).await;
    let layer_get = rig.send(Method::GET, &key, &other_layer).await;

    let allowed_tag = rig
        .send(Method::GET, &key, "allowed/img/manifests/v1")
        .await;
    let allowed_layer = rig
        .send(Method::GET, &key, &format!("allowed/img/blobs/{shared}"))
        .await;
    let shared_layer = rig
        .send(Method::GET, &key, &format!("other/name/blobs/{shared}"))
        .await;
    // The upstream publishes the same manifest under a name no rule blocks.
    let mirrored = format!("mirror/img/manifests/{}", rig.digest);
    rig.mount(&mirrored, &rig.manifest).await;
    let mirror = rig.send(Method::GET, &key, &mirrored).await;

    rig.remove_rules(rig.fx.repo_id).await;
    rig.fx.teardown().await;

    assert_eq!(rig.warm, vec![StatusCode::OK; 4], "control: warm pulls");
    assert_eq!(
        blocked_tag,
        StatusCode::FORBIDDEN,
        "control: blocked by name"
    );
    assert_eq!(allowed_tag, StatusCode::OK, "control: allowed image");
    assert_eq!(allowed_layer, StatusCode::OK, "control: allowed layer");
    assert_eq!(shared_layer, StatusCode::OK, "control: shared layer");
    assert_eq!(mirror, StatusCode::OK, "control: another upstream name");

    assert_ne!(other_get, StatusCode::OK, "manifest GET under another name");
    assert_ne!(
        other_head,
        StatusCode::OK,
        "manifest HEAD under another name"
    );
    assert!(asked_upstream, "the upstream decides for the other name");
    assert_eq!(blocked_layer, StatusCode::FORBIDDEN, "layer, blocked name");
    assert_eq!(layer_get, StatusCode::FORBIDDEN, "layer GET, other name");
    assert_eq!(layer_head, StatusCode::FORBIDDEN, "layer HEAD, other name");
}

/// The rule is on the Remote member; the Virtual itself is not curated.
#[tokio::test]
async fn a_virtual_does_not_serve_what_its_member_blocks_by_digest() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (virtual_id, key, dir) = rig.virtual_over().await;
    rig.block_image_on(rig.fx.repo_id).await;

    let manifest = rig
        .send(
            Method::GET,
            &key,
            &format!("other/name/manifests/{}", rig.digest),
        )
        .await;
    let layer = rig
        .send(
            Method::GET,
            &key,
            &format!("other/name/blobs/{}", rig.own_layer),
        )
        .await;
    let shared = rig
        .send(
            Method::GET,
            &key,
            &format!("allowed/img/blobs/{}", rig.shared_layer),
        )
        .await;

    rig.remove_rules(rig.fx.repo_id).await;
    tdh::cleanup_member_repo(&rig.fx.pool, virtual_id, &dir).await;
    rig.fx.teardown().await;

    assert_eq!(rig.warm, vec![StatusCode::OK; 4], "control: warm pulls");
    assert_eq!(shared, StatusCode::OK, "control: allowed layer");
    assert_ne!(manifest, StatusCode::OK, "manifest through the Virtual");
    assert_eq!(layer, StatusCode::FORBIDDEN, "layer through the Virtual");
}

/// The rule is on the Virtual; the Remote member is not curated.
#[tokio::test]
async fn a_virtual_applies_its_own_rules_to_layers() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (virtual_id, key, dir) = rig.virtual_over().await;
    rig.block_image_on(virtual_id).await;

    let mut layers = Vec::new();
    for image in ["blocked/img", "other/name"] {
        let route = format!("{image}/blobs/{}", rig.own_layer);
        layers.push(rig.send(Method::GET, &key, &route).await);
    }
    let shared = rig
        .send(
            Method::GET,
            &key,
            &format!("allowed/img/blobs/{}", rig.shared_layer),
        )
        .await;
    let direct = rig
        .send(
            Method::GET,
            &rig.fx.repo_key,
            &format!("blocked/img/blobs/{}", rig.own_layer),
        )
        .await;

    rig.remove_rules(virtual_id).await;
    tdh::cleanup_member_repo(&rig.fx.pool, virtual_id, &dir).await;
    rig.fx.teardown().await;

    assert_eq!(rig.warm, vec![StatusCode::OK; 4], "control: warm pulls");
    assert_eq!(shared, StatusCode::OK, "control: allowed layer");
    assert_eq!(direct, StatusCode::OK, "control: the Remote is not curated");
    assert_eq!(layers, vec![StatusCode::FORBIDDEN; 2], "blocked layers");
}

/// A hosted image shares its base layer with the image the Virtual blocks. After
/// its tag moved, the old image is still pulled by digest, layers included.
#[tokio::test]
async fn a_hosted_image_pulled_by_digest_after_its_tag_moved_keeps_its_layers() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (virtual_id, key, dir) = rig.virtual_over().await;
    let pool = &rig.fx.pool;
    let (hosted_id, hosted_key, hosted_dir) = tdh::create_repo(pool, "local", "docker").await;
    tdh::link_virtual_member(pool, virtual_id, hosted_id, 2).await;
    tdh::grant_repo_actions(pool, hosted_id, rig.fx.user_id, &["read", "write"]).await;
    rig.block_image_on(virtual_id).await;

    let old = rig
        .push_hosted(&hosted_key, "team/app", "latest", &rig.own)
        .await;
    let layer = format!("team/app/blobs/{}", rig.own_layer);
    let tagged = rig.send(Method::GET, &key, &layer).await;
    let newer = Bytes::from(format!("newer-{}", Uuid::new_v4()));
    rig.push_hosted(&hosted_key, "team/app", "latest", &newer)
        .await;

    let manifest = rig
        .send(Method::GET, &key, &format!("team/app/manifests/{old}"))
        .await;
    let moved = [
        rig.send(Method::HEAD, &key, &layer).await,
        rig.send(Method::GET, &key, &layer).await,
    ];
    let mut refused = Vec::new();
    for image in ["blocked/img", "other/name"] {
        let route = format!("{image}/blobs/{}", rig.own_layer);
        refused.push(rig.send(Method::GET, &key, &route).await);
    }

    rig.remove_rules(virtual_id).await;
    tdh::cleanup_member_repo(pool, hosted_id, &hosted_dir).await;
    tdh::cleanup_member_repo(pool, virtual_id, &dir).await;
    rig.fx.teardown().await;

    assert_eq!(rig.warm, vec![StatusCode::OK; 4], "control: warm pulls");
    assert_eq!(tagged, StatusCode::OK, "control: while it is tagged");
    assert_eq!(manifest, StatusCode::OK, "control: the manifest");
    assert_eq!(
        refused,
        vec![StatusCode::FORBIDDEN; 2],
        "control: the blocked name, and one that does not hold the layer"
    );
    assert_eq!(moved, [StatusCode::OK; 2], "layer HEAD and GET");
}

/// Without curation a cached digest answers under any name of the repository,
/// so a pull under a second name survives an upstream that is rate limited or
/// down. With curation it still does when a rule allows an image that holds it.
#[tokio::test]
async fn a_cached_digest_is_served_under_a_second_name_without_the_upstream() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (virtual_id, virtual_key, dir) = rig.virtual_over().await;
    let key = rig.fx.repo_key.clone();
    let route = format!("second/name/manifests/{}", rig.digest);
    rig.upstream.reset().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "60"))
        .mount(&rig.upstream)
        .await;

    let mut uncurated = Vec::new();
    for repo_key in [&key, &virtual_key] {
        for verb in [Method::HEAD, Method::GET] {
            uncurated.push(rig.send(verb, repo_key, &route).await);
        }
    }
    rig.add_rule(rig.fx.repo_id, "unrelated/img", "block", 10)
        .await;
    let allowed = rig.send(Method::GET, &key, &route).await;
    let asked = rig.upstream_was_asked(&route).await;
    rig.block_image_on(rig.fx.repo_id).await;
    let blocked = rig.send(Method::GET, &key, &route).await;

    rig.remove_rules(rig.fx.repo_id).await;
    tdh::cleanup_member_repo(&rig.fx.pool, virtual_id, &dir).await;
    rig.fx.teardown().await;

    assert_eq!(rig.warm, vec![StatusCode::OK; 4], "control: warm pulls");
    assert_eq!(uncurated, vec![StatusCode::OK; 4], "curation off");
    assert_eq!(allowed, StatusCode::OK, "curation on, holder allowed");
    assert!(!asked, "the cache answers, the upstream is not asked");
    assert_ne!(blocked, StatusCode::OK, "curation on, holder blocked");
}

/// Docker Hub serves `nginx` and `library/nginx` as one image, so a rule on
/// either spelling covers both. The layers are local: no request reaches
/// Docker Hub.
#[tokio::test]
async fn a_docker_hub_rule_covers_both_spellings_of_an_official_image() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let key = rig.fx.repo_key.clone();
    let repo_id = rig.fx.repo_id;
    let pulls = |name: &'static str| {
        let (rig, key) = (&rig, &key);
        async move {
            let manifest = format!("{name}/manifests/v1");
            let blob = format!("{name}/blobs/{}", rig.own_layer);
            [
                rig.send(Method::GET, key, &manifest).await,
                rig.send(Method::GET, key, &blob).await,
            ]
        }
    };
    for name in ["nginx", "library/nginx"] {
        let route = format!("{name}/manifests/v1");
        rig.mount(&route, &rig.manifest).await;
        rig.send(Method::GET, &key, &route).await;
    }

    // Not Docker Hub: two names, two images.
    rig.add_rule(repo_id, "library/nginx", "block", 10).await;
    let elsewhere = [pulls("nginx").await, pulls("library/nginx").await];

    sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
        .bind("https://registry-1.docker.io")
        .bind(repo_id)
        .execute(&rig.fx.pool)
        .await
        .expect("point the Remote at Docker Hub");
    let long_rule = pulls("nginx").await;
    rig.remove_rules(repo_id).await;
    rig.add_rule(repo_id, "nginx", "block", 10).await;
    let short_rule = pulls("library/nginx").await;
    // An allow rule on one spelling goes before a later block of everything.
    rig.remove_rules(repo_id).await;
    rig.add_rule(repo_id, "nginx", "allow", 10).await;
    rig.add_rule(repo_id, "*", "block", 20).await;
    let layer = format!("library/nginx/blobs/{}", rig.own_layer);
    let allow_list = rig.send(Method::GET, &key, &layer).await;

    rig.remove_rules(repo_id).await;
    rig.fx.teardown().await;

    assert_eq!(rig.warm, vec![StatusCode::OK; 4], "control: warm pulls");
    assert_eq!(
        elsewhere,
        [[StatusCode::OK; 2], [StatusCode::FORBIDDEN; 2]],
        "control: another registry, the short then the long name"
    );
    assert_eq!(long_rule, [StatusCode::FORBIDDEN; 2], "library/nginx rule");
    assert_eq!(short_rule, [StatusCode::FORBIDDEN; 2], "nginx rule");
    assert_eq!(allow_list, StatusCode::OK, "the allow rule comes first");
}
