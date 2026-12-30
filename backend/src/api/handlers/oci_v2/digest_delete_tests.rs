//! GHSA-cjr6-mrpw-6qvm: the native OCI manifest delete applies the REST
//! artifact delete's immutability rule. Both routes are called with the same
//! users over the production router.

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use axum::body::Body;
use axum::http::Request;

const IMAGE_CT: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX_CT: &str = "application/vnd.oci.image.index.v1+json";

struct Rig {
    pool: PgPool,
    state: SharedState,
    repo_id: Uuid,
    key: String,
    dir: std::path::PathBuf,
    users: Vec<Uuid>,
    /// Non-admin with read, write and delete.
    deleter: String,
    /// Non-admin with read and write, no delete.
    writer: String,
    /// Non-admin with read only.
    reader: String,
    admin: String,
}

impl Rig {
    async fn new() -> Option<Self> {
        let pool = tdh::try_pool().await?;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "docker").await;
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let mut users = Vec::new();
        let mut bearers = Vec::new();
        for (actions, is_admin) in [
            (&["read", "write", "delete"][..], false),
            (&["read", "write"][..], false),
            (&["read"][..], false),
            (&[][..], true),
        ] {
            let (id, _) = tdh::create_user(&pool).await;
            sqlx::query(
                "UPDATE users SET is_admin = $2, \
                        password_changed_at = NOW() - INTERVAL '60 seconds', \
                        privileges_changed_at = NOW() - INTERVAL '60 seconds' \
                  WHERE id = $1",
            )
            .bind(id)
            .bind(is_admin)
            .execute(&pool)
            .await
            .expect("backdate user");
            if !is_admin {
                tdh::grant_repo_actions(&pool, repo_id, id, actions).await;
            }
            bearers.push(tdh::bearer_for(&state, id).await);
            users.push(id);
        }
        let mut b = bearers.into_iter();
        Some(Self {
            pool,
            state,
            repo_id,
            key,
            dir,
            users,
            deleter: b.next().unwrap(),
            writer: b.next().unwrap(),
            reader: b.next().unwrap(),
            admin: b.next().unwrap(),
        })
    }

    async fn send(
        &self,
        method: Method,
        uri: String,
        auth: &str,
        ct: Option<&str>,
        body: Bytes,
    ) -> (u16, String) {
        let mut req = Request::builder()
            .method(method)
            .uri(&uri)
            .header(AUTHORIZATION, auth);
        if let Some(ct) = ct {
            req = req.header(CONTENT_TYPE, ct);
        }
        let app = crate::api::routes::create_router(self.state.clone());
        let (status, body) = tdh::send(app, req.body(Body::from(body)).expect("request")).await;
        (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
    }

    async fn push(&self, auth: &str, reference: &str, ct: &str, body: &Bytes) -> u16 {
        let uri = format!("/v2/{}/app/manifests/{reference}", self.key);
        self.send(Method::PUT, uri, auth, Some(ct), body.clone())
            .await
            .0
    }

    async fn pull(&self, reference: &str) -> u16 {
        let uri = format!("/v2/{}/app/manifests/{reference}", self.key);
        self.send(Method::GET, uri, &self.reader, None, Bytes::new())
            .await
            .0
    }

    async fn rest_delete(&self, auth: &str, reference: &str) -> (u16, String) {
        let uri = format!(
            "/api/v1/repositories/{}/artifacts/v2/app/manifests/{reference}",
            self.key
        );
        self.send(Method::DELETE, uri, auth, None, Bytes::new())
            .await
    }

    async fn oci_delete(&self, auth: &str, reference: &str) -> (u16, String) {
        let uri = format!("/v2/{}/app/manifests/{reference}", self.key);
        self.send(Method::DELETE, uri, auth, None, Bytes::new())
            .await
    }

    /// The bearer of an API token of `user` with `scopes`.
    async fn token(&self, user: Uuid, scopes: &[&str]) -> String {
        let service = AuthService::new(self.pool.clone(), Arc::new(self.state.config.clone()));
        let scopes = scopes.iter().map(|scope| scope.to_string()).collect();
        let (token, _) = service
            .generate_api_token(user, "digest-delete", scopes, None)
            .await
            .expect("mint token");
        format!("Bearer {token}")
    }

    /// Whether a live `artifacts` row exists for `reference`.
    async fn live(&self, reference: &str) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM artifacts WHERE repository_id = $1 \
              AND path = $2 AND is_deleted = false)",
        )
        .bind(self.repo_id)
        .bind(format!("v2/app/manifests/{reference}"))
        .fetch_one(&self.pool)
        .await
        .expect("artifact row")
    }

    async fn teardown(self) {
        for table in [
            "oci_manifest_subjects",
            "oci_manifest_refs",
            "manifest_blob_refs",
            "oci_tags",
            "oci_manifests",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*format!(
                "DELETE FROM {table} WHERE repository_id = $1"
            )))
            .bind(self.repo_id)
            .execute(&self.pool)
            .await;
        }
        tdh::cleanup_member_repo(&self.pool, self.repo_id, &self.dir).await;
        for id in &self.users {
            tdh::cleanup_user(&self.pool, *id).await;
        }
    }
}

fn manifest(build: &str) -> (Bytes, String) {
    with_digest(format!(
        r#"{{"schemaVersion":2,"mediaType":"{IMAGE_CT}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{c}","size":1}},"layers":[],"annotations":{{"build":"{build}"}}}}"#,
        c = "1".repeat(64)
    ))
}

fn index(child: &str) -> (Bytes, String) {
    with_digest(format!(
        r#"{{"schemaVersion":2,"mediaType":"{INDEX_CT}","manifests":[{{"mediaType":"{IMAGE_CT}","digest":"{child}","size":10}}]}}"#
    ))
}

fn with_digest(body: String) -> (Bytes, String) {
    use sha2::Digest as _;
    let digest = format!("sha256:{:x}", sha2::Sha256::digest(body.as_bytes()));
    (Bytes::from(body), digest)
}

/// The regression: a user who may delete, but is no administrator, is refused
/// a manifest named by its digest on both routes, whether it was pushed by
/// digest or by tag.
#[tokio::test]
async fn a_non_admin_deletes_no_manifest_by_digest_on_either_route() {
    let Some(r) = Rig::new().await else { return };
    let (by_digest, d1) = manifest("digest-pushed");
    let (by_tag, d2) = manifest("tag-pushed");
    let pushed = (
        r.push(&r.deleter, &d1, IMAGE_CT, &by_digest).await,
        r.push(&r.deleter, "v1", IMAGE_CT, &by_tag).await,
    );
    let mut got = Vec::new();
    for digest in [&d1, &d2] {
        let (rest, rest_body) = r.rest_delete(&r.deleter, digest).await;
        let (oci, oci_body) = r.oci_delete(&r.deleter, digest).await;
        got.push((rest, rest_body, oci, oci_body, r.pull(digest).await));
    }
    let kept = (r.live(&d1).await, r.pull("v1").await);
    let unknown = format!("sha256:{}", "e".repeat(64));
    let absent = r.oci_delete(&r.deleter, &unknown).await.0;
    r.teardown().await;

    assert_eq!(pushed, (201, 201), "setup");
    for (rest, rest_body, oci, oci_body, pull) in got {
        assert_eq!(rest, 409, "{rest_body}");
        assert_eq!(oci, 403, "{oci_body}");
        assert!(oci_body.contains("\"DENIED\""), "{oci_body}");
        assert_eq!(pull, 200, "both refusals keep it");
    }
    assert_eq!(kept, (true, 200));
    assert_eq!(absent, 404, "an unknown digest is still not found");
}

/// The platform image of a tagged index stays, also when its own tag is
/// deleted, which a non-admin may do on either route.
#[tokio::test]
async fn a_non_admin_cannot_take_a_platform_out_of_a_live_index() {
    let Some(r) = Rig::new().await else { return };
    let (child, cd) = manifest("linux-amd64");
    let (tagged, td) = manifest("linux-arm64");
    let (first, _) = index(&cd);
    let (second, _) = index(&td);
    let mut pushed = Vec::new();
    for (reference, ct, body) in [
        (cd.as_str(), IMAGE_CT, &child),
        ("v1", INDEX_CT, &first),
        ("v2-arm64", IMAGE_CT, &tagged),
        ("v2", INDEX_CT, &second),
    ] {
        pushed.push(r.push(&r.deleter, reference, ct, body).await);
    }
    let by_digest = (
        r.rest_delete(&r.deleter, &cd).await.0,
        r.oci_delete(&r.deleter, &cd).await.0,
    );
    let after_digest = (r.pull("v1").await, r.pull(&cd).await);
    let by_tag = r.oci_delete(&r.deleter, "v2-arm64").await.0;
    let after_tag = (
        r.pull("v2-arm64").await,
        r.pull("v2").await,
        r.pull(&td).await,
    );
    let index_by_tag = r.oci_delete(&r.deleter, "v1").await.0;
    r.teardown().await;

    assert_eq!(pushed, [201, 201, 201, 201]);
    assert_eq!(by_digest, (409, 403));
    assert_eq!(after_digest, (200, 200));
    assert_eq!(by_tag, 202, "control: the platform's own tag");
    assert_eq!(after_tag, (404, 200, 200), "the index keeps its platform");
    assert_eq!(index_by_tag, 202, "control: the index's tag");
}

/// Control: a manifest pushed by tag, deleted by its tag on each route.
#[tokio::test]
async fn a_non_admin_deletes_a_tag_on_both_routes() {
    let Some(r) = Rig::new().await else { return };
    let (b1, d1) = manifest("tag-rest");
    let (b2, d2) = manifest("tag-oci");
    let pushed = (
        r.push(&r.deleter, "t1", IMAGE_CT, &b1).await,
        r.push(&r.deleter, "t2", IMAGE_CT, &b2).await,
    );
    let rest = r.rest_delete(&r.deleter, "t1").await.0;
    let after_rest = (r.pull("t1").await, r.pull(&d1).await);
    let oci = r.oci_delete(&r.deleter, "t2").await.0;
    let after_oci = (r.pull("t2").await, r.pull(&d2).await);
    r.teardown().await;

    assert_eq!(pushed, (201, 201));
    assert_eq!((rest, after_rest), (200, (404, 404)));
    assert_eq!((oci, after_oci), (202, (404, 404)));
}

/// An administrator's token counts as one only with the `admin` scope, on
/// both routes: a token minted for deletes alone is refused.
#[tokio::test]
async fn an_administrators_token_needs_the_admin_scope() {
    let Some(r) = Rig::new().await else { return };
    let (body, d) = manifest("token-scope");
    let pushed = r.push(&r.deleter, &d, IMAGE_CT, &body).await;
    let admin = *r.users.last().expect("the administrator");
    // A token without the `admin` scope acts with its owner's grants, so the
    // refusal below is the immutability rule's, not missing access.
    tdh::grant_repo_actions(&r.pool, r.repo_id, admin, &["read", "write", "delete"]).await;
    let tokens = [
        r.token(admin, &["delete:artifacts"]).await,
        r.token(admin, &["delete:artifacts", "admin"]).await,
    ];
    let narrow = (
        r.rest_delete(&tokens[0], &d).await.0,
        r.oci_delete(&tokens[0], &d).await.0,
    );
    let kept = r.pull(&d).await;
    let full = r.oci_delete(&tokens[1], &d).await.0;
    r.teardown().await;

    assert_eq!(pushed, 201);
    assert_eq!(narrow, (409, 403));
    assert_eq!(kept, 200);
    assert_eq!(full, 202);
}

/// Control: a cleanup policy still removes a manifest pushed by digest.
#[tokio::test]
async fn a_cleanup_policy_removes_a_digest_pushed_manifest() {
    use crate::services::lifecycle_service::{CreateLifecyclePolicyRequest, LifecycleService};
    let Some(r) = Rig::new().await else { return };
    let (body, d) = manifest("expired");
    let pushed = r.push(&r.deleter, &d, IMAGE_CT, &body).await;
    for sql in [
        "UPDATE artifacts SET created_at = NOW() - INTERVAL '30 days' WHERE repository_id = $1",
        "UPDATE oci_tags SET updated_at = NOW() - INTERVAL '30 days' WHERE repository_id = $1",
    ] {
        sqlx::query(sql)
            .bind(r.repo_id)
            .execute(&r.pool)
            .await
            .expect("age the push");
    }
    let before = r.pull(&d).await;
    let lifecycle = LifecycleService::new(r.pool.clone());
    let policy = lifecycle
        .create_policy(CreateLifecyclePolicyRequest {
            applies_to_all: false,
            repository_ids: None,
            repository_id: Some(r.repo_id),
            name: format!("expire-{}", r.repo_id.simple()),
            description: None,
            policy_type: "max_age_days".to_string(),
            config: serde_json::json!({"days": 7}),
            priority: None,
            cron_schedule: None,
            enabled: None,
        })
        .await
        .expect("create policy");
    let swept = lifecycle.execute_policy(policy.id, false).await;
    let after = (r.pull(&d).await, r.live(&d).await);
    let _ = sqlx::query("DELETE FROM lifecycle_policies WHERE id = $1")
        .bind(policy.id)
        .execute(&r.pool)
        .await;
    r.teardown().await;

    swept.expect("run the policy");
    assert_eq!((pushed, before), (201, 200));
    assert_eq!(after, (404, false));
}

/// Control: an administrator, one digest-pushed manifest per route.
#[tokio::test]
async fn an_administrator_deletes_by_digest_on_both_routes() {
    let Some(r) = Rig::new().await else { return };
    let (b1, d1) = manifest("admin-rest");
    let (b2, d2) = manifest("admin-oci");
    let pushed = (
        r.push(&r.admin, &d1, IMAGE_CT, &b1).await,
        r.push(&r.admin, &d2, IMAGE_CT, &b2).await,
    );
    let (rest, _) = r.rest_delete(&r.admin, &d1).await;
    let after_rest = r.pull(&d1).await;
    let (oci, _) = r.oci_delete(&r.admin, &d2).await;
    let after_oci = r.pull(&d2).await;
    r.teardown().await;

    assert_eq!(pushed, (201, 201));
    assert_eq!((rest, after_rest), (200, 404));
    assert_eq!((oci, after_oci), (202, 404));
}

/// Controls: no write access, and write without the `delete` action.
#[tokio::test]
async fn without_the_delete_action_both_routes_refuse() {
    let Some(r) = Rig::new().await else { return };
    let (body, d) = manifest("no-access");
    let pushed = r.push(&r.deleter, &d, IMAGE_CT, &body).await;
    let mut got = Vec::new();
    for (who, auth) in [
        ("read-only user", &r.reader),
        ("write-only user", &r.writer),
    ] {
        let rest = r.rest_delete(auth, &d).await.0;
        let oci = r.oci_delete(auth, &d).await.0;
        got.push((who, rest, oci));
    }
    let after = r.pull(&d).await;
    r.teardown().await;

    assert_eq!(pushed, 201);
    assert_eq!(
        got,
        [("read-only user", 403, 403), ("write-only user", 403, 403)]
    );
    assert_eq!(after, 200, "every refusal keeps it");
}

/// Control: a promotion-only repository refuses both routes.
#[tokio::test]
async fn a_promotion_only_repository_refuses_both_routes() {
    let Some(r) = Rig::new().await else { return };
    let (body, d) = manifest("promotion-only");
    let pushed = r.push(&r.deleter, &d, IMAGE_CT, &body).await;
    sqlx::query("UPDATE repositories SET promotion_only = true WHERE id = $1")
        .bind(r.repo_id)
        .execute(&r.pool)
        .await
        .expect("promotion_only");
    let rest = r.rest_delete(&r.deleter, &d).await.0;
    let oci = r.oci_delete(&r.deleter, &d).await.0;
    let after = r.pull(&d).await;
    r.teardown().await;

    assert_eq!((pushed, rest, oci, after), (201, 403, 403, 200));
}
