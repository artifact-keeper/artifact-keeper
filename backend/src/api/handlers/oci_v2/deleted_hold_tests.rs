//! GHSA-x3pm-8w29-7whr: a hold decided on an image outlives the reference it
//! was decided through, on every route that deletes one.

use super::*;
use crate::api::handlers::promotion::{refuse_held_source, SourceHoldScope};
use crate::api::handlers::repositories::{delete_artifact, DeleteArtifactQuery};
use crate::api::handlers::test_db_helpers as tdh;
use crate::models::access_scope::AccessScope;
use crate::services::finding_acknowledgements::{
    AckActor, AcknowledgeOptions, FindingAcknowledgementService,
};
use crate::services::lifecycle_service::{CreateLifecyclePolicyRequest, LifecycleService};
use crate::services::quarantine_service as qs;
use tower::ServiceExt;

const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

struct Rig {
    fx: tdh::Fixture,
    bearer: String,
}

impl Rig {
    async fn setup() -> Option<Self> {
        let fx = tdh::Fixture::setup("local", "docker").await?;
        tdh::grant_repo_actions(
            &fx.pool,
            fx.repo_id,
            fx.user_id,
            &["read", "write", "delete"],
        )
        .await;
        let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;
        Some(Self { fx, bearer })
    }

    async fn send(&self, method: Method, reference: &str, body: Bytes) -> StatusCode {
        self.send_as(method, reference, OCI_IMAGE_MEDIA_TYPE, body)
            .await
    }

    async fn send_as(
        &self,
        method: Method,
        reference: &str,
        media_type: &str,
        body: Bytes,
    ) -> StatusCode {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(format!("/{}/app/manifests/{reference}", self.fx.repo_key))
            .header(AUTHORIZATION, self.bearer.clone())
            .header(CONTENT_TYPE, media_type)
            .body(Body::from(body))
            .unwrap();
        router(None)
            .with_state(self.fx.state.clone())
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    async fn push(&self, reference: &str, manifest: &Bytes) {
        assert_eq!(
            self.send(Method::PUT, reference, manifest.clone()).await,
            StatusCode::CREATED,
            "push {reference}"
        );
    }

    async fn pull(&self, reference: &str) -> StatusCode {
        self.send(Method::GET, reference, Bytes::new()).await
    }

    async fn delete(&self, reference: &str) {
        assert_eq!(
            self.send(Method::DELETE, reference, Bytes::new()).await,
            StatusCode::ACCEPTED,
            "delete {reference}"
        );
    }

    async fn row_id(&self, reference: &str) -> Uuid {
        sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND NOT is_deleted",
        )
        .bind(self.fx.repo_id)
        .bind(format!("v2/app/manifests/{reference}"))
        .fetch_one(&self.fx.pool)
        .await
        .expect("live manifest row")
    }

    /// An administrator's quarantine, then rejection, of the row at
    /// `reference`.
    async fn reject(&self, reference: &str) {
        let id = self.row_id(reference).await;
        qs::quarantine_now_bound(&self.fx.pool, id, None, None)
            .await
            .expect("quarantine");
        qs::reject_bound(&self.fx.pool, id, None, None)
            .await
            .expect("reject");
    }

    /// An administrator's quarantine of the row at `reference`.
    async fn quarantine(&self, reference: &str) -> Uuid {
        let id = self.row_id(reference).await;
        qs::quarantine_now_bound(&self.fx.pool, id, None, None)
            .await
            .expect("quarantine");
        id
    }

    /// A `max_severity: high` scan policy on the repository.
    async fn scan_policy(&self) {
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'high', false, false, true)",
        )
        .bind(format!("deleted-hold-{}", self.fx.repo_id))
        .bind(self.fx.repo_id)
        .execute(&self.fx.pool)
        .await
        .expect("scan policy");
    }

    /// Acknowledge one finding in this repository.
    async fn acknowledge(&self, finding: Uuid) {
        FindingAcknowledgementService::new(self.fx.pool.clone())
            .acknowledge_finding(
                finding,
                &AckActor::new(self.fx.user_id, AccessScope::Admin),
                Some("accepted"),
                AcknowledgeOptions::default(),
            )
            .await
            .expect("acknowledge");
    }

    /// A completed scan of the row at `reference` with one high finding per
    /// entry of `cves`; returns the finding ids.
    async fn scan_with_findings(&self, reference: &str, cves: &[&str]) -> Vec<Uuid> {
        let id = self.row_id(reference).await;
        let scan: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                       findings_count, high_count, completed_at) \
             VALUES ($1, $2, 'grype', 'completed', $3, $3, NOW()) RETURNING id",
        )
        .bind(id)
        .bind(self.fx.repo_id)
        .bind(cves.len() as i32)
        .fetch_one(&self.fx.pool)
        .await
        .expect("scan");
        let mut findings = Vec::new();
        for cve in cves {
            let finding: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, \
                                            cve_id, affected_component, affected_version) \
                 VALUES ($1, $2, 'high', 't', $3, 'openssl', '3') RETURNING id",
            )
            .bind(scan)
            .bind(id)
            .bind(*cve)
            .fetch_one(&self.fx.pool)
            .await
            .expect("finding");
            findings.push(finding);
        }
        findings
    }

    /// The hold the scanner writes on the row at `reference` when a scan policy
    /// refuses it.
    async fn hold_by_policy(&self, reference: &str) {
        let id = self.row_id(reference).await;
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NULL, \
             quarantine_source = 'scan_policy' WHERE id = $1",
        )
        .bind(id)
        .execute(&self.fx.pool)
        .await
        .expect("scan-policy hold");
    }

    /// An index tagged `tag` over the manifests `children`.
    async fn push_index(&self, tag: &str, children: &[&str]) {
        let entries: Vec<serde_json::Value> = children
            .iter()
            .map(|digest| {
                serde_json::json!({
                    "mediaType": OCI_IMAGE_MEDIA_TYPE,
                    "digest": digest,
                    "size": 100,
                    "platform": {"os": "linux", "architecture": "amd64"},
                })
            })
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": INDEX_MEDIA_TYPE,
            "manifests": entries,
        }))
        .unwrap();
        let status = self
            .send_as(Method::PUT, tag, INDEX_MEDIA_TYPE, Bytes::from(body))
            .await;
        assert_eq!(status, StatusCode::CREATED, "push index {tag}");
    }

    async fn teardown(self) {
        for sql in [
            "DELETE FROM scan_policies WHERE repository_id = $1",
            "DELETE FROM finding_acknowledgements WHERE repository_id = $1",
            "DELETE FROM scan_findings WHERE scan_result_id IN \
             (SELECT id FROM scan_results WHERE repository_id = $1)",
            "DELETE FROM scan_results WHERE repository_id = $1",
            "DELETE FROM oci_manifest_refs WHERE repository_id = $1",
            "DELETE FROM lifecycle_policies WHERE repository_id = $1",
            "DELETE FROM manifest_blob_refs WHERE repository_id = $1",
            "DELETE FROM oci_tags WHERE repository_id = $1",
            "DELETE FROM oci_manifests WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(self.fx.repo_id)
                .execute(&self.fx.pool)
                .await;
        }
        self.fx.teardown().await;
    }
}

/// An image manifest no other test shares.
fn manifest() -> Bytes {
    Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": compute_sha256(Uuid::new_v4().as_bytes()),
                "size": 16,
            },
            "layers": [],
        }))
        .unwrap(),
    )
}

#[derive(Debug, Clone, Copy)]
enum Route {
    /// `DELETE /v2/<name>/manifests/<tag>`
    Oci,
    /// `DELETE /api/v1/repositories/{key}/artifacts/{path}`
    Rest,
    /// A `max_age_days` lifecycle policy
    Lifecycle,
}

/// Image A is tagged `held` and `kept` and rejected through `held`; image B
/// has the same two kinds of tag and no hold. Both lose their first tag.
async fn sibling_tag_after_a_delete(route: Route) {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (rejected, clean) = (manifest(), manifest());
    rig.push("held", &rejected).await;
    rig.push("kept", &rejected).await;
    rig.push("clean-gone", &clean).await;
    rig.push("clean-kept", &clean).await;
    rig.reject("held").await;
    let before = rig.pull("kept").await;

    let gone = ["held", "clean-gone"];
    match route {
        Route::Oci => {
            for tag in gone {
                rig.delete(tag).await;
            }
        }
        Route::Rest => {
            for tag in gone {
                delete_artifact(
                    State(rig.fx.state.clone()),
                    Extension(Some(tdh::make_auth(rig.fx.user_id, &rig.fx.username))),
                    Path((rig.fx.repo_key.clone(), format!("v2/app/manifests/{tag}"))),
                    Query(DeleteArtifactQuery::default()),
                    HeaderMap::new(),
                )
                .await
                .expect("REST delete");
            }
        }
        Route::Lifecycle => {
            for sql in [
                "UPDATE artifacts SET created_at = NOW() - INTERVAL '30 days' \
                 WHERE repository_id = $1 AND version = ANY($2)",
                "UPDATE oci_tags SET updated_at = NOW() - INTERVAL '30 days' \
                 WHERE repository_id = $1 AND tag = ANY($2)",
            ] {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(rig.fx.repo_id)
                    .bind(gone.to_vec())
                    .execute(&rig.fx.pool)
                    .await
                    .expect("age the push");
            }
            let lifecycle = LifecycleService::new(rig.fx.pool.clone());
            let policy = lifecycle
                .create_policy(CreateLifecyclePolicyRequest {
                    applies_to_all: false,
                    repository_ids: None,
                    repository_id: Some(rig.fx.repo_id),
                    name: format!("expire-{}", rig.fx.repo_id.simple()),
                    description: None,
                    policy_type: "max_age_days".to_string(),
                    config: serde_json::json!({"days": 7}),
                    priority: None,
                    cron_schedule: None,
                    enabled: None,
                })
                .await
                .expect("create policy");
            let swept = lifecycle
                .execute_policy(policy.id, false)
                .await
                .expect("run policy");
            assert_eq!(swept.artifacts_removed, 2, "precondition");
        }
    }

    let after = [
        rig.pull("kept").await,
        rig.pull(&compute_sha256(&rejected)).await,
        rig.pull("clean-kept").await,
        rig.pull(&compute_sha256(&clean)).await,
    ];
    rig.teardown().await;

    assert_eq!(before, StatusCode::FORBIDDEN, "precondition: rejected");
    assert_eq!(
        after,
        [
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
            StatusCode::OK,
            StatusCode::OK
        ],
        "{route:?}: rejected image by tag and digest, then the clean control"
    );
}

#[tokio::test]
async fn deleting_the_held_tag_keeps_the_image_refused() {
    sibling_tag_after_a_delete(Route::Oci).await;
}

#[tokio::test]
async fn deleting_the_held_tag_over_rest_keeps_the_image_refused() {
    sibling_tag_after_a_delete(Route::Rest).await;
}

#[tokio::test]
async fn expiring_the_held_tag_keeps_the_image_refused() {
    sibling_tag_after_a_delete(Route::Lifecycle).await;
}

/// The image's only tag goes, and the same bytes are pushed under a new one:
/// directly, and after the old tag was reused for another image. The deleted
/// image itself is not brought back in between.
#[tokio::test]
async fn pushing_deleted_held_bytes_again_keeps_the_hold() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let mut answers = Vec::new();
    for reuse in [false, true] {
        let (rejected, other) = (manifest(), manifest());
        let digest = compute_sha256(&rejected);
        let (first, second) = (format!("first-{reuse}"), format!("second-{reuse}"));
        rig.push(&first, &rejected).await;
        rig.reject(&first).await;
        rig.delete(&first).await;
        let mut other_image = StatusCode::OK;
        if reuse {
            rig.push(&first, &other).await;
            other_image = rig.pull(&first).await;
        }
        let while_deleted = rig.pull(&digest).await;
        rig.push(&second, &rejected).await;
        answers.push((
            reuse,
            (while_deleted, other_image),
            [rig.pull(&second).await, rig.pull(&digest).await],
        ));
    }
    rig.teardown().await;

    for (reuse, controls, again) in answers {
        assert_eq!(
            controls,
            (StatusCode::NOT_FOUND, StatusCode::OK),
            "control: the deleted image is gone and another image is served (reuse {reuse})"
        );
        assert_eq!(
            again,
            [StatusCode::FORBIDDEN, StatusCode::FORBIDDEN],
            "the same bytes again (reuse {reuse})"
        );
    }
}

/// An image whose hold was lifted before the delete, and one that never had
/// any, come back without one.
#[tokio::test]
async fn pushing_deleted_released_bytes_again_adds_no_hold() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (released, clean) = (manifest(), manifest());
    rig.push("released", &released).await;
    rig.push("clean", &clean).await;
    let id = rig.quarantine("released").await;
    qs::release_bound(&rig.fx.pool, id, None)
        .await
        .expect("release");
    for tag in ["released", "clean"] {
        rig.delete(tag).await;
    }
    rig.push("released-again", &released).await;
    rig.push("clean-again", &clean).await;
    let answers = [
        rig.pull("released-again").await,
        rig.pull("clean-again").await,
    ];
    rig.teardown().await;

    assert_eq!(answers, [StatusCode::OK, StatusCode::OK]);
}

/// A platform image is rejected through its only tag, and the tag is deleted
/// while an index still references the image: the manifest stays, with its only
/// row in the trash. Then the tag is reused for another image.
#[tokio::test]
async fn a_rejected_platform_image_stays_refused_while_an_index_references_it() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (rejected, clean, other) = (manifest(), manifest(), manifest());
    let digests = [compute_sha256(&rejected), compute_sha256(&clean)];
    rig.push("v1-amd64", &rejected).await;
    rig.push("v1-arm64", &clean).await;
    rig.push_index("v1", &[&digests[0], &digests[1]]).await;
    rig.reject("v1-amd64").await;
    rig.delete("v1-amd64").await;
    rig.delete("v1-arm64").await;

    // A client resolves the index, then pulls its platform by digest.
    let index = rig
        .send_as(Method::GET, "v1", INDEX_MEDIA_TYPE, Bytes::new())
        .await;
    let deleted = [rig.pull(&digests[0]).await, rig.pull(&digests[1]).await];
    // What the promotion of the index checks for its platform images.
    let index_row = rig.row_id("v1").await;
    let scope = |digest: &str| {
        let hex = digest.trim_start_matches("sha256:");
        SourceHoldScope::new(index_row, rig.fx.repo_id, "v2/app/manifests/v1", hex)
    };
    let promoted = [
        refuse_held_source(&rig.fx.pool, &scope(&digests[0])).await,
        refuse_held_source(&rig.fx.pool, &scope(&digests[1])).await,
    ];

    rig.push("v1-amd64", &other).await;
    let reused = [rig.pull("v1-amd64").await, rig.pull(&digests[0]).await];
    rig.teardown().await;

    assert_eq!(index, StatusCode::OK, "control: the index is not held");
    assert_eq!(
        deleted,
        [StatusCode::FORBIDDEN, StatusCode::OK],
        "the rejected platform, then the clean control"
    );
    assert!(promoted[0].is_err(), "promotion of the rejected platform");
    assert!(promoted[1].is_ok(), "control: promotion of the clean one");
    assert_eq!(
        reused,
        [StatusCode::OK, StatusCode::FORBIDDEN],
        "the new image under the reused tag, then the rejected platform"
    );
}

/// One release, through any reference of the image, frees it when the only
/// held reference was deleted. A quarantine placed on another tag is a decision
/// of its own and needs its own release.
#[tokio::test]
async fn one_release_frees_an_image_whose_held_tag_was_deleted() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (single, double) = (manifest(), manifest());
    for tag in ["single-held", "single-b", "single-c"] {
        rig.push(tag, &single).await;
    }
    for tag in ["double-held", "double-own", "double-c"] {
        rig.push(tag, &double).await;
    }
    rig.quarantine("single-held").await;
    rig.quarantine("double-held").await;
    let own = rig.quarantine("double-own").await;
    let (single_b, double_c) = (rig.row_id("single-b").await, rig.row_id("double-c").await);
    rig.delete("single-held").await;
    rig.delete("double-held").await;

    let held = [rig.pull("single-c").await, rig.pull("double-c").await];
    let first = qs::release_bound(&rig.fx.pool, single_b, None).await;
    let freed = [rig.pull("single-b").await, rig.pull("single-c").await];
    let other = qs::release_bound(&rig.fx.pool, double_c, None).await;
    let own_hold = rig.pull("double-c").await;
    let last = qs::release_bound(&rig.fx.pool, own, None).await;
    let after = rig.pull("double-c").await;
    rig.teardown().await;

    assert_eq!(held, [StatusCode::CONFLICT; 2], "the held tag was deleted");
    assert!(first.is_ok(), "release through a tag that is not held");
    assert_eq!(freed, [StatusCode::OK; 2], "one release frees every tag");
    assert!(other.is_ok(), "release of the deleted tag's hold");
    assert_eq!(own_hold, StatusCode::CONFLICT, "the other tag's own hold");
    assert!(last.is_ok(), "release of that hold");
    assert_eq!(after, StatusCode::OK, "nothing is held any more");
}

/// GHSA-qj5p-g25j-f7cx: a file held on other bytes than it holds now is not
/// released without a digest, and neither is the deleted tag whose bytes were
/// swapped into it.
#[tokio::test]
async fn releasing_a_swapped_file_does_not_free_a_deleted_held_tag() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let swapped_in = manifest();
    rig.push("held", &swapped_in).await;
    let tag = rig.quarantine("held").await;
    rig.delete("held").await;
    let file: Uuid = sqlx::query_scalar(
        "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
         content_type, storage_key, quarantine_status, quarantine_source) \
         VALUES ($1, 'app/manifest.json', 'manifest.json', 1, repeat('a', 64), \
                 'application/octet-stream', 'app/manifest.json', 'quarantined', 'admin') \
         RETURNING id",
    )
    .bind(rig.fx.repo_id)
    .fetch_one(&rig.fx.pool)
    .await
    .expect("held file");
    sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
        .bind(file)
        .bind(compute_sha256(&swapped_in).trim_start_matches("sha256:"))
        .execute(&rig.fx.pool)
        .await
        .expect("swap the bytes");

    let released = qs::release_bound(&rig.fx.pool, file, None).await;
    let after: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT quarantine_status FROM artifacts WHERE id = ANY($1) ORDER BY path",
    )
    .bind(vec![file, tag])
    .fetch_all(&rig.fx.pool)
    .await
    .expect("statuses");
    rig.teardown().await;

    assert!(
        matches!(released, Err(crate::error::AppError::Conflict(_))),
        "release without a digest: {released:?}"
    );
    assert_eq!(after, vec![Some("quarantined".to_string()); 2]);
}

/// An upload hold is not handed on to a tag that is still there, which had one
/// of its own; it lasts until it expires when the deleted tag was the last row.
/// A scan-policy hold counts until an administrator releases it.
#[tokio::test]
async fn upload_and_scan_policy_holds_of_a_deleted_tag() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let hold = |id: Uuid, sql: &'static str| {
        let pool = rig.fx.pool.clone();
        async move {
            sqlx::query(sql)
                .bind(id)
                .execute(&pool)
                .await
                .expect("hold");
        }
    };
    const UPLOAD: &str = "UPDATE artifacts SET quarantine_status = 'quarantined', \
         quarantine_until = NOW() + INTERVAL '1 hour' WHERE id = $1";
    const POLICY: &str = "UPDATE artifacts SET quarantine_status = 'quarantined', \
         quarantine_until = NULL, quarantine_source = 'scan_policy' WHERE id = $1";
    let (shared, platform, policy) = (manifest(), manifest(), manifest());
    let platform_digest = compute_sha256(&platform);
    for (tag, image) in [
        ("shared-held", &shared),
        ("shared-kept", &shared),
        ("platform", &platform),
        ("policy-held", &policy),
        ("policy-kept", &policy),
    ] {
        rig.push(tag, image).await;
    }
    rig.push_index("multi", &[&platform_digest]).await;
    let platform_row = rig.row_id("platform").await;
    hold(rig.row_id("shared-held").await, UPLOAD).await;
    hold(platform_row, UPLOAD).await;
    hold(rig.row_id("policy-held").await, POLICY).await;
    for tag in ["shared-held", "platform", "policy-held"] {
        rig.delete(tag).await;
    }

    let shared_kept = rig.pull("shared-kept").await;
    let platform_held = rig.pull(&platform_digest).await;
    let policy_held = rig.pull("policy-kept").await;
    let released = qs::release_bound(&rig.fx.pool, platform_row, None).await;
    let platform_released = rig.pull(&platform_digest).await;
    let kept = rig.row_id("policy-kept").await;
    let policy_release = qs::release_bound(&rig.fx.pool, kept, None).await;
    let policy_released = rig.pull("policy-kept").await;
    rig.teardown().await;

    assert_eq!(shared_kept, StatusCode::OK, "upload hold, another live tag");
    assert_eq!(platform_held, StatusCode::CONFLICT, "upload hold, last row");
    assert!(released.is_ok(), "the deleted row itself can be released");
    assert_eq!(platform_released, StatusCode::OK);
    assert_ne!(policy_held, StatusCode::OK, "scan-policy hold");
    assert!(policy_release.is_ok());
    assert_eq!(policy_released, StatusCode::OK);
}

/// Acknowledging the finding a scan policy refused frees the image's other tags,
/// also when a tag was deleted under the same hold: whether the tag that is
/// left was held as well or not. An administrator's hold on the deleted tag of
/// an image with the same finding stays.
#[tokio::test]
async fn acknowledging_the_finding_frees_the_other_tags_of_a_deleted_held_tag() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    rig.scan_policy().await;
    let mut answers = Vec::new();
    for case in ["both-held", "one-held", "admin"] {
        let image = manifest();
        let (gone, kept) = (format!("{case}-build-41"), format!("{case}-latest"));
        rig.push(&gone, &image).await;
        rig.push(&kept, &image).await;
        rig.scan_with_findings(&gone, &["CVE-2031-0001"]).await;
        let findings = rig.scan_with_findings(&kept, &["CVE-2031-0001"]).await;
        match case {
            "both-held" => {
                rig.hold_by_policy(&gone).await;
                rig.hold_by_policy(&kept).await;
            }
            "one-held" => rig.hold_by_policy(&gone).await,
            _ => {
                rig.quarantine(&gone).await;
            }
        }
        rig.delete(&gone).await;
        let before = rig.pull(&kept).await;
        rig.acknowledge(findings[0]).await;
        answers.push((case, before, rig.pull(&kept).await));
    }
    rig.teardown().await;

    for (case, before, after) in answers {
        assert_ne!(before, StatusCode::OK, "{case}: refused before");
        if case == "admin" {
            assert_eq!(after, StatusCode::CONFLICT, "control: {case}");
        } else {
            assert_eq!(after, StatusCode::OK, "{case}: acknowledged");
        }
    }
}

/// The deleted tag was scanned later and has one more finding. Acknowledging
/// the one both tags have releases the tag that is left, and the image stays
/// refused until the other finding is acknowledged as well.
#[tokio::test]
async fn an_acknowledgement_leaves_a_deleted_tag_held_for_its_other_finding() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    rig.scan_policy().await;
    let image = manifest();
    rig.push("build-41", &image).await;
    rig.push("latest", &image).await;
    let shared = rig.scan_with_findings("latest", &["CVE-2031-0001"]).await;
    let newer = rig
        .scan_with_findings("build-41", &["CVE-2031-0001", "CVE-2031-0002"])
        .await;
    rig.hold_by_policy("build-41").await;
    rig.hold_by_policy("latest").await;
    rig.delete("build-41").await;

    rig.acknowledge(shared[0]).await;
    let after_one = rig.pull("latest").await;
    rig.acknowledge(newer[1]).await;
    let after_both = rig.pull("latest").await;
    rig.teardown().await;

    assert_ne!(after_one, StatusCode::OK, "the second finding is open");
    assert_eq!(after_both, StatusCode::OK, "both are acknowledged");
}
