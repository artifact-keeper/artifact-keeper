//! GHSA-gj2p-hv3v-g2cr: credential scope across the routes that feed the
//! promotion and security gates. Each principal goes through
//! `AuthExtension::from(Claims)`, the conversion the middleware uses, so the
//! admin ceiling is the real one: since GHSA-8jr5-m466-gr96 a credential
//! restricted to some repositories is never an admin, whatever its scopes, so
//! `restricted_admin` below is refused by every admin route with the admin
//! gate's 403 before the route looks at what the request names. The same
//! claims through the production router, with stored tokens, are in
//! `credential_scope_router_tests`.

// The whole module is a `#[cfg(test)] mod` block so that the source scans
// that read every handler file (`scan_on_upload_coverage_tests`,
// `scripts/ci/check-token-mint-surface.sh`) see its fixtures as test code.
// Its shard gate is the ONLY gate: the declaration in `mod.rs` carries none
// (not even `#[cfg(test)]`; outside tests this file is an empty module), so
// `scripts/ci/test-shards.py apply` has one attribute to rewrite and there
// are no two gates that could come to disagree and compile the tests out.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use axum::extract::{Path, Query, State};
    use axum::{Extension, Json};
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::handlers::{
        admin, approval, promotion, promotion_rules, repositories, sbom, security,
    };
    use crate::api::middleware::auth::AuthExtension;
    use crate::error::AppError;
    use crate::services::auth_service::Claims;

    fn principal(
        user: Uuid,
        is_admin: bool,
        scopes: Option<&[&str]>,
        repos: Option<Vec<Uuid>>,
    ) -> AuthExtension {
        let now = chrono::Utc::now().timestamp();
        AuthExtension::from(Claims {
            sub: user,
            username: "credential-scope".to_string(),
            email: "credential-scope@test.local".to_string(),
            is_admin,
            allowed_repo_ids: repos,
            iat: now,
            iat_ms: Some(now.saturating_mul(1000)),
            exp: now + 3600,
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            is_service_account: false,
            scan_pull_repo: None,
            scopes: scopes.map(|s| s.iter().map(|x| x.to_string()).collect()),
            session: false,
        })
    }

    const READ_SCOPES: &[&str] = &["read:artifacts", "read:repositories"];

    /// An admin's token carrying the `admin` scope, restricted to `repos`. The
    /// conversion strips its admin (GHSA-8jr5-m466-gr96).
    fn restricted_admin(user: Uuid, repos: Vec<Uuid>) -> AuthExtension {
        principal(user, true, Some(&["admin"]), Some(repos))
    }

    /// One private repository with an artifact, an SBOM, a finding and a license policy.
    struct Seeded {
        repo: Uuid,
        key: String,
        artifact: Uuid,
        policy: Uuid,
        cve: String,
    }

    async fn seeded_repo(pool: &PgPool, repo_type: &str) -> Seeded {
        let (repo, key, _) = tdh::create_repo(pool, repo_type, "generic").await;
        sqlx::query(
            "UPDATE repositories SET visibility = 'private', is_public = false WHERE id = $1",
        )
        .bind(repo)
        .execute(pool)
        .await
        .expect("make private");
        let (artifact, policy, scan) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let cve = format!("CVE-2032-{}", 100_000 + (artifact.as_u128() % 800_000));
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
         content_type, storage_key) VALUES ('{artifact}', '{repo}', 'a', '{artifact}', 1, \
         repeat('a', 64), 'application/octet-stream', '{artifact}'); \
         INSERT INTO sbom_documents (artifact_id, repository_id, format, format_version, \
         content, content_hash) VALUES ('{artifact}', '{repo}', 'cyclonedx', '1.5', '{{}}', \
         'stored'); \
         INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
         completed_at) VALUES ('{scan}', '{artifact}', '{repo}', 'dependency', 'completed', \
         NOW()); \
         INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id) \
         VALUES ('{scan}', '{artifact}', 'high', 't', '{cve}'); \
         INSERT INTO license_policies (id, repository_id, name, allowed_licenses, \
         denied_licenses, action, is_enabled) VALUES ('{policy}', '{repo}', 'p-{policy}', \
         '{{MIT}}', '{{}}', 'block', true);"
        )))
        .execute(pool)
        .await
        .expect("seed the repository");
        Seeded {
            repo,
            key,
            artifact,
            policy,
            cve,
        }
    }

    async fn remove_repos(pool: &PgPool, repos: &[Uuid]) {
        for sql in [
        "DELETE FROM license_policies WHERE repository_id = ANY($1)",
        "DELETE FROM scan_policies WHERE repository_id = ANY($1)",
        "DELETE FROM promotion_rules WHERE source_repo_id = ANY($1) OR target_repo_id = ANY($1)",
        "DELETE FROM promotion_approvals WHERE source_repo_id = ANY($1) OR target_repo_id = ANY($1)",
        "DELETE FROM repositories WHERE id = ANY($1)",
    ] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(repos)
            .execute(pool)
            .await;
    }
    }

    fn not_found<T>(result: crate::error::Result<T>, what: &str) {
        match result {
            Err(AppError::NotFound(_)) => {}
            Err(e) => panic!("{what}: expected 404, got {e:?}"),
            Ok(_) => panic!("{what}: expected 404, got success"),
        }
    }

    fn forbidden<T>(result: crate::error::Result<T>, what: &str) {
        match result {
            Err(AppError::Authorization(_)) => {}
            Err(e) => panic!("{what}: expected 403, got {e:?}"),
            Ok(_) => panic!("{what}: expected 403, got success"),
        }
    }

    // -----------------------------------------------------------------------------
    // A token's repository list says where it may go, not what its owner may read.
    // -----------------------------------------------------------------------------

    /// A session can name any repository in a selector when it mints a token. What
    /// the token reads is still bounded by what its owner can read.
    #[tokio::test]
    async fn a_token_naming_a_repository_does_not_grant_its_owner_read() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let hidden = seeded_repo(&fx.pool, "local").await;
        let (owner, _) = tdh::create_user(&fx.pool).await;
        let token = || principal(owner, false, Some(READ_SCOPES), Some(vec![hidden.repo]));
        let state = || State(fx.state.clone());

        let policies = sbom::list_license_policies(state(), Extension(token()))
            .await
            .map(|r| r.0.into_iter().map(|p| p.id).collect::<Vec<_>>());
        let by_cve =
            sbom::get_cve_history_by_cve(state(), Extension(token()), Path(hidden.cve.clone()))
                .await
                .map(|r| r.0.len());
        let legacy = sbom::get_cve_history(state(), Extension(token()), Path(hidden.cve.clone()))
            .await
            .map(|r| r.0.len());
        let listed = repositories::list_repositories(
            state(),
            Extension(Some(token())),
            Query(repositories::ListRepositoriesQuery {
                page: None,
                per_page: None,
                format: None,
                repo_type: None,
                q: None,
                project: None,
            }),
        )
        .await
        .map(|r| r.0.items.iter().any(|i| i.id == hidden.repo));
        remove_repos(&fx.pool, &[hidden.repo]).await;
        fx.teardown().await;

        assert!(
            !policies.expect("list policies").contains(&hidden.policy),
            "the owner cannot read that repository's policy"
        );
        assert_eq!(by_cve.expect("CVE lookup"), 0, "nor its CVE rows");
        assert_eq!(legacy.expect("legacy CVE lookup"), 0, "by the legacy route");
        assert!(!listed.expect("list repositories"), "nor its metadata");
    }

    /// The same token keeps what its owner can read.
    #[tokio::test]
    async fn a_token_keeps_what_its_owner_can_read() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let member = seeded_repo(&fx.pool, "local").await;
        let (owner, _) = tdh::create_user(&fx.pool).await;
        tdh::grant_repo_access(&fx.pool, member.repo, owner).await;
        let token = || principal(owner, false, Some(READ_SCOPES), Some(vec![member.repo]));
        let state = || State(fx.state.clone());

        let policies = sbom::list_license_policies(state(), Extension(token()))
            .await
            .map(|r| r.0.into_iter().map(|p| p.id).collect::<Vec<_>>());
        let by_cve =
            sbom::get_cve_history_by_cve(state(), Extension(token()), Path(member.cve.clone()))
                .await
                .map(|r| r.0.len());
        let listed = repositories::list_repositories(
            state(),
            Extension(Some(token())),
            Query(repositories::ListRepositoriesQuery {
                page: None,
                per_page: None,
                format: None,
                repo_type: None,
                q: None,
                project: None,
            }),
        )
        .await
        .map(|r| r.0.items.iter().any(|i| i.id == member.repo));
        remove_repos(&fx.pool, &[member.repo]).await;
        fx.teardown().await;

        assert_eq!(
            policies.expect("list policies"),
            vec![member.policy],
            "only its repository's policy"
        );
        assert_eq!(by_cve.expect("CVE lookup"), 1);
        assert!(listed.expect("list repositories"));
    }

    /// A grant that does not carry `read` does not open a read, across repositories
    /// any more than by id.
    #[tokio::test]
    async fn a_write_only_grant_does_not_open_the_cross_repository_reads() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let target = seeded_repo(&fx.pool, "local").await;
        let (publisher, _) = tdh::create_user(&fx.pool).await;
        sqlx::query(
        "INSERT INTO permissions (principal_type, principal_id, target_type, target_id, actions) \
         VALUES ('user', $1, 'repository', $2, '{write}')",
    )
    .bind(publisher)
    .bind(target.repo)
    .execute(&fx.pool)
    .await
    .expect("grant write");
        let session = || principal(publisher, false, None, None);
        let state = || State(fx.state.clone());
        let policies = sbom::list_license_policies(state(), Extension(session()))
            .await
            .map(|r| r.0.into_iter().map(|p| p.id).collect::<Vec<_>>());
        let by_cve =
            sbom::get_cve_history_by_cve(state(), Extension(session()), Path(target.cve.clone()))
                .await
                .map(|r| r.0.len());
        remove_repos(&fx.pool, &[target.repo]).await;
        fx.teardown().await;
        assert!(!policies.expect("list policies").contains(&target.policy));
        assert_eq!(by_cve.expect("CVE lookup"), 0);
    }

    // -----------------------------------------------------------------------------
    // Compliance checks, as on gRPC.
    // -----------------------------------------------------------------------------

    #[tokio::test]
    async fn compliance_against_the_global_policy_takes_an_unrestricted_credential() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let own = seeded_repo(&fx.pool, "local").await;
        let bare = seeded_repo(&fx.pool, "local").await;
        sqlx::query("DELETE FROM license_policies WHERE repository_id = $1")
            .bind(bare.repo)
            .execute(&fx.pool)
            .await
            .unwrap();
        let global: Uuid = sqlx::query_scalar(
        "INSERT INTO license_policies (repository_id, name, allowed_licenses, denied_licenses, \
         action, is_enabled) VALUES (NULL, $1, '{}', '{}', 'warn', true) RETURNING id",
    )
    .bind(format!("compliance-{}", Uuid::new_v4()))
    .fetch_one(&fx.pool)
    .await
    .expect("seed a global policy");
        // A restricted token acts with its owner's grants, inside its restriction.
        tdh::grant_repo_access(&fx.pool, own.repo, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, bare.repo, fx.user_id).await;
        let token = || restricted_admin(fx.user_id, vec![own.repo, bare.repo]);
        let check = |auth, repository_id| {
            sbom::check_license_compliance(
                State(fx.state.clone()),
                Extension(auth),
                Json(sbom::CheckLicenseComplianceRequest {
                    licenses: vec!["MIT".to_string()],
                    repository_id,
                }),
            )
        };
        let global_check = check(token(), None).await;
        let fallback = check(token(), Some(bare.repo)).await;
        let own_policy = check(token(), Some(own.repo)).await;
        let session = check(principal(fx.user_id, false, None, None), None).await;
        let _ = sqlx::query("DELETE FROM license_policies WHERE id = $1")
            .bind(global)
            .execute(&fx.pool)
            .await;
        remove_repos(&fx.pool, &[own.repo, bare.repo]).await;
        fx.teardown().await;
        forbidden(global_check, "no repository");
        // A 403 that says why, not the 404 of "no policy configured".
        forbidden(fallback, "a repository falling back to the global policy");
        assert!(own_policy.is_ok(), "its own repository's policy");
        assert!(session.is_ok(), "an unrestricted session keeps the check");
    }

    // -----------------------------------------------------------------------------
    // Scope order and audit on the SBOM family.
    // -----------------------------------------------------------------------------

    /// Converting persists a document, so the token needs `write:artifacts`
    /// whatever its owner holds. The publish scope includes reading
    /// (GHSA-cq62-w9h8-9q63), so it is enough for the document that comes back.
    #[tokio::test]
    async fn convert_takes_the_publish_scope() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let target = seeded_repo(&fx.pool, "local").await;
        let (owner, _) = tdh::create_user(&fx.pool).await;
        tdh::grant_repo_role(&fx.pool, target.repo, owner, "repository-owner").await;
        let sbom_id: Uuid =
            sqlx::query_scalar("SELECT id FROM sbom_documents WHERE artifact_id = $1")
                .bind(target.artifact)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
        let convert = |scopes: &'static [&'static str]| {
            sbom::convert_sbom(
                State(fx.state.clone()),
                Extension(principal(owner, false, Some(scopes), None)),
                Path(sbom_id),
                Json(sbom::ConvertSbomRequest {
                    target_format: "spdx".to_string(),
                }),
            )
        };
        let read_only = convert(&["read:artifacts"]).await;
        let stored: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sbom_documents WHERE artifact_id = $1")
                .bind(target.artifact)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
        let write_only = convert(&["write:artifacts"]).await;
        let both = convert(&["read:artifacts", "write:artifacts"]).await;
        remove_repos(&fx.pool, &[target.repo]).await;
        fx.teardown().await;
        forbidden(read_only, "read alone");
        assert_eq!(stored, 1, "a refused convert stores nothing");
        assert!(write_only.is_ok(), "the publish scope converts");
        assert!(both.is_ok(), "read and write convert");
    }

    #[tokio::test]
    async fn a_refused_cve_status_change_is_still_audited() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (user, _) = tdh::create_user(&fx.pool).await;
        let result = sbom::update_cve_status(
            State(fx.state.clone()),
            Extension(principal(user, true, Some(&["read:artifacts"]), None)),
            Path(Uuid::new_v4()),
            Json(sbom::UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: None,
            }),
        )
        .await;
        // The record is written off the request path, so give it a moment.
        let mut rows = 0_i64;
        for _ in 0..50 {
            rows = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE user_id = $1")
                .bind(user)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
            if rows > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let _ = sqlx::query("DELETE FROM audit_log WHERE user_id = $1")
            .bind(user)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        forbidden(result, "a narrow token");
        assert_eq!(rows, 1, "the refusal leaves its record");
    }

    // -----------------------------------------------------------------------------
    // Promotion rules.
    // -----------------------------------------------------------------------------

    fn rule_request(
        source_repo_id: Uuid,
        target_repo_id: Uuid,
    ) -> promotion_rules::CreateRuleRequest {
        promotion_rules::CreateRuleRequest {
            name: format!("rule-{}", Uuid::new_v4()),
            source_repo_id,
            target_repo_id,
            is_enabled: false,
            max_cve_severity: None,
            allowed_licenses: None,
            require_signature: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            min_health_score: None,
            auto_promote: false,
            accepted_grade_status: Default::default(),
        }
    }

    /// A restricted token is not an admin, so it manages no promotion rule, inside
    /// its repositories or outside, and the answer does not depend on what it names.
    #[tokio::test]
    async fn promotion_rule_writes_are_refused_to_a_restricted_token() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (src, tgt, own_src, own_tgt) = (
            seeded_repo(&fx.pool, "staging").await,
            seeded_repo(&fx.pool, "local").await,
            seeded_repo(&fx.pool, "staging").await,
            seeded_repo(&fx.pool, "local").await,
        );
        let state = || State(fx.state.clone());
        let full = || principal(fx.user_id, true, None, None);
        let token = || restricted_admin(fx.user_id, vec![own_src.repo, own_tgt.repo]);
        let foreign = promotion_rules::create_rule(
            state(),
            Extension(full()),
            Json(rule_request(src.repo, tgt.repo)),
        )
        .await
        .expect("a full admin creates a rule")
        .0
        .id;

        let create_foreign = promotion_rules::create_rule(
            state(),
            Extension(token()),
            Json(rule_request(own_src.repo, tgt.repo)),
        )
        .await;
        let update_foreign = promotion_rules::update_rule(
            state(),
            Extension(token()),
            Path(foreign),
            Json(promotion_rules::UpdateRuleRequest {
                name: Some("changed".to_string()),
                is_enabled: None,
                max_cve_severity: None,
                allowed_licenses: None,
                require_signature: None,
                min_staging_hours: None,
                max_artifact_age_days: None,
                min_health_score: None,
                auto_promote: None,
                accepted_grade_status: None,
            }),
        )
        .await;
        let delete_foreign =
            promotion_rules::delete_rule(state(), Extension(token()), Path(foreign)).await;
        let delete_absent =
            promotion_rules::delete_rule(state(), Extension(token()), Path(Uuid::new_v4())).await;
        let list_all = promotion_rules::list_rules(
            state(),
            Extension(token()),
            Query(promotion_rules::ListRulesQuery {
                source_repo_id: None,
            }),
        )
        .await;
        let name_after: String =
            sqlx::query_scalar("SELECT name FROM promotion_rules WHERE id = $1")
                .bind(foreign)
                .fetch_one(&fx.pool)
                .await
                .expect("the rule is still there");
        let own = promotion_rules::create_rule(
            state(),
            Extension(token()),
            Json(rule_request(own_src.repo, own_tgt.repo)),
        )
        .await;
        remove_repos(&fx.pool, &[src.repo, tgt.repo, own_src.repo, own_tgt.repo]).await;
        fx.teardown().await;

        forbidden(create_foreign, "create naming a target outside the token");
        forbidden(update_foreign, "update of a foreign rule");
        forbidden(delete_foreign, "delete of a foreign rule");
        forbidden(delete_absent, "delete of an absent rule");
        forbidden(list_all, "the unfiltered listing");
        assert_ne!(name_after, "changed");
        forbidden(own, "a rule inside the token's repositories");
    }

    // -----------------------------------------------------------------------------
    // Approvals.
    // -----------------------------------------------------------------------------

    async fn pending_approval(pool: &PgPool, user: Uuid, src: &Seeded, tgt: &Seeded) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO promotion_approvals (artifact_id, source_repo_id, target_repo_id, \
         requested_by, status) VALUES ($1, $2, $3, $4, 'pending') RETURNING id",
        )
        .bind(src.artifact)
        .bind(src.repo)
        .bind(tgt.repo)
        .bind(user)
        .fetch_one(pool)
        .await
        .expect("seed an approval")
    }

    #[tokio::test]
    async fn reject_and_the_approval_lists_respect_the_token_repositories() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (src, tgt) = (
            seeded_repo(&fx.pool, "staging").await,
            seeded_repo(&fx.pool, "local").await,
        );
        let (requester, _) = tdh::create_user(&fx.pool).await;
        let id = pending_approval(&fx.pool, requester, &src, &tgt).await;
        let token = || restricted_admin(fx.user_id, vec![fx.repo_id]);
        let state = || State(fx.state.clone());
        let reject = approval::reject_promotion(
            state(),
            Extension(token()),
            Path(id),
            Json(approval::ReviewRequest {
                notes: None,
                skip_policy_check: false,
                expected_checksum_sha256: None,
            }),
        )
        .await;
        let status: String =
            sqlx::query_scalar("SELECT status FROM promotion_approvals WHERE id = $1")
                .bind(id)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
        let pending = approval::list_pending_approvals(
            state(),
            Extension(token()),
            Query(approval::PendingQuery {
                page: None,
                per_page: None,
                source_repository: None,
            }),
        )
        .await;
        let history = approval::list_approval_history(
            state(),
            Extension(token()),
            Query(approval::ApprovalHistoryQuery {
                page: None,
                per_page: None,
                status: None,
                source_repository: None,
            }),
        )
        .await;
        remove_repos(&fx.pool, &[src.repo, tgt.repo]).await;
        fx.teardown().await;
        forbidden(reject, "a rejection outside the token");
        assert_eq!(status, "pending");
        forbidden(pending, "the unfiltered pending list");
        forbidden(history, "the unfiltered history");
    }

    #[tokio::test]
    async fn an_approval_request_needs_a_writing_scope_and_both_ends_in_the_token() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (src, tgt) = (
            seeded_repo(&fx.pool, "staging").await,
            seeded_repo(&fx.pool, "local").await,
        );
        let (owner, _) = tdh::create_user(&fx.pool).await;
        tdh::grant_repo_access(&fx.pool, src.repo, owner).await;
        // The owner sees the target too, so the token's list alone decides below.
        tdh::grant_repo_access(&fx.pool, tgt.repo, owner).await;
        let request = |auth| {
            approval::request_approval(
                State(fx.state.clone()),
                Extension(auth),
                Json(approval::ApprovalRequest {
                    source_repository: src.key.clone(),
                    target_repository: tgt.key.clone(),
                    artifact_id: src.artifact,
                    skip_policy_check: true,
                    notes: None,
                    target_tag: None,
                }),
            )
        };
        let read_only = request(principal(owner, false, Some(&["read:artifacts"]), None)).await;
        let target_outside = request(principal(
            owner,
            false,
            Some(&["write:artifacts"]),
            Some(vec![src.repo]),
        ))
        .await;
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1",
        )
        .bind(src.repo)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        let allowed = request(principal(
            owner,
            false,
            Some(&["write:artifacts"]),
            Some(vec![src.repo, tgt.repo]),
        ))
        .await;
        remove_repos(&fx.pool, &[src.repo, tgt.repo]).await;
        fx.teardown().await;
        forbidden(read_only, "a read token");
        not_found(target_outside, "a target outside the token");
        assert_eq!(rows, 0, "no pending slot is held");
        assert!(allowed.is_ok(), "both ends inside the token");
    }

    /// A source repository the caller cannot see answers the same as one that does
    /// not exist, whatever the shape of the rest of the request.
    #[tokio::test]
    async fn an_approval_request_does_not_reveal_a_hidden_source() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        // A target of another format fails the shape check, if that check is reached.
        let hidden = seeded_repo(&fx.pool, "staging").await;
        let tgt = seeded_repo(&fx.pool, "local").await;
        sqlx::query("UPDATE repositories SET format = 'maven' WHERE id = $1")
            .bind(tgt.repo)
            .execute(&fx.pool)
            .await
            .expect("change the target's format");
        let (stranger, _) = tdh::create_user(&fx.pool).await;
        let result = approval::request_approval(
            State(fx.state.clone()),
            Extension(principal(stranger, false, None, None)),
            Json(approval::ApprovalRequest {
                source_repository: hidden.key.clone(),
                target_repository: tgt.key.clone(),
                artifact_id: hidden.artifact,
                skip_policy_check: true,
                notes: None,
                target_tag: None,
            }),
        )
        .await;
        remove_repos(&fx.pool, &[hidden.repo, tgt.repo]).await;
        fx.teardown().await;
        not_found(result, "a hidden source");
    }

    // -----------------------------------------------------------------------------
    // Promotion order.
    // -----------------------------------------------------------------------------

    /// The JWT form only: a restricted JWT is not an admin and carries no
    /// `promote:artifacts` capability (that takes an API token), so it is
    /// refused before the source is looked up. A STORED restricted token with
    /// the `admin` scope is promote-capable and reaches the lookup; it, and
    /// the hidden source of any caller that may promote, are in
    /// `credential_scope_router_tests`.
    #[tokio::test]
    async fn promotion_by_a_restricted_admin_jwt_is_refused_before_any_lookup() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (hidden, tgt) = (
            seeded_repo(&fx.pool, "staging").await,
            seeded_repo(&fx.pool, "local").await,
        );
        let result = promotion::promote_artifact(
            State(fx.state.clone()),
            Extension(restricted_admin(fx.user_id, vec![fx.repo_id])),
            Path((hidden.key.clone(), hidden.artifact)),
            Json(promotion::PromoteArtifactRequest {
                target_repository: Some(tgt.key.clone()),
                skip_policy_check: false,
                notes: None,
                target_tag: None,
            }),
        )
        .await;
        let absent = promotion::promote_artifact(
            State(fx.state.clone()),
            Extension(restricted_admin(fx.user_id, vec![fx.repo_id])),
            Path((format!("none-{}", Uuid::new_v4()), hidden.artifact)),
            Json(promotion::PromoteArtifactRequest {
                target_repository: Some(tgt.key.clone()),
                skip_policy_check: false,
                notes: None,
                target_tag: None,
            }),
        )
        .await;
        remove_repos(&fx.pool, &[hidden.repo, tgt.repo]).await;
        fx.teardown().await;
        forbidden(result, "a source outside the token");
        forbidden(absent, "a source that does not exist");
    }

    // -----------------------------------------------------------------------------
    // Security policies, configs and the instance-wide views.
    // -----------------------------------------------------------------------------

    fn policy_request(repository_id: Option<Uuid>) -> security::CreatePolicyRequest {
        security::CreatePolicyRequest {
            name: format!("policy-{}", Uuid::new_v4()),
            repository_id,
            max_severity: "high".to_string(),
            block_unscanned: false,
            block_uncataloged: false,
            block_on_fail: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            require_signature: false,
            predicates: None,
        }
    }

    fn empty_policy_update() -> security::UpdatePolicyRequest {
        serde_json::from_str(r#"{"name":"changed"}"#).expect("a partial update")
    }

    /// A restricted token is not an admin, so it writes no scan policy, on its own
    /// repository, another, or the instance.
    #[tokio::test]
    async fn scan_policy_writes_are_refused_to_a_restricted_token() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (foreign, own) = (
            seeded_repo(&fx.pool, "local").await,
            seeded_repo(&fx.pool, "local").await,
        );
        let state = || State(fx.state.clone());
        let full = || principal(fx.user_id, true, None, None);
        let token = || restricted_admin(fx.user_id, vec![own.repo]);
        let foreign_policy = security::create_policy(
            state(),
            Extension(full()),
            Json(policy_request(Some(foreign.repo))),
        )
        .await
        .expect("a full admin creates a policy")
        .0
        .id;
        let global_policy =
            security::create_policy(state(), Extension(full()), Json(policy_request(None)))
                .await
                .expect("a full admin creates a global policy")
                .0
                .id;

        let create_foreign = security::create_policy(
            state(),
            Extension(token()),
            Json(policy_request(Some(foreign.repo))),
        )
        .await;
        let create_global =
            security::create_policy(state(), Extension(token()), Json(policy_request(None))).await;
        let update_foreign = security::update_policy(
            state(),
            Extension(token()),
            Path(foreign_policy),
            Json(empty_policy_update()),
        )
        .await;
        let update_global = security::update_policy(
            state(),
            Extension(token()),
            Path(global_policy),
            Json(empty_policy_update()),
        )
        .await;
        let delete_foreign =
            security::delete_policy(state(), Extension(token()), Path(foreign_policy)).await;
        let delete_global =
            security::delete_policy(state(), Extension(token()), Path(global_policy)).await;
        let surviving: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scan_policies WHERE id = ANY($1) AND name <> 'changed'",
        )
        .bind(vec![foreign_policy, global_policy])
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        let own_create = security::create_policy(
            state(),
            Extension(token()),
            Json(policy_request(Some(own.repo))),
        )
        .await;
        let _ = sqlx::query("DELETE FROM scan_policies WHERE id = $1")
            .bind(global_policy)
            .execute(&fx.pool)
            .await;
        remove_repos(&fx.pool, &[foreign.repo, own.repo]).await;
        fx.teardown().await;

        forbidden(create_foreign, "create on another repository");
        forbidden(create_global, "create of a global policy");
        forbidden(update_foreign, "update of another repository's policy");
        forbidden(update_global, "update of a global policy");
        forbidden(delete_foreign, "delete of another repository's policy");
        forbidden(delete_global, "delete of a global policy");
        assert_eq!(surviving, 2, "a refused write changes nothing");
        forbidden(own_create, "a policy on its own repository");
    }

    #[tokio::test]
    async fn scan_policies_and_configs_follow_repository_visibility() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let hidden = seeded_repo(&fx.pool, "local").await;
        let state = || State(fx.state.clone());
        let full = || principal(fx.user_id, true, None, None);
        let policy = security::create_policy(
            state(),
            Extension(full()),
            Json(policy_request(Some(hidden.repo))),
        )
        .await
        .expect("seed a scan policy")
        .0
        .id;
        sqlx::query("INSERT INTO scan_configs (repository_id, scan_enabled) VALUES ($1, true)")
            .bind(hidden.repo)
            .execute(&fx.pool)
            .await
            .expect("seed a scan config");
        let (stranger, _) = tdh::create_user(&fx.pool).await;
        let (member, _) = tdh::create_user(&fx.pool).await;
        tdh::grant_repo_access(&fx.pool, hidden.repo, member).await;
        let session = |user| principal(user, false, None, None);
        let policies = |auth| security::list_policies(state(), Extension(auth));
        let configs = |auth| security::list_scan_configs(state(), Extension(auth));
        let has_policy = |r: crate::error::Result<Json<Vec<security::PolicyResponse>>>| {
            r.expect("list policies").0.iter().any(|p| p.id == policy)
        };
        let has_config = |r: crate::error::Result<Json<Vec<security::ScanConfigResponse>>>| {
            r.expect("list configs")
                .0
                .iter()
                .any(|c| c.repository_id == hidden.repo)
        };
        let stranger_policies = has_policy(policies(session(stranger)).await);
        let member_policies = has_policy(policies(session(member)).await);
        let admin_policies = has_policy(policies(full()).await);
        let stranger_configs = has_config(configs(session(stranger)).await);
        let member_configs = has_config(configs(session(member)).await);
        let stranger_get =
            security::get_policy(state(), Extension(session(stranger)), Path(policy)).await;
        let member_get =
            security::get_policy(state(), Extension(session(member)), Path(policy)).await;
        remove_repos(&fx.pool, &[hidden.repo]).await;
        fx.teardown().await;
        assert!(!stranger_policies, "a user with no grant does not list it");
        assert!(member_policies, "a member lists it");
        assert!(admin_policies, "an unrestricted admin lists it");
        assert!(!stranger_configs, "nor the config");
        assert!(member_configs, "a member lists the config");
        not_found(stranger_get, "a policy by id with no grant");
        assert!(member_get.is_ok(), "a member reads it by id");
    }

    #[tokio::test]
    async fn instance_wide_views_take_an_unrestricted_admin() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let foreign = seeded_repo(&fx.pool, "local").await;
        let token = || restricted_admin(fx.user_id, vec![fx.repo_id]);
        let state = || State(fx.state.clone());
        let dashboard = security::get_dashboard(state(), Extension(token())).await;
        let scores = security::get_all_scores(state(), Extension(token())).await;
        let scans = security::list_scans(
            state(),
            Extension(token()),
            Query(serde_json::from_str("{}").expect("an empty query")),
        )
        .await;
        let audit = admin::list_audit_logs(
            state(),
            Extension(token()),
            Query(serde_json::from_str("{}").expect("an empty query")),
        )
        .await;
        let scan_foreign_artifact = security::trigger_scan(
            state(),
            Extension(token()),
            Json(security::TriggerScanRequest {
                artifact_id: Some(foreign.artifact),
                repository_id: None,
                bypass_dedup: None,
            }),
        )
        .await;
        let scan_foreign_repo = security::trigger_scan(
            state(),
            Extension(token()),
            Json(security::TriggerScanRequest {
                artifact_id: None,
                repository_id: Some(foreign.repo),
                bypass_dedup: None,
            }),
        )
        .await;
        let full_dashboard =
            security::get_dashboard(state(), Extension(principal(fx.user_id, true, None, None)))
                .await;
        remove_repos(&fx.pool, &[foreign.repo]).await;
        fx.teardown().await;
        forbidden(dashboard, "the dashboard");
        forbidden(scores, "the scores");
        forbidden(scans, "the unfiltered scan list");
        forbidden(audit, "the audit log");
        forbidden(
            scan_foreign_artifact,
            "a scan of another repository's artifact",
        );
        forbidden(scan_foreign_repo, "a scan of another repository");
        assert!(full_dashboard.is_ok(), "an unrestricted admin keeps it");
    }
}
