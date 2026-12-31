//! Background automatic promotion worker (#7404).
//!
//! `promotion_rules.auto_promote` was stored and returned by the API but never
//! acted on. This worker sweeps enabled `auto_promote` rules and drives every
//! eligible artifact in their source repository through [`promote_artifact`],
//! the same handler as a manual promotion. Reusing that handler keeps the
//! quality gate, promotion policies, approval requirement, holds, audit trail
//! and scan-state carry-over identical between automatic and manual promotions.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Extension, Path, State};
use axum::Json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::api::handlers::promotion::{promote_artifact, PromoteArtifactRequest};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::services::cluster_work::try_acquire_scheduler_lease_quiet;
use crate::services::promotion_rule_service::PromotionRuleService;

const TICK_INTERVAL: Duration = Duration::from_secs(30);
const LEASE_NAME: &str = "auto_promotion";
const LEASE_TTL_SECS: f64 = 300.0;
/// Bound the work of one tick per rule so a large backlog cannot starve other
/// rules or hold the lease indefinitely; the next tick picks up the rest.
const CANDIDATES_PER_RULE: i64 = 100;

/// Spawn the periodic automatic-promotion worker. Every replica ticks; a
/// scheduler lease picks one per tick. Detached deliberately: lifecycle is
/// governed by `shutdown`.
pub fn spawn(state: SharedState, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {}
            }
            if let Err(e) = tick(&state).await {
                tracing::warn!(error = %e, "auto-promotion tick failed");
            }
        }
    });
}

/// One sweep of all enabled `auto_promote` rules. Returns the number of
/// artifacts promoted, or `None` when another replica holds the lease or this
/// replica is draining for shutdown.
pub async fn tick(state: &SharedState) -> Result<Option<usize>> {
    let Some(_lease) =
        try_acquire_scheduler_lease_quiet(&state.db, LEASE_NAME, LEASE_TTL_SECS).await
    else {
        return Ok(None);
    };
    let Some(actor) = system_actor(&state.db).await? else {
        tracing::warn!(
            "auto-promotion skipped: no active global admin account to attribute promotions to"
        );
        return Ok(None);
    };
    let rules = PromotionRuleService::new(state.db.clone())
        .list_auto_promote_rules()
        .await?;
    sweep_rules(state, &actor, &rules).await.map(Some)
}

/// Sweep a specific set of `auto_promote` rules as `actor`. Split from [`tick`]
/// so tests can drive one sweep deterministically without the scheduler lease
/// or an ambient admin account.
pub(crate) async fn sweep_rules(
    state: &SharedState,
    actor: &AuthExtension,
    rules: &[crate::models::promotion::PromotionRule],
) -> Result<usize> {
    if rules.is_empty() {
        return Ok(0);
    }
    let rule_service = PromotionRuleService::new(state.db.clone());

    let mut repo_keys: HashMap<Uuid, String> = HashMap::new();
    for rule in rules {
        for repo_id in [rule.source_repo_id, rule.target_repo_id] {
            if repo_keys.contains_key(&repo_id) {
                continue;
            }
            let key: Option<String> =
                sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
                    .bind(repo_id)
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
            if let Some(key) = key {
                repo_keys.insert(repo_id, key);
            }
        }
    }

    let mut promoted_count = 0;
    // Evaluate each source artifact once against every auto_promote rule for
    // that source; the callback promotes to the target of the rule that passed,
    // so multiple rules from one source can feed different targets.
    let mut sources: Vec<Uuid> = Vec::new();
    for rule in rules {
        if !repo_keys.contains_key(&rule.source_repo_id)
            || !repo_keys.contains_key(&rule.target_repo_id)
        {
            tracing::warn!(
                rule = %rule.name,
                "auto-promotion rule references a missing repository"
            );
            continue;
        }
        if !sources.contains(&rule.source_repo_id) {
            sources.push(rule.source_repo_id);
        }
    }

    for source_repo_id in sources {
        let source_key = &repo_keys[&source_repo_id];
        let target_repo_ids: Vec<Uuid> = rules
            .iter()
            .filter(|r| r.source_repo_id == source_repo_id)
            .map(|r| r.target_repo_id)
            .collect();
        if target_repo_ids.is_empty() {
            continue;
        }

        let keys = repo_keys.clone();
        for artifact_id in candidate_artifacts(&state.db, source_repo_id, &target_repo_ids).await? {
            let source_key = source_key.clone();
            let keys = keys.clone();
            let promote = |aid, _source_repo_id, target_repo_id, rule_name| {
                let state = state.clone();
                let actor = actor.clone();
                let source_key = source_key.clone();
                let keys = keys.clone();
                async move {
                    let Some(target_key) = keys.get(&target_repo_id) else {
                        return Err(AppError::NotFound(
                            "Auto-promotion target repository not found".to_string(),
                        ));
                    };
                    let response = promote_artifact(
                        State(state),
                        Extension(actor),
                        Path((source_key, aid)),
                        Json(PromoteArtifactRequest {
                            target_repository: Some(target_key.clone()),
                            skip_policy_check: false,
                            notes: Some(format!(
                                "Automatic promotion by rule '{rule_name}' (#7404)"
                            )),
                        }),
                    )
                    .await?;
                    Ok(response.promoted)
                }
            };

            match rule_service
                .try_auto_promote(artifact_id, source_repo_id, promote)
                .await
            {
                Ok(results) => {
                    for result in results {
                        if result.promoted {
                            promoted_count += 1;
                            tracing::info!(
                                rule = %result.rule_name,
                                artifact_id = %result.artifact_id,
                                target_repo_id = %result.target_repo_id,
                                "auto-promoted artifact"
                            );
                        } else if !result.violations.is_empty() {
                            tracing::debug!(
                                rule = %result.rule_name,
                                artifact_id = %result.artifact_id,
                                violations = ?result.violations,
                                "auto-promotion rule not satisfied"
                            );
                        }
                    }
                }
                Err(e) => tracing::warn!(
                    source_repo_id = %source_repo_id,
                    artifact_id = %artifact_id,
                    error = %e,
                    "auto-promotion evaluation or promotion failed"
                ),
            }
        }
    }

    Ok(promoted_count)
}

/// Live source artifacts that have no counterpart in any target path of the
/// source's rules and no recorded promotion history for those pairs (so a
/// deleted target copy is not resurrected on every tick, and a prior promotion
/// is not retried forever).
async fn candidate_artifacts(
    db: &PgPool,
    source_repo_id: Uuid,
    target_repo_ids: &[Uuid],
) -> Result<Vec<Uuid>> {
    sqlx::query_scalar::<_, Uuid>(
        r#"
        SELECT a.id
        FROM artifacts a
        JOIN repositories r ON r.id = a.repository_id
        WHERE r.repo_type IN ('local', 'staging')
          AND a.repository_id = $1
          AND a.is_deleted = false
          AND NOT EXISTS (
              SELECT 1 FROM artifacts t
              WHERE t.repository_id = ANY($2) AND t.path = a.path AND t.is_deleted = false
          )
          AND NOT EXISTS (
              SELECT 1 FROM promotion_history ph
              WHERE ph.artifact_id = a.id
                AND ph.source_repo_id = $1
                AND ph.target_repo_id = ANY($2)
          )
        ORDER BY a.created_at ASC
        LIMIT $3
        "#,
    )
    .bind(source_repo_id)
    .bind(target_repo_ids)
    .bind(CANDIDATES_PER_RULE)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// The bootstrap global admin is the actor for automatic promotions.
///
/// `promote_artifact` requires an admin-capable principal with a global
/// (NULL-scoped) role assignment to pass the tenant-ownership gate across any
/// source/target pair an admin configured. Using a real user row also satisfies
/// `promotion_history.promoted_by`'s foreign key and gives the audit entry an
/// attributable actor; the promotion notes name the rule that initiated it.
async fn system_actor(db: &PgPool) -> Result<Option<AuthExtension>> {
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        r#"
        SELECT u.id, u.username, u.email
        FROM users u
        JOIN role_assignments ra ON ra.user_id = u.id
        JOIN roles r ON r.id = ra.role_id
        WHERE u.is_admin = true AND u.is_active = true
          AND r.name = 'admin' AND ra.repository_id IS NULL
        ORDER BY u.created_at ASC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(row.map(|(user_id, username, email)| AuthExtension {
        user_id,
        username,
        email,
        is_admin: true,
        is_api_token: false,
        is_service_account: false,
        scopes: Some(vec!["promote:artifacts".to_string()]),
        allowed_repo_ids: AccessScope::Admin,
        iat_ms: None,
    }))
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::repository_service::RepositoryService;
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    const CONTENT: &[u8] = b"ak7404-auto-promote-content";

    struct Harness {
        pool: PgPool,
        // Session-level advisory lock serializing these DB-backed tests so one
        // test's sweep cannot act on another test's rules and artifacts.
        _lock: sqlx::pool::PoolConnection<sqlx::Postgres>,
        state: SharedState,
        actor: AuthExtension,
        source: Uuid,
        source_key: String,
        target: Uuid,
        target_key: String,
        target2: Uuid,
        target2_key: String,
        admin_id: Uuid,
    }

    impl Harness {
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let mut lock = pool
                .acquire()
                .await
                .expect("acquire advisory lock connection");
            sqlx::query("SELECT pg_advisory_lock(7404)")
                .execute(&mut *lock)
                .await
                .expect("acquire auto-promotion test advisory lock");
            let (source, source_key, source_dir) =
                tdh::create_repo(&pool, "local", "generic").await;
            let (target, target_key, _) = tdh::create_repo(&pool, "local", "generic").await;
            let (target2, target2_key, _) = tdh::create_repo(&pool, "local", "generic").await;
            let state = tdh::build_state(pool.clone(), source_dir.to_str().unwrap());
            let (admin_id, _) = tdh::create_user(&pool).await;
            sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
                .bind(admin_id)
                .execute(&pool)
                .await
                .expect("make admin");
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id) \
                 SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
            )
            .bind(admin_id)
            .execute(&pool)
            .await
            .expect("grant global admin role");
            let actor = AuthExtension {
                scopes: Some(vec!["promote:artifacts".to_string()]),
                ..tdh::admin_auth(admin_id, "ak7404-admin")
            };
            Some(Self {
                pool,
                _lock: lock,
                state,
                actor,
                source,
                source_key,
                target,
                target_key,
                target2,
                target2_key,
                admin_id,
            })
        }

        async fn storage_for(&self, repo_id: Uuid) -> Arc<dyn crate::storage::StorageBackend> {
            let repo = RepositoryService::new(self.pool.clone())
                .get_by_id(repo_id)
                .await
                .expect("get repo");
            self.state
                .storage_for_repo(&repo.storage_location())
                .expect("storage backend")
        }

        async fn seed_artifact(&self) -> Uuid {
            let id = Uuid::new_v4();
            let path = format!("ak7404/{id}");
            let bytes = Bytes::from_static(CONTENT);
            let checksum = format!("{:x}", Sha256::digest(&bytes));
            self.storage_for(self.source)
                .await
                .put(&path, bytes)
                .await
                .expect("put source bytes");
            sqlx::query(
                r#"
                INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes,
                                       checksum_sha256, content_type, storage_key, is_deleted)
                VALUES ($1, $2, 'ak7404', $3, '1.0.0', $4, $5, 'application/octet-stream', $3, false)
                "#,
            )
            .bind(id)
            .bind(self.source)
            .bind(&path)
            .bind(CONTENT.len() as i64)
            .bind(&checksum)
            .execute(&self.pool)
            .await
            .expect("insert source artifact");
            id
        }

        async fn make_rule(
            &self,
            tag: &str,
            is_enabled: bool,
            auto_promote: bool,
            max_cve_severity: Option<&str>,
        ) -> Uuid {
            self.make_rule_to(tag, is_enabled, auto_promote, max_cve_severity, self.target)
                .await
        }

        async fn make_rule_to(
            &self,
            tag: &str,
            is_enabled: bool,
            auto_promote: bool,
            max_cve_severity: Option<&str>,
            target: Uuid,
        ) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_rules \
                 (id, name, source_repo_id, target_repo_id, is_enabled, max_cve_severity, auto_promote) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(id)
            .bind(format!("ak7404-{tag}"))
            .bind(self.source)
            .bind(target)
            .bind(is_enabled)
            .bind(max_cve_severity)
            .bind(auto_promote)
            .execute(&self.pool)
            .await
            .expect("insert rule");
            id
        }

        async fn run_sweep(&self, rule_ids: &[Uuid]) -> usize {
            let service = PromotionRuleService::new(self.pool.clone());
            let mut rules = Vec::with_capacity(rule_ids.len());
            for id in rule_ids {
                rules.push(service.get(*id).await.expect("fetch rule"));
            }
            sweep_rules(&self.state, &self.actor, &rules)
                .await
                .expect("sweep rules")
        }

        async fn artifact_count(&self, repo: Uuid) -> i64 {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
            )
            .bind(repo)
            .fetch_one(&self.pool)
            .await
            .expect("count target artifacts")
        }

        async fn audit_count(&self, artifact_id: Uuid, action: &str) -> i64 {
            // `PromotionAudit::record` is fire-and-forget, so poll briefly for
            // the detached INSERT to land.
            for _ in 0..40 {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM audit_log WHERE resource_id = $1 AND action = $2",
                )
                .bind(artifact_id)
                .bind(action)
                .fetch_one(&self.pool)
                .await
                .expect("count audit rows");
                if count > 0 {
                    return count;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            0
        }

        async fn cleanup(self) {
            let _ = sqlx::query(
                "DELETE FROM audit_log \
                 WHERE details->>'source_repository' IN ($1, $2, $3) \
                    OR details->>'target_repository' IN ($1, $2, $3)",
            )
            .bind(&self.source_key)
            .bind(&self.target_key)
            .bind(&self.target2_key)
            .execute(&self.pool)
            .await;
            for repo in [self.source, self.target, self.target2] {
                let _ = sqlx::query(
                    "DELETE FROM promotion_approvals WHERE source_repo_id = $1 OR target_repo_id = $1",
                )
                .bind(repo)
                .execute(&self.pool)
                .await;
                let _ = sqlx::query(
                    "DELETE FROM promotion_history WHERE source_repo_id = $1 OR target_repo_id = $1",
                )
                .bind(repo)
                .execute(&self.pool)
                .await;
                let _ = sqlx::query(
                    "DELETE FROM promotion_rules WHERE source_repo_id = $1 OR target_repo_id = $1",
                )
                .bind(repo)
                .execute(&self.pool)
                .await;
                let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                    .bind(repo)
                    .execute(&self.pool)
                    .await;
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(repo)
                    .execute(&self.pool)
                    .await;
            }
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(self.admin_id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(self.admin_id)
                .execute(&self.pool)
                .await;
        }
    }

    /// Regression for #7404: an enabled `auto_promote` rule must actually copy
    /// the artifact with the full manual promotion stack (history, notes, audit)
    /// and must not copy it again on the next sweep.
    #[tokio::test]
    async fn auto_promote_rule_promotes_and_is_idempotent() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let artifact = h.seed_artifact().await;
        let rule = h.make_rule("enabled", true, true, None).await;

        assert_eq!(h.run_sweep(&[rule]).await, 1);
        assert_eq!(h.artifact_count(h.target).await, 1);

        let (promoted_by, notes, status): (Option<Uuid>, Option<String>, String) = sqlx::query_as(
            "SELECT promoted_by, notes, status FROM promotion_history \
                 WHERE artifact_id = $1 AND source_repo_id = $2 AND target_repo_id = $3",
        )
        .bind(artifact)
        .bind(h.source)
        .bind(h.target)
        .fetch_one(&h.pool)
        .await
        .expect("promotion history row");
        assert_eq!(promoted_by, Some(h.admin_id));
        assert_eq!(status, "promoted");
        assert!(
            notes
                .as_deref()
                .unwrap_or_default()
                .contains("Automatic promotion by rule 'ak7404-enabled'"),
            "promotion notes should name the rule; got {notes:?}"
        );
        assert_eq!(h.audit_count(artifact, "ARTIFACT_PROMOTED").await, 1);

        // A second sweep sees the target copy and the history row: no duplicate.
        assert_eq!(h.run_sweep(&[rule]).await, 0);
        assert_eq!(h.artifact_count(h.target).await, 1);
        h.cleanup().await;
    }

    /// Disabled rules and rules with `auto_promote = false` stay manual-only.
    #[tokio::test]
    async fn disabled_or_opted_out_rules_do_not_promote() {
        let Some(h) = Harness::new().await else {
            return;
        };
        h.seed_artifact().await;
        let disabled = h.make_rule("disabled", false, true, None).await;
        let manual = h.make_rule("manual-only", true, false, None).await;

        assert_eq!(h.run_sweep(&[disabled, manual]).await, 0);
        assert_eq!(h.artifact_count(h.target).await, 0);
        h.cleanup().await;
    }

    /// A `max_cve_severity` rule fails closed on an unscanned artifact, then
    /// promotes it once a clean scan exists — proving both criteria evaluation
    /// and the real promotion callback run in the same sweep.
    #[tokio::test]
    async fn cve_rule_fails_closed_until_clean_scan() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let artifact = h.seed_artifact().await;
        let rule = h.make_rule("cve", true, true, Some("medium")).await;

        assert_eq!(h.run_sweep(&[rule]).await, 0);
        assert_eq!(h.artifact_count(h.target).await, 0);

        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                       findings_count, high_count, completed_at, checksum_sha256) \
             SELECT $1, $2, 'dependency', 'completed', 0, 0, NOW(), checksum_sha256 \
             FROM artifacts WHERE id = $1",
        )
        .bind(artifact)
        .bind(h.source)
        .execute(&h.pool)
        .await
        .expect("insert clean scan");

        assert_eq!(h.run_sweep(&[rule]).await, 1);
        assert_eq!(h.artifact_count(h.target).await, 1);
        assert_eq!(h.audit_count(artifact, "ARTIFACT_PROMOTED").await, 1);

        let rules = PromotionRuleService::new(h.pool.clone())
            .list_auto_promote_rules()
            .await
            .unwrap();
        assert!(rules.iter().any(|r| r.id == rule));
        h.cleanup().await;
    }

    /// The scheduled entry point discovers the oldest active global admin and
    /// attributes the promotion through `system_actor`.
    #[tokio::test]
    async fn tick_promotes_using_system_actor() {
        let Some(h) = Harness::new().await else {
            return;
        };
        // Only this test uses the `auto_promotion` lease; expire any stale
        // claim left by another test process so the tick is deterministic.
        let _ = sqlx::query(
            "UPDATE scheduler_leases SET lease_expires_at = NOW() \
             WHERE job_name = 'auto_promotion'",
        )
        .execute(&h.pool)
        .await;
        let actor = system_actor(&h.pool).await.unwrap().expect("global admin");
        assert!(actor.is_admin);
        let artifact = h.seed_artifact().await;
        h.make_rule("tick", true, true, None).await;

        assert!(tick(&h.state).await.unwrap().is_some());
        assert_eq!(h.artifact_count(h.target).await, 1);
        let promoted_by: Option<Uuid> =
            sqlx::query_scalar("SELECT promoted_by FROM promotion_history WHERE artifact_id = $1")
                .bind(artifact)
                .fetch_one(&h.pool)
                .await
                .expect("history row");
        assert_eq!(promoted_by, Some(actor.user_id));
        h.cleanup().await;
    }

    /// Two enabled rules sharing a source but targeting different release
    /// repositories must each promote the artifact to their own target.
    #[tokio::test]
    async fn multiple_rules_from_one_source_promote_to_their_own_targets() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let artifact = h.seed_artifact().await;
        let first = h.make_rule_to("first", true, true, None, h.target).await;
        let second = h.make_rule_to("second", true, true, None, h.target2).await;

        assert_eq!(h.run_sweep(&[first, second]).await, 2);
        assert_eq!(h.artifact_count(h.target).await, 1);
        assert_eq!(h.artifact_count(h.target2).await, 1);
        let notes: Vec<Option<String>> =
            sqlx::query_scalar("SELECT notes FROM promotion_history WHERE artifact_id = $1")
                .bind(artifact)
                .fetch_all(&h.pool)
                .await
                .expect("promotion history");
        assert_eq!(notes.len(), 2);
        assert!(notes.iter().any(|n| n
            .as_deref()
            .unwrap_or_default()
            .contains("Automatic promotion by rule 'ak7404-first'")));
        assert!(notes.iter().any(|n| n
            .as_deref()
            .unwrap_or_default()
            .contains("Automatic promotion by rule 'ak7404-second'")));
        h.cleanup().await;
    }
}
