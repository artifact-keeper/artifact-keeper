//! #2024 first slice: `max_age_days.min_keep` and `config.match.path_prefix`.
//!
//! Both features ride on the same invariant as the exclusion list: the
//! dry-run preview and the live run expand the same SQL macro, so what an
//! operator approved in the preview is exactly what the sweep deletes.

use super::tests::{
    insert_max_age_test_artifact, insert_max_age_test_repository, is_deleted, make_policy,
    make_service_for_validation,
};
use super::*;
use serde_json::json;

/// Insert a 123-byte artifact at `path`, `days_ago` old, with `name` as its
/// retention-group key (the shared helper gives every row a unique name).
pub(super) async fn artifact_named(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    name: &str,
    path: &str,
    version: &str,
    days_ago: i32,
) -> Uuid {
    let storage_key = format!("generic/{}", Uuid::new_v4());
    let id =
        insert_max_age_test_artifact(conn, repository_id, path, version, &storage_key, days_ago)
            .await;
    sqlx::query("UPDATE artifacts SET name = $2 WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(&mut *conn)
        .await
        .expect("rename fixture artifact");
    id
}

pub(super) fn policy(
    policy_type: &str,
    repository_id: Option<Uuid>,
    config: serde_json::Value,
) -> LifecyclePolicy {
    let mut policy = make_policy(Uuid::new_v4(), "scope coverage", policy_type);
    policy.repository_id = repository_id;
    policy.config = config;
    policy
}

/// Run a dry run then a live run of `policy` and assert the live run removed
/// exactly what the preview matched. Returns the preview.
pub(super) async fn preview_then_run(
    conn: &mut sqlx::PgConnection,
    policy: &LifecyclePolicy,
) -> PolicyExecutionResult {
    let preview = LifecycleService::dispatch_execute(conn, policy, true)
        .await
        .expect("dry run must succeed");
    let executed = LifecycleService::dispatch_execute(conn, policy, false)
        .await
        .expect("live run must succeed");
    assert_eq!(
        (executed.artifacts_removed, executed.bytes_freed),
        (preview.artifacts_matched, preview.bytes_matched),
        "the live run must delete exactly what the dry run previewed"
    );
    preview
}

// ── validation ────────────────────────────────────────────────────────────

#[tokio::test]
async fn min_keep_validation_2024() {
    let service = make_service_for_validation();
    service
        .validate_policy_config("max_age_days", &json!({"days": 14, "min_keep": 5}))
        .expect("min_keep is a max_age_days key");
    service
        .validate_policy_config("max_age_days", &json!({"max_age_days": 14, "min_keep": 1}))
        .expect("min_keep combines with the flat alias");
    for bad in [json!(0), json!(-1), json!("5"), json!(1.5), json!(null)] {
        let err = service
            .validate_policy_config("max_age_days", &json!({"days": 14, "min_keep": bad}))
            .expect_err(&format!("min_keep {bad} must be rejected"));
        assert!(err.to_string().contains("min_keep"), "{err}");
    }
    // `max_versions` already is a keep-N policy; the key means nothing there
    // and must not be accepted as if it did.
    for policy_type in ["max_versions", "no_downloads_days", "size_quota_bytes"] {
        let mut config = json!({"min_keep": 3});
        config[allowed_config_keys(policy_type)[0]] = json!(5);
        assert!(service
            .validate_policy_config(policy_type, &config)
            .is_err());
    }
    assert_eq!(parse_min_keep(&json!({"days": 1})).unwrap(), None);
    assert_eq!(parse_min_keep(&json!({"min_keep": 7})).unwrap(), Some(7));
}

#[tokio::test]
async fn match_validation_2024() {
    let service = make_service_for_validation();
    for (policy_type, base) in [
        ("max_age_days", json!({"days": 14})),
        ("max_versions", json!({"keep": 2})),
        ("no_downloads_days", json!({"days": 14})),
        ("tag_pattern_keep", json!({"pattern": "^v"})),
        ("tag_pattern_delete", json!({"pattern": "^v"})),
        ("size_quota_bytes", json!({"quota_bytes": 10})),
    ] {
        let mut config = base.clone();
        config["match"] = json!({"path_prefix": "builds/"});
        service
            .validate_policy_config(policy_type, &config)
            .unwrap_or_else(|e| panic!("{policy_type} must accept match.path_prefix: {e}"));
    }
    // Proposed selectors that are not implemented yet must fail loudly.
    for key in ["tag_pattern", "repository", "path_prefixes"] {
        let err = service
            .validate_policy_config("max_age_days", &json!({"days": 1, "match": {key: "x"}}))
            .expect_err(&format!("match.{key} must be rejected"));
        assert!(err.to_string().contains(&format!("match.{key}")), "{err}");
    }
    for bad in [
        json!("builds/"),
        json!(["builds/"]),
        json!({"path_prefix": ""}),
        json!({"path_prefix": 5}),
        json!({"path_prefix": null}),
    ] {
        assert!(
            service
                .validate_policy_config("max_age_days", &json!({"days": 1, "match": bad}))
                .is_err(),
            "match {bad} must be rejected"
        );
    }
    assert_eq!(parse_match(&json!({"match": {}})).unwrap(), (None, None));
    assert_eq!(
        parse_policy_filters(&json!({"days": 1})).unwrap(),
        PolicyFilters::default(),
        "a config without exclude/match must produce inert filters"
    );
}

// ── SQL shape ─────────────────────────────────────────────────────────────

#[test]
fn every_statement_pair_carries_the_shared_filters_2024() {
    let mut pairs = vec![
        (NO_DOWNLOADS_SELECT_SQL, NO_DOWNLOADS_SELECT_SQL, "$5"),
        (
            concat!(max_versions_ranked_cte!(), "SELECT"),
            concat!(max_versions_ranked_cte!(), "UPDATE"),
            "$5",
        ),
    ];
    for scoped in [true, false] {
        for min_keep in [true, false] {
            let (select, update) = (max_age_sql(scoped, min_keep), max_age_sql(scoped, min_keep));
            pairs.push((select, update, if scoped { "$5" } else { "$4" }));
        }
    }
    for min_keep in [true, false] {
        let select = super::conditions::composite_sql(min_keep);
        let update = select;
        pairs.push((select, update, "$6"));
    }
    for (select, update, prefix) in pairs {
        // `match.version_pattern` binds right after `match.path_prefix`.
        let version_pattern = format!("${}", prefix[1..].parse::<u8>().unwrap() + 1);
        for sql in [select, update] {
            assert!(
                sql.contains(&format!("({version_pattern}::TEXT IS NULL OR COALESCE("))
                    && sql.contains(&format!("version, '') ~ {version_pattern}::TEXT)")),
                "match.version_pattern must bind at {version_pattern}:\n{sql}"
            );
            assert!(
                sql.contains("::TEXT IS NULL OR starts_with("),
                "missing path_prefix predicate:\n{sql}"
            );
            assert!(
                sql.contains(&format!("{prefix}::TEXT IS NULL")),
                "path_prefix must bind at {prefix}:\n{sql}"
            );
            assert!(
                sql.contains("version, '') = ANY("),
                "missing exclusion:\n{sql}"
            );
            // `exclude.labels` and `match.labels` bind after
            // `match.version_pattern` (#7223).
            let at = |offset: u8| format!("${}", prefix[1..].parse::<u8>().unwrap() + offset);
            assert!(
                sql.contains(&format!(
                    "({}::JSONB = '{{}}'::JSONB OR a.id NOT IN (",
                    at(2)
                )),
                "exclude.labels must bind at {}:\n{sql}",
                at(2)
            );
            assert!(
                sql.contains(&format!("({}::JSONB = '{{}}'::JSONB OR a.id IN (", at(3))),
                "match.labels must bind at {}:\n{sql}",
                at(3)
            );
        }
    }
}

#[test]
fn min_keep_sql_ranks_like_max_versions_and_ages_like_max_age_2024() {
    for (scoped, keep_param) in [(true, "$9"), (false, "$8")] {
        let (select, update) = (max_age_sql(scoped, true), max_age_sql(scoped, true));
        for sql in [select, update] {
            assert!(sql.contains(retention_rank!()), "{sql}");
            assert!(sql.contains(oci_tag_join!()), "{sql}");
            assert!(
                sql.contains(&format!("expired AND rn > {keep_param}::BIGINT")),
                "{sql}"
            );
            assert!(
                sql.contains(
                    "COALESCE(ot.updated_at, a.created_at) < NOW() - make_interval(days => "
                ),
                "{sql}"
            );
            // The age test is a column of the ranked set, never a filter on
            // it, or the young newest versions would not occupy the slots
            // min_keep reserves.
            assert_eq!(
                sql.matches("COALESCE(ot.updated_at, a.created_at) < NOW()")
                    .count(),
                1
            );
            assert!(sql.contains("::INT) AS expired"), "{sql}");
        }
    }
    // Without min_keep the plain filter query runs: no window function.
    for scoped in [true, false] {
        let (select, update) = (max_age_sql(scoped, false), max_age_sql(scoped, false));
        assert!(!select.contains("row_number()") && !update.contains("row_number()"));
    }
    assert!(max_versions_ranked_cte!().contains(retention_rank!()));
}

// ── behaviour against Postgres ────────────────────────────────────────────

/// "Delete versions older than 30 days, but always keep the 2 newest per
/// package." The newest versions count toward the 2 whether or not they have
/// expired, an excluded tag does not take a slot, and each package is its
/// own group.
#[tokio::test]
async fn max_age_min_keep_keeps_newest_per_group_2024() {
    let Some(pool) = crate::testing::try_pool_with(1).await else {
        return;
    };
    let mut tx = pool.begin().await.expect("begin test transaction");
    let repo = insert_max_age_test_repository(&mut tx).await;
    let mut pkg = Vec::new();
    for (index, age) in [1, 100, 200, 300, 400].into_iter().enumerate() {
        let path = format!("pkg/{index}-{repo}");
        pkg.push(artifact_named(&mut tx, repo, "pkg", &path, &format!("1.{index}"), age).await);
    }
    // Newest of all, but excluded: must neither be deleted nor push `pkg`'s
    // 100-day-old version out of the two kept slots.
    let latest = artifact_named(&mut tx, repo, "pkg", &format!("pkg/l-{repo}"), "latest", 0).await;
    let lone = artifact_named(&mut tx, repo, "other", &format!("other/{repo}"), "1.0", 400).await;

    let config = json!({"days": 30, "min_keep": 2, "exclude": {"versions": ["latest"]}});
    let result = preview_then_run(&mut tx, &policy("max_age_days", Some(repo), config)).await;
    assert_eq!(
        (result.artifacts_matched, result.bytes_matched),
        (3, 369),
        "{result:?}"
    );

    for (id, gone) in [
        (pkg[0], false),
        (pkg[1], false),
        (pkg[2], true),
        (pkg[3], true),
        (pkg[4], true),
        (latest, false),
        (lone, false),
    ] {
        assert_eq!(is_deleted(&mut tx, id).await, gone, "{id}");
    }

    // Negative control: without min_keep the same policy takes every expired
    // row that is left.
    let config = json!({"days": 30, "exclude": {"versions": ["latest"]}});
    let result = preview_then_run(&mut tx, &policy("max_age_days", Some(repo), config)).await;
    assert_eq!(result.artifacts_matched, 2, "{result:?}");
    assert!(is_deleted(&mut tx, pkg[1]).await && is_deleted(&mut tx, lone).await);
    assert!(
        !is_deleted(&mut tx, pkg[0]).await,
        "1-day-old row is inside the window"
    );

    tx.rollback().await.expect("rollback test transaction");
}

/// The legacy unscoped max-age path binds one parameter fewer; the min_keep
/// variant must line up with it. A preview only: a live global run would
/// touch every repository in the shared test database.
#[tokio::test]
async fn max_age_min_keep_global_preview_binds_2024() {
    let Some(pool) = crate::testing::try_pool_with(1).await else {
        return;
    };
    let mut tx = pool.begin().await.expect("begin test transaction");
    let repo = insert_max_age_test_repository(&mut tx).await;
    let group = format!("global-{repo}");
    for (index, age) in [1, 100, 200].into_iter().enumerate() {
        artifact_named(
            &mut tx,
            repo,
            &group,
            &format!("g/{index}-{repo}"),
            "1",
            age,
        )
        .await;
    }
    let config = json!({"days": 30, "min_keep": 1, "match": {"path_prefix": "g/"}});
    let preview =
        LifecycleService::dispatch_execute(&mut tx, &policy("max_age_days", None, config), true)
            .await
            .expect("global min_keep preview must bind cleanly");
    assert!(preview.artifacts_matched >= 2, "{preview:?}");
    tx.rollback().await.expect("rollback test transaction");
}

/// `match.path_prefix` scopes every policy type, in both the preview and the
/// live run: only `builds/` artifacts go, `releases/` survives a policy whose
/// deletion condition it also matches.
#[tokio::test]
async fn match_path_prefix_scopes_every_policy_type_2024() {
    let Some(pool) = crate::testing::try_pool_with(1).await else {
        return;
    };
    let cases = [
        ("max_age_days", json!({"days": 1})),
        ("no_downloads_days", json!({"days": 1})),
        ("tag_pattern_delete", json!({"pattern": "^max-age-test-"})),
        ("max_versions", json!({"keep": 0})),
        // 3 x 123 bytes against 100: enough excess to evict all three, so
        // only the scope keeps `releases/` alive.
        ("size_quota_bytes", json!({"quota_bytes": 100})),
    ];
    for (policy_type, mut config) in cases {
        let mut tx = pool.begin().await.expect("begin test transaction");
        let repo = insert_max_age_test_repository(&mut tx).await;
        let mut ids = Vec::new();
        for path in ["builds/a", "builds/b", "releases/c"] {
            let key = format!("generic/{}", Uuid::new_v4());
            let path = format!("{path}-{repo}");
            ids.push(insert_max_age_test_artifact(&mut tx, repo, &path, "1", &key, 365).await);
        }
        config["match"] = json!({"path_prefix": "builds/"});
        let result = preview_then_run(&mut tx, &policy(policy_type, Some(repo), config)).await;
        assert_eq!(result.artifacts_matched, 2, "{policy_type}: {result:?}");
        assert!(is_deleted(&mut tx, ids[0]).await && is_deleted(&mut tx, ids[1]).await);
        assert!(
            !is_deleted(&mut tx, ids[2]).await,
            "{policy_type} left its scope"
        );
        tx.rollback().await.expect("rollback test transaction");
    }
}

/// The prefix is literal: `%` and `_` are not wildcards, as they would be if
/// the predicate were a `LIKE`.
#[tokio::test]
async fn match_path_prefix_is_literal_2024() {
    let Some(pool) = crate::testing::try_pool_with(1).await else {
        return;
    };
    let mut tx = pool.begin().await.expect("begin test transaction");
    let repo = insert_max_age_test_repository(&mut tx).await;
    let key = format!("generic/{}", Uuid::new_v4());
    let id =
        insert_max_age_test_artifact(&mut tx, repo, &format!("builds/x-{repo}"), "1", &key, 365)
            .await;
    for prefix in ["build%", "build_/", "%"] {
        let config = json!({"days": 1, "match": {"path_prefix": prefix}});
        let result = preview_then_run(&mut tx, &policy("max_age_days", Some(repo), config)).await;
        assert_eq!(
            result.artifacts_matched, 0,
            "{prefix} must not act as a wildcard"
        );
    }
    assert!(!is_deleted(&mut tx, id).await);
    tx.rollback().await.expect("rollback test transaction");
}

// ── match.format ──────────────────────────────────────────────────────────

/// `match.format` takes one format key or a non-empty array of them, rejects
/// anything else, and is accepted by every policy type (#2024).
#[tokio::test]
async fn match_format_validation_2024() {
    let service = make_service_for_validation();
    for (policy_type, base) in [
        ("max_age_days", json!({"days": 14})),
        ("max_versions", json!({"keep": 2})),
        ("no_downloads_days", json!({"days": 14})),
        ("tag_pattern_keep", json!({"pattern": "^v"})),
        ("tag_pattern_delete", json!({"pattern": "^v"})),
        ("size_quota_bytes", json!({"quota_bytes": 10})),
    ] {
        for format in [json!("docker"), json!(["npm", "conda_native"])] {
            let mut config = base.clone();
            config["match"] = json!({"format": format, "path_prefix": "builds/"});
            service
                .validate_policy_config(policy_type, &config)
                .unwrap_or_else(|e| panic!("{policy_type} must accept match.format: {e}"));
        }
    }
    for bad in [
        json!(""),
        json!("Docker"),
        json!("oci"),
        json!([]),
        json!(["npm", 5]),
        json!(["npm", "nope"]),
        json!(5),
        json!(null),
        json!({"name": "npm"}),
    ] {
        let err = service
            .validate_policy_config(
                "max_age_days",
                &json!({"days": 1, "match": {"format": bad}}),
            )
            .expect_err(&format!("match.format {bad} must be rejected"));
        assert!(err.to_string().contains("match.format"), "{bad}: {err}");
    }
    assert!(parse_match_formats(&json!({"days": 1})).unwrap().is_empty());
    assert_eq!(
        parse_match_formats(&json!({"match": {"format": ["npm", "yarn", "npm"]}})).unwrap(),
        vec!["npm".to_string(), "yarn".to_string()],
    );
    // The SQL-level filters are unchanged by a format scope.
    assert_eq!(
        parse_policy_filters(&json!({"days": 1, "match": {"format": "npm"}})).unwrap(),
        PolicyFilters::default(),
    );
}

/// A policy with `match.format` runs only in repositories of that format: the
/// preview and the live run of an assigned and of a global policy skip a
/// repository of another format entirely (#2024).
#[tokio::test]
async fn match_format_limits_execution_to_matching_repositories_2024() {
    let Some(pool) = crate::testing::try_pool_with(3).await else {
        return;
    };
    let svc = LifecycleService::new(pool.clone());
    let make_repo = |format: &'static str| {
        let pool = pool.clone();
        async move {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
                 VALUES ($1, $2, $2, $2, 'local', $3::repository_format)",
            )
            .bind(id)
            .bind(format!("match-format-2024-{id}"))
            .bind(format)
            .execute(&pool)
            .await
            .expect("insert repository");
            id
        }
    };
    let make_artifact = |repository_id: Uuid| {
        let pool = pool.clone();
        async move {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, created_at) \
                 VALUES ($1, $2, 'package', $3, '1', 100, $4, 'application/octet-stream', $3, \
                 NOW() - INTERVAL '30 days')",
            )
            .bind(id)
            .bind(repository_id)
            .bind(id.to_string())
            .bind("b".repeat(64))
            .execute(&pool)
            .await
            .expect("insert artifact");
            id
        }
    };
    let deleted = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT is_deleted FROM artifacts WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("read artifact")
        }
    };

    let npm = make_repo("npm").await;
    let generic = make_repo("generic").await;
    let npm_artifact = make_artifact(npm).await;
    let generic_artifact = make_artifact(generic).await;

    let policy = svc
        .create_policy(CreateLifecyclePolicyRequest {
            name: format!("match-format-2024-{}", Uuid::new_v4()),
            policy_type: "max_age_days".into(),
            config: json!({"days": 1, "match": {"format": "npm"}}),
            repository_ids: Some(vec![npm, generic]),
            ..Default::default()
        })
        .await
        .expect("create policy with match.format");

    let preview = svc.execute_policy(policy.id, true).await.expect("preview");
    assert_eq!(
        (preview.artifacts_matched, preview.bytes_matched),
        (1, 100),
        "only the npm repository is in scope: {preview:?}"
    );
    let run = svc
        .execute_policy(policy.id, false)
        .await
        .expect("live run");
    assert_eq!(run.artifacts_removed, 1, "{run:?}");
    assert!(deleted(npm_artifact).await);
    assert!(
        !deleted(generic_artifact).await,
        "a generic repository is outside match.format"
    );

    // A global policy is scoped the same way. Preview only: a live global run
    // would sweep every repository in the shared test database.
    let global = svc
        .create_policy(CreateLifecyclePolicyRequest {
            name: format!("match-format-2024-global-{}", Uuid::new_v4()),
            policy_type: "tag_pattern_delete".into(),
            config: json!({"pattern": ".*", "match": {"format": ["generic"],
                           "path_prefix": generic_artifact.to_string()}}),
            applies_to_all: true,
            ..Default::default()
        })
        .await
        .expect("create global policy with match.format");
    let preview = svc.execute_policy(global.id, true).await.expect("preview");
    assert_eq!(preview.artifacts_matched, 1, "{preview:?}");
    let npm_scoped = svc
        .update_policy(
            global.id,
            UpdateLifecyclePolicyRequest {
                config: Some(json!({"pattern": ".*", "match": {"format": "npm",
                                    "path_prefix": generic_artifact.to_string()}})),
                ..Default::default()
            },
        )
        .await
        .expect("narrow the global policy to npm");
    let preview = svc
        .execute_policy(npm_scoped.id, true)
        .await
        .expect("preview");
    assert_eq!(
        preview.artifacts_matched, 0,
        "the generic artifact is outside an npm-only global policy: {preview:?}"
    );

    for id in [policy.id, global.id] {
        sqlx::query("DELETE FROM lifecycle_policies WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("delete policy");
    }
    sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
        .bind(vec![npm, generic])
        .execute(&pool)
        .await
        .expect("delete repositories");
}

// ── labels (#7223) ────────────────────────────────────────────────────────

async fn label(conn: &mut sqlx::PgConnection, artifact_id: Uuid, key: &str, value: &str) {
    sqlx::query(
        "INSERT INTO artifact_labels (artifact_id, label_key, label_value) VALUES ($1, $2, $3)",
    )
    .bind(artifact_id)
    .bind(key)
    .bind(value)
    .execute(&mut *conn)
    .await
    .expect("insert artifact label");
}

#[tokio::test]
async fn label_selector_validation_7223() {
    let service = make_service_for_validation();
    let long_key = "k".repeat(128);
    let long_value = "v".repeat(256);
    // An empty `exclude.labels` protects nothing. An empty `match.labels`
    // would scope the policy to everything, so it is refused like an empty
    // `match.path_prefix`.
    service
        .validate_policy_config(
            "max_age_days",
            &json!({"days": 14, "exclude": {"labels": {}}}),
        )
        .expect("an empty exclude.labels is accepted");
    let err = service
        .validate_policy_config(
            "max_age_days",
            &json!({"days": 14, "match": {"labels": {}}}),
        )
        .expect_err("an empty match.labels must be rejected");
    assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    assert!(
        err.to_string().contains("match.labels must not be empty"),
        "{err}"
    );
    for block in ["exclude", "match"] {
        for labels in [
            json!({"retain": "true"}),
            json!({"retain": ""}),
            json!({"env": "ci", "team": "web"}),
            json!({ long_key.as_str(): long_value.as_str() }),
        ] {
            service
                .validate_policy_config(
                    "max_age_days",
                    &json!({"days": 14, block: {"labels": labels}}),
                )
                .unwrap_or_else(|e| panic!("{block}.labels {labels} must be accepted: {e}"));
        }
        let too_many: serde_json::Map<String, serde_json::Value> = (0..=MAX_LABEL_SELECTORS)
            .map(|i| (format!("k{i}"), json!("")))
            .collect();
        for labels in [
            json!("retain"),
            json!(["retain"]),
            json!([{"key": "retain", "value": "true"}]),
            json!(null),
            json!({"retain": true}),
            json!({"retain": 1}),
            json!({"retain": null}),
            json!({"retain": ["true"]}),
            json!({"": "x"}),
            json!({ "k".repeat(129): "x" }),
            json!({"retain": "v".repeat(257)}),
            serde_json::Value::Object(too_many),
        ] {
            let err = service
                .validate_policy_config(
                    "max_age_days",
                    &json!({"days": 14, block: {"labels": labels}}),
                )
                .expect_err(&format!("{block}.labels {labels} must be rejected"));
            assert!(matches!(err, AppError::Validation(_)), "{err:?}");
            assert!(
                err.to_string().contains(&format!("{block}.labels")),
                "{err}"
            );
        }
    }
    let filters = parse_policy_filters(
        &json!({"exclude": {"labels": {"a": "1"}}, "match": {"labels": {"b": ""}}}),
    )
    .unwrap();
    assert_eq!(
        filters.exclusions.labels,
        LabelSelectors::from([("a".into(), "1".into())])
    );
    assert_eq!(
        filters.labels,
        LabelSelectors::from([("b".into(), String::new())])
    );
}

/// The issue's case through the service: two 20-day-old artifacts, one
/// labelled `retain=true`, and a 14-day `max_age_days` policy excluding that
/// label. The preview and the run take only the unlabelled one; once the
/// label is removed the next run takes the other.
#[tokio::test]
async fn exclude_labels_keeps_labelled_artifacts_until_unlabelled_7223() {
    let Some(pool) = crate::testing::try_pool_with(2).await else {
        return;
    };
    let svc = LifecycleService::new(pool.clone());
    let labels = crate::services::artifact_label_service::ArtifactLabelService::new(pool.clone());
    let mut conn = pool.acquire().await.expect("acquire");
    let repo = insert_max_age_test_repository(&mut conn).await;
    let mut ids = Vec::new();
    for name in ["kept", "swept"] {
        let key = format!("generic/{}", Uuid::new_v4());
        let path = format!("{name}-{repo}");
        ids.push(insert_max_age_test_artifact(&mut conn, repo, &path, "1", &key, 20).await);
    }
    let (kept, swept) = (ids[0], ids[1]);
    labels
        .add_label(kept, "retain", "true")
        .await
        .expect("label");

    let policy = svc
        .create_policy(CreateLifecyclePolicyRequest {
            name: format!("exclude-labels-7223-{}", Uuid::new_v4()),
            policy_type: "max_age_days".into(),
            config: json!({"days": 14, "exclude": {"labels": {"retain": "true"}}}),
            repository_ids: Some(vec![repo]),
            ..Default::default()
        })
        .await
        .expect("create policy with exclude.labels");

    let preview = svc.execute_policy(policy.id, true).await.expect("preview");
    assert_eq!(
        (preview.artifacts_matched, preview.bytes_matched),
        (1, 123),
        "{preview:?}"
    );
    let run = svc.execute_policy(policy.id, false).await.expect("run");
    assert_eq!(run.artifacts_removed, 1, "{run:?}");
    assert!(is_deleted(&mut conn, swept).await);
    assert!(
        !is_deleted(&mut conn, kept).await,
        "the retain=true artifact must survive"
    );

    // Another value of the key does not protect it.
    labels
        .add_label(kept, "retain", "false")
        .await
        .expect("relabel");
    let preview = svc.execute_policy(policy.id, true).await.expect("preview");
    assert_eq!(preview.artifacts_matched, 1, "{preview:?}");
    labels.remove_label(kept, "retain").await.expect("unlabel");
    let run = svc.execute_policy(policy.id, false).await.expect("run");
    assert_eq!(run.artifacts_removed, 1, "{run:?}");
    assert!(
        is_deleted(&mut conn, kept).await,
        "unlabelled, it ages out like any other"
    );

    sqlx::query("DELETE FROM lifecycle_policies WHERE id = $1")
        .bind(policy.id)
        .execute(&pool)
        .await
        .expect("delete policy");
    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repo)
        .execute(&pool)
        .await
        .expect("delete repository");
}

/// `exclude.labels` protects and `match.labels` scopes in every policy type,
/// in the preview and the live run: `size_quota_bytes` evicts around a
/// protected artifact, `max_versions` and `min_keep` rank only what is left.
#[tokio::test]
async fn label_selectors_apply_to_every_policy_type_7223() {
    let Some(pool) = crate::testing::try_pool_with(1).await else {
        return;
    };
    let cases = [
        ("max_age_days", json!({"days": 1})),
        ("max_age_days", json!({"days": 1, "min_keep": 1})),
        ("no_downloads_days", json!({"days": 1})),
        ("tag_pattern_delete", json!({"pattern": "^labels-7223"})),
        ("tag_pattern_keep", json!({"pattern": "^nothing-matches"})),
        ("max_versions", json!({"keep": 0})),
        // 4 x 123 bytes against 100: every evictable artifact goes.
        ("size_quota_bytes", json!({"quota_bytes": 100})),
        (
            "composite",
            json!({"conditions": [{"type": "max_age_days", "value": 1}]}),
        ),
    ];
    for (policy_type, base) in cases {
        for (selector, survivors) in [
            // `ci` and `ci-2` carry env=ci, `bare` nothing, `prod` env=prod,
            // oldest first.
            (
                json!({"match": {"labels": {"env": "ci"}}}),
                &["bare", "prod"][..],
            ),
            (
                json!({"exclude": {"labels": {"env": "ci"}}}),
                &["ci", "ci-2"][..],
            ),
            // The excluded row is the newest. It must not take the min_keep
            // slot, so min_keep keeps `bare`.
            (
                json!({"exclude": {"labels": {"env": "prod"}}}),
                &["prod"][..],
            ),
        ] {
            let mut tx = pool.begin().await.expect("begin test transaction");
            let repo = insert_max_age_test_repository(&mut tx).await;
            let mut ids = Vec::new();
            for (index, (name, env)) in
                [("ci", "ci"), ("ci-2", "ci"), ("bare", ""), ("prod", "prod")]
                    .into_iter()
                    .enumerate()
            {
                // One retention group, distinct ages, so min_keep 1 keeps the
                // newest in-scope row and max_versions keep 0 takes all.
                let id = artifact_named(
                    &mut tx,
                    repo,
                    &format!("labels-7223-{repo}"),
                    &format!("{name}-{repo}"),
                    &format!("1.{index}"),
                    400 - index as i32,
                )
                .await;
                if !env.is_empty() {
                    label(&mut tx, id, "env", env).await;
                }
                ids.push((name, id));
            }
            let mut config = base.clone();
            for (key, value) in selector.as_object().unwrap() {
                config[key] = value.clone();
            }
            let result =
                preview_then_run(&mut tx, &policy(policy_type, Some(repo), config.clone())).await;
            let min_keep = config.get("min_keep").is_some();
            let expected = (ids.len() - survivors.len()) as i64 - i64::from(min_keep);
            assert_eq!(
                result.artifacts_matched, expected,
                "{policy_type} {config}: {result:?}"
            );
            // min_keep 1 keeps the newest in-scope row, the last one seeded.
            let newest_in_scope = ids
                .iter()
                .rev()
                .find(|(name, _)| !survivors.contains(name))
                .map(|(name, _)| *name);
            for (name, id) in &ids {
                let survives =
                    survivors.contains(name) || (min_keep && Some(*name) == newest_in_scope);
                assert_eq!(
                    is_deleted(&mut tx, *id).await,
                    !survives,
                    "{policy_type} {config}: {name}"
                );
            }
            tx.rollback().await.expect("rollback test transaction");
        }
    }
}

/// Every listed label is required (AND), and an empty value matches the key
/// with any value. The global (unassigned repository) statements bind the
/// selectors at their own positions: preview only, a live global run would
/// touch every repository in the shared test database.
#[tokio::test]
async fn label_selectors_and_every_label_empty_value_matches_any_7223() {
    let Some(pool) = crate::testing::try_pool_with(1).await else {
        return;
    };
    let mut tx = pool.begin().await.expect("begin test transaction");
    let repo = insert_max_age_test_repository(&mut tx).await;
    let mark = format!("run-{repo}");
    let mut ids = std::collections::BTreeMap::new();
    for (name, labels) in [
        ("both", vec![("env", "ci"), ("team", "x")]),
        ("other-env", vec![("env", "prod"), ("team", "x")]),
        ("team-only", vec![("team", "x")]),
        ("env-only", vec![("env", "ci")]),
    ] {
        let key = format!("generic/{}", Uuid::new_v4());
        let id =
            insert_max_age_test_artifact(&mut tx, repo, &format!("{name}-{repo}"), "1", &key, 30)
                .await;
        for (k, v) in labels {
            label(&mut tx, id, k, v).await;
        }
        label(&mut tx, id, "mark", &mark).await;
        ids.insert(name, id);
    }
    let previews = [
        // env with any value AND team=x: `both` and `other-env`.
        (
            json!({"match": {"labels": {"env": "", "team": "x", "mark": mark}}}),
            2,
        ),
        // Protected only with both labels: `both` survives, `env-only` and
        // `team-only` do not.
        (
            json!({"match": {"labels": {"mark": mark}}, "exclude": {"labels": {"env": "ci", "team": "x"}}}),
            3,
        ),
        (
            json!({"match": {"labels": {"mark": mark}}, "exclude": {"labels": {"env": ""}}}),
            1,
        ),
        (
            json!({"match": {"labels": {"mark": mark, "absent": ""}}}),
            0,
        ),
    ];
    for (selector, expected) in previews {
        for (repository_id, min_keep) in [(Some(repo), false), (None, false), (None, true)] {
            let mut config = json!({"days": 1});
            for (key, value) in selector.as_object().unwrap() {
                config[key] = value.clone();
            }
            if min_keep {
                config["min_keep"] = json!(1);
            }
            let preview = LifecycleService::dispatch_execute(
                &mut tx,
                &policy("max_age_days", repository_id, config.clone()),
                true,
            )
            .await
            .expect("preview");
            // Every row has its own retention group (unique names), so
            // min_keep 1 keeps all of them.
            let expected = if min_keep { 0 } else { expected };
            assert_eq!(
                preview.artifacts_matched, expected,
                "{config} in {repository_id:?}"
            );
        }
    }
    let run = preview_then_run(
        &mut tx,
        &policy(
            "max_age_days",
            Some(repo),
            json!({"days": 1, "exclude": {"labels": {"env": "ci", "team": "x"}}}),
        ),
    )
    .await;
    assert_eq!(run.artifacts_matched, 3, "{run:?}");
    for (name, id) in ids {
        assert_eq!(is_deleted(&mut tx, id).await, name != "both", "{name}");
    }
    tx.rollback().await.expect("rollback test transaction");
}
