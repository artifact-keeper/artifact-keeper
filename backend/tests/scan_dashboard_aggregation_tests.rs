//! Integration tests for scan finding aggregation
//! (#1029 + #1127, forward-port of #962 / #1036 / #1029-followup).
//!
//! Reproduces the dashboard inflation bug where rescanning the same artifact
//! N times made `get_dashboard_summary` AND `recalculate_score` count
//! findings N times instead of once. The fix restricts aggregation to the
//! LATEST completed scan per (artifact_id, scan_type) via a DISTINCT ON CTE.
//!
//! Both paths are now covered: the global dashboard via #1126, and the
//! per-repo score via #1127.
//!
//! Requires PostgreSQL with all migrations applied:
//!
//! ```sh
//! TEST_PG_PW="$(openssl rand -hex 16)"
//! podman run -d --rm --name ak-test-pg -p 5432:5432 \
//!     -e POSTGRES_PASSWORD="${TEST_PG_PW}" -e POSTGRES_DB=artifact_registry postgres:16
//! # apply backend/migrations/*.sql in lexicographic order
//! DATABASE_URL="postgres://postgres:${TEST_PG_PW}@localhost:5432/artifact_registry" \
//!     cargo test --test scan_dashboard_aggregation_tests -- --ignored
//! ```

use sqlx::PgPool;
use uuid::Uuid;

/// `policy_violations_blocked` is one global count, so the tests that
/// measure it as a delta must not run interleaved with each other.
static BLOCKED_COUNT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

use artifact_keeper_backend::models::security::{RawFinding, Severity};
use artifact_keeper_backend::services::open_findings::{severity_counts, FindingScope};
use artifact_keeper_backend::services::sbom_service::SbomService;
use artifact_keeper_backend::services::scan_result_service::ScanResultService;

async fn connect_db() -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set; see module docstring for setup");
    PgPool::connect(&url)
        .await
        .expect("failed to connect to test database")
}

/// Insert a test repository and return its id. Uses a unique key so parallel
/// runs and earlier-test residue do not collide.
async fn create_test_repo(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let key = format!("scan-agg-{}", id.as_simple());
    let storage_path = format!("/tmp/test-artifacts/{}", id);
    sqlx::query(
        "INSERT INTO repositories (id, key, name, storage_path, repo_type, format)
         VALUES ($1, $2, $2, $3, 'local', 'generic')",
    )
    .bind(id)
    .bind(&key)
    .bind(&storage_path)
    .execute(pool)
    .await
    .expect("insert repo");
    id
}

/// Insert a single artifact in the given repo and return its id.
async fn create_test_artifact(pool: &PgPool, repo_id: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let path = format!("{}/pkg.tar.gz", id.as_simple());
    let checksum = format!("{:0>64}", id.as_simple());
    sqlx::query(
        r#"
        INSERT INTO artifacts (id, repository_id, name, path, size_bytes,
            checksum_sha256, content_type, storage_key, is_deleted)
        VALUES ($1, $2, 'pkg.tar.gz', $3, 1024, $4,
            'application/octet-stream', $3, false)
        "#,
    )
    .bind(id)
    .bind(repo_id)
    .bind(&path)
    .bind(&checksum)
    .execute(pool)
    .await
    .expect("insert artifact");
    id
}

/// Create N completed scans for the same (artifact, scan_type), each with the
/// same set of `findings_per_scan` findings. Returns ids of the scan_results
/// rows in insertion order. completed_at is staggered so DISTINCT ON has a
/// deterministic "latest".
async fn create_scans_with_findings(
    svc: &ScanResultService,
    pool: &PgPool,
    artifact_id: Uuid,
    repo_id: Uuid,
    scan_type: &str,
    n_scans: usize,
    findings_per_scan: usize,
) -> Vec<Uuid> {
    let mut scan_ids = Vec::with_capacity(n_scans);
    for i in 0..n_scans {
        // Use the service's own create + complete path so the test mirrors
        // production behaviour (status='completed', completed_at populated).
        let scan = svc
            .create_scan_result(artifact_id, repo_id, scan_type)
            .await
            .expect("create scan");

        // Build a deterministic finding set; varied severities so the
        // dashboard's critical/high buckets are also exercised.
        let findings: Vec<RawFinding> = (0..findings_per_scan)
            .map(|j| {
                let severity = match j % 4 {
                    0 => Severity::Critical,
                    1 => Severity::High,
                    2 => Severity::Medium,
                    _ => Severity::Low,
                };
                RawFinding {
                    severity,
                    title: format!("CVE-test-{}-{}", i, j),
                    description: None,
                    cve_id: Some(format!("CVE-2024-{:04}", j)),
                    affected_component: Some("libtest".to_string()),
                    affected_version: Some("1.0.0".to_string()),
                    fixed_version: Some("1.0.1".to_string()),
                    source: Some("test".to_string()),
                    source_url: None,
                    finding_class:
                        artifact_keeper_backend::models::security::FindingClass::Vulnerability,
                }
            })
            .collect();

        svc.create_findings(scan.id, artifact_id, &findings)
            .await
            .expect("insert findings");

        // Severity tallies for complete_scan.
        let mut crit = 0;
        let mut high = 0;
        let mut med = 0;
        let mut low = 0;
        for f in &findings {
            match f.severity {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                Severity::Medium => med += 1,
                Severity::Low => low += 1,
                Severity::Info => {}
            }
        }
        svc.complete_scan(
            scan.id,
            findings_per_scan as i32,
            crit,
            high,
            med,
            low,
            0,
            Some("test-scanner-1.0"),
            chrono::Utc::now(),
            "complete",
            None,
            None,
            None,
        )
        .await
        .expect("complete scan");

        // Stagger completed_at so DISTINCT ON ordering is deterministic.
        // The most recently inserted scan is the "latest of record".
        sqlx::query("UPDATE scan_results SET completed_at = NOW() + ($2 || ' seconds')::interval WHERE id = $1")
            .bind(scan.id)
            .bind(i.to_string())
            .execute(pool)
            .await
            .expect("stagger completed_at");

        scan_ids.push(scan.id);
    }
    scan_ids
}

async fn cleanup(pool: &PgPool, repo_id: Uuid) {
    // scan_findings cascades from scan_results, scan_results from artifacts,
    // artifacts from repositories. Only need to delete the repo + its score.
    let _ = sqlx::query("DELETE FROM repo_security_scores WHERE repository_id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
}

/// Reproduces both halves of #962: 1 artifact rescanned 10 times with 15
/// findings each must NOT add 150 findings to either the dashboard total
/// (#1126) or the per-repo security score (#1127).
#[tokio::test]
#[ignore = "requires DATABASE_URL; run with --ignored"]
async fn rescan_does_not_inflate_dashboard_finding_counts() {
    const SCANS: usize = 10;
    const FINDINGS_PER_SCAN: usize = 15;
    const EXPECTED: i64 = FINDINGS_PER_SCAN as i64; // 15, not 150.

    let pool = connect_db().await;
    let svc = ScanResultService::new(pool.clone());

    // Take a baseline of the dashboard's global counters BEFORE we insert
    // anything, so the assertion is robust to other data already present in
    // a shared test database.
    let baseline = svc
        .get_dashboard_summary()
        .await
        .expect("baseline dashboard summary");

    let repo_id = create_test_repo(&pool).await;
    let artifact_id = create_test_artifact(&pool, repo_id).await;

    let scan_ids = create_scans_with_findings(
        &svc,
        &pool,
        artifact_id,
        repo_id,
        "dependency",
        SCANS,
        FINDINGS_PER_SCAN,
    )
    .await;
    assert_eq!(scan_ids.len(), SCANS, "should have created 10 scans");

    // Sanity check that the bug's preconditions are real: the raw
    // scan_findings table actually contains SCANS * FINDINGS_PER_SCAN rows
    // (150) for this artifact. Without that, asserting 15 below would
    // tautologically pass on broken code.
    let raw_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings WHERE artifact_id = $1")
            .bind(artifact_id)
            .fetch_one(&pool)
            .await
            .expect("count raw findings");
    assert_eq!(
        raw_count,
        (SCANS * FINDINGS_PER_SCAN) as i64,
        "test setup: every scan should own its own 15-row finding set"
    );

    // -------- Global path: get_dashboard_summary --------------------------
    // Compare deltas against the baseline so other data in the shared test
    // DB does not pollute the assertion.
    let after = svc
        .get_dashboard_summary()
        .await
        .expect("dashboard summary");

    let delta_total = after.total_findings - baseline.total_findings;
    let delta_critical = after.critical_findings - baseline.critical_findings;
    let delta_high = after.high_findings - baseline.high_findings;

    assert_eq!(
        delta_total, EXPECTED,
        "get_dashboard_summary: total_findings grew by {} (expected {}). \
         150 = bug #962 (one finding-set per rescan, multiplied by 10)",
        delta_total, EXPECTED
    );
    assert_eq!(
        delta_critical, 4,
        "dashboard critical_findings delta should be 4 (latest scan only)"
    );
    assert_eq!(
        delta_high, 4,
        "dashboard high_findings delta should be 4 (latest scan only)"
    );

    // -------- Per-repo path: recalculate_score (#1127) --------------------
    // Same invariant: a per-repo score recalculation must aggregate from
    // the latest scan only. Pre-#1127, this returned 150 instead of 15.
    let score = svc
        .recalculate_score(repo_id)
        .await
        .expect("recalculate_score");
    assert_eq!(
        score.total_findings, EXPECTED as i32,
        "recalculate_score.total_findings = {} (expected {}). \
         150 = bug #962 (the per-repo half) still inflating per rescan",
        score.total_findings, EXPECTED
    );
    assert_eq!(
        score.critical_count, 4,
        "recalculate_score.critical_count should be 4 (latest scan only)"
    );
    assert_eq!(
        score.high_count, 4,
        "recalculate_score.high_count should be 4 (latest scan only)"
    );

    cleanup(&pool, repo_id).await;
}

#[tokio::test]
#[ignore = "requires DATABASE_URL; run with --ignored"]
async fn docker_findings_group_by_image_and_digest_across_tags() {
    let pool = connect_db().await;
    let svc = ScanResultService::new(pool.clone());
    let repo_id = create_test_repo(&pool).await;
    sqlx::query("UPDATE repositories SET format = 'docker' WHERE id = $1")
        .bind(repo_id)
        .execute(&pool)
        .await
        .unwrap();
    let shared = "a".repeat(64);
    let other = "b".repeat(64);
    // Give the less complete tag the smaller UUID so UUID ordering cannot
    // accidentally select the tag that shows both advisories.
    let mut tag_ids = Vec::new();
    for _ in 0..4 {
        tag_ids.push(create_test_artifact(&pool, repo_id).await);
    }
    tag_ids.sort();
    for (&artifact_id, (path, checksum, findings)) in tag_ids.iter().zip([
        ("v2/team/demo/manifests/1.0", &shared, 1),
        ("v2/team/demo/manifests/stable", &shared, 2),
        ("v2/team/other/manifests/stable", &shared, 1),
        ("v2/team/demo/manifests/2.0", &other, 1),
    ]) {
        sqlx::query(
            "UPDATE artifacts SET path = $2, checksum_sha256 = $3, storage_key = $4 WHERE id = $1",
        )
        .bind(artifact_id)
        .bind(path)
        .bind(checksum)
        .bind(format!("oci-manifests/sha256:{checksum}"))
        .execute(&pool)
        .await
        .unwrap();
        create_scans_with_findings(&svc, &pool, artifact_id, repo_id, "dependency", 1, findings)
            .await;
    }

    let score = svc.recalculate_score(repo_id).await.unwrap();
    assert_eq!(score.total_findings, 4);
    assert_eq!(score.critical_count, 3);
    let one_tag = severity_counts(&pool, FindingScope::Artifact(tag_ids[0]))
        .await
        .unwrap();
    assert_eq!(one_tag.total(), 1);
    let sbom = SbomService::new(pool.clone());
    let (findings, total) = sbom
        .list_cve_findings(Some(repo_id), None, None, 10, 0)
        .await
        .unwrap();
    assert_eq!(total, 4);
    let alias_only_finding = findings.iter().find(|f| f.severity == "high").unwrap();
    assert_eq!(alias_only_finding.artifact_id, tag_ids[1]);
    assert_eq!(
        alias_only_finding.affected_component.as_deref(),
        Some("libtest")
    );
    let (affected, total) = sbom
        .list_affected_artifacts(Some(repo_id), None, None, 10, 0)
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(affected[0].critical, 1);
    assert_eq!(affected[0].high, 1);
    assert_eq!(affected[0].total, 2);
    assert_eq!(affected[0].artifact_id, tag_ids[1]);
    assert_eq!(affected[0].artifact_path, "v2/team/demo/manifests/stable");

    // Force the lower UUID to be an acknowledged alias. A UUID-only choice
    // would send the operator to a tag that cannot acknowledge the open CVE.
    let low = tag_ids[0].min(tag_ids[1]);
    let critical = tag_ids[0].max(tag_ids[1]);
    sqlx::query(
        "UPDATE scan_findings SET severity = 'low', affected_component = 'old-lib'
         WHERE artifact_id = $1 AND cve_id = 'CVE-2024-0000'",
    )
    .bind(low)
    .execute(&pool)
    .await
    .unwrap();
    // Both tags are open, but only one reports the filtered severity.
    let (critical_rows, _) = sbom
        .list_affected_artifacts(Some(repo_id), Some(4), Some(false), 10, 0)
        .await
        .unwrap();
    assert!(critical_rows.iter().any(|r| r.artifact_id == critical));
    assert!(!critical_rows.iter().any(|r| r.artifact_id == low));

    let acknowledge = |tag: Uuid, expiry: chrono::DateTime<chrono::Utc>, cve: &'static str| {
        sqlx::query(
            "INSERT INTO finding_acknowledgements
           (lineage_id, repository_id, checksum_sha256, finding_class, advisory_key,
            component_key, component_version_key, max_severity_rank, created_via, expires_at)
         SELECT gen_random_uuid(), $1, $2, finding_class, finding_advisory_key(cve_id, title),
                finding_component_key(affected_component), finding_component_key(affected_version),
                finding_severity_rank(severity), 'api', $4
         FROM scan_findings WHERE artifact_id = $3 AND cve_id = $5",
        )
        .bind(repo_id)
        .bind(&shared)
        .bind(tag)
        .bind(expiry)
        .bind(cve)
        .execute(&pool)
    };
    let first_expiry = chrono::Utc::now() + chrono::Duration::days(1);
    acknowledge(low, first_expiry, "CVE-2024-0000")
        .await
        .unwrap();
    let (open, _) = sbom
        .list_cve_findings(Some(repo_id), None, Some(false), 10, 0)
        .await
        .unwrap();
    let row = open
        .iter()
        .find(|f| f.severity == "critical" && tag_ids[..2].contains(&f.artifact_id))
        .unwrap();
    assert_eq!(row.artifact_id, critical);
    assert_eq!(row.affected_component.as_deref(), Some("libtest"));

    // Once both are acknowledged, the lower-severity alias reopens first.
    acknowledge(
        critical,
        first_expiry + chrono::Duration::days(1),
        "CVE-2024-0000",
    )
    .await
    .unwrap();
    let (ack, _) = sbom
        .list_cve_findings(Some(repo_id), None, Some(true), 10, 0)
        .await
        .unwrap();
    let row = ack.iter().find(|f| f.artifact_id == critical).unwrap();
    assert_eq!(
        row.acknowledgement_expires_at.unwrap().timestamp(),
        first_expiry.timestamp()
    );

    // Two acknowledged advisories on stable must not hide the only open one.
    acknowledge(critical, first_expiry, "CVE-2024-0001")
        .await
        .unwrap();
    sqlx::query("UPDATE scan_findings SET cve_id = 'CVE-2024-9999' WHERE artifact_id = $1")
        .bind(low)
        .execute(&pool)
        .await
        .unwrap();
    let (mixed, _) = sbom
        .list_affected_artifacts(Some(repo_id), None, None, 10, 0)
        .await
        .unwrap();
    assert!(mixed.iter().any(|r| r.artifact_id == low && r.total == 3));

    cleanup(&pool, repo_id).await;
}

/// #4380: a proxied image refused by scan policy must show on the dashboard.
/// `policy_violations_blocked` was hard-wired to 0, so an operator whose
/// proxy repository was blocking pulls saw `0 blocked`. Seeds a Remote OCI
/// repository with the reporter's settings (scan-on-proxy, fail-open,
/// threshold `critical`) holding one image with a critical verdict and one
/// with a below-threshold verdict: exactly one more item is blocked. Then
/// flips the repository to `record_only`, which blocks nothing, and the count
/// drops back. Measured as deltas so other rows in the shared database do not
/// matter.
#[tokio::test]
#[ignore = "requires DATABASE_URL; run with --ignored"]
async fn proxied_image_blocked_by_policy_counts_on_dashboard() {
    let _serial = BLOCKED_COUNT_LOCK.lock().await;
    let pool = connect_db().await;
    let svc = ScanResultService::new(pool.clone());

    let repo_id = Uuid::new_v4();
    let key = format!("scan-agg-proxy-{}", repo_id.as_simple());
    sqlx::query(
        "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url)
         VALUES ($1, $2, $2, $3, 'remote', 'docker', 'https://registry-1.docker.io')",
    )
    .bind(repo_id)
    .bind(&key)
    .bind(format!("/tmp/test-artifacts/{repo_id}"))
    .execute(&pool)
    .await
    .expect("insert remote repo");
    sqlx::query(
        "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, scan_on_proxy,
             block_on_policy_violation, severity_threshold, proxy_scan_action)
         VALUES ($1, true, false, true, true, 'critical', 'fail_open')",
    )
    .bind(repo_id)
    .execute(&pool)
    .await
    .expect("insert scan config");

    let before = svc
        .get_dashboard_summary()
        .await
        .expect("dashboard before")
        .policy_violations_blocked;

    let blocked = format!("{:0>64}", Uuid::new_v4().as_simple());
    let below = format!("{:0>64}", Uuid::new_v4().as_simple());
    for (digest, max_severity) in [(&blocked, "critical"), (&below, "high")] {
        sqlx::query(
            "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
             VALUES ($1, $2, $3, 'layer')",
        )
        .bind(format!("sha256:{digest}"))
        .bind(format!("sha256:{}", "e".repeat(64)))
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("insert blob ref");
        sqlx::query(
            "INSERT INTO proxy_scan_results (checksum_sha256, scan_type, verdict,
                 findings_count, critical_count, max_severity, scanner_version, repository_id)
             VALUES ($1, 'grype', 'vulnerable', 1, 0, $2, 'grype-test', $3)",
        )
        .bind(digest)
        .bind(max_severity)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("insert verdict");
    }

    let after = svc
        .get_dashboard_summary()
        .await
        .expect("dashboard after")
        .policy_violations_blocked;

    sqlx::query(
        "UPDATE scan_configs SET proxy_scan_action = 'record_only' WHERE repository_id = $1",
    )
    .bind(repo_id)
    .execute(&pool)
    .await
    .expect("record only");
    let record_only = svc
        .get_dashboard_summary()
        .await
        .expect("dashboard record-only")
        .policy_violations_blocked;

    for digest in [&blocked, &below] {
        let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(digest)
            .execute(&pool)
            .await;
    }
    let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
        .bind(repo_id)
        .execute(&pool)
        .await;
    cleanup(&pool, repo_id).await;

    assert_eq!(
        after - before,
        1,
        "the critical image is blocked; the below-threshold one is served"
    );
    assert_eq!(
        record_only, before,
        "a record-only repository blocks nothing"
    );
}

/// #4582: a proxied verdict counts as blocked only on a format whose proxy
/// path runs the gate. The same high verdict, cached by a helm Remote and a
/// conda Remote with identical blocking settings (scan-on-proxy, threshold
/// `high`), adds one to `policy_violations_blocked` through the conda remote
/// (gated since #4585) and nothing through the helm remote, which stores
/// `scan_on_proxy` but serves the package unscanned.
#[tokio::test]
#[ignore = "requires DATABASE_URL; run with --ignored"]
async fn proxied_verdict_counts_only_on_a_gated_format_4582() {
    let _serial = BLOCKED_COUNT_LOCK.lock().await;
    let pool = connect_db().await;
    let svc = ScanResultService::new(pool.clone());

    async fn remote_with_cached(pool: &PgPool, format: &str, digest: &str) -> Uuid {
        let repo_id = Uuid::new_v4();
        let key = format!("scan-agg-4582-{}", repo_id.as_simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url)
             VALUES ($1, $2, $2, $3, 'remote', $4::repository_format, 'https://upstream.invalid')",
        )
        .bind(repo_id)
        .bind(&key)
        .bind(format!("/tmp/test-artifacts/{repo_id}"))
        .bind(format)
        .execute(pool)
        .await
        .expect("insert remote repo");
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, scan_on_proxy,
                 block_on_policy_violation, severity_threshold, proxy_scan_action)
             VALUES ($1, true, false, true, true, 'high', 'fail_open')",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("insert scan config");
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key,
                 size_bytes, checksum_sha256)
             VALUES ($1, 'noarch/pkg-1.0-0.conda', 'k', 'm', 1, $2)",
        )
        .bind(repo_id)
        .bind(digest)
        .execute(pool)
        .await
        .expect("insert proxy cache row");
        repo_id
    }

    let digest = format!("{:0>64}", Uuid::new_v4().as_simple());
    sqlx::query(
        "INSERT INTO proxy_scan_results (checksum_sha256, scan_type, verdict,
             findings_count, high_count, max_severity, scanner_version)
         VALUES ($1, 'grype', 'vulnerable', 1, 1, 'high', 'grype-test')",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .expect("insert verdict");

    let count = || async {
        svc.get_dashboard_summary()
            .await
            .expect("dashboard")
            .policy_violations_blocked
    };
    let before = count().await;
    let helm = remote_with_cached(&pool, "helm", &digest).await;
    let ungated = count().await;
    let conda = remote_with_cached(&pool, "conda", &digest).await;
    let gated = count().await;

    let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
        .bind(&digest)
        .execute(&pool)
        .await;
    for repo_id in [helm, conda] {
        let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        cleanup(&pool, repo_id).await;
    }

    assert_eq!(
        ungated, before,
        "a helm remote serves the package unscanned, so it is not blocked"
    );
    assert_eq!(
        gated - before,
        1,
        "the conda remote refuses the package, so the dashboard counts it"
    );
}
