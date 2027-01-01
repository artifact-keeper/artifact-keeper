//! Quality check orchestration service.
//!
//! Runs pluggable quality checkers against artifacts, persists results,
//! computes composite health scores, and evaluates quality gates.

use bytes::Bytes;
use futures::stream::BoxStream;
use sqlx::PgPool;
use std::sync::{Arc, OnceLock};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// Hard ceiling on the artifact size we will stage for quality-gate
/// evaluation. Inputs larger than this are skipped with an error instead of
/// being buffered, so a pathological or padded artifact cannot exhaust memory.
/// Mirrors the scanner's `MAX_SCAN_INPUT_BYTES` ceiling (scanner_service.rs).
const MAX_QUALITY_INPUT_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Above this running total we stop buffering the staged artifact on the heap
/// and spill it to an mmap-backed workspace file, so large in-limit inputs do
/// not pin anonymous heap (mmap pages are kernel-reclaimable under cgroup
/// pressure). Mirrors the scanner's `SCAN_MMAP_THRESHOLD_BYTES`.
const QUALITY_MMAP_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

const _: () = assert!(QUALITY_MMAP_THRESHOLD_BYTES < MAX_QUALITY_INPUT_BYTES);

/// Default cap on how many artifact quality checks may run at once, across ALL
/// trigger paths (upload auto-check, repo-wide re-check, admin re-check).
///
/// PF-006 (#2522): each `check_artifact` below stages the *whole* artifact body
/// (heap, or spilled to an mmap-backed workspace file) and runs the checkers.
/// A single large input is already bounded by [`MAX_QUALITY_INPUT_BYTES`] and
/// the mmap spill, but the *number* of such checks in flight was not: upload
/// finalization fire-and-forgets a detached `tokio::spawn` per artifact
/// (`artifact_service.rs`), so a publish burst could start an unbounded number
/// at once — multiplying storage reads, scratch bytes, and address space with
/// no shared budget. This caps that count, making worst-case concurrent
/// quality-check staging a deterministic `N × per-input-cap`. Mirrors the
/// scanner's [`DEFAULT_MAX_CONCURRENT_SCAN_EXTRACTIONS`](crate::services::scanner_service)
/// bound (#2540). A small default keeps the out-of-the-box worst case modest
/// while still allowing parallel checks.
const DEFAULT_MAX_CONCURRENT_QUALITY_CHECKS: usize = 4;

/// Env var overriding [`DEFAULT_MAX_CONCURRENT_QUALITY_CHECKS`]. A blank,
/// non-numeric, or zero value falls back to the default (a zero cap would wedge
/// every check, so it is treated as "unset"; min effective 1).
const MAX_CONCURRENT_QUALITY_CHECKS_ENV: &str = "MAX_CONCURRENT_QUALITY_CHECKS";

/// Effective concurrent quality-check cap, honouring
/// [`MAX_CONCURRENT_QUALITY_CHECKS_ENV`] over the default.
fn max_concurrent_quality_checks() -> usize {
    std::env::var(MAX_CONCURRENT_QUALITY_CHECKS_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_CONCURRENT_QUALITY_CHECKS)
}

/// Process-wide FIFO semaphore bounding concurrent quality checks. Seeded once
/// from [`max_concurrent_quality_checks`]; every `check_artifact` holds one
/// permit across the stage-and-check body. Never `close()`d — it lives for the
/// process lifetime. Mirrors `scanner_service::scan_extraction_semaphore`.
fn quality_check_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(max_concurrent_quality_checks())))
}

/// Acquire one quality-check permit from `sem`, blocking (FIFO) until one frees.
/// A legitimate check must *complete* — only serialized under load, never shed —
/// so a closed semaphore falls through to `None` rather than erroring, matching
/// the scanner extraction-permit contract. Factored to take its semaphore
/// explicitly (the `_from` seam) so unit tests drive it with a local cap-N
/// semaphore instead of the process static.
async fn acquire_quality_check_permit_from(sem: Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    sem.acquire_owned().await.ok()
}

/// Process-wired entry point for [`acquire_quality_check_permit_from`], using
/// the process-wide [`quality_check_semaphore`].
async fn acquire_quality_check_permit() -> Option<OwnedSemaphorePermit> {
    acquire_quality_check_permit_from(quality_check_semaphore().clone()).await
}

use crate::error::{AppError, Result};
use crate::models::artifact::{Artifact, ArtifactMetadata};
use crate::models::quality::{
    ArtifactHealthScore, ComponentScores, QualityCheckIssue, QualityCheckOutput,
    QualityCheckResult, QualityGate, QualityGateEvaluation, QualityGateViolation, RepoHealthScore,
};
use crate::models::security::{AcceptedGradeStatus, Grade, RepoGradeState};
use crate::services::helm_lint_checker::HelmLintChecker;
use crate::services::metadata_checker::MetadataCompletenessChecker;
use crate::storage::filesystem::FilesystemStorage;
use crate::storage::{StorageBackend, StorageLocation, StorageRegistry};

/// Whether a gate checks the repository grade status (#4994): it sets a
/// threshold that reads the repository security score (`min_security_score`,
/// or `min_health_score`, which weighs it in) and was not relaxed to `any`.
pub(crate) fn gate_checks_grade_status(gate: &QualityGate) -> bool {
    (gate.min_security_score.is_some() || gate.min_health_score.is_some())
        && AcceptedGradeStatus::from_db(&gate.accepted_grade_status) != AcceptedGradeStatus::Any
}

/// The `grade_status` violation of a gate for a repository in `state`, if any.
pub(crate) fn grade_status_violation_for(
    gate: &QualityGate,
    state: &RepoGradeState,
) -> Option<QualityGateViolation> {
    let accepted = AcceptedGradeStatus::from_db(&gate.accepted_grade_status);
    state
        .violation(accepted)
        .map(|message| QualityGateViolation {
            rule: "grade_status".to_string(),
            expected: accepted.expected().to_string(),
            actual: state.status.as_str().to_string(),
            message,
        })
}

pub struct CreateQualityGateInput {
    pub repository_id: Option<Uuid>,
    pub name: String,
    pub description: Option<String>,
    pub min_health_score: Option<i32>,
    pub min_security_score: Option<i32>,
    pub min_quality_score: Option<i32>,
    pub min_metadata_score: Option<i32>,
    pub max_critical_issues: Option<i32>,
    pub max_high_issues: Option<i32>,
    pub max_medium_issues: Option<i32>,
    pub required_checks: Vec<String>,
    pub enforce_on_promotion: bool,
    pub enforce_on_download: bool,
    pub action: String,
    /// #4994: the weakest repository grade status the score thresholds accept.
    pub accepted_grade_status: AcceptedGradeStatus,
}

/// For the description and the thresholds, `None` keeps the stored value and
/// `Some(None)` removes it (#7681).
pub struct UpdateQualityGateInput {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub min_health_score: Option<Option<i32>>,
    pub min_security_score: Option<Option<i32>>,
    pub min_quality_score: Option<Option<i32>>,
    pub min_metadata_score: Option<Option<i32>>,
    pub max_critical_issues: Option<Option<i32>>,
    pub max_high_issues: Option<Option<i32>>,
    pub max_medium_issues: Option<Option<i32>>,
    pub required_checks: Option<Vec<String>>,
    pub enforce_on_promotion: Option<bool>,
    pub enforce_on_download: Option<bool>,
    pub action: Option<String>,
    pub is_enabled: Option<bool>,
    pub accepted_grade_status: Option<AcceptedGradeStatus>,
}

/// Repository formats whose uploads carry no package manifest, so there is
/// no description, license, author or documentation link for the metadata
/// completeness check to find (#5656). Scoring them graded every generic
/// file F. They are not scored on metadata; their health score is built from
/// the other components.
const FORMATS_WITHOUT_PACKAGE_METADATA: &[&str] = &["generic"];

/// Whether the metadata completeness check applies to `format` (#5656).
fn format_carries_package_metadata(format: &str) -> bool {
    !FORMATS_WITHOUT_PACKAGE_METADATA.contains(&format)
}

const WEIGHT_SECURITY: i32 = 40;
const WEIGHT_LICENSE: i32 = 20;
const WEIGHT_QUALITY: i32 = 25;
const WEIGHT_METADATA: i32 = 15;

pub struct QualityCheckService {
    db: PgPool,
    /// Storage registry used to resolve the *configured* backend for each
    /// repository when staging artifact content for gate evaluation. `None`
    /// when the service is built for read-only queries (health/gate lookups),
    /// which never open an artifact stream. Check-running construction paths
    /// (upload auto-check, `/checks/trigger`) MUST wire this via
    /// [`Self::with_storage_registry`], otherwise `fetch_artifact_content`
    /// falls back to filesystem-only reads and cannot see objects that live in
    /// S3/GCS/Azure (#3736).
    storage_registry: Option<Arc<StorageRegistry>>,
}

impl QualityCheckService {
    pub fn new(db: PgPool) -> Self {
        Self {
            db,
            storage_registry: None,
        }
    }

    /// Attach the storage registry so artifact content is staged from the
    /// repository's *configured* backend (filesystem, S3, GCS, Azure) rather
    /// than assuming local filesystem. Required on any path that runs quality
    /// checks (#3736).
    pub fn with_storage_registry(mut self, storage_registry: Arc<StorageRegistry>) -> Self {
        self.storage_registry = Some(storage_registry);
        self
    }

    /// Run all applicable quality checks against an artifact, persist results,
    /// and recalculate the artifact health score.
    pub async fn check_artifact(&self, artifact_id: Uuid) -> Result<()> {
        // 1. Fetch artifact
        let artifact: Artifact = sqlx::query_as(
            r#"
            SELECT id, repository_id, path, name, version, size_bytes,
                   checksum_sha256, checksum_md5, checksum_sha1,
                   content_type, storage_key, is_deleted, uploaded_by,
                   quarantine_status, quarantine_until,
                   created_at, updated_at
            FROM artifacts
            WHERE id = $1 AND is_deleted = false
            "#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;

        // 2. Fetch artifact metadata
        let metadata: Option<ArtifactMetadata> = sqlx::query_as(
            r#"
            SELECT id, artifact_id, format, metadata, properties
            FROM artifact_metadata
            WHERE artifact_id = $1
            LIMIT 1
            "#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // 3. Get repository format
        let format: String =
            sqlx::query_scalar("SELECT format::text FROM repositories WHERE id = $1")
                .bind(artifact.repository_id)
                .fetch_one(&self.db)
                .await
                .map_err(|e| {
                    AppError::Database(format!(
                        "Failed to fetch format for repository {}: {}",
                        artifact.repository_id, e
                    ))
                })?;

        // 4. Run MetadataCompletenessChecker, where the format carries
        //    package metadata to score (#5656). It reads only the name,
        //    version and extracted metadata, never the content.
        if format_carries_package_metadata(&format) {
            let meta_checker = MetadataCompletenessChecker;
            let meta_output = meta_checker.check_for_format(
                &format,
                &artifact.name,
                artifact.version.as_deref(),
                metadata.as_ref().map(|m| &m.metadata),
            );

            // DEBUG, not INFO: this ran on every upload (#5656).
            debug!(
                artifact_id = %artifact_id,
                check_type = meta_checker.check_type(),
                score = meta_output.score,
                passed = meta_output.passed,
                issues = meta_output.issues.len(),
                "Quality check completed"
            );

            self.persist_check_result(
                artifact_id,
                artifact.repository_id,
                meta_checker.check_type(),
                "1.0.0",
                &meta_output,
            )
            .await?;
        }

        // 5. If format is "helm", run HelmLintChecker, the one checker that
        //    reads the artifact's content. Every other format skips the
        //    storage read (#5656): it used to stage the whole object, up to
        //    MAX_QUALITY_INPUT_BYTES, on every upload and then drop it.
        if format == "helm" {
            // PF-006 (#2522): bound total in-flight quality checks across ALL
            // trigger paths before doing any heavy work. Everything from here
            // on stages the full artifact body (heap or mmap spill) and runs
            // the checker; upload finalization fire-and-forgets one detached
            // `tokio::spawn` per artifact, so a publish burst could otherwise
            // start an unbounded number of these at once with no shared
            // resource budget. The permit is held to the end of the checker,
            // so peak concurrent content checks are capped at
            // `max_concurrent_quality_checks()`. A legitimate check is only
            // serialized under load, never shed. Mirrors the scanner's #2540
            // extraction-permit bound. Acquired after the cheap metadata
            // lookups so a queued check holds no storage handle while it
            // waits.
            let _qc_permit = acquire_quality_check_permit().await;

            let content = self.fetch_artifact_content(&artifact).await?;
            let helm_checker = HelmLintChecker;
            let helm_output = helm_checker.check(&content);
            drop(content);

            debug!(
                artifact_id = %artifact_id,
                check_type = helm_checker.check_type(),
                score = helm_output.score,
                passed = helm_output.passed,
                issues = helm_output.issues.len(),
                "Quality check completed"
            );

            self.persist_check_result(
                artifact_id,
                artifact.repository_id,
                helm_checker.check_type(),
                "1.0.0",
                &helm_output,
            )
            .await?;
        }

        // 6. Recalculate artifact health
        self.recalculate_artifact_health(artifact_id).await?;

        Ok(())
    }

    /// Run quality checks for all artifacts in a repository.
    pub async fn check_repository(&self, repository_id: Uuid) -> Result<u32> {
        let artifact_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repository_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let count = artifact_ids.len() as u32;
        for id in artifact_ids {
            if let Err(e) = self.check_artifact(id).await {
                warn!("Quality check failed for artifact {}: {}", id, e);
            }
        }
        Ok(count)
    }

    /// Insert a completed quality check result and its associated issues.
    async fn persist_check_result(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
        check_type: &str,
        checker_version: &str,
        output: &QualityCheckOutput,
    ) -> Result<Uuid> {
        // Count severities from the issues list
        let mut critical_count: i32 = 0;
        let mut high_count: i32 = 0;
        let mut medium_count: i32 = 0;
        let mut low_count: i32 = 0;
        let mut info_count: i32 = 0;

        for issue in &output.issues {
            match issue.severity.to_lowercase().as_str() {
                "critical" => critical_count += 1,
                "high" => high_count += 1,
                "medium" => medium_count += 1,
                "low" => low_count += 1,
                _ => info_count += 1,
            }
        }

        let issues_count = output.issues.len() as i32;
        let details = serde_json::to_value(&output.details)
            .map_err(|e| AppError::Internal(format!("Failed to serialize details: {}", e)))?;

        let mut tx = self.db.begin().await.map_err(db_err)?;
        lock_artifact_health(&mut tx, artifact_id).await?;
        // Suppressions on the previous result carry over to the same issue.
        let previous: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM quality_check_results \
             WHERE artifact_id = $1 AND check_type = $2 AND status = 'completed' \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(artifact_id)
        .bind(check_type)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let check_result_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO quality_check_results (
                artifact_id, repository_id, check_type, status, score, passed,
                details, issues_count, critical_count, high_count, medium_count,
                low_count, info_count, checker_version, started_at, completed_at
            ) VALUES ($1, $2, $3, 'completed', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NOW(), NOW())
            RETURNING id
            "#,
        )
        .bind(artifact_id)
        .bind(repository_id)
        .bind(check_type)
        .bind(output.score)
        .bind(output.passed)
        .bind(&details)
        .bind(issues_count)
        .bind(critical_count)
        .bind(high_count)
        .bind(medium_count)
        .bind(low_count)
        .bind(info_count)
        .bind(checker_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        for issue in &output.issues {
            sqlx::query(
                r#"
                INSERT INTO quality_check_issues (
                    check_result_id, artifact_id, severity, category, title, description,
                    location, is_suppressed, suppressed_by, suppressed_reason, suppressed_at
                )
                SELECT $1, $2, $3, $4, $5, $6, $7,
                       p.id IS NOT NULL, p.suppressed_by, p.suppressed_reason, p.suppressed_at
                FROM (SELECT 1) one
                LEFT JOIN LATERAL (
                    SELECT id, suppressed_by, suppressed_reason, suppressed_at
                    FROM quality_check_issues
                    WHERE check_result_id = $8 AND is_suppressed
                      AND category = $4 AND title = $5 AND location IS NOT DISTINCT FROM $7
                    LIMIT 1
                ) p ON true
                "#,
            )
            .bind(check_result_id)
            .bind(artifact_id)
            .bind(&issue.severity)
            .bind(&issue.category)
            .bind(&issue.title)
            .bind(&issue.description)
            .bind(&issue.location)
            .bind(previous)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                error!(
                    check_result_id = %check_result_id,
                    title = %issue.title,
                    "Failed to persist quality check issue: {}",
                    e
                );
                AppError::Database(e.to_string())
            })?;
        }
        tx.commit().await.map_err(db_err)?;

        Ok(check_result_id)
    }

    /// [`Self::recalculate_artifact_health`], only if the artifact has a health row.
    pub async fn refresh_existing_health(&self, artifact_id: Uuid) -> Result<()> {
        let mut tx = self.db.begin().await.map_err(db_err)?;
        lock_artifact_health(&mut tx, artifact_id).await?;
        self.refresh_existing_in(&mut tx, artifact_id, true).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn refresh_existing_in(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        artifact_id: Uuid,
        checked: bool,
    ) -> Result<()> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM artifact_health_scores WHERE artifact_id = $1)",
        )
        .bind(artifact_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        if exists {
            self.recalculate_in(tx, artifact_id, checked).await?;
        }
        Ok(())
    }

    /// The latest completed result per check type, with severity counts of its
    /// unsuppressed issues.
    async fn latest_check_rows<'e, E: sqlx::PgExecutor<'e>>(
        db: E,
        artifact_id: Uuid,
    ) -> Result<Vec<CheckScoreRow>> {
        sqlx::query_as(
            r#"
            SELECT r.check_type, r.score, r.passed,
                   c.critical_count, c.high_count, c.medium_count, c.low_count
            FROM (
                SELECT DISTINCT ON (check_type) id, check_type, score, passed
                FROM quality_check_results
                WHERE artifact_id = $1 AND status = 'completed'
                  -- #5656: a metadata score recorded before the check stopped
                  -- running for formats without package metadata no longer
                  -- counts.
                  AND NOT (
                      check_type = 'metadata_completeness'
                      AND EXISTS (
                          SELECT 1 FROM artifacts a
                          JOIN repositories rp ON rp.id = a.repository_id
                          WHERE a.id = $1 AND rp.format::text = ANY($2)
                      )
                  )
                ORDER BY check_type, created_at DESC
            ) r
            CROSS JOIN LATERAL (
                SELECT
                    (COUNT(*) FILTER (WHERE severity = 'critical'))::int4 AS critical_count,
                    (COUNT(*) FILTER (WHERE severity = 'high'))::int4 AS high_count,
                    (COUNT(*) FILTER (WHERE severity = 'medium'))::int4 AS medium_count,
                    (COUNT(*) FILTER (WHERE severity = 'low'))::int4 AS low_count
                FROM quality_check_issues i
                WHERE i.check_result_id = r.id AND NOT i.is_suppressed
            ) c
            "#,
        )
        .bind(artifact_id)
        .bind(FORMATS_WITHOUT_PACKAGE_METADATA)
        .fetch_all(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Recalculate the composite health score for a single artifact.
    pub async fn recalculate_artifact_health(&self, artifact_id: Uuid) -> Result<()> {
        let mut tx = self.db.begin().await.map_err(db_err)?;
        lock_artifact_health(&mut tx, artifact_id).await?;
        self.recalculate_in(&mut tx, artifact_id, true).await?;
        tx.commit().await.map_err(db_err)
    }

    /// The recalculation inside a transaction that holds the artifact's health
    /// lock. `checked` is false when nothing was checked (a suppression), so
    /// `last_checked_at` keeps its value.
    async fn recalculate_in(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        artifact_id: Uuid,
        checked: bool,
    ) -> Result<()> {
        let rows = Self::latest_check_rows(&mut **tx, artifact_id).await?;

        // 2. Get security score from repo_security_scores (if exists)
        let security_score: Option<i32> = sqlx::query_scalar(
            r#"
            SELECT score FROM repo_security_scores WHERE repository_id = (
                SELECT repository_id FROM artifacts WHERE id = $1
            )
            "#,
        )
        .bind(artifact_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // That score only subtracts for findings, so an operating-system package
        // nobody graded, or an archive the scan did not fully read, would weigh
        // in as a perfect one. It has no security component until a scan grades it.
        let latest_completed = crate::services::scan_state::latest_completed_per_scan_type(
            &mut **tx,
            artifact_id,
            None,
        )
        .await?;
        let ungraded =
            crate::services::scan_state::any_scanner_left_os_package_ungraded(&latest_completed)
                || crate::services::scan_state::any_scanner_left_archive_unread(&latest_completed);
        let security_score = security_score.filter(|_| !ungraded);

        // 3. Compute component scores
        let metadata_score: Option<i32> = rows
            .iter()
            .find(|r| r.check_type == "metadata_completeness")
            .and_then(|r| r.score);

        // quality_score = average of non-metadata quality check scores (e.g. helm_lint)
        let quality_checks: Vec<i32> = rows
            .iter()
            .filter(|r| r.check_type != "metadata_completeness")
            .filter_map(|r| r.score)
            .collect();

        let quality_score: Option<i32> = if quality_checks.is_empty() {
            None
        } else {
            let sum: i32 = quality_checks.iter().sum();
            Some(sum / quality_checks.len() as i32)
        };

        let license_score: Option<i32> = None; // Future: integrate DTrack data

        // 4. Compute weighted composite health score
        let component_scores = ComponentScores {
            security: security_score,
            license: license_score,
            quality: quality_score,
            metadata: metadata_score,
        };

        // None: unrated (no component has a score); stored as NULL score and
        // grade (#5656).
        let health_score = compute_weighted_health_score(&component_scores);
        let health_grade = health_score.map(|score| Grade::from_score(score).as_char().to_string());

        // 5. Total issues = sum of all check critical+high+medium+low counts
        let mut total_issues: i32 = 0;
        let mut critical_issues: i32 = 0;
        let mut checks_passed: i32 = 0;
        let checks_total = rows.len() as i32;

        for row in &rows {
            total_issues += row.critical_count + row.high_count + row.medium_count + row.low_count;
            critical_issues += row.critical_count;
            if row.passed.unwrap_or(false) {
                checks_passed += 1;
            }
        }

        // 6. UPSERT into artifact_health_scores
        sqlx::query(
            r#"
            INSERT INTO artifact_health_scores (
                artifact_id, health_score, health_grade,
                security_score, license_score, quality_score, metadata_score,
                total_issues, critical_issues, checks_passed, checks_total,
                last_checked_at, calculated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW(), NOW())
            ON CONFLICT (artifact_id) DO UPDATE SET
                health_score = EXCLUDED.health_score,
                health_grade = EXCLUDED.health_grade,
                security_score = EXCLUDED.security_score,
                license_score = EXCLUDED.license_score,
                quality_score = EXCLUDED.quality_score,
                metadata_score = EXCLUDED.metadata_score,
                total_issues = EXCLUDED.total_issues,
                critical_issues = EXCLUDED.critical_issues,
                checks_passed = EXCLUDED.checks_passed,
                checks_total = EXCLUDED.checks_total,
                last_checked_at = CASE WHEN $12 THEN NOW()
                                       ELSE artifact_health_scores.last_checked_at END,
                calculated_at = NOW()
            "#,
        )
        .bind(artifact_id)
        .bind(health_score)
        .bind(&health_grade)
        .bind(security_score)
        .bind(license_score)
        .bind(quality_score)
        .bind(metadata_score)
        .bind(total_issues)
        .bind(critical_issues)
        .bind(checks_passed)
        .bind(checks_total)
        .bind(checked)
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        debug!(
            artifact_id = %artifact_id,
            health_score = ?health_score,
            health_grade = ?health_grade,
            "Artifact health score recalculated"
        );

        Ok(())
    }

    /// Recalculate the aggregate health score for a repository.
    pub async fn recalculate_repo_health(&self, repository_id: Uuid) -> Result<()> {
        let row: Option<RepoAggregateRow> = sqlx::query_as(
            r#"
            SELECT
                COALESCE(AVG(health_score), 100)::int4 as avg_score,
                AVG(security_score)::int4 as avg_security,
                AVG(license_score)::int4 as avg_license,
                AVG(quality_score)::int4 as avg_quality,
                AVG(metadata_score)::int4 as avg_metadata,
                COUNT(*)::int4 as total,
                (COUNT(*) FILTER (WHERE health_score >= 50))::int4 as passing,
                (COUNT(*) FILTER (WHERE health_score < 50))::int4 as failing
            FROM artifact_health_scores ahs
            JOIN artifacts a ON a.id = ahs.artifact_id
            WHERE a.repository_id = $1 AND a.is_deleted = false
            "#,
        )
        .bind(repository_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let agg = row.unwrap_or(RepoAggregateRow {
            avg_score: 100,
            avg_security: None,
            avg_license: None,
            avg_quality: None,
            avg_metadata: None,
            total: 0,
            passing: 0,
            failing: 0,
        });

        let health_grade = Grade::from_score(agg.avg_score).as_char().to_string();

        sqlx::query(
            r#"
            INSERT INTO repo_health_scores (
                repository_id, health_score, health_grade,
                avg_security_score, avg_license_score, avg_quality_score, avg_metadata_score,
                artifacts_evaluated, artifacts_passing, artifacts_failing,
                last_evaluated_at, calculated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW(), NOW())
            ON CONFLICT (repository_id) DO UPDATE SET
                health_score = EXCLUDED.health_score,
                health_grade = EXCLUDED.health_grade,
                avg_security_score = EXCLUDED.avg_security_score,
                avg_license_score = EXCLUDED.avg_license_score,
                avg_quality_score = EXCLUDED.avg_quality_score,
                avg_metadata_score = EXCLUDED.avg_metadata_score,
                artifacts_evaluated = EXCLUDED.artifacts_evaluated,
                artifacts_passing = EXCLUDED.artifacts_passing,
                artifacts_failing = EXCLUDED.artifacts_failing,
                last_evaluated_at = NOW(),
                calculated_at = NOW()
            "#,
        )
        .bind(repository_id)
        .bind(agg.avg_score)
        .bind(&health_grade)
        .bind(agg.avg_security)
        .bind(agg.avg_license)
        .bind(agg.avg_quality)
        .bind(agg.avg_metadata)
        .bind(agg.total)
        .bind(agg.passing)
        .bind(agg.failing)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        info!(
            repository_id = %repository_id,
            health_score = agg.avg_score,
            health_grade = %health_grade,
            artifacts_evaluated = agg.total,
            "Repository health score recalculated"
        );

        Ok(())
    }

    /// Evaluate an artifact against the applicable quality gate.
    pub async fn evaluate_quality_gate(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
    ) -> Result<QualityGateEvaluation> {
        let gate = self.applicable_gate(repository_id).await?;
        self.evaluate_against_gate(&gate, artifact_id).await
    }

    /// [`Self::evaluate_quality_gate`] for a promotion: `None` when the
    /// applicable gate has `enforce_on_promotion` off.
    pub async fn evaluate_quality_gate_for_promotion(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
    ) -> Result<Option<QualityGateEvaluation>> {
        let gate = self.applicable_gate(repository_id).await?;
        if !gate.enforce_on_promotion {
            return Ok(None);
        }
        self.evaluate_against_gate(&gate, artifact_id)
            .await
            .map(Some)
    }

    /// The enabled gate of the repository, or the global one. Of several on the
    /// same level the one created last applies, as with license policies
    /// (#7685); an edit does not change which one that is.
    async fn applicable_gate(&self, repository_id: Uuid) -> Result<QualityGate> {
        sqlx::query_as(
            r#"
            SELECT id, repository_id, name, description,
                   min_health_score, min_security_score, min_quality_score, min_metadata_score,
                   max_critical_issues, max_high_issues, max_medium_issues,
                   required_checks, enforce_on_promotion, enforce_on_download,
                   action, is_enabled, accepted_grade_status, created_at, updated_at
            FROM quality_gates
            WHERE is_enabled = true AND (repository_id = $1 OR repository_id IS NULL)
            ORDER BY repository_id NULLS LAST, created_at DESC, id
            LIMIT 1
            "#,
        )
        .bind(repository_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| {
            AppError::NotFound("No enabled quality gate found for this repository".to_string())
        })
    }

    async fn evaluate_against_gate(
        &self,
        gate: &QualityGate,
        artifact_id: Uuid,
    ) -> Result<QualityGateEvaluation> {
        // 2. Get artifact health score
        let health: ArtifactHealthScore = sqlx::query_as(
            r#"
            SELECT id, artifact_id, health_score, health_grade,
                   security_score, license_score, quality_score, metadata_score,
                   total_issues, critical_issues, checks_passed, checks_total,
                   last_checked_at, calculated_at
            FROM artifact_health_scores
            WHERE artifact_id = $1
            "#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| {
            AppError::NotFound(
                "No health score found for artifact; run quality checks first".to_string(),
            )
        })?;

        // 3. Check each gate condition, collecting violations
        let mut violations: Vec<QualityGateViolation> = Vec::new();

        // An unrated artifact (no component scored, #5656) does not meet a
        // health minimum: the gate fails it as it did when it scored F.
        match health.health_score {
            Some(score) => check_min_score(
                &mut violations,
                "min_health_score",
                "Health",
                gate.min_health_score,
                score,
            ),
            None => {
                if let Some(min) = gate.min_health_score {
                    violations.push(unrated_health_violation(min));
                }
            }
        }
        // A security score only subtracts for findings, so a package nobody graded
        // would read as a perfect one. It cannot meet a minimum.
        let latest_completed = crate::services::scan_state::latest_completed_per_scan_type(
            &self.db,
            artifact_id,
            None,
        )
        .await?;
        let not_graded = if crate::services::scan_state::any_scanner_left_os_package_ungraded(
            &latest_completed,
        ) {
            Some("this operating-system package has not been graded against a distribution release")
        } else if crate::services::scan_state::any_scanner_left_archive_unread(&latest_completed) {
            Some("the last scan could not read the whole archive")
        } else {
            None
        };
        if let Some(why) = not_graded {
            if let Some(min) = gate.min_security_score {
                violations.push(QualityGateViolation {
                    rule: "min_security_score".to_string(),
                    expected: format!(">= {min}"),
                    actual: "not graded".to_string(),
                    message: format!("Security score: {why}"),
                });
            }
        } else {
            check_min_component(
                &mut violations,
                "min_security_score",
                "Security",
                gate.min_security_score,
                health.security_score,
            );
        }
        check_min_component(
            &mut violations,
            "min_quality_score",
            "Quality",
            gate.min_quality_score,
            health.quality_score,
        );
        check_min_component(
            &mut violations,
            "min_metadata_score",
            "Metadata",
            gate.min_metadata_score,
            health.metadata_score,
        );

        if gate.max_critical_issues.is_some()
            || gate.max_high_issues.is_some()
            || gate.max_medium_issues.is_some()
        {
            let rows = Self::latest_check_rows(&self.db, artifact_id).await?;
            let count = |f: fn(&CheckScoreRow) -> i32| rows.iter().map(f).sum::<i32>();
            check_max_issues(
                &mut violations,
                "max_critical_issues",
                "Critical",
                gate.max_critical_issues,
                count(|r| r.critical_count),
            );
            check_max_issues(
                &mut violations,
                "max_high_issues",
                "High",
                gate.max_high_issues,
                count(|r| r.high_count),
            );
            check_max_issues(
                &mut violations,
                "max_medium_issues",
                "Medium",
                gate.max_medium_issues,
                count(|r| r.medium_count),
            );
        }

        // #4994: the score thresholds read the repository security score,
        // which stays 100 when its scans failed or cataloged nothing; check
        // the repository's grade status too, failing closed by default.
        if gate_checks_grade_status(gate) {
            let state = crate::services::scan_result_service::repo_grade_state_of_artifact(
                &self.db,
                artifact_id,
            )
            .await?;
            violations.extend(grade_status_violation_for(gate, &state));
        }

        // Check required_checks: verify each check_type exists in completed results
        if !gate.required_checks.is_empty() {
            let completed_check_types: Vec<String> = sqlx::query_scalar(
                r#"
                SELECT DISTINCT check_type
                FROM quality_check_results
                WHERE artifact_id = $1 AND status = 'completed'
                "#,
            )
            .bind(artifact_id)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            for required in &gate.required_checks {
                if !completed_check_types.contains(required) {
                    violations.push(QualityGateViolation {
                        rule: "required_checks".to_string(),
                        expected: format!("check '{}' completed", required),
                        actual: "not found".to_string(),
                        message: format!("Required check '{}' has not been completed", required),
                    });
                }
            }
        }

        // 4. Determine pass/fail
        let passed = violations.is_empty();

        let component_scores = ComponentScores {
            security: health.security_score,
            license: health.license_score,
            quality: health.quality_score,
            metadata: health.metadata_score,
        };

        let evaluation = QualityGateEvaluation {
            passed,
            action: gate.action.clone(),
            gate_name: gate.name.clone(),
            health_score: health.health_score,
            health_grade: health.health_grade.clone(),
            violations,
            component_scores,
        };

        // 5. Persist evaluation record
        let details_json = serde_json::to_value(&evaluation)
            .map_err(|e| AppError::Internal(format!("Failed to serialize evaluation: {}", e)))?;

        sqlx::query(
            r#"
            INSERT INTO quality_gate_evaluations (
                artifact_id, quality_gate_id, passed, action, health_score, details, evaluated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
            "#,
        )
        .bind(artifact_id)
        .bind(gate.id)
        .bind(passed)
        .bind(&gate.action)
        .bind(health.health_score)
        .bind(&details_json)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        info!(
            artifact_id = %artifact_id,
            gate_name = %gate.name,
            passed = passed,
            violations = evaluation.violations.len(),
            "Quality gate evaluated"
        );

        Ok(evaluation)
    }

    /// Stage artifact content from filesystem storage for quality-gate
    /// evaluation.
    ///
    /// Streams the object via `get_stream` rather than buffering the whole
    /// artifact on the heap: small inputs stay in memory, large in-limit inputs
    /// spill to an mmap-backed workspace file, and inputs beyond
    /// [`MAX_QUALITY_INPUT_BYTES`] are skipped with an error instead of risking
    /// OOM. This mirrors the scanner's staging (scanner_service.rs). For any
    /// in-limit artifact the returned bytes are byte-for-byte identical to the
    /// previous `storage.get()` result, so gate evaluation is unchanged.
    async fn fetch_artifact_content(&self, artifact: &Artifact) -> Result<Bytes> {
        use sqlx::Row;
        let row =
            sqlx::query("SELECT storage_backend, storage_path FROM repositories WHERE id = $1")
                .bind(artifact.repository_id)
                .fetch_one(&self.db)
                .await
                .map_err(|e| {
                    AppError::Database(format!(
                        "Failed to fetch storage location for repository {}: {}",
                        artifact.repository_id, e
                    ))
                })?;
        let storage_backend: String = row.try_get("storage_backend").unwrap_or_default();
        let storage_path: String = row.try_get("storage_path").unwrap_or_default();

        // Early reject on the recorded size before opening the stream; the
        // staging loop re-checks against the same ceiling in case `size_bytes`
        // is stale or absent for proxied/upstream content.
        if artifact.size_bytes > MAX_QUALITY_INPUT_BYTES as i64 {
            return Err(AppError::Validation(format!(
                "Artifact {} is {} bytes, exceeding the {} byte quality-gate input limit; skipping quality checks",
                artifact.id, artifact.size_bytes, MAX_QUALITY_INPUT_BYTES
            )));
        }

        // Resolve the repository's *configured* backend so objects stored in
        // S3/GCS/Azure are read from there rather than the local filesystem
        // (#3736). Without a registry (read-only construction) fall back to a
        // filesystem handle so existing filesystem deployments are unchanged.
        let storage: Arc<dyn StorageBackend> = match &self.storage_registry {
            Some(registry) => registry.backend_for(&StorageLocation {
                backend: storage_backend,
                path: storage_path,
            })?,
            None => Arc::new(FilesystemStorage::new(&storage_path)),
        };
        let stream = storage
            .get_stream(&artifact.storage_key)
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to open stream for artifact {} (key={}): {}",
                    artifact.id, artifact.storage_key, e
                ))
            })?;

        let workspace = std::env::temp_dir().join("ak-quality-staging");
        Self::stage_quality_input(
            stream,
            &workspace.to_string_lossy(),
            QUALITY_MMAP_THRESHOLD_BYTES,
            MAX_QUALITY_INPUT_BYTES,
        )
        .await
    }

    /// Stage a storage stream into `Bytes`, keeping heap usage bounded.
    ///
    /// Buffers on the heap while the running total stays at/below
    /// `mmap_threshold`; the first chunk that pushes past it spills the prefix
    /// and the remaining stream to a tempfile under `workspace_path` which is
    /// then memory-mapped. The running total is checked against `max_bytes`
    /// throughout, so a stream whose declared size was wrong still cannot
    /// consume unbounded memory/disk — it is aborted with a validation error.
    ///
    /// The threshold and cap are parameters so both branches are exercised with
    /// small inputs in unit tests; production callers pass the module constants.
    async fn stage_quality_input(
        mut stream: BoxStream<'static, Result<Bytes>>,
        workspace_path: &str,
        mmap_threshold: u64,
        max_bytes: u64,
    ) -> Result<Bytes> {
        use futures::StreamExt;
        use tokio::io::AsyncWriteExt;

        let over_limit = |max: u64| {
            AppError::Validation(format!(
                "Quality-gate input exceeded the {} byte limit while streaming; skipping quality checks",
                max
            ))
        };
        let stream_err = |e: AppError| {
            AppError::Storage(format!(
                "Stream error while staging quality-gate input: {}",
                e
            ))
        };

        let mut buffered: Vec<u8> = Vec::new();
        let mut total: u64 = 0;

        // Phase 1: buffer on the heap until the stream drains (small input ->
        // stay in memory) or we cross the mmap threshold (large input -> spill).
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(stream_err)?;
            total += chunk.len() as u64;
            if total > max_bytes {
                return Err(over_limit(max_bytes));
            }
            buffered.extend_from_slice(&chunk);
            if total > mmap_threshold {
                break;
            }
        }

        // Small input: served straight from the heap, no tempfile/mmap.
        if total <= mmap_threshold {
            return Ok(Bytes::from(buffered));
        }

        // Large input: spill the buffered prefix + remaining stream to an
        // mmap-backed workspace file so the staged artifact does not pin
        // anonymous heap. Mirrors scanner_service.rs staging.
        tokio::fs::create_dir_all(workspace_path)
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to create quality-gate workspace {}: {}",
                    workspace_path, e
                ))
            })?;

        let workspace = workspace_path.to_string();
        let temp = tokio::task::spawn_blocking(move || tempfile::NamedTempFile::new_in(&workspace))
            .await
            .map_err(|e| AppError::Storage(format!("Tempfile join failure: {}", e)))?
            .map_err(|e| {
                AppError::Storage(format!("Failed to create quality-gate tempfile: {}", e))
            })?;

        // Write through the tempfile's own independent fd (`reopen`), never by
        // reopening the path — that would be a TOCTOU race.
        let owned_file = temp.reopen().map_err(|e| {
            AppError::Storage(format!(
                "Failed to reopen quality-gate tempfile handle for write: {}",
                e
            ))
        })?;
        {
            let mut writer = tokio::io::BufWriter::new(tokio::fs::File::from_std(owned_file));
            writer
                .write_all(&buffered)
                .await
                .map_err(|e| AppError::Storage(format!("Write error staging prefix: {}", e)))?;
            drop(buffered);
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(stream_err)?;
                total += chunk.len() as u64;
                if total > max_bytes {
                    return Err(over_limit(max_bytes));
                }
                writer.write_all(&chunk).await.map_err(|e| {
                    AppError::Storage(format!("Write error to quality-gate tempfile: {}", e))
                })?;
            }
            writer.flush().await.map_err(|e| {
                AppError::Storage(format!("Flush error on quality-gate tempfile: {}", e))
            })?;
        }

        let map_file = temp.reopen().map_err(|e| {
            AppError::Storage(format!(
                "Failed to reopen quality-gate tempfile handle for mmap: {}",
                e
            ))
        })?;
        // SAFETY: the file is a freshly created `NamedTempFile` in a workspace
        // the backend owns; `reopen()` yields an independent fd to the same
        // inode and `temp` is kept live so nothing truncates/replaces it, and
        // we never write it again after mapping. The path is unlinked on `temp`
        // drop; the inode outlives it behind the `Mmap` referenced by the
        // returned `Bytes`.
        let mmap = unsafe { memmap2::Mmap::map(&map_file) }.map_err(|e| {
            AppError::Storage(format!("mmap failed on quality-gate tempfile: {}", e))
        })?;
        drop(temp);

        Ok(Bytes::from_owner(mmap))
    }

    /// Get artifact health score by artifact ID.
    pub async fn get_artifact_health(
        &self,
        artifact_id: Uuid,
    ) -> Result<Option<ArtifactHealthScore>> {
        sqlx::query_as(
            r#"
            SELECT id, artifact_id, health_score, health_grade,
                   security_score, license_score, quality_score, metadata_score,
                   total_issues, critical_issues, checks_passed, checks_total,
                   last_checked_at, calculated_at
            FROM artifact_health_scores
            WHERE artifact_id = $1
            "#,
        )
        .bind(artifact_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Get repository health score.
    pub async fn get_repo_health(&self, repository_id: Uuid) -> Result<Option<RepoHealthScore>> {
        sqlx::query_as(
            r#"
            SELECT id, repository_id, health_score, health_grade,
                   avg_security_score, avg_license_score, avg_quality_score, avg_metadata_score,
                   artifacts_evaluated, artifacts_passing, artifacts_failing,
                   last_evaluated_at, calculated_at
            FROM repo_health_scores
            WHERE repository_id = $1
            "#,
        )
        .bind(repository_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// List all repo health scores (for dashboard).
    pub async fn list_repo_health_scores(&self) -> Result<Vec<RepoHealthScore>> {
        sqlx::query_as(
            r#"
            SELECT id, repository_id, health_score, health_grade,
                   avg_security_score, avg_license_score, avg_quality_score, avg_metadata_score,
                   artifacts_evaluated, artifacts_passing, artifacts_failing,
                   last_evaluated_at, calculated_at
            FROM repo_health_scores
            ORDER BY health_score ASC
            "#,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// List quality check results for an artifact.
    pub async fn list_checks(&self, artifact_id: Uuid) -> Result<Vec<QualityCheckResult>> {
        sqlx::query_as(
            r#"
            SELECT id, artifact_id, repository_id, check_type, status,
                   score, passed, details, issues_count,
                   critical_count, high_count, medium_count, low_count, info_count,
                   (SELECT COUNT(*) FROM quality_check_issues i
                    WHERE i.check_result_id = quality_check_results.id
                      AND i.is_suppressed)::int4 AS suppressed_count,
                   checker_version, error_message, started_at, completed_at, created_at
            FROM quality_check_results
            WHERE artifact_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(artifact_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// List quality check results across all artifacts/repositories, with
    /// optional filters and pagination (#2419, admin list-all).
    ///
    /// Unlike [`list_checks`] this is not artifact-scoped: it powers the admin
    /// quality-checks page which needs a repository-scoped (or unscoped) view.
    /// Every filter is optional via the static null-guard predicate pattern
    /// (`$N IS NULL OR col = $N`) — mirroring [`crate::services::audit_service::AuditService::query`]
    /// — so a single prepared statement serves every filter combination. Returns
    /// the requested page (newest-first) plus the total matching row count.
    pub async fn list_checks_filtered(
        &self,
        repository_id: Option<Uuid>,
        artifact_id: Option<Uuid>,
        status: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<QualityCheckResult>, i64)> {
        // The page is cut first, so suppressed issues are counted for its rows
        // only and not for those the offset skips.
        let rows = sqlx::query_as::<_, QualityCheckResult>(
            r#"
            SELECT page.*,
                   (SELECT COUNT(*) FROM quality_check_issues i
                    WHERE i.check_result_id = page.id
                      AND i.is_suppressed)::int4 AS suppressed_count
            FROM (
                SELECT id, artifact_id, repository_id, check_type, status,
                       score, passed, details, issues_count,
                       critical_count, high_count, medium_count, low_count, info_count,
                       checker_version, error_message, started_at, completed_at, created_at
                FROM quality_check_results
                WHERE ($1::uuid IS NULL OR repository_id = $1)
                  AND ($2::uuid IS NULL OR artifact_id = $2)
                  AND ($3::text IS NULL OR status = $3)
                ORDER BY created_at DESC
                OFFSET $4
                LIMIT $5
            ) page
            ORDER BY page.created_at DESC
            "#,
        )
        .bind(repository_id)
        .bind(artifact_id)
        .bind(status)
        .bind(offset)
        .bind(limit)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM quality_check_results
            WHERE ($1::uuid IS NULL OR repository_id = $1)
              AND ($2::uuid IS NULL OR artifact_id = $2)
              AND ($3::text IS NULL OR status = $3)
            "#,
        )
        .bind(repository_id)
        .bind(artifact_id)
        .bind(status)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((rows, total))
    }

    /// Get a specific quality check result by ID.
    pub async fn get_check(&self, check_id: Uuid) -> Result<QualityCheckResult> {
        sqlx::query_as(
            r#"
            SELECT id, artifact_id, repository_id, check_type, status,
                   score, passed, details, issues_count,
                   critical_count, high_count, medium_count, low_count, info_count,
                   (SELECT COUNT(*) FROM quality_check_issues i
                    WHERE i.check_result_id = quality_check_results.id
                      AND i.is_suppressed)::int4 AS suppressed_count,
                   checker_version, error_message, started_at, completed_at, created_at
            FROM quality_check_results
            WHERE id = $1
            "#,
        )
        .bind(check_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Quality check result not found".to_string()))
    }

    /// List issues for a specific check result.
    pub async fn list_check_issues(&self, check_result_id: Uuid) -> Result<Vec<QualityCheckIssue>> {
        sqlx::query_as(
            r#"
            SELECT id, check_result_id, artifact_id, severity, category,
                   title, description, location, is_suppressed,
                   suppressed_by, suppressed_reason, suppressed_at, created_at
            FROM quality_check_issues
            WHERE check_result_id = $1
            ORDER BY
                CASE severity
                    WHEN 'critical' THEN 0
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3
                    WHEN 'info' THEN 4
                    ELSE 5
                END,
                created_at ASC
            "#,
        )
        .bind(check_result_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Suppress a quality issue.
    pub async fn suppress_issue(&self, issue_id: Uuid, user_id: Uuid, reason: &str) -> Result<()> {
        let mut tx = self.db.begin().await.map_err(db_err)?;
        let artifact_id = lock_issue_of_latest_result(&mut tx, issue_id).await?;
        let rows = sqlx::query(
            r#"
            UPDATE quality_check_issues
            SET is_suppressed = true, suppressed_by = $2, suppressed_reason = $3, suppressed_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(issue_id)
        .bind(user_id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if rows == 0 {
            return Err(AppError::NotFound(
                "Quality check issue not found".to_string(),
            ));
        }
        self.refresh_existing_in(&mut tx, artifact_id, false)
            .await?;
        tx.commit().await.map_err(db_err)?;

        info!(issue_id = %issue_id, user_id = %user_id, "Quality issue suppressed");
        Ok(())
    }

    /// Unsuppress a quality issue.
    pub async fn unsuppress_issue(&self, issue_id: Uuid) -> Result<()> {
        let mut tx = self.db.begin().await.map_err(db_err)?;
        let artifact_id = lock_issue_of_latest_result(&mut tx, issue_id).await?;
        let rows = sqlx::query(
            r#"
            UPDATE quality_check_issues
            SET is_suppressed = false, suppressed_by = NULL, suppressed_reason = NULL, suppressed_at = NULL
            WHERE id = $1
            "#,
        )
        .bind(issue_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if rows == 0 {
            return Err(AppError::NotFound(
                "Quality check issue not found".to_string(),
            ));
        }
        self.refresh_existing_in(&mut tx, artifact_id, false)
            .await?;
        tx.commit().await.map_err(db_err)?;

        info!(issue_id = %issue_id, "Quality issue unsuppressed");
        Ok(())
    }

    /// List quality gates, optionally filtered by repository.
    pub async fn list_gates(&self, repository_id: Option<Uuid>) -> Result<Vec<QualityGate>> {
        match repository_id {
            Some(repo_id) => {
                sqlx::query_as(
                    r#"
                    SELECT id, repository_id, name, description,
                           min_health_score, min_security_score, min_quality_score, min_metadata_score,
                           max_critical_issues, max_high_issues, max_medium_issues,
                           required_checks, enforce_on_promotion, enforce_on_download,
                           action, is_enabled, accepted_grade_status, created_at, updated_at
                    FROM quality_gates
                    WHERE repository_id = $1 OR repository_id IS NULL
                    ORDER BY repository_id NULLS LAST, name
                    "#,
                )
                .bind(repo_id)
                .fetch_all(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))
            }
            None => {
                sqlx::query_as(
                    r#"
                    SELECT id, repository_id, name, description,
                           min_health_score, min_security_score, min_quality_score, min_metadata_score,
                           max_critical_issues, max_high_issues, max_medium_issues,
                           required_checks, enforce_on_promotion, enforce_on_download,
                           action, is_enabled, accepted_grade_status, created_at, updated_at
                    FROM quality_gates
                    ORDER BY repository_id NULLS LAST, name
                    "#,
                )
                .fetch_all(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))
            }
        }
    }

    /// Get a single quality gate by ID.
    pub async fn get_gate(&self, gate_id: Uuid) -> Result<QualityGate> {
        sqlx::query_as(
            r#"
            SELECT id, repository_id, name, description,
                   min_health_score, min_security_score, min_quality_score, min_metadata_score,
                   max_critical_issues, max_high_issues, max_medium_issues,
                   required_checks, enforce_on_promotion, enforce_on_download,
                   action, is_enabled, accepted_grade_status, created_at, updated_at
            FROM quality_gates
            WHERE id = $1
            "#,
        )
        .bind(gate_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Quality gate not found".to_string()))
    }

    /// Create a new quality gate.
    pub async fn create_gate(&self, gate: CreateQualityGateInput) -> Result<QualityGate> {
        validate_gate_limits(
            [
                ("min_health_score", gate.min_health_score),
                ("min_security_score", gate.min_security_score),
                ("min_quality_score", gate.min_quality_score),
                ("min_metadata_score", gate.min_metadata_score),
            ],
            [
                ("max_critical_issues", gate.max_critical_issues),
                ("max_high_issues", gate.max_high_issues),
                ("max_medium_issues", gate.max_medium_issues),
            ],
        )?;
        sqlx::query_as(
            r#"
            INSERT INTO quality_gates (
                repository_id, name, description,
                min_health_score, min_security_score, min_quality_score, min_metadata_score,
                max_critical_issues, max_high_issues, max_medium_issues,
                required_checks, enforce_on_promotion, enforce_on_download,
                action, is_enabled, accepted_grade_status
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, true, $15)
            RETURNING id, repository_id, name, description,
                      min_health_score, min_security_score, min_quality_score, min_metadata_score,
                      max_critical_issues, max_high_issues, max_medium_issues,
                      required_checks, enforce_on_promotion, enforce_on_download,
                      action, is_enabled, accepted_grade_status, created_at, updated_at
            "#,
        )
        .bind(gate.repository_id)
        .bind(&gate.name)
        .bind(&gate.description)
        .bind(gate.min_health_score)
        .bind(gate.min_security_score)
        .bind(gate.min_quality_score)
        .bind(gate.min_metadata_score)
        .bind(gate.max_critical_issues)
        .bind(gate.max_high_issues)
        .bind(gate.max_medium_issues)
        .bind(&gate.required_checks)
        .bind(gate.enforce_on_promotion)
        .bind(gate.enforce_on_download)
        .bind(&gate.action)
        .bind(gate.accepted_grade_status.as_str())
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Update an existing quality gate.
    pub async fn update_gate(
        &self,
        gate_id: Uuid,
        input: UpdateQualityGateInput,
    ) -> Result<QualityGate> {
        // Fetch existing gate first
        let existing = self.get_gate(gate_id).await?;

        // Only what this update changes: a gate stored with a negative limit
        // before limits were checked (#7705) can still be edited, also by a
        // client that sends every field back.
        let changed = |sent: Option<Option<i32>>, stored: Option<i32>| {
            sent.flatten().filter(|value| Some(*value) != stored)
        };
        validate_gate_limits(
            [
                (
                    "min_health_score",
                    changed(input.min_health_score, existing.min_health_score),
                ),
                (
                    "min_security_score",
                    changed(input.min_security_score, existing.min_security_score),
                ),
                (
                    "min_quality_score",
                    changed(input.min_quality_score, existing.min_quality_score),
                ),
                (
                    "min_metadata_score",
                    changed(input.min_metadata_score, existing.min_metadata_score),
                ),
            ],
            [
                (
                    "max_critical_issues",
                    changed(input.max_critical_issues, existing.max_critical_issues),
                ),
                (
                    "max_high_issues",
                    changed(input.max_high_issues, existing.max_high_issues),
                ),
                (
                    "max_medium_issues",
                    changed(input.max_medium_issues, existing.max_medium_issues),
                ),
            ],
        )?;

        let name = input.name.unwrap_or(existing.name);
        let description = input.description.unwrap_or(existing.description);
        let min_health_score = input.min_health_score.unwrap_or(existing.min_health_score);
        let min_security_score = input
            .min_security_score
            .unwrap_or(existing.min_security_score);
        let min_quality_score = input
            .min_quality_score
            .unwrap_or(existing.min_quality_score);
        let min_metadata_score = input
            .min_metadata_score
            .unwrap_or(existing.min_metadata_score);
        let max_critical_issues = input
            .max_critical_issues
            .unwrap_or(existing.max_critical_issues);
        let max_high_issues = input.max_high_issues.unwrap_or(existing.max_high_issues);
        let max_medium_issues = input
            .max_medium_issues
            .unwrap_or(existing.max_medium_issues);
        let required_checks = input.required_checks.unwrap_or(existing.required_checks);
        let enforce_on_promotion = input
            .enforce_on_promotion
            .unwrap_or(existing.enforce_on_promotion);
        let enforce_on_download = input
            .enforce_on_download
            .unwrap_or(existing.enforce_on_download);
        let action = input.action.unwrap_or(existing.action);
        let is_enabled = input.is_enabled.unwrap_or(existing.is_enabled);
        let accepted_grade_status = input
            .accepted_grade_status
            .unwrap_or_else(|| AcceptedGradeStatus::from_db(&existing.accepted_grade_status));

        sqlx::query_as(
            r#"
            UPDATE quality_gates SET
                name = $2,
                description = $3,
                min_health_score = $4,
                min_security_score = $5,
                min_quality_score = $6,
                min_metadata_score = $7,
                max_critical_issues = $8,
                max_high_issues = $9,
                max_medium_issues = $10,
                required_checks = $11,
                enforce_on_promotion = $12,
                enforce_on_download = $13,
                action = $14,
                is_enabled = $15,
                accepted_grade_status = $16,
                updated_at = NOW()
            WHERE id = $1
            RETURNING id, repository_id, name, description,
                      min_health_score, min_security_score, min_quality_score, min_metadata_score,
                      max_critical_issues, max_high_issues, max_medium_issues,
                      required_checks, enforce_on_promotion, enforce_on_download,
                      action, is_enabled, accepted_grade_status, created_at, updated_at
            "#,
        )
        .bind(gate_id)
        .bind(&name)
        .bind(&description)
        .bind(min_health_score)
        .bind(min_security_score)
        .bind(min_quality_score)
        .bind(min_metadata_score)
        .bind(max_critical_issues)
        .bind(max_high_issues)
        .bind(max_medium_issues)
        .bind(&required_checks)
        .bind(enforce_on_promotion)
        .bind(enforce_on_download)
        .bind(&action)
        .bind(is_enabled)
        .bind(accepted_grade_status.as_str())
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Delete a quality gate by ID.
    pub async fn delete_gate(&self, gate_id: Uuid) -> Result<()> {
        let rows_affected = sqlx::query("DELETE FROM quality_gates WHERE id = $1")
            .bind(gate_id)
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .rows_affected();

        if rows_affected == 0 {
            return Err(AppError::NotFound("Quality gate not found".to_string()));
        }

        info!(gate_id = %gate_id, "Quality gate deleted");
        Ok(())
    }
}

#[derive(Debug, sqlx::FromRow)]
struct CheckScoreRow {
    check_type: String,
    score: Option<i32>,
    passed: Option<bool>,
    critical_count: i32,
    high_count: i32,
    medium_count: i32,
    low_count: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct RepoAggregateRow {
    avg_score: i32,
    avg_security: Option<i32>,
    avg_license: Option<i32>,
    avg_quality: Option<i32>,
    avg_metadata: Option<i32>,
    total: i32,
    passing: i32,
    failing: i32,
}

fn db_err(e: sqlx::Error) -> AppError {
    AppError::Database(e.to_string())
}

/// Take the health lock of the issue's artifact. An issue of an older result
/// of its check counts nowhere, so changing it is refused with 409.
async fn lock_issue_of_latest_result(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    issue_id: Uuid,
) -> Result<Uuid> {
    let not_found = || AppError::NotFound("Quality check issue not found".to_string());
    let artifact_id: Uuid =
        sqlx::query_scalar("SELECT artifact_id FROM quality_check_issues WHERE id = $1")
            .bind(issue_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?
            .ok_or_else(not_found)?;
    lock_artifact_health(tx, artifact_id).await?;
    let on_latest: bool = sqlx::query_scalar(
        r#"
        SELECT i.check_result_id = (
            SELECT l.id FROM quality_check_results l
            WHERE l.artifact_id = r.artifact_id AND l.check_type = r.check_type
              AND l.status = 'completed'
            ORDER BY l.created_at DESC LIMIT 1
        )
        FROM quality_check_issues i
        JOIN quality_check_results r ON r.id = i.check_result_id
        WHERE i.id = $1
        "#,
    )
    .bind(issue_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(not_found)?;
    if !on_latest {
        return Err(AppError::Conflict(
            "This issue belongs to an older run of its check; change the issue on the latest \
             result instead"
                .to_string(),
        ));
    }
    Ok(artifact_id)
}

/// Serialise writers of one artifact's quality issues and health row until the
/// transaction ends.
async fn lock_artifact_health(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    artifact_id: Uuid,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("artifact-health\u{1f}{artifact_id}"))
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Refuse gate limits outside their range (#7705): a minimum score outside 0
/// to 100, or a negative issue limit, which no artifact can meet.
fn validate_gate_limits(
    min_scores: [(&str, Option<i32>); 4],
    max_issues: [(&str, Option<i32>); 3],
) -> Result<()> {
    for (field, value) in min_scores {
        if value.is_some_and(|score| !(0..=100).contains(&score)) {
            return Err(AppError::Validation(format!(
                "{field} must be between 0 and 100"
            )));
        }
    }
    for (field, value) in max_issues {
        if value.is_some_and(|limit| limit < 0) {
            return Err(AppError::Validation(format!("{field} must be 0 or more")));
        }
    }
    Ok(())
}

/// Push a violation if `actual` is below `threshold`.
fn check_min_score(
    violations: &mut Vec<QualityGateViolation>,
    rule: &str,
    label: &str,
    threshold: Option<i32>,
    actual: i32,
) {
    if let Some(min) = threshold {
        if actual < min {
            violations.push(QualityGateViolation {
                rule: rule.to_string(),
                expected: format!(">= {min}"),
                actual: actual.to_string(),
                message: format!("{label} score {actual} is below minimum {min}"),
            });
        }
    }
}

/// The `min_health_score` violation for an unrated artifact (#5656): nothing
/// was scored, so the minimum is not met.
fn unrated_health_violation(min: i32) -> QualityGateViolation {
    QualityGateViolation {
        rule: "min_health_score".to_string(),
        expected: format!(">= {min}"),
        actual: "unrated".to_string(),
        // Same "below minimum N" wording as a scored miss, for clients that
        // match on it.
        message: format!(
            "Health is unrated (no security, license, quality or metadata score), \
             below minimum {min}"
        ),
    }
}

/// [`check_min_score`] for a component score. A component the artifact has no
/// score for does not meet a minimum above 0, like an unrated health (#5656).
fn check_min_component(
    violations: &mut Vec<QualityGateViolation>,
    rule: &str,
    label: &str,
    threshold: Option<i32>,
    actual: Option<i32>,
) {
    match (threshold, actual) {
        (Some(_), Some(score)) => check_min_score(violations, rule, label, threshold, score),
        (Some(min), None) if min > 0 => violations.push(QualityGateViolation {
            rule: rule.to_string(),
            expected: format!(">= {min}"),
            actual: "not scored".to_string(),
            message: format!("{label} is not scored for this artifact, below minimum {min}"),
        }),
        _ => {}
    }
}

/// Push a violation if `actual` exceeds `threshold`.
fn check_max_issues(
    violations: &mut Vec<QualityGateViolation>,
    rule: &str,
    label: &str,
    threshold: Option<i32>,
    actual: i32,
) {
    if let Some(max) = threshold {
        if actual > max {
            violations.push(QualityGateViolation {
                rule: rule.to_string(),
                expected: format!("<= {max}"),
                actual: actual.to_string(),
                message: format!("{label} issues count {actual} exceeds maximum {max}"),
            });
        }
    }
}

/// Compute a weighted composite health score from component scores.
///
/// Weights: security=40, license=20, quality=25, metadata=15.
/// Components with no data (None) are excluded and the denominator is reduced
/// accordingly. If all components are None the artifact is **unrated**
/// (`None`): there is nothing to grade (#5656). It used to score 100 (A),
/// which, once generic artifacts stopped being scored on metadata, would have
/// let every unscanned generic file through a `min_health_score` gate.
pub(crate) fn compute_weighted_health_score(scores: &ComponentScores) -> Option<i32> {
    let components: [(Option<i32>, i32); 4] = [
        (scores.security, WEIGHT_SECURITY),
        (scores.license, WEIGHT_LICENSE),
        (scores.quality, WEIGHT_QUALITY),
        (scores.metadata, WEIGHT_METADATA),
    ];

    let (weighted_sum, weight_sum) =
        components
            .iter()
            .fold((0, 0), |(ws, wt), (score, weight)| match score {
                Some(s) => (ws + s * weight, wt + weight),
                None => (ws, wt),
            });

    if weight_sum == 0 {
        return None;
    }

    Some(weighted_sum / weight_sum)
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::quality::RawQualityIssue;

    fn chunk_stream(chunks: Vec<&'static [u8]>) -> BoxStream<'static, Result<Bytes>> {
        Box::pin(futures::stream::iter(
            chunks.into_iter().map(|c| Ok(Bytes::from_static(c))),
        ))
    }

    fn unique_workspace() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("ak-quality-test-{}", Uuid::new_v4()))
    }

    /// A rescan refreshes a health row that exists and creates none. An ungraded
    /// operating-system package, or an archive that was not fully read, cannot meet
    /// `min_security_score`, whatever its stored score says; a graded one and another
    /// format's incomplete scan judge the score.
    #[tokio::test]
    async fn test_an_ungraded_os_package_cannot_meet_a_security_minimum() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_state::{
            ARCHIVE_UNREAD_IN_GENERIC_REASON as UNREAD_GENERIC, ARCHIVE_UNREAD_REASON as UNREAD,
            OS_PACKAGE_IN_GENERIC_REASON as GENERIC, OS_PACKAGE_NOT_REGRADED_REASON as OLD,
            OS_RELEASE_DISAGREES_REASON as DIS, OS_RELEASE_UNKNOWN_REASON as UNK,
        };
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        sqlx::query(
            // `any`: this test is about `min_security_score` alone. A gate
            // inserted without the column gets `rated` (#4994), and these
            // rows are seeded without a scan, so the repository has no score.
            "INSERT INTO quality_gates (id, repository_id, name, min_security_score, action, \
                 is_enabled, accepted_grade_status) \
             VALUES ($1, $2, $3, 50, 'block', true, 'any')",
        )
        .bind(Uuid::new_v4())
        .bind(fx.repo_id)
        .bind(format!("gate-{}", fx.repo_id))
        .execute(&fx.pool)
        .await
        .expect("gate");
        let svc = QualityCheckService::new(fx.pool.clone());
        let cases: [(Option<&str>, bool); 8] = [
            (Some(UNREAD), false),
            (Some(UNREAD_GENERIC), false),
            (Some(UNK), false),
            (Some(DIS), false),
            (Some(OLD), false),
            (Some(GENERIC), false),
            (
                Some("graded against debian:12, from the package's version marker"),
                true,
            ),
            (
                Some("Grype cataloged no components; artifact contents were not recognized"),
                true,
            ),
        ];
        for (i, (reason, passes)) in cases.iter().enumerate() {
            let path = format!("pool/main/c/c/c{i}_1-1_amd64.deb");
            let artifact = tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &fx.repo_info("local", None),
                &path,
                &path,
                "c",
                "1",
                "application/octet-stream",
                bytes::Bytes::from(format!("payload {i}")),
                fx.user_id,
            )
            .await;
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                     scan_completeness, scan_completeness_reason, completed_at) \
                 VALUES ($1, $2, $3, 'grype', 'completed', 'partial', $4, NOW())",
            )
            .bind(Uuid::new_v4())
            .bind(artifact)
            .bind(fx.repo_id)
            .bind(*reason)
            .execute(&fx.pool)
            .await
            .expect("scan");
            // No row: a refresh creates none, and the gate has nothing to evaluate.
            svc.refresh_existing_health(artifact).await.expect("no row");
            assert!(matches!(
                svc.evaluate_quality_gate(artifact, fx.repo_id).await,
                Err(AppError::NotFound(_))
            ));
            sqlx::query(
                "INSERT INTO artifact_health_scores (artifact_id, health_score, health_grade, \
                     security_score, calculated_at, last_checked_at) \
                 VALUES ($1, 100, 'A', 100, NOW(), NOW())",
            )
            .bind(artifact)
            .execute(&fx.pool)
            .await
            .expect("health");
            let evaluation = svc
                .evaluate_quality_gate(artifact, fx.repo_id)
                .await
                .expect("evaluate");
            assert_eq!(
                evaluation.passed, *passes,
                "{reason:?}: {:?}",
                evaluation.violations
            );
        }
        fx.teardown().await;
    }

    /// A rescan that fails after a scan that could not grade the package leaves it
    /// ungraded: `min_security_score` still refuses it, and its health no longer
    /// counts the repository's security score. A later scan that grades it brings
    /// both back.
    #[tokio::test]
    async fn test_a_failed_rescan_leaves_an_os_package_ungraded() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_state::OS_RELEASE_UNKNOWN_REASON;
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        sqlx::query(
            "INSERT INTO quality_gates (id, repository_id, name, min_security_score, action, \
                 is_enabled, accepted_grade_status) \
             VALUES ($1, $2, $3, 50, 'block', true, 'any')",
        )
        .bind(Uuid::new_v4())
        .bind(fx.repo_id)
        .bind(format!("gate-{}", fx.repo_id))
        .execute(&fx.pool)
        .await
        .expect("gate");
        sqlx::query(
            "INSERT INTO repo_security_scores (repository_id, score, grade) VALUES ($1, 100, 'A') \
             ON CONFLICT (repository_id) DO UPDATE SET score = 100",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("score");
        let path = "pool/main/c/c/c_1-1_amd64.deb";
        let artifact = tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "c",
            "1",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO artifact_health_scores (artifact_id, health_score, health_grade, \
                 security_score, calculated_at, last_checked_at) \
             VALUES ($1, 100, 'A', 100, NOW(), NOW())",
        )
        .bind(artifact)
        .execute(&fx.pool)
        .await
        .expect("health");
        // (status, reason, age in seconds), oldest first: could not grade, then
        // the rescan failed, then a scan that graded it.
        let scans: [(&str, Option<&str>, f64); 3] = [
            ("completed", Some(OS_RELEASE_UNKNOWN_REASON), 120.0),
            ("failed", None, 60.0),
            ("completed", None, 0.0),
        ];
        let svc = QualityCheckService::new(fx.pool.clone());
        let mut seen = Vec::new();
        for (status, reason, age) in scans {
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                     scan_completeness, scan_completeness_reason, completed_at, created_at, \
                     checksum_sha256) \
                 VALUES ($1, $2, $3, 'grype', $4, 'partial', $5, \
                         NOW() - make_interval(secs => $6::double precision), \
                         NOW() - make_interval(secs => $6::double precision), \
                         (SELECT checksum_sha256 FROM artifacts WHERE id = $2))",
            )
            .bind(Uuid::new_v4())
            .bind(artifact)
            .bind(fx.repo_id)
            .bind(status)
            .bind(reason)
            .bind(age)
            .execute(&fx.pool)
            .await
            .expect("scan");
            svc.refresh_existing_health(artifact)
                .await
                .expect("refresh");
            let security: Option<i32> = sqlx::query_scalar(
                "SELECT security_score FROM artifact_health_scores WHERE artifact_id = $1",
            )
            .bind(artifact)
            .fetch_one(&fx.pool)
            .await
            .expect("row");
            let evaluation = svc
                .evaluate_quality_gate(artifact, fx.repo_id)
                .await
                .expect("evaluate");
            seen.push((evaluation.passed, security));
        }
        fx.teardown().await;
        assert_eq!(
            seen,
            [(false, None), (false, None), (true, Some(100))],
            "ungraded, still ungraded after the failed rescan, then graded"
        );
    }

    /// The gate itself refuses the package after a failed rescan, whatever the
    /// stored health row says: here the row was never refreshed and still carries
    /// a security score of 100 from before the package was found ungraded.
    #[tokio::test]
    async fn test_the_gate_refuses_an_ungraded_os_package_on_a_stale_health_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_state::OS_RELEASE_UNKNOWN_REASON;
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        sqlx::query(
            "INSERT INTO quality_gates (id, repository_id, name, min_security_score, action, \
                 is_enabled, accepted_grade_status) \
             VALUES ($1, $2, $3, 50, 'block', true, 'any')",
        )
        .bind(Uuid::new_v4())
        .bind(fx.repo_id)
        .bind(format!("gate-{}", fx.repo_id))
        .execute(&fx.pool)
        .await
        .expect("gate");
        let path = "pool/main/c/c/c_1-1_amd64.deb";
        let artifact = tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "c",
            "1",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO artifact_health_scores (artifact_id, health_score, health_grade, \
                 security_score, calculated_at, last_checked_at) \
             VALUES ($1, 100, 'A', 100, NOW(), NOW())",
        )
        .bind(artifact)
        .execute(&fx.pool)
        .await
        .expect("health");
        // (status, reason, age in seconds): could not grade, then the rescan failed.
        let scans: [(&str, Option<&str>, f64); 2] = [
            ("completed", Some(OS_RELEASE_UNKNOWN_REASON), 60.0),
            ("failed", None, 0.0),
        ];
        for (status, reason, age) in scans {
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                     scan_completeness, scan_completeness_reason, completed_at, created_at, \
                     checksum_sha256) \
                 VALUES ($1, $2, $3, 'grype', $4, 'partial', $5, \
                         NOW() - make_interval(secs => $6::double precision), \
                         NOW() - make_interval(secs => $6::double precision), \
                         (SELECT checksum_sha256 FROM artifacts WHERE id = $2))",
            )
            .bind(Uuid::new_v4())
            .bind(artifact)
            .bind(fx.repo_id)
            .bind(status)
            .bind(reason)
            .bind(age)
            .execute(&fx.pool)
            .await
            .expect("scan");
        }
        let svc = QualityCheckService::new(fx.pool.clone());
        let evaluation = svc
            .evaluate_quality_gate(artifact, fx.repo_id)
            .await
            .expect("evaluate");
        let security: Option<i32> = sqlx::query_scalar(
            "SELECT security_score FROM artifact_health_scores WHERE artifact_id = $1",
        )
        .bind(artifact)
        .fetch_one(&fx.pool)
        .await
        .expect("row");
        fx.teardown().await;
        assert_eq!(security, Some(100), "the health row must stay stale");
        assert!(!evaluation.passed, "{:?}", evaluation.violations);
        assert!(
            evaluation
                .violations
                .iter()
                .any(|v| v.rule == "min_security_score" && v.actual == "not graded"),
            "{:?}",
            evaluation.violations
        );
    }

    /// A suppression recalculates the health row, and that recalculation keeps
    /// the rules of the scan verdicts: an archive the scan did not fully read
    /// has no security component, a scan of other bytes does not bring it back,
    /// and a scan of the bytes the artifact holds does.
    #[tokio::test]
    async fn test_a_suppression_does_not_grade_an_unread_archive_7411() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_state::ARCHIVE_UNREAD_REASON;
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        sqlx::query(
            "INSERT INTO repo_security_scores (repository_id, score, grade) VALUES ($1, 100, 'A') \
             ON CONFLICT (repository_id) DO UPDATE SET score = 100",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("score");
        let artifact = seed_7411(&fx, "com/example/demo/1.0/demo-1.0.jar").await;
        let svc = QualityCheckService::new(fx.pool.clone());
        svc.persist_check_result(
            artifact,
            fx.repo_id,
            "metadata_completeness",
            "1.0.0",
            &output_7411(vec![issue_7411("medium", "Missing license declaration")]),
        )
        .await
        .expect("check");
        svc.recalculate_artifact_health(artifact)
            .await
            .expect("health");
        let issue: Uuid =
            sqlx::query_scalar("SELECT id FROM quality_check_issues WHERE artifact_id = $1")
                .bind(artifact)
                .fetch_one(&fx.pool)
                .await
                .expect("issue");
        let own: String = sqlx::query_scalar("SELECT checksum_sha256 FROM artifacts WHERE id = $1")
            .bind(artifact)
            .fetch_one(&fx.pool)
            .await
            .expect("checksum");
        // (checksum of the scanned bytes, reason, age in seconds), oldest first.
        let scans: [(String, Option<&str>, f64); 3] = [
            (own.clone(), Some(ARCHIVE_UNREAD_REASON), 120.0),
            ("0".repeat(64), None, 60.0),
            (own, None, 0.0),
        ];
        let mut seen = Vec::new();
        for (checksum, reason, age) in scans {
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                     scan_completeness, scan_completeness_reason, completed_at, created_at, \
                     checksum_sha256) \
                 VALUES ($1, $2, $3, 'grype', 'completed', 'partial', $4, \
                         NOW() - make_interval(secs => $5::double precision), \
                         NOW() - make_interval(secs => $5::double precision), $6)",
            )
            .bind(Uuid::new_v4())
            .bind(artifact)
            .bind(fx.repo_id)
            .bind(reason)
            .bind(age)
            .bind(checksum)
            .execute(&fx.pool)
            .await
            .expect("scan");
            svc.suppress_issue(issue, fx.user_id, "accepted")
                .await
                .expect("suppress");
            let security: Option<i32> = sqlx::query_scalar(
                "SELECT security_score FROM artifact_health_scores WHERE artifact_id = $1",
            )
            .bind(artifact)
            .fetch_one(&fx.pool)
            .await
            .expect("row");
            seen.push(security);
        }
        fx.teardown().await;
        assert_eq!(
            seen,
            [None, None, Some(100)],
            "unread, unread after a scan of other bytes, then read"
        );
    }

    fn issue_7411(severity: &str, title: &str) -> RawQualityIssue {
        RawQualityIssue {
            severity: severity.to_string(),
            category: "metadata".to_string(),
            title: title.to_string(),
            description: None,
            location: Some("pom.xml".to_string()),
        }
    }

    fn output_7411(issues: Vec<RawQualityIssue>) -> QualityCheckOutput {
        QualityCheckOutput {
            score: 70,
            passed: false,
            issues,
            details: serde_json::json!({}),
        }
    }

    async fn seed_7411(fx: &crate::api::handlers::test_db_helpers::Fixture, path: &str) -> Uuid {
        crate::api::handlers::test_db_helpers::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "demo",
            "1.0",
            "application/java-archive",
            bytes::Bytes::from(format!("payload {path}")),
            fx.user_id,
        )
        .await
    }

    /// A check result and its issues are written together: an issue that can't
    /// be stored leaves no result behind, so the gate never counts a result
    /// with part of its issues.
    #[tokio::test]
    async fn test_a_check_result_and_its_issues_commit_together_7411() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let artifact = seed_7411(&fx, "com/example/demo/1.0/demo-1.0.jar").await;
        let svc = QualityCheckService::new(fx.pool.clone());
        let res = svc
            .persist_check_result(
                artifact,
                fx.repo_id,
                "metadata_completeness",
                "1.0.0",
                &output_7411(vec![
                    issue_7411("medium", "Missing license declaration"),
                    issue_7411("not-a-severity", "Missing description"),
                ]),
            )
            .await;
        let (results, issues): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM quality_check_results WHERE artifact_id = $1), \
                    (SELECT COUNT(*) FROM quality_check_issues WHERE artifact_id = $1)",
        )
        .bind(artifact)
        .fetch_one(&fx.pool)
        .await
        .expect("count");
        fx.teardown().await;
        assert!(res.is_err(), "the second issue violates the severity check");
        assert_eq!(
            (results, issues),
            (0, 0),
            "nothing of the failed write stays"
        );
    }

    /// A suppression survives a new run of the same check, and a suppression
    /// recalculates the counts without moving `last_checked_at`.
    #[tokio::test]
    async fn test_a_suppression_survives_a_rerun_of_the_check_7411() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let artifact = seed_7411(&fx, "com/example/demo/1.0/demo-1.0.jar").await;
        let svc = QualityCheckService::new(fx.pool.clone());
        let issues = || {
            output_7411(vec![
                issue_7411("medium", "Missing license declaration"),
                issue_7411("low", "Missing description"),
            ])
        };
        let first = svc
            .persist_check_result(
                artifact,
                fx.repo_id,
                "metadata_completeness",
                "1.0.0",
                &issues(),
            )
            .await
            .expect("first run");
        svc.recalculate_artifact_health(artifact)
            .await
            .expect("health");
        sqlx::query(
            "UPDATE artifact_health_scores SET last_checked_at = NOW() - INTERVAL '1 day' \
             WHERE artifact_id = $1",
        )
        .bind(artifact)
        .execute(&fx.pool)
        .await
        .expect("age the row");
        let license: Uuid = sqlx::query_scalar(
            "SELECT id FROM quality_check_issues WHERE check_result_id = $1 AND severity = 'medium'",
        )
        .bind(first)
        .fetch_one(&fx.pool)
        .await
        .expect("issue");
        svc.suppress_issue(license, fx.user_id, "accepted")
            .await
            .expect("suppress");
        let after_suppress: (i32, bool) = sqlx::query_as(
            "SELECT total_issues, last_checked_at < NOW() - INTERVAL '1 hour' \
             FROM artifact_health_scores WHERE artifact_id = $1",
        )
        .bind(artifact)
        .fetch_one(&fx.pool)
        .await
        .expect("health row");

        let second = svc
            .persist_check_result(
                artifact,
                fx.repo_id,
                "metadata_completeness",
                "1.0.0",
                &issues(),
            )
            .await
            .expect("second run");
        svc.recalculate_artifact_health(artifact)
            .await
            .expect("health");
        let carried: Vec<(String, bool, Option<String>)> = sqlx::query_as(
            "SELECT severity, is_suppressed, suppressed_reason FROM quality_check_issues \
             WHERE check_result_id = $1 ORDER BY severity",
        )
        .bind(second)
        .fetch_all(&fx.pool)
        .await
        .expect("issues");
        let total: i32 = sqlx::query_scalar(
            "SELECT total_issues FROM artifact_health_scores WHERE artifact_id = $1",
        )
        .bind(artifact)
        .fetch_one(&fx.pool)
        .await
        .expect("health row");
        fx.teardown().await;

        assert_eq!(
            after_suppress,
            (1, true),
            "counts drop, last_checked_at stays"
        );
        assert_eq!(
            carried,
            vec![
                ("low".to_string(), false, None),
                ("medium".to_string(), true, Some("accepted".to_string())),
            ]
        );
        assert_eq!(total, 1, "the carried suppression still leaves the count");
    }

    /// Every write that holds the artifact's health lock runs on its own
    /// connection: with a one-connection pool, persisting a result, recalculating,
    /// refreshing and suppressing all complete instead of waiting on the pool.
    #[tokio::test]
    async fn test_health_writes_need_one_connection_7411() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let artifact = seed_7411(&fx, "com/example/demo/1.0/demo-1.0.jar").await;
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let one = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect(&url)
            .await
            .expect("one-connection pool");
        let svc = QualityCheckService::new(one);
        let result = svc
            .persist_check_result(
                artifact,
                fx.repo_id,
                "metadata_completeness",
                "1.0.0",
                &output_7411(vec![issue_7411("medium", "Missing license declaration")]),
            )
            .await;
        let recalc = svc.recalculate_artifact_health(artifact).await;
        let refresh = svc.refresh_existing_health(artifact).await;
        let issue: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM quality_check_issues WHERE artifact_id = $1")
                .bind(artifact)
                .fetch_optional(&fx.pool)
                .await
                .expect("issue");
        let suppress = match issue {
            Some(id) => svc.suppress_issue(id, fx.user_id, "accepted").await,
            None => Err(AppError::NotFound("no issue".to_string())),
        };
        let unsuppress = match issue {
            Some(id) => svc.unsuppress_issue(id).await,
            None => Err(AppError::NotFound("no issue".to_string())),
        };
        fx.teardown().await;
        assert!(result.is_ok(), "persist: {result:?}");
        assert!(recalc.is_ok(), "recalculate: {recalc:?}");
        assert!(refresh.is_ok(), "refresh: {refresh:?}");
        assert!(suppress.is_ok(), "suppress: {suppress:?}");
        assert!(unsuppress.is_ok(), "unsuppress: {unsuppress:?}");
    }

    /// #7685: of several enabled gates on one level the newest applies, before
    /// and after an edit of any of them, and a repository gate still goes
    /// before a newer global one. In its own database, because an enabled
    /// global gate applies to the repositories of every other test.
    #[tokio::test]
    async fn test_the_newest_enabled_gate_applies_7685() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(db) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let (own, _, own_dir) = tdh::create_repo(&db.pool, "local", "maven").await;
        let (other, _, other_dir) = tdh::create_repo(&db.pool, "local", "maven").await;
        let svc = QualityCheckService::new(db.pool.clone());

        // (level, name, age in hours): the newest is neither first nor last.
        let mut gates = std::collections::HashMap::new();
        for (level, name, age) in [
            (Some(own), "repo-old", 9),
            (Some(own), "repo-new", 7),
            (Some(own), "repo-mid", 8),
            (None, "global-old", 3),
            (None, "global-new", 1),
            (None, "global-mid", 2),
        ] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO quality_gates (repository_id, name, action, is_enabled, created_at) \
                 VALUES ($1, $2, 'block', true, NOW() - make_interval(hours => $3)) RETURNING id",
            )
            .bind(level)
            .bind(name)
            .bind(age)
            .fetch_one(&db.pool)
            .await
            .expect("insert gate");
            gates.insert(name, id);
        }

        let mut picked = Vec::new();
        for edited in [
            None,
            Some("repo-new"),
            Some("repo-old"),
            Some("global-new"),
            Some("global-old"),
        ] {
            if let Some(name) = edited {
                sqlx::query(
                    "UPDATE quality_gates SET description = 'edited', updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(gates[name])
                .execute(&db.pool)
                .await
                .expect("edit gate");
            }
            let with_own = svc.applicable_gate(own).await.expect("repository gate");
            let without = svc.applicable_gate(other).await.expect("global gate");
            picked.push((edited, with_own.name, without.name));
        }

        // Created at the same moment: the smaller id, whatever was edited.
        sqlx::query("UPDATE quality_gates SET created_at = NOW()")
            .execute(&db.pool)
            .await
            .expect("same creation time");
        let smallest = ["repo-old", "repo-new", "repo-mid"]
            .into_iter()
            .min_by_key(|name| gates[name])
            .expect("three gates");
        let tie = svc.applicable_gate(own).await.expect("tie").name;
        sqlx::query("UPDATE quality_gates SET description = 'again' WHERE id = $1")
            .bind(gates[smallest])
            .execute(&db.pool)
            .await
            .expect("edit gate");
        let tie_after_edit = svc.applicable_gate(own).await.expect("tie").name;
        let _ = std::fs::remove_dir_all(&own_dir);
        let _ = std::fs::remove_dir_all(&other_dir);

        for (edited, with_own, without) in picked {
            assert_eq!(with_own, "repo-new", "repository level, edited {edited:?}");
            assert_eq!(without, "global-new", "global level, edited {edited:?}");
        }
        assert_eq!(tie, smallest);
        assert_eq!(tie_after_edit, smallest);
    }

    /// A rescan's result reaches a health row that exists.
    #[tokio::test]
    async fn test_refresh_updates_a_stale_health_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let path = "pool/main/c/c/c_1-1_amd64.deb";
        let artifact = tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "c",
            "1",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO artifact_health_scores (artifact_id, health_score, health_grade, \
                 security_score, calculated_at, last_checked_at) \
             VALUES ($1, 100, 'A', 100, NOW(), NOW())",
        )
        .bind(artifact)
        .execute(&fx.pool)
        .await
        .expect("health");
        sqlx::query(
            "INSERT INTO repo_security_scores (repository_id, score, grade) VALUES ($1, 20, 'F') \
             ON CONFLICT (repository_id) DO UPDATE SET score = 20",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("score");
        QualityCheckService::new(fx.pool.clone())
            .refresh_existing_health(artifact)
            .await
            .expect("refresh");
        let score: Option<i32> = sqlx::query_scalar(
            "SELECT security_score FROM artifact_health_scores WHERE artifact_id = $1",
        )
        .bind(artifact)
        .fetch_one(&fx.pool)
        .await
        .expect("row");
        fx.teardown().await;
        assert_eq!(score, Some(20));
    }

    #[tokio::test]
    async fn test_stage_quality_input_heap_path_returns_exact_bytes() {
        // Total (6 bytes) stays under the mmap threshold -> served from heap.
        let stream = chunk_stream(vec![b"abc", b"def"]);
        let out = QualityCheckService::stage_quality_input(stream, "/nonexistent", 64, 1024)
            .await
            .expect("heap staging");
        assert_eq!(out.as_ref(), b"abcdef");
    }

    #[tokio::test]
    async fn test_stage_quality_input_spill_path_returns_exact_bytes() {
        // Total (9 bytes) exceeds the 4-byte threshold -> spill to mmap, but
        // stays under the cap. The staged bytes must match the concatenation.
        let ws = unique_workspace();
        let stream = chunk_stream(vec![b"aa", b"bb", b"cc", b"ddd"]);
        let out = QualityCheckService::stage_quality_input(stream, &ws.to_string_lossy(), 4, 1024)
            .await
            .expect("spill staging");
        assert_eq!(out.as_ref(), b"aabbccddd");
        let _ = tokio::fs::remove_dir_all(&ws).await;
    }

    #[tokio::test]
    async fn test_stage_quality_input_over_limit_heap_phase_errors() {
        // Cap of 3 is exceeded before the threshold -> clean validation error,
        // never OOM.
        let stream = chunk_stream(vec![b"aa", b"bb"]);
        let err = QualityCheckService::stage_quality_input(stream, "/nonexistent", 64, 3)
            .await
            .expect_err("must reject over-limit input");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_stage_quality_input_over_limit_spill_phase_errors() {
        // Crosses the mmap threshold (spill) then exceeds the cap while
        // streaming the remainder -> validation error, not OOM.
        let ws = unique_workspace();
        let stream = chunk_stream(vec![b"aaa", b"bbb", b"ccc"]);
        let err = QualityCheckService::stage_quality_input(stream, &ws.to_string_lossy(), 2, 5)
            .await
            .expect_err("must reject over-limit input during spill");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
        let _ = tokio::fs::remove_dir_all(&ws).await;
    }

    #[tokio::test]
    async fn test_stage_quality_input_empty_stream_is_empty() {
        let stream: BoxStream<'static, Result<Bytes>> = Box::pin(futures::stream::empty());
        let out = QualityCheckService::stage_quality_input(stream, "/nonexistent", 64, 1024)
            .await
            .expect("empty staging");
        assert!(out.is_empty());
    }

    /// PF-006 (#2522): prove the quality-check concurrency semaphore actually
    /// bounds peak in-flight checks. Drives the production
    /// [`acquire_quality_check_permit_from`] seam with a *local* cap-N semaphore
    /// (the process `OnceLock` reads env once per binary and cannot be resized
    /// per test). Fire N+1 tasks against a cap-N semaphore; assert observed peak
    /// concurrency never exceeds N and every task still completes (FIFO queue,
    /// never shed). Mirrors `scanner_service`'s #2540 bound test.
    #[tokio::test]
    async fn test_quality_check_semaphore_bounds_peak_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const CAP: usize = 2;
        const TASKS: usize = 5;

        let sem = Arc::new(Semaphore::new(CAP));
        let inflight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(TASKS);
        for _ in 0..TASKS {
            let sem = sem.clone();
            let inflight = inflight.clone();
            let peak = peak.clone();
            let done = done.clone();
            handles.push(tokio::spawn(async move {
                // Acquire through the real production seam, then hold the permit
                // long enough for contention to be observable.
                let _permit = acquire_quality_check_permit_from(sem).await;
                let now = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                inflight.fetch_sub(1, Ordering::SeqCst);
                done.fetch_add(1, Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.await.expect("task panicked");
        }

        assert!(
            peak.load(Ordering::SeqCst) <= CAP,
            "peak concurrency {} exceeded cap {}",
            peak.load(Ordering::SeqCst),
            CAP
        );
        assert_eq!(
            done.load(Ordering::SeqCst),
            TASKS,
            "every queued quality check must complete (FIFO queue, never shed)"
        );
    }

    /// The concurrent-check cap honours a valid env override and falls back to
    /// the default on a blank/zero/garbage value (a zero cap would wedge every
    /// check). Single test owns the env var; save/restore keeps it correct
    /// under a shared-process `cargo test` run too.
    #[test]
    fn test_max_concurrent_quality_checks_env_override() {
        let saved = std::env::var(MAX_CONCURRENT_QUALITY_CHECKS_ENV).ok();

        std::env::set_var(MAX_CONCURRENT_QUALITY_CHECKS_ENV, "9");
        assert_eq!(max_concurrent_quality_checks(), 9);

        // Zero / blank / garbage all fall back to the default.
        std::env::set_var(MAX_CONCURRENT_QUALITY_CHECKS_ENV, "0");
        assert_eq!(
            max_concurrent_quality_checks(),
            DEFAULT_MAX_CONCURRENT_QUALITY_CHECKS
        );
        std::env::set_var(MAX_CONCURRENT_QUALITY_CHECKS_ENV, "  ");
        assert_eq!(
            max_concurrent_quality_checks(),
            DEFAULT_MAX_CONCURRENT_QUALITY_CHECKS
        );
        std::env::remove_var(MAX_CONCURRENT_QUALITY_CHECKS_ENV);
        assert_eq!(
            max_concurrent_quality_checks(),
            DEFAULT_MAX_CONCURRENT_QUALITY_CHECKS
        );

        match saved {
            Some(v) => std::env::set_var(MAX_CONCURRENT_QUALITY_CHECKS_ENV, v),
            None => std::env::remove_var(MAX_CONCURRENT_QUALITY_CHECKS_ENV),
        }
    }

    // -----------------------------------------------------------------------
    // Pure helper functions (moved from module scope — test-only)
    // -----------------------------------------------------------------------

    fn count_issue_severities(
        issues: &[crate::models::quality::RawQualityIssue],
    ) -> (i32, i32, i32, i32, i32) {
        let mut critical: i32 = 0;
        let mut high: i32 = 0;
        let mut medium: i32 = 0;
        let mut low: i32 = 0;
        let mut info: i32 = 0;
        for issue in issues {
            match issue.severity.to_lowercase().as_str() {
                "critical" => critical += 1,
                "high" => high += 1,
                "medium" => medium += 1,
                "low" => low += 1,
                _ => info += 1,
            }
        }
        (critical, high, medium, low, info)
    }

    fn compute_quality_score(rows: &[CheckScoreRow]) -> Option<i32> {
        let scores: Vec<i32> = rows
            .iter()
            .filter(|r| r.check_type != "metadata_completeness")
            .filter_map(|r| r.score)
            .collect();
        if scores.is_empty() {
            None
        } else {
            Some(scores.iter().sum::<i32>() / scores.len() as i32)
        }
    }

    fn extract_metadata_score(rows: &[CheckScoreRow]) -> Option<i32> {
        rows.iter()
            .find(|r| r.check_type == "metadata_completeness")
            .and_then(|r| r.score)
    }

    fn aggregate_check_stats(rows: &[CheckScoreRow]) -> (i32, i32, i32, i32) {
        let mut total_issues: i32 = 0;
        let mut critical_issues: i32 = 0;
        let mut checks_passed: i32 = 0;
        let checks_total = rows.len() as i32;
        for row in rows {
            total_issues += row.critical_count + row.high_count + row.medium_count + row.low_count;
            critical_issues += row.critical_count;
            if row.passed.unwrap_or(false) {
                checks_passed += 1;
            }
        }
        (total_issues, critical_issues, checks_passed, checks_total)
    }

    #[allow(dead_code)]
    fn evaluate_gate_thresholds(
        violations: &mut Vec<QualityGateViolation>,
        health: &ArtifactHealthScore,
        gate: &QualityGate,
    ) {
        match health.health_score {
            Some(score) => check_min_score(
                violations,
                "min_health_score",
                "Health",
                gate.min_health_score,
                score,
            ),
            None => {
                if let Some(min) = gate.min_health_score {
                    violations.push(unrated_health_violation(min));
                }
            }
        }
        check_min_score(
            violations,
            "min_security_score",
            "Security",
            gate.min_security_score,
            health.security_score.unwrap_or(0),
        );
        check_min_score(
            violations,
            "min_quality_score",
            "Quality",
            gate.min_quality_score,
            health.quality_score.unwrap_or(0),
        );
        check_min_score(
            violations,
            "min_metadata_score",
            "Metadata",
            gate.min_metadata_score,
            health.metadata_score.unwrap_or(0),
        );
        check_max_issues(
            violations,
            "max_critical_issues",
            "Critical",
            gate.max_critical_issues,
            health.critical_issues,
        );
        check_max_issues(
            violations,
            "max_high_issues",
            "High",
            gate.max_high_issues,
            health.total_issues - health.critical_issues,
        );
        check_max_issues(
            violations,
            "max_medium_issues",
            "Total",
            gate.max_medium_issues,
            health.total_issues,
        );
    }

    fn health_grade_from_score(score: i32) -> String {
        Grade::from_score(score).as_char().to_string()
    }

    fn validate_status(action: &str) -> bool {
        matches!(action, "block" | "warn" | "allow")
    }

    fn compute_total_pages(total: i64, page_size: i64) -> i64 {
        if page_size <= 0 {
            return 0;
        }
        (total + page_size - 1) / page_size
    }

    fn normalize_pagination(page: Option<i64>, per_page: Option<i64>) -> (i64, i64) {
        let limit = per_page.unwrap_or(20).clamp(1, 100);
        let page = page.unwrap_or(1).max(1);
        let offset = (page - 1) * limit;
        (offset, limit)
    }

    fn compute_avg_health_score(scores: &[i32]) -> i32 {
        if scores.is_empty() {
            return 100;
        }
        scores.iter().sum::<i32>() / scores.len() as i32
    }

    fn count_grade_distribution(scores: &[i32]) -> (i32, i32, i32, i32, i32) {
        let mut a = 0;
        let mut b = 0;
        let mut c = 0;
        let mut d = 0;
        let mut f = 0;
        for &s in scores {
            match Grade::from_score(s) {
                Grade::A => a += 1,
                Grade::B => b += 1,
                Grade::C => c += 1,
                Grade::D => d += 1,
                Grade::F => f += 1,
            }
        }
        (a, b, c, d, f)
    }

    fn check_min_threshold(threshold: Option<i32>, actual: i32) -> bool {
        match threshold {
            Some(min) => actual >= min,
            None => true,
        }
    }

    fn check_max_threshold(threshold: Option<i32>, actual: i32) -> bool {
        match threshold {
            Some(max) => actual <= max,
            None => true,
        }
    }

    #[test]
    fn test_all_components_present() {
        let scores = ComponentScores {
            security: Some(80),
            license: Some(100),
            quality: Some(60),
            metadata: Some(40),
        };
        // (80*40 + 100*20 + 60*25 + 40*15) / (40+20+25+15)
        // = (3200 + 2000 + 1500 + 600) / 100
        // = 7300 / 100 = 73
        assert_eq!(compute_weighted_health_score(&scores), Some(73));
    }

    #[test]
    fn test_all_components_perfect() {
        let scores = ComponentScores {
            security: Some(100),
            license: Some(100),
            quality: Some(100),
            metadata: Some(100),
        };
        // (100*40 + 100*20 + 100*25 + 100*15) / 100 = 10000 / 100 = 100
        assert_eq!(compute_weighted_health_score(&scores), Some(100));
    }

    #[test]
    fn test_all_components_zero() {
        let scores = ComponentScores {
            security: Some(0),
            license: Some(0),
            quality: Some(0),
            metadata: Some(0),
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(0));
    }

    #[test]
    fn test_no_components_is_unrated_5656() {
        let scores = ComponentScores {
            security: None,
            license: None,
            quality: None,
            metadata: None,
        };
        // No data = unrated, never an implicit A (#5656).
        assert_eq!(compute_weighted_health_score(&scores), None);
    }

    #[test]
    fn test_only_security() {
        let scores = ComponentScores {
            security: Some(80),
            license: None,
            quality: None,
            metadata: None,
        };
        // (80*40) / 40 = 80
        assert_eq!(compute_weighted_health_score(&scores), Some(80));
    }

    #[test]
    fn test_only_metadata() {
        let scores = ComponentScores {
            security: None,
            license: None,
            quality: None,
            metadata: Some(60),
        };
        // (60*15) / 15 = 60
        assert_eq!(compute_weighted_health_score(&scores), Some(60));
    }

    #[test]
    fn test_security_and_quality() {
        let scores = ComponentScores {
            security: Some(90),
            license: None,
            quality: Some(70),
            metadata: None,
        };
        // (90*40 + 70*25) / (40+25) = (3600 + 1750) / 65 = 5350 / 65 = 82
        assert_eq!(compute_weighted_health_score(&scores), Some(82));
    }

    #[test]
    fn test_security_and_metadata() {
        let scores = ComponentScores {
            security: Some(100),
            license: None,
            quality: None,
            metadata: Some(50),
        };
        // (100*40 + 50*15) / (40+15) = (4000 + 750) / 55 = 4750 / 55 = 86
        assert_eq!(compute_weighted_health_score(&scores), Some(86));
    }

    #[test]
    fn test_license_and_quality() {
        let scores = ComponentScores {
            security: None,
            license: Some(100),
            quality: Some(80),
            metadata: None,
        };
        // (100*20 + 80*25) / (20+25) = (2000 + 2000) / 45 = 4000 / 45 = 88
        assert_eq!(compute_weighted_health_score(&scores), Some(88));
    }

    #[test]
    fn test_three_components() {
        let scores = ComponentScores {
            security: Some(90),
            license: Some(70),
            quality: None,
            metadata: Some(100),
        };
        // (90*40 + 70*20 + 100*15) / (40+20+15) = (3600 + 1400 + 1500) / 75 = 6500 / 75 = 86
        assert_eq!(compute_weighted_health_score(&scores), Some(86));
    }

    #[test]
    fn test_grade_from_health_score() {
        // Verify Grade::from_score works correctly with health scores
        assert_eq!(Grade::from_score(100).as_char(), 'A');
        assert_eq!(Grade::from_score(90).as_char(), 'A');
        assert_eq!(Grade::from_score(89).as_char(), 'B');
        assert_eq!(Grade::from_score(75).as_char(), 'B');
        assert_eq!(Grade::from_score(74).as_char(), 'C');
        assert_eq!(Grade::from_score(50).as_char(), 'C');
        assert_eq!(Grade::from_score(49).as_char(), 'D');
        assert_eq!(Grade::from_score(25).as_char(), 'D');
        assert_eq!(Grade::from_score(24).as_char(), 'F');
        assert_eq!(Grade::from_score(0).as_char(), 'F');
    }

    #[test]
    fn test_weighted_score_integer_truncation() {
        // Verify integer division behavior is consistent
        let scores = ComponentScores {
            security: Some(33),
            license: None,
            quality: Some(67),
            metadata: None,
        };
        // (33*40 + 67*25) / (40+25) = (1320 + 1675) / 65 = 2995 / 65 = 46 (integer division)
        assert_eq!(compute_weighted_health_score(&scores), Some(46));
    }

    #[test]
    fn test_single_component_boundary_values() {
        // Score of 1
        let scores = ComponentScores {
            security: Some(1),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(1));

        // Score of 99
        let scores = ComponentScores {
            security: None,
            license: None,
            quality: Some(99),
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(99));
    }

    // =======================================================================
    // Weight constants validation
    // =======================================================================

    #[test]
    fn test_weight_constants_sum_to_100() {
        assert_eq!(
            WEIGHT_SECURITY + WEIGHT_LICENSE + WEIGHT_QUALITY + WEIGHT_METADATA,
            100
        );
    }

    #[test]
    fn test_security_has_highest_weight() {
        const { assert!(WEIGHT_SECURITY > WEIGHT_QUALITY) };
        const { assert!(WEIGHT_SECURITY > WEIGHT_LICENSE) };
        const { assert!(WEIGHT_SECURITY > WEIGHT_METADATA) };
    }

    #[test]
    fn test_metadata_has_lowest_weight() {
        const { assert!(WEIGHT_METADATA < WEIGHT_SECURITY) };
        const { assert!(WEIGHT_METADATA < WEIGHT_QUALITY) };
        const { assert!(WEIGHT_METADATA < WEIGHT_LICENSE) };
    }

    // =======================================================================
    // compute_weighted_health_score: additional edge cases
    // =======================================================================

    #[test]
    fn test_only_license_present() {
        let scores = ComponentScores {
            security: None,
            license: Some(50),
            quality: None,
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(50));
    }

    #[test]
    fn test_only_quality_present() {
        let scores = ComponentScores {
            security: None,
            license: None,
            quality: Some(72),
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(72));
    }

    #[test]
    fn test_security_dominance_over_metadata() {
        let scores = ComponentScores {
            security: Some(20),
            license: None,
            quality: None,
            metadata: Some(100),
        };
        // (20*40 + 100*15) / (40+15) = (800+1500) / 55 = 2300/55 = 41
        let result = compute_weighted_health_score(&scores).expect("rated");
        assert_eq!(result, 41);
        assert!(result < 50, "Security weight should dominate");
    }

    #[test]
    fn test_all_pairs_of_two_components() {
        // security + license
        let scores = ComponentScores {
            security: Some(100),
            license: Some(100),
            quality: None,
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(100));

        // security + metadata both zero
        let scores = ComponentScores {
            security: Some(0),
            license: None,
            quality: None,
            metadata: Some(0),
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(0));

        // license + metadata
        let scores = ComponentScores {
            security: None,
            license: Some(80),
            quality: None,
            metadata: Some(60),
        };
        // (80*20 + 60*15) / (20+15) = 2500/35 = 71
        assert_eq!(compute_weighted_health_score(&scores), Some(71));

        // quality + metadata
        let scores = ComponentScores {
            security: None,
            license: None,
            quality: Some(40),
            metadata: Some(80),
        };
        // (40*25 + 80*15) / (25+15) = 2200/40 = 55
        assert_eq!(compute_weighted_health_score(&scores), Some(55));
    }

    #[test]
    fn test_grade_integration_with_weighted_score() {
        let perfect = ComponentScores {
            security: Some(100),
            license: Some(100),
            quality: Some(100),
            metadata: Some(100),
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&perfect).expect("rated")),
            Grade::A
        );

        let zero = ComponentScores {
            security: Some(0),
            license: Some(0),
            quality: Some(0),
            metadata: Some(0),
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&zero).expect("rated")),
            Grade::F
        );

        let none = ComponentScores {
            security: None,
            license: None,
            quality: None,
            metadata: None,
        };
        // Nothing scored: unrated, no grade at all (#5656).
        assert_eq!(compute_weighted_health_score(&none), None);
    }

    #[test]
    fn test_grade_boundaries_from_weighted_scores() {
        // A: 90-100
        let s = ComponentScores {
            security: Some(90),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&s).expect("rated")),
            Grade::A
        );
        // B: 75-89
        let s = ComponentScores {
            security: Some(89),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&s).expect("rated")),
            Grade::B
        );
        let s = ComponentScores {
            security: Some(75),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&s).expect("rated")),
            Grade::B
        );
        // C: 50-74
        let s = ComponentScores {
            security: Some(74),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&s).expect("rated")),
            Grade::C
        );
        // D: 25-49
        let s = ComponentScores {
            security: Some(49),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&s).expect("rated")),
            Grade::D
        );
        // F: 0-24
        let s = ComponentScores {
            security: Some(24),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(
            Grade::from_score(compute_weighted_health_score(&s).expect("rated")),
            Grade::F
        );
    }

    #[test]
    fn test_negative_scores_handled() {
        let scores = ComponentScores {
            security: Some(-10),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(-10));
    }

    #[test]
    fn test_large_scores_handled() {
        let scores = ComponentScores {
            security: Some(200),
            license: None,
            quality: None,
            metadata: None,
        };
        assert_eq!(compute_weighted_health_score(&scores), Some(200));
    }

    // =======================================================================
    // Input struct construction tests
    // =======================================================================

    #[test]
    fn test_create_quality_gate_input_construction() {
        let input = CreateQualityGateInput {
            repository_id: Some(Uuid::new_v4()),
            name: "test-gate".to_string(),
            description: Some("A test gate".to_string()),
            min_health_score: Some(80),
            min_security_score: Some(70),
            min_quality_score: Some(60),
            min_metadata_score: Some(50),
            max_critical_issues: Some(0),
            max_high_issues: Some(5),
            max_medium_issues: Some(10),
            required_checks: vec!["metadata_completeness".to_string(), "helm_lint".to_string()],
            enforce_on_promotion: true,
            enforce_on_download: false,
            action: "block".to_string(),
            accepted_grade_status: AcceptedGradeStatus::Rated,
        };
        assert_eq!(input.name, "test-gate");
        assert_eq!(input.min_health_score, Some(80));
        assert_eq!(input.required_checks.len(), 2);
        assert!(input.enforce_on_promotion);
        assert!(!input.enforce_on_download);
    }

    #[test]
    fn test_create_quality_gate_input_minimal() {
        let input = CreateQualityGateInput {
            repository_id: None,
            name: "global-gate".to_string(),
            description: None,
            min_health_score: None,
            min_security_score: None,
            min_quality_score: None,
            min_metadata_score: None,
            max_critical_issues: None,
            max_high_issues: None,
            max_medium_issues: None,
            required_checks: vec![],
            enforce_on_promotion: false,
            enforce_on_download: false,
            action: "warn".to_string(),
            accepted_grade_status: AcceptedGradeStatus::Rated,
        };
        assert!(input.repository_id.is_none());
        assert!(input.required_checks.is_empty());
        assert_eq!(input.action, "warn");
    }

    #[test]
    fn test_update_quality_gate_input_all_none() {
        let input = UpdateQualityGateInput {
            name: None,
            description: None,
            min_health_score: None,
            min_security_score: None,
            min_quality_score: None,
            min_metadata_score: None,
            max_critical_issues: None,
            max_high_issues: None,
            max_medium_issues: None,
            required_checks: None,
            enforce_on_promotion: None,
            enforce_on_download: None,
            action: None,
            is_enabled: None,
            accepted_grade_status: None,
        };
        assert!(input.name.is_none());
        assert!(input.is_enabled.is_none());
    }

    #[test]
    fn test_update_quality_gate_input_partial() {
        let input = UpdateQualityGateInput {
            name: Some("updated-name".to_string()),
            description: None,
            min_health_score: Some(Some(90)),
            min_security_score: None,
            min_quality_score: None,
            min_metadata_score: None,
            max_critical_issues: None,
            max_high_issues: None,
            max_medium_issues: None,
            required_checks: None,
            enforce_on_promotion: None,
            enforce_on_download: None,
            action: None,
            is_enabled: Some(false),
            accepted_grade_status: None,
        };
        assert_eq!(input.name.as_deref(), Some("updated-name"));
        assert_eq!(input.min_health_score, Some(Some(90)));
        assert_eq!(input.is_enabled, Some(false));
    }

    // =======================================================================
    // Severity counting logic (replicating persist_check_result algorithm)
    // =======================================================================

    fn count_severities(issues: &[RawQualityIssue]) -> (i32, i32, i32, i32, i32) {
        let mut critical_count: i32 = 0;
        let mut high_count: i32 = 0;
        let mut medium_count: i32 = 0;
        let mut low_count: i32 = 0;
        let mut info_count: i32 = 0;
        for issue in issues {
            match issue.severity.as_str() {
                "critical" => critical_count += 1,
                "high" => high_count += 1,
                "medium" => medium_count += 1,
                "low" => low_count += 1,
                "info" => info_count += 1,
                _ => info_count += 1,
            }
        }
        (
            critical_count,
            high_count,
            medium_count,
            low_count,
            info_count,
        )
    }

    fn make_issue(severity: &str) -> RawQualityIssue {
        RawQualityIssue {
            severity: severity.to_string(),
            category: "test".to_string(),
            title: "test issue".to_string(),
            description: None,
            location: None,
        }
    }

    #[test]
    fn test_severity_counting_empty() {
        let (c, h, m, l, i) = count_severities(&[]);
        assert_eq!((c, h, m, l, i), (0, 0, 0, 0, 0));
    }

    #[test]
    fn test_severity_counting_all_types() {
        let issues = vec![
            make_issue("critical"),
            make_issue("critical"),
            make_issue("high"),
            make_issue("medium"),
            make_issue("medium"),
            make_issue("medium"),
            make_issue("low"),
            make_issue("info"),
            make_issue("info"),
        ];
        let (c, h, m, l, i) = count_severities(&issues);
        assert_eq!((c, h, m, l, i), (2, 1, 3, 1, 2));
    }

    #[test]
    fn test_severity_counting_unknown_maps_to_info() {
        let issues = vec![
            make_issue("unknown"),
            make_issue("warning"),
            make_issue("debug"),
        ];
        let (c, h, m, l, i) = count_severities(&issues);
        assert_eq!((c, h, m, l), (0, 0, 0, 0));
        assert_eq!(i, 3);
    }

    #[test]
    fn test_severity_counting_case_sensitive() {
        // The source code uses exact string matching
        let issues = vec![
            make_issue("Critical"),
            make_issue("HIGH"),
            make_issue("Medium"),
        ];
        let (c, h, m, l, i) = count_severities(&issues);
        assert_eq!((c, h, m, l), (0, 0, 0, 0));
        assert_eq!(i, 3, "Capitalized severities should fall through to info");
    }

    // =======================================================================
    // QualityCheckOutput serialization
    // =======================================================================

    #[test]
    fn test_quality_check_output_serialization() {
        let output = QualityCheckOutput {
            score: 85,
            passed: true,
            issues: vec![make_issue("low")],
            details: serde_json::json!({"checker": "metadata", "version": "1.0"}),
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["score"], 85);
        assert_eq!(json["passed"], true);
        assert_eq!(json["issues"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_quality_check_output_no_issues() {
        let output = QualityCheckOutput {
            score: 100,
            passed: true,
            issues: vec![],
            details: serde_json::json!({}),
        };
        assert!(output.passed);
        assert_eq!(output.issues.len(), 0);
    }

    // =======================================================================
    // QualityGateViolation and QualityGateEvaluation
    // =======================================================================

    #[test]
    fn test_quality_gate_violation_serialization() {
        let violation = QualityGateViolation {
            rule: "min_health_score".to_string(),
            expected: ">= 80".to_string(),
            actual: "65".to_string(),
            message: "Health score 65 is below minimum 80".to_string(),
        };
        let json = serde_json::to_value(&violation).unwrap();
        assert_eq!(json["rule"], "min_health_score");
        assert_eq!(json["expected"], ">= 80");
        assert_eq!(json["actual"], "65");
    }

    #[test]
    fn test_quality_gate_evaluation_passed() {
        let evaluation = QualityGateEvaluation {
            passed: true,
            action: "block".to_string(),
            gate_name: "prod-gate".to_string(),
            health_score: Some(92),
            health_grade: Some("A".to_string()),
            violations: vec![],
            component_scores: ComponentScores {
                security: Some(95),
                license: Some(100),
                quality: Some(85),
                metadata: Some(90),
            },
        };
        assert!(evaluation.passed);
        assert!(evaluation.violations.is_empty());
    }

    #[test]
    fn test_quality_gate_evaluation_failed_with_violations() {
        let evaluation = QualityGateEvaluation {
            passed: false,
            action: "block".to_string(),
            gate_name: "strict-gate".to_string(),
            health_score: Some(45),
            health_grade: Some("D".to_string()),
            violations: vec![
                QualityGateViolation {
                    rule: "min_health_score".to_string(),
                    expected: ">= 80".to_string(),
                    actual: "45".to_string(),
                    message: "Health score 45 is below minimum 80".to_string(),
                },
                QualityGateViolation {
                    rule: "max_critical_issues".to_string(),
                    expected: "<= 0".to_string(),
                    actual: "3".to_string(),
                    message: "Critical issues count 3 exceeds maximum 0".to_string(),
                },
            ],
            component_scores: ComponentScores {
                security: Some(30),
                license: None,
                quality: Some(60),
                metadata: Some(50),
            },
        };
        assert!(!evaluation.passed);
        assert_eq!(evaluation.violations.len(), 2);
        assert_eq!(evaluation.violations[0].rule, "min_health_score");
        assert_eq!(evaluation.violations[1].rule, "max_critical_issues");
    }

    #[test]
    fn test_quality_gate_evaluation_serialization_roundtrip() {
        let evaluation = QualityGateEvaluation {
            passed: false,
            action: "warn".to_string(),
            gate_name: "default".to_string(),
            health_score: Some(70),
            health_grade: Some("C".to_string()),
            violations: vec![QualityGateViolation {
                rule: "min_security_score".to_string(),
                expected: ">= 80".to_string(),
                actual: "50".to_string(),
                message: "Security score 50 is below minimum 80".to_string(),
            }],
            component_scores: ComponentScores {
                security: Some(50),
                license: None,
                quality: Some(90),
                metadata: Some(80),
            },
        };
        let json = serde_json::to_value(&evaluation).unwrap();
        let roundtripped: QualityGateEvaluation = serde_json::from_value(json).unwrap();
        assert_eq!(roundtripped.passed, evaluation.passed);
        assert_eq!(roundtripped.action, evaluation.action);
        assert_eq!(roundtripped.health_score, evaluation.health_score);
        assert_eq!(roundtripped.violations.len(), 1);
    }

    // =======================================================================
    // ComponentScores serialization
    // =======================================================================

    #[test]
    fn test_component_scores_serialization() {
        let scores = ComponentScores {
            security: Some(90),
            license: None,
            quality: Some(75),
            metadata: None,
        };
        let json = serde_json::to_value(&scores).unwrap();
        assert_eq!(json["security"], 90);
        assert!(json["license"].is_null());
        assert_eq!(json["quality"], 75);
        assert!(json["metadata"].is_null());
    }

    #[test]
    fn test_component_scores_deserialization_with_nulls() {
        let json = serde_json::json!({
            "security": null,
            "license": null,
            "quality": null,
            "metadata": null,
        });
        let scores: ComponentScores = serde_json::from_value(json).unwrap();
        assert!(scores.security.is_none());
        assert!(scores.license.is_none());
        assert!(scores.quality.is_none());
        assert!(scores.metadata.is_none());
    }

    // =======================================================================
    // CheckScoreRow total issues calculation
    // =======================================================================

    #[test]
    fn test_total_issues_calculation() {
        let rows = vec![
            CheckScoreRow {
                check_type: "metadata_completeness".to_string(),
                score: Some(80),
                passed: Some(true),
                critical_count: 0,
                high_count: 1,
                medium_count: 2,
                low_count: 3,
            },
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: Some(60),
                passed: Some(false),
                critical_count: 1,
                high_count: 2,
                medium_count: 0,
                low_count: 1,
            },
        ];
        let mut total_issues: i32 = 0;
        let mut critical_issues: i32 = 0;
        let mut checks_passed: i32 = 0;
        let checks_total = rows.len() as i32;
        for row in &rows {
            total_issues += row.critical_count + row.high_count + row.medium_count + row.low_count;
            critical_issues += row.critical_count;
            if row.passed.unwrap_or(false) {
                checks_passed += 1;
            }
        }
        assert_eq!(total_issues, 10);
        assert_eq!(critical_issues, 1);
        assert_eq!(checks_passed, 1);
        assert_eq!(checks_total, 2);
    }

    #[test]
    fn test_total_issues_with_no_rows() {
        let rows: Vec<CheckScoreRow> = vec![];
        let checks_total = rows.len() as i32;
        assert_eq!(checks_total, 0);
    }

    #[test]
    fn test_passed_none_defaults_to_false() {
        let row = CheckScoreRow {
            check_type: "test".to_string(),
            score: Some(50),
            passed: None,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        };
        assert!(!row.passed.unwrap_or(false));
    }

    // =======================================================================
    // Quality score averaging logic
    // =======================================================================

    #[test]
    fn test_quality_score_from_check_rows() {
        let rows = &[
            CheckScoreRow {
                check_type: "metadata_completeness".to_string(),
                score: Some(80),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: Some(60),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "docker_best_practices".to_string(),
                score: Some(40),
                passed: Some(false),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
        ];
        let metadata_score: Option<i32> = rows
            .iter()
            .find(|r| r.check_type == "metadata_completeness")
            .and_then(|r| r.score);
        assert_eq!(metadata_score, Some(80));

        let quality_checks: Vec<i32> = rows
            .iter()
            .filter(|r| r.check_type != "metadata_completeness")
            .filter_map(|r| r.score)
            .collect();
        let quality_score = if quality_checks.is_empty() {
            None
        } else {
            Some(quality_checks.iter().sum::<i32>() / quality_checks.len() as i32)
        };
        assert_eq!(quality_score, Some(50));
    }

    #[test]
    fn test_quality_score_no_non_metadata_checks() {
        let rows = &[CheckScoreRow {
            check_type: "metadata_completeness".to_string(),
            score: Some(80),
            passed: Some(true),
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        }];
        let quality_checks: Vec<i32> = rows
            .iter()
            .filter(|r| r.check_type != "metadata_completeness")
            .filter_map(|r| r.score)
            .collect();
        assert!(quality_checks.is_empty());
    }

    #[test]
    fn test_quality_score_with_none_scores_filtered() {
        let rows = &[
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: None,
                passed: None,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "docker_lint".to_string(),
                score: Some(70),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
        ];
        let quality_checks: Vec<i32> = rows
            .iter()
            .filter(|r| r.check_type != "metadata_completeness")
            .filter_map(|r| r.score)
            .collect();
        assert_eq!(quality_checks, vec![70]);
    }

    // =======================================================================
    // RepoAggregateRow and grades
    // =======================================================================

    #[test]
    fn test_repo_aggregate_row_default() {
        let agg = RepoAggregateRow {
            avg_score: 100,
            avg_security: None,
            avg_license: None,
            avg_quality: None,
            avg_metadata: None,
            total: 0,
            passing: 0,
            failing: 0,
        };
        let health_grade = Grade::from_score(agg.avg_score).as_char().to_string();
        assert_eq!(health_grade, "A");
    }

    #[test]
    fn test_repo_aggregate_row_grades() {
        for (score, expected_grade) in [
            (100, "A"),
            (90, "A"),
            (89, "B"),
            (75, "B"),
            (74, "C"),
            (50, "C"),
            (49, "D"),
            (25, "D"),
            (24, "F"),
            (0, "F"),
        ] {
            let grade = Grade::from_score(score).as_char().to_string();
            assert_eq!(
                grade, expected_grade,
                "Score {} should produce grade {}",
                score, expected_grade
            );
        }
    }

    // =======================================================================
    // count_issue_severities
    // =======================================================================

    #[test]
    fn test_count_issue_severities_empty() {
        let (c, h, m, l, i) = count_issue_severities(&[]);
        assert_eq!((c, h, m, l, i), (0, 0, 0, 0, 0));
    }

    #[test]
    fn test_count_issue_severities_all_types() {
        let issues = vec![
            make_issue("critical"),
            make_issue("critical"),
            make_issue("high"),
            make_issue("medium"),
            make_issue("medium"),
            make_issue("medium"),
            make_issue("low"),
            make_issue("info"),
            make_issue("info"),
        ];
        let (c, h, m, l, i) = count_issue_severities(&issues);
        assert_eq!((c, h, m, l, i), (2, 1, 3, 1, 2));
    }

    #[test]
    fn test_count_issue_severities_unknown_maps_to_info() {
        let issues = vec![
            make_issue("unknown"),
            make_issue("warning"),
            make_issue("debug"),
        ];
        let (c, h, m, l, i) = count_issue_severities(&issues);
        assert_eq!((c, h, m, l), (0, 0, 0, 0));
        assert_eq!(i, 3);
    }

    #[test]
    fn test_count_issue_severities_case_insensitive() {
        let issues = vec![
            make_issue("Critical"),
            make_issue("HIGH"),
            make_issue("Medium"),
        ];
        let (c, h, m, _l, _i) = count_issue_severities(&issues);
        assert_eq!(c, 1);
        assert_eq!(h, 1);
        assert_eq!(m, 1);
    }

    // =======================================================================
    // compute_quality_score
    // =======================================================================

    #[test]
    fn test_compute_quality_score_from_mixed_rows() {
        let rows = vec![
            CheckScoreRow {
                check_type: "metadata_completeness".to_string(),
                score: Some(80),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: Some(60),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "docker_best_practices".to_string(),
                score: Some(40),
                passed: Some(false),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
        ];
        assert_eq!(compute_quality_score(&rows), Some(50));
    }

    #[test]
    fn test_compute_quality_score_only_metadata() {
        let rows = vec![CheckScoreRow {
            check_type: "metadata_completeness".to_string(),
            score: Some(80),
            passed: Some(true),
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        }];
        assert_eq!(compute_quality_score(&rows), None);
    }

    #[test]
    fn test_compute_quality_score_empty() {
        assert_eq!(compute_quality_score(&[]), None);
    }

    #[test]
    fn test_compute_quality_score_none_scores_filtered() {
        let rows = vec![
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: None,
                passed: None,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "docker_lint".to_string(),
                score: Some(70),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
        ];
        assert_eq!(compute_quality_score(&rows), Some(70));
    }

    // =======================================================================
    // extract_metadata_score
    // =======================================================================

    #[test]
    fn test_extract_metadata_score_present() {
        let rows = vec![
            CheckScoreRow {
                check_type: "metadata_completeness".to_string(),
                score: Some(85),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: Some(70),
                passed: Some(true),
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
        ];
        assert_eq!(extract_metadata_score(&rows), Some(85));
    }

    #[test]
    fn test_extract_metadata_score_absent() {
        let rows = vec![CheckScoreRow {
            check_type: "helm_lint".to_string(),
            score: Some(70),
            passed: Some(true),
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        }];
        assert_eq!(extract_metadata_score(&rows), None);
    }

    // =======================================================================
    // aggregate_check_stats
    // =======================================================================

    #[test]
    fn test_aggregate_check_stats_multiple_rows() {
        let rows = vec![
            CheckScoreRow {
                check_type: "metadata_completeness".to_string(),
                score: Some(80),
                passed: Some(true),
                critical_count: 0,
                high_count: 1,
                medium_count: 2,
                low_count: 3,
            },
            CheckScoreRow {
                check_type: "helm_lint".to_string(),
                score: Some(60),
                passed: Some(false),
                critical_count: 1,
                high_count: 2,
                medium_count: 0,
                low_count: 1,
            },
        ];
        let (total, critical, passed, total_checks) = aggregate_check_stats(&rows);
        assert_eq!(total, 10);
        assert_eq!(critical, 1);
        assert_eq!(passed, 1);
        assert_eq!(total_checks, 2);
    }

    #[test]
    fn test_aggregate_check_stats_empty() {
        let (total, critical, passed, total_checks) = aggregate_check_stats(&[]);
        assert_eq!((total, critical, passed, total_checks), (0, 0, 0, 0));
    }

    #[test]
    fn test_aggregate_check_stats_passed_none_defaults_false() {
        let rows = vec![CheckScoreRow {
            check_type: "test".to_string(),
            score: Some(50),
            passed: None,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        }];
        let (_, _, passed, _) = aggregate_check_stats(&rows);
        assert_eq!(passed, 0);
    }

    // =======================================================================
    // health_grade_from_score
    // =======================================================================

    #[test]
    fn test_health_grade_boundaries() {
        assert_eq!(health_grade_from_score(100), "A");
        assert_eq!(health_grade_from_score(90), "A");
        assert_eq!(health_grade_from_score(89), "B");
        assert_eq!(health_grade_from_score(75), "B");
        assert_eq!(health_grade_from_score(74), "C");
        assert_eq!(health_grade_from_score(50), "C");
        assert_eq!(health_grade_from_score(49), "D");
        assert_eq!(health_grade_from_score(25), "D");
        assert_eq!(health_grade_from_score(24), "F");
        assert_eq!(health_grade_from_score(0), "F");
    }

    // =======================================================================
    // validate_status
    // =======================================================================

    #[test]
    fn test_validate_status_valid() {
        assert!(validate_status("block"));
        assert!(validate_status("warn"));
        assert!(validate_status("allow"));
    }

    #[test]
    fn test_validate_status_invalid() {
        assert!(!validate_status("deny"));
        assert!(!validate_status(""));
        assert!(!validate_status("BLOCK"));
    }

    // =======================================================================
    // compute_total_pages
    // =======================================================================

    #[test]
    fn test_compute_total_pages_exact() {
        assert_eq!(compute_total_pages(100, 10), 10);
    }

    #[test]
    fn test_compute_total_pages_remainder() {
        assert_eq!(compute_total_pages(101, 10), 11);
    }

    #[test]
    fn test_compute_total_pages_zero_items() {
        assert_eq!(compute_total_pages(0, 10), 0);
    }

    #[test]
    fn test_compute_total_pages_zero_page_size() {
        assert_eq!(compute_total_pages(100, 0), 0);
    }

    #[test]
    fn test_compute_total_pages_one_item() {
        assert_eq!(compute_total_pages(1, 10), 1);
    }

    // =======================================================================
    // normalize_pagination
    // =======================================================================

    #[test]
    fn test_normalize_pagination_defaults() {
        let (offset, limit) = normalize_pagination(None, None);
        assert_eq!(offset, 0);
        assert_eq!(limit, 20);
    }

    #[test]
    fn test_normalize_pagination_page_2() {
        let (offset, limit) = normalize_pagination(Some(2), Some(10));
        assert_eq!(offset, 10);
        assert_eq!(limit, 10);
    }

    #[test]
    fn test_normalize_pagination_clamp_max() {
        let (_, limit) = normalize_pagination(Some(1), Some(500));
        assert_eq!(limit, 100);
    }

    #[test]
    fn test_normalize_pagination_clamp_min() {
        let (_, limit) = normalize_pagination(Some(1), Some(0));
        assert_eq!(limit, 1);
    }

    #[test]
    fn test_normalize_pagination_negative_page() {
        let (offset, _) = normalize_pagination(Some(-5), Some(10));
        assert_eq!(offset, 0);
    }

    // =======================================================================
    // compute_avg_health_score
    // =======================================================================

    #[test]
    fn test_compute_avg_health_score_normal() {
        assert_eq!(compute_avg_health_score(&[80, 60, 100]), 80);
    }

    #[test]
    fn test_compute_avg_health_score_empty() {
        assert_eq!(compute_avg_health_score(&[]), 100);
    }

    #[test]
    fn test_compute_avg_health_score_single() {
        assert_eq!(compute_avg_health_score(&[42]), 42);
    }

    // =======================================================================
    // count_grade_distribution
    // =======================================================================

    #[test]
    fn test_count_grade_distribution() {
        let scores = vec![100, 95, 85, 80, 70, 60, 40, 30, 10, 5];
        let (a, b, c, d, f) = count_grade_distribution(&scores);
        assert_eq!(a, 2); // 100, 95
        assert_eq!(b, 2); // 85, 80
        assert_eq!(c, 2); // 70, 60
        assert_eq!(d, 2); // 40, 30
        assert_eq!(f, 2); // 10, 5
    }

    #[test]
    fn test_count_grade_distribution_empty() {
        let (a, b, c, d, f) = count_grade_distribution(&[]);
        assert_eq!((a, b, c, d, f), (0, 0, 0, 0, 0));
    }

    // =======================================================================
    // check_min_threshold / check_max_threshold
    // =======================================================================

    #[test]
    fn test_check_min_threshold_passes() {
        assert!(check_min_threshold(Some(70), 80));
        assert!(check_min_threshold(Some(70), 70));
        assert!(check_min_threshold(None, 0));
    }

    #[test]
    fn test_check_min_threshold_fails() {
        assert!(!check_min_threshold(Some(70), 69));
    }

    #[test]
    fn test_check_max_threshold_passes() {
        assert!(check_max_threshold(Some(5), 3));
        assert!(check_max_threshold(Some(5), 5));
        assert!(check_max_threshold(None, 100));
    }

    #[test]
    fn test_check_max_threshold_fails() {
        assert!(!check_max_threshold(Some(5), 6));
    }

    // =======================================================================
    // #5656: formats without package metadata, and no content read
    // =======================================================================

    #[test]
    fn unrated_artifact_fails_a_health_minimum_5656() {
        let v = unrated_health_violation(50);
        assert_eq!(v.rule, "min_health_score");
        assert_eq!(v.actual, "unrated");
        assert_eq!(v.expected, ">= 50");
        assert!(v.message.ends_with("below minimum 50"), "{}", v.message);
    }

    #[test]
    fn metadata_check_skips_formats_without_package_metadata_5656() {
        assert!(!format_carries_package_metadata("generic"));
        for format in ["npm", "maven", "pypi", "helm", "cargo", "docker"] {
            assert!(format_carries_package_metadata(format), "{format}");
        }
    }

    /// Against a live database: a generic artifact whose bytes are NOT in
    /// storage still checks cleanly (no content read for a non-helm format),
    /// gets no metadata_completeness result, and a metadata score recorded
    /// earlier no longer drags its health grade to F. An npm artifact with
    /// the same missing bytes is still scored on metadata.
    #[tokio::test]
    async fn generic_artifact_is_not_graded_on_metadata_and_not_read_5656() {
        let Some(pool) = crate::testing::try_pool_with(3).await else {
            return;
        };
        let suffix = Uuid::new_v4().simple().to_string();
        let mut ids = Vec::new();
        for format in ["generic", "npm"] {
            let key = format!("qc5656-{format}-{suffix}");
            let repo: Uuid = sqlx::query_scalar(
                "INSERT INTO repositories (key, name, format, repo_type, storage_path) \
                 VALUES ($1, $1, $2::repository_format, 'local', $3) RETURNING id",
            )
            .bind(&key)
            .bind(format)
            .bind(format!("/nonexistent/{key}"))
            .fetch_one(&pool)
            .await
            .unwrap();
            let artifact: Uuid = sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, 'f.bin', 'f.bin', '1.0', 4, $2, 'application/octet-stream', $3) \
                 RETURNING id",
            )
            .bind(repo)
            .bind(format!("{:064x}", 5656))
            .bind(format!("missing/{key}"))
            .fetch_one(&pool)
            .await
            .unwrap();
            ids.push((format, repo, artifact));
        }
        // An F-grade metadata result from before the change.
        let (_, generic_repo, generic_id) = ids[0];
        sqlx::query(
            "INSERT INTO quality_check_results (artifact_id, repository_id, check_type, status, \
             score, passed, details, issues_count, critical_count, high_count, medium_count, \
             low_count, info_count, checker_version, started_at, completed_at) \
             VALUES ($1, $2, 'metadata_completeness', 'completed', 20, false, '{}'::jsonb, \
             4, 0, 0, 1, 3, 0, '1.0.0', NOW(), NOW())",
        )
        .bind(generic_id)
        .bind(generic_repo)
        .execute(&pool)
        .await
        .unwrap();

        let svc = QualityCheckService::new(pool.clone());
        for (format, _, id) in &ids {
            svc.check_artifact(*id)
                .await
                .unwrap_or_else(|e| panic!("{format}: {e}"));
        }

        let new_metadata_rows = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM quality_check_results \
                     WHERE artifact_id = $1 AND check_type = 'metadata_completeness'",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        assert_eq!(new_metadata_rows(generic_id).await, 1, "only the old row");
        assert_eq!(new_metadata_rows(ids[1].2).await, 1, "npm is scored");

        // No security scan, no metadata score: unrated (NULL score and
        // grade), never an implicit A.
        let (score, grade, metadata_score): (Option<i32>, Option<String>, Option<i32>) =
            sqlx::query_as(
                "SELECT health_score, health_grade, metadata_score \
                 FROM artifact_health_scores WHERE artifact_id = $1",
            )
            .bind(generic_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            (score, grade.as_deref(), metadata_score),
            (None, None, None)
        );

        for (_, repo, _) in &ids {
            sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repo)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
}
