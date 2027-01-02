//! Security scanning and policy management handlers.

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::extractors::Json as BodyJson;
use crate::api::handlers::artifacts::check_artifact_visibility;
use crate::api::handlers::repositories::{
    hide_write_denial_from_non_readers, require_repo_action, require_repo_admin,
    require_repo_write_access, require_visible,
};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::security::{ScanResult, UncatalogedPolicy};
use crate::services::audit_export::details as audit_details;
use crate::services::audit_service::{AuditAction, AuditEntry, AuditService, ResourceType};
use crate::services::finding_acknowledgements::{
    severity_for_rank, AckActor, AcknowledgeOptions, AcknowledgementFilter, AcknowledgementScope,
    FindingAcknowledgement, FindingAcknowledgementService,
};
use crate::services::policy_service::PolicyService;
use crate::services::proxy_catalog;
use crate::services::proxy_scan_service::ProxyScanService;
use crate::services::repository_service::RepositoryService;
use crate::services::scan_config_service::{ScanConfigService, UpsertScanConfigRequest};
use crate::services::scan_result_service::ScanResultService;

/// Canonical 404 body for the scan-by-id read routes. Both "this scan id does
/// not exist" (from `ScanResultService::get_scan`) and "the scan exists but the
/// caller may not see its repository" (from `check_artifact_visibility`) must
/// return this SAME message so the response is not a boolean existence oracle
/// for hidden scans. Kept identical to the string `get_scan` emits for a truly
/// absent id. (#2439 residual.)
const SCAN_NOT_FOUND_MSG: &str = "Scan result not found";

/// The 404 of `PolicyService::get_policy` for an id that does not exist, also
/// given for a scan policy the caller may not read (GHSA-gj2p-hv3v-g2cr).
const POLICY_NOT_FOUND_MSG: &str = "Policy not found";

/// A readable-repository scope as a set, for filtering a listing row by row.
/// `None` is every repository.
pub(crate) fn repo_id_set(
    scope: &crate::models::access_scope::AccessScope,
) -> Option<std::collections::HashSet<Uuid>> {
    scope
        .as_allowed_repo_ids()
        .map(|ids| ids.iter().copied().collect())
}

pub(crate) fn in_repo_set(set: &Option<std::collections::HashSet<Uuid>>, repo_id: Uuid) -> bool {
    set.as_ref().is_none_or(|ids| ids.contains(&repo_id))
}

/// Normalize a cross-repo-visibility `NotFound` (which carries an
/// artifact-flavored message) to the canonical scan-not-found body, so a
/// no-access scan is indistinguishable from an absent one.
fn unify_scan_not_found(e: AppError) -> AppError {
    match e {
        AppError::NotFound(_) => AppError::NotFound(SCAN_NOT_FOUND_MSG.to_string()),
        other => other,
    }
}

/// Create security routes
pub fn router() -> Router<SharedState> {
    Router::new()
        // Dashboard
        .route("/dashboard", get(get_dashboard))
        // Cross-repository proxy-blocked content (#4777)
        .route("/proxy-blocked", get(list_proxy_blocked))
        // Scores
        .route("/scores", get(get_all_scores))
        // Scan configs
        .route("/configs", get(list_scan_configs))
        // Scan operations
        .route("/scan", post(trigger_scan))
        .route("/scans", get(list_scans))
        .route("/scans/:id", get(get_scan))
        .route("/scans/:id/findings", get(list_findings))
        .route("/artifacts/:artifact_id/scans", get(list_artifact_scans))
        // External findings ingestion (#3411)
        // Up to MAX_EXTERNAL_FINDINGS_PER_SUBMISSION findings with their
        // descriptions: more than the 1 MiB control-route default
        // (GHSA-4qv6-f2v2-mx56), so the route declares its own limit.
        .route(
            "/findings/external",
            post(ingest_external_findings).layer(axum::extract::DefaultBodyLimit::max(
                EXTERNAL_FINDINGS_BODY_LIMIT_BYTES,
            )),
        )
        // Finding acknowledgment
        .route("/findings/:id/acknowledge", post(acknowledge_finding))
        .route("/findings/:id/acknowledge", delete(revoke_acknowledgment))
        // Acknowledgement decisions (#5153)
        .route("/acknowledgements", get(list_acknowledgements))
        .route(
            "/acknowledgements/:id",
            delete(revoke_acknowledgement_by_id),
        )
        // Policy CRUD
        .route("/policies", get(list_policies).post(create_policy))
        .route(
            "/policies/:id",
            get(get_policy).put(update_policy).delete(delete_policy),
        )
}

/// Repository-scoped security routes (nested under /repositories/:key)
pub fn repo_security_router() -> Router<SharedState> {
    Router::new()
        .route(
            "/:key/security",
            get(get_repo_security).put(update_repo_security),
        )
        .route(
            "/:key/security/os-release",
            get(get_repo_os_release).put(update_repo_os_release),
        )
        .route("/:key/security/scans", get(list_repo_scans))
        // #4994: the uncataloged policy and the artifacts behind `coverage`.
        .route(
            "/:key/security/uncataloged-policy",
            axum::routing::put(set_uncataloged_policy),
        )
        .route(
            "/:key/security/coverage/artifacts",
            get(list_repo_coverage_artifacts),
        )
        .route("/:key/security/proxy-scans", get(get_repo_proxy_scans))
        .route(
            "/:key/security/proxy-scans/rescan",
            post(rescan_proxy_cached_path),
        )
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct DashboardResponse {
    pub repos_with_scanning: i64,
    pub total_scans: i64,
    pub total_findings: i64,
    pub critical_findings: i64,
    pub high_findings: i64,
    pub policy_violations_blocked: i64,
    /// Distinct proxied digests that a repository's proxy scan gate refuses
    /// right now (#4777). Also counted in `policy_violations_blocked`, which
    /// keeps its meaning (hosted rejections plus these). The rows behind it
    /// are `GET /api/v1/security/proxy-blocked`.
    pub proxy_blocked: i64,
    /// Distinct proxied digests whose recorded verdict a repository's proxy
    /// scan gate would refuse if it enforced (#5232): `proxy_blocked` plus
    /// what a `record_only` repository records and serves. Counts nothing
    /// toward `proxy_blocked` or `policy_violations_blocked`. The rows behind
    /// it are `GET /api/v1/security/proxy-blocked?would_block=true`.
    pub proxy_would_block: i64,
    /// Repositories whose grade letter, over what was assessed, is A (#4336:
    /// an `unrated` repository has no letter and is not counted).
    pub repos_grade_a: i64,
    /// Repositories whose grade letter, over what was assessed, is F. Since
    /// #4336 a failed scan or an uncataloged archive no longer floors a
    /// letter to F; those repositories are counted in `repos_incomplete` or
    /// `repos_unrated` instead.
    pub repos_grade_f: i64,
    /// Repositories by grade status (#4336); see [`ScoreResponse::grade_status`].
    pub repos_rated: i64,
    pub repos_incomplete: i64,
    pub repos_unrated: i64,
}

/// What a repository's scans assessed (#4336), counted per live artifact by
/// the latest scan of each scanner.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScoreCoverageResponse {
    /// Live (not deleted) artifacts in the repository.
    pub artifacts: i64,
    /// Artifacts with at least one finished scan:
    /// `cataloged + failed + uncataloged`.
    pub scanned: i64,
    /// Scanned artifacts that were assessed (`complete` or `partial`).
    pub cataloged: i64,
    /// The part of `cataloged` assessed only in part (`partial`).
    pub partial: i64,
    /// Scanned artifacts whose latest scan failed.
    pub failed: i64,
    /// Scanned artifacts no scanner could catalog (`not_cataloged`).
    pub uncataloged: i64,
    /// `(cataloged - partial) / scanned` in whole percent, rounded down;
    /// `null` when nothing was scanned.
    pub coverage_pct: Option<i32>,
}

impl From<crate::models::security::ScoreCoverage> for ScoreCoverageResponse {
    fn from(c: crate::models::security::ScoreCoverage) -> Self {
        Self {
            artifacts: c.artifacts,
            scanned: c.scanned,
            cataloged: c.cataloged,
            partial: c.partial,
            failed: c.failed,
            uncataloged: c.uncataloged,
            coverage_pct: c.coverage_pct(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScoreResponse {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub score: i32,
    /// Grade letter over the assessed artifacts (#4336), `null` when the
    /// repository is `unrated`. Never floored: before 1.12 a failed scan or an
    /// uncataloged archive forced this to `F`; `grade_status` and `coverage`
    /// now say what was not assessed.
    #[schema(example = "B")]
    pub grade: Option<String>,
    /// `rated` (everything scanned was fully assessed), `incomplete` (some
    /// artifacts failed to scan, could not be cataloged, or were assessed only
    /// in part) or `unrated` (nothing was assessed, including no scans at
    /// all) (#4336).
    #[schema(example = "incomplete")]
    pub grade_status: String,
    /// The counts behind `grade_status` (#4336). `null` until a 1.12 replica
    /// has recalculated the score (a row last written by an older replica).
    pub coverage: Option<ScoreCoverageResponse>,
    pub total_findings: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub acknowledged_count: i32,
    pub last_scan_at: Option<chrono::DateTime<chrono::Utc>>,
    pub calculated_at: chrono::DateTime<chrono::Utc>,
    /// True when the latest applicable scan for this repo errored (#2167).
    /// Since #4336 the `grade` letter is not floored; `coverage.failed` counts
    /// the artifacts and `grade_status` is `incomplete` or `unrated`. Cleared
    /// automatically once a `completed` rescan supersedes the failed scan.
    pub has_failed_scan: bool,
    /// True when the latest completed scan of some artifact in this repo
    /// cataloged NO components although its format expects a catalog
    /// (#4036, #4154): its zero findings mean "nothing was assessed", not
    /// "clean". The scan row's `scan_completeness_reason` says why. Since
    /// #4336 the `grade` letter is not floored; `coverage.uncataloged` counts
    /// the artifacts and `grade_status` is `incomplete` or `unrated`. Cleared
    /// automatically once a `completed` rescan supersedes the not-cataloged
    /// scan.
    pub has_uncataloged_scan: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct TriggerScanRequest {
    pub artifact_id: Option<Uuid>,
    pub repository_id: Option<Uuid>,
    /// Skip the hash-based scan dedup short-circuit when running this scan.
    ///
    /// Defaults to `false`. Normal trigger calls dedup against prior
    /// completed scans for the same checksum + scan_type so a freshly
    /// uploaded byte-identical artifact reuses the existing result instead
    /// of re-running the scanner. When `true`, that dedup is skipped: the
    /// scanner runs against the bytes again and writes a fresh
    /// `scan_results` row. Use this to recover from a silently-broken
    /// prior scan (e.g. an extraction bug producing a completed,
    /// zero-finding row that masks the real findings until the dedup TTL
    /// expires; see #1469). Costs an extra scan run, so leave it unset
    /// for routine trigger calls.
    ///
    /// **Admin only.** Setting this to `true` bypasses the dedup short-
    /// circuit and fans out unbounded scanner work per artifact. The
    /// `trigger_scan` handler rejects this field with 403 for non-admin
    /// callers, since a non-admin force-rescan path would be a DoS
    /// amplifier (the pre-existing `force=true` was naturally rate-limited
    /// by dedup; `bypass_dedup` removes that safety).
    #[serde(default)]
    pub bypass_dedup: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TriggerScanResponse {
    pub message: String,
    pub artifacts_queued: u32,
    /// Scan result IDs created (one per active scanner) when triggering an
    /// artifact-level scan. Empty for repository-level scans (where the
    /// per-artifact rows are created inside the spawned worker) and for
    /// artifact-level triggers when no scanners are configured. When a scan of
    /// the artifact is already running, `artifacts_queued` is 0 and these are
    /// the running scan's rows.
    ///
    /// Clients (and the release-gate test in artifact-keeper-test#58) should
    /// poll `GET /api/v1/security/scans/{id}` against these IDs rather than
    /// guessing the most-recent scan from `GET /artifacts/{id}/scans`.
    #[serde(default)]
    pub scan_result_ids: Vec<Uuid>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListScansQuery {
    pub repository_id: Option<Uuid>,
    pub artifact_id: Option<Uuid>,
    pub status: Option<String>,
    /// Restrict the listing to one scan engine (#3410), e.g. `grype`.
    ///
    /// `ScanResponse.scan_type` is already on the wire but could not be
    /// filtered on, so a deployment running several engines had to page the
    /// whole list and filter client-side. Validated against
    /// [`KNOWN_SCAN_TYPES`]: an unrecognized value is a `400`, never an
    /// unfiltered listing.
    #[param(example = "grype")]
    pub scan_type: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

/// The `scan_type` values `scan_results_scan_type_check` admits.
///
/// Kept in sync with the constraint by hand — the constraint is the authority
/// and is re-stated in whichever migration last touched it (`022`, `032`,
/// `034`, `060`, `220` for `external`, `327` for `mcp_lint`, `331` for
/// `model`). Used only to reject a typo'd filter: an unknown value must be a
/// `400`, because an unfiltered response to a misspelled engine name reads as
/// "no scans from that engine", which is the wrong direction for a security
/// view (#3410).
pub(crate) const KNOWN_SCAN_TYPES: &[&str] = &[
    "dependency",
    "image",
    "license",
    "malware",
    "filesystem",
    "grype",
    "openscap",
    "incus",
    EXTERNAL_SCAN_TYPE,
    crate::services::mcp_lint::MCP_LINT_SCAN_TYPE,
    crate::services::model_file_scanner::MODEL_SCAN_TYPE,
];

/// Canonical severity vocabulary for the findings filter, matching
/// [`crate::models::security::Severity::as_str`] and the
/// `scan_findings.severity` values every writer normalizes to.
pub(crate) const KNOWN_SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

/// Canonical finding-class vocabulary for the findings filter (#3013),
/// matching the `scan_findings.finding_class` CHECK (migration 260) and
/// [`crate::models::security::FindingClass::as_str`].
pub(crate) const KNOWN_FINDING_CLASSES: &[&str] = &["vulnerability", "malicious", "policy"];

/// Canonical match-basis vocabulary for the findings filter (#5179).
pub(crate) const KNOWN_MATCH_BASES: &[&str] = &[
    "unknown",
    "version_evaluated",
    "no_version_bounds",
    "ambiguous_identity",
    "engine_reported",
];

/// Longest accepted `cve_id` findings filter. This bounds the query, not the
/// column: `scan_findings.cve_id` is `VARCHAR(30)`, so a value between 31 and
/// 100 characters runs as a guaranteed-empty query, and anything longer is
/// rejected up front.
const FINDING_FILTER_MAX_LEN: usize = 100;

/// Longest accepted `source` findings filter. `scan_findings.source` is `TEXT`
/// since migration 339 (#5534), so this bounds the query, not the column: it
/// is well above any scanner name a finding carries.
const FINDING_SOURCE_FILTER_MAX_LEN: usize = 1024;

/// Validate an optional filter against a closed vocabulary (#3410).
///
/// Returns the borrowed value on success. An unrecognized token is a
/// `Validation` error naming the accepted set, never a silently-dropped
/// filter: answering a typo'd `severity=critcal` with the unfiltered list
/// would read as "no findings match".
fn validate_enum_filter<'a>(
    value: Option<&'a String>,
    allowed: &[&str],
    field: &str,
) -> Result<Option<&'a str>> {
    match value {
        None => Ok(None),
        Some(v) if allowed.contains(&v.as_str()) => Ok(Some(v.as_str())),
        Some(v) => Err(AppError::Validation(format!(
            "Invalid {field}: '{v}'. Allowed values: {allowed:?}"
        ))),
    }
}

/// Validate an optional free-text equality filter (#3410).
///
/// `scan_findings.source` and `.cve_id` have no closed vocabulary — `source`
/// carries whichever scanner name an engine (or an external submitter) wrote —
/// so these are bounded rather than enumerated: a blank or over-long value is
/// rejected, anything else is matched exactly.
fn validate_text_filter<'a>(
    value: Option<&'a String>,
    field: &str,
    max_len: usize,
) -> Result<Option<&'a str>> {
    match value {
        None => Ok(None),
        Some(v) if v.trim().is_empty() => Err(AppError::Validation(format!(
            "Invalid {field}: must not be blank"
        ))),
        Some(v) if v.len() > max_len => Err(AppError::Validation(format!(
            "Invalid {field}: must be at most {max_len} characters"
        ))),
        Some(v) => Ok(Some(v.as_str())),
    }
}

/// The filters [`ListScansQuery`] contributes to the scan listing, validated.
struct ScanFilters<'a> {
    scan_type: Option<&'a str>,
}

impl ListScansQuery {
    fn validated_filters(&self) -> Result<ScanFilters<'_>> {
        Ok(ScanFilters {
            scan_type: validate_enum_filter(
                self.scan_type.as_ref(),
                KNOWN_SCAN_TYPES,
                "scan_type",
            )?,
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanListResponse {
    pub items: Vec<ScanResponse>,
    pub total: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanResponse {
    pub id: Uuid,
    pub artifact_id: Uuid,
    pub artifact_name: Option<String>,
    pub artifact_version: Option<String>,
    pub repository_id: Uuid,
    pub scan_type: String,
    pub status: String,
    pub findings_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub info_count: i32,
    pub scanner_version: Option<String>,
    pub error_message: Option<String>,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// True when the row was synthesized by the dedup path (`copy_scan_results`)
    /// because a prior scan with the same `(checksum_sha256, scan_type)` pair
    /// already existed within the dedup TTL. No scanner was actually invoked
    /// for this row; counts and findings were copied from `source_scan_id`.
    pub is_reused: bool,
    /// When `is_reused` is true, the `id` of the source scan whose results
    /// were copied. Useful for distinguishing "fresh scan" from "deduped
    /// satisfaction" in release-gate provenance checks. None for original
    /// (non-reused) scans.
    pub source_scan_id: Option<Uuid>,
    /// `complete`, `partial` or `not_cataloged` (#4154). A `not_cataloged`
    /// scan graded nothing; it sets the repository's `has_uncataloged_scan`
    /// (and floors its grade letter for package artifacts). A `partial` scan
    /// graded less than the whole artifact.
    pub scan_completeness: String,
    /// Why the scan is not `complete`, when known (e.g. which scanner
    /// cataloged nothing). `None` for complete scans.
    pub scan_completeness_reason: Option<String>,
    /// What this scan assessed (#4336): `rated` (a completed `complete`
    /// scan), `incomplete` (completed `partial`: graded on part of the
    /// artifact) or `unrated` (completed `not_cataloged`, failed, not
    /// applicable, or not finished). Same vocabulary as the repository's
    /// `grade_status`.
    #[schema(example = "rated")]
    pub grade_status: String,
    /// Why `grade_status` is not `rated`; `null` when it is.
    pub grade_status_reason: Option<String>,
    /// Vulnerability database the scan ran against (#3014), distinct from
    /// `scanner_version` (the binary): e.g. `trivy-db-v2`, `grype-db-v6.1.10`,
    /// or `live:osv` / `live:osv+ghsa` for the dependency scanner, which
    /// queries live advisory APIs. `null` when the scan type has no database
    /// or the scan predates this field. A reused scan reports its source's.
    #[schema(example = "grype-db-v6.1.10")]
    pub vuln_db_version: Option<String>,
    /// When that database was built / last updated (#3014); for a live-API
    /// scanner, the query time. `null` means unknown, never fresh.
    pub vuln_db_published_at: Option<chrono::DateTime<chrono::Utc>>,
    /// #2471: number of `not_applicable` scanner rows folded into this row.
    /// `Some(n)` marks a synthetic *summary* row that collapses `n` redundant
    /// "this scanner does not apply" results (e.g. the image-family scanners
    /// `filesystem`/`incus`/`openscap` all declining on a Docker image) into a
    /// single muted "not applicable to this artifact" indication, so the UI
    /// stops rendering N rows that read as N failures. `None` for every real
    /// (non-collapsed) scan row. Omitted from the wire when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collapsed_not_applicable_count: Option<i32>,
    /// #2471: the individual `scan_type` values folded into a summary row,
    /// sorted and de-duplicated (e.g. `["filesystem","incus","openscap"]`).
    /// Present only on a synthetic summary row (alongside
    /// `collapsed_not_applicable_count`); `None` / omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collapsed_scan_types: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// Model-to-response conversions
// ---------------------------------------------------------------------------

impl ScanResponse {
    fn from_scan(
        s: ScanResult,
        artifact_name: Option<String>,
        artifact_version: Option<String>,
    ) -> Self {
        // #1373 / B13: a reused row (cross-artifact dedup) is a thin pointer at
        // a source scan that holds the real findings. Report the SOURCE scan id
        // as this row's `id` so that two byte-identical artifacts surface the
        // SAME logical scan_id to clients. The release-gate `scan-dedup-checksum`
        // suite asserts exactly this: triggering a scan on a byte-identical
        // second artifact must resolve to the same scan_id as the first. The
        // row's own (placeholder) id is internal bookkeeping; clients that need
        // the findings hit `GET /security/scans/{id}` which works against the
        // source id because the findings live there too. A caller acting on what
        // they read has to say which repository they mean: see
        // `AcknowledgeRequest::repository_id` and `ListFindingsQuery::artifact_id`
        // (#5153). `source_scan_id` is still exposed verbatim below for provenance.
        let reported_id = match (s.is_reused, s.source_scan_id) {
            (true, Some(source_id)) => source_id,
            _ => s.id,
        };
        let (grade_status, grade_status_reason) = crate::models::security::scan_grade_status(
            &s.status,
            &s.scan_completeness,
            s.scan_completeness_reason.as_deref(),
        );
        Self {
            grade_status: grade_status.as_str().to_string(),
            grade_status_reason,
            id: reported_id,
            artifact_id: s.artifact_id,
            artifact_name,
            artifact_version,
            repository_id: s.repository_id,
            scan_type: s.scan_type,
            status: s.status,
            findings_count: s.findings_count,
            critical_count: s.critical_count,
            high_count: s.high_count,
            medium_count: s.medium_count,
            low_count: s.low_count,
            info_count: s.info_count,
            scanner_version: s.scanner_version,
            error_message: s.error_message,
            started_at: s.started_at,
            completed_at: s.completed_at,
            created_at: s.created_at,
            is_reused: s.is_reused,
            source_scan_id: s.source_scan_id,
            scan_completeness: s.scan_completeness,
            scan_completeness_reason: s.scan_completeness_reason,
            vuln_db_version: s.vuln_db_version,
            vuln_db_published_at: s.vuln_db_published_at,
            collapsed_not_applicable_count: None,
            collapsed_scan_types: None,
        }
    }
}

/// #2471: collapse redundant `not_applicable` scan rows into one summary row
/// per artifact.
///
/// When an artifact is offered to several image-family scanners that decline to
/// run (`filesystem`, `incus`, `openscap`, ... all returning the dedicated
/// `not_applicable` status from #1470), the raw scan list carries one
/// `not_applicable` row per scanner. Operators misread these as N separate
/// failures. This folds every `not_applicable` row belonging to the same
/// artifact into a single synthetic summary row that records how many scanners
/// declined (`collapsed_not_applicable_count`) and which `scan_type`s they were
/// (`collapsed_scan_types`), so the UI can render one muted "not applicable to
/// this artifact" indication instead of N ❌-looking rows.
///
/// Only groups of **two or more** `not_applicable` rows are collapsed — a lone
/// `not_applicable` row is not redundant and passes through untouched. Every
/// non-`not_applicable` row (completed / running / failed / findings) passes
/// through verbatim. Relative ordering is preserved: the summary row takes the
/// position of the artifact's *first* (most-recent, since the query is
/// `created_at DESC`) collapsed row, and inherits that row's `id` so the UI can
/// still drill into a representative scanner result.
fn collapse_not_applicable_rows(items: Vec<ScanResponse>) -> Vec<ScanResponse> {
    const NOT_APPLICABLE: &str = "not_applicable";

    // Count not_applicable rows per artifact so we know which groups qualify.
    let mut na_per_artifact: std::collections::HashMap<Uuid, usize> =
        std::collections::HashMap::new();
    for item in &items {
        if item.status == NOT_APPLICABLE {
            *na_per_artifact.entry(item.artifact_id).or_insert(0) += 1;
        }
    }

    let mut out: Vec<ScanResponse> = Vec::with_capacity(items.len());
    // Track which artifacts have already had their summary row emitted.
    let mut summarized: std::collections::HashSet<Uuid> = std::collections::HashSet::new();

    for item in items {
        let collapses = item.status == NOT_APPLICABLE
            && na_per_artifact.get(&item.artifact_id).copied().unwrap_or(0) >= 2;

        if !collapses {
            out.push(item);
            continue;
        }

        if summarized.contains(&item.artifact_id) {
            // A later row of an already-summarized group: fold its scan_type in.
            if let Some(summary) = out
                .iter_mut()
                .find(|r| r.artifact_id == item.artifact_id && r.collapsed_scan_types.is_some())
            {
                if let Some(types) = summary.collapsed_scan_types.as_mut() {
                    types.push(item.scan_type.clone());
                    types.sort();
                    types.dedup();
                    summary.collapsed_not_applicable_count = Some(types.len() as i32);
                }
            }
            continue;
        }

        // First collapsed row for this artifact: turn it into the summary row.
        summarized.insert(item.artifact_id);
        let mut summary = item;
        summary.collapsed_scan_types = Some(vec![summary.scan_type.clone()]);
        summary.scan_type = NOT_APPLICABLE.to_string();
        summary.collapsed_not_applicable_count = Some(1);
        summary.error_message = Some("Not applicable to this artifact".to_string());
        out.push(summary);
    }

    out
}

impl From<crate::models::security::ScanFinding> for FindingResponse {
    fn from(f: crate::models::security::ScanFinding) -> Self {
        Self {
            id: f.id,
            scan_result_id: f.scan_result_id,
            artifact_id: f.artifact_id,
            severity: f.severity,
            title: f.title,
            description: f.description,
            cve_id: f.cve_id,
            affected_component: f.affected_component,
            affected_version: f.affected_version,
            fixed_version: f.fixed_version,
            source: f.source,
            source_url: f.source_url,
            is_acknowledged: f.is_acknowledged,
            acknowledged_by: f.acknowledged_by,
            acknowledged_reason: f.acknowledged_reason,
            acknowledged_at: f.acknowledged_at,
            acknowledgement_id: f.acknowledgement_id,
            acknowledgement_expires_at: f.acknowledgement_expires_at,
            acknowledgements_left_effective: f.acknowledgements_left_effective,
            created_at: f.created_at,
            finding_class: f.finding_class,
            match_basis: f.match_basis,
        }
    }
}

impl From<crate::models::security::ScanPolicy> for PolicyResponse {
    fn from(p: crate::models::security::ScanPolicy) -> Self {
        Self {
            id: p.id,
            name: p.name,
            repository_id: p.repository_id,
            max_severity: p.max_severity,
            block_unscanned: p.block_unscanned,
            block_on_fail: p.block_on_fail,
            block_uncataloged: p.block_uncataloged,
            is_enabled: p.is_enabled,
            min_staging_hours: p.min_staging_hours,
            max_artifact_age_days: p.max_artifact_age_days,
            require_signature: p.require_signature,
            predicates: serde_json::from_value(p.predicates).unwrap_or_default(),
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

impl From<crate::models::security::RepoSecurityScore> for ScoreResponse {
    fn from(s: crate::models::security::RepoSecurityScore) -> Self {
        Self {
            id: s.id,
            repository_id: s.repository_id,
            score: s.score,
            grade: s.display_grade(),
            grade_status: s.status().as_str().to_string(),
            coverage: s.coverage().map(ScoreCoverageResponse::from),
            total_findings: s.total_findings,
            critical_count: s.critical_count,
            high_count: s.high_count,
            medium_count: s.medium_count,
            low_count: s.low_count,
            acknowledged_count: s.acknowledged_count,
            last_scan_at: s.last_scan_at,
            calculated_at: s.calculated_at,
            has_failed_scan: s.has_failed_scan,
            has_uncataloged_scan: s.has_uncataloged_scan,
        }
    }
}

impl From<crate::models::security::ScanConfig> for ScanConfigResponse {
    fn from(c: crate::models::security::ScanConfig) -> Self {
        Self {
            id: c.id,
            repository_id: c.repository_id,
            scan_enabled: c.scan_enabled,
            scan_on_upload: c.scan_on_upload,
            scan_on_proxy: c.scan_on_proxy,
            block_on_policy_violation: c.block_on_policy_violation,
            severity_threshold: c.severity_threshold,
            proxy_scan_action: c.proxy_scan_action,
            // Filled in by the handlers that read the lock (#4363).
            instance_locked: false,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

impl ScanConfigResponse {
    fn with_lock(mut self, instance_locked: bool) -> Self {
        self.instance_locked = instance_locked;
        self
    }
}

/// Batch-lookup artifact name/version and enrich scan results into responses.
async fn enrich_scans(db: &PgPool, scans: Vec<ScanResult>) -> Result<Vec<ScanResponse>> {
    let artifact_ids: Vec<Uuid> = scans.iter().map(|s| s.artifact_id).collect();
    let artifact_info: std::collections::HashMap<Uuid, (String, Option<String>)> =
        if !artifact_ids.is_empty() {
            sqlx::query!(
                r#"SELECT id, name, version FROM artifacts WHERE id = ANY($1)"#,
                &artifact_ids,
            )
            .fetch_all(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .into_iter()
            .map(|r| (r.id, (r.name, r.version)))
            .collect()
        } else {
            std::collections::HashMap::new()
        };

    // A rescan the worker resolved by reusing this artifact's own earlier scan
    // keeps its own id, or the artifact's list shows the source id twice
    let reused_ids: Vec<Uuid> = scans
        .iter()
        .filter(|s| s.is_reused && s.source_scan_id.is_some())
        .map(|s| s.id)
        .collect();
    let same_artifact_reuse: std::collections::HashSet<Uuid> = if reused_ids.is_empty() {
        std::collections::HashSet::new()
    } else {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT r.id FROM scan_results r \
             JOIN scan_results src ON src.id = r.source_scan_id \
             WHERE r.id = ANY($1) AND src.artifact_id = r.artifact_id",
        )
        .bind(&reused_ids)
        .fetch_all(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .into_iter()
        .collect()
    };

    Ok(scans
        .into_iter()
        .map(|s| {
            let (artifact_name, artifact_version) = artifact_info
                .get(&s.artifact_id)
                .map(|(n, v)| (Some(n.clone()), v.clone()))
                .unwrap_or((None, None));
            let own_id = s.id;
            let mut resp = ScanResponse::from_scan(s, artifact_name, artifact_version);
            if same_artifact_reuse.contains(&own_id) {
                resp.id = own_id;
            }
            resp
        })
        .collect())
}

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListFindingsQuery {
    /// The artifact whose copy of this scan to list. A scan listing reports a
    /// reused row under its source's id, so this names which copy is meant, and
    /// the rows returned are that artifact's, in that artifact's repository.
    pub artifact_id: Option<Uuid>,
    /// Restrict the listing to one severity (#3410).
    ///
    /// Validated against [`KNOWN_SEVERITIES`]; an unrecognized token is a
    /// `400` rather than an unfiltered page.
    #[param(example = "critical")]
    pub severity: Option<String>,
    /// Restrict the listing to findings written by one scanner (#3410).
    ///
    /// Matched exactly against `scan_findings.source`, which is already
    /// returned as `FindingResponse.source`. Free text (no closed vocabulary):
    /// bounded in length, not enumerated.
    #[param(example = "grype")]
    pub source: Option<String>,
    /// Restrict the listing to one vulnerability identifier (#3410).
    ///
    /// Matched exactly against `scan_findings.cve_id`.
    #[param(example = "CVE-2024-3094")]
    pub cve_id: Option<String>,
    /// Restrict the listing to one finding class (#3013): `vulnerability`,
    /// `malicious` or `policy`. Validated against [`KNOWN_FINDING_CLASSES`];
    /// an unrecognized token is a `400`.
    #[param(example = "malicious")]
    pub finding_class: Option<String>,
    /// Restrict the listing to one match basis (#5179).
    #[param(example = "version_evaluated")]
    pub match_basis: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

impl ListFindingsQuery {
    /// The filters this query contributes to the findings listing, validated.
    fn validated_filters(
        &self,
    ) -> Result<crate::services::scan_result_service::FindingListFilter<'_>> {
        Ok(crate::services::scan_result_service::FindingListFilter {
            severity: validate_enum_filter(self.severity.as_ref(), KNOWN_SEVERITIES, "severity")?,
            source: validate_text_filter(
                self.source.as_ref(),
                "source",
                FINDING_SOURCE_FILTER_MAX_LEN,
            )?,
            cve_id: validate_text_filter(self.cve_id.as_ref(), "cve_id", FINDING_FILTER_MAX_LEN)?,
            finding_class: validate_enum_filter(
                self.finding_class.as_ref(),
                KNOWN_FINDING_CLASSES,
                "finding_class",
            )?,
            match_basis: validate_enum_filter(
                self.match_basis.as_ref(),
                KNOWN_MATCH_BASES,
                "match_basis",
            )?,
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FindingListResponse {
    pub items: Vec<FindingResponse>,
    pub total: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FindingResponse {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub artifact_id: Uuid,
    pub severity: String,
    pub title: String,
    pub description: Option<String>,
    pub cve_id: Option<String>,
    pub affected_component: Option<String>,
    pub affected_version: Option<String>,
    pub fixed_version: Option<String>,
    pub source: Option<String>,
    pub source_url: Option<String>,
    pub is_acknowledged: bool,
    pub acknowledged_by: Option<Uuid>,
    pub acknowledged_reason: Option<String>,
    pub acknowledged_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The decision covering this finding, when one does. A decision is about
    /// the advisory, component and bytes, so it covers this row and the same
    /// finding in any other scan of those bytes in its scope.
    pub acknowledgement_id: Option<Uuid>,
    /// When that decision stops applying; null means until revoked.
    pub acknowledgement_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// After a revoke: how many copies of the decision stay effective in
    /// repositories this caller has no authority over. Null on any other read.
    pub acknowledgements_left_effective: Option<i64>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// What kind of finding this is (#3013): `vulnerability` (a known
    /// weakness), `malicious` (the package itself is known to be hostile,
    /// e.g. an OSV `MAL-*` advisory) or `policy` (a compliance rule failure).
    #[schema(example = "vulnerability")]
    pub finding_class: String,
    /// How firmly the finding was matched to the installed version (#5179).
    #[schema(example = "version_evaluated")]
    pub match_basis: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AcknowledgeRequest {
    pub reason: String,
    /// When the acknowledgement stops applying. Must be in the future. Omitted:
    /// until revoked.
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Where it applies. Omitted: `repository`, the finding's own repository.
    /// `all_repositories` accepts the finding for these bytes in every repository
    /// that holds them or later receives them.
    #[serde(default)]
    pub scope: AcknowledgementScopeParam,
    /// The repository this decision applies in. It must hold these bytes.
    /// Omitted: the finding's own repository, unless the finding's scan has copies
    /// in other repositories, which answers 409 and asks for this field: a scan
    /// listing reports a copy under its source's id, so the finding may not belong
    /// to the repository the caller is looking at.
    #[serde(default)]
    pub repository_id: Option<Uuid>,
}

/// Which repository's decision a revoke by finding is about.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct RevokeAcknowledgementQuery {
    /// The repository whose decision is meant. Omitted: the finding's own, unless
    /// its scan has copies in other repositories, which answers 409.
    pub repository_id: Option<Uuid>,
}

/// Where an acknowledgement applies (#5153).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcknowledgementScopeParam {
    #[default]
    Repository,
    AllRepositories,
}

impl From<&AcknowledgeRequest> for AcknowledgeOptions {
    fn from(body: &AcknowledgeRequest) -> Self {
        Self {
            expires_at: body.expires_at,
            repository_id: body.repository_id,
            scope: match body.scope {
                AcknowledgementScopeParam::Repository => AcknowledgementScope::Repository,
                AcknowledgementScopeParam::AllRepositories => AcknowledgementScope::AllRepositories,
            },
        }
    }
}

/// One acknowledgement decision (#5153).
#[derive(Debug, Serialize, ToSchema)]
pub struct AcknowledgementResponse {
    pub id: Uuid,
    /// Shared with the copies promotion made and the decisions that superseded
    /// it. A revoke applies to the whole lineage.
    pub lineage_id: Uuid,
    /// Null: every repository holding these bytes.
    pub repository_id: Option<Uuid>,
    pub checksum_sha256: String,
    pub finding_class: String,
    /// The CVE id, or the finding title when the scanner reported none.
    pub advisory: String,
    /// Empty when the finding named no component.
    pub component: String,
    /// Empty when the finding named no version.
    pub component_version: String,
    /// The highest severity accepted. A finding graded above it stays open.
    pub max_severity: String,
    pub reason: Option<String>,
    pub acknowledged_by: Option<Uuid>,
    pub acknowledged_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `api`, `promotion` or `migration`.
    pub created_via: String,
    /// For `created_via = promotion`, who promoted the artifact.
    pub carried_by: Option<Uuid>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_by: Option<Uuid>,
    /// `revoked`, or `superseded` when a newer decision replaced it.
    pub revoked_reason: Option<String>,
    /// `active`, `expired` or `revoked`.
    pub state: String,
}

impl From<FindingAcknowledgement> for AcknowledgementResponse {
    fn from(d: FindingAcknowledgement) -> Self {
        Self {
            max_severity: severity_for_rank(d.max_severity_rank).to_string(),
            id: d.id,
            lineage_id: d.lineage_id,
            repository_id: d.repository_id,
            checksum_sha256: d.checksum_sha256,
            finding_class: d.finding_class,
            advisory: d.advisory_key,
            component: d.component_key,
            component_version: d.component_version_key,
            reason: d.reason,
            acknowledged_by: d.acknowledged_by,
            acknowledged_at: d.acknowledged_at,
            expires_at: d.expires_at,
            created_via: d.created_via,
            carried_by: d.carried_by,
            revoked_at: d.revoked_at,
            revoked_by: d.revoked_by,
            revoked_reason: d.revoked_reason,
            state: d.state,
        }
    }
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListAcknowledgementsQuery {
    /// Decisions that apply in this repository, including every-repository ones.
    pub repository_id: Option<Uuid>,
    /// Decisions about these bytes.
    pub checksum_sha256: Option<String>,
    /// Decisions about this advisory: a CVE id, in any case, or a finding title.
    pub advisory: Option<String>,
    /// Include expired and revoked decisions. Default false.
    #[serde(default)]
    pub include_inactive: bool,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

/// What a revoke did (#5153).
#[derive(Debug, Serialize, ToSchema)]
pub struct RevokeResponse {
    /// Decisions revoked.
    pub revoked: usize,
    /// Decisions still in force on this finding that the revoke did not undo: copies
    /// in repositories this credential does not cover and separate decisions for every
    /// repository. Lapsed decisions are not counted.
    pub left_effective: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AcknowledgementListResponse {
    pub items: Vec<AcknowledgementResponse>,
    pub total: i64,
}

/// Secure default for `block_unscanned` on policy creation (#1643). When a
/// client omits the field, a new policy blocks unscanned artifacts by default
/// rather than silently failing open. Existing policies are untouched (the
/// migration only changes the column default for future rows; stored values are
/// not rewritten). Kept defaulted-secure rather than hard-required so IaC and
/// automation that omit the field stay backward-compatible.
fn default_block_unscanned() -> bool {
    true
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreatePolicyRequest {
    pub name: String,
    pub repository_id: Option<Uuid>,
    pub max_severity: String,
    #[serde(default = "default_block_unscanned")]
    pub block_unscanned: bool,
    pub block_on_fail: bool,
    /// Refuse an artifact whose latest completed scan of some scanner
    /// cataloged nothing (`scan_completeness = not_cataloged`): its zero
    /// findings mean nothing was assessed, not clean (#4994). Default `false`.
    #[serde(default)]
    #[schema(default = false)]
    pub block_uncataloged: bool,
    pub min_staging_hours: Option<i32>,
    pub max_artifact_age_days: Option<i32>,
    #[serde(default)]
    pub require_signature: bool,
    /// Format-specific predicate config (#4058). Omitted = no predicates.
    #[serde(default)]
    pub predicates: Option<crate::models::security::PolicyPredicates>,
}

/// Partial-update payload for `PUT /security/policies/{id}`.
///
/// Every field is `Option<T>` so clients can send any subset of mutable
/// columns; omitted fields leave the existing row value untouched. The
/// previous shape required all of `name`, `max_severity`, `block_unscanned`,
/// `block_on_fail`, `is_enabled` on every call. That was incompatible with
/// the release-gate `scan-policy-crud` test (and external callers) which
/// PATCH a subset like `{max_severity, is_enabled}`; under the strict shape
/// the request was rejected as a 422 and the boolean toggle silently never
/// took effect on a follow-up GET. See #1374.
///
/// For `min_staging_hours` / `max_artifact_age_days` the field is the inner
/// nullable `i32`; "not provided" leaves the column untouched. Explicit
/// `null` to clear those columns is not currently supported; the release
/// gate only mutates the bool/enum fields, so the narrower semantics are
/// sufficient and we avoid an ambiguous JSON contract.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdatePolicyRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub max_severity: Option<String>,
    #[serde(default)]
    pub block_unscanned: Option<bool>,
    #[serde(default)]
    pub block_on_fail: Option<bool>,
    /// See [`CreatePolicyRequest::block_uncataloged`]; omitted leaves it as is.
    #[serde(default)]
    pub block_uncataloged: Option<bool>,
    #[serde(default)]
    pub is_enabled: Option<bool>,
    #[serde(default)]
    pub min_staging_hours: Option<i32>,
    #[serde(default)]
    pub max_artifact_age_days: Option<i32>,
    #[serde(default)]
    pub require_signature: Option<bool>,
    /// #4058: omitted leaves the stored predicate document untouched; sending
    /// a document replaces it wholesale (a document is one unit of truth, not
    /// a set of independently patchable fields).
    #[serde(default)]
    pub predicates: Option<crate::models::security::PolicyPredicates>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyResponse {
    pub id: Uuid,
    pub name: String,
    pub repository_id: Option<Uuid>,
    pub max_severity: String,
    pub block_unscanned: bool,
    pub block_on_fail: bool,
    /// Whether the policy refuses an artifact no scanner could catalog (#4994).
    pub block_uncataloged: bool,
    pub is_enabled: bool,
    pub min_staging_hours: Option<i32>,
    pub max_artifact_age_days: Option<i32>,
    pub require_signature: bool,
    pub predicates: crate::models::security::PolicyPredicates,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RepoSecurityResponse {
    pub config: Option<ScanConfigResponse>,
    pub score: Option<ScoreResponse>,
    /// What an artifact no scanner could catalog does to the grade status
    /// (#4994): `fail` (default) or `warn`. Set with
    /// `PUT /api/v1/repositories/{key}/security/uncataloged-policy`.
    pub uncataloged_policy: UncatalogedPolicy,
}

/// Body of `PUT /api/v1/repositories/{key}/security/uncataloged-policy`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UncatalogedPolicyRequest {
    /// `fail`: an artifact no scanner could catalog makes the repository
    /// `incomplete` (or `unrated` when nothing else was assessed), as since
    /// #4036. `warn`: it stays in `coverage.uncataloged` and
    /// `has_uncataloged_scan` but counts as assessed, so a repository of
    /// plain archives can be `rated`. There is no `ignore`.
    pub uncataloged_policy: UncatalogedPolicy,
}

/// Response of `PUT /api/v1/repositories/{key}/security/uncataloged-policy`:
/// the policy and the score recalculated under it.
#[derive(Debug, Serialize, ToSchema)]
pub struct UncatalogedPolicyResponse {
    pub uncataloged_policy: UncatalogedPolicy,
    pub score: ScoreResponse,
}

/// Query of `GET /api/v1/repositories/{key}/security/coverage/artifacts`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CoverageArtifactsQuery {
    /// Comma-separated coverage statuses to list: `failed`, `uncataloged`,
    /// `partial`, `cataloged`, `unscanned`. Default
    /// `failed,uncataloged,partial`, the artifacts that keep the repository
    /// from `rated`.
    pub status: Option<String>,
    /// Page size, default 100, at most 1000.
    pub limit: Option<i64>,
    /// Rows to skip, default 0.
    pub offset: Option<i64>,
}

/// One artifact behind a repository's coverage counts (#4994).
#[derive(Debug, Serialize, ToSchema)]
pub struct CoverageArtifactResponse {
    pub artifact_id: Uuid,
    pub name: String,
    pub version: Option<String>,
    pub path: String,
    pub coverage_status: crate::services::scan_result_service::CoverageStatus,
    /// The latest scan of each scanner for the artifact.
    pub scans: Vec<crate::services::scan_result_service::CoverageScan>,
}

/// Live count of the repository's artifacts in each coverage status.
#[derive(Debug, Serialize, ToSchema)]
pub struct CoverageStatusCounts {
    pub failed: i64,
    pub uncataloged: i64,
    pub partial: i64,
    pub cataloged: i64,
    pub unscanned: i64,
}

/// Response of `GET /api/v1/repositories/{key}/security/coverage/artifacts`.
#[derive(Debug, Serialize, ToSchema)]
pub struct CoverageArtifactsResponse {
    pub repository_id: Uuid,
    /// Computed now, from the same latest scans as the score's `coverage`;
    /// `failed + uncataloged + partial + cataloged` is `coverage.scanned`
    /// and adding `unscanned` gives `coverage.artifacts`, as of the next
    /// recalculation.
    pub counts: CoverageStatusCounts,
    /// Artifacts matching `status` (all pages).
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    pub items: Vec<CoverageArtifactResponse>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanConfigResponse {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub scan_enabled: bool,
    pub scan_on_upload: bool,
    pub scan_on_proxy: bool,
    /// Opt-in that makes `severity_threshold` enforced on the proxy/OCI
    /// inline scan gate (#3243/#3246). `false` (the default) does NOT mean
    /// "don't block": the threshold is off and the gate blocks on ANY finding
    /// above `info`. The non-blocking mode is `proxy_scan_action =
    /// record_only`. Hosted-artifact blocking remains configured via scan
    /// policies.
    pub block_on_policy_violation: bool,
    /// Severity floor for the inline proxy scan gate; live only when
    /// `block_on_policy_violation` is set (#3243/#3246). Findings at or above
    /// it block the pull.
    pub severity_threshold: String,
    /// Inline proxy scan-on-fetch action: `fail_open` (default) /
    /// `fail_closed` (#2954) / `record_only` (#3645: findings, verdicts and
    /// SBOM data are recorded but no pull is ever blocked; overrides
    /// `block_on_policy_violation` / `severity_threshold`).
    pub proxy_scan_action: String,
    /// An instance administrator's lock holds this repository's proxy scan
    /// policy (#4363): a repository administrator may tighten it but not
    /// weaken it (turn `scan_on_proxy` off, move `proxy_scan_action` towards
    /// `record_only`, or loosen the severity threshold).
    pub instance_locked: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Body of `PUT /api/v1/repositories/{key}/security`: the scan-config fields
/// plus the instance lock (#4363).
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateRepoSecurityRequest {
    #[serde(flatten)]
    pub config: UpsertScanConfigRequest,
    /// Instance administrators only. `false` hands the proxy scan policy back
    /// to the repository's administrators; `true` or omitted locks it (an
    /// instance administrator's write is an instance decision unless it says
    /// otherwise). A repository administrator sending this field gets 403.
    #[serde(default)]
    pub instance_locked: Option<bool>,
}

impl From<UpsertScanConfigRequest> for UpdateRepoSecurityRequest {
    fn from(config: UpsertScanConfigRequest) -> Self {
        Self {
            config,
            instance_locked: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/dashboard",
    context_path = "/api/v1/security",
    tag = "security",
    responses(
        (status = 200, description = "Security dashboard summary", body = DashboardResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn get_dashboard(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<DashboardResponse>> {
    // Aggregate counts span all repos; restrict to admin. See #1034.
    auth.require_admin()?;

    let svc = ScanResultService::new(state.db.clone());
    let summary = svc.get_dashboard_summary().await?;

    Ok(Json(DashboardResponse {
        repos_with_scanning: summary.repos_with_scanning,
        total_scans: summary.total_scans,
        total_findings: summary.total_findings,
        critical_findings: summary.critical_findings,
        high_findings: summary.high_findings,
        policy_violations_blocked: summary.policy_violations_blocked,
        proxy_blocked: summary.proxy_blocked,
        proxy_would_block: summary.proxy_would_block,
        repos_grade_a: summary.repos_grade_a,
        repos_grade_f: summary.repos_grade_f,
        repos_rated: summary.repos_rated,
        repos_incomplete: summary.repos_incomplete,
        repos_unrated: summary.repos_unrated,
    }))
}

// ---------------------------------------------------------------------------
// Cross-repository proxy-blocked content (#4777)
// ---------------------------------------------------------------------------

/// Most CVE ids returned per blocked item.
const PROXY_BLOCKED_MAX_CVES: i64 = 20;

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ProxyBlockedQuery {
    /// Only this repository (key).
    pub repository: Option<String>,
    /// Only items whose highest severity is at least this
    /// (`critical`, `high`, `medium`, `low`, `info`). An item whose verdict
    /// recorded no severity is kept: the gate blocks it under every policy.
    pub min_severity: Option<String>,
    /// Preview what enforcement would refuse (#5232): apply each repository's
    /// severity gate to its recorded verdicts whatever its current
    /// `proxy_scan_action`, so a `record_only` repository lists what it would
    /// refuse. Adds `would_block_summary` to the response and
    /// `proxy_scan_action` to each item. Off by default.
    pub would_block: Option<bool>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyBlockedItem {
    pub repository_id: Uuid,
    pub repository_key: String,
    pub repository_format: String,
    /// Cached logical path; `sha256:<digest>` for an OCI image manifest.
    pub path: String,
    /// The file name the path ends in.
    pub name: String,
    pub checksum_sha256: String,
    pub max_severity: Option<String>,
    pub findings_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    /// The recorded CVE ids, most severe first, at most 20. Empty for a
    /// verdict recorded before per-CVE detail existed.
    pub cve_ids: Vec<String>,
    pub scanned_at: chrono::DateTime<chrono::Utc>,
    /// The repository's current action, so a preview tells what is refused
    /// today from what `record_only` still serves. Only with `would_block`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_scan_action: Option<String>,
}

/// What a `would_block` preview adds to the list (#5232). Distinct digests,
/// like the dashboard and the `proxy-scans` summary; `pagination.total` counts
/// paths.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ProxyWouldBlockSummary {
    /// Digests behind the listed items.
    pub would_block_digests: i64,
    /// Cached digests with no verdict recorded (a failed scan records none).
    /// Not listed and not in `would_block_digests`: there is nothing to grade.
    /// `fail_closed` would not serve them from a verdict: it scans them inline
    /// on the next pull, refuses them if the result is blocking, and answers
    /// `423` if the scan is inconclusive.
    pub no_verdict: i64,
    /// Cached digests whose verdict is older than the scan window. Handled as
    /// `no_verdict` by the gate: the next pull scans the bytes again.
    pub stale_verdict: i64,
    /// Cached digests with a `clean` verdict that graded nothing. `fail_open`
    /// and `record_only` accept it, `fail_closed` does not: it scans them
    /// inline as `no_verdict`.
    pub clean_graded_nothing: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyBlockedResponse {
    pub items: Vec<ProxyBlockedItem>,
    pub pagination: crate::api::dto::Pagination,
    /// Set only with `would_block`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_block_summary: Option<ProxyWouldBlockSummary>,
}

/// Whether an item with this stored severity passes a `min_severity` filter.
fn meets_min_severity(
    max_severity: Option<&str>,
    min: Option<crate::models::security::Severity>,
) -> bool {
    use crate::models::security::Severity;
    let known = crate::services::proxy_scan_service::unread_archive_severity(max_severity)
        .or_else(|| max_severity.and_then(Severity::from_str_loose));
    match (min, known) {
        (None, _) => true,
        // Ungraded: blocked under every gate, so never filtered away.
        (Some(_), None) => true,
        (Some(min), Some(s)) => s.meets_threshold(min),
    }
}

/// Every proxied path a repository's proxy scan gate refuses right now,
/// across repositories (#4777): the rows behind the dashboard's
/// `proxy_blocked`. Who requested them is in the audit log
/// (`PROXY_SCAN_BLOCKED`, keyed by repository and `checksum_sha256`).
#[utoipa::path(
    get,
    path = "/proxy-blocked",
    context_path = "/api/v1/security",
    tag = "security",
    params(ProxyBlockedQuery),
    responses(
        (status = 200, description = "Proxied content currently blocked by a scan gate", body = ProxyBlockedResponse),
        (status = 400, description = "Invalid min_severity", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges (unrestricted credential) required", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_proxy_blocked(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ProxyBlockedQuery>,
) -> Result<Json<ProxyBlockedResponse>> {
    // Every repository's blocked content: an instance administrator with an
    // unrestricted credential, like the admin hold queues.
    auth.require_unscoped_admin("the cross-repository proxy-blocked list")?;
    let would_block = query.would_block.unwrap_or(false);
    let min = match query.min_severity.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(
            crate::models::security::Severity::from_str_loose(raw).ok_or_else(|| {
                AppError::Validation(format!(
                    "invalid min_severity '{raw}'; allowed values are critical, high, medium, low, info"
                ))
            })?,
        ),
    };
    let (page, per_page, offset) =
        crate::api::dto::Pagination::clamp_offset(query.page, query.per_page);
    let svc = ScanResultService::new(state.db.clone());
    let entries = if would_block {
        svc.list_would_block_proxy_entries(query.repository.as_deref())
            .await?
    } else {
        svc.list_blocked_proxy_entries(query.repository.as_deref())
            .await?
    };
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|e| meets_min_severity(e.max_severity.as_deref(), min))
        .collect();
    let total = entries.len() as i64;
    let would_block_summary = if would_block {
        let counts = svc
            .count_proxy_no_verdict(query.repository.as_deref())
            .await?;
        Some(ProxyWouldBlockSummary {
            would_block_digests: entries
                .iter()
                .map(|e| e.checksum_sha256.as_str())
                .collect::<std::collections::HashSet<_>>()
                .len() as i64,
            no_verdict: counts.no_verdict,
            stale_verdict: counts.stale_verdict,
            clean_graded_nothing: counts.clean_graded_nothing,
        })
    } else {
        None
    };
    let page_entries: Vec<_> = entries
        .into_iter()
        .skip(offset.max(0) as usize)
        .take(per_page as usize)
        .collect();
    let digests: Vec<String> = page_entries
        .iter()
        .map(|e| e.checksum_sha256.clone())
        .collect();
    let cves = svc.proxy_cve_ids(&digests, PROXY_BLOCKED_MAX_CVES).await?;
    let items = page_entries
        .into_iter()
        .map(|e| ProxyBlockedItem {
            name: e
                .path
                .rsplit('/')
                .find(|s| !s.is_empty())
                .unwrap_or(&e.path)
                .to_string(),
            cve_ids: cves.get(&e.checksum_sha256).cloned().unwrap_or_default(),
            repository_id: e.repository_id,
            repository_key: e.repository_key,
            repository_format: e.repository_format,
            path: e.path,
            checksum_sha256: e.checksum_sha256,
            max_severity: crate::services::proxy_scan_service::shown_severity(e.max_severity),
            findings_count: e.findings_count,
            critical_count: e.critical_count,
            high_count: e.high_count,
            medium_count: e.medium_count,
            low_count: e.low_count,
            scanned_at: e.scanned_at,
            proxy_scan_action: would_block.then_some(e.proxy_scan_action),
        })
        .collect();
    Ok(Json(ProxyBlockedResponse {
        items,
        pagination: crate::api::dto::Pagination::for_page(page, per_page, total),
        would_block_summary,
    }))
}

// ---------------------------------------------------------------------------
// Scores
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/scores",
    context_path = "/api/v1/security",
    tag = "security",
    responses(
        (status = 200, description = "All repository security scores", body = Vec<ScoreResponse>),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn get_all_scores(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<ScoreResponse>>> {
    // Same gate as `get_dashboard` (#1034). The leaderboard returns
    // per-repo IDs + grades + per-severity counts, which is richer
    // metadata than the dashboard aggregates and an even bigger
    // multi-tenant info leak.
    auth.require_admin()?;

    let svc = ScanResultService::new(state.db.clone());
    let scores = svc.get_all_scores().await?;
    let response: Vec<ScoreResponse> = scores.into_iter().map(ScoreResponse::from).collect();
    Ok(Json(response))
}

#[utoipa::path(
    get,
    path = "/configs",
    context_path = "/api/v1/security",
    tag = "security",
    responses(
        (status = 200, description = "List of scan configurations", body = Vec<ScanConfigResponse>),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn list_scan_configs(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<ScanConfigResponse>>> {
    let svc = ScanConfigService::new(state.db.clone());
    // GHSA-gj2p-hv3v-g2cr: every repository's config used to be listed to any
    // signed-in caller. A config is listed to those who can read its
    // repository, by the set form of the `require_visible` that
    // `GET /repositories/{key}/security` applies to the same record: a token
    // needs a scope that reads artifacts, a repositories scope is not enough.
    let readable = crate::api::handlers::sbom::readable_repo_scope(&state.db, &auth).await?;
    let readable = repo_id_set(&readable);
    let mut configs = svc.list_configs().await?;
    configs.retain(|c| in_repo_set(&readable, c.repository_id));
    let locked = svc.instance_locked_repositories().await?;
    let response: Vec<ScanConfigResponse> = configs
        .into_iter()
        .map(|c| {
            let is_locked = locked.contains(&c.repository_id);
            ScanConfigResponse::from(c).with_lock(is_locked)
        })
        .collect();
    Ok(Json(response))
}

// ---------------------------------------------------------------------------
// Scan operations
// ---------------------------------------------------------------------------

/// Queue a hosted scan, so the work survives this pod. When a scan of the
/// artifact is already running, nothing is queued: the answer says so, counts 0
/// and names the running scan's rows.
async fn queue_hosted_scan(
    scanner: &crate::services::scanner_service::ScannerService,
    artifact_id: Uuid,
    bypass_dedup: bool,
) -> Result<TriggerScanResponse> {
    let (queued, rows) = scanner
        .queue_artifact_scan(artifact_id, bypass_dedup)
        .await?;
    Ok(TriggerScanResponse {
        message: if queued {
            crate::services::scanner_service::build_artifact_scan_message(artifact_id)
        } else {
            format!(
                "A scan of artifact {artifact_id} is already running; this request did not start a new one"
            )
        },
        artifacts_queued: u32::from(queued),
        scan_result_ids: crate::services::scanner_service::extract_scan_result_ids(&rows),
    })
}

#[utoipa::path(
    post,
    path = "/scan",
    context_path = "/api/v1/security",
    tag = "security",
    request_body = TriggerScanRequest,
    responses(
        (status = 200, description = "Scan triggered successfully", body = TriggerScanResponse),
        (status = 400, description = "Validation error", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "bypass_dedup requested by non-admin caller", body = crate::api::openapi::ErrorResponse),
        (status = 503, description = "Scanner service not configured", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn trigger_scan(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<TriggerScanRequest>,
) -> Result<Json<TriggerScanResponse>> {
    // #2321 G5: triggering scans fans out scanner work per artifact (and, at the
    // repo level, one worker per artifact). Previously only the `bypass_dedup`
    // shape was admin-gated, leaving the default and `bypass_dedup=false` shapes
    // open to any authenticated user as an amplification/DoS lever. Require admin
    // for ALL request shapes, up front, and record the RBAC-deny.
    //
    // Chosen default: global admin. If a future policy decides repo-write should
    // suffice for a single-artifact scan, narrow this deliberately with a test.
    crate::services::audit_service::enforce_admin_audited(
        // Unrestricted admins only: token scope binds ahead of admin (#3901).
        auth.require_unscoped_admin("this action").is_ok(),
        state.db.clone(),
        auth.user_id,
        crate::services::audit_service::ResourceType::ScanResult,
        "/api/v1/security/scan",
        "POST",
    )
    .await?;

    // 503 (not 500) because "scanner not configured" is a normal operational
    // state on minimal stacks (no Trivy / OpenSCAP service), not a server
    // bug. 500 alerts on operator dashboards; 503 does not.
    let scanner = state
        .scanner_service
        .as_ref()
        .ok_or_else(|| AppError::ServiceUnavailable("Scanner service not configured".to_string()))?
        .clone();

    // `bypass_dedup = true` skips the hash-based scan dedup short-circuit and
    // fans out a fresh scanner run per artifact (and, at the repo level, one
    // tokio::spawn worker per artifact in the repo). The whole handler is now
    // admin-only (see the gate above), so no separate non-admin check is needed
    // here; the flag still selects the dedup behavior for the admin caller.
    let bypass_dedup = body.bypass_dedup.unwrap_or(false);

    if let Some(artifact_id) = body.artifact_id {
        // Honest not-found up front (#2227): without this, an id with no
        // `artifacts` row -- e.g. the synthetic, SHA-256-derived id a Remote
        // repo lists for a proxy-cached object (#1280/#1278) -- returned a
        // fire-and-forget 200 and then failed only in the worker's logs
        // ("Scan failed for artifact ...: Artifact not found"). Resolve the
        // row first and return a clear 404 so the caller learns that scans
        // are only available for artifacts hosted in this registry.
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM artifacts WHERE id = $1 AND is_deleted = false")
                .bind(artifact_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?;
        if exists.is_none() {
            return Err(AppError::NotFound(
                crate::api::handlers::sbom::ON_DEMAND_SCAN_NOT_AVAILABLE_MSG.into(),
            ));
        }

        if state.config.scan_queue_enabled {
            return queue_hosted_scan(&scanner, artifact_id, bypass_dedup)
                .await
                .map(Json);
        }

        // Pre-allocate one scan_result row per configured scanner so the IDs
        // can be returned in this response. The actual scan work is still
        // fire-and-forget (tokio::spawn) but uses these pre-committed IDs
        // instead of inserting new rows. See artifact-keeper#906.
        //
        // `bypass_dedup` (#1469) must be passed to BOTH prepare and execute:
        // prepare needs it so the same-artifact short-circuit doesn't return
        // the stale completed row's id (which would leave the worker with
        // nothing to do); execute needs it so the cross-artifact reuse path
        // doesn't copy the same stale row into a new `is_reused = true` row
        // for the newly-allocated placeholder.
        let prepared = scanner
            .prepare_artifact_scan(artifact_id, true, bypass_dedup)
            .await?;
        let scan_result_ids = crate::services::scanner_service::extract_scan_result_ids(&prepared);
        let prepared_map = crate::services::scanner_service::prepared_pairs_to_map(prepared);

        let scanner_for_spawn = scanner.clone();
        tokio::spawn(async move {
            if let Err(e) = scanner_for_spawn
                .scan_artifact_with_prepared(artifact_id, prepared_map, true, bypass_dedup)
                .await
            {
                tracing::error!("Scan failed for artifact {}: {}", artifact_id, e);
            }
        });
        return Ok(Json(TriggerScanResponse {
            message: crate::services::scanner_service::build_artifact_scan_message(artifact_id),
            artifacts_queued: 1,
            scan_result_ids,
        }));
    }

    let repository_id = body.repository_id.ok_or_else(|| {
        AppError::Validation("Either artifact_id or repository_id is required".to_string())
    })?;

    // Use the same enumeration the scan worker uses (virtual repos resolve to
    // their member repos recursively) so the reported count always matches
    // what actually gets enqueued (#2228).
    let artifact_ids = scanner.repository_scan_artifact_ids(repository_id).await?;
    let count = artifact_ids.len() as i64;

    // A rollout reads this to tell when the rescan it asked for has finished. A
    // rescan that may reuse a scan leaves no new row to recognise, so only this form.
    // Recorded before the queue branch: a queued rescan (#5784) is asked for here too.
    // On the database clock, which stamps the scan rows it is compared with, and
    // for the repositories that exist: the one asked for and, through a virtual
    // one, the members whose artifacts are rescanned. An unknown id marks nothing
    // and answers as it always has, with nothing queued.
    if bypass_dedup {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             SELECT r.id, $2, \
                    to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
               FROM repositories r \
              WHERE r.id = $1 \
                 OR r.id IN (SELECT repository_id FROM artifacts WHERE id = ANY($3)) \
             ON CONFLICT (repository_id, key) \
             DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
        )
        .bind(repository_id)
        .bind(OS_RESCAN_REQUESTED_KEY)
        .bind(&artifact_ids)
        .execute(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    }
    if state.config.scan_queue_enabled {
        crate::services::scan_queue::ScanQueue::new(state.db.clone())
            // A bulk rescan ages in behind new uploads, which under
            // `block_on_fail` stay quarantined until scanned
            .enqueue_hosted_rescans(
                &artifact_ids,
                bypass_dedup,
                crate::services::scan_queue::PRIORITY_BACKFILL,
            )
            .await?;
        return Ok(Json(TriggerScanResponse {
            message: crate::services::scanner_service::build_repository_scan_message(
                repository_id,
                count,
            ),
            artifacts_queued: count as u32,
            scan_result_ids: Vec::new(),
        }));
    }

    tokio::spawn(async move {
        if let Err(e) = scanner
            .scan_repository_with_options(repository_id, true, bypass_dedup)
            .await
        {
            tracing::error!("Repository scan failed for {}: {}", repository_id, e);
        }
    });
    // Repository-level triggers don't pre-allocate per-artifact rows because
    // the count can be large and individual rows are still created inside the
    // worker. Clients that need scan_result_ids must trigger artifact-level
    // scans (one per artifact_id) instead.
    Ok(Json(TriggerScanResponse {
        message: crate::services::scanner_service::build_repository_scan_message(
            repository_id,
            count,
        ),
        artifacts_queued: count as u32,
        scan_result_ids: Vec::new(),
    }))
}

#[utoipa::path(
    get,
    path = "/scans",
    context_path = "/api/v1/security",
    tag = "security",
    params(ListScansQuery),
    responses(
        (status = 200, description = "Paginated list of scans. With `artifact_id`, an empty list means that there are no scans the caller may see, not that the artifact is clean", body = ScanListResponse),
        (status = 404, description = "The repository to filter by was not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn list_scans(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListScansQuery>,
) -> Result<Json<ScanListResponse>> {
    // Cross-repo authorization (#2439): this global scan list is
    // artifact/repo-scoped data. Gate on whichever filter the caller
    // supplied so a non-member cannot enumerate another repo's scans:
    //   - artifact_id → canonical artifact-visibility gate; a hidden artifact
    //     lists as empty, like an id that names none;
    //   - repository_id → canonical repo-visibility gate;
    //   - neither → an unfiltered listing would expose every repo's scans,
    //     so restrict it to admins (non-admins must scope by repo/artifact).
    // The repository branch refuses with an existence-hiding NotFound, never
    // Forbidden.
    let auth = Some(auth);
    let artifact_id = match (query.artifact_id, query.repository_id) {
        (Some(artifact_id), _) => Some(scan_listing_artifact_id(&state, &auth, artifact_id).await?),
        (None, Some(repository_id)) => {
            let repo_service = RepositoryService::new(state.db.clone());
            let repo = repo_service.get_by_id(repository_id).await?;
            require_visible(&repo, &auth, &repo_service).await?;
            None
        }
        (None, None) => {
            if !auth.as_ref().is_some_and(|a| a.is_admin) {
                return Err(AppError::Authorization(
                    "Listing all scans requires admin; scope the request with \
                     repository_id or artifact_id"
                        .to_string(),
                ));
            }
            None
        }
    };

    let filters = query.validated_filters()?;
    let (_, per_page, offset) = scan_list_paging(query.page, query.per_page);

    let (scans, total) = list_scans_served(
        &state,
        auth.as_ref(),
        query.repository_id,
        artifact_id,
        query.status.as_deref(),
        filters.scan_type,
        offset,
        per_page,
    )
    .await?;

    // #2471: fold redundant per-artifact `not_applicable` rows into a single
    // muted summary row before returning. `total` is left as the raw DB row
    // count (it drives pagination); the collapse only shrinks the rows shown on
    // this page, and the `total >= items.len()` invariant still holds.
    let items = collapse_not_applicable_rows(enrich_scans(&state.db, scans).await?);
    Ok(Json(ScanListResponse { items, total }))
}

#[utoipa::path(
    get,
    path = "/scans/{id}",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Scan result ID")
    ),
    responses(
        (status = 200, description = "Scan details", body = ScanResponse),
        (status = 404, description = "Scan not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_scan(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanResponse>> {
    let svc = ScanResultService::new(state.db.clone());
    let s = svc.get_scan(id).await?;

    // Cross-repo authorization (#2439): see `scan_visible_to`.
    let s = scan_visible_to(&state, &auth, s, None).await?;

    let mut items = enrich_scans(&state.db, vec![s]).await?;
    Ok(Json(items.remove(0)))
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

/// The row of `scan` this caller may read: the canonical visibility gate
/// (existence-hiding 404) on the scan's owning artifact, unless `artifact_id` names
/// another artifact's copy of it.
///
/// `ScanResponse.id` reports a reused row under its source's id (#1373), so a caller
/// who can see only the copy is handed an id whose owner they cannot see. That
/// caller gets their copy (#5153). The no-access 404 body is normalized to the one
/// an absent id produces, so this is not an existence oracle.
async fn scan_visible_to(
    state: &SharedState,
    auth: &AuthExtension,
    scan: ScanResult,
    artifact_id: Option<Uuid>,
) -> Result<ScanResult> {
    let caller = Some(auth.clone());
    let svc = ScanResultService::new(state.db.clone());
    if let Some(artifact_id) = artifact_id {
        let row = svc
            .scan_for_artifact(scan.id, artifact_id)
            .await?
            .ok_or_else(|| AppError::NotFound(SCAN_NOT_FOUND_MSG.to_string()))?;
        scan_artifact_readable(state, &caller, row.artifact_id)
            .await
            .map_err(unify_scan_not_found)?;
        return Ok(row);
    }
    let refusal = match scan_artifact_readable(state, &caller, scan.artifact_id).await {
        Ok(_) => return Ok(scan),
        Err(refusal) => refusal,
    };
    for copy in svc.copies_of_scan(scan.id).await? {
        if scan_artifact_readable(state, &caller, copy.artifact_id)
            .await
            .is_ok()
        {
            return Ok(copy);
        }
    }
    Err(unify_scan_not_found(refusal))
}

/// The read gate on a scan's artifact: [`check_artifact_visibility`], plus
/// the MCP serve decision (#5253), so the scan of an MCP server version
/// readers are not served is missing for a caller who does not hold the
/// registry.
async fn scan_artifact_readable(
    state: &SharedState,
    caller: &Option<AuthExtension>,
    artifact_id: Uuid,
) -> Result<()> {
    check_artifact_visibility(caller, artifact_id, &state.db, "read").await?;
    crate::api::handlers::artifacts::require_mcp_servable(state, caller, artifact_id).await
}

/// The artifact id to list the scans of, for a caller who asked for
/// `artifact_id`: the id itself, or the nil id, which names no artifact, when
/// the artifact is hidden or an MCP server version the caller is not served.
///
/// Such a listing must equal that of an id without an artifact row, which is
/// an empty `200` and not a `404`: a proxy-cached object is listed under an id
/// without a row, and clients ask for its scans. Listing the nil id runs the
/// same query, so paging values and filters are answered alike as well.
async fn scan_listing_artifact_id(
    state: &SharedState,
    caller: &Option<AuthExtension>,
    artifact_id: Uuid,
) -> Result<Uuid> {
    match scan_artifact_readable(state, caller, artifact_id).await {
        Ok(()) => Ok(artifact_id),
        Err(AppError::NotFound(_)) => Ok(Uuid::nil()),
        Err(other) => Err(other),
    }
}

/// Clamp the paging of a scan listing to `(page, per_page, offset)`. A page
/// size of 0 lists no rows, with the real total.
fn scan_list_paging(page: Option<i64>, per_page: Option<i64>) -> (i64, i64, i64) {
    ak_gates::bounds::page_offset_i64(page.unwrap_or(1), per_page.unwrap_or(20), 0, 100)
}

/// [`scan_list_paging`] with the default and cap of the findings listing.
fn finding_list_paging(page: Option<i64>, per_page: Option<i64>) -> (i64, i64, i64) {
    ak_gates::bounds::page_offset_i64(page.unwrap_or(1), per_page.unwrap_or(50), 0, 200)
}

/// One page of scan rows for a listing, and their total, as `auth` may see
/// them (#5253): the scans of an MCP server version the caller is not served
/// are left out in SQL, so `total` counts only what is listed. A listing of
/// one such version is already empty through [`scan_listing_artifact_id`]; the
/// empty page here is a second guard.
#[allow(clippy::too_many_arguments)]
async fn list_scans_served(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repository_id: Option<Uuid>,
    artifact_id: Option<Uuid>,
    status: Option<&str>,
    scan_type: Option<&str>,
    offset: i64,
    limit: i64,
) -> Result<(Vec<ScanResult>, i64)> {
    if let Some(artifact_id) = artifact_id {
        if !crate::api::handlers::artifacts::mcp_servable(state, auth, artifact_id).await? {
            return Ok((Vec::new(), 0));
        }
    }
    let svc = ScanResultService::new(state.db.clone());
    let served_only = match repository_id {
        Some(repo) => {
            crate::api::handlers::search::mcp_served_only_fresh(state, auth, Some(&[repo])).await?
        }
        None => None,
    };
    match served_only {
        Some(served_only) => {
            svc.list_scans_served_only(
                repository_id,
                artifact_id,
                status,
                scan_type,
                &served_only,
                offset,
                limit,
            )
            .await
        }
        None => {
            svc.list_scans(repository_id, artifact_id, status, scan_type, offset, limit)
                .await
        }
    }
}

#[utoipa::path(
    get,
    path = "/scans/{id}/findings",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Scan result ID"),
        ListFindingsQuery,
    ),
    responses(
        (status = 200, description = "Paginated list of findings for a scan", body = FindingListResponse),
        (status = 404, description = "Scan not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_findings(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(scan_id): Path<Uuid>,
    Query(query): Query<ListFindingsQuery>,
) -> Result<Json<FindingListResponse>> {
    let svc = ScanResultService::new(state.db.clone());

    // Verify the scan exists. Without this check, an unknown scan_id falls
    // through the `WHERE scan_result_id = $1` query and returns a 200 with
    // an empty envelope, contradicting the 404 documented in the OpenAPI
    // annotation above. Clients can't distinguish "unknown scan" from "real
    // scan with zero findings" without this pre-check.
    let scan = svc.get_scan(scan_id).await?;

    // Cross-repo authorization (#2439): see `scan_visible_to`.
    let scan = scan_visible_to(&state, &auth, scan, query.artifact_id).await?;

    let filters = query.validated_filters()?;
    let (_, per_page, offset) = finding_list_paging(query.page, query.per_page);

    let (findings, total) = svc
        .list_findings(scan.id, &filters, offset, per_page)
        .await?;

    let items: Vec<FindingResponse> = findings.into_iter().map(FindingResponse::from).collect();
    Ok(Json(FindingListResponse { items, total }))
}

// ---------------------------------------------------------------------------
// External findings ingestion (#3411)
// ---------------------------------------------------------------------------

/// The one `scan_type` every out-of-tree scanner writes under.
///
/// Generic, never per-vendor: `scan_results_scan_type_check` has been dropped
/// and fully re-stated four times already, and the vendor is carried by
/// `scan_findings.source` / `scan_results.scanner_version`, both of which are
/// already on the wire. See `220_external_scan_type.sql`.
pub(crate) const EXTERNAL_SCAN_TYPE: &str = "external";

/// Upper bound on one submission. A scanner with more than this to say should
/// paginate; the batch insert is a single statement and an unbounded body is a
/// memory and lock-duration hazard.
const MAX_EXTERNAL_FINDINGS_PER_SUBMISSION: usize = 5_000;

/// Body limit of one external-findings submission: room for
/// [`MAX_EXTERNAL_FINDINGS_PER_SUBMISSION`] findings at about 6 KiB each.
pub(crate) const EXTERNAL_FINDINGS_BODY_LIMIT_BYTES: usize = 32 * 1024 * 1024;

/// Token scope required to ingest external findings.
///
/// Dedicated rather than folded into `write:artifacts`: a caller that may
/// publish packages must not thereby be able to write security verdicts that
/// the download gate, the promotion gate and the repository score all read.
pub(crate) const INGEST_FINDINGS_SCOPE: &str = "write:findings";

/// One finding as an external scanner reports it.
///
/// Deliberately the wire shape of [`FindingResponse`] minus the fields the
/// server owns (ids, acknowledgment state, timestamps), so a scanner that can
/// read AK's findings can post findings back in the same vocabulary.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ExternalFindingInput {
    // #4667: every text field below is bound into the `scan_findings` insert,
    // and Postgres rejects a `\0` at the wire protocol, so a NUL in any of
    // them was a 500 `DATABASE_ERROR`. Refused at the field instead, as #3713
    // did for the other body carriers: 400 `VALIDATION_ERROR` before the
    // handler runs.
    /// Scanner severity token. Normalized through the shared classifier, so a
    /// vendor's own spelling (`Moderate`, `NEGLIGIBLE`, ...) is accepted.
    ///
    /// An UNRECOGNIZED token classifies as `high`, not `info` — fail-closed,
    /// per #3306. An unknown verdict from an unknown scanner is the one case
    /// where guessing low would silently disarm every gate that reads severity.
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    pub severity: String,
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    pub title: String,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub description: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub cve_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub affected_component: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub affected_version: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub fixed_version: Option<String>,
    /// Vendor identity for this finding. Defaults to the submission's
    /// `scanner` when omitted, and is what `?source=` filters on (#3410).
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub source: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub source_url: Option<String>,
}

/// One external scanner's verdict on one artifact.
#[derive(Debug, Deserialize, ToSchema)]
pub struct IngestExternalFindingsRequest {
    /// The artifact these findings are about.
    pub artifact_id: Uuid,
    /// Vendor name, recorded as each finding's `source` unless the finding
    /// overrides it. Required: an unattributed verdict cannot be filtered,
    /// audited, or withdrawn.
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    pub scanner: String,
    /// Vendor build/database version, recorded as `scan_results.scanner_version`.
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_nul_free_opt_string"
    )]
    pub scanner_version: Option<String>,
    /// The findings. May be empty — a clean verdict is a verdict, and it is
    /// what clears a previously-flagged artifact.
    pub findings: Vec<ExternalFindingInput>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IngestExternalFindingsResponse {
    /// The `scan_results` row written, already `completed`.
    pub scan_id: Uuid,
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub findings_ingested: i32,
    /// Repository security score after `recalculate_score`.
    pub score: i32,
    /// Repository grade letter after `recalculate_score`, as
    /// [`ScoreResponse::grade`]: `null` when the repository is `unrated`.
    pub grade: Option<String>,
    /// Repository grade status after `recalculate_score` (#4336).
    pub grade_status: String,
}

/// Per-severity counts for the `scan_results` projection, in the order
/// `complete_scan`-style writers bind them.
///
/// Pulled out so the fold is unit-testable without a database: the counts are
/// what every gate and the repository score read, so an off-by-one here is a
/// silent mis-grade.
pub(crate) fn tally_severities(findings: &[crate::models::security::RawFinding]) -> [i32; 5] {
    use crate::models::security::Severity;
    let mut counts = [0i32; 5];
    for f in findings {
        let slot = match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        };
        counts[slot] += 1;
    }
    counts
}

/// Convert and validate one submission's findings into the internal shape.
///
/// Severity goes through [`Severity::from_scanner_token`], the same classifier
/// the in-tree adapters use, so an external verdict grades identically to a
/// native one and an unrecognized token fails closed at `high` (#3306).
fn build_external_findings(
    scanner: &str,
    inputs: Vec<ExternalFindingInput>,
) -> Result<Vec<crate::models::security::RawFinding>> {
    use crate::models::security::{RawFinding, Severity};

    inputs
        .into_iter()
        .map(|f| {
            let title = f.title.trim().to_string();
            if title.is_empty() {
                return Err(AppError::Validation(
                    "Every finding requires a non-empty title".to_string(),
                ));
            }
            // #3013: an external `MAL-*` id is a malicious package, classed
            // (and graded) exactly as the dependency scanner classes one.
            let finding_class =
                crate::models::security::FindingClass::from_advisory_ids(f.cve_id.as_deref());
            Ok(RawFinding {
                severity: finding_class.graded_severity(Severity::from_scanner_token(&f.severity)),
                title,
                description: f.description,
                cve_id: f.cve_id,
                affected_component: f.affected_component,
                affected_version: f.affected_version,
                fixed_version: f.fixed_version,
                source: Some(f.source.unwrap_or_else(|| scanner.to_string())),
                source_url: f.source_url,
                finding_class,
                match_basis: crate::models::security::MatchBasis::Unknown,
            })
        })
        .collect()
}

/// Most `MAL-*` advisory ids one `EXTERNAL_FINDINGS_INGESTED` row lists
/// (#4677). A submission may carry up to `MAX_EXTERNAL_FINDINGS_PER_SUBMISSION`
/// findings; the row keeps the count of every class and the first ids, and
/// says when it cut the list.
const INGEST_AUDIT_MAX_MALICIOUS_IDS: usize = 50;

/// What an `EXTERNAL_FINDINGS_INGESTED` audit row records about the findings
/// of one submission (#4677), beyond the severity tally.
#[derive(Debug, PartialEq)]
struct IngestAuditSummary {
    /// Findings per class (`vulnerability`, `malicious`, `policy`).
    class_counts: std::collections::BTreeMap<&'static str, usize>,
    /// The advisory ids of the findings classed `malicious`, in submission
    /// order, at most [`INGEST_AUDIT_MAX_MALICIOUS_IDS`].
    malicious_ids: Vec<String>,
    malicious_ids_truncated: bool,
}

fn ingest_audit_summary(findings: &[crate::models::security::RawFinding]) -> IngestAuditSummary {
    use crate::models::security::FindingClass;
    let mut class_counts: std::collections::BTreeMap<&'static str, usize> =
        FindingClass::ALL.iter().map(|c| (c.as_str(), 0)).collect();
    let mut malicious_ids = Vec::new();
    let mut malicious_ids_truncated = false;
    for f in findings {
        *class_counts.entry(f.finding_class.as_str()).or_default() += 1;
        if f.finding_class == FindingClass::Malicious {
            if malicious_ids.len() < INGEST_AUDIT_MAX_MALICIOUS_IDS {
                malicious_ids.push(f.cve_id.clone().unwrap_or_default());
            } else {
                malicious_ids_truncated = true;
            }
        }
    }
    IngestAuditSummary {
        class_counts,
        malicious_ids,
        malicious_ids_truncated,
    }
}

/// Ingest findings produced by a scanner that does not live in this tree
/// (#3411).
///
/// This is a plain authenticated write, deliberately NOT a `Scanner` impl:
/// `scan_artifact_inner` runs scanners in a strictly sequential loop with no
/// per-scan timeout while holding one of only four global extraction permits,
/// so anything that blocks on a remote round trip would stall a permit for its
/// full latency and four concurrent artifacts would wedge the pipeline.
/// Ingestion sits outside the scan loop entirely.
///
/// The row is written **already `completed`**, never `pending`. `pending` is in
/// the CHECK constraint and is the column default, but nothing in production
/// writes it and it is a trap for exactly this use case: `ScanState::InProgress`
/// trips `block_unscanned`, so a parked row is a permanent false BLOCK rather
/// than a fail-open; the stuck-scan janitor reaps `status = 'running' AND
/// started_at IS NOT NULL` and so would never reap it; and `rollup_scan_status`
/// ranks `pending` above `completed`, pinning a Docker tag's status
/// indefinitely. "The external scanner has not answered yet" is deliberately
/// invisible.
///
/// **Replay**: a re-submitted verdict writes a NEW completed row rather than
/// mutating the previous one. Every windowed aggregator on this data is
/// `DISTINCT ON (scan_type) ... ORDER BY created_at DESC`, so the newest
/// submission supersedes its predecessors everywhere the verdict is read, and
/// the superseded rows stay as the audit trail of what the scanner said before.
/// A retried submission is therefore safe (idempotent in effect, not in row
/// count).
///
/// Enforcement comes free: the download gate's severity check is artifact-wide,
/// `ScanResponse.scan_type` and `FindingResponse.source` are already in the API
/// responses, and `recalculate_score` runs before this returns.
#[utoipa::path(
    post,
    path = "/findings/external",
    context_path = "/api/v1/security",
    tag = "security",
    request_body = IngestExternalFindingsRequest,
    responses(
        (status = 200, description = "Findings ingested", body = IngestExternalFindingsResponse),
        (status = 400, description = "Malformed submission", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges or the write:findings scope required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Artifact not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn ingest_external_findings(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    // #4667: the crate extractor, so a NUL refused by a field hook renders as
    // the standard 400 `VALIDATION_ERROR` envelope rather than axum's 422.
    BodyJson(body): BodyJson<IngestExternalFindingsRequest>,
) -> Result<Json<IngestExternalFindingsResponse>> {
    // Two gates, both required. `require_admin` matches the sibling
    // finding-mutation routes (acknowledge / revoke, #1032): there is no
    // per-user repo-membership model for security writes. `require_scope`
    // additionally stops a broad API token from writing verdicts just because
    // it can publish artifacts — scopes: None (interactive/UI login) is
    // action-unrestricted and passes.
    auth.require_admin()?;
    auth.require_scope(INGEST_FINDINGS_SCOPE)?;

    let scanner = body.scanner.trim().to_string();
    if scanner.is_empty() {
        return Err(AppError::Validation(
            "scanner is required: an unattributed verdict cannot be filtered or withdrawn"
                .to_string(),
        ));
    }
    if body.findings.len() > MAX_EXTERNAL_FINDINGS_PER_SUBMISSION {
        return Err(AppError::Validation(format!(
            "Too many findings in one submission: {} (max {MAX_EXTERNAL_FINDINGS_PER_SUBMISSION})",
            body.findings.len()
        )));
    }

    // Existence-hiding gate, then the repository the artifact belongs to. Both
    // reads run before anything is written.
    check_artifact_visibility(&Some(auth.clone()), body.artifact_id, &state.db, "write").await?;
    let repository_id: Uuid = sqlx::query_scalar(
        "SELECT repository_id FROM artifacts WHERE id = $1 AND is_deleted = false",
    )
    .bind(body.artifact_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;

    let findings = build_external_findings(&scanner, body.findings)?;
    let counts = tally_severities(&findings);

    // One transaction (#4667): a findings insert that fails must not leave a
    // `completed` row behind that every gate would read as a clean verdict.
    let svc = ScanResultService::new(state.db.clone());
    let scan = svc
        .create_completed_scan_with_findings(
            body.artifact_id,
            repository_id,
            EXTERNAL_SCAN_TYPE,
            counts,
            body.scanner_version.as_deref(),
            &findings,
        )
        .await?;
    let score = svc.recalculate_score(repository_id).await?;

    // #4677: a successful ingest changes what every gate reads (and a `MAL-*`
    // id plants a `malicious`/Critical verdict), so it is recorded like any
    // other admin mutation instead of being a silent 200.
    let summary = ingest_audit_summary(&findings);
    tracing::info!(
        target: "security",
        artifact_id = %body.artifact_id,
        %repository_id,
        scan_id = %scan.id,
        scanner = %scanner,
        user_id = %auth.user_id,
        username = %auth.username,
        findings = findings.len(),
        malicious = summary.malicious_ids.len(),
        score = score.score,
        "external findings ingested"
    );
    crate::services::audit_service::audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::ExternalFindingsIngested,
            ResourceType::Artifact,
            &auth,
        )
        .resource(body.artifact_id)
        .details(serde_json::json!({
            "artifact_id": body.artifact_id,
            "repository_id": repository_id,
            "scan_id": scan.id,
            "scanner": scanner,
            "scanner_version": body.scanner_version,
            "findings_ingested": findings.len(),
            "severity_counts": {
                "critical": counts[0],
                "high": counts[1],
                "medium": counts[2],
                "low": counts[3],
                "info": counts[4],
            },
            "class_counts": summary.class_counts,
            "malicious_ids": summary.malicious_ids,
            "malicious_ids_truncated": summary.malicious_ids_truncated,
            "score": score.score,
            "grade": score.display_grade(),
            "grade_status": score.status().as_str(),
        })),
    )
    .await;

    Ok(Json(IngestExternalFindingsResponse {
        scan_id: scan.id,
        artifact_id: body.artifact_id,
        repository_id,
        findings_ingested: findings.len() as i32,
        score: score.score,
        grade: score.display_grade(),
        grade_status: score.status().as_str().to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/findings/{id}/acknowledge",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Finding ID")
    ),
    request_body = AcknowledgeRequest,
    responses(
        (status = 200, description = "Finding acknowledged. The decision covers this advisory, component and version on these bytes, in every scan, until it is revoked or expires. A scan-policy hold with no other open finding is released.", body = FindingResponse),
        (status = 400, description = "expires_at is not in the future", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "The finding's scan has copies in other repositories and repository_id was not given", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Finding not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn acknowledge_finding(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(finding_id): Path<Uuid>,
    Json(body): Json<AcknowledgeRequest>,
) -> Result<Json<FindingResponse>> {
    // Admin-only: non-admins could otherwise hide findings from any
    // repo by passing its UUID, suppressing them from #962's dashboard
    // counts. No per-user repo-membership model exists; admin gate
    // matches the dashboard gate in #1034. See #1032.
    auth.require_admin()?;
    let svc = ScanResultService::new(state.db.clone());
    let actor = AckActor::new(auth.user_id, auth.access_scope());

    let f = svc
        .acknowledge_finding(finding_id, &actor, &body.reason, (&body).into())
        .await?;

    Ok(Json(FindingResponse::from(f)))
}

#[utoipa::path(
    delete,
    path = "/findings/{id}/acknowledge",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Finding ID"),
        RevokeAcknowledgementQuery,
    ),
    responses(
        (status = 200, description = "The decisions covering this finding are revoked, with the copies promotion made of them that this credential has authority over. acknowledgements_left_effective counts the rest", body = FindingResponse),
        (status = 409, description = "The finding's scan has copies in other repositories and repository_id was not given", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Finding not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn revoke_acknowledgment(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(finding_id): Path<Uuid>,
    Query(query): Query<RevokeAcknowledgementQuery>,
) -> Result<Json<FindingResponse>> {
    // Symmetric gate with acknowledge_finding (#1032): both write to the
    // same row. Allowing un-privileged un-acknowledge would let an attacker
    // un-hide a finding the admin previously acknowledged for a legitimate
    // reason, churning dashboard counts.
    auth.require_admin()?;

    let svc = ScanResultService::new(state.db.clone());
    let actor = AckActor::new(auth.user_id, auth.access_scope());
    let f = svc
        .revoke_acknowledgment(finding_id, query.repository_id, &actor)
        .await?;

    Ok(Json(FindingResponse::from(f)))
}

#[utoipa::path(
    get,
    path = "/acknowledgements",
    context_path = "/api/v1/security",
    tag = "security",
    params(ListAcknowledgementsQuery),
    responses(
        (status = 200, description = "Acknowledgement decisions, newest first", body = AcknowledgementListResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_acknowledgements(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListAcknowledgementsQuery>,
) -> Result<Json<AcknowledgementListResponse>> {
    auth.require_unscoped_admin("the acknowledgement list")?;
    // Every repository's decisions: for a caller who may act everywhere.
    FindingAcknowledgementService::new(state.db.clone())
        .authorize_every_repository(&AckActor::new(auth.user_id, auth.access_scope()))
        .await?;
    let (_, per_page, offset) =
        ak_gates::bounds::page_offset_within(query.page, query.per_page, 50, 1, 200);
    let (rows, total) = FindingAcknowledgementService::new(state.db.clone())
        .list(
            AcknowledgementFilter {
                repository_id: query.repository_id,
                checksum_sha256: query.checksum_sha256.as_deref(),
                advisory: query.advisory.as_deref(),
                include_inactive: query.include_inactive,
            },
            offset,
            i64::from(per_page),
        )
        .await?;
    Ok(Json(AcknowledgementListResponse {
        items: rows.into_iter().map(Into::into).collect(),
        total,
    }))
}

#[utoipa::path(
    delete,
    path = "/acknowledgements/{id}",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Acknowledgement ID")
    ),
    responses(
        (status = 200, description = "The decision is revoked, with the copies promotion made of it that this credential has authority over. left_effective counts the rest", body = RevokeResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Acknowledgement not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn revoke_acknowledgement_by_id(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<RevokeResponse>> {
    auth.require_admin()?;
    let outcome = FindingAcknowledgementService::new(state.db.clone())
        .revoke(id, &AckActor::new(auth.user_id, auth.access_scope()))
        .await?;
    Ok(Json(RevokeResponse {
        revoked: outcome.revoked,
        left_effective: outcome.left_effective,
    }))
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/policies",
    context_path = "/api/v1/security",
    tag = "security",
    responses(
        (status = 200, description = "List of security policies", body = Vec<PolicyResponse>),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn list_policies(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<PolicyResponse>>> {
    let svc = PolicyService::new(state.db.clone());
    // GHSA-gj2p-hv3v-g2cr: every repository's policy used to be listed to any
    // signed-in caller. As for license policies: a repository's policy follows
    // the repository, and a global one is not for a credential restricted to
    // some repositories.
    let readable = crate::api::handlers::sbom::config_readable_repo_scope(&state.db, &auth).await?;
    let global = crate::api::handlers::sbom::reads_global_policy(&auth);
    let mut policies = svc.list_policies().await?;
    let readable = repo_id_set(&readable);
    policies.retain(|p| match p.repository_id {
        Some(id) => in_repo_set(&readable, id),
        None => global,
    });
    let response: Vec<PolicyResponse> = policies.into_iter().map(PolicyResponse::from).collect();
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/policies",
    context_path = "/api/v1/security",
    tag = "security",
    request_body = CreatePolicyRequest,
    responses(
        (status = 200, description = "Policy created", body = PolicyResponse),
        (status = 400, description = "Invalid max_severity (must be one of critical, high, medium, low; case-insensitive)", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "repository_id does not reference an existing repository", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn create_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<CreatePolicyRequest>,
) -> Result<Json<PolicyResponse>> {
    auth.require_admin()?;
    let svc = PolicyService::new(state.db.clone());
    let p = svc
        .create_policy_with_uncataloged(
            &body.name,
            body.repository_id,
            &body.max_severity,
            body.block_unscanned,
            body.block_on_fail,
            body.block_uncataloged,
            body.min_staging_hours,
            body.max_artifact_age_days,
            body.require_signature,
            body.predicates,
        )
        .await?;
    // #4288: generated listings stop (or resume) advertising what it decides.
    crate::services::quarantine_service::invalidate_listing_decisions();

    Ok(Json(PolicyResponse::from(p)))
}

#[utoipa::path(
    get,
    path = "/policies/{id}",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Policy ID")
    ),
    responses(
        (status = 200, description = "Policy details", body = PolicyResponse),
        (status = 404, description = "Policy not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn get_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<PolicyResponse>> {
    let svc = PolicyService::new(state.db.clone());
    let p = svc.get_policy(id).await?;
    // GHSA-gj2p-hv3v-g2cr: as the listing decides, with the answer
    // `PolicyService::get_policy` gives for an id that does not exist.
    match p.repository_id {
        Some(repo_id) => {
            crate::api::handlers::repositories::require_repo_id_config_visible(
                &state.db,
                &auth,
                repo_id,
                POLICY_NOT_FOUND_MSG,
            )
            .await?
        }
        None if !crate::api::handlers::sbom::reads_global_policy(&auth) => {
            return Err(AppError::NotFound(POLICY_NOT_FOUND_MSG.to_string()));
        }
        None => {}
    }

    Ok(Json(PolicyResponse::from(p)))
}

#[utoipa::path(
    put,
    path = "/policies/{id}",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Policy ID")
    ),
    request_body = UpdatePolicyRequest,
    responses(
        (status = 200, description = "Policy updated", body = PolicyResponse),
        (status = 404, description = "Policy not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn update_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdatePolicyRequest>,
) -> Result<Json<PolicyResponse>> {
    auth.require_admin()?;
    let svc = PolicyService::new(state.db.clone());
    // PUT is partial-update friendly: any field client omits is left at its
    // current DB value via COALESCE in the service layer. See #1374.
    let p = svc
        .update_policy_with_uncataloged(
            id,
            body.name.as_deref(),
            body.max_severity.as_deref(),
            body.block_unscanned,
            body.block_on_fail,
            body.block_uncataloged,
            body.is_enabled,
            body.min_staging_hours,
            body.max_artifact_age_days,
            body.require_signature,
            body.predicates,
        )
        .await?;
    // #4288: generated listings stop (or resume) advertising what it decides.
    crate::services::quarantine_service::invalidate_listing_decisions();
    // #6525: a disabled, rescoped or deleted policy hands the repository
    // back to its stored conda shards, which left out the rows still waiting
    // for their first listing; rebuild those.
    tokio::spawn(crate::services::index_time::mark_pending_conda_rows_dirty(
        state.db.clone(),
    ));
    // #7682: the holds the policy placed end when no enabled policy refuses the
    // artifact any more.
    tokio::spawn(release_holds_after_policy_change(
        state.clone(),
        p.repository_id,
        auth.user_id,
    ));

    Ok(Json(PolicyResponse::from(p)))
}

#[utoipa::path(
    delete,
    path = "/policies/{id}",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("id" = Uuid, Path, description = "Policy ID")
    ),
    responses(
        (status = 200, description = "Policy deleted", body = Object),
        (status = 404, description = "Policy not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn delete_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    auth.require_admin()?;
    let svc = PolicyService::new(state.db.clone());
    let repository_id = svc.delete_policy(id).await?;
    crate::services::quarantine_service::invalidate_listing_decisions();
    // #6525: a disabled, rescoped or deleted policy hands the repository
    // back to its stored conda shards, which left out the rows still waiting
    // for their first listing; rebuild those.
    tokio::spawn(crate::services::index_time::mark_pending_conda_rows_dirty(
        state.db.clone(),
    ));
    // #7682: the holds the policy placed end when no enabled policy refuses the
    // artifact any more.
    tokio::spawn(release_holds_after_policy_change(
        state.clone(),
        repository_id,
        auth.user_id,
    ));
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// One sweep of [`release_holds_after_policy_change`] at a time in this process,
/// so a script that edits many policies does not run as many sweeps at once.
static POLICY_HOLD_SWEEP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// After a scan policy was changed, disabled or deleted (#7682): release the
/// scan-policy holds in its scope (`repository_id`, or every repository for a
/// global policy) that no enabled policy refuses any more. Runs in the
/// background, in batches and one artifact at a time, because a scope can hold
/// very many. Each artifact is evaluated against the policies as they are then,
/// so a later policy edit cannot be undone by an earlier sweep. A sweep cut
/// short (a restart, a database error) leaves the remaining holds in place;
/// saving a policy with that scope again runs a new one.
async fn release_holds_after_policy_change(
    state: SharedState,
    repository_id: Option<Uuid>,
    actor: Uuid,
) {
    use crate::services::quarantine_service;
    let _turn = POLICY_HOLD_SWEEP.lock().await;
    let mut after = None;
    loop {
        let held = match quarantine_service::scan_policy_holds_after(
            &state.db,
            repository_id,
            after,
        )
        .await
        {
            Ok(held) => held,
            Err(e) => {
                tracing::warn!(error = %e, "policy change: held artifact lookup failed; the remaining holds are kept");
                return;
            }
        };
        let Some((last, ..)) = held.last() else {
            return;
        };
        after = Some(*last);
        for (artifact_id, repository_id, checksum) in held {
            if quarantine_service::release_scan_policy_hold_if_allowed(
                &state.db,
                artifact_id,
                repository_id,
                &checksum,
                Some(actor),
                "policy_change",
            )
            .await
            {
                super::quarantine::refresh_package_indexes(&state, artifact_id).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Repo-scoped security
// ---------------------------------------------------------------------------

/// A hosted Debian, RPM or Alpine repository's distribution setting, and what
/// `block_unscanned` would refuse in it. A repository rescan runs in the
/// background: read the rest once `rescan_pending` and `scans_running` are both 0.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepoOsReleaseResponse {
    pub repository_key: String,
    /// `debian:12`, `ubuntu:24.04`, `rhel:9`, `alpine:3.22`; `null` when unset.
    pub os_release: Option<String>,
    /// Artifacts a policy with `block_unscanned` refuses:
    /// `os_release_unusable` plus `not_scanned`.
    pub would_refuse: i64,
    /// Artifacts whose latest scan could not establish a release, or named one
    /// the setting disagrees with.
    pub os_release_unusable: i64,
    /// Artifacts with no completed scan: never scanned, still running, or failed.
    pub not_scanned: i64,
    /// Artifacts with a scan queued or running now.
    pub scans_running: i64,
    /// When the last repository rescan with `bypass_dedup` was asked for.
    pub rescan_requested_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Artifacts that rescan has not finished yet. It stays above 0 if the rescan
    /// died, or a scanner it expects is gone: ask for another.
    pub rescan_pending: i64,
    /// Operating-system packages whose latest scan did not grade them and was
    /// recorded before they were graded. Not refused until rescanned.
    pub not_regraded: i64,
    /// Artifacts graded on a release other than the current setting. Rescan them.
    pub graded_on_another_release: i64,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRepoOsReleaseRequest {
    /// `debian:12`, `ubuntu:24.04`, `rhel:9`, `fedora:39`, `amzn:2023`,
    /// `alpine:3.22` or `alpine:edge`; `null` clears the setting.
    pub os_release: Option<String>,
}

/// Parse a setting and check it fits the repository: hosted, of an
/// operating-system format, naming a release the bundled engine has a feed for.
fn validate_os_release_setting(
    repo: &crate::models::repository::Repository,
    value: &str,
) -> Result<crate::services::scanner_service::OsRelease> {
    use crate::services::scanner_service::OsRelease;
    let release = value
        .split_once(':')
        .and_then(|(id, version)| OsRelease::new(id, version))
        .ok_or_else(|| {
            AppError::UnprocessableEntity(format!(
                "{value:?} is not a distribution release the bundled scanner has a feed for; \
                 expected for example debian:12, ubuntu:24.04, rhel:9 or alpine:3.22"
            ))
        })?;
    if !crate::api::handlers::proxy_scan_archive::os_release_fits_handler(
        repo.format.handler_key(),
        &release,
    ) {
        return Err(AppError::UnprocessableEntity(format!(
            "{value} is not a release of a {} repository",
            repo.format.handler_key()
        )));
    }
    Ok(release)
}

/// Only a hosted repository of an operating-system format takes the setting: a
/// Remote's suite names its release, and `generic` holds any bytes.
fn require_os_release_repository(repo: &crate::models::repository::Repository) -> Result<()> {
    use crate::models::repository::RepositoryType;
    let hosted = matches!(
        repo.repo_type,
        RepositoryType::Local | RepositoryType::Staging
    );
    let os_format = matches!(repo.format.handler_key(), "debian" | "rpm" | "alpine");
    if hosted && os_format {
        return Ok(());
    }
    Err(AppError::UnprocessableEntity(
        "a distribution setting applies only to hosted Debian, RPM and Alpine repositories"
            .to_string(),
    ))
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct OsReleaseCounts {
    os_release_unusable: i64,
    not_scanned: i64,
    scans_running: i64,
    rescan_pending: i64,
    not_regraded: i64,
    graded_on_another_release: i64,
}

/// The `repository_config` key recording when a repository rescan was asked for.
const OS_RESCAN_REQUESTED_KEY: &str = "os_release_rescan_requested_at";

/// What `block_unscanned` would refuse in `repository_id`, and what a rollout has
/// left to do, by the rows the gate reads: each scanner's last completed scan for
/// a package it could not grade, and the latest row per scanner for the rest.
async fn os_release_counts(
    db: &sqlx::PgPool,
    repository_id: Uuid,
    setting: Option<&str>,
    rescan_requested_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<OsReleaseCounts> {
    use crate::services::scan_state::{
        OS_PACKAGE_NOT_REGRADED_REASON, OS_RELEASE_DISAGREES_REASON, OS_RELEASE_UNKNOWN_REASON,
    };
    sqlx::query_as(
        "WITH arts AS ( \
             SELECT id, lower(path) ~ '\\.(deb|udeb|ddeb|rpm|apk)$' AS os_file \
               FROM artifacts WHERE repository_id = $1 AND NOT is_deleted \
         ), history AS ( \
             SELECT s.artifact_id, \
                    BOOL_OR(s.status = 'completed') AS any_completed, \
                    BOOL_OR(s.status IN ('pending', 'running')) AS any_running, \
                    BOOL_AND(s.status = 'not_applicable' \
                        OR (s.status = 'failed' AND COALESCE(s.error_message, '') LIKE '%does not apply%')) AS inapplicable, \
                    COUNT(DISTINCT s.scan_type) FILTER (WHERE s.scan_type <> 'external') AS scan_types, \
                    COUNT(DISTINCT s.scan_type) FILTER (WHERE s.scan_type <> 'external' \
                        AND s.created_at >= $5 AND s.status NOT IN ('pending', 'running')) AS rescanned_types \
               FROM scan_results s JOIN arts a ON a.id = s.artifact_id \
              GROUP BY s.artifact_id \
         ), latest AS ( \
             SELECT DISTINCT ON (s.artifact_id, s.scan_type) \
                    s.artifact_id, s.scan_type, s.status, s.scan_completeness, \
                    s.scan_completeness_reason AS reason, s.pin_identity, s.findings_count \
               FROM scan_results s JOIN arts a ON a.id = s.artifact_id \
              ORDER BY s.artifact_id, s.scan_type, s.completed_at DESC NULLS LAST, s.created_at DESC \
         ), concluded AS ( \
             SELECT DISTINCT ON (s.artifact_id, s.scan_type) \
                    s.artifact_id, s.scan_completeness_reason AS reason \
               FROM scan_results s JOIN arts a ON a.id = s.artifact_id \
              WHERE s.status = 'completed' \
              ORDER BY s.artifact_id, s.scan_type, s.completed_at DESC NULLS LAST, s.created_at DESC \
         ), ungraded AS ( \
             SELECT artifact_id, BOOL_OR(reason = ANY($2)) AS unusable \
               FROM concluded GROUP BY artifact_id \
         ), current AS ( \
             SELECT artifact_id, \
                    BOOL_OR(status = 'completed' AND scan_type <> 'external' AND (reason = $3 OR \
                        (scan_completeness = 'complete' AND pin_identity IS NULL AND findings_count = 0))) AS old_row, \
                    BOOL_OR(pin_identity IS NOT NULL AND $4::text IS NOT NULL \
                        AND split_part(pin_identity, '|', 4) NOT IN ('', $4)) AS other_release \
               FROM latest GROUP BY artifact_id \
         ), per AS ( \
             SELECT a.os_file, \
                    COALESCE(u.unusable, false) AS unusable, \
                    COALESCE(c.old_row, false) AS old_row, \
                    COALESCE(c.other_release, false) AS other_release, \
                    COALESCE(h.any_completed, false) AS completed, \
                    COALESCE(h.any_running, false) AS running, \
                    COALESCE(h.inapplicable, false) AS inapplicable, \
                    COALESCE(h.scan_types, 0) AS scan_types, \
                    COALESCE(h.rescanned_types, 0) AS rescanned_types \
               FROM arts a \
               LEFT JOIN history h ON h.artifact_id = a.id \
               LEFT JOIN current c ON c.artifact_id = a.id \
               LEFT JOIN ungraded u ON u.artifact_id = a.id \
         ) \
         SELECT COUNT(*) FILTER (WHERE unusable) AS os_release_unusable, \
                COUNT(*) FILTER (WHERE NOT unusable AND NOT completed AND NOT inapplicable) AS not_scanned, \
                COUNT(*) FILTER (WHERE running) AS scans_running, \
                COUNT(*) FILTER (WHERE $5::timestamptz IS NOT NULL AND (running \
                    OR rescanned_types < GREATEST(scan_types, 1))) AS rescan_pending, \
                COUNT(*) FILTER (WHERE os_file AND old_row AND NOT unusable) AS not_regraded, \
                COUNT(*) FILTER (WHERE other_release) AS graded_on_another_release \
           FROM per",
    )
    .bind(repository_id)
    .bind(vec![OS_RELEASE_UNKNOWN_REASON, OS_RELEASE_DISAGREES_REASON])
    .bind(OS_PACKAGE_NOT_REGRADED_REASON)
    .bind(setting)
    .bind(rescan_requested_at)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// When the last repository rescan was asked for, if one was.
async fn os_rescan_requested_at(
    db: &sqlx::PgPool,
    repository_id: Uuid,
) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
    let value: Option<String> = sqlx::query_scalar(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = $2",
    )
    .bind(repository_id)
    .bind(OS_RESCAN_REQUESTED_KEY)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(value
        .as_deref()
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|at| at.with_timezone(&chrono::Utc)))
}

async fn os_release_response(
    db: &sqlx::PgPool,
    repo: &crate::models::repository::Repository,
) -> Result<RepoOsReleaseResponse> {
    let setting = crate::services::scanner_service::load_os_release_setting(db, repo.id)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .map(|release| release.label());
    let rescan_requested_at = os_rescan_requested_at(db, repo.id).await?;
    let counts = os_release_counts(db, repo.id, setting.as_deref(), rescan_requested_at).await?;
    Ok(RepoOsReleaseResponse {
        repository_key: repo.key.clone(),
        os_release: setting,
        would_refuse: counts.os_release_unusable + counts.not_scanned,
        os_release_unusable: counts.os_release_unusable,
        not_scanned: counts.not_scanned,
        scans_running: counts.scans_running,
        rescan_requested_at,
        rescan_pending: counts.rescan_pending,
        not_regraded: counts.not_regraded,
        graded_on_another_release: counts.graded_on_another_release,
    })
}

/// What a repository administrator may not do to the setting: change it while the
/// instance has locked the repository's scan policy, or name a release past the
/// end of its advisories, whose empty result could pass an instance-wide
/// `max_severity`. An instance administrator may do both.
fn os_release_change_refused(
    is_instance_admin: bool,
    instance_locked: bool,
    next: Option<&crate::services::scanner_service::OsRelease>,
    today: chrono::NaiveDate,
) -> Option<String> {
    if is_instance_admin {
        return None;
    }
    if instance_locked {
        return Some(
            "this repository's scan policy is locked by an instance administrator".to_string(),
        );
    }
    next.filter(|release| !release.is_maintained_on(today))
        .map(|release| {
            format!(
                "{} no longer receives advisories, so only an instance administrator may set it",
                release.label()
            )
        })
}

#[utoipa::path(
    get,
    path = "/{key}/security/os-release",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(("key" = String, Path, description = "Repository key")),
    responses(
        (status = 200, description = "Distribution setting, and how many artifacts block_unscanned would refuse", body = RepoOsReleaseResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Not a hosted Debian, RPM or Alpine repository", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_repo_os_release(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
) -> Result<Json<RepoOsReleaseResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_visible(&repo, &Some(auth), &repo_service).await?;
    require_os_release_repository(&repo)?;
    Ok(Json(os_release_response(&state.db, &repo).await?))
}

#[utoipa::path(
    put,
    path = "/{key}/security/os-release",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(("key" = String, Path, description = "Repository key")),
    request_body = UpdateRepoOsReleaseRequest,
    responses(
        (status = 200, description = "Setting stored; it applies to scans from now on", body = RepoOsReleaseResponse),
        (status = 403, description = "Not a repository administrator", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Not a release the scanner has a feed for, or not one of this repository's format", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn update_repo_os_release(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Json(body): Json<UpdateRepoOsReleaseRequest>,
) -> Result<Json<RepoOsReleaseResponse>> {
    use crate::services::scanner_service::{load_os_release_setting, OS_RELEASE_CONFIG_KEY};
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_scope("write:repositories")?;
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_repo_write_access(&auth, &repo, &repo_service).await?;
    // #5645: refused to a caller who cannot read the repository, it is the
    // unknown-key 404, as for the scan configuration.
    let admin = require_repo_admin(&auth, repo.id, &state.permission_service).await;
    hide_write_denial_from_non_readers(admin, &auth, &repo, &repo_service).await?;
    require_os_release_repository(&repo)?;
    let next = body
        .os_release
        .as_deref()
        .map(|value| validate_os_release_setting(&repo, value))
        .transpose()?;
    let instance_locked = ScanConfigService::new(state.db.clone())
        .instance_locked(repo.id)
        .await?;
    // The instance tier is an unrestricted administrator only: token scope
    // binds ahead of admin (#3901, GHSA-8jr5), so an admin token confined to
    // some repositories acts here as a repository administrator.
    let instance_admin = auth.require_unscoped_admin("this action").is_ok();
    if let Some(reason) = os_release_change_refused(
        instance_admin,
        instance_locked,
        next.as_ref(),
        chrono::Utc::now().date_naive(),
    ) {
        return Err(AppError::Authorization(reason));
    }
    let db_err = |e: sqlx::Error| AppError::Database(e.to_string());
    let previous = load_os_release_setting(&state.db, repo.id)
        .await
        .map_err(db_err)?;
    match &next {
        Some(release) => {
            sqlx::query(
                "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3) \
                 ON CONFLICT (repository_id, key) DO UPDATE SET value = $3, updated_at = NOW()",
            )
            .bind(repo.id)
            .bind(OS_RELEASE_CONFIG_KEY)
            .bind(release.label())
            .execute(&state.db)
            .await
            .map_err(db_err)?;
        }
        None => {
            sqlx::query("DELETE FROM repository_config WHERE repository_id = $1 AND key = $2")
                .bind(repo.id)
                .bind(OS_RELEASE_CONFIG_KEY)
                .execute(&state.db)
                .await
                .map_err(db_err)?;
        }
    }
    if previous != next {
        let label = |r: &Option<crate::services::scanner_service::OsRelease>| {
            r.as_ref().map_or("unset".to_string(), |r| r.label())
        };
        let entry = AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
            .user(auth.user_id)
            .resource(repo.id)
            .actor_name(auth.username.clone())
            .resource_name(repo.key.clone())
            .details_typed(audit_details::RepositoryDetails {
                actor_id: auth.user_id,
                key: repo.key.clone(),
                is_public: repo.is_public,
                format: Some(crate::services::repository_service::derive_format_key(
                    &repo.format,
                )),
                visibility: Some(repo.visibility.as_str().to_owned()),
                age_gate_enabled: None,
                age_gate_min_age_days: None,
                age_gate_mode: None,
                scan_config: None,
                previous_scan_config: None,
                scan_config_changed: Some(vec![format!(
                    "os_release: {} -> {}",
                    label(&previous),
                    label(&next)
                )]),
                upstream_change: None,
                project_change: None,
                allow_public_with_upstream_credentials: None,
                upstream_auth_change: None,
                age_gate_change: None,
                upstream_mode_change: None,
                upstream_limits_change: None,
            });
        if let Err(e) = AuditService::new(state.db.clone()).log(entry).await {
            tracing::warn!(
                repo = %repo.key, error = %e,
                "failed to record the distribution-setting audit entry"
            );
        }
    }
    Ok(Json(os_release_response(&state.db, &repo).await?))
}

#[utoipa::path(
    get,
    path = "/{key}/security",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(
        ("key" = String, Path, description = "Repository key")
    ),
    responses(
        (status = 200, description = "Repository security config and score", body = RepoSecurityResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_repo_security(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
) -> Result<Json<RepoSecurityResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    // Resolve repository by key. The /repositories nest is NOT gated by
    // repo_visibility_middleware, so enforce the canonical visibility gate
    // (is_public + per-repo role-assignment membership) here to avoid leaking a
    // private repo's security config/score to a non-member.
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_visible(&repo, &Some(auth), &repo_service).await?;
    let repo = repo.id;

    let config_svc = ScanConfigService::new(state.db.clone());
    let result_svc = ScanResultService::new(state.db.clone());

    let config = config_svc.get_config(repo).await?;
    let score = result_svc.get_score(repo).await?;
    let instance_locked = match config {
        Some(_) => config_svc.instance_locked(repo).await?,
        None => false,
    };
    let uncataloged_policy = read_uncataloged_policy(&state.db, repo).await?;

    Ok(Json(RepoSecurityResponse {
        config: config.map(|c| ScanConfigResponse::from(c).with_lock(instance_locked)),
        score: score.map(ScoreResponse::from),
        uncataloged_policy,
    }))
}

/// A repository's `uncataloged_policy` (#4994).
async fn read_uncataloged_policy(db: &PgPool, repository_id: Uuid) -> Result<UncatalogedPolicy> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT uncataloged_policy FROM repositories WHERE id = $1")
            .bind(repository_id)
            .fetch_optional(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(value
        .as_deref()
        .map(UncatalogedPolicy::from_db)
        .unwrap_or_default())
}

#[utoipa::path(
    put,
    path = "/{key}/security/uncataloged-policy",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(
        ("key" = String, Path, description = "Repository key")
    ),
    request_body = UncatalogedPolicyRequest,
    responses(
        (status = 200, description = "Policy set; the score is recalculated under it", body = UncatalogedPolicyResponse),
        (status = 401, description = "Authentication required", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Instance administrator required, or the token lacks write:repositories", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "uncataloged_policy is not fail or warn", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn set_uncataloged_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Json(body): Json<UncatalogedPolicyRequest>,
) -> Result<Json<UncatalogedPolicyResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_scope("write:repositories")?;
    // `warn` relaxes every quality gate and promotion rule that fails closed
    // on the grade status (#4994), and those are instance-admin controls, so
    // this is one too.
    auth.require_admin()?;
    let repo = RepositoryService::new(state.db.clone())
        .get_by_key(&key)
        .await?;
    let previous: Option<String> = sqlx::query_scalar(
        "WITH old AS (SELECT uncataloged_policy FROM repositories WHERE id = $1) \
         UPDATE repositories SET uncataloged_policy = $2 WHERE id = $1 \
         RETURNING (SELECT uncataloged_policy FROM old)",
    )
    .bind(repo.id)
    .bind(body.uncataloged_policy.as_str())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let previous = previous
        .as_deref()
        .map(UncatalogedPolicy::from_db)
        .unwrap_or_default();

    if previous != body.uncataloged_policy {
        let entry = AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
            .user(auth.user_id)
            .resource(repo.id)
            .actor_name(auth.username.clone())
            .resource_name(repo.key.clone())
            .details(serde_json::json!({
                "key": repo.key,
                "uncataloged_policy": body.uncataloged_policy.as_str(),
                "previous_uncataloged_policy": previous.as_str(),
            }));
        if let Err(e) = AuditService::new(state.db.clone()).log(entry).await {
            tracing::warn!(
                repo = %repo.key, error = %e,
                "failed to record the uncataloged-policy change audit entry"
            );
        }
    }

    // The gates read the stored status, so recalculate it under the new
    // policy now rather than at the next scan.
    let score = ScanResultService::new(state.db.clone())
        .recalculate_score(repo.id)
        .await?;
    Ok(Json(UncatalogedPolicyResponse {
        uncataloged_policy: body.uncataloged_policy,
        score: ScoreResponse::from(score),
    }))
}

#[utoipa::path(
    get,
    path = "/{key}/security/coverage/artifacts",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(
        ("key" = String, Path, description = "Repository key"),
        CoverageArtifactsQuery,
    ),
    responses(
        (status = 200, description = "The artifacts behind the repository's coverage counts", body = CoverageArtifactsResponse),
        (status = 400, description = "Unknown status in the filter", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Authentication required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_repo_coverage_artifacts(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Query(query): Query<CoverageArtifactsQuery>,
) -> Result<Json<CoverageArtifactsResponse>> {
    use crate::services::scan_result_service::{list_coverage_artifacts, CoverageStatus};
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_visible(&repo, &Some(auth), &repo_service).await?;

    let statuses = CoverageStatus::parse_filter(query.status.as_deref())?;
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0).max(0);
    let listing = list_coverage_artifacts(&state.db, repo.id, &statuses, limit, offset).await?;
    let count = |s: CoverageStatus| listing.counts.get(s.as_str()).copied().unwrap_or(0);
    Ok(Json(CoverageArtifactsResponse {
        repository_id: repo.id,
        counts: CoverageStatusCounts {
            failed: count(CoverageStatus::Failed),
            uncataloged: count(CoverageStatus::Uncataloged),
            partial: count(CoverageStatus::Partial),
            cataloged: count(CoverageStatus::Cataloged),
            unscanned: count(CoverageStatus::Unscanned),
        },
        total: listing.total,
        limit,
        offset,
        items: listing
            .items
            .into_iter()
            .map(|a| CoverageArtifactResponse {
                artifact_id: a.artifact_id,
                name: a.name,
                version: a.version,
                path: a.path,
                coverage_status: a.coverage_status,
                scans: a.scans,
            })
            .collect(),
    }))
}

#[utoipa::path(
    put,
    path = "/{key}/security",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(
        ("key" = String, Path, description = "Repository key")
    ),
    request_body = UpdateRepoSecurityRequest,
    responses(
        (status = 200, description = "Repository security config updated", body = ScanConfigResponse),
        (status = 403, description = "Not a repository administrator, a repository administrator weakening an instance-locked proxy scan policy, or a repository administrator sending instance_locked", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn update_repo_security(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Json(body): Json<UpdateRepoSecurityRequest>,
) -> Result<Json<ScanConfigResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    // Token action scope first, as on the sibling repository-configuration
    // handlers (`set_cache_ttl`, `set_npm_scope_policy`, `invalidate_cache`,
    // `set_egress_proxy`): a token minted read-only must not reconfigure
    // scanning even when its owner is a repository admin
    // (GHSA-gvhj-8vg9-358g). A session (`scopes: None`) passes.
    auth.require_scope("write:repositories")?;
    // Tenant write gate: the /repositories nest bypasses repo_visibility_middleware,
    // so enforce is_public + per-repo role-assignment membership here.
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_repo_write_access(&auth, &repo, &repo_service).await?;
    // Scan configuration is a repository supply-chain control (scan_enabled /
    // block_on_policy_violation / severity_threshold): disabling it must be
    // repository administration, not artifact publishing. Same admin tier and
    // fail-closed gate as the configuration subresources fixed in #2745
    // (#2603 sibling, #2750).
    // #5645: refused to a caller who cannot read the repository (a
    // publish-only or delete-only grantee), it is the unknown-key 404.
    let admin = require_repo_admin(&auth, repo.id, &state.permission_service).await;
    hide_write_denial_from_non_readers(admin, &auth, &repo, &repo_service).await?;
    let svc = ScanConfigService::new(state.db.clone());
    // #3645: the previous row is read in the same transaction as the write,
    // so the audited "before" is exactly what this write replaced. #4363: the
    // instance lock is checked under the same lock; a repository
    // administrator cannot weaken an instance-locked proxy scan policy.
    let tier = crate::services::age_gate_service::ActorTier::of(auth.is_admin);
    let write = svc
        .upsert_config_as(repo.id, &body.config, tier, body.instance_locked)
        .await?;

    // Every change to the scan configuration is an enforcement change
    // (scanning on/off, threshold, block_on_policy_violation, or the proxy
    // scan action, where `record_only` turns proxy-scan blocking off), so each
    // one is audited with both states. A no-op write is not.
    if let Some(entry) = scan_config_change_audit(&auth, &repo, &write) {
        if let Err(e) = AuditService::new(state.db.clone()).log(entry).await {
            tracing::warn!(
                repo = %repo.key, error = %e,
                "failed to record the scan-config change audit entry"
            );
        }
    }

    let now_locked = write.now_locked;
    Ok(Json(
        ScanConfigResponse::from(write.current).with_lock(now_locked),
    ))
}

/// The audit view of one scan configuration.
fn scan_config_audit_state(
    c: &crate::services::scan_config_service::MergedScanConfig,
) -> audit_details::ScanConfigAuditState {
    audit_details::ScanConfigAuditState {
        scan_enabled: c.scan_enabled,
        scan_on_upload: c.scan_on_upload,
        scan_on_proxy: c.scan_on_proxy,
        block_on_policy_violation: c.block_on_policy_violation,
        severity_threshold: c.severity_threshold.clone(),
        proxy_scan_action: c.proxy_scan_action.clone(),
    }
}

/// Names of the scan-config fields that differ between two states.
fn scan_config_changed_fields(
    a: &crate::services::scan_config_service::MergedScanConfig,
    b: &crate::services::scan_config_service::MergedScanConfig,
) -> Vec<String> {
    [
        ("scan_enabled", a.scan_enabled != b.scan_enabled),
        ("scan_on_upload", a.scan_on_upload != b.scan_on_upload),
        ("scan_on_proxy", a.scan_on_proxy != b.scan_on_proxy),
        (
            "block_on_policy_violation",
            a.block_on_policy_violation != b.block_on_policy_violation,
        ),
        (
            "severity_threshold",
            a.severity_threshold != b.severity_threshold,
        ),
        (
            "proxy_scan_action",
            a.proxy_scan_action != b.proxy_scan_action,
        ),
    ]
    .into_iter()
    .filter(|(_, changed)| *changed)
    .map(|(name, _)| name.to_string())
    .collect()
}

/// The `REPOSITORY_UPDATED` audit entry for a scan-config write that changed
/// anything (#3645), or `None` for a no-op write. A repository with no prior
/// row is compared against the effective defaults it ran on.
fn scan_config_change_audit(
    auth: &AuthExtension,
    repo: &crate::models::repository::Repository,
    write: &crate::services::scan_config_service::ScanConfigWrite,
) -> Option<AuditEntry> {
    use crate::services::scan_config_service::MergedScanConfig;
    let before = write
        .previous
        .as_ref()
        .map(MergedScanConfig::of)
        .unwrap_or_else(MergedScanConfig::defaults);
    let after = MergedScanConfig::of(&write.current);
    let mut changed = scan_config_changed_fields(&before, &after);
    if write.was_locked != write.now_locked {
        changed.push("instance_locked".to_string());
    }
    if changed.is_empty() {
        return None;
    }
    Some(
        AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
            .user(auth.user_id)
            .resource(repo.id)
            .actor_name(auth.username.clone())
            .resource_name(repo.key.clone())
            .details_typed(audit_details::RepositoryDetails {
                actor_id: auth.user_id,
                key: repo.key.clone(),
                is_public: repo.is_public,
                format: Some(crate::services::repository_service::derive_format_key(
                    &repo.format,
                )),
                visibility: Some(repo.visibility.as_str().to_owned()),
                age_gate_enabled: None,
                age_gate_min_age_days: None,
                age_gate_mode: None,
                scan_config: Some(scan_config_audit_state(&after)),
                previous_scan_config: Some(scan_config_audit_state(&before)),
                scan_config_changed: Some(changed),
                upstream_change: None,
                project_change: None,
                allow_public_with_upstream_credentials: None,
                upstream_auth_change: None,
                age_gate_change: None,
                upstream_mode_change: None,
                upstream_limits_change: None,
            }),
    )
}

#[utoipa::path(
    get,
    path = "/artifacts/{artifact_id}/scans",
    context_path = "/api/v1/security",
    tag = "security",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID"),
        ("status" = Option<String>, Query, description = "Filter by scan status"),
        ("page" = Option<i64>, Query, description = "Page number (default: 1)"),
        ("per_page" = Option<i64>, Query, description = "Items per page (default: 20, max: 100)"),
    ),
    responses(
        (status = 200, description = "Paginated list of scans for an artifact. An empty list means that there are no scans the caller may see, not that the artifact is clean", body = ScanListResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_artifact_scans(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(artifact_id): Path<Uuid>,
    Query(query): Query<ListScansQuery>,
) -> Result<Json<ScanListResponse>> {
    // Cross-repo authorization (#2439): apply the canonical artifact-visibility
    // gate before listing any scan for this artifact. A hidden artifact lists
    // as empty, like an id that names none.
    let auth = Some(auth);
    let artifact_id = scan_listing_artifact_id(&state, &auth, artifact_id).await?;

    let filters = query.validated_filters()?;
    let (_, per_page, offset) = scan_list_paging(query.page, query.per_page);

    let (scans, total) = list_scans_served(
        &state,
        auth.as_ref(),
        None,
        Some(artifact_id),
        query.status.as_deref(),
        filters.scan_type,
        offset,
        per_page,
    )
    .await?;

    // #2471: fold redundant per-artifact `not_applicable` rows into a single
    // muted summary row before returning. `total` is left as the raw DB row
    // count (it drives pagination); the collapse only shrinks the rows shown on
    // this page, and the `total >= items.len()` invariant still holds.
    let items = collapse_not_applicable_rows(enrich_scans(&state.db, scans).await?);
    Ok(Json(ScanListResponse { items, total }))
}

#[utoipa::path(
    get,
    path = "/{key}/security/scans",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(
        ("key" = String, Path, description = "Repository key"),
        ListScansQuery,
    ),
    responses(
        (status = 200, description = "Paginated list of scans for a repository", body = ScanListResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_repo_scans(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Query(query): Query<ListScansQuery>,
) -> Result<Json<ScanListResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    // Resolve repository by key. The /repositories nest bypasses
    // repo_visibility_middleware, so enforce the canonical visibility gate here
    // to avoid leaking a private repo's scan list to a non-member.
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    let auth = Some(auth);
    require_visible(&repo, &auth, &repo_service).await?;
    let repo = repo.id;

    let filters = query.validated_filters()?;
    let (_, per_page, offset) = scan_list_paging(query.page, query.per_page);

    let (scans, total) = list_scans_served(
        &state,
        auth.as_ref(),
        Some(repo),
        None,
        query.status.as_deref(),
        filters.scan_type,
        offset,
        per_page,
    )
    .await?;

    // #2471: fold redundant per-artifact `not_applicable` rows into a single
    // muted summary row before returning. `total` is left as the raw DB row
    // count (it drives pagination); the collapse only shrinks the rows shown on
    // this page, and the `total >= items.len()` invariant still holds.
    let items = collapse_not_applicable_rows(enrich_scans(&state.db, scans).await?);
    Ok(Json(ScanListResponse { items, total }))
}

// ---------------------------------------------------------------------------
// Proxy scan visibility (#3344 follow-up)
//
// Proxy-cached bytes deliberately have no `artifacts` row, so their scan
// verdicts live in the digest-keyed `proxy_scan_results` table and are invisible
// to every artifact-keyed security read. This endpoint is the only surface that
// reports them, joined back to the calling repository's own cache catalog.
//
// Three properties are load-bearing and must not be relaxed:
//   1. Lookup is by cache PATH, never by digest. A digest parameter would make
//      this a cross-tenant lookup oracle (verdicts are shared by content hash
//      across every repository in the deployment); a path is inherently scoped
//      to the calling repository.
//   2. Authentication is required unconditionally, including on public
//      repositories -- `require_visible` returns early for `is_public`, so the
//      auth check MUST come first.
//   3. `repository_id` (the provenance column on `proxy_scan_results`) is never
//      returned, and `scanned_at` is floored at the caller's own `cached_at`:
//      a raw `scanned_at` predating the caller's first pull proves another
//      tenant fetched byte-identical content earlier, and when.
// ---------------------------------------------------------------------------

/// Verdict state for a proxy-cached path: a scan verdict of `clean`.
const PROXY_STATE_CLEAN: &str = "clean";
/// Verdict state for a proxy-cached path: a scan verdict of `vulnerable`.
const PROXY_STATE_VULNERABLE: &str = "vulnerable";
/// Verdict state for a proxy-cached path with no usable verdict row.
const PROXY_STATE_NOT_SCANNED: &str = "not_scanned";
/// Verdict state for a catalog row whose `checksum_sha256` is still NULL.
///
/// `record_proxy_download` upserts a placeholder before the content commits and
/// only backfills the checksum on a successful cache commit, so an aborted tee,
/// a client disconnect, or an over-cap fail-open stream leaves the row NULL
/// permanently (there is no cleanup job). Such a row joins to nothing and must
/// never be reported as `not_scanned` -- it is reported under its own state and
/// its own `pending_ingest` count so the totals reconcile with the listing.
const PROXY_STATE_PENDING_INGEST: &str = "pending_ingest";

/// `not_scanned` reason: `scan_configs.scan_on_proxy` is false **or absent**.
///
/// No `scan_configs` row is created at repository creation -- the only
/// production insert is the settings upsert -- so "never configured" is the
/// default state and must resolve here, matching `is_proxy_scan_enabled`'s
/// `unwrap_or(false)` and therefore matching what the gate actually does.
const PROXY_REASON_SCANNING_DISABLED: &str = "scanning_disabled";
/// `not_scanned` reason: everything else. Must never be worded as safe.
const PROXY_REASON_UNKNOWN: &str = "unknown";

/// `proxy_scan_action` reported when the repository has no `scan_configs` row,
/// matching the column default in migration 181.
const DEFAULT_PROXY_SCAN_ACTION: &str = "fail_open";

/// Canonical 404 body for a path that does not resolve in this repository's
/// proxy cache catalog. Identical for "no such path" and "that path belongs to
/// another repository" so the endpoint is not a cross-tenant existence oracle.
const PROXY_PATH_NOT_FOUND_MSG: &str = "No proxy-cached artifact at that path";

/// Upper bound on the per-CVE detail returned for one path (#3395). A base
/// image can carry thousands of findings; the endpoint reports counts for the
/// true total and this list for the actionable head of it.
const MAX_PROXY_FINDINGS: i64 = 200;

/// Projection shared by the single-path and paged reads.
///
/// `$1` is the repository id and `$2` the scan type. The scan-type filter is
/// mandatory: `uq_proxy_scan` is `(checksum_sha256, scan_type)`, so an
/// unfiltered join fans a path out into one row per scan type the day a second
/// scanner writes verdicts.
///
/// Cached upstream index responses are excluded through the shared
/// [`proxy_catalog::not_cached_metadata_sql`] predicate -- the same one the
/// artifact listing uses, so the two views cannot disagree. An HTML index page
/// (or an npm packument, #4305) has no package inventory, so counting it as
/// `not_scanned` is a permanent false positive with no available remedy.
fn proxy_scan_select(format: &crate::models::repository::RepositoryFormat) -> String {
    format!(
        r#"
    SELECT pca.path, pca.checksum_sha256, pca.size_bytes, pca.cached_at,
           psr.verdict, psr.findings_count, psr.critical_count, psr.high_count,
           psr.medium_count, psr.low_count, psr.max_severity, psr.scanned_at,
           psr.components_cataloged
      FROM proxy_cache_artifacts pca
      LEFT JOIN proxy_scan_results psr
             ON psr.checksum_sha256 = pca.checksum_sha256
            AND psr.scan_type = $2
     WHERE pca.repository_id = $1
       AND {not_index}
"#,
        not_index = proxy_catalog::not_cached_metadata_sql(format, "pca.path"),
    )
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct ProxyScanRow {
    path: String,
    checksum_sha256: Option<String>,
    size_bytes: i64,
    cached_at: chrono::DateTime<chrono::Utc>,
    verdict: Option<String>,
    findings_count: Option<i32>,
    critical_count: Option<i32>,
    high_count: Option<i32>,
    medium_count: Option<i32>,
    low_count: Option<i32>,
    max_severity: Option<String>,
    scanned_at: Option<chrono::DateTime<chrono::Utc>>,
    components_cataloged: Option<i32>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ProxyScansQuery {
    /// Cache path of a single entry, e.g.
    /// `simple/click/click-8.0.0-py3-none-any.whl`. When set, the response
    /// carries just that entry and omits the repository summary.
    pub path: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

/// Per-state counts over **distinct digests**, not paths: one repository can
/// cache the same digest at many paths, and the UI label must say so.
#[derive(Debug, Default, PartialEq, Eq, Serialize, ToSchema, sqlx::FromRow)]
pub struct ProxyScanSummary {
    pub clean: i64,
    pub vulnerable: i64,
    pub not_scanned: i64,
    /// Catalog rows whose `checksum_sha256` is still NULL. Counted as PATHS
    /// (they have no digest to dedupe on) and excluded from every other count.
    pub pending_ingest: i64,
    /// Distinct digests cached by this repository. Equals
    /// `clean + vulnerable + not_scanned`.
    pub total_digests: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ProxyScanEntry {
    pub path: String,
    /// SHA-256 of the cached bytes; NULL while the row is `pending_ingest`.
    pub digest: Option<String>,
    /// `clean` | `vulnerable` | `not_scanned` | `pending_ingest`.
    pub state: String,
    /// Set only when `state` is `not_scanned`.
    pub not_scanned_reason: Option<String>,
    pub findings_count: Option<i32>,
    pub critical_count: Option<i32>,
    pub high_count: Option<i32>,
    pub medium_count: Option<i32>,
    pub low_count: Option<i32>,
    pub max_severity: Option<String>,
    /// Floored at this repository's own `cached_at` -- see the module note.
    pub scanned_at: Option<chrono::DateTime<chrono::Utc>>,
    pub cached_at: chrono::DateTime<chrono::Utc>,
    pub size_bytes: i64,
    /// How many distinct components the CVE engine cataloged when it graded
    /// this digest (#4594). Set only on a `clean` or `vulnerable` entry, and
    /// `null` for a verdict whose engine reported no catalog (or one recorded
    /// before 1.11.0). `0` means the verdict was graded on the file contents
    /// only: the scan unpacked and read the package, recognised no component
    /// (a conda compiled library or data package such as `tzdata`), and
    /// matched no advisory.
    pub components_cataloged: Option<i32>,
    /// The CVEs behind the counts (#3395), most severe first and bounded to
    /// [`MAX_PROXY_FINDINGS`].
    ///
    /// Populated ONLY for a single-path (`?path=`) read, and only for a
    /// `vulnerable` entry. Two reasons it is absent from the paged listing:
    /// one query per row would make the list an N+1, and the listing is a
    /// per-repository overview whose job is to point at the entry to open.
    ///
    /// `None` (omitted) means "not requested at this granularity"; an empty
    /// vector means "requested, and this digest has no recorded detail" --
    /// which is the real state for anything cached before #3395 shipped. The
    /// two must stay distinguishable or a pre-#3395 artifact renders as having
    /// no CVEs, which reads as clean.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<crate::models::security::ProxyFinding>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyScansResponse {
    pub repository_key: String,
    /// Enforcement context. Without it `vulnerable` is ambiguous: with
    /// scanning on it means pulls are blocked; with scanning off it means the
    /// artifact is served anyway and the verdict was recorded elsewhere.
    pub scan_on_proxy: bool,
    /// `fail_open` | `fail_closed` | `record_only`. Lets `not_scanned` be
    /// read as "may have been served unscanned" versus "was withheld"; under
    /// `record_only` (#3645) a `vulnerable` item was recorded and still
    /// served.
    pub proxy_scan_action: String,
    /// Omitted for a single-path (`?path=`) read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<ProxyScanSummary>,
    pub items: Vec<ProxyScanEntry>,
    /// Catalog paths matching the query (paths, not digests).
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

/// Derive the reported state from the joined row.
///
/// A NULL checksum wins over any verdict (there cannot be one). `verdict`
/// values other than `clean`/`vulnerable` -- i.e. the unreachable `error`
/// verdict -- fall to `not_scanned` so the summary's per-state counts still sum
/// to `total_digests`.
fn proxy_scan_state(checksum: Option<&str>, verdict: Option<&str>) -> &'static str {
    if checksum.is_none() {
        return PROXY_STATE_PENDING_INGEST;
    }
    match verdict {
        Some(PROXY_STATE_CLEAN) => PROXY_STATE_CLEAN,
        Some(PROXY_STATE_VULNERABLE) => PROXY_STATE_VULNERABLE,
        _ => PROXY_STATE_NOT_SCANNED,
    }
}

/// Reason accompanying `not_scanned`, and only `not_scanned`.
fn proxy_not_scanned_reason(state: &str, scan_on_proxy: bool) -> Option<&'static str> {
    if state != PROXY_STATE_NOT_SCANNED {
        return None;
    }
    Some(if scan_on_proxy {
        PROXY_REASON_UNKNOWN
    } else {
        PROXY_REASON_SCANNING_DISABLED
    })
}

/// Floor a globally-shared `scanned_at` at the calling repository's own
/// `cached_at`, so the response cannot date another tenant's earlier pull of
/// byte-identical content.
fn floor_scanned_at(
    scanned_at: Option<chrono::DateTime<chrono::Utc>>,
    cached_at: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    scanned_at.map(|s| s.max(cached_at))
}

/// Clamp paging input to `(page, per_page, offset)`.
fn proxy_scan_paging(page: Option<i64>, per_page: Option<i64>) -> (i64, i64, i64) {
    ak_gates::bounds::page_offset_i64(page.unwrap_or(1), per_page.unwrap_or(50), 1, 200)
}

impl ProxyScanEntry {
    /// Project one joined row into the wire shape. Pure: every security-
    /// relevant transform (state derivation, `scanned_at` flooring, dropping
    /// `repository_id`) happens here and is unit-tested without a database.
    fn from_row(row: ProxyScanRow, scan_on_proxy: bool) -> Self {
        let state = proxy_scan_state(row.checksum_sha256.as_deref(), row.verdict.as_deref());
        let scored = state == PROXY_STATE_CLEAN || state == PROXY_STATE_VULNERABLE;
        Self {
            path: row.path,
            digest: row.checksum_sha256,
            state: state.to_string(),
            not_scanned_reason: proxy_not_scanned_reason(state, scan_on_proxy).map(str::to_string),
            // Counts belong to the verdict row; suppress them wholesale when
            // there is no verdict so a `not_scanned` entry can never render as
            // "0 findings", which reads as clean.
            findings_count: scored.then_some(row.findings_count).flatten(),
            critical_count: scored.then_some(row.critical_count).flatten(),
            high_count: scored.then_some(row.high_count).flatten(),
            medium_count: scored.then_some(row.medium_count).flatten(),
            low_count: scored.then_some(row.low_count).flatten(),
            max_severity: crate::services::proxy_scan_service::shown_severity(
                scored.then_some(row.max_severity).flatten(),
            ),
            scanned_at: if scored {
                floor_scanned_at(row.scanned_at, row.cached_at)
            } else {
                None
            },
            cached_at: row.cached_at,
            size_bytes: row.size_bytes,
            components_cataloged: scored.then_some(row.components_cataloged).flatten(),
            findings: None,
        }
    }

    /// Attach per-CVE detail to a single-path entry (#3395).
    ///
    /// Suppressed unless the entry is `vulnerable`, mirroring the count
    /// suppression above and for the same reason: attaching an empty CVE list
    /// to a `not_scanned` or `pending_ingest` entry renders as "we looked and
    /// found nothing", which is exactly the false all-clear this whole surface
    /// exists to remove. A `clean` entry is also left alone -- its detail is
    /// the absence of findings, already carried by `findings_count: 0`.
    fn with_findings(mut self, findings: Vec<crate::models::security::ProxyFinding>) -> Self {
        if self.state == PROXY_STATE_VULNERABLE {
            self.findings = Some(findings);
        }
        self
    }
}

/// Per-state counts over distinct digests for one repository.
async fn fetch_proxy_scan_summary(
    db: &PgPool,
    repo_id: Uuid,
    format: &crate::models::repository::RepositoryFormat,
) -> Result<ProxyScanSummary> {
    sqlx::query_as::<_, ProxyScanSummary>(sqlx::AssertSqlSafe(&*format!(
        r#"
        SELECT
            COUNT(DISTINCT pca.checksum_sha256)
                FILTER (WHERE psr.verdict = 'clean') AS clean,
            COUNT(DISTINCT pca.checksum_sha256)
                FILTER (WHERE psr.verdict = 'vulnerable') AS vulnerable,
            COUNT(DISTINCT pca.checksum_sha256) FILTER (
                WHERE psr.verdict IS NULL
                   OR psr.verdict NOT IN ('clean', 'vulnerable')
            ) AS not_scanned,
            COUNT(*) FILTER (WHERE pca.checksum_sha256 IS NULL) AS pending_ingest,
            COUNT(DISTINCT pca.checksum_sha256) AS total_digests
          FROM proxy_cache_artifacts pca
          LEFT JOIN proxy_scan_results psr
                 ON psr.checksum_sha256 = pca.checksum_sha256
                AND psr.scan_type = $2
         WHERE pca.repository_id = $1
           AND {not_index}
        "#,
        not_index = proxy_catalog::not_cached_metadata_sql(format, "pca.path"),
    )))
    .bind(repo_id)
    .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// One catalog path, scoped to `repo_id`. `None` is a 404 for both "no such
/// path" and "that path is another repository's".
async fn fetch_proxy_scan_path(
    db: &PgPool,
    repo_id: Uuid,
    format: &crate::models::repository::RepositoryFormat,
    path: &str,
) -> Result<Option<ProxyScanRow>> {
    sqlx::query_as::<_, ProxyScanRow>(sqlx::AssertSqlSafe(&*format!(
        "{} AND pca.path = $3",
        proxy_scan_select(format)
    )))
    .bind(repo_id)
    .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
    .bind(path)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// One page of catalog paths, newest cache entry first.
async fn fetch_proxy_scan_page(
    db: &PgPool,
    repo_id: Uuid,
    format: &crate::models::repository::RepositoryFormat,
    limit: i64,
    offset: i64,
) -> Result<Vec<ProxyScanRow>> {
    sqlx::query_as::<_, ProxyScanRow>(sqlx::AssertSqlSafe(&*format!(
        "{} AND pca.checksum_sha256 IS NOT NULL \
         ORDER BY pca.cached_at DESC, pca.path ASC LIMIT $3 OFFSET $4",
        proxy_scan_select(format)
    )))
    .bind(repo_id)
    .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Paths eligible for the paged list (NULL-checksum placeholders excluded, to
/// match the rows the page actually returns).
async fn count_proxy_scan_paths(
    db: &PgPool,
    repo_id: Uuid,
    format: &crate::models::repository::RepositoryFormat,
) -> Result<i64> {
    sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*format!(
        "SELECT COUNT(*) FROM proxy_cache_artifacts \
         WHERE repository_id = $1 AND checksum_sha256 IS NOT NULL AND {not_index}",
        not_index = proxy_catalog::not_cached_metadata_sql(format, "path"),
    )))
    .bind(repo_id)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

#[utoipa::path(
    get,
    path = "/{key}/security/proxy-scans",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(
        ("key" = String, Path, description = "Repository key"),
        ProxyScansQuery,
    ),
    responses(
        (status = 200, description = "Proxy scan verdicts for a repository", body = ProxyScansResponse),
        (status = 401, description = "Authentication required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository or path not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_repo_proxy_scans(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Query(query): Query<ProxyScansQuery>,
) -> Result<Json<ProxyScansResponse>> {
    // Authentication FIRST, unconditionally. `require_visible` returns Ok early
    // for a public repository, so checking it first would make this endpoint
    // anonymously readable on exactly the repositories with the widest
    // audience -- the bug this feature exists to remove.
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    // The /repositories nest is NOT gated by repo_visibility_middleware, so
    // enforce the canonical visibility gate here.
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_visible(&repo, &Some(auth), &repo_service).await?;
    let repo_id = repo.id;

    // Enforcement context. An absent config row is the default state, not an
    // error: it means scanning has never been enabled here.
    let config = ScanConfigService::new(state.db.clone())
        .get_config(repo_id)
        .await?;
    let scan_on_proxy = config.as_ref().is_some_and(|c| c.scan_on_proxy);
    let proxy_scan_action = config
        .as_ref()
        .map(|c| c.proxy_scan_action.clone())
        .unwrap_or_else(|| DEFAULT_PROXY_SCAN_ACTION.to_string());

    let (summary, items, total, page, per_page) = match query.path.as_deref() {
        Some(path) => {
            let row = fetch_proxy_scan_path(&state.db, repo_id, &repo.format, path)
                .await?
                .ok_or_else(|| AppError::NotFound(PROXY_PATH_NOT_FOUND_MSG.to_string()))?;
            let digest = row.checksum_sha256.clone();
            let entry = ProxyScanEntry::from_row(row, scan_on_proxy);
            // Per-CVE detail (#3395). Read by DIGEST, but only a digest this
            // repository's own catalog row already resolved to -- the caller
            // never supplies one, preserving the path-keyed property above.
            let entry = match digest {
                Some(d) if entry.state == PROXY_STATE_VULNERABLE => {
                    let findings = ProxyScanService::new(state.db.clone())
                        .fetch_findings(
                            &d,
                            crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                            MAX_PROXY_FINDINGS,
                        )
                        .await?;
                    entry.with_findings(findings)
                }
                _ => entry,
            };
            (None, vec![entry], 1, 1, 1)
        }
        None => {
            let (page, per_page, offset) = proxy_scan_paging(query.page, query.per_page);
            let summary = fetch_proxy_scan_summary(&state.db, repo_id, &repo.format).await?;
            let total = count_proxy_scan_paths(&state.db, repo_id, &repo.format).await?;
            let items = fetch_proxy_scan_page(&state.db, repo_id, &repo.format, per_page, offset)
                .await?
                .into_iter()
                .map(|r| ProxyScanEntry::from_row(r, scan_on_proxy))
                .collect();
            (Some(summary), items, total, page, per_page)
        }
    };

    Ok(Json(ProxyScansResponse {
        repository_key: key,
        scan_on_proxy,
        proxy_scan_action,
        summary,
        items,
        total,
        page,
        per_page,
    }))
}

// ---------------------------------------------------------------------------
// On-demand rescan of an already-cached path (#3396)
//
// An artifact cached before inventory/CVE recording shipped has no SBOM and no
// per-CVE detail, and before this the only remedy was for someone to pull it
// again through a repository with scan-on-proxy enabled -- which the operator
// cannot force. `proxy_cache_artifacts.storage_key` is NOT NULL, so the bytes
// are already in object storage and a rescan reads them directly: no upstream
// fetch, no dependency on the artifact being requested again.
//
// The write path is `proxy_helpers::proxy_scan_and_record` -- the SAME function
// the inline gate calls. There is deliberately no second recording path, so a
// rescanned verdict and a pulled verdict cannot disagree.
// ---------------------------------------------------------------------------

/// Minimum interval between rescans **per repository**.
///
/// This endpoint converts one authenticated request into a full scanner run
/// over up to [`PROXY_SCAN_MAX_BYTES`](crate::services::scanner_service::PROXY_SCAN_MAX_BYTES)
/// of content, which is the most expensive thing a non-admin can ask this
/// service to do. The throttle is per repository rather than per path because
/// the cost being bounded is scanner work, and a caller cycling through 10 000
/// distinct cached paths would defeat a per-path limit entirely.
///
/// Matches [`PROXY_RESCAN_BUDGET_CEILING`](crate::services::scanner_service::PROXY_RESCAN_BUDGET_CEILING)
/// (#3455): the slot is claimed at scan START, not release, so a cooldown
/// shorter than the budget would let a second, third, fourth... rescan queue
/// up against the same repository while the first is still running -- up to
/// `budget / cooldown` of them stacked on the box this fix targets.
///
/// The claim also sits BEFORE the cached-object read and hash in the handler
/// (#3455 review, F1): the claim is the only thing bounding how many
/// [`PROXY_SCAN_MAX_BYTES`](crate::services::scanner_service::PROXY_SCAN_MAX_BYTES)
/// buffers this endpoint has in flight, so running it after the read would
/// make every REJECTED request buffer and hash up to 200 MiB (a full object
/// GET on S3/GCS/Azure) just to be told 429. A pre-scan failure after the
/// claim -- an unreadable object -- releases the slot again, so the claim
/// ordering costs a legitimate caller nothing.
///
/// [`release_rescan_slot`] (#3455 review) does not weaken this: it is only
/// ever called for pre-scan failures detected before any scan future exists
/// (an unreadable cached object, or
/// [`crate::api::handlers::proxy_helpers::ProxyScanInconclusive::NoScanner`]),
/// so a released claim never overlaps a scan actually consuming budget.
/// Every claim this invariant is protecting against -- one still holding a
/// scanner subprocess or still inside its budget -- is never released early.
const PROXY_RESCAN_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(120);

/// The remaining cooldown a FAILED scan is shortened to (#3455 review, F5).
///
/// The most common operator-facing failure on this endpoint is an absent or
/// misconfigured scanner erroring in milliseconds (#3455's own report), and a
/// full [`PROXY_RESCAN_COOLDOWN`] lockout after an 11 ms failure makes the
/// configure-retry debug loop four times worse than the pre-#3455 30s window.
/// A failure keeps SOME cooldown -- unlike `NoScanner` the endpoint cannot
/// tell "failed instantly" from "failed after paying real scanner cost", so
/// releasing outright would be wrong -- but it is capped at the pre-#3455
/// value. [`shorten_rescan_slot`] never EXTENDS a cooldown, so a scan that
/// failed late (with less than this remaining) keeps its shorter remainder.
const PROXY_RESCAN_FAILURE_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);

// The cooldown must be at least the widest budget a rescan can run under, for
// the reason above. `proxy_rescan_budget` never exceeds the ceiling, so the
// invariant holds for every `GLOBAL_REQUEST_TIMEOUT_SECS`. Enforced at
// compile time so the two knobs cannot drift independently.
const _: () = assert!(
    PROXY_RESCAN_COOLDOWN.as_secs()
        >= crate::services::scanner_service::PROXY_RESCAN_BUDGET_CEILING.as_secs()
);

/// Last rescan per repository, for [`PROXY_RESCAN_COOLDOWN`].
///
/// In-process on purpose: this is a courtesy throttle on an authenticated,
/// write-gated endpoint, not a security control, and a shared-state limiter
/// would put a database round trip in front of every call. A multi-replica
/// deployment therefore allows one rescan per replica per window, which is
/// still bounded.
static PROXY_RESCAN_LAST: once_cell::sync::Lazy<
    std::sync::Mutex<std::collections::HashMap<Uuid, std::time::Instant>>,
> = once_cell::sync::Lazy::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Whether a rescan is due, and if not, how long is left. Pure so the throttle
/// direction is testable without a clock or a request.
///
/// `None` (never rescanned) is always allowed. A `last` in the future -- which
/// `Instant` makes impossible in practice but a saturating subtraction would
/// silently absorb -- yields the full cooldown rather than allowing.
fn rescan_cooldown_remaining(
    last: Option<std::time::Instant>,
    now: std::time::Instant,
    cooldown: std::time::Duration,
) -> Option<std::time::Duration> {
    let last = last?;
    let elapsed = now.saturating_duration_since(last);
    (elapsed < cooldown).then(|| cooldown - elapsed)
}

/// Whether a cached object is small enough to rescan inline.
///
/// The same cap the download-time gate applies
/// ([`PROXY_SCAN_MAX_BYTES`](crate::services::scanner_service::PROXY_SCAN_MAX_BYTES)),
/// checked against the catalog row BEFORE any bytes are read. Without it this
/// endpoint would be the one place in the product that buffers an unbounded
/// proxy object into memory — and it would do so for an object the gate
/// declines to scan anyway, so the work could never produce a verdict worth
/// having.
///
/// A negative or absurd `size_bytes` (a corrupt catalog row) is refused rather
/// than treated as small.
fn rescan_size_is_scannable(size_bytes: i64) -> bool {
    (0..=crate::services::scanner_service::PROXY_SCAN_MAX_BYTES as i64).contains(&size_bytes)
}

/// Claim the rescan slot for `repo_id`, or report the remaining cooldown.
fn claim_rescan_slot(repo_id: Uuid) -> std::result::Result<(), std::time::Duration> {
    let now = std::time::Instant::now();
    let mut guard = PROXY_RESCAN_LAST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(remaining) =
        rescan_cooldown_remaining(guard.get(&repo_id).copied(), now, PROXY_RESCAN_COOLDOWN)
    {
        return Err(remaining);
    }
    guard.insert(repo_id, now);
    Ok(())
}

/// Release a previously-claimed rescan slot for `repo_id` (#3455 review).
///
/// Only correct to call when NO scan actually ran: a rescan whose only cost
/// was a claim -- never a scanner subprocess or any scan budget -- should not
/// still cost the caller the full `PROXY_RESCAN_COOLDOWN`. Its callers are
/// the two pre-scan failures: a cached object that turned out to be
/// unreadable (the claim sits before the storage read, see
/// `PROXY_RESCAN_COOLDOWN`'s doc), and `ProxyScanInconclusive::NoScanner`,
/// which `proxy_scan_and_record` returns BEFORE constructing a scan future
/// at all. In both cases releasing can never race or overlap a scan still
/// in flight.
///
/// Deliberately narrow: `ScanFailed` is NOT released, because this endpoint
/// cannot cleanly tell "failed instantly, before touching the scanner" apart
/// from "failed after paying real scanner cost" -- but it is capped at
/// [`PROXY_RESCAN_FAILURE_COOLDOWN`] via [`shorten_rescan_slot`] so a fast
/// failure does not lock the repository out for the full window.
/// `BudgetExceeded` is not touched either: by definition it consumed (up to)
/// the entire budget.
fn release_rescan_slot(repo_id: Uuid) {
    let mut guard = PROXY_RESCAN_LAST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.remove(&repo_id);
}

/// Cap the remaining cooldown for `repo_id` at `max_remaining` (#3455 review,
/// F5), by rewinding the claim instant so exactly that much is left.
///
/// Monotone: this only ever SHORTENS a cooldown. A claim whose remaining
/// window is already below the cap -- a scan that failed late in its budget
/// -- keeps its shorter remainder, and an unclaimed slot stays unclaimed.
/// `Instant::checked_sub` can fail only within the first `cooldown -
/// max_remaining` after process start; the fallback keeps the original
/// (longer) claim, which is safe in the conservative direction.
fn shorten_rescan_slot(repo_id: Uuid, max_remaining: std::time::Duration) {
    let now = std::time::Instant::now();
    let mut guard = PROXY_RESCAN_LAST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(last) = guard.get_mut(&repo_id) {
        let shortened_claim = PROXY_RESCAN_COOLDOWN
            .checked_sub(max_remaining)
            .and_then(|rewind| now.checked_sub(rewind));
        if let Some(claim) = shortened_claim {
            if claim < *last {
                *last = claim;
            }
        }
    }
}

/// The ACTUAL remaining cooldown for `repo_id` right now, reading the same
/// claim map [`claim_rescan_slot`] writes and [`release_rescan_slot`] clears.
///
/// Pulled out so `Retry-After` on an inconclusive response (#3455 review) is
/// truthful rather than a hardcoded constant: a claim just released by
/// [`release_rescan_slot`] correctly reports `None` here, and a claim whose
/// budget has fully elapsed (possible in the `BudgetExceeded` case --
/// `PROXY_RESCAN_COOLDOWN` is at least any derived budget, which never
/// exceeds `PROXY_RESCAN_BUDGET_CEILING`, per the assertion above) correctly reports `None` too -- immediate retry really
/// is allowed by then.
fn remaining_rescan_cooldown(repo_id: Uuid) -> Option<std::time::Duration> {
    let guard = PROXY_RESCAN_LAST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    rescan_cooldown_remaining(
        guard.get(&repo_id).copied(),
        std::time::Instant::now(),
        PROXY_RESCAN_COOLDOWN,
    )
}

/// Convert a remaining cooldown to HTTP `Retry-After` delay-seconds.
///
/// The header accepts whole seconds only. Round UP rather than truncating: a
/// client that receives `1` for 1.2 seconds of remaining cooldown retries
/// early and is guaranteed another 429. Saturate at `u64::MAX` for the
/// representable `Duration` edge, and keep the existing one-second minimum so
/// a direct caller cannot emit the retry-now lie `Retry-After: 0`.
fn retry_after_delay_seconds(remaining: std::time::Duration) -> u64 {
    let whole_seconds = remaining.as_secs();
    if remaining.subsec_nanos() == 0 {
        whole_seconds.max(1)
    } else {
        whole_seconds.saturating_add(1)
    }
}

/// 429 for a rescan asked for inside the cooldown, with `Retry-After`.
///
/// Same `{code, message}` envelope as every other error this endpoint emits
/// (#3455 review, F6): it previously used a bespoke `{"error": ...}` shape
/// while the 503 arms a few lines below used the standard `ErrorResponse`,
/// so a client parsing one could not parse the other.
fn rescan_throttled_response(remaining: std::time::Duration) -> axum::response::Response {
    use axum::response::IntoResponse;
    let secs = retry_after_delay_seconds(remaining);
    (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, secs.to_string())],
        Json(crate::api::openapi::ErrorResponse {
            code: "RESCAN_THROTTLED".to_string(),
            message: format!(
                "A proxy rescan was already run for this repository; retry in {secs}s"
            ),
        }),
    )
        .into_response()
}

/// Whether a cached `/v2` path is a manifest's. A tag or digest has no slash,
/// so `v2/app/manifests/blobs/sha256:...`, a layer of the image
/// `app/manifests`, is not one.
fn names_an_image_manifest(path: &str) -> bool {
    path.rsplit_once("/manifests/")
        .is_some_and(|(_, reference)| !reference.is_empty() && !reference.contains('/'))
}

/// 503 for a rescan that could not produce a verdict, discriminated by cause
/// (#3455). `NO_SCANNER_CONFIGURED`, `RESCAN_SCAN_FAILED` and
/// `RESCAN_BUDGET_EXCEEDED` each point the operator at a different remedy, so
/// the response body -- not just the shared 503 status -- must say which one
/// fired.
///
/// `retry_after` is the caller's job to compute (#3455 review), via
/// [`remaining_rescan_cooldown`] AFTER any [`release_rescan_slot`] call --
/// this function only renders whatever it is handed. It used to be hardcoded
/// per-arm to the budget constant on `BudgetExceeded` only, which was
/// backwards both ways: by the time a `BudgetExceeded` response is built,
/// much of the cooldown has typically elapsed alongside the budget (recall
/// `PROXY_RESCAN_COOLDOWN >= PROXY_RESCAN_BUDGET_CEILING`), while
/// `NoScanner`/`ScanFailed` answer in milliseconds with most of the cooldown
/// still outstanding and advertised nothing at all.
fn rescan_inconclusive_response(
    reason: crate::api::handlers::proxy_helpers::ProxyScanInconclusive,
    retry_after: Option<std::time::Duration>,
    budget: std::time::Duration,
) -> axum::response::Response {
    use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
    use crate::api::openapi::ErrorResponse;
    use axum::response::IntoResponse;

    let error = match reason {
        ProxyScanInconclusive::NoScanner => ErrorResponse {
            code: "NO_SCANNER_CONFIGURED".to_string(),
            message: "No vulnerability scanner is configured for this instance; \
                      an operator must configure one before a rescan can run."
                .to_string(),
        },
        // The scan error itself is deliberately not echoed here, for the same
        // reason the storage error above is redacted: it can name scanner
        // internals the caller can act on none of. The warn! logged inside
        // proxy_scan_and_record carries the detail for triage.
        // A rescan never answers `Superseded`.
        ProxyScanInconclusive::ScanFailed | ProxyScanInconclusive::Superseded => ErrorResponse {
            code: "RESCAN_SCAN_FAILED".to_string(),
            message: "The scan failed. The stored verdict is unchanged.".to_string(),
        },
        // #5628: no retry can succeed, so no `Retry-After` either (below).
        ProxyScanInconclusive::RequestPinned => ErrorResponse {
            code: "RESCAN_REQUEST_PINNED".to_string(),
            message: "A rescan cannot grade this package. It is graded against the release \
                      or coordinate a request names, and the rescan either has none to grade \
                      it on (an operating-system package with no stored verdict graded on a \
                      release, that names none itself, or a Go zip that is not the module \
                      version its path names) or did not find it at least as severe \
                      as the stored verdict. Pull the package through the proxy to grade it. \
                      The stored verdict, if there is one, is unchanged."
                .to_string(),
        },
        ProxyScanInconclusive::BudgetExceeded => {
            // The ACTUAL budget this request ran under, which is derived from
            // the configured global request timeout (#3455 review, F2) -- not
            // the 120s ceiling constant, which a small deployment timeout may
            // never reach.
            let secs = budget.as_secs();
            ErrorResponse {
                code: "RESCAN_BUDGET_EXCEEDED".to_string(),
                message: format!(
                    "The scan did not finish inside the {secs}s rescan budget. \
                     The stored verdict is unchanged; a retry may succeed once \
                     the scanner's startup cost has already been paid."
                ),
            }
        }
    };
    let mut resp = (axum::http::StatusCode::SERVICE_UNAVAILABLE, Json(error)).into_response();

    let retry_after =
        retry_after.filter(|_| !matches!(reason, ProxyScanInconclusive::RequestPinned));
    if let Some(remaining) = retry_after {
        let secs = retry_after_delay_seconds(remaining);
        let value = axum::http::HeaderValue::from_str(&secs.to_string())
            .expect("a decimal second count is always a valid header value");
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    resp
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ProxyRescanRequest {
    /// Cache path within this repository, e.g.
    /// `simple/click/click-8.0.0-py3-none-any.whl`. Path-keyed for the same
    /// cross-tenant reason the read endpoint is.
    pub path: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyRescanResponse {
    pub repository_key: String,
    pub path: String,
    pub digest: String,
    /// `clean` | `vulnerable` -- the verdict just recorded.
    pub state: String,
    pub findings_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub max_severity: Option<String>,
    /// Components cataloged and persisted, i.e. how much SBOM this rescan
    /// produced. Zero means the scanner reported no inventory for these bytes.
    pub package_count: usize,
    /// Per-CVE detail from this run, bounded to [`MAX_PROXY_FINDINGS`].
    pub findings: Vec<crate::models::security::ProxyFinding>,
}

/// The release a stored verdict was graded on, for a rescan of the same bytes.
/// A failed read is not "no stored verdict": grading without the stored release
/// could grade these bytes on another one, so the rescan is inconclusive.
fn stored_pin_for_rescan<R, C>(
    read: Result<Option<(R, Option<String>, C)>>,
) -> std::result::Result<Option<String>, super::proxy_helpers::ProxyScanInconclusive> {
    match read {
        Ok(row) => Ok(row.and_then(|(_, pin, _)| pin)),
        Err(_) => Err(super::proxy_helpers::ProxyScanInconclusive::ScanFailed),
    }
}

/// Rescan bytes already in the proxy cache, recording the verdict, package
/// inventory and per-CVE detail exactly as an inline gated pull would (#3396).
#[utoipa::path(
    post,
    path = "/{key}/security/proxy-scans/rescan",
    context_path = "/api/v1/repositories",
    tag = "security",
    params(("key" = String, Path, description = "Repository key")),
    request_body = ProxyRescanRequest,
    responses(
        (status = 200, description = "Rescan completed", body = ProxyRescanResponse),
        (status = 401, description = "Authentication required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository or path not found", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Cached object is above the inline scan cap", body = crate::api::openapi::ErrorResponse),
        (status = 429, description = "Rescan cooldown in effect: `RESCAN_THROTTLED`, \
            with `Retry-After` naming the remaining cooldown in whole seconds.", body = crate::api::openapi::ErrorResponse),
        (status = 503, description = "Rescan could not produce a verdict: \
            `NO_SCANNER_CONFIGURED` (no scanner is configured for this instance), \
            `RESCAN_SCAN_FAILED` (the scan ran and errored, cataloged nothing \
            gradeable in an object it could not pin, or cataloged fewer \
            components than a stored vulnerable verdict was graded on; also \
            for a container image manifest, which is never scanned as a file: \
            pull the image to grade it, no `Retry-After`), \
            `RESCAN_REQUEST_PINNED` (a rescan cannot grade the package, in one of \
            two ways. The stored vulnerable verdict was graded against the \
            coordinate the request named -- a Go, Composer or Conan coordinate, \
            or a `.deb`, `.rpm` or `.apk` of a release -- and the rescan did not \
            grade it as that coordinate nor find it at least as severe. Or the \
            object is a zip in a Go repository that is not the module version its \
            path names, or a Debian, RPM or Alpine package with no release to grade \
            it on: no stored verdict, or one graded without a release, and a \
            package that names none; the engine is then not run. Pull the \
            package through the proxy to grade it; never carries `Retry-After`), or \
            `RESCAN_BUDGET_EXCEEDED` (the scan did not finish inside its budget). \
            `Retry-After` is set only when cooldown time actually remains and a \
            retry can succeed. The stored verdict is unchanged in every case.", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn rescan_proxy_cached_path(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Json(body): Json<ProxyRescanRequest>,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;

    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_scope("write:artifacts")?;
    // Write access, not merely visibility: this spends scanner CPU and
    // rewrites a verdict that gates every tenant pulling the same digest.
    // The tenant gate is a no-op on a public repository and admits a
    // read-only member of a private one, so the repository `write` action is
    // checked too (GHSA-mvmh-g8wm-r3cp).
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    require_repo_write_access(&auth, &repo, &repo_service).await?;
    // #5645: refused to a caller who cannot read the repository (a
    // publish-only or delete-only grantee), it is the unknown-key 404.
    let write = require_repo_action(&auth, repo.id, "write", &state.permission_service).await;
    hide_write_denial_from_non_readers(write, &auth, &repo, &repo_service).await?;

    let path = body.path.trim().to_string();
    if path.is_empty() {
        return Err(AppError::Validation("path must not be empty".to_string()));
    }

    // Resolve the path in THIS repository's catalog. Same canonical 404 as the
    // read endpoint, so a rescan cannot probe another tenant's cache.
    let entry = proxy_catalog::find_cached_entry(&state.db, repo.id, &path)
        .await?
        .ok_or_else(|| AppError::NotFound(PROXY_PATH_NOT_FOUND_MSG.to_string()))?;

    // Refuse an over-cap object BEFORE claiming the throttle slot or reading a
    // byte: the inline gate refuses these too, so buffering one here would be
    // the one place in the product where an unbounded proxy object is pulled
    // fully into memory.
    if !rescan_size_is_scannable(entry.size_bytes) {
        return Err(AppError::UnprocessableEntity(format!(
            "Cached object is {} bytes, above the {} byte inline scan cap; \
             the download-time gate does not scan it either",
            entry.size_bytes,
            crate::services::scanner_service::PROXY_SCAN_MAX_BYTES
        )));
    }

    // Claim BEFORE reading a byte (#3455 review, F1). This claim is the only
    // thing bounding how many PROXY_SCAN_MAX_BYTES buffers this endpoint has
    // in flight, so it must run ahead of the buffering it exists to bound: a
    // rejected rescan answers 429 having read nothing, instead of paying a
    // full object GET plus a 200 MiB heap buffer plus a SHA-256 just to be
    // told no. The unreadable-object case below releases the claim again, so
    // a storage failure still retains its canonical 404 without consuming
    // this repository's rescan slot -- no scanner has run yet.
    if let Err(remaining) = claim_rescan_slot(repo.id) {
        crate::services::metrics_service::record_rate_limit_rejection("proxy_rescan");
        return Ok(rescan_throttled_response(remaining));
    }

    // The storage error text is deliberately not echoed: it names storage keys
    // and backend internals, and the caller can act on none of it.
    let bytes = state.storage.get(&entry.storage_key).await.map_err(|e| {
        tracing::warn!(
            repo_id = %repo.id, path = %path, error = %e,
            "proxy rescan: cached bytes are no longer readable"
        );
        // A pre-scan failure: nothing was scanned, so the claim just taken
        // must not cost this repository its cooldown window.
        release_rescan_slot(repo.id);
        AppError::NotFound(PROXY_PATH_NOT_FOUND_MSG.to_string())
    })?;

    // The digest is recomputed from the bytes we just read rather than trusted
    // from the catalog row: the verdict is keyed on content, and recording a
    // verdict for these bytes under a stale row's digest would attach a scan
    // result to content nobody scanned.
    let digest = crate::api::handlers::proxy_helpers::sha256_hex(&bytes);
    let synthetic = crate::api::handlers::proxy_helpers::proxy_rescan_synthetic_artifact(
        repo.id,
        &path,
        &digest,
        bytes.len() as i64,
        entry.content_type.as_deref(),
    );

    // Identity is deliberately NOT asserted here. The inline gate can name the
    // coordinate a client asked for; a rescan of stored bytes cannot, and
    // inventing one would let a rescan record a `clean` verdict against an
    // identity the engine never graded (#3003). Passing `None` runs the same
    // code without the expected-component assertion.
    //
    // Without that assertion, an object the inline gate grades only through a
    // pin or a staged image (see `proxy_rescan_requires_catalog`) is scanned in
    // `FileRequiringCatalog` mode: a zero-finding scan in which the engine
    // cataloged nothing is inconclusive and the stored verdict stands.
    //
    // A Go module zip is an exception: its cache path names the coordinate and
    // the zip itself confirms it, so it is graded as a pull grades it, or not at
    // all when they do not agree (#7574, see `rescan_go_zip_pin`).
    //
    // An operating-system package is the other: the engine grades one only
    // against a release, so it is graded as the inline gate graded it when the
    // release can be established, and otherwise not at all. Catalog or not, an
    // unpinned scan of one finds nothing, which says nothing.
    use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
    // Rescan-specific budget (#3455): this request's only waiting party is
    // the operator who asked for it, not a client `pip install`, so it gets
    // a budget wider than the inline gate's 30s file budget -- derived from
    // the router-wide request timeout with headroom (#3455 review, F2), so
    // the budget always expires BEFORE the outer backstop kills the request
    // with the undifferentiated timeout 503. See `proxy_rescan_budget`'s doc
    // for the full rationale.
    let budget = crate::services::scanner_service::proxy_rescan_budget(
        state.config.global_request_timeout_secs,
    );
    let read = crate::services::proxy_scan_service::ProxyScanService::new(state.db.clone())
        .lookup_verdict_with_pin(
            &digest,
            crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
        )
        .await;
    if let Err(e) = &read {
        tracing::warn!(
            repo_id = %repo.id, path = %path, error = %e,
            "proxy rescan: could not read the stored verdict; leaving it unchanged"
        );
    }
    let stored_pin = match stored_pin_for_rescan(read) {
        Ok(pin) => pin,
        Err(reason) => {
            shorten_rescan_slot(repo.id, PROXY_RESCAN_FAILURE_COOLDOWN);
            return Ok(rescan_inconclusive_response(
                reason,
                remaining_rescan_cooldown(repo.id),
                budget,
            ));
        }
    };
    let os_pin = crate::api::handlers::proxy_scan_archive::rescan_os_package_pin(
        repo.format.handler_key(),
        &path,
        &bytes,
        stored_pin.as_deref(),
    );
    // In a Remote of an operating-system format the name decides: a pull of that
    // path is graded on a release or not at all. Elsewhere the bytes decide, since
    // verdicts are per digest and a real package is the same package through a
    // `generic` Remote, while an Android `.apk` there is a zip the engine can
    // catalog and is rescanned as any other file.
    let names_os_package = if matches!(repo.format.handler_key(), "debian" | "rpm" | "alpine") {
        crate::services::scanner_service::cached_path_names_os_package(&path)
    } else {
        crate::api::handlers::proxy_scan_archive::content_is_os_package_named(&path, &bytes)
    };
    let go_pin = if repo.format.handler_key() == "go" {
        super::goproxy::rescan_go_zip_pin(&path, &bytes, stored_pin.as_deref())
    } else {
        Ok(None)
    };
    let pin = match go_pin {
        Ok(None) if os_pin.is_none() && names_os_package => {
            Err("no distribution release for this operating-system package".to_string())
        }
        Ok(go_pin) => Ok(os_pin.or(go_pin)),
        Err(why) => Err(why),
    };
    let pin = match pin {
        Ok(pin) => pin,
        Err(why) => {
            tracing::warn!(
                repo_id = %repo.id, path = %path, reason = %why,
                "proxy rescan: the package cannot be graded as what a pull requests; \
                 inconclusive, stored verdict unchanged"
            );
            // No retry can succeed either, so this answers as a verdict a rescan
            // cannot re-grade does (#5628): the next pull through the proxy
            // names the release and grades it.
            shorten_rescan_slot(repo.id, PROXY_RESCAN_FAILURE_COOLDOWN);
            let retry_after = remaining_rescan_cooldown(repo.id);
            return Ok(rescan_inconclusive_response(
                ProxyScanInconclusive::RequestPinned,
                retry_after,
                budget,
            ));
        }
    };
    // An image is graded on its layers, never on its manifest read as a file:
    // one that also reads as a lockfile would be recorded as a clean image.
    // Only a pull, which has the layers, grades it.
    // The same holds for its bytes cached as a file by another format.
    if state.scanner_service.is_some()
        && ((repo.format.handler_key() == "oci" && names_an_image_manifest(&path))
            || crate::services::scanner_service::is_image_manifest_body(&bytes))
    {
        tracing::warn!(
            repo_id = %repo.id, path = %path,
            "proxy rescan: an image is not graded by its manifest; \
             inconclusive, stored verdict unchanged"
        );
        shorten_rescan_slot(repo.id, PROXY_RESCAN_FAILURE_COOLDOWN);
        // No `Retry-After`: the same request can never succeed.
        return Ok(rescan_inconclusive_response(
            ProxyScanInconclusive::ScanFailed,
            None,
            budget,
        ));
    }
    let mode = if pin.is_some() {
        crate::api::handlers::proxy_helpers::ProxyScanMode::File
    } else if crate::services::scanner_service::proxy_rescan_requires_catalog(
        repo.format.handler_key(),
        &path,
    ) {
        crate::api::handlers::proxy_helpers::ProxyScanMode::FileRequiringCatalog
    } else {
        crate::api::handlers::proxy_helpers::ProxyScanMode::File
    };
    // A rescan does not overrule a stored blocking verdict it graded less of
    // (a `clean` on fewer components, or a request-pinned verdict it neither
    // graded as that coordinate nor found at least as severe, #5628; see
    // `rescan_replacement`); that is inconclusive too.
    let verdict = match crate::api::handlers::proxy_helpers::proxy_rescan_and_record(
        &state,
        repo.id,
        &digest,
        &synthetic,
        &bytes,
        pin.as_ref(),
        &mode,
        budget,
    )
    .await
    {
        Ok(verdict) => verdict,
        Err(reason) => {
            use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
            match reason {
                // A cause that did no scanning work at all: `NoScanner`
                // returns in milliseconds having spent zero scanner budget,
                // so it must not still cost the caller the full
                // PROXY_RESCAN_COOLDOWN.
                ProxyScanInconclusive::NoScanner => release_rescan_slot(repo.id),
                // A failed scan keeps a cooldown (see `release_rescan_slot`'s
                // doc for why it is not released outright) but capped at the
                // pre-#3455 window (#3455 review, F5): the common case here
                // is a misconfigured scanner erroring instantly, and a full
                // 120s lockout per attempt makes that debug loop 4x worse.
                // A scan that ran but cannot overrule a request-pinned verdict
                // (#5628) spent the same scanner time as a failed one.
                ProxyScanInconclusive::ScanFailed
                | ProxyScanInconclusive::Superseded
                | ProxyScanInconclusive::RequestPinned => {
                    shorten_rescan_slot(repo.id, PROXY_RESCAN_FAILURE_COOLDOWN)
                }
                // By definition consumed (up to) the whole budget: the claim
                // stands untouched.
                ProxyScanInconclusive::BudgetExceeded => {}
            }
            let retry_after = remaining_rescan_cooldown(repo.id);
            return Ok(rescan_inconclusive_response(reason, retry_after, budget));
        }
    };

    let mut findings = verdict.findings.clone();
    findings.truncate(MAX_PROXY_FINDINGS as usize);

    Ok(Json(ProxyRescanResponse {
        repository_key: key,
        path,
        digest,
        state: verdict.verdict_token().to_string(),
        findings_count: verdict.findings_count,
        critical_count: verdict.critical_count,
        high_count: verdict.high_count,
        medium_count: verdict.medium_count,
        low_count: verdict.low_count,
        max_severity: verdict.max_severity_token().map(str::to_string),
        package_count: verdict.packages.len(),
        findings,
    })
    .into_response())
}

#[derive(OpenApi)]
#[openapi(
    paths(
        get_dashboard,
        get_all_scores,
        list_scan_configs,
        trigger_scan,
        list_scans,
        get_scan,
        list_findings,
        ingest_external_findings,
        acknowledge_finding,
        revoke_acknowledgment,
        list_acknowledgements,
        revoke_acknowledgement_by_id,
        list_policies,
        create_policy,
        get_policy,
        update_policy,
        delete_policy,
        get_repo_security,
        update_repo_security,
        set_uncataloged_policy,
        list_repo_coverage_artifacts,
        get_repo_os_release,
        update_repo_os_release,
        list_artifact_scans,
        list_repo_scans,
        get_repo_proxy_scans,
        rescan_proxy_cached_path,
        list_proxy_blocked,
    ),
    components(schemas(
        DashboardResponse,
        ProxyBlockedQuery,
        ProxyBlockedItem,
        ProxyBlockedResponse,
        ProxyWouldBlockSummary,
        ScoreResponse,
        ScoreCoverageResponse,
        TriggerScanRequest,
        TriggerScanResponse,
        ScanListResponse,
        ScanResponse,
        FindingListResponse,
        FindingResponse,
        AcknowledgeRequest,
        AcknowledgementScopeParam,
        AcknowledgementResponse,
        AcknowledgementListResponse,
        RevokeResponse,
        ExternalFindingInput,
        IngestExternalFindingsRequest,
        IngestExternalFindingsResponse,
        CreatePolicyRequest,
        UpdatePolicyRequest,
        PolicyResponse,
        RepoSecurityResponse,
        UncatalogedPolicyRequest,
        UncatalogedPolicyResponse,
        UncatalogedPolicy,
        CoverageArtifactsResponse,
        CoverageArtifactResponse,
        CoverageStatusCounts,
        crate::services::scan_result_service::CoverageStatus,
        crate::services::scan_result_service::CoverageScan,
        ScanConfigResponse,
        UpdateRepoSecurityRequest,
        RepoOsReleaseResponse,
        UpdateRepoOsReleaseRequest,
        crate::services::scan_config_service::UpsertScanConfigRequest,
        ProxyScansResponse,
        ProxyScanSummary,
        ProxyScanEntry,
        ProxyRescanRequest,
        ProxyRescanResponse,
        crate::models::security::ProxyFinding,
    ))
)]
pub struct SecurityApiDoc;

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-tenant authz guard (xtenant-write-authz-systemic). The repo-scoped
    /// security endpoints live under the /repositories nest (not gated by
    /// repo_visibility_middleware), so each must enforce the tenant gate itself.
    /// Assert the write handler calls `require_repo_write_access` and the read
    /// handlers call `require_visible`. String-grep because the handlers need a
    /// full DB-backed `SharedState` to run.
    /// Source text of one top-level `async fn` in this module, for the
    /// authorization guards that cannot instantiate a DB-backed `SharedState`.
    ///
    /// The slice is bounded at the function's own closing brace (`\n}\n` at
    /// column zero), NOT at the next `\nasync fn ` declaration: the async
    /// helpers inside `mod tests` are indented, so a declaration-bounded slice
    /// runs to EOF for the last handler in the file and matches the assertions
    /// against the tests' own source, passing regardless of the handler.
    fn handler_body(handler: &str) -> &'static str {
        let source = include_str!("security.rs");
        let marker = format!("async fn {}(", handler);
        let start = source
            .find(&marker)
            .unwrap_or_else(|| panic!("handler `{}` not found", handler));
        let rest = &source[start + marker.len()..];
        let end = rest.find("\n}\n").unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn test_repo_security_handlers_enforce_tenant_gate() {
        let body_of = handler_body;
        // Class-level, not per-site: every repo-scoped WRITE handler in this
        // module must carry the tenant write gate. Listing them here means a
        // handler added later fails this test by omission rather than by
        // someone remembering to extend it.
        for writer in [
            "update_repo_security",
            "update_repo_os_release",
            "rescan_proxy_cached_path",
        ] {
            assert!(
                body_of(writer).contains("require_repo_write_access("),
                "{} must call require_repo_write_access (xtenant)",
                writer
            );
        }
        assert!(
            body_of("update_repo_security").contains("require_repo_admin("),
            "update_repo_security must call require_repo_admin (#2750): scan \
             configuration is a supply-chain control on the repository-admin \
             tier; `write` (artifact publishing) must not suffice to disable \
             scanning or the block-on-severity gate"
        );
        let os_release = body_of("update_repo_os_release");
        assert!(
            os_release.contains("require_repo_admin(")
                && os_release.contains("require_unscoped_admin(")
                && !os_release.contains("auth.is_admin"),
            "update_repo_os_release is repository administration, and its instance \
             tier is an unrestricted administrator, never raw `is_admin` (GHSA-8jr5)"
        );
        for reader in [
            "get_repo_os_release",
            "get_repo_security",
            "list_repo_scans",
            "get_repo_proxy_scans",
        ] {
            assert!(
                body_of(reader).contains("require_visible("),
                "{} must call require_visible (xtenant)",
                reader
            );
        }
    }

    /// The proxy-scan endpoint must demand authentication BEFORE
    /// `require_visible`, which returns `Ok(())` early for a public repository.
    /// Reversing the two lines silently makes verdict counts and per-CVE-adjacent
    /// detail anonymously readable on every public proxy repository -- the
    /// largest audience of a public registry, and the exact regression this
    /// feature exists to prevent. Source-grep because the handler needs a
    /// DB-backed `SharedState` to run; the DB-backed counterpart is
    /// `proxy_scans_requires_auth_even_on_public_repo`.
    #[test]
    fn proxy_scans_authenticates_before_visibility_check() {
        let body = handler_body("get_repo_proxy_scans");
        let auth_at = body
            .find("auth.ok_or_else(")
            .expect("get_repo_proxy_scans must reject an unauthenticated caller");
        let visible_at = body
            .find("require_visible(")
            .expect("get_repo_proxy_scans must call require_visible");
        assert!(
            auth_at < visible_at,
            "get_repo_proxy_scans must reject anonymous callers BEFORE \
             require_visible, which returns early for public repositories"
        );
    }

    /// The join to `proxy_scan_results` must filter on the shared
    /// `PROXY_SCAN_TYPE` constant, not a literal. `uq_proxy_scan` is
    /// `(checksum_sha256, scan_type)`, so an unfiltered join fans one cached
    /// path into one row per scan type -- inflating every count -- the day a
    /// second scanner writes verdicts.
    #[test]
    fn proxy_scan_queries_filter_on_scan_type_constant() {
        assert!(
            proxy_scan_select(&crate::models::repository::RepositoryFormat::Generic)
                .contains("psr.scan_type = $2"),
            "the shared projection must filter the join on scan_type"
        );
        let source = include_str!("security.rs");
        // Build the needle at runtime: a literal here would be found in this
        // test's own source and fail unconditionally.
        let hardcoded = format!("scan_type = '{}'", "grype");
        assert!(
            !source.contains(&hardcoded),
            "bind PROXY_SCAN_TYPE rather than hardcoding the scanner name"
        );
        for fetcher in [
            "fetch_proxy_scan_summary",
            "fetch_proxy_scan_path",
            "fetch_proxy_scan_page",
        ] {
            assert!(
                handler_body(fetcher).contains("PROXY_SCAN_TYPE"),
                "{} must bind PROXY_SCAN_TYPE",
                fetcher
            );
        }
    }

    /// `proxy_scan_results.repository_id` is provenance for whichever tenant
    /// happened to scan the bytes first. Verdicts are shared by digest across
    /// the deployment, so returning it would name another tenant to any
    /// authenticated caller. It must not appear in the projection or the wire
    /// types.
    #[test]
    fn proxy_scan_projection_never_selects_repository_id() {
        let select = proxy_scan_select(&crate::models::repository::RepositoryFormat::Generic);
        let (projection, _) = select
            .split_once("FROM proxy_cache_artifacts")
            .expect("projection must read from the cache catalog");
        assert!(
            !projection.contains("repository_id"),
            "the proxy-scan projection must not select repository_id: {}",
            projection
        );
        assert!(
            !select.contains("psr.repository_id"),
            "proxy_scan_results.repository_id is another tenant's provenance"
        );
        let entry = ProxyScanEntry::from_row(sample_proxy_row(), true);
        let json = serde_json::to_string(&entry).expect("serialize");
        assert!(
            !json.contains("repository_id"),
            "ProxyScanEntry must not expose repository_id: {}",
            json
        );
    }

    fn sample_proxy_row() -> ProxyScanRow {
        ProxyScanRow {
            path: "simple/click/click-8.0.0-py3-none-any.whl".to_string(),
            checksum_sha256: Some("a".repeat(64)),
            size_bytes: 1234,
            cached_at: chrono::Utc::now(),
            verdict: Some("clean".to_string()),
            findings_count: Some(0),
            critical_count: Some(0),
            high_count: Some(0),
            medium_count: Some(0),
            low_count: Some(0),
            max_severity: None,
            scanned_at: Some(chrono::Utc::now()),
            components_cataloged: Some(3),
        }
    }

    #[test]
    fn proxy_scan_state_maps_verdicts_and_null_checksums() {
        let digest = "b".repeat(64);
        assert_eq!(
            proxy_scan_state(Some(&digest), Some("clean")),
            PROXY_STATE_CLEAN
        );
        assert_eq!(
            proxy_scan_state(Some(&digest), Some("vulnerable")),
            PROXY_STATE_VULNERABLE
        );
        assert_eq!(
            proxy_scan_state(Some(&digest), None),
            PROXY_STATE_NOT_SCANNED
        );
        // `error` has no production writer; it must never render as clean.
        assert_eq!(
            proxy_scan_state(Some(&digest), Some("error")),
            PROXY_STATE_NOT_SCANNED
        );
        // A NULL checksum wins over any verdict: there cannot be one, and the
        // row must not be counted as `not_scanned`.
        assert_eq!(proxy_scan_state(None, None), PROXY_STATE_PENDING_INGEST);
        assert_eq!(
            proxy_scan_state(None, Some("clean")),
            PROXY_STATE_PENDING_INGEST
        );
    }

    /// An absent `scan_configs` row is the default state (nothing creates one
    /// at repository creation), and `is_proxy_scan_enabled` reads it as
    /// `false`. The handler collapses "absent" and "false" into a single
    /// `scan_on_proxy: false`, and both must report `scanning_disabled`.
    #[test]
    fn proxy_not_scanned_reason_covers_disabled_and_unknown() {
        assert_eq!(
            proxy_not_scanned_reason(PROXY_STATE_NOT_SCANNED, false),
            Some(PROXY_REASON_SCANNING_DISABLED)
        );
        assert_eq!(
            proxy_not_scanned_reason(PROXY_STATE_NOT_SCANNED, true),
            Some(PROXY_REASON_UNKNOWN)
        );
        // Never attached to a state that carries a verdict.
        for state in [
            PROXY_STATE_CLEAN,
            PROXY_STATE_VULNERABLE,
            PROXY_STATE_PENDING_INGEST,
        ] {
            assert_eq!(proxy_not_scanned_reason(state, false), None);
        }
    }

    /// Verdicts are global by digest, so a raw `scanned_at` predating the
    /// caller's own `cached_at` proves some other repository in the deployment
    /// pulled byte-identical content earlier, and dates it. Flooring removes
    /// that tenant-activity oracle.
    #[test]
    fn floor_scanned_at_hides_other_tenants_earlier_pull() {
        let cached = chrono::Utc::now();
        let earlier = cached - chrono::Duration::days(30);
        let later = cached + chrono::Duration::hours(2);
        assert_eq!(floor_scanned_at(Some(earlier), cached), Some(cached));
        assert_eq!(floor_scanned_at(Some(later), cached), Some(later));
        assert_eq!(floor_scanned_at(Some(cached), cached), Some(cached));
        assert_eq!(floor_scanned_at(None, cached), None);
    }

    #[test]
    fn proxy_scan_paging_clamps_input() {
        assert_eq!(proxy_scan_paging(None, None), (1, 50, 0));
        assert_eq!(proxy_scan_paging(Some(3), Some(10)), (3, 10, 20));
        // Out-of-range input must not produce a negative OFFSET or an
        // unbounded LIMIT.
        assert_eq!(proxy_scan_paging(Some(0), Some(0)), (1, 1, 0));
        assert_eq!(proxy_scan_paging(Some(-5), Some(-5)), (1, 1, 0));
        assert_eq!(proxy_scan_paging(Some(2), Some(10_000)), (2, 200, 200));
    }

    /// A `not_scanned` entry must carry NO counts. Serving `findings_count: 0`
    /// for an unscanned artifact is indistinguishable from a clean verdict on
    /// the wire and is the same "implied clean" failure the feature removes.
    #[test]
    fn proxy_scan_entry_suppresses_counts_without_a_verdict() {
        let mut row = sample_proxy_row();
        row.verdict = None;
        row.findings_count = Some(0);
        row.critical_count = Some(0);
        row.max_severity = Some("high".to_string());
        let scanned = chrono::Utc::now() - chrono::Duration::days(1);
        row.scanned_at = Some(scanned);

        let entry = ProxyScanEntry::from_row(row, false);
        assert_eq!(entry.state, PROXY_STATE_NOT_SCANNED);
        assert_eq!(
            entry.not_scanned_reason.as_deref(),
            Some(PROXY_REASON_SCANNING_DISABLED)
        );
        assert_eq!(entry.findings_count, None);
        assert_eq!(entry.critical_count, None);
        assert_eq!(entry.max_severity, None);
        assert_eq!(entry.scanned_at, None);
        assert_eq!(entry.components_cataloged, None);
    }

    /// #4594: a verdict carries its cataloged-component count, `0` included
    /// (graded on file contents only), and a legacy row's `null` stays `null`.
    #[test]
    fn proxy_scan_entry_carries_components_cataloged_with_a_verdict() {
        for (stored, verdict) in [(Some(0), "clean"), (Some(4), "vulnerable"), (None, "clean")] {
            let mut row = sample_proxy_row();
            row.verdict = Some(verdict.to_string());
            row.components_cataloged = stored;
            let entry = ProxyScanEntry::from_row(row, true);
            assert_eq!(entry.components_cataloged, stored, "{verdict}");
            let json = serde_json::to_value(&entry).expect("serialize");
            assert_eq!(
                json["components_cataloged"],
                serde_json::json!(stored),
                "{verdict}"
            );
        }
    }

    #[test]
    fn proxy_scan_entry_projects_a_vulnerable_verdict() {
        let mut row = sample_proxy_row();
        row.verdict = Some("vulnerable".to_string());
        row.findings_count = Some(7);
        row.critical_count = Some(1);
        row.high_count = Some(2);
        row.medium_count = Some(3);
        row.low_count = Some(1);
        row.max_severity = Some("critical".to_string());
        row.scanned_at = Some(row.cached_at - chrono::Duration::days(9));
        let cached_at = row.cached_at;

        let entry = ProxyScanEntry::from_row(row, true);
        assert_eq!(entry.state, PROXY_STATE_VULNERABLE);
        assert_eq!(entry.not_scanned_reason, None);
        assert_eq!(entry.findings_count, Some(7));
        assert_eq!(entry.critical_count, Some(1));
        assert_eq!(entry.high_count, Some(2));
        assert_eq!(entry.medium_count, Some(3));
        assert_eq!(entry.low_count, Some(1));
        assert_eq!(entry.max_severity.as_deref(), Some("critical"));
        // Floored at this repository's own cached_at.
        assert_eq!(entry.scanned_at, Some(cached_at));
        assert_eq!(entry.size_bytes, 1234);
    }

    /// A placeholder catalog row (checksum never backfilled after an aborted
    /// tee or client disconnect) is its own state, never `not_scanned` and
    /// never clean.
    #[test]
    fn proxy_scan_entry_reports_pending_ingest_for_null_checksum() {
        let mut row = sample_proxy_row();
        row.checksum_sha256 = None;
        let entry = ProxyScanEntry::from_row(row, true);
        assert_eq!(entry.state, PROXY_STATE_PENDING_INGEST);
        assert_eq!(entry.digest, None);
        assert_eq!(entry.not_scanned_reason, None);
        assert_eq!(entry.findings_count, None);
        assert_eq!(entry.scanned_at, None);
    }

    /// `stale` was dropped by product decision: it is only reachable for
    /// digests nobody has pulled in the TTL window (pulling through a scanning
    /// repository re-scans and refreshes `scanned_at`), and there is no remedy
    /// affordance to attach to it. Guard against it being reintroduced by
    /// copy-paste from an earlier draft of the design.
    #[test]
    fn proxy_scan_response_has_no_stale_field() {
        let entry = ProxyScanEntry::from_row(sample_proxy_row(), true);
        let json = serde_json::to_value(&entry).expect("serialize");
        assert!(
            json.get("stale").is_none(),
            "`stale` was dropped from this iteration: {}",
            json
        );
    }

    /// The `?path=` read omits the summary; the list read carries it.
    #[test]
    fn proxy_scans_response_omits_summary_for_a_single_path() {
        let response = ProxyScansResponse {
            repository_key: "pypi-proxy".to_string(),
            scan_on_proxy: false,
            proxy_scan_action: DEFAULT_PROXY_SCAN_ACTION.to_string(),
            summary: None,
            items: vec![ProxyScanEntry::from_row(sample_proxy_row(), false)],
            total: 1,
            page: 1,
            per_page: 1,
        };
        let json = serde_json::to_value(&response).expect("serialize");
        assert!(json.get("summary").is_none());
        // Enforcement context is always present: without it `vulnerable` is
        // ambiguous between "pulls are blocked" and "served anyway".
        assert_eq!(json["scan_on_proxy"], serde_json::json!(false));
        assert_eq!(json["proxy_scan_action"], serde_json::json!("fail_open"));
    }

    // -----------------------------------------------------------------------
    // Per-CVE detail attachment (#3395) -- pure
    // -----------------------------------------------------------------------

    fn sample_proxy_finding() -> crate::models::security::ProxyFinding {
        crate::models::security::ProxyFinding {
            cve_id: "CVE-2019-14806".to_string(),
            severity: "high".to_string(),
            package_name: Some("werkzeug".to_string()),
            package_version: Some("0.15.0".to_string()),
            fixed_version: Some("0.15.3".to_string()),
            title: Some("Pallets Werkzeug insecure default".to_string()),
            match_basis: "unknown".to_string(),
        }
    }

    /// Detail is attached ONLY to a `vulnerable` entry.
    ///
    /// The failure this prevents is specific: attaching an empty CVE list to a
    /// `not_scanned` or `pending_ingest` entry renders in a UI as "we looked
    /// and found nothing", which is the false all-clear this whole surface
    /// exists to remove. A `clean` entry is excluded too — its detail is the
    /// absence of findings, already carried by `findings_count: 0`.
    #[test]
    fn proxy_findings_attach_only_to_a_vulnerable_entry() {
        let detail = vec![sample_proxy_finding()];

        let mut row = sample_proxy_row();
        row.verdict = Some(PROXY_STATE_VULNERABLE.to_string());
        let vulnerable = ProxyScanEntry::from_row(row, true).with_findings(detail.clone());
        assert_eq!(vulnerable.state, PROXY_STATE_VULNERABLE);
        assert_eq!(vulnerable.findings.as_deref(), Some(&detail[..]));

        for (verdict, expected_state) in [
            (Some(PROXY_STATE_CLEAN.to_string()), PROXY_STATE_CLEAN),
            (None, PROXY_STATE_NOT_SCANNED),
        ] {
            let mut row = sample_proxy_row();
            row.verdict = verdict;
            let entry = ProxyScanEntry::from_row(row, true).with_findings(detail.clone());
            assert_eq!(entry.state, expected_state);
            assert!(
                entry.findings.is_none(),
                "{expected_state} must not carry a CVE list"
            );
        }

        // pending_ingest: NULL checksum, so there is nothing to look up.
        let mut row = sample_proxy_row();
        row.checksum_sha256 = None;
        row.verdict = Some(PROXY_STATE_VULNERABLE.to_string());
        let pending = ProxyScanEntry::from_row(row, true).with_findings(detail);
        assert_eq!(pending.state, PROXY_STATE_PENDING_INGEST);
        assert!(pending.findings.is_none());
    }

    /// `None` and `Some([])` must stay distinguishable on the wire.
    ///
    /// `None` (the field omitted) means "not requested at this granularity" —
    /// which is every row of the paged listing. `Some([])` means "requested,
    /// and this digest has no recorded detail", the real state of anything
    /// cached before #3395 shipped. Collapsing the two makes a pre-#3395
    /// artifact render as a vulnerable artifact with no CVEs.
    #[test]
    fn absent_and_empty_proxy_findings_are_different_on_the_wire() {
        let mut row = sample_proxy_row();
        row.verdict = Some(PROXY_STATE_VULNERABLE.to_string());
        let listed = ProxyScanEntry::from_row(row.clone(), true);
        let json = serde_json::to_value(&listed).expect("serialize");
        assert!(
            json.get("findings").is_none(),
            "the paged listing omits the field entirely: {json}"
        );

        let detailed = ProxyScanEntry::from_row(row, true).with_findings(vec![]);
        let json = serde_json::to_value(&detailed).expect("serialize");
        assert_eq!(
            json["findings"],
            serde_json::json!([]),
            "an empty list is present, not omitted: {json}"
        );
    }

    // -----------------------------------------------------------------------
    // Rescan throttle (#3396) -- pure
    // -----------------------------------------------------------------------

    /// The throttle direction, over every shape the clock can produce.
    ///
    /// A never-rescanned repository is always allowed; inside the window the
    /// REMAINING time is reported (it becomes `Retry-After`, so an inverted
    /// subtraction would advertise a wait longer than the cooldown); at and
    /// after the boundary it is allowed again.
    #[test]
    fn rescan_cooldown_allows_first_call_and_reports_remaining_inside_the_window() {
        let cooldown = std::time::Duration::from_secs(30);
        let now = std::time::Instant::now();

        assert!(
            rescan_cooldown_remaining(None, now, cooldown).is_none(),
            "a repository that has never been rescanned is never throttled"
        );

        let just_now = now - std::time::Duration::from_secs(1);
        let remaining =
            rescan_cooldown_remaining(Some(just_now), now, cooldown).expect("inside the window");
        assert_eq!(remaining, std::time::Duration::from_secs(29));
        assert!(
            remaining <= cooldown,
            "remaining can never exceed the cooldown itself"
        );

        // Exactly at the boundary is allowed: `elapsed < cooldown` is strict,
        // so a caller polling `Retry-After` succeeds on its first retry rather
        // than being told to wait again.
        assert!(rescan_cooldown_remaining(Some(now - cooldown), now, cooldown).is_none());
        assert!(rescan_cooldown_remaining(
            Some(now - cooldown - std::time::Duration::from_secs(1)),
            now,
            cooldown
        )
        .is_none());

        // A `last` in the future must not underflow into "allowed forever".
        let future = now + std::time::Duration::from_secs(5);
        assert_eq!(
            rescan_cooldown_remaining(Some(future), now, cooldown),
            Some(cooldown),
            "saturating subtraction yields the full cooldown, never an allow"
        );
    }

    /// The rescan size cap mirrors the download-time gate exactly, and a
    /// corrupt catalog row (negative size) is refused rather than treated as
    /// small — the direction that would otherwise let a bad row through the
    /// one check standing between this endpoint and an unbounded buffer.
    #[test]
    fn rescan_size_cap_matches_the_download_gate_and_rejects_absurd_rows() {
        let cap = crate::services::scanner_service::PROXY_SCAN_MAX_BYTES as i64;
        assert!(rescan_size_is_scannable(0));
        assert!(rescan_size_is_scannable(1024));
        assert!(rescan_size_is_scannable(cap), "the cap itself is inclusive");
        assert!(!rescan_size_is_scannable(cap + 1));
        assert!(!rescan_size_is_scannable(-1));
        assert!(!rescan_size_is_scannable(i64::MAX));
    }

    /// Claiming the slot is one-shot per window and per repository: two
    /// different repositories do not throttle each other.
    #[test]
    fn claim_rescan_slot_is_per_repository_and_one_shot() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert!(claim_rescan_slot(a).is_ok(), "first claim wins");
        let denied = claim_rescan_slot(a).expect_err("second claim inside the window");
        assert!(denied <= PROXY_RESCAN_COOLDOWN);
        assert!(
            claim_rescan_slot(b).is_ok(),
            "a different repository has its own budget"
        );
    }

    /// F5 (#3455 review): a scanner that errors in milliseconds must not cost
    /// the operator a full [`PROXY_RESCAN_COOLDOWN`] lockout per attempt --
    /// that is the most common failure on this endpoint (an absent or
    /// misconfigured scanner, #3455's own reporter) and 120s per retry makes
    /// the configure-and-retry loop 4x worse than the pre-#3455 30s window.
    /// [`shorten_rescan_slot`] caps the remainder at
    /// [`PROXY_RESCAN_FAILURE_COOLDOWN`] -- and only ever caps: a scan that
    /// failed LATE in its budget keeps its already-shorter remainder.
    #[test]
    fn scan_failure_cooldown_is_capped_but_never_extended() {
        // A fresh claim (full cooldown remaining) is capped to the failure
        // window.
        let a = Uuid::new_v4();
        assert!(claim_rescan_slot(a).is_ok());
        shorten_rescan_slot(a, PROXY_RESCAN_FAILURE_COOLDOWN);
        let remaining = remaining_rescan_cooldown(a).expect("slot must remain claimed");
        assert!(
            remaining <= PROXY_RESCAN_FAILURE_COOLDOWN,
            "an instant scan failure must leave at most \
             {PROXY_RESCAN_FAILURE_COOLDOWN:?} of cooldown, got {remaining:?}"
        );
        release_rescan_slot(a);

        // A claim with LESS than the cap remaining is not extended back up to
        // it. Constructing "10s left" needs an Instant 110s in the past;
        // `checked_sub` can only fail here in the first ~110s after boot, in
        // which case this half is unconstructible and is skipped.
        let b = Uuid::new_v4();
        let ten_left = PROXY_RESCAN_COOLDOWN - std::time::Duration::from_secs(10);
        if let Some(late_claim) = std::time::Instant::now().checked_sub(ten_left) {
            PROXY_RESCAN_LAST
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(b, late_claim);
            shorten_rescan_slot(b, PROXY_RESCAN_FAILURE_COOLDOWN);
            let remaining = remaining_rescan_cooldown(b).expect("slot must remain claimed");
            assert!(
                remaining <= std::time::Duration::from_secs(10),
                "shortening must never EXTEND a nearly-elapsed cooldown, got {remaining:?}"
            );
            release_rescan_slot(b);
        }

        // An unclaimed slot stays unclaimed.
        let c = Uuid::new_v4();
        shorten_rescan_slot(c, PROXY_RESCAN_FAILURE_COOLDOWN);
        assert!(
            remaining_rescan_cooldown(c).is_none(),
            "shortening must not conjure a claim for an unclaimed repository"
        );
    }

    /// The throttle response is a 429 carrying an upward-rounded
    /// `Retry-After`, not a 4xx a client would retry immediately or treat as
    /// permanent.
    #[tokio::test]
    async fn rescan_throttled_response_is_429_with_retry_after() {
        let resp = rescan_throttled_response(std::time::Duration::from_secs(7));
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );
        // Same `{code, message}` envelope as the 503 arms from this handler
        // (#3455 review, F6), not the bespoke `{"error": ...}` shape this
        // response used to be the only emitter of.
        let json = json_body(resp).await;
        assert_eq!(json["code"], serde_json::json!("RESCAN_THROTTLED"));
        assert!(
            json.get("error").is_none(),
            "the standard error schema uses `code`, not an undocumented `error` field: {json}"
        );
        // Sub-second remainders must not advertise `Retry-After: 0`, which
        // invites an immediate retry that is guaranteed to fail.
        let resp = rescan_throttled_response(std::time::Duration::from_millis(200));
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        // Delay-seconds is integral, so a remaining cooldown with a fractional
        // second must round UP. Truncating 7.2 seconds to 7 tells a conforming
        // client to retry before the in-process throttle has expired.
        let resp = rescan_throttled_response(std::time::Duration::from_millis(7200));
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("8")
        );
        assert_eq!(
            retry_after_delay_seconds(std::time::Duration::new(u64::MAX, 1)),
            u64::MAX,
            "the ceiling operation must saturate at the largest delay-seconds value"
        );
    }

    // -----------------------------------------------------------------------
    // Rescan inconclusive-cause discrimination (#3455) -- pure response shape
    // -----------------------------------------------------------------------

    // streaming-invariant: test-only body read, not an artifact path (#1608)
    #[allow(clippy::disallowed_methods)]
    async fn json_body(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("json body")
    }

    /// `NoScanner` -> 503 `NO_SCANNER_CONFIGURED`. No `Retry-After` when the
    /// caller passes `None` -- which is what the real endpoint does, because
    /// this arm always releases its slot first (`release_rescan_slot`) and
    /// `remaining_rescan_cooldown` then has nothing left to report (#3455
    /// review).
    #[tokio::test]
    async fn rescan_inconclusive_no_scanner_is_503_with_distinct_code() {
        use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
        let resp = rescan_inconclusive_response(
            ProxyScanInconclusive::NoScanner,
            None,
            crate::services::scanner_service::proxy_rescan_budget(120),
        );
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .is_none(),
            "no scanner configured is not a transient condition a bare retry fixes"
        );
        let json = json_body(resp).await;
        assert_eq!(json["code"], serde_json::json!("NO_SCANNER_CONFIGURED"));
        assert!(
            json.get("error").is_none(),
            "the standard error schema uses `code`, not an undocumented `error` field: {json}"
        );
        assert!(json["message"]
            .as_str()
            .expect("message string")
            .to_lowercase()
            .contains("scanner"));
    }

    /// `ScanFailed` -> 503 `RESCAN_SCAN_FAILED`, message stays GENERIC: the
    /// scan error is not echoed into the response, matching the storage-error
    /// redaction a few lines above this handler in the source.
    ///
    /// Unlike `NoScanner`, this arm's slot is deliberately NOT released
    /// (#3455 review: the endpoint cannot cleanly tell "failed instantly"
    /// from "failed after paying real scanner cost"), so the caller passes
    /// the genuine remaining cooldown and this response now DOES carry
    /// `Retry-After` -- it advertised none at all before this change.
    #[tokio::test]
    async fn rescan_inconclusive_scan_failed_is_503_with_generic_message() {
        use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
        let resp = rescan_inconclusive_response(
            ProxyScanInconclusive::ScanFailed,
            Some(std::time::Duration::from_secs(119)),
            crate::services::scanner_service::proxy_rescan_budget(120),
        );
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("119"),
            "Retry-After must reflect the caller's actual remaining cooldown, \
             not a hardcoded constant"
        );
        let json = json_body(resp).await;
        assert_eq!(json["code"], serde_json::json!("RESCAN_SCAN_FAILED"));
        assert!(json.get("error").is_none());
        let message = json["message"].as_str().expect("message string");
        assert!(
            !message.to_lowercase().contains("grype") && !message.contains("simulated"),
            "the scan error must not be echoed into the response body: {message}"
        );
    }

    /// `BudgetExceeded` -> 503 `RESCAN_BUDGET_EXCEEDED`. `Retry-After` used to
    /// be hardcoded to the budget constant on this arm alone, which was
    /// backwards (#3455 review): by the time this response is actually built
    /// end-to-end, much of the cooldown has typically elapsed alongside the
    /// budget, so the caller passes `None`
    /// and this must NOT invite a wait the client doesn't need. A caller
    /// passing a genuine remaining duration gets exactly that value back
    /// instead, never the budget constant.
    #[tokio::test]
    async fn rescan_inconclusive_budget_exceeded_retry_after_reflects_actual_cooldown() {
        use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;

        let budget = crate::services::scanner_service::proxy_rescan_budget(120);
        let resp =
            rescan_inconclusive_response(ProxyScanInconclusive::BudgetExceeded, None, budget);
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .is_none(),
            "an elapsed cooldown must not advertise a wait the client doesn't need"
        );
        let json = json_body(resp).await;
        assert_eq!(json["code"], serde_json::json!("RESCAN_BUDGET_EXCEEDED"));
        assert!(json.get("error").is_none());
        assert!(
            json["message"]
                .as_str()
                .expect("message string")
                .contains(&budget.as_secs().to_string()),
            "the message names the budget this request ACTUALLY ran under \
             (derived, #3455 review F2); that's independent of Retry-After"
        );

        let resp = rescan_inconclusive_response(
            ProxyScanInconclusive::BudgetExceeded,
            Some(std::time::Duration::from_millis(3200)),
            budget,
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("4"),
            "when cooldown genuinely remains, Retry-After rounds up rather than \
             advertising an early retry or the 120s budget constant"
        );
    }

    /// DB-backed regression proving the actual endpoint discriminates, not
    /// just the pure response builder above. This is the genuine red -> green
    /// case for #3455: pre-fix, `proxy_scan_and_record` returned `None` for
    /// EVERY inconclusive cause and this handler's `.ok_or_else` turned that
    /// into one indistinguishable `AppError::ServiceUnavailable` -- so this
    /// test's `.expect` panics (not a compile error, not a setup failure)
    /// against that code, and passes once the handler discriminates.
    #[tokio::test]
    async fn rescan_with_no_scanner_configured_returns_discriminated_503() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let path = "simple/x/x-1.0.whl";
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;
        // `seed_cached_path` only inserts the catalog row; the handler also
        // reads the bytes back from storage at the SAME key it computed
        // (`proxy-cache/{repo_id}/{path}/__content__`), so the object must
        // actually exist there too or the handler 404s before it ever
        // reaches the scanner gate this test is probing.
        fx.state()
            .storage
            .put(
                &format!("proxy-cache/{}/{}/__content__", fx.repo_id, path),
                bytes::Bytes::from_static(b"stub cached bytes"),
            )
            .await
            .expect("seed cached bytes in storage");

        let result = call_rescan(fx.state(), &fx, path).await;

        let resp = result.expect(
            "an inconclusive rescan must be a built 503 Response (Ok(_)), not \
             an AppError -- the pre-#3455 handler propagated a single generic \
             AppError::ServiceUnavailable for every cause here",
        );
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let json = json_body(resp).await;
        assert_eq!(
            json["code"],
            serde_json::json!("NO_SCANNER_CONFIGURED"),
            "must name the specific cause, not a generic inconclusive message"
        );

        fx.cleanup(&[digest]).await;
    }

    /// An unreadable cached object is a pre-scan failure: it returns the
    /// canonical 404 and must not leave this repository's rescan slot
    /// claimed. The handler claims BEFORE the storage read (F1, #3455
    /// review: the claim is the only bound on in-flight scan buffers, see
    /// `rescan_rejected_by_cooldown_never_reads_the_cached_object`) and
    /// releases again when the read fails, so the observable invariant is:
    /// canonical 404, and an immediately-following rescan of the now-readable
    /// object is NOT throttled.
    ///
    /// `try_pool` preserves the DB-free local no-op convention. This test also
    /// refuses to skip under any CI environment, so a staging job that forgot
    /// `AK_TESTS_REQUIRE_DB=1` still fails loudly instead of fiction-greening
    /// this endpoint regression. The normal CI configuration sets that flag
    /// too, so either guard makes a missing database a hard failure.
    #[tokio::test]
    async fn rescan_missing_storage_object_does_not_consume_the_repository_slot() {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => panic!(
                "this CI regression requires Postgres; refusing to skip the \
                 missing-storage rescan-slot assertion"
            ),
            None => return,
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let path = "simple/x/x-1.0.whl";
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;

        let first = call_rescan(fx.state(), &fx, path).await;
        assert!(
            matches!(&first, Err(AppError::NotFound(message)) if message.as_str() == PROXY_PATH_NOT_FOUND_MSG),
            "a missing backing object must remain the canonical 404, got {first:?}"
        );

        // Make the same catalog entry readable, then immediately request the
        // same rescan. If the first 404 left its claim behind (claim without
        // the release on the unreadable-object path), this response is 429;
        // with claim-then-release it reaches the no-scanner arm instead.
        fx.state()
            .storage
            .put(
                &format!("proxy-cache/{}/{}/__content__", fx.repo_id, path),
                bytes::Bytes::from_static(b"stub cached bytes"),
            )
            .await
            .expect("seed cached bytes in storage for the retry");
        let second = call_rescan(fx.state(), &fx, path)
            .await
            .expect("the immediate retry must not be throttled");
        assert_eq!(
            second.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "the retry must reach scanner dispatch (no scanner), not receive 429"
        );
        let json = json_body(second).await;
        assert_eq!(json["code"], serde_json::json!("NO_SCANNER_CONFIGURED"));

        fx.cleanup(&[digest]).await;
    }

    /// A state whose scanner service is a mock CVE re-scanner with the given
    /// `rescan` behaviour and whose config is adjustable, with `fx`'s cached
    /// bytes for `path` seeded in storage. Shared by the endpoint-level
    /// budget/failure tests below so each carries only its own scenario.
    async fn scanner_state_for(
        fx: &ProxyScanFixture,
        rescan: crate::services::scanner_service::test_helpers::MockCveRescan,
        path: &str,
        mutate: impl FnOnce(&mut crate::config::Config),
    ) -> SharedState {
        use crate::services::scanner_service::test_helpers::VersionedCveScanner;

        let scanner = std::sync::Arc::new(VersionedCveScanner::new(Some("grype-test"), rescan))
            as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
        scanner_state_with(
            fx,
            vec![scanner],
            path,
            bytes::Bytes::from_static(b"stub cached bytes"),
            mutate,
        )
        .await
    }

    /// [`scanner_state_for`] with the scanners and the cached bytes chosen by
    /// the caller. A test that asserts on the verdict row must cache bytes of
    /// its own: the row is keyed on their digest, instance-wide.
    async fn scanner_state_with(
        fx: &ProxyScanFixture,
        scanners: Vec<std::sync::Arc<dyn crate::services::scanner_service::Scanner>>,
        path: &str,
        content: bytes::Bytes,
        mutate: impl FnOnce(&mut crate::config::Config),
    ) -> SharedState {
        use crate::api::handlers::test_db_helpers as tdh;

        let storage_path = fx.dir.to_string_lossy().to_string();
        let mut state = tdh::build_state_with(fx.pool.clone(), &storage_path, mutate);
        let svc = crate::services::scanner_service::ScannerService::new_for_test_with_scanners(
            fx.pool.clone(),
            scanners,
            state.storage.clone(),
            state.storage_registry.clone(),
            storage_path.clone(),
            format!("{storage_path}/scan-workspace"),
        );
        std::sync::Arc::get_mut(&mut state)
            .expect("fresh Arc from build_state_with, no other references yet")
            .set_scanner_service(std::sync::Arc::new(svc));

        state
            .storage
            .put(
                &format!("proxy-cache/{}/{}/__content__", fx.repo_id, path),
                content,
            )
            .await
            .expect("seed cached bytes in storage");
        state
    }

    /// GHSA-mvmh-g8wm-r3cp #9: a proxy rescan spends scanner time and
    /// rewrites a shared verdict, so it needs the repository `write` action.
    /// On a public remote a signed-in user with no grant used to pass the
    /// tenant gate alone, and so did a read-only member. A write member gets
    /// past the gate (here to the canonical not-found for an uncached path).
    #[tokio::test]
    async fn rescan_requires_the_repository_write_action_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        tdh::publish_repo(&pool, repo_id).await;
        let rescan = || {
            rescan_proxy_cached_path(
                State(tdh::build_state(
                    pool.clone(),
                    dir.to_string_lossy().as_ref(),
                )),
                Extension(Some(tdh::make_auth(user_id, &username))),
                Path(key.clone()),
                Json(ProxyRescanRequest {
                    path: "simple/nothing/nothing-1.0.tar.gz".to_string(),
                }),
            )
        };

        let no_grant = rescan().await;
        tdh::grant_repo_role(&pool, repo_id, user_id, "reader").await;
        let reader = rescan().await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let writer = rescan().await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(no_grant, Err(AppError::Authorization(_))),
            "no grant: {:?}",
            no_grant.map(|_| "ok")
        );
        assert!(
            matches!(reader, Err(AppError::Authorization(_))),
            "reader: {:?}",
            reader.map(|_| "ok")
        );
        assert!(
            matches!(writer, Err(AppError::NotFound(_))),
            "a write member must pass the gate: {:?}",
            writer.map(|_| "ok")
        );
    }

    /// Drive the rescan handler directly as `fx`'s member user.
    async fn call_rescan(
        state: SharedState,
        fx: &ProxyScanFixture,
        path: &str,
    ) -> Result<axum::response::Response> {
        let auth = crate::api::handlers::test_db_helpers::make_auth(fx.user_id, &fx.username);
        rescan_proxy_cached_path(
            State(state),
            Extension(Some(auth)),
            Path(fx.key.clone()),
            Json(ProxyRescanRequest {
                path: path.to_string(),
            }),
        )
        .await
    }

    /// F5 (#3455 review), endpoint-level: a scan that FAILS -- here in
    /// milliseconds, the misconfigured-scanner case that opened #3455 --
    /// answers `RESCAN_SCAN_FAILED` with a `Retry-After` capped at
    /// [`PROXY_RESCAN_FAILURE_COOLDOWN`] (30s), not the full 120s
    /// [`PROXY_RESCAN_COOLDOWN`] the claim originally took. The pure test
    /// above proves [`shorten_rescan_slot`] itself; this proves the handler's
    /// `ScanFailed` arm actually calls it.
    #[tokio::test]
    async fn rescan_scan_failure_caps_retry_after_at_the_failure_cooldown() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let path = "simple/x/x-1.0.whl";
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;

        let state = scanner_state_for(&fx, MockCveRescan::Error, path, |_| {}).await;
        let resp = call_rescan(state, &fx, path)
            .await
            .expect("a failed rescan is a built 503 Response, not an AppError");
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let retry_after: u64 = resp
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .expect("a failed scan keeps SOME cooldown, so Retry-After is set")
            .parse()
            .expect("Retry-After is whole seconds");
        assert!(
            (1..=PROXY_RESCAN_FAILURE_COOLDOWN.as_secs()).contains(&retry_after),
            "an instant scan failure must advertise at most the \
             {}s failure cooldown, not the full {}s window; got {retry_after}",
            PROXY_RESCAN_FAILURE_COOLDOWN.as_secs(),
            PROXY_RESCAN_COOLDOWN.as_secs(),
        );
        let json = json_body(resp).await;
        assert_eq!(json["code"], serde_json::json!("RESCAN_SCAN_FAILED"));

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;
    }

    /// F1 (#3455 review): the cooldown claim is the only thing bounding how
    /// many [`PROXY_SCAN_MAX_BYTES`](crate::services::scanner_service::PROXY_SCAN_MAX_BYTES)
    /// rescan buffers are in flight at once, so a rescan REJECTED by it must
    /// be rejected BEFORE the cached object is read or hashed. With the
    /// ordering reversed (read -> hash -> claim), 16 concurrent rescans of
    /// one 200 MiB cached object each buffered and hashed the full object
    /// just to receive their 429 -- measured live at 12.6-16.1s per rejected
    /// request and a 3.3 GiB RSS peak against 137 MiB idle, and on S3/GCS/
    /// Azure each rejection is also a full object GET.
    ///
    /// The in-memory storage double counts `get` calls, so this asserts the
    /// cost of a rejected request directly instead of inspecting source
    /// order: occupy the slot, rescan, and require 429 with ZERO storage
    /// reads.
    #[tokio::test]
    async fn rescan_rejected_by_cooldown_never_reads_the_cached_object() {
        use crate::api::handlers::test_db_helpers as tdh;
        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => panic!(
                "this CI regression requires Postgres; refusing to skip the \
                 throttled-rescan storage-read assertion"
            ),
            None => return,
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let path = "simple/x/x-1.0.whl";
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;

        // A state whose object store counts reads, with the cached bytes
        // genuinely present -- so under the reverted ordering this test still
        // reaches the claim (429) and only the read-count assertion goes red.
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        mem.objects.lock().expect("fresh MemStorage mutex").insert(
            format!("proxy-cache/{}/{}/__content__", fx.repo_id, path),
            bytes::Bytes::from_static(b"stub cached bytes"),
        );

        // Occupy the repository's slot, exactly as a just-served rescan
        // would have.
        assert!(claim_rescan_slot(fx.repo_id).is_ok());

        let resp = call_rescan(state, &fx, path)
            .await
            .expect("a throttled rescan is a built 429 Response, not an AppError");
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            mem.get_count(),
            0,
            "a rescan rejected by the cooldown must not read (let alone hash) \
             the cached object: the claim must run BEFORE the buffering it \
             exists to bound"
        );

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;
    }

    /// Pins the #3455 budget widening itself: without a real scanner run that
    /// takes LONGER than the inline download gate's 30s file budget but LESS
    /// than the rescan endpoint's own derived budget
    /// ([`proxy_rescan_budget`](crate::services::scanner_service::proxy_rescan_budget),
    /// 90s at the test config's 120s global timeout), every
    /// other test on this branch still passes if `rescan_proxy_cached_path`'s
    /// call at the bottom of this file is quietly narrowed back to the 30s
    /// file-gate budget -- the inline-gate tests exercise the gate, not this
    /// endpoint, and the pure builder tests above only echo the constant into
    /// a response they construct directly, never through the handler.
    ///
    /// Deliberately real, UNPAUSED wall-clock time rather than a paused tokio
    /// clock (#2974, Finding 2 of this same review): this handler does real
    /// Postgres I/O (repository/catalog lookups, `claim_rescan_slot`'s
    /// in-memory map notwithstanding) interleaved with the scan future, and
    /// pairing that with a paused virtual clock is the exact
    /// spurious-`PoolTimedOut` / silent-no-op hazard documented at
    /// `http_client.rs:884` and fixed for the inline-gate test elsewhere in
    /// this change. A ~32s real sleep is the honest price of proving this
    /// without touching the clock at all.
    ///
    /// Why this fails on a reverted budget: at 30s exactly, a hang of 32s
    /// exceeds the file-gate budget and `proxy_scan_and_record` returns
    /// `BudgetExceeded`, so the handler answers 503
    /// `RESCAN_BUDGET_EXCEEDED` and `result.expect("rescan must succeed...")`
    /// panics. Only the wider derived rescan budget (90s here) lets the 32s
    /// scan finish and the handler answer 200.
    #[tokio::test]
    async fn rescan_uses_its_own_wider_budget_not_the_inline_file_gate_budget() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let path = "simple/x/x-1.0.whl";
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;

        // Longer than PROXY_SCAN_INLINE_BUDGET (30s), shorter than the budget
        // the handler derives from the test config's 120s global timeout
        // (90s): the whole point of this test.
        let hang = std::time::Duration::from_secs(32);
        assert!(hang > crate::services::scanner_service::PROXY_SCAN_INLINE_BUDGET);
        assert!(hang < crate::services::scanner_service::proxy_rescan_budget(120));
        let state = scanner_state_for(&fx, MockCveRescan::Hang(hang), path, |_| {}).await;

        let result = call_rescan(state, &fx, path).await;

        let resp = result.expect("rescan handler must return a built Response");
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "a 32s scan must SUCCEED under the 120s rescan budget; a 503 here \
             means the handler is passing something narrower than \
             the derived rescan budget (the #3455 regression this test pins)"
        );

        fx.cleanup(&[digest]).await;
    }

    /// F2 (#3455 review): `RESCAN_BUDGET_EXCEEDED` must be REACHABLE in a
    /// deployed instance. The rescan route is not exempt from the router-wide
    /// request timeout (`conditional_request_timeout`; `is_byte_transfer_path`
    /// exempts only artifact byte transfers), and that outer clock starts at
    /// request arrival -- before auth, the repository/catalog lookups, the
    /// cached-object read and the SHA-256 -- while the scan budget's clock
    /// starts after all of them. A budget >= the outer timeout therefore
    /// always loses the race: the backstop answers first with the
    /// undifferentiated `SERVICE_UNAVAILABLE` "request timed out" 503 this
    /// endpoint exists to replace, no verdict is recorded, and the slot stays
    /// claimed. Proven live with `GLOBAL_REQUEST_TIMEOUT_SECS=5` against the
    /// then-hardcoded 120s budget.
    ///
    /// This test therefore goes THROUGH THE ROUTER (`create_router`), timeout
    /// layer included -- the direct-handler budget test above structurally
    /// cannot see that layer. With a 12s outer timeout the derived budget is
    /// 9s; a 30s hanging scan must yield the discriminated
    /// `RESCAN_BUDGET_EXCEEDED` body, naming the derived budget, before the
    /// outer backstop fires. Against a budget hardcoded back to 120s the
    /// backstop wins instead and the body carries the generic
    /// `SERVICE_UNAVAILABLE` code, failing the assertion below.
    #[tokio::test]
    async fn rescan_budget_exceeded_is_reachable_through_the_router_timeout() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => panic!(
                "this CI regression requires Postgres; refusing to skip the \
                 budget-vs-router-timeout reachability assertion"
            ),
            None => return,
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let path = "simple/x/x-1.0.whl";
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;

        let outer_timeout_secs = 12u64;
        let budget = crate::services::scanner_service::proxy_rescan_budget(outer_timeout_secs);
        assert!(
            budget < std::time::Duration::from_secs(outer_timeout_secs),
            "precondition: the derived budget must fit inside the outer timeout"
        );
        // Hangs past BOTH clocks, so whichever fires first decides the body.
        let hang = std::time::Duration::from_secs(30);
        let state = scanner_state_for(&fx, MockCveRescan::Hang(hang), path, |config| {
            config.global_request_timeout_secs = outer_timeout_secs;
        })
        .await;

        let bearer = tdh::bearer_for(&state, fx.user_id).await;
        let app = crate::api::routes::create_router(state);
        let mut request = tdh::post(
            format!(
                "/api/v1/repositories/{}/security/proxy-scans/rescan",
                fx.key
            ),
            "application/json",
            bytes::Bytes::from(
                serde_json::to_vec(&serde_json::json!({ "path": path })).expect("serialize body"),
            ),
        );
        request.headers_mut().insert(
            "authorization",
            bearer
                .parse::<axum::http::HeaderValue>()
                .expect("valid bearer header"),
        );

        let (status, body) = tdh::send(app, request).await;
        assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(
            json["code"],
            serde_json::json!("RESCAN_BUDGET_EXCEEDED"),
            "through the real router the budget must expire BEFORE the outer \
             request timeout: the generic backstop body here means the outer \
             clock won and RESCAN_BUDGET_EXCEEDED is dead code (got {json})"
        );
        assert!(
            json["message"]
                .as_str()
                .expect("message string")
                .contains(&budget.as_secs().to_string()),
            "the body must name the budget the request ACTUALLY ran under: {json}"
        );

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;
    }

    // -----------------------------------------------------------------------
    // #3396: what a rescan may record over a stored verdict -- DB-backed
    // -----------------------------------------------------------------------

    /// Seed a cached object at `path` holding `content`, and the verdict the
    /// inline gate recorded for it. Returns the content digest.
    #[allow(clippy::too_many_arguments)]
    async fn seed_cached_verdict_3396(
        fx: &ProxyScanFixture,
        path: &str,
        content: &bytes::Bytes,
        content_type: Option<&str>,
        verdict: &str,
        components_cataloged: Option<i32>,
        pin: Option<&str>,
    ) -> String {
        let digest = crate::api::handlers::proxy_helpers::sha256_hex(content);
        seed_cached_path(
            &fx.pool,
            fx.repo_id,
            path,
            Some(&digest),
            chrono::Utc::now(),
        )
        .await;
        sqlx::query(
            "UPDATE proxy_cache_artifacts SET content_type = $3, size_bytes = $4 \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(fx.repo_id)
        .bind(path)
        .bind(content_type)
        .bind(content.len() as i64)
        .execute(&fx.pool)
        .await
        .expect("set cached content type");
        let vulnerable = verdict == PROXY_STATE_VULNERABLE;
        crate::services::proxy_scan_service::ProxyScanService::new(fx.pool.clone())
            .record_verdict_with_catalog(
                &digest,
                crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                verdict,
                i32::from(vulnerable),
                i32::from(vulnerable),
                0,
                0,
                0,
                vulnerable.then_some("critical"),
                Some("grype-test"),
                Some(fx.repo_id),
                components_cataloged,
                pin,
            )
            .await
            .expect("seed the stored verdict");
        digest
    }

    /// The stored verdict token for `digest`.
    async fn stored_verdict_3396(pool: &PgPool, digest: &str) -> String {
        crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
            .lookup_verdict(digest, crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
            .await
            .expect("read the stored verdict")
            .expect("a stored verdict")
            .verdict
    }

    /// What the proxy gate does with a pull of `content` under `action`:
    /// the `X-AK-Scan` value it serves with, or the refusal status.
    #[allow(clippy::too_many_arguments)]
    async fn gate_pull_3396(
        state: &SharedState,
        fx: &ProxyScanFixture,
        filename: &str,
        version: Option<&str>,
        digest: &str,
        content: &bytes::Bytes,
        action: crate::services::proxy_scan_service::ProxyScanAction,
        identity: crate::api::handlers::proxy_helpers::ProxyScanIdentity,
    ) -> String {
        gate_cached_pull_3396(
            state, fx, filename, None, version, digest, content, action, identity,
        )
        .await
    }

    /// [`gate_pull_3396`] for bytes proxy-cached at `cache_path`, which the
    /// durable scan queue can read back.
    #[allow(clippy::too_many_arguments)]
    async fn gate_cached_pull_3396(
        state: &SharedState,
        fx: &ProxyScanFixture,
        filename: &str,
        cache_path: Option<&str>,
        version: Option<&str>,
        digest: &str,
        content: &bytes::Bytes,
        action: crate::services::proxy_scan_service::ProxyScanAction,
        identity: crate::api::handlers::proxy_helpers::ProxyScanIdentity,
    ) -> String {
        use crate::api::handlers::proxy_helpers::{
            gate_proxy_scan_serve, proxy_synthetic_artifact, ProxyScanMode, ProxyScanServeOutcome,
        };
        let synthetic = proxy_synthetic_artifact(
            fx.repo_id,
            filename,
            digest,
            content.len() as i64,
            version.map(str::to_string),
            "application/octet-stream",
        );
        match gate_proxy_scan_serve(
            state,
            fx.repo_id,
            filename,
            digest,
            cache_path,
            synthetic,
            content,
            action,
            crate::services::proxy_scan_service::ProxySeverityGate::Threshold(
                crate::models::security::Severity::High,
            ),
            identity,
            ProxyScanMode::File,
        )
        .await
        {
            ProxyScanServeOutcome::Serve(served) => served.header_value().to_string(),
            ProxyScanServeOutcome::Deny(resp) => resp.status().as_u16().to_string(),
        }
    }

    /// #5231: the verdict row for `digest`, polled for up to `within` while a
    /// scan with no request waiting on it finishes.
    async fn verdict_lands_5231(
        pool: &PgPool,
        digest: &str,
        within: std::time::Duration,
    ) -> Option<String> {
        let pss = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone());
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let row = pss
                .lookup_verdict(digest, crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
                .await
                .expect("read the verdict");
            if let Some(row) = row {
                return Some(row.verdict);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// #5231: a state whose scanner behaves as `rescan`, the fixture repository,
    /// and bytes of their own, so the verdict row is this test's alone.
    async fn scan_state_5231(
        pool: &PgPool,
        rescan: crate::services::scanner_service::test_helpers::MockCveRescan,
        mutate: impl FnOnce(&mut crate::config::Config),
    ) -> (
        SharedState,
        ProxyScanFixture,
        bytes::Bytes,
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use crate::services::scanner_service::test_helpers::VersionedCveScanner;
        let fx = ProxyScanFixture::with_format(pool.clone(), "npm").await;
        let content = bytes::Bytes::from(format!("npm tarball {}", Uuid::new_v4()));
        let digest = crate::api::handlers::proxy_helpers::sha256_hex(&content);
        let (scanner, scans) = VersionedCveScanner::counting(Some("grype-test"), rescan);
        let state = scanner_state_with(
            &fx,
            vec![std::sync::Arc::new(scanner)],
            "pkg/-/pkg-1.0.0.tgz",
            content.clone(),
            mutate,
        )
        .await;
        (state, fx, content, digest, scans)
    }

    /// #5231: a scan that waits in the queue for longer than the budget, and
    /// then runs quickly, serves. The budget used to be spent in the queue, so
    /// this answered `423` with the scan never having started. Every scan
    /// permit is held for 32 real seconds: no paused clock next to a database
    /// pool (see `http_client.rs:884`).
    #[tokio::test]
    async fn a_scan_queued_past_the_budget_still_serves_under_fail_closed_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::{
            hold_all_scan_permits, MockCveRescan,
        };

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) =
            scan_state_5231(&pool, MockCveRescan::Clean, |_| {}).await;

        let permits = hold_all_scan_permits().await;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(32)).await;
            drop(permits);
        });

        let pull = gate_pull_3396(
            &state,
            &fx,
            "pkg-1.0.0.tgz",
            None,
            &digest,
            &content,
            ProxyScanAction::FailClosed,
            ProxyScanIdentity::NotApplicable,
        )
        .await;
        assert_eq!(pull, "clean", "time in the queue must not spend the budget");
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        fx.cleanup(&[digest]).await;
    }

    /// #5231: a scan that runs over the budget is still refused, with no bytes
    /// served, and is not killed: it records its verdict and the retry gets that
    /// verdict, without scanning again.
    #[tokio::test]
    async fn an_over_budget_scan_is_refused_and_a_retry_finds_its_verdict_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) = scan_state_5231(
            &pool,
            // Cataloged: a clean verdict that graded nothing is not reused
            // under fail_closed, and this one has to be.
            MockCveRescan::HangThen(
                std::time::Duration::from_secs(32),
                &MockCveRescan::Cataloged("pkg", "1.0.0"),
            ),
            |_| {},
        )
        .await;
        let pull = || {
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        };

        assert_eq!(pull().await, "423", "over budget stays refused");
        assert_eq!(
            verdict_lands_5231(&pool, &digest, std::time::Duration::from_secs(15))
                .await
                .as_deref(),
            Some("clean"),
            "the scan must finish after its request gave up"
        );
        assert_eq!(pull().await, "clean");
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231: the verdict a late scan lands is enforced. A file found vulnerable
    /// after its first request gave up is `423` and then `403`, never served.
    #[tokio::test]
    async fn a_late_vulnerable_verdict_blocks_the_retry_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, _scans) = scan_state_5231(
            &pool,
            MockCveRescan::HangThen(
                std::time::Duration::from_secs(32),
                &MockCveRescan::Vulnerable,
            ),
            |_| {},
        )
        .await;
        let pull = || {
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        };

        assert_eq!(pull().await, "423");
        assert_eq!(
            verdict_lands_5231(&pool, &digest, std::time::Duration::from_secs(15))
                .await
                .as_deref(),
            Some("vulnerable"),
        );
        assert_eq!(pull().await, "403");
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231: under `record_only` the pull is answered at once and a scan queued
    /// past the budget still records a verdict. It used to be dropped from the
    /// queue, which left most of a first install with no verdict.
    #[tokio::test]
    async fn a_record_only_scan_queued_past_the_budget_records_a_verdict_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::{
            hold_all_scan_permits, MockCveRescan,
        };

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) =
            scan_state_5231(&pool, MockCveRescan::Clean, |_| {}).await;

        let permits = hold_all_scan_permits().await;
        let started = std::time::Instant::now();
        let pull = gate_pull_3396(
            &state,
            &fx,
            "pkg-1.0.0.tgz",
            None,
            &digest,
            &content,
            ProxyScanAction::RecordOnly,
            ProxyScanIdentity::NotApplicable,
        )
        .await;
        assert_eq!(pull, "pending");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "record_only must not hold the response for the scan"
        );

        tokio::time::sleep(std::time::Duration::from_secs(32)).await;
        drop(permits);
        assert_eq!(
            verdict_lands_5231(&pool, &digest, std::time::Duration::from_secs(15))
                .await
                .as_deref(),
            Some("clean"),
        );
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231: two requests for one file share one scan, which is what keeps
    /// client retries from stacking scans of the same bytes.
    #[tokio::test]
    async fn concurrent_pulls_of_one_file_share_one_scan_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) = scan_state_5231(
            &pool,
            MockCveRescan::Hang(std::time::Duration::from_secs(2)),
            |_| {},
        )
        .await;
        let pull = || {
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        };

        let (first, second) = tokio::join!(pull(), pull());
        assert_eq!((first.as_str(), second.as_str()), ("clean", "clean"));
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231: the queue wait has a bound of its own (`AK_PROXY_SCAN_QUEUE_WAIT_SECS`).
    /// Past it the request is refused, and the scan keeps its place in the queue
    /// for the retry.
    #[tokio::test]
    async fn a_request_stops_waiting_for_the_queue_and_the_scan_keeps_its_place_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::{
            hold_all_scan_permits, MockCveRescan,
        };

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, _scans) =
            scan_state_5231(&pool, MockCveRescan::Clean, |config| {
                config.proxy_scan_queue_wait_secs = 1;
            })
            .await;
        let pull = || {
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        };

        let permits = hold_all_scan_permits().await;
        let started = std::time::Instant::now();
        assert_eq!(pull().await, "423");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the queue wait is bounded by its setting, took {:?}",
            started.elapsed()
        );
        drop(permits);

        assert_eq!(
            verdict_lands_5231(&pool, &digest, std::time::Duration::from_secs(15))
                .await
                .as_deref(),
            Some("clean"),
        );
        assert_eq!(pull().await, "clean");
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231 review: a client that aborts leaves nothing queued for long. A
    /// `fail_closed` scan nobody waits on leaves the queue after the grace
    /// period, and never runs.
    #[tokio::test]
    async fn an_aborted_request_does_not_leave_its_scan_queued_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::{
            hold_all_scan_permits, MockCveRescan,
        };

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) =
            scan_state_5231(&pool, MockCveRescan::Clean, |_| {}).await;
        let permits = hold_all_scan_permits().await;

        let aborted = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            ),
        )
        .await;
        assert!(
            aborted.is_err(),
            "the request is still waiting when dropped"
        );

        tokio::time::sleep(std::time::Duration::from_secs(32)).await;
        drop(permits);
        assert_eq!(
            verdict_lands_5231(&pool, &digest, std::time::Duration::from_secs(3)).await,
            None,
            "the abandoned scan must have left the queue"
        );
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 0);
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231 review: one repository filling its share of the table does not
    /// refuse another repository's scans.
    #[tokio::test]
    async fn one_repository_cannot_exhaust_the_scan_table_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::{
            hold_all_scan_permits, MockCveRescan,
        };

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state_a, fx_a, _, _, _) = scan_state_5231(&pool, MockCveRescan::Clean, |_| {}).await;
        let (state_b, fx_b, content_b, digest_b, _) =
            scan_state_5231(&pool, MockCveRescan::Clean, |_| {}).await;
        let permits = hold_all_scan_permits().await;

        let mut filler = Vec::new();
        for n in 0..1100 {
            let content = bytes::Bytes::from(format!("filler {n} {}", Uuid::new_v4()));
            let digest = crate::api::handlers::proxy_helpers::sha256_hex(&content);
            let served = gate_pull_3396(
                &state_a,
                &fx_a,
                &format!("filler-{n}.tgz"),
                None,
                &digest,
                &content,
                ProxyScanAction::RecordOnly,
                ProxyScanIdentity::NotApplicable,
            )
            .await;
            assert_eq!(served, "pending");
            filler.push(digest);
        }

        let served = gate_pull_3396(
            &state_b,
            &fx_b,
            "pkg-1.0.0.tgz",
            None,
            &digest_b,
            &content_b,
            ProxyScanAction::RecordOnly,
            ProxyScanIdentity::NotApplicable,
        )
        .await;
        assert_eq!(served, "pending");
        drop(permits);
        assert_eq!(
            verdict_lands_5231(&pool, &digest_b, std::time::Duration::from_secs(60))
                .await
                .as_deref(),
            Some("clean"),
            "the other repository's scan must have got a place in the table"
        );
        fx_a.cleanup(&filler).await;
        fx_b.cleanup(std::slice::from_ref(&digest_b)).await;
    }

    /// #5231 review: a request is answered inside three quarters of the router's
    /// timeout however short it is, so the client gets the `423` and not the
    /// router's undifferentiated 503.
    #[tokio::test]
    async fn a_short_request_timeout_still_gets_a_423_in_time_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, _) = scan_state_5231(
            &pool,
            MockCveRescan::Hang(std::time::Duration::from_secs(40)),
            |config| config.global_request_timeout_secs = 20,
        )
        .await;
        let started = std::time::Instant::now();
        let pull = gate_pull_3396(
            &state,
            &fx,
            "pkg-1.0.0.tgz",
            None,
            &digest,
            &content,
            ProxyScanAction::FailClosed,
            ProxyScanIdentity::NotApplicable,
        )
        .await;
        assert_eq!(pull, "423");
        assert!(
            started.elapsed() <= std::time::Duration::from_secs(16),
            "took {:?}",
            started.elapsed()
        );
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231 review: time the request already spent (the upstream fetch) counts.
    /// The router's clock has been running since the request arrived.
    #[tokio::test]
    async fn the_wait_uses_what_is_left_of_the_request_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::proxy_scan_inflight::REQUEST_ANSWER_BY;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, _) = scan_state_5231(
            &pool,
            MockCveRescan::Hang(std::time::Duration::from_secs(10)),
            |_| {},
        )
        .await;
        let started = std::time::Instant::now();
        let answer_by = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let pull = REQUEST_ANSWER_BY
            .scope(
                answer_by,
                gate_pull_3396(
                    &state,
                    &fx,
                    "pkg-1.0.0.tgz",
                    None,
                    &digest,
                    &content,
                    ProxyScanAction::FailClosed,
                    ProxyScanIdentity::NotApplicable,
                ),
            )
            .await;
        assert_eq!(pull, "423");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231 review: requests for one file do not pile up behind its scan. Each
    /// holds a router slot and a buffer of its own, so past the bound they are
    /// answered `423` at once.
    #[tokio::test]
    async fn requests_joining_one_scan_are_bounded_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) = scan_state_5231(
            &pool,
            MockCveRescan::Hang(std::time::Duration::from_secs(3)),
            |_| {},
        )
        .await;
        let pulls = (0..20).map(|_| {
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        });
        let answers = futures::future::join_all(pulls).await;
        let served = answers.iter().filter(|a| a.as_str() == "clean").count();
        let refused = answers.iter().filter(|a| a.as_str() == "423").count();
        assert_eq!((served, refused), (16, 4), "{answers:?}");
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231 review: a verdict recorded while a background scan ran is not
    /// overwritten by it, so a clean scan cannot undo a vulnerable verdict. The
    /// request refused meanwhile finds the newer verdict on its retry.
    #[tokio::test]
    async fn a_background_scan_does_not_overwrite_a_newer_verdict_5231() {
        use crate::api::handlers::proxy_helpers::{ProxyScanIdentity, PROXY_SCAN_TYPE};
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::{ProxyScanAction, ProxyScanService};
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, _) = scan_state_5231(
            &pool,
            MockCveRescan::HangThen(
                std::time::Duration::from_secs(3),
                &MockCveRescan::Cataloged("pkg", "1.0.0"),
            ),
            |_| {},
        )
        .await;
        let pull = || {
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        };
        let pss = ProxyScanService::new(pool.clone());
        let newer = async {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            pss.record_verdict_with_catalog(
                &digest,
                PROXY_SCAN_TYPE,
                "vulnerable",
                1,
                1,
                0,
                0,
                0,
                Some("critical"),
                Some("grype-test"),
                Some(fx.repo_id),
                Some(3),
                None,
            )
            .await
            .expect("record the newer verdict");
        };
        let (first, ()) = tokio::join!(pull(), newer);
        assert_eq!(first, "423", "the scan's verdict was not recorded");
        let row = pss
            .lookup_verdict(&digest, PROXY_SCAN_TYPE)
            .await
            .expect("read")
            .expect("a verdict");
        assert_eq!(row.verdict, "vulnerable");
        assert_eq!(pull().await, "403");
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// Reports one version until its scan has run, then another: the vulnerability
    /// database changing under a running scan (#5231 review).
    struct VersionChangesDuringScan(std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl crate::services::scanner_service::Scanner for VersionChangesDuringScan {
        fn name(&self) -> &str {
            "version-changes-during-scan"
        }
        fn scan_type(&self) -> &str {
            "grype"
        }
        fn is_cve_authoritative(&self) -> bool {
            true
        }
        async fn version(&self) -> Option<String> {
            Some(if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                "grype-new".to_string()
            } else {
                "grype-old".to_string()
            })
        }
        async fn scan(
            &self,
            _: &crate::models::artifact::Artifact,
            _: Option<&crate::models::artifact::ArtifactMetadata>,
            _: &bytes::Bytes,
        ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(crate::services::scanner_service::ScanOutput::default())
        }
    }

    /// #5231 review: a verdict records the version the scan ran with, so a
    /// database update during the scan makes the next pull scan again.
    #[tokio::test]
    async fn a_verdict_records_the_version_its_scan_ran_with_5231() {
        use crate::api::handlers::proxy_helpers::{ProxyScanIdentity, PROXY_SCAN_TYPE};
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::{ProxyScanAction, ProxyScanService};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "npm").await;
        let content = bytes::Bytes::from(format!("npm tarball {}", Uuid::new_v4()));
        let digest = crate::api::handlers::proxy_helpers::sha256_hex(&content);
        let state = scanner_state_with(
            &fx,
            vec![std::sync::Arc::new(VersionChangesDuringScan(
                std::sync::atomic::AtomicBool::new(false),
            ))],
            "pkg/-/pkg-1.0.0.tgz",
            content.clone(),
            |_| {},
        )
        .await;
        let pull = gate_pull_3396(
            &state,
            &fx,
            "pkg-1.0.0.tgz",
            None,
            &digest,
            &content,
            ProxyScanAction::FailClosed,
            ProxyScanIdentity::NotApplicable,
        )
        .await;
        assert_eq!(pull, "clean");
        let row = ProxyScanService::new(pool.clone())
            .lookup_verdict(&digest, PROXY_SCAN_TYPE)
            .await
            .expect("read")
            .expect("a verdict");
        assert_eq!(row.scanner_version.as_deref(), Some("grype-old"));
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// Finds one CVE of the given severity in an archive it could not fully read.
    struct PartlyReads(crate::models::security::Severity);

    #[async_trait::async_trait]
    impl crate::services::scanner_service::Scanner for PartlyReads {
        fn name(&self) -> &str {
            "partly-reads"
        }
        fn scan_type(&self) -> &str {
            "grype"
        }
        fn is_cve_authoritative(&self) -> bool {
            true
        }
        async fn version(&self) -> Option<String> {
            Some("grype-0.84.1+db-2026-12-02".to_string())
        }
        async fn scan(
            &self,
            _: &crate::models::artifact::Artifact,
            _: Option<&crate::models::artifact::ArtifactMetadata>,
            _: &bytes::Bytes,
        ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
            Ok(crate::services::scanner_service::ScanOutput {
                findings: vec![crate::models::security::RawFinding {
                    severity: self.0,
                    title: "partly read".to_string(),
                    description: None,
                    cve_id: Some("CVE-2026-0002".to_string()),
                    affected_component: Some("pkg".to_string()),
                    affected_version: Some("1.0.0".to_string()),
                    fixed_version: None,
                    source: Some("grype".to_string()),
                    source_url: None,
                    finding_class: crate::models::security::FindingClass::Vulnerability,
                }],
                scan_completeness:
                    crate::services::scanner_service::ScanCompleteness::ArchiveUnread,
                ..Default::default()
            })
        }
    }

    /// After a vulnerability-database update, a scan that did not read the whole
    /// archive does not lower a verdict that still blocks: neither the re-grade
    /// a `fail_open` pull starts, nor the scan of a `fail_closed` pull, which has
    /// no grace period by default. Once the gate no longer answers from the
    /// stored verdict, the new one is recorded: an old `critical` must not keep
    /// a package that is still `high` served as pending.
    #[tokio::test]
    async fn a_partly_read_scan_never_lowers_a_verdict_that_still_blocks() {
        use crate::api::handlers::proxy_helpers::{
            proxy_scan_and_record, proxy_synthetic_artifact, sha256_hex, ProxyScanIdentity,
            ProxyScanMode, PROXY_SCAN_TYPE,
        };
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::security::Severity::{Critical, High, Low};
        use crate::services::proxy_scan_service::{
            set_db_grace_for_test, DbUpdateGrace, GraceWindow, ProxyScanAction, ProxyScanService,
        };

        const LIVE: &str = "grype-0.84.1+db-2026-12-02";
        const PREVIOUS: &str = "grype-0.84.1+db-2026-12-01";
        const EXPIRED: &str = "grype-0.83.0+db-2026-11-01";
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        set_db_grace_for_test(DbUpdateGrace {
            live: LIVE.to_string(),
            previous: Some(PREVIOUS.to_string()),
            serving: GraceWindow::new(
                chrono::Utc::now(),
                chrono::Duration::hours(1),
                chrono::Duration::hours(6),
            ),
            fail_closed: None,
            newer: Vec::new(),
        });
        let pss = ProxyScanService::new(pool.clone());
        let mut wrong = Vec::new();
        // The stored verdict, what the scan finds, the row afterwards, and what
        // a `fail_open` pull with a `high` threshold then gets.
        for (stored, version, found, row_after, pull_after) in [
            ("high", PREVIOUS, Low, "high", "403"),
            ("critical", PREVIOUS, High, "critical", "403"),
            ("high", PREVIOUS, Critical, "unread:critical", "403"),
            ("high", EXPIRED, Low, "unread:low", "pending"),
            ("critical", EXPIRED, High, "unread:high", "403"),
        ] {
            for regrade in [true, false] {
                let fx = ProxyScanFixture::with_format(pool.clone(), "npm").await;
                let content = bytes::Bytes::from(format!("npm tarball {}", Uuid::new_v4()));
                let digest = sha256_hex(&content);
                let state = scanner_state_with(
                    &fx,
                    vec![std::sync::Arc::new(PartlyReads(found))],
                    "pkg/-/pkg-1.0.0.tgz",
                    content.clone(),
                    |_| {},
                )
                .await;
                pss.record_verdict_with_catalog(
                    &digest,
                    PROXY_SCAN_TYPE,
                    "vulnerable",
                    1,
                    i32::from(stored == "critical"),
                    i32::from(stored == "high"),
                    0,
                    0,
                    Some(stored),
                    Some(version),
                    Some(fx.repo_id),
                    Some(3),
                    None,
                )
                .await
                .expect("seed the stored verdict");
                let pull = |action| {
                    gate_pull_3396(
                        &state,
                        &fx,
                        "pkg-1.0.0.tgz",
                        None,
                        &digest,
                        &content,
                        action,
                        ProxyScanIdentity::NotApplicable,
                    )
                };
                if regrade {
                    // What the re-grade runs, awaited here.
                    let synthetic = proxy_synthetic_artifact(
                        fx.repo_id,
                        "pkg-1.0.0.tgz",
                        &digest,
                        content.len() as i64,
                        None,
                        "application/octet-stream",
                    );
                    let _ = proxy_scan_and_record(
                        &state,
                        fx.repo_id,
                        &digest,
                        &synthetic,
                        &content,
                        None,
                        &ProxyScanMode::File,
                        std::time::Duration::from_secs(30),
                    )
                    .await;
                } else {
                    let _ = pull(ProxyScanAction::FailClosed).await;
                }
                let row = pss
                    .lookup_verdict(&digest, PROXY_SCAN_TYPE)
                    .await
                    .expect("read")
                    .expect("a verdict");
                let served = pull(ProxyScanAction::FailOpen).await;
                if (row.max_severity.as_deref(), served.as_str()) != (Some(row_after), pull_after) {
                    wrong.push(format!(
                        "{stored} of {version}, found {found:?}, regrade {regrade}: \
                         stored {:?}, then {served}",
                        row.max_severity
                    ));
                }
                fx.cleanup(std::slice::from_ref(&digest)).await;
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// [`PartlyReads`], and another replica stores `clean` while it runs.
    struct PartlyReadsWhileReplaced {
        pool: PgPool,
        digest: String,
    }

    #[async_trait::async_trait]
    impl crate::services::scanner_service::Scanner for PartlyReadsWhileReplaced {
        fn name(&self) -> &str {
            "partly-reads-while-replaced"
        }
        fn scan_type(&self) -> &str {
            "grype"
        }
        fn is_cve_authoritative(&self) -> bool {
            true
        }
        async fn version(&self) -> Option<String> {
            Some("grype-0.84.1+db-2026-12-02".to_string())
        }
        async fn scan(
            &self,
            artifact: &crate::models::artifact::Artifact,
            metadata: Option<&crate::models::artifact::ArtifactMetadata>,
            content: &bytes::Bytes,
        ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
            crate::services::proxy_scan_service::ProxyScanService::new(self.pool.clone())
                .record_verdict_with_catalog(
                    &self.digest,
                    crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                    "clean",
                    0,
                    0,
                    0,
                    0,
                    0,
                    None,
                    Some("grype-0.84.1+db-2026-12-02"),
                    None,
                    Some(1),
                    None,
                )
                .await?;
            PartlyReads(crate::models::security::Severity::High)
                .scan(artifact, metadata, content)
                .await
        }
    }

    /// A partly read scan is not refused for a stored verdict that was replaced
    /// while it ran. An old replica stored `clean` over a `critical` that still
    /// blocked; the `high` this scan found must replace that `clean`.
    #[tokio::test]
    async fn a_partly_read_scan_is_not_refused_for_a_verdict_that_is_gone() {
        use crate::api::handlers::proxy_helpers::{
            proxy_scan_and_record, proxy_synthetic_artifact, sha256_hex, ProxyScanMode,
            PROXY_SCAN_TYPE,
        };
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "npm").await;
        let content = bytes::Bytes::from(format!("npm tarball {}", Uuid::new_v4()));
        let digest = sha256_hex(&content);
        let scanner = PartlyReadsWhileReplaced {
            pool: pool.clone(),
            digest: digest.clone(),
        };
        let state = scanner_state_with(
            &fx,
            vec![std::sync::Arc::new(scanner)],
            "pkg/-/pkg-1.0.0.tgz",
            content.clone(),
            |_| {},
        )
        .await;
        let pss = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone());
        pss.record_verdict_with_catalog(
            &digest,
            PROXY_SCAN_TYPE,
            "vulnerable",
            1,
            1,
            0,
            0,
            0,
            Some("critical"),
            Some("grype-0.84.1+db-2026-12-02"),
            Some(fx.repo_id),
            Some(3),
            None,
        )
        .await
        .expect("seed the stored verdict");
        let synthetic = proxy_synthetic_artifact(
            fx.repo_id,
            "pkg-1.0.0.tgz",
            &digest,
            content.len() as i64,
            None,
            "application/octet-stream",
        );
        let outcome = proxy_scan_and_record(
            &state,
            fx.repo_id,
            &digest,
            &synthetic,
            &content,
            None,
            &ProxyScanMode::File,
            std::time::Duration::from_secs(30),
        )
        .await;
        let row = pss
            .lookup_verdict(&digest, PROXY_SCAN_TYPE)
            .await
            .expect("read")
            .expect("a verdict");
        fx.cleanup(std::slice::from_ref(&digest)).await;

        assert_eq!(
            (row.verdict.as_str(), row.max_severity.as_deref()),
            ("vulnerable", Some("unread:high")),
            "{:?}",
            outcome.map(|v| v.max_severity)
        );
    }

    /// #5231 review: a request is answered once the verdict is durable, and the
    /// scan's permit is free by then, even if the CVE detail is slow to write.
    #[tokio::test]
    async fn a_slow_detail_write_holds_neither_the_answer_nor_the_permit_5231() {
        use crate::api::handlers::proxy_helpers::{ProxyScanIdentity, PROXY_SCAN_TYPE};
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::{ProxyScanAction, ProxyScanService};
        use crate::services::scanner_service::test_helpers::{
            hold_all_scan_permits, MockCveRescan,
        };

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, _) =
            scan_state_5231(&pool, MockCveRescan::Vulnerable, |_| {}).await;

        let mut blocker = pool.begin().await.expect("begin");
        sqlx::query("LOCK TABLE proxy_scan_findings IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .expect("lock");

        let pull = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            gate_pull_3396(
                &state,
                &fx,
                "pkg-1.0.0.tgz",
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            ),
        )
        .await;
        let permits =
            tokio::time::timeout(std::time::Duration::from_secs(2), hold_all_scan_permits()).await;
        blocker.rollback().await.expect("rollback");
        assert_eq!(
            pull.ok().as_deref(),
            Some("403"),
            "answered from the verdict"
        );
        assert!(permits.is_ok(), "the permit is released before the writes");
        drop(permits);

        let pss = ProxyScanService::new(pool.clone());
        let mut findings = 0;
        for _ in 0..50 {
            findings = pss
                .fetch_findings(&digest, PROXY_SCAN_TYPE, 50)
                .await
                .expect("read findings")
                .len();
            if findings > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(findings, 1, "the detail still lands");
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #5231 review: one digest served under two names is two scans, so bytes
    /// cannot join a scan that grades them as something else.
    #[tokio::test]
    async fn one_digest_under_two_file_names_is_two_scans_5231() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::MockCveRescan;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, fx, content, digest, scans) = scan_state_5231(
            &pool,
            MockCveRescan::Hang(std::time::Duration::from_secs(2)),
            |_| {},
        )
        .await;
        let pull = |name: &'static str| {
            gate_pull_3396(
                &state,
                &fx,
                name,
                None,
                &digest,
                &content,
                ProxyScanAction::FailClosed,
                ProxyScanIdentity::NotApplicable,
            )
        };
        let _ = tokio::join!(pull("pkg-1.0.0.tgz"), pull("pkg-1.0.0.whl"));
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 2);
        fx.cleanup(std::slice::from_ref(&digest)).await;
    }

    /// #3396: a fail_closed npm remote holds a `vulnerable` verdict for a
    /// tarball. A rescan of that tarball cannot pin it, and the engine
    /// catalogs nothing and finds nothing. The rescan is inconclusive (503
    /// `RESCAN_SCAN_FAILED`), the stored verdict stays `vulnerable`, and the
    /// next fail_closed pull of the tarball is still refused (403).
    #[tokio::test]
    async fn rescan_that_catalogs_nothing_keeps_a_vulnerable_npm_verdict_3396() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        use crate::services::scanner_service::{ComponentEcosystem, ExpectedComponent};

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "npm").await;
        let path = "minimist/-/minimist-1.2.5.tgz";
        let content = bytes::Bytes::from(format!("npm tarball {}", Uuid::new_v4()));
        let pin = ExpectedComponent::new(ComponentEcosystem::Npm, "minimist", "1.2.5");
        let digest = seed_cached_verdict_3396(
            &fx,
            path,
            &content,
            Some("application/octet-stream"),
            PROXY_STATE_VULNERABLE,
            Some(1),
            Some(&pin.pin_identity()),
        )
        .await;
        let scanner = std::sync::Arc::new(VersionedCveScanner::new(
            Some("grype-test"),
            MockCveRescan::CatalogedNothing,
        )) as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
        let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;

        let resp = call_rescan(state.clone(), &fx, path)
            .await
            .expect("a rescan answers with a built response");
        let status = resp.status();
        let body = json_body(resp).await;
        let stored = stored_verdict_3396(&pool, &digest).await;
        let pull = gate_pull_3396(
            &state,
            &fx,
            "minimist-1.2.5.tgz",
            Some("1.2.5"),
            &digest,
            &content,
            crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
            crate::api::handlers::proxy_helpers::ProxyScanIdentity::Established(pin),
        )
        .await;

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;

        assert_eq!(
            pull, "403",
            "a fail_closed pull of the tarball must still be refused after the rescan"
        );
        assert_eq!(
            stored, PROXY_STATE_VULNERABLE,
            "the stored verdict must stand"
        );
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );
        assert_eq!(body["code"], serde_json::json!("RESCAN_SCAN_FAILED"));
    }

    /// A stored verdict that cannot be read is not "no stored verdict": the
    /// rescan is inconclusive, never graded without the release on record.
    #[test]
    fn a_failed_read_of_the_stored_verdict_is_inconclusive() {
        use crate::api::handlers::proxy_helpers::ProxyScanInconclusive;
        let failed = stored_pin_for_rescan::<(), ()>(Err(AppError::Database("down".to_string())));
        assert!(matches!(failed, Err(ProxyScanInconclusive::ScanFailed)));
        let no_verdict = stored_pin_for_rescan::<(), ()>(Ok(None));
        assert!(matches!(no_verdict, Ok(None)));
        let unpinned = stored_pin_for_rescan(Ok(Some(((), None, ()))));
        assert!(matches!(unpinned, Ok(None)));
        let pinned = stored_pin_for_rescan(Ok(Some(((), Some("debian:12".to_string()), ()))));
        assert!(matches!(pinned, Ok(Some(pin)) if pin == "debian:12"));
    }

    /// An unpinned rescan of an operating-system package with no release to go
    /// on is inconclusive: the engine is not run, and a verdict stands. Same for
    /// the same file through a `generic` Remote, which grades the same digest.
    #[tokio::test]
    async fn rescan_of_an_os_package_with_no_release_is_inconclusive() {
        use crate::api::handlers::proxy_scan_archive::test_support::{
            deb_with_control, minimal_rpm,
        };
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let deb = || {
            deb_with_control(&format!(
                "Package: a{}\nVersion: 1.0-1\nArchitecture: amd64\nMaintainer: m <m@debian.org>\n",
                Uuid::new_v4().simple()
            ))
        };
        let cases: [(&str, &str, Vec<u8>); 3] = [
            ("debian", "pool/main/a/a/a_1.0-1_amd64.deb", deb()),
            // A real package through a `generic` Remote: the bytes say so.
            ("generic", "files/a_1.0-1_amd64.deb", deb()),
            (
                "rpm",
                "Packages/a/a-1.0-1.x86_64.rpm",
                minimal_rpm(
                    &format!("b{}", &Uuid::new_v4().simple().to_string()[..8]),
                    None,
                    "1.0",
                    "1",
                    "x86_64",
                    &[],
                ),
            ),
        ];
        for (format, path, body) in cases {
            let fx = ProxyScanFixture::with_format(pool.clone(), format).await;
            let content = bytes::Bytes::from(body);
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                Some("application/octet-stream"),
                PROXY_STATE_VULNERABLE,
                Some(1),
                None,
            )
            .await;
            let scanner = VersionedCveScanner::new(Some("grype-test"), MockCveRescan::Clean);
            let scans = scanner.scans.clone();
            let scanner = std::sync::Arc::new(scanner)
                as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
            let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;
            let resp = call_rescan(state.clone(), &fx, path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let body = json_body(resp).await;
            let stored = stored_verdict_3396(&pool, &digest).await;
            release_rescan_slot(fx.repo_id);
            fx.cleanup(&[digest]).await;
            assert_eq!(
                scans.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{format}: the engine must not run"
            );
            assert_eq!(
                status,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{format}"
            );
            assert_eq!(
                body["code"],
                serde_json::json!("RESCAN_REQUEST_PINNED"),
                "{format}"
            );
            assert_eq!(stored, PROXY_STATE_VULNERABLE, "{format}");
        }
    }

    /// Outside the operating-system formats a file is not an OS package for
    /// its name alone: an Android `.apk` in a `generic` Remote is a zip the engine
    /// can catalog, and its rescan runs as it did before GHSA-x3mh-8r9w-7f29.
    #[tokio::test]
    async fn rescan_of_a_non_os_file_named_like_an_os_package_runs_the_engine() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "generic").await;
        let path = "files/app-release.apk";
        let content = bytes::Bytes::from(format!("PK\u{3}\u{4} android {}", Uuid::new_v4()));
        let digest = seed_cached_verdict_3396(
            &fx,
            path,
            &content,
            Some("application/octet-stream"),
            PROXY_STATE_VULNERABLE,
            Some(1),
            None,
        )
        .await;
        let scanner = VersionedCveScanner::new(Some("grype-test"), MockCveRescan::Vulnerable);
        let scans = scanner.scans.clone();
        let scanner: std::sync::Arc<dyn crate::services::scanner_service::Scanner> =
            std::sync::Arc::new(scanner);
        let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;
        let resp = call_rescan(state.clone(), &fx, path)
            .await
            .expect("a rescan answers with a built response");
        let status = resp.status();
        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(status, axum::http::StatusCode::OK);
    }

    /// With a release to grade on, a rescan grades the package as the inline
    /// gate does and records it under the same coordinate, so it may overrule
    /// the stored verdict in either direction: it graded the same thing
    /// (GHSA-x3mh-8r9w-7f29). Before, it graded the package with no release,
    /// found nothing, and was inconclusive at best (#5628).
    #[tokio::test]
    async fn rescan_of_an_os_package_grades_on_its_stored_release() {
        use crate::api::handlers::proxy_scan_archive::test_support::deb_with_control;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let version = "1.0-1";
        let mut outcomes = Vec::new();
        for (rescan, want) in [
            (MockCveRescan::Vulnerable, PROXY_STATE_VULNERABLE),
            (MockCveRescan::Clean, PROXY_STATE_CLEAN),
        ] {
            let fx = ProxyScanFixture::with_format(pool.clone(), "debian").await;
            let name = format!("a{}", Uuid::new_v4().simple());
            let path = format!("pool/main/a/a/{name}_{version}_amd64.deb");
            let content = bytes::Bytes::from(deb_with_control(&format!(
                "Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: m <m@debian.org>\n"
            )));
            // No marker in the version: the stored verdict is the only thing
            // that names the release.
            let pin = format!("debian|{name}|{version}|debian:12");
            let digest = seed_cached_verdict_3396(
                &fx,
                &path,
                &content,
                Some("application/octet-stream"),
                PROXY_STATE_VULNERABLE,
                Some(1),
                Some(&pin),
            )
            .await;
            let scanner: std::sync::Arc<dyn crate::services::scanner_service::Scanner> =
                std::sync::Arc::new(VersionedCveScanner::new(Some("grype-test"), rescan));
            let state =
                scanner_state_with(&fx, vec![scanner], &path, content.clone(), |_| {}).await;
            let resp = call_rescan(state.clone(), &fx, &path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let (row, stored_pin, _) =
                crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
                    .lookup_verdict_with_pin(
                        &digest,
                        crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                    )
                    .await
                    .expect("read the stored verdict")
                    .expect("a stored verdict");
            release_rescan_slot(fx.repo_id);
            fx.cleanup(&[digest]).await;
            outcomes.push((want, status, row.verdict, stored_pin, pin));
        }
        for (want, status, verdict, stored_pin, pin) in outcomes {
            assert_eq!(status, axum::http::StatusCode::OK, "{want}");
            assert_eq!(verdict, want);
            assert_eq!(stored_pin.as_deref(), Some(pin.as_str()), "{want}");
        }
    }

    /// The counts read what the gate reads and cover everything `block_unscanned`
    /// refuses, a package whose rescan failed after a scan that could not grade it
    /// included.
    #[tokio::test]
    async fn os_release_counts_read_the_latest_rows() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_state::{
            OS_PACKAGE_NOT_REGRADED_REASON as OLD, OS_RELEASE_DISAGREES_REASON as DIS,
            OS_RELEASE_UNKNOWN_REASON as UNK,
        };
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        // Rows oldest first: (scan type, status, reason, completeness, pin, age in seconds).
        type Row<'a> = (
            &'a str,
            &'a str,
            Option<&'a str>,
            &'a str,
            Option<&'a str>,
            f64,
        );
        const GRADED: Option<&str> = Some("debian|a|1|debian:12");
        let requested = chrono::Utc::now() - chrono::Duration::seconds(600);
        let cases: Vec<Vec<Row>> = vec![
            // 0 no usable release, rescanned.
            vec![("grype", "completed", Some(UNK), "partial", None, 60.0)],
            // 1 disagrees, rescanned.
            vec![("grype", "completed", Some(DIS), "partial", None, 60.0)],
            // 2 marked by the upgrade, not rescanned yet: rescan pending.
            vec![("grype", "completed", Some(OLD), "partial", None, 3600.0)],
            // 3 an older unknown row superseded by a graded one on this setting.
            vec![
                ("grype", "completed", Some(UNK), "partial", None, 3600.0),
                ("grype", "completed", None, "complete", GRADED, 60.0),
            ],
            // 4 graded on another release, rescanned.
            vec![(
                "grype",
                "completed",
                None,
                "complete",
                Some("debian|a|1|debian:11"),
                60.0,
            )],
            // 5 a row the migration left alone: rescan pending.
            vec![("grype", "completed", None, "complete", None, 3600.0)],
            // 6 only running.
            vec![("grype", "running", None, "complete", None, 60.0)],
            // 7 only failed, rescanned.
            vec![("grype", "failed", None, "complete", None, 60.0)],
            // 8 never scanned: rescan pending.
            vec![],
            // 9 THE ROLLOUT'S READ: graded once, a rescan running now. A running row
            // sorts behind the completed one, and must still be counted.
            vec![
                ("grype", "completed", None, "complete", GRADED, 3600.0),
                ("grype", "running", None, "complete", None, 5.0),
            ],
            // 10 completed earlier, latest failed: scanned, as `classify_scan_state`
            // says, and `block_on_fail` is what answers for the failure.
            vec![
                ("grype", "completed", None, "complete", GRADED, 3600.0),
                ("grype", "failed", None, "complete", None, 60.0),
            ],
            // 11 a vendor's own clean submission is not a scan left to regrade.
            vec![
                ("external", "completed", None, "complete", None, 3600.0),
                ("grype", "completed", None, "complete", GRADED, 60.0),
            ],
            // 12 one scanner finished the rescan and the other has not started.
            vec![
                ("dependency", "completed", None, "complete", None, 3600.0),
                ("grype", "completed", None, "complete", GRADED, 3600.0),
                ("dependency", "completed", None, "complete", GRADED, 60.0),
            ],
            // 13 no usable release, and the rescan failed: still refused.
            vec![
                ("grype", "completed", Some(UNK), "partial", None, 3600.0),
                ("grype", "failed", None, "complete", None, 60.0),
            ],
        ];
        for (i, rows) in cases.iter().enumerate() {
            let path = format!("pool/main/a/a/a{i}_1_amd64.deb");
            let artifact = tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &fx.repo_info("local", None),
                &path,
                &path,
                "a",
                "1",
                "application/octet-stream",
                bytes::Bytes::from(format!("payload {i}")),
                fx.user_id,
            )
            .await;
            for (scan_type, status, reason, completeness, pin, age) in rows {
                sqlx::query(
                    "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                         scan_completeness, scan_completeness_reason, pin_identity, completed_at, \
                         created_at, checksum_sha256) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
                         CASE WHEN $5 = 'running' THEN NULL \
                              ELSE NOW() - make_interval(secs => $9::double precision) END, \
                         NOW() - make_interval(secs => $9::double precision), \
                         (SELECT checksum_sha256 FROM artifacts WHERE id = $2))",
                )
                .bind(Uuid::new_v4())
                .bind(artifact)
                .bind(fx.repo_id)
                .bind(*scan_type)
                .bind(*status)
                .bind(*completeness)
                .bind(*reason)
                .bind(*pin)
                .bind(*age)
                .execute(&fx.pool)
                .await
                .expect("seed scan");
            }
        }
        let counts = os_release_counts(&fx.pool, fx.repo_id, Some("debian:12"), Some(requested))
            .await
            .expect("counts");
        let unrequested = os_release_counts(&fx.pool, fx.repo_id, Some("debian:12"), None)
            .await
            .expect("counts");
        fx.teardown().await;
        assert_eq!(
            counts,
            OsReleaseCounts {
                // 0, 1, 13.
                os_release_unusable: 3,
                not_scanned: 3,
                scans_running: 2,
                // 2, 5, 6, 8, 9, 12.
                rescan_pending: 6,
                not_regraded: 2,
                graded_on_another_release: 1,
            }
        );
        assert_eq!(unrequested.rescan_pending, 0, "no rescan asked for");
    }

    /// An admin token confined to some repositories is not an instance
    /// administrator (#3901, GHSA-8jr5): it sets the distribution as a repository
    /// administrator does, so not to a release past its advisories and not while
    /// the scan policy is instance-locked. An unrestricted administrator may.
    #[tokio::test]
    async fn a_repository_restricted_admin_token_sets_the_distribution_as_a_repo_admin() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::access_scope::AccessScope;
        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let auth = |scope: AccessScope| AuthExtension {
            user_id: fx.user_id,
            username: fx.username.clone(),
            email: format!("{}@test.local", fx.username),
            is_admin: true,
            is_api_token: true,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: scope,
            iat_ms: None,
        };
        let put = |scope: AccessScope, release: &'static str| {
            update_repo_os_release(
                State(fx.state.clone()),
                Extension(Some(auth(scope))),
                Path(fx.repo_key.clone()),
                Json(UpdateRepoOsReleaseRequest {
                    os_release: Some(release.to_string()),
                }),
            )
        };
        let restricted = || AccessScope::Restricted(vec![fx.repo_id]);
        // `debian:7` is long past its advisories.
        let ended_restricted = put(restricted(), "debian:7").await;
        let current_restricted = put(restricted(), "debian:12").await.map(|r| r.0.os_release);
        let other_repository = put(AccessScope::Restricted(vec![Uuid::new_v4()]), "debian:12")
            .await
            .is_err();
        let ended_unrestricted = put(AccessScope::Admin, "debian:7")
            .await
            .map(|r| r.0.os_release);
        fx.teardown().await;
        assert!(
            matches!(ended_restricted, Err(AppError::Authorization(_))),
            "a repository-restricted admin token named an ended release"
        );
        assert_eq!(
            current_restricted.expect("a maintained release"),
            Some("debian:12".to_string())
        );
        assert!(other_repository, "outside the token's repositories");
        assert_eq!(
            ended_unrestricted.expect("an instance administrator"),
            Some("debian:7".to_string())
        );
    }

    #[test]
    fn a_repository_admin_cannot_loosen_the_setting() {
        use crate::services::scanner_service::OsRelease;
        let today = chrono::NaiveDate::from_ymd_opt(2026, 11, 4).unwrap();
        let current = OsRelease::new("debian", "12").unwrap();
        let ended = OsRelease::new("debian", "7").unwrap();
        let refused = |admin, locked, next: Option<&OsRelease>| {
            os_release_change_refused(admin, locked, next, today)
        };
        // A repository administrator: a maintained release, not while locked.
        assert_eq!(refused(false, false, Some(&current)), None);
        assert_eq!(refused(false, false, None), None);
        assert!(refused(false, false, Some(&ended)).is_some());
        assert!(refused(false, true, Some(&current)).is_some());
        assert!(refused(false, true, None).is_some());
        // An instance administrator: anything the feed covers.
        assert_eq!(refused(true, true, Some(&ended)), None);
    }

    /// The distribution setting belongs to a hosted Debian, RPM or Alpine
    /// repository. Reading it, setting it or clearing it anywhere else is
    /// refused: a Remote's suite names its release, and no other format has one.
    #[tokio::test]
    async fn the_distribution_setting_is_refused_outside_hosted_os_repositories() {
        use crate::api::handlers::test_db_helpers as tdh;
        // (type, format, a release of the format's family, accepted).
        let cases = [
            ("local", "debian", "debian:12", true),
            ("local", "rpm", "rhel:9", true),
            ("remote", "debian", "debian:12", false),
            ("virtual", "rpm", "rhel:9", false),
            ("local", "generic", "debian:12", false),
            ("local", "maven", "debian:12", false),
        ];
        let refused = |e: &AppError| matches!(e, AppError::UnprocessableEntity(_));
        let mut seen = Vec::new();
        for (repo_type, format, release, accepted) in cases {
            let Some(fx) = tdh::Fixture::setup(repo_type, format).await else {
                return;
            };
            let admin = || AuthExtension {
                user_id: fx.user_id,
                username: fx.username.clone(),
                email: format!("{}@test.local", fx.username),
                is_admin: true,
                is_api_token: false,
                is_service_account: false,
                scopes: None,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
                iat_ms: None,
            };
            let put = |os_release: Option<&str>| {
                update_repo_os_release(
                    State(fx.state.clone()),
                    Extension(Some(admin())),
                    Path(fx.repo_key.clone()),
                    Json(UpdateRepoOsReleaseRequest {
                        os_release: os_release.map(str::to_string),
                    }),
                )
            };
            let read = get_repo_os_release(
                State(fx.state.clone()),
                Extension(Some(admin())),
                Path(fx.repo_key.clone()),
            )
            .await
            .map(|r| r.0.os_release);
            let set = put(Some(release)).await.map(|r| r.0.os_release);
            // Clearing it names no release, so only the repository decides.
            let cleared = put(None).await.map(|r| r.0.os_release);
            fx.teardown().await;
            seen.push((repo_type, format, release, accepted, read, set, cleared));
        }
        for (repo_type, format, release, accepted, read, set, cleared) in seen {
            let case = format!("{repo_type} {format}");
            if accepted {
                assert_eq!(read.expect("read"), None, "{case}");
                assert_eq!(set.expect("set"), Some(release.to_string()), "{case}");
                assert_eq!(cleared.expect("cleared"), None, "{case}");
            } else {
                assert!(read.is_err_and(|e| refused(&e)), "{case}: read");
                assert!(set.is_err_and(|e| refused(&e)), "{case}: set");
                assert!(cleared.is_err_and(|e| refused(&e)), "{case}: cleared");
            }
        }
    }

    /// A repository takes only a release of its own family: `rhel:9` is not a
    /// release a Debian repository's packages can be graded on.
    #[tokio::test]
    async fn a_release_of_another_family_is_refused() {
        use crate::api::handlers::test_db_helpers as tdh;
        // (format, release, accepted).
        let cases = [
            ("debian", "rhel:9", false),
            ("debian", "alpine:3.22", false),
            ("debian", "ubuntu:24.04", true),
            ("rpm", "debian:12", false),
            ("rpm", "rhel:9", true),
            ("alpine", "debian:12", false),
            ("alpine", "alpine:3.22", true),
        ];
        let mut seen = Vec::new();
        for (format, release, accepted) in cases {
            let Some(fx) = tdh::Fixture::setup("local", format).await else {
                return;
            };
            let admin = AuthExtension {
                user_id: fx.user_id,
                username: fx.username.clone(),
                email: format!("{}@test.local", fx.username),
                is_admin: true,
                is_api_token: false,
                is_service_account: false,
                scopes: None,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
                iat_ms: None,
            };
            let set = update_repo_os_release(
                State(fx.state.clone()),
                Extension(Some(admin)),
                Path(fx.repo_key.clone()),
                Json(UpdateRepoOsReleaseRequest {
                    os_release: Some(release.to_string()),
                }),
            )
            .await
            .map(|r| r.0.os_release);
            fx.teardown().await;
            seen.push((format, release, accepted, set));
        }
        for (format, release, accepted, set) in seen {
            if accepted {
                assert_eq!(
                    set.expect("a release of the format's family"),
                    Some(release.to_string()),
                    "{format} {release}"
                );
            } else {
                assert!(
                    matches!(set, Err(AppError::UnprocessableEntity(_))),
                    "{format} {release}"
                );
            }
        }
    }

    /// #3396, for an object outside the catalog-requiring set (a wheel): a
    /// rescan that grades `clean` on fewer components than the stored
    /// `vulnerable` verdict was graded on is inconclusive and the verdict
    /// stands. One that cataloged as many components replaces it.
    #[tokio::test]
    async fn rescan_with_a_smaller_catalog_keeps_a_vulnerable_verdict_3396() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let scanner = || {
            std::sync::Arc::new(VersionedCveScanner::new(
                Some("grype-test"),
                MockCveRescan::Cataloged("pkg", "1.0"),
            )) as std::sync::Arc<dyn crate::services::scanner_service::Scanner>
        };

        // Graded vulnerable on three components; the rescan catalogs one.
        let path = "packages/pkg/pkg-1.0-py3-none-any.whl";
        let content = bytes::Bytes::from(format!("wheel {}", Uuid::new_v4()));
        let digest = seed_cached_verdict_3396(
            &fx,
            path,
            &content,
            None,
            PROXY_STATE_VULNERABLE,
            Some(3),
            None,
        )
        .await;
        let state = scanner_state_with(&fx, vec![scanner()], path, content.clone(), |_| {}).await;
        let resp = call_rescan(state.clone(), &fx, path)
            .await
            .expect("a rescan answers with a built response");
        let status = resp.status();
        let body = json_body(resp).await;
        let stored = stored_verdict_3396(&pool, &digest).await;
        let pull = gate_pull_3396(
            &state,
            &fx,
            "pkg-1.0-py3-none-any.whl",
            None,
            &digest,
            &content,
            crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
            crate::api::handlers::proxy_helpers::ProxyScanIdentity::NotApplicable,
        )
        .await;
        release_rescan_slot(fx.repo_id);

        // Graded vulnerable on one component; the rescan catalogs one too.
        let path_b = "packages/pkg/pkg-1.0-py2.py3-none-any.whl";
        let content_b = bytes::Bytes::from(format!("wheel {}", Uuid::new_v4()));
        let digest_b = seed_cached_verdict_3396(
            &fx,
            path_b,
            &content_b,
            None,
            PROXY_STATE_VULNERABLE,
            Some(1),
            None,
        )
        .await;
        let state_b =
            scanner_state_with(&fx, vec![scanner()], path_b, content_b.clone(), |_| {}).await;
        let resp_b = call_rescan(state_b, &fx, path_b)
            .await
            .expect("a rescan answers with a built response");
        let status_b = resp_b.status();
        let stored_b = stored_verdict_3396(&pool, &digest_b).await;

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest, digest_b]).await;

        assert_eq!(
            stored, PROXY_STATE_VULNERABLE,
            "the stored verdict must stand"
        );
        assert_eq!(pull, "403");
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );
        assert_eq!(body["code"], serde_json::json!("RESCAN_SCAN_FAILED"));
        assert_eq!(status_b, axum::http::StatusCode::OK);
        assert_eq!(stored_b, PROXY_STATE_CLEAN);
    }

    /// #7242: a `vulnerable` verdict with no recorded catalog (a row from
    /// before component counts were recorded, or from an engine that reported
    /// no catalog) has an unknown count, not zero. A `clean` rescan that
    /// cataloged nothing is inconclusive and leaves the verdict standing; one
    /// that reports a non-empty catalog replaces it and sets the new bar.
    #[tokio::test]
    async fn rescan_cannot_clear_a_vulnerable_verdict_with_no_recorded_catalog_7242() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let path = "packages/pkg/pkg-1.0-py3-none-any.whl";
        let content = bytes::Bytes::from(format!("wheel {}", Uuid::new_v4()));
        let digest = seed_cached_verdict_3396(
            &fx,
            path,
            &content,
            None,
            PROXY_STATE_VULNERABLE,
            None,
            None,
        )
        .await;
        // Pre-migration rows have no high-water mark either.
        sqlx::query(
            "UPDATE proxy_scan_results SET components_cataloged_max = NULL \
             WHERE checksum_sha256 = $1",
        )
        .bind(&digest)
        .execute(&pool)
        .await
        .expect("simulate a pre-migration row");
        let bar = || async {
            sqlx::query_scalar::<_, Option<i32>>(
                "SELECT GREATEST(components_cataloged_max, components_cataloged) \
                 FROM proxy_scan_results WHERE checksum_sha256 = $1",
            )
            .bind(&digest)
            .fetch_one(&pool)
            .await
            .expect("read the high-water mark")
        };
        assert_eq!(bar().await, None);

        async fn rescan_with(
            fx: &ProxyScanFixture,
            path: &str,
            content: &bytes::Bytes,
            outcome: MockCveRescan,
        ) -> (axum::http::StatusCode, serde_json::Value) {
            let state = scanner_state_with(
                fx,
                vec![
                    std::sync::Arc::new(VersionedCveScanner::new(Some("grype-test"), outcome))
                        as std::sync::Arc<dyn crate::services::scanner_service::Scanner>,
                ],
                path,
                content.clone(),
                |_| {},
            )
            .await;
            let resp = call_rescan(state, fx, path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let body = json_body(resp).await;
            release_rescan_slot(fx.repo_id);
            (status, body)
        }

        // An empty catalog (`Some(0)`) and no catalog reported at all (`None`)
        // cannot prove the rescan covered the unknown original catalog.
        for outcome in [MockCveRescan::CatalogedNothing, MockCveRescan::Clean] {
            let (status, body) = rescan_with(&fx, path, &content, outcome).await;
            assert_eq!(
                status,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{body}"
            );
            assert_eq!(body["code"], serde_json::json!("RESCAN_SCAN_FAILED"));
            assert_eq!(
                stored_verdict_3396(&pool, &digest).await,
                PROXY_STATE_VULNERABLE
            );
            assert_eq!(bar().await, None);
        }

        // A non-empty catalog replaces the verdict and raises the bar.
        let (status, body) =
            rescan_with(&fx, path, &content, MockCveRescan::Cataloged("pkg", "1.0")).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(stored_verdict_3396(&pool, &digest).await, PROXY_STATE_CLEAN);
        assert_eq!(bar().await, Some(1));

        fx.cleanup(&[digest]).await;
    }

    /// #5628: a Debian or RPM Remote holds a `vulnerable` verdict graded as
    /// the package of a release (`rpm|…|rhel:9`, `debian|…|debian:12`). A
    /// rescan that cannot pin the package on that release (here the cached
    /// bytes are not a package it can read) must not record the `clean` an
    /// unpinned scan finds: it is inconclusive (503 `RESCAN_REQUEST_PINNED`,
    /// with no `Retry-After`, since no retry can succeed), the stored verdict
    /// and its pin stand, and a fail_closed pull of the pinned package is
    /// still refused (403). Since GHSA-x3mh-8r9w-7f29 the engine is not run
    /// for it at all; a package the rescan can read is graded on the stored
    /// release instead (`rescan_of_an_os_package_grades_on_its_stored_release`).
    #[tokio::test]
    async fn rescan_without_the_release_pin_keeps_a_vulnerable_os_package_verdict_5628() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        use crate::services::scanner_service::{
            ComponentEcosystem, ExpectedComponent, OsPackageContext, OsRelease,
        };

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let cases = [
            (
                "rpm",
                ComponentEcosystem::Rpm,
                "9/BaseOS/x86_64/os/Packages/o/openssl-libs-3.0.7-17.el9_2.x86_64.rpm",
                "openssl-libs-3.0.7-17.el9_2.x86_64.rpm",
                "openssl-libs",
                "1:3.0.7-17.el9_2",
                ("rhel", "9"),
            ),
            (
                "debian",
                ComponentEcosystem::Debian,
                "pool/main/o/openssl/openssl_3.0.11-1~deb12u2_amd64.deb",
                "openssl_3.0.11-1~deb12u2_amd64.deb",
                "openssl",
                "3.0.11-1~deb12u2",
                ("debian", "12"),
            ),
        ];
        let mut outcomes = Vec::new();
        for (format, ecosystem, path, filename, name, version, (id, release)) in cases {
            let fx = ProxyScanFixture::with_format(pool.clone(), format).await;
            let pin = ExpectedComponent::os_package(
                ecosystem,
                name,
                version,
                OsPackageContext {
                    release: OsRelease::new(id, release).expect("a release with a feed"),
                    arch: "x86_64".to_string(),
                    source: None,
                },
            )
            .expect("an OS package pin");
            let content = bytes::Bytes::from(format!("{format} package {}", Uuid::new_v4()));
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                None,
                PROXY_STATE_VULNERABLE,
                Some(1),
                Some(&pin.pin_identity()),
            )
            .await;
            // Cataloged as itself, nothing found: what the engine reports for
            // a lone package with no release to grade it against.
            let scanner = std::sync::Arc::new(VersionedCveScanner::new(
                Some("grype-test"),
                MockCveRescan::Cataloged("openssl", "3.0.7"),
            ))
                as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
            let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;

            let resp = call_rescan(state.clone(), &fx, path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let retry_after = resp.headers().get(axum::http::header::RETRY_AFTER).cloned();
            let body = json_body(resp).await;
            let stored = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
                .lookup_verdict_with_pin(
                    &digest,
                    crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                )
                .await
                .expect("read the stored verdict")
                .expect("a stored verdict");
            let pull = gate_pull_3396(
                &state,
                &fx,
                filename,
                None,
                &digest,
                &content,
                crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
                crate::api::handlers::proxy_helpers::ProxyScanIdentity::Established(pin.clone()),
            )
            .await;

            release_rescan_slot(fx.repo_id);
            fx.cleanup(&[digest]).await;
            outcomes.push((
                format,
                status,
                retry_after,
                body,
                stored,
                pin.pin_identity(),
                pull,
            ));
        }

        for (format, status, retry_after, body, (row, stored_pin, cataloged), pin, pull) in outcomes
        {
            assert_eq!(
                status,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{format}: an unpinned clean rescan must be inconclusive: {body}"
            );
            assert_eq!(
                body["code"],
                serde_json::json!("RESCAN_REQUEST_PINNED"),
                "{format}"
            );
            assert_eq!(
                retry_after, None,
                "{format}: a retry cannot succeed, so none is advertised"
            );
            assert_eq!(
                (row.verdict.as_str(), stored_pin.as_deref(), cataloged),
                (PROXY_STATE_VULNERABLE, Some(pin.as_str()), Some(1)),
                "{format}: the stored verdict and its pin must stand"
            );
            assert_eq!(pull, "403", "{format}: the pinned pull is still refused");
        }
    }

    /// #7574: a rescan of a cached Go module zip is graded as the module version
    /// its path names, like a pull, so it can clear or confirm a verdict graded
    /// as that version. When the zip is not that version, or the path names
    /// none, the engine is not run and the stored verdict stands.
    #[tokio::test]
    async fn rescan_of_a_go_module_zip_is_graded_as_a_pull_grades_it_7574() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        const PIN: &str = "go|k8s.io/api|v0.37.1";
        let clean = MockCveRescan::Cataloged("k8s.io/api", "v0.37.1");
        let vulnerable = MockCveRescan::CatalogedVulnerable("k8s.io/api", "v0.37.1");
        let zip_path = "k8s.io/api/@v/v0.37.1.zip";
        // (path, stored pin, engine result, want code, want verdict, want scans);
        // the zip is always the one of v0.37.1.
        let cases = [
            (zip_path, PIN, clean, None, PROXY_STATE_CLEAN, 1),
            (zip_path, PIN, vulnerable, None, PROXY_STATE_VULNERABLE, 1),
            (
                "k8s.io/api/@v/v0.38.0.zip",
                "go|k8s.io/api|v0.38.0",
                clean,
                Some("RESCAN_REQUEST_PINNED"),
                PROXY_STATE_VULNERABLE,
                0,
            ),
            (
                "k8s.io/api.zip",
                PIN,
                clean,
                Some("RESCAN_REQUEST_PINNED"),
                PROXY_STATE_VULNERABLE,
                0,
            ),
        ];
        for (path, stored, engine, want_code, want_verdict, want_scans) in cases {
            let label = format!("{path}, want {want_verdict}");
            let fx = ProxyScanFixture::with_format(pool.clone(), "go").await;
            let content = bytes::Bytes::from(
                crate::services::archive_entry_paths::test_support::zip_with(&[
                    (
                        "k8s.io/api@v0.37.1/go.mod",
                        &b"module k8s.io/api\n\nrequire golang.org/x/net v0.57.0\n"[..],
                    ),
                    (
                        "k8s.io/api@v0.37.1/x.go",
                        format!("package x // {}\n", Uuid::new_v4()).as_bytes(),
                    ),
                ]),
            );
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                None,
                PROXY_STATE_VULNERABLE,
                Some(3),
                Some(stored),
            )
            .await;
            // A finding at least as severe as the stored one replaces it.
            sqlx::query(
                "UPDATE proxy_scan_results SET max_severity = 'high' WHERE checksum_sha256 = $1",
            )
            .bind(&digest)
            .execute(&pool)
            .await
            .expect("set the stored severity");
            let (scanner, scans) = VersionedCveScanner::counting(Some("grype-test"), engine);
            let scanner: std::sync::Arc<dyn crate::services::scanner_service::Scanner> =
                std::sync::Arc::new(scanner);
            let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;
            let resp = call_rescan(state, &fx, path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let body = json_body(resp).await;
            let (row, stored_pin, _) =
                crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
                    .lookup_verdict_with_pin(
                        &digest,
                        crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                    )
                    .await
                    .expect("read the stored verdict")
                    .expect("a stored verdict");
            release_rescan_slot(fx.repo_id);
            fx.cleanup(&[digest]).await;
            assert_eq!(
                scans.load(std::sync::atomic::Ordering::SeqCst),
                want_scans,
                "{label}"
            );
            let want_status = match want_code {
                Some(_) => axum::http::StatusCode::SERVICE_UNAVAILABLE,
                None => axum::http::StatusCode::OK,
            };
            assert_eq!(status, want_status, "{label}: {body}");
            assert_eq!(body["code"].as_str(), want_code, "{label}");
            assert_eq!(row.verdict, want_verdict, "{label}");
            assert_eq!(stored_pin.as_deref(), Some(stored), "{label}");
        }
    }

    /// #5628, end to end on a format whose rescan reaches the engine: a Composer
    /// package graded `vulnerable` as the coordinate its request named. The
    /// rescan cannot name the coordinate, runs the engine unpinned and finds
    /// nothing. That `clean` must not replace the verdict: 503
    /// `RESCAN_REQUEST_PINNED`, and the verdict and its pin stand.
    #[tokio::test]
    async fn unpinned_clean_rescan_keeps_a_request_pinned_vulnerable_verdict_5628() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        use crate::services::scanner_service::{ComponentEcosystem, ExpectedComponent};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "composer").await;
        let pin = ExpectedComponent::new(ComponentEcosystem::Composer, "acme/net", "0.2.0")
            .pin_identity();
        let path = "dist/acme/net/0.2.0/ref.zip";
        let content = bytes::Bytes::from(format!("composer dist {}", Uuid::new_v4()));
        let digest = seed_cached_verdict_3396(
            &fx,
            path,
            &content,
            None,
            PROXY_STATE_VULNERABLE,
            Some(1),
            Some(&pin),
        )
        .await;
        // A `clean` that cataloged as many components as the stored verdict:
        // only the request pin stands between it and the stored verdict.
        let scanner = VersionedCveScanner::new(
            Some("grype-test"),
            MockCveRescan::Cataloged("acme/net", "0.2.0"),
        );
        let scans = scanner.scans.clone();
        let scanner: std::sync::Arc<dyn crate::services::scanner_service::Scanner> =
            std::sync::Arc::new(scanner);
        let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;
        let resp = call_rescan(state, &fx, path)
            .await
            .expect("a rescan answers with a built response");
        let status = resp.status();
        let body = json_body(resp).await;
        let (row, stored_pin, _) =
            crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
                .lookup_verdict_with_pin(
                    &digest,
                    crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                )
                .await
                .expect("read the stored verdict")
                .expect("a stored verdict");
        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );
        assert_eq!(body["code"], serde_json::json!("RESCAN_REQUEST_PINNED"));
        assert_eq!(row.verdict, PROXY_STATE_VULNERABLE);
        assert_eq!(stored_pin.as_deref(), Some(pin.as_str()));
    }

    /// #5628 review: an unpinned rescan that finds a request-pinned `critical`
    /// package vulnerable at a LOWER severity (`high`) must not replace it
    /// either. Recorded, it would have dropped the pin and the severity, and
    /// an opted-in severity threshold above `high` would then serve the
    /// package. It is inconclusive (503 `RESCAN_REQUEST_PINNED`), and the
    /// `critical` verdict and its pin stand. A rescan that finds the package
    /// at least as severe (stored `high`, rescan `high`) is recorded, under
    /// the stored pin.
    ///
    /// On a Composer coordinate: a rescan of an operating-system package
    /// (GHSA-x3mh-8r9w-7f29) or a Go module zip (#7574) is pinned or not run, so the
    /// unpinned case is only reachable for the other request-pinned formats.
    #[tokio::test]
    async fn rescan_at_a_lower_severity_keeps_a_request_pinned_verdict_and_its_pin_5628() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        use crate::services::scanner_service::{ComponentEcosystem, ExpectedComponent};

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "composer").await;
        let pin = ExpectedComponent::new(ComponentEcosystem::Composer, "acme/net", "0.1.0")
            .pin_identity();
        let pss = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone());
        let mut digests = Vec::new();
        let mut outcomes = Vec::new();
        for (n, stored_severity) in ["critical", "high"].into_iter().enumerate() {
            let path = format!("dist/acme/net{n}/0.1.0/ref.zip");
            let content = bytes::Bytes::from(format!("composer dist {}", Uuid::new_v4()));
            let digest = seed_cached_verdict_3396(
                &fx,
                &path,
                &content,
                None,
                PROXY_STATE_VULNERABLE,
                Some(1),
                Some(&pin),
            )
            .await;
            sqlx::query(
                "UPDATE proxy_scan_results SET max_severity = $2 WHERE checksum_sha256 = $1",
            )
            .bind(&digest)
            .bind(stored_severity)
            .execute(&pool)
            .await
            .expect("set the stored severity");
            // One `High` finding, cataloged as itself.
            let scanner = std::sync::Arc::new(VersionedCveScanner::new(
                Some("grype-test"),
                MockCveRescan::CatalogedVulnerable("acme/net", "0.1.0"),
            ))
                as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
            let state =
                scanner_state_with(&fx, vec![scanner], &path, content.clone(), |_| {}).await;
            let resp = call_rescan(state, &fx, &path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let body = json_body(resp).await;
            let (row, stored_pin, _) = pss
                .lookup_verdict_with_pin(
                    &digest,
                    crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                )
                .await
                .expect("read the stored verdict")
                .expect("a stored verdict");
            release_rescan_slot(fx.repo_id);
            outcomes.push((stored_severity, status, body, row, stored_pin));
            digests.push(digest);
        }
        fx.cleanup(&digests).await;

        let (_, status, body, row, stored_pin) = &outcomes[0];
        assert_eq!(
            *status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );
        assert_eq!(body["code"], serde_json::json!("RESCAN_REQUEST_PINNED"));
        assert_eq!(
            (
                row.verdict.as_str(),
                row.max_severity.as_deref(),
                stored_pin.as_deref()
            ),
            (PROXY_STATE_VULNERABLE, Some("critical"), Some(pin.as_str())),
            "a lower-severity rescan must keep the critical verdict and its pin"
        );

        let (_, status, body, row, stored_pin) = &outcomes[1];
        assert_eq!(*status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(
            (
                row.verdict.as_str(),
                row.max_severity.as_deref(),
                stored_pin.as_deref()
            ),
            (PROXY_STATE_VULNERABLE, Some("high"), Some(pin.as_str())),
            "an at-least-as-severe rescan is recorded under the stored pin"
        );
    }

    /// A CVE-authoritative scanner that does not apply to the rescanned
    /// object, as the bundled engine does not apply to a manifest it cannot
    /// build an image reference for.
    struct InapplicableCveScanner;

    #[async_trait::async_trait]
    impl crate::services::scanner_service::Scanner for InapplicableCveScanner {
        fn name(&self) -> &str {
            "inapplicable-cve-test-scanner"
        }
        fn scan_type(&self) -> &str {
            "grype"
        }
        fn is_cve_authoritative(&self) -> bool {
            true
        }
        fn is_applicable(&self, _: &crate::models::artifact::Artifact) -> bool {
            false
        }
        async fn version(&self) -> Option<String> {
            Some("grype-test".to_string())
        }
        async fn scan(
            &self,
            _: &crate::models::artifact::Artifact,
            _: Option<&crate::models::artifact::ArtifactMetadata>,
            _: &bytes::Bytes,
        ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
            unreachable!("not applicable")
        }
    }

    /// #3396, OCI: the rescan scans a cached image manifest as a file, where
    /// the CVE engine does not apply and only a supplementary scanner runs.
    /// That grades nothing, so it must not replace the image's `vulnerable`
    /// verdict, which the next pull reuses.
    #[tokio::test]
    async fn rescan_of_an_image_manifest_keeps_a_vulnerable_image_verdict_3396() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::VersionedSupplementaryScanner;

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "docker").await;
        let path = "v2/library/alpine/manifests/3.10";
        let content = bytes::Bytes::from(format!(
            "{{\"schemaVersion\":2,\"annotations\":{{\"t\":\"{}\"}}}}",
            Uuid::new_v4()
        ));
        let digest = seed_cached_verdict_3396(
            &fx,
            path,
            &content,
            Some("application/vnd.oci.image.manifest.v1+json"),
            PROXY_STATE_VULNERABLE,
            Some(14),
            None,
        )
        .await;
        let scanners: Vec<std::sync::Arc<dyn crate::services::scanner_service::Scanner>> = vec![
            std::sync::Arc::new(VersionedSupplementaryScanner {
                version: Some("trivy-test"),
            }),
            std::sync::Arc::new(InapplicableCveScanner),
        ];
        let state = scanner_state_with(&fx, scanners, path, content.clone(), |_| {}).await;

        let resp = call_rescan(state.clone(), &fx, path)
            .await
            .expect("a rescan answers with a built response");
        let status = resp.status();
        let body = json_body(resp).await;
        let stored = stored_verdict_3396(&pool, &digest).await;
        let pull = gate_pull_3396(
            &state,
            &fx,
            "3.10",
            None,
            &digest,
            &content,
            crate::services::proxy_scan_service::ProxyScanAction::FailOpen,
            crate::api::handlers::proxy_helpers::ProxyScanIdentity::NotApplicable,
        )
        .await;

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;

        assert_eq!(pull, "403", "the next pull must still be refused");
        assert_eq!(
            stored, PROXY_STATE_VULNERABLE,
            "the stored verdict must stand"
        );
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );
        assert_eq!(body["code"], serde_json::json!("RESCAN_SCAN_FAILED"));
    }

    /// The queue worker scans a proxied package with Grype whatever content type
    /// the upstream sent with it. Otherwise the scan ended `clean` without Grype
    /// and replaced a verdict that still blocks.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_worker_scans_a_package_sent_as_an_image_manifest() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_queue::{ScanJob, ScanJobKind, PRIORITY_REGRADE};
        use crate::services::scanner_service::test_helpers::VersionedSupplementaryScanner;
        use std::os::unix::fs::PermissionsExt;

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let path = "widget/-/widget-1.0.0.tgz";
        let mut stored = Vec::new();
        for content_type in [
            // Control: this one was always scanned.
            "application/octet-stream",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ] {
            let fx = ProxyScanFixture::with_format(pool.clone(), "npm").await;
            let manifest = format!(
                r#"{{"name":"widget","version":"1.0.0","description":"{}"}}"#,
                Uuid::new_v4()
            );
            let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::fast(),
            ));
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, "package/package.json", manifest.as_bytes())
                .expect("add package.json");
            let gz = builder.into_inner().expect("finish the tar");
            let content = bytes::Bytes::from(gz.finish().expect("finish the gzip"));
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                Some(content_type),
                PROXY_STATE_VULNERABLE,
                Some(1),
                None,
            )
            .await;

            // Stands in for grype: one component with one `High` finding.
            std::fs::create_dir_all(&fx.dir).expect("fixture directory");
            let binary = fx.dir.join("grype");
            std::fs::write(
                &binary,
                r#"#!/bin/sh
case "$1" in dir:*) ;; *) echo 'grype 0.121.3'; exit 0 ;; esac
for arg in "$@"; do
  case "$arg" in cyclonedx-json=*) bom="${arg#cyclonedx-json=}" ;; esac
done
echo '{"components":[{"type":"library","name":"widget","version":"1.0.0"}]}' > "$bom"
echo '{"matches":[{"vulnerability":{"id":"CVE-2020-0001","severity":"High"},"artifact":{"name":"widget","version":"1.0.0"}}]}'
"#,
            )
            .expect("write the stand-in grype");
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
            let workspace = fx.dir.join("grype-workspace");
            let scanners: Vec<std::sync::Arc<dyn crate::services::scanner_service::Scanner>> = vec![
                std::sync::Arc::new(VersionedSupplementaryScanner {
                    version: Some("trivy-test"),
                }),
                std::sync::Arc::new(
                    crate::services::grype_scanner::GrypeScanner::new(
                        workspace.to_string_lossy().into_owned(),
                    )
                    .with_binary(Some(binary)),
                ),
            ];
            let state = scanner_state_with(&fx, scanners, path, content.clone(), |_| {}).await;
            let job = ScanJob {
                id: Uuid::new_v4(),
                kind: ScanJobKind::ProxyFile.as_str().to_string(),
                priority: PRIORITY_REGRADE,
                repository_id: Some(fx.repo_id),
                cache_path: Some(path.to_string()),
                digest: Some(digest.clone()),
                content_type: None,
                size_bytes: Some(content.len() as i64),
                expected_ecosystem: None,
                expected_name: None,
                expected_version: None,
                artifact_id: None,
                prepared: None,
                bypass_dedup: false,
                attempts: 0,
                max_attempts: 1,
                created_at: chrono::Utc::now(),
            };
            let outcome =
                crate::services::scan_worker::scan_proxy_file_in_process(&state, &job).await;
            let row = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
                .lookup_verdict(
                    &digest,
                    crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                )
                .await
                .expect("read the stored verdict")
                .expect("a stored verdict");
            fx.cleanup(&[digest]).await;
            stored.push((content_type, outcome, row.verdict, row.scanner_version));
        }
        for (content_type, outcome, verdict, version) in &stored {
            assert!(
                outcome.is_ok()
                    && verdict == PROXY_STATE_VULNERABLE
                    && version
                        .as_deref()
                        .is_some_and(|v| v.starts_with("grype-0.121.3")),
                "{content_type}: not graded by grype: {stored:#?}"
            );
        }
    }

    const IMAGE_KEYS: &str = r#""schemaVersion":2,
        "config":{"mediaType":"application/vnd.oci.image.config.v1+json",
                  "digest":"sha256:cfg","size":7},
        "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip",
                   "digest":"sha256:l1","size":9}],"#;

    /// Not a runnable image, for its unknown config type, but its blobs are
    /// recorded, so it can share a layer with a blocked image.
    const OTHER_MANIFEST_KEYS: &str = r#""schemaVersion":2,
        "config":{"mediaType":"application/vnd.acme.config","digest":"sha256:cfg","size":7},
        "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip",
                   "digest":"sha256:l1","size":9}],"#;

    /// An ordinary file with a `config` and `layers` of its own.
    const ORDINARY_KEYS: &str = r#""config":{"name":"app"},"layers":["base"],"#;

    /// A lockfile that is an image manifest too when `keys` is [`IMAGE_KEYS`].
    fn lockfile_with(keys: &str) -> bytes::Bytes {
        bytes::Bytes::from(format!(
            r#"{{{keys}"lockfileVersion":3,"packages":{{}},"t":"{}"}}"#,
            Uuid::new_v4()
        ))
    }

    /// Verdicts are stored by digest. A rescan of an image's manifest as a file
    /// in another Remote, where it also reads as a lockfile, must not leave a
    /// `clean` there, whether or not a verdict is stored.
    #[tokio::test]
    async fn a_rescan_of_a_file_does_not_clear_the_image_with_the_same_bytes() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let blocked = Some(PROXY_STATE_VULNERABLE);
        for (format, path, keys, seeded, wanted, runs) in [
            // The control is the same lockfile without the image.
            (
                "generic",
                "app/package-lock.json",
                "",
                blocked,
                Some("clean"),
                1,
            ),
            (
                "generic",
                "app/package-lock.json",
                IMAGE_KEYS,
                blocked,
                blocked,
                0,
            ),
            (
                "generic",
                "app/package-lock.json",
                IMAGE_KEYS,
                None,
                None,
                0,
            ),
            (
                "maven",
                "com/a/b/1.0/b-1.0.json",
                IMAGE_KEYS,
                blocked,
                blocked,
                0,
            ),
            ("helm", "app/package-lock.json", IMAGE_KEYS, None, None, 0),
            // A container Remote can also cache a manifest as a blob.
            (
                "docker",
                "v2/app/blobs/sha256:0123",
                OTHER_MANIFEST_KEYS,
                None,
                None,
                0,
            ),
            (
                "generic",
                "app/package-lock.json",
                OTHER_MANIFEST_KEYS,
                blocked,
                blocked,
                0,
            ),
            (
                "generic",
                "app/package-lock.json",
                ORDINARY_KEYS,
                blocked,
                Some("clean"),
                1,
            ),
        ] {
            let case = format!("{format}, stored {seeded:?}, {keys}");
            let fx = ProxyScanFixture::with_format(pool.clone(), format).await;
            let content = lockfile_with(keys);
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                Some("application/json"),
                PROXY_STATE_VULNERABLE,
                Some(1),
                None,
            )
            .await;
            if seeded.is_none() {
                sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
                    .bind(&digest)
                    .execute(&pool)
                    .await
                    .expect("no stored verdict");
            }
            let (engine, scans) = VersionedCveScanner::counting(
                Some("grype-test"),
                MockCveRescan::Cataloged("left-pad", "1.3.0"),
            );
            let state = scanner_state_with(
                &fx,
                vec![std::sync::Arc::new(engine)],
                path,
                content,
                |_| {},
            )
            .await;
            let status = call_rescan(state, &fx, path)
                .await
                .expect("a rescan answers with a built response")
                .status();
            let stored: Option<String> = sqlx::query_scalar(
                "SELECT verdict FROM proxy_scan_results WHERE checksum_sha256 = $1",
            )
            .bind(&digest)
            .fetch_optional(&pool)
            .await
            .expect("read the stored verdict");
            release_rescan_slot(fx.repo_id);
            fx.cleanup(&[digest]).await;
            assert_eq!(stored.as_deref(), wanted, "{case}");
            assert_eq!(status.is_success(), runs == 1, "{case}: {status}");
            assert_eq!(
                scans.load(std::sync::atomic::Ordering::SeqCst),
                runs,
                "{case}"
            );
        }
    }

    /// A pull of an image's manifest as a file does not take the image's clean
    /// verdict, and does not store one of its own. A blocking one still blocks.
    #[tokio::test]
    async fn a_file_pull_does_not_take_the_verdict_of_the_image_with_the_same_bytes() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanAction;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let path = "com/a/b/1.0/b-1.0.json";
        for (keys, seeded, action, wanted) in [
            // The control is the same lockfile without the image.
            ("", "clean", ProxyScanAction::FailClosed, "clean"),
            (ORDINARY_KEYS, "clean", ProxyScanAction::FailClosed, "clean"),
            (IMAGE_KEYS, "clean", ProxyScanAction::FailClosed, "423"),
            (
                OTHER_MANIFEST_KEYS,
                "clean",
                ProxyScanAction::FailClosed,
                "423",
            ),
            (IMAGE_KEYS, "clean", ProxyScanAction::FailOpen, "pending"),
            (
                IMAGE_KEYS,
                PROXY_STATE_VULNERABLE,
                ProxyScanAction::FailClosed,
                "403",
            ),
        ] {
            let case = format!("stored {seeded}, {action:?}, {keys}");
            let fx = ProxyScanFixture::with_format(pool.clone(), "maven").await;
            let content = lockfile_with(keys);
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                Some("application/json"),
                seeded,
                Some(1),
                None,
            )
            .await;
            let (engine, scans) = VersionedCveScanner::counting(
                Some("grype-test"),
                MockCveRescan::Cataloged("left-pad", "1.3.0"),
            );
            let state = scanner_state_with(
                &fx,
                vec![std::sync::Arc::new(engine)],
                path,
                content.clone(),
                |_| {},
            )
            .await;
            let answer = gate_pull_3396(
                &state,
                &fx,
                "b-1.0.json",
                None,
                &digest,
                &content,
                action,
                ProxyScanIdentity::NotApplicable,
            )
            .await;
            let stored = stored_verdict_3396(&pool, &digest).await;
            fx.cleanup(&[digest]).await;
            assert_eq!(answer, wanted, "{case}");
            assert_eq!(stored, seeded, "{case}");
            assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 0, "{case}");
        }
    }

    #[test]
    fn a_layer_of_an_image_named_manifests_is_no_manifest() {
        for (path, wanted) in [
            ("v2/library/alpine/manifests/3.10", true),
            ("v2/library/alpine/manifests/sha256:0123", true),
            ("v2/app/manifests/manifests/1.0", true),
            ("v2/app/manifests/blobs/sha256:0123", false),
            ("v2/library/alpine/blobs/sha256:0123", false),
            ("v2/library/alpine/manifests/", false),
        ] {
            assert_eq!(names_an_image_manifest(path), wanted, "{path}");
        }
    }

    /// A rescan never grades an image by its manifest, whatever content type
    /// the upstream sent: a manifest that also reads as a lockfile, under a tag
    /// named like one, would be recorded as a clean image.
    #[tokio::test]
    async fn rescan_of_an_image_manifest_does_not_scan_it_as_a_file() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        for content_type in [
            "application/vnd.oci.image.manifest.v1+json",
            "application/json",
        ] {
            let fx = ProxyScanFixture::with_format(pool.clone(), "docker").await;
            let path = "v2/library/alpine/manifests/package-lock.json";
            let content = bytes::Bytes::from(format!(
                r#"{{"schemaVersion":2,"lockfileVersion":3,"packages":{{}},"t":"{}"}}"#,
                Uuid::new_v4()
            ));
            let digest = seed_cached_verdict_3396(
                &fx,
                path,
                &content,
                Some(content_type),
                PROXY_STATE_VULNERABLE,
                Some(1),
                None,
            )
            .await;
            let (engine, scans) = VersionedCveScanner::counting(
                Some("grype-test"),
                MockCveRescan::Cataloged("left-pad", "1.3.0"),
            );
            let state = scanner_state_with(
                &fx,
                vec![std::sync::Arc::new(engine)],
                path,
                content,
                |_| {},
            )
            .await;
            let resp = call_rescan(state, &fx, path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let body = json_body(resp).await;
            let stored = stored_verdict_3396(&pool, &digest).await;
            release_rescan_slot(fx.repo_id);
            fx.cleanup(&[digest]).await;

            assert_eq!(
                scans.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{content_type}: the manifest was scanned as a file"
            );
            assert_eq!(stored, PROXY_STATE_VULNERABLE, "{content_type}");
            assert_eq!(
                status,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{body}"
            );
            assert_eq!(body["code"], serde_json::json!("RESCAN_SCAN_FAILED"));
        }
    }

    /// A scanner that, if it runs, catalogs `pkg@1.0` and reports one `High`
    /// finding, plus the counter of how many times it ran. A pull that the
    /// gate answers from a stored verdict leaves the counter at zero.
    fn vulnerable_counting_scanner_3396() -> (
        std::sync::Arc<dyn crate::services::scanner_service::Scanner>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let (scanner, scans) = VersionedCveScanner::counting(
            Some("grype-test"),
            MockCveRescan::CatalogedVulnerable("pkg", "1.0"),
        );
        (std::sync::Arc::new(scanner), scans)
    }

    /// Part of #3396: a rescan in a Maven Remote of a file that is not a
    /// package archive catalogs nothing and records `clean` with no pin and
    /// an empty catalog for its digest. Verdicts are shared per digest, so a
    /// fail_closed pull of the same bytes whose identity cannot be
    /// established (an RPM Remote asked for a path that is not a `.rpm`) must
    /// still be withheld (423): that stored row graded nothing. Fail-open
    /// serves it pending without scanning, as for a first pull.
    #[tokio::test]
    async fn unestablished_pull_does_not_reuse_a_no_pin_clean_that_graded_nothing_3396() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "maven").await;
        let path = "images/boot.iso";
        let content = bytes::Bytes::from(format!("install media {}", Uuid::new_v4()));
        let digest = crate::api::handlers::proxy_helpers::sha256_hex(&content);
        seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;
        let scanner = std::sync::Arc::new(VersionedCveScanner::new(
            Some("grype-test"),
            MockCveRescan::CatalogedNothing,
        )) as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
        let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;

        let resp = call_rescan(state.clone(), &fx, path)
            .await
            .expect("a rescan answers with a built response");
        let status = resp.status();
        let stored = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
            .lookup_verdict_with_pin(
                &digest,
                crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
            )
            .await
            .expect("read the stored verdict");
        let pull = |action| {
            gate_pull_3396(
                &state,
                &fx,
                "boot.iso",
                None,
                &digest,
                &content,
                action,
                crate::api::handlers::proxy_helpers::ProxyScanIdentity::Unestablished,
            )
        };
        let closed = pull(crate::services::proxy_scan_service::ProxyScanAction::FailClosed).await;
        let open = pull(crate::services::proxy_scan_service::ProxyScanAction::FailOpen).await;

        release_rescan_slot(fx.repo_id);
        fx.cleanup(&[digest]).await;

        assert_eq!(status, axum::http::StatusCode::OK);
        let (row, pin, cataloged) = stored.expect("the rescan recorded a verdict");
        assert_eq!(row.verdict, PROXY_STATE_CLEAN);
        assert_eq!((pin, cataloged.unwrap_or(0)), (None, 0));
        assert_eq!(
            closed, "423",
            "a fail_closed pull must not be served from a clean verdict that graded nothing"
        );
        assert_eq!(open, "pending", "fail-open serves it pending, unscanned");
    }

    /// Part of #3396: an unestablished fail_closed pull does not reuse a
    /// `clean` verdict recorded without a pin even when that scan cataloged
    /// components (an OS package cataloged with no release to grade it
    /// against, say); it stays withheld (423). A `vulnerable` one still
    /// refuses it (403).
    #[tokio::test]
    async fn unestablished_pull_does_not_reuse_a_cataloged_no_pin_clean_3396() {
        use crate::api::handlers::test_db_helpers as tdh;

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "rpm").await;
        let mut digests = Vec::new();
        let mut outcomes = Vec::new();
        for verdict in [PROXY_STATE_CLEAN, PROXY_STATE_VULNERABLE] {
            let path = format!("Packages/d/dtf-notag-{verdict}-1.0-1.noarch.rpm");
            let content = bytes::Bytes::from(format!("rpm {}", Uuid::new_v4()));
            let digest =
                seed_cached_verdict_3396(&fx, &path, &content, None, verdict, Some(1), None).await;
            let (scanner, scans) = vulnerable_counting_scanner_3396();
            let state =
                scanner_state_with(&fx, vec![scanner], &path, content.clone(), |_| {}).await;
            let served = gate_pull_3396(
                &state,
                &fx,
                "dtf-notag-1.0-1.noarch.rpm",
                None,
                &digest,
                &content,
                crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
                crate::api::handlers::proxy_helpers::ProxyScanIdentity::Unestablished,
            )
            .await;
            outcomes.push((
                verdict,
                served,
                scans.load(std::sync::atomic::Ordering::SeqCst),
            ));
            digests.push(digest);
        }

        fx.cleanup(&digests).await;

        assert_eq!(
            outcomes,
            vec![
                (PROXY_STATE_CLEAN, "423".to_string(), 0),
                (PROXY_STATE_VULNERABLE, "403".to_string(), 0),
            ],
            "an unestablished pull is withheld unscanned; a vulnerable verdict still refuses it"
        );
    }

    /// Part of #3396: a fail_closed pull of a format with no coordinate
    /// (`NotApplicable`) does not reuse an unpinned `clean` verdict that
    /// cataloged nothing (recorded as `0`, or not recorded at all): the gate
    /// scans the bytes, and here the scan refuses them (403). Fail-open keeps
    /// reusing the stored verdict without scanning.
    #[tokio::test]
    async fn not_applicable_pull_does_not_reuse_a_no_pin_clean_that_graded_nothing_3396() {
        no_pin_clean_that_graded_nothing_is_rescanned_3396(false).await;
    }

    /// The same through the durable scan queue: the fail_closed pull parks on
    /// the job a worker drains, and takes the verdict it records.
    #[tokio::test]
    async fn not_applicable_pull_does_not_reuse_a_no_pin_clean_that_graded_nothing_3396_queued() {
        no_pin_clean_that_graded_nothing_is_rescanned_3396(true).await;
    }

    async fn no_pin_clean_that_graded_nothing_is_rescanned_3396(queued: bool) {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::atomic::Ordering;

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "generic").await;
        let mut digests = Vec::new();
        let mut outcomes = Vec::new();
        for (n, cataloged) in [Some(0), None].into_iter().enumerate() {
            let path = format!("files/blob-{n}.bin");
            let content = bytes::Bytes::from(format!("blob {}", Uuid::new_v4()));
            let digest = seed_cached_verdict_3396(
                &fx,
                &path,
                &content,
                None,
                PROXY_STATE_CLEAN,
                cataloged,
                None,
            )
            .await;
            let (scanner, scans) = vulnerable_counting_scanner_3396();
            let state =
                scanner_state_with(&fx, vec![scanner], &path, content.clone(), |_| {}).await;
            let (state, worker) = if queued {
                let (state, worker) = tdh::with_scan_worker(state);
                (state, Some(worker))
            } else {
                (state, None)
            };
            let pull = |action| {
                gate_cached_pull_3396(
                    &state,
                    &fx,
                    "blob.bin",
                    Some(path.as_str()),
                    None,
                    &digest,
                    &content,
                    action,
                    crate::api::handlers::proxy_helpers::ProxyScanIdentity::NotApplicable,
                )
            };
            let open = pull(crate::services::proxy_scan_service::ProxyScanAction::FailOpen).await;
            let scans_after_open = scans.load(Ordering::SeqCst);
            let closed =
                pull(crate::services::proxy_scan_service::ProxyScanAction::FailClosed).await;
            drop(worker);
            outcomes.push((
                cataloged,
                open,
                scans_after_open,
                closed,
                scans.load(Ordering::SeqCst),
            ));
            digests.push(digest);
        }

        fx.cleanup(&digests).await;

        for (cataloged, open, scans_after_open, closed, scans) in outcomes {
            assert_eq!(
                (open.as_str(), scans_after_open),
                ("clean", 0),
                "cataloged {cataloged:?}: fail-open reuses the stored verdict"
            );
            assert_eq!(
                (closed.as_str(), scans),
                ("403", 1),
                "cataloged {cataloged:?}: fail_closed must scan, not reuse a verdict that graded nothing"
            );
        }
    }

    /// Part of #3396, the boundary of the rule above: under fail_closed a
    /// `clean` verdict that carries a pin (even with an empty catalog, as a
    /// conda package grades) or, for a format with no coordinate, that
    /// cataloged components is still reused, without scanning. An
    /// unestablished request reuses a clean verdict graded as a coordinate
    /// the bytes carry themselves (here an npm pin).
    #[tokio::test]
    async fn fail_closed_pull_still_reuses_a_pinned_or_cataloged_clean_3396() {
        use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::{ComponentEcosystem, ExpectedComponent};
        use std::sync::atomic::Ordering;

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "generic").await;
        let npm = ExpectedComponent::new(ComponentEcosystem::Npm, "minimist", "1.2.5");
        let conda = ExpectedComponent::new(ComponentEcosystem::Conda, "numpy", "1.26.4");
        let lodash = ExpectedComponent::new(ComponentEcosystem::Npm, "lodash", "4.17.21");
        let cases = [
            (
                "minimist-1.2.5.tgz",
                Some(1),
                Some(npm.pin_identity()),
                ProxyScanIdentity::Established(npm.clone()),
            ),
            (
                "numpy-1.26.4-py312_0.conda",
                Some(0),
                Some(conda.pin_identity()),
                ProxyScanIdentity::Established(conda.clone()),
            ),
            ("blob.bin", Some(2), None, ProxyScanIdentity::NotApplicable),
            (
                "lodash-4.17.21.tgz",
                Some(0),
                Some(lodash.pin_identity()),
                ProxyScanIdentity::Unestablished,
            ),
        ];
        let mut digests = Vec::new();
        let mut outcomes = Vec::new();
        for (filename, cataloged, pin, identity) in cases {
            let path = format!("files/{filename}");
            let content = bytes::Bytes::from(format!("{filename} {}", Uuid::new_v4()));
            let digest = seed_cached_verdict_3396(
                &fx,
                &path,
                &content,
                None,
                PROXY_STATE_CLEAN,
                cataloged,
                pin.as_deref(),
            )
            .await;
            let (scanner, scans) = vulnerable_counting_scanner_3396();
            let state =
                scanner_state_with(&fx, vec![scanner], &path, content.clone(), |_| {}).await;
            let served = gate_pull_3396(
                &state,
                &fx,
                filename,
                None,
                &digest,
                &content,
                crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
                identity,
            )
            .await;
            outcomes.push((filename, served, scans.load(Ordering::SeqCst)));
            digests.push(digest);
        }

        fx.cleanup(&digests).await;

        for (filename, served, scans) in outcomes {
            assert_eq!(
                (served.as_str(), scans),
                ("clean", 0),
                "{filename}: a pinned or cataloged clean verdict is still reused"
            );
        }
    }

    /// Part of #3396: a rescan in a `generic` Remote, a format that does not
    /// gate its downloads, in which the engine catalogs nothing and finds
    /// nothing is inconclusive (503 `RESCAN_SCAN_FAILED`) and records no
    /// verdict for the digest. The file name does not matter: the same
    /// package bytes cached as a `.nupkg` or as a plain `.bin` are refused
    /// alike, since such a repository caches any bytes under any name.
    #[tokio::test]
    async fn generic_rescan_that_catalogs_nothing_records_nothing_3396() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};

        let pool = match tdh::try_pool().await {
            Some(pool) => pool,
            None if std::env::var_os("CI").is_some() => {
                panic!("this CI regression requires Postgres; refusing to skip it")
            }
            None => return,
        };
        let fx = ProxyScanFixture::with_format(pool.clone(), "generic").await;
        let mut digests = Vec::new();
        let mut outcomes = Vec::new();
        for path in ["pkgs/newtonsoft.json.12.0.1.nupkg", "files/blob.bin"] {
            let content = bytes::Bytes::from(format!("nupkg {}", Uuid::new_v4()));
            let digest = crate::api::handlers::proxy_helpers::sha256_hex(&content);
            seed_cached_path(&pool, fx.repo_id, path, Some(&digest), chrono::Utc::now()).await;
            let scanner = std::sync::Arc::new(VersionedCveScanner::new(
                Some("grype-test"),
                MockCveRescan::CatalogedNothing,
            ))
                as std::sync::Arc<dyn crate::services::scanner_service::Scanner>;
            let state = scanner_state_with(&fx, vec![scanner], path, content.clone(), |_| {}).await;

            let resp = call_rescan(state, &fx, path)
                .await
                .expect("a rescan answers with a built response");
            let status = resp.status();
            let body = json_body(resp).await;
            let stored = crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
                .lookup_verdict(
                    &digest,
                    crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                )
                .await
                .expect("read the stored verdict");
            release_rescan_slot(fx.repo_id);
            outcomes.push((path, status, body, stored.map(|r| r.verdict)));
            digests.push(digest);
        }

        fx.cleanup(&digests).await;

        for (path, status, body, stored) in outcomes {
            assert_eq!(
                status,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{path}: {body}"
            );
            assert_eq!(
                body["code"],
                serde_json::json!("RESCAN_SCAN_FAILED"),
                "{path}"
            );
            assert!(
                stored.is_none(),
                "{path}: an inconclusive rescan records no verdict: {stored:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Proxy scan visibility -- DB-backed
    // -----------------------------------------------------------------------

    /// A user with visibility into a fresh proxy repository, plus the read that
    /// every DB-backed case below performs. Factored out so the four tests
    /// carry only their own fixtures and assertions.
    struct ProxyScanFixture {
        pool: PgPool,
        user_id: Uuid,
        username: String,
        repo_id: Uuid,
        key: String,
        dir: std::path::PathBuf,
    }

    impl ProxyScanFixture {
        async fn new(pool: PgPool) -> Self {
            Self::with_format(pool, "pypi").await
        }

        /// A fresh Remote repository of `format`, with a member user.
        async fn with_format(pool: PgPool, format: &str) -> Self {
            use crate::api::handlers::test_db_helpers as tdh;
            let (user_id, username) = tdh::create_user(&pool).await;
            let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", format).await;
            tdh::grant_repo_access(&pool, repo_id, user_id).await;
            Self {
                pool,
                user_id,
                username,
                repo_id,
                key,
                dir,
            }
        }

        fn state(&self) -> SharedState {
            crate::api::handlers::test_db_helpers::build_state(
                self.pool.clone(),
                self.dir.to_string_lossy().as_ref(),
            )
        }

        async fn read(&self, query: ProxyScansQuery) -> Result<Json<ProxyScansResponse>> {
            let auth =
                crate::api::handlers::test_db_helpers::make_auth(self.user_id, &self.username);
            get_repo_proxy_scans(
                State(self.state()),
                Extension(Some(auth)),
                Path(self.key.clone()),
                Query(query),
            )
            .await
        }

        /// Read and unwrap, for the cases where a failure is a test bug.
        async fn read_ok(&self, query: ProxyScansQuery) -> ProxyScansResponse {
            self.read(query).await.expect("proxy-scan read").0
        }

        /// `proxy_scan_results` rows survive repository deletion (the FK is
        /// `ON DELETE SET NULL`), so digest-keyed fixtures are removed by hand.
        async fn cleanup(self, digests: &[String]) {
            let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = ANY($1)")
                .bind(digests)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
                .bind(self.repo_id)
                .execute(&self.pool)
                .await;
            crate::api::handlers::test_db_helpers::cleanup(&self.pool, self.repo_id, self.user_id)
                .await;
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Insert one `proxy_cache_artifacts` row for `repo_id`.
    async fn seed_cached_path(
        pool: &PgPool,
        repo_id: Uuid,
        path: &str,
        checksum: Option<&str>,
        cached_at: chrono::DateTime<chrono::Utc>,
    ) {
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
             (repository_id, path, storage_key, metadata_key, size_bytes, \
              checksum_sha256, cached_at) \
             VALUES ($1, $2, $3, $4, 1024, $5, $6)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(format!("proxy-cache/{}/{}/__content__", repo_id, path))
        .bind(format!(
            "proxy-cache/{}/{}/__cache_meta__.json",
            repo_id, path
        ))
        .bind(checksum)
        .bind(cached_at)
        .execute(pool)
        .await
        .expect("seed proxy_cache_artifacts");
    }

    /// Insert one digest-keyed verdict. `scan_type` is a parameter so the
    /// scan-type filter can be exercised with a second scanner's row.
    async fn seed_proxy_verdict(
        pool: &PgPool,
        checksum: &str,
        scan_type: &str,
        verdict: &str,
        findings: i32,
        scanned_at: chrono::DateTime<chrono::Utc>,
    ) {
        let vulnerable = verdict == PROXY_STATE_VULNERABLE;
        sqlx::query(
            "INSERT INTO proxy_scan_results \
             (checksum_sha256, scan_type, verdict, findings_count, critical_count, \
              max_severity, scanned_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(checksum)
        .bind(scan_type)
        .bind(verdict)
        .bind(findings)
        .bind(i32::from(vulnerable))
        .bind(vulnerable.then_some("critical"))
        .bind(scanned_at)
        .execute(pool)
        .await
        .expect("seed proxy_scan_results");
    }

    /// Shorthand for seeding a grype verdict, the scan type this endpoint reads.
    async fn seed_grype_verdict(
        pool: &PgPool,
        checksum: &str,
        verdict: &str,
        findings: i32,
        scanned_at: chrono::DateTime<chrono::Utc>,
    ) {
        seed_proxy_verdict(
            pool,
            checksum,
            crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
            verdict,
            findings,
            scanned_at,
        )
        .await;
    }

    /// A digest unique to this test run: `proxy_scan_results` is global by
    /// content hash, so fixtures must not collide across parallel tests.
    fn unique_digest() -> String {
        format!("{:0>64}", Uuid::new_v4().simple())
    }

    /// The endpoint must 401 an anonymous caller even on a PUBLIC repository.
    /// `require_visible` returns `Ok(())` immediately for `is_public`, so a
    /// handler that gated on visibility alone would publish verdict counts to
    /// the internet. DB-backed counterpart of
    /// `proxy_scans_authenticates_before_visibility_check`.
    #[tokio::test]
    async fn proxy_scans_requires_auth_even_on_public_repo() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool).await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("make repo public");

        let anon = get_repo_proxy_scans(
            State(fx.state()),
            Extension(None),
            Path(fx.key.clone()),
            Query(ProxyScansQuery::default()),
        )
        .await;
        assert!(
            matches!(anon, Err(AppError::Authentication(_))),
            "anonymous read of a PUBLIC repo's proxy scans must 401, got {:?}",
            anon.map(|_| "ok")
        );

        // The same request authenticated succeeds, proving the 401 came from
        // the auth gate and not from a missing repository.
        let ok = fx.read_ok(ProxyScansQuery::default()).await;
        assert_eq!(ok.summary.expect("summary"), ProxyScanSummary::default());

        fx.cleanup(&[]).await;
    }

    /// Route registration and the wire status code, over the real URL rather
    /// than a direct handler call: a typo in the path would make every
    /// unauthenticated probe 404 instead of 401, which is indistinguishable
    /// from "this deployment does not have the feature" and would silently
    /// leave the web on its fallback rendering.
    #[tokio::test]
    async fn proxy_scans_route_is_mounted_and_401s_anonymously() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool).await;
        let app = tdh::router_anon(repo_security_router(), fx.state());
        let (status, _body) = tdh::send(
            app,
            Request::builder()
                .uri(format!("/{}/security/proxy-scans", fx.key))
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "the route must be mounted and reject anonymous callers"
        );

        let app = tdh::router_with_auth(
            repo_security_router(),
            fx.state(),
            tdh::make_auth(fx.user_id, &fx.username),
        );
        let (status, body) = tdh::send(
            app,
            Request::builder()
                .uri(format!("/{}/security/proxy-scans?per_page=5", fx.key))
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(json["repository_key"], serde_json::json!(fx.key));
        assert_eq!(json["per_page"], serde_json::json!(5));
        assert_eq!(json["summary"]["total_digests"], serde_json::json!(0));
        assert!(
            !String::from_utf8_lossy(&body).contains("repository_id"),
            "the wire response must not carry repository_id"
        );

        fx.cleanup(&[]).await;
    }

    /// Summary counts DISTINCT DIGESTS, not paths: one repository routinely
    /// caches the same bytes at several paths. NULL-checksum placeholders are
    /// excluded from every state and reported as `pending_ingest` so the totals
    /// still reconcile with the artifact listing.
    #[tokio::test]
    async fn proxy_scans_summary_counts_distinct_digests() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool).await;
        let now = chrono::Utc::now();
        let (clean, vuln, unscanned) = (unique_digest(), unique_digest(), unique_digest());
        let seed = |path: &'static str, sum: Option<String>| {
            let (pool, repo_id) = (fx.pool.clone(), fx.repo_id);
            async move { seed_cached_path(&pool, repo_id, path, sum.as_deref(), now).await }
        };

        // The same clean digest cached at two paths is ONE clean digest.
        seed("simple/a/a-1.0.whl", Some(clean.clone())).await;
        seed("simple/a/a-1.0-copy.whl", Some(clean.clone())).await;
        seed("simple/b/b-1.0.whl", Some(vuln.clone())).await;
        seed("simple/c/c-1.0.whl", Some(unscanned.clone())).await;
        // Placeholder row: the checksum was never backfilled.
        seed("simple/d/d-1.0.whl", None).await;
        seed_grype_verdict(&fx.pool, &clean, PROXY_STATE_CLEAN, 0, now).await;
        seed_grype_verdict(&fx.pool, &vuln, PROXY_STATE_VULNERABLE, 4, now).await;

        let resp = fx.read_ok(ProxyScansQuery::default()).await;

        let summary = resp.summary.expect("list read carries a summary");
        assert_eq!(
            summary,
            ProxyScanSummary {
                clean: 1,
                vulnerable: 1,
                not_scanned: 1,
                pending_ingest: 1,
                total_digests: 3,
            },
            "summary must count distinct digests and bucket the placeholder"
        );
        assert_eq!(
            summary.clean + summary.vulnerable + summary.not_scanned,
            summary.total_digests,
            "per-state counts must partition the distinct digests"
        );
        // The paged list is over PATHS and excludes the placeholder row.
        assert_eq!(resp.total, 4);
        assert_eq!(resp.items.len(), 4);
        assert!(
            resp.items
                .iter()
                .all(|i| i.state != PROXY_STATE_PENDING_INGEST),
            "NULL-checksum rows must not appear in the paged list"
        );
        // Scanning was never configured for this repository -> the absent
        // `scan_configs` row must read as disabled, not as `unknown`.
        assert!(!resp.scan_on_proxy);
        assert_eq!(resp.proxy_scan_action, DEFAULT_PROXY_SCAN_ACTION);
        let not_scanned = resp
            .items
            .iter()
            .find(|i| i.state == PROXY_STATE_NOT_SCANNED)
            .expect("one not_scanned entry");
        assert_eq!(
            not_scanned.not_scanned_reason.as_deref(),
            Some(PROXY_REASON_SCANNING_DISABLED)
        );

        fx.cleanup(&[clean, vuln]).await;
    }

    /// Two guarantees on the `?path=` read:
    ///   * it resolves only within the calling repository, so a path cached by
    ///     someone else 404s with the same body as a path nobody cached;
    ///   * `scanned_at` is floored at the caller's own `cached_at`, so the
    ///     response cannot date another tenant's earlier pull of identical
    ///     bytes.
    #[tokio::test]
    async fn proxy_scans_path_lookup_is_repo_scoped_and_floors_scanned_at() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let (other_id, _other_key, other_dir) = tdh::create_repo(&pool, "remote", "pypi").await;

        let digest = unique_digest();
        // Truncated to MICROSECONDS at the source. `Utc::now()` carries
        // nanoseconds; `timestamptz` stores microseconds, so a raw `now()`
        // compares unequal to its own round trip whenever the clock hands back
        // a non-zero nanosecond remainder -- which is most of the time on CI
        // and rarely on a developer's machine. That asymmetry is what made this
        // assertion look flaky rather than wrong.
        let cached_at = chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 6);
        // Another tenant pulled byte-identical content a month before we did.
        let scanned_at = cached_at - chrono::Duration::days(30);
        seed_cached_path(
            &pool,
            fx.repo_id,
            "simple/x/x-1.0.whl",
            Some(&digest),
            cached_at,
        )
        .await;
        seed_cached_path(
            &pool,
            other_id,
            "simple/secret/s-1.0.whl",
            Some(&digest),
            cached_at,
        )
        .await;
        seed_grype_verdict(&pool, &digest, PROXY_STATE_CLEAN, 0, scanned_at).await;

        let query = |path: &str| ProxyScansQuery {
            path: Some(path.to_string()),
            ..Default::default()
        };

        let mine = fx.read_ok(query("simple/x/x-1.0.whl")).await;
        assert!(mine.summary.is_none(), "path read omits the summary");
        assert_eq!(mine.items.len(), 1);
        assert_eq!(mine.items[0].state, PROXY_STATE_CLEAN);
        assert_eq!(
            mine.items[0].scanned_at,
            Some(cached_at),
            "scanned_at must be floored at this repository's own cached_at"
        );

        // The other repository's path is cached, and shares our digest, but is
        // not ours: the same 404 as a path that was never cached at all.
        let foreign = fx.read(query("simple/secret/s-1.0.whl")).await;
        let absent = fx.read(query("simple/never/n-1.0.whl")).await;
        let msg = |r: Result<Json<ProxyScansResponse>>| match r {
            Err(AppError::NotFound(m)) => m,
            other => panic!("expected NotFound, got {:?}", other.map(|_| "ok")),
        };
        assert_eq!(msg(foreign), msg(absent), "404 bodies must be identical");

        fx.cleanup(&[digest]).await;
        tdh::cleanup_member_repo(&pool, other_id, &other_dir).await;
    }

    /// End to end for #3395: the `?path=` read answers "which CVE blocked my
    /// build?" for a vulnerable proxy-cached path, and stays silent for a
    /// clean one.
    ///
    /// The digest is never accepted from the caller — it comes from THIS
    /// repository's own catalog row — so the detail read inherits the
    /// path-keyed scoping the listing already has. That is asserted here by
    /// reading a path another repository cached at the same digest: it 404s
    /// rather than yielding the detail.
    #[tokio::test]
    async fn proxy_scan_path_read_returns_per_cve_detail_for_a_vulnerable_path() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let (other_id, _other_key, other_dir) = tdh::create_repo(&pool, "remote", "pypi").await;

        let vuln = unique_digest();
        let clean = unique_digest();
        let now = chrono::Utc::now();
        seed_cached_path(&pool, fx.repo_id, "simple/w/w-0.15.0.whl", Some(&vuln), now).await;
        seed_cached_path(&pool, fx.repo_id, "simple/c/c-1.0.whl", Some(&clean), now).await;
        // Another tenant holds the same vulnerable bytes at its own path.
        seed_cached_path(&pool, other_id, "simple/secret/s.whl", Some(&vuln), now).await;
        seed_grype_verdict(&pool, &vuln, PROXY_STATE_VULNERABLE, 2, now).await;
        seed_grype_verdict(&pool, &clean, PROXY_STATE_CLEAN, 0, now).await;

        ProxyScanService::new(pool.clone())
            .record_findings(
                &vuln,
                crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
                &[
                    crate::models::security::ProxyFinding {
                        cve_id: "CVE-2019-14806".to_string(),
                        severity: "high".to_string(),
                        package_name: Some("werkzeug".to_string()),
                        package_version: Some("0.15.0".to_string()),
                        fixed_version: Some("0.15.3".to_string()),
                        title: Some("insecure default".to_string()),
                        match_basis: "unknown".to_string(),
                    },
                    crate::models::security::ProxyFinding {
                        cve_id: "CVE-2020-28724".to_string(),
                        severity: "critical".to_string(),
                        package_name: Some("werkzeug".to_string()),
                        package_version: Some("0.15.0".to_string()),
                        fixed_version: None,
                        title: None,
                        match_basis: "unknown".to_string(),
                    },
                ],
            )
            .await
            .expect("record findings");

        let query = |path: &str| ProxyScansQuery {
            path: Some(path.to_string()),
            ..Default::default()
        };

        let detail = fx.read_ok(query("simple/w/w-0.15.0.whl")).await;
        let entry = &detail.items[0];
        assert_eq!(entry.state, PROXY_STATE_VULNERABLE);
        let findings = entry
            .findings
            .as_ref()
            .expect("vulnerable path carries CVEs");
        assert_eq!(
            findings
                .iter()
                .map(|f| f.cve_id.as_str())
                .collect::<Vec<_>>(),
            vec!["CVE-2020-28724", "CVE-2019-14806"],
            "most severe first, so a truncated render shows what matters"
        );
        assert_eq!(findings[1].fixed_version.as_deref(), Some("0.15.3"));

        // Clean: no list at all, so it can never render as "we looked".
        let clean_read = fx.read_ok(query("simple/c/c-1.0.whl")).await;
        assert_eq!(clean_read.items[0].state, PROXY_STATE_CLEAN);
        assert!(clean_read.items[0].findings.is_none());

        // The paged listing never carries detail (N+1 avoidance, and it is an
        // overview surface).
        let listed = fx.read_ok(ProxyScansQuery::default()).await;
        assert!(
            listed.items.iter().all(|i| i.findings.is_none()),
            "the listing must not fan out one detail query per row"
        );

        // Cross-tenant: same digest, another repository's path, still a 404.
        match fx.read(query("simple/secret/s.whl")).await {
            Err(AppError::NotFound(m)) => assert_eq!(m, PROXY_PATH_NOT_FOUND_MSG),
            other => panic!("expected NotFound, got {:?}", other.map(|_| "ok")),
        }

        let _ = sqlx::query("DELETE FROM proxy_scan_findings WHERE checksum_sha256 = $1")
            .bind(&vuln)
            .execute(&pool)
            .await;
        fx.cleanup(&[vuln, clean]).await;
        tdh::cleanup_member_repo(&pool, other_id, &other_dir).await;
    }

    /// The rescan endpoint resolves its path in the CALLER's catalog only, and
    /// answers the canonical proxy 404 for anything else — so it cannot be
    /// used to probe another tenant's cache, and cannot be used to spend
    /// scanner CPU on a path the caller cannot see. Asserted before the
    /// throttle is claimed, so a probe cannot even consume the caller's own
    /// rescan budget.
    #[tokio::test]
    async fn rescan_rejects_paths_outside_the_callers_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let (other_id, _other_key, other_dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        let digest = unique_digest();
        let now = chrono::Utc::now();
        seed_cached_path(&pool, other_id, "simple/secret/s.whl", Some(&digest), now).await;

        let rescan = |path: &str| {
            let state = fx.state();
            let auth = tdh::make_auth(fx.user_id, &fx.username);
            let key = fx.key.clone();
            let body = ProxyRescanRequest {
                path: path.to_string(),
            };
            async move {
                rescan_proxy_cached_path(State(state), Extension(Some(auth)), Path(key), Json(body))
                    .await
            }
        };

        let msg = |r: Result<axum::response::Response>| match r {
            Err(AppError::NotFound(m)) => m,
            other => panic!("expected NotFound, got {:?}", other.map(|_| "ok")),
        };
        assert_eq!(
            msg(rescan("simple/secret/s.whl").await),
            PROXY_PATH_NOT_FOUND_MSG,
            "another tenant's cached path is indistinguishable from an absent one"
        );
        assert_eq!(
            msg(rescan("simple/never/n.whl").await),
            PROXY_PATH_NOT_FOUND_MSG
        );

        // An empty path is a client error, not a 404 — a 404 would imply the
        // server looked something up.
        match rescan("   ").await {
            Err(AppError::Validation(_)) => {}
            other => panic!("expected Validation, got {:?}", other.map(|_| "ok")),
        }

        fx.cleanup(&[digest]).await;
        tdh::cleanup_member_repo(&pool, other_id, &other_dir).await;
    }

    /// `uq_proxy_scan` is `(checksum_sha256, scan_type)`, so a second scanner
    /// writing verdicts for the same digest is legal. The join must filter on
    /// `PROXY_SCAN_TYPE`: unfiltered, the entry would either duplicate or pick
    /// up a foreign scanner's verdict.
    #[tokio::test]
    async fn proxy_scans_ignore_other_scan_types() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let digest = unique_digest();
        let now = chrono::Utc::now();
        seed_cached_path(&pool, fx.repo_id, "simple/y/y-1.0.whl", Some(&digest), now).await;
        // A different scan type only. The grype-keyed read must not see it.
        seed_proxy_verdict(&pool, &digest, "trivy", PROXY_STATE_CLEAN, 0, now).await;

        // Turn proxy scanning ON so the reason distinguishes "disabled" from
        // "no row for this scanner".
        ScanConfigService::new(pool.clone())
            .upsert_config(
                fx.repo_id,
                &UpsertScanConfigRequest {
                    scan_on_proxy: Some(true),
                    ..Default::default()
                },
            )
            .await
            .expect("enable scan_on_proxy");

        let resp = fx.read_ok(ProxyScansQuery::default()).await;

        assert!(resp.scan_on_proxy, "enforcement context must be reported");
        assert_eq!(resp.items.len(), 1, "the join must not duplicate the path");
        assert_eq!(resp.items[0].state, PROXY_STATE_NOT_SCANNED);
        assert_eq!(
            resp.items[0].not_scanned_reason.as_deref(),
            Some(PROXY_REASON_UNKNOWN),
            "scanning is enabled, so the reason is unknown -- not disabled"
        );
        let summary = resp.summary.expect("summary");
        assert_eq!(summary.not_scanned, 1);
        assert_eq!(summary.clean, 0);

        fx.cleanup(&[digest]).await;
    }

    /// A pull-through cache stores the upstream INDEX responses beside the
    /// packages, and they were counted as unscanned items. That is a permanent
    /// false positive in a security view: an HTML index page has no package
    /// inventory, so no scan can ever clear it and the operator is shown an
    /// "unknown" status with no available remedy.
    ///
    /// This is the reported fixture exactly -- two packages and their two
    /// index pages. The true unscanned count is ZERO.
    #[tokio::test]
    async fn proxy_scans_exclude_cached_index_responses() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool).await;
        let now = chrono::Utc::now();
        let (clean, vuln) = (unique_digest(), unique_digest());
        let seed = |path: &'static str, sum: Option<String>| {
            let (pool, repo_id) = (fx.pool.clone(), fx.repo_id);
            async move { seed_cached_path(&pool, repo_id, path, sum.as_deref(), now).await }
        };

        seed("simple/idna/", Some(unique_digest())).await;
        seed(
            "simple/idna/idna-3.18-py3-none-any.whl",
            Some(clean.clone()),
        )
        .await;
        seed("simple/pyyaml/", Some(unique_digest())).await;
        seed("simple/pyyaml/PyYAML-5.3.1.tar.gz", Some(vuln.clone())).await;
        // The PEP 691 JSON index, which has a basename rather than a trailing
        // slash. Also a placeholder index row: excluded before it can be
        // counted as `pending_ingest`.
        seed("simple/idna/index.v1+json", Some(unique_digest())).await;
        seed("simple/pyyaml/index.v1+json", None).await;
        seed_grype_verdict(&fx.pool, &clean, PROXY_STATE_CLEAN, 0, now).await;
        seed_grype_verdict(&fx.pool, &vuln, PROXY_STATE_VULNERABLE, 3, now).await;

        let resp = fx.read_ok(ProxyScansQuery::default()).await;
        let summary = resp.summary.expect("summary");
        assert_eq!(
            summary,
            ProxyScanSummary {
                clean: 1,
                vulnerable: 1,
                not_scanned: 0,
                pending_ingest: 0,
                total_digests: 2,
            },
            "index responses are not artifacts and must not be counted"
        );
        let listed: Vec<&str> = resp.items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            listed.len(),
            2,
            "only the two packages are listed, got {:?}",
            listed
        );
        assert!(
            listed.contains(&"simple/idna/idna-3.18-py3-none-any.whl")
                && listed.contains(&"simple/pyyaml/PyYAML-5.3.1.tar.gz"),
            "got {:?}",
            listed
        );
        assert_eq!(resp.total, 2, "`total` must match the filtered listing");

        // The single-path read agrees: an index path is not an artifact here.
        let index_lookup = fx
            .read(ProxyScansQuery {
                path: Some("simple/idna/".to_string()),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(index_lookup, Err(AppError::NotFound(_))),
            "a cached index path must not resolve as an artifact"
        );

        fx.cleanup(&[clean, vuln]).await;
    }

    /// The exclusion must be narrow. A package whose name legitimately looks
    /// index-like still has to list and still has to be scanned -- silently
    /// dropping a real artifact from a security view is a worse failure than
    /// the false positive this filter removes.
    #[tokio::test]
    async fn proxy_scans_keep_artifacts_with_index_like_names() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool).await;
        let now = chrono::Utc::now();
        let seed = |path: &'static str| {
            let (pool, repo_id) = (fx.pool.clone(), fx.repo_id);
            let digest = unique_digest();
            async move {
                seed_cached_path(&pool, repo_id, path, Some(&digest), now).await;
                digest
            }
        };

        // A package literally named `index`; a file whose basename merely ENDS
        // with the index basename; and a detached signature over an index.
        let digests = vec![
            seed("simple/index/index-1.0.tar.gz").await,
            seed("simple/foo/my-index.v1+json").await,
            seed("simple/foo/index.v1+json.asc").await,
        ];

        let resp = fx.read_ok(ProxyScansQuery::default()).await;
        let summary = resp.summary.expect("summary");
        assert_eq!(
            summary.total_digests, 3,
            "index-like artifact names must not be filtered out"
        );
        assert_eq!(
            summary.not_scanned, 3,
            "they are real artifacts with no verdict, so they stay unscanned"
        );
        assert_eq!(resp.items.len(), 3);

        fx.cleanup(&digests).await;
    }

    /// Paging must not run off the end of the catalog, and `total` counts the
    /// paths the list can return (placeholders excluded), so a client can page
    /// to exactly the last entry.
    #[tokio::test]
    async fn proxy_scans_pages_the_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = ProxyScanFixture::new(pool.clone()).await;
        let base = chrono::Utc::now();
        let mut digests = Vec::new();
        for i in 0..3i64 {
            let d = unique_digest();
            seed_cached_path(
                &pool,
                fx.repo_id,
                &format!("simple/p/p-{}.whl", i),
                Some(&d),
                base - chrono::Duration::minutes(i),
            )
            .await;
            digests.push(d);
        }
        seed_cached_path(&pool, fx.repo_id, "simple/p/pending.whl", None, base).await;

        let page = |page: i64| ProxyScansQuery {
            path: None,
            page: Some(page),
            per_page: Some(2),
        };

        let first = fx.read_ok(page(1)).await;
        assert_eq!(first.total, 3, "placeholder rows are not listable");
        assert_eq!(first.per_page, 2);
        assert_eq!(first.items.len(), 2);
        // Newest cache entry first.
        assert_eq!(first.items[0].path, "simple/p/p-0.whl");

        let second = fx.read_ok(page(2)).await;
        assert_eq!(second.page, 2);
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.items[0].path, "simple/p/p-2.whl");

        assert!(
            fx.read_ok(page(9)).await.items.is_empty(),
            "past the end is empty"
        );

        fx.cleanup(&digests).await;
    }

    /// DB-backed (#2750, sibling of #2603): a non-admin member holding only
    /// `write` (developer role via `grant_repo_access`, no fine-grained `admin`
    /// grant) is DENIED `update_repo_security`, and the denied request must not
    /// persist a scan config; granting the repository `admin` action lets it
    /// through; a global admin always passes. Scan configuration gates the
    /// vulnerability-scanning / block-on-severity supply chain, so write-level
    /// access (artifact publishing) must not suffice to disable it.
    #[tokio::test]
    async fn update_repo_security_requires_repo_admin_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        // Write-level membership only (developer role): passes the tenant gate.
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let auth = tdh::make_auth(user_id, &username);

        // The exploit shape: turn scanning and the block-on-severity gate off.
        let body = || UpsertScanConfigRequest {
            scan_enabled: Some(false),
            block_on_policy_violation: Some(false),
            ..Default::default()
        };

        // 1) Write-only member -> 403, and nothing persisted.
        let denied = update_repo_security(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path(key.clone()),
            Json(body().into()),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "write-only member must be denied (403) update_repo_security: {denied:?}"
        );
        let persisted = ScanConfigService::new(pool.clone())
            .get_config(repo_id)
            .await
            .expect("get_config");
        assert!(
            persisted.is_none(),
            "denied update_repo_security must not persist a scan config"
        );

        // 2) Grant repository `admin` -> allowed. Rebuild state so the
        // permission-service cache (which recorded the pre-grant deny above)
        // is empty and the new grant is resolved from the database.
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let allowed = update_repo_security(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path(key.clone()),
            Json(body().into()),
        )
        .await;
        assert!(
            allowed.is_ok(),
            "repo-admin member must pass update_repo_security: {allowed:?}"
        );

        // 3) Global admin -> allowed.
        let admin = tdh::admin_auth(Uuid::new_v4(), "root");
        let admin_ok = update_repo_security(
            State(state.clone()),
            Extension(Some(admin)),
            Path(key.clone()),
            Json(
                UpsertScanConfigRequest {
                    scan_enabled: Some(true),
                    ..Default::default()
                }
                .into(),
            ),
        )
        .await;
        assert!(
            admin_ok.is_ok(),
            "global admin must pass update_repo_security: {admin_ok:?}"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #4994: only an instance administrator sets a repository's
    /// uncataloged policy (`warn` relaxes every gate that fails closed on the
    /// grade status); the write recalculates the score under it, and the
    /// coverage listing names the artifact behind `coverage.uncataloged`.
    #[tokio::test]
    async fn uncataloged_policy_and_coverage_listing_db_4994() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let artifact_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
                content_type, storage_key) \
             VALUES ($1, $2, 'docs.tar.gz', 'docs/docs.tar.gz', 1, repeat('a', 64), \
                'application/gzip', 'docs/docs.tar.gz')",
        )
        .bind(artifact_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("artifact");
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                completed_at, scan_completeness, scan_completeness_reason) \
             VALUES ($1, $2, 'dependency', 'completed', NOW(), 'not_cataloged', 'no catalog')",
        )
        .bind(artifact_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("scan");

        let body = || {
            Json(UncatalogedPolicyRequest {
                uncataloged_policy: UncatalogedPolicy::Warn,
            })
        };
        // A repository administrator is not enough.
        let denied = set_uncataloged_policy(
            State(state.clone()),
            Extension(Some(tdh::make_auth(user_id, &username))),
            Path(key.clone()),
            body(),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "{denied:?}"
        );
        let stored: String =
            sqlx::query_scalar("SELECT uncataloged_policy FROM repositories WHERE id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, "fail", "the default, unchanged by a refused write");

        let admin = tdh::admin_auth(Uuid::new_v4(), "root");
        let ok = set_uncataloged_policy(
            State(state.clone()),
            Extension(Some(admin.clone())),
            Path(key.clone()),
            body(),
        )
        .await
        .expect("instance admin sets warn")
        .0;
        assert_eq!(ok.uncataloged_policy, UncatalogedPolicy::Warn);
        assert_eq!(ok.score.grade_status, "rated", "recalculated under warn");
        assert!(ok.score.has_uncataloged_scan);
        assert_eq!(ok.score.coverage.as_ref().map(|c| c.uncataloged), Some(1));

        let got = get_repo_security(
            State(state.clone()),
            Extension(Some(admin.clone())),
            Path(key.clone()),
        )
        .await
        .expect("get")
        .0;
        assert_eq!(got.uncataloged_policy, UncatalogedPolicy::Warn);

        let listing = list_repo_coverage_artifacts(
            State(state.clone()),
            Extension(Some(admin.clone())),
            Path(key.clone()),
            Query(CoverageArtifactsQuery::default()),
        )
        .await
        .expect("list")
        .0;
        assert_eq!((listing.total, listing.counts.uncataloged), (1, 1));
        assert_eq!(listing.items[0].artifact_id, artifact_id);
        assert_eq!(
            listing.items[0].scans[0].reason.as_deref(),
            Some("no catalog")
        );
        let json = serde_json::to_value(&listing).unwrap();
        assert_eq!(json["items"][0]["coverage_status"], "uncataloged");

        let bad = list_repo_coverage_artifacts(
            State(state.clone()),
            Extension(Some(admin)),
            Path(key.clone()),
            Query(CoverageArtifactsQuery {
                status: Some("ignore".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert!(matches!(bad, Err(AppError::Validation(_))), "{bad:?}");

        let _ = sqlx::query("DELETE FROM repo_security_scores WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GHSA-gvhj-8vg9-358g: a user holding `repository:admin` who presents an
    /// API token minted with only `read:artifacts` must NOT be able to change
    /// the repository's scan configuration. The four sibling
    /// repository-configuration handlers (`set_cache_ttl`,
    /// `set_npm_scope_policy`, `invalidate_cache`, `set_egress_proxy`) all
    /// refuse such a token at the `write:repositories` scope gate; this one
    /// must too. The same user's `write:repositories` token still succeeds.
    #[tokio::test]
    async fn update_repo_security_requires_write_repositories_scope_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let token = |scope: &str| AuthExtension {
            is_api_token: true,
            scopes: Some(vec![scope.to_string()]),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(vec![repo_id]),
            ..tdh::make_auth(user_id, &username)
        };
        let body = || UpsertScanConfigRequest {
            scan_enabled: Some(false),
            block_on_policy_violation: Some(false),
            ..Default::default()
        };

        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let refused = update_repo_security(
            State(state),
            Extension(Some(token("read:artifacts"))),
            Path(key.clone()),
            Json(body().into()),
        )
        .await;
        let persisted_after_refusal = ScanConfigService::new(pool.clone())
            .get_config(repo_id)
            .await
            .expect("get_config");

        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let allowed = update_repo_security(
            State(state),
            Extension(Some(token("write:repositories"))),
            Path(key.clone()),
            Json(body().into()),
        )
        .await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        match refused {
            Err(AppError::Authorization(msg)) => assert!(
                msg.contains("scope"),
                "the refusal must come from the scope gate: {msg}"
            ),
            other => panic!("a read:artifacts token must be refused (403), got: {other:?}"),
        }
        assert!(
            persisted_after_refusal.is_none(),
            "a refused update_repo_security must not persist a scan config"
        );
        assert!(
            allowed.is_ok(),
            "a write:repositories token with repository:admin must pass: {allowed:?}"
        );
    }

    /// #4777: the cross-repository proxy-blocked list names what each
    /// repository's gate refuses, with its CVE ids most severe first; the
    /// severity filter and the admin gate apply; the dashboard counts it in
    /// `proxy_blocked` (and still in `policy_violations_blocked`).
    #[tokio::test]
    async fn proxy_blocked_list_and_dashboard_count_4777_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let digest = format!("{:064x}", Uuid::new_v4().as_u128());
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, scan_on_proxy, \
                                       block_on_policy_violation, severity_threshold, \
                                       proxy_scan_action) \
             VALUES ($1, true, false, true, false, 'high', 'fail_open')",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("scan config");
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key, \
                                                size_bytes, checksum_sha256) \
             VALUES ($1, 'evil/-/evil-1.0.0.tgz', 'k', 'm', 8, $2)",
        )
        .bind(repo_id)
        .bind(&digest)
        .execute(&pool)
        .await
        .expect("cache row");
        sqlx::query(
            "INSERT INTO proxy_scan_results (checksum_sha256, scan_type, verdict, findings_count, \
                                             high_count, medium_count, max_severity) \
             VALUES ($1, 'grype', 'vulnerable', 2, 1, 1, 'high')",
        )
        .bind(&digest)
        .execute(&pool)
        .await
        .expect("verdict");
        for (cve, sev) in [("CVE-2026-0002", "medium"), ("CVE-2026-0001", "high")] {
            sqlx::query(
                "INSERT INTO proxy_scan_findings (checksum_sha256, scan_type, cve_id, severity) \
                 VALUES ($1, 'grype', $2, $3)",
            )
            .bind(&digest)
            .bind(cve)
            .bind(sev)
            .execute(&pool)
            .await
            .expect("finding");
        }
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let admin = tdh::admin_auth(user_id, &username);
        let list = |auth: AuthExtension, min: Option<&str>| {
            let state = state.clone();
            let key = key.clone();
            let min = min.map(str::to_string);
            async move {
                list_proxy_blocked(
                    State(state),
                    Extension(auth),
                    Query(ProxyBlockedQuery {
                        repository: Some(key),
                        min_severity: min,
                        would_block: None,
                        page: None,
                        per_page: None,
                    }),
                )
                .await
            }
        };
        let all = list(admin.clone(), None).await.expect("list").0;
        let critical_only = list(admin.clone(), Some("critical")).await.expect("crit").0;
        let bad = list(admin.clone(), Some("severe")).await;
        let non_admin = list(tdh::make_auth(user_id, &username), None).await;
        let dashboard = get_dashboard(State(state.clone()), Extension(admin.clone()))
            .await
            .expect("dashboard")
            .0;

        let _ = sqlx::query("DELETE FROM proxy_scan_findings WHERE checksum_sha256 = $1")
            .bind(&digest)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(&digest)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(all.pagination.total, 1);
        let item = &all.items[0];
        assert_eq!(item.repository_key, key);
        assert_eq!(item.path, "evil/-/evil-1.0.0.tgz");
        assert_eq!(item.name, "evil-1.0.0.tgz");
        assert_eq!(item.checksum_sha256, digest);
        assert_eq!(item.max_severity.as_deref(), Some("high"));
        assert_eq!(item.cve_ids, vec!["CVE-2026-0001", "CVE-2026-0002"]);
        assert!(
            critical_only.items.is_empty(),
            "a high verdict is below critical"
        );
        assert!(matches!(bad, Err(AppError::Validation(_))));
        assert!(matches!(non_admin, Err(AppError::Authorization(_))));
        assert!(dashboard.proxy_blocked >= 1);
        assert!(dashboard.policy_violations_blocked >= dashboard.proxy_blocked);
    }

    /// `unread:high` is how the database stores a severity, not one a client
    /// knows. Every response and audit entry that shows a stored verdict must
    /// say `high`, and the severity filter must read it as `high`.
    #[tokio::test]
    async fn a_stored_unread_mark_is_never_shown_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::handlers::{admin, download_holds};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let digest = format!("{:064x}", Uuid::new_v4().as_u128());
        let path = "evil/-/evil-1.0.0.tgz";
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, scan_on_proxy, \
                                       block_on_policy_violation, severity_threshold, \
                                       proxy_scan_action) \
             VALUES ($1, true, false, true, true, 'high', 'fail_open')",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("scan config");
        let stored = Some(("vulnerable", Some("unread:high"), 1, Some(1), None, 0));
        seed_file_5232(&pool, repo_id, path, &digest, stored).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let auth = tdh::admin_auth(user_id, &username);
        let blocked = |min: Option<&str>, would_block: bool| {
            list_proxy_blocked(
                State(state.clone()),
                Extension(auth.clone()),
                Query(ProxyBlockedQuery {
                    repository: Some(key.clone()),
                    min_severity: min.map(str::to_string),
                    would_block: Some(would_block),
                    page: None,
                    per_page: None,
                }),
            )
        };
        let scans = |path: Option<&str>| {
            get_repo_proxy_scans(
                State(state.clone()),
                Extension(Some(auth.clone())),
                Path(key.clone()),
                Query(ProxyScansQuery {
                    path: path.map(str::to_string),
                    ..Default::default()
                }),
            )
        };
        let json = |value: serde_json::Result<serde_json::Value>| value.expect("json").to_string();
        let list = blocked(None, false).await.expect("blocked").0;
        let at_high = blocked(Some("high"), false).await.expect("high").0;
        let at_critical = blocked(Some("critical"), false).await.expect("critical").0;
        let preview = blocked(None, true).await.expect("preview").0;
        let all_scans = scans(None).await.expect("scans").0;
        let one_scan = scans(Some(path)).await.expect("scan").0;
        let holds = download_holds::list_policy_blocks(
            State(state.clone()),
            Extension(auth.clone()),
            Query(download_holds::PolicyBlockListQuery {
                repository_key: Some(key.clone()),
                cursor: None,
                per_page: None,
            }),
        )
        .await
        .expect("policy blocks")
        .0;
        crate::api::handlers::proxy_helpers::note_stored_verdict_block(
            &pool, repo_id, path, &digest,
        );
        let refusal = tdh::audit_row_eventually(&pool, repo_id, "PROXY_SCAN_BLOCKED").await;
        let verdicts = admin::get_proxy_scan_verdicts(
            State(state.clone()),
            Extension(auth.clone()),
            Path(digest.clone()),
        )
        .await
        .expect("verdicts")
        .0;
        // Last: it removes the row.
        let deleted = admin::delete_proxy_scan_verdicts(
            State(state.clone()),
            Extension(auth.clone()),
            Path(digest.clone()),
        )
        .await
        .expect("delete")
        .0;
        let deletion: String = sqlx::query_scalar(
            "SELECT details::text FROM audit_log \
              WHERE action = $1 AND details->>'digest' = $2",
        )
        .bind("PROXY_SCAN_VERDICT_DELETED")
        .bind(&digest)
        .fetch_one(&pool)
        .await
        .expect("the deletion is audited");

        let shown = [
            ("blocked list", json(serde_json::to_value(&list))),
            ("filtered list", json(serde_json::to_value(&at_high))),
            ("would-block preview", json(serde_json::to_value(&preview))),
            ("proxy scans", json(serde_json::to_value(&all_scans))),
            ("one proxy scan", json(serde_json::to_value(&one_scan))),
            ("policy blocks", json(serde_json::to_value(&holds))),
            ("stored verdicts", json(serde_json::to_value(&verdicts))),
            ("deleted verdicts", json(serde_json::to_value(&deleted))),
            ("audit of the refusal", refusal.details.to_string()),
            ("audit of the deletion", deletion.replace("\": ", "\":")),
        ];
        let _ =
            sqlx::query("DELETE FROM audit_log WHERE resource_id = $1 OR details->>'digest' = $2")
                .bind(repo_id)
                .bind(&digest)
                .execute(&pool)
                .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        for (what, body) in shown {
            assert!(!body.contains("unread:"), "{what}: {body}");
            assert!(body.contains(r#""max_severity":"high""#), "{what}: {body}");
        }
        assert!(at_critical.items.is_empty(), "`high` is below `critical`");
    }

    /// The items of a #5232 list as `(path, digest)`, sorted.
    fn listed_5232(resp: &ProxyBlockedResponse, key: &str) -> Vec<(String, String)> {
        let mut v: Vec<_> = resp
            .items
            .iter()
            .filter(|i| i.repository_key == key)
            .map(|i| (i.path.clone(), i.checksum_sha256.clone()))
            .collect();
        v.sort();
        v
    }

    /// One cached path and, when `verdict` is set, the verdict of its digest:
    /// `(verdict, max_severity, findings_count, components_cataloged, pin, age_days)`.
    #[allow(clippy::type_complexity)]
    async fn seed_file_5232(
        pool: &PgPool,
        repo_id: Uuid,
        path: &str,
        digest: &str,
        verdict: Option<(&str, Option<&str>, i32, Option<i32>, Option<&str>, i32)>,
    ) {
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key, \
                                                size_bytes, checksum_sha256) \
             VALUES ($1, $2, $3, 'm', 8, $4)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(format!("{repo_id}/{path}"))
        .bind(digest)
        .execute(pool)
        .await
        .expect("cache row");
        let Some((verdict, severity, findings, cataloged, pin, age_days)) = verdict else {
            return;
        };
        sqlx::query(
            "INSERT INTO proxy_scan_results (checksum_sha256, scan_type, verdict, findings_count, \
                                             max_severity, components_cataloged, pin_identity, \
                                             scanned_at) \
             VALUES ($1, 'grype', $2, $3, $4, $5, $6, NOW() - make_interval(days => $7)) \
             ON CONFLICT (checksum_sha256, scan_type) DO NOTHING",
        )
        .bind(digest)
        .bind(verdict)
        .bind(findings)
        .bind(severity)
        .bind(cataloged)
        .bind(pin)
        .bind(age_days)
        .execute(pool)
        .await
        .expect("verdict");
    }

    /// What the real gate answers one pull of `digest` under the repository's
    /// stored policy, read the way a Remote arm reads it.
    async fn real_gate_5232(state: &SharedState, repo_id: Uuid, digest: &str) -> String {
        use crate::api::handlers::proxy_helpers::{
            gate_proxy_scan_serve, proxy_rescan_synthetic_artifact, remote_scan_policy,
            ProxyScanIdentity, ProxyScanMode, ProxyScanServeOutcome,
        };
        let (action, gate) = remote_scan_policy(&state.db, repo_id)
            .await
            .map_err(|_| "unreadable policy")
            .unwrap()
            .expect("scan-on-proxy is on");
        let bytes = bytes::Bytes::from_static(b"stub content");
        let synthetic = proxy_rescan_synthetic_artifact(
            repo_id,
            "p/-/p-1.tgz",
            digest,
            bytes.len() as i64,
            None,
        );
        match gate_proxy_scan_serve(
            state,
            repo_id,
            "p-1.tgz",
            digest,
            None,
            synthetic,
            &bytes,
            action,
            gate,
            ProxyScanIdentity::NotApplicable,
            ProxyScanMode::File,
        )
        .await
        {
            ProxyScanServeOutcome::Serve(served) => format!("serve:{served:?}"),
            ProxyScanServeOutcome::Deny(resp) => format!("deny:{}", resp.status().as_u16()),
        }
    }

    /// #5232: `would_block` previews enforcement. The list a `record_only`
    /// repository shows is the list `proxy-blocked` shows once it enforces,
    /// and every entry is what the real gate answers 403 to; no-verdict files
    /// are never listed but are counted, and are what the gate answers 423 to
    /// when it cannot scan. Existing `proxy_blocked` semantics do not move.
    #[tokio::test]
    async fn would_block_previews_what_the_gate_refuses_5232_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (a, a_key, a_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let (b, b_key, b_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let (helm, helm_key, helm_dir) = tdh::create_repo(&pool, "remote", "helm").await;
        let (off, off_key, off_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let (enf, enf_key, enf_dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let (mvn, mvn_key, mvn_dir) = tdh::create_repo(&pool, "remote", "maven").await;
        // (repository, scan_on_proxy, block_on_policy_violation, action)
        for (repo, on, block, action) in [
            (a, true, true, "record_only"),
            // No threshold opted in: the gate refuses any finding, so a low
            // verdict is in the preview although it is below "high".
            (b, true, false, "record_only"),
            // helm stores the settings, but its proxy path runs no gate.
            (helm, true, true, "record_only"),
            (off, false, true, "record_only"),
            (enf, true, true, "fail_closed"),
            (mvn, true, true, "record_only"),
        ] {
            sqlx::query(
                "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
                                           scan_on_proxy, block_on_policy_violation, \
                                           severity_threshold, proxy_scan_action) \
                 VALUES ($1, true, false, $2, $3, 'high', $4)",
            )
            .bind(repo)
            .bind(on)
            .bind(block)
            .bind(action)
            .execute(&pool)
            .await
            .expect("scan config");
        }
        let d = |_: &str| format!("{:064x}", Uuid::new_v4().as_u128());
        let (crit, high, med, ungraded, clean) = (d(""), d(""), d(""), d(""), d(""));
        let (none, errored, stale, nothing, pinned) = (d(""), d(""), d(""), d(""), d(""));
        let (packument, index, low, helm_d, off_d, enf_d) =
            (d(""), d(""), d(""), d(""), d(""), d(""));
        let (mvn_jar, mvn_index) = (d(""), d(""));
        let vuln = |sev| Some(("vulnerable", sev, 1, Some(5), None, 0));
        let f = |repo, path: &'static str, digest: String, v| (repo, path, digest, v);
        let files = vec![
            f(a, "crit/-/crit-1.tgz", crit.clone(), vuln(Some("critical"))),
            f(a, "high/-/high-1.tgz", high.clone(), vuln(Some("high"))),
            // The same digest at a second path: two items, one digest.
            f(a, "high/-/high-copy.tgz", high.clone(), vuln(Some("high"))),
            f(a, "med/-/med-1.tgz", med.clone(), vuln(Some("medium"))),
            f(a, "ungraded/-/u-1.tgz", ungraded.clone(), vuln(None)),
            f(
                a,
                "clean/-/c-1.tgz",
                clean.clone(),
                Some(("clean", None, 0, Some(5), None, 0)),
            ),
            f(a, "none/-/n-1.tgz", none.clone(), None),
            f(
                a,
                "errored/-/e-1.tgz",
                errored.clone(),
                Some(("error", None, 0, None, None, 0)),
            ),
            f(
                a,
                "stale/-/s-1.tgz",
                stale.clone(),
                Some(("vulnerable", Some("critical"), 1, Some(5), None, 40)),
            ),
            f(
                a,
                "nothing/-/n-1.tgz",
                nothing.clone(),
                Some(("clean", None, 0, Some(0), None, 0)),
            ),
            f(
                a,
                "pinned/-/p-1.tgz",
                pinned.clone(),
                Some(("clean", None, 0, Some(0), Some("npm|p|1"), 0)),
            ),
            // Cached metadata the gate never grades is not "no verdict".
            f(a, "packument", packument.clone(), None),
            f(a, "x/-/index.v1+json", index.clone(), None),
            f(b, "low/-/low-1.tgz", low.clone(), vuln(Some("low"))),
            f(helm, "h/-/h-1.tgz", helm_d.clone(), vuln(Some("critical"))),
            f(off, "o/-/o-1.tgz", off_d.clone(), vuln(Some("critical"))),
            f(enf, "e/-/e-1.tgz", enf_d.clone(), vuln(Some("critical"))),
            // Only the npm family keeps its packages under `/-/`.
            f(mvn, "org/x/1/x-1.jar", mvn_jar.clone(), None),
            f(mvn, "org/x/index.v1+json", mvn_index.clone(), None),
        ];
        for (repo, path, digest, verdict) in &files {
            seed_file_5232(&pool, *repo, path, digest, *verdict).await;
        }
        let state = tdh::build_state(pool.clone(), a_dir.to_string_lossy().as_ref());
        let admin = tdh::admin_auth(user_id, &username);
        let list =
            |auth: AuthExtension, repo: Option<String>, wb: Option<bool>, min: Option<&str>| {
                let state = state.clone();
                let min = min.map(str::to_string);
                async move {
                    list_proxy_blocked(
                        State(state),
                        Extension(auth),
                        Query(ProxyBlockedQuery {
                            repository: repo,
                            min_severity: min,
                            would_block: wb,
                            page: None,
                            per_page: Some(200),
                        }),
                    )
                    .await
                    .map(|j| j.0)
                }
            };
        let some = |k: &String| Some(k.clone());

        // Under record_only: today's view and the preview.
        let today_a = list(admin.clone(), some(&a_key), None, None)
            .await
            .expect("today");
        let today_false = list(admin.clone(), some(&a_key), Some(false), None)
            .await
            .expect("off");
        let preview_a = list(admin.clone(), some(&a_key), Some(true), None)
            .await
            .expect("preview");
        let preview_b = list(admin.clone(), some(&b_key), Some(true), None)
            .await
            .expect("b");
        let preview_helm = list(admin.clone(), some(&helm_key), Some(true), None)
            .await
            .expect("helm");
        let preview_off = list(admin.clone(), some(&off_key), Some(true), None)
            .await
            .expect("off");
        let preview_enf = list(admin.clone(), some(&enf_key), Some(true), None)
            .await
            .expect("enf");
        let today_enf = list(admin.clone(), some(&enf_key), None, None)
            .await
            .expect("enf today");
        let preview_mvn = list(admin.clone(), some(&mvn_key), Some(true), None)
            .await
            .expect("mvn");
        let crit_only = list(admin.clone(), some(&a_key), Some(true), Some("critical"))
            .await
            .expect("min");
        let unknown = list(
            admin.clone(),
            Some("no-such-repo-5232".into()),
            Some(true),
            None,
        )
        .await
        .expect("unknown");
        let across = list(admin.clone(), None, Some(true), None)
            .await
            .expect("across");
        let non_admin = list(
            tdh::make_auth(user_id, &username),
            some(&a_key),
            Some(true),
            None,
        )
        .await;
        let mut scoped_admin = tdh::admin_auth(user_id, &username);
        scoped_admin.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![a]);
        let scoped = list(scoped_admin, some(&a_key), Some(true), None).await;
        let dashboard = get_dashboard(State(state.clone()), Extension(admin.clone()))
            .await
            .expect("dashboard")
            .0;
        let default_json = serde_json::to_value(&today_enf).expect("json");
        let preview_json = serde_json::to_value(&preview_enf).expect("json");
        let served_crit = real_gate_5232(&state, a, &crit).await;
        // A digest of its own: serving it pending queues a scan that records
        // a verdict, and `none` has to reach the flip with no verdict.
        let pending_probe = d("");
        let served_none = real_gate_5232(&state, a, &pending_probe).await;

        // Flip to enforcement: what the preview said is what is now refused.
        sqlx::query("UPDATE scan_configs SET proxy_scan_action = 'fail_closed' WHERE repository_id = ANY($1)")
            .bind([a, b].as_slice())
            .execute(&pool)
            .await
            .expect("flip");
        let enforced_a = list(admin.clone(), some(&a_key), None, None)
            .await
            .expect("enforced a");
        let enforced_b = list(admin.clone(), some(&b_key), None, None)
            .await
            .expect("enforced b");
        let preview_after = list(admin.clone(), some(&a_key), Some(true), None)
            .await
            .expect("after");
        let mut gate_a = std::collections::HashMap::new();
        for digest in [
            &crit, &high, &ungraded, &med, &none, &errored, &stale, &nothing,
        ] {
            gate_a.insert(digest.clone(), real_gate_5232(&state, a, digest).await);
        }
        let gate_low = real_gate_5232(&state, b, &low).await;

        for digest in files.iter().map(|f| &f.2).chain([&pending_probe]) {
            let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
                .bind(digest)
                .execute(&pool)
                .await;
        }
        for (repo, dir) in [
            (b, &b_dir),
            (helm, &helm_dir),
            (off, &off_dir),
            (enf, &enf_dir),
            (mvn, &mvn_dir),
        ] {
            tdh::cleanup_member_repo(&pool, repo, dir).await;
        }
        tdh::cleanup(&pool, a, user_id).await;
        let _ = std::fs::remove_dir_all(&a_dir);

        // proxy_blocked keeps its meaning: record-only refuses nothing, and
        // an explicit `would_block=false` is the default.
        assert!(
            today_a.items.is_empty(),
            "record-only refuses nothing today"
        );
        assert!(today_a.would_block_summary.is_none());
        assert!(today_false.items.is_empty());
        assert!(today_false.would_block_summary.is_none());
        // The default response is byte-compatible: the new keys are absent.
        assert!(default_json.get("would_block_summary").is_none());
        assert!(default_json["items"][0].get("proxy_scan_action").is_none());
        assert_eq!(preview_json["items"][0]["proxy_scan_action"], "fail_closed");

        // The preview applies the gate, not the action.
        let want_a = {
            let mut v = vec![
                ("crit/-/crit-1.tgz".to_string(), crit.clone()),
                ("high/-/high-1.tgz".to_string(), high.clone()),
                ("high/-/high-copy.tgz".to_string(), high.clone()),
                ("ungraded/-/u-1.tgz".to_string(), ungraded.clone()),
            ];
            v.sort();
            v
        };
        assert_eq!(listed_5232(&preview_a, &a_key), want_a);
        assert_eq!(preview_a.pagination.total, 4, "items are paths");
        assert!(preview_a
            .items
            .iter()
            .all(|i| i.proxy_scan_action.as_deref() == Some("record_only")));
        assert_eq!(
            preview_a.would_block_summary,
            Some(ProxyWouldBlockSummary {
                would_block_digests: 3,
                no_verdict: 2,
                stale_verdict: 1,
                clean_graded_nothing: 1,
            }),
            "no-verdict files are counted apart and never listed"
        );
        assert_eq!(
            listed_5232(&preview_b, &b_key),
            vec![("low/-/low-1.tgz".to_string(), low.clone())],
            "no threshold opted in: any finding would be refused"
        );
        assert!(preview_helm.items.is_empty(), "helm runs no gate");
        assert_eq!(
            preview_helm.would_block_summary,
            Some(ProxyWouldBlockSummary::default())
        );
        assert!(
            preview_off.items.is_empty(),
            "scanning off has no gate to preview"
        );
        assert_eq!(
            preview_off.would_block_summary,
            Some(ProxyWouldBlockSummary::default())
        );
        assert_eq!(
            preview_mvn.would_block_summary.as_ref().unwrap().no_verdict,
            1
        );
        // An enforcing repository is in both views, the same way.
        assert_eq!(
            listed_5232(&preview_enf, &enf_key),
            listed_5232(&today_enf, &enf_key)
        );
        assert_eq!(listed_5232(&today_enf, &enf_key).len(), 1);
        // Filters and scoping apply to the preview as to the list.
        let crit_paths: Vec<_> = crit_only.items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(crit_paths, vec!["crit/-/crit-1.tgz", "ungraded/-/u-1.tgz"]);
        assert_eq!(
            crit_only
                .would_block_summary
                .as_ref()
                .unwrap()
                .would_block_digests,
            2
        );
        assert!(unknown.items.is_empty());
        assert_eq!(
            unknown.would_block_summary,
            Some(ProxyWouldBlockSummary::default())
        );
        assert_eq!(listed_5232(&across, &a_key), want_a);
        assert_eq!(listed_5232(&across, &b_key).len(), 1);
        assert_eq!(listed_5232(&across, &enf_key).len(), 1);
        assert!(matches!(non_admin, Err(AppError::Authorization(_))));
        assert!(matches!(scoped, Err(AppError::Authorization(_))));
        // crit, high, ungraded and low are recorded, not refused.
        assert!(dashboard.proxy_would_block >= dashboard.proxy_blocked + 4);

        // Record-only serves them.
        assert_eq!(served_crit, "serve:Recorded");
        assert_eq!(served_none, "serve:Pending");

        // Preview and enforcement agree: the list, then the gate itself.
        assert_eq!(listed_5232(&enforced_a, &a_key), want_a);
        assert_eq!(listed_5232(&preview_after, &a_key), want_a);
        assert_eq!(
            listed_5232(&enforced_b, &b_key),
            vec![("low/-/low-1.tgz".to_string(), low.clone())]
        );
        for digest in [&crit, &high, &ungraded] {
            assert_eq!(gate_a[digest], "deny:403", "a listed digest is refused");
        }
        assert_eq!(gate_low, "deny:403");
        assert_eq!(
            gate_a[&med], "serve:Clean",
            "below the threshold: not listed, served"
        );
        // Counted apart: no scanner here, so the inline scan is inconclusive.
        for digest in [&none, &stale, &nothing] {
            assert_eq!(
                gate_a[digest], "deny:423",
                "no usable verdict is scanned inline"
            );
        }
    }

    /// #5232: `clean_graded_nothing` is counted in SQL over the whole catalog;
    /// it must hold for exactly the rows the gate's own
    /// `clean_verdict_graded_nothing` declines to reuse.
    #[tokio::test]
    async fn clean_graded_nothing_count_agrees_with_the_gate_5232_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::{clean_verdict_graded_nothing, ProxyScanRow};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, scan_on_proxy, \
                                       block_on_policy_violation, severity_threshold, \
                                       proxy_scan_action) \
             VALUES ($1, true, false, true, true, 'high', 'record_only')",
        )
        .bind(repo)
        .execute(&pool)
        .await
        .expect("scan config");
        let mut digests = Vec::new();
        let mut want = 0;
        for verdict in ["clean", "vulnerable"] {
            for findings in [0, 1] {
                for cataloged in [None, Some(0), Some(5)] {
                    for pin in [None, Some("npm|p|1")] {
                        let digest = format!("{:064x}", Uuid::new_v4().as_u128());
                        seed_file_5232(
                            &pool,
                            repo,
                            &format!("p{}/-/p.tgz", digests.len()),
                            &digest,
                            Some((verdict, None, findings, cataloged, pin, 0)),
                        )
                        .await;
                        let row = ProxyScanRow {
                            checksum_sha256: digest.clone(),
                            scan_type: "grype".to_string(),
                            verdict: verdict.to_string(),
                            findings_count: findings,
                            critical_count: 0,
                            high_count: 0,
                            medium_count: 0,
                            low_count: 0,
                            max_severity: None,
                            scanner_version: None,
                            scanned_at: chrono::Utc::now(),
                        };
                        if clean_verdict_graded_nothing(&row, pin, cataloged) {
                            want += 1;
                        }
                        digests.push(digest);
                    }
                }
            }
        }
        let counts = ScanResultService::new(pool.clone())
            .count_proxy_no_verdict(Some(&key))
            .await
            .expect("counts");
        for digest in &digests {
            let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
                .bind(digest)
                .execute(&pool)
                .await;
        }
        tdh::cleanup_member_repo(&pool, repo, &dir).await;

        assert!(want > 0);
        assert_eq!(counts.clean_graded_nothing, want);
        assert_eq!(counts.no_verdict, 0);
        assert_eq!(counts.stale_verdict, 0);
    }

    /// #4363: an instance administrator's write locks the repository's proxy
    /// scan policy. While locked, a repository administrator can tighten it
    /// but every weakening (record_only, fail_closed -> fail_open, scan off,
    /// opting into or raising a threshold) and any attempt to touch the lock
    /// is a 403 that writes nothing; the GET shows the lock; the instance
    /// administrator can hand the policy back, after which the repository
    /// administrator may weaken it again.
    #[tokio::test]
    async fn instance_lock_stops_a_repository_admin_weakening_the_proxy_scan_policy_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let repo_admin = tdh::make_auth(user_id, &username);
        let instance_admin = tdh::admin_auth(user_id, &username);
        let put = |auth: AuthExtension, body: serde_json::Value| {
            let state = state.clone();
            let key = key.clone();
            async move {
                let body: UpdateRepoSecurityRequest =
                    serde_json::from_value(body).expect("request body");
                update_repo_security(State(state), Extension(Some(auth)), Path(key), Json(body))
                    .await
            }
        };
        let current = || async {
            let c = ScanConfigService::new(pool.clone())
                .get_config(repo_id)
                .await
                .expect("get_config")
                .expect("config row");
            (
                c.scan_on_proxy,
                c.proxy_scan_action,
                c.block_on_policy_violation,
                c.severity_threshold,
            )
        };

        // Instance administrator sets the policy: locked by default.
        let set = put(
            instance_admin.clone(),
            serde_json::json!({
                "scan_enabled": true, "scan_on_proxy": true, "proxy_scan_action": "fail_open",
                "block_on_policy_violation": true, "severity_threshold": "high"
            }),
        )
        .await
        .expect("instance write");
        let locked_after_set = set.0.instance_locked;
        let shown = get_repo_security(
            State(state.clone()),
            Extension(Some(repo_admin.clone())),
            Path(key.clone()),
        )
        .await
        .expect("get")
        .0
        .config
        .expect("config")
        .instance_locked;
        let baseline = current().await;

        let mut refused = Vec::new();
        for body in [
            serde_json::json!({"proxy_scan_action": "record_only"}),
            serde_json::json!({"scan_on_proxy": false}),
            serde_json::json!({"severity_threshold": "critical"}),
            serde_json::json!({"instance_locked": false}),
            serde_json::json!({"instance_locked": true}),
        ] {
            let r = put(repo_admin.clone(), body.clone()).await;
            refused.push((body, matches!(r, Err(AppError::Authorization(_)))));
        }
        let after_refusals = current().await;

        // Tightening is still the repository administrator's to make.
        let tighten_action = put(
            repo_admin.clone(),
            serde_json::json!({"proxy_scan_action": "fail_closed"}),
        )
        .await;
        let tighten_threshold = put(
            repo_admin.clone(),
            serde_json::json!({"severity_threshold": "medium"}),
        )
        .await;
        let weaken_back = put(
            repo_admin.clone(),
            serde_json::json!({"proxy_scan_action": "fail_open"}),
        )
        .await;

        // Handed back: the repository administrator may weaken it again.
        let handed_back = put(
            instance_admin.clone(),
            serde_json::json!({"instance_locked": false}),
        )
        .await
        .expect("hand back");
        let weaken_after_unlock = put(
            repo_admin.clone(),
            serde_json::json!({"proxy_scan_action": "record_only"}),
        )
        .await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(locked_after_set, "an instance write locks by default");
        assert!(shown, "the GET shows the lock");
        for (body, was_refused) in &refused {
            assert!(
                was_refused,
                "a repository admin must be refused (403) for {body} while locked"
            );
        }
        assert_eq!(after_refusals, baseline, "a refused write changes nothing");
        assert!(tighten_action.is_ok(), "fail_open -> fail_closed tightens");
        assert!(tighten_threshold.is_ok(), "high -> medium tightens");
        assert!(
            matches!(weaken_back, Err(AppError::Authorization(_))),
            "fail_closed -> fail_open weakens: {weaken_back:?}"
        );
        assert!(!handed_back.0.instance_locked);
        assert!(
            weaken_after_unlock.is_ok(),
            "an unlocked policy is the repository admin's again: {weaken_after_unlock:?}"
        );
    }

    /// #3645: `proxy_scan_action = record_only` round-trips through the
    /// repository security API (case-insensitively, and survives a partial
    /// PUT that omits it), resolves to the never-blocking gate, a malformed
    /// action is a 400 that writes nothing, and EVERY scan-config change --
    /// and only a change -- is audited with the before and after states.
    #[tokio::test]
    async fn record_only_proxy_scan_action_round_trips_and_is_audited_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::{ProxyScanAction, ProxySeverityGate};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        tdh::grant_repo_admin(&pool, repo_id, user_id).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let auth = tdh::make_auth(user_id, &username);
        let put = |body: UpsertScanConfigRequest| {
            update_repo_security(
                State(state.clone()),
                Extension(Some(auth.clone())),
                Path(key.clone()),
                Json(body.into()),
            )
        };

        // Opt in to record-only, with the #3868 reporter's threshold knobs.
        let Json(resp) = put(UpsertScanConfigRequest {
            scan_enabled: Some(true),
            scan_on_proxy: Some(true),
            block_on_policy_violation: Some(false),
            severity_threshold: Some("critical".into()),
            proxy_scan_action: Some(" RECORD_ONLY ".into()),
            ..Default::default()
        })
        .await
        .expect("PUT record_only");
        assert_eq!(resp.proxy_scan_action, "record_only");

        let svc = ScanConfigService::new(pool.clone());
        assert_eq!(
            svc.proxy_scan_action(repo_id).await.unwrap(),
            ProxyScanAction::RecordOnly
        );
        assert_eq!(
            svc.proxy_severity_gate(repo_id).await.unwrap(),
            ProxySeverityGate::RecordOnly,
            "record_only overrides the threshold knobs"
        );

        // A malformed action is rejected and writes nothing.
        let bad = put(UpsertScanConfigRequest {
            proxy_scan_action: Some("fail-closed".into()),
            ..Default::default()
        })
        .await;
        assert!(
            matches!(bad, Err(AppError::Validation(_))),
            "a hyphenated action must be a 400, got {bad:?}"
        );

        // A partial PUT that omits the action keeps it (threshold change).
        let Json(resp) = put(UpsertScanConfigRequest {
            severity_threshold: Some("high".into()),
            ..Default::default()
        })
        .await
        .expect("partial PUT");
        assert_eq!(resp.proxy_scan_action, "record_only");

        // A no-op write is not audited.
        let _no_op = put(UpsertScanConfigRequest {
            scan_enabled: Some(true),
            ..Default::default()
        })
        .await
        .expect("no-op PUT");

        // Back to enforcement.
        let Json(resp) = put(UpsertScanConfigRequest {
            proxy_scan_action: Some("fail_closed".into()),
            ..Default::default()
        })
        .await
        .expect("PUT fail_closed");
        assert_eq!(resp.proxy_scan_action, "fail_closed");
        assert_eq!(
            svc.proxy_severity_gate(repo_id).await.unwrap(),
            ProxySeverityGate::BlockOnAny
        );

        let rows = sqlx::query_as::<_, (Option<String>, Option<String>, Option<String>)>(
            "SELECT details->'previous_scan_config'->>'proxy_scan_action', \
                    details->'scan_config'->>'proxy_scan_action', \
                    details->>'scan_config_changed' \
             FROM audit_log WHERE resource_id = $1 AND action = 'REPOSITORY_UPDATED' \
             ORDER BY created_at, id",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("read audit_log");
        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        let s = |v: &str| Some(v.to_string());
        let changed = |names: &[&str]| Some(serde_json::json!(names).to_string());
        let rows: Vec<_> = rows
            .into_iter()
            .map(|(a, b, c)| {
                let c = c.map(|c| {
                    serde_json::from_str::<serde_json::Value>(&c)
                        .unwrap()
                        .to_string()
                });
                (a, b, c)
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    s("fail_open"),
                    s("record_only"),
                    changed(&[
                        "scan_enabled",
                        "scan_on_proxy",
                        "severity_threshold",
                        "proxy_scan_action"
                    ])
                ),
                (
                    s("record_only"),
                    s("record_only"),
                    changed(&["severity_threshold"])
                ),
                (
                    s("record_only"),
                    s("fail_closed"),
                    changed(&["proxy_scan_action"])
                ),
            ],
            "every change -- and only a change -- is audited with both states"
        );
    }

    /// Admin gate on the GLOBAL security-policy write handlers. The global
    /// /api/v1/security/policies write endpoints must be admin-only, matching
    /// every sibling governance endpoint; otherwise any authenticated user can
    /// disable/delete org-wide scan policies. String-grep because the handlers
    /// need a full DB-backed `SharedState` to run.
    #[test]
    fn test_global_policy_write_handlers_require_admin() {
        for writer in ["create_policy", "update_policy", "delete_policy"] {
            assert!(
                handler_body(writer).contains("require_admin("),
                "{} must call require_admin (global policy write is admin-only)",
                writer
            );
        }
    }

    // -----------------------------------------------------------------------
    // Pure helper functions (testable without DB)
    // -----------------------------------------------------------------------

    /// Build the trigger scan response message for a single artifact.
    fn build_artifact_scan_message(artifact_id: Uuid) -> TriggerScanResponse {
        TriggerScanResponse {
            message: format!("Scan queued for artifact {}", artifact_id),
            artifacts_queued: 1,
            scan_result_ids: Vec::new(),
        }
    }

    /// Build the trigger scan response message for a repository scan.
    fn build_repo_scan_message(repository_id: Uuid, count: i64) -> TriggerScanResponse {
        TriggerScanResponse {
            message: format!(
                "Repository scan queued for {} ({} artifacts)",
                repository_id, count
            ),
            artifacts_queued: count as u32,
            scan_result_ids: Vec::new(),
        }
    }

    /// Build a JSON response for successful deletion.
    fn build_deleted_response() -> serde_json::Value {
        serde_json::json!({ "deleted": true })
    }

    /// Convert a ScanResult model into a ScanResponse DTO with artifact info.
    fn scan_result_to_response(
        s: ScanResult,
        artifact_name: Option<String>,
        artifact_version: Option<String>,
    ) -> ScanResponse {
        ScanResponse::from_scan(s, artifact_name, artifact_version)
    }

    // -----------------------------------------------------------------------
    // scan_list_paging
    // -----------------------------------------------------------------------

    #[test]
    fn test_scan_list_paging_defaults() {
        let (page, per_page, offset) = scan_list_paging(None, None);
        assert_eq!(page, 1);
        assert_eq!(per_page, 20);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_scan_list_paging_page_2() {
        let (page, per_page, offset) = scan_list_paging(Some(2), Some(50));
        assert_eq!(page, 2);
        assert_eq!(per_page, 50);
        assert_eq!(offset, 50);
    }

    #[test]
    fn test_scan_list_paging_page_3() {
        let (page, per_page, offset) = scan_list_paging(Some(3), Some(10));
        assert_eq!(page, 3);
        assert_eq!(per_page, 10);
        assert_eq!(offset, 20);
    }

    #[test]
    fn test_scan_list_paging_capped_per_page() {
        let (_page, per_page, _offset) = scan_list_paging(Some(1), Some(500));
        assert_eq!(per_page, 100);
    }

    #[test]
    fn test_scan_list_paging_out_of_range() {
        assert_eq!(scan_list_paging(None, Some(0)), (1, 0, 0));
        assert_eq!(scan_list_paging(Some(3), Some(0)), (3, 0, 0));
        assert_eq!(scan_list_paging(Some(0), None), (1, 20, 0));
        assert_eq!(scan_list_paging(Some(-5), Some(-5)), (1, 0, 0));
    }

    #[test]
    fn test_scan_list_paging_large_page() {
        let (page, per_page, offset) = scan_list_paging(Some(100), Some(20));
        assert_eq!(page, 100);
        assert_eq!(per_page, 20);
        assert_eq!(offset, 1980);
    }

    // -----------------------------------------------------------------------
    // finding_list_paging
    // -----------------------------------------------------------------------

    #[test]
    fn test_finding_list_paging_defaults() {
        let (page, per_page, offset) = finding_list_paging(None, None);
        assert_eq!(page, 1);
        assert_eq!(per_page, 50);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_finding_list_paging_page_2() {
        let (page, per_page, offset) = finding_list_paging(Some(2), Some(100));
        assert_eq!(page, 2);
        assert_eq!(per_page, 100);
        assert_eq!(offset, 100);
    }

    #[test]
    fn test_finding_list_paging_capped() {
        let (_page, per_page, _offset) = finding_list_paging(Some(1), Some(1000));
        assert_eq!(per_page, 200);
    }

    #[test]
    fn test_finding_list_paging_out_of_range() {
        assert_eq!(finding_list_paging(None, Some(0)), (1, 0, 0));
        assert_eq!(finding_list_paging(Some(0), None), (1, 50, 0));
        assert_eq!(finding_list_paging(Some(-5), Some(-5)), (1, 0, 0));
    }

    #[test]
    fn test_finding_list_paging_page_3_custom() {
        let (page, per_page, offset) = finding_list_paging(Some(3), Some(25));
        assert_eq!(page, 3);
        assert_eq!(per_page, 25);
        assert_eq!(offset, 50);
    }

    // -----------------------------------------------------------------------
    // build_artifact_scan_message
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_artifact_scan_message() {
        let id = Uuid::new_v4();
        let resp = build_artifact_scan_message(id);
        assert_eq!(resp.artifacts_queued, 1);
        assert!(resp.message.contains(&id.to_string()));
        assert!(resp.message.contains("Scan queued for artifact"));
    }

    #[test]
    fn test_build_artifact_scan_message_nil_uuid() {
        let resp = build_artifact_scan_message(Uuid::nil());
        assert_eq!(resp.artifacts_queued, 1);
        assert!(resp
            .message
            .contains("00000000-0000-0000-0000-000000000000"));
    }

    // -----------------------------------------------------------------------
    // build_repo_scan_message
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_repo_scan_message() {
        let id = Uuid::new_v4();
        let resp = build_repo_scan_message(id, 42);
        assert_eq!(resp.artifacts_queued, 42);
        assert!(resp.message.contains(&id.to_string()));
        assert!(resp.message.contains("42 artifacts"));
    }

    #[test]
    fn test_build_repo_scan_message_zero_artifacts() {
        let id = Uuid::new_v4();
        let resp = build_repo_scan_message(id, 0);
        assert_eq!(resp.artifacts_queued, 0);
        assert!(resp.message.contains("0 artifacts"));
    }

    #[test]
    fn test_build_repo_scan_message_large_count() {
        let id = Uuid::new_v4();
        let resp = build_repo_scan_message(id, 10000);
        assert_eq!(resp.artifacts_queued, 10000);
        assert!(resp.message.contains("10000 artifacts"));
    }

    // -----------------------------------------------------------------------
    // build_deleted_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_deleted_response() {
        let resp = build_deleted_response();
        assert_eq!(resp["deleted"], true);
    }

    #[test]
    fn test_build_deleted_response_only_one_key() {
        let resp = build_deleted_response();
        let obj = resp.as_object().unwrap();
        assert_eq!(obj.len(), 1);
    }

    // -----------------------------------------------------------------------
    // scan_result_to_response / ScanResponse::from_scan
    // -----------------------------------------------------------------------

    fn make_scan_result() -> ScanResult {
        ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "trivy".to_string(),
            status: "completed".to_string(),
            findings_count: 10,
            critical_count: 2,
            high_count: 3,
            medium_count: 4,
            low_count: 1,
            info_count: 0,
            scanner_version: Some("0.50.0".to_string()),
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        }
    }

    #[test]
    fn test_scan_response_from_scan_with_artifact_info() {
        let scan = make_scan_result();
        let scan_id = scan.id;
        let resp = scan_result_to_response(
            scan,
            Some("my-artifact".to_string()),
            Some("1.0.0".to_string()),
        );
        assert_eq!(resp.id, scan_id);
        assert_eq!(resp.scan_type, "trivy");
        assert_eq!(resp.status, "completed");
        assert_eq!(resp.findings_count, 10);
        assert_eq!(resp.critical_count, 2);
        assert_eq!(resp.high_count, 3);
        assert_eq!(resp.medium_count, 4);
        assert_eq!(resp.low_count, 1);
        assert_eq!(resp.info_count, 0);
        assert_eq!(resp.scanner_version, Some("0.50.0".to_string()));
        assert_eq!(resp.error_message, None);
        assert_eq!(resp.artifact_name, Some("my-artifact".to_string()));
        assert_eq!(resp.artifact_version, Some("1.0.0".to_string()));
        assert_eq!(resp.vuln_db_version, None);
    }

    /// #3014: the vulnerability-DB provenance reaches the scan API.
    #[test]
    fn test_scan_response_carries_vuln_db_provenance() {
        let built = chrono::Utc::now();
        let scan = ScanResult {
            vuln_db_version: Some("trivy-db-v2".to_string()),
            vuln_db_published_at: Some(built),
            ..make_scan_result()
        };
        let resp = scan_result_to_response(scan, None, None);
        assert_eq!(resp.vuln_db_version.as_deref(), Some("trivy-db-v2"));
        assert_eq!(resp.vuln_db_published_at, Some(built));
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["vuln_db_version"], "trivy-db-v2");
    }

    /// #3013: the persisted class reaches the findings API.
    #[test]
    fn test_finding_response_carries_finding_class() {
        let finding = crate::models::security::ScanFinding {
            id: Uuid::new_v4(),
            scan_result_id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            severity: "medium".to_string(),
            title: "Malicious code in evil-pkg (PyPI)".to_string(),
            description: None,
            cve_id: None,
            affected_component: Some("evil-pkg".to_string()),
            affected_version: Some("1.0.0".to_string()),
            fixed_version: None,
            source: Some("osv".to_string()),
            source_url: None,
            is_acknowledged: false,
            acknowledged_by: None,
            acknowledged_reason: None,
            acknowledged_at: None,
            acknowledgement_id: None,
            acknowledgement_expires_at: None,
            acknowledgements_left_effective: None,
            created_at: chrono::Utc::now(),
            finding_class: "malicious".to_string(),
            match_basis: "engine_reported".to_string(),
        };
        let json = serde_json::to_value(FindingResponse::from(finding)).unwrap();
        assert_eq!(json["finding_class"], "malicious");
        assert_eq!(json["match_basis"], "engine_reported");
    }

    #[test]
    fn test_scan_response_from_scan_no_artifact_info() {
        let scan = ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "vulnerability".to_string(),
            status: "failed".to_string(),
            findings_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            scanner_version: None,
            error_message: Some("Scanner not available".to_string()),
            started_at: None,
            completed_at: None,
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        let resp = scan_result_to_response(scan, None, None);
        assert_eq!(resp.artifact_name, None);
        assert_eq!(resp.artifact_version, None);
        assert_eq!(
            resp.error_message,
            Some("Scanner not available".to_string())
        );
        assert_eq!(resp.status, "failed");
        assert!(!resp.is_reused);
        assert!(resp.source_scan_id.is_none());
    }

    #[test]
    fn test_scan_response_preserves_all_counts() {
        let scan = ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "license".to_string(),
            status: "completed".to_string(),
            findings_count: 100,
            critical_count: 10,
            high_count: 20,
            medium_count: 30,
            low_count: 25,
            info_count: 15,
            scanner_version: Some("2.0".to_string()),
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: false,
            source_scan_id: None,
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        let resp = scan_result_to_response(scan, Some("lib".to_string()), None);
        assert_eq!(resp.findings_count, 100);
        assert_eq!(resp.critical_count, 10);
        assert_eq!(resp.high_count, 20);
        assert_eq!(resp.medium_count, 30);
        assert_eq!(resp.low_count, 25);
        assert_eq!(resp.info_count, 15);
    }

    #[test]
    fn test_scan_response_propagates_reuse_metadata() {
        let source_id = Uuid::new_v4();
        let scan = ScanResult {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "trivy".to_string(),
            status: "completed".to_string(),
            findings_count: 7,
            critical_count: 1,
            high_count: 2,
            medium_count: 2,
            low_count: 2,
            info_count: 0,
            scanner_version: None,
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: true,
            source_scan_id: Some(source_id),
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        let resp = scan_result_to_response(scan, Some("artifact".into()), None);
        assert!(resp.is_reused);
        assert_eq!(resp.source_scan_id, Some(source_id));
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["is_reused"], true);
        assert_eq!(json["source_scan_id"], source_id.to_string());
    }

    /// B13 / #1373: a reused row must report the SOURCE scan id as its `id`
    /// so two byte-identical artifacts surface the same logical scan_id. The
    /// release-gate `scan-dedup-checksum` suite reads `.items[0].id` from each
    /// artifact's `/scans` list and asserts they are equal. Before this fix the
    /// reused row reported its own placeholder id, so the ids differed and the
    /// assertion failed.
    #[test]
    fn test_scan_response_reused_row_reports_source_scan_id_as_id() {
        let placeholder_id = Uuid::new_v4();
        let source_id = Uuid::new_v4();
        let scan = ScanResult {
            id: placeholder_id,
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_type: "trivy".to_string(),
            status: "completed".to_string(),
            findings_count: 3,
            critical_count: 1,
            high_count: 1,
            medium_count: 1,
            low_count: 0,
            info_count: 0,
            scanner_version: None,
            error_message: None,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            is_reused: true,
            source_scan_id: Some(source_id),
            scan_completeness: "complete".to_string(),
            scan_completeness_reason: None,
            vuln_db_version: None,
            vuln_db_published_at: None,
        };
        let resp = scan_result_to_response(scan, None, None);
        assert_eq!(
            resp.id, source_id,
            "reused row must report the source scan id as its id (B13)"
        );
        // provenance is still exposed verbatim.
        assert_eq!(resp.source_scan_id, Some(source_id));
        assert!(resp.is_reused);
    }

    /// A reused row with `source_scan_id == None` (should not happen in
    /// practice, but guard against a partial write) falls back to its own id
    /// rather than panicking or emitting a nil UUID.
    #[test]
    fn test_scan_response_reused_without_source_falls_back_to_own_id() {
        let own_id = Uuid::new_v4();
        let mut scan = make_scan_result();
        scan.id = own_id;
        scan.is_reused = true;
        scan.source_scan_id = None;
        let resp = scan_result_to_response(scan, None, None);
        assert_eq!(resp.id, own_id);
    }

    #[test]
    fn test_scan_response_preserves_timestamps() {
        let scan = make_scan_result();
        let created = scan.created_at;
        let started = scan.started_at;
        let completed = scan.completed_at;
        let resp = scan_result_to_response(scan, None, None);
        assert_eq!(resp.created_at, created);
        assert_eq!(resp.started_at, started);
        assert_eq!(resp.completed_at, completed);
    }

    // -----------------------------------------------------------------------
    // collapse_not_applicable_rows (#2471)
    // -----------------------------------------------------------------------

    /// Build a `ScanResponse` for a given artifact/scan_type/status. Keeps the
    /// collapse tests terse and independent of a DB.
    /// #4154: the completeness that floors a repository to F is visible on
    /// the scan DTO, with its reason, so an F grade is explainable.
    #[test]
    fn test_scan_response_carries_scan_completeness_and_reason() {
        let mut scan = make_scan_result();
        scan.scan_completeness = "not_cataloged".to_string();
        scan.scan_completeness_reason = Some("grype cataloged no components".to_string());
        let json = serde_json::to_value(scan_result_to_response(scan, None, None)).unwrap();
        assert_eq!(json["scan_completeness"], "not_cataloged");
        assert_eq!(
            json["scan_completeness_reason"],
            "grype cataloged no components"
        );
        // #4336: the per-scan grade status, with the reason.
        assert_eq!(json["grade_status"], "unrated");
        assert_eq!(json["grade_status_reason"], "grype cataloged no components");
    }

    /// #4336: a `partial` scan (part of the artifact assessed, as an image
    /// whose filesystem could only be partly extracted) is `incomplete` with
    /// its reason; a complete one is `rated` with none; a failed one is
    /// `unrated`.
    #[test]
    fn scan_response_grade_status_4336() {
        let mut scan = make_scan_result();
        scan.status = "completed".to_string();
        scan.scan_completeness = "partial".to_string();
        scan.scan_completeness_reason = Some("rootfs partly extracted".to_string());
        let json = serde_json::to_value(scan_result_to_response(scan, None, None)).unwrap();
        assert_eq!(json["grade_status"], "incomplete");
        assert_eq!(json["grade_status_reason"], "rootfs partly extracted");

        let mut scan = make_scan_result();
        scan.status = "completed".to_string();
        scan.scan_completeness = "complete".to_string();
        let json = serde_json::to_value(scan_result_to_response(scan, None, None)).unwrap();
        assert_eq!(json["grade_status"], "rated");
        assert!(json["grade_status_reason"].is_null());

        let mut scan = make_scan_result();
        scan.status = "failed".to_string();
        let json = serde_json::to_value(scan_result_to_response(scan, None, None)).unwrap();
        assert_eq!(json["grade_status"], "unrated");
    }

    fn make_scan_response(artifact_id: Uuid, scan_type: &str, status: &str) -> ScanResponse {
        let mut resp = scan_result_to_response(make_scan_result(), None, None);
        resp.artifact_id = artifact_id;
        resp.scan_type = scan_type.to_string();
        resp.status = status.to_string();
        resp
    }

    /// N `not_applicable` rows for one artifact collapse into a single summary
    /// row that records the count and the sorted, de-duplicated scan_types,
    /// while a genuine finding row for the same artifact passes through.
    #[test]
    fn test_collapse_folds_multiple_not_applicable_into_one_summary() {
        let art = Uuid::new_v4();
        let items = vec![
            make_scan_response(art, "image", "completed"),
            make_scan_response(art, "openscap", "not_applicable"),
            make_scan_response(art, "incus", "not_applicable"),
            make_scan_response(art, "filesystem", "not_applicable"),
        ];

        let out = collapse_not_applicable_rows(items);

        // 1 real finding row + 1 summary row.
        assert_eq!(out.len(), 2);
        let real = out
            .iter()
            .find(|r| r.status == "completed")
            .expect("finding row survives");
        assert_eq!(real.scan_type, "image");
        assert!(real.collapsed_not_applicable_count.is_none());

        let summary = out
            .iter()
            .find(|r| r.collapsed_not_applicable_count.is_some())
            .expect("summary row emitted");
        assert_eq!(summary.status, "not_applicable");
        assert_eq!(summary.scan_type, "not_applicable");
        assert_eq!(summary.collapsed_not_applicable_count, Some(3));
        assert_eq!(
            summary.collapsed_scan_types.as_deref(),
            Some(
                [
                    "filesystem".to_string(),
                    "incus".to_string(),
                    "openscap".to_string()
                ]
                .as_slice()
            )
        );
    }

    /// A lone `not_applicable` row is not redundant and must pass through
    /// unchanged (no synthetic summary, no annotation).
    #[test]
    fn test_collapse_leaves_single_not_applicable_untouched() {
        let art = Uuid::new_v4();
        let items = vec![
            make_scan_response(art, "image", "completed"),
            make_scan_response(art, "filesystem", "not_applicable"),
        ];

        let out = collapse_not_applicable_rows(items);

        assert_eq!(out.len(), 2);
        let na = out
            .iter()
            .find(|r| r.status == "not_applicable")
            .expect("na row survives");
        assert_eq!(na.scan_type, "filesystem");
        assert!(na.collapsed_not_applicable_count.is_none());
        assert!(na.collapsed_scan_types.is_none());
    }

    /// Collapse is scoped per-artifact: two artifacts each with their own
    /// group of `not_applicable` rows collapse independently.
    #[test]
    fn test_collapse_groups_per_artifact() {
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let items = vec![
            make_scan_response(a1, "incus", "not_applicable"),
            make_scan_response(a1, "openscap", "not_applicable"),
            make_scan_response(a2, "filesystem", "not_applicable"),
            make_scan_response(a2, "openscap", "not_applicable"),
        ];

        let out = collapse_not_applicable_rows(items);

        assert_eq!(out.len(), 2);
        for summary in &out {
            assert_eq!(summary.collapsed_not_applicable_count, Some(2));
        }
        assert_ne!(out[0].artifact_id, out[1].artifact_id);
    }

    /// Rows with no `not_applicable` status are returned verbatim, in order.
    #[test]
    fn test_collapse_noop_without_not_applicable() {
        let art = Uuid::new_v4();
        let items = vec![
            make_scan_response(art, "image", "completed"),
            make_scan_response(art, "dependency", "failed"),
        ];

        let out = collapse_not_applicable_rows(items);

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].scan_type, "image");
        assert_eq!(out[1].scan_type, "dependency");
        assert!(out
            .iter()
            .all(|r| r.collapsed_not_applicable_count.is_none()));
    }

    /// The summary row keeps the position and `id` of the artifact's first
    /// (most-recent) collapsed row so the UI can still drill into a
    /// representative result and ordering is stable.
    #[test]
    fn test_collapse_summary_inherits_first_row_id_and_position() {
        let art = Uuid::new_v4();
        let first_na = make_scan_response(art, "incus", "not_applicable");
        let first_id = first_na.id;
        let items = vec![
            first_na,
            make_scan_response(art, "openscap", "not_applicable"),
            make_scan_response(art, "image", "completed"),
        ];

        let out = collapse_not_applicable_rows(items);

        assert_eq!(out.len(), 2);
        // Summary takes the first slot (where the first not_applicable row was).
        assert_eq!(out[0].id, first_id);
        assert_eq!(out[0].collapsed_not_applicable_count, Some(2));
        assert_eq!(out[1].status, "completed");
    }

    // -----------------------------------------------------------------------
    // DashboardResponse construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_dashboard_response_construction() {
        let resp = DashboardResponse {
            repos_with_scanning: 10,
            total_scans: 100,
            total_findings: 50,
            critical_findings: 5,
            high_findings: 15,
            policy_violations_blocked: 3,
            proxy_blocked: 0,
            proxy_would_block: 0,
            repos_grade_a: 6,
            repos_grade_f: 1,
            repos_rated: 0,
            repos_incomplete: 0,
            repos_unrated: 0,
        };
        assert_eq!(resp.repos_with_scanning, 10);
        assert_eq!(resp.total_scans, 100);
        assert_eq!(resp.total_findings, 50);
        assert_eq!(resp.critical_findings, 5);
        assert_eq!(resp.high_findings, 15);
        assert_eq!(resp.policy_violations_blocked, 3);
        assert_eq!(resp.repos_grade_a, 6);
        assert_eq!(resp.repos_grade_f, 1);
    }

    #[test]
    fn test_dashboard_response_zeros() {
        let resp = DashboardResponse {
            repos_with_scanning: 0,
            total_scans: 0,
            total_findings: 0,
            critical_findings: 0,
            high_findings: 0,
            policy_violations_blocked: 0,
            proxy_blocked: 0,
            proxy_would_block: 0,
            repos_grade_a: 0,
            repos_grade_f: 0,
            repos_rated: 0,
            repos_incomplete: 0,
            repos_unrated: 0,
        };
        assert_eq!(resp.repos_with_scanning, 0);
        assert_eq!(resp.total_findings, 0);
    }

    // -----------------------------------------------------------------------
    // Request/response serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_trigger_scan_request_serde_artifact_only() {
        let id = Uuid::new_v4();
        let json = serde_json::json!({ "artifact_id": id });
        let req: TriggerScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.artifact_id, Some(id));
        assert_eq!(req.repository_id, None);
    }

    #[test]
    fn test_trigger_scan_request_serde_repo_only() {
        let id = Uuid::new_v4();
        let json = serde_json::json!({ "repository_id": id });
        let req: TriggerScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.artifact_id, None);
        assert_eq!(req.repository_id, Some(id));
    }

    #[test]
    fn test_trigger_scan_request_serde_both() {
        let aid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let json = serde_json::json!({ "artifact_id": aid, "repository_id": rid });
        let req: TriggerScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.artifact_id, Some(aid));
        assert_eq!(req.repository_id, Some(rid));
    }

    #[test]
    fn test_trigger_scan_request_serde_empty() {
        let json = serde_json::json!({});
        let req: TriggerScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.artifact_id, None);
        assert_eq!(req.repository_id, None);
        assert_eq!(
            req.bypass_dedup, None,
            "bypass_dedup must default to None when the field is omitted, so existing \
             clients that pre-date #1469 keep their cache-friendly trigger semantics"
        );
    }

    #[test]
    fn test_trigger_scan_request_serde_bypass_dedup_true() {
        // #1469: the explicit "rescan now, ignore cached results" path.
        // Pinned because the handler maps None -> false, so a regression
        // that drops the field from the struct or renames it would silently
        // collapse `{"bypass_dedup": true}` back to the cached path.
        let aid = Uuid::new_v4();
        let json = serde_json::json!({ "artifact_id": aid, "bypass_dedup": true });
        let req: TriggerScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.artifact_id, Some(aid));
        assert_eq!(req.bypass_dedup, Some(true));
    }

    #[test]
    fn test_trigger_scan_request_serde_bypass_dedup_false() {
        let aid = Uuid::new_v4();
        let json = serde_json::json!({ "artifact_id": aid, "bypass_dedup": false });
        let req: TriggerScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.bypass_dedup, Some(false));
    }

    // -----------------------------------------------------------------------
    // Structural guard for issue #918: trigger_scan must return 503
    // (ServiceUnavailable), not 500 (Internal), when scanner_service is None.
    // -----------------------------------------------------------------------
    //
    // The error.rs unit tests added with this fix only verify that the
    // ServiceUnavailable variant maps to a 503 status code. They do NOT
    // verify that the trigger_scan handler actually emits that variant.
    // A regression that reverted the handler call site to AppError::Internal
    // (the original bug) would still pass every other test in this crate.
    //
    // Constructing a SharedState with scanner_service: None would require a
    // live Postgres pool (no #[sqlx::test] pattern is used in this file),
    // so we use a source-grep test as the lightweight regression contract.
    //
    // The forbidden substrings are constructed at runtime via format!() so
    // this test's own body does not contain them and trip the check on itself.
    #[test]
    fn test_trigger_scan_handler_uses_service_unavailable_for_missing_scanner() {
        let src = include_str!("security.rs");

        // Slice out just the trigger_scan function body so we are asserting on
        // the bug-fix call site, not on (e.g.) a doc comment elsewhere in the
        // file that happens to mention "Internal".
        let fn_marker = "async fn trigger_scan(";
        let fn_start = src
            .find(fn_marker)
            .expect("trigger_scan function must exist");
        // The next handler in this file is `list_scans`. Bound the slice on
        // that to avoid scanning the rest of the module.
        let next_fn_marker = "async fn list_scans(";
        let fn_end_rel = src[fn_start..]
            .find(next_fn_marker)
            .expect("list_scans must follow trigger_scan in this file");
        let body = &src[fn_start..fn_start + fn_end_rel];

        // Build the forbidden pattern at runtime so this assertion's own
        // text does not satisfy the search.
        let internal_variant = format!("AppError::{}(", "Internal");
        let bad_call = format!(
            "{}\"Scanner service not configured\"",
            internal_variant.as_str()
        );
        assert!(
            !body.contains(&bad_call),
            "regression of issue #918: trigger_scan must NOT return \
             AppError::Internal for the scanner-not-configured case; that \
             maps to HTTP 500 and triggers operator alerts. Use \
             AppError::ServiceUnavailable so it maps to HTTP 503 instead.",
        );

        // Anchor: the handler must affirmatively use the ServiceUnavailable
        // variant. Spelled in two pieces so this assertion's own text does
        // not satisfy the search trivially.
        let good_variant = format!("AppError::{}(", "ServiceUnavailable");
        let good_call = format!(
            "{}\"Scanner service not configured\"",
            good_variant.as_str()
        );
        assert!(
            body.contains(&good_call),
            "trigger_scan must return AppError::ServiceUnavailable(\"Scanner \
             service not configured\") when state.scanner_service is None, \
             so the response is HTTP 503 (not 500).",
        );
    }

    // -----------------------------------------------------------------------
    // Regression: bypass_dedup must be admin-gated in trigger_scan.
    //
    // PR #1514 review feedback: `bypass_dedup` skips the hash-based scan
    // dedup short-circuit and fans out unbounded tokio::spawn workers across
    // an entire repository's artifacts. The pre-existing `force = true` path
    // was naturally rate-limited because dedup collapsed repeated calls
    // against the same checksum into a single cached result; `bypass_dedup`
    // removes that safety, so a non-admin caller setting it to true would be
    // a DoS amplifier.
    //
    // This test invokes the `trigger_scan` handler directly (not via the
    // router) so it covers the actual 403 branch under `cargo llvm-cov`.
    // It runs against a real Postgres pool when `DATABASE_URL` is set and
    // no-ops cleanly otherwise, matching the `tdh::Fixture` pattern used
    // by sibling handler tests.
    //
    // #2321 G5 update: the handler is now admin-only for EVERY request shape
    // (not just bypass_dedup=true), so a non-admin can no longer trigger scans
    // at all — closing the amplification lever on the default/false shapes too.
    //
    // Coverage strategy: four call shapes prove the gate's behaviour without
    // spinning up a real scan run:
    //
    //   1. non-admin + bypass_dedup=true    -> 403 Authorization (the gate)
    //   2. non-admin + bypass_dedup omitted -> 403 Authorization (all shapes)
    //   3. non-admin + bypass_dedup=false   -> 403 Authorization
    //   4. admin     + no ids               -> 400 Validation
    //      (admins pass the gate and land on the next check; not over-blocked)
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_trigger_scan_handler_requires_admin_all_shapes() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::Arc;

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return; // no DATABASE_URL: skip cleanly
        };

        // Build a ScannerService so the handler gets past the 503 short-
        // circuit. The 403 admin-gate check fires before any scanner method
        // is invoked, so a vanilla constructor without trivy/openscap URLs
        // is sufficient for this test.
        let advisory_client = Arc::new(crate::services::scanner_service::AdvisoryClient::new(None));
        let scan_result_service =
            Arc::new(crate::services::scan_result_service::ScanResultService::new(fx.pool.clone()));
        let scan_config_service =
            Arc::new(crate::services::scan_config_service::ScanConfigService::new(fx.pool.clone()));
        let scanner_auth = Arc::new(crate::services::auth_service::AuthService::new(
            fx.pool.clone(),
            Arc::new(crate::config::Config::test_config()),
        ));
        let scanner = Arc::new(crate::services::scanner_service::ScannerService::new(
            fx.pool.clone(),
            advisory_client,
            scan_result_service,
            scan_config_service,
            None,  // trivy_url
            None,  // trivy_adapter_url
            true,  // incus_scanner_enabled (irrelevant without a Trivy URL)
            false, // trivy_ignore_embedded_pom_declarations (likewise)
            fx.state.storage.clone(),
            fx.state.storage_registry.clone(),
            fx.storage_dir.to_string_lossy().into_owned(),
            "/tmp/scan".to_string(),
            None, // openscap_url
            "standard".to_string(),
            scanner_auth,
            None, // scan_identity: anonymous pulls in test
            300,  // scan_token_ttl_seconds
        ));

        // The fixture's SharedState is `Arc<AppState>` with `scanner_service:
        // None`. Rebuild the inner AppState with the scanner wired in. We
        // can't mutate the existing Arc once it's shared, so we construct a
        // fresh AppState that points at the same pool / storage.
        let mut state_inner = crate::api::AppState::new(
            fx.state.config.clone(),
            fx.pool.clone(),
            fx.state.storage.clone(),
            fx.state.storage_registry.clone(),
        );
        state_inner.set_scanner_service(scanner);
        let state: SharedState = Arc::new(state_inner);

        let make_auth = |is_admin: bool| AuthExtension {
            user_id: fx.user_id,
            username: fx.username.clone(),
            email: format!("{}@test.local", fx.username),
            is_admin,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        };

        // #2321 G5: trigger_scan is now admin-only for ALL request shapes, not
        // just `bypass_dedup=true`. Non-admins are rejected 403 regardless of
        // the flag; admins pass the gate and reach the post-auth validation.

        // ---- Case 1: non-admin + bypass_dedup=true -> 403 Authorization
        let result = trigger_scan(
            State(state.clone()),
            Extension(make_auth(false)),
            Json(TriggerScanRequest {
                artifact_id: None,
                repository_id: None,
                bypass_dedup: Some(true),
            }),
        )
        .await;
        assert!(
            matches!(result, Err(AppError::Authorization(_))),
            "non-admin + bypass_dedup=true must be 403, got: {:?}",
            result.as_ref().err()
        );

        // ---- Case 2: non-admin + bypass_dedup omitted -> 403 Authorization
        let result = trigger_scan(
            State(state.clone()),
            Extension(make_auth(false)),
            Json(TriggerScanRequest {
                artifact_id: None,
                repository_id: None,
                bypass_dedup: None,
            }),
        )
        .await;
        assert!(
            matches!(result, Err(AppError::Authorization(_))),
            "non-admin + bypass_dedup omitted must be 403 (all shapes admin-only), got: {:?}",
            result.as_ref().err()
        );

        // ---- Case 3: non-admin + bypass_dedup=false -> 403 Authorization
        let result = trigger_scan(
            State(state.clone()),
            Extension(make_auth(false)),
            Json(TriggerScanRequest {
                artifact_id: None,
                repository_id: None,
                bypass_dedup: Some(false),
            }),
        )
        .await;
        assert!(
            matches!(result, Err(AppError::Authorization(_))),
            "non-admin + bypass_dedup=false must be 403, got: {:?}",
            result.as_ref().err()
        );

        // ---- Case 4 (legit): admin + no ids -> 400 Validation. Proves the
        // admin PASSES the gate and lands on the next check (post-auth), i.e.
        // the gate does not over-block the admin path.
        let result = trigger_scan(
            State(state.clone()),
            Extension(make_auth(true)),
            Json(TriggerScanRequest {
                artifact_id: None,
                repository_id: None,
                bypass_dedup: Some(true),
            }),
        )
        .await;
        match result {
            Err(AppError::Validation(msg)) => {
                assert!(
                    msg.contains("artifact_id") || msg.contains("repository_id"),
                    "admin must reach the post-gate validation check, got: {}",
                    msg
                );
            }
            other => panic!(
                "expected AppError::Validation for admin with no ids (proves the \
                 gate lets admins through), got: {:?}",
                other.as_ref().err()
            ),
        }

        fx.teardown().await;
    }

    /// The fixture's state with a scanner service and the scan queue on, no
    /// worker draining it, and an unrestricted administrator.
    fn queued_scan_state(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
    ) -> (SharedState, AuthExtension) {
        use std::sync::Arc;

        let scanner = Arc::new(crate::services::scanner_service::ScannerService::new(
            fx.pool.clone(),
            Arc::new(crate::services::scanner_service::AdvisoryClient::new(None)),
            Arc::new(crate::services::scan_result_service::ScanResultService::new(fx.pool.clone())),
            Arc::new(crate::services::scan_config_service::ScanConfigService::new(fx.pool.clone())),
            None,
            None,
            false,
            false,
            fx.state.storage.clone(),
            fx.state.storage_registry.clone(),
            fx.storage_dir.to_string_lossy().into_owned(),
            "/tmp/scan".to_string(),
            None,
            "standard".to_string(),
            Arc::new(crate::services::auth_service::AuthService::new(
                fx.pool.clone(),
                Arc::new(crate::config::Config::test_config()),
            )),
            None,
            300,
        ));
        let mut config = fx.state.config.clone();
        config.scan_queue_enabled = true;
        config.scan_worker_enabled = false;
        let mut state_inner = crate::api::AppState::new(
            config,
            fx.pool.clone(),
            fx.state.storage.clone(),
            fx.state.storage_registry.clone(),
        );
        state_inner.set_scanner_service(scanner);
        let state: SharedState = Arc::new(state_inner);

        let admin = AuthExtension {
            user_id: fx.user_id,
            username: fx.username.clone(),
            email: format!("{}@test.local", fx.username),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        };
        (state, admin)
    }

    /// Ask for a scan of one artifact as `POST /security/scan` does.
    async fn request_scan(
        state: &SharedState,
        admin: &AuthExtension,
        artifact_id: Uuid,
        bypass_dedup: bool,
    ) -> TriggerScanResponse {
        trigger_scan(
            State(state.clone()),
            Extension(admin.clone()),
            Json(TriggerScanRequest {
                artifact_id: Some(artifact_id),
                repository_id: None,
                bypass_dedup: Some(bypass_dedup),
            }),
        )
        .await
        .expect("trigger scan")
        .0
    }

    /// An artifact to scan, in a repository whose policy refuses a failed scan.
    async fn seed_scan_request_artifact(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        policy: bool,
    ) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, path, name, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, $3, 1, $4, 'application/octet-stream', $3)",
        )
        .bind(id)
        .bind(fx.repo_id)
        .bind(format!("scan-7663/{id}.bin"))
        .bind(format!("{:0>64}", id.simple()))
        .execute(&fx.pool)
        .await
        .expect("seed artifact");
        if policy {
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                            block_on_fail, is_enabled) \
                 VALUES ($1, $2, 'critical', false, true, true)",
            )
            .bind(format!("scan-7663-{}", fx.repo_id))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("insert policy");
        }
        id
    }

    /// Every scan row of the artifact as `(id, status)`, in id order.
    async fn scan_rows(pool: &sqlx::PgPool, artifact_id: Uuid) -> Vec<(Uuid, String)> {
        sqlx::query_as("SELECT id, status FROM scan_results WHERE artifact_id = $1 ORDER BY id")
            .bind(artifact_id)
            .fetch_all(pool)
            .await
            .expect("scan rows")
    }

    async fn policy_allows(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        artifact_id: Uuid,
    ) -> bool {
        crate::services::policy_service::PolicyService::new(fx.pool.clone())
            .evaluate_artifact(artifact_id, fx.repo_id)
            .await
            .expect("evaluate policy")
            .allowed
    }

    async fn cleanup_scan_requests(fx: &crate::api::handlers::test_db_helpers::Fixture) {
        for sql in [
            "DELETE FROM scan_policies WHERE repository_id = $1",
            "DELETE FROM scan_queue WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1)",
            "DELETE FROM scan_results WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(fx.repo_id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
    }

    /// #7663: a request made while a scan of the artifact runs inserts no scan
    /// row, forced or not. It used to leave one per scanner (forced) or one per
    /// scanner that had ended without a verdict, which nothing finished: the
    /// stuck-scan janitor then failed them, and `block_on_fail` refused the
    /// artifact although its scan had passed.
    #[tokio::test]
    async fn second_scan_request_during_a_scan_inserts_no_rows_7663_queued() {
        use crate::api::handlers::test_db_helpers as tdh;
        for bypass in [false, true] {
            let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
                return;
            };
            let (state, admin) = queued_scan_state(&fx);
            let id = seed_scan_request_artifact(&fx, true).await;

            let first = request_scan(&state, &admin, id, false).await;
            assert_eq!(first.artifacts_queued, 1);
            assert!(first.scan_result_ids.len() > 1, "a row per scanner");
            // A worker claims the job and settles its first scanner.
            sqlx::query(
                "UPDATE scan_queue SET state = 'running', claimed_by = 'w', \
                 claim_token = gen_random_uuid(), claim_expires_at = NOW() + interval '1 hour' \
                 WHERE artifact_id = $1",
            )
            .bind(id)
            .execute(&fx.pool)
            .await
            .expect("claim");
            ScanResultService::new(fx.pool.clone())
                .mark_not_applicable(
                    first.scan_result_ids[0],
                    "Scanner does not apply to this artifact format",
                    chrono::Utc::now(),
                )
                .await
                .expect("settle the first scanner");
            let before = scan_rows(&fx.pool, id).await;

            let second = request_scan(&state, &admin, id, bypass).await;
            assert_eq!(
                second.artifacts_queued, 0,
                "bypass={bypass}: nothing queued"
            );
            assert!(second.message.contains("already running"));
            let (mut theirs, mut ours) = (first.scan_result_ids.clone(), second.scan_result_ids);
            theirs.sort();
            ours.sort();
            assert_eq!(ours, theirs, "the running scan's rows are named");
            assert_eq!(
                scan_rows(&fx.pool, id).await,
                before,
                "bypass={bypass}: no row added, changed or removed"
            );

            // The worker finishes, then the janitor fails whatever still runs.
            for sql in [
                "UPDATE scan_results SET status = 'completed', completed_at = NOW() \
                 WHERE artifact_id = $1 AND id = ANY($2) AND status = 'running'",
                "UPDATE scan_results SET status = 'failed', completed_at = NOW() \
                 WHERE artifact_id = $1 AND NOT id = ANY($2) AND status = 'running'",
            ] {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(id)
                    .bind(&first.scan_result_ids)
                    .execute(&fx.pool)
                    .await
                    .expect("settle rows");
            }
            assert!(
                policy_allows(&fx, id).await,
                "bypass={bypass}: a clean artifact stays allowed"
            );
            cleanup_scan_requests(&fx).await;
        }
    }

    /// #7663: a request that joins a job still waiting keeps that job's rows,
    /// so none is left behind and the first caller's ids stay valid. A plain
    /// request does not undo a forced one. A scanner whose attempt failed gets
    /// a fresh row, and the failed row stays and keeps refusing the artifact.
    #[tokio::test]
    async fn second_scan_request_joins_a_waiting_scan_7663_queued() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (state, admin) = queued_scan_state(&fx);
        let id = seed_scan_request_artifact(&fx, true).await;

        let mut first = request_scan(&state, &admin, id, true).await.scan_result_ids;
        first.sort();
        for bypass in [false, true] {
            let again = request_scan(&state, &admin, id, bypass).await;
            assert_eq!(again.artifacts_queued, 1);
            let mut ids = again.scan_result_ids;
            ids.sort();
            assert_eq!(ids, first, "bypass={bypass}: the waiting rows are kept");
            assert_eq!(scan_rows(&fx.pool, id).await.len(), first.len());
        }
        let forced: bool =
            sqlx::query_scalar("SELECT bypass_dedup FROM scan_queue WHERE artifact_id = $1")
                .bind(id)
                .fetch_one(&fx.pool)
                .await
                .expect("job");
        assert!(forced, "a plain request keeps the forced scan forced");

        ScanResultService::new(fx.pool.clone())
            .fail_scan_if_running(first[0], "scanner crashed")
            .await
            .expect("fail one scanner")
            .expect("it was running");
        assert!(!policy_allows(&fx, id).await, "control: a failure refuses");
        let mut retried = request_scan(&state, &admin, id, true).await.scan_result_ids;
        retried.sort();
        let rows = scan_rows(&fx.pool, id).await;
        assert!(rows.contains(&(first[0], "failed".to_string())));
        let running: Vec<Uuid> = rows
            .iter()
            .filter(|(_, status)| status == "running")
            .map(|(row, _)| *row)
            .collect();
        assert_eq!(running, retried, "every waiting row belongs to the job");
        assert_eq!(rows.len(), first.len() + 1);
        assert!(
            !policy_allows(&fx, id).await,
            "the recorded failure still refuses until a scan replaces it"
        );
        cleanup_scan_requests(&fx).await;
    }

    /// #7663: requests arriving together, as on several replicas, share one job
    /// and one row per scanner.
    #[tokio::test]
    async fn concurrent_scan_requests_share_their_rows_7663_queued() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (state, admin) = queued_scan_state(&fx);
        let id = seed_scan_request_artifact(&fx, false).await;

        let requests = (0..6).map(|n| request_scan(&state, &admin, id, n % 2 == 0));
        let answers = futures::future::join_all(requests).await;
        let rows: Vec<Uuid> = scan_rows(&fx.pool, id)
            .await
            .into_iter()
            .map(|(row, _)| row)
            .collect();
        for answer in answers {
            let mut ids = answer.scan_result_ids;
            ids.sort();
            assert_eq!(ids, rows, "every request names the one set of rows");
        }
        cleanup_scan_requests(&fx).await;
    }

    /// With the scan queue on, a repository rescan queues one job per artifact
    /// for the workers and scans nothing in this process, so an API pod without
    /// grype never runs one.
    #[tokio::test]
    async fn repository_rescan_goes_to_the_scan_queue_queued() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let mut ids = Vec::new();
        for n in 0..2 {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, path, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $3, $3, 1, $4, 'application/octet-stream', $3)",
            )
            .bind(id)
            .bind(fx.repo_id)
            .bind(format!("rescan/{n}.bin"))
            .bind(format!("{:0>64}", n))
            .execute(&fx.pool)
            .await
            .expect("seed artifact");
            ids.push(id);
        }

        let (state, admin) = queued_scan_state(&fx);
        let response = trigger_scan(
            State(state.clone()),
            Extension(admin.clone()),
            Json(TriggerScanRequest {
                artifact_id: None,
                repository_id: Some(fx.repo_id),
                bypass_dedup: Some(true),
            }),
        )
        .await
        .expect("repository rescan");
        assert_eq!(response.0.artifacts_queued, 2);

        // The rollout's marker is written for a queued rescan too, on the
        // database clock.
        let marked: Option<bool> = sqlx::query_scalar(
            "SELECT value::timestamptz BETWEEN NOW() - interval '1 minute' AND NOW() \
               FROM repository_config WHERE repository_id = $1 AND key = $2",
        )
        .bind(fx.repo_id)
        .bind(OS_RESCAN_REQUESTED_KEY)
        .fetch_optional(&fx.pool)
        .await
        .expect("read the marker");
        assert_eq!(marked, Some(true));

        // A repository that does not exist has nothing to rescan and nothing to
        // mark: it answers with nothing queued, not a foreign-key 500.
        let unknown = trigger_scan(
            State(state),
            Extension(admin),
            Json(TriggerScanRequest {
                artifact_id: None,
                repository_id: Some(Uuid::new_v4()),
                bypass_dedup: Some(true),
            }),
        )
        .await
        .expect("an unknown repository is not a server error");
        assert_eq!(unknown.0.artifacts_queued, 0);

        let jobs: Vec<(Uuid, String, bool, i16)> = sqlx::query_as(
            "SELECT artifact_id, kind, bypass_dedup, priority FROM scan_queue \
             WHERE artifact_id = ANY($1) ORDER BY artifact_id",
        )
        .bind(&ids)
        .fetch_all(&fx.pool)
        .await
        .expect("jobs");
        ids.sort();
        assert_eq!(
            jobs,
            ids.iter()
                .map(|id| {
                    (
                        *id,
                        "hosted_artifact".to_string(),
                        true,
                        crate::services::scan_queue::PRIORITY_BACKFILL,
                    )
                })
                .collect::<Vec<_>>(),
            "one forced hosted_artifact job per artifact, behind new uploads"
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let scanned: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scan_results WHERE artifact_id = ANY($1)")
                .bind(&ids)
                .fetch_one(&fx.pool)
                .await
                .expect("scan rows");
        assert_eq!(scanned, 0, "nothing may be scanned in the API process");

        sqlx::query("DELETE FROM scan_queue WHERE artifact_id = ANY($1)")
            .bind(&ids)
            .execute(&fx.pool)
            .await
            .expect("cleanup jobs");
        fx.teardown().await;
    }

    #[test]
    fn test_create_policy_request_serde() {
        let json = serde_json::json!({
            "name": "strict-policy",
            "max_severity": "high",
            "block_unscanned": true,
            "block_on_fail": true,
        });
        let req: CreatePolicyRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "strict-policy");
        assert_eq!(req.max_severity, "high");
        assert!(req.block_unscanned);
        assert!(req.block_on_fail);
        assert!(!req.require_signature);
        assert_eq!(req.repository_id, None);
        assert_eq!(req.min_staging_hours, None);
        assert_eq!(req.max_artifact_age_days, None);
    }

    #[test]
    fn test_create_policy_request_block_unscanned_defaults_true_when_omitted() {
        // #1643: omitting block_unscanned must default to true (secure default),
        // not deserialize-fail or fall open to false. Backward-compatible for
        // IaC/automation that does not send the field.
        let json = serde_json::json!({
            "name": "no-toggle",
            "max_severity": "high",
            "block_on_fail": false,
        });
        let req: CreatePolicyRequest = serde_json::from_value(json).unwrap();
        assert!(
            req.block_unscanned,
            "omitted block_unscanned must default to true (#1643)"
        );
    }

    #[test]
    fn test_policy_requests_carry_conda_predicates_4058() {
        // #4058: the predicate document is expressible over the HTTP API on
        // BOTH create and update, and omitted stays None (update leaves the
        // stored document untouched via COALESCE).
        let create: CreatePolicyRequest = serde_json::from_value(serde_json::json!({
            "name": "conda-origin",
            "max_severity": "high",
            "block_on_fail": false,
            "predicates": {
                "conda": {
                    "allowed_channels": ["my-channel"],
                    "denied_licenses": ["GPL-3.0-only"],
                    "block_install_scripts": true,
                    "max_install_script_severity": "high",
                    "min_attestation_state": "verified"
                }
            }
        }))
        .unwrap();
        let conda = create.predicates.expect("predicates parsed").conda;
        assert_eq!(conda.allowed_channels, ["my-channel"]);
        assert_eq!(conda.denied_licenses, ["GPL-3.0-only"]);
        assert!(conda.block_install_scripts);
        assert_eq!(conda.max_install_script_severity.as_deref(), Some("high"));
        assert_eq!(conda.min_attestation_state.as_deref(), Some("verified"));

        let update: UpdatePolicyRequest =
            serde_json::from_value(serde_json::json!({"is_enabled": false})).unwrap();
        assert!(update.predicates.is_none());
    }

    #[test]
    fn test_create_policy_request_explicit_false_is_respected() {
        // An operator who explicitly opts out must still be able to.
        let json = serde_json::json!({
            "name": "opt-out",
            "max_severity": "high",
            "block_unscanned": false,
            "block_on_fail": false,
        });
        let req: CreatePolicyRequest = serde_json::from_value(json).unwrap();
        assert!(!req.block_unscanned);
    }

    #[test]
    fn test_create_policy_request_with_all_fields() {
        let repo_id = Uuid::new_v4();
        let json = serde_json::json!({
            "name": "full-policy",
            "repository_id": repo_id,
            "max_severity": "critical",
            "block_unscanned": false,
            "block_on_fail": false,
            "min_staging_hours": 24,
            "max_artifact_age_days": 90,
            "require_signature": true,
        });
        let req: CreatePolicyRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "full-policy");
        assert_eq!(req.repository_id, Some(repo_id));
        assert!(req.require_signature);
        assert_eq!(req.min_staging_hours, Some(24));
        assert_eq!(req.max_artifact_age_days, Some(90));
    }

    #[test]
    fn test_update_policy_request_serde() {
        let json = serde_json::json!({
            "name": "updated-policy",
            "max_severity": "medium",
            "block_unscanned": false,
            "block_on_fail": true,
            "is_enabled": false,
        });
        let req: UpdatePolicyRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name.as_deref(), Some("updated-policy"));
        assert_eq!(req.is_enabled, Some(false));
        // require_signature was not in the payload; we expect None (== "leave alone"),
        // never a synthesised `false` that would silently flip the persisted column.
        assert_eq!(req.require_signature, None);
    }

    #[test]
    fn test_update_policy_request_all_fields() {
        let json = serde_json::json!({
            "name": "full-update",
            "max_severity": "low",
            "block_unscanned": true,
            "block_on_fail": true,
            "is_enabled": true,
            "min_staging_hours": 48,
            "max_artifact_age_days": 365,
            "require_signature": true,
        });
        let req: UpdatePolicyRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name.as_deref(), Some("full-update"));
        assert_eq!(req.max_severity.as_deref(), Some("low"));
        assert_eq!(req.block_unscanned, Some(true));
        assert_eq!(req.block_on_fail, Some(true));
        assert_eq!(req.is_enabled, Some(true));
        assert_eq!(req.min_staging_hours, Some(48));
        assert_eq!(req.max_artifact_age_days, Some(365));
        assert_eq!(req.require_signature, Some(true));
    }

    // -----------------------------------------------------------------------
    // #1374 regression: PUT must accept a partial body and surface every
    // field that was sent. Previously the strict-shape DTO rejected
    // `{max_severity, is_enabled}` as a 422 and the release-gate
    // `scan-policy-crud` flow saw `is_enabled` come back unchanged on a
    // follow-up GET (the observable "empty string" in the bash assertion).
    // -----------------------------------------------------------------------

    #[test]
    fn test_update_policy_request_partial_max_severity_and_is_enabled() {
        // The exact shape the release-gate test sends. Without the partial-
        // update fix this would fail to deserialise (missing `name`, etc.)
        // and bubble up as a 422 from the handler.
        let json = serde_json::json!({
            "max_severity": "critical",
            "is_enabled": false,
        });
        let req: UpdatePolicyRequest = serde_json::from_value(json).unwrap();

        // Both fields are observed -- the bug used to drop `is_enabled`.
        assert_eq!(req.max_severity.as_deref(), Some("critical"));
        assert_eq!(req.is_enabled, Some(false));

        // Untouched fields stay None so the service-layer COALESCE keeps the
        // existing DB value; they must NOT default to `false` / empty string.
        assert!(req.name.is_none());
        assert!(req.block_unscanned.is_none());
        assert!(req.block_on_fail.is_none());
        assert!(req.min_staging_hours.is_none());
        assert!(req.max_artifact_age_days.is_none());
        assert!(req.require_signature.is_none());
    }

    #[test]
    fn test_update_policy_request_empty_body_is_a_noop() {
        // An empty body must parse cleanly so a no-op PUT does not 422.
        // The COALESCE in `PolicyService::update_policy` then leaves the row
        // unchanged; this is the regression boundary for #1374.
        let json = serde_json::json!({});
        let req: UpdatePolicyRequest = serde_json::from_value(json).unwrap();
        assert!(req.name.is_none());
        assert!(req.max_severity.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.block_unscanned.is_none());
        assert!(req.block_on_fail.is_none());
        assert!(req.require_signature.is_none());
    }

    #[test]
    fn test_update_policy_request_is_enabled_only() {
        // The release-gate also exercises a single-field toggle of
        // `is_enabled`. Make sure that path round-trips a `false` value
        // (the bug was that bash saw an empty string here).
        let json = serde_json::json!({ "is_enabled": false });
        let req: UpdatePolicyRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.is_enabled, Some(false));
        // A bare `is_enabled: false` PATCH must not synthesise other fields.
        assert!(req.name.is_none());
        assert!(req.max_severity.is_none());
    }

    #[test]
    fn test_update_policy_response_has_concrete_bool_for_is_enabled() {
        // Closes the loop with the response contract: PolicyResponse must
        // always emit `is_enabled` as a JSON boolean, never absent or null,
        // so jq queries in the release gate cannot observe an empty string.
        let p = PolicyResponse {
            id: Uuid::nil(),
            name: "p".to_string(),
            repository_id: None,
            max_severity: "critical".to_string(),
            block_unscanned: true,
            block_on_fail: true,
            block_uncataloged: false,
            is_enabled: false,
            min_staging_hours: None,
            max_artifact_age_days: None,
            require_signature: false,
            predicates: crate::models::security::PolicyPredicates::default(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&p).unwrap();
        assert!(
            json["is_enabled"].is_boolean(),
            "is_enabled must be a JSON bool, got {}",
            json["is_enabled"]
        );
        assert_eq!(json["is_enabled"], false);
        assert_eq!(json["max_severity"], "critical");
    }

    #[test]
    fn test_acknowledge_request_serde() {
        let json = serde_json::json!({ "reason": "False positive" });
        let req: AcknowledgeRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.reason, "False positive");
    }

    /// #5153: the HTTP surface of a decision, end to end against the database.
    #[tokio::test]
    async fn test_acknowledgement_endpoints_5153() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = Uuid::new_v4();
        let path = format!("ack-5153/{artifact_id}");
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
                                    content_type, storage_key) \
             VALUES ($1, $2, 'a', $3, 1, $4, 'application/octet-stream', $3)",
        )
        .bind(artifact_id)
        .bind(fx.repo_id)
        .bind(&path)
        .bind(format!("{:064x}", artifact_id.as_u128()))
        .execute(&fx.pool)
        .await
        .expect("artifact");
        let scan_id: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, completed_at) \
             VALUES ($1, $2, 'dependency', 'completed', NOW()) RETURNING id",
        )
        .bind(artifact_id)
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("scan");
        let finding_id: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
                                        affected_component, affected_version) \
             VALUES ($1, $2, 'high', 't', 'CVE-2031-5153', 'lodash', '4') RETURNING id",
        )
        .bind(scan_id)
        .bind(artifact_id)
        .fetch_one(&fx.pool)
        .await
        .expect("finding");

        tdh::grant_repo_access(&fx.pool, fx.repo_id, fx.user_id).await;
        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id) \
             SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
        )
        .bind(fx.user_id)
        .execute(&fx.pool)
        .await
        .expect("global admin role");
        let mut admin = tdh::make_auth(fx.user_id, &fx.username);
        admin.is_admin = true;
        let plain = tdh::make_auth(fx.user_id, &fx.username);
        let expires_at = chrono::Utc::now() + chrono::Duration::days(30);
        let body = || AcknowledgeRequest {
            reason: "accepted".to_string(),
            expires_at: Some(expires_at),
            scope: AcknowledgementScopeParam::Repository,
            repository_id: None,
        };

        assert!(matches!(
            acknowledge_finding(
                State(fx.state.clone()),
                Extension(plain.clone()),
                Path(finding_id),
                Json(body()),
            )
            .await,
            Err(AppError::Authorization(_))
        ));

        let Json(acked) = acknowledge_finding(
            State(fx.state.clone()),
            Extension(admin.clone()),
            Path(finding_id),
            Json(body()),
        )
        .await
        .expect("acknowledge");
        assert!(acked.is_acknowledged);
        assert_eq!(acked.acknowledged_reason.as_deref(), Some("accepted"));
        assert!(acked.acknowledgement_expires_at.is_some());
        let decision = acked.acknowledgement_id.expect("decision id");

        let query = || ListAcknowledgementsQuery {
            repository_id: Some(fx.repo_id),
            checksum_sha256: None,
            advisory: Some("cve-2031-5153".to_string()),
            include_inactive: true,
            page: None,
            per_page: None,
        };
        let mut scoped = admin.clone();
        scoped.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![Uuid::new_v4()]);
        assert!(matches!(
            acknowledge_finding(
                State(fx.state.clone()),
                Extension(scoped.clone()),
                Path(finding_id),
                Json(AcknowledgeRequest {
                    scope: AcknowledgementScopeParam::AllRepositories,
                    ..body()
                }),
            )
            .await,
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            revoke_acknowledgement_by_id(
                State(fx.state.clone()),
                Extension(scoped),
                Path(decision),
            )
            .await,
            Err(AppError::Authorization(_))
        ));

        assert!(matches!(
            list_acknowledgements(
                State(fx.state.clone()),
                Extension(plain.clone()),
                Query(query()),
            )
            .await,
            Err(AppError::Authorization(_))
        ));
        let Json(listed) = list_acknowledgements(
            State(fx.state.clone()),
            Extension(admin.clone()),
            Query(query()),
        )
        .await
        .expect("list");
        assert_eq!(listed.total, 1);
        assert_eq!(listed.items[0].id, decision);
        assert_eq!(listed.items[0].max_severity, "high");
        assert_eq!(listed.items[0].state, "active");

        let status = revoke_acknowledgement_by_id(
            State(fx.state.clone()),
            Extension(admin.clone()),
            Path(decision),
        )
        .await
        .expect("revoke");
        assert_eq!(status.0.revoked, 1);
        assert_eq!(status.0.left_effective, 0);
        let Json(listed) = list_acknowledgements(
            State(fx.state.clone()),
            Extension(admin.clone()),
            Query(query()),
        )
        .await
        .expect("list after revoke");
        assert_eq!(listed.items[0].state, "revoked");

        // The finding route answers for the same decision. A second revoke is a no-op.
        let Json(row) = revoke_acknowledgment(
            State(fx.state.clone()),
            Extension(admin.clone()),
            Path(finding_id),
            Query(RevokeAcknowledgementQuery::default()),
        )
        .await
        .expect("idempotent revoke");
        assert!(!row.is_acknowledged);
        fx.teardown().await;
    }

    /// One request through the real router, as `auth`. Status and JSON body.
    async fn security_call(
        state: &SharedState,
        auth: &AuthExtension,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let app = crate::api::handlers::test_db_helpers::router_with_auth_ext(
            router(),
            state.clone(),
            auth.clone(),
        );
        let request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            ))
            .unwrap();
        let (status, bytes) = crate::api::handlers::test_db_helpers::send(app, request).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// #7682: disabling or deleting a scan policy releases the holds that no
    /// enabled policy accounts for any more, and nothing else.
    #[tokio::test]
    async fn policy_change_releases_only_the_holds_no_policy_refuses_7682() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let mut policies = Vec::new();
        for severity in ["high", "critical"] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                            block_on_fail, is_enabled) \
                 VALUES ($1, $2, $3, false, false, true) RETURNING id",
            )
            .bind(format!("policy-7682-{severity}"))
            .bind(fx.repo_id)
            .bind(severity)
            .fetch_one(&fx.pool)
            .await
            .expect("policy");
            policies.push(id);
        }
        let mut ids = Vec::new();
        for (severity, status, source, timed) in [
            ("high", "quarantined", Some("scan_policy"), false),
            ("critical", "quarantined", Some("scan_policy"), false),
            ("high", "quarantined", Some("admin"), false),
            ("high", "quarantined", None, false),
            ("high", "quarantined", Some("upload"), true),
            ("high", "rejected", Some("scan_policy"), false),
        ] {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, \
                     checksum_sha256, content_type, storage_key, quarantine_status, \
                     quarantine_source, quarantine_until) \
                 VALUES ($1, $2, 'a', $3, 1, $4, 'application/octet-stream', $3, $5, $6, \
                         CASE WHEN $7 THEN NOW() + INTERVAL '1 hour' END)",
            )
            .bind(id)
            .bind(fx.repo_id)
            .bind(format!("hold-7682/{id}"))
            .bind(format!("{:064x}", id.as_u128()))
            .bind(status)
            .bind(source)
            .bind(timed)
            .execute(&fx.pool)
            .await
            .expect("artifact");
            let scan_id: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                           findings_count, completed_at) \
                 VALUES ($1, $2, 'dependency', 'completed', 1, NOW()) RETURNING id",
            )
            .bind(id)
            .bind(fx.repo_id)
            .fetch_one(&fx.pool)
            .await
            .expect("scan");
            sqlx::query(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title) \
                 VALUES ($1, $2, $3, 't')",
            )
            .bind(scan_id)
            .bind(id)
            .bind(severity)
            .execute(&fx.pool)
            .await
            .expect("finding");
            ids.push(id);
        }
        let statuses = || async {
            let mut out = Vec::new();
            for id in &ids {
                let status: Option<String> =
                    sqlx::query_scalar("SELECT quarantine_status FROM artifacts WHERE id = $1")
                        .bind(id)
                        .fetch_one(&fx.pool)
                        .await
                        .expect("status");
                out.push(status.unwrap_or_default());
            }
            out
        };
        // The request answers before its sweep has run.
        let wait_released = |id: Uuid| {
            let pool = fx.pool.clone();
            async move {
                for _ in 0..100 {
                    let audited: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'QUARANTINE_RELEASED' \
                         AND resource_id = $1 AND details->>'released_by' = 'policy_change'",
                    )
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .expect("audit");
                    if audited > 0 {
                        return true;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                false
            }
        };
        let mut admin = tdh::make_auth(fx.user_id, &fx.username);
        admin.is_admin = true;

        // Both policies refuse everything here: a sweep changes nothing.
        release_holds_after_policy_change(fx.state.clone(), Some(fx.repo_id), fx.user_id).await;
        let while_refused = statuses().await;

        // Without the `high` policy, only the critical finding is refused.
        let (disabled, _) = security_call(
            &fx.state,
            &admin,
            "PUT",
            &format!("/policies/{}", policies[0]),
            Some(serde_json::json!({ "is_enabled": false })),
        )
        .await;
        let first_audited = wait_released(ids[0]).await;
        // A sweep of our own has seen every hold by the time it returns.
        release_holds_after_policy_change(fx.state.clone(), Some(fx.repo_id), fx.user_id).await;
        let after_disable = statuses().await;

        let (deleted, _) = security_call(
            &fx.state,
            &admin,
            "DELETE",
            &format!("/policies/{}", policies[1]),
            None,
        )
        .await;
        let second_audited = wait_released(ids[1]).await;
        release_holds_after_policy_change(fx.state.clone(), Some(fx.repo_id), fx.user_id).await;
        let after_delete = statuses().await;
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        let held = "quarantined";
        assert_eq!(
            while_refused,
            [held, held, held, held, held, "rejected"],
            "refused"
        );
        assert_eq!(disabled, StatusCode::OK);
        assert!(first_audited, "disabling the policy releases its hold");
        assert_eq!(
            after_disable,
            ["released", held, held, held, held, "rejected"],
            "the other policy, an administrator, an unrecorded source, an upload \
             period and a rejection keep theirs"
        );
        assert_eq!(deleted, StatusCode::OK);
        assert!(second_audited, "deleting the policy releases its hold");
        assert_eq!(
            after_delete,
            ["released", "released", held, held, held, "rejected"]
        );
    }

    /// #5153: the scan listing reports a copy under its source's id, so a caller
    /// looking at `dev` is shown `prod`'s rows. Acting on one must not decide for
    /// `prod`, open its gate and release its hold while `dev` stays blocked.
    #[tokio::test]
    async fn test_acknowledging_through_a_copys_view_decides_for_the_viewed_repository_5153() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::access_scope::AccessScope;
        use axum::http::StatusCode;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let (reader_id, reader_name) = tdh::create_user(&pool).await;
        let (prod, _, prod_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (dev, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let state = tdh::build_state(pool.clone(), prod_dir.to_str().unwrap());
        let svc = ScanResultService::new(pool.clone());
        let digest = format!("{:064x}", Uuid::new_v4().as_u128());
        let mut artifacts = Vec::new();
        for repo in [prod, dev] {
            sqlx::query(
                "UPDATE repositories SET visibility = 'private', is_public = false WHERE id = $1",
            )
            .bind(repo)
            .execute(&pool)
            .await
            .expect("private");
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, is_enabled) \
                 VALUES ($1, $2, 'high', true)",
            )
            .bind(format!("view-{repo}"))
            .bind(repo)
            .execute(&pool)
            .await
            .expect("policy");
            tdh::grant_repo_access(&pool, repo, admin_id).await;
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
                                        content_type, storage_key) \
                 VALUES ($1, $2, 'a', $3, 1, $4, 'application/octet-stream', $3)",
            )
            .bind(id)
            .bind(repo)
            .bind(format!("view/{id}"))
            .bind(&digest)
            .execute(&pool)
            .await
            .expect("artifact");
            artifacts.push(id);
        }
        let (prod_artifact, dev_artifact) = (artifacts[0], artifacts[1]);
        tdh::grant_repo_role(&pool, dev, reader_id, "reader").await;

        let source = svc
            .create_scan_result_with_checksum(prod_artifact, prod, "dependency", Some(&digest))
            .await
            .expect("scan");
        let raw = crate::models::security::RawFinding {
            severity: crate::models::security::Severity::High,
            title: "t".to_string(),
            description: None,
            cve_id: Some("CVE-2031-5153".to_string()),
            affected_component: Some("lodash".to_string()),
            affected_version: Some("4".to_string()),
            fixed_version: None,
            source: Some("grype".to_string()),
            source_url: None,
            finding_class: crate::models::security::FindingClass::Vulnerability,
            match_basis: crate::models::security::MatchBasis::Unknown,
        };
        svc.create_findings(source.id, prod_artifact, &[raw])
            .await
            .expect("findings");
        svc.complete_scan(
            source.id,
            1,
            0,
            1,
            0,
            0,
            0,
            Some("t"),
            chrono::Utc::now(),
            "complete",
            None,
            None,
            None,
        )
        .await
        .expect("complete");
        svc.copy_scan_results(source.id, dev_artifact, dev, "dependency", &digest, None)
            .await
            .expect("copy");
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_source = 'scan_policy' \
             WHERE id = $1",
        )
        .bind(prod_artifact)
        .execute(&pool)
        .await
        .expect("hold");

        let allowed = |artifact: Uuid, repo: Uuid| {
            let pool = pool.clone();
            async move {
                PolicyService::new(pool)
                    .evaluate_artifact(artifact, repo)
                    .await
                    .expect("evaluate")
                    .allowed
            }
        };
        let mut admin = tdh::make_auth(admin_id, &admin_name);
        admin.is_admin = true;
        let reader = tdh::make_auth(reader_id, &reader_name);
        let scan_findings = format!("/scans/{}/findings", source.id);

        // A viewer who can see only the copy gets the copy, under the id the
        // listing gave them.
        let (status, body) = security_call(
            &state,
            &reader,
            "GET",
            &format!("/scans/{}", source.id),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["artifact_id"], dev_artifact.to_string());
        let (status, body) = security_call(&state, &reader, "GET", &scan_findings, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["items"][0]["artifact_id"], dev_artifact.to_string());

        // An administrator who sees both can ask for the copy's rows.
        let (status, body) = security_call(
            &state,
            &admin,
            "GET",
            &format!("{scan_findings}?artifact_id={dev_artifact}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["items"][0]["artifact_id"], dev_artifact.to_string());
        let dev_finding: Uuid =
            serde_json::from_value(body["items"][0]["id"].clone()).expect("copy's finding");

        // The source's row is ambiguous without saying where the caller is.
        let (_, body) = security_call(&state, &admin, "GET", &scan_findings, None).await;
        assert_eq!(body["items"][0]["artifact_id"], prod_artifact.to_string());
        let prod_finding: Uuid =
            serde_json::from_value(body["items"][0]["id"].clone()).expect("source's finding");
        let acknowledge = format!("/findings/{prod_finding}/acknowledge");
        let (status, body) = security_call(
            &state,
            &admin,
            "POST",
            &acknowledge,
            Some(serde_json::json!({ "reason": "accepted" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(!allowed(prod_artifact, prod).await);

        // Naming the repository decides for that one, and only that one.
        let (status, body) = security_call(
            &state,
            &admin,
            "POST",
            &acknowledge,
            Some(serde_json::json!({ "reason": "accepted", "repository_id": dev })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["is_acknowledged"], true,
            "the answer is the state of the repository that was decided"
        );
        assert!(allowed(dev_artifact, dev).await, "dev is what was decided");
        assert!(!allowed(prod_artifact, prod).await, "prod was not");
        let (hold,): (Option<String>,) =
            sqlx::query_as("SELECT quarantine_status FROM artifacts WHERE id = $1")
                .bind(prod_artifact)
                .fetch_one(&pool)
                .await
                .expect("hold");
        assert_eq!(hold.as_deref(), Some("quarantined"), "prod's hold stands");

        // The row's id says nothing about which repository is meant.
        let (status, body) = security_call(&state, &admin, "DELETE", &acknowledge, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(allowed(dev_artifact, dev).await, "nothing was revoked");

        let (status, body) = security_call(
            &state,
            &admin,
            "DELETE",
            &format!("{acknowledge}?repository_id={dev}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!allowed(dev_artifact, dev).await);

        // A credential scoped to the copy acts on the copy's row, and cannot
        // reach the source's.
        let mut scoped = admin.clone();
        scoped.allowed_repo_ids = AccessScope::Restricted(vec![dev]);
        let (status, _) = security_call(
            &state,
            &scoped,
            "POST",
            &acknowledge,
            Some(serde_json::json!({ "reason": "out of scope" })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) = security_call(
            &state,
            &scoped,
            "POST",
            &format!("/findings/{dev_finding}/acknowledge"),
            Some(serde_json::json!({ "reason": "accepted" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(allowed(dev_artifact, dev).await);
        assert!(!allowed(prod_artifact, prod).await);

        for repo in [prod, dev] {
            tdh::cleanup_member_repo(&pool, repo, &std::env::temp_dir().join("none")).await;
        }
    }

    /// #5250: the built-in admin holds roles on the repositories it created and no
    /// instance-wide role. That does not narrow what it may do here, a credential
    /// restricted to some repositories stays there, and a non-admin stays refused.
    #[tokio::test]
    async fn test_an_admin_holding_repository_roles_over_http_5250() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::access_scope::AccessScope;
        use axum::http::StatusCode;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let pool = fx.pool.clone();
        let (created, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::grant_repo_role(&pool, created, fx.user_id, "developer").await;
        sqlx::query(
            "UPDATE repositories SET visibility = 'private', is_public = false WHERE id = $1",
        )
        .bind(fx.repo_id)
        .execute(&pool)
        .await
        .expect("private");
        let artifact = Uuid::new_v4();
        let path = format!("r5250/{artifact}");
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
                                    content_type, storage_key) \
             VALUES ($1, $2, 'a', $3, 1, $4, 'application/octet-stream', $3)",
        )
        .bind(artifact)
        .bind(fx.repo_id)
        .bind(&path)
        .bind(format!("{:064x}", artifact.as_u128()))
        .execute(&pool)
        .await
        .expect("artifact");
        let scan: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, completed_at) \
             VALUES ($1, $2, 'dependency', 'completed', NOW()) RETURNING id",
        )
        .bind(artifact)
        .bind(fx.repo_id)
        .fetch_one(&pool)
        .await
        .expect("scan");
        let finding: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
                                        affected_component, affected_version) \
             VALUES ($1, $2, 'high', 't', 'CVE-2031-5250', 'lodash', '4') RETURNING id",
        )
        .bind(scan)
        .bind(artifact)
        .fetch_one(&pool)
        .await
        .expect("finding");

        let mut admin = tdh::make_auth(fx.user_id, &fx.username);
        admin.is_admin = true;
        let mut restricted = admin.clone();
        restricted.allowed_repo_ids = AccessScope::Restricted(vec![created]);
        let plain = tdh::make_auth(fx.user_id, &fx.username);
        let acknowledge = format!("/findings/{finding}/acknowledge");
        let every = serde_json::json!({ "reason": "accepted", "scope": "all_repositories" });

        let (status, body) =
            security_call(&fx.state, &admin, "GET", "/acknowledgements", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for refused in [&restricted, &plain] {
            let (status, _) =
                security_call(&fx.state, refused, "GET", "/acknowledgements", None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }

        // Not in a repository this user created, and for every repository.
        let (status, _) =
            security_call(&fx.state, &plain, "POST", &acknowledge, Some(every.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = security_call(
            &fx.state,
            &restricted,
            "POST",
            &acknowledge,
            Some(every.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) =
            security_call(&fx.state, &admin, "POST", &acknowledge, Some(every)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let decision = body["acknowledgement_id"]
            .as_str()
            .expect("decision")
            .to_string();

        let by_id = format!("/acknowledgements/{decision}");
        for refused in [&restricted, &plain] {
            let (status, _) = security_call(&fx.state, refused, "DELETE", &by_id, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        let (status, body) = security_call(&fx.state, &admin, "DELETE", &by_id, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revoked"], 1);
        assert_eq!(body["left_effective"], 0);

        tdh::cleanup_member_repo(&pool, created, &std::env::temp_dir().join("none")).await;
        fx.teardown().await;
    }

    #[test]
    fn test_acknowledge_request_defaults_to_the_narrow_scope_with_no_expiry() {
        let req: AcknowledgeRequest =
            serde_json::from_value(serde_json::json!({ "reason": "r" })).unwrap();
        let options = AcknowledgeOptions::from(&req);
        assert_eq!(options.scope, AcknowledgementScope::Repository);
        assert!(options.expires_at.is_none());
    }

    #[test]
    fn test_acknowledge_request_widening_is_explicit_and_unknown_scopes_are_refused() {
        let req: AcknowledgeRequest = serde_json::from_value(serde_json::json!({
            "reason": "r",
            "scope": "all_repositories",
            "expires_at": "2031-01-01T00:00:00Z",
        }))
        .unwrap();
        let options = AcknowledgeOptions::from(&req);
        assert_eq!(options.scope, AcknowledgementScope::AllRepositories);
        assert!(options.expires_at.is_some());
        assert!(
            serde_json::from_value::<AcknowledgeRequest>(serde_json::json!({
                "reason": "r",
                "scope": "everywhere",
            }))
            .is_err()
        );
    }

    #[test]
    fn test_severity_for_rank_inverts_finding_severity_rank() {
        for (rank, name) in [
            (4, "critical"),
            (3, "high"),
            (2, "medium"),
            (1, "low"),
            (0, "info"),
        ] {
            assert_eq!(severity_for_rank(rank), name);
        }
    }

    #[test]
    fn test_acknowledge_request_long_reason() {
        let reason = "This CVE does not apply to our usage because we never pass user input to the affected function. Verified by security team on 2024-03-15.";
        let json = serde_json::json!({ "reason": reason });
        let req: AcknowledgeRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.reason, reason);
    }

    // -----------------------------------------------------------------------
    // ListScansQuery / ListFindingsQuery
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_scans_query_all_none() {
        let json = serde_json::json!({});
        let query: ListScansQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.page, None);
        assert_eq!(query.per_page, None);
        assert_eq!(query.status, None);
        assert_eq!(query.repository_id, None);
        assert_eq!(query.artifact_id, None);
    }

    #[test]
    fn test_list_scans_query_with_values() {
        let id = Uuid::new_v4();
        let json = serde_json::json!({
            "repository_id": id,
            "status": "completed",
            "page": 2,
            "per_page": 50,
        });
        let query: ListScansQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.repository_id, Some(id));
        assert_eq!(query.status, Some("completed".to_string()));
        assert_eq!(query.page, Some(2));
        assert_eq!(query.per_page, Some(50));
    }

    #[test]
    fn test_list_findings_query_defaults() {
        let json = serde_json::json!({});
        let query: ListFindingsQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.page, None);
        assert_eq!(query.per_page, None);
    }

    #[test]
    fn test_list_findings_query_with_values() {
        let json = serde_json::json!({ "page": 5, "per_page": 100 });
        let query: ListFindingsQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.page, Some(5));
        assert_eq!(query.per_page, Some(100));
    }

    #[test]
    fn test_list_findings_query_validates_match_basis() {
        let json = serde_json::json!({"match_basis": "version_evaluated"});
        let query: ListFindingsQuery = serde_json::from_value(json).unwrap();
        let filter = query.validated_filters().unwrap();
        assert_eq!(filter.match_basis, Some("version_evaluated"));

        let bad = serde_json::json!({"match_basis": "nope"});
        let query: ListFindingsQuery = serde_json::from_value(bad).unwrap();
        assert!(query.validated_filters().is_err());
    }

    // -----------------------------------------------------------------------
    // ScoreResponse construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_score_response_construction() {
        let now = chrono::Utc::now();
        let resp = ScoreResponse {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            score: 85,
            grade: Some("A".to_string()),
            grade_status: "rated".to_string(),
            coverage: None,
            total_findings: 5,
            critical_count: 0,
            high_count: 1,
            medium_count: 2,
            low_count: 2,
            acknowledged_count: 1,
            last_scan_at: Some(now),
            calculated_at: now,
            has_failed_scan: false,
            has_uncataloged_scan: false,
        };
        assert_eq!(resp.score, 85);
        assert_eq!(resp.grade.as_deref(), Some("A"));
        assert_eq!(resp.total_findings, 5);
        assert_eq!(resp.acknowledged_count, 1);
    }

    #[test]
    fn test_score_response_no_last_scan() {
        let resp = ScoreResponse {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            score: 0,
            grade: Some("F".to_string()),
            grade_status: "rated".to_string(),
            coverage: None,
            total_findings: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            acknowledged_count: 0,
            last_scan_at: None,
            calculated_at: chrono::Utc::now(),
            has_failed_scan: false,
            has_uncataloged_scan: false,
        };
        assert_eq!(resp.score, 0);
        assert_eq!(resp.grade.as_deref(), Some("F"));
        assert!(resp.last_scan_at.is_none());
    }

    // -----------------------------------------------------------------------
    // RepoSecurityResponse
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_security_response_with_no_config_or_score() {
        let resp = RepoSecurityResponse {
            config: None,
            score: None,
            uncataloged_policy: UncatalogedPolicy::Fail,
        };
        assert!(resp.config.is_none());
        assert!(resp.score.is_none());
    }

    #[test]
    fn test_repo_security_response_with_config_and_score() {
        let now = chrono::Utc::now();
        let resp = RepoSecurityResponse {
            config: Some(ScanConfigResponse {
                id: Uuid::new_v4(),
                repository_id: Uuid::new_v4(),
                scan_enabled: true,
                scan_on_upload: true,
                scan_on_proxy: false,
                block_on_policy_violation: true,
                severity_threshold: "high".to_string(),
                proxy_scan_action: "fail_open".to_string(),
                instance_locked: false,
                created_at: now,
                updated_at: now,
            }),
            score: Some(ScoreResponse {
                id: Uuid::new_v4(),
                repository_id: Uuid::new_v4(),
                score: 92,
                grade: Some("A".to_string()),
                grade_status: "rated".to_string(),
                coverage: None,
                total_findings: 2,
                critical_count: 0,
                high_count: 0,
                medium_count: 1,
                low_count: 1,
                acknowledged_count: 0,
                last_scan_at: Some(now),
                calculated_at: now,
                has_failed_scan: false,
                has_uncataloged_scan: false,
            }),
            uncataloged_policy: UncatalogedPolicy::Warn,
        };
        assert!(resp.config.is_some());
        assert!(resp.score.is_some());
        assert!(resp.config.unwrap().scan_enabled);
        assert_eq!(resp.score.unwrap().score, 92);
    }

    // -----------------------------------------------------------------------
    // PolicyViolation-like constructions
    // -----------------------------------------------------------------------

    #[test]
    fn test_scan_config_response_construction() {
        let now = chrono::Utc::now();
        let resp = ScanConfigResponse {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            scan_enabled: false,
            scan_on_upload: false,
            scan_on_proxy: true,
            block_on_policy_violation: false,
            severity_threshold: "medium".to_string(),
            proxy_scan_action: "fail_closed".to_string(),
            instance_locked: false,
            created_at: now,
            updated_at: now,
        };
        assert!(!resp.scan_enabled);
        assert!(resp.scan_on_proxy);
        assert_eq!(resp.severity_threshold, "medium");
    }

    // -----------------------------------------------------------------------
    // Serialization round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn test_dashboard_response_serialization() {
        let resp = DashboardResponse {
            repos_with_scanning: 5,
            total_scans: 10,
            total_findings: 20,
            critical_findings: 1,
            high_findings: 3,
            policy_violations_blocked: 0,
            proxy_blocked: 0,
            proxy_would_block: 0,
            repos_grade_a: 4,
            repos_grade_f: 0,
            repos_rated: 0,
            repos_incomplete: 0,
            repos_unrated: 0,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"repos_with_scanning\":5"));
        assert!(json.contains("\"total_scans\":10"));
        assert!(json.contains("\"total_findings\":20"));
    }

    #[test]
    fn test_trigger_scan_response_serialization() {
        let resp = TriggerScanResponse {
            message: "Scan queued".to_string(),
            artifacts_queued: 42,
            scan_result_ids: Vec::new(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"artifacts_queued\":42"));
        assert!(json.contains("Scan queued"));
        // Empty list serializes to [] (not omitted) so callers can rely on the
        // field always being present.
        assert!(json.contains("\"scan_result_ids\":[]"));
    }

    #[test]
    fn test_trigger_scan_response_with_scan_result_ids() {
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let resp = TriggerScanResponse {
            message: "Scan queued for artifact".to_string(),
            artifacts_queued: 1,
            scan_result_ids: vec![id1, id2],
        };
        let json = serde_json::to_value(&resp).unwrap();
        let ids = json["scan_result_ids"].as_array().unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], id1.to_string());
        assert_eq!(ids[1], id2.to_string());
    }

    #[test]
    fn test_score_response_serialization() {
        let now = chrono::Utc::now();
        let resp = ScoreResponse {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            score: 75,
            grade: Some("B".to_string()),
            grade_status: "rated".to_string(),
            coverage: None,
            total_findings: 10,
            critical_count: 0,
            high_count: 2,
            medium_count: 5,
            low_count: 3,
            acknowledged_count: 1,
            last_scan_at: Some(now),
            calculated_at: now,
            has_failed_scan: false,
            has_uncataloged_scan: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["score"], 75);
        assert_eq!(json["grade"], "B");
        assert_eq!(json["total_findings"], 10);
    }

    /// #4336: the score response carries the grade status and coverage, the
    /// shown letter is never the 1.11 floor, and `unrated` has no letter.
    #[test]
    fn score_response_exposes_status_and_coverage_4336() {
        let now = chrono::Utc::now();
        let mut row = crate::models::security::RepoSecurityScore {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            score: 80,
            grade: "F".to_string(),
            total_findings: 2,
            critical_count: 0,
            high_count: 1,
            medium_count: 1,
            low_count: 0,
            acknowledged_count: 0,
            last_scan_at: Some(now),
            calculated_at: now,
            has_failed_scan: false,
            has_uncataloged_scan: true,
            grade_status: Some("incomplete".to_string()),
            rated_grade: Some("B".to_string()),
            artifact_count: Some(2),
            scanned_count: Some(2),
            cataloged_count: Some(1),
            partial_count: Some(0),
            failed_count: Some(0),
            uncataloged_count: Some(1),
            status_calculated_at: Some(now),
        };
        let json = serde_json::to_value(ScoreResponse::from(row.clone())).unwrap();
        assert_eq!(json["grade"], "B");
        assert_eq!(json["grade_status"], "incomplete");
        assert_eq!(json["coverage"]["scanned"], 2);
        assert_eq!(json["coverage"]["cataloged"], 1);
        assert_eq!(json["coverage"]["uncataloged"], 1);
        assert_eq!(json["coverage"]["coverage_pct"], 50);

        row.grade = "A".to_string();
        row.grade_status = Some("unrated".to_string());
        row.rated_grade = None;
        let json = serde_json::to_value(ScoreResponse::from(row)).unwrap();
        assert_eq!(json["grade_status"], "unrated");
        assert!(json["grade"].is_null(), "unrated has no letter");
    }

    #[test]
    fn test_policy_response_serialization() {
        let now = chrono::Utc::now();
        let resp = PolicyResponse {
            id: Uuid::new_v4(),
            name: "test-policy".to_string(),
            repository_id: None,
            max_severity: "high".to_string(),
            block_unscanned: true,
            block_on_fail: false,
            block_uncataloged: false,
            is_enabled: true,
            min_staging_hours: Some(12),
            max_artifact_age_days: None,
            require_signature: false,
            predicates: crate::models::security::PolicyPredicates::default(),
            created_at: now,
            updated_at: now,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "test-policy");
        assert_eq!(json["max_severity"], "high");
        assert_eq!(json["block_unscanned"], true);
        assert_eq!(json["is_enabled"], true);
        assert_eq!(json["min_staging_hours"], 12);
        assert!(json["max_artifact_age_days"].is_null());
    }

    #[test]
    fn test_finding_response_serialization() {
        let now = chrono::Utc::now();
        let resp = FindingResponse {
            id: Uuid::new_v4(),
            scan_result_id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            severity: "critical".to_string(),
            title: "CVE-2024-12345".to_string(),
            description: Some("Remote code execution".to_string()),
            cve_id: Some("CVE-2024-12345".to_string()),
            affected_component: Some("log4j".to_string()),
            affected_version: Some("2.14.0".to_string()),
            fixed_version: Some("2.17.1".to_string()),
            source: Some("trivy".to_string()),
            source_url: Some("https://nvd.nist.gov/vuln/detail/CVE-2024-12345".to_string()),
            is_acknowledged: false,
            acknowledged_by: None,
            acknowledged_reason: None,
            acknowledged_at: None,
            acknowledgement_id: None,
            acknowledgement_expires_at: None,
            acknowledgements_left_effective: None,
            created_at: now,
            finding_class: "vulnerability".to_string(),
            match_basis: "version_evaluated".to_string(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["severity"], "critical");
        assert_eq!(json["title"], "CVE-2024-12345");
        assert_eq!(json["cve_id"], "CVE-2024-12345");
        assert_eq!(json["affected_component"], "log4j");
        assert_eq!(json["is_acknowledged"], false);
        assert_eq!(json["match_basis"], "version_evaluated");
    }

    #[test]
    fn test_finding_response_acknowledged() {
        let now = chrono::Utc::now();
        let user_id = Uuid::new_v4();
        let resp = FindingResponse {
            id: Uuid::new_v4(),
            scan_result_id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            severity: "medium".to_string(),
            title: "Outdated dependency".to_string(),
            description: None,
            cve_id: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
            is_acknowledged: true,
            acknowledged_by: Some(user_id),
            acknowledged_reason: Some("False positive".to_string()),
            acknowledged_at: Some(now),
            acknowledgement_id: None,
            acknowledgement_expires_at: None,
            acknowledgements_left_effective: None,
            created_at: now,
            finding_class: "vulnerability".to_string(),
            match_basis: "unknown".to_string(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["is_acknowledged"], true);
        assert_eq!(json["acknowledged_by"], user_id.to_string());
        assert_eq!(json["acknowledged_reason"], "False positive");
    }

    #[test]
    fn test_scan_list_response_serialization() {
        let resp = ScanListResponse {
            items: vec![],
            total: 0,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["total"], 0);
        assert!(json["items"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_finding_list_response_serialization() {
        let resp = FindingListResponse {
            items: vec![],
            total: 42,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["total"], 42);
    }

    // -----------------------------------------------------------------------
    // Cross-repo scan/finding-read authorization (#2439).
    //
    // The global (non repo-nested) scan read routes -- `list_scans`,
    // `get_scan`, `list_findings`, `list_artifact_scans` -- query
    // artifact/repo-scoped data with NO per-repo authorization before this
    // fix, leaking CVE/supply-chain data to any authenticated non-member.
    // Each now runs the canonical `check_artifact_visibility` / `require_visible`
    // gate. These DB-backed tests call the handlers directly (matching the
    // `trigger_scan` sibling) and no-op when `DATABASE_URL` is unset.
    // -----------------------------------------------------------------------

    /// Insert an `artifacts` row owned by `repo_id` and return its id.
    #[cfg(test)]
    async fn seed_artifact_row(pool: &sqlx::PgPool, repo_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        let path = format!("{}/{}", repo_id, id);
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
             checksum_sha256, content_type, storage_key, is_deleted) \
             VALUES ($1, $2, $3, $4, '1.0.0', 1024, $5, 'application/octet-stream', $4, false)",
        )
        .bind(id)
        .bind(repo_id)
        .bind(format!("scan-art-{}", id))
        .bind(&path)
        .bind(format!("sha256-scan-{}", id))
        .execute(pool)
        .await
        .expect("seed artifact row");
        id
    }

    /// Insert a completed `scan_results` row + one `scan_findings` row for
    /// `(repo_id, artifact_id)`. Returns `(scan_id, finding_id)`.
    #[cfg(test)]
    async fn seed_scan_with_finding(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        artifact_id: Uuid,
    ) -> (Uuid, Uuid) {
        let scan_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             VALUES ($1, $2, $3, 'dependency', 'completed', 1, NOW(), NOW())",
        )
        .bind(scan_id)
        .bind(artifact_id)
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("seed scan_result");
        let finding_id: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
             source, is_acknowledged) \
             VALUES ($1, $2, 'critical', 'seed finding', 'CVE-2024-9999', 'trivy', false) \
             RETURNING id",
        )
        .bind(scan_id)
        .bind(artifact_id)
        .fetch_one(pool)
        .await
        .expect("seed scan_finding");
        (scan_id, finding_id)
    }

    #[cfg(test)]
    async fn teardown_scans(pool: &sqlx::PgPool, repo_id: Uuid) {
        let _ = sqlx::query(
            "DELETE FROM scan_findings WHERE scan_result_id IN \
             (SELECT id FROM scan_results WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(pool)
        .await;
        let _ = sqlx::query("DELETE FROM scan_results WHERE repository_id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
    }

    #[cfg(test)]
    async fn set_public(pool: &sqlx::PgPool, repo_id: Uuid, public: bool) {
        sqlx::query("UPDATE repositories SET is_public = $1 WHERE id = $2")
            .bind(public)
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("set is_public");
    }

    /// A denial (404) message must not leak any scan/finding metadata field.
    #[cfg(test)]
    fn assert_no_scan_leak(err: &AppError) {
        let msg = format!("{:?}", err);
        for needle in ["repository_id", "cve", "CVE-", "severity", "critical"] {
            assert!(
                !msg.contains(needle),
                "denial message must not leak `{needle}`: {msg}"
            );
        }
    }

    // --- get_scan ---------------------------------------------------------

    #[tokio::test]
    async fn test_get_scan_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        // fixture user is auto-granted repo access (a member).
        let res = get_scan(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Path(scan_id),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
        assert!(res.is_ok(), "member must see the scan, got {:?}", res.err());
    }

    #[tokio::test]
    async fn test_get_scan_non_member_404_no_leak_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = get_scan(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(scan_id),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        match res {
            Err(ref e @ AppError::NotFound(_)) => assert_no_scan_leak(e),
            other => panic!("non-member must get 404, got {:?}", other.err()),
        }
    }

    #[tokio::test]
    async fn test_get_scan_admin_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (admin_id, admin_name) = tdh::create_user(&fx.pool).await;
        let res = get_scan(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(admin_id, &admin_name)),
            Path(scan_id),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, admin_id).await;
        fx.teardown().await;
        assert!(res.is_ok(), "admin bypass must see the scan");
    }

    #[tokio::test]
    async fn test_get_scan_public_repo_non_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_public(&fx.pool, fx.repo_id, true).await;
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = get_scan(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(scan_id),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            res.is_ok(),
            "public-repo scan is visible to any authed user"
        );
    }

    // --- list_findings ----------------------------------------------------

    #[tokio::test]
    async fn test_list_findings_non_member_404_no_leak_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = list_findings(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(scan_id),
            Query(ListFindingsQuery::default()),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        match res {
            Err(ref e @ AppError::NotFound(_)) => assert_no_scan_leak(e),
            other => panic!("non-member must get 404, got {:?}", other.err()),
        }
    }

    #[tokio::test]
    async fn test_list_findings_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let res = list_findings(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Path(scan_id),
            Query(ListFindingsQuery::default()),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
        let body = res.expect("member sees findings");
        assert_eq!(body.0.total, 1);
    }

    // --- list_artifact_scans ---------------------------------------------

    #[tokio::test]
    async fn test_list_artifact_scans_non_member_empty_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (_s, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = list_artifact_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(art),
            Query(ListScansQuery::default()),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        let list = res.expect("a hidden artifact lists like a missing one").0;
        assert!(list.items.is_empty(), "non-member must see no scan");
        assert_eq!(list.total, 0, "the total must not count hidden scans");
    }

    #[tokio::test]
    async fn test_list_artifact_scans_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (_s, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let res = list_artifact_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Path(art),
            Query(ListScansQuery::default()),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
        let body = res.expect("member sees artifact scans");
        assert_eq!(body.0.total, 1);
    }

    #[tokio::test]
    async fn test_list_artifact_scans_rescan_reusing_own_scan_lists_distinct_ids_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let other = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (source, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let mut reused = Vec::new();
        for artifact_id in [art, other] {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
                 findings_count, started_at, completed_at, is_reused, source_scan_id) \
                 VALUES ($1, $2, $3, 'dependency', 'completed', 1, NOW(), NOW(), true, $4)",
            )
            .bind(id)
            .bind(artifact_id)
            .bind(fx.repo_id)
            .bind(source)
            .execute(&fx.pool)
            .await
            .expect("seed reused scan");
            reused.push(id);
        }
        let own = list_artifact_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Path(art),
            Query(ListScansQuery::default()),
        )
        .await;
        let cross = list_artifact_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Path(other),
            Query(ListScansQuery::default()),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        let mut ids: Vec<Uuid> = own
            .expect("own scans")
            .0
            .items
            .iter()
            .map(|s| s.id)
            .collect();
        ids.sort();
        let mut want = vec![source, reused[0]];
        want.sort();
        assert_eq!(ids, want, "each scan of the artifact listed once");
        let cross_ids: Vec<Uuid> = cross
            .expect("other scans")
            .0
            .items
            .iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(
            cross_ids,
            vec![source],
            "a byte-identical artifact still reports the source scan id"
        );
    }

    // --- list_scans (filtered + unfiltered) -------------------------------

    #[tokio::test]
    async fn test_list_scans_artifact_filter_non_member_empty_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (_s, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = list_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Query(ListScansQuery {
                artifact_id: Some(art),
                ..Default::default()
            }),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        let list = res.expect("a hidden artifact lists like a missing one").0;
        assert!(list.items.is_empty(), "non-member must see no scan");
        assert_eq!(list.total, 0, "the total must not count hidden scans");
    }

    #[tokio::test]
    async fn test_list_scans_repo_filter_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (_s, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let res = list_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Query(ListScansQuery {
                repository_id: Some(fx.repo_id),
                ..Default::default()
            }),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
        assert!(res.is_ok(), "member filtering by own repo must 200");
    }

    #[tokio::test]
    async fn test_list_scans_unfiltered_non_admin_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let res = list_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Query(ListScansQuery::default()),
        )
        .await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "unfiltered global scan list must be admin-only, got {:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn test_list_scans_unfiltered_admin_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (admin_id, admin_name) = tdh::create_user(&fx.pool).await;
        let res = list_scans(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(admin_id, &admin_name)),
            Query(ListScansQuery::default()),
        )
        .await;
        tdh::cleanup_user(&fx.pool, admin_id).await;
        fx.teardown().await;
        assert!(res.is_ok(), "admin may list all scans unfiltered");
    }

    // --- 404-body uniformity: hidden-exists vs truly-absent (#2439 residual) --
    //
    // A hidden-but-existing scan (no-access) and a nonexistent scan id must
    // return the SAME 404 body, else the status/message is a boolean existence
    // oracle. Extract the NotFound message in both cases and assert equality.

    #[cfg(test)]
    fn not_found_msg<T>(res: &Result<T>) -> String {
        match res {
            Err(AppError::NotFound(m)) => m.clone(),
            Err(other) => panic!("expected NotFound, got {:?}", other),
            Ok(_) => panic!("expected NotFound, got Ok"),
        }
    }

    #[tokio::test]
    async fn test_get_scan_404_body_uniform_hidden_vs_absent_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        // hidden-but-existing scan, seen by a non-member.
        let hidden = get_scan(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(scan_id),
        )
        .await;
        // truly-absent scan id.
        let absent = get_scan(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(Uuid::new_v4()),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        let hm = not_found_msg(&hidden);
        let am = not_found_msg(&absent);
        assert_eq!(
            hm, am,
            "hidden and absent get_scan 404 bodies must be identical (no oracle)"
        );
        assert_eq!(hm, SCAN_NOT_FOUND_MSG, "canonical scan-not-found message");
    }

    #[tokio::test]
    async fn test_list_findings_404_body_uniform_hidden_vs_absent_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        let hidden = list_findings(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(scan_id),
            Query(ListFindingsQuery::default()),
        )
        .await;
        let absent = list_findings(
            State(fx.state.clone()),
            Extension(tdh::make_auth(outsider, &outname)),
            Path(Uuid::new_v4()),
            Query(ListFindingsQuery::default()),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        let hm = not_found_msg(&hidden);
        let am = not_found_msg(&absent);
        assert_eq!(
            hm, am,
            "hidden and absent list_findings 404 bodies must be identical (no oracle)"
        );
        assert_eq!(hm, SCAN_NOT_FOUND_MSG, "canonical scan-not-found message");
    }

    // -----------------------------------------------------------------------
    // #3410: scan_type / severity / source / cve_id filters.
    //
    // The unit tests pin the VALIDATION contract (a typo'd value is a 400, not
    // an unfiltered listing); the DB-backed ones prove the filter is applied in
    // SQL and that `total` counts the filtered set, so pagination stays honest.
    // -----------------------------------------------------------------------

    #[test]
    fn test_scan_type_filter_rejects_unknown_engine() {
        let q = ListScansQuery {
            scan_type: Some("gryp".to_string()),
            ..Default::default()
        };
        match q.validated_filters() {
            Err(AppError::Validation(msg)) => {
                assert!(msg.contains("gryp"), "error must name the bad value: {msg}");
                assert!(
                    msg.contains("grype"),
                    "error must list the allowed set: {msg}"
                );
            }
            other => panic!(
                "a typo'd scan_type must be rejected, got {other:?}",
                other = other.map(|_| ())
            ),
        }
    }

    #[test]
    fn test_scan_type_filter_accepts_every_constraint_value() {
        for known in KNOWN_SCAN_TYPES {
            let q = ListScansQuery {
                scan_type: Some((*known).to_string()),
                ..Default::default()
            };
            assert_eq!(
                q.validated_filters().ok().and_then(|f| f.scan_type),
                Some(*known),
                "'{known}' is in the scan_results CHECK constraint and must be filterable"
            );
        }
    }

    #[test]
    fn test_absent_filters_stay_none() {
        let scans = ListScansQuery::default();
        assert!(scans.validated_filters().unwrap().scan_type.is_none());
        let findings = ListFindingsQuery::default();
        let f = findings.validated_filters().unwrap();
        assert!(f.severity.is_none() && f.source.is_none() && f.cve_id.is_none());
        assert!(f.finding_class.is_none());
    }

    /// #3013: the `finding_class` filter is a closed vocabulary that matches
    /// the DB CHECK exactly; a typo is a 400, never an unfiltered page.
    #[test]
    fn test_finding_class_filter_accepts_vocabulary_and_rejects_typos() {
        assert_eq!(
            KNOWN_FINDING_CLASSES,
            crate::models::security::FindingClass::ALL
                .map(crate::models::security::FindingClass::as_str)
                .as_slice()
        );
        for class in KNOWN_FINDING_CLASSES {
            let q = ListFindingsQuery {
                finding_class: Some(class.to_string()),
                ..Default::default()
            };
            assert_eq!(q.validated_filters().unwrap().finding_class, Some(*class));
        }
        for bad in ["Malicious", "malware", ""] {
            let q = ListFindingsQuery {
                finding_class: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(
                matches!(q.validated_filters(), Err(AppError::Validation(_))),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn test_severity_filter_rejects_unknown_token() {
        let q = ListFindingsQuery {
            severity: Some("critcal".to_string()),
            ..Default::default()
        };
        assert!(
            matches!(q.validated_filters(), Err(AppError::Validation(_))),
            "an unfiltered response to a typo'd severity reads as 'no findings \
             match', which is the wrong direction for a security view"
        );
    }

    #[test]
    fn test_severity_filter_is_case_sensitive_canonical() {
        // `scan_findings.severity` is written through `Severity::as_str`, which
        // is lowercase-canonical. Accepting `Critical` here would match nothing
        // while looking like it worked.
        let q = ListFindingsQuery {
            severity: Some("Critical".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            q.validated_filters(),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn test_text_filters_reject_blank_and_overlong() {
        for bad in ["", "   "] {
            let q = ListFindingsQuery {
                source: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(matches!(
                q.validated_filters(),
                Err(AppError::Validation(_))
            ));
        }
        let q = ListFindingsQuery {
            cve_id: Some("C".repeat(FINDING_FILTER_MAX_LEN + 1)),
            ..Default::default()
        };
        assert!(
            matches!(q.validated_filters(), Err(AppError::Validation(_))),
            "cve_id is VARCHAR(30): a longer value cannot match a stored row"
        );
        // #5534: `source` is TEXT, so a scanner name past the old 100-char
        // column bound is filterable; only an unbounded query is refused.
        let long_source = ListFindingsQuery {
            source: Some("s".repeat(300)),
            ..Default::default()
        };
        assert!(long_source.validated_filters().is_ok());
        let q = ListFindingsQuery {
            source: Some("s".repeat(FINDING_SOURCE_FILTER_MAX_LEN + 1)),
            ..Default::default()
        };
        assert!(matches!(
            q.validated_filters(),
            Err(AppError::Validation(_))
        ));
        let ok = ListFindingsQuery {
            source: Some("grype".to_string()),
            cve_id: Some("CVE-2024-3094".to_string()),
            ..Default::default()
        };
        let f = ok.validated_filters().expect("valid free-text filters");
        assert_eq!(f.source, Some("grype"));
        assert_eq!(f.cve_id, Some("CVE-2024-3094"));
    }

    /// Seed one `scan_results` row of `scan_type` and return its id.
    #[cfg(test)]
    async fn seed_typed_scan(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        artifact_id: Uuid,
        scan_type: &str,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             VALUES ($1, $2, $3, 'completed', 0, NOW(), NOW()) RETURNING id",
        )
        .bind(artifact_id)
        .bind(repo_id)
        .bind(scan_type)
        .fetch_one(pool)
        .await
        .expect("seed typed scan_result")
    }

    #[tokio::test]
    async fn test_list_scans_scan_type_filter_applied_in_sql_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        seed_typed_scan(&fx.pool, fx.repo_id, art, "grype").await;
        seed_typed_scan(&fx.pool, fx.repo_id, art, "dependency").await;
        seed_typed_scan(&fx.pool, fx.repo_id, art, "dependency").await;

        let all = list_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Query(ListScansQuery {
                repository_id: Some(fx.repo_id),
                ..Default::default()
            }),
        )
        .await;
        let only_grype = list_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Query(ListScansQuery {
                repository_id: Some(fx.repo_id),
                scan_type: Some("grype".to_string()),
                ..Default::default()
            }),
        )
        .await;
        let typo = list_scans(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            Query(ListScansQuery {
                repository_id: Some(fx.repo_id),
                scan_type: Some("grpye".to_string()),
                ..Default::default()
            }),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        let all = all.expect("member may list the repo's scans");
        assert_eq!(all.0.total, 3, "unfiltered listing sees every engine");
        let only_grype = only_grype.expect("filtered listing must succeed");
        assert_eq!(only_grype.0.total, 1, "`total` must count the FILTERED set");
        assert_eq!(only_grype.0.items.len(), 1);
        assert_eq!(only_grype.0.items[0].scan_type, "grype");
        assert!(
            matches!(typo, Err(AppError::Validation(_))),
            "a typo'd engine must be a 400, never an empty-looking 200"
        );
    }

    #[tokio::test]
    async fn test_list_findings_filters_applied_in_sql_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        // seed_scan_with_finding gives one `critical` / `trivy` / CVE-2024-9999.
        let (scan_id, _f) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        sqlx::query(
            "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
             source, is_acknowledged) \
             VALUES ($1, $2, 'low', 'quiet finding', 'CVE-2024-1111', 'grype', false)",
        )
        .bind(scan_id)
        .bind(art)
        .execute(&fx.pool)
        .await
        .expect("seed second finding");

        let auth = || Extension(tdh::make_auth(fx.user_id, &fx.username));
        let call = |q: ListFindingsQuery| {
            list_findings(State(fx.state.clone()), auth(), Path(scan_id), Query(q))
        };

        let all = call(ListFindingsQuery::default()).await;
        let critical = call(ListFindingsQuery {
            severity: Some("critical".to_string()),
            ..Default::default()
        })
        .await;
        let by_source = call(ListFindingsQuery {
            source: Some("grype".to_string()),
            ..Default::default()
        })
        .await;
        let by_cve = call(ListFindingsQuery {
            cve_id: Some("CVE-2024-1111".to_string()),
            ..Default::default()
        })
        .await;
        let combined = call(ListFindingsQuery {
            severity: Some("critical".to_string()),
            source: Some("grype".to_string()),
            ..Default::default()
        })
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        assert_eq!(all.expect("unfiltered").0.total, 2);
        let critical = critical.expect("severity filter").0;
        assert_eq!(critical.total, 1);
        assert_eq!(critical.items[0].severity, "critical");
        let by_source = by_source.expect("source filter").0;
        assert_eq!(by_source.total, 1);
        assert_eq!(by_source.items[0].source.as_deref(), Some("grype"));
        let by_cve = by_cve.expect("cve_id filter").0;
        assert_eq!(by_cve.total, 1);
        assert_eq!(by_cve.items[0].cve_id.as_deref(), Some("CVE-2024-1111"));
        assert_eq!(
            combined.expect("filters AND together").0.total,
            0,
            "the `critical` finding came from trivy, so the conjunction is empty"
        );
    }

    /// #6794: findings written by one INSERT share severity and `created_at`,
    /// so without a unique last sort key the pages overlapped and some
    /// findings were never returned.
    #[tokio::test]
    async fn test_list_findings_pages_are_disjoint_6794_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let (scan_id, _) = seed_scan_with_finding(&fx.pool, fx.repo_id, art).await;
        sqlx::query("DELETE FROM scan_findings WHERE scan_result_id = $1")
            .bind(scan_id)
            .execute(&fx.pool)
            .await
            .expect("clear seed finding");
        sqlx::query(
            "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
             source, is_acknowledged) \
             SELECT $1, $2, 'high', 'finding ' || n, 'CVE-2024-' || (1000 + n), 'grype', false \
             FROM generate_series(1, 30) AS n",
        )
        .bind(scan_id)
        .bind(art)
        .execute(&fx.pool)
        .await
        .expect("seed 30 findings");

        let mut pages = Vec::new();
        for page in 1..=5 {
            pages.push(
                list_findings(
                    State(fx.state.clone()),
                    Extension(tdh::make_auth(fx.user_id, &fx.username)),
                    Path(scan_id),
                    Query(ListFindingsQuery {
                        page: Some(page),
                        per_page: Some(7),
                        ..Default::default()
                    }),
                )
                .await,
            );
        }

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        let mut seen = std::collections::HashSet::new();
        let mut fetched = 0;
        for page in pages {
            let page = page.expect("member may page the findings").0;
            assert_eq!(page.total, 30);
            fetched += page.items.len();
            for item in page.items {
                assert!(seen.insert(item.id), "finding {} on two pages", item.id);
            }
        }
        assert_eq!(fetched, 30);
        assert_eq!(seen.len(), 30, "every finding comes back exactly once");
    }

    /// #6794: the scan listing pages by `created_at`, which ties for scans
    /// written in one statement.
    #[tokio::test]
    async fn test_list_scans_pages_are_disjoint_6794_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             SELECT $1, $2, 'dependency', 'completed', 0, NOW(), NOW() \
             FROM generate_series(1, 30)",
        )
        .bind(art)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("seed 30 scans");

        let mut pages = Vec::new();
        for page in 1..=5 {
            pages.push(
                list_scans(
                    State(fx.state.clone()),
                    Extension(tdh::make_auth(fx.user_id, &fx.username)),
                    Query(ListScansQuery {
                        repository_id: Some(fx.repo_id),
                        page: Some(page),
                        per_page: Some(7),
                        ..Default::default()
                    }),
                )
                .await,
            );
        }

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        let mut seen = std::collections::HashSet::new();
        for page in pages {
            let page = page.expect("member may page the scans").0;
            assert_eq!(page.total, 30);
            for item in page.items {
                assert!(seen.insert(item.id), "scan {} on two pages", item.id);
            }
        }
        assert_eq!(seen.len(), 30, "every scan comes back exactly once");
    }

    // -----------------------------------------------------------------------
    // #3411: external findings ingestion.
    // -----------------------------------------------------------------------

    /// #3013: an externally submitted `MAL-*` finding is classed and graded
    /// like the dependency scanner's: malicious, Critical.
    #[test]
    fn test_external_mal_finding_is_malicious_and_critical() {
        use crate::models::security::{FindingClass, Severity};
        let input = |cve: &str| ExternalFindingInput {
            severity: "low".to_string(),
            title: "t".to_string(),
            description: None,
            cve_id: Some(cve.to_string()),
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
        };
        let out = build_external_findings("acme", vec![input("MAL-2025-7"), input("CVE-2024-1")])
            .expect("valid findings");
        assert_eq!(out[0].finding_class, FindingClass::Malicious);
        assert_eq!(out[0].severity, Severity::Critical);
        assert_eq!(out[1].finding_class, FindingClass::Vulnerability);
        assert_eq!(out[1].severity, Severity::Low);
    }

    fn external_input(cve: &str) -> ExternalFindingInput {
        ExternalFindingInput {
            severity: "low".to_string(),
            title: "t".to_string(),
            description: None,
            cve_id: Some(cve.to_string()),
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
        }
    }

    /// #4677: the ingest audit row counts every class and lists the `MAL-*`
    /// ids it planted, bounded.
    #[test]
    fn test_ingest_audit_summary_counts_classes_and_lists_malicious_ids() {
        let out = build_external_findings(
            "acme",
            vec![
                external_input("MAL-2025-7"),
                external_input("CVE-2024-1"),
                external_input("MAL-2025-8"),
            ],
        )
        .expect("valid findings");
        let summary = ingest_audit_summary(&out);
        assert_eq!(summary.class_counts["malicious"], 2);
        assert_eq!(summary.class_counts["vulnerability"], 1);
        assert_eq!(summary.class_counts["policy"], 0);
        assert_eq!(summary.malicious_ids, vec!["MAL-2025-7", "MAL-2025-8"]);
        assert!(!summary.malicious_ids_truncated);

        let many = build_external_findings(
            "acme",
            (0..INGEST_AUDIT_MAX_MALICIOUS_IDS + 3)
                .map(|i| external_input(&format!("MAL-2025-{i}")))
                .collect(),
        )
        .expect("valid findings");
        let summary = ingest_audit_summary(&many);
        assert_eq!(summary.malicious_ids.len(), INGEST_AUDIT_MAX_MALICIOUS_IDS);
        assert!(summary.malicious_ids_truncated);
        assert_eq!(
            summary.class_counts["malicious"],
            INGEST_AUDIT_MAX_MALICIOUS_IDS + 3,
            "the count is exact even when the id list is cut"
        );
    }

    /// #4677: a successful ingest, the `MAL-*` classification ledger write,
    /// records who planted which verdict instead of being a silent 200.
    #[tokio::test]
    async fn test_ingest_external_findings_writes_an_audit_row_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let res = ingest_external_findings(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(fx.user_id, &fx.username)),
            BodyJson(IngestExternalFindingsRequest {
                artifact_id: art,
                scanner: "acme-scanner".to_string(),
                scanner_version: Some("2026.1".to_string()),
                findings: vec![
                    external_input("MAL-2024-1234"),
                    external_input("CVE-2024-1"),
                ],
            }),
        )
        .await;
        let row = tdh::audit_row_eventually(&fx.pool, art, "EXTERNAL_FINDINGS_INGESTED").await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        let _ = sqlx::query("DELETE FROM repository_security_scores WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        let res = res.expect("admin ingest must succeed").0;
        assert_eq!(row.user_id, Some(fx.user_id), "the acting admin");
        assert_eq!(row.resource_type, "artifact");
        let d = &row.details;
        assert_eq!(d["scan_id"], serde_json::json!(res.scan_id));
        assert_eq!(d["repository_id"], serde_json::json!(fx.repo_id));
        assert_eq!(d["scanner"], "acme-scanner");
        assert_eq!(d["scanner_version"], "2026.1");
        assert_eq!(d["findings_ingested"], 2);
        assert_eq!(
            d["severity_counts"]["critical"], 1,
            "MAL-* is graded Critical"
        );
        assert_eq!(d["severity_counts"]["low"], 1);
        assert_eq!(d["class_counts"]["malicious"], 1);
        assert_eq!(d["malicious_ids"], serde_json::json!(["MAL-2024-1234"]));
        assert_eq!(d["score"], res.score);
    }

    #[test]
    fn test_external_severity_normalization_fails_closed() {
        use crate::models::security::Severity;
        let inputs = vec![
            ExternalFindingInput {
                severity: "Moderate".to_string(),
                title: "vendor spelling".to_string(),
                description: None,
                cve_id: None,
                affected_component: None,
                affected_version: None,
                fixed_version: None,
                source: None,
                source_url: None,
            },
            ExternalFindingInput {
                severity: "spicy".to_string(),
                title: "vocabulary we do not know".to_string(),
                description: None,
                cve_id: None,
                affected_component: None,
                affected_version: None,
                fixed_version: None,
                source: Some("other-vendor".to_string()),
                source_url: None,
            },
        ];
        let out = build_external_findings("acme-scanner", inputs).expect("valid findings");
        assert_eq!(out[0].severity, Severity::Medium, "`Moderate` -> medium");
        assert_eq!(
            out[0].source.as_deref(),
            Some("acme-scanner"),
            "a finding without its own source inherits the submission's scanner"
        );
        assert_eq!(
            out[1].severity,
            Severity::High,
            "an unrecognised token must fail CLOSED (#3306), not land in `info` \
             where it has zero penalty weight and violates no policy"
        );
        assert_eq!(out[1].source.as_deref(), Some("other-vendor"));
    }

    #[test]
    fn test_external_findings_reject_blank_title() {
        let inputs = vec![ExternalFindingInput {
            severity: "high".to_string(),
            title: "   ".to_string(),
            description: None,
            cve_id: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
        }];
        assert!(matches!(
            build_external_findings("acme", inputs),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn test_tally_severities_counts_every_bucket() {
        use crate::models::security::{RawFinding, Severity};
        let f = |sev| RawFinding {
            severity: sev,
            title: "t".to_string(),
            description: None,
            cve_id: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: None,
            source_url: None,
            finding_class: crate::models::security::FindingClass::Vulnerability,
            match_basis: crate::models::security::MatchBasis::Unknown,
        };
        let counts = tally_severities(&[
            f(Severity::Critical),
            f(Severity::High),
            f(Severity::High),
            f(Severity::Medium),
            f(Severity::Low),
            f(Severity::Info),
            f(Severity::Info),
        ]);
        assert_eq!(counts, [1, 2, 1, 1, 2]);
        assert_eq!(tally_severities(&[]), [0; 5]);
    }

    #[test]
    fn test_external_scan_type_is_in_the_filterable_vocabulary() {
        assert!(
            KNOWN_SCAN_TYPES.contains(&EXTERNAL_SCAN_TYPE),
            "ingested verdicts must be filterable by `?scan_type=external` (#3410)"
        );
    }

    #[tokio::test]
    async fn test_ingest_external_findings_requires_admin_and_scope_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let body = || IngestExternalFindingsRequest {
            artifact_id: art,
            scanner: "acme-scanner".to_string(),
            scanner_version: None,
            findings: Vec::new(),
        };

        let non_admin = ingest_external_findings(
            State(fx.state.clone()),
            Extension(tdh::make_auth(fx.user_id, &fx.username)),
            BodyJson(body()),
        )
        .await;

        // An admin whose TOKEN was minted without the dedicated scope: the
        // scope gate is what stops a broad publish credential writing verdicts.
        let mut scoped = tdh::admin_auth(fx.user_id, &fx.username);
        scoped.is_api_token = true;
        scoped.scopes = Some(vec!["write:artifacts".to_string()]);
        let wrong_scope =
            ingest_external_findings(State(fx.state.clone()), Extension(scoped), BodyJson(body()))
                .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        assert!(
            matches!(non_admin, Err(AppError::Authorization(_))),
            "ingesting findings is a privileged write"
        );
        assert!(
            matches!(wrong_scope, Err(AppError::Authorization(_))),
            "`write:artifacts` must not confer the ability to write security verdicts"
        );
    }

    #[tokio::test]
    async fn test_ingest_external_findings_writes_completed_scan_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let finding = |severity: &str, title: &str| ExternalFindingInput {
            severity: severity.to_string(),
            title: title.to_string(),
            description: None,
            cve_id: Some("CVE-2024-3094".to_string()),
            affected_component: Some("xz".to_string()),
            affected_version: Some("5.6.0".to_string()),
            fixed_version: Some("5.6.2".to_string()),
            source: None,
            source_url: None,
        };

        let first = ingest_external_findings(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(fx.user_id, &fx.username)),
            BodyJson(IngestExternalFindingsRequest {
                artifact_id: art,
                scanner: "acme-scanner".to_string(),
                scanner_version: Some("2026.1".to_string()),
                findings: vec![finding("critical", "backdoor"), finding("low", "nit")],
            }),
        )
        .await;

        // Replay: a re-submitted verdict writes a NEW completed row that
        // supersedes the first everywhere the verdict is read, rather than
        // mutating it.
        let replay = ingest_external_findings(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(fx.user_id, &fx.username)),
            BodyJson(IngestExternalFindingsRequest {
                artifact_id: art,
                scanner: "acme-scanner".to_string(),
                scanner_version: Some("2026.2".to_string()),
                findings: vec![finding("critical", "backdoor")],
            }),
        )
        .await;

        let rows: Vec<(String, String, i32, i32, Option<String>)> = sqlx::query_as(
            "SELECT scan_type, status, critical_count, low_count, scanner_version \
             FROM scan_results WHERE artifact_id = $1 ORDER BY created_at DESC",
        )
        .bind(art)
        .fetch_all(&fx.pool)
        .await
        .expect("read back scan_results");
        let stored_findings: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scan_findings WHERE artifact_id = $1 AND source = 'acme-scanner'",
        )
        .bind(art)
        .fetch_one(&fx.pool)
        .await
        .expect("count findings");

        teardown_scans(&fx.pool, fx.repo_id).await;
        let _ = sqlx::query("DELETE FROM repository_security_scores WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        let first = first.expect("admin ingest must succeed").0;
        assert_eq!(first.findings_ingested, 2);
        assert_eq!(first.artifact_id, art);
        let replay = replay.expect("a replayed verdict must be accepted").0;
        assert_ne!(
            replay.scan_id, first.scan_id,
            "a replay supersedes with a new row rather than mutating the old one"
        );

        assert_eq!(rows.len(), 2, "one scan_results row per submission");
        for (scan_type, status, _, _, _) in &rows {
            assert_eq!(scan_type, EXTERNAL_SCAN_TYPE, "generic, never per-vendor");
            assert_eq!(
                status, "completed",
                "the row must be terminal on arrival: `pending`/`running` trips \
                 block_unscanned as a permanent false BLOCK and is never reaped"
            );
        }
        // Newest first: the superseding submission.
        assert_eq!(rows[0].2, 1, "critical_count of the newest verdict");
        assert_eq!(rows[0].3, 0, "low_count of the newest verdict");
        assert_eq!(rows[0].4.as_deref(), Some("2026.2"));
        assert_eq!(rows[1].2, 1);
        assert_eq!(rows[1].3, 1);
        assert_eq!(stored_findings, 3, "2 + 1 findings across both submissions");
    }

    /// #5564: an external verdict's `scanner_version` used to be written into
    /// `scan_results.scanner_version VARCHAR(50)`, so a longer vendor build id
    /// answered 500 `DATABASE_ERROR`. It is `TEXT` now and must be stored
    /// whole. A finding the schema still refuses (an over-long `cve_id`)
    /// stays a 400 `VALIDATION_ERROR`, not a 500, and writes no scan row.
    #[tokio::test]
    async fn test_ingest_external_findings_stores_long_scanner_version_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let app = tdh::router_with_auth_ext(
            router(),
            fx.state.clone(),
            tdh::admin_auth(fx.user_id, &fx.username),
        );
        let post = |body: serde_json::Value| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/findings/external")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let long_version = format!("acme-scanner-{}", "v".repeat(120));
        let (status, body) = tdh::send(
            app.clone(),
            post(serde_json::json!({
                "artifact_id": art,
                "scanner": "acme",
                "scanner_version": long_version.clone(),
                "findings": [{
                    "severity": "high",
                    "title": "backdoor",
                    "cve_id": "CVE-2024-3094",
                }],
            })),
        )
        .await;
        let overlong_id = format!("VENDOR-ADVISORY-{}", "1".repeat(30));
        let (bad_status, bad_body) = tdh::send(
            app,
            post(serde_json::json!({
                "artifact_id": art,
                "scanner": "acme",
                "findings": [{
                    "severity": "high",
                    "title": "backdoor",
                    "cve_id": overlong_id,
                }],
            })),
        )
        .await;
        let stored: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT status, scanner_version FROM scan_results WHERE artifact_id = $1",
        )
        .bind(art)
        .fetch_all(&fx.pool)
        .await
        .expect("read the ingested scan back");

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a long scanner version must be accepted, got {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            stored.len(),
            1,
            "the refused submission must write no scan row"
        );
        assert_eq!(stored[0].0, "completed");
        assert_eq!(stored[0].1.as_deref(), Some(long_version.as_str()));
        assert_eq!(
            bad_status,
            axum::http::StatusCode::BAD_REQUEST,
            "an over-long cve_id stays a 400, got {}",
            String::from_utf8_lossy(&bad_body)
        );
        assert!(String::from_utf8_lossy(&bad_body).contains("VALIDATION_ERROR"));
    }

    #[tokio::test]
    async fn test_ingest_external_findings_rejects_unknown_artifact_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let res = ingest_external_findings(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(fx.user_id, &fx.username)),
            BodyJson(IngestExternalFindingsRequest {
                artifact_id: Uuid::new_v4(),
                scanner: "acme-scanner".to_string(),
                scanner_version: None,
                findings: Vec::new(),
            }),
        )
        .await;
        let blank_scanner = ingest_external_findings(
            State(fx.state.clone()),
            Extension(tdh::admin_auth(fx.user_id, &fx.username)),
            BodyJson(IngestExternalFindingsRequest {
                artifact_id: Uuid::new_v4(),
                scanner: "  ".to_string(),
                scanner_version: None,
                findings: Vec::new(),
            }),
        )
        .await;
        fx.teardown().await;
        assert!(matches!(res, Err(AppError::NotFound(_))));
        assert!(
            matches!(blank_scanner, Err(AppError::Validation(_))),
            "an unattributed verdict cannot be filtered, audited or withdrawn"
        );
    }

    /// #4667: a NUL in any text field of an external finding reached the
    /// `scan_findings` insert and answered 500 `DATABASE_ERROR`, after the
    /// scan row had already been committed `completed`. Router-level so the
    /// 400 envelope is the real extractor's, and DB-backed because the
    /// counterfactual is the orphaned row.
    #[tokio::test]
    async fn test_ingest_external_findings_refuses_a_nul_before_any_write_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let app = tdh::router_with_auth_ext(
            router(),
            fx.state.clone(),
            tdh::admin_auth(fx.user_id, &fx.username),
        );
        let post = |body: serde_json::Value| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/findings/external")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let finding = |field: &str| {
            let mut f = serde_json::json!({
                "severity": "high",
                "title": "t",
                "cve_id": "CVE-2024-3094",
            });
            f[field] = serde_json::json!("a\u{0}b");
            f
        };

        let mut statuses = Vec::new();
        for field in [
            "severity",
            "title",
            "description",
            "cve_id",
            "affected_component",
            "affected_version",
            "fixed_version",
            "source",
            "source_url",
        ] {
            let (status, body) = tdh::send(
                app.clone(),
                post(serde_json::json!({
                    "artifact_id": art,
                    "scanner": "acme",
                    "findings": [finding(field)],
                })),
            )
            .await;
            statuses.push((field, status, String::from_utf8_lossy(&body).to_string()));
        }
        let (scanner_status, _) = tdh::send(
            app.clone(),
            post(serde_json::json!({
                "artifact_id": art, "scanner": "ac\u{0}me", "findings": [],
            })),
        )
        .await;
        let (version_status, _) = tdh::send(
            app.clone(),
            post(serde_json::json!({
                "artifact_id": art, "scanner": "acme",
                "scanner_version": "1\u{0}", "findings": [],
            })),
        )
        .await;
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scan_results WHERE artifact_id = $1")
                .bind(art)
                .fetch_one(&fx.pool)
                .await
                .expect("count scan rows");

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        for (field, status, body) in statuses {
            assert_eq!(
                status,
                axum::http::StatusCode::BAD_REQUEST,
                "a NUL in `{field}` must be refused at deserialization (#4667), got {body}"
            );
            assert!(body.contains("VALIDATION_ERROR"), "{field}: {body}");
        }
        assert_eq!(scanner_status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(version_status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(rows, 0, "a refused submission must write no scan row");
    }

    /// #4667: the scan row and its findings commit together. A findings
    /// insert that fails (here a NUL that bypassed the wire guard) must roll
    /// the `completed` row back rather than leave a clean verdict nobody
    /// issued.
    #[tokio::test]
    async fn test_completed_scan_and_findings_are_one_transaction_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::security::{FindingClass, RawFinding, Severity};
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let art = seed_artifact_row(&fx.pool, fx.repo_id).await;
        let finding = |title: &str| RawFinding {
            severity: Severity::High,
            title: title.to_string(),
            description: None,
            cve_id: None,
            affected_component: None,
            affected_version: None,
            fixed_version: None,
            source: Some("acme".to_string()),
            source_url: None,
            finding_class: FindingClass::Vulnerability,
            match_basis: crate::models::security::MatchBasis::Unknown,
        };
        let svc = ScanResultService::new(fx.pool.clone());
        let failed = svc
            .create_completed_scan_with_findings(
                art,
                fx.repo_id,
                EXTERNAL_SCAN_TYPE,
                [0, 2, 0, 0, 0],
                None,
                &[finding("ok"), finding("bad\0title")],
            )
            .await;
        let after_failure: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scan_results WHERE artifact_id = $1")
                .bind(art)
                .fetch_one(&fx.pool)
                .await
                .expect("count scan rows");
        let ok = svc
            .create_completed_scan_with_findings(
                art,
                fx.repo_id,
                EXTERNAL_SCAN_TYPE,
                [0, 1, 0, 0, 0],
                None,
                &[finding("ok")],
            )
            .await;
        let stored: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings WHERE artifact_id = $1")
                .bind(art)
                .fetch_one(&fx.pool)
                .await
                .expect("count findings");

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        assert!(failed.is_err(), "the findings insert must fail on a NUL");
        assert_eq!(
            after_failure, 0,
            "a failed findings insert must not leave a `completed` scan row behind"
        );
        let ok = ok.expect("the control submission commits");
        assert_eq!(ok.findings_count, 1);
        assert_eq!(stored, 1);
    }
}
