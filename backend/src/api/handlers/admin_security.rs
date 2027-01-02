//! Admin-only security analytics: CVE / artifact blast radius (#2364).
//!
//! Given a CVE id (or a single artifact), report **who is exposed**: the
//! users — or anonymous clients — that downloaded an affected artifact,
//! **which** hosted affected artifacts were downloaded (#5494), and a bounded
//! per-repository classification of how widely each affected repository is
//! reachable. Read-only; joins the existing CVE seam
//! (`scan_findings.cve_id` / `scan_findings.artifact_id`) to the per-user
//! download attribution shipped in #2365 (`download_statistics.user_id` /
//! `ip_address`). Hosted downloads are correlated with the bytes the finding
//! was recorded on via `artifact_versions` / `artifacts.updated_at`; when the
//! served bytes cannot be established, the report flags the attribution as
//! ambiguous rather than claiming a confident match.
//!
//! Phase 1 answers "who **downloaded** the vulnerable artifact". Phase 2
//! (#2386) adds the latent blast radius: the principals who *can read* an
//! affected artifact in a **restricted** repository but have **no download
//! record** (`.../accessible-users`). It inverts the shared REST read predicate
//! (`repository_service::permissions_grant_exists_for` + `role_assignments` +
//! admin) and anti-joins `download_statistics`, so the report over-approximates
//! (superset) rather than under-reports who could pull a vulnerable artifact.
//! Public / global repos are never enumerated (`exposure: everyone` /
//! `effectively-everyone`).
//!
//! `GET /findings` (the drill-down behind the dashboard severity tiles) lists
//! the vulnerabilities a tile counted, from the shared open-findings
//! definition (#4338) so the list and the tile cannot disagree.
//!
//! Everything here is mounted under the `/admin` nest (admin_middleware),
//! and each handler re-checks `is_admin` as defense in depth: download
//! attribution is sensitive telemetry. The drill-down goes further and
//! refuses a repository-scoped admin token outright (#4550), because its rows
//! name artifacts in every repository.

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::admin::parse_rfc3339_bound;
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::repository_service::{permissions_grant_exists_for, IpConditionMode};

/// Create admin security-analytics routes (nested at `/admin/security`).
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/cve/:cve_id/blast-radius", get(cve_blast_radius))
        .route(
            "/artifact/:artifact_id/blast-radius",
            get(artifact_blast_radius),
        )
        // Phase 2 (#2386): latent blast radius — accessible-but-not-downloaded
        // users for restricted repos. Same /admin nest, same admin gate.
        .route("/cve/:cve_id/accessible-users", get(cve_accessible_users))
        .route(
            "/artifact/:artifact_id/accessible-users",
            get(artifact_accessible_users),
        )
        // Drill-down behind the dashboard severity tiles.
        .route("/findings", get(list_cve_findings))
        // The live scan queue behind the Scan Queue page.
        .route("/scan-queue", get(get_scan_queue))
        // Each scanner's vulnerability-database age (#5177).
        .route("/vuln-db", get(get_vuln_db_status))
        // Conda -> PyPI alias map coverage and in-place reload (#5178).
        .route("/conda-alias-map", get(get_conda_alias_map_status))
        .route("/conda-alias-map/reload", post(reload_conda_alias_map))
}

/// Each scanner engine's vulnerability database: version, build time, age and
/// whether it is past `SCAN_VULN_DB_MAX_AGE_HOURS` (#5177).
///
/// Report only: a stale database never changes a scan verdict, quarantine
/// decision or grade (`affects_verdicts` is always `false`). The report is
/// computed from cheap probes and reused for 60 seconds, so polling this route
/// does not run a scanner.
#[utoipa::path(
    get,
    path = "/vuln-db",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    responses(
        (status = 200, description = "Vulnerability-database age per scanner engine", body = crate::services::vuln_db_status::VulnDbStatusReport),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin privileges required")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_vuln_db_status(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<crate::services::vuln_db_status::VulnDbStatusReport>> {
    auth.require_admin()?;
    let report = crate::services::vuln_db_status::status(&state).await;
    Ok(Json((*report).clone()))
}

/// Is a conda -> PyPI mapping loaded, how large and how old is it, and did
/// the last load fail (#5178)? Instance-wide, so repository-scoped tokens
/// are refused like the other admin security reports.
#[utoipa::path(
    get,
    path = "/conda-alias-map",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    responses(
        (status = 200, description = "Conda -> PyPI alias map state", body = crate::services::conda_identity::AliasMapStatus),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin privileges required")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_conda_alias_map_status(
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<crate::services::conda_identity::AliasMapStatus>> {
    auth.require_unscoped_admin("conda alias map status")?;
    Ok(Json(crate::services::conda_identity::status()))
}

/// Reload the configured mapping in place, without a restart. With
/// `AK_CONDA_PYPI_ALIAS_MAP_URL` set this fetches the URL, otherwise it
/// re-reads `AK_CONDA_PYPI_ALIAS_MAP`; a failed attempt keeps the last good
/// map and is reported by [`get_conda_alias_map_status`].
#[utoipa::path(
    post,
    path = "/conda-alias-map/reload",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    responses(
        (status = 200, description = "Conda -> PyPI alias map state after the reload", body = crate::services::conda_identity::AliasMapStatus),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin privileges required")
    ),
    security(("bearer_auth" = []))
)]
pub async fn reload_conda_alias_map(
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<crate::services::conda_identity::AliasMapStatus>> {
    auth.require_unscoped_admin("conda alias map reload")?;
    Ok(Json(crate::services::conda_identity::refresh().await))
}

/// Outstanding scan jobs plus the queue depth behind them.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanQueueResponse {
    /// `SCAN_QUEUE_ENABLED` on this instance. Off, scans run in-process and the
    /// queue only holds what was left from when it was on.
    pub enabled: bool,
    /// One page of live jobs, running first, then what is due soonest at the
    /// highest priority band.
    pub items: Vec<crate::services::scan_queue::ScanQueueJobRow>,
    /// Job count per `(kind, state)`, with the oldest due job's age.
    pub depth: Vec<crate::services::scan_queue::ScanQueueDepth>,
    /// Jobs matching the filter, across all pages.
    pub total: i64,
}

/// Query for [`get_scan_queue`].
#[derive(Debug, Deserialize, IntoParams)]
pub struct ScanQueueQuery {
    /// `pending` | `running` | `failed`.
    pub state: Option<String>,
    /// `proxy_file` | `hosted_artifact` | `hosted_upload` | `hosted_image` | `rescan`.
    pub kind: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

/// Default page size for the downloaders listing.
const BLAST_DEFAULT_PER_PAGE: u32 = 20;
/// Hard cap on page size so one request cannot pull an unbounded slice.
const BLAST_MAX_PER_PAGE: u32 = 100;
/// Cap on distinct IPs reported per downloader row (the counts stay exact;
/// only the sample list is truncated).
const MAX_IPS_PER_DOWNLOADER: u32 = 50;
/// Cap on the `affected_repos` block. `summary.affected_repo_count` remains
/// the true total even when the list is truncated.
const MAX_AFFECTED_REPOS: u32 = 200;
/// Cap on the distinct-username sample per affected artifact (#5494): at most
/// 20 names, not the full downloader list. The download and downloader counts
/// stay exact.
const MAX_DOWNLOADERS_PER_ARTIFACT: u32 = 20;
/// Fraction of active users (the same population the enumeration draws from —
/// including admins and service accounts) at/above which a restricted repo's
/// accessible set is treated as "effectively everyone" — the page body is
/// suppressed (reporting ~all users is not actionable, and this catches the
/// global NULL-scoped `role_assignment` granted to every user). The count is
/// still returned so admins see the magnitude.
const BLAST_EVERYONE_THRESHOLD: f64 = 0.90;

/// Normalize/clamp blast-radius pagination into `(offset, limit, page,
/// per_page)`.
///
/// Pure (no I/O) so the coverage gate exercises the pagination arithmetic
/// without Postgres. `page` is 1-based and floored at 1; `per_page` defaults
/// to [`BLAST_DEFAULT_PER_PAGE`] and is clamped to `1..=BLAST_MAX_PER_PAGE`.
pub(crate) fn blast_page_bounds(page: Option<u32>, per_page: Option<u32>) -> (i64, i64, u32, u32) {
    let page = page.unwrap_or(1).max(1);
    let per_page = per_page
        .unwrap_or(BLAST_DEFAULT_PER_PAGE)
        .clamp(1, BLAST_MAX_PER_PAGE);
    let offset = ak_gates::bounds::offset_for(page, per_page);
    (offset, i64::from(per_page), page, per_page)
}

/// Classify how widely a repository is reachable, for the blast-radius
/// exposure signal.
///
/// - `public` — anyone (including anonymous) can read the repository.
/// - `internal` — every authenticated principal on this instance can read it,
///   with no grant. Reported distinctly from the `restricted_*` states because
///   collapsing it into them is how an operator triaging a CVE concludes a
///   vulnerable artifact reached a handful of grantees when it in fact reached
///   the whole instance.
/// - `restricted_acl` — private, and at least one explicit ACL row targets
///   the repository (specific users/groups were granted access).
/// - `restricted_roles` — private with no repository ACL rows; access flows
///   only through role assignments / admin rights.
pub(crate) fn classify_access_scope(
    visibility: crate::models::repository::RepositoryVisibility,
    has_acl_rules: bool,
) -> &'static str {
    use crate::models::repository::RepositoryVisibility as V;
    match visibility {
        V::Public => "public",
        V::Internal => "internal",
        V::Private if has_acl_rules => "restricted_acl",
        V::Private => "restricted_roles",
    }
}

/// What the blast radius is computed for.
#[derive(Debug, Clone)]
enum BlastRadiusTarget {
    /// All artifacts with a `scan_findings` row carrying this CVE id
    /// (exact match; scanners store canonical ids like `CVE-2021-44228`).
    Cve(String),
    /// One artifact, regardless of which CVE flagged it.
    Artifact(Uuid),
}

impl BlastRadiusTarget {
    fn kind(&self) -> &'static str {
        match self {
            BlastRadiusTarget::Cve(_) => "cve",
            BlastRadiusTarget::Artifact(_) => "artifact",
        }
    }

    fn value(&self) -> String {
        match self {
            BlastRadiusTarget::Cve(cve_id) => cve_id.clone(),
            BlastRadiusTarget::Artifact(artifact_id) => artifact_id.to_string(),
        }
    }
}

/// Push the deduplicated affected-artifact derived table (`f`) for the
/// target. Deduplication matters: one artifact can carry several
/// `scan_findings` rows for the same CVE (one per affected component), and a
/// naive join would multiply every download count by the number of findings.
/// `checksum_sha256` is the bytes the finding was recorded on (stamped on
/// `scan_results` by #486/#492), so download attribution can tell the scanned
/// bytes apart from an earlier or later revision at the same path.
fn push_affected_artifacts(
    builder: &mut sqlx::QueryBuilder<sqlx::Postgres>,
    target: &BlastRadiusTarget,
) {
    builder.push(
        "(SELECT DISTINCT sf.artifact_id, LOWER(sr.checksum_sha256) AS checksum_sha256 \
         FROM scan_findings sf JOIN scan_results sr ON sr.id = sf.scan_result_id WHERE ",
    );
    match target {
        BlastRadiusTarget::Cve(cve_id) => {
            builder.push("sf.cve_id = ").push_bind(cve_id.as_str());
        }
        BlastRadiusTarget::Artifact(artifact_id) => {
            builder.push("sf.artifact_id = ").push_bind(*artifact_id);
        }
    }
    builder.push(") f");
}

/// The bytes a download was served with, resolved from immutable revision
/// history when the repository keeps it (`artifact_versions`) and from the
/// artifact row's last write otherwise. NULL means the served bytes cannot be
/// established from the stored data, so attribution is ambiguous.
fn served_checksum_sql() -> &'static str {
    "COALESCE(LOWER(rev.checksum_sha256), \
     CASE WHEN d.downloaded_at >= a.updated_at THEN LOWER(a.checksum_sha256) END)"
}

/// Predicate for downloads that may carry the finding: served bytes matching
/// the scanned bytes, or unknown served/finding bytes (ambiguous). Downloads
/// proven to have served different bytes are excluded from hosted counts.
fn attributable_download_sql() -> String {
    let served = served_checksum_sql();
    format!("(f.checksum_sha256 IS NULL OR {served} IS NULL OR {served} = f.checksum_sha256)")
}

/// Predicate for downloads whose attribution is explicitly ambiguous.
fn ambiguous_download_sql() -> String {
    let served = served_checksum_sql();
    format!("(f.checksum_sha256 IS NULL OR {served} IS NULL)")
}

/// Append the optional `downloaded_at` window to a query that has already
/// opened its WHERE clause.
fn push_download_window(
    builder: &mut sqlx::QueryBuilder<sqlx::Postgres>,
    from: Option<chrono::DateTime<chrono::Utc>>,
    to: Option<chrono::DateTime<chrono::Utc>>,
) {
    if let Some(from) = from {
        builder.push(" AND d.downloaded_at >= ").push_bind(from);
    }
    if let Some(to) = to {
        builder.push(" AND d.downloaded_at <= ").push_bind(to);
    }
}

/// Append the joins, attribution correlation and filters shared by every
/// hosted download count in the report (#5494, #7557 review). A user filter
/// narrows both which artifacts appear and the counts attributed to them.
fn push_affected_downloads(
    builder: &mut sqlx::QueryBuilder<sqlx::Postgres>,
    from: Option<chrono::DateTime<chrono::Utc>>,
    to: Option<chrono::DateTime<chrono::Utc>>,
    repository_id: Option<Uuid>,
    user_id: Option<Uuid>,
) {
    builder.push(
        " JOIN artifacts a ON a.id = f.artifact_id \
         JOIN repositories r ON r.id = a.repository_id \
         JOIN download_statistics d ON d.artifact_id = f.artifact_id \
         LEFT JOIN LATERAL ( \
             SELECT v.checksum_sha256 \
             FROM artifact_versions v \
             WHERE v.repository_id = a.repository_id AND v.path = a.path \
               AND v.created_at <= d.downloaded_at \
             ORDER BY v.revision DESC LIMIT 1 \
         ) rev ON TRUE \
         LEFT JOIN users u ON u.id = d.user_id WHERE TRUE",
    );
    push_download_window(builder, from, to);
    if let Some(repository_id) = repository_id {
        builder
            .push(" AND a.repository_id = ")
            .push_bind(repository_id);
    }
    if let Some(user_id) = user_id {
        builder.push(" AND d.user_id = ").push_bind(user_id);
    }
    builder.push(" AND ").push(attributable_download_sql());
}

/// `ORDER BY` for the affected-artifacts page (#5494), validated against a
/// fixed allowlist so no request text reaches SQL. Direction applies to every
/// sort expression, not just the last one, and `a.id` is the unique last sort
/// key, keeping pages disjoint when rows tie (#6794).
fn affected_artifacts_order(sort_by: Option<&str>, sort_order: Option<&str>) -> Result<String> {
    let columns: &[&str] = match sort_by {
        None | Some("repository") => &["r.key", "a.name", "a.version", "a.path"],
        Some("name") => &["a.name", "a.version", "r.key", "a.path"],
        Some("downloads") => &["download_count"],
        Some("last_download") => &["last_download"],
        Some(other) => {
            return Err(AppError::Validation(format!(
                "invalid sort_by '{other}': expected repository, name, downloads or last_download"
            )));
        }
    };
    let direction = match sort_order {
        None | Some("asc") => "ASC",
        Some("desc") => "DESC",
        Some(other) => {
            return Err(AppError::Validation(format!(
                "invalid sort_order '{other}': expected asc or desc"
            )));
        }
    };
    let mut order = columns
        .iter()
        .map(|column| format!("{column} {direction} NULLS LAST"))
        .collect::<Vec<_>>()
        .join(", ");
    order.push_str(&format!(", a.id {direction}"));
    Ok(order)
}

/// One page of affected artifacts and the exact total matching the filters
/// (#5494).
async fn affected_artifacts_page(
    db: &sqlx::PgPool,
    target: &BlastRadiusTarget,
    query: &BlastRadiusQuery,
    order: &str,
    from: Option<chrono::DateTime<chrono::Utc>>,
    to: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(Vec<AffectedArtifact>, i64, u32, u32)> {
    let (offset, limit, page, per_page) =
        blast_page_bounds(query.artifact_page, query.artifact_per_page);

    let mut count_builder = sqlx::QueryBuilder::new("SELECT COUNT(DISTINCT a.id) FROM ");
    push_affected_artifacts(&mut count_builder, target);
    push_affected_downloads(
        &mut count_builder,
        from,
        to,
        query.repository_id,
        query.user_id,
    );
    let total: i64 = count_builder
        .build_query_scalar()
        .fetch_one(db)
        .await
        .map_err(db_err)?;

    // One row per affected artifact: the DISTINCT findings CTE prevents
    // multiple findings for the same CVE from multiplying its downloads.
    let mut page_builder = sqlx::QueryBuilder::new(format!(
        "SELECT a.id AS artifact_id, a.repository_id, r.key AS repository_key, \
         a.name, a.version, a.path, COUNT(*) AS download_count, \
         COUNT(*) FILTER (WHERE {}) AS ambiguous_download_count, \
         COUNT(DISTINCT d.user_id) AS downloader_user_count, \
         bool_or(d.user_id IS NULL) AS anonymous_download_present, \
         (COALESCE(ARRAY_AGG(DISTINCT u.username) \
          FILTER (WHERE u.username IS NOT NULL), ARRAY[]::varchar[]))[1:{}] \
          AS downloader_usernames, \
         MIN(d.downloaded_at) AS first_download, \
         MAX(d.downloaded_at) AS last_download FROM ",
        ambiguous_download_sql(),
        MAX_DOWNLOADERS_PER_ARTIFACT
    ));
    push_affected_artifacts(&mut page_builder, target);
    push_affected_downloads(
        &mut page_builder,
        from,
        to,
        query.repository_id,
        query.user_id,
    );
    page_builder
        .push(" GROUP BY a.id, a.repository_id, r.key, a.name, a.version, a.path ORDER BY ")
        .push(order)
        .push(" LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
    let rows: Vec<BlastArtifactRow> = page_builder
        .build_query_as()
        .fetch_all(db)
        .await
        .map_err(db_err)?;

    let items = rows
        .into_iter()
        .map(|r| AffectedArtifact {
            artifact_id: r.artifact_id,
            repository_id: r.repository_id,
            repository_key: r.repository_key,
            name: r.name,
            version: r.version,
            path: r.path,
            download_count: r.download_count,
            ambiguous_download_count: r.ambiguous_download_count,
            attribution_ambiguous: r.ambiguous_download_count > 0,
            downloader_user_count: r.downloader_user_count,
            anonymous_download_present: r.anonymous_download_present.unwrap_or(false),
            downloader_usernames: r.downloader_usernames,
            first_download: r.first_download,
            last_download: r.last_download,
        })
        .collect();
    Ok((items, total, page, per_page))
}

/// Query parameters shared by the blast-radius endpoints.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct BlastRadiusQuery {
    /// Inclusive lower bound on `downloaded_at` (RFC 3339).
    pub from: Option<String>,
    /// Inclusive upper bound on `downloaded_at` (RFC 3339).
    pub to: Option<String>,
    /// 1-based page over the downloaders list.
    pub page: Option<u32>,
    /// Downloaders per page (1..=100, default 20).
    pub per_page: Option<u32>,
    /// Filter `affected_artifacts` (and its total) to one repository (#5494).
    /// The target-wide `summary`, `affected_repos` and `downloaders` are
    /// unaffected by this filter.
    pub repository_id: Option<Uuid>,
    /// Filter `affected_artifacts` (and its total) to artifacts downloaded by
    /// this user, counting only that user's downloads for them (#5494). This
    /// is distinct from sorting by downloader; the target-wide `summary`,
    /// `affected_repos` and `downloaders` are unaffected.
    pub user_id: Option<Uuid>,
    /// Order of `affected_artifacts`: `repository` (default), `name`,
    /// `downloads` or `last_download` (#5494). There is no `downloader` sort:
    /// an artifact can have multiple downloaders, so such a sort would need
    /// aggregation semantics that are not part of this report. Unknown values
    /// answer 400.
    pub sort_by: Option<String>,
    /// `asc` (default) or `desc` for `affected_artifacts` (#5494). Unknown
    /// values answer 400.
    pub sort_order: Option<String>,
    /// 1-based page over the affected-artifacts list (#5494), independent of
    /// `page` / `per_page` for `downloaders`.
    pub artifact_page: Option<u32>,
    /// Affected artifacts per page (1..=100, default 20; #5494).
    pub artifact_per_page: Option<u32>,
}

/// Echo of what the blast radius was computed for.
#[derive(Debug, Serialize, ToSchema)]
pub struct BlastRadiusTargetInfo {
    /// `cve` or `artifact`.
    pub kind: String,
    /// The CVE id or artifact id.
    pub value: String,
}

/// Aggregate exposure counts, scoped to the requested download window.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct BlastRadiusSummary {
    /// Affected artifacts with at least one download in the window.
    pub affected_artifact_count: i64,
    /// Repositories holding those downloaded artifacts.
    pub affected_repo_count: i64,
    /// Distinct **authenticated** users who downloaded an affected artifact.
    pub downloader_user_count: i64,
    /// Whether any download in the window was anonymous.
    pub anonymous_download_present: bool,
    /// Distinct client IPs across all downloads in the window.
    pub distinct_ip_count: i64,
    /// Total download events of affected artifacts in the window.
    pub total_download_count: i64,
    /// Downloads in `total_download_count` whose served bytes could not be
    /// confirmed to match the scanned bytes (ambiguous attribution).
    pub ambiguous_download_count: i64,
}

/// Internal row shape for the summary aggregate. `bool_or` yields NULL over
/// an empty set, so the anonymous flag decodes as an option first.
#[derive(sqlx::FromRow)]
struct SummaryRow {
    affected_artifact_count: i64,
    affected_repo_count: i64,
    downloader_user_count: i64,
    anonymous_download_present: Option<bool>,
    distinct_ip_count: i64,
    total_download_count: i64,
    ambiguous_download_count: i64,
}

/// One repository containing an affected artifact, with its access exposure.
#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedRepo {
    pub repository_id: Uuid,
    pub repository_key: String,
    /// Deprecated mirror of `access_scope == "public"`; kept so existing
    /// admin dashboards keep rendering. Read `access_scope` instead: it is the
    /// field that distinguishes `internal` from the restricted states.
    pub is_public: bool,
    /// `public` | `internal` | `restricted_acl` | `restricted_roles` — see
    /// [`classify_access_scope`].
    pub access_scope: String,
}

/// Internal row shape for the affected-repos query; `access_scope` is
/// classified in Rust from `is_public` + `has_acl_rules`.
#[derive(sqlx::FromRow)]
struct AffectedRepoRow {
    repository_id: Uuid,
    repository_key: String,
    visibility: crate::models::repository::RepositoryVisibility,
    has_acl_rules: bool,
}

/// One downloader (or the anonymous bucket) of an affected artifact.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct BlastDownloader {
    /// `None` groups all anonymous downloads.
    pub user_id: Option<Uuid>,
    /// Username when the download was authenticated and the user still
    /// exists; `None` for the anonymous bucket (or a deleted user).
    pub username: Option<String>,
    pub download_count: i64,
    pub distinct_ip_count: i64,
    pub first_download: chrono::DateTime<chrono::Utc>,
    pub last_download: chrono::DateTime<chrono::Utc>,
    /// Sample of distinct client IPs (bounded; counts stay exact).
    pub ip_addresses: Vec<String>,
}

/// One affected artifact and its download exposure in the requested window
/// (#5494): the artifact list the blast-radius report was missing.
#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedArtifact {
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub repository_key: String,
    pub name: String,
    pub version: Option<String>,
    pub path: String,
    /// Download events in the window (or of the filtered user) that either
    /// match the scanned bytes or cannot be ruled out.
    pub download_count: i64,
    /// Downloads in `download_count` whose served bytes could not be confirmed
    /// against the scanned bytes (hosted-only; see `attribution_ambiguous`).
    pub ambiguous_download_count: i64,
    /// True when `ambiguous_download_count > 0`: these downloads may have been
    /// served different bytes than the ones carrying the finding.
    pub attribution_ambiguous: bool,
    /// Distinct authenticated users who downloaded it in the window.
    pub downloader_user_count: i64,
    /// Whether any download in the window was anonymous.
    pub anonymous_download_present: bool,
    /// Sample of at most 20 distinct usernames who downloaded it (bounded;
    /// counts stay exact). `None` users (anonymous or deleted) are omitted.
    pub downloader_usernames: Vec<String>,
    pub first_download: chrono::DateTime<chrono::Utc>,
    pub last_download: chrono::DateTime<chrono::Utc>,
}

/// Internal row shape for the affected-artifacts query. `bool_or` yields NULL
/// over an empty set, exactly as in [`SummaryRow`].
#[derive(sqlx::FromRow)]
struct BlastArtifactRow {
    artifact_id: Uuid,
    repository_id: Uuid,
    repository_key: String,
    name: String,
    version: Option<String>,
    path: String,
    download_count: i64,
    ambiguous_download_count: i64,
    downloader_user_count: i64,
    anonymous_download_present: Option<bool>,
    downloader_usernames: Vec<String>,
    first_download: chrono::DateTime<chrono::Utc>,
    last_download: chrono::DateTime<chrono::Utc>,
}

/// Coverage token: proxy-cached content WAS searched for this target.
const PROXY_COVERAGE_INCLUDED: &str = "included";
/// Coverage token: the target is an artifact id, which proxy-cached content
/// structurally cannot have (#1278/#1280), so there is nothing to search.
const PROXY_COVERAGE_NOT_APPLICABLE: &str = "not_applicable";

/// Exposure through proxy-cached content, reported alongside the hosted
/// numbers (#3397).
///
/// `summary` above is computed over `scan_findings` joined to `artifacts` and
/// `download_statistics` — all three artifact-keyed. Proxy-cached bytes have no
/// `artifacts` row by design, and their downloads land in
/// `proxy_download_statistics` keyed by `(repository_id, path)`, so the hosted numbers
/// were not merely incomplete for proxy content: they were structurally
/// incapable of being non-zero for it. A confident zero to a security question
/// is worse than an error, so this block exists even when it is all zeros — an
/// operator can then see that proxy content WAS searched.
///
/// Attribution runs through `proxy_scan_findings` (#3395). Before that table
/// existed there was no per-CVE detail for proxy content to attribute a
/// download to, which is why #3397 depended on #3395.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyBlastRadius {
    /// `included` | `not_applicable` — see the constants. Never omit this:
    /// it is what tells a reader whether a zero below means "searched, nothing
    /// found" or "not searched".
    pub coverage: String,
    /// Distinct digests carrying this CVE that a proxy cache holds, or that
    /// were pulled through one (#4542).
    pub affected_digest_count: i64,
    /// Repositories whose proxy cache holds one of those digests, or that
    /// served one before it was evicted or purged (#4542).
    pub affected_repo_count: i64,
    /// Proxy download events of affected digests in the window.
    pub download_count: i64,
    /// Distinct authenticated users who pulled one.
    pub downloader_user_count: i64,
    /// Whether any such pull was anonymous.
    pub anonymous_download_present: bool,
}

impl ProxyBlastRadius {
    /// The all-zero report for a target proxy content cannot have.
    fn not_applicable() -> Self {
        Self {
            coverage: PROXY_COVERAGE_NOT_APPLICABLE.to_string(),
            affected_digest_count: 0,
            affected_repo_count: 0,
            download_count: 0,
            downloader_user_count: 0,
            anonymous_download_present: false,
        }
    }
}

/// Internal row shape for the proxy aggregate; `bool_or` is NULL over an empty
/// set, exactly as in [`SummaryRow`].
#[derive(sqlx::FromRow)]
struct ProxySummaryRow {
    affected_digest_count: i64,
    affected_repo_count: i64,
    download_count: i64,
    downloader_user_count: i64,
    anonymous_download_present: Option<bool>,
}

/// Full blast-radius report for a CVE or artifact.
#[derive(Debug, Serialize, ToSchema)]
pub struct BlastRadiusResponse {
    pub target: BlastRadiusTargetInfo,
    /// **Hosted content only.** Every field here is artifact-keyed; see
    /// [`ProxyBlastRadius`] for proxy-cached exposure. `ambiguous_download_count`
    /// flags downloads whose served bytes cannot be confirmed to match the
    /// scanned bytes; the same correlation applies to `downloaders` and
    /// `affected_artifacts`.
    pub summary: BlastRadiusSummary,
    /// Exposure through proxy-cached content (#3397).
    pub proxy_exposure: ProxyBlastRadius,
    /// Every repository containing an affected artifact (downloaded or not),
    /// bounded to [`MAX_AFFECTED_REPOS`] entries.
    pub affected_repos: Vec<AffectedRepo>,
    /// Paginated distinct downloaders, most recent first.
    pub downloaders: Vec<BlastDownloader>,
    /// Total distinct downloader principals (the anonymous bucket counts as
    /// one) — the pagination total for `downloaders`.
    pub total_downloaders: i64,
    pub page: u32,
    pub per_page: u32,
    /// Hosted affected artifacts that were downloaded in the window, with
    /// their per-artifact download attribution (#5494). Proxy-cached content
    /// has no `artifacts` row and is reported in `proxy_exposure` instead.
    /// Ordered by `sort_by` / `sort_order`; `repository_id` and `user_id`
    /// filter this list and `total_affected_artifacts` without changing the
    /// target-wide `summary`, `affected_repos` or `downloaders`.
    pub affected_artifacts: Vec<AffectedArtifact>,
    /// Total affected artifacts matching the filters and window — the
    /// pagination total for `affected_artifacts`.
    pub total_affected_artifacts: i64,
    pub artifact_page: u32,
    pub artifact_per_page: u32,
}

fn require_admin(auth: &AuthExtension) -> Result<()> {
    // Defense-in-depth: the `/admin` nest already enforces admin_middleware,
    // but never rely on a single gate for sensitive download attribution. A
    // repository-restricted credential is refused too (#3901).
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Admin privileges required".to_string(),
        ));
    }
    auth.require_unscoped_admin("instance-wide security reports")
}

fn db_err(e: sqlx::Error) -> AppError {
    AppError::Database(e.to_string())
}

/// Exposure through proxy-cached content for one target (#3397).
///
/// The chain is `proxy_scan_findings` (digest -> CVE, #3395) ->
/// `proxy_cache_artifacts` (digest -> which repository cached it at which path)
/// and `proxy_download_statistics` (who pulled that digest, recorded on the
/// row since #4542, or through the catalog row for older rows). Deliberately
/// NOT folded into the hosted aggregate: the two have no join key in common
/// (`artifacts.id` vs `checksum_sha256`), and merging their counts would make
/// `affected_artifact_count` mean two different things at once.
///
/// `affected_digest_count` and `affected_repo_count` are computed WITHOUT the
/// download window: a digest sitting in a cache is exposure whether or not
/// anyone pulled it inside the window, matching how `affected_repos` is
/// reported for hosted content.
async fn proxy_blast_radius(
    db: &sqlx::PgPool,
    target: &BlastRadiusTarget,
    from: Option<chrono::DateTime<chrono::Utc>>,
    to: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<ProxyBlastRadius> {
    // An artifact id can never name proxy-cached content, so there is nothing
    // to search — reported as `not_applicable` rather than as a zero that
    // would read as "searched, nothing found".
    let BlastRadiusTarget::Cve(cve_id) = target else {
        return Ok(ProxyBlastRadius::not_applicable());
    };

    // #4542: pulls are attributed by the digest recorded on the statistics
    // row, so they survive the eviction or purge of the cache entry they were
    // served from (a remediation purge is exactly when this report is read).
    // Rows recorded before that column existed carry no digest and are still
    // reached through the live catalog row of the path they were served at
    // (#6648: not through `proxy_cache_id`, whose row may have been a
    // placeholder since removed).
    //
    // Exposure (digests, repositories) is everything that holds or held an
    // affected digest: still cached, or pulled at some point. It is computed
    // WITHOUT the download window, as before: a digest sitting in a cache is
    // exposure whether or not anyone pulled it inside the window. Only the
    // download figures are windowed.
    let mut builder = sqlx::QueryBuilder::new(
        "WITH pf AS (SELECT DISTINCT checksum_sha256 FROM proxy_scan_findings WHERE cve_id = ",
    );
    builder.push_bind(cve_id.as_str());
    builder.push(
        "), cached AS ( \
             SELECT pca.repository_id, pca.path, pca.checksum_sha256 \
               FROM proxy_cache_artifacts pca \
               JOIN pf ON pca.checksum_sha256 = pf.checksum_sha256 \
         ), pulls AS ( \
             SELECT pd.id, pd.user_id, pd.repository_id, pd.checksum_sha256 AS digest, \
                    pd.downloaded_at \
               FROM proxy_download_statistics pd \
               JOIN pf ON pd.checksum_sha256 = pf.checksum_sha256 \
             UNION ALL \
             SELECT pd.id, pd.user_id, pd.repository_id, c.checksum_sha256, pd.downloaded_at \
               FROM proxy_download_statistics pd \
               JOIN cached c ON c.repository_id = pd.repository_id AND c.path = pd.path \
              WHERE pd.checksum_sha256 IS NULL \
         ), windowed AS (SELECT * FROM pulls WHERE TRUE",
    );
    if let Some(from) = from {
        builder.push(" AND downloaded_at >= ").push_bind(from);
    }
    if let Some(to) = to {
        builder.push(" AND downloaded_at <= ").push_bind(to);
    }
    // `bool_or` over an empty `windowed` is NULL, read as false below, so a
    // digest nobody pulled never reports an anonymous pull.
    builder.push(
        ") SELECT \
             (SELECT COUNT(DISTINCT d) FROM ( \
                 SELECT checksum_sha256 AS d FROM cached \
                 UNION SELECT digest FROM pulls) ds) AS affected_digest_count, \
             (SELECT COUNT(DISTINCT r) FROM ( \
                 SELECT repository_id AS r FROM cached \
                 UNION SELECT repository_id FROM pulls) rs) AS affected_repo_count, \
             (SELECT COUNT(*) FROM windowed) AS download_count, \
             (SELECT COUNT(DISTINCT user_id) FROM windowed) AS downloader_user_count, \
             (SELECT bool_or(user_id IS NULL) FROM windowed) AS anonymous_download_present",
    );

    let row: ProxySummaryRow = builder
        .build_query_as()
        .fetch_one(db)
        .await
        .map_err(db_err)?;

    Ok(ProxyBlastRadius {
        coverage: PROXY_COVERAGE_INCLUDED.to_string(),
        affected_digest_count: row.affected_digest_count,
        affected_repo_count: row.affected_repo_count,
        download_count: row.download_count,
        downloader_user_count: row.downloader_user_count,
        anonymous_download_present: row.anonymous_download_present.unwrap_or(false),
    })
}

/// Shared blast-radius core for the CVE and artifact endpoints.
async fn blast_radius_core(
    db: &sqlx::PgPool,
    target: BlastRadiusTarget,
    query: &BlastRadiusQuery,
) -> Result<BlastRadiusResponse> {
    let (offset, limit, page, per_page) = blast_page_bounds(query.page, query.per_page);
    let from = parse_rfc3339_bound(query.from.as_deref(), "from")?;
    let to = parse_rfc3339_bound(query.to.as_deref(), "to")?;
    let artifact_order =
        affected_artifacts_order(query.sort_by.as_deref(), query.sort_order.as_deref())?;

    // Aggregate exposure counts over the (deduped artifacts × downloads)
    // join. Single bounded aggregate; acceptable for an admin-only report.
    let mut summary_builder = sqlx::QueryBuilder::new(format!(
        "SELECT COUNT(DISTINCT f.artifact_id) AS affected_artifact_count, \
         COUNT(DISTINCT a.repository_id) AS affected_repo_count, \
         COUNT(DISTINCT d.user_id) AS downloader_user_count, \
         bool_or(d.user_id IS NULL) AS anonymous_download_present, \
         COUNT(DISTINCT d.ip_address) AS distinct_ip_count, \
         COUNT(*) AS total_download_count, \
         COUNT(*) FILTER (WHERE {}) AS ambiguous_download_count FROM ",
        ambiguous_download_sql()
    ));
    push_affected_artifacts(&mut summary_builder, &target);
    push_affected_downloads(&mut summary_builder, from, to, None, None);
    let summary: SummaryRow = summary_builder
        .build_query_as()
        .fetch_one(db)
        .await
        .map_err(db_err)?;

    // Pagination total: distinct downloader principals (NULL user_id — the
    // anonymous bucket — is one DISTINCT group, matching the page query).
    let mut total_builder =
        sqlx::QueryBuilder::new("SELECT COUNT(*) FROM (SELECT DISTINCT d.user_id FROM ");
    push_affected_artifacts(&mut total_builder, &target);
    push_affected_downloads(&mut total_builder, from, to, None, None);
    total_builder.push(") t");
    let total_downloaders: i64 = total_builder
        .build_query_scalar()
        .fetch_one(db)
        .await
        .map_err(db_err)?;

    // One page of downloaders, collapsed per principal, most recent first.
    let mut page_builder = sqlx::QueryBuilder::new(format!(
        "SELECT d.user_id, u.username, COUNT(*) AS download_count, \
         COUNT(DISTINCT d.ip_address) AS distinct_ip_count, \
         MIN(d.downloaded_at) AS first_download, \
         MAX(d.downloaded_at) AS last_download, \
         (COALESCE(ARRAY_AGG(DISTINCT d.ip_address) \
          FILTER (WHERE d.ip_address IS NOT NULL), ARRAY[]::varchar[]))[1:{}] \
          AS ip_addresses FROM ",
        MAX_IPS_PER_DOWNLOADER
    ));
    push_affected_artifacts(&mut page_builder, &target);
    push_affected_downloads(&mut page_builder, from, to, None, None);
    page_builder
        .push(
            " GROUP BY d.user_id, u.username ORDER BY MAX(d.downloaded_at) DESC, d.user_id LIMIT ",
        )
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
    let downloaders: Vec<BlastDownloader> = page_builder
        .build_query_as()
        .fetch_all(db)
        .await
        .map_err(db_err)?;

    // Every repository containing an affected artifact — independent of the
    // download window, so admins see exposure even before the first pull.
    let mut repos_builder = sqlx::QueryBuilder::new(
        "SELECT DISTINCT a.repository_id, r.key AS repository_key, r.visibility, \
         EXISTS(SELECT 1 FROM permissions p WHERE p.target_type = 'repository' \
         AND p.target_id = a.repository_id) AS has_acl_rules FROM ",
    );
    push_affected_artifacts(&mut repos_builder, &target);
    repos_builder.push(
        " JOIN artifacts a ON a.id = f.artifact_id \
         JOIN repositories r ON r.id = a.repository_id ORDER BY repository_key",
    );
    repos_builder
        .push(" LIMIT ")
        .push_bind(i64::from(MAX_AFFECTED_REPOS));
    let repo_rows: Vec<AffectedRepoRow> = repos_builder
        .build_query_as()
        .fetch_all(db)
        .await
        .map_err(db_err)?;
    let affected_repos = repo_rows
        .into_iter()
        .map(|r| AffectedRepo {
            repository_id: r.repository_id,
            repository_key: r.repository_key,
            is_public: r.visibility.allows_anonymous_read(),
            access_scope: classify_access_scope(r.visibility, r.has_acl_rules).to_string(),
        })
        .collect();

    let proxy_exposure = proxy_blast_radius(db, &target, from, to).await?;
    let (affected_artifacts, total_affected_artifacts, artifact_page, artifact_per_page) =
        affected_artifacts_page(db, &target, query, &artifact_order, from, to).await?;

    Ok(BlastRadiusResponse {
        target: BlastRadiusTargetInfo {
            kind: target.kind().to_string(),
            value: target.value(),
        },
        summary: BlastRadiusSummary {
            affected_artifact_count: summary.affected_artifact_count,
            affected_repo_count: summary.affected_repo_count,
            downloader_user_count: summary.downloader_user_count,
            anonymous_download_present: summary.anonymous_download_present.unwrap_or(false),
            distinct_ip_count: summary.distinct_ip_count,
            total_download_count: summary.total_download_count,
            ambiguous_download_count: summary.ambiguous_download_count,
        },
        proxy_exposure,
        affected_repos,
        downloaders,
        total_downloaders,
        page,
        per_page,
        affected_artifacts,
        total_affected_artifacts,
        artifact_page,
        artifact_per_page,
    })
}

/// Blast radius for a CVE: who downloaded any artifact flagged with it, and
/// how exposed the repositories holding those artifacts are (#2364).
#[utoipa::path(
    get,
    path = "/cve/{cve_id}/blast-radius",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    params(
        ("cve_id" = String, Path, description = "CVE id (exact match, e.g. CVE-2021-44228)"),
        BlastRadiusQuery
    ),
    responses(
        (status = 200, description = "Blast-radius report", body = BlastRadiusResponse),
        (status = 400, description = "Invalid parameter"),
        (status = 403, description = "Admin privileges required")
    ),
    security(("bearer_auth" = []))
)]
pub async fn cve_blast_radius(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(cve_id): Path<String>,
    Query(query): Query<BlastRadiusQuery>,
) -> Result<Json<BlastRadiusResponse>> {
    require_admin(&auth)?;
    let cve_id = cve_id.trim().to_string();
    if cve_id.is_empty() {
        return Err(AppError::Validation("cve_id must not be empty".to_string()));
    }
    Ok(Json(
        blast_radius_core(&state.db, BlastRadiusTarget::Cve(cve_id), &query).await?,
    ))
}

/// Blast radius for one artifact: who downloaded it, regardless of which
/// CVE flagged it (#2364).
#[utoipa::path(
    get,
    path = "/artifact/{artifact_id}/blast-radius",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact id"),
        BlastRadiusQuery
    ),
    responses(
        (status = 200, description = "Blast-radius report", body = BlastRadiusResponse),
        (status = 400, description = "Invalid parameter"),
        (status = 403, description = "Admin privileges required")
    ),
    security(("bearer_auth" = []))
)]
pub async fn artifact_blast_radius(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(artifact_id): Path<Uuid>,
    Query(query): Query<BlastRadiusQuery>,
) -> Result<Json<BlastRadiusResponse>> {
    require_admin(&auth)?;
    Ok(Json(
        blast_radius_core(&state.db, BlastRadiusTarget::Artifact(artifact_id), &query).await?,
    ))
}

// ---------------------------------------------------------------------------
// Phase 2 (#2386): accessible-but-not-downloaded enumeration for restricted
// repositories. Read-only; inverts the shared REST read predicate and
// anti-joins download_statistics.
// ---------------------------------------------------------------------------

/// Decide whether an accessible set is large enough to be reported as
/// "effectively everyone" rather than enumerated. Pure so the coverage gate
/// exercises the threshold arithmetic without Postgres. Guards against a zero
/// or negative denominator (never collapses an empty deployment).
pub(crate) fn is_effectively_everyone(accessible_count: i64, active_user_count: i64) -> bool {
    active_user_count > 0
        && (accessible_count as f64) >= BLAST_EVERYONE_THRESHOLD * (active_user_count as f64)
}

/// Classify the repo's exposure for the accessible-users report:
/// - `public` scope           -> `everyone` (never enumerated),
/// - accessible ~ all users   -> `effectively-everyone` (count only, no list),
/// - otherwise                -> `enumerable`.
pub(crate) fn classify_exposure(
    access_scope: &str,
    accessible_count: i64,
    active_user_count: i64,
) -> &'static str {
    if access_scope == "public" {
        "everyone"
    } else if is_effectively_everyone(accessible_count, active_user_count) {
        "effectively-everyone"
    } else {
        "enumerable"
    }
}

/// Build the WHERE predicate that selects users who can read an affected
/// artifact in the repository but have not downloaded one. `affected_sql` is a
/// single-column `SELECT artifact_id ...` subquery for the target (binds its own
/// `$2`); `$1` is the repository id.
///
/// The permissions arm reuses the EXACT shared fragment
/// (`permissions_grant_exists_for`, project + group + fail-closed on empty
/// actions) instead of a hand-rolled copy, so the enumeration cannot drift from
/// the data-plane read predicate. The role arm mirrors the
/// `RepoVisibility::User` role_assignments branch (repo-scoped OR global NULL);
/// admins always read. The trailing anti-join yields `has-access` only.
fn accessible_users_predicate(affected_sql: &str) -> String {
    let perms = permissions_grant_exists_for("$1", "u.id", IpConditionMode::Ignore);
    format!(
        "u.is_active \
         AND ( \
             u.is_admin \
             OR EXISTS ( \
                 SELECT 1 FROM role_assignments ra \
                 WHERE ra.user_id = u.id \
                   AND (ra.repository_id = $1 OR ra.repository_id IS NULL) \
             ) \
             OR {perms} \
         ) \
         AND NOT EXISTS ( \
             SELECT 1 FROM download_statistics d \
             WHERE d.user_id = u.id AND d.artifact_id IN ({affected_sql}) \
         )"
    )
}

/// Query parameters for the accessible-users endpoints.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct AccessibleUsersQuery {
    /// Repository to scope the enumeration to. **Required** for the CVE route
    /// (a CVE spans many repos); ignored for the artifact route (implied by the
    /// artifact).
    pub repository_id: Option<Uuid>,
    /// 1-based page over the accessible-users list.
    pub page: Option<u32>,
    /// Users per page (1..=100, default 20).
    pub per_page: Option<u32>,
}

/// Repository exposure descriptor echoed in the response.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepoExposure {
    pub repository_id: Uuid,
    pub repository_key: String,
    /// `public` | `restricted_acl` | `restricted_roles` — see
    /// [`classify_access_scope`].
    pub access_scope: String,
}

/// One principal that can read an affected artifact but has not downloaded it.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct AccessibleUser {
    pub user_id: Uuid,
    pub username: String,
    /// Always `has-access` for this endpoint (accessible minus downloaded).
    pub reason: String,
    /// How access is granted: `admin` (global), `permission` (fine-grained
    /// direct **or** group grant, repo or owning project), or `role`
    /// (role_assignment only). Direct and group grants both surface as
    /// `permission` because they share one read fragment.
    pub via: String,
}

/// Internal row shape for the accessible-users page query.
#[derive(sqlx::FromRow)]
struct AccessibleUserRow {
    user_id: Uuid,
    username: String,
    via: String,
}

/// Full accessible-but-not-downloaded report for a CVE or artifact, scoped to
/// one restricted repository.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccessibleUsersResponse {
    pub target: BlastRadiusTargetInfo,
    pub repository: RepoExposure,
    /// `enumerable` | `everyone` | `effectively-everyone`.
    pub exposure: String,
    /// The page of accessible-but-not-downloaded principals. Empty when
    /// `exposure != "enumerable"`.
    pub accessible_not_downloaded: Vec<AccessibleUser>,
    /// Total accessible-not-downloaded principals (the pagination total).
    /// `null` for `public` repos (never enumerated).
    pub total: Option<i64>,
    pub page: u32,
    pub per_page: u32,
}

/// Fetched repository metadata for the enumeration.
struct RepoMeta {
    repository_key: String,
    visibility: crate::models::repository::RepositoryVisibility,
    has_acl_rules: bool,
}

/// Load the repo's key, public flag, and whether any repository-scoped ACL row
/// exists (mirrors phase-1 `classify_access_scope`'s repository-only EXISTS).
async fn load_repo_meta(db: &sqlx::PgPool, repo_id: Uuid) -> Result<Option<RepoMeta>> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            crate::models::repository::RepositoryVisibility,
            bool,
        ),
    >(
        "SELECT r.key, r.visibility, \
         EXISTS(SELECT 1 FROM permissions p WHERE p.target_type = 'repository' \
                AND p.target_id = r.id) AS has_acl_rules \
         FROM repositories r WHERE r.id = $1",
    )
    .bind(repo_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    Ok(
        row.map(|(repository_key, visibility, has_acl_rules)| RepoMeta {
            repository_key,
            visibility,
            has_acl_rules,
        }),
    )
}

/// Shared accessible-users core. `repo_id` is already resolved (from the path
/// artifact or the required `repository_id` query param); `affected_sql` binds
/// its own `$2` target value, supplied via `bind_target`.
async fn accessible_users_core(
    db: &sqlx::PgPool,
    target: BlastRadiusTarget,
    repo_id: Uuid,
    affected_sql: &str,
    query: &AccessibleUsersQuery,
) -> Result<AccessibleUsersResponse> {
    let (offset, limit, page, per_page) = blast_page_bounds(query.page, query.per_page);

    let meta = load_repo_meta(db, repo_id)
        .await?
        .ok_or_else(|| AppError::NotFound("repository not found".to_string()))?;
    let access_scope = classify_access_scope(meta.visibility, meta.has_acl_rules).to_string();

    let repository = RepoExposure {
        repository_id: repo_id,
        repository_key: meta.repository_key,
        access_scope: access_scope.clone(),
    };
    let target_info = BlastRadiusTargetInfo {
        kind: target.kind().to_string(),
        value: target.value(),
    };

    // Never enumerate an everyone-exposed repository. `internal` qualifies:
    // every authenticated principal reads it with no grant, so the accessible
    // set is the whole user table and enumerating it is noise, not a finding.
    if meta.visibility.allows_authenticated_read() {
        return Ok(AccessibleUsersResponse {
            target: target_info,
            repository,
            exposure: "everyone".to_string(),
            accessible_not_downloaded: vec![],
            total: None,
            page,
            per_page,
        });
    }

    let predicate = accessible_users_predicate(affected_sql);

    // (1) COUNT over the predicate for pagination + everyone-threshold.
    let count_sql = format!("SELECT COUNT(*) FROM users u WHERE {predicate}");
    let mut count_q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count_sql)).bind(repo_id);
    count_q = bind_target(count_q, &target);
    let accessible_count: i64 = count_q.fetch_one(db).await.map_err(db_err)?;

    // Candidate population for the effectively-everyone check: ALL active users.
    // This must match the population the enumeration draws from (`users u WHERE
    // u.is_active`) so numerator and denominator are apples-to-apples — the
    // accessible set includes admins and service accounts (both can pull and
    // both appear in the list), so both must be counted here too. Excluding
    // service accounts from only the denominator would trip the 90% collapse
    // early.
    let active_user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_active")
        .fetch_one(db)
        .await
        .map_err(db_err)?;

    let exposure = classify_exposure(&access_scope, accessible_count, active_user_count);
    if exposure != "enumerable" {
        // effectively-everyone: report the count but suppress the page body.
        return Ok(AccessibleUsersResponse {
            target: target_info,
            repository,
            exposure: exposure.to_string(),
            accessible_not_downloaded: vec![],
            total: Some(accessible_count),
            page,
            per_page,
        });
    }

    // (2) One page of accessible-not-downloaded users.
    let page_sql = format!(
        "SELECT u.id AS user_id, u.username, \
         CASE WHEN u.is_admin THEN 'admin' \
              WHEN {perms} THEN 'permission' \
              ELSE 'role' END AS via \
         FROM users u WHERE {predicate} \
         ORDER BY u.username LIMIT $3 OFFSET $4",
        perms = permissions_grant_exists_for("$1", "u.id", IpConditionMode::Ignore),
        predicate = predicate,
    );
    let mut page_q =
        sqlx::query_as::<_, AccessibleUserRow>(sqlx::AssertSqlSafe(&*page_sql)).bind(repo_id);
    page_q = bind_target_as(page_q, &target);
    let rows: Vec<AccessibleUserRow> = page_q
        .bind(limit)
        .bind(offset)
        .fetch_all(db)
        .await
        .map_err(db_err)?;

    let accessible_not_downloaded = rows
        .into_iter()
        .map(|r| AccessibleUser {
            user_id: r.user_id,
            username: r.username,
            reason: "has-access".to_string(),
            via: r.via,
        })
        .collect();

    Ok(AccessibleUsersResponse {
        target: target_info,
        repository,
        exposure: exposure.to_string(),
        accessible_not_downloaded,
        total: Some(accessible_count),
        page,
        per_page,
    })
}

/// Bind the `$2` affected-set target value onto a `query_scalar` builder.
fn bind_target<'a>(
    q: sqlx::query::QueryScalar<'a, sqlx::Postgres, i64, sqlx::postgres::PgArguments>,
    target: &'a BlastRadiusTarget,
) -> sqlx::query::QueryScalar<'a, sqlx::Postgres, i64, sqlx::postgres::PgArguments> {
    match target {
        BlastRadiusTarget::Cve(cve_id) => q.bind(cve_id.clone()),
        BlastRadiusTarget::Artifact(artifact_id) => q.bind(*artifact_id),
    }
}

/// Bind the `$2` affected-set target value onto a `query_as` builder.
fn bind_target_as<'a>(
    q: sqlx::query::QueryAs<'a, sqlx::Postgres, AccessibleUserRow, sqlx::postgres::PgArguments>,
    target: &'a BlastRadiusTarget,
) -> sqlx::query::QueryAs<'a, sqlx::Postgres, AccessibleUserRow, sqlx::postgres::PgArguments> {
    match target {
        BlastRadiusTarget::Cve(cve_id) => q.bind(cve_id.clone()),
        BlastRadiusTarget::Artifact(artifact_id) => q.bind(*artifact_id),
    }
}

/// The affected-artifact subquery for a CVE target: artifacts flagged with the
/// CVE (binds `$2`) **restricted to the target repository** (`$1`). The
/// per-repo scope is essential: the report is scoped to one repository, and the
/// download anti-join must only exclude users who downloaded the CVE's artifact
/// *in this repo*. Without the `repository_id = $1` intersection the anti-join
/// would be CVE-global and wrongly hide a user who downloaded another repo's
/// (even another tenant's) copy of the same CVE while still having latent access
/// to this repo's un-downloaded vulnerable artifact — and it would disagree with
/// the `/artifact/{id}/accessible-users` answer for the very same artifact.
const CVE_AFFECTED_SQL: &str = "SELECT sf.artifact_id FROM scan_findings sf \
     JOIN artifacts a ON a.id = sf.artifact_id \
     WHERE sf.cve_id = $2 AND a.repository_id = $1";
/// The affected-artifact subquery for a single artifact target: the artifact
/// itself (binds `$2`), independent of whether a finding row exists. Already
/// repo-scoped because the artifact belongs to the target repository.
const ARTIFACT_AFFECTED_SQL: &str = "SELECT $2::uuid";

/// Accessible-but-not-downloaded users for a CVE, scoped to one restricted
/// repository (#2386). `repository_id` is required and must be a repo the CVE
/// actually affects.
#[utoipa::path(
    get,
    path = "/cve/{cve_id}/accessible-users",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    params(
        ("cve_id" = String, Path, description = "CVE id (exact match, e.g. CVE-2021-44228)"),
        AccessibleUsersQuery
    ),
    responses(
        (status = 200, description = "Accessible-not-downloaded report", body = AccessibleUsersResponse),
        (status = 400, description = "Invalid parameter"),
        (status = 403, description = "Admin privileges required"),
        (status = 404, description = "CVE does not affect the repository")
    ),
    security(("bearer_auth" = []))
)]
pub async fn cve_accessible_users(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(cve_id): Path<String>,
    Query(query): Query<AccessibleUsersQuery>,
) -> Result<Json<AccessibleUsersResponse>> {
    require_admin(&auth)?;
    let cve_id = cve_id.trim().to_string();
    if cve_id.is_empty() {
        return Err(AppError::Validation("cve_id must not be empty".to_string()));
    }
    let repo_id = query.repository_id.ok_or_else(|| {
        AppError::Validation("repository_id query parameter is required".to_string())
    })?;

    // The CVE must actually flag an artifact in this repository — otherwise the
    // enumeration would leak an unrelated repo's access graph.
    let affects: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM scan_findings sf \
         JOIN artifacts a ON a.id = sf.artifact_id \
         WHERE sf.cve_id = $1 AND a.repository_id = $2)",
    )
    .bind(&cve_id)
    .bind(repo_id)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if !affects {
        return Err(AppError::NotFound(
            "CVE does not affect the specified repository".to_string(),
        ));
    }

    Ok(Json(
        accessible_users_core(
            &state.db,
            BlastRadiusTarget::Cve(cve_id),
            repo_id,
            CVE_AFFECTED_SQL,
            &query,
        )
        .await?,
    ))
}

/// Accessible-but-not-downloaded users for one artifact (#2386). The repository
/// is implied by the artifact.
#[utoipa::path(
    get,
    path = "/artifact/{artifact_id}/accessible-users",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact id"),
        AccessibleUsersQuery
    ),
    responses(
        (status = 200, description = "Accessible-not-downloaded report", body = AccessibleUsersResponse),
        (status = 403, description = "Admin privileges required"),
        (status = 404, description = "Artifact not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn artifact_accessible_users(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(artifact_id): Path<Uuid>,
    Query(query): Query<AccessibleUsersQuery>,
) -> Result<Json<AccessibleUsersResponse>> {
    require_admin(&auth)?;
    let repo_id: Option<Uuid> =
        sqlx::query_scalar("SELECT repository_id FROM artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    let repo_id = repo_id.ok_or_else(|| AppError::NotFound("artifact not found".to_string()))?;
    Ok(Json(
        accessible_users_core(
            &state.db,
            BlastRadiusTarget::Artifact(artifact_id),
            repo_id,
            ARTIFACT_AFFECTED_SQL,
            &query,
        )
        .await?,
    ))
}

/// `400` for a state or kind no queue row can have.
fn validate_scan_queue_filters(state: Option<&str>, kind: Option<&str>) -> Result<()> {
    if let Some(s) = state.filter(|s| !matches!(*s, "pending" | "running" | "failed")) {
        return Err(AppError::Validation(format!(
            "unknown state {s:?}; a completed job is deleted, so only pending, running and \
             failed exist"
        )));
    }
    if let Some(k) = kind.filter(|k| crate::services::scan_queue::ScanJobKind::from_db(k).is_none())
    {
        return Err(AppError::Validation(format!("unknown kind {k:?}")));
    }
    Ok(())
}

/// Live scan-queue view. Only pending, running and failed rows exist.
#[utoipa::path(
    get,
    path = "/scan-queue",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    params(ScanQueueQuery),
    responses(
        (status = 200, description = "Outstanding scan jobs and queue depth", body = ScanQueueResponse),
        (status = 400, description = "Unknown state or kind"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin privileges required, or a repository-scoped token")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_scan_queue(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ScanQueueQuery>,
) -> Result<Json<ScanQueueResponse>> {
    // Rows name repositories and cache paths across the whole instance, so a
    // repository-scoped admin token must not read them (#4273, #4550).
    auth.require_unscoped_admin("the instance-wide scan queue")?;
    validate_scan_queue_filters(query.state.as_deref(), query.kind.as_deref())?;
    let (offset, per_page, _, _) = blast_page_bounds(query.page, query.per_page);

    let queue = crate::services::scan_queue::ScanQueue::new(state.db.clone());
    let (items, total) = queue
        .list_jobs(
            query.state.as_deref(),
            query.kind.as_deref(),
            per_page,
            offset,
        )
        .await?;
    let depth = queue.depth().await?;

    Ok(Json(ScanQueueResponse {
        enabled: state.config.scan_queue_enabled,
        items,
        depth,
        total,
    }))
}

// === CVE drill-down behind the dashboard tiles ===

/// Query for [`list_cve_findings`]. Omitting every filter lists every counted
/// vulnerability.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ListCveFindingsQuery {
    /// Restrict to one repository, as the per-repository tiles do.
    pub repository_id: Option<Uuid>,
    /// `critical` | `high` | `medium` | `low`. The dashboards' severity
    /// buckets count OPEN vulnerabilities only (#4338), so a severity tile
    /// links here with `state=open` to match its own number.
    pub severity: Option<String>,
    /// `open` | `acknowledged` | `all` (default). `fixed` is rejected: the
    /// Fixed tile is derived by comparing scans, not from these rows.
    pub state: Option<String>,
    /// `artifact` rolls the same vulnerabilities up per affected artifact;
    /// any other value is refused.
    pub group_by: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

/// One vulnerability as the dashboards count it: a distinct (artifact,
/// advisory) pair at its highest reported severity.
#[derive(Debug, Serialize, ToSchema)]
pub struct CveFindingRow {
    pub artifact_id: Uuid,
    pub artifact_path: String,
    pub repository_id: Uuid,
    /// The CVE id, upper-cased, or the finding title when the scanner
    /// reported no CVE id (GHSA/OSV-only advisories, OpenSCAP rules).
    pub cve_id: String,
    pub severity: String,
    /// True only when a live decision covers every finding row behind this
    /// vulnerability (#5153), matching the tiles' `BOOL_AND`.
    pub is_acknowledged: bool,
    pub title: Option<String>,
    pub affected_component: Option<String>,
    pub affected_version: Option<String>,
    pub fixed_version: Option<String>,
    pub source_url: Option<String>,
    pub repository_key: String,
    /// Username of whoever acknowledged it most recently.
    pub acknowledged_by: Option<String>,
    pub acknowledged_at: Option<chrono::DateTime<chrono::Utc>>,
    pub acknowledged_reason: Option<String>,
    /// When the earliest decision behind it lapses and it reopens (#5153).
    /// `None`: until revoked, or not acknowledged.
    pub acknowledgement_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Earliest detection across every scan, so it does not reset on rescan.
    pub first_detected_at: chrono::DateTime<chrono::Utc>,
}

/// One affected artifact, for `group_by=artifact`.
#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedArtifactRow {
    pub artifact_id: Uuid,
    pub artifact_path: String,
    pub repository_id: Uuid,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub total: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListCveFindingsResponse {
    pub items: Vec<CveFindingRow>,
    /// Populated instead of `items` when `group_by=artifact`.
    pub artifacts: Vec<AffectedArtifactRow>,
    /// Rows before paging: vulnerabilities, or artifacts under
    /// `group_by=artifact`, because that is what the page is over.
    pub total: i64,
}

/// Map a severity word onto the rank the shared counts CTE assigns
/// (`open_findings::SEVERITY_RANK_SQL`).
fn severity_rank(word: &str) -> Result<i32> {
    match word.to_ascii_lowercase().as_str() {
        "critical" => Ok(4),
        "high" => Ok(3),
        "medium" => Ok(2),
        "low" => Ok(1),
        other => Err(AppError::Validation(format!(
            "unknown severity {other:?}; expected critical, high, medium or low"
        ))),
    }
}

/// Map a state word onto the `acknowledged` predicate the shared counts CTE
/// assigns. `fixed` is refused rather than ignored: the Fixed tile is derived
/// by comparing scans (a CVE an earlier scan reported and the latest one no
/// longer does), so it has no row here, and silently serving it as "all"
/// would show a list that disagrees with the tile that linked to it.
fn state_ack_filter(word: &str) -> Result<Option<bool>> {
    match word.to_ascii_lowercase().as_str() {
        "open" => Ok(Some(false)),
        "acknowledged" | "ack" => Ok(Some(true)),
        "all" => Ok(None),
        "fixed" => Err(AppError::Validation(
            "state=fixed is not listable: the fixed count is derived by comparing scans, \
             not from the finding rows this endpoint pages over"
                .to_string(),
        )),
        other => Err(AppError::Validation(format!(
            "unknown state {other:?}; expected open, acknowledged or all"
        ))),
    }
}

/// Whether `group_by` asks for the per-artifact roll-up. An unknown value is
/// refused, like an unknown state, rather than served as the flat list.
fn group_by_artifact(word: Option<&str>) -> Result<bool> {
    match word {
        None => Ok(false),
        Some(w) if w.eq_ignore_ascii_case("artifact") => Ok(true),
        Some(other) => Err(AppError::Validation(format!(
            "unknown group_by {other:?}; expected artifact"
        ))),
    }
}

/// List the vulnerabilities behind a dashboard tile, `total` equals the tile.
///
/// The rows come from the same `vulnerabilities` CTE the tiles count with
/// ([`crate::services::open_findings`], #4338), so the two cannot disagree.
#[utoipa::path(
    get,
    path = "/findings",
    context_path = "/api/v1/admin/security",
    tag = "admin",
    params(ListCveFindingsQuery),
    responses(
        (status = 200, description = "Vulnerabilities behind a dashboard tile", body = ListCveFindingsResponse),
        (status = 400, description = "Unknown severity, state or group_by, or state=fixed"),
        (status = 403, description = "Admin privileges required, or the token is repository-scoped")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_cve_findings(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListCveFindingsQuery>,
) -> Result<Json<ListCveFindingsResponse>> {
    // Artifact paths and CVE ids from every repository, where the tiles
    // disclose only counts: a repository-scoped admin token is refused like
    // on the other instance-wide listings (#4550, #4273).
    auth.require_unscoped_admin("the vulnerability drill-down")?;

    let rank = query.severity.as_deref().map(severity_rank).transpose()?;
    let ack = query
        .state
        .as_deref()
        .map(state_ack_filter)
        .transpose()?
        .flatten();
    let by_artifact = group_by_artifact(query.group_by.as_deref())?;
    let (offset, limit, _, _) = blast_page_bounds(query.page, query.per_page);

    let svc = crate::services::sbom_service::SbomService::new(state.db.clone());
    if by_artifact {
        let (artifacts, total) = svc
            .list_affected_artifacts(query.repository_id, rank, ack, limit, offset)
            .await?;
        return Ok(Json(ListCveFindingsResponse {
            items: Vec::new(),
            artifacts,
            total,
        }));
    }
    let (items, total) = svc
        .list_cve_findings(query.repository_id, rank, ack, limit, offset)
        .await?;
    Ok(Json(ListCveFindingsResponse {
        items,
        artifacts: Vec::new(),
        total,
    }))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        cve_blast_radius,
        artifact_blast_radius,
        cve_accessible_users,
        artifact_accessible_users,
        get_scan_queue,
        get_vuln_db_status,
        get_conda_alias_map_status,
        reload_conda_alias_map,
        list_cve_findings,
    ),
    components(schemas(
        BlastRadiusResponse,
        BlastRadiusTargetInfo,
        BlastRadiusSummary,
        ProxyBlastRadius,
        AffectedRepo,
        BlastDownloader,
        AffectedArtifact,
        AccessibleUsersResponse,
        RepoExposure,
        AccessibleUser,
        ScanQueueResponse,
        crate::services::scan_queue::ScanQueueJobRow,
        crate::services::scan_queue::ScanQueueDepth,
        CveFindingRow,
        AffectedArtifactRow,
        ListCveFindingsResponse,
        crate::services::vuln_db_status::VulnDbStatusReport,
        crate::services::vuln_db_status::VulnDbEngineStatus,
        crate::services::vuln_db_status::VulnDbSource,
        crate::services::vuln_db_status::VulnDbState,
        crate::services::conda_identity::AliasMapStatus,
        crate::services::conda_identity::AliasMapState,
    ))
)]
pub struct AdminSecurityApiDoc;

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Pure helpers — no DB required.
    // -----------------------------------------------------------------------

    /// Regression for #5494 review: `DESC` must qualify every expression in a
    /// multi-column `ORDER BY`, not only the one before the `a.id` tie-breaker.
    #[test]
    fn affected_artifacts_order_applies_direction_to_every_expression() {
        let asc = affected_artifacts_order(Some("repository"), None).expect("asc");
        assert_eq!(
            asc,
            "r.key ASC NULLS LAST, a.name ASC NULLS LAST, a.version ASC NULLS LAST, \
             a.path ASC NULLS LAST, a.id ASC"
        );
        let desc = affected_artifacts_order(Some("repository"), Some("desc")).expect("desc");
        assert_eq!(
            desc,
            "r.key DESC NULLS LAST, a.name DESC NULLS LAST, a.version DESC NULLS LAST, \
             a.path DESC NULLS LAST, a.id DESC"
        );
        let name_desc = affected_artifacts_order(Some("name"), Some("desc")).expect("name desc");
        assert_eq!(
            name_desc,
            "a.name DESC NULLS LAST, a.version DESC NULLS LAST, r.key DESC NULLS LAST, \
             a.path DESC NULLS LAST, a.id DESC"
        );
        assert_eq!(
            affected_artifacts_order(Some("downloads"), Some("desc")).expect("downloads"),
            "download_count DESC NULLS LAST, a.id DESC"
        );
    }

    #[tokio::test]
    async fn conda_alias_map_handlers_report_to_unscoped_admins() {
        let _guard = crate::services::conda_identity::runtime_test_lock()
            .lock()
            .await;
        let admin = AuthExtension {
            is_admin: true,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            ..AuthExtension::default()
        };
        let report = get_conda_alias_map_status(Extension(admin.clone()))
            .await
            .expect("admin reads map state")
            .0;
        assert!(report.checked_at <= chrono::Utc::now());

        let reloaded = reload_conda_alias_map(Extension(admin.clone()))
            .await
            .expect("admin reloads map")
            .0;
        assert!(reloaded.checked_at >= report.checked_at);

        let scoped = AuthExtension {
            allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(vec![]),
            ..admin
        };
        assert!(get_conda_alias_map_status(Extension(scoped.clone()))
            .await
            .is_err());
        assert!(reload_conda_alias_map(Extension(scoped)).await.is_err());
    }

    /// The severity words the API accepts must map onto the ranks the shared
    /// counts CTE assigns, or a tile and its list disagree silently.
    #[test]
    fn severity_words_map_onto_the_shared_rank_table() {
        for (word, rank) in [("critical", 4), ("high", 3), ("medium", 2), ("low", 1)] {
            assert_eq!(severity_rank(word).expect(word), rank);
            assert!(crate::services::open_findings::SEVERITY_RANK_SQL
                .contains(&format!("WHEN '{word}' THEN {rank}")));
        }
        assert!(severity_rank("CRITICAL").is_ok(), "case-insensitive");
        assert!(severity_rank("info").is_err(), "no info tile to drill into");
        assert!(severity_rank("'; DROP TABLE artifacts; --").is_err());
    }

    /// `fixed` is refused, not quietly treated as "all": the Fixed tile is
    /// derived by comparing scans, so there is no row here to list and a
    /// silent fallback would show a list that contradicts the tile.
    #[test]
    fn state_fixed_is_refused_rather_than_served_as_everything() {
        assert_eq!(state_ack_filter("open").expect("open"), Some(false));
        assert_eq!(state_ack_filter("acknowledged").expect("ack"), Some(true));
        assert_eq!(state_ack_filter("ack").expect("ack"), Some(true));
        assert_eq!(state_ack_filter("all").expect("all"), None);
        let err = state_ack_filter("fixed").expect_err("fixed must not list");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
        assert!(matches!(
            state_ack_filter("whatever").expect_err("unknown state"),
            AppError::Validation(_)
        ));
    }

    #[test]
    fn group_by_accepts_artifact_and_refuses_anything_else() {
        assert!(!group_by_artifact(None).expect("absent"));
        assert!(group_by_artifact(Some("artifact")).expect("artifact"));
        assert!(group_by_artifact(Some("Artifact")).expect("case-insensitive"));
        assert!(matches!(
            group_by_artifact(Some("cve")).expect_err("unknown group_by"),
            AppError::Validation(_)
        ));
    }

    #[test]
    fn scan_queue_filters_accept_only_states_and_kinds_a_row_can_have() {
        for state in ["pending", "running", "failed"] {
            assert!(validate_scan_queue_filters(Some(state), None).is_ok());
        }
        for kind in [
            "proxy_file",
            "hosted_artifact",
            "hosted_upload",
            "hosted_image",
            "rescan",
        ] {
            assert!(validate_scan_queue_filters(None, Some(kind)).is_ok());
        }
        assert!(validate_scan_queue_filters(None, None).is_ok());
        // A completed job is deleted, so `completed` can never match a row.
        assert!(validate_scan_queue_filters(Some("completed"), None).is_err());
        assert!(validate_scan_queue_filters(None, Some("proxy_oci")).is_err());
        assert!(validate_scan_queue_filters(Some("pending'; --"), None).is_err());
    }

    #[test]
    fn test_blast_page_bounds_defaults() {
        let (offset, limit, page, per_page) = blast_page_bounds(None, None);
        assert_eq!(offset, 0);
        assert_eq!(limit, i64::from(BLAST_DEFAULT_PER_PAGE));
        assert_eq!(page, 1);
        assert_eq!(per_page, BLAST_DEFAULT_PER_PAGE);
    }

    #[test]
    fn test_blast_page_bounds_clamps_oversized_per_page() {
        let (offset, limit, page, per_page) = blast_page_bounds(Some(2), Some(10_000));
        assert_eq!(per_page, BLAST_MAX_PER_PAGE);
        assert_eq!(limit, i64::from(BLAST_MAX_PER_PAGE));
        assert_eq!(page, 2);
        assert_eq!(offset, i64::from(BLAST_MAX_PER_PAGE));
    }

    #[test]
    fn test_blast_page_bounds_floors_page_and_per_page() {
        let (offset, limit, page, per_page) = blast_page_bounds(Some(0), Some(0));
        assert_eq!(page, 1);
        assert_eq!(per_page, 1);
        assert_eq!(limit, 1);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_blast_page_bounds_offset_math() {
        let (offset, limit, page, per_page) = blast_page_bounds(Some(4), Some(25));
        assert_eq!(offset, 75);
        assert_eq!(limit, 25);
        assert_eq!(page, 4);
        assert_eq!(per_page, 25);
    }

    #[test]
    fn test_classify_access_scope_branches() {
        use crate::models::repository::RepositoryVisibility as V;
        assert_eq!(classify_access_scope(V::Public, false), "public");
        // Public wins even when ACL rows exist.
        assert_eq!(classify_access_scope(V::Public, true), "public");
        assert_eq!(classify_access_scope(V::Private, true), "restricted_acl");
        assert_eq!(classify_access_scope(V::Private, false), "restricted_roles");
    }

    /// `internal` must report as its own scope, not collapse into either
    /// `public` or a `restricted_*` state. Reporting it as restricted would
    /// tell an operator triaging a CVE that a vulnerable artifact reached a
    /// handful of grantees when every principal on the instance could pull it;
    /// reporting it as public would overstate the exposure to the internet.
    /// ACL rows do not change it: they can only ADD reach to a baseline the
    /// whole instance already has.
    #[test]
    fn test_classify_access_scope_internal_is_its_own_state() {
        use crate::models::repository::RepositoryVisibility as V;
        assert_eq!(classify_access_scope(V::Internal, false), "internal");
        assert_eq!(classify_access_scope(V::Internal, true), "internal");
    }

    #[test]
    fn test_target_kind_and_value() {
        let cve = BlastRadiusTarget::Cve("CVE-2021-44228".to_string());
        assert_eq!(cve.kind(), "cve");
        assert_eq!(cve.value(), "CVE-2021-44228");
        let id = Uuid::new_v4();
        let artifact = BlastRadiusTarget::Artifact(id);
        assert_eq!(artifact.kind(), "artifact");
        assert_eq!(artifact.value(), id.to_string());
    }

    // ---- Phase 2 (#2386): accessible-users pure helpers ----

    #[test]
    fn test_is_effectively_everyone_threshold() {
        // 90% boundary is inclusive.
        assert!(is_effectively_everyone(90, 100));
        assert!(is_effectively_everyone(100, 100));
        assert!(!is_effectively_everyone(89, 100));
        // Empty / zero population never collapses.
        assert!(!is_effectively_everyone(0, 0));
        assert!(!is_effectively_everyone(5, 0));
    }

    #[test]
    fn test_classify_exposure_branches() {
        // Public is never enumerated regardless of counts.
        assert_eq!(classify_exposure("public", 1, 100), "everyone");
        // Restricted, small accessible set -> enumerable.
        assert_eq!(classify_exposure("restricted_acl", 3, 100), "enumerable");
        assert_eq!(classify_exposure("restricted_roles", 3, 100), "enumerable");
        // Restricted, ~everyone -> collapse.
        assert_eq!(
            classify_exposure("restricted_roles", 95, 100),
            "effectively-everyone"
        );
    }

    #[test]
    fn test_accessible_users_predicate_shape() {
        let sql = accessible_users_predicate(CVE_AFFECTED_SQL);
        // Role-assignment arm (repo-scoped OR global NULL).
        assert!(sql.contains("role_assignments"), "role arm missing: {sql}");
        assert!(
            sql.contains("ra.repository_id = $1 OR ra.repository_id IS NULL"),
            "role arm scoping missing: {sql}"
        );
        // The shared permissions fragment: project + group + fail-closed.
        assert!(
            sql.contains("p.target_type = 'project'"),
            "project arm: {sql}"
        );
        assert!(
            sql.contains("user_group_members"),
            "group UNION missing: {sql}"
        );
        assert!(
            sql.contains("p.actions <> '{}'"),
            "fail-closed missing: {sql}"
        );
        // Correlated over the outer users scan, not a positional bind.
        assert!(
            sql.contains("p.principal_id = u.id"),
            "correlated user: {sql}"
        );
        // The download anti-join (has-access ONLY).
        assert!(
            sql.contains("NOT EXISTS") && sql.contains("download_statistics"),
            "download anti-join missing: {sql}"
        );
        // The CVE affected-artifact set (hence the anti-join) is repo-scoped to
        // the target repository, not CVE-global.
        assert!(
            sql.contains("a.repository_id = $1"),
            "CVE anti-join must be scoped to the target repository: {sql}"
        );
        // Admin short-circuit.
        assert!(sql.contains("u.is_admin"), "admin arm missing: {sql}");
    }

    // -----------------------------------------------------------------------
    // DB-backed tests — skip cleanly without DATABASE_URL (CI coverage job
    // provides Postgres + migrations).
    // -----------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;

    /// Insert one artifact version into `repo_id`, returning its id.
    async fn seed_artifact_version(pool: &sqlx::PgPool, repo_id: Uuid, version: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, 'blast-radius', $3, 4, $4, 'application/octet-stream', $2) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("blast-radius/{}/{}.bin", version, Uuid::new_v4()))
        .bind(version)
        .bind(format!("{:0>64}", "b"))
        .fetch_one(pool)
        .await
        .expect("insert artifact")
    }

    /// Attach a completed scan result + one finding for `cve_id` to the
    /// artifact, in a single statement.
    async fn seed_cve_finding(pool: &sqlx::PgPool, repo_id: Uuid, artifact_id: Uuid, cve_id: &str) {
        sqlx::query(
            "WITH sr AS ( \
                INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                    findings_count, started_at, completed_at) \
                VALUES ($1, $2, 'dependency', 'completed', 1, NOW(), NOW()) \
                RETURNING id) \
             INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, \
                cve_id, source) \
             SELECT sr.id, $1, 'high', 'blast-radius test finding', $3, 'trivy' FROM sr",
        )
        .bind(artifact_id)
        .bind(repo_id)
        .bind(cve_id)
        .execute(pool)
        .await
        .expect("seed scan finding");
    }

    /// Record one download of `artifact_id` (user `None` = anonymous).
    async fn seed_download(
        pool: &sqlx::PgPool,
        artifact_id: Uuid,
        user_id: Option<Uuid>,
        ip: &str,
    ) {
        sqlx::query(
            "INSERT INTO download_statistics (artifact_id, user_id, ip_address, \
             user_agent, downloaded_at) VALUES ($1, $2, $3, 'blast-test/1.0', NOW())",
        )
        .bind(artifact_id)
        .bind(user_id)
        .bind(ip)
        .execute(pool)
        .await
        .expect("seed download");
    }

    // -----------------------------------------------------------------------
    // Proxy blast radius (#3397)
    // -----------------------------------------------------------------------

    /// Cache one proxy path at `digest` in `repo_id`, returning the catalog id.
    async fn seed_proxy_cache_row(pool: &sqlx::PgPool, repo_id: Uuid, digest: &str) -> Uuid {
        let path = format!("simple/blast/{}.whl", Uuid::new_v4());
        sqlx::query_scalar(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, \
             metadata_key, size_bytes, checksum_sha256) \
             VALUES ($1, $2, $3, $4, 16, $5) RETURNING id",
        )
        .bind(repo_id)
        .bind(&path)
        .bind(format!("proxy-cache/{repo_id}/{path}/__content__"))
        .bind(format!("proxy-cache/{repo_id}/{path}/__cache_meta__.json"))
        .bind(digest)
        .fetch_one(pool)
        .await
        .expect("seed proxy_cache_artifacts")
    }

    /// #4542: proxy pulls stay attributed to their digest after the cache
    /// entry they were served from is purged. Before, the report joined the
    /// statistics rows to the live catalog row, so purging the compromised
    /// object (the remediation) also erased who had pulled it.
    #[tokio::test]
    async fn test_blast_radius_keeps_proxy_pulls_after_the_entry_is_purged_4542() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-4542-{}", &Uuid::new_v4().to_string()[..8]);
        let digest = format!("{:0>64}", Uuid::new_v4().simple());
        let (user1, _n1) = tdh::create_user(&pool).await;
        let (repo, _key, _dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        let cache_id = seed_proxy_cache_row(&pool, repo, &digest).await;
        let (path, storage_key, metadata_key): (String, String, String) = sqlx::query_as(
            "SELECT path, storage_key, metadata_key FROM proxy_cache_artifacts WHERE id = $1",
        )
        .bind(cache_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
            .record_findings(
                &digest,
                "grype",
                &[crate::models::security::ProxyFinding {
                    cve_id: cve.clone(),
                    severity: "critical".to_string(),
                    package_name: Some("werkzeug".to_string()),
                    package_version: Some("0.15.0".to_string()),
                    fixed_version: Some("0.15.3".to_string()),
                    title: None,
                }],
            )
            .await
            .expect("record proxy finding");
        // Two cache-hit serves, recorded the way the serve path records them.
        for user in [Some(user1), None] {
            crate::services::proxy_catalog::record_proxy_download(
                &pool,
                repo,
                &path,
                &storage_key,
                &metadata_key,
                user,
                Some("203.0.113.42"),
                Some("blast/4542"),
            )
            .await
            .expect("record proxy download");
        }

        // Remediation: purge the compromised entry.
        sqlx::query("DELETE FROM proxy_cache_artifacts WHERE id = $1")
            .bind(cache_id)
            .execute(&pool)
            .await
            .unwrap();

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("cve blast radius");
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;

        assert_eq!(
            resp.proxy_exposure.download_count, 2,
            "both pulls of the purged digest stay attributed"
        );
        assert_eq!(resp.proxy_exposure.downloader_user_count, 1);
        assert!(resp.proxy_exposure.anonymous_download_present);
        assert_eq!(resp.proxy_exposure.affected_digest_count, 1);
        assert_eq!(
            resp.proxy_exposure.affected_repo_count, 1,
            "the repository that served the digest is still exposed"
        );
    }

    /// #6648: a pull recorded with no digest of its own, linked to the
    /// placeholder of a fill that never committed (removed since), is
    /// attributed through the catalog row of the path it was served at once
    /// a later fill cached the affected digest there. On main the report
    /// joined `proxy_cache_id` and lost it.
    #[tokio::test]
    async fn test_blast_radius_attributes_a_pull_whose_placeholder_was_removed_6648() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-6648-{}", &Uuid::new_v4().to_string()[..8]);
        let digest = format!("{:0>64}", Uuid::new_v4().simple());
        let (repo, _key, dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        let cache_id = seed_proxy_cache_row(&pool, repo, &digest).await;
        crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
            .record_findings(
                &digest,
                "grype",
                &[crate::models::security::ProxyFinding {
                    cve_id: cve.clone(),
                    severity: "high".to_string(),
                    package_name: Some("werkzeug".to_string()),
                    package_version: Some("0.15.0".to_string()),
                    fixed_version: None,
                    title: None,
                }],
            )
            .await
            .expect("record proxy finding");
        sqlx::query(
            "INSERT INTO proxy_download_statistics (proxy_cache_id, repository_id, path) \
             SELECT $1, repository_id, path FROM proxy_cache_artifacts WHERE id = $2",
        )
        .bind(Uuid::new_v4())
        .bind(cache_id)
        .execute(&pool)
        .await
        .expect("seed a pull of the removed placeholder");

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("cve blast radius");
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(resp.proxy_exposure.download_count, 1);
        assert!(resp.proxy_exposure.anonymous_download_present);
    }

    /// The bug #3397 names, reproduced and then fixed.
    ///
    /// A CVE that exists ONLY in proxy-cached content produces an all-zero
    /// HOSTED summary — correctly, because no `artifacts` row carries it and
    /// none ever can (#1278/#1280). Before this change that zero was the whole
    /// answer, and it reads as "nobody is affected". The proxy block must be
    /// non-zero for the same target, which is what makes the hosted zero safe
    /// to display.
    #[tokio::test]
    async fn test_blast_radius_reports_proxy_exposure_when_hosted_is_zero_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-3397-{}", &Uuid::new_v4().to_string()[..8]);
        let digest = format!("{:0>64}", Uuid::new_v4().simple());
        let (user1, _n1) = tdh::create_user(&pool).await;
        let (repo_a, _ka, dir_a) = tdh::create_repo(&pool, "remote", "pypi").await;
        let (repo_b, _kb, dir_b) = tdh::create_repo(&pool, "remote", "pypi").await;

        // The same bytes cached by two tenants; the CVE is recorded once,
        // against the digest.
        let cache_a = seed_proxy_cache_row(&pool, repo_a, &digest).await;
        let _cache_b = seed_proxy_cache_row(&pool, repo_b, &digest).await;
        crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
            .record_findings(
                &digest,
                "grype",
                &[crate::models::security::ProxyFinding {
                    cve_id: cve.clone(),
                    severity: "critical".to_string(),
                    package_name: Some("werkzeug".to_string()),
                    package_version: Some("0.15.0".to_string()),
                    fixed_version: Some("0.15.3".to_string()),
                    title: None,
                }],
            )
            .await
            .expect("record proxy finding");
        for user in [Some(user1), None] {
            sqlx::query(
                "INSERT INTO proxy_download_statistics (proxy_cache_id, user_id, \
                 ip_address, user_agent) VALUES ($1, $2, '203.0.113.9', 'blast/1.0')",
            )
            .bind(cache_a)
            .bind(user)
            .execute(&pool)
            .await
            .expect("seed proxy download");
        }

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("cve blast radius");

        // The hosted half is structurally zero — that is correct, and is
        // exactly why it must not be the whole answer.
        assert_eq!(resp.summary.affected_artifact_count, 0);
        assert_eq!(resp.summary.total_download_count, 0);

        assert_eq!(resp.proxy_exposure.coverage, PROXY_COVERAGE_INCLUDED);
        assert_eq!(resp.proxy_exposure.affected_digest_count, 1);
        assert_eq!(
            resp.proxy_exposure.affected_repo_count, 2,
            "both tenants caching the digest are exposed"
        );
        assert_eq!(resp.proxy_exposure.download_count, 2);
        assert_eq!(resp.proxy_exposure.downloader_user_count, 1);
        assert!(resp.proxy_exposure.anonymous_download_present);

        // A future-only window zeroes the DOWNLOAD side but must not drop the
        // cached-but-unpulled digests: the window lives on the LEFT JOIN, and
        // moving it into a WHERE would silently undercount exposure to zero.
        let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let windowed = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery {
                from: Some(future),
                ..Default::default()
            },
        )
        .await
        .expect("windowed");
        assert_eq!(windowed.proxy_exposure.download_count, 0);
        // Zero downloads must not report an anonymous one. On an unmatched
        // LEFT JOIN row every `pd` column is NULL, so a bare
        // `bool_or(pd.user_id IS NULL)` claims an anonymous pull of a digest
        // nobody pulled — a fabricated exposure event in a security report.
        assert!(!windowed.proxy_exposure.anonymous_download_present);
        assert_eq!(
            windowed.proxy_exposure.affected_digest_count, 1,
            "a cached digest is exposure whether or not it was pulled in the window"
        );

        // An artifact target names hosted content by construction, so the
        // proxy block reports `not_applicable` rather than a zero that would
        // read as "searched, nothing found".
        let hosted_only = blast_radius_core(
            &pool,
            BlastRadiusTarget::Artifact(Uuid::new_v4()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("artifact blast radius");
        assert_eq!(
            hosted_only.proxy_exposure.coverage,
            PROXY_COVERAGE_NOT_APPLICABLE
        );
        assert_eq!(hosted_only.proxy_exposure.affected_digest_count, 0);

        // An unknown CVE is `included` with zeros: searched, nothing found.
        let unknown = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve("CVE-0000-00000".to_string()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("unknown cve");
        assert_eq!(unknown.proxy_exposure.coverage, PROXY_COVERAGE_INCLUDED);
        assert_eq!(unknown.proxy_exposure.affected_digest_count, 0);

        let _ = sqlx::query("DELETE FROM proxy_scan_findings WHERE checksum_sha256 = $1")
            .bind(&digest)
            .execute(&pool)
            .await;
        tdh::cleanup_member_repo(&pool, repo_a, &dir_a).await;
        tdh::cleanup_member_repo(&pool, repo_b, &dir_b).await;
        tdh::cleanup(&pool, repo_a, user1).await;
    }

    #[tokio::test]
    async fn test_blast_radius_core_aggregates_and_paginates_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-2364-{}", &Uuid::new_v4().to_string()[..8]);
        let (user1, name1) = tdh::create_user(&pool).await;
        let (user2, _name2) = tdh::create_user(&pool).await;
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        // The same CVE flags TWO versions of the artifact.
        let v1 = seed_artifact_version(&pool, repo_id, "1.0.0").await;
        let v2 = seed_artifact_version(&pool, repo_id, "1.1.0").await;
        seed_cve_finding(&pool, repo_id, v1, &cve).await;
        seed_cve_finding(&pool, repo_id, v2, &cve).await;
        // user1 pulls v1 twice from two IPs, user2 pulls v2 once, plus one
        // anonymous pull of v1.
        seed_download(&pool, v1, Some(user1), "203.0.113.20").await;
        seed_download(&pool, v1, Some(user1), "203.0.113.21").await;
        seed_download(&pool, v2, Some(user2), "203.0.113.22").await;
        seed_download(&pool, v1, None, "203.0.113.23").await;

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("cve blast radius");
        assert_eq!(resp.target.kind, "cve");
        assert_eq!(resp.target.value, cve);
        assert_eq!(resp.summary.affected_artifact_count, 2);
        assert_eq!(resp.summary.affected_repo_count, 1);
        assert_eq!(resp.summary.downloader_user_count, 2);
        assert!(resp.summary.anonymous_download_present);
        assert_eq!(resp.summary.distinct_ip_count, 4);
        assert_eq!(resp.summary.total_download_count, 4);
        // Distinct principals: user1, user2, anonymous.
        assert_eq!(resp.total_downloaders, 3);
        assert_eq!(resp.downloaders.len(), 3);
        let u1 = resp
            .downloaders
            .iter()
            .find(|d| d.user_id == Some(user1))
            .expect("user1 row");
        assert_eq!(u1.username.as_deref(), Some(name1.as_str()));
        assert_eq!(u1.download_count, 2);
        assert_eq!(u1.distinct_ip_count, 2);
        assert_eq!(u1.ip_addresses.len(), 2);
        assert!(u1.first_download <= u1.last_download);
        let anon = resp
            .downloaders
            .iter()
            .find(|d| d.user_id.is_none())
            .expect("anonymous row");
        assert_eq!(anon.username, None);
        assert_eq!(anon.download_count, 1);
        // Private repo without ACL rows -> restricted_roles.
        assert_eq!(resp.affected_repos.len(), 1);
        assert_eq!(resp.affected_repos[0].repository_id, repo_id);
        assert_eq!(resp.affected_repos[0].access_scope, "restricted_roles");
        // Both downloaded versions are named, with their own attribution.
        assert_eq!(resp.total_affected_artifacts, 2);
        assert_eq!(resp.affected_artifacts.len(), 2);
        assert_eq!(resp.artifact_page, 1);
        assert_eq!(resp.artifact_per_page, 20);
        let art_v1 = resp
            .affected_artifacts
            .iter()
            .find(|a| a.artifact_id == v1)
            .expect("v1 in affected_artifacts");
        assert_eq!(art_v1.version.as_deref(), Some("1.0.0"));
        assert_eq!(art_v1.download_count, 3);
        assert_eq!(art_v1.downloader_user_count, 1);
        assert!(art_v1.anonymous_download_present);
        assert_eq!(art_v1.downloader_usernames, vec![name1.clone()]);
        assert_eq!(art_v1.repository_key, resp.affected_repos[0].repository_key);
        let art_v2 = resp
            .affected_artifacts
            .iter()
            .find(|a| a.artifact_id == v2)
            .expect("v2 in affected_artifacts");
        assert_eq!(art_v2.download_count, 1);
        assert_eq!(art_v2.downloader_user_count, 1);
        assert!(!art_v2.anonymous_download_present);

        // per_page=1 -> one row per page, total unchanged.
        let paged = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery {
                page: Some(2),
                per_page: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("paged blast radius");
        assert_eq!(paged.total_downloaders, 3);
        assert_eq!(paged.downloaders.len(), 1);
        assert_eq!(paged.page, 2);
        assert_eq!(paged.per_page, 1);

        // A future-only window sees no downloads, but the affected repos are
        // still listed (exposure exists before the first pull).
        let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let windowed = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery {
                from: Some(future),
                ..Default::default()
            },
        )
        .await
        .expect("windowed blast radius");
        assert_eq!(windowed.total_downloaders, 0);
        assert_eq!(windowed.summary.total_download_count, 0);
        assert!(!windowed.summary.anonymous_download_present);
        assert_eq!(windowed.affected_repos.len(), 1);
        assert!(windowed.affected_artifacts.is_empty());
        assert_eq!(windowed.total_affected_artifacts, 0);

        // Artifact scope: only v1's downloads (user1 x2 + anonymous).
        let scoped = blast_radius_core(
            &pool,
            BlastRadiusTarget::Artifact(v1),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("artifact blast radius");
        assert_eq!(scoped.target.kind, "artifact");
        assert_eq!(scoped.summary.affected_artifact_count, 1);
        assert_eq!(scoped.summary.total_download_count, 3);
        assert_eq!(scoped.total_downloaders, 2);
        assert_eq!(scoped.total_affected_artifacts, 1);
        assert_eq!(scoped.affected_artifacts.len(), 1);
        assert_eq!(scoped.affected_artifacts[0].artifact_id, v1);

        // Malformed time bound -> validation error.
        let err = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve),
            &BlastRadiusQuery {
                from: Some("yesterday".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));

        tdh::cleanup(&pool, repo_id, user1).await;
        tdh::cleanup_user(&pool, user2).await;
    }

    /// #5494: the blast-radius report must name the affected artifacts that
    /// were downloaded, filterable by repository / downloading user and
    /// sortable, rather than only showing repositories and downloaders.
    /// Driven through the HTTP route so the JSON contract itself is asserted.
    #[tokio::test]
    async fn test_blast_radius_report_includes_affected_artifacts_5494_db() {
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-5494-{}", &Uuid::new_v4().to_string()[..8]);
        let (user1, name1) = tdh::create_user(&pool).await;
        let (user2, name2) = tdh::create_user(&pool).await;
        let (repo_a, key_a, dir_a) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, key_b, dir_b) = tdh::create_repo(&pool, "local", "generic").await;

        let a_v1 = seed_artifact_version(&pool, repo_a, "1.0.0").await;
        let a_v2 = seed_artifact_version(&pool, repo_a, "2.0.0").await;
        let b_v1 = seed_artifact_version(&pool, repo_b, "1.0.0").await;
        let undownloaded = seed_artifact_version(&pool, repo_b, "9.9.9").await;
        for (repo, art) in [
            (repo_a, a_v1),
            (repo_a, a_v2),
            (repo_b, b_v1),
            (repo_b, undownloaded),
        ] {
            seed_cve_finding(&pool, repo, art, &cve).await;
        }
        // a_v1: user1 x2 + anonymous; a_v2: user2; b_v1: user1; 9.9.9: none.
        seed_download(&pool, a_v1, Some(user1), "203.0.113.40").await;
        seed_download(&pool, a_v1, Some(user1), "203.0.113.41").await;
        seed_download(&pool, a_v1, None, "203.0.113.42").await;
        seed_download(&pool, a_v2, Some(user2), "203.0.113.43").await;
        seed_download(&pool, b_v1, Some(user1), "203.0.113.44").await;

        let mut admin = tdh::make_auth(user1, &name1);
        admin.is_admin = true;
        let app =
            tdh::router_with_auth_ext(router(), tdh::build_state(pool.clone(), "/tmp"), admin);
        let fetch = |qs: String| {
            let app = app.clone();
            let cve = cve.clone();
            async move {
                let (status, body) =
                    tdh::send(app, tdh::get(format!("/cve/{cve}/blast-radius{qs}"))).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "body: {}",
                    String::from_utf8_lossy(&body)
                );
                serde_json::from_slice::<serde_json::Value>(&body).expect("json body")
            }
        };

        let report = fetch(String::new()).await;
        assert_eq!(report["summary"]["ambiguous_download_count"], 0);
        assert_eq!(report["summary"]["affected_artifact_count"], 3);
        assert_eq!(report["total_affected_artifacts"], 3);
        assert_eq!(report["artifact_page"], 1);
        assert_eq!(report["artifact_per_page"], 20);
        let items = report["affected_artifacts"]
            .as_array()
            .expect("affected_artifacts array");
        assert_eq!(items.len(), 3, "only downloaded affected artifacts appear");
        assert!(
            !items.iter().any(|i| i["version"] == "9.9.9"),
            "an affected but undownloaded artifact is not in the downloaded list"
        );
        // Default `repository` order is (repository_key, name, version, path).
        let keys: Vec<(&str, &str)> = items
            .iter()
            .map(|i| {
                (
                    i["repository_key"].as_str().unwrap(),
                    i["version"].as_str().unwrap(),
                )
            })
            .collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);
        let find = |items: &[serde_json::Value], key: &str, version: &str| {
            items
                .iter()
                .find(|i| i["repository_key"] == key && i["version"] == version)
                .expect("affected artifact row")
                .clone()
        };
        let row_a1 = find(items, &key_a, "1.0.0");
        assert_eq!(row_a1["artifact_id"], a_v1.to_string());
        assert_eq!(row_a1["repository_id"], repo_a.to_string());
        assert_eq!(row_a1["name"], "blast-radius");
        assert!(row_a1["path"].as_str().unwrap().contains("1.0.0"));
        assert_eq!(row_a1["download_count"], 3);
        assert_eq!(row_a1["ambiguous_download_count"], 0);
        assert_eq!(row_a1["attribution_ambiguous"], false);
        assert_eq!(row_a1["downloader_user_count"], 1);
        assert_eq!(row_a1["anonymous_download_present"], true);
        assert_eq!(row_a1["downloader_usernames"], serde_json::json!([name1]));
        assert!(row_a1["first_download"].is_string());
        assert!(row_a1["last_download"].is_string());
        assert_eq!(find(items, &key_a, "2.0.0")["download_count"], 1);
        assert_eq!(
            find(items, &key_a, "2.0.0")["downloader_usernames"],
            serde_json::json!([name2])
        );
        assert_eq!(find(items, &key_b, "1.0.0")["download_count"], 1);

        // Filter by repository.
        let by_repo = fetch(format!("?repository_id={repo_a}")).await;
        assert_eq!(by_repo["total_affected_artifacts"], 2);
        assert_eq!(by_repo["affected_artifacts"].as_array().unwrap().len(), 2);
        assert!(by_repo["affected_artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["repository_key"] == key_a));
        // The target-wide summary, repos and downloaders are unchanged.
        assert_eq!(by_repo["summary"]["affected_artifact_count"], 3);
        assert_eq!(by_repo["affected_repos"].as_array().unwrap().len(), 2);

        // Filter by downloading user: only their downloads are attributed.
        let by_user = fetch(format!("?user_id={user1}")).await;
        assert_eq!(by_user["total_affected_artifacts"], 2);
        let user_items = by_user["affected_artifacts"].as_array().unwrap();
        assert_eq!(find(user_items, &key_a, "1.0.0")["download_count"], 2);
        assert_eq!(
            find(user_items, &key_a, "1.0.0")["downloader_user_count"],
            1
        );
        assert_eq!(
            find(user_items, &key_a, "1.0.0")["anonymous_download_present"],
            false
        );
        assert_eq!(
            find(user_items, &key_a, "1.0.0")["downloader_usernames"],
            serde_json::json!([name1])
        );
        assert_eq!(find(user_items, &key_b, "1.0.0")["download_count"], 1);
        assert_eq!(by_user["summary"]["total_download_count"], 5);

        // Both filters combine.
        let both = fetch(format!("?repository_id={repo_a}&user_id={user1}")).await;
        assert_eq!(both["total_affected_artifacts"], 1);
        assert_eq!(both["affected_artifacts"][0]["version"], "1.0.0");
        assert_eq!(both["affected_artifacts"][0]["download_count"], 2);

        // Sort and paginate the affected-artifacts list independently of
        // `downloaders` (`page` / `per_page`).
        let sorted_downloads = fetch("?sort_by=downloads&sort_order=desc".into()).await;
        let counts: Vec<i64> = sorted_downloads["affected_artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["download_count"].as_i64().unwrap())
            .collect();
        assert_eq!(counts, vec![3, 1, 1]);
        let paged = fetch(
            "?sort_by=downloads&sort_order=desc&artifact_page=2&artifact_per_page=1&per_page=5"
                .into(),
        )
        .await;
        assert_eq!(paged["total_affected_artifacts"], 3);
        assert_eq!(paged["artifact_page"], 2);
        assert_eq!(paged["artifact_per_page"], 1);
        assert_eq!(paged["downloaders"].as_array().unwrap().len(), 3);
        assert_eq!(paged["affected_artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(paged["affected_artifacts"][0]["download_count"], 1);

        // The download window applies to the list, while exposure stays.
        let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let windowed = fetch(format!("?from={}", urlencoding::encode(&future))).await;
        assert_eq!(windowed["total_affected_artifacts"], 0);
        assert!(windowed["affected_artifacts"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(windowed["affected_repos"].as_array().unwrap().len(), 2);

        // Invalid sort values are rejected rather than silently ignored.
        let (status, _) = tdh::send(
            app.clone(),
            tdh::get(format!("/cve/{cve}/blast-radius?sort_by=nope")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = tdh::send(
            app.clone(),
            tdh::get(format!("/cve/{cve}/blast-radius?sort_order=up")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // The artifact-target endpoint reports the same shape for one artifact.
        let (status, body) =
            tdh::send(app, tdh::get(format!("/artifact/{a_v1}/blast-radius"))).await;
        assert_eq!(status, StatusCode::OK);
        let single: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(single["total_affected_artifacts"], 1);
        assert_eq!(
            single["affected_artifacts"][0]["artifact_id"],
            a_v1.to_string()
        );
        assert_eq!(single["affected_artifacts"][0]["download_count"], 3);

        tdh::cleanup(&pool, repo_a, user1).await;
        tdh::cleanup(&pool, repo_b, user2).await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// #5494 / #7557 review: a versioned Generic path keeps the artifact row
    /// id across revisions. A download of clean revision A must not be
    /// attributed to a CVE found only in revision B when nobody pulled B.
    #[tokio::test]
    async fn test_blast_radius_does_not_attribute_a_download_to_a_later_revision_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-5494-REV-{}", &Uuid::new_v4().to_string()[..8]);
        let (user, _name) = tdh::create_user(&pool).await;
        let (repo, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .expect("enable versioning");
        let path = "versioned/blast.bin";
        let clean: String = "a".repeat(64);
        let vulnerable: String = "b".repeat(64);

        let artifact = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, created_at, updated_at) \
             VALUES ($1, $2, 'blast', '1.0.0', 4, $3, 'application/octet-stream', $2, \
                     NOW() - INTERVAL '20 seconds', NOW() - INTERVAL '20 seconds') \
             RETURNING id",
        )
        .bind(repo)
        .bind(path)
        .bind(&clean)
        .fetch_one(&pool)
        .await
        .expect("seed clean revision HEAD");
        sqlx::query(
            "INSERT INTO artifact_versions (repository_id, path, revision, name, size_bytes, \
             checksum_sha256, content_type, storage_key, created_at) \
             VALUES ($1, $2, 1, 'blast', 4, $3, 'application/octet-stream', $2, \
                     NOW() - INTERVAL '20 seconds')",
        )
        .bind(repo)
        .bind(path)
        .bind(&clean)
        .execute(&pool)
        .await
        .expect("seed revision 1");
        seed_download(&pool, artifact, Some(user), "203.0.113.60").await;
        sqlx::query(
            "UPDATE download_statistics SET downloaded_at = NOW() - INTERVAL '10 seconds' \
                     WHERE artifact_id = $1",
        )
        .bind(artifact)
        .execute(&pool)
        .await
        .expect("place download between revisions");

        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2, updated_at = NOW() WHERE id = $1")
            .bind(artifact)
            .bind(&vulnerable)
            .execute(&pool)
            .await
            .expect("replace HEAD with vulnerable revision");
        sqlx::query(
            "INSERT INTO artifact_versions (repository_id, path, revision, name, size_bytes, \
             checksum_sha256, content_type, storage_key, created_at) \
             VALUES ($1, $2, 2, 'blast', 4, $3, 'application/octet-stream', $2, NOW())",
        )
        .bind(repo)
        .bind(path)
        .bind(&vulnerable)
        .execute(&pool)
        .await
        .expect("seed revision 2");
        seed_cve_finding(&pool, repo, artifact, &cve).await;

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("cve blast radius");
        assert_eq!(resp.summary.affected_artifact_count, 0);
        assert_eq!(resp.summary.total_download_count, 0);
        assert_eq!(resp.summary.ambiguous_download_count, 0);
        assert_eq!(resp.total_downloaders, 0);
        assert_eq!(resp.total_affected_artifacts, 0);
        assert!(resp.affected_artifacts.is_empty());

        tdh::cleanup_member_repo(&pool, repo, &dir).await;
        tdh::cleanup_user(&pool, user).await;
    }

    /// #5494 / #7557 review: without revision history a pre-overwrite download
    /// cannot be correlated with the bytes carrying the finding. Keep it in the
    /// over-approximated counts but mark the attribution ambiguous explicitly.
    #[tokio::test]
    async fn test_blast_radius_marks_ambiguous_attribution_after_overwrite_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-5494-AMB-{}", &Uuid::new_v4().to_string()[..8]);
        let (user, _name) = tdh::create_user(&pool).await;
        let (repo, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        let clean: String = "a".repeat(64);
        let vulnerable: String = "b".repeat(64);

        let artifact = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, created_at, updated_at) \
             VALUES ($1, 'mutable/blast.bin', 'blast', '1.0.0', 4, $2, \
                     'application/octet-stream', 'mutable/blast.bin', \
                     NOW() - INTERVAL '20 seconds', NOW() - INTERVAL '20 seconds') \
             RETURNING id",
        )
        .bind(repo)
        .bind(&clean)
        .fetch_one(&pool)
        .await
        .expect("seed clean bytes");
        seed_download(&pool, artifact, Some(user), "203.0.113.61").await;
        sqlx::query(
            "UPDATE download_statistics SET downloaded_at = NOW() - INTERVAL '10 seconds' \
                     WHERE artifact_id = $1",
        )
        .bind(artifact)
        .execute(&pool)
        .await
        .expect("place download before overwrite");
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2, updated_at = NOW() WHERE id = $1")
            .bind(artifact)
            .bind(&vulnerable)
            .execute(&pool)
            .await
            .expect("overwrite bytes");
        seed_cve_finding(&pool, repo, artifact, &cve).await;

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("cve blast radius");
        assert_eq!(resp.summary.total_download_count, 1);
        assert_eq!(resp.summary.ambiguous_download_count, 1);
        assert_eq!(resp.total_downloaders, 1);
        assert_eq!(resp.total_affected_artifacts, 1);
        let item = &resp.affected_artifacts[0];
        assert_eq!(item.artifact_id, artifact);
        assert_eq!(item.download_count, 1);
        assert_eq!(item.ambiguous_download_count, 1);
        assert!(item.attribution_ambiguous);

        tdh::cleanup_member_repo(&pool, repo, &dir).await;
        tdh::cleanup_user(&pool, user).await;
    }

    /// #5494 review: `sort_order=desc` must reverse multi-column repository
    /// and name sorts across every key, verified through one-row pages.
    #[tokio::test]
    async fn test_blast_radius_affected_artifacts_sort_direction_pages_db() {
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-5494-SORT-{}", &Uuid::new_v4().to_string()[..8]);
        let (user, name) = tdh::create_user(&pool).await;
        let (repo_a, key_a, dir_a) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, key_b, dir_b) = tdh::create_repo(&pool, "local", "generic").await;
        let art_a = seed_artifact_version(&pool, repo_a, "1.0.0").await;
        let art_b = seed_artifact_version(&pool, repo_b, "1.0.0").await;
        // Align name order with repository key order so ASC and DESC both
        // reverse the full multi-column key; appending DESC to the last column
        // only would return the same order in both directions.
        let (first, second) = if key_a < key_b {
            (art_a, art_b)
        } else {
            (art_b, art_a)
        };
        sqlx::query("UPDATE artifacts SET name = 'alpha' WHERE id = $1")
            .bind(first)
            .execute(&pool)
            .await
            .expect("name first artifact");
        sqlx::query("UPDATE artifacts SET name = 'zulu' WHERE id = $1")
            .bind(second)
            .execute(&pool)
            .await
            .expect("name second artifact");
        seed_cve_finding(&pool, repo_a, art_a, &cve).await;
        seed_cve_finding(&pool, repo_b, art_b, &cve).await;
        seed_download(&pool, art_a, Some(user), "203.0.113.50").await;
        seed_download(&pool, art_b, Some(user), "203.0.113.51").await;

        let mut admin = tdh::make_auth(user, &name);
        admin.is_admin = true;
        let app =
            tdh::router_with_auth_ext(router(), tdh::build_state(pool.clone(), "/tmp"), admin);

        for sort_by in ["repository", "name"] {
            for (sort_order, reverse) in [("asc", false), ("desc", true)] {
                let mut got = Vec::new();
                for page in 1..=2 {
                    let qs = format!(
                        "?sort_by={sort_by}&sort_order={sort_order}\
                         &artifact_page={page}&artifact_per_page=1"
                    );
                    let (status, body) = tdh::send(
                        app.clone(),
                        tdh::get(format!("/cve/{cve}/blast-radius{qs}")),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK);
                    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(report["total_affected_artifacts"], 2);
                    let items = report["affected_artifacts"].as_array().unwrap();
                    assert_eq!(items.len(), 1);
                    got.push((
                        items[0]["repository_key"].as_str().unwrap().to_string(),
                        items[0]["name"].as_str().unwrap().to_string(),
                    ));
                }
                let mut expected = vec![
                    (
                        key_a.clone(),
                        if art_a == first { "alpha" } else { "zulu" }.to_string(),
                    ),
                    (
                        key_b.clone(),
                        if art_b == first { "alpha" } else { "zulu" }.to_string(),
                    ),
                ];
                expected.sort();
                if reverse {
                    expected.reverse();
                }
                assert_eq!(got, expected, "{sort_by} {sort_order} across one-row pages");
            }
        }

        tdh::cleanup(&pool, repo_a, user).await;
        tdh::cleanup(&pool, repo_b, user).await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// #6794: downloads written by one INSERT share `downloaded_at`, so the
    /// downloader pages need a unique last sort key not to overlap.
    #[tokio::test]
    async fn test_blast_radius_downloader_pages_are_disjoint_6794_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-2364-{}", &Uuid::new_v4().to_string()[..8]);
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let art = seed_artifact_version(&pool, repo_id, "1.0.0").await;
        seed_cve_finding(&pool, repo_id, art, &cve).await;
        let mut users = Vec::new();
        for _ in 0..30 {
            users.push(tdh::create_user(&pool).await.0);
        }
        sqlx::query(
            "INSERT INTO download_statistics (artifact_id, user_id, ip_address, \
             user_agent, downloaded_at) \
             SELECT $1, u, '203.0.113.30', 'blast-test/1.0', NOW() FROM UNNEST($2::uuid[]) AS u",
        )
        .bind(art)
        .bind(&users)
        .execute(&pool)
        .await
        .expect("seed 30 downloads");

        let mut pages = Vec::new();
        for page in 1..=5 {
            pages.push(
                blast_radius_core(
                    &pool,
                    BlastRadiusTarget::Cve(cve.clone()),
                    &BlastRadiusQuery {
                        page: Some(page),
                        per_page: Some(7),
                        ..Default::default()
                    },
                )
                .await,
            );
        }

        let _ = sqlx::query("DELETE FROM download_statistics WHERE artifact_id = $1")
            .bind(art)
            .execute(&pool)
            .await;
        for user in &users[1..] {
            tdh::cleanup_user(&pool, *user).await;
        }
        tdh::cleanup(&pool, repo_id, users[0]).await;

        let mut seen = std::collections::HashSet::new();
        for page in pages {
            let page = page.expect("paged blast radius");
            assert_eq!(page.total_downloaders, 30);
            for d in page.downloaders {
                assert!(
                    seen.insert(d.user_id),
                    "downloader {:?} on two pages",
                    d.user_id
                );
            }
        }
        assert_eq!(seen.len(), 30, "every downloader comes back exactly once");
    }

    #[tokio::test]
    async fn test_blast_radius_access_scope_classification_db() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-2364-{}", &Uuid::new_v4().to_string()[..8]);
        let (user_id, _name) = tdh::create_user(&pool).await;
        // Public repo.
        let (repo_pub, key_pub, _d1) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(repo_pub)
            .execute(&pool)
            .await
            .expect("mark public");
        // Private repo with an explicit ACL row.
        let (repo_acl, key_acl, _d2) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query(
            "INSERT INTO permissions (principal_type, principal_id, target_type, \
             target_id, actions) VALUES ('user', $1, 'repository', $2, '{read}')",
        )
        .bind(user_id)
        .bind(repo_acl)
        .execute(&pool)
        .await
        .expect("seed acl");

        for repo_id in [repo_pub, repo_acl] {
            let artifact = seed_artifact_version(&pool, repo_id, "2.0.0").await;
            seed_cve_finding(&pool, repo_id, artifact, &cve).await;
        }

        let resp = blast_radius_core(
            &pool,
            BlastRadiusTarget::Cve(cve),
            &BlastRadiusQuery::default(),
        )
        .await
        .expect("blast radius");
        let scope_of = |key: &str| {
            resp.affected_repos
                .iter()
                .find(|r| r.repository_key == key)
                .map(|r| r.access_scope.clone())
        };
        assert_eq!(scope_of(&key_pub).as_deref(), Some("public"));
        assert_eq!(scope_of(&key_acl).as_deref(), Some("restricted_acl"));

        let _ = sqlx::query("DELETE FROM permissions WHERE target_id = $1")
            .bind(repo_acl)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_pub, user_id).await;
        // cleanup() also deletes the user; repo_acl needs its own pass.
        for q in [
            "DELETE FROM artifacts WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(q))
                .bind(repo_acl)
                .execute(&pool)
                .await;
        }
    }

    #[tokio::test]
    async fn test_blast_radius_admin_only_router_db() {
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // Non-admin caller -> 403 (handler defense-in-depth, independent of
        // the /admin admin_middleware which is not mounted in this router).
        let non_admin = tdh::make_auth(user_id, &username);
        let app = tdh::router_with_auth_ext(router(), state.clone(), non_admin);
        let (status, _) = tdh::send(app, tdh::get("/cve/CVE-2021-44228/blast-radius".into())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Admin caller -> 200 with an empty, well-formed report.
        let mut admin = tdh::make_auth(user_id, &username);
        admin.is_admin = true;
        let app = tdh::router_with_auth_ext(router(), state.clone(), admin.clone());
        let (status, body) =
            tdh::send(app, tdh::get("/cve/CVE-2021-44228/blast-radius".into())).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "admin blast radius; body: {}",
            String::from_utf8_lossy(&body)
        );
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(v["target"]["kind"], "cve");
        assert_eq!(v["total_downloaders"], 0);
        assert_eq!(v["summary"]["anonymous_download_present"], false);

        // Artifact route parses its UUID path segment.
        let app = tdh::router_with_auth_ext(router(), state, admin);
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/artifact/{}/blast-radius", Uuid::new_v4())),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        tdh::cleanup_user(&pool, user_id).await;
    }

    // -----------------------------------------------------------------------
    // Phase 2 (#2386): accessible-but-not-downloaded enumeration.
    // -----------------------------------------------------------------------

    async fn seed_group_grant(pool: &sqlx::PgPool, repo_id: Uuid, member: Uuid) -> Uuid {
        let group_id = Uuid::new_v4();
        sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
            .bind(group_id)
            .bind(format!("ph-grp-{group_id}"))
            .execute(pool)
            .await
            .expect("insert group");
        sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(member)
            .bind(group_id)
            .execute(pool)
            .await
            .expect("insert group member");
        sqlx::query(
            "INSERT INTO permissions (principal_type, principal_id, target_type, \
             target_id, actions) VALUES ('group', $1, 'repository', $2, '{read}')",
        )
        .bind(group_id)
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("insert group grant");
        group_id
    }

    #[tokio::test]
    async fn test_accessible_users_enumeration_db() {
        use crate::services::repository_service::RepositoryService;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-2386-{}", &Uuid::new_v4().to_string()[..8]);
        // Restricted repo (private; create_repo defaults is_public = false) with
        // an explicit ACL row -> restricted_acl.
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let artifact = seed_artifact_version(&pool, repo_id, "1.0.0").await;
        seed_cve_finding(&pool, repo_id, artifact, &cve).await;

        // Principals with read access via each distinct grant path.
        let (u_direct, _n) = tdh::create_user(&pool).await;
        tdh::grant_repo_actions(&pool, repo_id, u_direct, &["read"]).await; // permission
        let (u_group, _n) = tdh::create_user(&pool).await;
        let group_id = seed_group_grant(&pool, repo_id, u_group).await; // permission (group)
        let (u_role, _n) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, u_role).await; // role (repo-scoped)
        let (u_global, _n) = tdh::create_user(&pool).await;
        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id, repository_id) \
             SELECT $1, r.id, NULL FROM roles r WHERE r.name = 'reader'",
        )
        .bind(u_global)
        .execute(&pool)
        .await
        .expect("global role"); // role (global NULL)
        let (u_admin, _n) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(u_admin)
            .execute(&pool)
            .await
            .expect("mark admin"); // admin
                                   // Downloader: has access AND downloaded an affected artifact -> excluded.
        let (u_dl, _n) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, u_dl).await;
        seed_download(&pool, artifact, Some(u_dl), "203.0.113.9").await;
        // No access at all -> excluded.
        let (u_none, _n) = tdh::create_user(&pool).await;

        let resp = accessible_users_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            repo_id,
            CVE_AFFECTED_SQL,
            &AccessibleUsersQuery {
                repository_id: Some(repo_id),
                per_page: Some(100),
                ..Default::default()
            },
        )
        .await
        .expect("accessible users");

        assert_eq!(resp.exposure, "enumerable");
        assert_eq!(resp.repository.access_scope, "restricted_acl");
        let via_of = |uid: Uuid| -> Option<String> {
            resp.accessible_not_downloaded
                .iter()
                .find(|a| a.user_id == uid)
                .map(|a| a.via.clone())
        };
        assert_eq!(via_of(u_direct).as_deref(), Some("permission"));
        assert_eq!(via_of(u_group).as_deref(), Some("permission"));
        assert_eq!(via_of(u_role).as_deref(), Some("role"));
        assert_eq!(via_of(u_global).as_deref(), Some("role"));
        assert_eq!(via_of(u_admin).as_deref(), Some("admin"));
        // Downloader and no-access are excluded.
        assert_eq!(via_of(u_dl), None, "downloader must be excluded");
        assert_eq!(via_of(u_none), None, "no-access user must be excluded");
        // reason is always has-access.
        assert!(resp
            .accessible_not_downloaded
            .iter()
            .all(|a| a.reason == "has-access"));

        // Predicate parity: every enumerated NON-admin user is actually granted
        // access by the shared REST read predicate (superset B). Admins are the
        // documented exception (user_can_access_repo bypasses is_admin).
        let repo_svc = RepositoryService::new(pool.clone());
        for a in &resp.accessible_not_downloaded {
            if a.via == "admin" {
                continue;
            }
            assert!(
                repo_svc
                    .user_can_access_repo(
                        repo_id,
                        a.user_id,
                        // TENANT-GATE-ONLY (#3331): pins the tenant predicate itself, which is what
                        // this test was written to assert; the read-action narrowing has its own tests.
                        crate::services::repository_service::RepoAccess::TenantOnly
                    )
                    .await
                    .expect("parity check"),
                "enumerated user {} must pass user_can_access_repo",
                a.user_id
            );
        }

        // Pagination: page 1 and page 2 with per_page=2 are disjoint and bounded.
        let total = resp.total.expect("enumerable total");
        assert!(
            total >= 5,
            "at least the 5 seeded accessible users: {total}"
        );
        let p1 = accessible_users_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            repo_id,
            CVE_AFFECTED_SQL,
            &AccessibleUsersQuery {
                repository_id: Some(repo_id),
                page: Some(1),
                per_page: Some(2),
            },
        )
        .await
        .expect("page 1");
        assert_eq!(p1.accessible_not_downloaded.len(), 2);
        assert_eq!(p1.total, Some(total));
        let p2 = accessible_users_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            repo_id,
            CVE_AFFECTED_SQL,
            &AccessibleUsersQuery {
                repository_id: Some(repo_id),
                page: Some(2),
                per_page: Some(2),
            },
        )
        .await
        .expect("page 2");
        let p1_ids: std::collections::HashSet<_> = p1
            .accessible_not_downloaded
            .iter()
            .map(|a| a.user_id)
            .collect();
        assert!(
            p2.accessible_not_downloaded
                .iter()
                .all(|a| !p1_ids.contains(&a.user_id)),
            "pages must be disjoint"
        );

        // A public repo target -> exposure everyone, empty list, total null.
        let (repo_pub, _kp, _dp) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(repo_pub)
            .execute(&pool)
            .await
            .expect("mark public");
        let art_pub = seed_artifact_version(&pool, repo_pub, "1.0.0").await;
        seed_cve_finding(&pool, repo_pub, art_pub, &cve).await;
        let pub_resp = accessible_users_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            repo_pub,
            CVE_AFFECTED_SQL,
            &AccessibleUsersQuery {
                repository_id: Some(repo_pub),
                ..Default::default()
            },
        )
        .await
        .expect("public accessible users");
        assert_eq!(pub_resp.exposure, "everyone");
        assert!(pub_resp.accessible_not_downloaded.is_empty());
        assert_eq!(pub_resp.total, None);

        // Cleanup.
        let _ = sqlx::query("DELETE FROM permissions WHERE target_id = $1 OR principal_id = $2")
            .bind(repo_id)
            .bind(group_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&pool)
            .await;
        for repo in [repo_id, repo_pub] {
            for q in [
                "DELETE FROM scan_findings WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
                "DELETE FROM scan_results WHERE repository_id = $1",
                "DELETE FROM download_statistics WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
                "DELETE FROM role_assignments WHERE repository_id = $1",
                "DELETE FROM artifacts WHERE repository_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(q)).bind(repo).execute(&pool).await;
            }
        }
        for u in [u_direct, u_group, u_role, u_global, u_admin, u_dl, u_none] {
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(u)
                .execute(&pool)
                .await;
            tdh::cleanup_user(&pool, u).await;
        }
    }

    #[tokio::test]
    async fn test_accessible_users_cve_antijoin_is_repo_scoped_db() {
        // Regression: the CVE download anti-join must be scoped to the TARGET
        // repository, not CVE-global. A user who downloaded another repo's copy
        // of the same CVE but still has latent (un-downloaded) access to THIS
        // repo's vulnerable artifact must remain listed — and the cve route must
        // agree with the artifact route for the same artifact.
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cve = format!("CVE-2386X-{}", &Uuid::new_v4().to_string()[..8]);
        // Two restricted repos, each with an artifact flagged by the same CVE.
        let (repo_a, _ka, _da) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, _kb, _db) = tdh::create_repo(&pool, "local", "generic").await;
        let art_a = seed_artifact_version(&pool, repo_a, "1.0.0").await;
        let art_b = seed_artifact_version(&pool, repo_b, "1.0.0").await;
        seed_cve_finding(&pool, repo_a, art_a, &cve).await;
        seed_cve_finding(&pool, repo_b, art_b, &cve).await;

        // xspan: role access on repo_a; downloaded ONLY repo_b's copy.
        let (xspan, _n) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_a, xspan).await;
        seed_download(&pool, art_b, Some(xspan), "203.0.113.77").await;
        // ydl: role access on repo_a; downloaded repo_a's OWN artifact -> excluded.
        let (ydl, _n) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_a, ydl).await;
        seed_download(&pool, art_a, Some(ydl), "203.0.113.78").await;

        // CVE route scoped to repo_a: xspan LISTED (target-repo access, not
        // downloaded in target repo), ydl EXCLUDED (downloaded in target repo).
        let cve_resp = accessible_users_core(
            &pool,
            BlastRadiusTarget::Cve(cve.clone()),
            repo_a,
            CVE_AFFECTED_SQL,
            &AccessibleUsersQuery {
                repository_id: Some(repo_a),
                per_page: Some(100),
                ..Default::default()
            },
        )
        .await
        .expect("cve accessible users");
        let cve_ids: std::collections::HashSet<_> = cve_resp
            .accessible_not_downloaded
            .iter()
            .map(|a| a.user_id)
            .collect();
        assert!(
            cve_ids.contains(&xspan),
            "cve route must LIST xspan (downloaded another repo's copy, not repo_a's)"
        );
        assert!(
            !cve_ids.contains(&ydl),
            "cve route must EXCLUDE ydl (downloaded repo_a's own artifact)"
        );

        // Artifact route for repo_a's artifact must AGREE with the cve route.
        let art_resp = accessible_users_core(
            &pool,
            BlastRadiusTarget::Artifact(art_a),
            repo_a,
            ARTIFACT_AFFECTED_SQL,
            &AccessibleUsersQuery {
                per_page: Some(100),
                ..Default::default()
            },
        )
        .await
        .expect("artifact accessible users");
        let art_ids: std::collections::HashSet<_> = art_resp
            .accessible_not_downloaded
            .iter()
            .map(|a| a.user_id)
            .collect();
        assert!(
            art_ids.contains(&xspan),
            "artifact route must LIST xspan too"
        );
        assert!(
            !art_ids.contains(&ydl),
            "artifact route must EXCLUDE ydl too"
        );
        assert_eq!(
            cve_ids.contains(&xspan),
            art_ids.contains(&xspan),
            "cve and artifact routes must agree on xspan"
        );

        // Cleanup.
        for repo in [repo_a, repo_b] {
            for q in [
                "DELETE FROM scan_findings WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
                "DELETE FROM scan_results WHERE repository_id = $1",
                "DELETE FROM download_statistics WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
                "DELETE FROM role_assignments WHERE repository_id = $1",
                "DELETE FROM artifacts WHERE repository_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(q)).bind(repo).execute(&pool).await;
            }
        }
        for u in [xspan, ydl] {
            tdh::cleanup_user(&pool, u).await;
        }
    }

    #[tokio::test]
    async fn test_accessible_users_admin_only_router_db() {
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // Non-admin caller -> 403 before any repo work (require_admin first).
        let non_admin = tdh::make_auth(user_id, &username);
        let app = tdh::router_with_auth_ext(router(), state.clone(), non_admin);
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/cve/CVE-2021-44228/accessible-users?repository_id={}",
                Uuid::new_v4()
            )),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Admin without repository_id -> 400 validation.
        let mut admin = tdh::make_auth(user_id, &username);
        admin.is_admin = true;
        let app = tdh::router_with_auth_ext(router(), state.clone(), admin.clone());
        let (status, _) =
            tdh::send(app, tdh::get("/cve/CVE-2021-44228/accessible-users".into())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Admin, artifact route, unknown artifact -> 404.
        let app = tdh::router_with_auth_ext(router(), state, admin);
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/artifact/{}/accessible-users", Uuid::new_v4())),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        tdh::cleanup_user(&pool, user_id).await;
    }
}

/// Through the real router: the `/admin` nest's `admin_middleware` and the
/// handler's unscoped-admin gate, for every credential shape (#4550). The scan
/// queue lists rows of every repository (their ids and proxy-cache paths), so it
/// takes the same gate as the other instance-wide admin listings.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod router_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    #[tokio::test]
    async fn scan_queue_refuses_anonymous_non_admin_and_repo_scoped_admin_tokens() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::assert_admin_routes_refuse_repo_scoped_tokens(
            &fx,
            &[
                "/api/v1/admin/security/scan-queue",
                "/api/v1/admin/security/scan-queue?state=failed&kind=proxy_file",
            ],
        )
        .await;
        fx.teardown().await;
    }

    #[tokio::test]
    async fn findings_refuse_anonymous_non_admin_and_repo_scoped_admin_tokens() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::assert_admin_routes_refuse_repo_scoped_tokens(
            &fx,
            &["/api/v1/admin/security/findings"],
        )
        .await;
        fx.teardown().await;
    }

    #[tokio::test]
    async fn conda_alias_map_status_refuses_anonymous_non_admin_and_repo_scoped_admin_tokens() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::assert_admin_routes_refuse_repo_scoped_tokens(
            &fx,
            &["/api/v1/admin/security/conda-alias-map"],
        )
        .await;
        fx.teardown().await;
    }
}
