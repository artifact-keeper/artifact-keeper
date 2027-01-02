//! SBOM (Software Bill of Materials) REST API handlers.

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::dto::Pagination;
use crate::api::handlers::artifacts::check_artifact_visibility;
use crate::api::handlers::repositories::require_repo_action;
use crate::api::handlers::repositories::{
    member_config_grant_visibility, member_grant_visibility, reads_repository_config,
    require_repo_id_config_visible,
};
use crate::api::middleware::auth::{AuthExtension, WRITE_ARTIFACTS_SCOPE};
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::models::repository::RepositoryVisibility;
use crate::models::sbom::{
    CveStatus, CveTrends, LicensePolicy, PolicyAction, SbomComponent, SbomDocument, SbomFormat,
};
use crate::services::audit_service::{AuditAction, AuditEntry, AuditService, ResourceType};
use crate::services::environment_lock::{self, LockedEnvironment};
use crate::services::environment_sbom;
use crate::services::repository_service::RepoVisibility;
use crate::services::sbom_service::{DependencyInfo, LicenseCheckResult, SbomService};

/// The scope a token needs to delete an SBOM, as for deleting an artifact.
const DELETE_ARTIFACTS_SCOPE: &str = "delete:artifacts";

/// One answer for a license policy that does not exist and for one the caller
/// may not read (GHSA-gj2p-hv3v-g2cr).
const LICENSE_POLICY_NOT_FOUND_MSG: &str = "License policy not found";

/// The answer when no license policy applies, and when the repository named
/// is out of the caller's reach.
const NO_LICENSE_POLICY_MSG: &str = "No license policy configured";

/// The 403 for a repository-restricted token whose compliance check would use
/// the global license policy: with no `repository_id`, or for a repository
/// that has no policy of its own.
const GLOBAL_POLICY_RESTRICTED_MSG: &str =
    "A repository-restricted token cannot check against the global license policy; \
     give the repository a license policy of its own or use an unrestricted token";

/// Not-found messages for artifact-scoped endpoints. Proxy-cached (Remote)
/// objects are listed with a synthetic, SHA-256-derived id and have no row in
/// the `artifacts` table (#1278/#1280), so lookups by `artifacts.id` cannot
/// resolve them even though the object is visible in the listing. (#2227)
///
/// One message per capability (#3344). The previous single constant claimed
/// "SBOM generation and security scanning" were both hosted-only; the scanning
/// half has been false since #2954, where proxy-cached artifacts began being
/// scanned and blocked at download time under the repository's scan-on-proxy
/// policy. Messages that describe a capability with a proxy equivalent must
/// point the caller at it.
pub(crate) const SBOM_NOT_AVAILABLE_MSG: &str = "Artifact not found or not eligible for SBOM generation: SBOM generation is available only for artifacts hosted in this registry, not proxy-cached remote artifacts. Proxy-cached artifacts in PyPI, npm and Docker/OCI repositories can be scanned at download time when scan-on-proxy is enabled for the repository. Their verdicts and per-CVE detail are served by GET /api/v1/repositories/{key}/security/proxy-scans?path=<cache path>, their SBOM by GET /api/v1/repositories/{key}/security/proxy-sbom, and either can be regenerated with POST /api/v1/repositories/{key}/security/proxy-scans/rescan.";

pub(crate) const ON_DEMAND_SCAN_NOT_AVAILABLE_MSG: &str = "Artifact not found or not eligible for on-demand scanning: on-demand scans are available only for artifacts hosted in this registry, not proxy-cached remote artifacts. Proxy-cached artifacts in PyPI, npm and Docker/OCI repositories can be scanned at download time when scan-on-proxy is enabled for the repository. Their verdicts and per-CVE detail are served by GET /api/v1/repositories/{key}/security/proxy-scans?path=<cache path>, their SBOM by GET /api/v1/repositories/{key}/security/proxy-sbom, and either can be regenerated with POST /api/v1/repositories/{key}/security/proxy-scans/rescan.";

pub(crate) const SIGNING_NOT_AVAILABLE_MSG: &str = "Artifact not found or not eligible for signing: signing is available only for artifacts hosted in this registry, not proxy-cached remote artifacts.";

/// CVE history is recorded only for artifacts scanned as part of a hosted
/// upload or an on-demand scan; there is no `artifacts` row (and therefore no
/// `scan_results`/`cve_status` history) for a proxy-cached object under its
/// synthetic id (#1278/#1280). This is the message `ensure_artifact_repo_access`
/// hands to the three CVE-history endpoints (list/get by artifact, update
/// status by artifact+CVE) so a caller asking about CVE history is not told
/// the SBOM-specific "not eligible for SBOM generation" (#3344 finding 2).
pub(crate) const CVE_HISTORY_NOT_AVAILABLE_MSG: &str = "Artifact not found or not eligible for CVE history: CVE history is recorded only for artifacts hosted in this registry, not proxy-cached remote artifacts. Proxy-cached artifacts in PyPI, npm and Docker/OCI repositories can be scanned at download time when scan-on-proxy is enabled for the repository. Their verdicts and per-CVE detail are served by GET /api/v1/repositories/{key}/security/proxy-scans?path=<cache path>, their SBOM by GET /api/v1/repositories/{key}/security/proxy-sbom, and either can be regenerated with POST /api/v1/repositories/{key}/security/proxy-scans/rescan.";

/// Emit an audit log entry for an SBOM action against an artifact. Failures
/// are logged but never propagated: the mutation/read is already complete and
/// breaking the response over a best-effort audit write would do callers no
/// favors. Mirrors `email_subscriptions::write_audit_log` (#1170).
async fn write_sbom_audit(
    state: &SharedState,
    action: AuditAction,
    actor_user_id: Uuid,
    artifact_id: Uuid,
    extra: serde_json::Value,
) {
    let entry = AuditEntry::new(action, ResourceType::Artifact)
        .user(actor_user_id)
        .resource(artifact_id)
        .details(extra);

    if let Err(e) = AuditService::new(state.db.clone()).log(entry).await {
        tracing::warn!(
            error = %e,
            action = action.as_str(),
            artifact_id = %artifact_id,
            "Failed to write SBOM audit log; SBOM operation already committed"
        );
    }
}

/// Build the JSON `details` payload recorded against an `SBOM_GENERATED`
/// audit entry. Extracted as a pure helper so the audit shape (the contract
/// SOC 2 / EU CRA reviewers read) is unit-testable without spinning up a
/// `SharedState` / Postgres pool.
pub(crate) fn sbom_generated_details(
    sbom_id: Uuid,
    format: &str,
    repository_id: Uuid,
    force_regenerate: bool,
) -> serde_json::Value {
    serde_json::json!({
        "sbom_id": sbom_id.to_string(),
        "format": format,
        "repository_id": repository_id.to_string(),
        "force_regenerate": force_regenerate,
    })
}

/// Build the JSON `details` payload recorded against an `SBOM_READ` audit
/// entry. `lookup` distinguishes the two read endpoints (`by_id` for
/// `GET /sbom/:id`, `by_artifact` for `GET /sbom/by-artifact/:artifact_id`)
/// so auditors can tell automated supply-chain scrapers from interactive
/// console viewers.
pub(crate) fn sbom_read_details(
    sbom_id: Uuid,
    format: &str,
    lookup: &'static str,
) -> serde_json::Value {
    serde_json::json!({
        "sbom_id": sbom_id.to_string(),
        "format": format,
        "lookup": lookup,
    })
}

/// Returned when a cached path resolves but no package inventory was ever
/// recorded for its digest.
///
/// This is the common case on any deployment that predates the inventory
/// write path: only content pulled AFTER it shipped has an inventory. It must
/// stay distinguishable from "an SBOM with zero components", which would read
/// as "this artifact has no dependencies" -- a claim the data cannot support,
/// and the same class of false-clean bug as the green all-clear shield.
pub(crate) const PROXY_SBOM_NOT_RECORDED_MSG: &str =
    "No SBOM recorded for this proxy-cached artifact. An inventory is captured \
     when the artifact is scanned at download time, so this artifact will have \
     one the next time it is pulled through a repository with scan-on-proxy \
     enabled.";

/// Returned when the cache path itself does not resolve for this repository.
pub(crate) const PROXY_SBOM_PATH_NOT_FOUND_MSG: &str =
    "No proxy-cached artifact at that path in this repository.";

/// Query for [`get_proxy_sbom`].
#[derive(Debug, Deserialize, IntoParams)]
pub struct ProxySbomQuery {
    /// Cache path within the calling repository.
    ///
    /// Path-keyed, never digest-keyed: verdicts and inventories are stored by
    /// content digest and are therefore global, so accepting a digest would
    /// turn this into a cross-tenant lookup oracle. A path is inherently
    /// scoped to the repository that cached it.
    pub path: String,
    /// `cyclonedx` (default) or `spdx`.
    pub format: Option<String>,
}

/// Generate an SBOM for a proxy-cached artifact, on demand.
///
/// Proxy-cached content has no `artifacts` row (#1278/#1280), so it cannot be
/// served by the artifact-keyed SBOM handlers and nothing is persisted in
/// `sbom_documents`. The document is regenerated per request from the package
/// inventory the inline proxy scan recorded, which is why this endpoint has no
/// SBOM id, no listing, and no delete.
#[utoipa::path(
    get,
    path = "/api/v1/repositories/{key}/security/proxy-sbom",
    params(ProxySbomQuery, ("key" = String, Path, description = "Repository key")),
    responses(
        (status = 200, description = "SBOM document for the cached artifact"),
        (status = 401, description = "Authentication required"),
        (status = 404, description = "Path unknown, or no inventory recorded"),
    ),
    tag = "sbom"
)]
async fn get_proxy_sbom(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Query(query): Query<ProxySbomQuery>,
) -> Result<Json<serde_json::Value>> {
    // Authentication FIRST, unconditionally. `require_visible` returns Ok early
    // for a public repository, so checking visibility first would make this
    // anonymously readable on exactly the repositories with the widest
    // audience.
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    let repo_service =
        crate::services::repository_service::RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    crate::api::handlers::repositories::require_visible(&repo, &Some(auth), &repo_service).await?;

    let format = parse_proxy_sbom_format(query.format.as_deref())?;

    // Resolve the path to a digest, scoped to THIS repository. Rows whose
    // checksum is still NULL are placeholders written before the content
    // committed; they resolve to no inventory, not to an empty one.
    let digest: Option<String> = sqlx::query_scalar(
        r#"
        SELECT checksum_sha256
        FROM proxy_cache_artifacts
        WHERE repository_id = $1 AND path = $2 AND checksum_sha256 IS NOT NULL
        "#,
    )
    .bind(repo.id)
    .bind(&query.path)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let digest =
        digest.ok_or_else(|| AppError::NotFound(PROXY_SBOM_PATH_NOT_FOUND_MSG.to_string()))?;

    let pss = crate::services::proxy_scan_service::ProxyScanService::new(state.db.clone());
    let packages = pss
        .fetch_packages(
            &digest,
            crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
        )
        .await?;

    // An empty inventory is NOT an empty SBOM. Returning a zero-component
    // document here would assert that the artifact has no components, which is
    // exactly the false-clean failure this feature exists to remove.
    if packages.is_empty() {
        return Err(AppError::NotFound(PROXY_SBOM_NOT_RECORDED_MSG.to_string()));
    }

    let dependencies: Vec<DependencyInfo> = packages
        .into_iter()
        .map(|p| DependencyInfo {
            name: p.name,
            version: p.version,
            purl: p.purl,
            license: p.license,
            sha256: None,
            cpe: None,
        })
        .collect();

    // #4096: carry the recorded inventory completeness into the document, so
    // a partial inventory is marked as such rather than rendered as
    // authoritative. `None` (complete, or recorded before migration 252)
    // emits no marker.
    //
    // Best-effort: the inventory itself was read, so a failure here degrades
    // to a document without the marker (logged) rather than failing the
    // whole request.
    let completeness = match pss
        .fetch_inventory_completeness(
            &digest,
            crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                repository = %key,
                error = %e,
                "could not read the proxy inventory completeness; serving the SBOM \
                 without a completeness marker"
            );
            None
        }
    };

    let service = SbomService::new(state.db.clone());
    let document = service.generate_ephemeral(format, &dependencies, completeness.as_deref())?;

    Ok(Json(document))
}

/// Parse the requested SBOM format, rejecting anything unrecognized.
///
/// Deliberately not a silent fallback: a typo'd `format=cyclonedex` that
/// quietly returned SPDX would be indistinguishable from the caller's intent.
fn parse_proxy_sbom_format(raw: Option<&str>) -> Result<SbomFormat> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(SbomFormat::CycloneDX),
        Some(s) if s.eq_ignore_ascii_case("cyclonedx") => Ok(SbomFormat::CycloneDX),
        Some(s) if s.eq_ignore_ascii_case("spdx") => Ok(SbomFormat::SPDX),
        Some(other) => Err(AppError::Validation(format!(
            "Unsupported SBOM format '{other}'. Supported formats: cyclonedx, spdx."
        ))),
    }
}

/// Repository-scoped proxy SBOM route, merged into the `/repositories` nest.
///
/// Registered here rather than in `security.rs` so the proxy SBOM read path
/// lives beside the other SBOM handlers it shares generation logic with.
pub fn proxy_repo_router() -> Router<SharedState> {
    Router::new().route("/:key/security/proxy-sbom", get(get_proxy_sbom))
}

/// Query for [`generate_environment_sbom`].
#[derive(Debug, Deserialize, IntoParams)]
pub struct EnvironmentSbomQuery {
    /// Lockfile file name; selects the parser (`pixi.lock`, `conda-lock.yml`,
    /// `package-lock.json`, `Cargo.lock`, `poetry.lock`, `uv.lock`).
    pub filename: String,
    /// `cyclonedx` (default) or `spdx`.
    pub format: Option<String>,
    /// Render only the graphs of this named environment (`pixi.lock`).
    #[serde(default)]
    pub environment: Option<String>,
    /// Render only the graphs of this platform / conda subdir (`linux-64`).
    #[serde(default)]
    pub platform: Option<String>,
}

/// Ceiling on one `/sbom/environment` response body (#4670).
///
/// A document per (environment, platform) graph amplifies its input: a
/// 31 MiB lockfile rendered as a 162 MB body, built whole in memory per
/// request. The body is now serialized graph by graph into a buffer that
/// refuses to grow past this, so the worst case is this ceiling plus one
/// graph's document, not the whole environment. Twice the lockfile ceiling,
/// which is far above any real solved environment's documents.
pub const MAX_ENVIRONMENT_SBOM_RESPONSE_BYTES: usize =
    2 * environment_lock::DEFAULT_MAX_LOCKFILE_BYTES as usize;

/// The JSON body of [`generate_environment_sbom`], already serialized.
#[derive(Debug)]
pub struct EnvironmentSbomBody(pub Vec<u8>);

impl axum::response::IntoResponse for EnvironmentSbomBody {
    fn into_response(self) -> axum::response::Response {
        (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            self.0,
        )
            .into_response()
    }
}

/// Render an uploaded lockfile as environment SBOM documents (#4053).
///
/// An environment is N dependency graphs — one per (environment, platform)
/// scope — so the response carries one document per scope rather than a
/// single document that would be wrong for every platform. Nothing is
/// persisted: there is no stored environment model in this build (the
/// lockfile parser of #4052 is a pure transformation), so the documents are
/// regenerated per request, like the proxy SBOM above. The caller's own bytes
/// are the only input, which is why this needs authentication but no
/// repository permission: no stored data of any tenant is read.
///
/// `environment` / `platform` select a subset of the graphs. A response that
/// would exceed [`MAX_ENVIRONMENT_SBOM_RESPONSE_BYTES`] is refused with 422
/// `UNPROCESSABLE_ENTITY` naming the graphs, so the caller can fetch them one
/// at a time (#4670).
#[utoipa::path(
    post,
    path = "/environment",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(EnvironmentSbomQuery),
    request_body(
        description = "Raw lockfile bytes (pixi.lock, conda-lock.yml, package-lock.json, Cargo.lock, poetry.lock, uv.lock)",
        content = String,
        content_type = "application/octet-stream"
    ),
    responses(
        (status = 200, description = "One SBOM document per (environment, platform) graph", body = Object),
        (status = 400, description = "Unrecognized, unhandled or unparseable lockfile, or an environment/platform filter that matches no graph", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Authentication required", body = crate::api::openapi::ErrorResponse),
        (status = 413, description = "Lockfile exceeds the size ceiling", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "The rendered documents exceed the response size ceiling; request fewer graphs with `platform` / `environment`", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn generate_environment_sbom(
    Extension(_auth): Extension<AuthExtension>,
    Query(query): Query<EnvironmentSbomQuery>,
    body: Bytes,
) -> Result<EnvironmentSbomBody> {
    let format = parse_proxy_sbom_format(query.format.as_deref())?;
    // The parse and the render are one job: both are CPU-bound on a body the
    // caller controls, and the render walks the whole graph the parse built,
    // so it holds the same slot until it is done.
    environment_lock::run_lockfile_job(move || {
        let env = environment_lock::parse_named_lockfile(&query.filename, body.as_ref())?;
        let selection = ScopeSelection {
            environment: query.environment.as_deref(),
            platform: query.platform.as_deref(),
        };
        render_environment_sbom(
            &query.filename,
            &env,
            format,
            &selection,
            MAX_ENVIRONMENT_SBOM_RESPONSE_BYTES,
        )
        .map(EnvironmentSbomBody)
    })
    .await
}

/// Which graphs of an environment to render: `None` on an axis selects all.
#[derive(Debug, Default)]
pub(crate) struct ScopeSelection<'a> {
    pub environment: Option<&'a str>,
    pub platform: Option<&'a str>,
}

impl ScopeSelection<'_> {
    fn selects(&self, scope: &environment_lock::Scope) -> bool {
        let axis = |want: Option<&str>, have: &Option<String>| {
            want.is_none_or(|w| have.as_deref() == Some(w))
        };
        axis(self.environment, &scope.environment) && axis(self.platform, &scope.platform)
    }
}

/// An `io::Write` sink that refuses to grow past `limit` bytes, so a
/// serialization that would exceed the response ceiling stops there instead
/// of finishing in memory first.
struct BoundedBuffer {
    buf: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + data.len() > self.limit {
            return Err(std::io::Error::other("environment SBOM response ceiling"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The response envelope for [`generate_environment_sbom`], serialized: the
/// documents, the scope each one covers, and the parser's coverage summary so
/// "we understood 380 of 400 packages" travels with the graphs.
///
/// Built one graph at a time into a buffer capped at `max_bytes` (#4670):
/// only one graph's document is ever held as a `Value`, and a body that would
/// pass the ceiling is refused with a 422 that names the graphs, rather than
/// built whole. Pure, so it is unit-testable without a `SharedState`.
pub(crate) fn render_environment_sbom(
    filename: &str,
    env: &LockedEnvironment,
    format: SbomFormat,
    selection: &ScopeSelection<'_>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    use std::io::Write;

    let name = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let all_scopes = env.scopes();
    let scopes: Vec<&environment_lock::Scope> =
        all_scopes.iter().filter(|s| selection.selects(s)).collect();
    if scopes.is_empty() && !all_scopes.is_empty() {
        return Err(AppError::Validation(format!(
            "No graph in this lockfile matches the requested environment/platform. Graphs: {}",
            scope_list(&all_scopes)
        )));
    }

    let summary = env.summary();
    let too_large = || {
        AppError::UnprocessableEntity(format!(
            "The environment SBOM for {} graph(s) exceeds the {} MiB response limit. \
             Request fewer graphs with ?platform=<platform> (and ?environment=<name> \
             for pixi.lock). Graphs in this lockfile: {}",
            scopes.len(),
            max_bytes / (1024 * 1024),
            scope_list(&all_scopes)
        ))
    };

    let mut out = BoundedBuffer {
        buf: Vec::new(),
        limit: max_bytes,
    };
    let head = serde_json::json!({
        "lockfile": name,
        "lockfileFormat": env.format.as_str(),
        "sbomFormat": format.as_str(),
        "summary": {
            "scopes": summary.scopes,
            "memberships": summary.memberships,
            "distinctPackages": summary.distinct_packages,
            "edges": summary.edges,
            "unparsed": summary.unparsed,
            "missingDependencies": summary.missing_dependencies,
            "explainedAbsences": summary.explained_absences,
            "ambiguous": summary.ambiguous,
        },
    });
    // `head` is an object; its closing brace is replaced by the graphs array.
    let head = serde_json::to_vec(&head)?;
    out.write_all(&head[..head.len() - 1])
        .and_then(|()| out.write_all(b",\"graphs\":["))
        .map_err(|_| too_large())?;
    // Sorted out by graph once, not filtered again for every graph.
    let index = environment_sbom::ScopeIndex::new(env);
    for (i, scope) in scopes.iter().enumerate() {
        let document = index.document(name, format, scope);
        let graph = serde_json::json!({
            "environment": scope.environment,
            "platform": scope.platform,
            "document": document,
        });
        if i > 0 {
            out.write_all(b",").map_err(|_| too_large())?;
        }
        serde_json::to_writer(&mut out, &graph).map_err(|_| too_large())?;
    }
    out.write_all(b"]}").map_err(|_| too_large())?;
    Ok(out.buf)
}

/// The graphs of an environment as a caller would name them in a filter,
/// truncated so the error message stays bounded too.
fn scope_list(scopes: &[environment_lock::Scope]) -> String {
    const SHOWN: usize = 32;
    let mut names: Vec<String> = scopes.iter().take(SHOWN).map(|s| s.to_string()).collect();
    if scopes.len() > SHOWN {
        names.push(format!("... and {} more", scopes.len() - SHOWN));
    }
    names.join(", ")
}

/// Create SBOM routes.
pub fn router() -> Router<SharedState> {
    Router::new()
        // SBOM operations
        .route("/", get(list_sboms).post(generate_sbom))
        .route("/:id", get(get_sbom).delete(delete_sbom))
        .route("/:id/components", get(get_sbom_components))
        .route("/:id/convert", post(convert_sbom))
        .route("/by-artifact/:artifact_id", get(get_sbom_by_artifact))
        // CVE history. Three routes share the same backing handlers:
        //   - `/cve/history/by-artifact/{uuid}`  -- typed UUID, REST-clean
        //   - `/cve/history/by-cve/{cve_id}`     -- typed CVE-id, REST-clean
        //   - `/cve/history/{id}`                -- legacy overload, kept for
        //     compatibility with the in-flight v1.2.0 SDKs that already
        //     consumed the overloaded shape. New clients should prefer the
        //     two split routes. (#1375 round-2 decision: SPLIT + legacy.)
        .route(
            "/cve/history/by-artifact/:artifact_id",
            get(get_cve_history_by_artifact),
        )
        .route("/cve/history/by-cve/:cve_id", get(get_cve_history_by_cve))
        .route("/cve/history/:id", get(get_cve_history))
        .route("/cve/status/:id", post(update_cve_status))
        // #1426: synth-id rows returned by the Security tab don't exist in
        // `cve_history`; this route lets clients update CVE status by the
        // only stable key a synth row carries -- (artifact_id, cve_id) --
        // which the handler maps onto the underlying `scan_findings` rows.
        .route(
            "/cve/status/by-artifact/:artifact_id/by-cve/:cve_id",
            post(update_cve_status_by_artifact_cve),
        )
        .route("/cve/trends", get(get_cve_trends))
        // License policies
        .route(
            "/license-policies",
            get(list_license_policies).post(upsert_license_policy),
        )
        .route(
            "/license-policies/:id",
            get(get_license_policy).delete(delete_license_policy),
        )
        .route("/check-compliance", post(check_license_compliance))
        // Environment SBOM from an uploaded lockfile (#4053). Static path, so
        // it takes precedence over `/:id`. The body limit mirrors the
        // parser's own ceiling: a larger body is rejected before allocation.
        .route(
            "/environment",
            post(generate_environment_sbom).route_layer(DefaultBodyLimit::max(
                environment_lock::DEFAULT_MAX_LOCKFILE_BYTES as usize,
            )),
        )
}

// === Request/Response types ===

#[derive(Debug, Deserialize, ToSchema)]
pub struct GenerateSbomRequest {
    pub artifact_id: Uuid,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default)]
    pub force_regenerate: bool,
}

fn default_format() -> String {
    "cyclonedx".to_string()
}

#[derive(Debug, Deserialize, ToSchema, IntoParams)]
pub struct ListSbomsQuery {
    pub artifact_id: Option<Uuid>,
    pub repository_id: Option<Uuid>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ComponentsQuery {
    /// Page number (1-indexed). Sending this or `per_page` selects the paginated response.
    pub page: Option<u32>,
    /// Items per page (default 20, max 100).
    pub per_page: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ConvertSbomRequest {
    pub target_format: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateCveStatusRequest {
    pub status: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema, IntoParams)]
pub struct GetCveTrendsQuery {
    pub repository_id: Option<Uuid>,
    pub days: Option<i32>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CheckLicenseComplianceRequest {
    pub licenses: Vec<String>,
    pub repository_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SbomResponse {
    pub id: Uuid,
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub format: String,
    pub format_version: String,
    pub spec_version: Option<String>,
    pub component_count: i32,
    pub dependency_count: i32,
    pub license_count: i32,
    pub licenses: Vec<String>,
    pub content_hash: String,
    pub generator: Option<String>,
    pub generator_version: Option<String>,
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<SbomDocument> for SbomResponse {
    fn from(doc: SbomDocument) -> Self {
        Self {
            id: doc.id,
            artifact_id: doc.artifact_id,
            repository_id: doc.repository_id,
            format: doc.format,
            format_version: doc.format_version,
            spec_version: doc.spec_version,
            component_count: doc.component_count,
            dependency_count: doc.dependency_count,
            license_count: doc.license_count,
            licenses: doc.licenses,
            content_hash: doc.content_hash,
            generator: doc.generator,
            generator_version: doc.generator_version,
            generated_at: doc.generated_at,
            created_at: doc.created_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SbomContentResponse {
    #[serde(flatten)]
    pub metadata: SbomResponse,
    #[schema(value_type = Object)]
    pub content: serde_json::Value,
}

impl From<SbomDocument> for SbomContentResponse {
    fn from(doc: SbomDocument) -> Self {
        let content = doc.content.clone();
        Self {
            metadata: SbomResponse::from(doc),
            content,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ComponentResponse {
    pub id: Uuid,
    pub sbom_id: Uuid,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub component_type: Option<String>,
    pub licenses: Vec<String>,
    pub sha256: Option<String>,
    pub sha1: Option<String>,
    pub md5: Option<String>,
    pub supplier: Option<String>,
    pub author: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedComponentsResponse {
    pub items: Vec<ComponentResponse>,
    pub pagination: Pagination,
}

/// Bare array when unpaged, envelope when `page` or `per_page` is present.
#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub enum ComponentsListResponse {
    All(Vec<ComponentResponse>),
    Page(PaginatedComponentsResponse),
}

impl From<SbomComponent> for ComponentResponse {
    fn from(c: SbomComponent) -> Self {
        Self {
            id: c.id,
            sbom_id: c.sbom_id,
            name: c.name,
            version: c.version,
            purl: c.purl,
            cpe: c.cpe,
            component_type: c.component_type,
            licenses: c.licenses,
            sha256: c.sha256,
            sha1: c.sha1,
            md5: c.md5,
            supplier: c.supplier,
            author: c.author,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LicensePolicyResponse {
    pub id: Uuid,
    pub repository_id: Option<Uuid>,
    pub name: String,
    pub description: Option<String>,
    pub allowed_licenses: Vec<String>,
    pub denied_licenses: Vec<String>,
    pub allow_unknown: bool,
    pub action: String,
    pub is_enabled: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<LicensePolicy> for LicensePolicyResponse {
    fn from(p: LicensePolicy) -> Self {
        Self {
            id: p.id,
            repository_id: p.repository_id,
            name: p.name,
            description: p.description,
            allowed_licenses: p.allowed_licenses,
            denied_licenses: p.denied_licenses,
            allow_unknown: p.allow_unknown,
            action: p.action.as_str().to_string(),
            is_enabled: p.is_enabled,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertLicensePolicyRequest {
    pub repository_id: Option<Uuid>,
    pub name: String,
    pub description: Option<String>,
    pub allowed_licenses: Vec<String>,
    pub denied_licenses: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_unknown: bool,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
}

fn default_true() -> bool {
    true
}

fn default_action() -> String {
    "warn".to_string()
}

// === Handlers ===

/// Generate an SBOM for an artifact
#[utoipa::path(
    post,
    path = "",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    request_body = GenerateSbomRequest,
    responses(
        (status = 200, description = "Generated SBOM", body = SbomResponse),
        (status = 404, description = "Artifact not found", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn generate_sbom(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<GenerateSbomRequest>,
) -> Result<Json<SbomResponse>> {
    // GHSA-gj2p-hv3v-g2cr: a token's action scopes are its ceiling. The
    // repository `write` action below is the OWNER's grant; without this a
    // `read:artifacts` token of a user who may write regenerated the SBOM.
    auth.require_scope(WRITE_ARTIFACTS_SCOPE)?;
    // Cross-repo authorization (#2439): generating/regenerating an SBOM is a
    // write against a specific artifact, so gate FIRST on the canonical
    // artifact-visibility check (token scope + admin bypass + private-repo
    // membership) BEFORE any write lands. It asks `read` and refuses with the
    // SAME 404 as an id that names no artifact (`SBOM_NOT_AVAILABLE_MSG`,
    // below): asked `write` it answered an out-of-scope token `403`, and its
    // own `Artifact not found` differed from the missing-id body, so either
    // told a caller who may not read the artifact that it exists. This is the
    // READ half of the decision only (GHSA-ww52-pmcg-f53c): the token scope and
    // the repository `write` action are enforced by `require_repo_action` below.
    check_artifact_visibility(&Some(auth.clone()), body.artifact_id, &state.db, "read")
        .await
        .map_err(|e| match e {
            AppError::NotFound(_) => AppError::NotFound(SBOM_NOT_AVAILABLE_MSG.into()),
            other => other,
        })?;

    // Get artifact and repository. Before the format is validated, so an
    // unknown format is not a `422` for a missing id and a `404` for a hidden
    // one.
    let (_, repository_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT id, repository_id FROM artifacts WHERE id = $1")
            .bind(body.artifact_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e: sqlx::Error| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::NotFound(SBOM_NOT_AVAILABLE_MSG.into()))?;

    let service = SbomService::new(state.db.clone());
    let format = SbomFormat::parse(&body.format)
        .ok_or_else(|| AppError::Validation(format!("Unknown format: {}", body.format)))?;

    // GHSA-ww52-pmcg-f53c: read visibility must not authorize a mutation.
    // Generation writes an attestation row and force_regenerate deletes the
    // existing one first, so require the repository `write` action through
    // the canonical deny-by-default choke-point BEFORE either lands.
    require_repo_action(&auth, repository_id, "write", &state.permission_service).await?;

    // If force_regenerate, delete existing SBOM first
    if body.force_regenerate {
        if let Some(existing) = service
            .get_sbom_by_artifact(body.artifact_id, format)
            .await?
        {
            service.delete_sbom(existing.id).await?;
        }
    }

    // Extract dependencies, merging scanner inventory with the artifact's own
    // declared dependencies, and carry an honest completeness signal so an
    // unscanned or scanner-opaque artifact does not produce an authoritative
    // empty SBOM (#870).
    let (deps, completeness) = extract_dependencies_for_artifact(&state, body.artifact_id).await?;

    let doc = service
        .generate_sbom_with_completeness(
            body.artifact_id,
            repository_id,
            format,
            deps,
            completeness,
        )
        .await?;

    // #1156: SBOMs are an attestation surface relied on for SOC 2 / EU CRA
    // compliance. Record who generated which SBOM, when, and for which
    // artifact. Best-effort: an audit-log failure must not undo the SBOM.
    write_sbom_audit(
        &state,
        AuditAction::SbomGenerated,
        auth.user_id,
        body.artifact_id,
        sbom_generated_details(doc.id, &doc.format, repository_id, body.force_regenerate),
    )
    .await;

    Ok(Json(SbomResponse::from(doc)))
}

/// List SBOMs with optional filters
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(ListSbomsQuery),
    responses(
        (status = 200, description = "List of SBOMs", body = Vec<SbomResponse>),
    ),
    security(("bearer_auth" = []))
)]
async fn list_sboms(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListSbomsQuery>,
) -> Result<Json<Vec<SbomResponse>>> {
    // #903 F6: when a specific artifact is requested, verify caller access
    // to its repository before enumerating. The repository_id filter below
    // also enforces access (callers cannot list a repo's SBOMs without
    // having access to that repo).
    if let Some(artifact_id) = query.artifact_id {
        ensure_artifact_served(&state, &auth, artifact_id, SBOM_NOT_AVAILABLE_MSG).await?;
    }
    // #3174: this branch used to gate on `auth.can_access_repo(repo_id)` alone.
    // That is the caller's TOKEN SCOPE, not repository visibility: it resolves
    // to `access_scope().grants(repo_id)`, which `AccessScope::Admin` satisfies
    // unconditionally, so for a browser JWT session or any unscoped API token it
    // was `true` for every repository in the instance. It was the ONLY check
    // before up to 100 `sbom_documents` rows were returned — a private
    // repository's whole dependency inventory — while the `artifact_id` branch
    // one line above already routed through the proper helper. Both branches now
    // apply the same predicate.
    if let Some(repo_id) = query.repository_id {
        ensure_repo_visibility(&state.db, &auth, repo_id).await?;
    }
    let service = SbomService::new(state.db.clone());

    let sboms = if let Some(artifact_id) = query.artifact_id {
        let summaries = service.list_sboms_for_artifact(artifact_id).await?;
        summaries
            .into_iter()
            .map(|s| SbomResponse {
                id: s.id,
                artifact_id: s.artifact_id,
                repository_id: Uuid::nil(), // Not in summary
                format: s.format.to_string(),
                format_version: s.format_version,
                spec_version: None,
                component_count: s.component_count,
                dependency_count: s.dependency_count,
                license_count: s.license_count,
                licenses: s.licenses,
                content_hash: String::new(),
                generator: s.generator,
                generator_version: None,
                generated_at: s.generated_at,
                created_at: s.created_at,
            })
            .collect()
    } else {
        // #903 F6: a scope-restricted token (allowed_repo_ids = Some) MUST
        // narrow by repository or artifact. Listing all SBOMs would let
        // a token scoped to repo A enumerate dep trees of every other
        // repo. Force the caller to be explicit about the repo scope.
        if auth.is_api_token && matches!(auth.allowed_repo_ids, AccessScope::Restricted(_)) {
            return Err(AppError::Validation(
                "Scope-restricted tokens must filter by repository_id or artifact_id".into(),
            ));
        }
        // GHSA-m5cg-2v6v-hf7w: without a `repository_id` this listing used to
        // return the newest 100 SBOMs of EVERY repository, private ones
        // included, to any authenticated caller. Narrow it to the
        // repositories the caller may read, with the same predicate as the
        // per-repository SBOM routes. A `repository_id` was already checked
        // above, so the narrowing only applies to the unfiltered form.
        let readable = match query.repository_id {
            Some(_) => AccessScope::Admin,
            None => readable_repo_scope(&state.db, &auth).await?,
        };
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT * FROM sbom_documents WHERE 1=1");
        if let Some(repo_id) = query.repository_id {
            qb.push(" AND repository_id = ").push_bind(repo_id);
        }
        if let Some(fmt) = &query.format {
            qb.push(" AND format = ").push_bind(fmt.clone());
        }
        if let AccessScope::Restricted(ids) = readable {
            qb.push(" AND repository_id = ANY(")
                .push_bind(ids)
                .push(")");
        }
        qb.push(" ORDER BY created_at DESC LIMIT 100");
        let docs: Vec<SbomDocument> = qb.build_query_as().fetch_all(&state.db).await?;
        // #5253: an MCP server version readers are not served is withheld
        // here as on the single-artifact SBOM routes.
        let ids: Vec<Uuid> = docs.iter().map(|d| d.artifact_id).collect();
        let withheld = mcp_withheld(&state, &auth, &ids).await?;
        docs.into_iter()
            .filter(|d| !withheld.contains(&d.artifact_id))
            .map(SbomResponse::from)
            .collect()
    };

    Ok(Json(sboms))
}

/// Get SBOM by ID with full content
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "SBOM ID")
    ),
    responses(
        (status = 200, description = "SBOM with content", body = SbomContentResponse),
        (status = 404, description = "SBOM not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_sbom(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<SbomContentResponse>> {
    ensure_sbom_repo_access(&state.db, &auth, id).await?;
    let service = SbomService::new(state.db.clone());
    let doc = service
        .get_sbom(id)
        .await?
        .ok_or_else(|| AppError::NotFound("SBOM not found".into()))?;

    // #1156: record SBOM read against the underlying artifact so the chain
    // of custody is queryable per artifact.
    write_sbom_audit(
        &state,
        AuditAction::SbomRead,
        auth.user_id,
        doc.artifact_id,
        sbom_read_details(doc.id, &doc.format, "by_id"),
    )
    .await;

    Ok(Json(SbomContentResponse::from(doc)))
}

/// Get SBOM by artifact ID
#[utoipa::path(
    get,
    path = "/by-artifact/{artifact_id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID")
    ),
    responses(
        (status = 200, description = "SBOM for the artifact", body = SbomContentResponse),
        (status = 404, description = "SBOM not found for artifact", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_sbom_by_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(artifact_id): Path<Uuid>,
    Query(query): Query<ListSbomsQuery>,
) -> Result<Json<SbomContentResponse>> {
    ensure_artifact_served(&state, &auth, artifact_id, SBOM_NOT_AVAILABLE_MSG).await?;
    let service = SbomService::new(state.db.clone());
    let format = query
        .format
        .as_ref()
        .and_then(|f| SbomFormat::parse(f))
        .unwrap_or(SbomFormat::CycloneDX);

    let doc = service
        .get_sbom_by_artifact(artifact_id, format)
        .await?
        .ok_or_else(|| AppError::NotFound("SBOM not found for artifact".into()))?;

    // #1156: by-artifact lookups are the path most exposed to scripted
    // supply-chain consumers; record them so unusual access patterns are
    // visible in the audit trail.
    write_sbom_audit(
        &state,
        AuditAction::SbomRead,
        auth.user_id,
        artifact_id,
        sbom_read_details(doc.id, &doc.format, "by_artifact"),
    )
    .await;

    Ok(Json(SbomContentResponse::from(doc)))
}

/// Delete an SBOM
#[utoipa::path(
    delete,
    path = "/{id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "SBOM ID")
    ),
    responses(
        (status = 200, description = "SBOM deleted", body = Object),
        (status = 404, description = "SBOM not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn delete_sbom(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    // GHSA-gj2p-hv3v-g2cr: the token's own scope, ahead of its owner's grant.
    auth.require_scope(DELETE_ARTIFACTS_SCOPE)?;
    // GHSA-ww52-pmcg-f53c: hard-deleting an SBOM is a repository `delete`,
    // not a read — visibility alone must not authorize it.
    ensure_sbom_repo_action(&state, &auth, id, "delete").await?;
    let service = SbomService::new(state.db.clone());
    service.delete_sbom(id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// Get components of an SBOM
///
/// Without `page` and `per_page` the response is the bare array of every
/// component (the original shape). With either, it is a
/// [`PaginatedComponentsResponse`] ordered by name then id.
#[utoipa::path(
    get,
    path = "/{id}/components",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "SBOM ID"),
        ComponentsQuery
    ),
    responses(
        (status = 200, description = "Bare array of all components, or a paginated envelope when `page` or `per_page` is given", body = ComponentsListResponse),
        (status = 404, description = "SBOM not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_sbom_components(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Query(query): Query<ComponentsQuery>,
) -> Result<Json<ComponentsListResponse>> {
    ensure_sbom_repo_access(&state.db, &auth, id).await?;
    let service = SbomService::new(state.db.clone());
    let Some((page, per_page, offset)) = components_page_window(&query) else {
        let components = service.get_sbom_components(id).await?;
        return Ok(Json(ComponentsListResponse::All(
            components
                .into_iter()
                .map(ComponentResponse::from)
                .collect(),
        )));
    };
    let total = service.count_sbom_components(id).await?;
    let components = service
        .list_sbom_components_page(id, i64::from(per_page), offset)
        .await?;
    Ok(Json(ComponentsListResponse::Page(paginated_components(
        components, page, per_page, total,
    ))))
}

/// Pagination window for the components listing: `None` when the caller sent
/// neither `page` nor `per_page` (unpaged, backward-compatible response).
fn components_page_window(query: &ComponentsQuery) -> Option<(u32, u32, i64)> {
    if query.page.is_none() && query.per_page.is_none() {
        return None;
    }
    Some(Pagination::clamp_offset(query.page, query.per_page))
}

fn paginated_components(
    components: Vec<SbomComponent>,
    page: u32,
    per_page: u32,
    total: i64,
) -> PaginatedComponentsResponse {
    PaginatedComponentsResponse {
        items: components
            .into_iter()
            .map(ComponentResponse::from)
            .collect(),
        pagination: Pagination::for_page(page, per_page, total),
    }
}

/// Convert an SBOM to a different format
///
/// Returns the converted SBOM as a [`SbomContentResponse`]: the metadata
/// row plus the full converted document under `content`. The `content` is
/// load-bearing here. A consumer that asked for `target_format=spdx` needs
/// the SPDX document (`content.spdxVersion`, `content.SPDXID`, ...) to feed
/// downstream attestation tooling, and a `target_format=cyclonedx` request
/// needs `content.bomFormat == "CycloneDX"`. Returning metadata-only
/// (`SbomResponse`) dropped the converted document entirely, so callers
/// could not tell an SPDX result from a CycloneDX one and round-trip
/// conversion appeared to lose the document shape. (release-gate
/// `test-sbom-convert.sh` 2.5.a / 2.5.b.)
#[utoipa::path(
    post,
    path = "/{id}/convert",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "SBOM ID")
    ),
    request_body = ConvertSbomRequest,
    responses(
        (status = 200, description = "Converted SBOM with content", body = SbomContentResponse),
        (status = 404, description = "SBOM not found", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn convert_sbom(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<ConvertSbomRequest>,
) -> Result<Json<SbomContentResponse>> {
    // GHSA-gj2p-hv3v-g2cr: converting persists a document, so the token needs
    // the publish scope (which includes reading what it returns,
    // GHSA-cq62-w9h8-9q63), ahead of its owner's grant.
    auth.require_scope(WRITE_ARTIFACTS_SCOPE)?;
    // Cross-repo authorization (#2439): converting reads the SBOM's full
    // component inventory and persists convert rows, so resolve the SBOM's
    // owning repository and apply the same membership gate as the other
    // by-id SBOM routes (existence-hiding 404) BEFORE any read or write.
    // GHSA-ww52-pmcg-f53c: persisting the converted document is a mutation,
    // so visibility is not enough — the caller must hold `write`.
    ensure_sbom_repo_action(&state, &auth, id, "write").await?;

    let service = SbomService::new(state.db.clone());
    let target_format = SbomFormat::parse(&body.target_format)
        .ok_or_else(|| AppError::Validation(format!("Unknown format: {}", body.target_format)))?;

    let doc = service.convert_sbom(id, target_format).await?;
    Ok(Json(SbomContentResponse::from(doc)))
}

// === CVE History ===

/// Validate that a string is a well-formed CVE identifier.
///
/// Accepts the canonical NVD shape `CVE-YYYY-N` where `N` is any positive
/// integer (4+ digits per CVE 2014 numbering scheme, but the count has grown
/// past 5 digits for high-volume years like 2019). The match is
/// case-insensitive so callers may pass `cve-2019-10744` lowercased.
///
/// Examples:
///   - `CVE-2019-10744`  → true (5 digits, the v1.1.0 release-gate fixture)
///   - `CVE-2024-12345`  → true (5 digits, modern)
///   - `CVE-2024-123456` → true (6 digits, high-volume year)
///   - `CVE-1999-0001`   → true (4 digits, oldest valid form)
///   - `CVE-2019-1`      → false (sub-4-digit suffix, rejected by NVD)
///   - `not-a-cve`       → false
///   - empty             → false
///
/// Previously the endpoint rejected `CVE-2019-10744` outright because the
/// path param was typed as `Uuid`, producing a generic 400 with no useful
/// error message. (#1375)
pub(crate) fn is_valid_cve_id(s: &str) -> bool {
    let s = s.trim();
    let mut parts = s.split('-');
    let prefix = match parts.next() {
        Some(p) => p,
        None => return false,
    };
    if !prefix.eq_ignore_ascii_case("CVE") {
        return false;
    }
    let year = match parts.next() {
        Some(y) => y,
        None => return false,
    };
    let number = match parts.next() {
        Some(n) => n,
        None => return false,
    };
    if parts.next().is_some() {
        // Extra dashes (e.g. `CVE-2024-12345-extra`) are not part of the
        // canonical form. Reject so a stray suffix doesn't silently slip
        // through.
        return false;
    }
    // Year is exactly four ASCII digits (NVD numbering: CVE-1999-* through
    // CVE-9999-*). We tolerate the future-year tail.
    if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // Number must be at least four ASCII digits. CVE numbering uses 4+ digits
    // and allows arbitrary growth (six-digit numbers exist in 2024+).
    if number.len() < 4 || !number.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    true
}

/// Validate that a string is a well-formed GitHub Security Advisory id.
///
/// GHSA ids have the canonical shape `GHSA-xxxx-xxxx-xxxx`: the literal
/// `GHSA` prefix followed by three dash-separated groups of four base32
/// characters (lower-case `a-z` plus digits `2-9`, no `0`/`1`/`l`/`o`).
/// Match is case-insensitive on the prefix and the groups.
///
/// Why this exists (#1375 / B14): Grype reports ecosystem advisories (npm,
/// RubyGems, etc.) under their GHSA id, so a consumer that captured a
/// finding's identifier may legitimately query
/// `GET /sbom/cve/history/GHSA-jf85-cpcp-j695`. The endpoint previously
/// rejected every GHSA id with a 400 even though the underlying lookup is
/// id-agnostic.
///
/// Examples:
///   - `GHSA-jf85-cpcp-j695` → true
///   - `ghsa-jf85-cpcp-j695` → true (case-insensitive)
///   - `GHSA-jf85-cpcp`      → false (only two groups)
///   - `GHSA-jf8-cpcp-j695`  → false (group not four chars)
///   - `CVE-2019-10744`      → false (not a GHSA)
pub(crate) fn is_valid_ghsa_id(s: &str) -> bool {
    let s = s.trim();
    let mut parts = s.split('-');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("GHSA") => {}
        _ => return false,
    }
    let mut groups = 0;
    for group in parts {
        groups += 1;
        if groups > 3 {
            return false;
        }
        if group.len() != 4
            || !group
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return false;
        }
    }
    groups == 3
}

/// Validate that a string is a vulnerability identifier we accept on the
/// CVE-history endpoints: either a CVE id or a GHSA id. (#1375 / B14)
pub(crate) fn is_valid_vuln_id(s: &str) -> bool {
    is_valid_cve_id(s) || is_valid_ghsa_id(s)
}

/// Outcome of dispatching the overloaded `/cve/history/{id}` path param.
///
/// Pure typing of the UUID-vs-CVE-id sniff so the dispatch decision is
/// unit-testable without booting Axum or Postgres. The handler reads
/// `classify_cve_history_path` and branches on the variant.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CveHistoryPath {
    /// Parsed UUID; treat as artifact_id lookup.
    Artifact(Uuid),
    /// Parsed vulnerability id (CVE or GHSA, canonical upper-case form);
    /// treat as cross-artifact lookup. (#1375 / B14)
    Cve(String),
    /// Neither parse succeeded; handler returns 400.
    Invalid,
}

/// Classify an overloaded `/cve/history/{id}` path parameter. UUID first
/// (legacy semantic), then vulnerability id (CVE or GHSA), else invalid.
///
/// Extracted from `get_cve_history` so the routing decision is exercised
/// by unit tests; the async wrapper only owns the DB calls. (#1375)
pub(crate) fn classify_cve_history_path(id: &str) -> CveHistoryPath {
    if let Ok(uuid) = Uuid::parse_str(id) {
        return CveHistoryPath::Artifact(uuid);
    }
    if is_valid_vuln_id(id) {
        // Normalize to upper-case so the downstream lookup matches the
        // schema's storage convention. The service compares case-insensitively
        // anyway, but normalizing keeps logs/metrics consistent.
        return CveHistoryPath::Cve(id.trim().to_ascii_uppercase());
    }
    CveHistoryPath::Invalid
}

/// Construct the 400 message returned when neither a UUID nor a vulnerability
/// id matches. Pulled out so the message wording (which clients sometimes
/// parse) is pinned by a test.
pub(crate) fn invalid_cve_history_path_message(id: &str) -> String {
    format!(
        "Path id '{id}' is neither a valid UUID nor a vulnerability identifier \
         (expected `CVE-YYYY-N` or `GHSA-xxxx-xxxx-xxxx`)"
    )
}

/// Get CVE history by artifact UUID or CVE identifier (legacy overload).
///
/// The path param accepts either:
///   - A UUID `artifact_id` (legacy shape, returns all CVEs for one artifact)
///   - A CVE id like `CVE-2019-10744` (returns this CVE across every artifact
///     the caller can access)
///
/// # URL design decision (#1385 round-2)
///
/// Overloading a single `{id}` path parameter to mean two different lookups
/// is a REST anti-pattern: the route's behavior changes based on a runtime
/// content sniff. We considered splitting into two routes vs documenting the
/// overload and chose **both**: the split routes
/// `GET /cve/history/by-artifact/{uuid}` and `GET /cve/history/by-cve/{cve_id}`
/// are the canonical shape for new clients (typed path params, no sniff),
/// while this overload remains so the v1.2.0 SDKs that already shipped
/// against the single-route shape keep working. New code should prefer the
/// split routes; the overload may be deprecated in v1.3.
///
/// Issue #1375: prior to this fix the route was typed `Path<Uuid>`, so any
/// CVE-id call (e.g. the release-gate `GET /sbom/cve/history/CVE-2019-10744`)
/// failed Axum's path extractor with a bare HTTP 400, leaving consumers
/// unable to look up history by CVE.
#[utoipa::path(
    get,
    path = "/cve/history/{id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = String, Path, description = "Artifact UUID or CVE identifier (e.g. CVE-2019-10744). Prefer the typed routes /cve/history/by-artifact/{uuid} or /cve/history/by-cve/{cve_id}.")
    ),
    responses(
        (status = 200, description = "CVE history entries", body = Vec<crate::models::sbom::CveHistoryEntry>),
        (status = 400, description = "Path id is neither a valid UUID nor a valid CVE identifier"),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn get_cve_history(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<String>,
) -> Result<Json<Vec<crate::models::sbom::CveHistoryEntry>>> {
    let service = SbomService::new(state.db.clone());

    match classify_cve_history_path(&id) {
        CveHistoryPath::Artifact(artifact_id) => {
            ensure_artifact_served(&state, &auth, artifact_id, CVE_HISTORY_NOT_AVAILABLE_MSG)
                .await?;
            let entries = service.get_cve_history(artifact_id).await?;
            Ok(Json(entries))
        }
        CveHistoryPath::Cve(cve_id) => {
            Ok(Json(readable_cve_history(&state, &auth, &cve_id).await?))
        }
        CveHistoryPath::Invalid => Err(AppError::Validation(invalid_cve_history_path_message(&id))),
    }
}

/// Get CVE history for one artifact (typed UUID variant).
///
/// Canonical replacement for the UUID branch of the overloaded
/// `/cve/history/{id}` route. Returns every CVE ever detected against the
/// given artifact, deduped across curated `cve_history` rows and live
/// `scan_findings` projections.
#[utoipa::path(
    get,
    path = "/cve/history/by-artifact/{artifact_id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact UUID")
    ),
    responses(
        (status = 200, description = "CVE history entries", body = Vec<crate::models::sbom::CveHistoryEntry>),
        (status = 403, description = "Caller does not have access to this artifact's repository"),
        (status = 404, description = "Artifact not found"),
    ),
    security(("bearer_auth" = []))
)]
async fn get_cve_history_by_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::sbom::CveHistoryEntry>>> {
    let service = SbomService::new(state.db.clone());
    ensure_artifact_served(&state, &auth, artifact_id, CVE_HISTORY_NOT_AVAILABLE_MSG).await?;
    let entries = service.get_cve_history(artifact_id).await?;
    Ok(Json(entries))
}

/// Construct the 400 message for the typed `/cve/history/by-cve/{cve_id}`
/// route. Separated from `invalid_cve_history_path_message` because the
/// wording is slightly different (typed route knows the id is meant to
/// be a CVE id, not "either a UUID or a CVE id").
pub(crate) fn invalid_cve_id_route_message(cve_id: &str) -> String {
    format!(
        "Path id '{cve_id}' is not a valid vulnerability identifier \
         (expected `CVE-YYYY-N` or `GHSA-xxxx-xxxx-xxxx`)"
    )
}

/// Get CVE history for one CVE identifier across artifacts (typed CVE-id
/// variant).
///
/// Canonical replacement for the CVE-id branch of the overloaded
/// `/cve/history/{id}` route. Returns every artifact the caller can access
/// where the given CVE has been detected.
#[utoipa::path(
    get,
    path = "/cve/history/by-cve/{cve_id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("cve_id" = String, Path, description = "CVE identifier (e.g. CVE-2019-10744)")
    ),
    responses(
        (status = 200, description = "CVE history entries", body = Vec<crate::models::sbom::CveHistoryEntry>),
        (status = 400, description = "Path id is not a valid CVE identifier"),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn get_cve_history_by_cve(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(cve_id): Path<String>,
) -> Result<Json<Vec<crate::models::sbom::CveHistoryEntry>>> {
    if !is_valid_vuln_id(&cve_id) {
        return Err(AppError::Validation(invalid_cve_id_route_message(&cve_id)));
    }
    Ok(Json(readable_cve_history(&state, &auth, &cve_id).await?))
}

/// Update CVE status
#[utoipa::path(
    post,
    path = "/cve/status/{id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "CVE history entry ID")
    ),
    request_body = UpdateCveStatusRequest,
    responses(
        (status = 200, description = "Updated CVE entry", body = crate::models::sbom::CveHistoryEntry),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn update_cve_status(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateCveStatusRequest>,
) -> Result<Json<crate::models::sbom::CveHistoryEntry>> {
    // Cross-repo authorization (#2439): mutating vulnerability triage state
    // (accept/dismiss a CVE) is an administrative security decision, not a
    // per-repo-member action — mirror the sibling
    // `update_cve_status_by_artifact_cve` (#2321 G3) and the finding
    // acknowledge/revoke writes (which all `require_admin`). Gate on global
    // admin BEFORE any validation or lookup, and record the RBAC-deny so an
    // unauthorized attempt is audited rather than silently 403'd.
    crate::services::audit_service::enforce_admin_audited(
        auth.is_admin,
        state.db.clone(),
        auth.user_id,
        crate::services::audit_service::ResourceType::ScanResult,
        "/api/v1/sbom/cve/status/{id}",
        "POST",
    )
    .await?;

    let service = SbomService::new(state.db.clone());
    let status = CveStatus::parse(&body.status)
        .ok_or_else(|| AppError::Validation(format!("Unknown status: {}", body.status)))?;

    // #1438 (1c): a non-existent CVE history id used to bubble out of
    // sqlx::Error::RowNotFound as 500 DATABASE_ERROR. Map it explicitly to
    // 404 so the client can distinguish bad input from server failure. All
    // other sqlx errors continue to flow through the default mapping.
    //
    // #1561: the read paths now project synthetic ids out of `scan_findings`
    // (the never-written `cve_history` table is empty in production), so a
    // plain `cve_history` UPDATE 404'd for every id the read side emits. The
    // service now falls back to resolving the synth id and acknowledging the
    // underlying `scan_findings` rows. We pass `auth.allowed_repo_ids` so the
    // synth-id resolution is scoped to repositories this caller can access.
    let entry = service
        .update_cve_status(
            id,
            status,
            Some(auth.user_id),
            body.reason.as_deref(),
            auth.access_scope(),
        )
        .await
        .map_err(|e| match e {
            AppError::Sqlx(sqlx::Error::RowNotFound) => {
                AppError::NotFound(format!("CVE history entry {} not found", id))
            }
            other => other,
        })?;

    Ok(Json(entry))
}

/// Update CVE status for a synth (scan_findings-derived) Security tab row.
///
/// Background (#1426): the Security tab read path projects `scan_findings`
/// into `CveHistoryEntry` rows whose `id` is a deterministic SHA-256 hash
/// (see `synth_cve_id`). Those ids have no corresponding row in the
/// `cve_history` table, so calls to `POST /cve/status/{id}` always 404 -- a
/// dead acknowledge path. This route operates on the only stable identity a
/// synth row carries, the (artifact_id, cve_id) pair, and writes the
/// underlying `scan_findings` rows instead.
///
/// The wider design choice between (A) populating `cve_history` from the
/// scanner loop and (B) treating `scan_findings` as the source of truth for
/// the Security tab is settled here in favour of B: less code, less risk of
/// data drift between two parallel tables, and `cve_history` remains in
/// place for the rare curated/admin write path via the legacy
/// `POST /cve/status/{id}` route.
#[utoipa::path(
    post,
    path = "/cve/status/by-artifact/{artifact_id}/by-cve/{cve_id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact UUID"),
        ("cve_id" = String, Path, description = "CVE identifier (e.g. CVE-2019-10744)")
    ),
    request_body = UpdateCveStatusRequest,
    responses(
        (status = 200, description = "Updated synth CVE entry", body = crate::models::sbom::CveHistoryEntry),
        (status = 400, description = "Validation error (e.g. invalid CVE id or unsupported status)", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Caller does not have access to this artifact's repository"),
        (status = 404, description = "No scan_findings rows match (artifact_id, cve_id)"),
    ),
    security(("bearer_auth" = []))
)]
async fn update_cve_status_by_artifact_cve(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((artifact_id, cve_id)): Path<(Uuid, String)>,
    Json(body): Json<UpdateCveStatusRequest>,
) -> Result<Json<crate::models::sbom::CveHistoryEntry>> {
    // #2321 G3: mutating vulnerability triage state (accept/dismiss a CVE) is an
    // administrative security decision, not a per-repo-member action. Gate on
    // global admin BEFORE any validation or lookup, and record the RBAC-deny.
    crate::services::audit_service::enforce_admin_audited(
        auth.is_admin,
        state.db.clone(),
        auth.user_id,
        crate::services::audit_service::ResourceType::ScanResult,
        "/api/v1/sbom/cve/status/by-artifact/{artifact_id}/by-cve/{cve_id}",
        "POST",
    )
    .await?;
    if !is_valid_vuln_id(&cve_id) {
        return Err(AppError::Validation(invalid_cve_id_route_message(&cve_id)));
    }
    ensure_artifact_repo_access(&state.db, &auth, artifact_id, CVE_HISTORY_NOT_AVAILABLE_MSG)
        .await?;
    let service = SbomService::new(state.db.clone());
    let status = CveStatus::parse(&body.status)
        .ok_or_else(|| AppError::Validation(format!("Unknown status: {}", body.status)))?;
    let cve_id_upper = cve_id.trim().to_ascii_uppercase();

    let entry = service
        .update_cve_status_by_artifact_cve(
            artifact_id,
            &cve_id_upper,
            status,
            Some(auth.user_id),
            body.reason.as_deref(),
            auth.access_scope(),
        )
        .await?;

    Ok(Json(entry))
}

/// Get CVE trends and statistics
#[utoipa::path(
    get,
    path = "/cve/trends",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(GetCveTrendsQuery),
    responses(
        (status = 200, description = "CVE trends", body = CveTrends),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_cve_trends(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<GetCveTrendsQuery>,
) -> Result<Json<CveTrends>> {
    // GHSA-m5cg-2v6v-hf7w: a repository's trends need read access to that
    // repository (existence-hiding 404). The instance-wide form aggregates
    // over the repositories the caller may read; an unscoped admin keeps
    // the whole instance.
    let service = SbomService::new(state.db.clone());
    let trends = match query.repository_id {
        Some(repo_id) => {
            ensure_repo_visibility(&state.db, &auth, repo_id).await?;
            service.get_cve_trends(Some(repo_id)).await?
        }
        None => match readable_repo_scope(&state.db, &auth).await? {
            AccessScope::Admin => service.get_cve_trends(None).await?,
            AccessScope::Restricted(ids) => service.get_cve_trends_in(&ids).await?,
        },
    };
    Ok(Json(trends))
}

// === License Policies ===

/// List the license policies the caller may read: those of the repositories
/// it reads, and the global ones for a credential not restricted to
/// repositories
#[utoipa::path(
    get,
    path = "/license-policies",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    responses(
        (status = 200, description = "The license policies the caller may read", body = Vec<LicensePolicyResponse>),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn list_license_policies(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<LicensePolicyResponse>>> {
    // GHSA-gj2p-hv3v-g2cr: this used to return every repository's policy to
    // any signed-in caller. A repository's policy is part of its
    // configuration, so it is listed to those who can read that; a global
    // policy to an instance-wide credential (see `reads_global_policy`).
    let readable = config_readable_repo_scope(&state.db, &auth).await?;
    let policies: Vec<LicensePolicy> = sqlx::query_as(
        "SELECT * FROM license_policies \
         WHERE (repository_id IS NULL AND $2) \
            OR (repository_id IS NOT NULL \
                AND ($1::uuid[] IS NULL OR repository_id = ANY($1))) \
         ORDER BY name",
    )
    .bind(readable.as_allowed_repo_ids().map(<[Uuid]>::to_vec))
    .bind(reads_global_policy(&auth))
    .fetch_all(&state.db)
    .await?;

    let responses: Vec<LicensePolicyResponse> = policies
        .into_iter()
        .map(LicensePolicyResponse::from)
        .collect();
    Ok(Json(responses))
}

/// Get a license policy by ID
#[utoipa::path(
    get,
    path = "/license-policies/{id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "License policy ID")
    ),
    responses(
        (status = 200, description = "License policy details", body = LicensePolicyResponse),
        (status = 404, description = "License policy not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_license_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<LicensePolicyResponse>> {
    let policy: LicensePolicy = sqlx::query_as("SELECT * FROM license_policies WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound(LICENSE_POLICY_NOT_FOUND_MSG.into()))?;
    // GHSA-gj2p-hv3v-g2cr: as the listing decides, with one answer for a
    // policy that does not exist and one out of the caller's reach.
    match policy.repository_id {
        Some(repo_id) => {
            require_repo_id_config_visible(&state.db, &auth, repo_id, LICENSE_POLICY_NOT_FOUND_MSG)
                .await?
        }
        None if !reads_global_policy(&auth) => {
            return Err(AppError::NotFound(LICENSE_POLICY_NOT_FOUND_MSG.into()));
        }
        None => {}
    }

    Ok(Json(LicensePolicyResponse::from(policy)))
}

/// Create or update a license policy
#[utoipa::path(
    post,
    path = "/license-policies",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    request_body = UpsertLicensePolicyRequest,
    responses(
        (status = 200, description = "Created or updated license policy", body = LicensePolicyResponse),
        (status = 422, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn upsert_license_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<UpsertLicensePolicyRequest>,
) -> Result<Json<LicensePolicyResponse>> {
    auth.require_admin()?;

    let action = PolicyAction::parse(&body.action)
        .ok_or_else(|| AppError::Validation(format!("Unknown action: {}", body.action)))?;

    let policy: LicensePolicy = sqlx::query_as(
        r#"
        INSERT INTO license_policies (
            repository_id, name, description, allowed_licenses,
            denied_licenses, allow_unknown, action, is_enabled
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (COALESCE(repository_id, '00000000-0000-0000-0000-000000000000'), name)
        DO UPDATE SET
            description = EXCLUDED.description,
            allowed_licenses = EXCLUDED.allowed_licenses,
            denied_licenses = EXCLUDED.denied_licenses,
            allow_unknown = EXCLUDED.allow_unknown,
            action = EXCLUDED.action,
            is_enabled = EXCLUDED.is_enabled,
            updated_at = NOW()
        RETURNING *
        "#,
    )
    .bind(body.repository_id)
    .bind(&body.name)
    .bind(&body.description)
    .bind(&body.allowed_licenses)
    .bind(&body.denied_licenses)
    .bind(body.allow_unknown)
    .bind(action.as_str())
    .bind(body.is_enabled)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(LicensePolicyResponse::from(policy)))
}

/// Delete a license policy
#[utoipa::path(
    delete,
    path = "/license-policies/{id}",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    params(
        ("id" = Uuid, Path, description = "License policy ID")
    ),
    responses(
        (status = 200, description = "License policy deleted", body = Object),
        (status = 404, description = "License policy not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn delete_license_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    auth.require_admin()?;

    sqlx::query("DELETE FROM license_policies WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// Check license compliance against policies
#[utoipa::path(
    post,
    path = "/check-compliance",
    context_path = "/api/v1/sbom",
    tag = "sbom",
    request_body = CheckLicenseComplianceRequest,
    responses(
        (status = 200, description = "License compliance result", body = LicenseCheckResult),
        (status = 403, description = "The token has no scope that reads a policy, or is restricted to repositories and the check would use the global policy", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "No license policy configured, or the repository is not visible to the caller", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub(crate) async fn check_license_compliance(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<CheckLicenseComplianceRequest>,
) -> Result<Json<LicenseCheckResult>> {
    // GHSA-gj2p-hv3v-g2cr: the answer describes a stored policy, so the token
    // needs a scope that reads one, and a repository-restricted credential
    // checks against its own repositories' policies only, never the global
    // one.
    if !reads_repository_config(&auth) {
        return Err(AppError::Authorization(
            "Token does not have required scope: read:repositories".to_string(),
        ));
    }
    let restricted = matches!(auth.allowed_repo_ids, AccessScope::Restricted(_));
    if restricted && body.repository_id.is_none() {
        return Err(AppError::Authorization(GLOBAL_POLICY_RESTRICTED_MSG.into()));
    }
    // Cross-repo authorization (#2443): a repo-scoped license-policy check reads
    // the targeted private repo's configured policy. Resolve the repo and apply
    // the same membership gate as the other repo-scoped SBOM routes
    // (existence-hiding 404) BEFORE reading. Missing repo, not-visible repo, and
    // no-policy all collapse to the same 404 so the id is not an existence
    // oracle. The global (no-repository) policy is org-wide and carries no
    // per-repo data, so it stays open to any signed-in user and to a token
    // that is not restricted to some repositories.
    if let Some(repo_id) = body.repository_id {
        let repo: Option<(Uuid, RepositoryVisibility)> =
            sqlx::query_as("SELECT id, visibility FROM repositories WHERE id = $1")
                .bind(repo_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        require_repo_visibility(&state.db, &auth, repo, NO_LICENSE_POLICY_MSG).await?;
    }

    let service = SbomService::new(state.db.clone());
    let policy = service
        .get_license_policy(body.repository_id)
        .await?
        .ok_or_else(|| AppError::NotFound(NO_LICENSE_POLICY_MSG.into()))?;
    // A repository with no policy of its own falls back to the global one,
    // which a repository-restricted credential does not read. Said plainly,
    // as a 403: the caller has already been shown to read this repository,
    // and a 404 worded like "no policy configured" would let a CI job that
    // takes 404 as "nothing to check" stop checking licenses without notice.
    if restricted && policy.repository_id.is_none() {
        return Err(AppError::Authorization(GLOBAL_POLICY_RESTRICTED_MSG.into()));
    }

    let result = service.check_license_compliance(&policy, &body.licenses);
    Ok(Json(result))
}

// === Helpers ===

/// Upper bound on rows surfaced into one SBOM document. Realistic
/// monorepos (Ubuntu 22.04 base + Java + Node) can exceed 5k packages
/// once `--list-all-pkgs` enumerates every apt package, JAR, and
/// node_module. The cap exists to keep one runaway scan from
/// generating an unbounded response; the alphabetical ordering on
/// `name` previously meant an attacker could position malicious
/// packages late in the alphabet to evade attestation. The new
/// ceiling is well above any realistic dep tree, and a truncated
/// response would log a warning so operators see it.
const SBOM_INVENTORY_ROW_CAP: i64 = 50_000;

/// Build a [`DependencyInfo`] from raw row fields, dropping rows whose
/// `name` is empty (data-quality filter shared by both read paths).
fn build_dep(
    name: String,
    version: Option<String>,
    purl: Option<String>,
    license: Option<String>,
) -> Option<DependencyInfo> {
    if name.is_empty() {
        None
    } else {
        Some(DependencyInfo {
            name,
            version,
            purl,
            license,
            sha256: None,
            cpe: None,
        })
    }
}

/// Extract dependencies for SBOM generation, merging scanner output with the
/// artifact's own declared dependencies (#870).
///
/// Sources, unioned by [`crate::services::declared_dependencies::merge_dependencies`]:
///
/// 1. **`scan_packages`** (full scanner inventory) windowed to each scan_type's
///    latest completed scan. When present, the SBOM is `complete`. The
///    DISTINCT ON picks the most recent scan per (artifact, scan_type); the
///    outer DISTINCT collapses identical cross-scanner rows (#903 / #1126).
/// 2. **`scan_findings`** legacy CVE-only fallback for artifacts scanned
///    before the inventory table existed. Marks the SBOM `partial`.
/// 3. **Declared dependencies** parsed from the artifact's own manifest (Maven
///    POM, npm `package.json`, Helm `Chart.yaml`). This is what keeps a bare
///    Maven jar that no scanner could enumerate from producing an empty,
///    authoritative-looking SBOM (the #870 defect). A declared-only result is
///    marked `declared`.
///
/// Returns the merged dependency list plus the completeness signal for
/// `generate_sbom_with_completeness` (`None` == `complete`, so fully scanned
/// artifacts keep byte-identical output and a warm content-hash cache).
///
/// Soft-deleted artifacts (`artifacts.is_deleted = true`) are excluded from
/// the scanner paths.
async fn extract_dependencies_for_artifact(
    state: &SharedState,
    artifact_id: Uuid,
) -> Result<(Vec<DependencyInfo>, Option<&'static str>)> {
    use crate::services::declared_dependencies as dd;

    let db = &state.db;

    // --- Source 1: scanner full inventory (scan_packages). Row tuple
    // (name, version, purl, license) is local to this read path. ---
    let packages_sql = format!(
        "{}
        SELECT DISTINCT sp.name, sp.version, sp.purl, sp.license
        FROM scan_packages sp
        WHERE sp.scan_result_id IN (SELECT id FROM latest_scans)
        ORDER BY sp.name
        LIMIT $2",
        crate::services::scanner_service::LATEST_SCANS_FOR_ARTIFACT_CTE,
    );
    #[allow(clippy::type_complexity)]
    let packages: Vec<(String, Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(&*packages_sql))
            .bind(artifact_id)
            .bind(SBOM_INVENTORY_ROW_CAP)
            .fetch_all(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let package_inventory = !packages.is_empty();
    if package_inventory && packages.len() as i64 >= SBOM_INVENTORY_ROW_CAP {
        tracing::warn!(
            "SBOM read for artifact {} hit the {} row cap; output may \
             be truncated. Investigate scanner output sizes.",
            artifact_id,
            SBOM_INVENTORY_ROW_CAP
        );
    }

    let mut scanner_deps: Vec<DependencyInfo> = packages
        .into_iter()
        .filter_map(|(name, version, purl, license)| build_dep(name, version, purl, license))
        .collect();

    // --- Source 2: legacy scan_findings (CVE-only) when no inventory. ---
    let mut findings_only = false;
    if !package_inventory {
        let findings_sql = format!(
            "{}
            SELECT DISTINCT
                COALESCE(sf.affected_component, sf.title) AS name,
                sf.affected_version AS version
            FROM scan_findings sf
            WHERE sf.scan_result_id IN (SELECT id FROM latest_scans)
            ORDER BY name
            LIMIT 1000",
            crate::services::scanner_service::LATEST_SCANS_FOR_ARTIFACT_CTE,
        );
        let findings: Vec<(String, Option<String>)> =
            sqlx::query_as(sqlx::AssertSqlSafe(&*findings_sql))
                .bind(artifact_id)
                .fetch_all(db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

        scanner_deps = findings
            .into_iter()
            .filter_map(|(name, version)| build_dep(name, version, None, None))
            .collect();
        findings_only = !scanner_deps.is_empty();
    }

    // --- Source 3: the artifact's own declared dependencies. ---
    let (declared, declared_unresolved) = declared_deps_for_artifact(state, artifact_id).await;

    // --- #4041: restate the artifact's own conda identity. Inventory rows
    // scanned before the qualified purl was persisted have `purl` NULL, and
    // the findings-only fallback never carried one; without this, the SBOM
    // for a conda artifact names every build of every subdir at once. ---
    if scanner_deps.iter().any(|d| d.purl.is_none()) {
        fill_conda_artifact_purls(state, artifact_id, &mut scanner_deps).await;
    }

    // --- #4043: restate vendored native components as candidate CPEs, so
    // the stored/on-demand SBOM carries the same NVD-matchable identity the
    // Dependency-Track submission does. Best-effort like the rest of this
    // read path: a failed lookup degrades to CPE-less rows. ---
    {
        #[allow(clippy::type_complexity)]
        let vendored_rows: Vec<(String, Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT name, version, source_url, git_url \
                 FROM package_vendored_components WHERE artifact_id = $1",
            )
            .bind(artifact_id)
            .fetch_all(db)
            .await
            .unwrap_or_default();
        if !vendored_rows.is_empty() {
            crate::services::scanner_service::attach_vendored_cpes(
                &mut scanner_deps,
                &vendored_rows,
            );
        }
    }

    Ok(dd::assemble_dependencies(
        scanner_deps,
        declared,
        package_inventory,
        findings_only,
        declared_unresolved,
    ))
}

/// Stamp the qualified conda purl onto purl-less dependency rows that name
/// the artifact itself (#4041).
///
/// Best-effort like the rest of this read path: a failed lookup degrades to
/// the pre-#4041 behavior (purl-less rows) rather than failing SBOM
/// generation. Non-conda artifacts return before touching the row set.
async fn fill_conda_artifact_purls(
    state: &SharedState,
    artifact_id: Uuid,
    deps: &mut [DependencyInfo],
) {
    let row = sqlx::query_as::<_, (String, String, Option<String>, Option<serde_json::Value>)>(
        "SELECT r.format::text, a.name, a.version, am.metadata
         FROM artifacts a
         JOIN repositories r ON r.id = a.repository_id
         LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
         WHERE a.id = $1 AND NOT a.is_deleted",
    )
    .bind(artifact_id)
    .fetch_optional(&state.db)
    .await;

    let row = match row {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                error = %e,
                "conda identity lookup failed; SBOM will omit the artifact's own purl"
            );
            return;
        }
    };
    let Some((format, name, version, metadata)) = row else {
        return;
    };
    crate::services::scanner_service::fill_conda_dependency_purls(
        &format,
        &name,
        version.as_deref(),
        metadata.as_ref(),
        deps,
    );
}

/// Load an artifact's declared (direct) dependencies from its stored manifest
/// metadata, with a Maven-only fallback that reads the `.pom` from object
/// storage when the stored metadata is missing or carries unresolved
/// `${property}` versions.
///
/// Best-effort: any error (missing metadata, unreadable storage, unparseable
/// manifest) yields an empty list rather than failing SBOM generation. Returns
/// `(deps, any_version_unresolved)`.
async fn declared_deps_for_artifact(
    state: &SharedState,
    artifact_id: Uuid,
) -> (Vec<DependencyInfo>, bool) {
    use crate::services::declared_dependencies as dd;

    // Repository format + stored manifest metadata in one lookup.
    let row = sqlx::query_as::<_, (String, Option<serde_json::Value>)>(
        "SELECT r.format::text, am.metadata
         FROM artifacts a
         JOIN repositories r ON r.id = a.repository_id
         LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
         WHERE a.id = $1 AND NOT a.is_deleted",
    )
    .bind(artifact_id)
    .fetch_optional(&state.db)
    .await;

    // Never swallow this silently: a decode/query failure here would drop the
    // artifact's declared dependencies and produce an empty SBOM that looks
    // authoritative (the #870 silent-success class). Log, then degrade.
    let row = match row {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                error = %e,
                "declared-dependency metadata lookup failed; SBOM will omit declared deps"
            );
            None
        }
    };

    let (format, metadata) = match row {
        Some((fmt, meta)) => (fmt.to_lowercase(), meta.unwrap_or(serde_json::Value::Null)),
        None => return (Vec::new(), false),
    };

    // Maven gets a storage-backed POM fallback (for property resolution and
    // pre-existing artifacts whose deps were never stored in metadata). Every
    // other format is metadata-only via the shared dispatcher.
    if format == "maven" {
        return maven_declared_deps(state, artifact_id, &metadata).await;
    }
    dd::declared_deps_from_manifest(&format, &metadata)
}

/// Maven declared dependencies: prefer the list stored in
/// `metadata["dependencies"]` at upload, but when it is empty or carries
/// unresolved `${property}` versions, read the sibling `.pom` from storage and
/// re-parse it with full property context. Returns `(deps, any_unresolved)`.
async fn maven_declared_deps(
    state: &SharedState,
    artifact_id: Uuid,
    metadata: &serde_json::Value,
) -> (Vec<DependencyInfo>, bool) {
    use crate::services::declared_dependencies as dd;

    let stored = metadata.get("dependencies");
    let stored_unresolved = stored
        .map(dd::maven_metadata_has_unresolved)
        .unwrap_or(false);
    let stored_deps = stored.map(dd::maven_deps_from_metadata).unwrap_or_default();

    if stored_deps.is_empty() || stored_unresolved {
        if let Some(pom) = load_maven_pom(state, artifact_id, metadata).await {
            let pom_deps = dd::maven_deps_from_pom(&pom);
            if !pom_deps.is_empty() {
                let unresolved = pom_deps.iter().any(|d| d.version.is_none());
                return (pom_deps, unresolved);
            }
        }
    }

    let unresolved = stored_unresolved || stored_deps.iter().any(|d| d.version.is_none());
    (stored_deps, unresolved)
}

/// Locate and parse the Maven POM for an artifact from object storage. Tries
/// the `.pom` recorded in `metadata["files"]` first, then derives the POM key
/// from the jar's own storage key. Returns `None` on any failure.
async fn load_maven_pom(
    state: &SharedState,
    artifact_id: Uuid,
    metadata: &serde_json::Value,
) -> Option<crate::formats::maven::PomProject> {
    use crate::formats::maven::MavenHandler;

    let (jar_key, backend, path): (String, String, String) = sqlx::query_as(
        "SELECT a.storage_key, r.storage_backend, r.storage_path
         FROM artifacts a JOIN repositories r ON r.id = a.repository_id
         WHERE a.id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()?;

    let location = crate::storage::StorageLocation { backend, path };
    let storage = state.storage_for_repo(&location).ok()?;

    let mut candidates: Vec<String> = Vec::new();
    // 1. A `.pom` recorded among the artifact's secondary files.
    if let Some(files) = metadata.get("files").and_then(|v| v.as_array()) {
        for f in files {
            let key = f.get("storageKey").and_then(|v| v.as_str());
            let ext = f.get("extension").and_then(|v| v.as_str());
            let is_pom = ext == Some("pom") || key.map(|k| k.ends_with(".pom")).unwrap_or(false);
            if is_pom {
                if let Some(k) = key {
                    candidates.push(k.to_string());
                }
            }
        }
    }
    // 2. Derive `<jar-key-without-ext>.pom` from the primary storage key.
    if let Some((stem, _ext)) = jar_key.rsplit_once('.') {
        candidates.push(format!("{}.pom", stem));
    }

    for key in candidates {
        if let Ok(bytes) = storage.get(&key).await {
            if let Ok(pom) = MavenHandler::parse_pom(&bytes) {
                return Some(pom);
            }
        }
    }
    None
}

/// Decide whether a caller can access a repo-scoped resource, returning
/// Err(NotFound, missing_msg) for both "resource does not exist" and
/// "exists but caller lacks access". 404-not-403 is deliberate: a 403
/// leaks existence of the resource id, which can be sensitive (private
/// package names enumerated by UUID guessing). Same pattern as format-
/// handler routes. (#903 F6.)
///
/// Extracted from `ensure_*_access` so the decision logic is unit-
/// testable without a DB; the helpers below are thin DB-lookup wrappers.
fn require_repo_access(
    auth: &AuthExtension,
    repo_id: Option<Uuid>,
    missing_msg: &'static str,
) -> Result<()> {
    let repo_id = repo_id.ok_or_else(|| AppError::NotFound(missing_msg.into()))?;
    if !auth.can_access_repo(repo_id) {
        return Err(AppError::NotFound(missing_msg.into()));
    }
    Ok(())
}

/// Full per-repo authorization for the SBOM repo-scoped read/write routes.
///
/// Combines the pure token-scope decision ([`require_repo_access`]) with a
/// private-repo membership check (`user_can_access_repo`) — i.e. the same
/// semantics as [`check_artifact_visibility`]. Before #2439 the `ensure_*`
/// wrappers ran token-scope ONLY, so any unrestricted JWT/token (which
/// `can_access_repo` always accepts) could read a private repo's SBOM/CVE
/// data. Admins bypass the membership check; public repos pass for everyone.
///
/// #3813 F4: the baseline is the VISIBILITY axis, not the deprecated
/// `is_public` mirror. This helper guards metadata *about* artifacts — the
/// dependency inventory and CVE history — and `check_artifact_visibility`
/// serves the artifact bytes themselves to any authenticated caller on an
/// `internal` repository. Metadata must not be harder to reach than the thing
/// it describes, so the predicate here is `allows_authenticated_read`, matching
/// that gate exactly. `private` is unchanged and still needs a grant.
///
/// `repo` carries `(repository_id, visibility)`; `None` means the resource row
/// does not exist (or is soft-deleted) and yields the existence-hiding 404
/// `missing_msg`. Membership denials also 404 (never 403) so a non-member
/// cannot enumerate resource ids by status code.
async fn require_repo_visibility(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    repo: Option<(Uuid, RepositoryVisibility)>,
    missing_msg: &'static str,
) -> Result<()> {
    // Token-scope + existence (the pure, unit-tested decision).
    require_repo_access(auth, repo.map(|(id, _)| id), missing_msg)?;
    let (repo_id, visibility) = repo.expect("require_repo_access rejects None repo");
    // GHSA-cq62-w9h8-9q63: a credential that may not read artifacts reads
    // what an anonymous caller reads, which past a public repository is
    // nothing.
    if !auth.reads_artifacts() && !visibility.allows_anonymous_read() {
        return Err(AppError::NotFound(missing_msg.into()));
    }
    if !visibility.allows_authenticated_read() && !auth.is_admin {
        let repo_service = crate::services::repository_service::RepositoryService::new(db.clone());
        if !repo_service
            .user_can_access_repo(
                repo_id,
                auth.user_id,
                // CONTENT (#3331): a private repository's dependency inventory
                // and CVE history. Every non-admin-reachable caller of this
                // helper is a GET; the one POST
                // (`update_cve_status_by_artifact_cve`) is gated on global admin
                // by `enforce_admin_audited` before it gets here, and admins
                // short-circuit above, so `read` narrows no mutation.
                crate::services::repository_service::RepoAccess::READ,
            )
            .await?
        {
            return Err(AppError::NotFound(missing_msg.into()));
        }
    }
    Ok(())
}

/// Resolve `repository_id → (id, visibility)` and apply
/// [`require_repo_visibility`] (#3174).
///
/// The repository-scoped sibling of [`ensure_artifact_repo_access`], for the
/// paths that are handed a bare `repository_id`. A repository id that does not
/// resolve yields the same existence-hiding 404 as one the caller may not see.
async fn ensure_repo_visibility(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    repo_id: Uuid,
) -> Result<()> {
    let repo: Option<(Uuid, RepositoryVisibility)> =
        sqlx::query_as("SELECT r.id, r.visibility FROM repositories r WHERE r.id = $1")
            .bind(repo_id)
            .fetch_optional(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    require_repo_visibility(db, auth, repo, "Repository not found").await
}

/// The repositories whose SBOM and CVE data this caller may read, as a scope
/// for the routes that aggregate across repositories (GHSA-m5cg-2v6v-hf7w).
///
/// The set form of [`require_repo_visibility`]: a repository is in it when it
/// is in the token's scope AND (it is not private OR the caller is an admin
/// OR holds a grant carrying `read` on it). The listing's grant predicate
/// (`GET /repositories`) is not used: it ignores the grant's actions, so a
/// `write`-only or other no-read grant would pass it. The private
/// repositories are decided by the read gate's own check,
/// `user_can_access_repo(.., READ)`, in its set form
/// (`private_repo_ids_user_can_access`), as [`require_repo_visibility`]
/// does for one repository. [`AuthExtension::access_scope`] alone is the token half
/// only, which is `Admin` (everything) for any unscoped caller, admin or not.
pub(crate) async fn readable_repo_scope(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
) -> Result<AccessScope> {
    readable_scope_for(db, auth, member_grant_visibility(Some(auth))).await
}

/// [`readable_repo_scope`] for repository CONFIGURATION rather than contents
/// (GHSA-gj2p-hv3v-g2cr): the license policy and the scan policy and config a
/// repository carries. The set form of
/// [`require_repo_id_config_visible`], so a repositories scope reaches it as
/// well as `read:artifacts`.
pub(crate) async fn config_readable_repo_scope(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
) -> Result<AccessScope> {
    readable_scope_for(db, auth, member_config_grant_visibility(Some(auth))).await
}

/// Whether this credential reads a GLOBAL (no repository) license or scan
/// policy (GHSA-gj2p-hv3v-g2cr). A global policy belongs to the instance, so
/// a credential restricted to some repositories does not read it, and a token
/// needs a scope that reads repository configuration, as for a repository's
/// own policy. Sessions and unrestricted tokens with such a scope do.
pub(crate) fn reads_global_policy(auth: &AuthExtension) -> bool {
    matches!(auth.allowed_repo_ids, AccessScope::Admin) && reads_repository_config(auth)
}

/// The scope behind [`readable_repo_scope`] and
/// [`config_readable_repo_scope`], for the grant half `visibility` the
/// credential's scopes decided.
async fn readable_scope_for(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    visibility: RepoVisibility,
) -> Result<AccessScope> {
    if matches!(visibility, RepoVisibility::All) {
        // An admin passes the visibility half everywhere; only the token
        // scope narrows it.
        return Ok(auth.access_scope());
    }
    // The listing's grant predicate ignores a grant's actions, so it is not
    // used here. Two queries whatever the number of repositories: every
    // repository the caller reads without a grant, and the private ones where
    // it holds READ, decided by the set form of
    // `user_can_access_repo(.., READ)` (#3331) rather than one round trip per
    // repository. A principal decided as anonymous reads public ones only.
    let (open_sql, user_id) = match visibility {
        RepoVisibility::User(user_id) => (
            "SELECT r.id FROM repositories r WHERE r.visibility <> 'private'",
            Some(user_id),
        ),
        _ => (
            "SELECT r.id FROM repositories r WHERE r.visibility = 'public'",
            None,
        ),
    };
    let open: Vec<Uuid> = sqlx::query_scalar(open_sql)
        .fetch_all(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let private = match user_id {
        Some(user_id) => {
            crate::services::repository_service::RepositoryService::new(db.clone())
                .private_repo_ids_user_can_access(
                    user_id,
                    crate::services::repository_service::RepoAccess::READ,
                )
                .await?
        }
        None => Vec::new(),
    };
    let ids: Vec<Uuid> = open
        .into_iter()
        .chain(private)
        .filter(|id| auth.can_access_repo(*id))
        .collect();
    Ok(AccessScope::Restricted(ids))
}

/// CVE history by CVE id, narrowed to the repositories the caller may read
/// (GHSA-m5cg-2v6v-hf7w) and to the MCP versions it is served (#5253). Shared
/// by the typed and the legacy route.
async fn readable_cve_history(
    state: &SharedState,
    auth: &AuthExtension,
    cve_id: &str,
) -> Result<Vec<crate::models::sbom::CveHistoryEntry>> {
    let scope = readable_repo_scope(&state.db, auth).await?;
    let entries = SbomService::new(state.db.clone())
        .get_cve_history_by_cve_id(cve_id, scope)
        .await?;
    let ids: Vec<Uuid> = entries.iter().map(|e| e.artifact_id).collect();
    let withheld = mcp_withheld(state, auth, &ids).await?;
    Ok(entries
        .into_iter()
        .filter(|e| !withheld.contains(&e.artifact_id))
        .collect())
}

/// The artifacts among `artifact_ids` the MCP serve decision withholds from
/// this caller (#5253): versions of an MCP registry that readers are not
/// served, for a caller who does not hold the registry. One query finds the
/// MCP artifacts; only those pay for the per-version decision.
async fn mcp_withheld(
    state: &SharedState,
    auth: &AuthExtension,
    artifact_ids: &[Uuid],
) -> Result<std::collections::HashSet<Uuid>> {
    let mut withheld = std::collections::HashSet::new();
    if artifact_ids.is_empty() {
        return Ok(withheld);
    }
    let mcp_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
         WHERE a.id = ANY($1) AND r.format = 'mcp'",
    )
    .bind(artifact_ids)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    for id in mcp_ids {
        if !crate::api::handlers::artifacts::mcp_servable(state, Some(auth), id).await? {
            withheld.insert(id);
        }
    }
    Ok(withheld)
}

/// [`ensure_artifact_repo_access`] for a read, plus the MCP serve decision
/// (#5253): an MCP server version readers are not served answers
/// `missing_msg`, as a missing artifact does, for a caller who does not hold
/// the registry.
async fn ensure_artifact_served(
    state: &SharedState,
    auth: &AuthExtension,
    artifact_id: Uuid,
    missing_msg: &'static str,
) -> Result<()> {
    ensure_artifact_repo_access(&state.db, auth, artifact_id, missing_msg).await?;
    if crate::api::handlers::artifacts::mcp_servable(state, Some(auth), artifact_id).await? {
        Ok(())
    } else {
        Err(AppError::NotFound(missing_msg.into()))
    }
}

/// Resolve `artifact_id → (repository_id, visibility)` and apply
/// [`require_repo_visibility`].
///
/// `missing_msg` is caller-supplied rather than hardcoded because this helper
/// guards endpoints with two different capability contracts: the SBOM read
/// endpoints (`list_sboms`, `get_sbom_by_artifact`) should 404 with
/// [`SBOM_NOT_AVAILABLE_MSG`], while the CVE-history endpoints
/// (`get_cve_history`, `get_cve_history_by_artifact`,
/// `update_cve_status_by_artifact_cve`) should 404 with
/// [`CVE_HISTORY_NOT_AVAILABLE_MSG`] — telling a CVE-history caller they're
/// "not eligible for SBOM generation" names the wrong capability (#3344
/// finding 2).
async fn ensure_artifact_repo_access(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    artifact_id: Uuid,
    missing_msg: &'static str,
) -> Result<()> {
    let repo: Option<(Uuid, RepositoryVisibility)> = sqlx::query_as(
        "SELECT r.id, r.visibility FROM artifacts a \
         JOIN repositories r ON r.id = a.repository_id \
         WHERE a.id = $1 AND NOT a.is_deleted",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    require_repo_visibility(db, auth, repo, missing_msg).await
}

/// Like [`ensure_artifact_repo_access`] but resolves through `sbom_documents`
/// when the caller has only the SBOM id.
async fn ensure_sbom_repo_access(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    sbom_id: Uuid,
) -> Result<()> {
    let repo: Option<(Uuid, RepositoryVisibility)> = sqlx::query_as(
        "SELECT r.id, r.visibility FROM sbom_documents s \
         JOIN repositories r ON r.id = s.repository_id \
         WHERE s.id = $1",
    )
    .bind(sbom_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    require_repo_visibility(db, auth, repo, "SBOM not found").await
}

/// Mutation gate for the by-id SBOM routes (GHSA-ww52-pmcg-f53c).
///
/// [`ensure_sbom_repo_access`] answers READ visibility only; deleting an SBOM
/// or persisting a converted document is a repository mutation, so after the
/// existence-hiding visibility check the caller must also hold the repository
/// `action` (`write`/`delete`) through the canonical deny-by-default
/// [`require_repo_action`] choke-point shared with artifact uploads/deletes.
async fn ensure_sbom_repo_action(
    state: &SharedState,
    auth: &AuthExtension,
    sbom_id: Uuid,
    action: &str,
) -> Result<()> {
    ensure_sbom_repo_access(&state.db, auth, sbom_id).await?;
    let repo_id: Option<Uuid> =
        sqlx::query_scalar("SELECT repository_id FROM sbom_documents WHERE id = $1")
            .bind(sbom_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let repo_id = repo_id.ok_or_else(|| AppError::NotFound("SBOM not found".to_string()))?;
    require_repo_action(auth, repo_id, action, &state.permission_service).await
}

#[derive(OpenApi)]
#[openapi(
    paths(
        generate_sbom,
        list_sboms,
        get_sbom,
        get_sbom_by_artifact,
        delete_sbom,
        get_sbom_components,
        convert_sbom,
        get_cve_history,
        get_cve_history_by_artifact,
        get_cve_history_by_cve,
        update_cve_status,
        update_cve_status_by_artifact_cve,
        get_cve_trends,
        list_license_policies,
        get_license_policy,
        upsert_license_policy,
        delete_license_policy,
        check_license_compliance,
        generate_environment_sbom,
        get_proxy_sbom,
    ),
    components(schemas(
        GenerateSbomRequest,
        ListSbomsQuery,
        ConvertSbomRequest,
        UpdateCveStatusRequest,
        GetCveTrendsQuery,
        CheckLicenseComplianceRequest,
        SbomResponse,
        SbomContentResponse,
        ComponentResponse,
        PaginatedComponentsResponse,
        ComponentsListResponse,
        LicensePolicyResponse,
        UpsertLicensePolicyRequest,
    ))
)]
pub struct SbomApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    // -----------------------------------------------------------------------
    // Proxy SBOM (#3344 follow-up)
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_sbom_format_defaults_to_cyclonedx() {
        assert!(matches!(
            parse_proxy_sbom_format(None),
            Ok(SbomFormat::CycloneDX)
        ));
        // An explicitly empty or whitespace-only value is the same as absent:
        // `?format=` is what a client sends when it has no preference.
        assert!(matches!(
            parse_proxy_sbom_format(Some("")),
            Ok(SbomFormat::CycloneDX)
        ));
        assert!(matches!(
            parse_proxy_sbom_format(Some("   ")),
            Ok(SbomFormat::CycloneDX)
        ));
    }

    #[test]
    fn proxy_sbom_format_accepts_both_formats_case_insensitively() {
        for raw in ["cyclonedx", "CycloneDX", "CYCLONEDX", " cyclonedx "] {
            assert!(
                matches!(
                    parse_proxy_sbom_format(Some(raw)),
                    Ok(SbomFormat::CycloneDX)
                ),
                "{raw} should parse as CycloneDX"
            );
        }
        for raw in ["spdx", "SPDX", " Spdx "] {
            assert!(
                matches!(parse_proxy_sbom_format(Some(raw)), Ok(SbomFormat::SPDX)),
                "{raw} should parse as SPDX"
            );
        }
    }

    /// A typo must be rejected, not silently served as the default. Falling
    /// back would make `format=cyclonedex` indistinguishable from the caller
    /// getting what they asked for.
    #[test]
    fn proxy_sbom_format_rejects_unknown_rather_than_falling_back() {
        for raw in ["cyclonedex", "spdx2", "json", "xml"] {
            let err = parse_proxy_sbom_format(Some(raw));
            assert!(err.is_err(), "{raw} must be rejected");
        }
    }

    // -----------------------------------------------------------------------
    // Environment SBOM (#4053)
    // -----------------------------------------------------------------------

    /// A two-platform conda-lock: linux-64 has pillow depending on libwebp;
    /// osx-64 has libwebp alone.
    fn environment_lock_fixture() -> &'static str {
        r#"version: 1
metadata:
  content_hash:
    linux-64: hash-linux
    osx-64: hash-osx
  channels:
  - url: conda-forge
    used_env_vars: []
  platforms:
  - linux-64
  - osx-64
package:
- name: libwebp
  version: 1.3.2
  manager: conda
  platform: linux-64
  dependencies: {}
  url: https://conda.anaconda.org/conda-forge/linux-64/libwebp-1.3.2-h1234_0.conda
  hash:
    sha256: aaaa1111
- name: pillow
  version: 10.0.1
  manager: conda
  platform: linux-64
  dependencies:
    libwebp: '>=1.3.2,<2.0a0'
  url: https://conda.anaconda.org/conda-forge/linux-64/pillow-10.0.1-py311h1111_0.conda
  hash:
    sha256: dddd1111
- name: libwebp
  version: 1.3.2
  manager: conda
  platform: osx-64
  dependencies: {}
  url: https://conda.anaconda.org/conda-forge/osx-64/libwebp-1.3.2-h8888_0.conda
  hash:
    sha256: aaaa3333
"#
    }

    /// Test view of [`render_environment_sbom`]: every graph, no ceiling to
    /// speak of, parsed back into a `Value`.
    fn environment_sbom_envelope(
        filename: &str,
        env: &LockedEnvironment,
        format: SbomFormat,
    ) -> serde_json::Value {
        let bytes = render_environment_sbom(
            filename,
            env,
            format,
            &ScopeSelection::default(),
            MAX_ENVIRONMENT_SBOM_RESPONSE_BYTES,
        )
        .expect("renders");
        serde_json::from_slice(&bytes).expect("the envelope is JSON")
    }

    #[test]
    fn environment_sbom_envelope_shape() {
        let env = environment_lock::parse_named_lockfile(
            "conda-lock.yml",
            environment_lock_fixture().as_bytes(),
        )
        .expect("fixture parses");
        let envelope = environment_sbom_envelope("conda-lock.yml", &env, SbomFormat::CycloneDX);

        assert_eq!(envelope["lockfile"].as_str(), Some("conda-lock.yml"));
        assert_eq!(envelope["lockfileFormat"].as_str(), Some("conda-lock"));
        assert_eq!(envelope["sbomFormat"].as_str(), Some("cyclonedx"));

        // One graph per platform, each a complete CycloneDX document.
        let graphs = envelope["graphs"].as_array().expect("graphs array");
        assert_eq!(graphs.len(), 2, "one document per platform");
        for graph in graphs {
            assert!(graph["platform"].is_string(), "graph names its platform");
            let doc = &graph["document"];
            assert_eq!(doc["bomFormat"].as_str(), Some("CycloneDX"));
            assert!(
                doc["dependencies"].is_array(),
                "environment documents carry dependency edges, not just components"
            );
        }

        // The parser's coverage summary travels with the graphs.
        assert_eq!(envelope["summary"]["scopes"].as_u64(), Some(2));
        assert_eq!(envelope["summary"]["memberships"].as_u64(), Some(3));
        assert_eq!(envelope["summary"]["edges"].as_u64(), Some(1));
    }

    #[test]
    fn environment_sbom_envelope_spdx() {
        let env = environment_lock::parse_named_lockfile(
            "conda-lock.yml",
            environment_lock_fixture().as_bytes(),
        )
        .expect("fixture parses");
        let envelope = environment_sbom_envelope("conda-lock.yml", &env, SbomFormat::SPDX);
        let graphs = envelope["graphs"].as_array().expect("graphs array");
        for graph in graphs {
            let doc = &graph["document"];
            assert_eq!(doc["spdxVersion"].as_str(), Some("SPDX-2.3"));
            assert!(
                doc["relationships"]
                    .as_array()
                    .expect("relationships")
                    .iter()
                    .any(|r| r["relationshipType"].as_str() == Some("DEPENDS_ON")
                        || graph["platform"].as_str() == Some("osx-64")),
                "the linux graph must carry a DEPENDS_ON edge"
            );
        }
    }

    /// The handler itself, invoked with real extractors: raw lockfile bytes
    /// in, per-platform documents out. No database is involved.
    #[tokio::test]
    async fn environment_sbom_handler_end_to_end() {
        use crate::api::handlers::test_db_helpers as tdh;
        let auth = tdh::make_auth(Uuid::new_v4(), "env-sbom-tester");
        let query = EnvironmentSbomQuery {
            filename: "conda-lock.yml".to_string(),
            format: None,
            environment: None,
            platform: None,
        };
        let EnvironmentSbomBody(body) = generate_environment_sbom(
            Extension(auth),
            Query(query),
            Bytes::from_static(environment_lock_fixture().as_bytes()),
        )
        .await
        .expect("handler renders the lockfile");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");

        let graphs = body["graphs"].as_array().expect("graphs array");
        assert_eq!(graphs.len(), 2, "one document per platform");
        let linux = graphs
            .iter()
            .find(|g| g["platform"].as_str() == Some("linux-64"))
            .expect("linux graph");
        let doc = &linux["document"];
        // pillow -> libwebp is an edge, not just two components in a list.
        let pillow_ref = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"].as_str() == Some("pillow"))
            .and_then(|c| c["bom-ref"].as_str())
            .expect("pillow bom-ref")
            .to_string();
        let pillow_entry = doc["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["ref"].as_str() == Some(pillow_ref.as_str()))
            .expect("pillow dependency entry");
        let targets: Vec<&str> = pillow_entry["dependsOn"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.as_str())
            .collect();
        assert_eq!(targets.len(), 1, "pillow depends on exactly libwebp");
        assert!(
            targets[0].contains("libwebp"),
            "the edge target is libwebp: {targets:?}"
        );
        // …and nothing in the osx document mentions pillow, which linux-64
        // alone resolved.
        let osx = graphs
            .iter()
            .find(|g| g["platform"].as_str() == Some("osx-64"))
            .expect("osx graph");
        assert!(!serde_json::to_string(&osx["document"])
            .unwrap()
            .contains("pillow"));
    }

    /// A garbage body is a 400-class validation error, not a panic or a 500.
    #[tokio::test]
    async fn environment_sbom_handler_rejects_unparseable_bytes() {
        use crate::api::handlers::test_db_helpers as tdh;
        let auth = tdh::make_auth(Uuid::new_v4(), "env-sbom-tester");
        let query = EnvironmentSbomQuery {
            filename: "conda-lock.yml".to_string(),
            format: Some("spdx".to_string()),
            environment: None,
            platform: None,
        };
        let err = generate_environment_sbom(
            Extension(auth),
            Query(query),
            Bytes::from_static(b"this is not a lockfile"),
        )
        .await;
        assert!(err.is_err(), "unparseable bytes must be rejected");
    }

    /// #4670: the response is bounded. A body that would pass the ceiling is
    /// a 422 naming the graphs (so the caller can ask for them one at a
    /// time), never a buffered response of whatever size the lockfile
    /// amplifies to; a per-platform request under the same ceiling renders.
    #[test]
    fn environment_sbom_is_refused_past_the_response_ceiling() {
        let env = environment_lock::parse_named_lockfile(
            "conda-lock.yml",
            environment_lock_fixture().as_bytes(),
        )
        .expect("fixture parses");
        let whole = render_environment_sbom(
            "conda-lock.yml",
            &env,
            SbomFormat::CycloneDX,
            &ScopeSelection::default(),
            usize::MAX,
        )
        .expect("renders uncapped");
        let linux = render_environment_sbom(
            "conda-lock.yml",
            &env,
            SbomFormat::CycloneDX,
            &ScopeSelection {
                environment: None,
                platform: Some("linux-64"),
            },
            usize::MAX,
        )
        .expect("renders one platform");
        assert!(linux.len() < whole.len());

        // A ceiling between the one-platform and the whole-environment size.
        // Each render stamps `Utc::now().to_rfc3339()`, whose fractional
        // seconds vary in length, so a later render can be a few bytes shorter
        // than `whole`. Take the midpoint of the gap rather than one byte
        // under `whole`, so the timestamp jitter cannot cross it.
        let gap = whole.len() - linux.len();
        assert!(
            gap > 256,
            "the fixture's graphs differ by more than the jitter: {gap}"
        );
        let ceiling = linux.len() + gap / 2;
        let err = render_environment_sbom(
            "conda-lock.yml",
            &env,
            SbomFormat::CycloneDX,
            &ScopeSelection::default(),
            ceiling,
        )
        .expect_err("a body past the ceiling must be refused");
        match &err {
            AppError::UnprocessableEntity(msg) => {
                assert!(msg.contains("?platform="), "points at the filter: {msg}");
                assert!(
                    msg.contains("linux-64") && msg.contains("osx-64"),
                    "names the graphs: {msg}"
                );
            }
            other => panic!("expected 422 UnprocessableEntity, got {other:?}"),
        }

        let filtered = render_environment_sbom(
            "conda-lock.yml",
            &env,
            SbomFormat::CycloneDX,
            &ScopeSelection {
                environment: None,
                platform: Some("linux-64"),
            },
            ceiling,
        )
        .expect("one platform fits under the same ceiling");
        let v: serde_json::Value = serde_json::from_slice(&filtered).expect("json");
        let graphs = v["graphs"].as_array().expect("graphs");
        assert_eq!(graphs.len(), 1);
        assert_eq!(graphs[0]["platform"], "linux-64");
        assert_eq!(
            v["summary"]["scopes"], 2,
            "the summary still describes the whole lockfile"
        );

        // A ceiling smaller than the envelope itself is refused too.
        assert!(matches!(
            render_environment_sbom(
                "conda-lock.yml",
                &env,
                SbomFormat::SPDX,
                &ScopeSelection::default(),
                8,
            ),
            Err(AppError::UnprocessableEntity(_))
        ));
    }

    /// A filter that matches no graph is a 400 naming the graphs there are,
    /// not an empty 200 that reads as an environment with nothing in it.
    #[tokio::test]
    async fn environment_sbom_filter_matching_nothing_is_a_validation_error() {
        use crate::api::handlers::test_db_helpers as tdh;
        let auth = tdh::make_auth(Uuid::new_v4(), "env-sbom-tester");
        let query = EnvironmentSbomQuery {
            filename: "conda-lock.yml".to_string(),
            format: None,
            environment: None,
            platform: Some("win-64".to_string()),
        };
        let err = generate_environment_sbom(
            Extension(auth),
            Query(query),
            Bytes::from_static(environment_lock_fixture().as_bytes()),
        )
        .await
        .expect_err("no win-64 graph");
        match err {
            AppError::Validation(msg) => assert!(msg.contains("osx-64"), "{msg}"),
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    /// The envelope names only the base name, never a caller-supplied path.
    #[test]
    fn environment_sbom_envelope_uses_base_name_only() {
        let env = environment_lock::parse_named_lockfile(
            "conda-lock.yml",
            environment_lock_fixture().as_bytes(),
        )
        .expect("fixture parses");
        let envelope =
            environment_sbom_envelope("../secrets/conda-lock.yml", &env, SbomFormat::CycloneDX);
        assert_eq!(envelope["lockfile"].as_str(), Some("conda-lock.yml"));
    }

    /// An unhandled lockfile name must be an error naming the reason, never an
    /// empty environment.
    #[test]
    fn environment_sbom_rejects_unhandled_lockfile_names() {
        let err = environment_lock::parse_named_lockfile("yarn.lock", b"{}".as_slice());
        assert!(err.is_err(), "yarn.lock is deliberately unhandled");
        let err = environment_lock::parse_named_lockfile("not-a-lockfile.txt", b"{}".as_slice());
        assert!(err.is_err(), "unrecognized names are rejected");
    }

    /// The empty-inventory message must never read as a clean or empty SBOM.
    /// A zero-component document would assert "this artifact has no
    /// dependencies", which is the same false-clean failure as the green
    /// all-clear shield this work exists to remove.
    #[test]
    fn proxy_sbom_absent_message_does_not_imply_an_empty_sbom() {
        let msg = PROXY_SBOM_NOT_RECORDED_MSG;
        assert!(
            msg.contains("No SBOM recorded"),
            "must state that no SBOM exists, not that the SBOM is empty"
        );
        // It must tell the operator how to get one, or the feature reports a
        // problem and offers no remedy.
        assert!(
            msg.contains("next time it is pulled"),
            "must name the remedy: pulling the artifact again records an inventory"
        );
        for forbidden in ["no components", "no dependencies", "clean", "empty"] {
            assert!(
                !msg.to_ascii_lowercase().contains(forbidden),
                "message must not imply the artifact has nothing in it: {forbidden}"
            );
        }
    }

    /// The path lookup must be repository-scoped and must exclude placeholder
    /// rows whose checksum has not been backfilled. `record_proxy_download`
    /// upserts those before content commits, and they can persist
    /// indefinitely, so they must resolve to "no inventory" rather than
    /// joining to nothing and rendering as an empty document.
    #[test]
    fn proxy_sbom_path_lookup_is_repo_scoped_and_skips_placeholders() {
        let source = include_str!("sbom.rs");
        let marker = "async fn get_proxy_sbom(";
        let start = source.find(marker).expect("handler not found");
        let rest = &source[start + marker.len()..];
        // Bound at a top-level closing brace: later declarations inside
        // `mod tests` are indented, so slicing to the next `async fn` would
        // run to EOF and pick up this test's own assertions.
        let body = &rest[..rest.find("\n}\n").unwrap_or(rest.len())];

        assert!(
            body.contains("repository_id = $1"),
            "path resolution must be scoped to the calling repository"
        );
        assert!(
            body.contains("checksum_sha256 IS NOT NULL"),
            "placeholder rows with a NULL checksum must not resolve"
        );
        let auth_at = body
            .find("auth.ok_or_else(")
            .expect("must reject an unauthenticated caller");
        let visible_at = body
            .find("require_visible(")
            .expect("must call require_visible");
        assert!(
            auth_at < visible_at,
            "authentication must be enforced BEFORE require_visible, which \
             returns early for public repositories"
        );
    }

    /// Seed one proxy-cached path with a recorded grype verdict, inventory and
    /// inventory completeness, the way the inline proxy scan persists them.
    async fn seed_proxy_inventory(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        path: &str,
        completeness: Option<&str>,
    ) -> String {
        use crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE;
        use crate::services::proxy_scan_service::{ProxyScanService, VERDICT_CLEAN};
        let digest = format!("{:0>64}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
             (repository_id, path, storage_key, metadata_key, size_bytes, checksum_sha256) \
             VALUES ($1, $2, $3, $4, 1024, $5)",
        )
        .bind(fx.repo_id)
        .bind(path)
        .bind(format!("proxy-cache/{}/{path}/__content__", fx.repo_key))
        .bind(format!(
            "proxy-cache/{}/{path}/__cache_meta__.json",
            fx.repo_key
        ))
        .bind(&digest)
        .execute(&fx.pool)
        .await
        .expect("seed proxy_cache_artifacts");

        let pss = ProxyScanService::new(fx.pool.clone());
        pss.record_verdict(
            &digest,
            PROXY_SCAN_TYPE,
            VERDICT_CLEAN,
            0,
            0,
            0,
            0,
            0,
            None,
            Some("grype-test"),
            Some(fx.repo_id),
        )
        .await
        .expect("seed verdict");
        let packages = vec![crate::models::security::RawPackage {
            name: "requests".to_string(),
            version: Some("2.31.0".to_string()),
            purl: Some("pkg:pypi/requests@2.31.0".to_string()),
            license: Some("Apache-2.0".to_string()),
            source_target: None,
        }];
        pss.record_packages(&digest, PROXY_SCAN_TYPE, &packages)
            .await
            .expect("seed inventory");
        pss.record_inventory_completeness(&digest, PROXY_SCAN_TYPE, completeness)
            .await
            .expect("seed completeness");
        digest
    }

    async fn teardown_proxy_inventory(pool: &sqlx::PgPool, digest: &str) {
        let _ = sqlx::query("DELETE FROM proxy_scan_packages WHERE checksum_sha256 = $1")
            .bind(digest)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(digest)
            .execute(pool)
            .await;
    }

    async fn call_proxy_sbom(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        path: &str,
        format: Option<&str>,
    ) -> serde_json::Value {
        use crate::api::handlers::test_db_helpers as tdh;
        let Json(doc) = get_proxy_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
            axum::extract::Path(fx.repo_key.clone()),
            Query(ProxySbomQuery {
                path: path.to_string(),
                format: format.map(str::to_string),
            }),
        )
        .await
        .expect("proxy sbom renders");
        doc
    }

    /// #4096: the one place the inline proxy scan persists its inventory must
    /// also persist that inventory's completeness, or the proxy SBOM marker
    /// can never light up in production however the read path is wired.
    #[test]
    fn proxy_inventory_writer_records_its_completeness() {
        let source = include_str!("proxy_helpers.rs");
        let write_at = source
            .find(".record_packages(digest, PROXY_SCAN_TYPE, &verdict.packages)")
            .expect("proxy inventory write not found");
        let after = &source[write_at..];
        let completeness_at = after
            .find(".record_inventory_completeness(")
            .expect("the inventory write must be followed by its completeness");
        assert!(
            after[completeness_at..].contains("verdict.scan_completeness.as_deref()"),
            "the completeness recorded must be the verdict's own"
        );
        assert!(
            completeness_at < after.find("\n}\n").unwrap_or(after.len()),
            "completeness must be recorded in the same function as the inventory"
        );
    }

    /// #4096: a partial proxy scan inventory must surface the completeness
    /// marker in the regenerated SBOM (CycloneDX `metadata.properties`, SPDX
    /// `creationInfo.comment`), and a complete one must not. Before the fix the
    /// handler hardcoded `None`, so the partial case rendered as authoritative.
    #[tokio::test]
    async fn proxy_sbom_carries_partial_inventory_marker() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("remote", "pypi").await else {
            return;
        };
        let partial_path = "packages/requests-2.31.0-py3-none-any.whl";
        let complete_path = "packages/requests-2.31.0.tar.gz";
        let partial = seed_proxy_inventory(&fx, partial_path, Some("partial")).await;
        let complete = seed_proxy_inventory(&fx, complete_path, None).await;

        let cdx_partial = call_proxy_sbom(&fx, partial_path, None).await;
        let spdx_partial = call_proxy_sbom(&fx, partial_path, Some("spdx")).await;
        let cdx_complete = call_proxy_sbom(&fx, complete_path, None).await;
        let spdx_complete = call_proxy_sbom(&fx, complete_path, Some("spdx")).await;

        teardown_proxy_inventory(&fx.pool, &partial).await;
        teardown_proxy_inventory(&fx.pool, &complete).await;
        fx.teardown().await;

        assert_eq!(
            cdx_partial["metadata"]["properties"],
            serde_json::json!([{
                "name": "artifact-keeper:scan-completeness",
                "value": "partial"
            }]),
            "partial inventory must carry the CycloneDX completeness marker: {cdx_partial}"
        );
        assert_eq!(
            cdx_partial["components"].as_array().map(Vec::len),
            Some(1),
            "the marker annotates the inventory, it does not replace it"
        );
        assert_eq!(
            spdx_partial["creationInfo"]["comment"],
            serde_json::json!("artifact-keeper scan-completeness: partial"),
            "partial inventory must carry the SPDX completeness comment: {spdx_partial}"
        );
        assert!(
            cdx_complete["metadata"].get("properties").is_none(),
            "a complete inventory carries no marker: {cdx_complete}"
        );
        assert!(
            spdx_complete["creationInfo"].get("comment").is_none(),
            "a complete inventory carries no SPDX comment: {spdx_complete}"
        );
    }

    // -----------------------------------------------------------------------
    // Default functions
    // -----------------------------------------------------------------------

    #[test]
    fn test_default_format() {
        assert_eq!(default_format(), "cyclonedx");
    }

    #[test]
    fn test_default_true() {
        assert!(default_true());
    }

    #[test]
    fn test_default_action() {
        assert_eq!(default_action(), "warn");
    }

    // -----------------------------------------------------------------------
    // SbomResponse From<SbomDocument>
    // -----------------------------------------------------------------------

    fn make_sbom_doc() -> SbomDocument {
        let now = Utc::now();
        SbomDocument {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            format: "cyclonedx".to_string(),
            format_version: "1.5".to_string(),
            spec_version: Some("1.5".to_string()),
            content: serde_json::json!({"components": []}),
            component_count: 10,
            dependency_count: 5,
            license_count: 3,
            licenses: vec![
                "MIT".to_string(),
                "Apache-2.0".to_string(),
                "BSD-3-Clause".to_string(),
            ],
            content_hash: "sha256:abc123".to_string(),
            generator: Some("syft".to_string()),
            generator_version: Some("0.90.0".to_string()),
            generated_at: now,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn test_sbom_response_from_document() {
        let doc = make_sbom_doc();
        let doc_id = doc.id;
        let doc_artifact = doc.artifact_id;
        let doc_repo = doc.repository_id;
        let resp = SbomResponse::from(doc);
        assert_eq!(resp.id, doc_id);
        assert_eq!(resp.artifact_id, doc_artifact);
        assert_eq!(resp.repository_id, doc_repo);
        assert_eq!(resp.format, "cyclonedx");
        assert_eq!(resp.format_version, "1.5");
        assert_eq!(resp.spec_version, Some("1.5".to_string()));
        assert_eq!(resp.component_count, 10);
        assert_eq!(resp.dependency_count, 5);
        assert_eq!(resp.license_count, 3);
        assert_eq!(resp.licenses.len(), 3);
        assert_eq!(resp.content_hash, "sha256:abc123");
        assert_eq!(resp.generator, Some("syft".to_string()));
        assert_eq!(resp.generator_version, Some("0.90.0".to_string()));
    }

    #[test]
    fn test_sbom_response_from_document_no_optionals() {
        let now = Utc::now();
        let doc = SbomDocument {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            format: "spdx".to_string(),
            format_version: "2.3".to_string(),
            spec_version: None,
            content: serde_json::json!({}),
            component_count: 0,
            dependency_count: 0,
            license_count: 0,
            licenses: vec![],
            content_hash: "sha256:empty".to_string(),
            generator: None,
            generator_version: None,
            generated_at: now,
            created_at: now,
            updated_at: now,
        };
        let resp = SbomResponse::from(doc);
        assert_eq!(resp.format, "spdx");
        assert!(resp.spec_version.is_none());
        assert!(resp.generator.is_none());
        assert!(resp.generator_version.is_none());
        assert!(resp.licenses.is_empty());
    }

    #[test]
    fn test_sbom_response_serialize() {
        let doc = make_sbom_doc();
        let resp = SbomResponse::from(doc);
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["format"], "cyclonedx");
        assert_eq!(json["component_count"], 10);
        assert!(json["licenses"].is_array());
    }

    // -----------------------------------------------------------------------
    // SbomContentResponse From<SbomDocument>
    // -----------------------------------------------------------------------

    #[test]
    fn test_sbom_content_response_from_document() {
        let doc = make_sbom_doc();
        let resp = SbomContentResponse::from(doc);
        assert_eq!(resp.metadata.format, "cyclonedx");
        assert!(resp.content.is_object());
    }

    #[test]
    fn test_sbom_content_response_preserves_content() {
        let now = Utc::now();
        let content = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [{"name": "serde", "version": "1.0"}]
        });
        let doc = SbomDocument {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            format: "cyclonedx".to_string(),
            format_version: "1.5".to_string(),
            spec_version: Some("1.5".to_string()),
            content: content.clone(),
            component_count: 1,
            dependency_count: 0,
            license_count: 0,
            licenses: vec![],
            content_hash: "hash".to_string(),
            generator: None,
            generator_version: None,
            generated_at: now,
            created_at: now,
            updated_at: now,
        };
        let resp = SbomContentResponse::from(doc);
        assert_eq!(resp.content, content);
        assert_eq!(resp.content["components"][0]["name"], "serde");
    }

    /// Contract pinned by release-gate `test-sbom-convert.sh` 2.5.a: the
    /// `/sbom/{id}/convert` response is a [`SbomContentResponse`], and when
    /// the target format is SPDX the serialized body must expose the SPDX
    /// document under `content` so the test's `.content.spdxVersion` /
    /// `.content.SPDXID` reads resolve. The handler previously returned a
    /// metadata-only `SbomResponse`, which carried neither field and made
    /// every convert-to-SPDX call look like it dropped `spdxVersion`.
    #[test]
    fn test_convert_response_surfaces_spdx_content_keys() {
        let now = Utc::now();
        let spdx_content = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "dataLicense": "CC0-1.0",
            "name": "artifact-sbom",
            "packages": []
        });
        let doc = SbomDocument {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            format: "spdx".to_string(),
            format_version: "2.3".to_string(),
            spec_version: Some("SPDX-2.3".to_string()),
            content: spdx_content,
            component_count: 0,
            dependency_count: 0,
            license_count: 0,
            licenses: vec![],
            content_hash: "hash".to_string(),
            generator: None,
            generator_version: None,
            generated_at: now,
            created_at: now,
            updated_at: now,
        };
        // The handler builds exactly this from `convert_sbom`'s SbomDocument.
        let resp = SbomContentResponse::from(doc);
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["content"]["spdxVersion"], "SPDX-2.3");
        assert_eq!(json["content"]["SPDXID"], "SPDXRef-DOCUMENT");
        // Metadata is flattened alongside content (id is load-bearing for the
        // round-trip step, which converts the returned id back).
        assert_eq!(json["format"], "spdx");
        assert!(json["id"].is_string());
    }

    /// Contract pinned by release-gate `test-sbom-convert.sh` 2.5.b
    /// (round-trip): converting back to CycloneDX must expose
    /// `content.bomFormat == "CycloneDX"`. The metadata-only response had no
    /// `content`, so the reverse conversion read an empty `bomFormat`.
    #[test]
    fn test_convert_response_surfaces_cyclonedx_bom_format() {
        let now = Utc::now();
        let cdx_content = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": []
        });
        let doc = SbomDocument {
            id: Uuid::new_v4(),
            artifact_id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            format: "cyclonedx".to_string(),
            format_version: "1.5".to_string(),
            spec_version: Some("CycloneDX 1.5".to_string()),
            content: cdx_content,
            component_count: 0,
            dependency_count: 0,
            license_count: 0,
            licenses: vec![],
            content_hash: "hash".to_string(),
            generator: None,
            generator_version: None,
            generated_at: now,
            created_at: now,
            updated_at: now,
        };
        let resp = SbomContentResponse::from(doc);
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["content"]["bomFormat"], "CycloneDX");
        assert_eq!(json["format"], "cyclonedx");
    }

    // -----------------------------------------------------------------------
    // ComponentResponse From<SbomComponent>
    // -----------------------------------------------------------------------

    #[test]
    fn test_component_response_from_sbom_component() {
        let now = Utc::now();
        let component = SbomComponent {
            id: Uuid::new_v4(),
            sbom_id: Uuid::new_v4(),
            name: "serde".to_string(),
            version: Some("1.0.195".to_string()),
            purl: Some("pkg:cargo/serde@1.0.195".to_string()),
            cpe: Some("cpe:2.3:a:serde:serde:1.0.195".to_string()),
            component_type: Some("library".to_string()),
            licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            sha256: Some("abc123".to_string()),
            sha1: Some("def456".to_string()),
            md5: Some("ghi789".to_string()),
            supplier: Some("serde-rs".to_string()),
            author: Some("David Tolnay".to_string()),
            external_refs: serde_json::json!([]),
            created_at: now,
        };
        let cid = component.id;
        let sbom_id = component.sbom_id;
        let resp = ComponentResponse::from(component);
        assert_eq!(resp.id, cid);
        assert_eq!(resp.sbom_id, sbom_id);
        assert_eq!(resp.name, "serde");
        assert_eq!(resp.version, Some("1.0.195".to_string()));
        assert_eq!(resp.purl, Some("pkg:cargo/serde@1.0.195".to_string()));
        assert_eq!(resp.cpe, Some("cpe:2.3:a:serde:serde:1.0.195".to_string()));
        assert_eq!(resp.component_type, Some("library".to_string()));
        assert_eq!(resp.licenses.len(), 2);
        assert_eq!(resp.sha256, Some("abc123".to_string()));
        assert_eq!(resp.sha1, Some("def456".to_string()));
        assert_eq!(resp.md5, Some("ghi789".to_string()));
        assert_eq!(resp.supplier, Some("serde-rs".to_string()));
        assert_eq!(resp.author, Some("David Tolnay".to_string()));
    }

    #[test]
    fn test_component_response_from_minimal_component() {
        let now = Utc::now();
        let component = SbomComponent {
            id: Uuid::new_v4(),
            sbom_id: Uuid::new_v4(),
            name: "unknown-lib".to_string(),
            version: None,
            purl: None,
            cpe: None,
            component_type: None,
            licenses: vec![],
            sha256: None,
            sha1: None,
            md5: None,
            supplier: None,
            author: None,
            external_refs: serde_json::json!(null),
            created_at: now,
        };
        let resp = ComponentResponse::from(component);
        assert_eq!(resp.name, "unknown-lib");
        assert!(resp.version.is_none());
        assert!(resp.purl.is_none());
        assert!(resp.licenses.is_empty());
    }

    #[test]
    fn test_component_response_serialize() {
        let now = Utc::now();
        let component = SbomComponent {
            id: Uuid::nil(),
            sbom_id: Uuid::nil(),
            name: "tokio".to_string(),
            version: Some("1.35.0".to_string()),
            purl: None,
            cpe: None,
            component_type: Some("library".to_string()),
            licenses: vec!["MIT".to_string()],
            sha256: None,
            sha1: None,
            md5: None,
            supplier: None,
            author: None,
            external_refs: serde_json::json!([]),
            created_at: now,
        };
        let resp = ComponentResponse::from(component);
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "tokio");
        assert_eq!(json["version"], "1.35.0");
        assert!(json["purl"].is_null());
    }

    // -----------------------------------------------------------------------
    // LicensePolicyResponse From<LicensePolicy>
    // -----------------------------------------------------------------------

    #[test]
    fn test_license_policy_response_from_policy() {
        let now = Utc::now();
        let repo_id = Uuid::new_v4();
        let policy = LicensePolicy {
            id: Uuid::new_v4(),
            repository_id: Some(repo_id),
            name: "strict-policy".to_string(),
            description: Some("Block GPL licenses".to_string()),
            allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            denied_licenses: vec!["GPL-3.0".to_string()],
            allow_unknown: false,
            action: PolicyAction::Block,
            is_enabled: true,
            created_at: now,
            updated_at: Some(now),
        };
        let pid = policy.id;
        let resp = LicensePolicyResponse::from(policy);
        assert_eq!(resp.id, pid);
        assert_eq!(resp.repository_id, Some(repo_id));
        assert_eq!(resp.name, "strict-policy");
        assert_eq!(resp.description, Some("Block GPL licenses".to_string()));
        assert_eq!(resp.allowed_licenses, vec!["MIT", "Apache-2.0"]);
        assert_eq!(resp.denied_licenses, vec!["GPL-3.0"]);
        assert!(!resp.allow_unknown);
        assert_eq!(resp.action, "block");
        assert!(resp.is_enabled);
        assert!(resp.updated_at.is_some());
    }

    #[test]
    fn test_license_policy_response_global_policy() {
        let now = Utc::now();
        let policy = LicensePolicy {
            id: Uuid::new_v4(),
            repository_id: None,
            name: "global-warn".to_string(),
            description: None,
            allowed_licenses: vec![],
            denied_licenses: vec![],
            allow_unknown: true,
            action: PolicyAction::Warn,
            is_enabled: true,
            created_at: now,
            updated_at: None,
        };
        let resp = LicensePolicyResponse::from(policy);
        assert!(resp.repository_id.is_none());
        assert_eq!(resp.action, "warn");
        assert!(resp.allow_unknown);
        assert!(resp.updated_at.is_none());
    }

    #[test]
    fn test_license_policy_response_allow_action() {
        let now = Utc::now();
        let policy = LicensePolicy {
            id: Uuid::new_v4(),
            repository_id: None,
            name: "permissive".to_string(),
            description: None,
            allowed_licenses: vec![],
            denied_licenses: vec![],
            allow_unknown: true,
            action: PolicyAction::Allow,
            is_enabled: false,
            created_at: now,
            updated_at: None,
        };
        let resp = LicensePolicyResponse::from(policy);
        assert_eq!(resp.action, "allow");
        assert!(!resp.is_enabled);
    }

    #[test]
    fn test_license_policy_response_serialize() {
        let now = Utc::now();
        let policy = LicensePolicy {
            id: Uuid::nil(),
            repository_id: None,
            name: "test".to_string(),
            description: None,
            allowed_licenses: vec!["MIT".to_string()],
            denied_licenses: vec![],
            allow_unknown: true,
            action: PolicyAction::Warn,
            is_enabled: true,
            created_at: now,
            updated_at: None,
        };
        let resp = LicensePolicyResponse::from(policy);
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "test");
        assert_eq!(json["action"], "warn");
        assert_eq!(json["allow_unknown"], true);
    }

    // -----------------------------------------------------------------------
    // Request deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_generate_sbom_request_deserialize_full() {
        let uid = Uuid::new_v4();
        let json = format!(
            r#"{{"artifact_id":"{}","format":"spdx","force_regenerate":true}}"#,
            uid
        );
        let req: GenerateSbomRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.artifact_id, uid);
        assert_eq!(req.format, "spdx");
        assert!(req.force_regenerate);
    }

    #[test]
    fn test_generate_sbom_request_defaults() {
        let uid = Uuid::new_v4();
        let json = format!(r#"{{"artifact_id":"{}"}}"#, uid);
        let req: GenerateSbomRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.format, "cyclonedx");
        assert!(!req.force_regenerate);
    }

    #[test]
    fn test_convert_sbom_request_deserialize() {
        let json = r#"{"target_format":"spdx"}"#;
        let req: ConvertSbomRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.target_format, "spdx");
    }

    #[test]
    fn test_update_cve_status_request_deserialize() {
        let json = r#"{"status":"acknowledged","reason":"Won't fix - not exploitable"}"#;
        let req: UpdateCveStatusRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.status, "acknowledged");
        assert_eq!(req.reason, Some("Won't fix - not exploitable".to_string()));
    }

    #[test]
    fn test_update_cve_status_request_no_reason() {
        let json = r#"{"status":"fixed"}"#;
        let req: UpdateCveStatusRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.status, "fixed");
        assert!(req.reason.is_none());
    }

    #[test]
    fn test_check_license_compliance_request_deserialize() {
        let json = r#"{"licenses":["MIT","GPL-3.0"]}"#;
        let req: CheckLicenseComplianceRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.licenses, vec!["MIT", "GPL-3.0"]);
        assert!(req.repository_id.is_none());
    }

    #[test]
    fn test_check_license_compliance_request_with_repo() {
        let rid = Uuid::new_v4();
        let json = format!(r#"{{"licenses":["Apache-2.0"],"repository_id":"{}"}}"#, rid);
        let req: CheckLicenseComplianceRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.repository_id, Some(rid));
    }

    #[test]
    fn test_upsert_license_policy_request_deserialize_full() {
        let rid = Uuid::new_v4();
        let json = format!(
            r#"{{
                "repository_id": "{}",
                "name": "strict",
                "description": "Strict policy",
                "allowed_licenses": ["MIT"],
                "denied_licenses": ["GPL-3.0"],
                "allow_unknown": false,
                "action": "block",
                "is_enabled": true
            }}"#,
            rid
        );
        let req: UpsertLicensePolicyRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.repository_id, Some(rid));
        assert_eq!(req.name, "strict");
        assert!(!req.allow_unknown);
        assert_eq!(req.action, "block");
        assert!(req.is_enabled);
    }

    #[test]
    fn test_upsert_license_policy_request_defaults() {
        let json = r#"{"name":"default","allowed_licenses":[],"denied_licenses":[]}"#;
        let req: UpsertLicensePolicyRequest = serde_json::from_str(json).unwrap();
        assert!(req.repository_id.is_none());
        assert!(req.description.is_none());
        assert!(req.allow_unknown); // default_true
        assert_eq!(req.action, "warn"); // default_action
        assert!(req.is_enabled); // default_true
    }

    // -----------------------------------------------------------------------
    // License-policy mutation gate: upsert_license_policy and
    // delete_license_policy call `auth.require_admin()?` as their first
    // statement, matching the gRPC SecurityPolicyService admin interceptor.
    // These tests cover both branches of that gate.
    // -----------------------------------------------------------------------

    fn make_policy_auth(is_admin: bool) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "policy-tester".to_string(),
            email: "policy-tester@example.com".to_string(),
            is_admin,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn test_license_policy_mutation_gate_rejects_non_admin() {
        let auth = make_policy_auth(false);
        let err = auth.require_admin().unwrap_err();
        assert!(matches!(err, AppError::Authorization(_)));
    }

    #[test]
    fn test_license_policy_mutation_gate_allows_admin() {
        let auth = make_policy_auth(true);
        assert!(auth.require_admin().is_ok());
    }

    #[test]
    fn test_list_sboms_query_deserialize() {
        let json = r#"{"format":"cyclonedx"}"#;
        let q: ListSbomsQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.format, Some("cyclonedx".to_string()));
        assert!(q.artifact_id.is_none());
        assert!(q.repository_id.is_none());
    }

    #[test]
    fn test_get_cve_trends_query_deserialize() {
        let json = r#"{"days":30}"#;
        let q: GetCveTrendsQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.days, Some(30));
        assert!(q.repository_id.is_none());
    }

    // -----------------------------------------------------------------------
    // build_dep: shared row→DependencyInfo helper used by both SBOM read
    // paths (scan_packages primary, scan_findings legacy fallback). #903.
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_dep_drops_empty_name() {
        assert!(
            build_dep(String::new(), Some("1.0".to_string()), None, None).is_none(),
            "data-quality filter: rows with empty name must not produce \
             a DependencyInfo (would otherwise serialize as a nameless \
             entry in the CycloneDX components array)"
        );
    }

    #[test]
    fn test_build_dep_preserves_all_fields() {
        let dep = build_dep(
            "body-parser".to_string(),
            Some("1.20.1".to_string()),
            Some("pkg:npm/body-parser@1.20.1".to_string()),
            Some("MIT".to_string()),
        )
        .expect("non-empty name must produce a DependencyInfo");
        assert_eq!(dep.name, "body-parser");
        assert_eq!(dep.version.as_deref(), Some("1.20.1"));
        assert_eq!(dep.purl.as_deref(), Some("pkg:npm/body-parser@1.20.1"));
        assert_eq!(dep.license.as_deref(), Some("MIT"));
        assert!(
            dep.sha256.is_none(),
            "sha256 is not yet sourced from scan_packages"
        );
    }

    #[test]
    fn test_build_dep_optional_fields_pass_through_as_none() {
        // Legacy scan_findings fallback supplies only (name, version); purl
        // and license are None. The helper must round-trip those Nones as
        // is — substituting empty strings would pollute CycloneDX output.
        let dep = build_dep("zlib".to_string(), None, None, None).unwrap();
        assert_eq!(dep.name, "zlib");
        assert!(dep.version.is_none());
        assert!(dep.purl.is_none());
        assert!(dep.license.is_none());
    }

    #[test]
    fn test_build_dep_single_char_name_is_allowed() {
        // Defensive: the empty-name check is exact, not length-bounded.
        // A single-char name (rare but valid: e.g. Go's `q`, Crates `c`)
        // must round-trip.
        let dep = build_dep("c".to_string(), None, None, None).unwrap();
        assert_eq!(dep.name, "c");
    }

    // -----------------------------------------------------------------------
    // SBOM_INVENTORY_ROW_CAP: enforce the documented contract that this
    // cap is set well above any realistic monorepo, and is the SAME
    // ceiling for the SBOM read path. Pinning the constant catches
    // accidental down-tunes that would re-introduce the truncation-by-
    // alphabetical-position attestation-evasion finding (security F1).
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // require_repo_access: pure decision used by ensure_*_access helpers.
    // Tests the four-way truth table without touching the DB. (#903 F6.)
    // -----------------------------------------------------------------------

    fn make_auth(allowed: Option<Vec<Uuid>>, is_api_token: bool) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::nil(),
            username: "test".to_string(),
            email: "test@example.com".to_string(),
            is_admin: false,
            is_api_token,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::from(allowed),
            iat_ms: None,
        }
    }

    #[test]
    fn test_require_repo_access_missing_resource_yields_404() {
        // The resource doesn't exist (or is soft-deleted) — the DB
        // lookup returned None. Must return NotFound regardless of
        // the caller's scope.
        let auth = make_auth(None, false);
        let err = require_repo_access(&auth, None, "SBOM not found").unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)));
    }

    #[test]
    fn test_capability_messages_do_not_claim_scanning_is_unavailable() {
        // #3344: the single shared message claimed "SBOM generation and
        // security scanning are available only for artifacts hosted in this
        // registry". The scanning half has been false since #2954: proxy-cached
        // artifacts are scanned at download time when scan-on-proxy is enabled.
        // Each endpoint now states only its own limitation.
        for msg in [
            SBOM_NOT_AVAILABLE_MSG,
            ON_DEMAND_SCAN_NOT_AVAILABLE_MSG,
            SIGNING_NOT_AVAILABLE_MSG,
            CVE_HISTORY_NOT_AVAILABLE_MSG,
        ] {
            assert!(
                !msg.contains("SBOM generation and security scanning"),
                "message still makes the blanket claim: {msg}"
            );
            assert_ne!(msg, "Artifact not found");
            assert!(
                msg.contains("proxy-cached remote artifacts") || msg.contains("proxy-cached"),
                "message should still name the proxy-cached case: {msg}"
            );
        }

        // The three messages for capabilities that DO have a proxy equivalent
        // must point the caller at it rather than dead-ending.
        assert!(SBOM_NOT_AVAILABLE_MSG.contains("scan-on-proxy"));
        assert!(ON_DEMAND_SCAN_NOT_AVAILABLE_MSG.contains("scan-on-proxy"));
        assert!(CVE_HISTORY_NOT_AVAILABLE_MSG.contains("scan-on-proxy"));

        // Signing has no proxy equivalent, so it must not imply one.
        assert!(!SIGNING_NOT_AVAILABLE_MSG.contains("scan-on-proxy"));

        // #3344 point 2: the message's value is that it explains the expected
        // case rather than saying "not found", so it must name the endpoint
        // that DOES answer the question — not merely assert that an answer
        // exists somewhere. Each route named here is mounted in
        // `security::repo_security_router` / `sbom::proxy_repo_router`; the
        // route-registration tests in those modules are what keep these
        // strings from naming a 404.
        for (msg, route) in [
            (SBOM_NOT_AVAILABLE_MSG, "/security/proxy-sbom"),
            (
                ON_DEMAND_SCAN_NOT_AVAILABLE_MSG,
                "/security/proxy-scans/rescan",
            ),
            (CVE_HISTORY_NOT_AVAILABLE_MSG, "/security/proxy-scans?path="),
        ] {
            assert!(
                msg.contains(route),
                "message must point the caller at {route}: {msg}"
            );
        }
        // Signing still dead-ends deliberately: there is no proxy signing
        // endpoint to point at, and inventing a pointer would be the same
        // class of stale claim #3344 was filed about.
        assert!(!SIGNING_NOT_AVAILABLE_MSG.contains("/security/proxy-"));

        // #3344 finding 1: proxy scan-at-download-time is wired only for
        // PyPI, npm and Docker/OCI. A message that talks about download-time
        // scanning must name exactly those formats rather than implying it
        // works for every proxy repo (e.g. Maven, Go, NuGet, RubyGems, none
        // of which wire scan_on_proxy to anything).
        for msg in [
            SBOM_NOT_AVAILABLE_MSG,
            ON_DEMAND_SCAN_NOT_AVAILABLE_MSG,
            CVE_HISTORY_NOT_AVAILABLE_MSG,
        ] {
            assert!(
                msg.contains("PyPI, npm and Docker/OCI"),
                "message describes download-time scanning but does not name \
                 the only formats it's wired for: {msg}"
            );
            assert!(
                !msg.contains("still"),
                "message should not claim scanning still/always happens \
                 for proxy-cached artifacts (overclaims for unsupported \
                 formats and over-cap artifacts): {msg}"
            );
        }

        // Signing has no download-time-scanning claim at all, so it must not
        // name the format list either.
        assert!(!SIGNING_NOT_AVAILABLE_MSG.contains("PyPI, npm and Docker/OCI"));
    }

    /// #3344 finding 3: nothing pinned which `*_NOT_AVAILABLE_MSG` constant
    /// each handler actually passes. `cargo test --lib` (no DB) exercised
    /// the constants' *content* but never their *wiring* — the eight
    /// production call sites below could have their constants permuted
    /// arbitrarily (e.g. `get_cve_history` handed the SBOM message, or
    /// `sign_artifact` handed the CVE-history message) and every existing
    /// test would still pass, because the DB-backed tests only assert on
    /// `AppError::NotFound(_)` variant, never on the message text.
    ///
    /// Source-grep because these handlers need a full DB-backed
    /// `SharedState` to invoke; follows the `body_of` pattern from
    /// `security.rs`'s `test_repo_security_handlers_enforce_tenant_gate`.
    #[test]
    fn test_endpoint_to_not_available_message_wiring_is_pinned() {
        fn body_of<'a>(source: &'a str, handler: &str) -> &'a str {
            let marker = format!("async fn {}(", handler);
            let start = source
                .find(&marker)
                .unwrap_or_else(|| panic!("handler `{}` not found", handler));
            let rest = &source[start + marker.len()..];
            let end = rest.find("\nasync fn ").unwrap_or(rest.len());
            &rest[..end]
        }

        let sbom_src = include_str!("sbom.rs");
        // SBOM read/write endpoints: eligible only for hosted artifacts,
        // with a proxy scan-on-proxy pointer.
        for handler in ["generate_sbom", "list_sboms", "get_sbom_by_artifact"] {
            let body = body_of(sbom_src, handler);
            assert!(
                body.contains("SBOM_NOT_AVAILABLE_MSG"),
                "{handler} must use SBOM_NOT_AVAILABLE_MSG for its not-found/\
                 not-eligible response"
            );
            assert!(
                !body.contains("CVE_HISTORY_NOT_AVAILABLE_MSG")
                    && !body.contains("ON_DEMAND_SCAN_NOT_AVAILABLE_MSG")
                    && !body.contains("SIGNING_NOT_AVAILABLE_MSG"),
                "{handler} must not also reference a different capability's \
                 not-available constant"
            );
        }

        // CVE-history endpoints: must NOT get the SBOM-specific message
        // (#3344 finding 2 — this is the exact defect this PR fixes).
        for handler in [
            "get_cve_history",
            "get_cve_history_by_artifact",
            "update_cve_status_by_artifact_cve",
        ] {
            let body = body_of(sbom_src, handler);
            assert!(
                body.contains("CVE_HISTORY_NOT_AVAILABLE_MSG"),
                "{handler} must use CVE_HISTORY_NOT_AVAILABLE_MSG, not the \
                 SBOM-specific message, for its not-found/not-eligible response"
            );
            assert!(
                !body.contains("SBOM_NOT_AVAILABLE_MSG"),
                "{handler} must not tell a CVE-history caller they're \
                 \"not eligible for SBOM generation\" (#3344 finding 2)"
            );
        }

        // On-demand scan trigger (security.rs) and signing (signing.rs) live
        // in different files; each must use its own capability's constant.
        let security_src = include_str!("security.rs");
        let trigger_scan_body = body_of(security_src, "trigger_scan");
        assert!(
            trigger_scan_body.contains("ON_DEMAND_SCAN_NOT_AVAILABLE_MSG"),
            "trigger_scan must use ON_DEMAND_SCAN_NOT_AVAILABLE_MSG"
        );
        assert!(
            !trigger_scan_body.contains("SBOM_NOT_AVAILABLE_MSG")
                && !trigger_scan_body.contains("CVE_HISTORY_NOT_AVAILABLE_MSG")
                && !trigger_scan_body.contains("SIGNING_NOT_AVAILABLE_MSG"),
            "trigger_scan must not also reference a different capability's \
             not-available constant"
        );

        let signing_src = include_str!("signing.rs");
        let sign_artifact_body = body_of(signing_src, "sign_artifact");
        assert!(
            sign_artifact_body.contains("SIGNING_NOT_AVAILABLE_MSG"),
            "sign_artifact must use SIGNING_NOT_AVAILABLE_MSG"
        );
        assert!(
            !sign_artifact_body.contains("SBOM_NOT_AVAILABLE_MSG")
                && !sign_artifact_body.contains("CVE_HISTORY_NOT_AVAILABLE_MSG")
                && !sign_artifact_body.contains("ON_DEMAND_SCAN_NOT_AVAILABLE_MSG"),
            "sign_artifact must not also reference a different capability's \
             not-available constant"
        );
    }

    // A test named `test_sbom_visibility_denial_uses_the_sbom_message` used to
    // live here. It passed `SBOM_NOT_AVAILABLE_MSG` into `require_repo_access`
    // and asserted the same constant came back out — tautological, since
    // `require_repo_access` returns whatever `missing_msg` it is given
    // (any string would have passed). That propagation behavior is already
    // covered generically, with two different messages, by
    // `test_require_repo_access_missing_msg_propagates` below. The actual
    // question the deleted test's name implied — *which* constant each
    // handler passes in — is what the source-scanning test
    // `test_endpoint_to_not_available_message_wiring_is_pinned` now pins.
    // Deleted rather than renamed (#3344 finding 4).

    #[test]
    fn test_require_repo_access_unrestricted_jwt_passes() {
        // JWT session (is_api_token = false): allowed_repo_ids is None,
        // can_access_repo always returns true.
        let auth = make_auth(None, false);
        let repo_id = Uuid::new_v4();
        require_repo_access(&auth, Some(repo_id), "SBOM not found")
            .expect("unrestricted auth must access any existing resource");
    }

    #[test]
    fn test_require_repo_access_scoped_token_with_access_passes() {
        // API token scoped to a whitelist that includes the resource's repo.
        let repo_id = Uuid::new_v4();
        let auth = make_auth(Some(vec![repo_id]), true);
        require_repo_access(&auth, Some(repo_id), "Artifact not found")
            .expect("scoped token whose whitelist includes repo must pass");
    }

    #[test]
    fn test_require_repo_access_scoped_token_without_access_yields_404_not_403() {
        // API token scoped to a different repo. Must return 404 (not 403)
        // so the caller cannot enumerate which UUIDs exist by status code.
        let auth = make_auth(Some(vec![Uuid::new_v4()]), true);
        let other_repo = Uuid::new_v4();
        let err = require_repo_access(&auth, Some(other_repo), "Artifact not found").unwrap_err();
        match err {
            AppError::NotFound(msg) => assert_eq!(msg, "Artifact not found"),
            other => panic!(
                "scoped token without access MUST return NotFound (404) \
                 to avoid existence-disclosure; got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_require_repo_access_missing_msg_propagates() {
        // The same helper is used by both ensure_artifact_repo_access and
        // ensure_sbom_repo_access; the per-call missing_msg must round-trip
        // unchanged so the response body matches the endpoint's contract.
        let auth = make_auth(None, false);
        let err = require_repo_access(&auth, None, "SBOM not found").unwrap_err();
        match err {
            AppError::NotFound(msg) => assert_eq!(msg, "SBOM not found"),
            _ => panic!("expected NotFound with the supplied missing_msg"),
        }

        let err = require_repo_access(&auth, None, "Artifact not found").unwrap_err();
        match err {
            AppError::NotFound(msg) => assert_eq!(msg, "Artifact not found"),
            _ => panic!("expected NotFound with the supplied missing_msg"),
        }
    }

    /// The biggest real-world dep tree we've measured is ~12k for a full
    /// Ubuntu 22.04 + Java + Node monorepo. The cap is 50k. Any future PR
    /// that drops this below 30k breaks compilation here, forcing a
    /// re-evaluation of the threat model documented at the const-site
    /// (attestation-evasion-by-truncation, #903 F1).
    const _: () = assert!(
        SBOM_INVENTORY_ROW_CAP >= 30_000,
        "SBOM_INVENTORY_ROW_CAP must remain comfortably above realistic \
         monorepo dep counts; see security review F1"
    );

    // -----------------------------------------------------------------------
    // Audit-log detail payloads (#1156). The handler bodies call into these
    // pure helpers so the audit-trail shape that SOC 2 / EU CRA auditors
    // read is exercised here without a Postgres pool.
    // -----------------------------------------------------------------------

    #[test]
    fn test_sbom_generated_details_contains_all_fields() {
        let sbom_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let v = sbom_generated_details(sbom_id, "cyclonedx", repo_id, true);
        assert_eq!(v["sbom_id"], sbom_id.to_string());
        assert_eq!(v["format"], "cyclonedx");
        assert_eq!(v["repository_id"], repo_id.to_string());
        assert_eq!(v["force_regenerate"], true);
    }

    #[test]
    fn test_sbom_generated_details_force_regenerate_false_is_recorded() {
        // The auditor needs to be able to tell a fresh generation from a
        // deliberate overwrite of an existing SBOM, so the boolean must be
        // present even when false (not just omitted).
        let v = sbom_generated_details(Uuid::new_v4(), "spdx", Uuid::new_v4(), false);
        assert_eq!(v["force_regenerate"], false);
        assert!(v.get("force_regenerate").is_some());
    }

    #[test]
    fn test_sbom_generated_details_preserves_format_string_verbatim() {
        // We pass `&doc.format` from the persisted SbomDocument, not the
        // normalized SbomFormat enum, so unusual stored values round-trip
        // unchanged into the audit details.
        let v = sbom_generated_details(Uuid::new_v4(), "SPDX-JSON-2.3", Uuid::new_v4(), true);
        assert_eq!(v["format"], "SPDX-JSON-2.3");
    }

    #[test]
    fn test_sbom_read_details_by_id_lookup() {
        let sbom_id = Uuid::new_v4();
        let v = sbom_read_details(sbom_id, "cyclonedx", "by_id");
        assert_eq!(v["sbom_id"], sbom_id.to_string());
        assert_eq!(v["format"], "cyclonedx");
        assert_eq!(v["lookup"], "by_id");
    }

    #[test]
    fn test_sbom_read_details_by_artifact_lookup() {
        let sbom_id = Uuid::new_v4();
        let v = sbom_read_details(sbom_id, "spdx", "by_artifact");
        assert_eq!(v["lookup"], "by_artifact");
        assert_eq!(v["format"], "spdx");
    }

    #[test]
    fn test_sbom_read_details_lookup_field_distinguishes_endpoints() {
        // Compliance reviewers correlate SBOM_READ entries with their
        // originating endpoint to spot automated scrapers vs interactive
        // viewers; the two payloads must therefore not be byte-identical.
        let id = Uuid::new_v4();
        let by_id = sbom_read_details(id, "cyclonedx", "by_id");
        let by_artifact = sbom_read_details(id, "cyclonedx", "by_artifact");
        assert_ne!(by_id, by_artifact);
        assert_ne!(by_id["lookup"], by_artifact["lookup"]);
    }

    #[test]
    fn test_sbom_audit_detail_payloads_are_valid_json_objects() {
        // Audit-log persistence stores `details` as JSONB; both helpers must
        // produce JSON *objects* (not arrays / scalars) so the column query
        // contract (`details->>'sbom_id'`) keeps working.
        let g = sbom_generated_details(Uuid::new_v4(), "cyclonedx", Uuid::new_v4(), false);
        let r = sbom_read_details(Uuid::new_v4(), "cyclonedx", "by_id");
        assert!(g.is_object(), "generated payload must be a JSON object");
        assert!(r.is_object(), "read payload must be a JSON object");
    }

    // -----------------------------------------------------------------------
    // is_valid_cve_id: regression coverage for #1375. The bug surfaced as a
    // bare HTTP 400 from `GET /sbom/cve/history/CVE-2019-10744` because the
    // path extractor was typed `Path<Uuid>`. The fix moves the validator into
    // application code so these cases are exercised in unit tests rather
    // than only at the route boundary.
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_valid_cve_id_release_gate_fixture() {
        // CVE-2019-10744 is the lodash 4.17.4 prototype-pollution fixture
        // pinned by the release-gate scan-completion tests. The 400 bug
        // (#1375) reproduced specifically on this id.
        assert!(is_valid_cve_id("CVE-2019-10744"));
    }

    #[test]
    fn test_is_valid_cve_id_five_digit_suffix() {
        assert!(is_valid_cve_id("CVE-2024-12345"));
    }

    #[test]
    fn test_is_valid_cve_id_six_digit_suffix() {
        // Modern CVE numbering exceeds 5 digits in high-volume years; the
        // validator must accept arbitrary digit counts >= 4 to keep working
        // as the catalogue grows.
        assert!(is_valid_cve_id("CVE-2024-123456"));
    }

    #[test]
    fn test_is_valid_cve_id_four_digit_suffix() {
        // CVE-1999-0001 is the canonical oldest valid id; 4 digits is the
        // documented minimum.
        assert!(is_valid_cve_id("CVE-1999-0001"));
    }

    #[test]
    fn test_is_valid_cve_id_lowercase_accepted() {
        // Callers sometimes lowercase the prefix; the response shape is
        // identical to upper-case so we accept it rather than 400ing.
        assert!(is_valid_cve_id("cve-2019-10744"));
    }

    #[test]
    fn test_is_valid_cve_id_rejects_short_suffix() {
        // < 4 digit suffix is malformed under NVD numbering.
        assert!(!is_valid_cve_id("CVE-2019-1"));
        assert!(!is_valid_cve_id("CVE-2019-12"));
        assert!(!is_valid_cve_id("CVE-2019-123"));
    }

    #[test]
    fn test_is_valid_cve_id_rejects_non_cve_string() {
        assert!(!is_valid_cve_id("not-a-cve"));
        assert!(!is_valid_cve_id(""));
        assert!(!is_valid_cve_id("uuid-style-string"));
    }

    #[test]
    fn test_is_valid_cve_id_rejects_wrong_year_shape() {
        // The year segment is exactly four ASCII digits.
        assert!(!is_valid_cve_id("CVE-19-10744"));
        assert!(!is_valid_cve_id("CVE-20191-10744"));
        assert!(!is_valid_cve_id("CVE-YYYY-10744"));
    }

    #[test]
    fn test_is_valid_cve_id_rejects_trailing_garbage() {
        // The canonical form is exactly two dashes; a stray suffix must not
        // pass.
        assert!(!is_valid_cve_id("CVE-2019-10744-extra"));
        // Trailing non-digit, non-whitespace bytes are not stripped.
        assert!(!is_valid_cve_id("CVE-2019-10744x"));
        assert!(!is_valid_cve_id("CVE-2019-1074a"));
    }

    #[test]
    fn test_is_valid_cve_id_strips_outer_whitespace() {
        // `trim` only — interior whitespace still invalidates.
        assert!(is_valid_cve_id("  CVE-2019-10744  "));
        assert!(!is_valid_cve_id("CVE -2019-10744"));
    }

    #[test]
    fn test_is_valid_cve_id_path_dispatch_distinguishes_uuid_vs_cve() {
        // The handler's dispatch decides UUID-first, CVE-id-second, else
        // 400. Make sure a UUID parses as a UUID (so artifact lookup wins)
        // and a CVE id parses as a CVE id (so cross-artifact lookup wins).
        let uuid = Uuid::new_v4();
        assert!(Uuid::parse_str(&uuid.to_string()).is_ok());
        assert!(!is_valid_cve_id(&uuid.to_string()));
        assert!(Uuid::parse_str("CVE-2019-10744").is_err());
        assert!(is_valid_cve_id("CVE-2019-10744"));
    }

    // -----------------------------------------------------------------------
    // is_valid_ghsa_id / is_valid_vuln_id: #1375 / B14. Grype reports
    // ecosystem advisories under a GHSA id, so the history endpoints must
    // accept `GHSA-xxxx-xxxx-xxxx` as well as `CVE-...`. These pin the GHSA
    // grammar and the CVE/GHSA union.
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_valid_ghsa_id_accepts_canonical_form() {
        // The lodash advisory grype reports for CVE-2019-10744.
        assert!(is_valid_ghsa_id("GHSA-jf85-cpcp-j695"));
        assert!(is_valid_ghsa_id("GHSA-abcd-1234-efgh"));
    }

    #[test]
    fn test_is_valid_ghsa_id_case_insensitive() {
        assert!(is_valid_ghsa_id("ghsa-jf85-cpcp-j695"));
        assert!(is_valid_ghsa_id("GHSA-JF85-CPCP-J695"));
    }

    #[test]
    fn test_is_valid_ghsa_id_rejects_malformed() {
        assert!(!is_valid_ghsa_id("GHSA-jf85-cpcp")); // only two groups
        assert!(!is_valid_ghsa_id("GHSA-jf85-cpcp-j695-extra")); // four groups
        assert!(!is_valid_ghsa_id("GHSA-jf8-cpcp-j695")); // group not four chars
        assert!(!is_valid_ghsa_id("GHSA-jf85-cpc!-j695")); // illegal char
        assert!(!is_valid_ghsa_id("CVE-2019-10744")); // not a GHSA
        assert!(!is_valid_ghsa_id(""));
        assert!(!is_valid_ghsa_id("GHSA"));
    }

    #[test]
    fn test_is_valid_vuln_id_accepts_both_families() {
        assert!(is_valid_vuln_id("CVE-2019-10744"));
        assert!(is_valid_vuln_id("GHSA-jf85-cpcp-j695"));
        assert!(!is_valid_vuln_id("not-a-vuln"));
        assert!(!is_valid_vuln_id(""));
    }

    #[test]
    fn test_classify_cve_history_path_accepts_ghsa_id() {
        // B14: a GHSA id must route to the cross-artifact lookup branch, not
        // 400. Normalized to upper-case like the CVE path.
        let result = classify_cve_history_path("GHSA-jf85-cpcp-j695");
        assert_eq!(
            result,
            CveHistoryPath::Cve("GHSA-JF85-CPCP-J695".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // classify_cve_history_path: pure dispatch over the overloaded path
    // parameter. Pulled out of the async handler so the routing decision
    // (UUID first, CVE second, else 400) is unit-testable. (#1375)
    // -----------------------------------------------------------------------

    #[test]
    fn test_classify_cve_history_path_uuid_wins() {
        let uuid = Uuid::new_v4();
        let result = classify_cve_history_path(&uuid.to_string());
        assert_eq!(result, CveHistoryPath::Artifact(uuid));
    }

    #[test]
    fn test_classify_cve_history_path_cve_id_release_gate_fixture() {
        // CVE-2019-10744 is the release-gate fixture; the pre-fix
        // Path<Uuid> extractor 400'd it. Now it must route to the CVE
        // branch.
        let result = classify_cve_history_path("CVE-2019-10744");
        assert_eq!(result, CveHistoryPath::Cve("CVE-2019-10744".to_string()));
    }

    #[test]
    fn test_classify_cve_history_path_cve_id_normalizes_to_upper() {
        // Lower-case input must normalize to canonical upper-case before
        // hitting the lookup, so the case-insensitive DB compare lives
        // in one place.
        let result = classify_cve_history_path("cve-2024-12345");
        assert_eq!(result, CveHistoryPath::Cve("CVE-2024-12345".to_string()));
    }

    #[test]
    fn test_classify_cve_history_path_cve_id_trims_whitespace() {
        // Reverse-proxy / curl quirks sometimes leave leading whitespace;
        // the classify step must strip it before forwarding.
        let result = classify_cve_history_path("  CVE-2024-1234  ");
        assert_eq!(result, CveHistoryPath::Cve("CVE-2024-1234".to_string()));
    }

    #[test]
    fn test_classify_cve_history_path_invalid_returns_invalid() {
        assert_eq!(
            classify_cve_history_path("not-a-uuid"),
            CveHistoryPath::Invalid
        );
        assert_eq!(classify_cve_history_path(""), CveHistoryPath::Invalid);
        // 7-byte malformed UUID-ish string.
        assert_eq!(
            classify_cve_history_path("abcdefg"),
            CveHistoryPath::Invalid
        );
        // CVE-shape but invalid (suffix too short).
        assert_eq!(
            classify_cve_history_path("CVE-2024-1"),
            CveHistoryPath::Invalid
        );
    }

    #[test]
    fn test_classify_cve_history_path_uuid_preferred_over_cve_id() {
        // A canonical UUID never matches the CVE shape (no leading
        // "CVE-"), so this is mostly a smoke check that the UUID branch
        // runs first. If someone ever changed `is_valid_cve_id` to match
        // arbitrary strings, this test would catch the routing flip.
        let uuid_str = "12345678-1234-1234-1234-123456789abc";
        match classify_cve_history_path(uuid_str) {
            CveHistoryPath::Artifact(_) => (),
            other => panic!("expected Artifact, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // 400 error wording: pin the strings so a refactor that renames them
    // does not silently break clients that grep the body for keywords.
    // -----------------------------------------------------------------------

    #[test]
    fn test_invalid_cve_history_path_message_includes_offending_id() {
        let msg = invalid_cve_history_path_message("zzz");
        assert!(msg.contains("zzz"));
        assert!(msg.contains("UUID"));
        assert!(msg.contains("CVE-YYYY-N"));
    }

    #[test]
    fn test_invalid_cve_id_route_message_includes_offending_id() {
        let msg = invalid_cve_id_route_message("CVE-bad");
        assert!(msg.contains("CVE-bad"));
        assert!(msg.contains("CVE-YYYY-N"));
        // The typed-route message must NOT mention "UUID" since the route
        // does not accept UUIDs.
        assert!(!msg.contains("UUID"));
    }

    #[test]
    fn test_invalid_cve_history_path_message_distinct_from_typed_route_message() {
        // The overloaded route and the typed CVE route emit different
        // messages because they accept different shapes; pin that they
        // do not collapse.
        let overload = invalid_cve_history_path_message("xxx");
        let typed = invalid_cve_id_route_message("xxx");
        assert_ne!(overload, typed);
    }

    // -----------------------------------------------------------------------
    // #1438 (1c): POST /sbom/cve/status/{uuid} for a missing id used to
    // surface `sqlx::Error::RowNotFound` as 500 DATABASE_ERROR. The handler
    // now maps that one variant to NotFound (404) explicitly. The mapping
    // is a small inline closure inside `update_cve_status`; we replicate
    // the exact match arm here so the contract is pinned without spinning
    // up Postgres.
    // -----------------------------------------------------------------------

    fn map_update_cve_status_err(id: Uuid, e: AppError) -> AppError {
        match e {
            AppError::Sqlx(sqlx::Error::RowNotFound) => {
                AppError::NotFound(format!("CVE history entry {} not found", id))
            }
            other => other,
        }
    }

    #[test]
    fn test_update_cve_status_maps_row_not_found_to_404() {
        let id = Uuid::new_v4();
        let err = AppError::Sqlx(sqlx::Error::RowNotFound);
        match map_update_cve_status_err(id, err) {
            AppError::NotFound(msg) => {
                assert!(msg.contains(&id.to_string()));
                assert!(msg.contains("CVE history entry"));
            }
            other => panic!("expected NotFound, got {:?}", other),
        }
    }

    #[test]
    fn test_update_cve_status_passes_through_other_db_errors() {
        // A non-RowNotFound sqlx error must keep flowing as a DB error so
        // operators still see 500s for genuine database failures.
        let id = Uuid::new_v4();
        let err = AppError::Sqlx(sqlx::Error::PoolTimedOut);
        match map_update_cve_status_err(id, err) {
            AppError::Sqlx(sqlx::Error::PoolTimedOut) => {}
            other => panic!(
                "expected Sqlx(PoolTimedOut) to pass through, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_update_cve_status_passes_through_validation_errors() {
        // Validation errors (e.g. unknown status string) reach the mapper
        // unchanged so the client sees the original 400 message.
        let id = Uuid::new_v4();
        let err = AppError::Validation("Unknown status: maybe".to_string());
        match map_update_cve_status_err(id, err) {
            AppError::Validation(msg) => assert_eq!(msg, "Unknown status: maybe"),
            other => panic!("expected Validation to pass through, got {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // #1426: synth-id acknowledge path.
    //
    // The new route `POST /cve/status/by-artifact/{artifact_id}/by-cve/{cve_id}`
    // exists because synth ids returned by the Security tab have no row in
    // `cve_history` and the legacy `POST /cve/status/{id}` route 404s on
    // them. Tests below cover the pure input-validation portion of the
    // handler (CVE id shape) so the contract is pinned without spinning up
    // Postgres or Axum.
    // -----------------------------------------------------------------------

    #[test]
    fn test_update_cve_status_by_artifact_cve_rejects_malformed_cve_id() {
        // The handler must short-circuit with a Validation error before
        // hitting the DB if the CVE id is neither a CVE nor a GHSA id.
        assert!(!is_valid_vuln_id("not-a-cve"));
        assert!(!is_valid_vuln_id(""));
        assert!(!is_valid_vuln_id("CVE-2024"));
    }

    #[test]
    fn test_update_cve_status_by_artifact_cve_accepts_cve_and_ghsa_ids() {
        // Both CVE-YYYY-N and GHSA-xxxx-xxxx-xxxx ids must be accepted so
        // the Security tab can surface findings from either source.
        assert!(is_valid_vuln_id("CVE-2019-10744"));
        assert!(is_valid_vuln_id("GHSA-jf85-cpcp-j695"));
    }

    #[test]
    fn test_update_cve_status_by_artifact_cve_validation_message_distinguishable() {
        // Reuses the same wording the typed `/cve/history/by-cve/` route
        // produces; pin that so a future split of the message doesn't
        // silently regress the client-visible 400 body.
        let msg = invalid_cve_id_route_message("not-a-cve");
        assert!(msg.contains("not-a-cve"));
        assert!(msg.contains("CVE-YYYY-N"));
    }

    // -----------------------------------------------------------------------
    // #1426: DB-backed handler coverage for update_cve_status_by_artifact_cve
    //
    // These exercise the full handler call chain (CVE-id validation,
    // ensure_artifact_repo_access, CveStatus::parse, service invocation,
    // JSON serialization) against a real Postgres pool. They no-op when
    // `DATABASE_URL` is unset so `cargo test --lib` still works locally,
    // and run in CI's coverage job where Postgres is seeded.
    // -----------------------------------------------------------------------

    /// Seed one scan_findings row tied to (artifact, cve_id) using the same
    /// shape the scanner ingest path writes. Mirrors the helpers in
    /// `services::sbom_service::tests` but lives here so handler tests
    /// don't depend on internal service plumbing.
    async fn seed_finding_for_handler(
        pool: &sqlx::PgPool,
        artifact_id: Uuid,
        repo_id: Uuid,
        cve_id: &str,
        severity: &str,
    ) {
        let scan_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO scan_results (id, artifact_id, repository_id, scan_type,
                                      status, findings_count, started_at, completed_at)
            VALUES ($1, $2, $3, 'dependency', 'completed', 1, NOW(), NOW())
            "#,
        )
        .bind(scan_id)
        .bind(artifact_id)
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("seed scan_result");

        sqlx::query(
            r#"
            INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title,
                                       cve_id, source, is_acknowledged)
            VALUES ($1, $2, $3, $4, $5, 'trivy', false)
            "#,
        )
        .bind(scan_id)
        .bind(artifact_id)
        .bind(severity)
        .bind(format!("test {}", cve_id))
        .bind(cve_id)
        .execute(pool)
        .await
        .expect("seed scan_finding");
    }

    /// Seed an artifact row attached to the fixture's repo so
    /// `ensure_artifact_repo_access` finds it.
    async fn seed_artifact_for_handler(pool: &sqlx::PgPool, repo_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        let path = format!("{}/{}", repo_id, id);
        sqlx::query(
            r#"
            INSERT INTO artifacts (id, repository_id, name, path, version,
                                   size_bytes, checksum_sha256, content_type,
                                   storage_key, is_deleted)
            VALUES ($1, $2, $3, $4, '1.0.0', 1024, $5,
                    'application/octet-stream', $4, false)
            "#,
        )
        .bind(id)
        .bind(repo_id)
        .bind(format!("handler-art-{}", id))
        .bind(&path)
        .bind(format!("sha256-handler-{}", id))
        .execute(pool)
        .await
        .expect("seed artifact for handler test");
        id
    }

    /// Drop scan_findings/scan_results owned by this repo. Used in addition
    /// to `tdh::cleanup` because that helper only knows about artifacts +
    /// repositories.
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

    #[tokio::test]
    async fn test_handler_rejects_malformed_cve_id_before_db_lookup() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "not-a-cve".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: None,
            }),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        match result {
            Err(AppError::Validation(msg)) => {
                assert!(msg.contains("not-a-cve"));
            }
            other => panic!("expected Validation, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_handler_rejects_unknown_status_string() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        // `CveStatus::parse` returns None for any string outside the four
        // known variants. Handler must surface that as 400 with the
        // original status text echoed so the client can debug.
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "CVE-2024-8888".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "definitely-not-a-status".to_string(),
                reason: None,
            }),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        match result {
            Err(AppError::Validation(msg)) => {
                assert!(msg.contains("definitely-not-a-status"));
            }
            other => panic!("expected Validation, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_handler_acknowledge_happy_path_returns_synth_entry() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, "CVE-2024-1010", "high").await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "CVE-2024-1010".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: Some("handler test reason".to_string()),
            }),
        )
        .await;

        let entry = match &result {
            Ok(axum::Json(e)) => e.clone(),
            Err(err) => {
                teardown_scans(&fx.pool, fx.repo_id).await;
                fx.teardown().await;
                panic!("expected Ok, got {:?}", err);
            }
        };

        assert_eq!(entry.artifact_id, artifact_id);
        assert_eq!(entry.cve_id.to_ascii_uppercase(), "CVE-2024-1010");
        assert_eq!(entry.status, "acknowledged");

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_handler_fixed_status_returns_validation_error() {
        // `Fixed` is the curated-only lifecycle state; the handler must
        // surface a 400 (Validation) rather than 500 or silent coercion.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, "CVE-2024-2020", "low").await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "CVE-2024-2020".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "fixed".to_string(),
                reason: None,
            }),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        match result {
            Err(AppError::Validation(msg)) => {
                assert!(msg.to_lowercase().contains("fixed"));
            }
            other => panic!("expected Validation, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_handler_no_matching_scan_findings_returns_not_found() {
        // Artifact exists and access check passes, but no scan_findings
        // row matches (artifact, cve) -- handler must turn the service's
        // NotFound into a 404, never a 500.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "CVE-2024-3030".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: None,
            }),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        match result {
            Err(AppError::NotFound(msg)) => {
                assert!(msg.contains("CVE-2024-3030"));
            }
            other => panic!("expected NotFound, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_handler_normalizes_lowercase_cve_id_input() {
        // The Security tab can surface mixed-case CVE ids depending on the
        // scanner source; the handler must upper-case the input before
        // calling the service so the canonical comparison still matches.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, "CVE-2024-4040", "medium")
            .await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        // Send the CVE id lower-cased: handler must still match.
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "cve-2024-4040".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: None,
            }),
        )
        .await;

        let ok = result.is_ok();
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
        assert!(ok, "lower-case CVE id input must still match the row");
    }

    #[tokio::test]
    async fn test_handler_accepts_ghsa_id() {
        // GHSA-xxxx-xxxx-xxxx ids must reach the service path without
        // being rejected by `is_valid_vuln_id`.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(
            &fx.pool,
            artifact_id,
            fx.repo_id,
            "GHSA-jf85-cpcp-j695",
            "high",
        )
        .await;

        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "GHSA-jf85-cpcp-j695".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "false_positive".to_string(),
                reason: Some("not exploitable".to_string()),
            }),
        )
        .await;

        let entry = match &result {
            Ok(axum::Json(e)) => e.clone(),
            Err(err) => {
                teardown_scans(&fx.pool, fx.repo_id).await;
                fx.teardown().await;
                panic!("expected Ok for GHSA id, got {:?}", err);
            }
        };
        // false_positive collapses to "acknowledged" on the synth aggregate
        // (scan_findings has no separate FP column).
        assert_eq!(entry.status, "acknowledged");

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
    }

    /// #2321 G3 (denial): mutating CVE triage state is now admin-only. A
    /// non-admin caller — even a legitimate repo member (developer role) who
    /// would pass every downstream check — is rejected 403 at the admin gate,
    /// BEFORE any lookup or mutation. The admin-authorized happy-path tests
    /// above are the matching legit-success coverage. (Formerly asserted a
    /// repo-scope 404; the handler is now gated one tier higher, on global
    /// admin, so repo-scope no longer decides this route.)
    #[tokio::test]
    async fn test_handler_update_cve_status_requires_admin() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, "CVE-2024-5050", "high").await;
        // Legitimate repo member — proves the gate is on GLOBAL admin, not repo
        // access.
        tdh::grant_repo_access(&fx.pool, fx.repo_id, fx.user_id).await;
        let auth = tdh::make_auth(fx.user_id, &fx.username);

        let result = super::update_cve_status_by_artifact_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Path((artifact_id, "CVE-2024-5050".to_string())),
            axum::Json(UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: None,
            }),
        )
        .await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;

        match result {
            Err(AppError::Authorization(_)) => {}
            other => panic!(
                "expected Authorization (admin-only) denial, got {:?}",
                other
            ),
        }
    }

    // -----------------------------------------------------------------------
    // #2439 cross-repo authorization for the SBOM routes.
    //
    // (a) generate_sbom (WRITE): a member holding the repository `write`
    //     action may generate; a non-member gets an existence-hiding 404 and
    //     NO sbom_documents row is written; a public repo does NOT confer
    //     write (read baseline only, GHSA-ww52-pmcg-f53c); admins pass.
    // (b) update_cve_status (WRITE): admin-only (mirrors the sibling
    //     update_cve_status_by_artifact_cve / finding-acknowledge gate); a
    //     non-admin member is 403'd before any lookup or write.
    // (c) require_repo_access upgrade via ensure_artifact_repo_access: token
    //     scope alone no longer suffices for a private repo — a non-member
    //     unrestricted JWT is denied; members + admins + public repos pass.
    // -----------------------------------------------------------------------

    /// Set the authoritative visibility column directly. `set_repo_public`
    /// writes the deprecated mirror instead, which the migration-245 trigger
    /// can only resolve to `public` or `private` — it cannot express
    /// `internal` at all, which is the whole point of the column.
    #[cfg(test)]
    async fn set_repo_visibility(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        visibility: RepositoryVisibility,
    ) {
        sqlx::query("UPDATE repositories SET visibility = $1 WHERE id = $2")
            .bind(visibility)
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("set visibility");
    }

    #[cfg(test)]
    async fn set_repo_public(pool: &sqlx::PgPool, repo_id: Uuid, public: bool) {
        sqlx::query("UPDATE repositories SET is_public = $1 WHERE id = $2")
            .bind(public)
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("set is_public");
    }

    #[cfg(test)]
    async fn sbom_row_count(pool: &sqlx::PgPool, artifact_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .fetch_one(pool)
            .await
            .expect("count sbom rows")
    }

    #[tokio::test]
    async fn test_generate_sbom_non_member_404_and_no_write_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = super::generate_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::Json(GenerateSbomRequest {
                artifact_id,
                format: "cyclonedx".to_string(),
                force_regenerate: false,
            }),
        )
        .await;
        let count = sbom_row_count(&fx.pool, artifact_id).await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::NotFound(_))),
            "non-member must get 404, got {:?}",
            res.err()
        );
        assert_eq!(count, 0, "no SBOM row must be written on a denied generate");
    }

    #[tokio::test]
    async fn test_generate_sbom_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        // fixture user is auto-granted repo access (member).
        let res = super::generate_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(fx.user_id, &fx.username)),
            axum::Json(GenerateSbomRequest {
                artifact_id,
                format: "cyclonedx".to_string(),
                force_regenerate: false,
            }),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        assert!(
            res.is_ok(),
            "member must be able to generate: {:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn test_generate_sbom_public_repo_non_member_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_repo_public(&fx.pool, fx.repo_id, true).await;
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = super::generate_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::Json(GenerateSbomRequest {
                artifact_id,
                format: "cyclonedx".to_string(),
                force_regenerate: false,
            }),
        )
        .await;
        let count = sbom_row_count(&fx.pool, artifact_id).await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "public visibility is a READ baseline; a non-member must not \
             generate SBOMs (GHSA-ww52-pmcg-f53c), got {:?}",
            res.err()
        );
        assert_eq!(count, 0, "no SBOM row must be written on a denied generate");
    }

    #[tokio::test]
    async fn test_update_cve_status_non_admin_denied_no_write_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, "CVE-2024-7788", "high").await;
        // A legitimate repo member is still denied: the CVE-triage write is
        // gated on GLOBAL admin (mirrors update_cve_status_by_artifact_cve).
        let res = super::update_cve_status(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(fx.user_id, &fx.username)),
            axum::extract::Path(Uuid::new_v4()),
            axum::Json(UpdateCveStatusRequest {
                status: "acknowledged".to_string(),
                reason: None,
            }),
        )
        .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "non-admin CVE-status write must be 403, got {:?}",
            res.err()
        );
    }

    // --- require_repo_access upgrade (ensure_artifact_repo_access) ---------

    #[tokio::test]
    async fn test_ensure_artifact_repo_access_non_member_private_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        // Unrestricted JWT (allowed_repo_ids = Admin scope) — passes the old
        // token-scope-only gate but must now fail on private-repo membership.
        let auth = tdh::make_auth(outsider, &outname);
        let res = super::ensure_artifact_repo_access(
            &fx.pool,
            &auth,
            artifact_id,
            super::SBOM_NOT_AVAILABLE_MSG,
        )
        .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::NotFound(_))),
            "non-member unrestricted token must be denied on a private repo, got {:?}",
            res.err()
        );
    }

    /// #3813 F4: an `internal` repository's SBOM must be reachable by the same
    /// caller who can already fetch the bytes it describes.
    ///
    /// `check_artifact_visibility` (`artifacts.rs`) serves an internal
    /// repository's artifact to any authenticated caller with no grant. This
    /// gate guards the dependency inventory and CVE history OF that artifact,
    /// and it read the deprecated `is_public` mirror, so the metadata needed a
    /// grant the bytes did not. Metadata about an artifact must not be harder
    /// to reach than the artifact.
    ///
    /// The private half is asserted against the SAME caller and the same
    /// helper, so a regression that simply drops the membership check fails
    /// here rather than passing both halves.
    #[tokio::test]
    async fn test_ensure_artifact_repo_access_internal_non_member_allowed_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_repo_visibility(&fx.pool, fx.repo_id, RepositoryVisibility::Internal).await;
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;

        // Authenticated, unrestricted token, holding NO grant on the repository.
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let auth = tdh::make_auth(outsider, &outname);

        // The bytes: this is the gate the SBOM gate must not be stricter than.
        let bytes =
            super::check_artifact_visibility(&Some(auth.clone()), artifact_id, &fx.pool, "read")
                .await;
        let sbom = super::ensure_artifact_repo_access(
            &fx.pool,
            &auth,
            artifact_id,
            super::SBOM_NOT_AVAILABLE_MSG,
        )
        .await;

        // Same caller, same artifact, now PRIVATE: both must refuse.
        set_repo_visibility(&fx.pool, fx.repo_id, RepositoryVisibility::Private).await;
        let private_sbom = super::ensure_artifact_repo_access(
            &fx.pool,
            &auth,
            artifact_id,
            super::SBOM_NOT_AVAILABLE_MSG,
        )
        .await;

        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        assert!(
            bytes.is_ok(),
            "baseline: an internal repo's artifact bytes are readable by any \
             authenticated caller, got {:?}",
            bytes.err()
        );
        assert!(
            sbom.is_ok(),
            "the SBOM of an internal repository must be reachable by the caller \
             who can already fetch its bytes, got {:?}",
            sbom.err()
        );
        assert!(
            matches!(private_sbom, Err(AppError::NotFound(_))),
            "a PRIVATE repo must still 404 for a grant-less caller; widening \
             internal must not have removed the membership check, got {:?}",
            private_sbom.err()
        );
    }

    #[tokio::test]
    async fn test_ensure_artifact_repo_access_member_allowed_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let res = super::ensure_artifact_repo_access(
            &fx.pool,
            &auth,
            artifact_id,
            super::SBOM_NOT_AVAILABLE_MSG,
        )
        .await;
        fx.teardown().await;
        assert!(res.is_ok(), "member must pass: {:?}", res.err());
    }

    #[tokio::test]
    async fn test_ensure_artifact_repo_access_admin_allowed_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let (admin_id, admin_name) = tdh::create_user(&fx.pool).await;
        let auth = tdh::admin_auth(admin_id, &admin_name);
        let res = super::ensure_artifact_repo_access(
            &fx.pool,
            &auth,
            artifact_id,
            super::SBOM_NOT_AVAILABLE_MSG,
        )
        .await;
        tdh::cleanup_user(&fx.pool, admin_id).await;
        fx.teardown().await;
        assert!(res.is_ok(), "admin bypass must pass: {:?}", res.err());
    }

    #[tokio::test]
    async fn test_ensure_artifact_repo_access_public_repo_non_member_allowed_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_repo_public(&fx.pool, fx.repo_id, true).await;
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let auth = tdh::make_auth(outsider, &outname);
        let res = super::ensure_artifact_repo_access(
            &fx.pool,
            &auth,
            artifact_id,
            super::SBOM_NOT_AVAILABLE_MSG,
        )
        .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            res.is_ok(),
            "public repo must be accessible to any authed user"
        );
    }

    // --- get_sbom_components pagination ------------------------------------

    fn components_query(page: Option<u32>, per_page: Option<u32>) -> ComponentsQuery {
        ComponentsQuery { page, per_page }
    }

    #[test]
    fn test_components_page_window_unpaged_without_params() {
        assert_eq!(components_page_window(&components_query(None, None)), None);
    }

    #[test]
    fn test_components_page_window_defaults_when_one_param_given() {
        assert_eq!(
            components_page_window(&components_query(Some(2), None)),
            Some((2, 20, 20))
        );
        assert_eq!(
            components_page_window(&components_query(None, Some(10))),
            Some((1, 10, 0))
        );
    }

    #[test]
    fn test_components_page_window_clamps() {
        assert_eq!(
            components_page_window(&components_query(None, Some(0))),
            Some((1, 1, 0))
        );
        assert_eq!(
            components_page_window(&components_query(Some(2), Some(500))),
            Some((2, 100, 100))
        );
        assert_eq!(
            components_page_window(&components_query(Some(0), Some(20))),
            Some((1, 20, 0))
        );
    }

    #[test]
    fn test_paginated_components_total_pages() {
        let p = paginated_components(vec![], 3, 20, 55).pagination;
        assert_eq!((p.page, p.per_page, p.total, p.total_pages), (3, 20, 55, 3));
        let p = paginated_components(vec![], 1, 20, 0).pagination;
        assert_eq!((p.total, p.total_pages), (0, 0));
    }

    #[test]
    fn test_paginated_components_beyond_last_page_is_empty_with_total() {
        let r = paginated_components(vec![], 9, 20, 55);
        assert!(r.items.is_empty());
        assert_eq!((r.pagination.total, r.pagination.total_pages), (55, 3));
    }

    #[test]
    fn test_components_list_response_serializes_both_shapes() {
        let all = serde_json::to_value(ComponentsListResponse::All(vec![])).unwrap();
        assert_eq!(all, serde_json::json!([]));
        let page = serde_json::to_value(ComponentsListResponse::Page(paginated_components(
            vec![],
            1,
            20,
            0,
        )))
        .unwrap();
        assert_eq!(page["items"], serde_json::json!([]));
        assert_eq!(page["pagination"]["total_pages"], 0);
    }

    async fn seed_components_for_handler(pool: &sqlx::PgPool, sbom_id: Uuid, count: i32) {
        // 40 distinct names across `count` rows, so names repeat with
        // different versions.
        sqlx::query(
            "INSERT INTO sbom_components (sbom_id, name, version) \
             SELECT $1, 'pkg-' || lpad((g % 40)::text, 2, '0'), '1.0.' || g \
             FROM generate_series(1, $2) g",
        )
        .bind(sbom_id)
        .bind(count)
        .execute(pool)
        .await
        .expect("seed sbom_components");
    }

    async fn components_pages_for(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        sbom_id: Uuid,
        per_page: u32,
    ) -> (Vec<Vec<(String, Uuid)>>, Vec<Uuid>, Pagination) {
        use crate::api::handlers::test_db_helpers as tdh;
        let call = |page: Option<u32>, per_page: Option<u32>| {
            super::get_sbom_components(
                axum::extract::State(fx.state.clone()),
                axum::Extension(tdh::admin_auth(fx.user_id, &fx.username)),
                axum::extract::Path(sbom_id),
                axum::extract::Query(components_query(page, per_page)),
            )
        };
        let mut pages = Vec::new();
        let mut last = None;
        for page in 1..=3 {
            match call(Some(page), Some(per_page)).await.expect("page").0 {
                ComponentsListResponse::Page(p) => {
                    pages.push(p.items.iter().map(|c| (c.name.clone(), c.id)).collect());
                    last = Some(p.pagination);
                }
                ComponentsListResponse::All(_) => panic!("expected paginated envelope"),
            }
        }
        let all = match call(None, None).await.expect("unpaged").0 {
            ComponentsListResponse::All(v) => v.iter().map(|c| c.id).collect(),
            ComponentsListResponse::Page(_) => panic!("expected bare array"),
        };
        (pages, all, last.unwrap())
    }

    #[tokio::test]
    async fn test_get_sbom_components_pagination_cyclonedx_and_spdx_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let mut artifacts = Vec::new();
        for format in ["cyclonedx", "spdx"] {
            let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
            artifacts.push(artifact_id);
            let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, format).await;
            seed_components_for_handler(&fx.pool, sbom_id, 55).await;

            let (pages, all, last) = components_pages_for(&fx, sbom_id, 20).await;
            assert_eq!(
                pages.iter().map(Vec::len).collect::<Vec<_>>(),
                vec![20, 20, 15],
                "{format}"
            );
            assert_eq!((last.total, last.total_pages), (55, 3), "{format}");
            assert_eq!(all.len(), 55, "{format}");
            let joined: Vec<(String, Uuid)> = pages.concat();
            let mut sorted = joined.clone();
            sorted.sort();
            assert_eq!(
                joined, sorted,
                "{format}: pages must be ordered by name, id"
            );
            let mut paged_ids: Vec<Uuid> = joined.iter().map(|(_, id)| *id).collect();
            let unique: std::collections::HashSet<_> = paged_ids.iter().collect();
            assert_eq!(unique.len(), 55, "{format}: no duplicates");
            let mut all_ids = all.clone();
            paged_ids.sort();
            all_ids.sort();
            assert_eq!(
                paged_ids, all_ids,
                "{format}: pages must cover the unpaged list"
            );
        }
        for artifact_id in artifacts {
            let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
                .bind(artifact_id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_get_sbom_components_page_beyond_end_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        seed_components_for_handler(&fx.pool, sbom_id, 55).await;
        let res = super::get_sbom_components(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::admin_auth(fx.user_id, &fx.username)),
            axum::extract::Path(sbom_id),
            axum::extract::Query(components_query(Some(9), Some(20))),
        )
        .await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        match res.expect("beyond-end page").0 {
            ComponentsListResponse::Page(p) => {
                assert!(p.items.is_empty());
                assert_eq!((p.pagination.total, p.pagination.total_pages), (55, 3));
            }
            ComponentsListResponse::All(_) => panic!("expected paginated envelope"),
        }
    }

    #[tokio::test]
    async fn test_get_sbom_components_non_member_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        seed_components_for_handler(&fx.pool, sbom_id, 5).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = super::get_sbom_components(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::extract::Path(sbom_id),
            axum::extract::Query(components_query(Some(1), Some(20))),
        )
        .await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            res.is_err(),
            "a caller without repo access must be rejected"
        );
    }

    // --- convert_sbom cross-repo authorization (#2439 residual) -----------

    /// Seed one `sbom_documents` row for (artifact, repo, format). Returns id.
    #[cfg(test)]
    async fn seed_sbom_for_handler(
        pool: &sqlx::PgPool,
        artifact_id: Uuid,
        repo_id: Uuid,
        format: &str,
    ) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO sbom_documents (artifact_id, repository_id, format, format_version, \
                 content, content_hash) \
             VALUES ($1, $2, $3, '1.5', '{}'::jsonb, $4) RETURNING id",
        )
        .bind(artifact_id)
        .bind(repo_id)
        .bind(format)
        .bind(format!("hash-{}", Uuid::new_v4()))
        .fetch_one(pool)
        .await
        .expect("seed sbom_document")
    }

    #[cfg(test)]
    async fn sbom_format_count(pool: &sqlx::PgPool, artifact_id: Uuid, format: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM sbom_documents WHERE artifact_id = $1 AND format = $2",
        )
        .bind(artifact_id)
        .bind(format)
        .fetch_one(pool)
        .await
        .expect("count sbom by format")
    }

    #[tokio::test]
    async fn test_convert_sbom_non_member_404_and_no_write_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = super::convert_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::extract::Path(sbom_id),
            axum::Json(ConvertSbomRequest {
                target_format: "spdx".to_string(),
            }),
        )
        .await;
        let spdx_rows = sbom_format_count(&fx.pool, artifact_id, "spdx").await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::NotFound(_))),
            "non-member convert must be an existence-hiding 404, got {:?}",
            res.err()
        );
        assert_eq!(
            spdx_rows, 0,
            "denied convert must not persist a converted SBOM row"
        );
    }

    #[tokio::test]
    async fn test_convert_sbom_member_ok_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        // fixture user is auto-granted repo access (member).
        let res = super::convert_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(fx.user_id, &fx.username)),
            axum::extract::Path(sbom_id),
            axum::Json(ConvertSbomRequest {
                target_format: "spdx".to_string(),
            }),
        )
        .await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        assert!(
            res.is_ok(),
            "member must be able to convert: {:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn test_convert_sbom_public_repo_non_member_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_repo_public(&fx.pool, fx.repo_id, true).await;
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let res = super::convert_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::extract::Path(sbom_id),
            axum::Json(ConvertSbomRequest {
                target_format: "spdx".to_string(),
            }),
        )
        .await;
        let spdx_rows = sbom_format_count(&fx.pool, artifact_id, "spdx").await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "public visibility is a READ baseline; a non-member must not \
             persist converted SBOM rows (GHSA-ww52-pmcg-f53c), got {:?}",
            res.err()
        );
        assert_eq!(
            spdx_rows, 0,
            "denied convert must not persist a converted SBOM row"
        );
    }

    // -----------------------------------------------------------------------
    // GHSA-ww52-pmcg-f53c: read-only repository members must not mutate SBOMs.
    //
    // Before the fix, `delete_sbom` / `convert_sbom` gated only on read
    // visibility and `generate_sbom` relied on `check_artifact_visibility(..,
    // "write")`, whose action parameter is advisory-only (it never runs the
    // per-action permission check). A read-only `reader` member could delete
    // and rewrite SBOM attestations. The mutation routes now require the
    // repository `write`/`delete` action via `require_repo_action`.
    // -----------------------------------------------------------------------

    /// Grant `user_id` the read-only `reader` role scoped to `repo_id`.
    #[cfg(test)]
    async fn grant_reader_role(pool: &sqlx::PgPool, repo_id: Uuid, user_id: Uuid) {
        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id, repository_id) \
             SELECT $1, r.id, $2 FROM roles r WHERE r.name = 'reader' \
             ON CONFLICT (user_id, role_id, repository_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("grant reader role");
    }

    #[tokio::test]
    async fn test_delete_sbom_read_only_member_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (reader, reader_name) = tdh::create_user(&fx.pool).await;
        grant_reader_role(&fx.pool, fx.repo_id, reader).await;

        let res = super::delete_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(reader, &reader_name)),
            axum::extract::Path(sbom_id),
        )
        .await;

        let remaining = sbom_row_count(&fx.pool, artifact_id).await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, reader).await;
        fx.teardown().await;

        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "read-only member must be 403'd on DELETE /sbom/:id \
             (GHSA-ww52-pmcg-f53c), got {:?}",
            res.err()
        );
        assert_eq!(remaining, 1, "a denied delete must not remove the SBOM row");
    }

    #[tokio::test]
    async fn test_convert_sbom_read_only_member_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (reader, reader_name) = tdh::create_user(&fx.pool).await;
        grant_reader_role(&fx.pool, fx.repo_id, reader).await;

        let res = super::convert_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(reader, &reader_name)),
            axum::extract::Path(sbom_id),
            axum::Json(ConvertSbomRequest {
                target_format: "spdx".to_string(),
            }),
        )
        .await;

        let spdx_rows = sbom_format_count(&fx.pool, artifact_id, "spdx").await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, reader).await;
        fx.teardown().await;

        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "read-only member must be 403'd on POST /sbom/:id/convert \
             (GHSA-ww52-pmcg-f53c), got {:?}",
            res.err()
        );
        assert_eq!(
            spdx_rows, 0,
            "denied convert must not persist a converted SBOM row"
        );
    }

    #[tokio::test]
    async fn test_generate_sbom_force_regenerate_read_only_member_denied_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (reader, reader_name) = tdh::create_user(&fx.pool).await;
        grant_reader_role(&fx.pool, fx.repo_id, reader).await;

        let res = super::generate_sbom(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(reader, &reader_name)),
            axum::Json(GenerateSbomRequest {
                artifact_id,
                format: "cyclonedx".to_string(),
                force_regenerate: true,
            }),
        )
        .await;

        let remaining = sbom_row_count(&fx.pool, artifact_id).await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, reader).await;
        fx.teardown().await;

        assert!(
            matches!(res, Err(AppError::Authorization(_))),
            "read-only member must be 403'd on POST /sbom force_regenerate \
             (GHSA-ww52-pmcg-f53c), got {:?}",
            res.err()
        );
        assert_eq!(
            remaining, 1,
            "a denied force_regenerate must leave the existing SBOM intact"
        );
    }

    /// Pin the GHSA-ww52-pmcg-f53c gate structurally: the DB-backed tests
    /// above skip without Postgres, so assert in source that every SBOM
    /// mutation handler routes through the per-action gate
    /// (`ensure_sbom_repo_action` itself calls `require_repo_action`).
    #[test]
    fn sbom_mutation_handlers_require_repo_action() {
        let source = include_str!("sbom.rs");
        for (handler, gate) in [
            ("async fn generate_sbom(", "require_repo_action("),
            ("async fn delete_sbom(", "ensure_sbom_repo_action("),
            ("async fn convert_sbom(", "ensure_sbom_repo_action("),
        ] {
            let start = source
                .find(handler)
                .unwrap_or_else(|| panic!("handler `{handler}` not found"));
            let rest = &source[start..];
            let end = rest.find("\nasync fn ").unwrap_or(rest.len());
            let body = &rest[..end];
            assert!(
                body.contains(gate),
                "handler `{handler}` must route through `{gate}` (GHSA-ww52-pmcg-f53c)"
            );
        }
    }

    // -----------------------------------------------------------------------
    // #2443: check_license_compliance must gate on the targeted repo's
    // visibility. A non-member gets an existence-hiding 404; a member with a
    // repo-scoped policy gets 200.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_check_license_compliance_cross_tenant_authz_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        // Seed a repo-scoped license policy so a permitted caller reaches 200.
        sqlx::query(
            "INSERT INTO license_policies (name, repository_id, allow_unknown, action) \
             VALUES ('p2443', $1, true, 'warn')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("seed policy");
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        let denied = super::check_license_compliance(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::Json(CheckLicenseComplianceRequest {
                licenses: vec!["MIT".to_string()],
                repository_id: Some(fx.repo_id),
            }),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member must 404: {:?}",
            denied.err()
        );

        let seen = super::check_license_compliance(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(fx.user_id, &fx.username)),
            axum::Json(CheckLicenseComplianceRequest {
                licenses: vec!["MIT".to_string()],
                repository_id: Some(fx.repo_id),
            }),
        )
        .await;
        assert!(seen.is_ok(), "member must pass: {:?}", seen.err());

        let _ = sqlx::query("DELETE FROM license_policies WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #3174: `list_sboms`'s `repository_id` branch gated on `can_access_repo`,
    // which is TOKEN SCOPE, not repository visibility.
    // -----------------------------------------------------------------------

    /// `GET /sbom?repository_id=…` as `auth`.
    async fn list_sboms_by_repo(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        auth: AuthExtension,
        repo_id: Uuid,
    ) -> Result<Json<Vec<SbomResponse>>> {
        super::list_sboms(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Query(ListSbomsQuery {
                artifact_id: None,
                repository_id: Some(repo_id),
                format: None,
            }),
        )
        .await
    }

    /// A private repository's SBOM listing — its full dependency inventory —
    /// must not be readable by an authenticated caller holding no grant on it
    /// (#3174).
    ///
    /// The `artifact_id` branch one line above already routed through
    /// `ensure_artifact_repo_access`; the `repository_id` branch did not, and
    /// `can_access_repo` returns `true` for any unscoped principal — every
    /// browser JWT session — so it was the sole gate and it was inert.
    ///
    /// Both positive controls read the SAME seeded document in the SAME
    /// fixture, so denying everyone would fail.
    #[tokio::test]
    async fn test_list_sboms_by_repository_id_private_denies_non_member_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        // NEGATIVE: unrestricted token scope, no grant on the private repo.
        let denied = list_sboms_by_repo(&fx, tdh::make_auth(outsider, &outname), fx.repo_id).await;
        // POSITIVE CONTROL 1: the fixture user holds a developer grant.
        let member =
            list_sboms_by_repo(&fx, tdh::make_auth(fx.user_id, &fx.username), fx.repo_id).await;
        // POSITIVE CONTROL 2: a global admin.
        let admin =
            list_sboms_by_repo(&fx, tdh::admin_auth(fx.user_id, &fx.username), fx.repo_id).await;

        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "a non-member listing a private repo's SBOMs must get an \
             existence-hiding 404, got {:?}",
            denied.map(|j| j.0.len())
        );

        let member = member.expect("member must still list").0;
        assert!(
            member.iter().any(|s| s.id == sbom_id),
            "grant holder must still see the repository's SBOM"
        );
        let admin = admin.expect("admin must still list").0;
        assert!(
            admin.iter().any(|s| s.id == sbom_id),
            "admin must still see the repository's SBOM"
        );
    }

    /// A PUBLIC repository's SBOM listing stays open to any authenticated
    /// caller — the visibility predicate's `is_public` arm. Guards the fix
    /// against over-denial (#3174).
    #[tokio::test]
    async fn test_list_sboms_by_repository_id_public_allows_non_member_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_repo_public(&fx.pool, fx.repo_id, true).await;
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        let res = list_sboms_by_repo(&fx, tdh::make_auth(outsider, &outname), fx.repo_id).await;

        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        let listed = res.expect("public repo listing must stay open").0;
        assert!(
            listed.iter().any(|s| s.id == sbom_id),
            "a public repository's SBOMs must remain listable by any authed caller"
        );
    }

    // -----------------------------------------------------------------------
    // GHSA-m5cg-2v6v-hf7w: the routes that aggregate across repositories
    // (`GET /sbom` with no filter, CVE history by CVE id on both the typed
    // and the legacy route, `GET /sbom/cve/trends`) must not hand a private
    // repository's data to an authenticated caller without a grant on it.
    // -----------------------------------------------------------------------

    fn admin_auth(user_id: Uuid, username: &str) -> AuthExtension {
        let mut auth = crate::api::handlers::test_db_helpers::make_auth(user_id, username);
        auth.is_admin = true;
        auth
    }

    async fn list_all_sboms(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        auth: AuthExtension,
    ) -> Result<Json<Vec<SbomResponse>>> {
        super::list_sboms(
            axum::extract::State(fx.state.clone()),
            axum::Extension(auth),
            axum::extract::Query(ListSbomsQuery {
                artifact_id: None,
                repository_id: None,
                format: None,
            }),
        )
        .await
    }

    #[tokio::test]
    async fn ghsa_m5cg_unfiltered_sbom_list_hides_private_repo_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        let outsider_res = list_all_sboms(&fx, tdh::make_auth(outsider, &outname)).await;
        let member_res = list_all_sboms(&fx, tdh::make_auth(fx.user_id, &fx.username)).await;
        let admin_res = list_all_sboms(&fx, admin_auth(outsider, &outname)).await;

        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        let outsider_list = outsider_res.expect("unfiltered listing stays 200").0;
        assert!(
            !outsider_list.iter().any(|s| s.id == sbom_id),
            "a caller without a grant must not see a private repository's SBOM"
        );
        assert!(
            outsider_list.iter().all(|s| s.repository_id != fx.repo_id),
            "no row of the private repository may leak"
        );
        assert!(
            member_res
                .expect("member listing")
                .0
                .iter()
                .any(|s| s.id == sbom_id),
            "a member still sees the repository's SBOM"
        );
        assert!(
            admin_res
                .expect("admin listing")
                .0
                .iter()
                .any(|s| s.id == sbom_id),
            "an admin still sees every SBOM"
        );
    }

    #[tokio::test]
    async fn ghsa_m5cg_cve_history_by_cve_hides_private_repo_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let cve = format!(
            "CVE-2099-{}",
            10000 + (Uuid::new_v4().as_u128() % 89999) as u32
        );
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, &cve, "high").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        let typed = |auth: AuthExtension| {
            super::get_cve_history_by_cve(
                axum::extract::State(fx.state.clone()),
                axum::Extension(auth),
                axum::extract::Path(cve.clone()),
            )
        };
        let legacy = |auth: AuthExtension| {
            super::get_cve_history(
                axum::extract::State(fx.state.clone()),
                axum::Extension(auth),
                axum::extract::Path(cve.clone()),
            )
        };
        let outsider_typed = typed(tdh::make_auth(outsider, &outname)).await;
        let outsider_legacy = legacy(tdh::make_auth(outsider, &outname)).await;
        let member_typed = typed(tdh::make_auth(fx.user_id, &fx.username)).await;
        let admin_legacy = legacy(admin_auth(outsider, &outname)).await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        let hits = |r: Result<Json<Vec<crate::models::sbom::CveHistoryEntry>>>| {
            r.expect("by-cve stays 200")
                .0
                .iter()
                .filter(|e| e.artifact_id == artifact_id)
                .count()
        };
        assert_eq!(
            hits(outsider_typed),
            0,
            "typed by-cve leaked a private artifact"
        );
        assert_eq!(
            hits(outsider_legacy),
            0,
            "legacy by-cve leaked a private artifact"
        );
        assert!(
            hits(member_typed) > 0,
            "a member still sees the affected artifact"
        );
        assert!(
            hits(admin_legacy) > 0,
            "an admin still sees the affected artifact"
        );
    }

    #[tokio::test]
    async fn ghsa_m5cg_cve_trends_scoped_to_readable_repos_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let cve = format!(
            "CVE-2098-{}",
            10000 + (Uuid::new_v4().as_u128() % 89999) as u32
        );
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, &cve, "high").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;
        let trends = |auth: AuthExtension, repository_id: Option<Uuid>| {
            super::get_cve_trends(
                axum::extract::State(fx.state.clone()),
                axum::Extension(auth),
                axum::extract::Query(GetCveTrendsQuery {
                    repository_id,
                    days: None,
                }),
            )
        };
        let scoped = |user: Uuid, name: &str, admin: bool, allowed: Vec<Uuid>| {
            let mut auth = tdh::make_auth(user, name);
            auth.is_admin = admin;
            auth.is_api_token = true;
            auth.allowed_repo_ids = AccessScope::Restricted(allowed);
            auth
        };
        let outsider_repo = trends(tdh::make_auth(outsider, &outname), Some(fx.repo_id)).await;
        let outsider_all = trends(tdh::make_auth(outsider, &outname), None).await;
        let member_all = trends(tdh::make_auth(fx.user_id, &fx.username), None).await;
        let admin_all = trends(admin_auth(outsider, &outname), None).await;
        let scoped_admin_elsewhere =
            trends(scoped(outsider, &outname, true, vec![Uuid::new_v4()]), None).await;
        let empty_allowlist = trends(scoped(fx.user_id, &fx.username, false, vec![]), None).await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        let shows = |r: Result<Json<CveTrends>>| {
            r.expect("instance-wide trends stay 200")
                .0
                .timeline
                .iter()
                .any(|t| t.cve_id.eq_ignore_ascii_case(&cve))
        };
        assert!(
            matches!(outsider_repo, Err(AppError::NotFound(_))),
            "a private repository's trends must be an existence-hiding 404"
        );
        assert!(
            !shows(outsider_all),
            "an outsider's trends leaked a private CVE"
        );
        assert!(
            shows(member_all),
            "a member's trends include its repository"
        );
        assert!(shows(admin_all), "an admin's trends cover the instance");
        assert!(
            !shows(scoped_admin_elsewhere),
            "a scoped admin token sees only its allowlist"
        );
        let empty = empty_allowlist.expect("empty allowlist stays 200").0;
        assert_eq!(empty.total_cves, 0, "an empty allowlist counts nothing");
        assert!(
            empty.timeline.is_empty(),
            "an empty allowlist lists nothing"
        );
    }

    /// Review follow-up: the cross-repository scope counts only grants that
    /// carry `read`. A caller whose one grant on a private repository is a
    /// `write`-only rule sees none of its SBOMs or CVEs in the unfiltered
    /// listing or the instance-wide trends; a `read` rule for another caller
    /// on the same repository does.
    #[tokio::test]
    async fn ghsa_m5cg_write_only_grant_does_not_read_aggregates_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let cve = format!(
            "CVE-2097-{}",
            10000 + (Uuid::new_v4().as_u128() % 89999) as u32
        );
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, &cve, "high").await;
        let (writer, writer_name) = tdh::create_user(&fx.pool).await;
        let (reader, reader_name) = tdh::create_user(&fx.pool).await;
        tdh::grant_permission(
            &fx.pool,
            "user",
            writer,
            "repository",
            fx.repo_id,
            &["write"],
        )
        .await;
        tdh::grant_permission(
            &fx.pool,
            "user",
            reader,
            "repository",
            fx.repo_id,
            &["read"],
        )
        .await;
        let trends = |auth: AuthExtension| {
            super::get_cve_trends(
                axum::extract::State(fx.state.clone()),
                axum::Extension(auth),
                axum::extract::Query(GetCveTrendsQuery {
                    repository_id: None,
                    days: None,
                }),
            )
        };
        let writer_auth = tdh::make_auth(writer, &writer_name);
        let reader_auth = tdh::make_auth(reader, &reader_name);
        let writer_scope = readable_repo_scope(&fx.pool, &writer_auth).await;
        let reader_scope = readable_repo_scope(&fx.pool, &reader_auth).await;
        let writer_list = list_all_sboms(&fx, writer_auth.clone()).await;
        let reader_list = list_all_sboms(&fx, reader_auth.clone()).await;
        let writer_trends = trends(writer_auth).await;
        let reader_trends = trends(reader_auth).await;

        teardown_scans(&fx.pool, fx.repo_id).await;
        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, writer).await;
        tdh::cleanup_user(&fx.pool, reader).await;
        fx.teardown().await;

        let in_scope = |s: Result<AccessScope>| {
            s.expect("scope")
                .as_allowed_repo_ids()
                .is_some_and(|ids| ids.contains(&fx.repo_id))
        };
        assert!(
            !in_scope(writer_scope),
            "a write-only grant must not put the repository in the read scope"
        );
        assert!(in_scope(reader_scope), "a read grant does");
        let lists = |r: Result<Json<Vec<SbomResponse>>>| {
            r.expect("unfiltered listing stays 200")
                .0
                .iter()
                .any(|s| s.id == sbom_id)
        };
        assert!(
            !lists(writer_list),
            "a write-only grant listed the private SBOM"
        );
        assert!(lists(reader_list), "a read grant lists the private SBOM");
        let shows = |r: Result<Json<CveTrends>>| {
            r.expect("instance-wide trends stay 200")
                .0
                .timeline
                .iter()
                .any(|t| t.cve_id.eq_ignore_ascii_case(&cve))
        };
        assert!(
            !shows(writer_trends),
            "a write-only grant's trends leaked a private CVE"
        );
        assert!(shows(reader_trends), "a read grant's trends include it");
    }

    /// #5253 on the aggregates: an MCP version readers are not served is
    /// withheld from the unfiltered SBOM listing and the by-CVE lookups for
    /// a caller who does not hold the registry, as on the single-artifact
    /// routes. Its path names no served version, so only a holder sees it.
    #[tokio::test]
    async fn ghsa_m5cg_aggregates_withhold_unserved_mcp_versions_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "mcp").await else {
            return;
        };
        set_repo_visibility(&fx.pool, fx.repo_id, RepositoryVisibility::Public).await;
        let cve = format!(
            "CVE-2097-{}",
            10000 + (Uuid::new_v4().as_u128() % 89999) as u32
        );
        let artifact_id = seed_artifact_for_handler(&fx.pool, fx.repo_id).await;
        let sbom_id = seed_sbom_for_handler(&fx.pool, artifact_id, fx.repo_id, "cyclonedx").await;
        seed_finding_for_handler(&fx.pool, artifact_id, fx.repo_id, &cve, "high").await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        let listed = list_all_sboms(&fx, tdh::make_auth(outsider, &outname)).await;
        let by_cve = super::get_cve_history_by_cve(
            axum::extract::State(fx.state.clone()),
            axum::Extension(tdh::make_auth(outsider, &outname)),
            axum::extract::Path(cve.clone()),
        )
        .await;
        let admin_listed = list_all_sboms(&fx, admin_auth(outsider, &outname)).await;

        let _ = sqlx::query("DELETE FROM sbom_documents WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&fx.pool)
            .await;
        teardown_scans(&fx.pool, fx.repo_id).await;
        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        assert!(
            !listed.expect("listing").0.iter().any(|s| s.id == sbom_id),
            "an unserved MCP version's SBOM must be withheld from a reader"
        );
        assert!(
            !by_cve
                .expect("by-cve")
                .0
                .iter()
                .any(|e| e.artifact_id == artifact_id),
            "an unserved MCP version must be withheld from by-CVE"
        );
        assert!(
            admin_listed
                .expect("admin listing")
                .0
                .iter()
                .any(|s| s.id == sbom_id),
            "a holder (admin) still sees it"
        );
    }

    #[tokio::test]
    async fn ghsa_m5cg_readable_scope_honours_token_scope_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let mut member = tdh::make_auth(fx.user_id, &fx.username);
        let open = super::readable_repo_scope(&fx.pool, &member).await;
        member.is_api_token = true;
        member.allowed_repo_ids = AccessScope::Restricted(vec![Uuid::new_v4()]);
        let narrowed = super::readable_repo_scope(&fx.pool, &member).await;
        fx.teardown().await;
        assert!(
            open.expect("scope").grants(fx.repo_id),
            "member grant is readable"
        );
        assert!(
            !narrowed.expect("scope").grants(fx.repo_id),
            "a token scoped elsewhere does not read the granted repository"
        );
    }
}

/// GHSA-gj2p-hv3v-g2cr: every handler in this file decides on its caller.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod caller_gate_tests {
    /// This reads the source: it proves each gate's NAME appears in the
    /// handler's text, not that the gate runs, runs first, or decides the
    /// answer. The behaviour is tested through the router in
    /// `credential_scope_router_tests`.
    ///
    /// Each handler and the checks its body must name: the token's own action
    /// scope where the route writes, and the gate that decides what this
    /// caller may reach. A handler added to the file fails here until it is
    /// listed with its gate, and none may ignore its caller.
    const GATES: &[(&str, &[&str])] = &[
        ("get_proxy_sbom", &["require_visible("]),
        (
            "generate_sbom",
            &[
                "require_scope(WRITE_ARTIFACTS_SCOPE)",
                "require_repo_action(",
            ],
        ),
        ("list_sboms", &["readable_repo_scope("]),
        ("get_sbom", &["ensure_sbom_repo_access("]),
        ("get_sbom_by_artifact", &["ensure_artifact_served("]),
        (
            "delete_sbom",
            &[
                "require_scope(DELETE_ARTIFACTS_SCOPE)",
                "ensure_sbom_repo_action(",
            ],
        ),
        ("get_sbom_components", &["ensure_sbom_repo_access("]),
        (
            "convert_sbom",
            &[
                "require_scope(WRITE_ARTIFACTS_SCOPE)",
                "ensure_sbom_repo_action(",
            ],
        ),
        (
            "get_cve_history",
            &["ensure_artifact_served(", "readable_cve_history("],
        ),
        ("get_cve_history_by_artifact", &["ensure_artifact_served("]),
        ("get_cve_history_by_cve", &["readable_cve_history("]),
        ("update_cve_status", &["enforce_admin_audited("]),
        (
            "update_cve_status_by_artifact_cve",
            &["enforce_admin_audited("],
        ),
        (
            "get_cve_trends",
            &["ensure_repo_visibility(", "readable_repo_scope("],
        ),
        (
            "list_license_policies",
            &["config_readable_repo_scope(", "reads_global_policy("],
        ),
        (
            "get_license_policy",
            &["require_repo_id_config_visible(", "reads_global_policy("],
        ),
        ("upsert_license_policy", &["require_admin()"]),
        ("delete_license_policy", &["require_admin()"]),
        (
            "check_license_compliance",
            &["reads_repository_config(", "require_repo_visibility("],
        ),
    ];
    /// Renders an uploaded lockfile: no stored data and nothing written.
    const EXEMPT: &[&str] = &["generate_environment_sbom"];

    #[test]
    fn every_sbom_handler_gates_its_caller() {
        let src = include_str!("sbom.rs");
        let production = &src[..src.find("\nmod tests {").expect("the test module")];
        // A handler is an `async fn` at any visibility that takes an
        // `AuthExtension` extractor.
        let starts: Vec<usize> = production
            .match_indices("async fn ")
            .map(|(i, _)| i)
            .filter(|&i| {
                let line = production[..i].rfind('\n').map_or(0, |p| p + 1);
                matches!(&production[line..i], "" | "pub " | "pub(crate) ")
            })
            .collect();
        let mut seen = 0;
        for (idx, &start) in starts.iter().enumerate() {
            let end = starts.get(idx + 1).copied().unwrap_or(production.len());
            let body = &production[start..end];
            let name: String = body["async fn ".len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let signature = &body[..body.find("-> ").unwrap_or(body.len())];
            if !signature.contains("AuthExtension>") {
                continue;
            }
            seen += 1;
            if EXEMPT.contains(&name.as_str()) {
                continue;
            }
            let (_, gates) = GATES
                .iter()
                .find(|(n, _)| *n == name)
                .unwrap_or_else(|| panic!("`{name}` is a handler with no entry in GATES"));
            for gate in *gates {
                assert!(body.contains(gate), "`{name}` must call `{gate}`");
            }
            assert!(
                !signature.contains("Extension(_auth)"),
                "`{name}` ignores its caller"
            );
        }
        assert_eq!(
            seen,
            GATES.len() + EXEMPT.len(),
            "the scan or the list is stale"
        );
    }
}
