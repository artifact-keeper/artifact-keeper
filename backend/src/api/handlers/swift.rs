//! Swift Package Registry API handlers (SE-0292).
//!
//! Implements the endpoints required by the Swift Package Manager registry protocol.
//!
//! Routes are mounted at `/swift/{repo_key}/...`:
//!   GET  /swift/:repo_key/:scope/:name                 - List package releases
//!   GET  /swift/:repo_key/:scope/:name/:version         - Get release metadata
//!   GET  /swift/:repo_key/:scope/:name/:version.zip     - Download source archive
//!   GET  /swift/:repo_key/:scope/:name/:version/Package.swift - Fetch manifest
//!   PUT  /swift/:repo_key/:scope/:name/:version         - Publish release (auth required)
//!   GET  /swift/:repo_key/identifiers?url={package_url} - Lookup package identifiers

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Extension;
use axum::Router;
use sqlx::PgPool;
use tracing::info;

use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::formats::swift::SwiftHandler;
use crate::models::repository::RepositoryType;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Lookup package identifiers by URL
        .route("/:repo_key/identifiers", get(lookup_identifiers))
        // List package releases
        .route("/:repo_key/:scope/:name", get(list_releases))
        // Version path: GET dispatches to metadata/archive/manifest, PUT publishes
        .route(
            "/:repo_key/:scope/:name/*version_path",
            get(version_path_handler).put(publish_release_from_wildcard),
        )
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_swift_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["swift"], "a Swift").await
}

/// Extract Package.swift from a Swift source archive (issue #1100).
///
/// SwiftPM resolves dependencies via the manifest endpoint before downloading
/// the full source archive, so a `404` here breaks dependency resolution even
/// when the archive itself is sound. Operators (and CI tooling) can't always
/// pass Package.swift through the `X-Swift-Package-Manifest` header because
/// SwiftPM manifests are multi-line files and HTTP header values are
/// effectively single-line, so we parse the uploaded zip ourselves.
///
/// Returns the manifest text when found at `Package.swift` or at
/// `<prefix>/Package.swift` (the common GitHub-style archive layout that
/// nests everything under `<repo>-<sha>/`). Returns `None` when neither
/// layout matches; the caller falls back to "manifest not found".
///
/// The extracted manifest is hard-capped at `MAX_MANIFEST_BYTES` to bound
/// memory consumption against zip-bomb uploads. A real Package.swift is
/// typically a few KB; the cap is generous enough to allow even the most
/// elaborate manifests while refusing pathological inputs.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

fn extract_manifest_from_zip(zip_bytes: &[u8]) -> Option<String> {
    extract_manifest_from_reader(std::io::Cursor::new(zip_bytes))
}

/// Reader-generic core of [`extract_manifest_from_zip`]. The publish path hands
/// it the staged scratch FILE so the uploaded archive is never held in memory
/// (#1608); the serve path hands it a cursor over bytes it already has.
fn extract_manifest_from_reader<R: std::io::Read + std::io::Seek>(mut reader: R) -> Option<String> {
    // Defence-in-depth entry-count cap (#2556, #5526): the per-entry byte cap
    // already bounds memory, but reject entry-count bombs before parsing the
    // central directory as well as before walking the parsed archive.
    let max_entries = crate::util::bounded_archive::max_ingest_archive_entries();
    if let Err(e) = crate::util::bounded_archive::check_declared_zip_entry_count_limited(
        &mut reader,
        max_entries,
    ) {
        tracing::debug!(error = %e, "swift manifest extraction: too many zip entries");
        return None;
    }

    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(error = %e, "swift manifest extraction: invalid zip archive");
            return None;
        }
    };

    if archive.len() as u64 > max_entries {
        tracing::debug!(
            entries = archive.len(),
            cap = max_entries,
            "swift manifest extraction: too many zip entries"
        );
        return None;
    }

    // Pass 1: top-level Package.swift wins. This is the layout produced by
    // `swift package archive-source` and most CI helpers.
    // Pass 2: any `<single-prefix>/Package.swift` (one directory deep).
    // Pass 3: deepest fallback -- the shortest path that ends in
    // `/Package.swift`. Avoids accidentally picking up
    // `Tests/.../Package.swift` fixtures shipped alongside the real one.
    use std::io::Read;
    let mut best: Option<(usize, String)> = None;
    for i in 0..archive.len() {
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(e) => {
                tracing::debug!(index = i, error = %e, "swift manifest extraction: skipped unreadable entry");
                continue;
            }
        };
        if !entry.is_file() {
            continue;
        }
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(e) => {
                tracing::debug!(index = i, error = %e, "swift manifest extraction: skipped entry with undecodable name");
                continue;
            }
        };
        let is_top_level = name == "Package.swift";
        let is_nested = name.ends_with("/Package.swift");
        if !is_top_level && !is_nested {
            continue;
        }
        // Refuse oversized entries before reading. `size()` is the
        // uncompressed size from the local file header; treat it as a
        // hint and re-check with `take()` below in case the header lies.
        if entry.size() > MAX_MANIFEST_BYTES {
            tracing::debug!(
                entry = %name,
                size = entry.size(),
                cap = MAX_MANIFEST_BYTES,
                "swift manifest extraction: skipped oversized Package.swift candidate"
            );
            continue;
        }
        let mut text = String::new();
        // `take(N+1)` reads at most N+1 bytes; we then reject if the
        // result exceeds N. This catches archives whose local file header
        // understates the actual entry size.
        if let Err(e) = entry
            .by_ref()
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_string(&mut text)
        {
            tracing::debug!(entry = %name, error = %e, "swift manifest extraction: skipped non-UTF8 entry");
            continue;
        }
        if text.len() as u64 > MAX_MANIFEST_BYTES {
            tracing::debug!(
                entry = %name,
                read = text.len(),
                cap = MAX_MANIFEST_BYTES,
                "swift manifest extraction: skipped entry exceeding cap after read"
            );
            continue;
        }
        if is_top_level {
            return Some(text);
        }
        let depth = name.matches('/').count();
        let take = match &best {
            None => true,
            Some((d, _)) => depth < *d,
        };
        if take {
            best = Some((depth, text));
        }
    }
    best.map(|(_, text)| text)
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

/// Build a JSON response with the required Content-Version: 1 header.
fn swift_json_response(status: StatusCode, body: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("Content-Version", "1")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap()
}

/// Build an error response with the Content-Version: 1 header.
///
/// A 503 (the database sites pass `db_status`, which picks it for a saturated
/// pool or an unreachable database) carries `Retry-After` like every other
/// format's envelope (#4765).
fn swift_error_response(status: StatusCode, detail: &str) -> Response {
    super::with_retry_after_on_503(
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/problem+json")
            .header("Content-Version", "1")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "detail": detail,
                }))
                .unwrap(),
            ))
            .unwrap(),
    )
}

// ---------------------------------------------------------------------------
// GET /swift/:repo_key/:scope/:name -- List package releases
// ---------------------------------------------------------------------------

async fn list_releases(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, scope, name)): Path<(String, String, String)>,
) -> Result<Response, Response> {
    // Validate the path via SwiftHandler
    let _info = SwiftHandler::parse_path(&format!("{}/{}", scope, name))
        .map_err(|e| swift_error_response(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let repo = resolve_swift_repo(&state.db, &repo_key).await?;

    let package_id = format!("{}.{}", scope, name);

    // Virtual repos own no artifacts: fan out across members (issue #1554).
    let versions = if repo.repo_type == RepositoryType::Virtual {
        query_release_versions_virtual(&state.db, auth.as_ref(), repo.id, &package_id).await?
    } else {
        query_release_versions(&state.db, repo.id, &package_id).await?
    };

    if versions.is_empty() {
        return Err(swift_error_response(
            StatusCode::NOT_FOUND,
            &format!("Package {}.{} not found", scope, name),
        ));
    }

    Ok(swift_json_response(
        StatusCode::OK,
        build_releases_body(&repo_key, &scope, &name, &versions),
    ))
}

/// Build the `{ "releases": { version: { url } } }` body for `list_releases`.
/// Pure (no I/O) so the response shape has at-rest unit coverage.
fn build_releases_body(
    repo_key: &str,
    scope: &str,
    name: &str,
    versions: &[String],
) -> serde_json::Value {
    let mut releases = serde_json::Map::new();
    for version in versions {
        let url = format!("/swift/{}/{}/{}/{}", repo_key, scope, name, version);
        releases.insert(version.clone(), serde_json::json!({ "url": url }));
    }
    serde_json::json!({ "releases": releases })
}

/// Query the release versions of a Swift package in a single (non-virtual)
/// repository, newest first.
async fn query_release_versions(
    db: &PgPool,
    repo_id: uuid::Uuid,
    package_id: &str,
) -> Result<Vec<String>, Response> {
    // NOTE: the SELECT list is kept byte-identical to the pre-#1554 query so
    // the committed `.sqlx` offline cache entry still matches; `checksum_sha256`
    // is selected but unused.
    let rows = sqlx::query!(
        r#"
        SELECT a.version, a.checksum_sha256
        FROM artifacts a
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND LOWER(a.name) = LOWER($2)
        ORDER BY a.created_at DESC
        "#,
        repo_id,
        package_id
    )
    .fetch_all(db)
    .await
    .map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;

    Ok(rows
        .into_iter()
        .map(|r| r.version.unwrap_or_default())
        .collect())
}

/// Fan out a `list_releases` lookup across the members of a virtual repo,
/// aggregating the versions from ALL Local/Staging members that own the
/// package. Members are visited in priority order and the result is
/// deduplicated by version string, so when the same version exists in more
/// than one member the highest-priority member's entry wins. Remote members
/// are not consulted for listing because their upstream listing shape is
/// format-specific; the `.zip`/metadata endpoints proxy them on demand.
pub async fn query_release_versions_virtual(
    db: &PgPool,
    auth: Option<&AuthExtension>,
    virtual_repo_id: uuid::Uuid,
    package_id: &str,
) -> Result<Vec<String>, Response> {
    // Caller-authorized member walk (#3323): the version list is content, and
    // the sibling manifest/archive routes are already gated this way.
    let members = proxy_helpers::authorized_virtual_members(db, auth, virtual_repo_id).await?;
    let mut aggregated: Vec<String> = Vec::new();
    let mut seen_versions: std::collections::HashSet<String> = std::collections::HashSet::new();
    for member in &members {
        if member.repo_type != RepositoryType::Local && member.repo_type != RepositoryType::Staging
        {
            continue;
        }
        for version in query_release_versions(db, member.id, package_id).await? {
            if seen_versions.insert(version.clone()) {
                aggregated.push(version);
            }
        }
    }
    Ok(aggregated)
}

// ---------------------------------------------------------------------------
// Version path handler -- dispatches to version info, archive, or manifest
// ---------------------------------------------------------------------------

async fn version_path_handler(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, scope, name, version_path)): Path<(String, String, String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let version_path = version_path.trim_start_matches('/');

    if version_path.ends_with(".zip") {
        // Download source archive: /:scope/:name/:version.zip
        let version = version_path.trim_end_matches(".zip");
        return download_archive(
            state,
            auth.as_ref(),
            &repo_key,
            &scope,
            &name,
            version,
            &ctx,
        )
        .await;
    }

    if version_path.ends_with("/Package.swift") || version_path.contains("/Package.swift") {
        // Fetch manifest: /:scope/:name/:version/Package.swift
        let version = version_path.trim_end_matches("/Package.swift");
        return fetch_manifest(state, auth.as_ref(), &repo_key, &scope, &name, version).await;
    }

    // Release metadata: /:scope/:name/:version
    get_release_metadata(state, auth.as_ref(), &repo_key, &scope, &name, version_path).await
}

// ---------------------------------------------------------------------------
// GET /swift/:repo_key/:scope/:name/:version -- Get release metadata
// ---------------------------------------------------------------------------

/// Minimal release row used to build the metadata response.
pub struct ReleaseRow {
    pub artifact_id: uuid::Uuid,
    pub checksum_sha256: String,
    pub metadata: Option<serde_json::Value>,
}

/// Query a single Swift release's metadata row from one (non-virtual) repo.
async fn query_release_metadata(
    db: &PgPool,
    repo_id: uuid::Uuid,
    package_id: &str,
    version: &str,
) -> Result<Option<ReleaseRow>, Response> {
    // NOTE: the SELECT list is kept byte-identical to the pre-#1554 query so
    // the committed `.sqlx` offline cache entry still matches; `version` and
    // `size_bytes` are not consumed here.
    let row = sqlx::query!(
        r#"
        SELECT a.id, a.version, a.size_bytes, a.checksum_sha256,
               am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND LOWER(a.name) = LOWER($2)
          AND a.version = $3
        LIMIT 1
        "#,
        repo_id,
        package_id,
        version
    )
    .fetch_optional(db)
    .await
    .map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;

    Ok(row.map(|r| ReleaseRow {
        artifact_id: r.id,
        checksum_sha256: r.checksum_sha256,
        metadata: r.metadata,
    }))
}

/// Fan out a release-metadata lookup across the Local/Staging members of a
/// virtual repo, returning the first hit in priority order (issue #1554).
pub async fn query_release_metadata_virtual(
    db: &PgPool,
    auth: Option<&AuthExtension>,
    virtual_repo_id: uuid::Uuid,
    package_id: &str,
    version: &str,
) -> Result<Option<ReleaseRow>, Response> {
    // Caller-authorized member walk (#3323).
    let members = proxy_helpers::authorized_virtual_members(db, auth, virtual_repo_id).await?;
    for member in &members {
        if member.repo_type != RepositoryType::Local && member.repo_type != RepositoryType::Staging
        {
            continue;
        }
        if let Some(row) = query_release_metadata(db, member.id, package_id, version).await? {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

/// Build the release-metadata JSON body. Pure (no I/O) so the response shape
/// (resources list, manifest presence, embedded swift metadata) is unit-tested.
fn build_release_metadata_body(
    scope: &str,
    name: &str,
    version: &str,
    row: &ReleaseRow,
) -> serde_json::Value {
    let mut resources = vec![serde_json::json!({
        "name": "source-archive",
        "type": "application/zip",
        "checksum": row.checksum_sha256.clone(),
    })];

    let has_manifest = row
        .metadata
        .as_ref()
        .and_then(|m| m.get("manifest"))
        .is_some();

    if has_manifest {
        resources.push(serde_json::json!({
            "name": "Package.swift",
            "type": "text/x-swift",
        }));
    }

    serde_json::json!({
        "id": format!("{}.{}", scope, name),
        "version": version,
        "resources": resources,
        "metadata": row
            .metadata
            .clone()
            .and_then(|m| m.get("swift_metadata").cloned())
            .unwrap_or(serde_json::json!({})),
    })
}

async fn get_release_metadata(
    state: SharedState,
    auth: Option<&AuthExtension>,
    repo_key: &str,
    scope: &str,
    name: &str,
    version: &str,
) -> Result<Response, Response> {
    let repo = resolve_swift_repo(&state.db, repo_key).await?;
    let package_id = format!("{}.{}", scope, name);

    // Virtual repos own no artifacts: fan out across members (issue #1554).
    let row = if repo.repo_type == RepositoryType::Virtual {
        query_release_metadata_virtual(&state.db, auth, repo.id, &package_id, version).await?
    } else {
        query_release_metadata(&state.db, repo.id, &package_id, version).await?
    }
    .ok_or_else(|| swift_error_response(StatusCode::NOT_FOUND, "Release not found"))?;

    // The document carries the archive's checksum and the package metadata,
    // so it is refused whenever the archive route refuses the release. In a
    // Virtual the first member that holds the release decides.
    crate::services::quarantine_service::check_artifact_download(&state.db, row.artifact_id)
        .await
        .map_err(|e| e.into_response())?;

    let archive_url = format!("/swift/{}/{}/{}/{}.zip", repo_key, scope, name, version);
    let body = build_release_metadata_body(scope, name, version, &row);

    let mut response = swift_json_response(StatusCode::OK, body);
    response.headers_mut().insert(
        "Link",
        format!("<{}>; rel=\"latest-version\"", archive_url)
            .parse()
            .unwrap(),
    );

    Ok(response)
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for source archives (#4110, on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// The canonical `(cache_key, scannable)` decision for a proxied source
/// archive (#4365 item 1): every `.zip` on the archive route is a package,
/// cached under the `{scope}/{name}/{version}.zip` path the streaming arm
/// commits to.
fn swift_archive_serve_key(
    scope: &str,
    name: &str,
    version: &str,
) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(&format!(
        "{scope}/{name}/{version}.zip"
    ))
}

/// The Swift half of the generic gate (#4110). A source archive names its
/// registry identity nowhere (`scope.name` lives in the URL; the manifest's
/// own `name:` need not match it), so the rule is that the bytes are a
/// readable zip carrying a `Package.swift` at the root or under the one
/// top-level directory `swift package archive-source` wraps it in. The
/// bundled scanner has no Swift advisory data, so an archive that agrees is
/// graded on its contents (a vendored package of an ecosystem it does grade).
struct SwiftSourceArchive;

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for SwiftSourceArchive {
    const LABEL: &'static str = "swift source archive";
    const CONTENT_TYPE: &'static str = "application/zip";

    fn requested(&self) -> String {
        "a swift source archive".to_string()
    }

    fn identity(
        &self,
        _filename: &str,
        bytes: &bytes::Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        swift_archive_identity(bytes)
    }
}

fn swift_archive_identity(
    bytes: &bytes::Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{zip_entry_names, ArchiveIdentity};
    let Some(names) = zip_entry_names(bytes) else {
        return ArchiveIdentity::Unreadable("not a readable zip".to_string());
    };
    let has_root_manifest = names.iter().any(|n| n == "Package.swift");
    let wrapped_manifest = names
        .first()
        .and_then(|first| first.split('/').next())
        .is_some_and(|top| {
            names.iter().all(|n| n.split('/').next() == Some(top))
                && names.iter().any(|n| *n == format!("{top}/Package.swift"))
        });
    if has_root_manifest || wrapped_manifest {
        ArchiveIdentity::ContentGraded
    } else {
        ArchiveIdentity::Unreadable("no top-level Package.swift".to_string())
    }
}

/// Inline scan-and-block for one source archive from one Remote repository
/// (#4110).
async fn serve_scanned_swift_archive(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    (scope, name, version): (&str, &str, &str),
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let serve_key = swift_archive_serve_key(scope, name, version);
    let filename = format!("{name}-{version}.zip");
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: crate::models::repository::RepositoryFormat::Swift,
        source_path: &serve_key.cache_key,
        cache_path: &serve_key.cache_key,
        filename: &filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: SwiftSourceArchive,
        disposition: None,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of the source archive route (#4110): `Ok(None)`
/// when nothing scans, so the caller keeps its untouched path.
async fn serve_scanned_swift_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    (scope, name, version): (&str, &str, &str),
    package_id: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    use crate::api::handlers::proxy_scan_archive::{LocalLookup, ScannedRoute};
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let serve_key = swift_archive_serve_key(scope, name, version);
    let route = ScannedRoute {
        upstream_path: &serve_key.cache_key,
        lookup: LocalLookup::NameVersion {
            name: package_id,
            version,
        },
        default_content_type: "application/zip",
        virtual_disposition: None,
    };
    crate::api::handlers::proxy_scan_archive::serve_scanned_package_download(
        state,
        auth,
        repo,
        route,
        false,
        ctx,
        |(id, key, upstream_url), policy, _disposition| async move {
            serve_scanned_swift_archive(
                state,
                proxy,
                (id, &key, &upstream_url),
                (scope, name, version),
                policy,
                ctx,
            )
            .await
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// GET /swift/:repo_key/:scope/:name/:version.zip -- Download source archive
// ---------------------------------------------------------------------------

async fn download_archive(
    state: SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo_key: &str,
    scope: &str,
    name: &str,
    version: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_swift_repo(&state.db, repo_key).await?;
    let package_id = format!("{}.{}", scope, name);
    // #4365 item 3 (#4110): on a proxying repository the scope, name and
    // version are joined into the upstream path and key the proxy cache.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[scope, name, version],
    )?;

    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes, checksum_sha256
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND LOWER(name) = LOWER($2)
          AND version = $3
        LIMIT 1
        "#,
        repo.id,
        package_id,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;
    // #6433: a proxy-cache row is served only after its cache sidecar is
    // checked: one nothing vouches for is no row (a Remote resolves it through
    // its proxy path below), a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?;

    let artifact = match artifact {
        Some(a) => a,
        None => {
            // #4110: scan-on-proxy routes the source archive through the
            // inline scan-and-block gate INSTEAD of the streaming paths
            // below: the Remote arm when this repository scans, the Virtual
            // walk when any Remote member scans. Repositories that have not
            // opted in are unchanged.
            if let Some(served) = serve_scanned_swift_download(
                &state,
                auth,
                &repo,
                (scope, name, version),
                &package_id,
                ctx,
            )
            .await?
            {
                return served;
            }
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    let upstream_path = format!("{}/{}/{}.zip", scope, name, version);
                    // #2192 / #1608 Phase 4c: the release `.zip` is a package
                    // BLOB, not metadata. The buffered fallback (#2181) capped it
                    // at DEFAULT_METADATA_MAX_BYTES and 502'd an archive larger
                    // than the cap. Stream it (teed into the proxy cache) so a
                    // large release archive succeeds with 200 and subsequent
                    // requests are served warm.
                    let response = proxy_helpers::proxy_fetch_streaming(
                        proxy,
                        repo.id,
                        repo_key,
                        upstream_url,
                        &upstream_path,
                        "application/octet-stream",
                        ctx.is_head,
                    )
                    .await?;
                    // #3649: count the proxied serve. The streaming helper answers a warm
                    // cache HIT from storage and a cold MISS from upstream through the same
                    // call, so recording once it resolves counts both -- the cache hit #3649
                    // reported as invisible included -- while a 404/502 still counts nothing.
                    // Keyed on the proxy-cache path this fetch commits under, so the count
                    // lines up with the catalog row the artifact listing renders.
                    proxy_helpers::record_proxy_download(
                        &state,
                        repo.id,
                        repo_key,
                        &upstream_path,
                        ctx,
                    )
                    .await;
                    return Ok(response);
                }
            }

            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                let db = state.db.clone();
                let name_clone = package_id.clone();
                let version_clone = version.to_string();
                let upstream_path = format!("{}/{}/{}.zip", scope, name, version);
                let result = proxy_helpers::resolve_virtual_download(
                    &state.db,
                    auth,
                    state.proxy_service.as_deref(),
                    repo.id,
                    &upstream_path,
                    Some(ctx),
                    |member_id, location| {
                        let db = db.clone();
                        let state = state.clone();
                        let name = name_clone.clone();
                        let version = version_clone.clone();
                        async move {
                            proxy_helpers::local_fetch_by_name_version(
                                &db, &state, member_id, &location, &name, &version,
                            )
                            .await
                        }
                    },
                )
                .await?;

                return proxy_helpers::stream_fetch_result(result, "application/zip", None);
            }

            return Err(swift_error_response(
                StatusCode::NOT_FOUND,
                "Source archive not found",
            ));
        }
    };

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    let filename = format!("{}-{}-{}.zip", scope, name, version);
    // The name the proxied gate scans the archive under.
    let gate_filename = format!("{name}-{version}.zip");
    // #4514: a row a scanning Remote holds goes through the scan gate.
    let proxy_helpers::StoredRowBody { body: stream, scan } = proxy_helpers::open_stored_row(
        &state,
        storage.as_ref(),
        &proxy_helpers::StoredRow {
            repo: &repo,
            filename: &gate_filename,
            artifact_id: artifact.id,
            storage_key: &artifact.storage_key,
            size_bytes: artifact.size_bytes,
            is_head: ctx.is_head,
        },
        SwiftSourceArchive,
    )
    .await?;

    // Record download
    crate::services::artifact_service::record_download_revision(
        artifact.id,
        ctx,
        Some(&artifact.checksum_sha256),
    );

    let checksum = artifact.checksum_sha256.clone();

    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/zip")
            .header("Content-Version", "1")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .header("Digest", format!("sha-256={}", checksum))
            .body(Body::from_stream(stream))
            .unwrap(),
    ))
}

// ---------------------------------------------------------------------------
// GET /swift/:repo_key/:scope/:name/:version/Package.swift -- Fetch manifest
// ---------------------------------------------------------------------------

/// A release row as the manifest route reads it: the artifact the manifest
/// belongs to, its archive, and the manifest text cached at publish (if any).
struct ManifestRelease {
    artifact_id: uuid::Uuid,
    storage_key: String,
    cached: Option<String>,
}

/// Look up a release and its cached manifest text (if any) in one repo.
/// Returns `Ok(None)` when the release does not exist in this repo.
async fn query_manifest(
    db: &PgPool,
    repo_id: uuid::Uuid,
    package_id: &str,
    version: &str,
) -> Result<Option<ManifestRelease>, Response> {
    let row: Option<(uuid::Uuid, String, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT a.id, a.storage_key, am.metadata \
         FROM artifacts a \
         LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
         WHERE a.repository_id = $1 AND a.is_deleted = false \
           AND LOWER(a.name) = LOWER($2) AND a.version = $3 \
         LIMIT 1",
    )
    .bind(repo_id)
    .bind(package_id)
    .bind(version)
    .fetch_optional(db)
    .await
    .map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;

    Ok(
        row.map(|(artifact_id, storage_key, metadata)| ManifestRelease {
            artifact_id,
            storage_key,
            cached: metadata
                .as_ref()
                .and_then(|m| m.get("manifest"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        }),
    )
}

/// Resolve which repo owns a Swift release for manifest fetching. For a
/// virtual repo this fans out across Local/Staging members in priority order
/// and returns the first that owns the release (issue #1554); for any other
/// repo type it returns the repo itself. The returned tuple carries the
/// owning repo's id, its storage location, and the release row.
///
/// `auth` is the CALLER (#3324). The route middleware authorizes only the URL
/// repository — for a public Virtual parent an anonymous caller passes — so
/// the member walk is narrowed to the members this caller may read directly,
/// exactly as the already-authorized `download_archive` sibling does through
/// `resolve_virtual_download`. Without it a public virtual parent served a
/// PRIVATE member's manifest source to anonymous callers. The fallible filter
/// form is used so a failed visibility query surfaces as a retryable server
/// error rather than collapsing into the definitive "Release not found"
/// below (#3321); a denied member is skipped, indistinguishable from a miss.
async fn resolve_manifest_owner(
    db: &PgPool,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo: &RepoInfo,
    package_id: &str,
    version: &str,
) -> Result<(uuid::Uuid, crate::storage::StorageLocation, ManifestRelease), Response> {
    if repo.repo_type == RepositoryType::Virtual {
        let members = proxy_helpers::fetch_virtual_members(db, repo.id).await?;
        let members =
            proxy_helpers::try_authorize_virtual_members_or_challenge(db, auth, repo.id, members)
                .await?;
        for member in &members {
            if member.repo_type != RepositoryType::Local
                && member.repo_type != RepositoryType::Staging
            {
                continue;
            }
            if let Some(release) = query_manifest(db, member.id, package_id, version).await? {
                return Ok((member.id, member.storage_location(), release));
            }
        }
        return Err(swift_error_response(
            StatusCode::NOT_FOUND,
            "Release not found",
        ));
    }

    let release = query_manifest(db, repo.id, package_id, version)
        .await?
        .ok_or_else(|| swift_error_response(StatusCode::NOT_FOUND, "Release not found"))?;
    Ok((repo.id, repo.storage_location(), release))
}

async fn fetch_manifest(
    state: SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo_key: &str,
    scope: &str,
    name: &str,
    version: &str,
) -> Result<Response, Response> {
    let repo = resolve_swift_repo(&state.db, repo_key).await?;
    let package_id = format!("{}.{}", scope, name);

    // Resolve the owning repo (handles virtual fan-out), preferring the cached
    // manifest from artifact_metadata. The member walk is caller-authorized
    // (#3324).
    let (owner_id, owner_location, release) =
        resolve_manifest_owner(&state.db, auth, &repo, &package_id, version).await?;

    // The manifest is part of the source archive, so it is refused whenever
    // the archive route refuses the release.
    crate::services::quarantine_service::check_artifact_download(&state.db, release.artifact_id)
        .await
        .map_err(|e| e.into_response())?;

    // When the cache is missing (legacy uploads predating issue #1100, or
    // publishes that bypassed the header path), parse the source archive on
    // demand so SwiftPM dependency resolution still succeeds.
    let manifest = match release.cached {
        Some(m) => m,
        None => {
            // #6433: the archive of a proxy-cache row is read only after its
            // cache sidecar is checked.
            let (storage_key, cached) =
                proxy_helpers::vouched_row_object(&state, owner_id, release.storage_key, |k| {
                    k.as_str()
                })
                .await?
                .ok_or_else(|| swift_error_response(StatusCode::NOT_FOUND, "Package not found"))?;
            let storage = state
                .storage_for_repo(&owner_location)
                .map_err(|e| e.into_response())?;
            let zip_bytes = storage.get(&storage_key).await.map_err(|e| {
                crate::api::handlers::storage_err_response(&e, swift_error_response)
            })?;
            proxy_helpers::verify_extracted_object(
                &state.db,
                &repo,
                release.artifact_id,
                cached.as_ref(),
                &zip_bytes,
            )
            .await?;
            // #2561: permit-scoped decode; on saturation it waits briefly
            // for a slot, then sheds 503 (#6230).
            crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
                extract_manifest_from_zip(&zip_bytes)
            })
            .await
            .map_err(|e| e.into_response())?
            .ok_or_else(|| {
                swift_error_response(StatusCode::NOT_FOUND, "Manifest not found for this release")
            })?
        }
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/x-swift")
        .header("Content-Version", "1")
        .body(Body::from(manifest))
        .unwrap())
}

// ---------------------------------------------------------------------------
// PUT /swift/:repo_key/:scope/:name/*version_path -- Publish release (wildcard wrapper)
// ---------------------------------------------------------------------------

async fn publish_release_from_wildcard(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, scope, name, version_path)): Path<(String, String, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    let version = version_path.trim_start_matches('/').to_string();
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "swift", "write:artifacts")?.user_id;
    publish_release(
        state, repo_key, scope, name, version, user_id, headers, body,
    )
    .await
}

// ---------------------------------------------------------------------------
// SE-0292 multipart publish payload
// ---------------------------------------------------------------------------

/// Cap on the optional SE-0292 `metadata` part. It is a small JSON document
/// describing the release (author, licence, repository URLs), so unlike the
/// source archive it is read into memory -- but only under this ceiling, which
/// is the same 1 MiB budget `MAX_MANIFEST_BYTES` gives Package.swift.
const MAX_RELEASE_METADATA_BYTES: usize = 1024 * 1024;

/// The parts of an SE-0292 `multipart/form-data` publish request that this
/// handler acts on.
struct PublishParts {
    /// The required `source-archive` part, staged on the repository's backend
    /// when it streams natively, else in local scratch. Never held whole in
    /// memory (Core Invariant (1), #1608, #4990).
    staged: super::repositories::GenericStagedBody,
    /// The SHA-256/SHA-1/MD5 computed while the archive was staged.
    digests: crate::services::artifact_service::ContentDigests,
    /// The optional `metadata` part, parsed as JSON.
    metadata: Option<serde_json::Value>,
    /// Names of the optional signature parts that were present. The bytes are
    /// not persisted: nothing serves them back and nothing verifies them yet.
    signatures: Vec<String>,
}

/// Stage the SE-0292 parts of a `multipart/form-data` publish body.
///
/// `swift package-registry publish` sends a release as a multipart envelope
/// whose required `source-archive` part carries the zip. Storing the envelope
/// verbatim persists bytes that are not a zip at all, and hashes the envelope
/// rather than the archive, so every download and every checksum is wrong
/// (issue #3595).
///
/// Parsing is delegated to `multer` driven straight off the request-body
/// stream -- the shape the nuget push handler already uses -- so the archive
/// part is staged on the repository's backend when it streams natively, else in
/// bounded local scratch, through
/// [`super::repositories::GenericStagedBody::stage_for_repo`] instead of being
/// buffered.
/// That stager is also what enforces `MAX_UPLOAD_SIZE` on the archive (413
/// mid-stream); the `whole_stream` constraint here keeps the same ceiling on
/// the envelope as a whole, which is what the route's `DefaultBodyLimit`
/// applied while this handler still took a materialised body. Crossing either
/// ceiling is a 413, not a "malformed" 400 (#4023).
async fn stage_publish_multipart(
    state: &SharedState,
    repo: &proxy_helpers::RepoInfo,
    content_type: &str,
    body: Body,
) -> Result<PublishParts, Response> {
    let boundary = multer::parse_boundary(content_type).map_err(|_| {
        swift_error_response(
            StatusCode::BAD_REQUEST,
            "Malformed multipart/form-data publish request: missing boundary",
        )
    })?;

    let mut constraints = multer::Constraints::new();
    let max_upload_size_bytes = state.config.max_upload_size_bytes;
    if max_upload_size_bytes > 0 {
        constraints =
            constraints.size_limit(multer::SizeLimit::new().whole_stream(max_upload_size_bytes));
    }
    let mut multipart =
        multer::Multipart::with_constraints(body.into_data_stream(), boundary, constraints);

    let bad_request = |e: multer::Error| {
        let (status, message) = proxy_helpers::multipart_error(&e);
        swift_error_response(status, &message)
    };

    let mut staged: Option<super::repositories::GenericStagedBody> = None;
    let mut staged_digests: Option<crate::services::artifact_service::ContentDigests> = None;
    let mut metadata: Option<serde_json::Value> = None;
    let mut signatures: Vec<String> = Vec::new();
    while let Some(mut field) = multipart.next_field().await.map_err(bad_request)? {
        // `name()` borrows the field the readers below consume.
        let field_name = field.name().unwrap_or_default().to_string();
        match field_name.as_str() {
            "source-archive" => {
                if staged.is_some() {
                    return Err(swift_error_response(
                        StatusCode::BAD_REQUEST,
                        "Publish request carries more than one source-archive part",
                    ));
                }
                let (archive, digests) =
                    super::repositories::GenericStagedBody::stage_for_repo(state, repo, field)
                        .await?;
                staged = Some(archive);
                staged_digests = Some(digests);
            }
            "metadata" => {
                // Chunked rather than read whole so the cap is enforced as the
                // part arrives, not after it has already been buffered.
                let mut raw: Vec<u8> = Vec::new();
                while let Some(chunk) = field.chunk().await.map_err(bad_request)? {
                    if raw.len().saturating_add(chunk.len()) > MAX_RELEASE_METADATA_BYTES {
                        return Err(swift_error_response(
                            StatusCode::BAD_REQUEST,
                            &format!(
                                "metadata part exceeds the {} byte limit",
                                MAX_RELEASE_METADATA_BYTES
                            ),
                        ));
                    }
                    raw.extend_from_slice(&chunk);
                }
                match serde_json::from_slice::<serde_json::Value>(&raw) {
                    Ok(value) => metadata = Some(value),
                    // The part is optional and advisory; a client that sends
                    // something unparseable should still get its archive
                    // published rather than a rejected release.
                    Err(e) => tracing::warn!(
                        error = %e,
                        "swift publish: ignoring unparseable multipart metadata part"
                    ),
                }
            }
            "source-archive-signature" | "metadata-signature" => signatures.push(field_name),
            // Unread parts are skipped (not accumulated) by `next_field()`.
            _ => {}
        }
    }

    let staged = staged.ok_or_else(|| {
        swift_error_response(
            StatusCode::BAD_REQUEST,
            "Publish request is missing the required source-archive part",
        )
    })?;
    let digests = staged_digests.ok_or_else(|| {
        swift_error_response(
            StatusCode::BAD_REQUEST,
            "Publish request is missing the required source-archive part",
        )
    })?;

    Ok(PublishParts {
        staged,
        digests,
        metadata,
        signatures,
    })
}

/// Read `Package.swift` out of the staged scratch archive on disk. Mirrors the
/// helm/nuget shape: the blocking zip read runs off the async runtime and only
/// the manifest entry (capped at `MAX_MANIFEST_BYTES`) is materialised.
async fn extract_manifest_from_staged(
    path: &std::path::Path,
) -> Result<Option<String>, tokio::task::JoinError> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).ok()?;
        extract_manifest_from_reader(file)
    })
    .await
}

// ---------------------------------------------------------------------------
// Publish release implementation
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn publish_release(
    state: SharedState,
    repo_key: String,
    scope: String,
    name: String,
    version: String,
    user_id: uuid::Uuid,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    let repo = resolve_swift_repo(&state.db, &repo_key).await?;

    // Reject writes to remote/virtual repos
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    // Validate path
    let release_path = format!("{}/{}/{}", scope, name, version);
    // `parse_path` skips empty segments and so does storage: `1.0.0/` would be
    // a new version that overwrites the archive of `1.0.0`.
    crate::services::upload_service::validate_artifact_path(&release_path)
        .map_err(|e| swift_error_response(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let _info = SwiftHandler::parse_path(&release_path)
        .map_err(|e| swift_error_response(StatusCode::BAD_REQUEST, &e.to_string()))?;

    // SE-0292 publishes are `multipart/form-data`; only the `source-archive`
    // part is the zip (#3595). A body that is not multipart is a raw
    // `PUT ... application/zip` upload from non-SwiftPM tooling and stays on
    // the legacy path, where the whole body already IS the archive. Either way
    // the archive is spooled to a bounded scratch file, never buffered (#1608),
    // and `MAX_UPLOAD_SIZE` is enforced mid-stream by the stager.
    let request_content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let parts = if request_content_type.contains("multipart/form-data") {
        stage_publish_multipart(&state, &repo, request_content_type, body).await?
    } else {
        let (staged, digests) = super::repositories::GenericStagedBody::stage_for_repo(
            &state,
            &repo,
            body.into_data_stream(),
        )
        .await?;
        PublishParts {
            staged,
            digests,
            metadata: None,
            signatures: Vec::new(),
        }
    };
    if parts.staged.is_empty() {
        return Err(swift_error_response(
            StatusCode::BAD_REQUEST,
            "Empty request body",
        ));
    }

    let package_id = format!("{}.{}", scope, name);
    let artifact_path = format!("{}/{}/{}/{}.zip", scope, name, version, name);

    // Check for duplicate
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND LOWER(name) = LOWER($2) AND version = $3 AND is_deleted = false",
        repo.id,
        package_id,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;

    if existing.is_some() {
        return Err(swift_error_response(
            StatusCode::CONFLICT,
            "A release with this version already exists",
        ));
    }

    // GHSA-2f3m-rx6c-qp6f: a trashed release under a case variant of the
    // name has another path, out of the path-keyed check's reach.
    if let Err(e) = super::refuse_trashed_version_at_other_path(
        &state.db,
        repo.id,
        (&package_id, &version, &artifact_path),
        super::VersionIdentity::Exact,
    )
    .await
    {
        // The refusal says whether the version is in the trash or reserved.
        let message = match &e {
            crate::error::AppError::Conflict(message) => message.clone(),
            _ => "Database operation failed".to_string(),
        };
        let status = e.into_response().status();
        return Err(swift_error_response(status, &message));
    }

    // GHSA-2f3m-rx6c-qp6f: a trashed release comes back with its own bytes only.
    super::purge_tombstone_for_republish(
        &state.db,
        crate::models::repository::RepositoryFormat::Swift,
        repo.id,
        &artifact_path,
        &parts.digests.sha256,
    )
    .await?;

    // Prefer the explicit X-Swift-Package-Manifest header (lets clients override
    // what's inside the archive), and fall back to parsing Package.swift from
    // the uploaded zip when the header is absent. Without the fallback, raw
    // `PUT ... application/zip` uploads fail SwiftPM dependency resolution
    // because the manifest endpoint returns 404 even though the archive is
    // perfectly valid (issue #1100). Read from the staged body, before
    // `put_staged_body` consumes it.
    let manifest = match headers
        .get("X-Swift-Package-Manifest")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    {
        Some(m) => Some(m),
        // #2561: permit-scoped decode; on saturation it waits briefly
        // for a slot, then sheds 503 (#6221). Only taken
        // when the header fallback actually needs to decode the uploaded zip.
        None => {
            let local =
                super::repositories::materialize_staged_for_repo(&state, &repo, &parts.staged)
                    .await?;
            crate::util::bounded_archive::with_ingest_extraction_async(|| {
                extract_manifest_from_staged(local.path())
            })
            .await
            .map_err(|e| e.into_response())?
            .map_err(|e| {
                swift_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Manifest parse task failed: {}", e),
                )
            })?
        }
    };

    // Stream the staged archive into storage, from local scratch or by copying
    // the object the repository's backend already staged (#4990). The checksum
    // is over the ARCHIVE, not the multipart envelope -- SwiftPM verifies the
    // source archive's checksum, and this same value is what the release-metadata
    // `checksum` and the download `Digest` header report (#3595). The key is
    // repo-scoped on a shared cloud namespace (#5662), so two registries
    // holding the same release do not collide on one key; reads go through
    // the row's storage_key, so legacy flat-key rows keep serving.
    let storage_key = crate::storage::StorageKeyScheme::from_env().write_key(
        &repo.storage_backend,
        "swift",
        repo.id,
        &format!("{}/{}/{}/{}.zip", scope, name, version, name),
    );
    let put = proxy_helpers::put_staged_body(
        &state,
        &repo,
        super::publish_quota::PublishAt::StorageKey(&storage_key),
        &storage_key,
        parts.staged,
        &parts.digests,
    )
    .await?;
    let computed_sha256 = put.checksum_sha256;
    let size_bytes = put.bytes_written as i64;

    let mut swift_metadata = serde_json::json!({
        "scope": scope,
        "name": name,
        "version": version,
        "package_id": package_id,
        "manifest": manifest,
    });
    // The SE-0292 `metadata` part is what SwiftPM reads back from the
    // release-metadata endpoint, which already sources its `metadata` object
    // from this `swift_metadata` key. Only set it when the part was present so
    // a raw-zip publish keeps serving `{}` rather than `null`.
    if let Some(release_metadata) = parts.metadata {
        swift_metadata["swift_metadata"] = release_metadata;
    }
    // Signature bytes are not persisted: no endpoint serves them and no trust
    // policy verifies them. Record which were offered so the drop is visible in
    // the release row.
    if !parts.signatures.is_empty() {
        swift_metadata["signature_parts_received"] = serde_json::json!(parts.signatures);
    }

    // Captured before `swift_metadata` moves into the metadata INSERT below
    // (#3659 catalog registration reads the release description from it).
    let release_description = swift_metadata
        .get("swift_metadata")
        .and_then(|m| m.get("description"))
        .and_then(|v| v.as_str())
        .filter(|d| !d.is_empty())
        .map(str::to_string);

    // Insert artifact record
    let mut tx = super::publish_quota::begin_admitted_publish(
        &state.db,
        repo.id,
        &artifact_path,
        size_bytes,
    )
    .await?;
    let artifact_id = sqlx::query_scalar!(
        r#"
        INSERT INTO artifacts (
            repository_id, path, name, version, size_bytes,
            checksum_sha256, content_type, storage_key, uploaded_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id
        "#,
        repo.id,
        artifact_path,
        package_id,
        version,
        size_bytes,
        computed_sha256,
        "application/zip",
        storage_key,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;
    crate::services::quarantine_service::apply_upload_hold_hosted(&mut tx, repo.id, artifact_id)
        .await
        .map_err(|e| {
            swift_error_response(
                crate::api::handlers::db_status(&e),
                crate::api::handlers::db_err_message(&e),
            )
        })?;
    tx.commit().await.map_err(|e| {
        swift_error_response(
            crate::api::handlers::db_status(&e),
            crate::api::handlers::db_err_message(&e),
        )
    })?;

    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    // Store metadata
    let _ = sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'swift', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        swift_metadata,
    )
    .execute(&state.db)
    .await;

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    // Surface the release on the Packages page (#3659), keyed on the
    // SE-0292 package identifier (`scope.name`) and the release version. The
    // description comes from the optional `metadata` multipart part when the
    // publisher sent one.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "swift",
        &package_id,
        &version,
        size_bytes,
        &computed_sha256,
        release_description.as_deref(),
    )
    .await;

    // #4725: fan out to subscribed push peers now that the row, its metadata
    // and its catalog entry are committed.
    super::queue_push_sync_tasks_for_upload(
        &state.db,
        &headers,
        repo.id,
        artifact_id,
        &artifact_path,
        size_bytes,
    )
    .await;

    info!(
        "Swift publish: {}.{} {} to repo {}",
        scope, name, version, repo_key
    );

    Ok(swift_json_response(
        StatusCode::CREATED,
        serde_json::json!({}),
    ))
}

// ---------------------------------------------------------------------------
// GET /swift/:repo_key/identifiers?url={package_url} -- Lookup identifiers
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Debug)]
struct IdentifierQuery {
    url: Option<String>,
}

async fn lookup_identifiers(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
    Query(query): Query<IdentifierQuery>,
) -> Result<Response, Response> {
    let repo = resolve_swift_repo(&state.db, &repo_key).await?;

    let package_url = query.url.as_deref().unwrap_or("");
    if package_url.is_empty() {
        return Err(swift_error_response(
            StatusCode::BAD_REQUEST,
            "Missing required 'url' query parameter",
        ));
    }

    let identifiers = query_identifiers_for_url(&state.db, repo.id, package_url)
        .await
        .map_err(|e| {
            swift_error_response(
                crate::api::handlers::db_status(&e),
                crate::api::handlers::db_err_message(&e),
            )
        })?;

    let body = serde_json::json!({
        "identifiers": identifiers,
    });

    Ok(swift_json_response(StatusCode::OK, body))
}

/// Find the package identifiers (`scope.name`) in one repository whose
/// release metadata names `package_url` as a source repository.
///
/// A publish stores the SE-0292 `metadata` part under the `swift_metadata`
/// key, so its `repositoryURLs` sit at `swift_metadata.repositoryURLs`. The
/// lookup used to read a top-level `repository_url` that no publish path
/// writes, so it never found anything and SwiftPM's
/// `--replace-scm-with-registry` could not map a URL dependency onto a
/// hosted package. The top-level key is still honoured for rows written by
/// other tools.
pub async fn query_identifiers_for_url(
    db: &sqlx::PgPool,
    repository_id: uuid::Uuid,
    package_url: &str,
) -> Result<Vec<String>, sqlx::Error> {
    // Only the two URL fields leave the database: the metadata row also
    // carries the full manifest, and SwiftPM calls this once per dependency.
    let rows: Vec<IdentifierUrlRow> = sqlx::query_as(
        r#"
        SELECT a.name,
               am.metadata->'swift_metadata'->'repositoryURLs' AS repository_urls,
               am.metadata->>'repository_url' AS repository_url
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND (am.metadata ? 'repository_url'
               OR am.metadata->'swift_metadata' ? 'repositoryURLs')
        "#,
    )
    .bind(repository_id)
    .fetch_all(db)
    .await?;

    Ok(identifiers_matching_url(rows, package_url))
}

/// The URL fields of one release's metadata, as `query_identifiers_for_url`
/// selects them.
#[derive(Debug, Default, sqlx::FromRow)]
struct IdentifierUrlRow {
    name: String,
    /// `swift_metadata.repositoryURLs`: the SE-0292 `metadata` part's list.
    repository_urls: Option<serde_json::Value>,
    /// Top-level `repository_url`, written by other tools.
    repository_url: Option<String>,
}

impl IdentifierUrlRow {
    /// The source repository URLs this release declares.
    fn urls(&self) -> impl Iterator<Item = &str> {
        self.repository_urls
            .as_ref()
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .chain(self.repository_url.as_deref())
    }
}

/// Names whose metadata lists `package_url`, sorted and without duplicates
/// (one row exists per released version).
fn identifiers_matching_url(rows: Vec<IdentifierUrlRow>, package_url: &str) -> Vec<String> {
    let Some(wanted) = normalize_package_url(package_url) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rows
        .into_iter()
        .filter(|row| {
            row.urls()
                .any(|u| normalize_package_url(u).as_deref() == Some(wanted.as_str()))
        })
        .map(|row| row.name)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Reduce a source-control URL to `host/path` so the spellings SwiftPM and
/// package authors use for one repository compare equal: scheme, user info,
/// letter case, a trailing slash and a `.git` suffix are ignored, and the
/// scp-like `git@host:owner/repo` form matches its `https://` form.
fn normalize_package_url(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((_, rest)) => rest.to_string(),
        // scp-like syntax: `[user@]host:path`
        None => match url.split_once(':') {
            Some((host, path)) if !host.contains('/') => format!("{host}/{path}"),
            _ => url.to_string(),
        },
    };
    let rest = match rest.split_once('/') {
        Some((authority, path)) => {
            let host = authority.rsplit('@').next().unwrap_or(authority);
            format!("{host}/{path}")
        }
        None => rest.rsplit('@').next().unwrap_or(&rest).to_string(),
    };
    let mut normalized = rest.to_lowercase();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    if let Some(stripped) = normalized.strip_suffix(".git") {
        normalized = stripped.to_string();
    }
    (!normalized.is_empty()).then_some(normalized)
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // identifiers lookup: URL matching against stored release metadata
    // -----------------------------------------------------------------------

    /// A row as the lookup query selects it from a release `publish_release`
    /// wrote with an SE-0292 `metadata` part: `repositoryURLs` comes from
    /// `swift_metadata`, and there is no top-level `repository_url`.
    fn published_row(name: &str, urls: &[&str]) -> IdentifierUrlRow {
        IdentifierUrlRow {
            name: name.to_string(),
            repository_urls: Some(serde_json::json!(urls)),
            repository_url: None,
        }
    }

    #[test]
    fn test_identifiers_match_repository_urls_stored_by_publish() {
        // Regression (#7317): the lookup read a top-level `repository_url` that no
        // publish writes, so a published package was never found by URL.
        let rows = vec![published_row(
            "alamofire.alamofire",
            &[
                "https://github.com/Alamofire/Alamofire.git",
                "git@github.com:Alamofire/Alamofire.git",
            ],
        )];
        assert_eq!(
            identifiers_matching_url(rows, "https://github.com/Alamofire/Alamofire.git"),
            vec!["alamofire.alamofire".to_string()]
        );
    }

    #[test]
    fn test_identifiers_match_legacy_top_level_repository_url() {
        let rows = vec![IdentifierUrlRow {
            name: "foo.bar".to_string(),
            repository_url: Some("https://github.com/foo/bar".to_string()),
            ..Default::default()
        }];
        assert_eq!(
            identifiers_matching_url(rows, "https://github.com/foo/bar"),
            vec!["foo.bar".to_string()]
        );
    }

    #[test]
    fn test_identifiers_dedup_versions_and_skip_non_matching_rows() {
        let rows = vec![
            published_row("b.pkg", &["https://github.com/a/pkg"]),
            published_row("b.pkg", &["https://github.com/a/pkg.git"]),
            published_row("a.pkg", &["https://github.com/a/pkg/"]),
            published_row("c.other", &["https://github.com/a/other"]),
            IdentifierUrlRow {
                name: "d.none".to_string(),
                ..Default::default()
            },
            IdentifierUrlRow {
                name: "e.notarray".to_string(),
                repository_urls: Some(serde_json::json!("https://github.com/a/pkg")),
                repository_url: None,
            },
        ];
        assert_eq!(
            identifiers_matching_url(rows, "https://github.com/a/pkg.git"),
            vec!["a.pkg".to_string(), "b.pkg".to_string()]
        );
    }

    #[test]
    fn test_identifiers_unparseable_query_url_matches_nothing() {
        let rows = vec![published_row("a.pkg", &["/"])];
        assert!(identifiers_matching_url(rows, "/").is_empty());
    }

    #[test]
    fn test_normalize_package_url_equates_common_spellings() {
        let canonical = Some("github.com/apple/swift-nio".to_string());
        for url in [
            "https://github.com/apple/swift-nio",
            "https://github.com/apple/swift-nio.git",
            "https://github.com/apple/swift-nio/",
            "HTTPS://GitHub.com/Apple/Swift-NIO.git",
            "http://github.com/apple/swift-nio",
            "ssh://git@github.com/apple/swift-nio.git",
            "git@github.com:apple/swift-nio.git",
            "https://user@github.com/apple/swift-nio",
            "  https://github.com/apple/swift-nio  ",
        ] {
            assert_eq!(normalize_package_url(url), canonical, "{url}");
        }
    }

    #[test]
    fn test_normalize_package_url_keeps_distinct_repositories_distinct() {
        assert_ne!(
            normalize_package_url("https://github.com/apple/swift-nio"),
            normalize_package_url("https://gitlab.com/apple/swift-nio")
        );
        assert_ne!(
            normalize_package_url("https://github.com/apple/swift-nio"),
            normalize_package_url("https://github.com/apple/swift-nio-ssl")
        );
        assert_eq!(normalize_package_url(""), None);
        assert_eq!(normalize_package_url("/"), None);
        assert_eq!(
            normalize_package_url("example.test"),
            Some("example.test".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // extract_credentials
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // swift_json_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_swift_json_response_status_and_headers() {
        let body = serde_json::json!({"releases": {}});
        let response = swift_json_response(StatusCode::OK, body.clone());

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(response.headers().get("Content-Version").unwrap(), "1");
    }

    #[test]
    fn test_swift_json_response_created() {
        let body = serde_json::json!({});
        let response = swift_json_response(StatusCode::CREATED, body);
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers().get("Content-Version").unwrap(), "1");
    }

    // -----------------------------------------------------------------------
    // swift_error_response
    // -----------------------------------------------------------------------

    /// #3667: the 8 DB sites in this file build the Swift
    /// `application/problem+json` envelope themselves, so the `detail` they
    /// pass must be the stable text rather than the driver's.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test exempt — a small JSON error body is not an
    // artifact path (#1608).
    async fn test_swift_error_response_db_detail_carries_no_driver_text_3667() {
        let raw =
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#;
        let response = swift_error_response(
            crate::api::handlers::db_status(raw),
            crate::api::handlers::db_err_message(raw),
        );

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("invalid byte sequence") && !text.contains("UTF8"),
            "the Swift problem envelope leaked the driver message: {text}"
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(json["detail"], "Database operation failed");
    }

    /// #3718: the three storage sites in this file (`download_archive`,
    /// `fetch_manifest`, `publish_release`) build the same `problem+json`
    /// envelope and passed `Storage error: {e}` as the `detail` — and the
    /// filesystem backend's Display renders the internal storage KEY plus the
    /// OS error. #3667's sweep keyed on the `Database error:` phrasing, so it
    /// left these standing. The envelope, the 500 and the content type are
    /// unchanged; only the detail is stabilised.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test exempt — a small JSON error body is not an
    // artifact path (#1608).
    async fn test_swift_error_response_storage_detail_carries_no_storage_key_3718() {
        let raw = "Failed to read /srv/artifact-keeper/data/swift/acme/Tools/1.0.0/source.zip: \
                   Permission denied (os error 13)";
        let response = swift_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::storage_err_message(raw),
        );

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("/srv/artifact-keeper")
                && !text.contains("source.zip")
                && !text.contains("os error"),
            "the Swift problem envelope leaked the storage key: {text}"
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(json["detail"], "Storage operation failed");
    }

    #[test]
    fn test_swift_error_response_status_and_content_type() {
        let response = swift_error_response(StatusCode::NOT_FOUND, "Release not found");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        assert_eq!(response.headers().get("Content-Version").unwrap(), "1");
    }

    #[test]
    fn test_swift_error_response_bad_request() {
        let response = swift_error_response(StatusCode::BAD_REQUEST, "Invalid path");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // -----------------------------------------------------------------------
    // IdentifierQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_identifier_query_with_url() {
        let query: IdentifierQuery =
            serde_json::from_str(r#"{"url": "https://github.com/example/repo"}"#).unwrap();
        assert_eq!(
            query.url,
            Some("https://github.com/example/repo".to_string())
        );
    }

    #[test]
    fn test_identifier_query_without_url() {
        let query: IdentifierQuery = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(query.url, None);
    }

    // -----------------------------------------------------------------------
    // Format-specific logic: package_id, artifact_path, storage_key, filename
    // -----------------------------------------------------------------------

    #[test]
    fn test_package_id_format() {
        let scope = "apple";
        let name = "swift-log";
        let package_id = format!("{}.{}", scope, name);
        assert_eq!(package_id, "apple.swift-log");
    }

    #[test]
    fn test_artifact_path_format() {
        let scope = "vapor";
        let name = "async-kit";
        let version = "1.2.0";
        let artifact_path = format!("{}/{}/{}/{}.zip", scope, name, version, name);
        assert_eq!(artifact_path, "vapor/async-kit/1.2.0/async-kit.zip");
    }

    #[test]
    fn test_storage_key_format() {
        let scope = "grpc";
        let name = "grpc-swift";
        let version = "2.0.0";
        let storage_key = format!("swift/{}/{}/{}/{}.zip", scope, name, version, name);
        assert_eq!(storage_key, "swift/grpc/grpc-swift/2.0.0/grpc-swift.zip");
    }

    #[test]
    fn test_download_filename_format() {
        let scope = "apple";
        let name = "swift-nio";
        let version = "2.40.0";
        let filename = format!("{}-{}-{}.zip", scope, name, version);
        assert_eq!(filename, "apple-swift-nio-2.40.0.zip");
    }

    #[test]
    fn test_sha256_computation() {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"test data");
        let result = format!("{:x}", hasher.finalize());
        assert_eq!(result.len(), 64);
        assert!(result.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // -----------------------------------------------------------------------
    // Version path dispatching logic
    // -----------------------------------------------------------------------

    #[test]
    fn test_version_path_zip_detection() {
        let path = "1.2.0.zip";
        assert!(path.ends_with(".zip"));
        let version = path.trim_end_matches(".zip");
        assert_eq!(version, "1.2.0");
    }

    #[test]
    fn test_version_path_manifest_detection() {
        let path = "1.2.0/Package.swift";
        assert!(path.ends_with("/Package.swift") || path.contains("/Package.swift"));
        let version = path.trim_end_matches("/Package.swift");
        assert_eq!(version, "1.2.0");
    }

    #[test]
    fn test_version_path_metadata_no_suffix() {
        let path = "1.2.0";
        assert!(!path.ends_with(".zip"));
        assert!(!path.ends_with("/Package.swift"));
        // Falls through to get_release_metadata
    }

    // -----------------------------------------------------------------------
    // RepoInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_info_construction() {
        let id = uuid::Uuid::new_v4();
        let repo = RepoInfo {
            id,
            key: String::new(),
            storage_path: "/data/swift-repo".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: None,
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.id, id);
        assert_eq!(repo.storage_path, "/data/swift-repo");
        assert_eq!(repo.repo_type, "hosted");
        assert!(repo.upstream_url.is_none());
    }

    #[test]
    fn test_repo_info_remote() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/data/cache".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some("https://swift-packages.example.com".to_string()),
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.repo_type, "remote");
        assert_eq!(
            repo.upstream_url.as_deref(),
            Some("https://swift-packages.example.com")
        );
    }

    // -----------------------------------------------------------------------
    // Regression: issue #1100 -- extract Package.swift from uploaded zip
    // -----------------------------------------------------------------------

    pub(super) fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut writer = zip::ZipWriter::new(cursor);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, bytes) in entries {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(bytes).unwrap();
            }
            writer.finish().unwrap();
        }
        buf
    }

    // -----------------------------------------------------------------------
    // Regression: issue #1554 -- virtual repo response builders
    //
    // These cover the pure response-shape logic for the three read endpoints
    // (list_releases / get_release_metadata / fetch_manifest). The DB fan-out
    // across virtual members is exercised by the `--ignored` integration tests
    // in tests/swift_virtual_tests.rs; here we lock the JSON shapes that the
    // virtual path feeds the same builders so the contract stays stable.
    // -----------------------------------------------------------------------

    #[test]
    fn build_releases_body_maps_versions_to_member_urls() {
        let versions = vec!["1.0.0".to_string(), "1.2.0".to_string()];
        let body = build_releases_body("swift-virtual", "macos", "lib", &versions);
        let releases = body.get("releases").unwrap().as_object().unwrap();
        assert_eq!(releases.len(), 2);
        // URLs must point at the *virtual* repo key, not a member key, so the
        // client keeps talking to the virtual repo on follow-up requests.
        assert_eq!(
            releases
                .get("1.2.0")
                .and_then(|v| v.get("url"))
                .and_then(|v| v.as_str()),
            Some("/swift/swift-virtual/macos/lib/1.2.0")
        );
        assert!(releases.contains_key("1.0.0"));
    }

    #[test]
    fn build_releases_body_empty_when_no_versions() {
        let body = build_releases_body("v", "s", "n", &[]);
        assert!(body
            .get("releases")
            .unwrap()
            .as_object()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn build_release_metadata_body_without_manifest_has_only_archive() {
        let row = ReleaseRow {
            artifact_id: uuid::Uuid::nil(),
            checksum_sha256: "abc123".to_string(),
            metadata: None,
        };
        let body = build_release_metadata_body("apple", "swift-log", "1.5.0", &row);
        assert_eq!(body.get("id").unwrap(), "apple.swift-log");
        assert_eq!(body.get("version").unwrap(), "1.5.0");
        let resources = body.get("resources").unwrap().as_array().unwrap();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].get("name").unwrap(), "source-archive");
        assert_eq!(resources[0].get("checksum").unwrap(), "abc123");
        // No swift_metadata -> empty object, not null.
        assert_eq!(body.get("metadata").unwrap(), &serde_json::json!({}));
    }

    #[test]
    fn build_release_metadata_body_with_manifest_adds_package_swift_resource() {
        let row = ReleaseRow {
            artifact_id: uuid::Uuid::nil(),
            checksum_sha256: "deadbeef".to_string(),
            metadata: Some(serde_json::json!({
                "manifest": "// swift-tools-version:5.9",
                "swift_metadata": { "scope": "apple", "name": "swift-nio" },
            })),
        };
        let body = build_release_metadata_body("apple", "swift-nio", "2.40.0", &row);
        let resources = body.get("resources").unwrap().as_array().unwrap();
        assert_eq!(resources.len(), 2);
        assert!(resources
            .iter()
            .any(|r| r.get("name").and_then(|n| n.as_str()) == Some("Package.swift")));
        // Embedded swift_metadata is surfaced under "metadata".
        assert_eq!(
            body.get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str()),
            Some("swift-nio")
        );
    }

    #[test]
    fn extract_manifest_from_zip_returns_top_level_package_swift() {
        let zip = make_zip(&[
            ("Package.swift", b"// swift-tools-version:5.9\nlet pkg = 1"),
            ("Sources/Lib/lib.swift", b"public let x = 1"),
        ]);
        let manifest = extract_manifest_from_zip(&zip).expect("manifest expected");
        assert!(manifest.contains("swift-tools-version:5.9"));
    }

    #[test]
    fn extract_manifest_from_zip_handles_github_prefix_layout() {
        // Common layout from `git archive` / GitHub release tarballs:
        // a single top-level directory contains the package contents.
        let zip = make_zip(&[
            ("swift-log-1.5.0/README.md", b"# Log"),
            ("swift-log-1.5.0/Package.swift", b"let pkg = \"swift-log\""),
            ("swift-log-1.5.0/Sources/Logging/Logger.swift", b"// source"),
        ]);
        let manifest = extract_manifest_from_zip(&zip).expect("manifest expected");
        assert!(manifest.contains("swift-log"));
    }

    #[test]
    fn extract_manifest_from_zip_prefers_shallowest_when_multiple() {
        // Tests/Fixtures often ship a nested Package.swift; the shallower one
        // is the real manifest and must win.
        let zip = make_zip(&[
            ("pkg/Tests/Fixtures/Subpkg/Package.swift", b"// fixture"),
            ("pkg/Package.swift", b"// real manifest"),
        ]);
        let manifest = extract_manifest_from_zip(&zip).expect("manifest expected");
        assert!(manifest.contains("real manifest"));
    }

    #[test]
    fn extract_manifest_from_zip_returns_none_for_archive_without_manifest() {
        let zip = make_zip(&[
            ("README.md", b"no manifest"),
            ("src/lib.swift", b"// no manifest"),
        ]);
        assert!(extract_manifest_from_zip(&zip).is_none());
    }

    #[test]
    fn extract_manifest_from_zip_returns_none_for_malformed_zip() {
        let not_a_zip = b"this is not a zip file at all";
        assert!(extract_manifest_from_zip(not_a_zip).is_none());
    }

    /// Builds a zip that includes an explicit directory entry alongside files.
    /// Exercises the `!entry.is_file()` skip path inside the loop so the
    /// directory entry does not get picked up as a Package.swift candidate.
    fn make_zip_with_directory() -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut writer = zip::ZipWriter::new(cursor);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            // Explicit directory entry. `add_directory` is the canonical
            // way to emit a directory record in a zip archive; the resulting
            // entry has `is_file() == false`.
            writer.add_directory("dir/", opts).unwrap();
            writer.start_file("dir/Package.swift", opts).unwrap();
            writer.write_all(b"// nested manifest").unwrap();
            writer.finish().unwrap();
        }
        buf
    }

    #[test]
    fn extract_manifest_from_zip_skips_directory_entries() {
        // A real zip can include directory records (e.g. produced by
        // `zip -r` or `add_directory`). The loop must skip them via the
        // `!entry.is_file()` guard rather than treating "dir/" as a file
        // path; the nested Package.swift inside should still be returned.
        let zip = make_zip_with_directory();
        let manifest = extract_manifest_from_zip(&zip).expect("manifest expected");
        assert!(manifest.contains("nested manifest"));
    }

    /// Build a zip whose Package.swift body is non-UTF-8 bytes (raw 0xFF / 0xFE
    /// noise). `read_to_string` returns an error in that case, exercising the
    /// `continue` branch on the read error path so the file is skipped rather
    /// than treated as a manifest.
    fn make_zip_with_non_utf8_manifest() -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut writer = zip::ZipWriter::new(cursor);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            // Invalid UTF-8: a lone continuation byte after a start-of-sequence
            // byte without the required follow-up.
            writer.start_file("Package.swift", opts).unwrap();
            writer
                .write_all(&[0xC3, 0x28, 0xA0, 0xA1, 0xFF, 0xFE, 0xFD])
                .unwrap();
            writer.finish().unwrap();
        }
        buf
    }

    #[test]
    fn extract_manifest_from_zip_skips_non_utf8_manifest() {
        // A Package.swift that doesn't decode as UTF-8 hits the read_to_string
        // error path. Because it's also the only candidate, the function must
        // return None (rather than panicking or returning a partial buffer).
        let zip = make_zip_with_non_utf8_manifest();
        assert!(extract_manifest_from_zip(&zip).is_none());
    }

    #[test]
    fn extract_manifest_from_zip_rejects_oversized_manifest() {
        // Defense against zip bombs: an attacker-controlled Package.swift
        // entry larger than MAX_MANIFEST_BYTES must be skipped, not read
        // into memory. With only an oversized candidate present the function
        // must return None.
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut writer = zip::ZipWriter::new(cursor);
            // Use Deflate so the compressed archive stays tiny while the
            // uncompressed entry exceeds MAX_MANIFEST_BYTES. This mimics
            // a zip-bomb payload.
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file("Package.swift", opts).unwrap();
            // 2 MiB of a single byte -- compresses to a few hundred bytes
            // on disk but exceeds the 1 MiB manifest cap.
            let payload = vec![b'a'; (MAX_MANIFEST_BYTES as usize) + 1024];
            writer.write_all(&payload).unwrap();
            writer.finish().unwrap();
        }
        assert!(
            extract_manifest_from_zip(&buf).is_none(),
            "oversized Package.swift must be refused to bound memory"
        );
    }

    #[test]
    fn extract_manifest_from_zip_accepts_manifest_at_size_cap() {
        // A Package.swift right at the size limit must still be accepted.
        // Verifies the boundary check is `>` not `>=` so legitimate large
        // manifests aren't punished.
        use std::io::Write;
        let mut buf = Vec::new();
        // Build content under the cap that still parses as text.
        let prefix = b"// swift-tools-version:5.9\n// padding ";
        let pad_size = (MAX_MANIFEST_BYTES as usize) - prefix.len() - 16;
        let content: Vec<u8> = prefix
            .iter()
            .copied()
            .chain(std::iter::repeat_n(b'x', pad_size))
            .collect();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut writer = zip::ZipWriter::new(cursor);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer.start_file("Package.swift", opts).unwrap();
            writer.write_all(&content).unwrap();
            writer.finish().unwrap();
        }
        let manifest = extract_manifest_from_zip(&buf).expect("manifest at cap must be accepted");
        assert!(manifest.contains("swift-tools-version:5.9"));
        assert!((manifest.len() as u64) <= MAX_MANIFEST_BYTES);
    }

    /// #5685: the `Package.swift` fetch of a release with no cached manifest
    /// (a legacy upload, #1100) reads the source archive from storage
    /// (`fetch_manifest`'s `storage.get`). Against a store that is down it
    /// answers `503` with `Retry-After`, against one that is full `507`
    /// without it, both in the SE-0292 problem+json envelope with the fixed
    /// message as `detail` and no backend text. It answered a hard-coded 500.
    #[tokio::test]
    async fn manifest_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "swift").await else {
            return;
        };
        // A release row with no `artifact_metadata` (so no cached manifest):
        // the manifest route falls back to reading the archive bytes.
        sqlx::query(
            "INSERT INTO artifacts ( \
                 id, repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $3, $4, $5, 1, $6, 'application/zip', $3, $7)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(fx.repo_id)
        .bind("outscope.outpkg/1.0.0.zip")
        .bind("outscope.outpkg")
        .bind("1.0.0")
        .bind("seed-outscope.outpkg-5685")
        .bind(fx.user_id)
        .execute(&fx.pool)
        .await
        .expect("seed legacy release artifact row");

        for (message, want, detail) in [
            (
                tdh::minio_unreachable_error(),
                StatusCode::SERVICE_UNAVAILABLE,
                crate::error::STORAGE_UNAVAILABLE_MESSAGE,
            ),
            (
                tdh::minio_quota_exceeded_error(),
                StatusCode::INSUFFICIENT_STORAGE,
                crate::error::STORAGE_FULL_MESSAGE,
            ),
        ] {
            let state =
                tdh::route_repo_to_failing_storage(&fx.pool, &fx.state, fx.repo_id, &message).await;
            let app = tdh::router_with_auth(
                super::router(),
                state,
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let (status, body, headers) = tdh::send_with_headers(
                app,
                tdh::get(format!(
                    "/{}/outscope/outpkg/1.0.0/Package.swift",
                    fx.repo_key
                )),
            )
            .await;
            assert_eq!(status, want, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(
                headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                Some("application/problem+json"),
                "the swift problem envelope is kept"
            );
            let problem: serde_json::Value =
                serde_json::from_slice(&body).expect("problem+json body");
            assert_eq!(problem["detail"], detail);
            tdh::assert_no_storage_backend_text("swift Package.swift", &body);
        }
        fx.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod db_cov_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // Exercises the DB-query happy paths so the sweep's db_err/db_status
    // call-site lines are covered by cargo llvm-cov --lib (#2083).
    #[tokio::test]
    async fn test_swift_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "swift").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/identifiers?url=https://example.test/pkg.git"),
            format!("/{k}/scope/name"),
            format!("/{k}/scope/name/1.0.0"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }

    // #2192 / #1608 Phase 4c: a Swift release archive larger than the old
    // buffered cap (DEFAULT_METADATA_MAX_BYTES = 8 MiB) must now STREAM with 200
    // instead of 502, and the second request must be served WARM from the teed
    // proxy cache without a second upstream round-trip.
    #[tokio::test]
    // streaming-invariant: test-only body buffering for assertions (#1608).
    #[allow(clippy::disallowed_methods)]
    async fn test_remote_download_streams_large_archive_and_warms_cache() {
        use axum::http::StatusCode;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "swift").await else {
            return;
        };

        let mock_server = MockServer::start().await;
        // 9 MiB > 8 MiB DEFAULT_METADATA_MAX_BYTES: 502s on the buffered path.
        let zip_bytes = vec![0x50u8; 9 * 1024 * 1024];

        Mock::given(method("GET"))
            .and(path("/apple/swift-nio/2.40.0.zip"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/zip")
                    .set_body_bytes(zip_bytes.clone()),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock_server.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("update upstream_url");

        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), fx.storage_dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), fx.storage_dir.to_str().unwrap(), proxy);

        for i in 0..2 {
            // Before the second request, wait for the streaming write-back to
            // commit so the cache is deterministically WARM.
            if i == 1 {
                tdh::wait_for_cache_commit(&fx.storage_dir, zip_bytes.len() as u64).await;
            }
            let result = super::download_archive(
                state.clone(),
                tdh::admin_auth_ext().as_ref(),
                &fx.repo_key,
                "apple",
                "swift-nio",
                "2.40.0",
                &Default::default(),
            )
            .await;
            let response = match result {
                Ok(r) => r,
                Err(r) => {
                    let status = r.status();
                    tdh::cleanup(&fx.pool, fx.repo_id, fx.user_id).await;
                    let _ = std::fs::remove_dir_all(&fx.storage_dir);
                    panic!("large archive must stream with 200, got {status}");
                }
            };
            assert_eq!(response.status(), StatusCode::OK);
            let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("read streamed body");
            assert_eq!(body_bytes.len(), zip_bytes.len());
        }

        tdh::drop_mock_server(mock_server).await;
        tdh::cleanup(&fx.pool, fx.repo_id, fx.user_id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);
    }
}

/// #3324 regression: a public Virtual Swift repository must not launder a
/// PRIVATE member's `Package.swift` manifest source to an anonymous caller.
///
/// `GET /swift/{virtual}/{scope}/{name}/{version}/Package.swift` reaches
/// `fetch_manifest` → `resolve_manifest_owner`, which walked
/// `fetch_virtual_members` unfiltered — `version_path_handler` even binds
/// `Extension(auth)` and never threaded it through. The already-authorized
/// `download_archive` sibling filters through the caller-authorized
/// `resolve_virtual_download`; the manifest walk now applies the same
/// `proxy_helpers::try_authorize_virtual_members` predicate.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod virtual_member_authz_tests {
    use axum::http::StatusCode;

    use crate::api::handlers::test_db_helpers as tdh;

    /// Seed a member's Swift release with a CACHED manifest in
    /// `artifact_metadata`, the path `resolve_manifest_owner` prefers — no
    /// storage bytes are needed to serve it.
    async fn seed_member_release(
        pool: &sqlx::PgPool,
        member_id: uuid::Uuid,
        package_id: &str,
        version: &str,
        manifest: &str,
        uploaded_by: uuid::Uuid,
    ) {
        let artifact_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO artifacts ( \
                 id, repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $3, $4, $5, 1, $6, 'application/zip', $3, $7)",
        )
        .bind(artifact_id)
        .bind(member_id)
        .bind(format!("{package_id}/{version}.zip"))
        .bind(package_id)
        .bind(version)
        .bind(format!("seed-{package_id}"))
        .bind(uploaded_by)
        .execute(pool)
        .await
        .expect("seed member release artifact row");
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'swift', $2)",
        )
        .bind(artifact_id)
        .bind(serde_json::json!({ "manifest": manifest }))
        .execute(pool)
        .await
        .expect("seed member cached manifest");
    }

    /// A source archive whose `Package.swift` is `manifest`.
    fn archive(manifest: &str) -> bytes::Bytes {
        super::tests::make_zip(&[("Package.swift", manifest.as_bytes())]).into()
    }

    /// The stored archive is a valid zip with another `Package.swift` than the
    /// one the row recorded: extraction would succeed, so only the check
    /// against the row keeps the changed manifest from being served, directly
    /// and through a Virtual.
    #[tokio::test]
    async fn manifest_of_a_replaced_archive_is_refused() {
        use sha2::Digest as _;
        const RECORDED: &str = "// swift-tools-version:5.9 recorded manifest";
        const REPLACED: &str = "// swift-tools-version:5.9 replaced manifest";
        let Some(fx) = tdh::Fixture::setup("virtual", "swift").await else {
            return;
        };
        let (member_id, member_key, member_dir) =
            tdh::create_repo(&fx.pool, "local", "swift").await;
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        tdh::publish_repo(&fx.pool, member_id).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, 1).await;
        let member = tdh::make_repo_info(member_id, &member_key, &member_dir, "local", None);
        // Built once: a zip carries its build time.
        let (recorded, replaced) = (archive(RECORDED), archive(REPLACED));
        for (version, stored) in [("1.0.0", &replaced), ("2.0.0", &recorded)] {
            let path = format!("scope.pkg/{version}.zip");
            tdh::seed_artifact_with_checksum(
                &fx.state,
                &fx.pool,
                &member,
                &path,
                &path,
                "scope.pkg",
                version,
                "application/zip",
                stored.clone(),
                fx.user_id,
                &hex::encode(sha2::Sha256::digest(&recorded)),
            )
            .await;
        }
        let mut answers = Vec::new();
        for key in [&member_key, &fx.repo_key] {
            for version in ["1.0.0", "2.0.0"] {
                let uri = format!("/{key}/scope/pkg/{version}/Package.swift");
                answers.push(tdh::send(fx.router_anon(super::router()), tdh::get(uri)).await);
            }
        }
        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(recorded.len(), replaced.len(), "only the digest differs");
        for pair in answers.chunks(2) {
            tdh::assert_integrity_refusal(pair[0].0, &pair[0].1, REPLACED.as_bytes());
            assert_eq!(pair[1].0, StatusCode::OK, "control: an intact archive");
            assert_eq!(&pair[1].1[..], RECORDED.as_bytes());
        }
    }

    /// A Remote's proxy-cache row is checked against its cache sidecar: an
    /// entry refilled with another archive of the same size answers its own
    /// manifest, and a body that differs from its sidecar is refused.
    #[tokio::test]
    async fn manifest_of_a_refilled_cache_row_is_served_and_a_changed_one_refused() {
        use tdh::{CacheRowRig, CacheRowSidecar as S};
        const EARLIER: &str = "// swift-tools-version:5.9 earlier manifest";
        const CURRENT: &str = "// swift-tools-version:5.9 current manifest";
        let Some(rig) = CacheRowRig::setup("swift").await else {
            return;
        };
        tdh::publish_repo(&rig.fx.pool, rig.fx.repo_id).await;
        let mut answers = Vec::new();
        for (version, case) in [("1.0.0", S::OtherBytes), ("2.0.0", S::ChangedBody)] {
            rig.row_with(
                &format!("scope/pkg/{version}.zip"),
                "scope.pkg",
                version,
                case,
                &archive(EARLIER),
                &archive(CURRENT),
            )
            .await;
            let uri = format!("/{}/scope/pkg/{version}/Package.swift", rig.fx.repo_key);
            answers.push(
                tdh::send(
                    tdh::router_anon(super::router(), rig.state.clone()),
                    tdh::get(uri),
                )
                .await,
            );
        }
        rig.teardown().await;

        assert_eq!(answers[0].0, StatusCode::OK, "a refilled entry is served");
        assert_eq!(&answers[0].1[..], CURRENT.as_bytes());
        tdh::assert_integrity_refusal(answers[1].0, &answers[1].1, CURRENT.as_bytes());
    }

    /// `Package.swift` is part of the source archive, so it is refused
    /// whenever the archive is, directly and through a Virtual, whether the
    /// manifest is cached or read from the archive.
    #[tokio::test]
    async fn manifest_of_a_held_release_is_refused() {
        const MANIFEST: &str = "// swift-tools-version:5.9 held manifest source";
        let Some(fx) = tdh::Fixture::setup("virtual", "swift").await else {
            return;
        };
        let (member_id, member_key, member_dir) =
            tdh::create_repo(&fx.pool, "local", "swift").await;
        tdh::publish_repo(&fx.pool, member_id).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, 1).await;
        for version in ["1.0.0", "2.0.0"] {
            seed_member_release(
                &fx.pool,
                member_id,
                "scope.pkg",
                version,
                MANIFEST,
                fx.user_id,
            )
            .await;
        }
        let get = |key: &str, version: &str| {
            tdh::send(
                fx.router_anon(super::router()),
                tdh::get(format!("/{key}/scope/pkg/{version}/Package.swift")),
            )
        };
        let before = get(&member_key, "1.0.0").await;
        let mut refused = Vec::new();
        for (status, want) in [
            ("quarantined", StatusCode::CONFLICT),
            ("rejected", StatusCode::FORBIDDEN),
        ] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2 \
                 WHERE repository_id = $1 AND version = '1.0.0'",
            )
            .bind(member_id)
            .bind(status)
            .execute(&fx.pool)
            .await
            .expect("hold 1.0.0");
            refused.push((get(&member_key, "1.0.0").await, want));
            refused.push((get(&fx.repo_key, "1.0.0").await, want));
        }
        // No cached manifest: the refusal comes before the archive is read.
        sqlx::query(
            "DELETE FROM artifact_metadata am USING artifacts a \
             WHERE am.artifact_id = a.id AND a.repository_id = $1 AND a.version = '1.0.0'",
        )
        .bind(member_id)
        .execute(&fx.pool)
        .await
        .expect("drop the cached manifest");
        refused.push((get(&member_key, "1.0.0").await, StatusCode::FORBIDDEN));
        let other = get(&member_key, "2.0.0").await;
        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(before.0, StatusCode::OK, "control: served before the hold");
        assert_eq!(before.1.as_ref(), MANIFEST.as_bytes());
        for ((status, body), want) in &refused {
            let body = String::from_utf8_lossy(body);
            assert_eq!(status, want, "{body}");
            assert!(!body.contains("held manifest source"), "{body}");
        }
        assert_eq!(
            other.0,
            StatusCode::OK,
            "control: another version is served"
        );
    }

    /// The release document names the archive's checksum, so it is refused
    /// whenever the archive is. In a Virtual the refusal of the member that
    /// holds the release is final: a lower member's copy does not answer.
    #[tokio::test]
    async fn metadata_of_a_held_release_is_refused() {
        let Some(fx) = tdh::Fixture::setup("virtual", "swift").await else {
            return;
        };
        let mut members = Vec::new();
        for priority in [1, 2] {
            let member = tdh::create_repo(&fx.pool, "local", "swift").await;
            tdh::publish_repo(&fx.pool, member.0).await;
            tdh::link_virtual_member(&fx.pool, fx.repo_id, member.0, priority).await;
            for version in ["1.0.0", "2.0.0"] {
                seed_member_release(&fx.pool, member.0, "scope.pkg", version, "m", fx.user_id)
                    .await;
            }
            members.push(member);
        }
        let (first_id, first_key) = (members[0].0, members[0].1.clone());
        let get = |key: &str, version: &str| {
            tdh::send(
                fx.router_anon(super::router()),
                tdh::get(format!("/{key}/scope/pkg/{version}")),
            )
        };
        let before = get(&first_key, "1.0.0").await;
        let mut refused = Vec::new();
        for (status, want) in [
            ("quarantined", StatusCode::CONFLICT),
            ("rejected", StatusCode::FORBIDDEN),
        ] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2 \
                 WHERE repository_id = $1 AND version = '1.0.0'",
            )
            .bind(first_id)
            .bind(status)
            .execute(&fx.pool)
            .await
            .expect("hold 1.0.0");
            refused.push((get(&first_key, "1.0.0").await, want));
            refused.push((get(&fx.repo_key, "1.0.0").await, want));
        }
        let other = get(&first_key, "2.0.0").await;
        let other_virtual = get(&fx.repo_key, "2.0.0").await;
        for (id, _, dir) in &members {
            tdh::cleanup_member_repo(&fx.pool, *id, dir).await;
        }
        fx.teardown().await;

        let checksum = "seed-scope.pkg";
        assert_eq!(before.0, StatusCode::OK, "control: served before the hold");
        assert!(String::from_utf8_lossy(&before.1).contains(checksum));
        for ((status, body), want) in &refused {
            let body = String::from_utf8_lossy(body);
            assert_eq!(status, want, "{body}");
            assert!(!body.contains(checksum), "{body}");
        }
        assert_eq!(other.0, StatusCode::OK, "control: another version");
        assert_eq!(other_virtual.0, StatusCode::OK, "control: another version");
    }

    #[tokio::test]
    async fn virtual_manifest_does_not_leak_a_private_members_source_to_anon() {
        const PRIVATE_MANIFEST: &str = "// swift-tools-version:5.9 PRIVATE manifest source";
        const PUBLIC_MANIFEST: &str = "// swift-tools-version:5.9 public manifest source";

        let Some(fx) = tdh::Fixture::setup("virtual", "swift").await else {
            return;
        };
        let (private_id, _private_key, private_dir) =
            tdh::create_repo(&fx.pool, "local", "swift").await;
        let (public_id, _public_key, public_dir) =
            tdh::create_repo(&fx.pool, "local", "swift").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(public_id)
            .execute(&fx.pool)
            .await
            .expect("publish public member");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, private_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, public_id, 2).await;
        seed_member_release(
            &fx.pool,
            private_id,
            "privscope.privpkg",
            "1.0.0",
            PRIVATE_MANIFEST,
            fx.user_id,
        )
        .await;
        seed_member_release(
            &fx.pool,
            public_id,
            "pubscope.pubpkg",
            "1.0.0",
            PUBLIC_MANIFEST,
            fx.user_id,
        )
        .await;
        // The fixture user holds a grant on the PRIVATE member (positive
        // control) — Fixture::setup already granted it the virtual parent.
        tdh::grant_repo_access(&fx.pool, private_id, fx.user_id).await;

        let uri_private = format!("/{}/privscope/privpkg/1.0.0/Package.swift", fx.repo_key);
        let uri_public = format!("/{}/pubscope/pubpkg/1.0.0/Package.swift", fx.repo_key);

        let (anon_private_status, anon_private_body) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(uri_private.clone()),
        )
        .await;
        let (anon_public_status, anon_public_body) =
            tdh::send(fx.router_anon(super::router()), tdh::get(uri_public)).await;
        let (granted_status, granted_body) =
            tdh::send(fx.router_with_auth(super::router()), tdh::get(uri_private)).await;

        tdh::cleanup_member_repo(&fx.pool, private_id, &private_dir).await;
        tdh::cleanup_member_repo(&fx.pool, public_id, &public_dir).await;
        fx.teardown().await;

        assert_ne!(
            anon_private_status,
            StatusCode::OK,
            "an ANONYMOUS caller must not read a PRIVATE member's manifest \
             source through a public Virtual parent; got body {:?}",
            String::from_utf8_lossy(&anon_private_body)
        );
        assert_eq!(
            (
                anon_public_status,
                String::from_utf8_lossy(&anon_public_body).to_string()
            ),
            (StatusCode::OK, PUBLIC_MANIFEST.to_string()),
            "a PUBLIC member's manifest must still be served anonymously \
             through the same virtual — the walk is filtered, not broken"
        );
        assert_eq!(
            (
                granted_status,
                String::from_utf8_lossy(&granted_body).to_string()
            ),
            (StatusCode::OK, PRIVATE_MANIFEST.to_string()),
            "the private member's granted principal must still read its \
             manifest through the virtual"
        );
    }

    /// #6494: a public virtual whose only member is private challenges an
    /// anonymous manifest request, as the archive download does
    #[tokio::test]
    async fn virtual_manifest_challenges_anon_when_no_member_is_readable_6494() {
        let Some(fx) = tdh::Fixture::setup("virtual", "swift").await else {
            return;
        };
        let (private_id, _private_key, private_dir) =
            tdh::create_repo(&fx.pool, "local", "swift").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, private_id, 1).await;
        seed_member_release(
            &fx.pool,
            private_id,
            "privscope.privpkg",
            "1.0.0",
            "// swift-tools-version:5.9",
            fx.user_id,
        )
        .await;
        let uri = format!("/{}/privscope/privpkg/1.0.0/Package.swift", fx.repo_key);
        let (status, _, headers) =
            tdh::send_with_headers(fx.router_anon(super::router()), tdh::get(uri)).await;

        tdh::cleanup_member_repo(&fx.pool, private_id, &private_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.contains_key("www-authenticate"));
    }
}

/// #3595 regression: `swift package-registry publish` sends the release as a
/// `multipart/form-data` envelope whose required `source-archive` part carries
/// the zip. The publish handler took the whole request body as the archive, so
/// the stored object began with a multipart boundary rather than `PK\x03\x04`,
/// and `checksum_sha256` (echoed as the release-metadata `checksum` and the
/// download `Digest` header) hashed the envelope instead of the archive.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod multipart_publish_tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use sha2::{Digest, Sha256};

    use crate::api::handlers::test_db_helpers as tdh;

    const BOUNDARY: &str = "swift-registry-boundary";
    const MANIFEST: &str = "// swift-tools-version:5.9\nimport PackageDescription\n";

    fn source_archive() -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut writer = zip::ZipWriter::new(cursor);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer.start_file("Package.swift", opts).unwrap();
            writer.write_all(MANIFEST.as_bytes()).unwrap();
            writer.start_file("Sources/main.swift", opts).unwrap();
            writer.write_all(b"print(\"hi\")\n").unwrap();
            writer.finish().unwrap();
        }
        buf
    }

    /// Build the envelope `swift package-registry publish` sends: the required
    /// `source-archive` part plus the optional metadata/signature siblings.
    fn publish_envelope(parts: &[(&str, &str, &[u8])]) -> Bytes {
        let mut body: Vec<u8> = Vec::new();
        for (name, content_type, content) in parts {
            body.extend_from_slice(format!("--{}\r\n", BOUNDARY).as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{}\"\r\n", name).as_bytes(),
            );
            body.extend_from_slice(format!("Content-Type: {}\r\n", content_type).as_bytes());
            body.extend_from_slice(b"Content-Transfer-Encoding: binary\r\n\r\n");
            body.extend_from_slice(content);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{}--\r\n", BOUNDARY).as_bytes());
        Bytes::from(body)
    }

    /// The filesystem repository the multipart-staging cases upload into.
    /// `stages_on_backend` keeps a filesystem repository on local scratch, so
    /// these tests exercise the self-hosted path.
    fn staging_repo(dir: &std::path::Path) -> super::RepoInfo {
        super::RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: "swift-test".to_string(),
            storage_path: dir.to_str().unwrap().to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: None,
            format: "swift".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        }
    }

    /// An envelope over `max_upload_size_bytes` is 413, not a "malformed" 400,
    /// whether the ceiling is crossed before the first part (the parser
    /// reports it) or mid-archive (it surfaces inside the stager) (#4023).
    #[tokio::test]
    async fn publish_multipart_oversized_envelope_is_413() {
        let dir = std::env::temp_dir().join(format!("ak-swift-stage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let state = tdh::build_state_with(tdh::lazy_pool(), dir.to_str().unwrap(), |cfg| {
            cfg.max_upload_size_bytes = 512
        });
        let repo = staging_repo(&dir);
        let archive = vec![0xABu8; 4096];
        let envelope = publish_envelope(&[("source-archive", "application/zip", &archive)]);
        let content_type = format!("multipart/form-data; boundary={}", BOUNDARY);
        let pieces: Vec<Result<Bytes, std::io::Error>> = envelope
            .chunks(64)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();

        let whole = super::stage_publish_multipart(
            &state,
            &repo,
            &content_type,
            Body::from(envelope.clone()),
        )
        .await
        .err()
        .map(|resp| resp.status());
        let chunked = super::stage_publish_multipart(
            &state,
            &repo,
            &content_type,
            Body::from_stream(futures::stream::iter(pieces)),
        )
        .await
        .err()
        .map(|resp| resp.status());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            whole,
            Some(StatusCode::PAYLOAD_TOO_LARGE),
            "delivered whole"
        );
        assert_eq!(
            chunked,
            Some(StatusCode::PAYLOAD_TOO_LARGE),
            "delivered in 64-byte chunks"
        );
    }

    fn publish_request(uri: String, content_type: &str, body: Bytes) -> Request<Body> {
        Request::builder()
            .method("PUT")
            .uri(uri)
            .header("content-type", content_type)
            .body(Body::from(body))
            .expect("build PUT request")
    }

    /// #5662: the same release publishes into two Swift registries on a
    /// shared cloud namespace (on main the second answered 409).
    #[tokio::test]
    async fn same_release_publishes_to_two_cloud_registries_5662() {
        let archive = source_archive();
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "swift",
            key_prefix: "swift",
            router: super::router,
            publish: &|key| {
                vec![publish_request(
                    format!("/{key}/shared/SharedPackage/1.0.0"),
                    &format!("multipart/form-data; boundary={}", BOUNDARY),
                    publish_envelope(&[("source-archive", "application/zip", &archive)]),
                )]
            },
            download: &|key| tdh::get(format!("/{key}/shared/SharedPackage/1.0.0.zip")),
            expected: &archive,
        })
        .await;
    }

    #[tokio::test]
    // streaming-invariant: test-only body buffering for assertions (#1608).
    #[allow(clippy::disallowed_methods)]
    async fn publish_multipart_stores_the_source_archive_part_not_the_envelope() {
        let Some(fx) = tdh::Fixture::setup("local", "swift").await else {
            return;
        };
        let archive = source_archive();
        let release_metadata = br#"{"description":"an example package"}"#;
        let envelope = publish_envelope(&[
            ("source-archive", "application/zip", &archive),
            ("metadata", "application/json", release_metadata),
            (
                "source-archive-signature",
                "application/octet-stream",
                b"signature-bytes",
            ),
        ]);
        assert_ne!(
            envelope.as_ref(),
            archive.as_slice(),
            "the envelope must differ from the archive or the test proves nothing"
        );
        let expected_checksum = format!("{:x}", Sha256::digest(&archive));

        let base = format!("/{}/example/ExamplePackage/1.0.0", fx.repo_key);
        let (publish_status, publish_body) = tdh::send(
            fx.router_with_auth(super::router()),
            publish_request(
                base.clone(),
                &format!("multipart/form-data; boundary={}", BOUNDARY),
                envelope.clone(),
            ),
        )
        .await;

        let (download_status, downloaded, download_headers) = tdh::send_with_headers(
            fx.router_with_auth(super::router()),
            tdh::get(format!("{}.zip", base)),
        )
        .await;
        let (meta_status, meta_body) =
            tdh::send(fx.router_with_auth(super::router()), tdh::get(base.clone())).await;
        let stored_checksum: Option<String> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1 AND version = '1.0.0'",
        )
        .bind(fx.repo_id)
        .fetch_optional(&fx.pool)
        .await
        .expect("read stored checksum");

        fx.teardown().await;

        assert_eq!(
            publish_status,
            StatusCode::CREATED,
            "multipart publish must succeed; body {:?}",
            String::from_utf8_lossy(&publish_body)
        );
        assert_eq!(
            downloaded.as_ref(),
            archive.as_slice(),
            "the download must return the source-archive part byte for byte, \
             not the multipart envelope (got {} bytes, starting {:?})",
            downloaded.len(),
            &downloaded[..downloaded.len().min(48)]
        );
        assert_eq!(download_status, StatusCode::OK);
        assert_eq!(
            &downloaded[..4],
            b"PK\x03\x04",
            "the stored object must be a zip"
        );
        assert_eq!(stored_checksum.as_deref(), Some(expected_checksum.as_str()));
        assert_eq!(
            download_headers
                .get("Digest")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
            format!("sha-256={}", expected_checksum)
        );
        assert_eq!(meta_status, StatusCode::OK);
        let meta: serde_json::Value =
            serde_json::from_slice(&meta_body).expect("release metadata is JSON");
        assert_eq!(
            meta["resources"][0]["checksum"].as_str(),
            Some(expected_checksum.as_str()),
            "release metadata must report the archive checksum"
        );
        // The optional `metadata` part is persisted and read back here; the
        // signature parts are recorded but deliberately not stored.
        assert_eq!(
            meta["metadata"]["description"].as_str(),
            Some("an example package")
        );
    }

    /// A malformed envelope must be a clean 4xx, never a 500 or a panic.
    #[tokio::test]
    async fn publish_multipart_rejects_malformed_envelopes_with_4xx() {
        let Some(fx) = tdh::Fixture::setup("local", "swift").await else {
            return;
        };
        let archive = source_archive();
        let multipart = format!("multipart/form-data; boundary={}", BOUNDARY);
        let truncated = {
            let full = publish_envelope(&[("source-archive", "application/zip", &archive)]);
            full.slice(..full.len() / 2)
        };
        let cases: Vec<(&str, String, Bytes)> = vec![
            (
                "no source-archive part",
                multipart.clone(),
                publish_envelope(&[("metadata", "application/json", b"{}")]),
            ),
            ("truncated body", multipart.clone(), truncated),
            (
                "missing boundary",
                "multipart/form-data".to_string(),
                publish_envelope(&[("source-archive", "application/zip", &archive)]),
            ),
            (
                "two source-archive parts",
                multipart,
                publish_envelope(&[
                    ("source-archive", "application/zip", &archive),
                    ("source-archive", "application/zip", &archive),
                ]),
            ),
        ];

        let mut results = Vec::new();
        for (label, content_type, body) in cases {
            let (status, resp) = tdh::send(
                fx.router_with_auth(super::router()),
                publish_request(
                    format!("/{}/example/ExamplePackage/1.0.0", fx.repo_key),
                    &content_type,
                    body,
                ),
            )
            .await;
            results.push((label, status, String::from_utf8_lossy(&resp).to_string()));
        }
        fx.teardown().await;

        for (label, status, body) in results {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{label}: expected 400, got {status} with body {body}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// #3659: the native publish path must register the package catalog row.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod catalog_registration_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    const CATALOG_BOUNDARY: &str = "akswiftcatalog";

    fn source_zip() -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            writer.start_file("Package.swift", opts).unwrap();
            writer.write_all(b"// swift-tools-version:5.9\n").unwrap();
            writer.finish().unwrap();
        }
        buf
    }

    fn release_zip(marker: &str) -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            writer.start_file("Package.swift", opts).unwrap();
            writer
                .write_all(format!("// swift-tools-version:5.9\n// {marker}\n").as_bytes())
                .unwrap();
            writer.finish().unwrap();
        }
        buf
    }

    fn raw_put(uri: String, body: Vec<u8>) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("PUT")
            .uri(uri)
            .header("content-type", "application/zip")
            .body(axum::body::Body::from(body))
            .expect("build publish request")
    }

    /// GHSA-2f3m-rx6c-qp6f: a case variant of the package name does not
    /// publish a trashed release again with other bytes. Swift identities
    /// are case-insensitive; before, the variant's other path slipped past
    /// the trash guard and `acme/Foo` then served the new bytes.
    #[tokio::test]
    async fn trashed_release_case_variant_republish_is_refused() {
        let fx = tdh::Fixture::setup("local", "swift")
            .await
            .expect("database required");
        let a = release_zip("original bytes A");
        let b = release_zip("swapped bytes B!");
        let key = fx.repo_key.clone();
        let (s1, r1) = tdh::send(
            fx.router_with_auth(super::router()),
            raw_put(format!("/{key}/acme/Foo/1.0.0"), a.clone()),
        )
        .await;
        assert!(
            s1.is_success(),
            "first publish: {s1} {}",
            String::from_utf8_lossy(&r1)
        );
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("trash");
        let (s2, r2) = tdh::send(
            fx.router_with_auth(super::router()),
            raw_put(format!("/{key}/acme/foo/1.0.0"), b.clone()),
        )
        .await;
        let tombstones: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND is_deleted",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        let (dl_status, dl_body) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{key}/acme/Foo/1.0.0.zip")),
        )
        .await;
        fx.teardown().await;
        assert_eq!(
            s2,
            axum::http::StatusCode::CONFLICT,
            "case-variant republish must be refused: {}",
            String::from_utf8_lossy(&r2)
        );
        assert_eq!(tombstones, 1, "the trashed release stays restorable");
        assert_ne!(
            dl_status,
            axum::http::StatusCode::OK,
            "nothing live is served"
        );
        assert_ne!(
            dl_body.as_ref(),
            b.as_slice(),
            "the swapped bytes must never be served"
        );
    }

    /// GHSA-2f3m-rx6c-qp6f round 2: a trashed release published again with
    /// its own bytes under its own name comes back (the restore-by-republish
    /// path the other-path check leaves open).
    #[tokio::test]
    async fn trashed_release_with_own_bytes_republishes() {
        let fx = tdh::Fixture::setup("local", "swift")
            .await
            .expect("database required");
        let a = release_zip("original bytes A");
        let key = fx.repo_key.clone();
        let outcome = tdh::republish_over_trashed_release(
            &fx,
            super::router,
            &|body| raw_put(format!("/{key}/acme/Foo/1.0.0"), body.to_vec()),
            &a,
            &a,
        )
        .await;
        fx.teardown().await;
        assert!(outcome.status.is_success(), "{outcome:?}");
    }

    /// A SE-0292 publish must register the catalog row under the package
    /// identifier `scope.name` and the release version, with the release
    /// metadata's description.
    #[tokio::test]
    async fn release_publish_registers_catalog_row() {
        let Some(fx) = tdh::Fixture::setup("local", "swift").await else {
            return;
        };
        let archive = source_zip();
        let release_metadata = br#"{"description":"a catalogued swift package"}"#;

        let mut body: Vec<u8> = Vec::new();
        for (name, content_type, content) in [
            ("source-archive", "application/zip", archive.as_slice()),
            ("metadata", "application/json", release_metadata.as_slice()),
        ] {
            body.extend_from_slice(format!("--{CATALOG_BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n").as_bytes(),
            );
            body.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
            body.extend_from_slice(b"Content-Transfer-Encoding: binary\r\n\r\n");
            body.extend_from_slice(content);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{CATALOG_BOUNDARY}--\r\n").as_bytes());

        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/{}/example/ExamplePackage/1.0.0", fx.repo_key))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={CATALOG_BOUNDARY}"),
            )
            .body(axum::body::Body::from(body))
            .expect("build publish request");
        let (status, resp) = tdh::send(fx.router_with_auth(super::router()), req).await;
        assert!(
            status.is_success(),
            "swift publish failed: {status} {}",
            String::from_utf8_lossy(&resp)
        );

        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "example.ExamplePackage").await;
        fx.teardown().await;

        let row = row.expect("a swift publish must write a packages row (#3659)");
        assert_eq!(row.version, "1.0.0");
        assert_eq!(row.versions, vec!["1.0.0".to_string()]);
        assert_eq!(
            row.description.as_deref(),
            Some("a catalogued swift package")
        );
    }

    /// #4725: a SE-0292 publish to a hosted repository must queue a push sync
    /// task for a subscribed push peer, and a publish that arrives as peer
    /// replication must not be fanned back out. Fails on `main` (nothing
    /// queued).
    #[tokio::test]
    async fn swift_publish_queues_push_sync_task_4725() {
        let Some(fx) = tdh::Fixture::setup("local", "swift").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "swift").await;

        let archive = source_zip();
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{CATALOG_BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"source-archive\"\r\n");
        body.extend_from_slice(b"Content-Type: application/zip\r\n");
        body.extend_from_slice(b"Content-Transfer-Encoding: binary\r\n\r\n");
        body.extend_from_slice(&archive);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{CATALOG_BOUNDARY}--\r\n").as_bytes());

        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/{}/example/ExamplePackage/1.0.0", fx.repo_key))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={CATALOG_BOUNDARY}"),
            )
            .body(axum::body::Body::from(body.clone()))
            .expect("build publish request");
        let (status, resp) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "swift publish must succeed: {status} {}",
            String::from_utf8_lossy(&resp[..])
        );

        // A replicated publish (as the sync worker sends it) stores the
        // release but must not queue another task.
        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/{}/example/ExamplePackage/2.0.0", fx.repo_key))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={CATALOG_BOUNDARY}"),
            )
            .header("x-artifact-keeper-replication", "true")
            .body(axum::body::Body::from(body))
            .expect("build replicated publish request");
        let (status, resp) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "replicated swift publish must succeed: {status} {}",
            String::from_utf8_lossy(&resp[..])
        );

        let queued = tdh::queued_push_paths(&fx.pool, peer_id, fx.repo_id).await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;
        assert_eq!(
            queued,
            vec!["example/ExamplePackage/1.0.0/ExamplePackage.zip".to_string()],
            "only the client publish queues a push task; the replicated one must not"
        );
    }
}

/// #4110: scan-on-proxy on Swift source archives, Remote and Virtual,
/// through the shared archive scenarios, plus the archive rule.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod scan_on_proxy_4110 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    use bytes::Bytes;

    fn zip_of(entries: &[(&str, String)]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            for (name, data) in entries {
                zip.start_file(*name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                std::io::Write::write_all(&mut zip, data.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    fn archive() -> Vec<u8> {
        zip_of(&[
            (
                "dtf-scanned/Package.swift",
                format!(
                    "// swift-tools-version:5.5\n// {}\nimport PackageDescription\nlet package = Package(name: \"dtf-scanned\")\n",
                    uuid::Uuid::new_v4()
                ),
            ),
            ("dtf-scanned/Sources/Dtf/Dtf.swift", "struct Dtf {}\n".to_string()),
        ])
    }

    fn case(_mock: &str) -> ArchiveCase {
        ArchiveCase {
            format: "swift",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/dtf/scanned/1.0.0.zip")),
            package_path: "/dtf/scanned/1.0.0.zip".to_string(),
            extra: Vec::new(),
            body: archive(),
            recorded_path: "dtf/scanned/1.0.0.zip".to_string(),
            file: "scanned-1.0.0.zip".to_string(),
            pin: None,
        }
    }

    archive_scan_suite!(case);

    /// #4365 item 3: an ambiguous segment on a proxying repository is a 400
    /// before anything is fetched or cached.
    #[tokio::test]
    async fn an_ambiguous_segment_is_refused() {
        let Some(rig) = crate::api::handlers::proxy_scan_archive::test_support::Rig::new(
            case,
            Some("fail_closed"),
        )
        .await
        else {
            return;
        };
        for key in [rig.fx.repo_key.clone(), rig.virtual_key.clone()] {
            for uri in [
                format!("/{key}/dtf/scanned/1.0.0%3Fx.zip"),
                format!("/{key}/dtf/scanned%3B/1.0.0.zip"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/dtf/scanned/1%252e0.0.zip"),
            ] {
                let (status, _, _) = crate::api::handlers::test_db_helpers::send_with_headers(
                    crate::api::handlers::test_db_helpers::router_anon(
                        super::router(),
                        rig.state.clone(),
                    ),
                    crate::api::handlers::test_db_helpers::get(uri.clone()),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            }
        }
        assert_eq!(
            rig.package_fetches().await,
            0,
            "nothing reached the upstream"
        );
        rig.teardown().await;
    }

    #[test]
    fn only_an_archive_with_a_top_level_manifest_is_graded() {
        assert_eq!(
            swift_archive_identity(&Bytes::from(archive())),
            ArchiveIdentity::ContentGraded
        );
        let root = zip_of(&[("Package.swift", "// m\n".to_string())]);
        assert_eq!(
            swift_archive_identity(&Bytes::from(root)),
            ArchiveIdentity::ContentGraded
        );
        let fixture_only = zip_of(&[
            ("a/Tests/Fixture/Package.swift", "// m\n".to_string()),
            ("a/x.swift", "\n".to_string()),
        ]);
        for bytes in [Bytes::from(fixture_only), Bytes::from_static(b"not a zip")] {
            assert!(matches!(
                swift_archive_identity(&bytes),
                ArchiveIdentity::Unreadable(_)
            ));
        }
    }
}

/// #4365 item 1: Swift decides by route (every source archive is a
/// package); the cache key is `{scope}/{name}/{version}.zip`.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn swift_archive_serve_key_table() {
        let got = swift_archive_serve_key("apple", "swift-nio", "2.29.0");
        assert_eq!(got.cache_key, "apple/swift-nio/2.29.0.zip");
        assert!(got.scannable);
    }
}

/// Archives with two entries at one path (see `services::archive_entry_paths`):
/// the format's reader takes the first copy and the scan extractor keeps the
/// last, so the gate establishes no identity for them.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod duplicate_entry_tests {
    use super::*;
    use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
    use crate::api::handlers::proxy_scan_archive::test_support::archive_identities;
    use crate::models::repository::RepositoryFormat as DupFormat;
    #[allow(unused_imports)]
    use crate::services::archive_entry_paths::test_support::{tar_gz_with, tar_with, zip_with};

    fn unestablished(identity: &ProxyScanIdentity) -> bool {
        matches!(identity, ProxyScanIdentity::Unestablished)
    }

    #[tokio::test]
    async fn a_source_archive_with_two_manifests_is_not_established() {
        let check = |bytes: &[u8]| {
            archive_identities(
                SwiftSourceArchive,
                DupFormat::Swift,
                "demo-1.0.0.zip",
                bytes,
            )
        };
        let good: &[u8] = b"// swift-tools-version:5.9\nimport PackageDescription\n";
        let other: &[u8] = b"// swift-tools-version:5.9\nimport PackageDescription\n// other\n";
        let dup = zip_with(&[
            ("Package.swift", good),
            ("Sources/A.swift", b""),
            ("./Package.swift", other),
        ]);
        let (own, gate) = check(&dup);
        assert!(
            matches!(own, ProxyScanIdentity::NotApplicable),
            "graded on contents"
        );
        assert!(unestablished(&gate));
        let single = zip_with(&[("Package.swift", good), ("Sources/A.swift", b"")]);
        assert!(matches!(check(&single).1, ProxyScanIdentity::NotApplicable));
    }
}
