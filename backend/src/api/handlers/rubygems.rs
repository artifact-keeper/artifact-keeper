//! RubyGems API handlers.
//!
//! Implements the endpoints required for `gem push` and `gem install`.
//!
//! Routes are mounted at `/gems/{repo_key}/...`:
//!   GET  /gems/{repo_key}/api/v1/gems/{name}.json           - Gem info
//!   GET  /gems/{repo_key}/api/v1/versions/{name}.json       - All versions
//!   GET  /gems/{repo_key}/gems/{name}-{version}.gem         - Download gem
//!   POST /gems/{repo_key}/api/v1/gems                       - Push gem
//!   GET  /gems/{repo_key}/specs.4.8.gz                      - Full spec index
//!   GET  /gems/{repo_key}/latest_specs.4.8.gz               - Latest spec index
//!   GET  /gems/{repo_key}/api/v1/dependencies?gems={names}  - Dependency info
//!
//! Remote repos pass the upstream specs indexes (gzipped Ruby Marshal) through
//! verbatim. A virtual repo merges its hosted members' gems with every remote
//! member's decoded upstream index, a hosted member taking precedence for any
//! gem name it owns (#4280). rubygems.org `specs.4.8.gz` is gzipped Marshal,
//! not JSON: parsing it as JSON produced an empty ~24-byte index.

use crate::api::handlers::upload_body::UploadBody;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    ETAG, IF_NONE_MATCH, IF_RANGE, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use base64::prelude::BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Write as IoWrite;
use tracing::info;

use crate::api::handlers::cache_headers;
use crate::api::handlers::proxy_helpers::{
    self, RepoInfo, DEFAULT_METADATA_MAX_BYTES, LARGE_METADATA_MAX_BYTES,
};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::formats::rubygems::{RubygemsHandler, SpecEntry};
use crate::models::repository::{Repository, RepositoryFormat, RepositoryType};
use crate::services::quarantine_service::HeldRows;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Gem push
        .route("/:repo_key/api/v1/gems", post(push_gem))
        // Gem info
        .route("/:repo_key/api/v1/gems/:name", get(gem_info))
        // Gem versions
        .route("/:repo_key/api/v1/versions/:name", get(gem_versions))
        // Dependencies
        .route("/:repo_key/api/v1/dependencies", get(dependencies))
        // Specs indices
        .route("/:repo_key/specs.4.8.gz", get(specs_index))
        .route("/:repo_key/latest_specs.4.8.gz", get(latest_specs_index))
        .route(
            "/:repo_key/prerelease_specs.4.8.gz",
            get(prerelease_specs_index),
        )
        // Compact Index (Bundler's first choice). Served for Remote repos only,
        // see `serve_compact_index`.
        .route("/:repo_key/versions", get(compact_versions))
        .route("/:repo_key/names", get(compact_names))
        .route("/:repo_key/info/:name", get(compact_info))
        // Quick gemspec (Marshal 4.8, zlib-deflated). `gem install` fetches this
        // to resolve a gem's dependencies before downloading the .gem.
        .route("/:repo_key/quick/Marshal.4.8/:spec_file", get(quick_spec))
        // Download gem - use a wildcard to capture name-version.gem
        .route("/:repo_key/gems/*gem_file", get(download_gem))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_rubygems_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["rubygems"], "a RubyGems").await
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/api/v1/gems/{name}.json — Gem info
// ---------------------------------------------------------------------------

async fn gem_info(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;

    // Strip .json suffix if present
    let gem_name = name.strip_suffix(".json").unwrap_or(&name);

    let artifacts = proxy_helpers::list_artifacts_by_name_lowercase(
        &state.db,
        repo.id,
        gem_name,
        HeldRows::LeftOut,
    )
    .await?;
    // The highest release; the newest upload when there is none. The list is
    // newest first and `max_by` keeps the last of equals, hence `rev`.
    let artifact = artifacts
        .into_iter()
        .rev()
        .map(|artifact| {
            let (_, version) = spec_index_coordinates(
                &artifact.path,
                artifact.name.clone(),
                artifact.version.clone().unwrap_or_default(),
            );
            let platform = stored_platform(artifact.metadata.as_ref())
                .unwrap_or("ruby")
                .to_owned();
            (artifact, version, platform)
        })
        .max_by(|(_, a_version, a_platform), (_, b_version, b_platform)| {
            match (is_release(a_version), is_release(b_version)) {
                (true, true) => compare_releases(a_version, b_version)
                    .then_with(|| (a_platform == "ruby").cmp(&(b_platform == "ruby"))),
                (a_release, b_release) => a_release.cmp(&b_release),
            }
        });

    if let Some((artifact, version, platform)) = artifact {
        // Get download count
        let download_count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1",
            artifact.id
        )
        .fetch_one(&state.db)
        .await
        .unwrap_or(Some(0))
        .unwrap_or(0);

        let description = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("gemspec"))
            .and_then(|gs| gs.get("summary"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let gem_uri = gem_download_uri(&repo_key, &artifact.path, gem_name, &version);

        let json = serde_json::json!({
            "name": gem_name,
            "version": version,
            "platform": platform,
            "info": description,
            "gem_uri": gem_uri,
            "sha": artifact.checksum_sha256,
            "downloads": download_count,
            "version_downloads": download_count,
        });

        return Ok(super::json_response(&json));
    }

    // Virtual repo: try remote members in priority order. The member's body
    // is forwarded VERBATIM, so its `Content-Encoding` is re-declared when
    // present (RFC 9110 §8.4, #3260) and its own `Content-Type` is served
    // (#3281), with the JSON literal only as the fallback for a member that
    // declared none.
    // #6426: a member that could not answer makes an empty walk the retryable
    // 503, not a 404 `gem` reports as "not found" (#5504).
    if repo.repo_type == RepositoryType::Virtual {
        return proxy_helpers::resolve_virtual_metadata_reporting_unavailable(
            &state.db,
            auth.as_ref(),
            state.proxy_service.as_deref(),
            repo.id,
            &format!("api/v1/gems/{}.json", gem_name),
            |bytes, content_type, content_encoding, stale_since, _member_key| async move {
                Ok(proxy_helpers::forward_verbatim_metadata(
                    bytes,
                    content_type,
                    "application/json",
                    content_encoding,
                    stale_since,
                ))
            },
        )
        .await;
    }

    Err((StatusCode::NOT_FOUND, "Gem not found").into_response())
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/api/v1/versions/{name}.json — All versions
// ---------------------------------------------------------------------------

async fn gem_versions(
    State(state): State<SharedState>,
    Path((repo_key, name)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;

    let gem_name = name.strip_suffix(".json").unwrap_or(&name);

    let artifacts = proxy_helpers::list_artifacts_by_name_lowercase(
        &state.db,
        repo.id,
        gem_name,
        HeldRows::LeftOut,
    )
    .await?;

    if artifacts.is_empty() {
        return Err((StatusCode::NOT_FOUND, "Gem not found").into_response());
    }

    let versions: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|a| {
            let version = a.version.clone().unwrap_or_default();
            let description = a
                .metadata
                .as_ref()
                .and_then(|m| m.get("gemspec"))
                .and_then(|gs| gs.get("summary"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            serde_json::json!({
                "number": version,
                "summary": description,
                "platform": stored_platform(a.metadata.as_ref()).unwrap_or("ruby"),
                "sha": a.checksum_sha256,
                "gem_uri": gem_download_uri(&repo_key, &a.path, gem_name, &version),
                "downloads_count": 0,
            })
        })
        .collect();

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&versions).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/gems/{name}-{version}.gem — Download gem
// ---------------------------------------------------------------------------

async fn download_gem(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, gem_file)): Path<(String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;

    let filename = gem_file.trim_start_matches('/');
    // #4365 item 3 (#4104): on a proxying repository the file name is joined
    // into the upstream path and keys the proxy cache.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[filename],
    )?;

    let artifact =
        match proxy_helpers::find_servable_local_by_filename_suffix(&state, repo.id, filename)
            .await?
        {
            Some(a) => a,
            None => {
                let upstream_path = format!("gems/{}", filename);
                // Remote: no Content-Disposition; Virtual: include filename.
                // Mirrors the prior behavior so clients see the same headers.
                let cd_filename = if repo.repo_type == RepositoryType::Virtual {
                    Some(filename)
                } else {
                    None
                };

                // Supply-chain shadowing guard (#1217 follow-up, ak-hv3s):
                // if any non-Remote member of a Virtual repo already owns
                // this gem name, block Remote members from satisfying the
                // download so an upstream cannot shadow a locally
                // published gem. Parses the gem name out of the filename
                // and short-circuits to `false` if the filename does not
                // look like a gem (no guard, fall through to normal proxy
                // behavior). The same partial `idx_artifacts_repo_lower_name`
                // index added by migration 106 backs the query.
                let suppress_upstream = if repo.repo_type == RepositoryType::Virtual {
                    match crate::formats::rubygems::package_name_from_gem_filename(filename) {
                        Some(pkg) => {
                            proxy_helpers::virtual_non_remote_owns_name(
                                &state.db, repo.id, &pkg, "rubygems",
                            )
                            .await?
                        }
                        None => false,
                    }
                } else {
                    false
                };

                // #4104: scan-on-proxy routes the gem through the inline
                // scan-and-block gate INSTEAD of the streaming path below:
                // the Remote arm when this repository scans, the Virtual
                // walk when any Remote member scans (stricter of virtual and
                // member policy). The shadowing guard above already decided
                // whether Remote members may serve at all; with the proxy
                // suppressed none can, so no gate is owed.
                if let Some(served) = serve_scanned_gem_download(
                    &state,
                    auth.as_ref(),
                    &repo,
                    filename,
                    &ctx,
                    suppress_upstream,
                )
                .await?
                {
                    return served;
                }

                if let Some(resp) = proxy_helpers::try_remote_or_virtual_download(
                    &state,
                    auth.as_ref(),
                    &repo,
                    &ctx,
                    proxy_helpers::DownloadResponseOpts {
                        upstream_path: &upstream_path,
                        virtual_lookup: proxy_helpers::VirtualLookup::PathSuffix(filename),
                        default_content_type: "application/octet-stream",
                        content_disposition_filename: cd_filename,
                        suppress_upstream_proxy: suppress_upstream,
                    },
                )
                .await?
                {
                    return Ok(resp);
                }
                return Err((StatusCode::NOT_FOUND, "Gem file not found").into_response());
            }
        };

    // #4514: a row a scanning Remote holds goes through the scan gate.
    proxy_helpers::serve_local_artifact_gated(
        &state,
        &repo,
        artifact.id,
        &artifact.storage_key,
        "application/octet-stream",
        filename,
        ProxiedGem,
        &ctx,
    )
    .await
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for `.gem` downloads (#4104, on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// The canonical `(cache_key, scannable)` decision for a proxied gem (#4365
/// item 1): every file on the gem download route is a package, cached under
/// the `gems/{file}` path the streaming arm commits to.
fn gem_serve_key(filename: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(&format!("gems/{filename}"))
}

/// The RubyGems half of the generic gate: a `.gem` must be the gem its file
/// name names (#4104), the same `{name}-{version}.gem` coordinate the hosted
/// pin uses (#3603).
struct ProxiedGem;

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for ProxiedGem {
    const LABEL: &'static str = "rubygems gem";
    const CONTENT_TYPE: &'static str = "application/octet-stream";

    fn requested(&self) -> String {
        "the gem file name's name and version".to_string()
    }

    fn identity(
        &self,
        filename: &str,
        bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        gem_identity(filename, bytes)
    }
}

/// What a proxied `.gem` says about itself (#4104). The coordinate comes
/// from the REQUESTED file name (`{name}-{version}(-{platform}).gem`) and
/// must be the one the gem's own `metadata.gz` gemspec declares; it is then
/// the scan's pin (`Gemfile.lock`, #3603), so the engine must grade exactly
/// that gem. A file name that is not a gem coordinate, bytes that are not a
/// readable gem, or a gemspec naming another gem are not the gem requested.
fn gem_identity(
    filename: &str,
    bytes: &Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    use crate::services::scanner_service::{hosted_upload_pin, pin_agrees_with_content};
    let Some((name, version)) = crate::formats::rubygems::coordinates_from_gem_filename(filename)
    else {
        return ArchiveIdentity::Unreadable("file name is not a gem coordinate".to_string());
    };
    match hosted_upload_pin("rubygems", filename, &name, Some(&version)) {
        Some(pin) if pin_agrees_with_content(bytes, &pin, filename) => ArchiveIdentity::Pinned(pin),
        Some(_) => {
            ArchiveIdentity::Disagrees(format!("the gemspec does not declare {name} {version}"))
        }
        None => ArchiveIdentity::Unreadable(format!("{name} {version} cannot be pinned")),
    }
}

/// Inline scan-and-block for one `.gem` from one Remote repository (#4104).
async fn serve_scanned_gem(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    filename: &str,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    disposition: Option<&str>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let serve_key = gem_serve_key(filename);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: RepositoryFormat::Rubygems,
        source_path: &serve_key.cache_key,
        cache_path: &serve_key.cache_key,
        filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: ProxiedGem,
        disposition,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of the gem download route (#4104): `Ok(None)` when
/// nothing scans, so the caller keeps its untouched streaming path (see
/// [`crate::api::handlers::proxy_scan_archive::serve_scanned_package_download`]).
async fn serve_scanned_gem_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    filename: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
    suppress_upstream: bool,
) -> Result<Option<Result<Response, Response>>, Response> {
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let serve_key = gem_serve_key(filename);
    let route = crate::api::handlers::proxy_scan_archive::ScannedRoute {
        upstream_path: &serve_key.cache_key,
        lookup: crate::api::handlers::proxy_scan_archive::LocalLookup::PathSuffix(filename),
        default_content_type: "application/octet-stream",
        virtual_disposition: Some(filename),
    };
    crate::api::handlers::proxy_scan_archive::serve_scanned_package_download(
        state,
        auth,
        repo,
        route,
        suppress_upstream,
        ctx,
        |(id, key, upstream_url), policy, disposition| async move {
            serve_scanned_gem(
                state,
                proxy,
                (id, &key, &upstream_url),
                filename,
                policy,
                disposition.as_deref(),
                ctx,
            )
            .await
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// POST /gems/{repo_key}/api/v1/gems — Push gem (raw body)
// ---------------------------------------------------------------------------

async fn push_gem(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // Authenticate
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "rubygems", "write:artifacts")?.user_id;
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Empty gem file").into_response());
    }

    // Extract gemspec from the .gem file
    // #2561: permit-scoped decode; on saturation it waits briefly
    // for a slot, then sheds 503 (#6230).
    let gemspec = crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
        RubygemsHandler::extract_gemspec(&body)
    })
    .await
    .map_err(|e| e.into_response())?
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid gem file: {}", e)).into_response())?;

    let gem_name = &gemspec.name;
    let gem_version = &gemspec.version;

    if gem_name.is_empty() || gem_version.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Gem name and version are required").into_response());
    }

    // Build filename
    let filename = if let Some(ref platform) = gemspec.platform {
        format!("{}-{}-{}.gem", gem_name, gem_version, platform)
    } else {
        format!("{}-{}.gem", gem_name, gem_version)
    };

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let computed_sha256 = format!("{:x}", hasher.finalize());

    // Artifact path
    let artifact_path = format!("{}/{}/{}", gem_name, gem_version, filename);

    // GHSA-vcq6-8hxw-4q67: the gemspec name/version are spliced into the path
    // verbatim (only a non-empty check existed); reject traversal at ingest.
    crate::services::upload_service::validate_artifact_path(&artifact_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    proxy_helpers::ensure_unique_artifact_path(
        &state.db,
        crate::models::repository::RepositoryFormat::Rubygems,
        repo.id,
        &artifact_path,
        &computed_sha256,
        "Gem version already exists",
    )
    .await?;

    // Repo-scoped on a shared cloud namespace (#5662), so two repositories
    // holding the same gem version do not collide on one key; reads go
    // through the row's storage_key, so legacy flat-key rows keep serving.
    let storage_key = crate::storage::StorageKeyScheme::from_env().write_key(
        &repo.storage_backend,
        "rubygems",
        repo.id,
        &format!("{}/{}/{}", gem_name, gem_version, filename),
    );
    proxy_helpers::put_artifact_bytes(&state, &repo, &storage_key, body.clone()).await?;

    // Build metadata JSON
    let gem_metadata = serde_json::json!({
        "gemspec": serde_json::to_value(&gemspec).unwrap_or_default(),
        "filename": filename,
    });

    let size_bytes = body.len() as i64;

    // Insert artifact record
    let gem_version_str = gem_version.to_string();
    let artifact_id = proxy_helpers::insert_artifact(
        &state.db,
        proxy_helpers::NewArtifact {
            repository_id: repo.id,
            path: &artifact_path,
            name: gem_name,
            version: &gem_version_str,
            size_bytes,
            checksum_sha256: &computed_sha256,
            content_type: "application/octet-stream",
            storage_key: &storage_key,
            uploaded_by: user_id,
        },
    )
    .await?;

    proxy_helpers::record_artifact_metadata(
        &state.db,
        artifact_id,
        repo.id,
        "rubygems",
        &gem_metadata,
    )
    .await;
    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    // Catalog row + the one artifact.uploaded webhook event this publish fires
    // (#3659, #3939). Not inside `insert_artifact`: its other callers already
    // register, so emitting there would double-deliver.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "rubygems",
        gem_name,
        &gem_version_str,
        size_bytes,
        &computed_sha256,
        gemspec.summary.as_deref(),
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
        "RubyGems push: {} {} ({}) to repo {}",
        gem_name, gem_version, filename, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Body::from("Successfully registered gem"))
        .unwrap())
}

// `$2` holds the rows left out (`HeldRows::left_out`). The
// platform is the one stored at push time; see [`stored_platform`].
const SPECS_QUERY: &str = r#"
    SELECT a.name, a.version, a.path,
           COALESCE(NULLIF(am.metadata->'gemspec'->>'platform', ''), 'ruby') AS platform
    FROM artifacts a
    LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
    WHERE a.repository_id = $1
      AND a.is_deleted = false
      AND a.id <> ALL($2)
    ORDER BY a.name, a.created_at DESC, a.id DESC
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpecsIndex {
    Releases,
    Latest,
    Prereleases,
}

impl SpecsIndex {
    fn upstream_path(self) -> &'static str {
        match self {
            Self::Releases => "specs.4.8.gz",
            Self::Latest => "latest_specs.4.8.gz",
            Self::Prereleases => "prerelease_specs.4.8.gz",
        }
    }
}

fn is_prerelease(version: &str) -> bool {
    // Gem::Version inserts ".pre." for a hyphen and detects the presence of
    // letters. A generic upload can still carry a hyphen in its filename.
    version
        .bytes()
        .any(|c| c.is_ascii_alphabetic() || c == b'-')
}

// Only dotted decimal versions participate in release ordering. A malformed
// stored version such as "9_000" has no letters but is not a release.
fn is_release(version: &str) -> bool {
    version
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Compare release versions as numeric components, with absent components
/// treated as zero. Ruby versions allow any number of components and digits.
fn compare_releases(a: &str, b: &str) -> Ordering {
    let mut a = a.split('.');
    let mut b = b.split('.');
    loop {
        let (left, right) = match (a.next(), b.next()) {
            (None, None) => return Ordering::Equal,
            (left, right) => (
                left.unwrap_or_default().trim_start_matches('0'),
                right.unwrap_or_default().trim_start_matches('0'),
            ),
        };
        let order = left.len().cmp(&right.len()).then_with(|| left.cmp(right));
        if !order.is_eq() {
            return order;
        }
    }
}

type GemCoordinates = (String, String, String);

/// Query the visible gem specs from a single repository.
async fn query_gem_specs(
    db: &PgPool,
    repo_id: uuid::Uuid,
    index: SpecsIndex,
    held: HeldRows,
) -> Result<Vec<GemCoordinates>, Response> {
    let refused = held
        .left_out(db, &[repo_id], None)
        .await
        .map_err(IntoResponse::into_response)?;
    let mut rows = sqlx::query(SPECS_QUERY)
        .bind(repo_id)
        .bind(&refused)
        .fetch(db);

    let mut specs = Vec::new();
    let mut latest = BTreeMap::<_, GemCoordinates>::new();
    while let Some(row) = rows
        .try_next()
        .await
        .map_err(crate::api::handlers::db_err)?
    {
        let version: Option<String> = row.get("version");
        let path: &str = row.get("path");
        let platform: String = row.get("platform");
        // Classify the advertised version, including bare-path generic uploads.
        let (name, version) =
            spec_index_coordinates(path, row.get("name"), version.unwrap_or_default());
        let included = match index {
            SpecsIndex::Prereleases => is_prerelease(&version),
            SpecsIndex::Releases | SpecsIndex::Latest => is_release(&version),
        };
        if !included {
            continue;
        }
        if index != SpecsIndex::Latest {
            specs.push((name, version, platform));
            continue;
        }
        let key = (name.to_lowercase(), platform.clone());
        if latest
            .get(&key)
            .is_none_or(|(_, previous, _)| compare_releases(&version, previous).is_gt())
        {
            latest.insert(key, (name, version, platform));
        }
    }
    specs.extend(latest.into_values());
    Ok(specs)
}

/// The platform the gem's own gemspec declared when it was pushed (#7694), such
/// as `x86_64-linux`. `None` for a pure Ruby gem and for a gem whose platform
/// was not stored; both are listed as `ruby`.
fn stored_platform(metadata: Option<&serde_json::Value>) -> Option<&str> {
    metadata?
        .get("gemspec")?
        .get("platform")?
        .as_str()
        .filter(|p| !p.is_empty() && *p != "ruby")
}

/// Resolve the `(name, version)` a spec-index client will reconstruct the gem
/// download filename from, preferring the artifact's actual stored filename over
/// the stored coordinate columns. Byte-identical for natively published gems;
/// corrects bare-path generic uploads. See
/// [`crate::formats::rubygems::coordinates_from_gem_filename`].
///
/// #4645: when the stored basename is exactly `{name}-{version}.gem` (or
/// `{name}-{version}-{platform}.gem`) for the stored columns, those columns
/// came from the gem's own gemspec at push time and are authoritative; the
/// filename is only re-split when it does not agree with them. A name such as
/// `qa-gem-2` cannot be recovered from `qa-gem-2-1.0.0.gem` by splitting alone.
fn spec_index_coordinates(path: &str, name: String, version: String) -> (String, String) {
    let basename = path.rsplit('/').next().filter(|f| !f.is_empty());
    let stem = basename.and_then(|f| f.strip_suffix(".gem"));
    let full_name = format!("{}-{}", name, version);
    if stem.is_some_and(|s| s == full_name || s.starts_with(&format!("{}-", full_name))) {
        return (name, version);
    }
    basename
        .and_then(crate::formats::rubygems::coordinates_from_gem_filename)
        .unwrap_or((name, version))
}

/// Build the `gem_uri` advertised in the JSON gem/version API.
///
/// The download route (`GET /gems/{repo}/gems/{file}`) resolves a hosted gem by
/// its trailing filename suffix (#2587), so the advertised URI must carry the
/// artifact's actual stored basename. Natively pushed gems are stored at
/// `{name}-{version}/{name}-{version}.gem`, whose basename equals the
/// reconstructed `{name}-{version}.gem` — byte-identical for them. A gem pushed
/// through the generic upload flow is stored at its bare path with
/// generically-derived coordinates, so reconstructing `{name}-{version}.gem`
/// would advertise a path the download route cannot resolve (the RubyGems
/// analogue of the RPM `<location>` fix, #2587 / #2589).
fn gem_download_uri(repo_key: &str, path: &str, name: &str, version: &str) -> String {
    let filename =
        proxy_helpers::advertised_download_filename(path, &format!("{}-{}.gem", name, version));
    format!("/gems/{}/gems/{}", repo_key, filename)
}

/// Query gem specs from all local (non-remote) virtual members.
async fn query_local_member_specs(
    db: &PgPool,
    members: &[Repository],
    index: SpecsIndex,
) -> Result<Vec<GemCoordinates>, Response> {
    let mut all_specs = Vec::new();
    for member in members {
        if member.repo_type != RepositoryType::Remote {
            let specs = query_gem_specs(db, member.id, index, HeldRows::Listed).await?;
            all_specs.extend(specs);
        }
    }
    Ok(all_specs)
}

/// Marshal-encode specs to a Ruby Marshal 4.8 stream, gzip-compress, and return
/// as a response. RubyGems and Bundler expect legacy indexes to be gzipped
/// `Marshal.dump` output of `[[name, Gem::Version, platform], ...]`.
#[allow(clippy::result_large_err)]
fn marshal_gzip_response<S: AsRef<str>>(triples: &[(S, S, S)]) -> Result<Response, Response> {
    let marshal_bytes = crate::formats::rubygems::marshal_specs_index(triples);

    let compressed = gzip_compress(&marshal_bytes).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Compression error: {}", e),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/gzip")
        .header(CONTENT_LENGTH, compressed.len().to_string())
        .body(Body::from(compressed))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/specs.4.8.gz — Full spec index (gzipped Marshal 4.8)
// ---------------------------------------------------------------------------

async fn specs_index(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;
    serve_specs_index(&state, &repo, auth.as_ref(), SpecsIndex::Releases).await
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/latest_specs.4.8.gz — Latest spec index
// ---------------------------------------------------------------------------

async fn latest_specs_index(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;
    serve_specs_index(&state, &repo, auth.as_ref(), SpecsIndex::Latest).await
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/prerelease_specs.4.8.gz — Prerelease spec index
// ---------------------------------------------------------------------------

async fn prerelease_specs_index(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;
    serve_specs_index(&state, &repo, auth.as_ref(), SpecsIndex::Prereleases).await
}

/// Serve a Marshal specs index (`specs`, `latest_specs`, `prerelease_specs`).
///
/// * Remote: the upstream document, byte for byte (#4280).
/// * Virtual: hosted members' gems merged with every remote member's upstream
///   index, see [`serve_virtual_specs_index`].
/// * Hosted: generated from the repository's artifacts.
async fn serve_specs_index(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
    index: SpecsIndex,
) -> Result<Response, Response> {
    if repo.repo_type == RepositoryType::Remote {
        return proxy_remote_document(
            state,
            repo,
            index.upstream_path(),
            LARGE_METADATA_MAX_BYTES,
            "application/gzip",
        )
        .await;
    }
    if repo.repo_type == RepositoryType::Virtual {
        return serve_virtual_specs_index(state, repo, auth, index).await;
    }
    let specs = query_gem_specs(&state.db, repo.id, index, HeldRows::LeftOut).await?;
    marshal_gzip_response(&specs)
}

/// Virtual specs index: hosted gems plus every remote member's upstream index.
///
/// rubygems.org serves `specs.4.8.gz` as gzipped Ruby Marshal; the previous
/// merge JSON-parsed it, failed, and dropped the member, so the index came back
/// empty (#4280). This decodes the Marshal stream instead and merges by gem
/// name: a name any hosted member owns is served from the hosted members only
/// (the download route suppresses the upstream for such a name the same way,
/// #1217), and between remote members the first in priority order that lists
/// a name supplies all of that name's entries (#1221, #3953).
///
/// A remote member whose index cannot be fetched or decoded fails the request
/// with 502 naming the member rather than serving an index that silently lacks
/// its gems (#4192). A virtual with a single remote member and no hosted gems
/// passes the upstream bytes through without decoding.
///
/// Each member fetch reserves its buffered index against the RubyGems family's
/// sub-budget inside a bounded wait (#5977). Members are fetched one at a time
/// and each reservation is released before the next, so one merge needs no
/// more than one reservation and cannot shed against itself.
///
/// The merge of a full rubygems.org index is ~1.7M entries and ~0.5 s of CPU,
/// so the finished gzip is cached and built at most once per state: see
/// [`MERGED_SPECS_CACHE`] and [`build_merged_specs`].
async fn serve_virtual_specs_index(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
    index: SpecsIndex,
) -> Result<Response, Response> {
    serve_virtual_specs_index_in(state, repo, auth, index, RemoteDocumentBudget::process()).await
}

/// [`serve_virtual_specs_index`] against the given metadata budget.
async fn serve_virtual_specs_index_in(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
    index: SpecsIndex,
    budget: RemoteDocumentBudget,
) -> Result<Response, Response> {
    // Caller-authorized member walk (#3323): the spec index is content.
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
    let remotes: Vec<&Repository> = members
        .iter()
        .filter(|m| is_remote_with_upstream(m))
        .collect();
    let upstream_path = index.upstream_path();
    if remotes.is_empty() {
        let mut local = query_local_member_specs(&state.db, &members, index).await?;
        dedupe_latest_local(index, &mut local);
        return marshal_gzip_response(&local);
    }
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "RubyGems virtual repository has remote members but no proxy service",
        )
            .into_response());
    };

    let (hosted_count, hosted_latest) = hosted_fingerprint(&state.db, &members).await?;
    if let ([member], 0) = (remotes.as_slice(), hosted_count) {
        // Nothing to merge: the one upstream index, byte for byte.
        let (content, content_type, _budget) =
            fetch_member_specs(proxy, member, upstream_path, budget)
                .await
                .map_err(|e| e.to_response())?;
        return Ok(index_bytes_response(content, content_type.as_deref()));
    }

    let key = MergedSpecsKey {
        virtual_id: repo.id,
        path: upstream_path.to_string(),
        members: members
            .iter()
            .map(|m| (m.id, m.upstream_url.clone()))
            .collect(),
        hosted_count,
        hosted_latest,
    };
    let gz = MERGED_SPECS_CACHE
        .try_get_with(
            key,
            build_merged_specs(
                &state.db,
                proxy,
                repo.id,
                &members,
                index,
                upstream_path,
                budget,
            ),
        )
        .await
        .map_err(|e| e.to_response())?;
    Ok(index_bytes_response(gz, Some("application/gzip")))
}

fn is_remote_with_upstream(m: &Repository) -> bool {
    m.repo_type == RepositoryType::Remote && m.upstream_url.is_some()
}

/// `latest_specs`: across hosted members the first (highest-priority) one
/// wins a name and platform.
fn dedupe_latest_local(index: SpecsIndex, local: &mut Vec<GemCoordinates>) {
    if index == SpecsIndex::Latest {
        let mut seen = std::collections::HashSet::new();
        local.retain(|(name, _, platform)| seen.insert((name.to_lowercase(), platform.clone())));
    }
}

/// How long a merged mixed-virtual specs index is reused. Hosted changes do not
/// wait for it (they rotate [`MergedSpecsKey`]); it only bounds how stale the
/// upstream half may be, and the upstream document is itself proxy-cached.
const MERGED_SPECS_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Total gzipped bytes of merged indexes held. Weighed by size: one merged
/// rubygems.org full index is several MiB.
const MERGED_SPECS_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// What a merged index was built from.
///
/// `members` is the CALLER-AUTHORIZED member list (#3323), in priority order,
/// with each remote's upstream: callers that see different members never
/// share an entry, so one caller's view is never served to another.
/// `hosted_count` / `hosted_latest` fingerprint the hosted members' live
/// artifacts (`COUNT(*)`, `MAX(updated_at)`), so a publish or delete is
/// visible on the next request instead of after the TTL.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MergedSpecsKey {
    virtual_id: uuid::Uuid,
    path: String,
    members: Vec<(uuid::Uuid, Option<String>)>,
    hosted_count: i64,
    hosted_latest: Option<chrono::DateTime<chrono::Utc>>,
}

/// Finished, gzipped merged indexes. `try_get_with` single-flights a miss:
/// concurrent requests for one key wait on ONE build instead of each paying for
/// it, and a failed build is returned to every waiter but never cached.
static MERGED_SPECS_CACHE: once_cell::sync::Lazy<moka::future::Cache<MergedSpecsKey, Bytes>> =
    once_cell::sync::Lazy::new(|| {
        moka::future::Cache::builder()
            .max_capacity(MERGED_SPECS_MAX_BYTES)
            .weigher(|_k: &MergedSpecsKey, v: &Bytes| u32::try_from(v.len()).unwrap_or(u32::MAX))
            .time_to_live(MERGED_SPECS_TTL)
            .build()
    });

/// Builds performed per virtual repository, the barrier the single-flight
/// tests assert on.
#[cfg(test)]
static MERGED_SPECS_BUILDS: once_cell::sync::Lazy<
    std::sync::Mutex<std::collections::HashMap<uuid::Uuid, u64>>,
> = once_cell::sync::Lazy::new(Default::default);

#[cfg(test)]
fn merged_specs_builds(virtual_id: uuid::Uuid) -> u64 {
    MERGED_SPECS_BUILDS
        .lock()
        .unwrap()
        .get(&virtual_id)
        .copied()
        .unwrap_or(0)
}

/// A failed merged-index build. Carries status and message rather than a
/// `Response`, which is not `Sync` and so cannot be shared with the waiters a
/// single-flight build coalesced.
#[derive(Debug)]
struct SpecsBuildError {
    status: StatusCode,
    message: String,
}

impl SpecsBuildError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn from_response(resp: Response) -> Self {
        Self::new(
            resp.status(),
            "RubyGems virtual specs index could not be built",
        )
    }

    fn to_response(&self) -> Response {
        (self.status, self.message.clone()).into_response()
    }
}

/// Live-artifact fingerprint of the caller-visible hosted members.
async fn hosted_fingerprint(
    db: &PgPool,
    members: &[Repository],
) -> Result<(i64, Option<chrono::DateTime<chrono::Utc>>), Response> {
    let ids: Vec<uuid::Uuid> = members
        .iter()
        .filter(|m| m.repo_type != RepositoryType::Remote)
        .map(|m| m.id)
        .collect();
    if ids.is_empty() {
        return Ok((0, None));
    }
    sqlx::query_as(
        "SELECT COUNT(*), MAX(updated_at) FROM artifacts \
         WHERE repository_id = ANY($1) AND is_deleted = false",
    )
    .bind(&ids)
    .fetch_one(db)
    .await
    .map_err(crate::api::handlers::db_err)
}

/// Build one merged, gzipped specs index (see [`serve_virtual_specs_index`]).
///
/// Holds ONE registry read-path decompression slot for the whole build, taken
/// fast-fail (503 on saturation) before any work, so at most that many merges
/// are ever in memory at once and read load never sheds uploads. Decoding,
/// merging, Marshal encoding and gzip run on the blocking pool, not the async
/// executor. Each upstream body and its metadata-budget reservation are
/// released as soon as that member is merged (#5977).
async fn build_merged_specs(
    db: &PgPool,
    proxy: &crate::services::proxy_service::ProxyService,
    virtual_id: uuid::Uuid,
    members: &[Repository],
    index: SpecsIndex,
    upstream_path: &str,
    budget: RemoteDocumentBudget,
) -> Result<Bytes, SpecsBuildError> {
    let _slot = crate::util::bounded_archive::acquire_registry_extraction().map_err(|e| {
        let message = e.to_string();
        SpecsBuildError::new(e.into_response().status(), message)
    })?;
    #[cfg(test)]
    {
        *MERGED_SPECS_BUILDS
            .lock()
            .unwrap()
            .entry(virtual_id)
            .or_default() += 1;
    }
    #[cfg(not(test))]
    let _ = virtual_id;

    let mut local = query_local_member_specs(db, members, index)
        .await
        .map_err(SpecsBuildError::from_response)?;
    dedupe_latest_local(index, &mut local);
    let owned = local_owned_gem_names(db, members)
        .await
        .map_err(SpecsBuildError::from_response)?;
    let mut merged = SpecsMerge::new(
        local
            .into_iter()
            .map(|(name, version, platform)| (name.into(), version.into(), platform.into()))
            .collect(),
        owned,
    );

    for member in members.iter().filter(|m| is_remote_with_upstream(m)) {
        let (content, _content_type, permit) =
            fetch_member_specs(proxy, member, upstream_path, budget).await?;
        let member_key = member.key.clone();
        let path = upstream_path.to_string();
        merged = tokio::task::spawn_blocking(move || {
            let entries = decode_upstream_specs(&content)
                .map_err(|reason| virtual_member_failure(&member_key, &path, &reason))?;
            drop(content);
            merged.add_remote(entries);
            Ok::<_, SpecsBuildError>(merged)
        })
        .await
        .map_err(build_task_failed)??;
        drop(permit);
    }

    tokio::task::spawn_blocking(move || {
        let marshal = crate::formats::rubygems::marshal_specs_index(&merged.entries);
        drop(merged);
        gzip_compress(&marshal).map(Bytes::from).map_err(|e| {
            SpecsBuildError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Compression error: {e}"),
            )
        })
    })
    .await
    .map_err(build_task_failed)?
}

fn build_task_failed(e: tokio::task::JoinError) -> SpecsBuildError {
    SpecsBuildError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("RubyGems virtual specs index build failed: {e}"),
    )
}

/// Lower-cased names of every gem the hosted (non-Remote) members hold, at any
/// version. Matches the name-only ownership guard on the download route
/// ([`proxy_helpers::virtual_non_remote_owns_name`]).
async fn local_owned_gem_names(
    db: &PgPool,
    members: &[Repository],
) -> Result<std::collections::HashSet<String>, Response> {
    let ids: Vec<uuid::Uuid> = members
        .iter()
        .filter(|m| m.repo_type != RepositoryType::Remote)
        .map(|m| m.id)
        .collect();
    if ids.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT LOWER(name) FROM artifacts \
         WHERE repository_id = ANY($1) AND is_deleted = false",
    )
    .bind(&ids)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    Ok(names.into_iter().collect())
}

/// Name-level merge of a virtual repository's specs indexes.
///
/// Starts from the hosted entries; `claimed` holds every name already served
/// (hosted-owned names included, even at versions this index does not list), so
/// a remote entry for a claimed name is dropped.
struct SpecsMerge {
    entries: Vec<SpecEntry>,
    claimed: std::collections::HashSet<String>,
}

impl SpecsMerge {
    fn new(local: Vec<SpecEntry>, owned: std::collections::HashSet<String>) -> Self {
        let mut claimed = owned;
        claimed.extend(local.iter().map(|(name, _, _)| name.to_lowercase()));
        Self {
            entries: local,
            claimed,
        }
    }

    /// Append one remote member's entries, skipping names an earlier source
    /// claimed. The member claims the names it contributed once it is merged, so
    /// all of its own entries for a name (every version and platform) survive.
    fn add_remote(&mut self, entries: Vec<SpecEntry>) {
        let mut contributed = std::collections::HashSet::new();
        for entry in entries {
            let name = entry.0.to_lowercase();
            if self.claimed.contains(&name) {
                continue;
            }
            contributed.insert(name);
            self.entries.push(entry);
        }
        self.claimed.extend(contributed);
    }
}

/// Decode an upstream specs index body: gzipped Marshal as rubygems.org serves
/// it, or bare Marshal if a transport already removed the gzip layer. The gzip
/// stream is read through the shared decompression budget (#2556).
fn decode_upstream_specs(body: &[u8]) -> Result<Vec<SpecEntry>, String> {
    use std::io::Read as _;
    if !body.starts_with(&[0x1f, 0x8b]) {
        return crate::formats::rubygems::unmarshal_specs_index(body);
    }
    let mut raw = Vec::new();
    crate::util::bounded_archive::budgeted(flate2::read::GzDecoder::new(body))
        .read_to_end(&mut raw)
        .map_err(|e| format!("gzip decode failed: {e}"))?;
    crate::formats::rubygems::unmarshal_specs_index(&raw)
}

/// Fetch one remote member's specs index. Any failure is the member's failure:
/// 502 naming it (#4192), never a skip.
///
/// The buffered body reserves from the RubyGems family sub-budget with a
/// bounded wait (#5977), the same accounting a Remote specs document uses. The
/// caller must drop the returned permit before fetching the next member.
async fn fetch_member_specs(
    proxy: &crate::services::proxy_service::ProxyService,
    member: &Repository,
    path: &str,
    budget: RemoteDocumentBudget,
) -> Result<(Bytes, Option<String>, proxy_helpers::FamilyMetadataPermit), SpecsBuildError> {
    let upstream = member.upstream_url.as_deref().unwrap_or_default();
    let fetched = proxy_helpers::proxy_fetch_capped_family_budgeted_in(
        budget.shared,
        budget.family,
        budget.wait,
        proxy,
        member.id,
        &member.key,
        upstream,
        path,
        LARGE_METADATA_MAX_BYTES,
    )
    .await
    .map_err(|resp| {
        virtual_member_failure(
            &member.key,
            path,
            &format!("upstream fetch failed with status {}", resp.status()),
        )
    })?;
    match fetched {
        proxy_helpers::CappedMetadataGet::Buffered {
            content,
            content_type,
            budget_permit,
            ..
        } => Ok((content, content_type, budget_permit)),
        proxy_helpers::CappedMetadataGet::OverCap => Err(virtual_member_failure(
            &member.key,
            path,
            &format!("upstream body exceeded {LARGE_METADATA_MAX_BYTES} bytes"),
        )),
    }
}

fn virtual_member_failure(member_key: &str, path: &str, reason: &str) -> SpecsBuildError {
    tracing::warn!(
        member = %member_key,
        path = %path,
        reason = %reason,
        "RubyGems virtual specs index: member failed, refusing to serve a partial index"
    );
    SpecsBuildError::new(
        StatusCode::BAD_GATEWAY,
        format!("RubyGems virtual member '{member_key}' could not serve {path}: {reason}"),
    )
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/quick/Marshal.4.8/{full_name}.gemspec.rz — Quick gemspec
// ---------------------------------------------------------------------------

/// Reconstruct a `GemSpec` for the local artifact whose full name (`name-version`
/// for a `ruby` gem, else `name-version-platform`) matches `full_name`, in the
/// given repository.
async fn find_local_quick_spec(
    db: &PgPool,
    repo_id: uuid::Uuid,
    full_name: &str,
) -> Result<Option<crate::formats::rubygems::GemSpec>, Response> {
    Ok(find_local_quick_spec_row(db, repo_id, full_name)
        .await?
        .map(|(_, spec)| spec))
}

/// [`find_local_quick_spec`] with the id of the artifact.
async fn find_local_quick_spec_row(
    db: &PgPool,
    repo_id: uuid::Uuid,
    full_name: &str,
) -> Result<Option<(uuid::Uuid, crate::formats::rubygems::GemSpec)>, Response> {
    // Narrow to artifacts whose name is a prefix of the requested full name so
    // hyphenated gem names disambiguate correctly against the version suffix.
    //
    // #3500: the PATTERN operand is a stored column (`a.name`), so the Rust
    // `escape_like_literal` helper cannot reach it — the same shape as the
    // Maven rollup guards, and so the same answer #3492/#3493 chose:
    // `ESCAPE ''`, which disables escape processing entirely.
    //
    // The two directions differ and only one of them is a defect here. `%` and
    // `_` in a stored name WIDEN the pattern, which merely returns extra
    // candidate rows — the loop below re-verifies every row exactly in Rust
    // (`base == full_name`, or `{base}-` and the row's platform), so a widened match
    // cannot select a wrong row. `\` is Postgres's DEFAULT `LIKE` escape
    // character and does the opposite: for a stored name `foo\bar` the pattern
    // became `foobar-%`, which does NOT match the request `foo\bar-1.0`, so
    // the gem's own row was filtered out before the exact check could see it
    // and the quick gemspec 404'd. Verified on Postgres 16:
    // `'foo\bar-1.0' LIKE 'foo\bar' || '-%'` is FALSE without the clause and
    // TRUE with `ESCAPE ''`.
    let rows = sqlx::query(
        r#"
        SELECT a.id, a.name, a.version, a.path, am.metadata AS metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND $2 LIKE a.name || '-%' ESCAPE ''
        ORDER BY a.created_at DESC, a.id DESC
        "#,
    )
    .bind(repo_id)
    .bind(full_name)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    for r in &rows {
        let name: String = r.get("name");
        let version: String = r
            .try_get::<Option<String>, _>("version")
            .ok()
            .flatten()
            .unwrap_or_default();
        let metadata: Option<serde_json::Value> = r.try_get("metadata").ok().flatten();

        let base = format!("{}-{}", name, version);
        let platform = full_name.strip_prefix(&format!("{}-", base));
        // #7694: the variant asked for, not any variant of the version. A row
        // with no stored platform is listed as `ruby`; its file name can still
        // say which one it is.
        let matches = match (platform, stored_platform(metadata.as_ref())) {
            (None, None) => base == full_name,
            (Some(asked), Some(stored)) => asked == stored,
            (Some(_), None) => {
                let path: String = r.get("path");
                path.rsplit('/').next().and_then(|f| f.strip_suffix(".gem")) == Some(full_name)
            }
            (None, Some(_)) => false,
        };
        if matches {
            let spec = build_gemspec(&name, &version, platform.map(str::to_string), metadata);
            return Ok(Some((r.get("id"), spec)));
        }
    }
    Ok(None)
}

/// Build a `GemSpec` from stored artifact metadata, falling back to a minimal
/// spec (name/version only) when metadata is missing or unparseable.
fn build_gemspec(
    name: &str,
    version: &str,
    platform: Option<String>,
    metadata: Option<serde_json::Value>,
) -> crate::formats::rubygems::GemSpec {
    use crate::formats::rubygems::GemSpec;

    let mut spec: GemSpec = metadata
        .as_ref()
        .and_then(|m| m.get("gemspec"))
        .and_then(|gs| serde_json::from_value(gs.clone()).ok())
        .unwrap_or_default();

    if spec.name.is_empty() {
        spec.name = name.to_string();
    }
    if spec.version.is_empty() {
        spec.version = version.to_string();
    }
    if let Some(p) = platform {
        spec.platform = Some(p);
    }
    spec
}

/// zlib-deflate (RFC 1950) — the `.rz` wrapper RubyGems inflates for quick specs.
fn zlib_deflate(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

#[allow(clippy::result_large_err)]
fn quick_spec_response(spec: &crate::formats::rubygems::GemSpec) -> Result<Response, Response> {
    let marshal = crate::formats::rubygems::marshal_quick_spec(spec);
    let compressed = zlib_deflate(&marshal).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Compression error: {}", e),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, compressed.len().to_string())
        .body(Body::from(compressed))
        .unwrap())
}

async fn quick_spec(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, spec_file)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;

    // `<full_name>.gemspec.rz` (or `.gemspec`) -> full_name.
    let full_name = spec_file
        .strip_suffix(".gemspec.rz")
        .or_else(|| spec_file.strip_suffix(".gemspec"))
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Not a gemspec request").into_response())?;

    if repo.repo_type == RepositoryType::Virtual {
        // Prefer a locally published member (mirrors the download shadowing rule).
        // Caller-authorized member walk (#3323): the spec index is content.
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        for member in &members {
            if member.repo_type != RepositoryType::Remote {
                if let Some(spec) = find_local_quick_spec(&state.db, member.id, full_name).await? {
                    return quick_spec_response(&spec);
                }
            }
        }
        // Otherwise proxy the upstream quick spec verbatim (already Marshal),
        // re-declaring the member's `Content-Encoding` when present
        // (RFC 9110 §8.4, #3260) and serving the member's own `Content-Type`
        // (#3281), with the octet-stream literal only as the fallback for a
        // member that declared none. An unavailable member is the 503, not a
        // miss (#6426).
        return proxy_helpers::resolve_virtual_metadata_reporting_unavailable(
            &state.db,
            auth.as_ref(),
            state.proxy_service.as_deref(),
            repo.id,
            &format!("quick/Marshal.4.8/{}", spec_file),
            |bytes, content_type, content_encoding, stale_since, _member_key| async move {
                Ok(proxy_helpers::forward_verbatim_metadata(
                    bytes,
                    content_type,
                    "application/octet-stream",
                    content_encoding,
                    stale_since,
                ))
            },
        )
        .await;
    }

    match find_local_quick_spec_row(&state.db, repo.id, full_name).await? {
        // Answered as the download of the gem is.
        Some((id, spec)) => {
            crate::services::quarantine_service::check_artifact_download(&state.db, id)
                .await
                .map_err(IntoResponse::into_response)?;
            quick_spec_response(&spec)
        }
        // A Remote repo has no local row for a gem it has not cached yet, so
        // the spec comes from upstream (already zlib-deflated Marshal).
        None if repo.repo_type == RepositoryType::Remote => {
            if !is_safe_path_segment(&spec_file) {
                return Err((StatusCode::NOT_FOUND, "Gemspec not found").into_response());
            }
            proxy_remote_document(
                &state,
                &repo,
                &format!("quick/Marshal.4.8/{spec_file}"),
                DEFAULT_METADATA_MAX_BYTES,
                "application/octet-stream",
            )
            .await
        }
        None => Err((StatusCode::NOT_FOUND, "Gemspec not found").into_response()),
    }
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/api/v1/dependencies?gems={names} — Dependency info
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct DependencyQuery {
    gems: Option<String>,
}

async fn dependencies(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
    Query(query): Query<DependencyQuery>,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, &repo_key).await?;

    // This endpoint answers from local rows only. For a Remote repo that meant
    // `[]` for every gem it had not cached, which tells a client the gem has no
    // versions. rubygems.org has retired the Dependency API (it answers 404),
    // so a Remote repo answers 404 too and Bundler uses the Compact Index.
    if repo.repo_type == RepositoryType::Remote {
        return Err(dependency_api_not_served());
    }

    let gem_names: Vec<&str> = query
        .gems
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    if gem_names.is_empty() {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("[]"))
            .unwrap());
    }

    let mut result: Vec<serde_json::Value> = Vec::new();

    for gem_name in &gem_names {
        let artifacts = proxy_helpers::list_artifacts_by_name_lowercase(
            &state.db,
            repo.id,
            gem_name,
            HeldRows::LeftOut,
        )
        .await?;

        for a in &artifacts {
            let deps = a
                .metadata
                .as_ref()
                .and_then(|m| m.get("gemspec"))
                .and_then(|gs| gs.get("dependencies"))
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|dep| {
                            serde_json::json!([
                                dep.get("name").and_then(|n| n.as_str()).unwrap_or(""),
                                dep.get("requirements")
                                    .and_then(|r| r.as_str())
                                    .unwrap_or(">= 0"),
                            ])
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            result.push(serde_json::json!({
                "name": a.name,
                "number": a.version.clone().unwrap_or_default(),
                "platform": stored_platform(a.metadata.as_ref()).unwrap_or("ruby"),
                "dependencies": deps,
            }));
        }
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&result).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

fn index_bytes_response(bytes: Bytes, content_type: Option<&str>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type.unwrap_or("application/gzip"))
        .header(CONTENT_LENGTH, bytes.len().to_string())
        .body(Body::from(bytes))
        .unwrap()
}

/// Pass a document from a Remote repo's upstream through verbatim.
///
/// Used for the specs indexes (#4280), the Compact Index and the quick
/// gemspecs (#5686). Specs indexes and the Compact Index `versions` file from
/// rubygems.org exceed [`DEFAULT_METADATA_MAX_BYTES`] (8 MiB), so those
/// fetches pass [`LARGE_METADATA_MAX_BYTES`].
///
/// The body is the upstream (or cached) bytes as they arrived, so the
/// upstream `Content-Encoding` is re-declared when present (RFC 9110 §8.4,
/// #3149/#3260): a mirror that serves `versions` or `info/*` with a coding
/// must not reach Bundler labelled as plain bytes, or its MD5 check of the
/// `info/{name}` body fails. A body served under the `stale-if-error` grace
/// carries the stale markers (#4581), as the Virtual paths already do.
///
/// The buffered document is charged against the RubyGems family's sub-budget
/// as well as the shared metadata budget, inside a bounded wait (#5973): see
/// [`RemoteDocumentBudget`].
async fn proxy_remote_document(
    state: &SharedState,
    repo: &RepoInfo,
    path: &str,
    max_bytes: usize,
    default_content_type: &str,
) -> Result<Response, Response> {
    proxy_remote_document_in(
        state,
        repo,
        path,
        max_bytes,
        RemoteDocumentMode::Verbatim {
            default_content_type,
        },
        RemoteDocumentBudget::process(),
    )
    .await
}

/// Compact Index variant of [`proxy_remote_document`] (#5974): same cached
/// bytes and budget, but the response carries the upstream validator and
/// honours the client's conditional and range headers. Only `/versions` is
/// appended to by Bundler, so only that identity-encoded document with an
/// upstream ETag advertises byte ranges.
async fn proxy_compact_document(
    state: &SharedState,
    repo: &RepoInfo,
    path: &str,
    max_bytes: usize,
    headers: &HeaderMap,
) -> Result<Response, Response> {
    proxy_remote_document_in(
        state,
        repo,
        path,
        max_bytes,
        RemoteDocumentMode::CompactIndex(CompactIndexRequest {
            default_content_type: "text/plain; charset=utf-8",
            headers,
            allow_ranges: path == "versions",
        }),
        RemoteDocumentBudget::process(),
    )
    .await
}

/// The client request inputs needed to build a Compact Index response.
#[derive(Clone, Copy)]
struct CompactIndexRequest<'a> {
    default_content_type: &'a str,
    headers: &'a HeaderMap,
    allow_ranges: bool,
}

/// How a buffered Remote document is turned into a client response.
#[derive(Clone, Copy)]
enum RemoteDocumentMode<'a> {
    Verbatim { default_content_type: &'a str },
    CompactIndex(CompactIndexRequest<'a>),
}

/// Where RubyGems buffered metadata is accounted (#5973, #5977).
///
/// Used for both Remote documents and the member fetches of a Virtual specs
/// merge: both are anonymously reachable and must not park every other format
/// behind the same unbounded shared-budget queue.
///
/// Bundler fetches `/versions` (about 24 MB on rubygems.org) on every run, and
/// the Remote routes are reachable anonymously on a public Remote. Each fetch
/// of a cold or stale document reserves the full 128 MiB cap, so before #5973
/// eight concurrent ones held the whole shared 1 GiB budget and every other
/// format's metadata fetch queued behind them, without a bound.
///
/// * `family`: the [`MetadataBudgetFamily::RubygemsRemote`] sub-budget
///   (a quarter of the shared budget by default), so RubyGems documents can
///   never hold more of the shared budget than that share.
/// * `wait`: how long a fetch queues for its reservation before it answers
///   503 + `Retry-After`. A lone request reserves at most one cap, which the
///   share always admits, so it never sheds against its own family.
#[derive(Clone, Copy)]
struct RemoteDocumentBudget {
    shared: &'static proxy_helpers::ProxyMetadataBudget,
    family: &'static proxy_helpers::MetadataSubBudget,
    wait: std::time::Duration,
}

/// Longest a Remote document fetch queues for its share of the
/// buffered-metadata budget before shedding (#5973). Longer than the VS Code
/// gallery's 5 s, since the request it queues behind may be a cold fetch of a
/// ~24 MB `/versions` from a slow upstream.
const REMOTE_DOCUMENT_BUDGET_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

impl RemoteDocumentBudget {
    fn process() -> Self {
        Self {
            shared: proxy_helpers::proxy_metadata_budget(),
            family: proxy_helpers::metadata_sub_budget(
                proxy_helpers::MetadataBudgetFamily::RubygemsRemote,
            ),
            wait: REMOTE_DOCUMENT_BUDGET_WAIT,
        }
    }
}

/// [`proxy_remote_document`] against the given budgets.
async fn proxy_remote_document_in(
    state: &SharedState,
    repo: &RepoInfo,
    path: &str,
    max_bytes: usize,
    mode: RemoteDocumentMode<'_>,
    budget: RemoteDocumentBudget,
) -> Result<Response, Response> {
    let (Some(proxy), Some(upstream)) =
        (state.proxy_service.as_deref(), repo.upstream_url.as_deref())
    else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "Remote RubyGems repository has no upstream",
        )
            .into_response());
    };
    match proxy_helpers::proxy_fetch_capped_family_budgeted_in(
        budget.shared,
        budget.family,
        budget.wait,
        proxy,
        repo.id,
        &repo.key,
        upstream,
        path,
        max_bytes,
    )
    .await?
    {
        // `_budget_permit` stays held until the response is built, as the
        // pre-#5686 `proxy_fetch_capped_budgeted` permit did.
        proxy_helpers::CappedMetadataGet::Buffered {
            content,
            content_type,
            content_encoding,
            upstream_etag,
            stale_since,
            budget_permit: _budget_permit,
        } => Ok(match mode {
            RemoteDocumentMode::Verbatim {
                default_content_type,
            } => proxy_helpers::forward_verbatim_metadata(
                content,
                content_type,
                default_content_type,
                content_encoding,
                stale_since,
            ),
            RemoteDocumentMode::CompactIndex(request) => forward_compact_index(
                content,
                content_type,
                content_encoding,
                upstream_etag.as_deref(),
                stale_since,
                &request,
            ),
        }),
        // No streaming fallback for these documents: the same 502 the
        // buffered helper rendered for an over-cap document.
        proxy_helpers::CappedMetadataGet::OverCap => {
            Err((StatusCode::BAD_GATEWAY, "Failed to fetch from upstream").into_response())
        }
    }
}

// ---------------------------------------------------------------------------
// GET /gems/{repo_key}/versions, /names, /info/{name} — Compact Index
// ---------------------------------------------------------------------------

async fn compact_versions(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    serve_compact_index(
        &state,
        &repo_key,
        "versions",
        LARGE_METADATA_MAX_BYTES,
        &headers,
    )
    .await
}

async fn compact_names(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    serve_compact_index(
        &state,
        &repo_key,
        "names",
        LARGE_METADATA_MAX_BYTES,
        &headers,
    )
    .await
}

async fn compact_info(
    State(state): State<SharedState>,
    Path((repo_key, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    if !is_safe_path_segment(&name) {
        return Err(compact_index_not_served());
    }
    serve_compact_index(
        &state,
        &repo_key,
        &format!("info/{name}"),
        DEFAULT_METADATA_MAX_BYTES,
        &headers,
    )
    .await
}

/// Serve a Compact Index document.
///
/// * Remote: the upstream document, byte for byte. Bundler checks each
///   `info/{name}` body against the MD5 the `versions` file lists for it, so
///   neither document may be rewritten.
/// * Hosted and Virtual: 404, so Bundler falls back to the Marshal specs
///   indexes and quick gemspecs (#4272 review). Generating a conformant
///   Compact Index from local rows is separate work.
async fn serve_compact_index(
    state: &SharedState,
    repo_key: &str,
    path: &str,
    max_bytes: usize,
    headers: &HeaderMap,
) -> Result<Response, Response> {
    let repo = resolve_rubygems_repo(&state.db, repo_key).await?;
    if repo.repo_type != RepositoryType::Remote {
        return Err(compact_index_not_served());
    }
    proxy_compact_document(state, &repo, path, max_bytes, headers).await
}

fn compact_index_not_served() -> Response {
    (
        StatusCode::NOT_FOUND,
        "Compact Index is served for Remote RubyGems repositories only",
    )
        .into_response()
}

fn dependency_api_not_served() -> Response {
    (
        StatusCode::NOT_FOUND,
        "Dependency API is not served for Remote RubyGems repositories; use the Compact Index",
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Compact Index conditional requests (#5974)
// ---------------------------------------------------------------------------

/// A single `bytes=` range. Bundler sends one open-ended range per request to
/// extend its local `/versions` copy; multi-range requests are ignored and get
/// the full document rather than a synthetic multipart body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteRange {
    From(usize),
    Between(usize, usize),
    Suffix(usize),
}

fn parse_single_byte_range(value: &str) -> Option<ByteRange> {
    let spec = value.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    if start.is_empty() {
        let suffix = end.parse().ok()?;
        return (suffix > 0).then_some(ByteRange::Suffix(suffix));
    }
    let start = start.parse().ok()?;
    if end.is_empty() {
        return Some(ByteRange::From(start));
    }
    let end = end.parse().ok()?;
    (end >= start).then_some(ByteRange::Between(start, end))
}

fn resolve_byte_range(range: ByteRange, len: usize) -> Option<(usize, usize)> {
    if len == 0 {
        return None;
    }
    match range {
        ByteRange::From(start) => (start < len).then_some((start, len - 1)),
        ByteRange::Between(start, end) => (start < len).then_some((start, end.min(len - 1))),
        ByteRange::Suffix(suffix) => {
            let start = len.saturating_sub(suffix.min(len));
            Some((start, len - 1))
        }
    }
}

fn is_identity_content_encoding(content_encoding: Option<&str>) -> bool {
    content_encoding.is_none_or(|value| {
        let value = value.trim();
        value.is_empty() || value.eq_ignore_ascii_case("identity")
    })
}

fn strip_weak_prefix(etag: &str) -> &str {
    etag.strip_prefix("W/").unwrap_or(etag)
}

/// `If-None-Match` uses weak comparison (RFC 9110 §13.1.2).
fn weak_etag_eq(left: &str, right: &str) -> bool {
    strip_weak_prefix(left) == strip_weak_prefix(right)
}

fn if_none_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value == "*"
                || value
                    .split(',')
                    .any(|candidate| weak_etag_eq(candidate.trim(), etag))
        })
}

/// `If-Range` uses strong comparison: a weak validator must never authorize a
/// 206 against a document the client may have cached with different bytes.
fn if_range_matches(value: Option<&HeaderValue>, etag: &str) -> bool {
    match value {
        None => true,
        Some(value) => value
            .to_str()
            .is_ok_and(|candidate| !candidate.starts_with("W/") && candidate == etag),
    }
}

/// Bundler <= 2.4 reads the Compact Index `ETag` as the MD5 of the whole
/// document and verifies appended ranges against it. Without an upstream
/// validator there is no safe value to replay, so serve no `ETag` at all, as
/// `main` does, and disable conditional and range handling for that body.
fn compact_index_etag(upstream_etag: Option<&str>) -> Option<String> {
    upstream_etag
        .map(str::trim)
        .filter(|etag| !etag.is_empty())
        .map(str::to_string)
}

/// `Repr-Digest` over the bytes we actually serve. The proxy caches the
/// selected representation (including its content coding), so the same hash
/// stays correct for a full serve and for a 206 slice of it. RFC 9530 uses
/// byte-sequence syntax, which Bundler 2.5+ expects on the Compact Index.
/// Callers invoke it only when a body is sent, so 304 and 416 answers do not
/// hash the ~24 MB `/versions` document.
fn compact_index_repr_digest(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    format!("sha-256=:{}:", BASE64_STANDARD.encode(digest))
}

struct CompactIndexResponse {
    content: Bytes,
    content_type: String,
    content_encoding: Option<String>,
    stale_since: Option<chrono::DateTime<chrono::Utc>>,
    etag: Option<String>,
    cache_control: &'static str,
    allow_ranges: bool,
}

impl CompactIndexResponse {
    fn new(
        content: Bytes,
        content_type: Option<String>,
        content_encoding: Option<String>,
        upstream_etag: Option<&str>,
        stale_since: Option<chrono::DateTime<chrono::Utc>>,
        request: &CompactIndexRequest<'_>,
    ) -> Self {
        let etag = compact_index_etag(upstream_etag);
        let allow_ranges = request.allow_ranges
            && etag.is_some()
            && is_identity_content_encoding(content_encoding.as_deref());
        Self {
            content,
            content_type: content_type.unwrap_or_else(|| request.default_content_type.to_string()),
            content_encoding,
            stale_since,
            allow_ranges,
            etag,
            cache_control: cache_headers::negotiated_cache_control(request.headers),
        }
    }

    fn base(&self, status: StatusCode) -> axum::http::response::Builder {
        let mut builder = Response::builder()
            .status(status)
            .header(CACHE_CONTROL, self.cache_control);
        if let Some(etag) = &self.etag {
            builder = builder.header(ETAG, etag);
        }
        if self.allow_ranges {
            builder = builder.header(ACCEPT_RANGES, "bytes");
        }
        builder
    }

    fn not_modified(&self) -> Response {
        self.base(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap()
    }

    fn full(&self) -> Response {
        let mut builder = self
            .base(StatusCode::OK)
            .header("repr-digest", compact_index_repr_digest(&self.content))
            .header(CONTENT_TYPE, &self.content_type)
            .header(CONTENT_LENGTH, self.content.len().to_string());
        if let Some(encoding) = &self.content_encoding {
            builder = builder.header(CONTENT_ENCODING, encoding);
        }
        proxy_helpers::apply_stale_markers(builder, self.stale_since)
            .body(Body::from(self.content.clone()))
            .unwrap()
    }

    fn partial(&self, start: usize, end: usize) -> Response {
        let slice = self.content.slice(start..=end);
        let total = self.content.len();
        let mut builder = self
            .base(StatusCode::PARTIAL_CONTENT)
            .header("repr-digest", compact_index_repr_digest(&self.content))
            .header(CONTENT_TYPE, &self.content_type)
            .header(CONTENT_LENGTH, slice.len().to_string())
            .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total}"));
        if let Some(encoding) = &self.content_encoding {
            builder = builder.header(CONTENT_ENCODING, encoding);
        }
        proxy_helpers::apply_stale_markers(builder, self.stale_since)
            .body(Body::from(slice))
            .unwrap()
    }

    fn unsatisfiable(&self) -> Response {
        self.base(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(CONTENT_RANGE, format!("bytes */{}", self.content.len()))
            .body(Body::empty())
            .unwrap()
    }
}

/// Build a Compact Index response that reuses the cached upstream validator
/// and serves ranges of identity-encoded cached bytes. `If-None-Match` wins
/// over `Range`, `If-Range` guards the 206, and an unusable range falls back
/// to the full document rather than an error.
fn forward_compact_index(
    content: Bytes,
    content_type: Option<String>,
    content_encoding: Option<String>,
    upstream_etag: Option<&str>,
    stale_since: Option<chrono::DateTime<chrono::Utc>>,
    request: &CompactIndexRequest<'_>,
) -> Response {
    let response = CompactIndexResponse::new(
        content,
        content_type,
        content_encoding,
        upstream_etag,
        stale_since,
        request,
    );
    if response
        .etag
        .as_deref()
        .is_some_and(|etag| if_none_matches(request.headers, etag))
    {
        return response.not_modified();
    }
    if response.allow_ranges {
        let Some(etag) = response.etag.as_deref() else {
            return response.full();
        };
        let range = request
            .headers
            .get(RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_single_byte_range);
        let Some(range) = range else {
            return response.full();
        };
        if !if_range_matches(request.headers.get(IF_RANGE), etag) {
            return response.full();
        }
        return match resolve_byte_range(range, response.content.len()) {
            Some((start, end)) => response.partial(start, end),
            None => response.unsatisfiable(),
        };
    }
    response.full()
}

/// True when `segment` can be appended to an upstream URL as one path
/// segment: gem names and `{name}-{version}[-{platform}].gemspec.rz` file
/// names only use these characters.
fn is_safe_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('.')
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_safe_path_segment() {
        for ok in [
            "rexml",
            "net-http",
            "aws_sdk",
            "rexml-3.4.4.gemspec.rz",
            "Ab9",
        ] {
            assert!(is_safe_path_segment(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../versions",
            "a/b",
            "a?b",
            "a%2Fb",
            "a b",
        ] {
            assert!(!is_safe_path_segment(bad), "{bad}");
        }
    }

    #[test]
    fn test_parse_single_byte_range() {
        assert_eq!(
            parse_single_byte_range("bytes=0-9"),
            Some(ByteRange::Between(0, 9))
        );
        assert_eq!(
            parse_single_byte_range(" bytes=10- "),
            Some(ByteRange::From(10))
        );
        assert_eq!(
            parse_single_byte_range("bytes=-5"),
            Some(ByteRange::Suffix(5))
        );
        assert_eq!(parse_single_byte_range("bytes=0-1,3-4"), None);
        assert_eq!(parse_single_byte_range("bytes=5-3"), None);
        assert_eq!(parse_single_byte_range("bytes=-0"), None);
        assert_eq!(parse_single_byte_range("items=0-9"), None);
        assert_eq!(parse_single_byte_range("bytes=abc"), None);
    }

    #[test]
    fn test_resolve_byte_range() {
        assert_eq!(
            resolve_byte_range(ByteRange::Between(2, 100), 10),
            Some((2, 9))
        );
        assert_eq!(resolve_byte_range(ByteRange::From(9), 10), Some((9, 9)));
        assert_eq!(resolve_byte_range(ByteRange::From(10), 10), None);
        assert_eq!(resolve_byte_range(ByteRange::Suffix(4), 10), Some((6, 9)));
        assert_eq!(resolve_byte_range(ByteRange::Suffix(40), 10), Some((0, 9)));
        assert_eq!(resolve_byte_range(ByteRange::From(0), 0), None);
    }

    #[test]
    fn test_compact_index_validators() {
        assert_eq!(
            compact_index_etag(Some("\"upstream-v1\"")),
            Some("\"upstream-v1\"".to_string())
        );
        assert_eq!(compact_index_etag(Some("  ")), None);
        assert_eq!(compact_index_etag(None), None);
        assert_eq!(
            compact_index_repr_digest(b"abc"),
            "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:"
        );
    }

    #[tokio::test]
    async fn test_forward_compact_index_omits_validator_without_upstream_etag() {
        let fallback = crate::api::handlers::cache_headers::compute_etag(b"versions body");
        let mut headers = HeaderMap::new();
        headers.insert(IF_NONE_MATCH, HeaderValue::from_str(&fallback).unwrap());
        headers.insert(RANGE, HeaderValue::from_static("bytes=0-3"));
        headers.insert(IF_RANGE, HeaderValue::from_str(&fallback).unwrap());

        let response = forward_compact_index(
            Bytes::from_static(b"versions body"),
            None,
            None,
            None,
            None,
            &compact_request(&headers, true),
        );

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(ETAG).is_none());
        assert!(response.headers().get(ACCEPT_RANGES).is_none());
        assert_eq!(
            response_body(response).await,
            Bytes::from_static(b"versions body")
        );
    }

    #[test]
    fn test_is_identity_content_encoding() {
        assert!(is_identity_content_encoding(None));
        assert!(is_identity_content_encoding(Some(" identity ")));
        assert!(!is_identity_content_encoding(Some("gzip")));
    }

    #[tokio::test]
    async fn test_forward_compact_index_ignores_range_for_coded_body() {
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_static("bytes=0-3"));
        headers.insert(IF_RANGE, HeaderValue::from_static("\"v1\""));

        let response = forward_compact_index(
            Bytes::from_static(b"gzip bytes"),
            None,
            Some("gzip".to_string()),
            Some("\"v1\""),
            None,
            &compact_request(&headers, true),
        );

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(ACCEPT_RANGES).is_none());
        assert_eq!(
            response
                .headers()
                .get(CONTENT_ENCODING)
                .unwrap()
                .to_str()
                .unwrap(),
            "gzip"
        );
        assert_eq!(
            response_body(response).await,
            Bytes::from_static(b"gzip bytes")
        );
    }

    #[test]
    fn test_compact_index_conditional_predicates() {
        let etag = "\"v1\"";
        let mut headers = HeaderMap::new();
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("W/\"v0\", \"v1\""));
        assert!(if_none_matches(&headers, etag));
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(if_none_matches(&headers, etag));
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("\"v2\""));
        assert!(!if_none_matches(&headers, etag));

        assert!(if_range_matches(None, etag));
        assert!(if_range_matches(
            Some(&HeaderValue::from_static("\"v1\"")),
            etag
        ));
        assert!(!if_range_matches(
            Some(&HeaderValue::from_static("W/\"v1\"")),
            etag
        ));
        assert!(!if_range_matches(
            Some(&HeaderValue::from_static("\"v2\"")),
            etag
        ));
    }

    #[allow(clippy::disallowed_methods)] // STREAMING-EXEMPT: test-only bounded read of a small synthetic response body.
    async fn response_body(response: Response) -> Bytes {
        axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("buffer compact index response")
    }

    fn compact_request(headers: &HeaderMap, allow_ranges: bool) -> CompactIndexRequest<'_> {
        CompactIndexRequest {
            default_content_type: "text/plain; charset=utf-8",
            headers,
            allow_ranges,
        }
    }

    #[tokio::test]
    async fn test_forward_compact_index_answers_304_for_matching_etag() {
        let mut headers = HeaderMap::new();
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("\"v1\""));
        let response = forward_compact_index(
            Bytes::from_static(b"versions body"),
            Some("text/plain; charset=utf-8".to_string()),
            None,
            Some("\"v1\""),
            None,
            &compact_request(&headers, true),
        );

        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            response.headers().get(ETAG).unwrap().to_str().unwrap(),
            "\"v1\""
        );
        assert!(response.headers().get("repr-digest").is_none());
        assert_eq!(
            response
                .headers()
                .get(ACCEPT_RANGES)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert!(response_body(response).await.is_empty());
    }

    #[tokio::test]
    async fn test_forward_compact_index_answers_206_for_single_range() {
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_static("bytes=2-5"));
        headers.insert(IF_RANGE, HeaderValue::from_static("\"v1\""));
        let response = forward_compact_index(
            Bytes::from_static(b"0123456789"),
            None,
            None,
            Some("\"v1\""),
            None,
            &compact_request(&headers, true),
        );

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(CONTENT_RANGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(
            response
                .headers()
                .get("repr-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            compact_index_repr_digest(b"0123456789")
        );
        assert_eq!(response_body(response).await, Bytes::from_static(b"2345"));
    }

    #[tokio::test]
    async fn test_forward_compact_index_falls_back_to_full_document() {
        for (range, if_range) in [("bytes=0-1,3-4", None), ("bytes=0-1", Some("\"stale\""))] {
            let mut headers = HeaderMap::new();
            headers.insert(RANGE, HeaderValue::from_str(range).unwrap());
            if let Some(if_range) = if_range {
                headers.insert(IF_RANGE, HeaderValue::from_str(if_range).unwrap());
            }
            let response = forward_compact_index(
                Bytes::from_static(b"versions body"),
                None,
                None,
                Some("\"v1\""),
                None,
                &compact_request(&headers, true),
            );

            assert_eq!(response.status(), StatusCode::OK, "{range} {if_range:?}");
            assert_eq!(
                response_body(response).await,
                Bytes::from_static(b"versions body")
            );
        }
    }

    #[tokio::test]
    async fn test_forward_compact_index_ignores_range_when_not_allowed() {
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_static("bytes=0-3"));
        headers.insert(IF_RANGE, HeaderValue::from_static("\"v1\""));
        let response = forward_compact_index(
            Bytes::from_static(b"names body"),
            None,
            None,
            Some("\"v1\""),
            None,
            &compact_request(&headers, false),
        );

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(ACCEPT_RANGES).is_none());
        assert_eq!(
            response.headers().get(ETAG).unwrap().to_str().unwrap(),
            "\"v1\""
        );
        assert_eq!(
            response_body(response).await,
            Bytes::from_static(b"names body")
        );
    }

    #[tokio::test]
    async fn test_forward_compact_index_answers_416_for_unsatisfiable_range() {
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_static("bytes=99-"));
        let response = forward_compact_index(
            Bytes::from_static(b"short"),
            None,
            None,
            Some("\"v1\""),
            None,
            &compact_request(&headers, true),
        );

        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            response
                .headers()
                .get(CONTENT_RANGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes */5"
        );
        assert!(response.headers().get("repr-digest").is_none());
        assert!(response_body(response).await.is_empty());
    }

    #[test]
    fn test_push_artifact_path_traversal_rejected() {
        // GHSA-vcq6-8hxw-4q67: gemspec name/version had only a non-empty
        // check before being spliced into the artifact path. push_gem now
        // routes the composed path through validate_artifact_path.
        for (name, version) in [
            ("../evil", "1.0.0"),
            ("rails", "1.0/../../x"),
            ("%2e%2e", "1.0.0"),
        ] {
            let filename = format!("{}-{}.gem", name, version);
            let path = format!("{}/{}/{}", name, version, filename);
            assert!(
                crate::services::upload_service::validate_artifact_path(&path).is_err(),
                "composed path from gem {name:?}@{version:?} must be rejected"
            );
        }
        let ok = format!("{}/{}/{}", "rails", "7.0.8", "rails-7.0.8.gem");
        assert!(crate::services::upload_service::validate_artifact_path(&ok).is_ok());
    }

    // -----------------------------------------------------------------------
    // extract_credentials
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // gzip_compress
    // -----------------------------------------------------------------------

    #[test]
    fn test_gzip_compress_empty() {
        let result = gzip_compress(b"");
        assert!(result.is_ok());
        assert!(!result.unwrap().is_empty()); // gzip header exists even for empty
    }

    #[test]
    fn test_gzip_compress_data() {
        let data = b"hello world, this is some test data for gzip compression";
        let result = gzip_compress(data);
        assert!(result.is_ok());
        let compressed = result.unwrap();
        // Compressed data should start with gzip magic bytes
        assert!(compressed.len() >= 2);
        assert_eq!(compressed[0], 0x1f);
        assert_eq!(compressed[1], 0x8b);
    }

    #[test]
    fn test_gzip_compress_roundtrip() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let original = b"RubyGems spec data [\"rails\", \"7.0.0\", \"ruby\"]";
        let compressed = gzip_compress(original).unwrap();

        let mut decoder = GzDecoder::new(&compressed[..]);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed).unwrap();
        assert_eq!(decompressed, original);
    }

    // -----------------------------------------------------------------------
    // spec_index_coordinates — advertise coordinates the download route can
    // resolve for both native and bare-path (generic) uploads (#2754).
    // -----------------------------------------------------------------------

    #[test]
    fn test_spec_index_coordinates_native_path_is_byte_identical() {
        // Native push path: `{name}/{version}/{name}-{version}.gem`.
        let (name, version) = spec_index_coordinates(
            "rails/7.0.8/rails-7.0.8.gem",
            "rails".to_string(),
            "7.0.8".to_string(),
        );
        assert_eq!(name, "rails");
        assert_eq!(version, "7.0.8");
    }

    #[test]
    fn test_spec_index_coordinates_bare_path_uses_filename() {
        // Bare-path generic upload: stored `name` is the whole basename and
        // `version` is the `sha256-<prefix>` fallback. The advertised
        // coordinates must come from the filename so `gem install` reconstructs
        // `rails-7.0.8.gem` (which the suffix route serves).
        let (name, version) = spec_index_coordinates(
            "rails-7.0.8.gem",
            "rails-7.0.8.gem".to_string(),
            "sha256-abcdef012345".to_string(),
        );
        assert_eq!(name, "rails");
        assert_eq!(version, "7.0.8");
        assert_ne!(version, "sha256-abcdef012345");
    }

    #[test]
    fn test_spec_index_coordinates_non_gem_basename_falls_back() {
        let (name, version) = spec_index_coordinates(
            "archive.tar.gz",
            "archive.tar.gz".to_string(),
            "sha256-deadbeef".to_string(),
        );
        assert_eq!(name, "archive.tar.gz");
        assert_eq!(version, "sha256-deadbeef");
    }

    #[test]
    fn test_release_comparison_uses_ruby_numeric_segments() {
        for invalid in ["", "9_000", "1..2", ".1", "1.", "1.2.rc1", "1.2-1"] {
            assert!(!is_release(invalid), "{invalid}");
        }
        assert!(is_release("0"));
        assert!(is_release("1.02.0.0"));
        assert!(compare_releases("10.0.0", "9.9.9").is_gt());
        assert!(compare_releases("1.2", "1.02.0.0").is_eq());
        assert!(compare_releases("1.2.0.1", "1.2").is_gt());
        assert!(compare_releases("1.10000000000000000000000000", "1.99999999999999999999").is_gt());
    }

    #[test]
    fn test_gem_download_uri_native_path_is_byte_identical() {
        // Native push: basename already equals `{name}-{version}.gem`.
        assert_eq!(
            gem_download_uri("rg", "rails/7.0.8/rails-7.0.8.gem", "rails", "7.0.8"),
            "/gems/rg/gems/rails-7.0.8.gem"
        );
    }

    #[test]
    fn test_gem_download_uri_bare_path_advertises_stored_basename() {
        // Generic upload stored at a bare/arbitrary path: the advertised
        // gem_uri must carry the real basename so the suffix download route
        // (with #2587 exact-path fallback) resolves it — not the reconstructed
        // `{name}-{version}.gem` that would 404.
        assert_eq!(
            gem_download_uri("rg", "blob.gem", "rails", "7.0.8"),
            "/gems/rg/gems/blob.gem"
        );
        assert_eq!(
            gem_download_uri("rg", "uploads/x/pkg.gem", "rails", "7.0.8"),
            "/gems/rg/gems/pkg.gem"
        );
    }

    // -----------------------------------------------------------------------
    // DependencyQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_dependency_query_empty() {
        let q: DependencyQuery = serde_json::from_str(r#"{}"#).unwrap();
        assert!(q.gems.is_none());
    }

    #[test]
    fn test_dependency_query_with_gems() {
        let q: DependencyQuery = serde_json::from_str(r#"{"gems":"rails,sinatra,rack"}"#).unwrap();
        assert_eq!(q.gems, Some("rails,sinatra,rack".to_string()));
    }

    // -----------------------------------------------------------------------
    // Gem name parsing (strip .json suffix)
    // -----------------------------------------------------------------------

    #[test]
    fn test_gem_name_strip_json() {
        let name = "rails.json";
        let gem_name = name.strip_suffix(".json").unwrap_or(name);
        assert_eq!(gem_name, "rails");
    }

    #[test]
    fn test_gem_name_no_json() {
        let name = "rails";
        let gem_name = name.strip_suffix(".json").unwrap_or(name);
        assert_eq!(gem_name, "rails");
    }

    // -----------------------------------------------------------------------
    // Gem filename construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_gem_filename_no_platform() {
        let gem_name = "rails";
        let gem_version = "7.0.0";
        let platform: Option<String> = None;
        let filename = if let Some(ref p) = platform {
            format!("{}-{}-{}.gem", gem_name, gem_version, p)
        } else {
            format!("{}-{}.gem", gem_name, gem_version)
        };
        assert_eq!(filename, "rails-7.0.0.gem");
    }

    #[test]
    fn test_gem_filename_with_platform() {
        let gem_name = "nokogiri";
        let gem_version = "1.16.0";
        let platform = Some("x86_64-linux".to_string());
        let filename = if let Some(ref p) = platform {
            format!("{}-{}-{}.gem", gem_name, gem_version, p)
        } else {
            format!("{}-{}.gem", gem_name, gem_version)
        };
        assert_eq!(filename, "nokogiri-1.16.0-x86_64-linux.gem");
    }

    // -----------------------------------------------------------------------
    // Artifact path and storage key
    // -----------------------------------------------------------------------

    #[test]
    fn test_rubygems_artifact_path() {
        let gem_name = "sinatra";
        let gem_version = "3.0.0";
        let filename = format!("{}-{}.gem", gem_name, gem_version);
        let artifact_path = format!("{}/{}/{}", gem_name, gem_version, filename);
        assert_eq!(artifact_path, "sinatra/3.0.0/sinatra-3.0.0.gem");
    }

    #[test]
    fn test_rubygems_storage_key() {
        let gem_name = "sinatra";
        let gem_version = "3.0.0";
        let filename = format!("{}-{}.gem", gem_name, gem_version);
        let storage_key = format!("rubygems/{}/{}/{}", gem_name, gem_version, filename);
        assert_eq!(storage_key, "rubygems/sinatra/3.0.0/sinatra-3.0.0.gem");
    }

    // -----------------------------------------------------------------------
    // RepoInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_info_construction() {
        let id = uuid::Uuid::new_v4();
        let info = RepoInfo {
            id,
            key: String::new(),
            storage_path: "/data/rubygems".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: Some("https://rubygems.org".to_string()),
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(info.id, id);
        assert_eq!(info.repo_type, "hosted");
        assert_eq!(info.upstream_url, Some("https://rubygems.org".to_string()));
    }

    // -----------------------------------------------------------------------
    // SHA256
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256() {
        let data = b"gem file content";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let checksum = format!("{:x}", hasher.finalize());
        assert_eq!(checksum.len(), 64);
    }

    // -----------------------------------------------------------------------
    // Gem URI format
    // -----------------------------------------------------------------------

    #[test]
    fn test_gem_uri() {
        let repo_key = "gems-hosted";
        let gem_filename = "rails-7.0.0.gem";
        let gem_uri = format!("/gems/{}/gems/{}", repo_key, gem_filename);
        assert_eq!(gem_uri, "/gems/gems-hosted/gems/rails-7.0.0.gem");
    }

    // -----------------------------------------------------------------------
    // Dependency parsing logic
    // -----------------------------------------------------------------------

    #[test]
    fn test_dependency_gem_names_parsing() {
        let gems_str = "rails,sinatra,rack";
        let gem_names: Vec<&str> = gems_str
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(gem_names, vec!["rails", "sinatra", "rack"]);
    }

    #[test]
    fn test_dependency_gem_names_empty() {
        let gems_str = "";
        let gem_names: Vec<&str> = gems_str
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert!(gem_names.is_empty());
    }

    #[test]
    fn test_dependency_gem_names_with_spaces() {
        let gems_str = " rails , sinatra , rack ";
        let gem_names: Vec<&str> = gems_str
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(gem_names, vec!["rails", "sinatra", "rack"]);
    }

    // -----------------------------------------------------------------------
    // Filename trimming (download_gem path)
    // -----------------------------------------------------------------------

    #[test]
    fn test_filename_trim_leading_slash() {
        let gem_file = "/rails-7.0.0.gem";
        let filename = gem_file.trim_start_matches('/');
        assert_eq!(filename, "rails-7.0.0.gem");
    }

    #[test]
    fn test_filename_no_leading_slash() {
        let gem_file = "rails-7.0.0.gem";
        let filename = gem_file.trim_start_matches('/');
        assert_eq!(filename, "rails-7.0.0.gem");
    }

    // -----------------------------------------------------------------------
    // Specs format
    // -----------------------------------------------------------------------

    /// The specs index response must be a *gzipped Ruby Marshal 4.8* stream
    /// (leading `\x04\x08`), not gzipped JSON. A real `gem`/`bundler` client
    /// hard-fails on the JSON form with `Unsupported marshal version 91.91`
    /// (`91.91` == the ASCII `[[` of a JSON array).
    #[test]
    fn test_specs_response_is_gzipped_marshal_not_json() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let specs = [("rails", "7.0.0", "ruby"), ("sinatra", "3.0.0", "ruby")];
        let resp = marshal_gzip_response(&specs).expect("build specs response");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap(),
            "application/gzip"
        );

        // Reconstruct the exact gzip payload the handler emitted (it is
        // `gzip_compress(marshal_specs_index(tuples))`) and verify the
        // decompressed bytes are Marshal 4.8, NOT JSON. Body extraction goes
        // through the same two functions, so this proves the wire format
        // without buffering the response body.
        let marshal_bytes = crate::formats::rubygems::marshal_specs_index(&specs);
        let compressed = gzip_compress(&marshal_bytes).unwrap();
        assert_eq!(
            &compressed[0..2],
            &[0x1f, 0x8b],
            "outer wrapper must be gzip"
        );

        let mut decoder = GzDecoder::new(&compressed[..]);
        let mut marshal = Vec::new();
        decoder.read_to_end(&mut marshal).unwrap();

        // The decompressed payload is a Marshal 4.8 stream, NOT JSON.
        assert_eq!(
            &marshal[0..2],
            &[0x04, 0x08],
            "decompressed specs must be Marshal 4.8, got {:02x?}",
            &marshal[0..2.min(marshal.len())]
        );
        assert_ne!(&marshal[0..2], b"[[", "must not be a JSON array");

        // Byte-exact to Ruby's `Marshal.dump` of the same tuples.
        let expected = crate::formats::rubygems::marshal_specs_index::<String>(&[
            ("rails".into(), "7.0.0".into(), "ruby".into()),
            ("sinatra".into(), "3.0.0".into(), "ruby".into()),
        ]);
        assert_eq!(marshal, expected);
    }

    /// Real `specs.4.8.gz` written by Ruby 3.3 (see
    /// `tests/fixtures/rubygems-specs-ruby33.rb`): rake 13.2.1 (ruby + java),
    /// rake 13.0.0, rails 7.1.0, nokogiri 1.16.0 (x86_64-linux), private-gem
    /// 9.9.9. Its repeated objects are Marshal `@` links.
    pub(super) const RUBY_SPECS_GZ: &[u8] =
        include_bytes!("../../../tests/fixtures/rubygems-specs-ruby33.4.8.gz");

    fn entry(n: &str, v: &str, p: &str) -> SpecEntry {
        (n.into(), v.into(), p.into())
    }

    fn names_versions(entries: &[SpecEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|(n, v, p)| format!("{n} {v} {p}"))
            .collect()
    }

    #[test]
    fn test_decode_upstream_specs_gzip_marshal_4280() {
        // The body rubygems.org serves: gzipped Marshal. The pre-#4280 merge
        // JSON-parsed it, failed, and dropped the member.
        let got = decode_upstream_specs(RUBY_SPECS_GZ).expect("decodes gzip Marshal");
        assert_eq!(got.len(), 6);
        assert_eq!(&*got[1].2, "java");
        assert_eq!(&*got[5].0, "private-gem");

        // Already-gunzipped Marshal decodes the same.
        use std::io::Read;
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(RUBY_SPECS_GZ)
            .read_to_end(&mut raw)
            .unwrap();
        assert_eq!(
            names_versions(&decode_upstream_specs(&raw).unwrap()),
            names_versions(&got)
        );
    }

    #[test]
    fn test_decode_upstream_specs_rejects_json_and_corrupt_gzip() {
        let json_gz = gzip_compress(br#"[["rake","13.2.1","ruby"]]"#).unwrap();
        let err = decode_upstream_specs(&json_gz).unwrap_err();
        assert!(err.contains("not a Ruby Marshal 4.8"), "{err}");

        let mut corrupt = RUBY_SPECS_GZ.to_vec();
        corrupt.truncate(20);
        let err = decode_upstream_specs(&corrupt).unwrap_err();
        assert!(err.contains("gzip decode failed"), "{err}");
    }

    #[test]
    fn test_specs_merge_hosted_name_wins_over_every_remote_1221() {
        // Hosted lists private-gem 1.0.0 and also owns `Shadowed` at a version
        // this index does not carry (e.g. a release absent from the
        // prerelease index); neither may come from upstream, in any case.
        let owned: std::collections::HashSet<String> =
            ["private-gem".to_string(), "shadowed".to_string()].into();
        let mut merge = SpecsMerge::new(vec![entry("private-gem", "1.0.0", "ruby")], owned);
        merge.add_remote(vec![
            entry("Private-Gem", "9.9.9", "ruby"),
            entry("shadowed", "2.0.0.rc1", "ruby"),
            entry("rake", "13.2.1", "ruby"),
            entry("rake", "13.2.1", "java"),
        ]);
        merge.add_remote(vec![
            entry("rake", "99.0.0", "ruby"),
            entry("only-in-second", "1.0.0", "ruby"),
        ]);
        assert_eq!(
            names_versions(&merge.entries),
            vec![
                "private-gem 1.0.0 ruby",
                "rake 13.2.1 ruby",
                "rake 13.2.1 java",
                "only-in-second 1.0.0 ruby",
            ],
            "hosted owns its names; the first remote listing a name supplies all of \
             its versions and platforms; later remotes only add new names"
        );
    }

    #[test]
    fn test_virtual_member_failure_is_502_naming_member_4192() {
        let err = virtual_member_failure("rg-remote", "specs.4.8.gz", "boom");
        let resp = err.to_response();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(err.message.contains("'rg-remote'"), "{}", err.message);
    }

    #[test]
    fn test_index_bytes_response_content_type() {
        let resp = index_bytes_response(Bytes::from_static(b"x"), None);
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/gzip");
        assert_eq!(resp.headers()[CONTENT_LENGTH], "1");
        let resp = index_bytes_response(Bytes::from_static(b"x"), Some("application/octet-stream"));
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/octet-stream");
    }

    // -----------------------------------------------------------------------
    // DB-backed router tests for the proxy_helpers-call paths.
    // -----------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;

    pub(super) fn decode_body(body: &[u8]) -> Vec<String> {
        super::decode_upstream_specs(body)
            .expect("served index is gzipped Marshal")
            .iter()
            .map(|(n, v, p)| format!("{n} {v} {p}"))
            .collect()
    }

    /// #3500: quick spec names containing backslashes, hyphens, and percent
    /// signs must match their literal coordinates.
    #[tokio::test]
    async fn test_find_local_quick_spec_matches_a_name_containing_a_backslash_3500() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let repo = f.repo_info("local", None);
        for (name, version) in [
            (r"foo\bar", "1.0"),
            ("foo", "1.0"),
            ("foo-bar", "1.0"),
            ("pct%gem", "1.0"),
        ] {
            tdh::seed_artifact(
                &f.state,
                &f.pool,
                &repo,
                &format!("gems/{name}-{version}.gem"),
                &format!("gems/{name}-{version}.gem"),
                name,
                version,
                "application/octet-stream",
                bytes::Bytes::from_static(b"gem"),
                f.user_id,
            )
            .await;
        }

        let backslash = super::find_local_quick_spec(&f.pool, f.repo_id, r"foo\bar-1.0").await;
        let hyphenated = super::find_local_quick_spec(&f.pool, f.repo_id, "foo-bar-1.0").await;
        let plain = super::find_local_quick_spec(&f.pool, f.repo_id, "foo-1.0").await;
        let percent = super::find_local_quick_spec(&f.pool, f.repo_id, "pct%gem-1.0").await;
        let widened = super::find_local_quick_spec(&f.pool, f.repo_id, "pctZZgem-1.0").await;
        let absent = super::find_local_quick_spec(&f.pool, f.repo_id, "nosuchgem-9.9").await;
        f.teardown().await;

        assert_eq!(
            backslash
                .expect("lookup must not error")
                .map(|spec| (spec.name, spec.version)),
            Some((r"foo\bar".to_string(), "1.0".to_string())),
            "a stored gem name containing a backslash must match its own request"
        );
        assert_eq!(
            hyphenated
                .expect("lookup must not error")
                .map(|spec| (spec.name, spec.version)),
            Some(("foo-bar".to_string(), "1.0".to_string())),
            "control: the hyphenated-name disambiguation this helper exists \
             for must still pick `foo-bar` over `foo`"
        );
        assert_eq!(
            plain
                .expect("lookup must not error")
                .map(|spec| (spec.name, spec.version)),
            Some(("foo".to_string(), "1.0".to_string())),
            "control: an ordinary gem must still resolve"
        );
        assert_eq!(
            percent
                .expect("lookup must not error")
                .map(|spec| (spec.name, spec.version)),
            Some(("pct%gem".to_string(), "1.0".to_string())),
            "a percent sign in a stored name matches itself"
        );
        assert!(
            widened.expect("lookup must not error").is_none(),
            "a percent sign in a stored name matches literally"
        );
        assert!(
            absent.expect("lookup must not error").is_none(),
            "a request for a gem that does not exist must stay a miss"
        );
    }

    #[tokio::test]
    async fn test_rubygems_download_404_when_missing() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/gems/missing-1.0.0.gem", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        f.teardown().await;
    }

    #[tokio::test]
    async fn test_rubygems_download_serves_local() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let repo = f.repo_info("local", None);
        tdh::seed_artifact(
            &f.state,
            &f.pool,
            &repo,
            "rubygems/rails/7.0.0/rails-7.0.0.gem",
            "rails/7.0.0/rails-7.0.0.gem",
            "rails",
            "7.0.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"gem-data"),
            f.user_id,
        )
        .await;

        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/gems/rails-7.0.0.gem", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"gem-data");
        f.teardown().await;
    }

    /// End-to-end for the Marshal 4.8 index + quick gemspec against a seeded
    /// gem: `specs.4.8.gz` decompresses to a Marshal stream carrying the gem,
    /// and `quick/Marshal.4.8/<full_name>.gemspec.rz` inflates (zlib) to a
    /// `Gem::Specification` Marshal object.
    #[tokio::test]
    async fn test_rubygems_specs_and_quick_spec_marshal() {
        use flate2::read::{GzDecoder, ZlibDecoder};
        use std::io::Read;

        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let repo = f.repo_info("local", None);
        tdh::seed_artifact(
            &f.state,
            &f.pool,
            &repo,
            "rubygems/rails/7.0.0/rails-7.0.0.gem",
            "rails/7.0.0/rails-7.0.0.gem",
            "rails",
            "7.0.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"gem-data"),
            f.user_id,
        )
        .await;

        // specs.4.8.gz -> gzip -> Marshal 4.8 (not JSON) carrying "rails".
        let app = f.router_anon(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/specs.4.8.gz", f.repo_key))).await;
        assert_eq!(status, StatusCode::OK);
        let mut specs = Vec::new();
        GzDecoder::new(&body[..])
            .read_to_end(&mut specs)
            .expect("gunzip specs");
        assert_eq!(&specs[0..2], &[0x04, 0x08], "specs must be Marshal 4.8");
        assert_ne!(&specs[0..2], b"[[", "specs must not be JSON");
        assert!(specs.windows(5).any(|w| w == b"rails"));

        // quick/Marshal.4.8/rails-7.0.0.gemspec.rz -> zlib -> Marshal 4.8 spec.
        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/quick/Marshal.4.8/rails-7.0.0.gemspec.rz",
                f.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut spec = Vec::new();
        ZlibDecoder::new(&body[..])
            .read_to_end(&mut spec)
            .expect("inflate quick spec");
        assert_eq!(
            &spec[0..3],
            &[0x04, 0x08, b'u'],
            "quick spec is a Marshal userdef"
        );
        assert!(spec.windows(18).any(|w| w == b"Gem::Specification"));

        // A missing gemspec 404s rather than serving a bogus spec.
        let app = f.router_anon(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/quick/Marshal.4.8/nope-9.9.9.gemspec.rz",
                f.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        f.teardown().await;
    }

    #[tokio::test]
    async fn test_hosted_rubygems_metadata_platforms_and_latest_release() {
        use flate2::read::ZlibDecoder;
        use std::io::Read;

        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let demo = "platform-demo";
        for (version, platform, author) in [
            ("10.1.0", "arm64-darwin", "New Darwin Author"),
            ("10.0.0", "arm64-darwin", "Darwin Author"),
            ("10.0.0", "x86_64-linux", "Linux Author"),
            ("9.9.0", "x86_64-linux", "Older Author"),
            ("11.0.0.rc1", "x86_64-linux", "Preview Author"),
            ("9_000", "x86_64-linux", "Malformed Author"),
        ] {
            let yaml = format!(
                r#"--- !ruby/object:Gem::Specification
name: {demo}
version: !ruby/object:Gem::Version
  version: {version}
platform: {platform}
authors: [{author}]
email: ["demo@example.test", "support@example.test"]
licenses: [MIT]
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '3.4'
"#
            );
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{}/api/v1/gems", f.repo_key))
                .body(Body::from(build_gem_with_yaml(&yaml)))
                .unwrap();
            let (status, body) = tdh::send(f.router_with_auth(super::router()), request).await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        }

        let get = |path: &str| {
            tdh::send(
                f.router_anon(super::router()),
                tdh::get(format!("/{}/{path}", f.repo_key)),
            )
        };
        let (status, body) = get("specs.4.8.gz").await;
        assert_eq!(status, StatusCode::OK);
        let mut releases = decode_body(&body);
        releases.sort();
        assert_eq!(
            releases,
            [
                "platform-demo 10.0.0 arm64-darwin",
                "platform-demo 10.0.0 x86_64-linux",
                "platform-demo 10.1.0 arm64-darwin",
                "platform-demo 9.9.0 x86_64-linux",
            ]
        );
        let (status, body) = get("latest_specs.4.8.gz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            decode_body(&body),
            [
                "platform-demo 10.1.0 arm64-darwin",
                "platform-demo 10.0.0 x86_64-linux",
            ]
        );
        let (status, body) = get("prerelease_specs.4.8.gz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            decode_body(&body),
            ["platform-demo 11.0.0.rc1 x86_64-linux"]
        );

        let (status, body) = get("api/v1/gems/platform-demo.json").await;
        assert_eq!(status, StatusCode::OK);
        let info: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(info["version"], "10.1.0");
        assert_eq!(info["platform"], "arm64-darwin");

        for path in [
            "api/v1/versions/platform-demo.json",
            "api/v1/dependencies?gems=platform-demo",
        ] {
            let (status, body) = get(path).await;
            assert_eq!(status, StatusCode::OK);
            let entries: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
            let mut platforms: Vec<_> = entries
                .iter()
                .filter(|entry| entry["number"] == "10.0.0")
                .map(|entry| entry["platform"].as_str().unwrap())
                .collect();
            platforms.sort_unstable();
            assert_eq!(platforms, ["arm64-darwin", "x86_64-linux"]);
        }

        let (status, body) =
            get("quick/Marshal.4.8/platform-demo-10.0.0-x86_64-linux.gemspec.rz").await;
        assert_eq!(status, StatusCode::OK);
        let mut marshal = Vec::new();
        ZlibDecoder::new(&body[..])
            .read_to_end(&mut marshal)
            .unwrap();
        let contains = |s: &str| marshal.windows(s.len()).any(|part| part == s.as_bytes());
        for expected in [
            "Linux Author",
            "x86_64-linux",
            "3.4",
            "MIT",
            "support@example.test",
        ] {
            assert!(contains(expected), "quick gemspec dropped {expected}");
        }
        assert!(!contains("Darwin Author"));
        for path in [
            "quick/Marshal.4.8/platform-demo-10.0.0.gemspec.rz",
            "quick/Marshal.4.8/platform-demo-10.0.0-java.gemspec.rz",
        ] {
            let (status, _) = get(path).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        f.teardown().await;
    }

    /// A gem with prereleases only is still found, as its newest upload; a
    /// release then takes over, also when it is the lower version.
    #[tokio::test]
    async fn test_gem_info_falls_back_to_the_newest_prerelease_7718() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        for (version, expected) in [
            ("2.0.0.rc1", "2.0.0.rc1"),
            ("2.0.0.rc2", "2.0.0.rc2"),
            ("1.0.0", "1.0.0"),
            ("2.0.0.rc3", "1.0.0"),
        ] {
            let yaml = format!(
                "--- !ruby/object:Gem::Specification\nname: pre-demo\n\
                 version: !ruby/object:Gem::Version\n  version: {version}\nplatform: ruby\n"
            );
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{}/api/v1/gems", f.repo_key))
                .body(Body::from(build_gem_with_yaml(&yaml)))
                .unwrap();
            let (status, body) = tdh::send(f.router_with_auth(super::router()), request).await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

            let (status, body) = tdh::send(
                f.router_anon(super::router()),
                tdh::get(format!("/{}/api/v1/gems/pre-demo.json", f.repo_key)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "after pushing {version}");
            let info: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(info["version"], expected, "after pushing {version}");
        }
        f.teardown().await;
    }

    /// #2754: a bare-path generic upload (path == filename, `name` == whole
    /// basename, `version` == `sha256-<prefix>` fallback) must appear in the
    /// spec index with the coordinates `gem install` reconstructs the
    /// *resolvable* `{name}-{version}.gem` download from — not the raw sha256
    /// fallback (which yields `rails-7.0.8.gem-sha256-….gem` → 404). Fails on
    /// `main`.
    #[tokio::test]
    async fn test_rubygems_specs_coords_resolve_for_bare_path_generic_upload() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let repo = f.repo_info("local", None);
        tdh::seed_artifact(
            &f.state,
            &f.pool,
            &repo,
            "rubygems/rails-7.0.8.gem",
            "rails-7.0.8.gem",
            "rails-7.0.8.gem",
            "sha256-abcdef012345",
            "application/octet-stream",
            bytes::Bytes::from_static(b"gem-data"),
            f.user_id,
        )
        .await;

        let app = f.router_anon(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/specs.4.8.gz", f.repo_key))).await;
        assert_eq!(status, StatusCode::OK);
        let mut specs = Vec::new();
        GzDecoder::new(&body[..])
            .read_to_end(&mut specs)
            .expect("gunzip specs");
        assert!(
            specs.windows(5).any(|w| w == b"rails"),
            "specs must advertise the gem name"
        );
        assert!(
            specs.windows(5).any(|w| w == b"7.0.8"),
            "specs must advertise the resolvable version"
        );
        assert!(
            !specs.windows(20).any(|w| w == b"sha256-abcdef012345"),
            "specs still advertise the unresolvable sha256 fallback version"
        );
        f.teardown().await;
    }

    #[tokio::test]
    async fn test_rubygems_gem_info_404_when_missing() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/api/v1/gems/missing", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        f.teardown().await;
    }

    #[tokio::test]
    async fn test_rubygems_push_unauthenticated_401() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/v1/gems", f.repo_key))
            .body(axum::body::Body::from("data"))
            .unwrap();
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        f.teardown().await;
    }

    /// #4725: a `gem push` to a hosted repository must queue a push sync task
    /// for a subscribed push peer, and a push that arrives as peer replication
    /// must not be fanned back out. Fails on `main` (nothing queued).
    #[tokio::test]
    async fn gem_push_queues_push_sync_task_4725() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&f.pool, f.repo_id, "rubygems").await;

        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/v1/gems", f.repo_key))
            .body(axum::body::Body::from(build_test_gem("repl-gem", "1.0.0")))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "gem push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // A replicated push (as the sync worker sends it) stores the gem but
        // must not queue another task.
        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/v1/gems", f.repo_key))
            .header("x-artifact-keeper-replication", "true")
            .body(axum::body::Body::from(build_test_gem("repl-gem", "2.0.0")))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "replicated gem push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let queued = tdh::queued_push_paths(&f.pool, peer_id, f.repo_id).await;
        tdh::delete_push_peer(&f.pool, peer_id).await;
        f.teardown().await;
        assert_eq!(
            queued,
            vec!["repl-gem/1.0.0/repl-gem-1.0.0.gem".to_string()],
            "only the client push queues a push task; the replicated one must not"
        );
    }

    /// A minimal `.gem`: a plain tar carrying a gzip'd gemspec-YAML `metadata.gz`.
    fn build_test_gem(name: &str, version: &str) -> Vec<u8> {
        let yaml =
            format!("--- !ruby/object:Gem::Specification\nname: {name}\nversion: {version}\n");
        build_gem_with_yaml(&yaml)
    }

    fn build_gem_with_yaml(yaml: &str) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, yaml.as_bytes()).unwrap();
        let metadata_gz = gz.finish().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("metadata.gz").unwrap();
        header.set_size(metadata_gz.len() as u64);
        header.set_cksum();
        builder.append(&header, &metadata_gz[..]).unwrap();
        builder.into_inner().unwrap()
    }

    /// GHSA-2f3m-rx6c-qp6f: a trashed gem version is not pushed again with
    /// other bytes, and the refused push leaves the trashed object untouched.
    #[tokio::test]
    async fn push_of_trashed_gem_with_different_bytes_is_refused() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let original = build_test_gem("trashed_gem", "1.0.0");
        // The same gem with one more end-of-archive block: other bytes.
        let swapped = [original.as_slice(), &[0u8; 512]].concat();
        let key = f.repo_key.clone();
        let outcome = tdh::republish_over_trashed_release(
            &f,
            super::router,
            &|body| {
                tdh::post(
                    format!("/{key}/api/v1/gems"),
                    "application/octet-stream",
                    Bytes::copy_from_slice(body),
                )
            },
            &original,
            &swapped,
        )
        .await;
        f.teardown().await;
        outcome.assert_refused_untouched();
    }

    /// #5662: the same gem version pushes into two RubyGems repositories on a
    /// shared cloud namespace (on main the second answered 409).
    #[tokio::test]
    async fn same_gem_pushes_to_two_cloud_repositories_5662() {
        let gem = build_test_gem("shared5662", "1.0.0");
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "rubygems",
            key_prefix: "rubygems",
            router: super::router,
            publish: &|key| {
                vec![tdh::post(
                    format!("/{key}/api/v1/gems"),
                    "application/octet-stream",
                    Bytes::from(gem.clone()),
                )]
            },
            download: &|key| tdh::get(format!("/{key}/gems/shared5662-1.0.0.gem")),
            expected: &gem,
        })
        .await;
    }

    /// #4645: a pushed gem whose NAME contains a hyphen-digit segment
    /// (`qa-gem-2`) must be advertised in the spec indices under the name and
    /// version from its own gemspec, not re-split from the stored filename at
    /// the first hyphen-digit boundary (`qa-gem` / `2-1.0.0`). Fails on `main`.
    #[tokio::test]
    async fn test_rubygems_push_hyphen_digit_name_indexed_correctly_4645() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/v1/gems", f.repo_key))
            .body(axum::body::Body::from(build_test_gem("qa-gem-2", "1.0.0")))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "gem push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let want = crate::formats::rubygems::marshal_specs_index(&[("qa-gem-2", "1.0.0", "ruby")]);
        for index in ["specs.4.8.gz", "latest_specs.4.8.gz"] {
            let app = f.router_anon(super::router());
            let (status, body) =
                tdh::send(app, tdh::get(format!("/{}/{}", f.repo_key, index))).await;
            assert_eq!(status, StatusCode::OK, "{index}");
            let mut specs = Vec::new();
            GzDecoder::new(&body[..])
                .read_to_end(&mut specs)
                .expect("gunzip specs");
            assert_eq!(
                specs, want,
                "{index} must advertise [qa-gem-2, 1.0.0, ruby]"
            );
        }

        // The download filename a client reconstructs from those coordinates
        // resolves.
        let app = f.router_anon(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/gems/qa-gem-2-1.0.0.gem", f.repo_key)),
        )
        .await;
        f.teardown().await;
        assert_eq!(status, StatusCode::OK);
    }

    /// #2561: an authenticated gem push decodes the gemspec through the
    /// permit-scoped decode (uncontended) and stores the gem.
    #[tokio::test]
    async fn test_rubygems_push_gem_succeeds_2561() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let gem = build_test_gem("pushgem", "1.0.0");

        let mut events = f.state.event_bus.subscribe();
        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/v1/gems", f.repo_key))
            .body(axum::body::Body::from(gem))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "gem push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
        // #3939: the push registers its catalog row and fires exactly one
        // artifact.uploaded (it used to fire none).
        tdh::assert_one_artifact_uploaded(&mut events, &f.pool, f.repo_id, "pushgem", "1.0.0")
            .await;
        let row = tdh::catalog_row(&f.pool, f.repo_id, "pushgem").await;
        f.teardown().await;
        assert!(row.is_some(), "a gem push must write a packages row");
    }

    /// #6230: a gem push whose repository's ingest bucket is full waits for a
    /// permit instead of shedding 503 at once, and succeeds once one frees.
    #[tokio::test]
    async fn test_rubygems_push_waits_for_ingest_permit_6230() {
        let Some(f) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let gem = build_test_gem("queuedgem", "1.0.0");
        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/v1/gems", f.repo_key))
            .body(axum::body::Body::from(gem))
            .unwrap();
        let ((status, body), queued) =
            crate::util::bounded_archive::test_support::run_queued_behind_full_tenant(
                crate::util::bounded_archive::TenantKey::Repo(f.repo_id),
                tdh::send(app, req),
            )
            .await;
        f.teardown().await;
        assert!(queued, "the push must have waited for a permit");
        assert!(
            status.is_success(),
            "a queued gem push must succeed once a permit frees: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod db_cov_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // Exercises the DB-query happy paths so the sweep's db_err/db_status
    // call-site lines are covered by cargo llvm-cov --lib (#2083).
    #[tokio::test]
    async fn test_rubygems_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/api/v1/gems/name"),
            format!("/{k}/api/v1/versions/name"),
            format!("/{k}/api/v1/dependencies?gems=name"),
            format!("/{k}/specs.4.8.gz"),
            format!("/{k}/latest_specs.4.8.gz"),
            format!("/{k}/prerelease_specs.4.8.gz"),
            format!("/{k}/quick/Marshal.4.8/name-1.0.0.gemspec.rz"),
            format!("/{k}/gems/name-1.0.0.gem"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }

    use super::tests::{decode_body, RUBY_SPECS_GZ};

    /// Mount `body` with `status` on every specs index path of `server`.
    async fn mount_specs(server: &wiremock::MockServer, status: u16, body: &[u8]) {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path_regex(r"^/(latest_|prerelease_)?specs\.4\.8\.gz$"))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_bytes(body.to_vec())
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(server)
            .await;
    }

    async fn drop_repos(pool: &sqlx::PgPool, ids: &[uuid::Uuid]) {
        for id in ids {
            let _ = sqlx::query(
                "DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1 OR member_repo_id = $1",
            )
            .bind(id)
            .execute(pool)
            .await;
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }
    }

    /// #4280: a Remote repo serves the upstream `specs.4.8.gz` byte for byte.
    /// On main it rebuilt the index from cached `.gem` rows, so a cold remote
    /// answered an empty index.
    #[tokio::test]
    async fn test_rubygems_remote_specs_passthrough_real_marshal_4280() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_specs(&upstream, 200, RUBY_SPECS_GZ).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;

        let mut got = Vec::new();
        for index in ["specs", "latest_specs", "prerelease_specs"] {
            let app = tdh::router_anon(super::router(), state.clone());
            got.push(tdh::send(app, tdh::get(format!("/{}/{index}.4.8.gz", fx.repo_key))).await);
        }
        fx.teardown().await;

        for (status, body) in got {
            assert_eq!(status, axum::http::StatusCode::OK);
            assert_eq!(
                &body[..],
                RUBY_SPECS_GZ,
                "remote specs must be the upstream Marshal gzip, not a rebuilt index"
            );
        }
    }

    /// #4280: a virtual whose only content is one remote passes the upstream
    /// Marshal gzip through, instead of JSON-parsing it and re-encoding an
    /// empty (~24 B) index.
    #[tokio::test]
    async fn test_rubygems_virtual_specs_passthrough_not_empty_marshal() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_specs(&upstream, 200, RUBY_SPECS_GZ).await;

        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let (remote_id, _remote_key, virt_id, virt_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &upstream.uri()).await;

        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(app, tdh::get(format!("/{virt_key}/specs.4.8.gz"))).await;

        drop_repos(&fx.pool, &[virt_id, remote_id]).await;
        fx.teardown().await;

        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "virtual specs must proxy"
        );
        assert_eq!(
            &body[..],
            RUBY_SPECS_GZ,
            "virtual specs must be upstream Marshal gzip, not a reconstructed index"
        );
    }

    /// Mount `body` at the exact upstream `path` of `server`.
    async fn mount_doc(server: &wiremock::MockServer, path: &str, ct: &str, body: &[u8]) {
        use wiremock::matchers::{method, path as exact_path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(exact_path(path))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(body.to_vec())
                    .insert_header("content-type", ct),
            )
            .mount(server)
            .await;
    }

    /// As [`mount_doc`], with the upstream validator the Compact Index now
    /// stores and replays (#5974).
    async fn mount_doc_with_etag(
        server: &wiremock::MockServer,
        path: &str,
        ct: &str,
        body: &[u8],
        etag: &str,
    ) {
        use wiremock::matchers::{method, path as exact_path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(exact_path(path))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(body.to_vec())
                    .insert_header("content-type", ct)
                    .insert_header("etag", etag),
            )
            .mount(server)
            .await;
    }

    fn get_with_headers(
        uri: String,
        headers: &[(&'static str, &str)],
    ) -> axum::http::Request<axum::body::Body> {
        let mut request = tdh::get(uri);
        for (name, value) in headers {
            request.headers_mut().insert(
                *name,
                axum::http::HeaderValue::from_str(value).expect("valid header value"),
            );
        }
        request
    }

    async fn expire_mutable_paths(pool: &sqlx::PgPool, repo_id: uuid::Uuid) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'cache_ttl_secs', '0')",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("set cache_ttl_secs");
    }

    struct VersionsFixture {
        fx: tdh::Fixture,
        upstream: wiremock::MockServer,
        state: crate::api::SharedState,
        _cache_dir: tempfile::TempDir,
        uri: String,
    }

    async fn remote_versions(etag: Option<&str>, body: &[u8]) -> Option<VersionsFixture> {
        let fx = tdh::Fixture::setup("remote", "rubygems").await?;
        let upstream = wiremock::MockServer::start().await;
        match etag {
            Some(etag) => {
                mount_doc_with_etag(
                    &upstream,
                    "/versions",
                    "text/plain; charset=utf-8",
                    body,
                    etag,
                )
                .await;
            }
            None => {
                mount_doc(&upstream, "/versions", "text/plain; charset=utf-8", body).await;
            }
        }
        let (state, cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let uri = format!("/{}/versions", fx.repo_key);
        Some(VersionsFixture {
            fx,
            upstream,
            state,
            _cache_dir: cache_dir,
            uri,
        })
    }

    const VERSIONS_DOC: &[u8] =
        b"created_at: 2026-11-01T00:00:04Z\n---\nrexml 3.4.3,3.4.4 0123456789abcdef0123456789abcdef\n";
    const NAMES_DOC: &[u8] = b"---\nrake\nrexml\n";
    const INFO_DOC: &[u8] = b"---\n3.4.4 |checksum:abc,ruby:>= 2.5.0\n";
    const QUICK_SPEC: &[u8] = b"x\x9c\x01\x02\x03 not-really-deflate";

    /// A Remote repo had no Compact Index routes (404), its Dependency API
    /// answered `[]` from local rows, and its quick gemspec only looked
    /// locally (404), so Bundler could not resolve anything through
    /// `/gems/{remote}`. The Compact Index and quick gemspecs now pass the
    /// upstream through byte for byte, and the Dependency API answers 404 like
    /// rubygems.org so Bundler does not read "no versions" from it.
    #[tokio::test]
    async fn test_rubygems_remote_serves_bundler_endpoints_from_upstream() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        let text = "text/plain; charset=utf-8";
        mount_doc(&upstream, "/versions", text, VERSIONS_DOC).await;
        mount_doc(&upstream, "/names", text, NAMES_DOC).await;
        mount_doc(&upstream, "/info/rexml", text, INFO_DOC).await;
        mount_doc(
            &upstream,
            "/quick/Marshal.4.8/rexml-3.4.4.gemspec.rz",
            "application/octet-stream",
            QUICK_SPEC,
        )
        .await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;

        let k = fx.repo_key.clone();
        let cases: Vec<(String, &[u8])> = vec![
            (format!("/{k}/versions"), VERSIONS_DOC),
            (format!("/{k}/names"), NAMES_DOC),
            (format!("/{k}/info/rexml"), INFO_DOC),
            (
                format!("/{k}/quick/Marshal.4.8/rexml-3.4.4.gemspec.rz"),
                QUICK_SPEC,
            ),
        ];
        let mut got = Vec::new();
        for (uri, _) in &cases {
            let app = tdh::router_anon(super::router(), state.clone());
            got.push(tdh::send(app, tdh::get(uri.clone())).await);
        }
        let mut refused = Vec::new();
        for uri in [
            format!("/{k}/api/v1/dependencies?gems=rexml"),
            format!("/{k}/info/.rexml"),
            format!("/{k}/info/..%2Fversions"),
            format!("/{k}/quick/Marshal.4.8/..%2Fversions"),
        ] {
            let app = tdh::router_anon(super::router(), state.clone());
            refused.push((uri.clone(), tdh::send(app, tdh::get(uri)).await.0));
        }
        fx.teardown().await;

        for ((uri, want), (status, body)) in cases.iter().zip(got) {
            assert_eq!(status, axum::http::StatusCode::OK, "{uri}");
            assert_eq!(&body[..], *want, "{uri} must be the upstream bytes");
        }
        for (uri, status) in refused {
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{uri}");
        }
    }

    /// #5974: Bundler revalidates its local `/versions` copy with the ETag the
    /// upstream gave us. A hit must be a bodyless 304, not another 24 MB.
    #[tokio::test]
    async fn test_rubygems_compact_index_answers_304_for_matching_etag() {
        let Some(fixture) = remote_versions(Some("\"v1\""), VERSIONS_DOC).await else {
            return;
        };

        let app = tdh::router_anon(super::router(), fixture.state.clone());
        let (status, _, headers) = tdh::send_with_headers(app, tdh::get(fixture.uri.clone())).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let etag = headers
            .get(axum::http::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(etag, "\"v1\"");

        let app = tdh::router_anon(super::router(), fixture.state.clone());
        let (status, body, headers) = tdh::send_with_headers(
            app,
            get_with_headers(fixture.uri, &[("if-none-match", &etag)]),
        )
        .await;
        fixture.fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::NOT_MODIFIED);
        assert!(body.is_empty(), "304 must not carry the versions body");
        assert_eq!(
            headers
                .get(axum::http::header::ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            etag
        );
        assert!(headers.get("repr-digest").is_none());
    }

    /// Bundler <= 2.4 reads the `ETag` as the MD5 of the local `versions`
    /// file. An upstream without an ETag must not get a generated validator
    /// or a partial response it cannot verify (#5974).
    #[tokio::test]
    async fn test_rubygems_compact_index_without_upstream_etag_serves_full_body() {
        let Some(fixture) = remote_versions(None, VERSIONS_DOC).await else {
            return;
        };
        let fallback = crate::api::handlers::cache_headers::compute_etag(VERSIONS_DOC);

        let app = tdh::router_anon(super::router(), fixture.state.clone());
        let (status, body, headers) = tdh::send_with_headers(
            app,
            get_with_headers(
                fixture.uri,
                &[("if-none-match", &fallback), ("range", "bytes=0-9")],
            ),
        )
        .await;
        fixture.fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body[..], VERSIONS_DOC);
        assert!(headers.get(axum::http::header::ETAG).is_none());
        assert!(headers.get(axum::http::header::ACCEPT_RANGES).is_none());
    }

    /// #5974: Bundler appends to its local `/versions` copy with a single
    /// open-ended byte range guarded by the ETag it already has.
    #[tokio::test]
    async fn test_rubygems_compact_index_answers_206_for_range_on_versions() {
        let Some(fixture) = remote_versions(Some("\"v1\""), VERSIONS_DOC).await else {
            return;
        };

        let app = tdh::router_anon(super::router(), fixture.state.clone());
        let (status, body, headers) = tdh::send_with_headers(
            app,
            get_with_headers(
                fixture.uri,
                &[("range", "bytes=0-9"), ("if-range", "\"v1\"")],
            ),
        )
        .await;
        fixture.fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::PARTIAL_CONTENT);
        assert_eq!(&body[..], &VERSIONS_DOC[..10]);
        assert_eq!(
            headers
                .get(axum::http::header::CONTENT_RANGE)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("bytes 0-9/{}", VERSIONS_DOC.len())
        );
        assert_eq!(
            headers
                .get(axum::http::header::ACCEPT_RANGES)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(
            headers
                .get(axum::http::header::ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            "\"v1\""
        );
    }

    /// #5974: a stale cached copy revalidated against a changed upstream must
    /// answer the full 200 with the new bytes and validator, not a 304 against
    /// the client's now-stale ETag.
    #[tokio::test]
    async fn test_rubygems_compact_index_full_200_when_cached_copy_changed() {
        let Some(fixture) = remote_versions(Some("\"v1\""), VERSIONS_DOC).await else {
            return;
        };
        expire_mutable_paths(&fixture.fx.pool, fixture.fx.repo_id).await;

        let app = tdh::router_anon(super::router(), fixture.state.clone());
        let (status, _, headers) = tdh::send_with_headers(app, tdh::get(fixture.uri.clone())).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let old_etag = headers
            .get(axum::http::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        const CHANGED_DOC: &[u8] =
            b"created_at: 2026-11-22T00:00:04Z\n---\nrexml 3.4.5,3.4.6 abcdef0123456789abcdef01234567\n";
        use wiremock::matchers::{method, path as exact_path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(exact_path("/versions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(CHANGED_DOC.to_vec())
                    .insert_header("content-type", "text/plain; charset=utf-8")
                    .insert_header("etag", "\"v2\""),
            )
            .with_priority(1)
            .mount(&fixture.upstream)
            .await;

        let app = tdh::router_anon(super::router(), fixture.state.clone());
        let (status, body, headers) = tdh::send_with_headers(
            app,
            get_with_headers(fixture.uri, &[("if-none-match", &old_etag)]),
        )
        .await;
        fixture.fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body[..], CHANGED_DOC);
        assert_eq!(
            headers
                .get(axum::http::header::ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            "\"v2\""
        );
    }

    /// The Compact Index is only proxied: a hosted repo still answers 404 on
    /// every Compact Index path so Bundler falls back to the Marshal indexes.
    #[tokio::test]
    async fn test_rubygems_hosted_compact_index_stays_not_found() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let mut got = Vec::new();
        for uri in [
            format!("/{k}/versions"),
            format!("/{k}/names"),
            format!("/{k}/info/rexml"),
        ] {
            let app = fx.router_with_auth(super::router());
            got.push((uri.clone(), tdh::send(app, tdh::get(uri)).await.0));
        }
        fx.teardown().await;
        for (uri, status) in got {
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{uri}");
        }
    }

    /// A Remote passes its upstream bytes through without decoding them, so
    /// an upstream `Content-Encoding` must be re-declared (#3149, #3260). A
    /// mirror that serves `info/{name}` gzip-coded would otherwise reach
    /// Bundler as plain bytes, and its MD5 check against `versions` fails.
    /// The same holds for every document `proxy_remote_document` forwards:
    /// the Compact Index, the quick gemspecs and the specs indexes.
    #[tokio::test]
    async fn test_rubygems_remote_documents_keep_upstream_content_encoding() {
        use wiremock::matchers::{method, path as exact_path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        let coded_info = super::gzip_compress(INFO_DOC).expect("gzip info");
        let coded_versions = super::gzip_compress(VERSIONS_DOC).expect("gzip versions");
        let coded_spec = super::gzip_compress(QUICK_SPEC).expect("gzip spec");
        let coded_specs_index = super::gzip_compress(b"\x04\x08[\x00").expect("gzip index");
        let coded: Vec<(&str, &str, Vec<u8>)> = vec![
            (
                "/info/rexml",
                "text/plain; charset=utf-8",
                coded_info.clone(),
            ),
            (
                "/versions",
                "text/plain; charset=utf-8",
                coded_versions.clone(),
            ),
            (
                "/quick/Marshal.4.8/rexml-3.4.4.gemspec.rz",
                "application/octet-stream",
                coded_spec.clone(),
            ),
            (
                "/specs.4.8.gz",
                "application/octet-stream",
                coded_specs_index.clone(),
            ),
        ];
        for (p, ct, body) in &coded {
            Mock::given(method("GET"))
                .and(exact_path(*p))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(body.clone())
                        .insert_header("content-type", *ct)
                        .insert_header("content-encoding", "gzip"),
                )
                .mount(&upstream)
                .await;
        }
        // A plain upstream document must not gain a coding it never had.
        mount_doc(&upstream, "/names", "text/plain; charset=utf-8", NAMES_DOC).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;

        let k = fx.repo_key.clone();
        let mut got = Vec::new();
        for (p, ct, body) in &coded {
            let uri = format!("/{k}{p}");
            let app = tdh::router_anon(super::router(), state.clone());
            let resp = tdh::send_with_headers(app, tdh::get(uri.clone())).await;
            got.push((uri, *ct, body.clone(), resp));
        }
        let app = tdh::router_anon(super::router(), state.clone());
        let plain = tdh::send_with_headers(app, tdh::get(format!("/{k}/names"))).await;
        fx.teardown().await;

        for (uri, ct, want, (status, body, headers)) in got {
            assert_eq!(status, axum::http::StatusCode::OK, "{uri}");
            assert_eq!(
                &body[..],
                &want[..],
                "{uri} must be the coded upstream bytes"
            );
            assert_eq!(
                headers
                    .get("content-encoding")
                    .and_then(|v| v.to_str().ok()),
                Some("gzip"),
                "{uri} must re-declare the upstream Content-Encoding"
            );
            assert_eq!(
                headers.get("content-length").and_then(|v| v.to_str().ok()),
                Some(want.len().to_string().as_str()),
                "{uri}: Content-Length is the coded length"
            );
            assert_eq!(
                headers.get("content-type").and_then(|v| v.to_str().ok()),
                Some(ct),
                "{uri} keeps the upstream Content-Type"
            );
        }
        let (status, body, headers) = plain;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body[..], NAMES_DOC);
        assert!(
            headers.get("content-encoding").is_none(),
            "a plain upstream document must not be labelled as coded"
        );
    }

    /// Seed `.gem` artifacts `(name, version)` into `repo`.
    async fn seed_gems(
        state: &crate::api::SharedState,
        pool: &sqlx::PgPool,
        repo: &crate::api::handlers::proxy_helpers::RepoInfo,
        user_id: uuid::Uuid,
        gems: &[(&str, &str)],
    ) {
        for (name, version) in gems {
            let file = format!("{name}-{version}.gem");
            tdh::seed_artifact(
                state,
                pool,
                repo,
                &format!("rubygems/{name}/{version}/{file}"),
                &format!("{name}/{version}/{file}"),
                name,
                version,
                "application/octet-stream",
                bytes::Bytes::from_static(b"gem-data"),
                user_id,
            )
            .await;
        }
    }

    /// A hosted member of `virt_key` (the fixture repo, priority 1, BELOW the
    /// remote) holding `private-gem 1.0.0` and `hosted-only 2.0.0.beta1`.
    async fn seed_hosted_member(fx: &tdh::Fixture, virt_id: uuid::Uuid) {
        let repo = fx.repo_info("local", None);
        seed_gems(
            &fx.state,
            &fx.pool,
            &repo,
            fx.user_id,
            &[("private-gem", "1.0.0"), ("hosted-only", "2.0.0.beta1")],
        )
        .await;
        tdh::link_virtual_member(&fx.pool, virt_id, fx.repo_id, 1).await;
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
    }

    /// #4280 + #1221: a virtual mixing a hosted and a remote member serves
    /// BOTH members' gems, and the hosted member's `private-gem` hides the
    /// upstream's `private-gem 9.9.9` even though the remote outranks it.
    /// On main the remote's Marshal body failed JSON parsing and was dropped
    /// (hosted gems only); the first cut of #4272 passed the upstream through
    /// and dropped the hosted gems instead.
    #[tokio::test]
    async fn test_rubygems_mixed_virtual_specs_merge_hosted_and_remote_4280() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_specs(&upstream, 200, RUBY_SPECS_GZ).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let (remote_id, _remote_key, virt_id, virt_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &upstream.uri()).await;
        seed_hosted_member(&fx, virt_id).await;

        let mut got = Vec::new();
        for index in ["specs", "latest_specs", "prerelease_specs"] {
            let app = tdh::router_anon(super::router(), state.clone());
            got.push(tdh::send(app, tdh::get(format!("/{virt_key}/{index}.4.8.gz"))).await);
        }
        // The Compact Index stays unimplemented for hosted/virtual repos: a
        // 404 lets bundler fall back to these Marshal indexes (#4272 review).
        let mut compact = Vec::new();
        for key in [&virt_key, &fx.repo_key] {
            let app = tdh::router_anon(super::router(), state.clone());
            compact.push(tdh::send(app, tdh::get(format!("/{key}/versions"))).await.0);
        }

        drop_repos(&fx.pool, &[virt_id, remote_id]).await;
        fx.teardown().await;

        let upstream_rest = [
            "rake 13.2.1 ruby",
            "rake 13.2.1 java",
            "rake 13.0.0 ruby",
            "rails 7.1.0 ruby",
            "nokogiri 1.16.0 x86_64-linux",
        ];
        let (status, body) = &got[0];
        assert_eq!(*status, axum::http::StatusCode::OK);
        let mut want = vec!["private-gem 1.0.0 ruby"];
        want.extend(upstream_rest);
        assert_eq!(decode_body(body), want, "specs.4.8.gz");

        let (status, body) = &got[1];
        assert_eq!(*status, axum::http::StatusCode::OK);
        assert_eq!(decode_body(body), want, "latest_specs.4.8.gz");

        // The prerelease index lists no private-gem from the hosted member, and
        // it still must not surface the upstream's: the name is hosted-owned.
        let (status, body) = &got[2];
        assert_eq!(*status, axum::http::StatusCode::OK);
        let mut want = vec!["hosted-only 2.0.0.beta1 ruby"];
        want.extend(upstream_rest);
        assert_eq!(decode_body(body), want, "prerelease_specs.4.8.gz");

        for status in compact {
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        }
    }

    /// #7694: the hosted indexes and JSON answers carry the platform stored at
    /// push time, and a quick spec is that of the variant asked for. A gem with
    /// no stored platform is listed as `ruby`, as before.
    #[tokio::test]
    async fn test_rubygems_hosted_indexes_carry_the_stored_platform_7694() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let repo = fx.repo_info("local", None);
        for (name, version, suffix, stored) in [
            ("demo", "1.0.0", "-arm64-darwin", Some("arm64-darwin")),
            ("demo", "1.0.0", "-x86_64-linux", Some("x86_64-linux")),
            ("next", "2.0.0.rc1", "-java", Some("java")),
            ("old", "1.0.0", "-java", None),
            ("plain", "1.0.0", "", None),
        ] {
            let path = format!("{name}/{version}/{name}-{version}{suffix}.gem");
            let id = tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &repo,
                &format!("rubygems/{path}"),
                &path,
                name,
                version,
                "application/octet-stream",
                bytes::Bytes::from(path.clone()),
                fx.user_id,
            )
            .await;
            if let Some(platform) = stored {
                crate::api::handlers::proxy_helpers::record_artifact_metadata(
                    &fx.pool,
                    id,
                    fx.repo_id,
                    "rubygems",
                    &serde_json::json!({"gemspec": {
                        "name": name,
                        "version": version,
                        "platform": platform,
                        "summary": format!("built for {platform}"),
                    }}),
                )
                .await;
            }
        }

        let mut indexes = Vec::new();
        for index in ["specs", "latest_specs", "prerelease_specs"] {
            let app = fx.router_anon(super::router());
            let uri = format!("/{}/{index}.4.8.gz", fx.repo_key);
            indexes.push(tdh::send(app, tdh::get(uri)).await.1);
        }
        let mut answers = Vec::new();
        for route in ["versions/demo.json", "dependencies?gems=demo"] {
            let app = fx.router_anon(super::router());
            let uri = format!("/{}/api/v1/{route}", fx.repo_key);
            answers.push(tdh::send(app, tdh::get(uri)).await.1);
        }
        let mut quick = Vec::new();
        for full_name in [
            "demo-1.0.0-arm64-darwin",
            "demo-1.0.0-x86_64-linux",
            "demo-1.0.0-java",
            "demo-1.0.0",
            "old-1.0.0",
            "old-1.0.0-java",
            "old-1.0.0-x86_64-linux",
            "plain-1.0.0",
        ] {
            let spec = super::find_local_quick_spec(&fx.pool, fx.repo_id, full_name)
                .await
                .expect("lookup must not error");
            quick.push(spec.map(|s| (s.platform, s.summary)));
        }
        fx.teardown().await;

        let decode = |body: &[u8]| {
            let mut listed = decode_body(body);
            listed.sort();
            listed
        };
        let releases = [
            "demo 1.0.0 arm64-darwin",
            "demo 1.0.0 x86_64-linux",
            "old 1.0.0 ruby",
            "plain 1.0.0 ruby",
        ];
        assert_eq!(decode(&indexes[0]), releases, "specs");
        assert_eq!(decode(&indexes[1]), releases, "latest_specs");
        assert_eq!(decode(&indexes[2]), ["next 2.0.0.rc1 java"], "prerelease");
        for body in &answers {
            let entries: Vec<serde_json::Value> = serde_json::from_slice(body).expect("JSON");
            let mut platforms: Vec<&str> = entries
                .iter()
                .filter_map(|e| e["platform"].as_str())
                .collect();
            platforms.sort_unstable();
            assert_eq!(platforms, ["arm64-darwin", "x86_64-linux"]);
        }
        let built = |platform: &str| {
            Some((
                Some(platform.to_string()),
                Some(format!("built for {platform}")),
            ))
        };
        assert_eq!(
            quick,
            [
                built("arm64-darwin"),
                built("x86_64-linux"),
                None,
                None,
                Some((None, None)),
                Some((Some("java".to_string()), None)),
                None,
                Some((None, None)),
            ]
        );
    }

    /// `latest_specs` across hosted members: the first member wins a name on a
    /// platform, and keeps all of its platforms (#7694).
    #[test]
    fn test_dedupe_latest_local_goes_by_name_and_platform_7694() {
        let mut specs = vec![
            (
                "demo".to_string(),
                "2.0".to_string(),
                "arm64-darwin".to_string(),
            ),
            (
                "demo".to_string(),
                "2.0".to_string(),
                "x86_64-linux".to_string(),
            ),
            (
                "Demo".to_string(),
                "1.0".to_string(),
                "x86_64-linux".to_string(),
            ),
        ];
        super::dedupe_latest_local(super::SpecsIndex::Latest, &mut specs);
        assert_eq!(
            specs,
            [
                (
                    "demo".to_string(),
                    "2.0".to_string(),
                    "arm64-darwin".to_string()
                ),
                (
                    "demo".to_string(),
                    "2.0".to_string(),
                    "x86_64-linux".to_string()
                ),
            ]
        );
    }

    /// #4192: a remote member that fails (upstream 500, or a 200 that is not
    /// a Marshal specs index) fails the merged index with 502 naming the
    /// member. main served 200 with the hosted gems only, telling clients the
    /// upstream gems do not exist.
    #[tokio::test]
    async fn test_rubygems_mixed_virtual_specs_member_failure_is_loud_4192() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let failing = wiremock::MockServer::start().await;
        mount_specs(&failing, 500, b"upstream down").await;
        let garbage = wiremock::MockServer::start().await;
        let json_gz = super::gzip_compress(br#"[["rake","13.2.1","ruby"]]"#).unwrap();
        mount_specs(&garbage, 200, &json_gz).await;

        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &failing.uri()).await;
        let (fail_id, fail_key, virt_a, virt_a_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &failing.uri()).await;
        let (junk_id, junk_key, virt_b, virt_b_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &garbage.uri()).await;
        seed_hosted_member(&fx, virt_a).await;
        tdh::link_virtual_member(&fx.pool, virt_b, fx.repo_id, 1).await;

        let mut got = Vec::new();
        for (virt_key, member_key) in [(&virt_a_key, &fail_key), (&virt_b_key, &junk_key)] {
            let app = tdh::router_anon(super::router(), state.clone());
            let (status, body) =
                tdh::send(app, tdh::get(format!("/{virt_key}/specs.4.8.gz"))).await;
            got.push((
                status,
                String::from_utf8_lossy(&body).to_string(),
                member_key.clone(),
            ));
        }

        drop_repos(&fx.pool, &[virt_a, virt_b, fail_id, junk_id]).await;
        fx.teardown().await;

        for (status, body, member_key) in got {
            assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY, "{body}");
            assert!(
                body.contains(&member_key),
                "the 502 must name the failing member: {body}"
            );
        }
    }

    /// Upstream `GET /specs.4.8.gz` requests the mock has received.
    async fn specs_hits(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == "/specs.4.8.gz")
            .count()
    }

    /// A mixed-virtual merge is built ONCE per state: eight concurrent cold
    /// requests (the upstream is slow, so they all overlap the build) wait on
    /// a single build and a single upstream fetch, a later request is a cache
    /// hit, and a hosted publish rotates the key so the next request rebuilds
    /// with the new gem instead of waiting out the TTL.
    #[tokio::test]
    async fn test_rubygems_mixed_virtual_specs_single_flight_and_cached_4280() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};
            Mock::given(method("GET"))
                .and(path("/specs.4.8.gz"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(RUBY_SPECS_GZ.to_vec())
                        .set_delay(std::time::Duration::from_millis(500)),
                )
                .mount(&upstream)
                .await;
        }
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let (remote_id, _remote_key, virt_id, virt_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &upstream.uri()).await;
        seed_hosted_member(&fx, virt_id).await;

        let uri = format!("/{virt_key}/specs.4.8.gz");
        let burst = futures::future::join_all((0..8).map(|_| {
            let app = tdh::router_anon(super::router(), state.clone());
            tdh::send(app, tdh::get(uri.clone()))
        }))
        .await;
        let builds_after_burst = super::merged_specs_builds(virt_id);
        let hits_after_burst = specs_hits(&upstream).await;

        let app = tdh::router_anon(super::router(), state.clone());
        let (warm_status, warm_body) = tdh::send(app, tdh::get(uri.clone())).await;
        let builds_after_warm = super::merged_specs_builds(virt_id);

        seed_gems(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            fx.user_id,
            &[("fresh-gem", "0.1.0")],
        )
        .await;
        let app = tdh::router_anon(super::router(), state.clone());
        let (fresh_status, fresh_body) = tdh::send(app, tdh::get(uri.clone())).await;
        let builds_after_publish = super::merged_specs_builds(virt_id);

        drop_repos(&fx.pool, &[virt_id, remote_id]).await;
        fx.teardown().await;

        let first = &burst[0].1;
        for (status, body) in &burst {
            assert_eq!(*status, axum::http::StatusCode::OK);
            assert_eq!(body, first, "every coalesced waiter gets the same index");
        }
        assert!(decode_body(first).contains(&"private-gem 1.0.0 ruby".to_string()));
        assert_eq!(builds_after_burst, 1, "8 concurrent requests, one build");
        assert_eq!(
            hits_after_burst, 1,
            "8 concurrent requests, one upstream fetch"
        );
        assert_eq!(warm_status, axum::http::StatusCode::OK);
        assert_eq!(&warm_body, first);
        assert_eq!(builds_after_warm, 1, "a warm request is a cache hit");
        assert_eq!(fresh_status, axum::http::StatusCode::OK);
        assert_eq!(builds_after_publish, 2, "a hosted publish rotates the key");
        assert!(decode_body(&fresh_body).contains(&"fresh-gem 0.1.0 ruby".to_string()));
    }

    /// The cache key carries the caller-visible member set (#3323): a caller
    /// who can read the private hosted member gets its `private-gem 1.0.0`,
    /// and an anonymous caller asking right after is NOT served that cached
    /// view. It gets its own merge, in which the private member does not own
    /// the name, so upstream's `private-gem 9.9.9` shows.
    #[tokio::test]
    async fn test_rubygems_mixed_virtual_specs_cache_keyed_by_visibility_3323() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_specs(&upstream, 200, RUBY_SPECS_GZ).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let (remote_id, _remote_key, virt_id, virt_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &upstream.uri()).await;

        // fx: private hosted member, readable by the fixture user only.
        seed_gems(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            fx.user_id,
            &[("private-gem", "1.0.0")],
        )
        .await;
        tdh::link_virtual_member(&fx.pool, virt_id, fx.repo_id, 1).await;
        // A public hosted member, so the anonymous view is a merge too.
        let (pub_id, pub_key, pub_dir) = tdh::create_repo(&fx.pool, "local", "rubygems").await;
        let pub_repo = tdh::make_repo_info(pub_id, &pub_key, &pub_dir, "local", None);
        seed_gems(
            &fx.state,
            &fx.pool,
            &pub_repo,
            fx.user_id,
            &[("public-gem", "3.0.0")],
        )
        .await;
        tdh::link_virtual_member(&fx.pool, virt_id, pub_id, 2).await;
        tdh::publish_repo(&fx.pool, pub_id).await;

        let uri = format!("/{virt_key}/specs.4.8.gz");
        let authed = tdh::router_with_auth(
            super::router(),
            state.clone(),
            tdh::make_auth(fx.user_id, &fx.username),
        );
        let (authed_status, authed_body) = tdh::send(authed, tdh::get(uri.clone())).await;
        let app = tdh::router_anon(super::router(), state.clone());
        let (anon_status, anon_body) = tdh::send(app, tdh::get(uri.clone())).await;
        let builds = super::merged_specs_builds(virt_id);

        drop_repos(&fx.pool, &[virt_id, remote_id]).await;
        tdh::cleanup_member_repo(&fx.pool, pub_id, &pub_dir).await;
        fx.teardown().await;

        assert_eq!(authed_status, axum::http::StatusCode::OK);
        assert_eq!(anon_status, axum::http::StatusCode::OK);
        let authed = decode_body(&authed_body);
        let anon = decode_body(&anon_body);
        assert!(
            authed.contains(&"private-gem 1.0.0 ruby".to_string()),
            "{authed:?}"
        );
        assert!(
            !authed.contains(&"private-gem 9.9.9 ruby".to_string()),
            "{authed:?}"
        );
        assert!(
            authed.contains(&"public-gem 3.0.0 ruby".to_string()),
            "{authed:?}"
        );
        assert!(
            !anon.contains(&"private-gem 1.0.0 ruby".to_string()),
            "the anonymous caller must not get the authorized caller's cached view: {anon:?}"
        );
        assert!(
            anon.contains(&"private-gem 9.9.9 ruby".to_string()),
            "{anon:?}"
        );
        assert!(
            anon.contains(&"public-gem 3.0.0 ruby".to_string()),
            "{anon:?}"
        );
        assert_eq!(builds, 2, "one build per visible member set");
    }

    /// A merge takes a registry read-path decompression slot fast-fail: with
    /// every slot held, a cold mixed-virtual request is shed with 503 (and
    /// nothing is cached), and it succeeds once a slot frees up.
    #[tokio::test]
    async fn test_rubygems_mixed_virtual_specs_503_when_decode_budget_saturated() {
        let Some(fx) = tdh::Fixture::setup("local", "rubygems").await else {
            return;
        };
        let _lock = crate::util::bounded_archive::test_support::lock_singletons_async().await;
        let upstream = wiremock::MockServer::start().await;
        mount_specs(&upstream, 200, RUBY_SPECS_GZ).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let (remote_id, _remote_key, virt_id, virt_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &upstream.uri()).await;
        seed_hosted_member(&fx, virt_id).await;

        let mut held = Vec::new();
        while let Ok(g) = crate::util::bounded_archive::acquire_registry_extraction() {
            held.push(g);
        }
        let uri = format!("/{virt_key}/specs.4.8.gz");
        let app = tdh::router_anon(super::router(), state.clone());
        let (shed_status, _) = tdh::send(app, tdh::get(uri.clone())).await;
        let shed_builds = super::merged_specs_builds(virt_id);
        drop(held);
        let app = tdh::router_anon(super::router(), state.clone());
        let (status, body) = tdh::send(app, tdh::get(uri)).await;

        drop_repos(&fx.pool, &[virt_id, remote_id]).await;
        fx.teardown().await;

        assert_eq!(shed_status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(shed_builds, 0, "a shed request builds nothing");
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(decode_body(&body).contains(&"private-gem 1.0.0 ruby".to_string()));
    }

    /// #6426: through a Virtual, the gem info and quick spec walks answer a
    /// member that could not answer (here its upstream is unreachable) with
    /// 503 + `Retry-After`, and a member whose upstream does not have the gem
    /// with 404. Both answered 404 before.
    #[tokio::test]
    async fn test_virtual_gem_metadata_walks_answer_member_outage_with_503_6426() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let missing = wiremock::MockServer::start().await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &missing.uri()).await;
        let (dead_id, _, dead_virt, dead_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", "http://127.0.0.1:1").await;
        let (miss_id, _, miss_virt, miss_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &missing.uri()).await;
        let mut got = Vec::new();
        for (key, down) in [(&dead_key, true), (&miss_key, false)] {
            for uri in [
                format!("/{key}/api/v1/gems/nogem6426.json"),
                format!("/{key}/quick/Marshal.4.8/nogem6426-1.0.0.gemspec.rz"),
            ] {
                let app = tdh::router_anon(super::router(), state.clone());
                let (status, _, headers) = tdh::send_with_headers(app, tdh::get(uri.clone())).await;
                got.push((uri, down, status, headers.contains_key("retry-after")));
            }
        }
        for id in [dead_virt, dead_id, miss_virt, miss_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
        for (uri, down, status, retry_after) in got {
            if down {
                assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE, "{uri}");
                assert!(retry_after, "{uri}: Retry-After");
            } else {
                assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{uri}");
            }
        }
    }

    /// #3260: the Virtual arms of `gem_info` and `quick_spec` forward the
    /// member upstream's body VERBATIM through `resolve_virtual_metadata`
    /// (the `quick_spec` comment literally says "verbatim" — the payload is
    /// upstream's Marshal bytes), so the upstream `Content-Encoding` must be
    /// re-declared (RFC 9110 §8.4) and `Content-Length` must describe the
    /// coded bytes actually sent (§8.6). Nothing on this path decodes
    /// (`http_client::base_client_builder` disables every codec), so before
    /// the fix `gem` received coded bytes labelled as plain.
    ///
    /// Deflate (non-gzip) coded member plus an uncoded control member in the
    /// SAME fixture — see `tdh::coded_fixture` for why gzip would prove less.
    #[tokio::test]
    async fn test_rubygems_virtual_forwards_upstream_content_encoding_verbatim_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let up = tdh::coded_and_plain_upstreams(
            "deflate",
            "application/octet-stream",
            b"gem-meta-3260 ",
        )
        .await;

        // fx only supplies the DB + proxy-carrying state; the probes target a
        // coded Remote wrapped by a Virtual and a plain Remote + Virtual pair
        // as the uncoded control.
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &up.coded_mock.uri()).await;
        let (coded_member_id, _cm_key, virt_coded_id, virt_coded_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &up.coded_mock.uri()).await;
        let (plain_id, _plain_key, virt_plain_id, virt_plain_key) =
            tdh::create_remote_and_virtual(&fx.pool, "rubygems", &up.plain_mock.uri()).await;

        // `gem_info` Virtual arm, COLD (`resolve_virtual_metadata` Pass 2).
        let uri = format!("/{}/api/v1/gems/pkg3260.json", virt_coded_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_coded_forward(&headers, &body, "virtual gem_info (cold, Pass 2)");

        // `gem_info` Virtual arm, WARM: same URI again, now served by
        // `resolve_virtual_metadata` Pass 1 (`cached_metadata_if_servable`),
        // which reads the coding off the cache sidecar. The unchanged
        // upstream hit count is the barrier proving it was a cache hit; both
        // the fixed and the coding-dropping shape of Pass 1 reach it.
        let upstream_path = "/api/v1/gems/pkg3260.json";
        let hits_before = up.coded_hits(upstream_path).await;
        let uri = format!("/{}/api/v1/gems/pkg3260.json", virt_coded_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        assert_eq!(
            up.coded_hits(upstream_path).await,
            hits_before,
            "second probe must be served from the proxy cache (Pass 1), not refetched"
        );
        up.assert_coded_forward(&headers, &body, "virtual gem_info (warm, Pass 1)");

        // `quick_spec` Virtual arm.
        let uri = format!(
            "/{}/quick/Marshal.4.8/pkg3260-1.0.0.gemspec.rz",
            virt_coded_key
        );
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_coded_forward(&headers, &body, "virtual quick_spec");

        // Controls: the same two arms over an uncoded member, cold and warm.
        for what in ["control gem_info (cold)", "control gem_info (warm)"] {
            let uri = format!("/{}/api/v1/gems/pkg3260.json", virt_plain_key);
            let (body, headers) =
                tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
            up.assert_plain_forward(&headers, &body, what);
        }
        let uri = format!(
            "/{}/quick/Marshal.4.8/pkg3260-1.0.0.gemspec.rz",
            virt_plain_key
        );
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_plain_forward(&headers, &body, "control quick_spec");

        for id in [virt_coded_id, coded_member_id, virt_plain_id, plain_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
    }

    /// #3281: the Virtual arms of `gem_info` and `quick_spec` forward the
    /// member's body verbatim and must serve the member's own `Content-Type`,
    /// keeping today's literals (`application/json` / octet-stream) only for
    /// a member that declares none.
    #[tokio::test]
    async fn test_rubygems_virtual_forwards_member_content_type_3281_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let rig = tdh::setup_ct_3281_rig(&fx, "rubygems", b"gem-info-3281").await;
        rig.assert_member_ct_forwarded(
            super::router(),
            |key| format!("/{key}/api/v1/gems/pkg3281.json"),
            "application/json",
            "rubygems virtual gem_info",
        )
        .await;
        rig.assert_member_ct_forwarded(
            super::router(),
            |key| format!("/{key}/quick/Marshal.4.8/pkg3281-1.0.0.gemspec.rz"),
            "application/octet-stream",
            "rubygems virtual quick_spec",
        )
        .await;
        rig.cleanup(&fx.pool).await;
        fx.teardown().await;
    }
}

/// #4104: scan-on-proxy on `.gem` downloads, Remote and Virtual, through the
/// shared archive scenarios, plus the gem identity rule.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod scan_on_proxy_4104 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;

    const FILE: &str = "dtf-scanned-1.0.0.gem";

    /// A real `.gem` (plain tar with a gzipped gemspec `metadata.gz`) whose
    /// gemspec declares `name` `version`. The random summary keeps every
    /// fixture's digest unique.
    fn gem(name: &str, version: &str) -> Vec<u8> {
        let yaml = format!(
            "--- !ruby/object:Gem::Specification\nname: {name}\nversion: !ruby/object:Gem::Version\n  version: {version}\nsummary: {}\n",
            uuid::Uuid::new_v4()
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, yaml.as_bytes()).unwrap();
        let metadata_gz = gz.finish().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("metadata.gz").unwrap();
        header.set_size(metadata_gz.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &metadata_gz[..]).unwrap();
        builder.into_inner().unwrap()
    }

    fn case(_mock: &str) -> ArchiveCase {
        ArchiveCase {
            format: "rubygems",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/gems/{FILE}")),
            package_path: format!("/gems/{FILE}"),
            extra: Vec::new(),
            body: gem("dtf-scanned", "1.0.0"),
            recorded_path: format!("gems/{FILE}"),
            file: FILE.to_string(),
            pin: Some(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::RubyGems,
                "dtf-scanned",
                "1.0.0",
            )),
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
                format!("/{key}/gems/{FILE}%3Fx"),
                format!("/{key}/gems/{FILE}%23x"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/gems/{}", FILE.replace(".gem", "%252egem")),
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
    fn a_gem_that_declares_its_file_name_is_pinned_as_itself() {
        let bytes = Bytes::from(gem("dtf-scanned", "1.0.0"));
        match gem_identity(FILE, &bytes) {
            ArchiveIdentity::Pinned(pin) => {
                assert_eq!(
                    (pin.name.as_str(), pin.version.as_str()),
                    ("dtf-scanned", "1.0.0")
                );
            }
            other => panic!("expected a pin, got {other:?}"),
        }
        // A platform gem declares the bare version; the platform suffix is
        // not part of the coordinate.
        let native = Bytes::from(gem("dtf-native", "1.10.0"));
        assert!(matches!(
            gem_identity("dtf-native-1.10.0-x86_64-linux.gem", &native),
            ArchiveIdentity::Pinned(_)
        ));
    }

    #[test]
    fn a_gem_that_is_not_its_file_name_is_unestablished() {
        let liar = Bytes::from(gem("dtf-scanned", "0.9.0"));
        assert!(matches!(
            gem_identity(FILE, &liar),
            ArchiveIdentity::Disagrees(_)
        ));
        let other = Bytes::from(gem("rack", "1.0.0"));
        assert!(matches!(
            gem_identity(FILE, &other),
            ArchiveIdentity::Disagrees(_)
        ));
        assert!(matches!(
            gem_identity(FILE, &Bytes::from_static(b"not a gem")),
            ArchiveIdentity::Disagrees(_) | ArchiveIdentity::Unreadable(_)
        ));
        assert!(matches!(
            gem_identity("README", &liar),
            ArchiveIdentity::Unreadable(_)
        ));
    }
}

/// #4365 item 1: RubyGems decides by route (every file on the gem download
/// route is a package); the cache key is `gems/{file}`.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn gem_serve_key_table() {
        for (file, key) in [
            ("rack-2.0.7.gem", "gems/rack-2.0.7.gem"),
            (
                "nokogiri-1.10.0-x86_64-linux.gem",
                "gems/nokogiri-1.10.0-x86_64-linux.gem",
            ),
        ] {
            let got = gem_serve_key(file);
            assert_eq!(got.cache_key, key);
            assert!(got.scannable);
        }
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

    fn metadata_gz(name: &str, version: &str) -> Vec<u8> {
        use std::io::Write;
        let yaml = format!(
            "--- !ruby/object:Gem::Specification\nname: {name}\nversion: !ruby/object:Gem::Version\n  version: {version}\n"
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(yaml.as_bytes()).unwrap();
        gz.finish().unwrap()
    }

    #[tokio::test]
    async fn a_gem_with_two_metadata_gz_entries_is_not_established() {
        let (good, other) = (metadata_gz("demo", "1.0.0"), metadata_gz("other", "9.9.9"));
        let check = |bytes: &[u8]| {
            archive_identities(ProxiedGem, DupFormat::Rubygems, "demo-1.0.0.gem", bytes)
        };
        let dup = tar_with(&[
            ("metadata.gz", &good),
            ("data.tar.gz", b""),
            ("metadata.gz", &other),
        ]);
        let (own, gate) = check(&dup);
        assert!(
            matches!(own, ProxyScanIdentity::Established(_)),
            "the reader takes the first copy"
        );
        assert!(unestablished(&gate));
        let single = tar_with(&[("metadata.gz", &good), ("data.tar.gz", b"")]);
        assert!(matches!(
            check(&single).1,
            ProxyScanIdentity::Established(_)
        ));
    }
}

/// #5973 / #5977: RubyGems Remote documents and Virtual specs member fetches
/// draw on a family sub-budget of the shared buffered-metadata budget, wait for
/// it within a bound, and reserve a cached document's own size rather than the
/// full cap.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod rubygems_metadata_budget_tests {
    use super::*;
    use crate::api::handlers::proxy_helpers::{
        metadata_sub_budget_bytes, MetadataBudgetFamily, MetadataSubBudget, ProxyMetadataBudget,
        DEFAULT_PROXY_METADATA_BUDGET_BYTES,
    };
    use crate::api::handlers::test_db_helpers as tdh;
    use std::time::Duration;

    const VERSIONS_DOC: &[u8] =
        b"created_at: 2026-11-01T00:00:04Z\n---\nrexml 3.4.3,3.4.4 0123456789abcdef0123456789abcdef\n";

    /// A private shared budget of `total` bytes and a RubyGems sub-budget of
    /// its default share, so the process-wide budgets other tests use are
    /// never held.
    fn budget_with_total(total: usize, wait: Duration) -> RemoteDocumentBudget {
        let family = MetadataBudgetFamily::RubygemsRemote;
        RemoteDocumentBudget {
            shared: Box::leak(Box::new(ProxyMetadataBudget::new(total))),
            family: Box::leak(Box::new(MetadataSubBudget::new(
                family,
                metadata_sub_budget_bytes(family, None, total),
            ))),
            wait,
        }
    }

    fn default_sized_budget(wait: Duration) -> RemoteDocumentBudget {
        budget_with_total(DEFAULT_PROXY_METADATA_BUDGET_BYTES, wait)
    }

    /// Mount `body` at `path`, answered after `delay` (a slow upstream).
    async fn mount_slow(server: &wiremock::MockServer, path: &str, body: &[u8], delay: Duration) {
        use wiremock::matchers::{method, path as exact_path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(exact_path(path))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(body.to_vec())
                    .insert_header("content-type", "text/plain; charset=utf-8")
                    .set_delay(delay),
            )
            .mount(server)
            .await;
    }

    /// Start `n` concurrent fetches of the Remote's `path` against `budget`.
    fn spawn_fetches(
        n: usize,
        state: &SharedState,
        repo: &RepoInfo,
        path: &'static str,
        budget: RemoteDocumentBudget,
    ) -> Vec<tokio::task::JoinHandle<Result<Response, Response>>> {
        (0..n)
            .map(|_| {
                let (state, repo) = (state.clone(), repo.clone());
                tokio::spawn(async move {
                    proxy_remote_document_in(
                        &state,
                        &repo,
                        path,
                        LARGE_METADATA_MAX_BYTES,
                        RemoteDocumentMode::Verbatim {
                            default_content_type: "text/plain; charset=utf-8",
                        },
                        budget,
                    )
                    .await
                })
            })
            .collect()
    }

    async fn statuses(
        fetches: Vec<tokio::task::JoinHandle<Result<Response, Response>>>,
    ) -> Vec<Response> {
        let mut out = Vec::new();
        for fetch in fetches {
            out.push(match fetch.await.expect("fetch task") {
                Ok(resp) | Err(resp) => resp,
            });
        }
        out
    }

    /// The #5973 failure scenario: eight concurrent `/versions` fetches on a
    /// cold cache with a slow upstream. Each reserves the 128 MiB cap, so
    /// without the family sub-budget they held the whole 1 GiB and another
    /// format's metadata fetch (npm, Maven, PyPI reserve the cap from the
    /// shared budget and wait without a bound) queued behind them until the
    /// upstream answered. With the sub-budget the burst holds at most its
    /// share and the other format's fetch is admitted at once.
    #[tokio::test]
    async fn test_rubygems_remote_versions_burst_cannot_starve_other_formats_5973() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_slow(&upstream, "/versions", VERSIONS_DOC, Duration::from_secs(3)).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let repo = resolve_rubygems_repo(&state.db, &fx.repo_key)
            .await
            .unwrap_or_else(|_| panic!("remote repo resolves"));
        let budget = default_sized_budget(Duration::from_secs(30));

        let burst = spawn_fetches(8, &state, &repo, "versions", budget);
        // Let the burst take every reservation it can while upstream stalls.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let share = budget.family.budget().total_bytes();
        let held = budget.shared.total_bytes() - budget.shared.available_bytes();
        let other_format = tokio::time::timeout(
            Duration::from_secs(1),
            budget.shared.reserve(LARGE_METADATA_MAX_BYTES),
        )
        .await;
        let other_format_admitted = other_format.is_ok();
        drop(other_format);
        let responses = statuses(burst).await;
        fx.teardown().await;

        assert!(
            held <= share,
            "the /versions burst held {held} bytes of the shared budget, more than its \
             {share}-byte family share"
        );
        assert!(
            other_format_admitted,
            "another format's 128 MiB metadata reservation must not queue behind a \
             RubyGems /versions burst"
        );
        for resp in responses {
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "with a long enough wait every fetch of the burst is served"
            );
        }
        assert_eq!(budget.shared.available_bytes(), budget.shared.total_bytes());
        assert_eq!(budget.family.saturation(), 0.0);
    }

    /// A fetch that cannot be admitted to the family share within the wait
    /// answers 503 with `Retry-After` instead of queueing without a bound,
    /// while the fetches the share admitted are served normally.
    #[tokio::test]
    async fn test_rubygems_remote_versions_sheds_with_retry_after_5973() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_slow(&upstream, "/versions", VERSIONS_DOC, Duration::from_secs(2)).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let repo = resolve_rubygems_repo(&state.db, &fx.repo_key)
            .await
            .unwrap_or_else(|_| panic!("remote repo resolves"));
        let budget = default_sized_budget(Duration::from_millis(300));
        // The default share admits two cold fetches at the full cap.
        assert_eq!(
            budget.family.budget().total_bytes(),
            2 * LARGE_METADATA_MAX_BYTES
        );

        let responses = statuses(spawn_fetches(4, &state, &repo, "versions", budget)).await;
        fx.teardown().await;

        let (mut served, mut shed) = (0, 0);
        for resp in responses {
            match resp.status() {
                StatusCode::OK => served += 1,
                StatusCode::SERVICE_UNAVAILABLE => {
                    assert_eq!(resp.headers()[axum::http::header::RETRY_AFTER], "1");
                    shed += 1;
                }
                other => panic!("unexpected status {other}"),
            }
        }
        assert_eq!((served, shed), (2, 2));
        assert_eq!(budget.shared.available_bytes(), budget.shared.total_bytes());
    }

    /// Fetch `path` through the family fetch with an up-front reservation of
    /// `reserved` bytes, as a stale size lookup would choose it.
    async fn fetch_reserving(
        state: &SharedState,
        repo: &RepoInfo,
        budget: RemoteDocumentBudget,
        path: &str,
        reserved: usize,
    ) -> Result<proxy_helpers::CappedMetadataGet<proxy_helpers::FamilyMetadataPermit>, Response>
    {
        proxy_helpers::proxy_fetch_capped_family_reserved_in(
            budget.shared,
            budget.family,
            budget.wait,
            state.proxy_service.as_deref().expect("proxy service"),
            repo.id,
            &repo.key,
            repo.upstream_url.as_deref().expect("upstream"),
            path,
            LARGE_METADATA_MAX_BYTES,
            reserved,
        )
        .await
    }

    fn reserved_bytes(budget: &proxy_helpers::ProxyMetadataBudget) -> usize {
        budget.total_bytes() - budget.available_bytes()
    }

    /// A body larger than its up-front reservation (the cached entry grew
    /// between the size lookup and the read) is topped up, so the reservation
    /// covers every buffered byte while the body is held.
    #[tokio::test]
    async fn test_rubygems_remote_body_larger_than_its_reservation_is_topped_up_5973() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let doc = vec![b'v'; 64 * 1024];
        let upstream = wiremock::MockServer::start().await;
        mount_slow(&upstream, "/versions", &doc, Duration::ZERO).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let repo = resolve_rubygems_repo(&state.db, &fx.repo_key)
            .await
            .unwrap_or_else(|_| panic!("remote repo resolves"));
        let budget = default_sized_budget(Duration::from_secs(10));

        let fetched = fetch_reserving(&state, &repo, budget, "versions", 4096).await;
        let held = (
            reserved_bytes(budget.shared),
            reserved_bytes(budget.family.budget()),
        );
        let served = matches!(
            &fetched,
            Ok(proxy_helpers::CappedMetadataGet::Buffered { content, .. }) if content.len() == doc.len()
        );
        drop(fetched);
        fx.teardown().await;

        assert!(served, "the grown body is served");
        assert_eq!(
            held,
            (doc.len(), doc.len()),
            "4 KiB reserved up front plus the 60 KiB top-up cover the 64 KiB body"
        );
        assert_eq!(budget.shared.available_bytes(), budget.shared.total_bytes());
        assert_eq!(budget.family.saturation(), 0.0);
    }

    /// The top-up never waits on the request's own reservation: with a share
    /// smaller than the document, the up-front reservation is clamped to the
    /// whole share, so a blocking top-up could only be satisfied by this
    /// request letting go. It used to wait out the 10 s bound and answer 503
    /// for a body already fetched; it is now served at once, over-committed.
    #[tokio::test]
    async fn test_rubygems_remote_top_up_never_waits_on_its_own_reservation_5973() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let doc = vec![b'v'; 64 * 1024];
        let upstream = wiremock::MockServer::start().await;
        mount_slow(&upstream, "/versions", &doc, Duration::ZERO).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let repo = resolve_rubygems_repo(&state.db, &fx.repo_key)
            .await
            .unwrap_or_else(|_| panic!("remote repo resolves"));
        let wait = Duration::from_secs(10);
        let budget = RemoteDocumentBudget {
            family: Box::leak(Box::new(MetadataSubBudget::new(
                MetadataBudgetFamily::RubygemsRemote,
                16 * 1024,
            ))),
            ..default_sized_budget(wait)
        };

        let started = std::time::Instant::now();
        let fetched = fetch_reserving(&state, &repo, budget, "versions", 32 * 1024).await;
        let elapsed = started.elapsed();
        let share_held = budget.family.saturation();
        let served = matches!(
            &fetched,
            Ok(proxy_helpers::CappedMetadataGet::Buffered { content, .. }) if content.len() == doc.len()
        );
        drop(fetched);
        fx.teardown().await;

        assert!(
            served,
            "a body this request already fetched is served, not shed"
        );
        assert!(
            elapsed < wait / 2,
            "the top-up waited {elapsed:?} on the request's own reservation"
        );
        assert_eq!(
            share_held, 1.0,
            "the up-front reservation took the whole share"
        );
        assert_eq!(budget.family.saturation(), 0.0);
        assert_eq!(budget.shared.available_bytes(), budget.shared.total_bytes());
    }

    /// A fresh cached document reserves its own size, not the 128 MiB cap: with
    /// all but 1 MiB of the family share held elsewhere, a cached `/versions`
    /// is still served, while a document that is not cached yet (which must
    /// reserve the cap) sheds.
    #[tokio::test]
    async fn test_rubygems_remote_cached_document_reserves_its_size_5973() {
        let Some(fx) = tdh::Fixture::setup("remote", "rubygems").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_slow(&upstream, "/versions", VERSIONS_DOC, Duration::ZERO).await;
        mount_slow(&upstream, "/names", b"---\nrexml\n", Duration::ZERO).await;
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let repo = resolve_rubygems_repo(&state.db, &fx.repo_key)
            .await
            .unwrap_or_else(|_| panic!("remote repo resolves"));
        let budget = default_sized_budget(Duration::from_millis(300));

        let fetch = |path: &'static str| {
            let (state, repo) = (state.clone(), repo.clone());
            async move {
                match proxy_remote_document_in(
                    &state,
                    &repo,
                    path,
                    LARGE_METADATA_MAX_BYTES,
                    RemoteDocumentMode::Verbatim {
                        default_content_type: "text/plain; charset=utf-8",
                    },
                    budget,
                )
                .await
                {
                    Ok(resp) | Err(resp) => resp,
                }
            }
        };
        let cold = fetch("versions").await;
        let share = budget.family.budget().total_bytes();
        let elsewhere = budget
            .family
            .budget()
            .try_reserve(share - 1024 * 1024)
            .expect("the family share is idle");
        let cached = fetch("versions").await;
        let uncached = fetch("names").await;
        drop(elsewhere);
        fx.teardown().await;

        assert_eq!(cold.status(), StatusCode::OK);
        let cached_status = cached.status();
        let body = http_body_util::BodyExt::collect(cached.into_body())
            .await
            .expect("cached body")
            .to_bytes();
        assert_eq!(
            cached_status,
            StatusCode::OK,
            "a cached /versions reserves its size and fits the remaining 1 MiB"
        );
        assert_eq!(&body[..], VERSIONS_DOC);
        assert_eq!(
            uncached.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "an uncached document reserves the full cap"
        );
    }

    fn specs_gz(member: usize) -> Vec<u8> {
        let name = format!("virtual-member-{member}");
        let marshal =
            crate::formats::rubygems::marshal_specs_index(&[(name.as_str(), "1.0.0", "ruby")]);
        super::gzip_compress(&marshal).expect("gzip specs")
    }

    fn variant_specs_path(variant: usize) -> String {
        if variant == 0 {
            "specs.4.8.gz".to_string()
        } else {
            format!("specs-{variant}.4.8.gz")
        }
    }

    /// A public Virtual with `members` public Remote members on one delayable
    /// upstream. `path_variants` gives the slow builds distinct cache paths so
    /// they all hold cold reservations instead of sharing one proxy cache hit.
    struct VirtualSpecsRig {
        fx: tdh::Fixture,
        state: SharedState,
        virtual_id: uuid::Uuid,
        virtual_key: String,
        repos: Vec<(uuid::Uuid, std::path::PathBuf)>,
        _upstream: wiremock::MockServer,
        _cache_dir: tempfile::TempDir,
    }

    impl VirtualSpecsRig {
        async fn new(members: usize, path_variants: usize, delay: Duration) -> Self {
            let fx = tdh::Fixture::setup("remote", "rubygems")
                .await
                .expect("fixture");
            let upstream = wiremock::MockServer::start().await;
            use wiremock::matchers::{method, path as exact_path};
            use wiremock::{Mock, ResponseTemplate};

            for member in 0..members {
                for variant in 0..path_variants {
                    let file = variant_specs_path(variant);
                    Mock::given(method("GET"))
                        .and(exact_path(format!("/m{member}/{file}")))
                        .respond_with(
                            ResponseTemplate::new(200)
                                .set_body_bytes(specs_gz(member))
                                .insert_header("content-type", "application/gzip")
                                .set_delay(delay),
                        )
                        .mount(&upstream)
                        .await;
                }
            }

            let (state, cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
            let (virtual_id, virtual_key, virtual_dir) =
                tdh::create_repo(&fx.pool, "virtual", "rubygems").await;
            tdh::publish_repo(&fx.pool, virtual_id).await;
            let mut repos = vec![(virtual_id, virtual_dir)];
            for member in 0..members {
                let (id, _, dir) = tdh::create_repo(&fx.pool, "remote", "rubygems").await;
                sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                    .bind(format!("{}/m{member}", upstream.uri()))
                    .bind(id)
                    .execute(&fx.pool)
                    .await
                    .expect("point virtual member at upstream");
                tdh::link_virtual_member(&fx.pool, virtual_id, id, member as i32).await;
                tdh::publish_repo(&fx.pool, id).await;
                repos.push((id, dir));
            }

            Self {
                fx,
                state,
                virtual_id,
                virtual_key,
                repos,
                _upstream: upstream,
                _cache_dir: cache_dir,
            }
        }

        async fn teardown(self) {
            for (id, _) in &self.repos {
                let _ = sqlx::query(
                    "DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1 \
                     OR member_repo_id = $1",
                )
                .bind(id)
                .execute(&self.fx.pool)
                .await;
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(id)
                    .execute(&self.fx.pool)
                    .await;
            }
            for (_, dir) in &self.repos {
                let _ = std::fs::remove_dir_all(dir);
            }
            self.fx.teardown().await;
        }
    }

    /// #5977: several concurrent Virtual merges over N Remote members may hold
    /// at most the family's share of the shared budget, so another format's
    /// metadata reservation is admitted while they are in flight. Each merge
    /// is still served: the bounded wait is long enough for the queue to drain.
    #[tokio::test]
    async fn test_virtual_specs_merge_cannot_starve_other_formats_5977() {
        const MEMBERS: usize = 3;
        const MERGES: usize = 3;
        let rig = VirtualSpecsRig::new(MEMBERS, MERGES, Duration::from_millis(800)).await;
        let cap = LARGE_METADATA_MAX_BYTES;
        let budget = budget_with_total(MERGES * cap, Duration::from_secs(30));
        let proxy = rig.state.proxy_service.as_ref().expect("proxy").clone();
        let members =
            proxy_helpers::authorized_virtual_members(&rig.state.db, None, rig.virtual_id)
                .await
                .expect("public virtual members");
        let builds = (0..MERGES)
            .map(|variant| {
                let (state, proxy, members) = (rig.state.clone(), proxy.clone(), members.clone());
                let path = variant_specs_path(variant);
                tokio::spawn(async move {
                    super::build_merged_specs(
                        &state.db,
                        &proxy,
                        uuid::Uuid::new_v4(),
                        &members,
                        super::SpecsIndex::Releases,
                        &path,
                        budget,
                    )
                    .await
                })
            })
            .collect::<Vec<_>>();

        // Let the cold builds take every reservation they can while upstream
        // stalls, then ask for one cap as another format would.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let held = reserved_bytes(budget.shared);
        let other_format =
            tokio::time::timeout(Duration::from_millis(500), budget.shared.reserve(cap)).await;
        let other_format_admitted = other_format.is_ok();
        drop(other_format);
        let results = futures::future::join_all(builds).await;
        rig.teardown().await;

        let share = budget.family.budget().total_bytes();
        assert_eq!(
            share, cap,
            "a three-cap shared budget leaves one cap per family"
        );
        assert!(
            held <= share,
            "the Virtual merges held {held} bytes of the shared budget, more than their \
             {share}-byte family share"
        );
        assert!(
            other_format_admitted,
            "another format's metadata reservation must not queue behind Virtual specs merges"
        );
        for result in results {
            let built = result.expect("merge task");
            assert!(
                built.is_ok(),
                "every merge is served once its turn in the family share comes: {:?}",
                built.err()
            );
        }
        assert_eq!(budget.shared.available_bytes(), budget.shared.total_bytes());
        assert_eq!(budget.family.saturation(), 0.0);
    }

    /// #5977: one merge fetches its members one at a time, so even a share
    /// floored at one cap and an almost-immediate wait never sheds against the
    /// merge's own later members.
    #[tokio::test]
    async fn test_virtual_specs_merge_never_sheds_against_itself_5977() {
        const MEMBERS: usize = 4;
        let rig = VirtualSpecsRig::new(MEMBERS, 1, Duration::from_millis(300)).await;
        let cap = LARGE_METADATA_MAX_BYTES;
        let budget = budget_with_total(2 * cap, Duration::from_millis(100));
        let repo = super::resolve_rubygems_repo(&rig.state.db, &rig.virtual_key)
            .await
            .expect("virtual repo resolves");

        let response = super::serve_virtual_specs_index_in(
            &rig.state,
            &repo,
            None,
            super::SpecsIndex::Releases,
            budget,
        )
        .await
        .unwrap_or_else(|resp| resp);
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .expect("merged body")
            .to_bytes();
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let names = super::decode_upstream_specs(&body)
            .expect("merged index is gzipped Marshal")
            .into_iter()
            .map(|(name, _, _)| name.to_string())
            .collect::<Vec<_>>();
        for member in 0..MEMBERS {
            assert!(
                names
                    .iter()
                    .any(|name| name == &format!("virtual-member-{member}")),
                "the merge must carry every member: {names:?}"
            );
        }
        assert_eq!(budget.shared.available_bytes(), budget.shared.total_bytes());
        assert_eq!(budget.family.saturation(), 0.0);
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod age_policy_listing_7237_tests {
    use crate::api::handlers::test_db_helpers::{self as tdh, DatedFile};
    use axum::http::StatusCode;

    fn file(path: &'static str, body: &[u8], young: bool) -> DatedFile {
        DatedFile {
            path,
            body: body.to_vec(),
            young,
        }
    }

    /// #7237: upstream re-dates the compact index on every release, so on
    /// main one young gem held it. The young gem stays held
    #[tokio::test]
    async fn age_policy_serves_rubygems_listings_and_holds_the_young_gem_7237() {
        tdh::assert_age_policy_statuses(
            "rubygems",
            super::router,
            vec![
                file(
                    "versions",
                    b"created_at: 2026-12-17T00:00:00Z\n---\nrails 7.1.0 0123\n",
                    true,
                ),
                file("names", b"---\nrails\n", true),
                file("info/rails", b"---\n7.1.0 |checksum:0123\n", true),
                file("gems/rails-7.1.0.gem", b"young gem", true),
            ],
            &[
                ("versions", StatusCode::OK),
                ("names", StatusCode::OK),
                ("info/rails", StatusCode::OK),
                ("gems/rails-7.1.0.gem", StatusCode::CONFLICT),
            ],
        )
        .await;
    }
}
