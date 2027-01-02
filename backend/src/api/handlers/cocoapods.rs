//! CocoaPods Spec Repo API handlers.
//!
//! Implements the endpoints required for CocoaPods pod install and pod push.
//!
//! Routes are mounted at `/cocoapods/{repo_key}/...`:
//!   GET  /cocoapods/{repo_key}/CocoaPods-version.yml                     - CDN entrypoint
//!   GET  /cocoapods/{repo_key}/all_pods_versions_{a}_{b}_{c}.txt         - CDN shard index
//!   GET  /cocoapods/{repo_key}/deprecated_podspecs.txt                   - CDN deprecation list
//!   GET  /cocoapods/{repo_key}/Specs/{a}/{b}/{c}/{name}/{version}/{name}.podspec.json - Get podspec (CDN)
//!   GET  /cocoapods/{repo_key}/Specs/{name}/{version}/{name}.podspec.json - Get podspec (flat)
//!   GET  /cocoapods/{repo_key}/pods/{name}-{version}.tar.gz              - Download pod archive
//!   POST /cocoapods/{repo_key}/pods                                      - Push pod (auth required)
//!   GET  /cocoapods/{repo_key}/all_specs                                 - List all specs
//!
//! A real CocoaPods client resolves pods over the CDN layout: it probes
//! `CocoaPods-version.yml` to recognise the URL as a CDN source and to learn the
//! shard fan-out, reads the pre-rendered `all_pods_versions_*` index for the
//! shard a pod name hashes into, then fetches the podspec from the MD5-sharded
//! `Specs/` tree. Those files are generated on demand from the repository's
//! artifacts; see `crate::formats::cocoapods` for the layout rules. The flat
//! `Specs/{name}/{version}/...` layout and the `all_specs` JSON listing predate
//! CDN support and are kept for existing callers.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use tracing::info;

use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::handlers::upload_body::UploadBody;
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::formats::cocoapods::{self, CocoaPodsHandler};
use crate::models::repository::RepositoryType;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Push pod
        .route("/:repo_key/pods", post(push_pod))
        // List all specs
        .route("/:repo_key/all_specs", get(all_specs))
        // CDN entrypoint
        .route(
            &format!("/:repo_key/{}", cocoapods::CDN_VERSION_FILE),
            get(cdn_version_file),
        )
        // CDN deprecation list
        .route(
            &format!("/:repo_key/{}", cocoapods::CDN_DEPRECATED_PODSPECS_FILE),
            get(cdn_deprecated_podspecs),
        )
        // CDN shard index (all_pods_versions_{a}_{b}_{c}.txt). The shard is part
        // of the file name rather than the path, so this is matched as a single
        // segment and validated in the handler.
        .route("/:repo_key/:index_file", get(cdn_all_pods_versions))
        // Get podspec (CDN sharded layout and flat layout, dispatched by shape)
        .route("/:repo_key/Specs/*spec_path", get(get_podspec))
        // Download pod archive
        .route("/:repo_key/pods/*pod_file", get(download_pod))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_cocoapods_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["cocoapods"], "a CocoaPods").await
}

/// Resolve a repository for a CDN route, which only a hosted repository serves.
///
/// The CDN documents are rendered from the repository's own artifacts, so they
/// only describe a hosted repository truthfully. On a remote (proxy) repository
/// they would describe whatever happens to be cached: `pod repo add-cdn` would
/// succeed, and the client would then be told -- with no signal that the catalog
/// is partial -- that pods which exist upstream do not exist. On a virtual
/// repository, which owns no artifacts, they would describe an empty repository
/// even though `download_pod` resolves that repository's members. A 404 is the
/// honest answer for both: it is what these routes returned before the CDN
/// layout existed, and it makes `pod repo add-cdn` fail cleanly rather than
/// register a source that half-works.
///
/// Serving an upstream's CDN documents through a proxy repository is a separate
/// piece of work (it needs pull-through for the index and podspec documents,
/// not just the pod archives).
async fn resolve_hosted_cocoapods_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    let repo = resolve_cocoapods_repo(db, repo_key).await?;
    reject_cdn_if_not_hosted(&repo)?;
    Ok(repo)
}

/// Refuse a CDN route on a repository that is not hosted (`Local`/`Staging`).
#[allow(clippy::result_large_err)]
fn reject_cdn_if_not_hosted(repo: &RepoInfo) -> Result<(), Response> {
    let hosted =
        repo.repo_type == RepositoryType::Local || repo.repo_type == RepositoryType::Staging;
    if hosted {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "Not found").into_response())
    }
}

// ---------------------------------------------------------------------------
// GET /cocoapods/{repo_key}/CocoaPods-version.yml
// ---------------------------------------------------------------------------
//
// The CDN entrypoint. `pod repo add-cdn`, and the Podfile `source` resolution
// that follows it, GET this file first: a URL that does not serve it is not
// treated as a CDN source at all, so every later request is never made. The
// body tells the client the shard fan-out to use (`prefix_lengths`) and the
// minimum client version the layout supports (`Source::Metadata`).

async fn cdn_version_file(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    resolve_hosted_cocoapods_repo(&state.db, &repo_key).await?;

    let body = serde_yaml::to_string(&cocoapods::CdnMetadata::default()).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to render CDN metadata", &e),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/yaml")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /cocoapods/{repo_key}/deprecated_podspecs.txt
// ---------------------------------------------------------------------------
//
// The CDN's list of deprecated podspec paths. Artifact Keeper does not track
// podspec deprecation, so the list is empty, but it still has to be served: the
// client reads the file straight back off disk after downloading it
// (`CDNSource#deprecated_local_podspecs`) and a 404 leaves nothing to read.

async fn cdn_deprecated_podspecs(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    resolve_hosted_cocoapods_repo(&state.db, &repo_key).await?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain")
        .header(CONTENT_LENGTH, "0")
        .body(Body::empty())
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /cocoapods/{repo_key}/all_pods_versions_{a}_{b}_{c}.txt
// ---------------------------------------------------------------------------
//
// A CDN cannot be listed, so the client cannot discover a pod's versions by
// walking the `Specs/` tree. Instead each shard publishes a pre-rendered index
// of every pod that hashes into it, one pod per line:
//
//     <pod>/<version>/<version>/...
//
// The client picks the index file from the pod name alone, so a pod is only
// resolvable if it appears in the index for its own shard.

async fn cdn_all_pods_versions(
    State(state): State<SharedState>,
    Path((repo_key, index_file)): Path<(String, String)>,
) -> Result<Response, Response> {
    let shard = cocoapods::parse_cdn_index_file_name(&index_file)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Not found").into_response())?;
    let repo = resolve_hosted_cocoapods_repo(&state.db, &repo_key).await?;

    // The shard is selected in SQL rather than by reading the repository and
    // discarding the ~4095/4096 of it that belongs to other shards. These files
    // are anonymously reachable on a public repository and there are 4096 of
    // them, so a sweep of the whole index must not cost 4096 full reads of the
    // repository's artifacts.
    //
    // The shard fragments are consecutive slices off the front of the hash, so
    // their concatenation is exactly the first `CDN_SHARD_HEX_LEN` characters of
    // `md5(name)`, which is what `left(md5(name), N)` yields. Postgres hashes the
    // UTF-8 bytes of the name, the same bytes `cdn_shard_fragment` hashes, so the
    // two agree (including for the non-ASCII pod names that exist in the wild).
    //
    // `N` is spelled as a literal so that it matches the expression index
    // `idx_artifacts_repo_cocoapods_shard` (a bound parameter would not), and the
    // assertion below turns any drift from `CDN_PREFIX_LENGTHS` into a build
    // failure rather than a silently unindexed scan.
    const _: () = assert!(
        cocoapods::CDN_SHARD_HEX_LEN == 3,
        "the shard prefix length is inlined into the index query and its \
         expression index; update both when CDN_PREFIX_LENGTHS changes"
    );
    let shard_prefix = shard.concat();

    let artifacts = sqlx::query!(
        r#"
        SELECT name, version
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND left(md5(name), 3) = $2
          AND (
            quarantine_status IS NULL
            OR quarantine_status IN ('released', 'clean', 'unscanned', 'flagged')
            OR (
              quarantine_status = 'quarantined'
              AND quarantine_until IS NOT NULL
              AND quarantine_until <= NOW()
            )
          )
        "#,
        repo.id,
        shard_prefix,
    )
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Group versions by pod name. BTree collections give the deterministic,
    // sorted output the trunk CDN publishes; the client sorts versions itself, so
    // the order within a line is presentational only.
    let mut versions_by_pod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for artifact in artifacts {
        let Some(version) = artifact.version else {
            continue;
        };
        // `push_pod` rejects a name or version that could not be rendered into a
        // line-oriented record, but rows written before that gate existed cannot
        // be trusted: a `/` or newline here would close this pod's record and
        // open a synthetic one for a pod the publisher does not own. Skip such a
        // row rather than emit it.
        if !cocoapods::is_indexable_pod(&artifact.name, &version) {
            tracing::warn!(
                repository_id = %repo.id,
                name = ?artifact.name,
                "skipping artifact with a name/version that is not representable \
                 in the CocoaPods shard index",
            );
            continue;
        }
        versions_by_pod
            .entry(artifact.name)
            .or_default()
            .insert(version);
    }

    let mut body = String::new();
    for (pod, versions) in &versions_by_pod {
        body.push_str(pod);
        for version in versions {
            body.push('/');
            body.push_str(version);
        }
        body.push('\n');
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /cocoapods/{repo_key}/Specs/{a}/{b}/{c}/{name}/{version}/{name}.podspec.json
// GET /cocoapods/{repo_key}/Specs/{name}/{version}/{name}.podspec.json
// ---------------------------------------------------------------------------

async fn get_podspec(
    State(state): State<SharedState>,
    Path((repo_key, spec_path)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_cocoapods_repo(&state.db, &repo_key).await?;

    let spec_path = spec_path.trim_start_matches('/');

    // Validate via the format handler, which accepts both the CDN MD5-sharded
    // layout and the flat layout.
    let full_path = format!("Specs/{}", spec_path);
    let path_info = CocoaPodsHandler::parse_path(&full_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid path: {}", e)).into_response())?;

    // The sharded tree is part of the CDN layout, so it is served on the same
    // terms as the CDN entrypoints. The flat tree predates the CDN layout and is
    // left as it was.
    let cdn_layout = path_info.layout == cocoapods::CocoaPodsSpecLayout::Cdn;
    if cdn_layout {
        reject_cdn_if_not_hosted(&repo)?;
    }

    // Find the artifact.
    //
    // The CDN tree is looked up case-sensitively: the shard is keyed by the MD5
    // of the exact bytes of the name, `parse_path` has already checked the
    // requested name against the requested shard, and the index only ever
    // publishes the canonical name -- so a case-folded match here would serve
    // `Alamofire` under the shard of `alamofire`, a path the real CDN 404s. The
    // flat tree keeps the case-insensitive lookup it has always had.
    let artifact = sqlx::query!(
        r#"
        SELECT a.id, a.storage_key, am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND (
            CASE WHEN $4 THEN a.name = $2 ELSE LOWER(a.name) = LOWER($2) END
          )
          AND a.version = $3
        LIMIT 1
        "#,
        repo.id,
        path_info.name,
        path_info.version,
        cdn_layout,
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: the podspec of a proxy-cache row is read only after its cache
    // sidecar is checked.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, None)
    })
    .await?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Podspec not found").into_response())?;

    // A held pod must not have its podspec served: `download_pod` blocks the
    // archive, so serving the spec only sends the client to a download it cannot
    // complete.
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    // Return the podspec from metadata if available, otherwise read from storage
    let podspec_from_meta: Option<String> = artifact
        .metadata
        .as_ref()
        .and_then(|m| m.get("podspec"))
        .map(|v| serde_json::to_string(v).unwrap_or_default());

    if let Some(podspec_json) = podspec_from_meta {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(podspec_json))
            .unwrap());
    }

    // Fall back to reading the podspec file from storage. The sidecar sits
    // next to the archive the row recorded (#5662): under the repo-scoped
    // `cocoapods/{repository_id}/...` key for a pod pushed to a cloud backend
    // since the fix, under the legacy flat key for one pushed before it.
    let podspec_key = podspec_sidecar_key(&artifact.storage_key)
        .unwrap_or_else(|| build_cocoapods_podspec_key(&path_info.name, &path_info.version));
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    let content = storage
        .get(&podspec_key)
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, content.len().to_string())
        .body(Body::from(content))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /cocoapods/{repo_key}/pods/{name}-{version}.tar.gz — Download pod archive
// ---------------------------------------------------------------------------

async fn download_pod(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, pod_file)): Path<(String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_cocoapods_repo(&state.db, &repo_key).await?;

    let filename = pod_file.trim_start_matches('/');
    // #4365 item 3 (#4109): on a proxying repository the file name is joined
    // into the upstream path and keys the proxy cache.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[filename],
    )?;

    // Parse the pod path to extract name and version
    let full_path = format!("pods/{}", filename);
    let path_info = CocoaPodsHandler::parse_path(&full_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid path: {}", e)).into_response())?;

    // Find artifact by name and version
    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND LOWER(name) = LOWER($2)
          AND version = $3
        LIMIT 1
        "#,
        repo.id,
        path_info.name,
        path_info.version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: a proxy-cache row is served only after its cache sidecar is
    // checked: one nothing vouches for is no row (a Remote resolves it through
    // its proxy path below), a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Pod not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // #4109: scan-on-proxy routes the pod archive through the inline
            // scan-and-block gate INSTEAD of the streaming paths below: the
            // Remote arm when this repository scans, the Virtual walk when
            // any Remote member scans. Repositories that have not opted in
            // are unchanged.
            if let Some(served) = serve_scanned_pod_download(
                &state,
                auth.as_ref(),
                &repo,
                filename,
                (&path_info.name, &path_info.version),
                &ctx,
            )
            .await?
            {
                return served;
            }
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    let upstream_path = format!("pods/{}", filename);
                    // #1608 Phase 4: stream the pod archive to the client while
                    // teeing to the proxy cache, instead of buffering the whole
                    // pod in memory. Single-flight via the merged coordinator
                    // (#1609).
                    let response = proxy_helpers::proxy_fetch_streaming(
                        proxy,
                        repo.id,
                        &repo_key,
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
                        &repo_key,
                        &upstream_path,
                        &ctx,
                    )
                    .await;
                    return Ok(response);
                }
            }
            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                let db = state.db.clone();
                let upstream_path = format!("pods/{}", filename);
                let vname = path_info.name.clone();
                let vversion = path_info.version.clone();
                let result = proxy_helpers::resolve_virtual_download(
                    &state.db,
                    auth.as_ref(),
                    state.proxy_service.as_deref(),
                    repo.id,
                    &upstream_path,
                    Some(&ctx),
                    |member_id, location| {
                        let db = db.clone();
                        let state = state.clone();
                        let vname = vname.clone();
                        let vversion = vversion.clone();
                        async move {
                            proxy_helpers::local_fetch_by_name_version(
                                &db, &state, member_id, &location, &vname, &vversion,
                            )
                            .await
                        }
                    },
                )
                .await?;

                return proxy_helpers::stream_fetch_result(
                    result,
                    "application/octet-stream",
                    None,
                );
            }
            return Err(not_found);
        }
    };

    // Read from storage
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    // #4514: a row a scanning Remote holds goes through the scan gate.
    let proxy_helpers::StoredRowBody { body: stream, scan } = proxy_helpers::open_stored_row(
        &state,
        storage.as_ref(),
        &proxy_helpers::StoredRow {
            repo: &repo,
            filename,
            artifact_id: artifact.id,
            storage_key: &artifact.storage_key,
            size_bytes: artifact.size_bytes,
            is_head: ctx.is_head,
        },
        PodArchive {
            name: &path_info.name,
            version: &path_info.version,
        },
    )
    .await?;

    // Record download
    crate::services::artifact_service::record_download_key(
        artifact.id,
        &ctx,
        &artifact.storage_key,
    );

    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/gzip")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .body(Body::from_stream(stream))
            .unwrap(),
    ))
}

// ---------------------------------------------------------------------------
// POST /cocoapods/{repo_key}/pods — Push pod (body is tar.gz with podspec)
// ---------------------------------------------------------------------------

async fn push_pod(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    let user_id = require_auth_basic_scope(auth, "cocoapods", "write:artifacts")?.user_id;
    let repo = resolve_cocoapods_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Empty pod archive").into_response());
    }

    // Try to extract podspec from the archive body.
    // The body should contain a tar.gz with a podspec.json inside.
    // #2561: permit-scoped decode; on saturation it waits briefly
    // for a slot, then sheds 503 (#6230).
    let podspec = crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
        extract_podspec_from_archive(&body)
    })
    .await
    .map_err(|e| e.into_response())?
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid pod archive: {}", e),
        )
            .into_response()
    })?;

    let pod_name = &podspec.name;
    let pod_version = &podspec.version;

    // The name and version come from the uploaded podspec JSON and are written
    // verbatim into the line-oriented CDN shard index, so they have to satisfy
    // the CocoaPods naming rules before they are stored. Without this, a
    // publisher can put a `/` or a newline in the name and, by brute-forcing a
    // name into another pod's 4096-way shard, inject a synthetic record for a pod
    // it does not own. See `formats::cocoapods` for the rule and how it was
    // checked against the published trunk index.
    cocoapods::validate_pod_name(pod_name)
        .map_err(|e| (StatusCode::BAD_REQUEST, e).into_response())?;
    cocoapods::validate_pod_version(pod_version)
        .map_err(|e| (StatusCode::BAD_REQUEST, e).into_response())?;

    let filename = build_cocoapods_filename(pod_name, pod_version);
    let artifact_path = build_cocoapods_artifact_path(pod_name, pod_version);

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let computed_sha256 = format!("{:x}", hasher.finalize());

    // Check for duplicate
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        repo.id,
        artifact_path
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    if existing.is_some() {
        return Err((StatusCode::CONFLICT, "Pod version already exists").into_response());
    }
    // GHSA-2f3m-rx6c-qp6f: the path keeps the name's case while downloads
    // match it case-insensitively, so a case variant of a live or trashed
    // version is the same release at another path.
    super::refuse_version_at_other_path(
        &state.db,
        repo.id,
        (pod_name, pod_version, &artifact_path),
        super::VersionIdentity::Exact,
        || (StatusCode::CONFLICT, "Pod version already exists").into_response(),
    )
    .await?;

    // Refuse an over-quota upload before a soft-deleted row at this path is
    // purged (#4422).
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        body.len() as i64,
    )
    .await?;

    // GHSA-2f3m-rx6c-qp6f: a trashed release comes back with its own bytes only.
    super::purge_tombstone_for_republish(
        &state.db,
        crate::models::repository::RepositoryFormat::Cocoapods,
        repo.id,
        &artifact_path,
        &computed_sha256,
    )
    .await?;
    // Store the pod archive. Repo-scoped on a shared cloud namespace (#5662),
    // so two repositories holding the same pod version do not collide on one
    // key; downloads go through the row's storage_key and the podspec sidecar
    // is read next to it, so legacy flat-key pods keep serving.
    let key_scheme = crate::storage::StorageKeyScheme::from_env();
    let storage_key = key_scheme.write_key(
        &repo.storage_backend,
        COCOAPODS_KEY_PREFIX,
        repo.id,
        &cocoapods_archive_path(pod_name, pod_version),
    );
    proxy_helpers::guard_cross_repo_write(&state, repo.id, &repo.storage_backend, &storage_key)
        .await?;
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    storage
        .put(&storage_key, body.clone())
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    // Also store the podspec JSON separately for direct retrieval
    let podspec_key = key_scheme.write_key(
        &repo.storage_backend,
        COCOAPODS_KEY_PREFIX,
        repo.id,
        &cocoapods_podspec_path(pod_name, pod_version),
    );
    let podspec_json = serde_json::to_vec(&podspec).unwrap_or_default();
    proxy_helpers::guard_cross_repo_write(&state, repo.id, &repo.storage_backend, &podspec_key)
        .await?;
    storage
        .put(&podspec_key, Bytes::from(podspec_json))
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    // Build metadata JSON
    let pod_metadata = build_cocoapods_metadata(&podspec, &filename);

    let size_bytes = body.len() as i64;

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
        pod_name,
        pod_version.to_string(),
        size_bytes,
        computed_sha256,
        "application/gzip",
        storage_key,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::api::handlers::db_err)?;
    crate::services::quarantine_service::apply_upload_hold_hosted(&mut tx, repo.id, artifact_id)
        .await
        .map_err(axum::response::IntoResponse::into_response)?;
    tx.commit().await.map_err(crate::api::handlers::db_err)?;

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
        VALUES ($1, 'cocoapods', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        pod_metadata,
    )
    .execute(&state.db)
    .await;

    // Surface the pod on the Packages page (#3659), keyed on the podspec's
    // own name/version with its `summary` as the description.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "cocoapods",
        pod_name,
        pod_version,
        size_bytes,
        &computed_sha256,
        podspec.summary.as_deref().filter(|d| !d.is_empty()),
    )
    .await;

    // #4725: fan out to subscribed push peers.
    super::queue_push_sync_tasks_for_upload(
        &state.db,
        &headers,
        repo.id,
        artifact_id,
        &artifact_path,
        size_bytes,
    )
    .await;

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    info!(
        "CocoaPods push: {} {} ({}) to repo {}",
        pod_name, pod_version, filename, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Body::from("Successfully registered pod"))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /cocoapods/{repo_key}/all_specs — List all specs (JSON)
// ---------------------------------------------------------------------------

async fn all_specs(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_cocoapods_repo(&state.db, &repo_key).await?;

    let held = crate::services::quarantine_service::held_listing_ids(&state.db, &[repo.id], None)
        .await
        .map_err(IntoResponse::into_response)?;
    let artifacts: Vec<(String, Option<String>, Option<serde_json::Value>)> = sqlx::query_as(
        r#"
        SELECT a.name, a.version, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND a.id <> ALL($2)
        ORDER BY a.name, a.created_at DESC
        "#,
    )
    .bind(repo.id)
    .bind(&held)
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Group versions by pod name
    let mut specs: std::collections::HashMap<String, Vec<serde_json::Value>> =
        std::collections::HashMap::new();

    for (name, version, metadata) in artifacts {
        let version = version.unwrap_or_default();

        let summary = metadata
            .as_ref()
            .and_then(|m| m.get("podspec"))
            .and_then(|ps| ps.get("summary"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let version_info = serde_json::json!({
            "version": version,
            "summary": summary,
        });

        specs.entry(name).or_default().push(version_info);
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&specs).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

use crate::formats::cocoapods::PodSpec;

/// Extract a podspec.json from a tar.gz archive.
///
/// Scans the archive entries for any file ending in `.podspec.json` and
/// deserializes it into a PodSpec.
fn extract_podspec_from_archive(data: &[u8]) -> Result<PodSpec, String> {
    // Bound the gzip/tar decompression: total-byte budget + entry-count cap +
    // per-metadata-entry cap so a crafted pod archive cannot inflate unbounded
    // during metadata parsing (#2556).
    let contents = crate::util::bounded_archive::read_metadata_from_tar_gz(data, |path| {
        path.to_string_lossy().ends_with(".podspec.json")
    })
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "No .podspec.json found in archive".to_string())?;

    let podspec: PodSpec =
        serde_json::from_slice(&contents).map_err(|e| format!("Invalid podspec JSON: {}", e))?;

    Ok(podspec)
}

// ---------------------------------------------------------------------------
// Path/key builders (single source of truth; unit tests pin these against
// hardcoded literals so a format change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Build the filename for a CocoaPods archive.
fn build_cocoapods_filename(name: &str, version: &str) -> String {
    format!("{}-{}.tar.gz", name, version)
}

/// Build the artifact path for a CocoaPods package.
fn build_cocoapods_artifact_path(name: &str, version: &str) -> String {
    let filename = build_cocoapods_filename(name, version);
    format!("{}/{}/{}", name, version, filename)
}

/// Storage-key prefix of CocoaPods objects.
const COCOAPODS_KEY_PREFIX: &str = "cocoapods";

/// A pod archive's path under [`COCOAPODS_KEY_PREFIX`]
/// (`{name}/{version}/{name}-{version}.tar.gz`).
fn cocoapods_archive_path(name: &str, version: &str) -> String {
    format!(
        "{}/{}/{}",
        name,
        version,
        build_cocoapods_filename(name, version)
    )
}

/// A podspec sidecar's path under [`COCOAPODS_KEY_PREFIX`]
/// (`{name}/{version}/{name}.podspec.json`).
fn cocoapods_podspec_path(name: &str, version: &str) -> String {
    format!("{}/{}/{}.podspec.json", name, version, name)
}

/// The legacy flat storage key of a CocoaPods podspec JSON file.
fn build_cocoapods_podspec_key(name: &str, version: &str) -> String {
    format!(
        "{COCOAPODS_KEY_PREFIX}/{}",
        cocoapods_podspec_path(name, version)
    )
}

/// The podspec sidecar written next to the archive at `archive_key` (#5662):
/// `{dir}/{name}.podspec.json` for an archive at
/// `{..}/{name}/{version}/{name}-{version}.tar.gz`. It holds for the legacy
/// flat key and the repo-scoped one alike, and it names the pod as it was
/// pushed rather than as a case-folded request spelled it. `None` for a key
/// of another shape.
fn podspec_sidecar_key(archive_key: &str) -> Option<String> {
    let (dir, _file) = archive_key.rsplit_once('/')?;
    let (name_dir, _version) = dir.rsplit_once('/')?;
    let name = name_dir.rsplit('/').next().filter(|n| !n.is_empty())?;
    Some(format!("{dir}/{name}.podspec.json"))
}

/// Build the metadata JSON for a published pod.
fn build_cocoapods_metadata(podspec: &PodSpec, filename: &str) -> serde_json::Value {
    serde_json::json!({
        "podspec": serde_json::to_value(podspec).unwrap_or_default(),
        "filename": filename,
    })
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for pod archives (#4109, on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// The canonical `(cache_key, scannable)` decision for a proxied pod archive
/// (#4365 item 1): every file on the pod route is a package, cached under
/// the `pods/{file}` path the streaming arm commits to.
fn pod_serve_key(filename: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(&format!("pods/{filename}"))
}

/// The CocoaPods half of the generic gate: a pod archive must be the pod
/// version the request names (#4109).
struct PodArchive<'a> {
    name: &'a str,
    version: &'a str,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for PodArchive<'_> {
    const LABEL: &'static str = "cocoapods pod archive";
    const CONTENT_TYPE: &'static str = "application/octet-stream";

    fn requested(&self) -> String {
        format!("{} {}", self.name, self.version)
    }

    fn identity(
        &self,
        _filename: &str,
        bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        pod_archive_identity(self.name, self.version, bytes)
    }
}

/// What a pod archive says about itself (#4109): the pod's own
/// `{name}.podspec.json`, at the archive root or one directory down, must
/// declare the requested name and version. The bundled scanner has no
/// CocoaPods advisory data, so an archive that agrees is graded on its
/// contents (a vendored package of an ecosystem it does grade).
fn pod_archive_identity(
    name: &str,
    version: &str,
    bytes: &Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{read_tar_gz_entry, ArchiveIdentity};
    let spec_name = format!("{name}.podspec.json").to_ascii_lowercase();
    let manifest = read_tar_gz_entry(bytes, |path| {
        let path = path.strip_prefix("./").unwrap_or(path);
        path.components().count() <= 2
            && path
                .file_name()
                .is_some_and(|f| f.to_string_lossy().to_ascii_lowercase() == spec_name)
    });
    let body = match manifest {
        Ok(Some(body)) => body,
        Ok(None) => return ArchiveIdentity::Unreadable(format!("no top-level {spec_name}")),
        Err(e) => return ArchiveIdentity::Unreadable(e),
    };
    let Ok(spec) = serde_json::from_slice::<PodSpec>(&body) else {
        return ArchiveIdentity::Unreadable("podspec.json does not parse".to_string());
    };
    if !spec.name.eq_ignore_ascii_case(name) || spec.version.trim() != version {
        return ArchiveIdentity::Disagrees(format!(
            "podspec declares {} {}",
            spec.name, spec.version
        ));
    }
    ArchiveIdentity::ContentGraded
}

/// Inline scan-and-block for one pod archive from one Remote repository
/// (#4109).
async fn serve_scanned_pod_archive(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    filename: &str,
    (name, version): (&str, &str),
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let serve_key = pod_serve_key(filename);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: crate::models::repository::RepositoryFormat::Cocoapods,
        source_path: &serve_key.cache_key,
        cache_path: &serve_key.cache_key,
        filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: PodArchive { name, version },
        disposition: None,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of the pod route (#4109): `Ok(None)` when nothing
/// scans, so the caller keeps its untouched path.
async fn serve_scanned_pod_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    filename: &str,
    (name, version): (&str, &str),
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    use crate::api::handlers::proxy_scan_archive::{LocalLookup, ScannedRoute};
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let serve_key = pod_serve_key(filename);
    let route = ScannedRoute {
        upstream_path: &serve_key.cache_key,
        lookup: LocalLookup::NameVersion { name, version },
        default_content_type: "application/octet-stream",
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
            serve_scanned_pod_archive(
                state,
                proxy,
                (id, &key, &upstream_url),
                filename,
                (name, version),
                policy,
                ctx,
            )
            .await
        },
    )
    .await
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn test_remote_pod_download_streams_upstream_blob_1608() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "cocoapods").await else {
            return;
        };
        let server = MockServer::start().await;
        // A small deterministic body stands in for a large artifact; the point
        // is to exercise the streaming pull-through branch (proxy_fetch_streaming)
        // added in #1608 Phase 4, not the body size.
        let blob: &[u8] = b"\x00\x01\x02 #1608 phase4 streamed proxy blob \x03\x04\x05";
        Mock::given(method("GET"))
            .and(path("/pods/AFNetworking-4.0.1.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/pods/AFNetworking-4.0.1.tar.gz",
                key = fx.repo_key
            )),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 from streamed remote download, got {status}");
        }
        assert_eq!(&body[..], blob, "streamed body must equal upstream bytes");
        teardown().await;
    }
    use super::*;
    use crate::formats::cocoapods::PodSpec;

    /// The legacy flat storage key of a CocoaPods archive.
    fn build_cocoapods_storage_key(name: &str, version: &str) -> String {
        format!(
            "{COCOAPODS_KEY_PREFIX}/{}",
            cocoapods_archive_path(name, version)
        )
    }

    // -----------------------------------------------------------------------
    // CDN routing
    // -----------------------------------------------------------------------

    /// The CDN shard index is matched as a bare path segment, so it sits
    /// alongside the static `all_specs` / `Specs` / `pods` segments in the same
    /// position. Building the router asserts those do not collide.
    #[test]
    fn test_router_builds_with_cdn_routes() {
        let _ = super::router();
    }

    // -----------------------------------------------------------------------
    // extract_credentials
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // extract_podspec_from_archive
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_podspec_from_archive_empty() {
        let result = extract_podspec_from_archive(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_podspec_from_archive_invalid_data() {
        let result = extract_podspec_from_archive(b"not a gzip archive");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_podspec_from_archive_no_podspec() {
        // Create a valid tar.gz with no .podspec.json file
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let data = b"random content";
            let mut header = tar::Header::new_gnu();
            header.set_path("README.md").unwrap();
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append(&header, &data[..]).unwrap();
            builder.finish().unwrap();
        }

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        let compressed = gz.finish().unwrap();

        let result = extract_podspec_from_archive(&compressed);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("No .podspec.json found"));
    }

    #[test]
    fn test_extract_podspec_from_archive_valid() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let podspec_json = serde_json::json!({
            "name": "Alamofire",
            "version": "5.8.0",
            "summary": "HTTP Networking in Swift",
            "homepage": "https://github.com/Alamofire/Alamofire",
        });
        let podspec_bytes = serde_json::to_vec(&podspec_json).unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_path("Alamofire.podspec.json").unwrap();
            header.set_size(podspec_bytes.len() as u64);
            header.set_cksum();
            builder.append(&header, &podspec_bytes[..]).unwrap();
            builder.finish().unwrap();
        }

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        let compressed = gz.finish().unwrap();

        let result = extract_podspec_from_archive(&compressed);
        assert!(result.is_ok());
        let podspec = result.unwrap();
        assert_eq!(podspec.name, "Alamofire");
        assert_eq!(podspec.version, "5.8.0");
    }

    /// End-to-end regression for #1286 at the handler layer: a publisher
    /// uploads a tar.gz whose `*.podspec.json` carries linker fields that the
    /// `PodSpec` struct historically did not name (`vendored_frameworks`,
    /// `xcconfig`, `preserve_paths`, `requires_arc`, `documentation_url`,
    /// `screenshots`). After extraction + serialization, every one of those
    /// fields must still be present in the JSON that the
    /// `Specs/<name>/<version>/<name>.podspec.json` endpoint will serve to the
    /// CocoaPods client.
    #[test]
    fn test_extract_podspec_from_archive_preserves_linker_fields() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let podspec_json = serde_json::json!({
            "name": "MyLibrary",
            "version": "2.8.45",
            "summary": "MyCompany MyLibrary",
            "description": "Library of my company",
            "homepage": "https://github.com/",
            "documentation_url": "https://github.com/",
            "screenshots": "https://github.com/",
            "license": { "type": "Apache 2.0", "file": "LICENSE" },
            "authors": { "My Company": "devteam@my.company" },
            "platforms": { "osx": "10.13", "ios": "11.2" },
            "source": { "http": "https://ak.int.local/cocoapods/repo/pods/MyLibrary-2.8.45.tar.gz" },
            "preserve_paths": ["MyLibrary.xcframework"],
            "vendored_frameworks": "MyLibrary.xcframework",
            "xcconfig": { "LD_RUNPATH_SEARCH_PATHS": "@loader_path/../Frameworks" },
            "requires_arc": true,
        });
        let podspec_bytes = serde_json::to_vec(&podspec_json).unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_path("MyLibrary.podspec.json").unwrap();
            header.set_size(podspec_bytes.len() as u64);
            header.set_cksum();
            builder.append(&header, &podspec_bytes[..]).unwrap();
            builder.finish().unwrap();
        }

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        let compressed = gz.finish().unwrap();

        let podspec = extract_podspec_from_archive(&compressed).unwrap();
        assert_eq!(podspec.name, "MyLibrary");
        assert_eq!(podspec.version, "2.8.45");

        // Re-serialize as the handler would when storing or serving the JSON.
        let served = serde_json::to_value(&podspec).unwrap();
        for field in [
            "documentation_url",
            "screenshots",
            "preserve_paths",
            "vendored_frameworks",
            "xcconfig",
            "requires_arc",
            "description",
        ] {
            assert_eq!(
                served.get(field),
                podspec_json.get(field),
                "podspec field {} was dropped between archive extraction and serving (regression for #1286)",
                field,
            );
        }
    }

    // -----------------------------------------------------------------------
    // build_cocoapods_filename
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_cocoapods_filename() {
        assert_eq!(
            build_cocoapods_filename("Alamofire", "5.8.0"),
            "Alamofire-5.8.0.tar.gz"
        );
    }

    #[test]
    fn test_build_cocoapods_filename_prerelease() {
        assert_eq!(
            build_cocoapods_filename("Moya", "15.0.0-beta.1"),
            "Moya-15.0.0-beta.1.tar.gz"
        );
    }

    #[test]
    fn test_build_cocoapods_filename_ends_with_tar_gz() {
        let f = build_cocoapods_filename("SnapKit", "5.7.1");
        assert!(f.ends_with(".tar.gz"));
    }

    // -----------------------------------------------------------------------
    // build_cocoapods_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_cocoapods_artifact_path() {
        assert_eq!(
            build_cocoapods_artifact_path("Moya", "15.0.0"),
            "Moya/15.0.0/Moya-15.0.0.tar.gz"
        );
    }

    #[test]
    fn test_build_cocoapods_artifact_path_simple() {
        assert_eq!(
            build_cocoapods_artifact_path("SnapKit", "5.7.1"),
            "SnapKit/5.7.1/SnapKit-5.7.1.tar.gz"
        );
    }

    #[test]
    fn test_build_cocoapods_artifact_path_contains_name() {
        let path = build_cocoapods_artifact_path("AFNetworking", "4.0.0");
        assert!(path.starts_with("AFNetworking/"));
    }

    // -----------------------------------------------------------------------
    // build_cocoapods_storage_key
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_cocoapods_storage_key() {
        assert_eq!(
            build_cocoapods_storage_key("SnapKit", "5.7.1"),
            "cocoapods/SnapKit/5.7.1/SnapKit-5.7.1.tar.gz"
        );
    }

    #[test]
    fn test_build_cocoapods_storage_key_starts_with_cocoapods() {
        let key = build_cocoapods_storage_key("Alamofire", "5.8.0");
        assert!(key.starts_with("cocoapods/"));
    }

    #[test]
    fn test_build_cocoapods_storage_key_ends_with_tar_gz() {
        let key = build_cocoapods_storage_key("Moya", "15.0.0");
        assert!(key.ends_with(".tar.gz"));
    }

    // -----------------------------------------------------------------------
    // build_cocoapods_podspec_key
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_cocoapods_podspec_key() {
        assert_eq!(
            build_cocoapods_podspec_key("AFNetworking", "4.0.0"),
            "cocoapods/AFNetworking/4.0.0/AFNetworking.podspec.json"
        );
    }

    #[test]
    fn test_build_cocoapods_podspec_key_ends_with_podspec_json() {
        let key = build_cocoapods_podspec_key("Alamofire", "5.8.0");
        assert!(key.ends_with(".podspec.json"));
    }

    #[test]
    fn test_build_cocoapods_podspec_key_contains_name_twice() {
        let key = build_cocoapods_podspec_key("SnapKit", "5.7.1");
        // The name appears in both the directory path and the filename
        assert_eq!(key.matches("SnapKit").count(), 2); // cocoapods/SnapKit/5.7.1/SnapKit.podspec.json
    }

    /// #5662: on a shared cloud namespace both objects of a pod are written
    /// under `cocoapods/{repository_id}/`; filesystem storage and the flat
    /// scheme keep the legacy keys. The sidecar is found next to either.
    #[test]
    fn test_cocoapods_keys_are_repo_scoped_on_cloud_5662() {
        use crate::storage::StorageKeyScheme;
        let repo = uuid::Uuid::new_v4();
        for backend in ["s3", "gcs", "azure"] {
            let archive = StorageKeyScheme::RepoScoped.write_key(
                backend,
                COCOAPODS_KEY_PREFIX,
                repo,
                &cocoapods_archive_path("SnapKit", "5.7.1"),
            );
            assert_eq!(
                archive,
                format!("cocoapods/{repo}/SnapKit/5.7.1/SnapKit-5.7.1.tar.gz")
            );
            assert_eq!(
                podspec_sidecar_key(&archive).as_deref(),
                Some(format!("cocoapods/{repo}/SnapKit/5.7.1/SnapKit.podspec.json").as_str())
            );
            assert_eq!(
                StorageKeyScheme::RepoScoped.write_key(
                    backend,
                    COCOAPODS_KEY_PREFIX,
                    repo,
                    &cocoapods_podspec_path("SnapKit", "5.7.1"),
                ),
                format!("cocoapods/{repo}/SnapKit/5.7.1/SnapKit.podspec.json")
            );
            assert_eq!(
                StorageKeyScheme::Flat.write_key(
                    backend,
                    COCOAPODS_KEY_PREFIX,
                    repo,
                    &cocoapods_archive_path("SnapKit", "5.7.1"),
                ),
                build_cocoapods_storage_key("SnapKit", "5.7.1")
            );
        }
        assert_eq!(
            StorageKeyScheme::RepoScoped.write_key(
                "filesystem",
                COCOAPODS_KEY_PREFIX,
                repo,
                &cocoapods_archive_path("SnapKit", "5.7.1"),
            ),
            build_cocoapods_storage_key("SnapKit", "5.7.1")
        );
        assert_eq!(
            podspec_sidecar_key(&build_cocoapods_storage_key("SnapKit", "5.7.1")).as_deref(),
            Some(build_cocoapods_podspec_key("SnapKit", "5.7.1").as_str())
        );
        assert_eq!(podspec_sidecar_key("no-slash.tar.gz"), None);
        assert_eq!(podspec_sidecar_key("/5.7.1/x.tar.gz"), None);
    }

    // -----------------------------------------------------------------------
    // build_cocoapods_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_cocoapods_metadata() {
        let podspec = PodSpec {
            name: "Alamofire".to_string(),
            version: "5.8.0".to_string(),
            summary: Some("HTTP Networking in Swift".to_string()),
            homepage: Some("https://github.com/Alamofire/Alamofire".to_string()),
            license: None,
            authors: None,
            source: None,
            platforms: None,
            dependencies: None,
            extra: std::collections::HashMap::new(),
        };
        let meta = build_cocoapods_metadata(&podspec, "Alamofire-5.8.0.tar.gz");
        assert_eq!(meta["filename"], "Alamofire-5.8.0.tar.gz");
        assert!(meta["podspec"].is_object());
        assert_eq!(meta["podspec"]["name"], "Alamofire");
        assert_eq!(meta["podspec"]["version"], "5.8.0");
    }

    #[test]
    fn test_build_cocoapods_metadata_has_two_keys() {
        let podspec = PodSpec {
            name: "Moya".to_string(),
            version: "15.0.0".to_string(),
            summary: Some("Network abstraction layer".to_string()),
            homepage: Some("https://github.com/Moya/Moya".to_string()),
            license: None,
            authors: None,
            source: None,
            platforms: None,
            dependencies: None,
            extra: std::collections::HashMap::new(),
        };
        let meta = build_cocoapods_metadata(&podspec, "Moya-15.0.0.tar.gz");
        assert_eq!(meta.as_object().unwrap().len(), 2);
    }

    #[test]
    fn test_build_cocoapods_metadata_podspec_fields() {
        let podspec = PodSpec {
            name: "RxSwift".to_string(),
            version: "6.6.0".to_string(),
            summary: Some("Reactive Programming in Swift".to_string()),
            homepage: Some("https://github.com/ReactiveX/RxSwift".to_string()),
            license: None,
            authors: None,
            source: None,
            platforms: None,
            dependencies: None,
            extra: std::collections::HashMap::new(),
        };
        let meta = build_cocoapods_metadata(&podspec, "RxSwift-6.6.0.tar.gz");
        assert_eq!(meta["podspec"]["summary"], "Reactive Programming in Swift");
        assert_eq!(
            meta["podspec"]["homepage"],
            "https://github.com/ReactiveX/RxSwift"
        );
    }

    // -----------------------------------------------------------------------
    // SHA256 computation
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256_computation() {
        let mut hasher = Sha256::new();
        hasher.update(b"pod content");
        let result = format!("{:x}", hasher.finalize());
        assert_eq!(result.len(), 64);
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
            storage_path: "/data/cocoapods".to_string(),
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
        assert_eq!(repo.repo_type, "hosted");
    }

    #[test]
    fn test_repo_info_remote() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/cache/cocoapods".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some("https://cdn.cocoapods.org/".to_string()),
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
            Some("https://cdn.cocoapods.org/")
        );
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod db_cov_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// #2561: an authenticated pod push decodes the podspec through the
    /// permit-scoped decode (uncontended) and stores the pod.
    #[tokio::test]
    async fn test_cocoapods_push_pod_succeeds_2561() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let podspec_bytes = serde_json::to_vec(&serde_json::json!({
            "name": "PushPod",
            "version": "1.0.0",
            "summary": "coverage pod",
        }))
        .unwrap();
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_path("PushPod.podspec.json").unwrap();
            header.set_size(podspec_bytes.len() as u64);
            header.set_cksum();
            builder.append(&header, &podspec_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        let targz = gz.finish().unwrap();

        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .body(axum::body::Body::from(targz))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "pod push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
        fx.teardown().await;
    }

    /// #6230: a pod push whose repository's ingest bucket is full waits for a
    /// permit instead of shedding 503 at once, and succeeds once one frees.
    #[tokio::test]
    async fn test_cocoapods_push_waits_for_ingest_permit_6230() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .body(axum::body::Body::from(pod_archive("QueuedPod", "1.0.0")))
            .unwrap();
        let ((status, body), queued) =
            crate::util::bounded_archive::test_support::run_queued_behind_full_tenant(
                crate::util::bounded_archive::TenantKey::Repo(fx.repo_id),
                tdh::send(app, req),
            )
            .await;
        fx.teardown().await;
        assert!(queued, "the push must have waited for a permit");
        assert!(
            status.is_success(),
            "a queued pod push must succeed once a permit frees: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
    }

    /// #5662: the same pod version pushes into two CocoaPods repositories on
    /// a shared cloud namespace (on main the second push answered 409
    /// "already owned by another repository; refusing cross-repository
    /// overwrite"), each serves its own archive, and neither the archive nor
    /// the podspec sidecar is written to the legacy flat key.
    #[tokio::test]
    async fn same_pod_pushes_to_two_cloud_repositories_5662() {
        let archive = pod_archive("SharedPod5662", "1.0.0");
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "cocoapods",
            key_prefix: "cocoapods",
            router: super::router,
            publish: &|key| {
                vec![axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/{key}/pods"))
                    .body(axum::body::Body::from(archive.clone()))
                    .unwrap()]
            },
            download: &|key| tdh::get(format!("/{key}/pods/SharedPod5662-1.0.0.tar.gz")),
            expected: &archive,
        })
        .await;
    }

    /// #5662: a podspec with no metadata copy is read from the sidecar next
    /// to the archive its row recorded: the repo-scoped key for a pod pushed
    /// to a cloud backend now, the legacy flat key for one pushed before.
    #[tokio::test]
    async fn podspec_sidecar_is_read_next_to_the_row_key_5662() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let auth = tdh::make_auth(user_id, &username);
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let (repo_id, repo_key, dir) = tdh::create_cloud_repo(&pool, "cocoapods", user_id).await;
        let app = || tdh::router_with_auth(super::router(), state.clone(), auth.clone());
        let spec_uri = format!("/{repo_key}/Specs/SideCar5662/2.0.0/SideCar5662.podspec.json");

        let push = tdh::send(
            app(),
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{repo_key}/pods"))
                .body(axum::body::Body::from(pod_archive("SideCar5662", "2.0.0")))
                .unwrap(),
        )
        .await;
        // Serve the spec from storage, not from the metadata copy.
        sqlx::query(
            "DELETE FROM artifact_metadata WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("drop the metadata copy");
        let scoped = tdh::send(app(), tdh::get(spec_uri.clone())).await;

        // The layout a pre-fix push left: archive and sidecar on flat keys.
        let scoped_prefix = format!("cocoapods/{repo_id}/");
        let moved: Vec<String> = {
            let mut objects = mem.objects.lock().unwrap();
            let keys: Vec<String> = objects
                .keys()
                .filter(|k| k.starts_with(&scoped_prefix))
                .cloned()
                .collect();
            keys.into_iter()
                .map(|key| {
                    let flat = format!("cocoapods/{}", &key[scoped_prefix.len()..]);
                    let bytes = objects.remove(&key).unwrap();
                    objects.insert(flat.clone(), bytes);
                    flat
                })
                .collect()
        };
        sqlx::query(
            "UPDATE artifacts SET storage_key = replace(storage_key, $2, 'cocoapods/') \
             WHERE repository_id = $1",
        )
        .bind(repo_id)
        .bind(&scoped_prefix)
        .execute(&pool)
        .await
        .expect("move the row to the legacy key");
        let legacy = tdh::send(app(), tdh::get(spec_uri)).await;

        tdh::cleanup_member_repo(&pool, repo_id, &dir).await;
        tdh::cleanup_user(&pool, user_id).await;

        assert!(
            push.0.is_success(),
            "push: {}",
            String::from_utf8_lossy(&push.1)
        );
        assert_eq!(
            moved.len(),
            2,
            "archive and podspec sidecar are both written under {scoped_prefix}: {moved:?}"
        );
        for (what, (status, body)) in [("repo-scoped", scoped), ("legacy flat", legacy)] {
            assert_eq!(
                status,
                axum::http::StatusCode::OK,
                "{what} sidecar: {}",
                String::from_utf8_lossy(&body)
            );
            let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(spec["name"], "SideCar5662", "{what} sidecar");
        }
    }

    // Exercises the DB-query happy paths so the sweep's db_err/db_status
    // call-site lines are covered by cargo llvm-cov --lib (#2083).
    #[tokio::test]
    async fn test_cocoapods_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/pods"),
            format!("/{k}/all_specs"),
            format!("/{k}/Specs/name/1.0.0/name.podspec"),
            format!("/{k}/pods/x.tar.gz"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }

    /// Build a pushable pod archive carrying just a `<name>.podspec.json`.
    fn pod_archive(name: &str, version: &str) -> Vec<u8> {
        let podspec_bytes = serde_json::to_vec(&serde_json::json!({
            "name": name,
            "version": version,
            "summary": "cdn layout pod",
        }))
        .unwrap();
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_path(format!("{}.podspec.json", name)).unwrap();
            header.set_size(podspec_bytes.len() as u64);
            header.set_cksum();
            builder.append(&header, &podspec_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        gz.finish().unwrap()
    }

    async fn push_pod(fx: &tdh::Fixture, name: &str, version: &str) {
        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .body(axum::body::Body::from(pod_archive(name, version)))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "pod push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
    }

    /// The CDN entrypoint has to be served for a client to treat the repo as a
    /// CDN source at all, and it has to advertise the shard fan-out that the
    /// index/Specs routes are keyed by.
    #[tokio::test]
    async fn test_cocoapods_cdn_version_file_served() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/CocoaPods-version.yml", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);

        let meta: crate::formats::cocoapods::CdnMetadata =
            serde_yaml::from_slice(&body[..]).expect("CocoaPods-version.yml must be valid YAML");
        assert_eq!(
            meta.prefix_lengths,
            crate::formats::cocoapods::CDN_PREFIX_LENGTHS.to_vec()
        );
        assert_eq!(
            meta.min,
            crate::formats::cocoapods::CDN_MIN_COCOAPODS_VERSION
        );
        fx.teardown().await;
    }

    /// `deprecated_podspecs.txt` is read straight back off disk by the client
    /// after download, so it must resolve even though we never deprecate.
    #[tokio::test]
    async fn test_cocoapods_cdn_deprecated_podspecs_served_empty() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/deprecated_podspecs.txt", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(body.is_empty());
        fx.teardown().await;
    }

    /// A pushed pod must be listed in the index file for the shard its name
    /// hashes into, in the `<pod>/<version>...` line format the client parses,
    /// and must not leak into any other shard.
    #[tokio::test]
    async fn test_cocoapods_cdn_index_lists_pod_in_its_own_shard() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "5.8.0").await;
        push_pod(&fx, "Alamofire", "5.9.0").await;

        // Alamofire hashes to shard d/a/2 (pinned against the trunk CDN).
        let index_file = crate::formats::cocoapods::cdn_index_file_name("Alamofire");
        assert_eq!(index_file, "all_pods_versions_d_a_2.txt");

        let app = fx.router_with_auth(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, index_file))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            vec!["Alamofire/5.8.0/5.9.0"],
            "index must list the pod and every version on one line",
        );

        // The same pod must not appear in a shard it does not hash into.
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/all_pods_versions_0_0_0.txt", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(
            !String::from_utf8(body.to_vec())
                .unwrap()
                .contains("Alamofire"),
            "pod must only be indexed under its own shard",
        );
        fx.teardown().await;
    }

    /// The podspec must resolve at the MD5-sharded path the client derives from
    /// the pod name, and only there.
    #[tokio::test]
    async fn test_cocoapods_cdn_sharded_podspec_resolves() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "5.8.0").await;

        let spec_path = crate::formats::cocoapods::cdn_podspec_path("Alamofire", "5.8.0");
        assert_eq!(
            spec_path,
            "Specs/d/a/2/Alamofire/5.8.0/Alamofire.podspec.json"
        );

        let app = fx.router_with_auth(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, spec_path))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let spec: serde_json::Value = serde_json::from_slice(&body[..]).unwrap();
        assert_eq!(spec["name"], "Alamofire");
        assert_eq!(spec["version"], "5.8.0");

        // Wrong fan-out is not an alias for the pod.
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/Specs/0/0/0/Alamofire/5.8.0/Alamofire.podspec.json",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        fx.teardown().await;
    }

    /// The pre-existing flat layout keeps working next to the CDN tree.
    #[tokio::test]
    async fn test_cocoapods_flat_podspec_still_resolves() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "5.8.0").await;

        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/Specs/Alamofire/5.8.0/Alamofire.podspec.json",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let spec: serde_json::Value = serde_json::from_slice(&body[..]).unwrap();
        assert_eq!(spec["name"], "Alamofire");
        fx.teardown().await;
    }

    /// Build a pushable pod archive whose podspec carries an arbitrary name,
    /// independent of the tar entry name.
    ///
    /// `push_pod` derives everything from the podspec JSON inside the archive
    /// (the tar entry only has to end in `.podspec.json`), which is the surface
    /// an attacker actually controls.
    fn pod_archive_named(podspec_name: &str, version: &str) -> Vec<u8> {
        let podspec_bytes = serde_json::to_vec(&serde_json::json!({
            "name": podspec_name,
            "version": version,
            "summary": "injection probe",
        }))
        .unwrap();
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_path("pod.podspec.json").unwrap();
            header.set_size(podspec_bytes.len() as u64);
            header.set_cksum();
            builder.append(&header, &podspec_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        gz.finish().unwrap()
    }

    async fn try_push_named(
        fx: &tdh::Fixture,
        podspec_name: &str,
        version: &str,
    ) -> axum::http::StatusCode {
        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .body(axum::body::Body::from(pod_archive_named(
                podspec_name,
                version,
            )))
            .unwrap();
        tdh::send(app, req).await.0
    }

    /// A pod name carrying the index record separators must not be publishable.
    ///
    /// The shard is no defence: the payload below is a name brute-forced into
    /// Alamofire's own shard (`d/a/2`), which is only a 4096-way search. If it
    /// were stored, the rendered index for that shard would carry a synthetic
    /// `Alamofire/99.99.99` record and a client resolving Alamofire would pick a
    /// version whose podspec does not exist.
    #[tokio::test]
    async fn test_cocoapods_push_rejects_index_injection_in_name() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "1.0.0").await;

        let payload = "evilpod3722\nAlamofire/99.99.99";
        // The payload really does collide into Alamofire's shard.
        assert_eq!(
            crate::formats::cocoapods::cdn_shard_fragment(payload),
            crate::formats::cocoapods::cdn_shard_fragment("Alamofire"),
        );

        let status = try_push_named(&fx, payload, "1.0.0").await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "a name carrying index record separators must be rejected at push",
        );

        // Nothing was stored, so the shard index is exactly what it was.
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/all_pods_versions_d_a_2.txt", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            vec!["Alamofire/1.0.0"],
            "the index must carry only the genuine pod",
        );
        assert!(!text.contains("99.99.99"));
        fx.teardown().await;
    }

    /// The same for a version, which shares the index record with the name.
    #[tokio::test]
    async fn test_cocoapods_push_rejects_index_injection_in_version() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        for bad in ["1.0.0\nAlamofire/99.99.99", "1.0.0/99.99.99", "1.0.0 x"] {
            assert_eq!(
                try_push_named(&fx, "SomePod", bad).await,
                axum::http::StatusCode::BAD_REQUEST,
                "version {:?} must be rejected at push",
                bad,
            );
        }
        fx.teardown().await;
    }

    /// Rows written before the push-time grammar existed cannot be trusted, so
    /// the renderer skips a record it cannot represent rather than emitting it.
    #[tokio::test]
    async fn test_cocoapods_index_skips_preexisting_poisoned_row() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "1.0.0").await;

        // Write the payload straight to the table, as a row that predates the
        // push-time validation would look. `artifacts.name` is VARCHAR(512) with
        // no CHECK, so this stores fine.
        let payload = "evilpod3722\nAlamofire/99.99.99";
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, uploaded_by) \
             VALUES ($1, $2, $3, '1.0.0', 1, 'x', 'application/gzip', $4, $5)",
        )
        .bind(fx.repo_id)
        .bind(format!("{}/1.0.0/poisoned.tar.gz", payload))
        .bind(payload)
        .bind(format!("cocoapods/{}/1.0.0/poisoned.tar.gz", payload))
        .bind(fx.user_id)
        .execute(&fx.pool)
        .await
        .expect("poisoned row must be storable: the column has no CHECK");

        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/all_pods_versions_d_a_2.txt", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let text = String::from_utf8(body.to_vec()).unwrap();

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            vec!["Alamofire/1.0.0"],
            "the poisoned row must be skipped, leaving only the genuine pod",
        );
        assert!(
            !text.contains("99.99.99"),
            "no synthetic version may reach the client",
        );
        fx.teardown().await;
    }

    /// A remote (proxy) repository must not serve the CDN entrypoints: the
    /// documents would describe only what happens to be cached, so
    /// `pod repo add-cdn` would register a source that silently reports pods
    /// which exist upstream as missing.
    #[tokio::test]
    async fn test_cocoapods_cdn_entrypoints_not_served_for_remote_repo() {
        let Some(fx) = tdh::Fixture::setup("remote", "cocoapods").await else {
            return;
        };
        assert_cdn_entrypoints_not_served(&fx).await;
        fx.teardown().await;
    }

    /// A virtual repository owns no artifacts, so the CDN documents would
    /// describe it as empty even though `download_pod` resolves its members.
    #[tokio::test]
    async fn test_cocoapods_cdn_entrypoints_not_served_for_virtual_repo() {
        let Some(fx) = tdh::Fixture::setup("virtual", "cocoapods").await else {
            return;
        };
        assert_cdn_entrypoints_not_served(&fx).await;
        fx.teardown().await;
    }

    /// Every CDN entrypoint 404s, so `pod repo add-cdn` fails cleanly instead of
    /// registering a half-working source.
    async fn assert_cdn_entrypoints_not_served(fx: &tdh::Fixture) {
        let paths = [
            // The probe that decides whether the URL is a CDN source at all.
            format!("/{}/CocoaPods-version.yml", fx.repo_key),
            format!("/{}/all_pods_versions_d_a_2.txt", fx.repo_key),
            format!("/{}/deprecated_podspecs.txt", fx.repo_key),
            // The sharded tree is part of the same layout.
            format!(
                "/{}/Specs/d/a/2/Alamofire/5.8.0/Alamofire.podspec.json",
                fx.repo_key
            ),
        ];
        for path in paths {
            let app = fx.router_with_auth(super::router());
            let (status, _) = tdh::send(app, tdh::get(path.clone())).await;
            assert_eq!(
                status,
                axum::http::StatusCode::NOT_FOUND,
                "{} must not be served for a non-hosted repository",
                path,
            );
        }
    }

    /// The shard filter runs in SQL, so it has to agree with the Rust rule the
    /// rest of the layout is derived from -- including for the non-ASCII pod
    /// names that exist on the trunk CDN, where the two could disagree if one
    /// side hashed something other than the UTF-8 bytes.
    #[tokio::test]
    async fn test_cocoapods_sql_shard_filter_agrees_with_rust_shard_rule() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        // Published trunk pod names, ASCII and not.
        let pods = ["Alamofire", "SnapKit", "cocoapods制作", "Floater💩"];
        for pod in pods {
            push_pod(&fx, pod, "1.0.0").await;
        }

        for pod in pods {
            let index_file = crate::formats::cocoapods::cdn_index_file_name(pod);
            let app = fx.router_with_auth(super::router());
            let (status, body) =
                tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, index_file))).await;
            assert_eq!(status, axum::http::StatusCode::OK);
            let text = String::from_utf8(body.to_vec()).unwrap();
            assert!(
                text.lines().any(|l| l == format!("{}/1.0.0", pod)),
                "{} must be listed in its own shard index {} (SQL filter must \
                 agree with cdn_shard_fragment), got:\n{}",
                pod,
                index_file,
                text,
            );
        }
        fx.teardown().await;
    }

    /// The CDN tree is keyed by the MD5 of the exact bytes of the name, so it is
    /// looked up case-sensitively: a real CDN 404s a pod requested under the
    /// shard of a differently-cased name. The flat tree keeps its historical
    /// case-insensitive lookup.
    #[tokio::test]
    async fn test_cocoapods_cdn_podspec_lookup_is_case_sensitive() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "5.8.0").await;

        // `alamofire` hashes into a different shard than `Alamofire`, and that is
        // the shard the client would derive from the lowercased name. The path is
        // internally consistent, so `parse_path` accepts it -- only the DB lookup
        // can refuse to case-fold it into the real pod.
        let lower_path = crate::formats::cocoapods::cdn_podspec_path("alamofire", "5.8.0");
        assert_ne!(
            crate::formats::cocoapods::cdn_shard_fragment("alamofire"),
            crate::formats::cocoapods::cdn_shard_fragment("Alamofire"),
        );
        let app = fx.router_with_auth(super::router());
        let (status, _) =
            tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, lower_path))).await;
        assert_eq!(
            status,
            axum::http::StatusCode::NOT_FOUND,
            "{} must not serve Alamofire's podspec: a real CDN 404s it",
            lower_path,
        );

        // The canonical name -- the only one the index publishes -- still works.
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/{}",
                fx.repo_key,
                crate::formats::cocoapods::cdn_podspec_path("Alamofire", "5.8.0")
            )),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);

        // The flat tree is unchanged: it still case-folds.
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/Specs/alamofire/5.8.0/alamofire.podspec.json",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "the flat layout keeps its historical case-insensitive lookup",
        );
        fx.teardown().await;
    }

    /// A held pod must not be advertised in the index or have its podspec
    /// served: `download_pod` blocks the archive, so doing either only sends the
    /// client to a download it cannot complete.
    #[tokio::test]
    async fn test_cocoapods_quarantined_pod_is_not_advertised() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        push_pod(&fx, "Alamofire", "5.8.0").await;
        push_pod(&fx, "Alamofire", "5.9.0").await;

        // Hold 5.9.0, as an upload hold or a scan would.
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', \
             quarantine_until = NOW() + interval '1 hour' \
             WHERE repository_id = $1 AND version = '5.9.0'",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .unwrap();

        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/all_pods_versions_d_a_2.txt", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            String::from_utf8(body.to_vec()).unwrap().trim(),
            "Alamofire/5.8.0",
            "a held version must not be advertised",
        );

        // And its podspec is not served.
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/{}",
                fx.repo_key,
                crate::formats::cocoapods::cdn_podspec_path("Alamofire", "5.9.0")
            )),
        )
        .await;
        assert_ne!(
            status,
            axum::http::StatusCode::OK,
            "a held pod's podspec must not be served",
        );

        // The released version is unaffected.
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/{}",
                fx.repo_key,
                crate::formats::cocoapods::cdn_podspec_path("Alamofire", "5.8.0")
            )),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        fx.teardown().await;
    }

    /// A path that is not a shard index file is not swallowed by the index
    /// route.
    #[tokio::test]
    async fn test_cocoapods_cdn_non_index_file_not_found() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/all_pods_versions_zz_a_2.txt", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);

        // The pre-existing all_specs listing must still route to its own handler.
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(app, tdh::get(format!("/{}/all_specs", fx.repo_key))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        fx.teardown().await;
    }

    /// #4725: a pod push to a hosted repository must queue a push sync task for
    /// a subscribed push peer, and a push that arrives as peer replication must
    /// not be fanned back out. Fails on `main` (nothing queued).
    #[tokio::test]
    async fn cocoapods_upload_queues_push_sync_task_4725() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "cocoapods").await;

        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .body(axum::body::Body::from(pod_archive("Repl4725", "1.0.0")))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "pod push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // A replicated push (as the sync worker sends it) stores the pod but
        // must not queue another task.
        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .header("x-artifact-keeper-replication", "true")
            .body(axum::body::Body::from(pod_archive("Repl4725", "2.0.0")))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "replicated pod push must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let queued = tdh::queued_push_paths(&fx.pool, peer_id, fx.repo_id).await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;
        assert_eq!(
            queued,
            vec!["Repl4725/1.0.0/Repl4725-1.0.0.tar.gz".to_string()],
            "only the client push queues a push task; the replicated one must not"
        );
    }

    /// #5685: `push_pod`'s `storage.put` and `get_podspec`'s storage fallback
    /// answered a hard-coded 500 on any storage failure. A store that is down
    /// now answers `503` with `Retry-After`, one that is full `507` without
    /// it, and neither body carries the backend's text.
    #[tokio::test]
    async fn push_and_podspec_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };
        // Pod storage keys are not repository-scoped, and on the shared
        // (s3) namespace the cross-repo write guard refuses a key another
        // repository owns, so both pods carry this fixture's id.
        let seeded = format!("Seeded{}", fx.repo_id.simple());
        let outage = format!("Outage{}", fx.repo_id.simple());
        push_pod(&fx, &seeded, "1.0.0").await;
        // `get_podspec` answers from metadata when it has the podspec; drop it
        // so the route falls back to the storage read under test.
        sqlx::query(
            "UPDATE artifact_metadata SET metadata = metadata - 'podspec' \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("strip podspec metadata");

        for (message, want, want_body) in [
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
                state.clone(),
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let req = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{}/pods", fx.repo_key))
                .body(axum::body::Body::from(pod_archive(&outage, "1.0.0")))
                .unwrap();
            let (status, body, headers) = tdh::send_with_headers(app, req).await;
            assert_eq!(status, want, "push: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(&body[..], want_body.as_bytes());
            tdh::assert_no_storage_backend_text("cocoapods push", &body);

            let app = tdh::router_with_auth(
                super::router(),
                state.clone(),
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let (status, body, headers) = tdh::send_with_headers(
                app,
                tdh::get(format!(
                    "/{}/Specs/{seeded}/1.0.0/{seeded}.podspec.json",
                    fx.repo_key
                )),
            )
            .await;
            assert_eq!(status, want, "podspec: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(&body[..], want_body.as_bytes());
            tdh::assert_no_storage_backend_text("cocoapods podspec", &body);
        }
        fx.teardown().await;
    }
}

// ---------------------------------------------------------------------------
// #3659: the native publish path must register the package catalog row.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod catalog_registration_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// A pod push must register the catalog row under the podspec's own
    /// name/version with its `summary`.
    #[tokio::test]
    async fn pod_push_registers_catalog_row() {
        let Some(fx) = tdh::Fixture::setup("local", "cocoapods").await else {
            return;
        };

        let podspec_bytes = serde_json::to_vec(&serde_json::json!({
            "name": "Alamofire",
            "version": "5.8.0",
            "summary": "elegant networking",
        }))
        .unwrap();
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_path("Alamofire.podspec.json").unwrap();
            header.set_size(podspec_bytes.len() as u64);
            header.set_cksum();
            builder.append(&header, &podspec_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar_data).unwrap();
        let archive = gz.finish().unwrap();

        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/pods", fx.repo_key))
            .body(axum::body::Body::from(archive))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), req).await;
        assert!(
            status.is_success(),
            "pod push failed: {status} {}",
            String::from_utf8_lossy(&body)
        );

        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "Alamofire").await;
        fx.teardown().await;

        let row = row.expect("a cocoapods push must write a packages row (#3659)");
        assert_eq!(row.version, "5.8.0");
        assert_eq!(row.versions, vec!["5.8.0".to_string()]);
        assert_eq!(row.description.as_deref(), Some("elegant networking"));
    }
}

/// #4109: scan-on-proxy on CocoaPods pod archives, Remote and Virtual,
/// through the shared archive scenarios, plus the pod identity rule.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scan_on_proxy_4109 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;

    const FILE: &str = "DtfScanned-1.0.0.tar.gz";

    fn tar_gz(entries: &[(&str, String)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, data.as_bytes())
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn pod(name: &str, version: &str) -> Vec<u8> {
        tar_gz(&[
            (
                &format!("{name}.podspec.json"),
                serde_json::json!({
                    "name": name,
                    "version": version,
                    "summary": uuid::Uuid::new_v4().to_string(),
                })
                .to_string(),
            ),
            ("Sources/Dtf.swift", "struct Dtf {}\n".to_string()),
        ])
    }

    fn case(_mock: &str) -> ArchiveCase {
        ArchiveCase {
            format: "cocoapods",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/pods/{FILE}")),
            package_path: format!("/pods/{FILE}"),
            extra: Vec::new(),
            body: pod("DtfScanned", "1.0.0"),
            recorded_path: format!("pods/{FILE}"),
            file: FILE.to_string(),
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
                format!("/{key}/pods/{FILE}%3Fx"),
                format!("/{key}/pods/{FILE}%23x"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/pods/{}", FILE.replace('.', "%252e")),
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
    fn a_pod_whose_podspec_is_the_request_is_graded() {
        let bytes = Bytes::from(pod("DtfScanned", "1.0.0"));
        assert_eq!(
            pod_archive_identity("DtfScanned", "1.0.0", &bytes),
            ArchiveIdentity::ContentGraded
        );
        let wrapped = Bytes::from(tar_gz(&[(
            "DtfScanned-1.0.0/DtfScanned.podspec.json",
            "{\"name\":\"DtfScanned\",\"version\":\"1.0.0\"}".to_string(),
        )]));
        assert_eq!(
            pod_archive_identity("DtfScanned", "1.0.0", &wrapped),
            ArchiveIdentity::ContentGraded
        );
    }

    #[test]
    fn a_pod_that_is_not_the_request_is_unestablished() {
        assert!(matches!(
            pod_archive_identity(
                "DtfScanned",
                "1.0.0",
                &Bytes::from(pod("DtfScanned", "2.0.0"))
            ),
            ArchiveIdentity::Disagrees(_)
        ));
        let deep = Bytes::from(tar_gz(&[(
            "a/b/DtfScanned.podspec.json",
            "{\"name\":\"DtfScanned\",\"version\":\"1.0.0\"}".to_string(),
        )]));
        for bytes in [
            deep,
            Bytes::from(pod("Other", "1.0.0")),
            Bytes::from_static(b"not a tarball"),
        ] {
            assert!(matches!(
                pod_archive_identity("DtfScanned", "1.0.0", &bytes),
                ArchiveIdentity::Unreadable(_)
            ));
        }
    }
}

/// #4365 item 1: CocoaPods decides by route (every pod archive is a
/// package); the cache key is `pods/{file}`.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn pod_serve_key_table() {
        let got = pod_serve_key("AFNetworking-2.5.1.tar.gz");
        assert_eq!(got.cache_key, "pods/AFNetworking-2.5.1.tar.gz");
        assert!(got.scannable);
    }
}

/// Archives with two entries at one path (see `services::archive_entry_paths`):
/// the format's reader takes the first copy and the scan extractor keeps the
/// last, so the gate establishes no identity for them.
#[cfg(ak_test_shard = "handlers-1")]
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
    async fn a_pod_archive_with_two_podspecs_is_not_established() {
        let kind = || PodArchive {
            name: "Demo",
            version: "1.0.0",
        };
        let check = |bytes: &[u8]| {
            archive_identities(kind(), DupFormat::Cocoapods, "Demo-1.0.0.tar.gz", bytes)
        };
        let good: &[u8] = br#"{"name":"Demo","version":"1.0.0"}"#;
        let other: &[u8] = br#"{"name":"Demo","version":"1.0.0","dependencies":{"Other":[]}}"#;
        let dup = tar_gz_with(&[("Demo.podspec.json", good), ("Demo.podspec.json", other)]);
        let (own, gate) = check(&dup);
        assert!(
            matches!(own, ProxyScanIdentity::NotApplicable),
            "graded on contents"
        );
        assert!(unestablished(&gate));
        let single = tar_gz_with(&[("Demo.podspec.json", good)]);
        assert!(matches!(check(&single).1, ProxyScanIdentity::NotApplicable));
    }
}
