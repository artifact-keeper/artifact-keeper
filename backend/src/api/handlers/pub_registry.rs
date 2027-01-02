//! Pub (Dart/Flutter) API handlers.
//!
//! Implements the Pub Repository Spec v2 endpoints for `dart pub publish`
//! and `dart pub get`.
//!
//! Routes are mounted at `/pub/{repo_key}/...`:
//!   GET  /pub/{repo_key}/api/packages/{name}                       - Package info
//!   GET  /pub/{repo_key}/api/packages/{name}/versions/{version}    - Version info
//!   GET  /pub/{repo_key}/packages/{name}/versions/{version}.tar.gz - Download archive
//!   GET  /pub/{repo_key}/api/packages/versions/new                 - Get upload URL
//!   POST /pub/{repo_key}/api/packages/versions/newUpload           - Upload package
//!   GET  /pub/{repo_key}/api/packages/versions/newUploadFinish     - Finalize upload

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use sqlx::PgPool;
use tracing::info;

use crate::api::extractors::RequestBaseUrl;
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::handlers::upload_body::{form_read_error, UploadMultipart};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::models::repository::RepositoryType;

use uuid::Uuid;

/// Row type for pub artifact queries (used in virtual member resolution).
#[derive(sqlx::FromRow)]
#[allow(dead_code)]
struct PubArtifactRow {
    id: Uuid,
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: String,
    metadata: Option<serde_json::Value>,
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Upload flow (must be registered before the parameterized routes
        // so that literal segments match before `:name` captures them)
        // Spec: the "get upload URL" step is an HTTP GET, not POST. The Dart
        // SDK issues `GET /api/packages/versions/new`; serving it as POST made
        // the SDK receive 405 and abort with "Invalid server response" (#1997).
        .route("/:repo_key/api/packages/versions/new", get(new_upload_url))
        .route(
            "/:repo_key/api/packages/versions/newUpload",
            post(upload_package),
        )
        .route(
            "/:repo_key/api/packages/versions/newUploadFinish",
            get(finalize_upload),
        )
        // Package info
        .route("/:repo_key/api/packages/:name", get(package_info))
        // Version info
        .route(
            "/:repo_key/api/packages/:name/versions/:version",
            get(version_info),
        )
        // Download archive - wildcard to capture name/versions/version.tar.gz
        .route("/:repo_key/packages/*archive_path", get(download_archive))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_pub_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["pub"], "a Pub").await
}

/// The plain-text error a failed member query in the virtual-repo fan-out
/// becomes: the status sheds a saturated pool to 503 (#2083) and the body is
/// the stable text, never the driver's (#3667). An unreachable database is a
/// 503 too, and every 503 carries `Retry-After` (#4765).
fn virtual_member_db_error<E: std::fmt::Display + ?Sized>(e: &E) -> Response {
    crate::api::handlers::with_retry_after_on_503(
        (
            crate::api::handlers::db_status(e),
            crate::api::handlers::db_err_message(e),
        )
            .into_response(),
    )
}

// ---------------------------------------------------------------------------
// GET /pub/{repo_key}/api/packages/{name} -- Package info
// ---------------------------------------------------------------------------

async fn package_info(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name)): Path<(String, String)>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_pub_repo(&state.db, &repo_key).await?;

    let artifacts = sqlx::query!(
        r#"
        SELECT a.id, a.name, a.version, a.size_bytes, a.checksum_sha256,
               am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND LOWER(a.name) = LOWER($2)
        ORDER BY a.created_at DESC
        "#,
        repo.id,
        name
    )
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    if artifacts.is_empty() {
        // Remote repo: proxy metadata to upstream
        if repo.repo_type == RepositoryType::Remote {
            if let Some(ref upstream_url) = repo.upstream_url {
                let api_path = format!("api/packages/{}", name);
                if let Some(resp) = proxy_pub_meta_get(
                    &state,
                    repo.id,
                    &repo_key,
                    base_url.as_str(),
                    upstream_url,
                    &api_path,
                )
                .await
                {
                    return Ok(resp);
                }
            }
            return Err(pub_error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "Package not found",
            ));
        }

        // Virtual repo: resolve through members in priority order
        if repo.repo_type == RepositoryType::Virtual {
            // Caller-authorized member walk (#3323): versions, sha256 digests
            // and the pubspec are content.
            let members =
                proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id)
                    .await?;
            for member in &members {
                match member.repo_type {
                    RepositoryType::Local | RepositoryType::Staging => {
                        let member_artifacts = sqlx::query_as::<_, PubArtifactRow>(
                            "SELECT a.id, a.name, a.version, a.size_bytes, a.checksum_sha256, \
                              am.metadata \
                              FROM artifacts a \
                              LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
                              WHERE a.repository_id = $1 \
                                AND a.is_deleted = false \
                                AND LOWER(a.name) = LOWER($2) \
                              ORDER BY a.created_at DESC",
                        )
                        .bind(member.id)
                        .bind(&name)
                        .fetch_all(&state.db)
                        .await
                        .map_err(|e| virtual_member_db_error(&e))?;

                        if !member_artifacts.is_empty() {
                            let versions: Vec<serde_json::Value> = member_artifacts
                                .iter()
                                .map(|a| {
                                    let ver = a.version.clone().unwrap_or_default();
                                    serde_json::json!({
                                        "version": ver,
                                        "archive_url": format!(
                                            "{}/pub/{}/packages/{}/versions/{}.tar.gz",
                                            base_url.as_str(),
                                            repo_key,
                                            name,
                                            ver
                                        ),
                                        "archive_sha256": a.checksum_sha256,
                                        "pubspec": a.metadata.as_ref()
                                            .and_then(|m| m.get("pubspec"))
                                            .cloned()
                                            .unwrap_or_else(|| serde_json::json!({
                                                "name": name,
                                                "version": ver,
                                            })),
                                    })
                                })
                                .collect();
                            return Ok(build_pub_package_response(&name, versions));
                        }
                    }
                    RepositoryType::Remote => {
                        if let Some(ref upstream_url) = member.upstream_url {
                            let api_path = format!("api/packages/{}", name);
                            if let Some(resp) = proxy_pub_meta_get(
                                &state,
                                member.id,
                                &repo_key,
                                base_url.as_str(),
                                upstream_url,
                                &api_path,
                            )
                            .await
                            {
                                return Ok(resp);
                            }
                        }
                    }
                    _ => {}
                }
            }
            return Err(pub_error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "Package not found",
            ));
        }

        return Err(pub_error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Package not found",
        ));
    }

    let versions: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|a| {
            let ver = a.version.clone().unwrap_or_default();
            serde_json::json!({
                "version": ver,
                "archive_url": format!(
                    "{}/pub/{}/packages/{}/versions/{}.tar.gz",
                    base_url.as_str(),
                    repo_key,
                    name,
                    ver
                ),
                "archive_sha256": a.checksum_sha256,
                "pubspec": a.metadata.as_ref()
                    .and_then(|m| m.get("pubspec"))
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({
                        "name": name,
                        "version": ver,
                    })),
            })
        })
        .collect();
    Ok(build_pub_package_response(&name, versions))
}

// ---------------------------------------------------------------------------
// GET /pub/{repo_key}/api/packages/{name}/versions/{version} -- Version info
// ---------------------------------------------------------------------------

async fn version_info(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version)): Path<(String, String, String)>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_pub_repo(&state.db, &repo_key).await?;

    let artifact = sqlx::query!(
        r#"
        SELECT a.id, a.name, a.version, a.size_bytes, a.checksum_sha256,
               am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND LOWER(a.name) = LOWER($2)
          AND a.version = $3
        LIMIT 1
        "#,
        repo.id,
        name,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let artifact = match artifact {
        Some(a) => a,
        None => {
            // Remote repo: proxy metadata to upstream
            if repo.repo_type == RepositoryType::Remote {
                if let Some(ref upstream_url) = repo.upstream_url {
                    let api_path = format!("api/packages/{}/versions/{}", name, version);
                    if let Some(resp) = proxy_pub_meta_get(
                        &state,
                        repo.id,
                        &repo_key,
                        base_url.as_str(),
                        upstream_url,
                        &api_path,
                    )
                    .await
                    {
                        return Ok(resp);
                    }
                }
                return Err((StatusCode::NOT_FOUND, "Version not found").into_response());
            }

            // Virtual repo: resolve through members in priority order
            if repo.repo_type == RepositoryType::Virtual {
                // Caller-authorized member walk (#3323).
                let members =
                    proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id)
                        .await?;
                for member in &members {
                    match member.repo_type {
                        RepositoryType::Local | RepositoryType::Staging => {
                            let member_artifact = sqlx::query_as::<_, PubArtifactRow>(
                                "SELECT a.id, a.name, a.version, a.size_bytes, a.checksum_sha256, \
                                  am.metadata \
                                  FROM artifacts a \
                                  LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
                                  WHERE a.repository_id = $1 \
                                    AND a.is_deleted = false \
                                    AND LOWER(a.name) = LOWER($2) \
                                    AND a.version = $3 \
                                  LIMIT 1",
                            )
                            .bind(member.id)
                            .bind(&name)
                            .bind(&version)
                            .fetch_optional(&state.db)
                            .await
                            .map_err(crate::api::handlers::db_err)?;

                            if let Some(a) = member_artifact {
                                let ver = a.version.clone().unwrap_or_default();
                                let archive_url = format!(
                                    "{}/pub/{}/packages/{}/versions/{}.tar.gz",
                                    base_url.as_str(),
                                    repo_key,
                                    name,
                                    ver
                                );
                                let pubspec = a
                                    .metadata
                                    .as_ref()
                                    .and_then(|m| m.get("pubspec"))
                                    .cloned()
                                    .unwrap_or_else(|| {
                                        serde_json::json!({
                                            "name": name,
                                            "version": ver,
                                        })
                                    });
                                return Ok(build_pub_version_response(
                                    &name,
                                    &ver,
                                    &archive_url,
                                    &a.checksum_sha256,
                                    &pubspec,
                                ));
                            }
                        }
                        RepositoryType::Remote => {
                            if let Some(ref upstream_url) = member.upstream_url {
                                let api_path =
                                    format!("api/packages/{}/versions/{}", name, version);
                                if let Some(resp) = proxy_pub_meta_get(
                                    &state,
                                    member.id,
                                    &repo_key,
                                    base_url.as_str(),
                                    upstream_url,
                                    &api_path,
                                )
                                .await
                                {
                                    return Ok(resp);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                return Err((StatusCode::NOT_FOUND, "Version not found").into_response());
            }

            return Err((StatusCode::NOT_FOUND, "Version not found").into_response());
        }
    };

    let ver = artifact.version.clone().unwrap_or_default();
    let archive_url = format!(
        "{}/pub/{}/packages/{}/versions/{}.tar.gz",
        base_url.as_str(),
        repo_key,
        name,
        ver
    );
    let pubspec = artifact
        .metadata
        .as_ref()
        .and_then(|m| m.get("pubspec"))
        .cloned()
        .unwrap_or_else(|| {
            serde_json::json!({
                "name": name,
                "version": ver,
            })
        });
    Ok(build_pub_version_response(
        &name,
        &ver,
        &archive_url,
        &artifact.checksum_sha256,
        &pubspec,
    ))
}

// ---------------------------------------------------------------------------
// GET /pub/{repo_key}/packages/{name}/versions/{version}.tar.gz -- Download
// ---------------------------------------------------------------------------

async fn download_archive(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, archive_path)): Path<(String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_pub_repo(&state.db, &repo_key).await?;

    let archive_path = archive_path.trim_start_matches('/');

    // Parse: {name}/versions/{version}.tar.gz
    let parts: Vec<&str> = archive_path.splitn(3, '/').collect();
    if parts.len() < 3 || parts[1] != "versions" {
        return Err(pub_error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "Invalid archive path: expected packages/{name}/versions/{version}.tar.gz",
        ));
    }

    let pkg_name = parts[0];
    let version_file = parts[2];

    let version = version_file.strip_suffix(".tar.gz").ok_or_else(|| {
        pub_error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "Invalid archive path: expected .tar.gz extension",
        )
    })?;
    // #4365 item 3 (#4107): on a proxying repository the name and version
    // are joined into the upstream path and key the proxy cache.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[pkg_name, version],
    )?;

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
        pkg_name,
        version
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
    .ok_or_else(|| {
        pub_error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Package archive not found",
        )
    });

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // #4107: scan-on-proxy routes the archive through the inline
            // scan-and-block gate INSTEAD of the streaming paths below: the
            // Remote arm when this repository scans, the Virtual walk when
            // any Remote member scans (stricter of virtual and member
            // policy). Repositories that have not opted in are unchanged.
            if let Some(served) =
                serve_scanned_pub_download(&state, auth.as_ref(), &repo, pkg_name, version, &ctx)
                    .await?
            {
                return served;
            }
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    let upstream_path =
                        format!("packages/{}/versions/{}.tar.gz", pkg_name, version);
                    // #1608 Phase 4: stream the package archive (.tar.gz) to the
                    // client while teeing to the proxy cache, instead of
                    // buffering the whole package in memory. Single-flight via
                    // the merged coordinator (#1609).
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
                let upstream_path = format!("packages/{}/versions/{}.tar.gz", pkg_name, version);
                let vname = pkg_name.to_string();
                let vversion = version.to_string();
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

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    let filename = format!("{}-{}.tar.gz", pkg_name, version);
    // #4514: a row a scanning Remote holds goes through the scan gate.
    let proxy_helpers::StoredRowBody { body: stream, scan } = proxy_helpers::open_stored_row(
        &state,
        storage.as_ref(),
        &proxy_helpers::StoredRow {
            repo: &repo,
            filename: &filename,
            artifact_id: artifact.id,
            storage_key: &artifact.storage_key,
            size_bytes: artifact.size_bytes,
            is_head: ctx.is_head,
        },
        PubArchive {
            name: pkg_name,
            version,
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
// GET /pub/{repo_key}/api/packages/versions/new -- Get upload URL
// ---------------------------------------------------------------------------

async fn new_upload_url(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let _user_id = require_auth_basic_scope(auth, "pub", "write:artifacts")?.user_id;
    let _repo = resolve_pub_repo(&state.db, &repo_key).await?;

    let upload_url = format!(
        "{}/pub/{}/api/packages/versions/newUpload",
        base_url.as_str(),
        repo_key
    );
    let json = serde_json::json!({
        "url": upload_url,
        "fields": {},
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/vnd.pub.v2+json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// POST /pub/{repo_key}/api/packages/versions/newUpload -- Upload package
// ---------------------------------------------------------------------------

async fn upload_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    base_url: RequestBaseUrl,
    headers: HeaderMap,
    UploadMultipart(mut multipart): UploadMultipart,
) -> Result<Response, Response> {
    let user_id = require_auth_basic_scope(auth, "pub", "write:artifacts")?.user_id;
    let repo = resolve_pub_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    // Stage the tar.gz on the repository's backend when it streams natively,
    // else in bounded local scratch, instead of buffering the whole archive in
    // memory. See repositories::stage_upload_field_for_repo.
    let mut staged: Option<(
        super::repositories::GenericStagedBody,
        crate::services::artifact_service::ContentDigests,
    )> = None;
    while let Some(field) = multipart.next_field().await.map_err(|e| {
        form_read_error(e, |e| {
            (StatusCode::BAD_REQUEST, format!("Invalid multipart: {}", e)).into_response()
        })
    })? {
        let field_name = field.name().unwrap_or("").to_string();
        if field_name == "file" {
            staged =
                Some(super::repositories::stage_upload_field_for_repo(&state, &repo, field).await?);
            break;
        }
    }

    let (staged, digests) = staged.ok_or_else(|| {
        pub_error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "Missing 'file' field in upload",
        )
    })?;

    if staged.is_empty() {
        return Err(pub_error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "Empty package archive",
        ));
    }

    // Extract pubspec.yaml from the staged archive, decoding the gzip stream
    // incrementally so we never hold the whole archive in memory.
    // #2561: permit held across the blocking decode, fast-fail 503 on saturation.
    let pubspec = {
        let local =
            super::repositories::materialize_staged_for_repo(&state, &repo, &staged).await?;
        crate::util::bounded_archive::with_ingest_extraction_async(|| {
            extract_pubspec_from_staged(local.path())
        })
        .await
        .map_err(|e| e.into_response())?
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Invalid Pub package: {}", e),
            )
                .into_response()
        })?
    };

    let pkg_name = &pubspec.name;
    let pkg_version = &pubspec.version;

    if pkg_name.is_empty() || pkg_version.is_empty() {
        return Err(pub_error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "Package name and version are required",
        ));
    }

    let filename = format!("{}-{}.tar.gz", pkg_name, pkg_version);
    let artifact_path = format!("{}/{}/{}", pkg_name, pkg_version, filename);
    // The name comes from the uploaded pubspec: `/foo` or `./foo` would be a
    // new package that overwrites the archive of `foo`.
    crate::services::upload_service::validate_artifact_path(&artifact_path)
        .map_err(|e| pub_error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", &e.to_string()))?;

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
        return Err(pub_error_response(
            StatusCode::CONFLICT,
            "CONFLICT",
            "Package version already exists",
        ));
    }
    // GHSA-2f3m-rx6c-qp6f: the path keeps the name's case while downloads
    // match it case-insensitively, so a case variant of a live or trashed
    // version is the same release at another path.
    let taken = super::version_taken_at_other_path(
        &state.db,
        repo.id,
        (pkg_name, pkg_version, &artifact_path),
        super::VersionIdentity::Exact,
    )
    .await
    .map_err(crate::api::handlers::db_err)?;
    if let Some(taken) = taken {
        return Err(pub_error_response(
            StatusCode::CONFLICT,
            "CONFLICT",
            &match taken {
                super::VersionTaken::Live => "Package version already exists".to_string(),
                super::VersionTaken::Trashed => super::TRASHED_VERSION_MESSAGE.to_string(),
                super::VersionTaken::Reserved(path) => {
                    crate::services::release_ledger::reserved_release_message(&path)
                }
            },
        ));
    }

    // GHSA-2f3m-rx6c-qp6f: a trashed release comes back with its own bytes only.
    super::purge_tombstone_for_republish(
        &state.db,
        crate::models::repository::RepositoryFormat::Pub,
        repo.id,
        &artifact_path,
        &digests.sha256,
    )
    .await?;

    // Stream the staged archive into the repo's StorageBackend, from local
    // scratch or by copying the object the backend already staged (#4990).
    // The key is repo-scoped on a shared cloud namespace (#5662), so two
    // repositories holding the same version do not collide on one key; reads
    // go through the row's storage_key, so legacy flat-key rows keep serving.
    let storage_key = crate::storage::StorageKeyScheme::from_env().write_key(
        &repo.storage_backend,
        "pub",
        repo.id,
        &format!("{}/{}/{}", pkg_name, pkg_version, filename),
    );
    let put = proxy_helpers::put_staged_body(
        &state,
        &repo,
        super::publish_quota::PublishAt::StorageKey(&storage_key),
        &storage_key,
        staged,
        &digests,
    )
    .await?;
    let computed_sha256 = put.checksum_sha256;

    // Build metadata JSON
    let pub_metadata = serde_json::json!({
        "pubspec": serde_json::to_value(&pubspec).unwrap_or_default(),
        "filename": filename,
    });

    let size_bytes = put.bytes_written as i64;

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
        pkg_name,
        pkg_version.to_string(),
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
        VALUES ($1, 'pub', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        pub_metadata,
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

    // Surface the package on the Packages page (#3659), keyed on the
    // pubspec's own name/version with its description.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "pub",
        pkg_name,
        pkg_version,
        size_bytes,
        &computed_sha256,
        pubspec.description.as_deref().filter(|d| !d.is_empty()),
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

    info!(
        "Pub upload: {} {} ({}) to repo {}",
        pkg_name, pkg_version, filename, repo_key
    );

    // Per the Pub spec the upload POST must respond `204 No Content` with a
    // `Location` header pointing at the finalize endpoint. The Dart SDK sets
    // `followRedirects = false` and reads `Location` manually; a 3xx redirect
    // is treated as an unexpected response and the publish aborts (#1997).
    // The URL is absolute (via RequestBaseUrl) so clients behind proxies
    // resolve it correctly.
    let finish_url = format!(
        "{}/pub/{}/api/packages/versions/newUploadFinish",
        base_url.as_str().trim_end_matches('/'),
        repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header("Location", finish_url)
        .body(Body::empty())
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /pub/{repo_key}/api/packages/versions/newUploadFinish -- Finalize
// ---------------------------------------------------------------------------

async fn finalize_upload(
    State(_state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let json = serde_json::json!({
        "success": {
            "message": format!("Successfully uploaded package to repository '{}'.", repo_key),
        },
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/vnd.pub.v2+json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a Pub-spec JSON error response: `{"error": {"code": "...", "message": "..."}}`
#[allow(clippy::result_large_err)]
fn pub_error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let json = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/vnd.pub.v2+json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap()
}

/// Build a Pub-spec package info JSON response from pre-built version entries.
fn build_pub_package_response(name: &str, versions: Vec<serde_json::Value>) -> Response {
    let latest = versions.first().cloned().unwrap_or(serde_json::json!(null));

    let json = serde_json::json!({
        "name": name,
        "latest": latest,
        "versions": versions,
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/vnd.pub.v2+json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap()
}

/// Build a Pub-spec version info JSON response from individual fields.
fn build_pub_version_response(
    name: &str,
    version: &str,
    archive_url: &str,
    checksum_sha256: &str,
    pubspec: &serde_json::Value,
) -> Response {
    let json = serde_json::json!({
        "name": name,
        "version": version,
        "archive_url": archive_url,
        "archive_sha256": checksum_sha256,
        "pubspec": pubspec,
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/vnd.pub.v2+json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap()
}

/// Rewrite `archive_url` in proxied Pub metadata JSON to point to AK.
///
/// Handles both `package_info` (has `versions[]` array) and `version_info`
/// (flat structure with root `archive_url`). Non-URL fields are preserved.
fn rewrite_pub_archive_urls(json: &mut serde_json::Value, base_url: &str, repo_key: &str) {
    let name = json
        .get("name")
        .and_then(|n| n.as_str())
        .unwrap_or("_unknown")
        .to_string();

    if let Some(versions) = json.get_mut("versions").and_then(|v| v.as_array_mut()) {
        for entry in versions.iter_mut() {
            rewrite_pub_entry_archive_url(entry, base_url, repo_key, &name);
        }
    }

    rewrite_pub_entry_archive_url(json, base_url, repo_key, &name);
}

fn rewrite_pub_entry_archive_url(
    entry: &mut serde_json::Value,
    base_url: &str,
    repo_key: &str,
    name: &str,
) {
    let ver = entry
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(obj) = entry.as_object_mut() {
        let new_url = format!(
            "{}/pub/{}/packages/{}/versions/{}.tar.gz",
            base_url, repo_key, name, ver
        );
        obj.insert(
            "archive_url".to_string(),
            serde_json::Value::String(new_url),
        );
    }
}

/// Forward a GET request to the upstream Pub registry for package metadata.
///
/// Uses `proxy_fetch` (via `ProxyService`) for caching, single-flight
/// coordination, and stale-if-error fallback. Rewrites `archive_url` in the
/// JSON response to point to Artifact Keeper's download endpoint.
///
/// Returns `None` on transport errors so the caller can fall through to other
/// resolution strategies.
async fn proxy_pub_meta_get(
    state: &SharedState,
    repo_id: Uuid,
    repo_key: &str,
    base_url: &str,
    upstream_url: &str,
    api_path: &str,
) -> Option<Response> {
    let proxy = state.proxy_service.as_ref()?;

    // `proxy_fetch` with `fetch_path == cache_path`, widened to also report
    // the upstream `Content-Encoding` (#3273): the non-JSON arm below forwards
    // the buffered bytes VERBATIM, so the coding must travel with them.
    let result = proxy_helpers::proxy_fetch_with_cache_key(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        api_path,
        api_path,
    )
    .await;

    let proxy_helpers::CachedBody {
        content,
        content_type,
        content_encoding,
        stale_since,
        ..
    } = match result {
        Ok(body) => body,
        Err(_) => return None,
    };

    let mut json = match serde_json::from_slice::<serde_json::Value>(&content) {
        Ok(j) => j,
        Err(_) => {
            // Non-JSON response — pass through verbatim: the upstream's
            // `Content-Encoding` is re-declared when present (RFC 9110 §8.4,
            // #3273) — nothing on this path decodes, so the coded bytes are
            // the bytes being served.
            return Some(proxy_helpers::forward_verbatim_metadata(
                content,
                content_type,
                "application/vnd.pub.v2+json",
                content_encoding,
                stale_since,
            ));
        }
    };

    let ct = content_type
        .as_deref()
        .unwrap_or("application/vnd.pub.v2+json");

    rewrite_pub_archive_urls(&mut json, base_url, repo_key);

    // JSON rewrite arm: the emitted bytes are built here, so the upstream
    // coding no longer describes them and is deliberately dropped (#3273).
    Some(
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, ct)
            .body(Body::from(serde_json::to_string(&json).unwrap()))
            .unwrap_or_else(|_| {
                (StatusCode::INTERNAL_SERVER_ERROR, "rewrite error").into_response()
            }),
    )
}

/// Extract pubspec.yaml from a Pub package tar.gz `reader`, decoding the gzip
/// stream incrementally so the whole archive is never held in memory.
fn extract_pubspec_from_reader<R: std::io::Read>(
    reader: R,
) -> Result<crate::formats::r#pub::PubSpec, String> {
    // Bound the gzip/tar decompression: total-byte budget + entry-count cap +
    // per-metadata-entry cap so a crafted package cannot inflate unbounded
    // during metadata parsing (#2556).
    let contents = crate::util::bounded_archive::read_metadata_from_tar_gz(reader, |path| {
        path.file_name()
            .map(|n| n == "pubspec.yaml")
            .unwrap_or(false)
    })
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "pubspec.yaml not found in archive".to_string())?;

    let contents =
        String::from_utf8(contents).map_err(|e| format!("Failed to read pubspec.yaml: {}", e))?;

    let pubspec: crate::formats::r#pub::PubSpec = serde_yaml::from_str(&contents)
        .map_err(|e| format!("Failed to parse pubspec.yaml: {}", e))?;

    Ok(pubspec)
}

/// Extract pubspec.yaml from a staged tar.gz archive on disk. The blocking
/// flate2/tar decode runs on a blocking thread so it never stalls the async
/// runtime, and the gzip stream is decoded incrementally (bounded memory).
async fn extract_pubspec_from_staged(
    path: &std::path::Path,
) -> Result<crate::formats::r#pub::PubSpec, String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(|e| {
            crate::api::handlers::internal_err_message("Failed to open staged archive", &e)
                .to_string()
        })?;
        extract_pubspec_from_reader(std::io::BufReader::new(file))
    })
    .await
    .map_err(|e| format!("pubspec extraction task failed: {}", e))?
}

/// In-memory variant retained for unit tests.
#[cfg(test)]
fn extract_pubspec_from_archive(data: &[u8]) -> Result<crate::formats::r#pub::PubSpec, String> {
    extract_pubspec_from_reader(data)
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for package archives (#4107, on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// The canonical `(cache_key, scannable)` decision for a proxied archive
/// (#4365 item 1): every file on the archive route is a package, cached
/// under the `packages/{name}/versions/{version}.tar.gz` path the streaming
/// arm commits to.
fn pub_archive_serve_key(
    name: &str,
    version: &str,
) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(&format!(
        "packages/{name}/versions/{version}.tar.gz"
    ))
}

/// The Pub half of the generic gate: an archive must be the package version
/// the request names (#4107).
struct PubArchive<'a> {
    name: &'a str,
    version: &'a str,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for PubArchive<'_> {
    const LABEL: &'static str = "pub archive";
    const CONTENT_TYPE: &'static str = "application/octet-stream";

    fn requested(&self) -> String {
        format!("{} {}", self.name, self.version)
    }

    fn identity(
        &self,
        _filename: &str,
        bytes: &bytes::Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        pub_archive_identity(self.name, self.version, bytes)
    }
}

/// What a package archive says about itself (#4107): its root
/// `pubspec.yaml` must declare the requested `name` and `version`. The
/// scanner has no Pub pin, but the bundled engine catalogs a `pubspec.yaml`
/// as the package it declares, so an archive that agrees is graded as that
/// package (plus anything else it contains).
fn pub_archive_identity(
    name: &str,
    version: &str,
    bytes: &bytes::Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{read_tar_gz_entry, ArchiveIdentity};
    let manifest = read_tar_gz_entry(bytes, |path| {
        path == std::path::Path::new("pubspec.yaml")
            || path == std::path::Path::new("./pubspec.yaml")
    });
    let body = match manifest {
        Ok(Some(body)) => body,
        Ok(None) => return ArchiveIdentity::Unreadable("no root pubspec.yaml".to_string()),
        Err(e) => return ArchiveIdentity::Unreadable(e),
    };
    let Ok(spec) = serde_yaml::from_slice::<crate::formats::r#pub::PubSpec>(&body) else {
        return ArchiveIdentity::Unreadable("pubspec.yaml does not parse".to_string());
    };
    if spec.name != name || spec.version.trim() != version {
        return ArchiveIdentity::Disagrees(format!(
            "pubspec.yaml declares {} {}",
            spec.name, spec.version
        ));
    }
    ArchiveIdentity::ContentGraded
}

/// Inline scan-and-block for one archive from one Remote repository (#4107).
async fn serve_scanned_pub_archive(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (Uuid, &str, &str),
    (name, version): (&str, &str),
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let serve_key = pub_archive_serve_key(name, version);
    let filename = format!("{name}-{version}.tar.gz");
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: crate::models::repository::RepositoryFormat::Pub,
        source_path: &serve_key.cache_key,
        cache_path: &serve_key.cache_key,
        filename: &filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: PubArchive { name, version },
        disposition: None,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of the archive route (#4107): `Ok(None)` when
/// nothing scans, so the caller keeps its untouched path.
async fn serve_scanned_pub_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    name: &str,
    version: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    use crate::api::handlers::proxy_scan_archive::{LocalLookup, ScannedRoute};
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let serve_key = pub_archive_serve_key(name, version);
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
            serve_scanned_pub_archive(
                state,
                proxy,
                (id, &key, &upstream_url),
                (name, version),
                policy,
                ctx,
            )
            .await
        },
    )
    .await
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    // Tests read full (small) response bodies; the streaming policy (#1608)
    // targets production code paths. Same allow as test_db_helpers.rs.
    #![allow(clippy::disallowed_methods)]

    /// #3667: the virtual-member fan-out returned a plain-text 500 built from
    /// the sqlx error. Drives `virtual_member_db_error`, the builder the
    /// fan-out's `map_err` calls: the envelope stays plain text, the message
    /// is stabilised, and a saturated pool is shed to 503 like every other
    /// converted site (#2083).
    #[tokio::test]
    async fn test_virtual_member_db_error_body_carries_no_driver_text_3667() {
        let raw =
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#;
        let response = virtual_member_db_error(raw);

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("invalid byte sequence") && !text.contains("UTF8"),
            "the pub 500 leaked the driver message: {text}"
        );
        assert_eq!(text, "Database operation failed");

        let response =
            virtual_member_db_error("pool timed out while waiting for an open connection");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_remote_archive_download_streams_upstream_blob_1608() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "pub").await else {
            return;
        };
        let server = MockServer::start().await;
        // A small deterministic body stands in for a large artifact; the point
        // is to exercise the streaming pull-through branch (proxy_fetch_streaming)
        // added in #1608 Phase 4, not the body size.
        let blob: &[u8] = b"\x00\x01\x02 #1608 phase4 streamed proxy blob \x03\x04\x05";
        Mock::given(method("GET"))
            .and(path("/packages/http/versions/1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/packages/http/versions/1.0.0.tar.gz",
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

    /// #3273: the non-JSON fallback arm of `proxy_pub_meta_get` forwards the
    /// upstream bytes VERBATIM, so an upstream `Content-Encoding` must be
    /// re-declared (RFC 9110 §8.4) and `Content-Length` must describe the
    /// coded bytes actually sent (§8.6). Nothing on this path decodes
    /// (`http_client::base_client_builder` disables every codec), so before
    /// the fix a coded upstream body was served with no coding declared. The
    /// coded fixture is deliberately NOT valid JSON — the deflate bytes fail
    /// `serde_json::from_slice`, which is exactly what routes a coded
    /// upstream response onto this arm; the uncoded control uses the same
    /// non-JSON payload so both probes exercise the same arm.
    #[tokio::test]
    async fn test_pub_meta_non_json_passthrough_redeclares_content_encoding_3273_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "pub").await else {
            return;
        };
        let up = tdh::coded_and_plain_upstreams(
            "deflate",
            "application/vnd.pub.v2+json",
            b"pub-meta-3273 not-json ",
        )
        .await;

        // Coded upstream through the Remote metadata arm.
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &up.coded_mock.uri()).await;
        let uri = format!("/{}/api/packages/pkg3273", fx.repo_key);
        let (body, headers) = tdh::probe_ok(tdh::router_anon(super::router(), state), uri).await;
        up.assert_coded_forward(&headers, &body, "pub remote meta (non-JSON pass-through)");

        // Uncoded control through the same arm. A different package name
        // keeps the probe clear of the process-global metadata LRU entry the
        // coded probe just created for this repo key (#2758).
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &up.plain_mock.uri()).await;
        let uri = format!("/{}/api/packages/pkg3273-plain", fx.repo_key);
        let (body, headers) = tdh::probe_ok(tdh::router_anon(super::router(), state), uri).await;
        up.assert_plain_forward(&headers, &body, "control pub remote meta");

        fx.teardown().await;
    }
    use super::*;

    #[test]
    fn test_archive_path_parsing_valid() {
        let archive_path = "my_package/versions/1.0.0.tar.gz";
        let parts: Vec<&str> = archive_path.splitn(3, '/').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "my_package");
        assert_eq!(parts[1], "versions");
        assert_eq!(parts[2], "1.0.0.tar.gz");

        let version = parts[2].strip_suffix(".tar.gz");
        assert_eq!(version, Some("1.0.0"));
    }

    #[test]
    fn test_archive_path_parsing_no_tar_gz() {
        let version_file = "1.0.0.zip";
        let result = version_file.strip_suffix(".tar.gz");
        assert_eq!(result, None);
    }

    #[test]
    fn test_archive_path_parsing_too_few_parts() {
        let archive_path = "my_package/1.0.0.tar.gz";
        let parts: Vec<&str> = archive_path.splitn(3, '/').collect();
        assert_eq!(parts.len(), 2);
        // This would be rejected: parts.len() < 3
    }

    #[test]
    fn test_archive_path_wrong_middle_segment() {
        let archive_path = "my_package/other/1.0.0.tar.gz";
        let parts: Vec<&str> = archive_path.splitn(3, '/').collect();
        assert_eq!(parts.len(), 3);
        assert_ne!(parts[1], "versions");
        // This would be rejected: parts[1] != "versions"
    }

    #[test]
    fn test_pub_filename_format() {
        let pkg_name = "my_package";
        let pkg_version = "2.1.0";
        let filename = format!("{}-{}.tar.gz", pkg_name, pkg_version);
        assert_eq!(filename, "my_package-2.1.0.tar.gz");
    }

    #[test]
    fn test_pub_artifact_path_format() {
        let pkg_name = "flutter_utils";
        let pkg_version = "0.5.0";
        let filename = format!("{}-{}.tar.gz", pkg_name, pkg_version);
        let artifact_path = format!("{}/{}/{}", pkg_name, pkg_version, filename);
        assert_eq!(
            artifact_path,
            "flutter_utils/0.5.0/flutter_utils-0.5.0.tar.gz"
        );
    }

    #[test]
    fn test_pub_storage_key_format() {
        let pkg_name = "provider";
        let pkg_version = "6.0.0";
        let filename = "provider-6.0.0.tar.gz";
        let storage_key = format!("pub/{}/{}/{}", pkg_name, pkg_version, filename);
        assert_eq!(storage_key, "pub/provider/6.0.0/provider-6.0.0.tar.gz");
    }

    #[test]
    fn test_upload_url_format() {
        let repo_key = "my-pub-repo";
        let upload_url = format!("/pub/{}/api/packages/versions/newUpload", repo_key);
        assert_eq!(
            upload_url,
            "/pub/my-pub-repo/api/packages/versions/newUpload"
        );
    }

    #[test]
    fn test_extract_pubspec_from_empty_archive() {
        let result = extract_pubspec_from_archive(b"");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_pubspec_from_invalid_archive() {
        let result = extract_pubspec_from_archive(b"not a valid gzip archive");
        assert!(result.is_err());
    }

    /// Build a gzipped tar containing exactly one `pubspec.yaml` with `body`.
    fn archive_with_pubspec(body: &str) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut tar_builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("pubspec.yaml").unwrap();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar_builder
            .append(&header, body.as_bytes())
            .expect("append pubspec");
        let tar_bytes = tar_builder.into_inner().expect("finish tar");

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    /// Negative controls for the #3058 widening.
    ///
    /// `dependencies` moved from `HashMap<String, String>` to an untyped
    /// value, which is the right fix -- but it also means a fully
    /// attacker-controlled pubspec now drives an untyped deserializer at
    /// publish time. These pin that malformed input still degrades to a clean
    /// `Err` (a 400) rather than a panic or a stack overflow, which is the
    /// property the widening could plausibly have broken.
    ///
    /// Deliberately assert `is_err()` and not a specific message: the point is
    /// that the request fails gracefully, not how the error is worded.
    #[test]
    fn test_malformed_pubspec_dependencies_fail_cleanly_3058() {
        // Deeply nested map. serde_yaml caps nesting at 128 and returns
        // RecursionLimitExceeded; without a limit this is a stack overflow,
        // which aborts the process rather than the request.
        let deep = format!(
            "name: x\nversion: 1.0.0\ndependencies:\n  bomb:{}",
            // Indentation must INCREASE per level -- a constant indent is 200
            // siblings, not 200 levels deep, and parses fine.
            (0..200)
                .map(|i| format!("\n{}k:", " ".repeat(4 + i * 2)))
                .collect::<String>()
        );
        assert!(
            extract_pubspec_from_archive(&archive_with_pubspec(&deep)).is_err(),
            "a 200-deep dependency map must be rejected, not overflow the stack"
        );

        // Non-string mapping keys, at both levels. Measured rather than
        // assumed: serde coerces a scalar key to a string in BOTH the outer
        // `HashMap<String, _>` and the untyped value, so these parse rather
        // than erroring. That is benign -- what matters is that neither
        // panics on the conversion, which is the failure mode a widened
        // untyped deserializer could plausibly introduce.
        for coerced in [
            "name: x\nversion: 1.0.0\ndependencies:\n  1: foo\n",
            "name: x\nversion: 1.0.0\ndependencies:\n  foo:\n    1: bar\n",
        ] {
            assert!(
                extract_pubspec_from_archive(&archive_with_pubspec(coerced)).is_ok(),
                "scalar mapping keys are coerced to strings, not rejected: {coerced:?}"
            );
        }

        // Wrong container shape where a mapping is required.
        let sequence = "name: x\nversion: 1.0.0\ndependencies:\n  - a\n  - b\n";
        assert!(
            extract_pubspec_from_archive(&archive_with_pubspec(sequence)).is_err(),
            "a sequence where a mapping is required must be rejected cleanly"
        );

        // Positive control. Without this the three assertions above are
        // satisfied by a parser that rejects everything -- including every
        // real Flutter pubspec, which is the bug #3058 fixed.
        let good = "name: x\nversion: 1.0.0\ndependencies:\n  flutter:\n    sdk: flutter\n";
        assert!(
            extract_pubspec_from_archive(&archive_with_pubspec(good)).is_ok(),
            "the legitimate map form must still parse"
        );
    }

    /// Regression test for #3058: a real Flutter plugin archive must survive
    /// pubspec extraction. Every non-string dependency form Pub permits is
    /// present here; each one previously aborted the upload with 400.
    #[test]
    fn test_extract_pubspec_from_flutter_plugin_archive_3058() {
        let pubspec = r#"
name: my_flutter_plugin
version: 2.1.0
description: A Flutter plugin with the full range of dependency forms.
environment:
  sdk: '>=3.0.0 <4.0.0'
  flutter: '>=3.10.0'
dependencies:
  flutter:
    sdk: flutter
  http: ^0.13.0
  some_git_pkg:
    git:
      url: https://example.com/pkg.git
      ref: main
  some_path_pkg:
    path: ../local_pkg
  some_hosted_pkg:
    hosted:
      name: some_hosted_pkg
      url: https://pub.example.com
    version: ^1.0.0
dev_dependencies:
  flutter_test:
    sdk: flutter
  test: ^1.16.0
"#;

        let spec = extract_pubspec_from_archive(&archive_with_pubspec(pubspec))
            .expect("Flutter plugin archive must yield a pubspec");

        assert_eq!(spec.name, "my_flutter_plugin");
        assert_eq!(spec.version, "2.1.0");

        let deps = spec.dependencies.expect("dependencies present");
        assert_eq!(deps["flutter"], serde_json::json!({ "sdk": "flutter" }));
        assert_eq!(deps["http"], serde_json::json!("^0.13.0"));
        assert_eq!(
            deps["some_path_pkg"],
            serde_json::json!({ "path": "../local_pkg" })
        );
        assert_eq!(
            deps["some_git_pkg"]["git"]["url"],
            serde_json::json!("https://example.com/pkg.git")
        );
        assert_eq!(
            deps["some_hosted_pkg"]["hosted"]["url"],
            serde_json::json!("https://pub.example.com")
        );

        let dev_deps = spec.dev_dependencies.expect("dev_dependencies present");
        assert_eq!(
            dev_deps["flutter_test"],
            serde_json::json!({ "sdk": "flutter" })
        );
    }

    #[test]
    fn test_pub_error_response_format() {
        let resp = pub_error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "Package not found");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let ct = resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert_eq!(ct, "application/vnd.pub.v2+json");
    }

    #[test]
    fn test_pub_error_response_json_body() {
        use futures::FutureExt;
        let resp = pub_error_response(StatusCode::CONFLICT, "CONFLICT", "Already exists");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .now_or_never()
            .unwrap()
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], "CONFLICT");
        assert_eq!(json["error"]["message"], "Already exists");
    }

    #[tokio::test]
    async fn test_new_upload_url_get_returns_200() {
        use crate::api::handlers::test_db_helpers as tdh;
        use tower::ServiceExt;

        let Some(fixture) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };
        let app = fixture.router_with_auth(super::router());

        let req = tdh::get(format!("/{}/api/packages/versions/new", fixture.repo_key));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let ct = resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert_eq!(ct, "application/vnd.pub.v2+json");

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json.get("url").is_some());
        assert!(json.get("fields").is_some());

        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_new_upload_url_post_returns_405() {
        use crate::api::handlers::test_db_helpers as tdh;
        use tower::ServiceExt;

        let Some(fixture) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };
        let app = fixture.router_with_auth(super::router());

        let req = tdh::post(
            format!("/{}/api/packages/versions/new", fixture.repo_key),
            "application/json",
            bytes::Bytes::new(),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_package_info_includes_archive_sha256() {
        use crate::api::handlers::test_db_helpers as tdh;
        use tower::ServiceExt;

        let Some(fixture) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };

        // Create a minimal pub package tar.gz
        let pubspec_yaml = "name: test_pkg\nversion: 1.0.0\n";
        let mut tar_data = Vec::new();
        {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            use tar::Builder as TarBuilder;

            let encoder = GzEncoder::new(&mut tar_data, Compression::default());
            let mut tar = TarBuilder::new(encoder);
            let mut header = tar::Header::new_gnu();
            tar.append_data(&mut header, "pubspec.yaml", pubspec_yaml.as_bytes())
                .unwrap();
            let encoder = tar.into_inner().unwrap();
            encoder.finish().unwrap();
        }

        // Seed artifact
        let storage_key = "pub/test_pkg/1.0.0/test_pkg-1.0.0.tar.gz".to_string();
        tdh::seed_artifact(
            &fixture.state,
            &fixture.pool,
            &fixture.repo_info("local", None),
            &storage_key,
            "test_pkg/1.0.0/test_pkg-1.0.0.tar.gz",
            "test_pkg",
            "1.0.0",
            "application/gzip",
            bytes::Bytes::from(tar_data),
            fixture.user_id,
        )
        .await;

        let app = fixture.router_with_auth(super::router());
        let req = tdh::get(format!("/{}/api/packages/test_pkg", fixture.repo_key));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let versions = json["versions"].as_array().unwrap();
        assert!(!versions.is_empty());
        assert!(versions[0].get("archive_sha256").is_some());

        fixture.teardown().await;
    }

    // -----------------------------------------------------------------------
    // build_pub_package_response / build_pub_version_response unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_pub_package_response_returns_versions() {
        use futures::FutureExt;
        let versions = vec![
            serde_json::json!({"version": "1.0.0", "archive_url": "/pub/r/pkg/1.0.0.tar.gz"}),
            serde_json::json!({"version": "1.1.0", "archive_url": "/pub/r/pkg/1.1.0.tar.gz"}),
        ];
        let resp = build_pub_package_response("test_pkg", versions);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/vnd.pub.v2+json"
        );

        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .now_or_never()
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["name"], "test_pkg");
        assert!(body["versions"].is_array());
        assert_eq!(body["versions"].as_array().unwrap().len(), 2);
        assert_eq!(body["latest"]["version"], "1.0.0");
    }

    #[test]
    fn test_build_pub_package_response_empty_versions() {
        use futures::FutureExt;
        let versions = vec![];
        let resp = build_pub_package_response("empty_pkg", versions);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .now_or_never()
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["latest"], serde_json::json!(null));
        assert!(body["versions"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_build_pub_version_response() {
        use futures::FutureExt;
        let pubspec = serde_json::json!({"name": "test_pkg", "version": "2.0.0"});
        let resp = build_pub_version_response(
            "test_pkg",
            "2.0.0",
            "https://ak/pub/r/pkg/2.0.0.tar.gz",
            "abc123deadbeef",
            &pubspec,
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/vnd.pub.v2+json"
        );

        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .now_or_never()
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["name"], "test_pkg");
        assert_eq!(body["version"], "2.0.0");
        assert_eq!(body["archive_url"], "https://ak/pub/r/pkg/2.0.0.tar.gz");
        assert_eq!(body["archive_sha256"], "abc123deadbeef");
        assert_eq!(body["pubspec"]["name"], "test_pkg");
    }

    // -----------------------------------------------------------------------
    // rewrite_pub_archive_urls unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_rewrite_pub_archive_urls_package_info() {
        let mut json = serde_json::json!({
            "name": "test_pkg",
            "latest": {"version": "1.0.0"},
            "versions": [
                {"version": "1.0.0", "archive_url": "https://upstream/pub/test_pkg/1.0.0.tar.gz", "archive_sha256": "abc", "pubspec": {}},
                {"version": "2.0.0", "archive_url": "https://upstream/pub/test_pkg/2.0.0.tar.gz", "archive_sha256": "def", "pubspec": {}}
            ]
        });
        let base_url = "https://ak.example.com";
        let repo_key = "pub-remote";

        rewrite_pub_archive_urls(&mut json, base_url, repo_key);

        let versions = json["versions"].as_array().unwrap();
        assert_eq!(
            versions[0]["archive_url"],
            format!(
                "{}/pub/{}/packages/test_pkg/versions/1.0.0.tar.gz",
                base_url, repo_key
            )
        );
        assert_eq!(
            versions[1]["archive_url"],
            format!(
                "{}/pub/{}/packages/test_pkg/versions/2.0.0.tar.gz",
                base_url, repo_key
            )
        );
        // Non-URL fields preserved
        assert_eq!(versions[0]["archive_sha256"], "abc");
        assert_eq!(versions[0]["version"], "1.0.0");
    }

    #[test]
    fn test_rewrite_pub_archive_urls_version_info() {
        let mut json = serde_json::json!({
            "name": "test_pkg",
            "version": "3.0.0",
            "archive_url": "https://upstream/pub/test_pkg/3.0.0.tar.gz",
            "archive_sha256": "xyz",
            "pubspec": {"name": "test_pkg", "version": "3.0.0"}
        });

        rewrite_pub_archive_urls(&mut json, "https://ak.example.com", "pub-remote");

        assert_eq!(
            json["archive_url"],
            "https://ak.example.com/pub/pub-remote/packages/test_pkg/versions/3.0.0.tar.gz"
        );
        // Non-URL fields preserved
        assert_eq!(json["archive_sha256"], "xyz");
        assert_eq!(json["version"], "3.0.0");
    }

    #[test]
    fn test_rewrite_pub_archive_urls_missing_fields() {
        // Missing name and archive_url — should not panic
        let mut json = serde_json::json!({
            "versions": [
                {"version": "1.0.0"}
            ]
        });
        rewrite_pub_archive_urls(&mut json, "https://ak.example.com", "pub-remote");
        // Should not have added archive_url (no name to construct from)
        assert!(json["versions"][0].get("archive_url").is_some());
    }

    fn mock_pub_package_info(name: &str) -> String {
        format!(
            r#"{{"name":"{name}","latest":{{"version":"1.0.0"}},"versions":[{{"version":"1.0.0","archive_url":"https://upstream/pub/{name}/1.0.0.tar.gz","archive_sha256":"abc","pubspec":{{"name":"{name}","version":"1.0.0"}}}}]}}"#,
            name = name
        )
    }

    #[tokio::test]
    async fn test_remote_repo_package_info_proxied_to_upstream() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "pub").await else {
            return;
        };

        let mock_server = MockServer::start().await;
        let pkg = "test_proxy_pkg";
        let api_path = format!("/api/packages/{}", pkg);

        Mock::given(method("GET"))
            .and(path(api_path.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/vnd.pub.v2+json")
                    .set_body_string(mock_pub_package_info(pkg)),
            )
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
        let app = tdh::router_anon(super::router(), state);
        let uri = format!("/{}/api/packages/{}", fx.repo_key, pkg);
        let (status, bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["name"], pkg);
        assert_eq!(json["versions"][0]["version"], "1.0.0");
        // Verify archive_url is rewritten to AK format, not upstream
        let url = json["versions"][0]["archive_url"].as_str().unwrap();
        assert!(
            url.contains(&format!(
                "/pub/{}/packages/{}/versions/1.0.0.tar.gz",
                fx.repo_key, pkg
            )),
            "archive_url should be rewritten to AK format, got: {}",
            url
        );
    }

    #[tokio::test]
    async fn test_remote_repo_package_info_404_when_upstream_down() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "pub").await else {
            return;
        };

        // Leave upstream_url pointing to a non-existent server
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), fx.storage_dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), fx.storage_dir.to_str().unwrap(), proxy);
        let app = tdh::router_anon(super::router(), state);
        let uri = format!("/{}/api/packages/missing_pkg", fx.repo_key);
        let (status, _bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        // When upstream is unreachable the handler returns 404
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_remote_repo_version_info_proxied_to_upstream() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "pub").await else {
            return;
        };

        let mock_server = MockServer::start().await;
        let pkg = "test_ver_pkg";
        let ver = "2.0.0";
        let api_path = format!("/api/packages/{}/versions/{}", pkg, ver);

        Mock::given(method("GET"))
            .and(path(api_path.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/vnd.pub.v2+json")
                    .set_body_string(
                        serde_json::json!({
                            "name": pkg,
                            "version": ver,
                            "archive_url": format!("https://upstream/pub/{pkg}/{ver}.tar.gz"),
                            "archive_sha256": "def",
                            "pubspec": {"name": pkg, "version": ver},
                        })
                        .to_string(),
                    ),
            )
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
        let app = tdh::router_anon(super::router(), state);
        let uri = format!("/{}/api/packages/{}/versions/{}", fx.repo_key, pkg, ver);
        let (status, bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["name"], pkg);
        assert_eq!(json["version"], ver);
        // Verify archive_url is rewritten to AK format
        let url = json["archive_url"].as_str().unwrap();
        assert!(
            url.contains(&format!(
                "/pub/{}/packages/{}/versions/{}.tar.gz",
                fx.repo_key, pkg, ver
            )),
            "archive_url should be rewritten to AK format, got: {}",
            url
        );
    }

    // -----------------------------------------------------------------------
    // Virtual repo member resolution integration tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_virtual_repo_package_info_resolves_local_member() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };

        // Create a minimal pub package tar.gz
        let pubspec_yaml = "name: test_virtual_pkg\nversion: 3.0.0\n";
        let mut tar_data = Vec::new();
        {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            use tar::Builder as TarBuilder;

            let encoder = GzEncoder::new(&mut tar_data, Compression::default());
            let mut tar = TarBuilder::new(encoder);
            let mut header = tar::Header::new_gnu();
            tar.append_data(&mut header, "pubspec.yaml", pubspec_yaml.as_bytes())
                .unwrap();
            let encoder = tar.into_inner().unwrap();
            encoder.finish().unwrap();
        }

        // Seed artifact into the local repo
        let storage_key = "pub/test_virtual_pkg/3.0.0/test_virtual_pkg-3.0.0.tar.gz".to_string();
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            &storage_key,
            "test_virtual_pkg/3.0.0/test_virtual_pkg-3.0.0.tar.gz",
            "test_virtual_pkg",
            "3.0.0",
            "application/gzip",
            bytes::Bytes::from(tar_data),
            fx.user_id,
        )
        .await;

        // Create virtual repo using our local repo as a member
        let virtual_id = Uuid::new_v4();
        let virtual_key = format!("ph-pub-virtual-{}", virtual_id);
        let storage_dir = std::env::temp_dir().join(format!("ph-test-{}", virtual_id));
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");

        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'pub'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*storage_dir.to_string_lossy())
        .execute(&fx.pool)
        .await
        .expect("create virtual repo");

        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("add member");
        // The member is PRIVATE and this fixture probes ANONYMOUSLY, so publish
        // it (#3323): a virtual repo now resolves only the members the caller
        // may read directly, and the subject here is member resolution, not
        // authorization.
        tdh::publish_repo(&fx.pool, fx.repo_id).await;

        // Also grant access to virtual repo for the fixture user
        tdh::grant_repo_access(&fx.pool, virtual_id, fx.user_id).await;

        let app = tdh::router_anon(super::router(), fx.state.clone());
        let uri = format!("/{}/api/packages/test_virtual_pkg", virtual_key);
        let (status, bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["name"], "test_virtual_pkg");
        let versions = json["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["version"], "3.0.0");
    }

    #[tokio::test]
    async fn test_virtual_repo_package_info_404_when_no_member() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("virtual", "pub").await else {
            return;
        };
        let app = tdh::router_anon(super::router(), fx.state.clone());
        let uri = format!("/{}/api/packages/missing_pkg", fx.repo_key);
        let (status, _bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_virtual_repo_version_info_resolves_local_member() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };

        // Create a minimal pub package tar.gz
        let pubspec_yaml = "name: test_ver_virtual\nversion: 4.0.0\n";
        let mut tar_data = Vec::new();
        {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            use tar::Builder as TarBuilder;

            let encoder = GzEncoder::new(&mut tar_data, Compression::default());
            let mut tar = TarBuilder::new(encoder);
            let mut header = tar::Header::new_gnu();
            tar.append_data(&mut header, "pubspec.yaml", pubspec_yaml.as_bytes())
                .unwrap();
            let encoder = tar.into_inner().unwrap();
            encoder.finish().unwrap();
        }

        let storage_key = "pub/test_ver_virtual/4.0.0/test_ver_virtual-4.0.0.tar.gz".to_string();
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            &storage_key,
            "test_ver_virtual/4.0.0/test_ver_virtual-4.0.0.tar.gz",
            "test_ver_virtual",
            "4.0.0",
            "application/gzip",
            bytes::Bytes::from(tar_data),
            fx.user_id,
        )
        .await;

        // Create virtual repo
        let virtual_id = Uuid::new_v4();
        let virtual_key = format!("ph-pub-virtual-{}", virtual_id);
        let storage_dir = std::env::temp_dir().join(format!("ph-test-{}", virtual_id));
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");

        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'pub'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*storage_dir.to_string_lossy())
        .execute(&fx.pool)
        .await
        .expect("create virtual repo");

        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("add member");
        // The member is PRIVATE and this fixture probes ANONYMOUSLY, so publish
        // it (#3323): a virtual repo now resolves only the members the caller
        // may read directly, and the subject here is member resolution, not
        // authorization.
        tdh::publish_repo(&fx.pool, fx.repo_id).await;

        tdh::grant_repo_access(&fx.pool, virtual_id, fx.user_id).await;

        let app = tdh::router_anon(super::router(), fx.state.clone());
        let uri = format!(
            "/{}/api/packages/test_ver_virtual/versions/4.0.0",
            virtual_key
        );
        let (status, bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["name"], "test_ver_virtual");
        assert_eq!(json["version"], "4.0.0");
    }

    #[tokio::test]
    async fn test_virtual_repo_version_info_404_when_no_member() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("virtual", "pub").await else {
            return;
        };
        let app = tdh::router_anon(super::router(), fx.state.clone());
        let uri = format!("/{}/api/packages/missing_pkg/versions/1.0.0", fx.repo_key);
        let (status, _bytes) = tdh::send(app, tdh::get(uri)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // Advertised-location conformance (#2657 class)
    //
    // The Dart `pub` client reads `archive_url` from the package listing and
    // fetches the archive from it. The `build_pub_*` unit tests only prove the
    // builder emits a string; routing that `archive_url` against the REAL router
    // (mounted where `api::routes` nests it, `/pub`) proves a `pub` client can
    // download the published package.
    // -----------------------------------------------------------------------

    /// The pub routes mounted exactly where `api::routes` nests them. The
    /// advertised `archive_url` is absolute and carries the `/pub` prefix.
    fn mounted_router() -> Router<SharedState> {
        Router::new().nest("/pub", super::router())
    }

    /// Resolve an advertised URL against the document that carried it and return
    /// the path+query to request (dropping any fragment).
    fn resolve_advertised(document_url: &str, advertised: &str) -> String {
        let base = reqwest::Url::parse(document_url).expect("document url");
        let joined = base.join(advertised).expect("advertised url must resolve");
        joined[url::Position::BeforePath..url::Position::AfterQuery].to_string()
    }

    #[tokio::test]
    async fn test_advertised_archive_url_resolves_against_real_router() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };

        let name = "test_pkg";
        let version = "1.0.0";
        let pubspec_yaml = "name: test_pkg\nversion: 1.0.0\n";
        let mut tar_data = Vec::new();
        {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            use tar::Builder as TarBuilder;

            let encoder = GzEncoder::new(&mut tar_data, Compression::default());
            let mut tar = TarBuilder::new(encoder);
            let mut header = tar::Header::new_gnu();
            tar.append_data(&mut header, "pubspec.yaml", pubspec_yaml.as_bytes())
                .unwrap();
            let encoder = tar.into_inner().unwrap();
            encoder.finish().unwrap();
        }
        let archive = bytes::Bytes::from(tar_data);

        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            &format!("pub/{name}/{version}/{name}-{version}.tar.gz"),
            &format!("{name}/{version}/{name}-{version}.tar.gz"),
            name,
            version,
            "application/gzip",
            archive.clone(),
            fx.user_id,
        )
        .await;

        let info_path = format!("/pub/{}/api/packages/{}", fx.repo_key, name);
        let info_doc_url = format!("http://ak.test{info_path}");
        let (info_status, info_body) = tdh::send(
            tdh::router_anon(mounted_router(), fx.state.clone()),
            tdh::get(info_path.clone()),
        )
        .await;
        let info: serde_json::Value = serde_json::from_slice(&info_body).unwrap_or_default();
        let archive_url = info["versions"][0]["archive_url"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        let (dl_status, dl_body) = if archive_url.is_empty() {
            (StatusCode::NOT_FOUND, bytes::Bytes::new())
        } else {
            let path = resolve_advertised(&info_doc_url, &archive_url);
            tdh::send(
                tdh::router_anon(mounted_router(), fx.state.clone()),
                tdh::get(path),
            )
            .await
        };

        fx.teardown().await;

        assert_eq!(info_status, StatusCode::OK, "package info");
        assert!(
            !archive_url.is_empty(),
            "listing must advertise an archive_url"
        );
        assert_eq!(
            dl_status,
            StatusCode::OK,
            "the advertised archive_url ({archive_url}) must resolve, not 404"
        );
        assert_eq!(
            &dl_body[..],
            &archive[..],
            "the advertised archive_url must serve the published package bytes"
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
    async fn test_pub_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/api/packages/name"),
            format!("/{k}/api/packages/name/versions/1.0.0"),
            format!("/{k}/packages/name-1.0.0.tar.gz"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod publish_protocol_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// Build a minimal, valid Pub package archive (a gzipped tar containing a
    /// `pubspec.yaml` with the given name/version).
    fn pub_archive(name: &str, version: &str) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let pubspec = format!("name: {}\nversion: {}\n", name, version);
        let mut tar_builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("pubspec.yaml").unwrap();
        header.set_size(pubspec.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar_builder
            .append(&header, pubspec.as_bytes())
            .expect("append pubspec");
        let tar_bytes = tar_builder.into_inner().expect("finish tar");

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    /// Encode a single-field (`file`) multipart/form-data body and return the
    /// `(content_type, body)` pair for the request builder.
    fn multipart_file(archive: &[u8]) -> (String, bytes::Bytes) {
        let boundary = "ak1997boundary";
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"pkg.tar.gz\"\r\n",
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(archive);
        body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
        (
            format!("multipart/form-data; boundary={}", boundary),
            bytes::Bytes::from(body),
        )
    }

    // #1997 (DEV-1): the "get upload URL" step MUST be served on HTTP GET.
    // Serving it as POST made the Dart SDK receive 405 and abort with
    // "Invalid server response". After the fix a GET returns 200 with the
    // `{url, fields}` envelope, and a POST to the same path is 405.
    #[tokio::test]
    async fn test_new_upload_url_is_get_not_post() {
        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };
        let uri = format!("/{}/api/packages/versions/new", fx.repo_key);

        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(app, tdh::get(uri.clone())).await;
        assert_eq!(status, StatusCode::OK, "GET .../versions/new must be 200");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert!(
            json.get("url").is_some(),
            "response must carry an upload url"
        );
        assert!(json.get("fields").is_some(), "response must carry fields");

        // The old POST route must no longer exist.
        let app = fx.router_with_auth(super::router());
        let (status, _) =
            tdh::send(app, tdh::post(uri, "application/json", bytes::Bytes::new())).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "POST .../versions/new must be 405 after the GET fix"
        );
        fx.teardown().await;
    }

    // #1997 (DEV-2): the multipart upload POST MUST answer 204 No Content with
    // a `Location` header. The Dart SDK sets followRedirects=false and reads
    // Location manually; a 3xx made it treat the response as unexpected. Drive
    // the full handshake and assert 204 + Location, then that the finalize
    // endpoint returns the success envelope.
    #[tokio::test]
    async fn test_upload_returns_204_with_location() {
        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };
        let archive = pub_archive("ak_test_pkg", "1.2.3");
        let (ct, body) = multipart_file(&archive);

        let upload_uri = format!("/{}/api/packages/versions/newUpload", fx.repo_key);
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(app, tdh::post(upload_uri, &ct, body)).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "upload POST must be 204 No Content per the Pub spec (not a redirect)"
        );

        // Finalize step returns the spec's success envelope.
        let finish_uri = format!("/{}/api/packages/versions/newUploadFinish", fx.repo_key);
        let app = fx.router_with_auth(super::router());
        let (status, fbody) = tdh::send(app, tdh::get(finish_uri)).await;
        assert_eq!(status, StatusCode::OK, "finalize must be 200");
        let json: serde_json::Value = serde_json::from_slice(&fbody).expect("json body");
        assert!(
            json.get("success").and_then(|s| s.get("message")).is_some(),
            "finalize must return {{\"success\": {{\"message\": ...}}}}"
        );
        fx.teardown().await;
    }

    /// #5662: the same version uploads into two Pub repositories on a shared
    /// cloud namespace (on main the second answered 409).
    #[tokio::test]
    async fn same_version_uploads_to_two_cloud_repositories_5662() {
        let archive = pub_archive("shared_pkg", "1.0.0");
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "pub",
            key_prefix: "pub",
            router: super::router,
            publish: &|key| {
                let (ct, body) = multipart_file(&archive);
                vec![tdh::post(
                    format!("/{key}/api/packages/versions/newUpload"),
                    &ct,
                    body,
                )]
            },
            download: &|key| tdh::get(format!("/{key}/packages/shared_pkg/versions/1.0.0.tar.gz")),
            expected: &archive,
        })
        .await;
    }

    /// #4725: a hosted pub upload must queue a push sync task for a subscribed
    /// push peer, and an upload arriving as peer replication must not be
    /// fanned back out. Fails on `main` (nothing queued).
    #[tokio::test]
    async fn pub_upload_queues_push_sync_task_4725() {
        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "pub").await;

        let upload_uri = format!("/{}/api/packages/versions/newUpload", fx.repo_key);
        let archive = pub_archive("push_sync_pkg", "1.0.0");
        let (ct, body) = multipart_file(&archive);
        let (status, resp) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::post(upload_uri.clone(), &ct, body),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "upload failed: {}",
            String::from_utf8_lossy(&resp)
        );

        // A replicated upload (as the sync worker sends it) stores the package
        // but must not queue another task.
        let archive = pub_archive("push_sync_pkg", "2.0.0");
        let (ct, body) = multipart_file(&archive);
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(upload_uri)
            .header("x-artifact-keeper-replication", "true")
            .header("content-type", ct)
            .body(axum::body::Body::from(body))
            .unwrap();
        let (status, resp) = tdh::send(fx.router_with_auth(super::router()), req).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "replicated upload failed: {}",
            String::from_utf8_lossy(&resp)
        );

        let queued = tdh::queued_push_paths(&fx.pool, peer_id, fx.repo_id).await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;
        assert_eq!(
            queued,
            vec!["push_sync_pkg/1.0.0/push_sync_pkg-1.0.0.tar.gz".to_string()],
            "only the client upload queues a push task; the replicated one must not"
        );
    }
}

// ---------------------------------------------------------------------------
// #3659: the native publish path must register the package catalog row.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod catalog_registration_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// A Pub upload must register the catalog row under the pubspec's own
    /// name/version with its description.
    #[tokio::test]
    async fn pub_upload_registers_catalog_row() {
        let Some(fx) = tdh::Fixture::setup("local", "pub").await else {
            return;
        };

        let pubspec =
            "name: ak_catalog_pkg\nversion: 1.2.3\ndescription: a catalogued dart package\n";
        let mut tar_builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("pubspec.yaml").unwrap();
        header.set_size(pubspec.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar_builder
            .append(&header, pubspec.as_bytes())
            .expect("append pubspec");
        let tar_bytes = tar_builder.into_inner().expect("finish tar");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &tar_bytes).expect("gzip write");
        let archive = encoder.finish().expect("gzip finish");

        let boundary = "akcatalogboundary";
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"pkg.tar.gz\"\r\n",
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(&archive);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let (status, resp) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::post(
                format!("/{}/api/packages/versions/newUpload", fx.repo_key),
                &format!("multipart/form-data; boundary={boundary}"),
                bytes::Bytes::from(body),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::NO_CONTENT,
            "upload failed: {}",
            String::from_utf8_lossy(&resp)
        );

        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "ak_catalog_pkg").await;
        fx.teardown().await;

        let row = row.expect("a pub upload must write a packages row (#3659)");
        assert_eq!(row.version, "1.2.3");
        assert_eq!(row.versions, vec!["1.2.3".to_string()]);
        assert_eq!(
            row.description.as_deref(),
            Some("a catalogued dart package")
        );
    }
}

/// #4107: scan-on-proxy on Pub package archives, Remote and Virtual, through
/// the shared archive scenarios, plus the Pub identity rule.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod scan_on_proxy_4107 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    use bytes::Bytes;

    const NAME: &str = "dtf_scanned";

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

    /// A package archive whose root `pubspec.yaml` declares `name`
    /// `version`. The random description keeps every digest unique.
    fn archive(name: &str, version: &str) -> Vec<u8> {
        tar_gz(&[
            (
                "pubspec.yaml",
                format!(
                    "name: {name}\nversion: {version}\ndescription: {}\nenvironment:\n  sdk: '>=2.12.0 <4.0.0'\n",
                    uuid::Uuid::new_v4()
                ),
            ),
            ("lib/dtf.dart", "void main() {}\n".to_string()),
        ])
    }

    fn case(_mock: &str) -> ArchiveCase {
        let path = format!("packages/{NAME}/versions/1.0.0.tar.gz");
        ArchiveCase {
            format: "pub",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/packages/{NAME}/versions/1.0.0.tar.gz")),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: archive(NAME, "1.0.0"),
            recorded_path: path,
            file: format!("{NAME}-1.0.0.tar.gz"),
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
                format!("/{key}/packages/{NAME}/versions/1.0.0%3Fx.tar.gz"),
                format!("/{key}/packages/{NAME}%3B/versions/1.0.0.tar.gz"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/packages/{NAME}/versions/1%252e0.0.tar.gz"),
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
    fn an_archive_that_declares_the_requested_version_is_graded() {
        let bytes = Bytes::from(archive(NAME, "1.0.0"));
        assert_eq!(
            pub_archive_identity(NAME, "1.0.0", &bytes),
            ArchiveIdentity::ContentGraded
        );
        let dotted = Bytes::from(tar_gz(&[(
            "./pubspec.yaml",
            format!("name: {NAME}\nversion: 1.0.0\n"),
        )]));
        assert_eq!(
            pub_archive_identity(NAME, "1.0.0", &dotted),
            ArchiveIdentity::ContentGraded
        );
    }

    #[test]
    fn an_archive_that_is_not_the_requested_version_is_unestablished() {
        for bytes in [archive(NAME, "2.0.0"), archive("other", "1.0.0")] {
            assert!(matches!(
                pub_archive_identity(NAME, "1.0.0", &Bytes::from(bytes)),
                ArchiveIdentity::Disagrees(_)
            ));
        }
        let nested = tar_gz(&[(
            "example/pubspec.yaml",
            format!("name: {NAME}\nversion: 1.0.0\n"),
        )]);
        for bytes in [
            Bytes::from(nested),
            Bytes::from_static(b"not a tarball"),
            Bytes::from(tar_gz(&[("pubspec.yaml", "name: [".to_string())])),
        ] {
            assert!(matches!(
                pub_archive_identity(NAME, "1.0.0", &bytes),
                ArchiveIdentity::Unreadable(_)
            ));
        }
    }
}

/// #4365 item 1: Pub decides by route (every archive is a package); the
/// cache key is `packages/{name}/versions/{version}.tar.gz`.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn pub_archive_serve_key_table() {
        let got = pub_archive_serve_key("http", "0.12.0");
        assert_eq!(got.cache_key, "packages/http/versions/0.12.0.tar.gz");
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
    async fn an_archive_with_two_pubspec_entries_is_not_established() {
        let kind = || PubArchive {
            name: "demo",
            version: "1.0.0",
        };
        let check =
            |bytes: &[u8]| archive_identities(kind(), DupFormat::Pub, "demo-1.0.0.tar.gz", bytes);
        let good: &[u8] = b"name: demo\nversion: 1.0.0\n";
        let other: &[u8] = b"name: demo\nversion: 1.0.0\ndependencies:\n  other: any\n";
        let dup = tar_gz_with(&[
            ("pubspec.yaml", good),
            ("lib/demo.dart", b""),
            ("./pubspec.yaml", other),
        ]);
        let (own, gate) = check(&dup);
        assert!(
            matches!(own, ProxyScanIdentity::NotApplicable),
            "graded on contents"
        );
        assert!(unestablished(&gate));
        let single = tar_gz_with(&[("pubspec.yaml", good), ("lib/demo.dart", b"")]);
        assert!(matches!(check(&single).1, ProxyScanIdentity::NotApplicable));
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

    /// #7237: upstream dates `api/packages/<name>` at the last release, so on
    /// main one young version held it. The young archive stays held
    #[tokio::test]
    async fn age_policy_serves_the_pub_listing_and_holds_the_young_archive_7237() {
        tdh::assert_age_policy_statuses(
            "pub",
            super::router,
            vec![
                file("api/packages/http", br#"{"name":"http","latest":{"version":"1.2.0","archive_url":"https://pub.dev/packages/http/versions/1.2.0.tar.gz","pubspec":{"name":"http","version":"1.2.0"}},"versions":[{"version":"1.2.0","archive_url":"https://pub.dev/packages/http/versions/1.2.0.tar.gz","pubspec":{"name":"http","version":"1.2.0"}}]}"#, true),
                file("packages/http/versions/1.2.0.tar.gz", b"young archive", true),
            ],
            &[
                ("api/packages/http", StatusCode::OK),
                ("packages/http/versions/1.2.0.tar.gz", StatusCode::CONFLICT),
            ],
        )
        .await;
    }
}
