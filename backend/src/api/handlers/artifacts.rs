//! Artifact handlers - standalone artifact operations.
//!
//! These handlers provide direct access to artifacts by ID, complementing
//! the repository-nested artifact routes in repositories.rs.

use axum::{
    extract::{Path, State},
    routing::get,
    Extension, Json, Router,
};
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::repositories::ArtifactResponse;
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};

/// Check that the caller is allowed to see this artifact.
///
/// Unauthenticated requests are rejected for artifacts in private repos.
/// Authenticated requests with repository-scoped API tokens are rejected
/// if the artifact's repository is not in the token's allowed set.
///
/// # The `action` argument (#3704)
///
/// `action` is the `permissions` verb the calling handler performs — `read`
/// for the by-id reads and their sub-resource siblings, `write` for the
/// external-findings ingest. The label and SBOM mutations ask `read` here, so
/// a caller who may not read the repository gets the same 404 as a missing
/// artifact rather than a `403` that confirms it, and leave the token scope
/// and the `write` action to [`require_repo_action`]. It is threaded (rather than fixed,
/// the way `require_visible` fixes `read`) precisely because the call sites
/// genuinely differ, and only the `read` ones take the public short-circuit
/// below.
///
/// On a `read`, a **public** repository satisfies the token repository-scope
/// ceiling, via the same [`public_read_satisfies_acl`] baseline
/// `require_visible` — the canonical REST read gate on the very same
/// repositories — has always applied unconditionally (#2329). Without it the
/// ceiling ran first, and the `None` arm below serves an anonymous caller a
/// public artifact without ever reaching it: presenting a repository-scoped
/// credential returned 403 where presenting no credential returned 200.
///
/// Writes and deletes are unaffected: `public_read_satisfies_acl` is read-only
/// by construction, so a token scoped to repo A still cannot set or remove a
/// label on an artifact in public repo B ([`require_repo_action`] refuses
/// it). Private repositories never take the
/// shortcut.
///
/// # This gate never authorizes a mutation (#4193)
///
/// Past the token ceiling it answers READ visibility only, whatever `action`
/// says: a public repository admits every signed-in caller, and a private one
/// asks for the `read` action. A mutating caller must therefore also pass
/// [`require_repo_action`] for its own action, as the label (#4193) and SBOM
/// (GHSA-ww52-pmcg-f53c) mutations do.
///
/// [`public_read_satisfies_acl`]: crate::api::middleware::auth::public_read_satisfies_acl
/// [`require_repo_action`]: crate::api::handlers::repositories::require_repo_action
pub(crate) async fn check_artifact_visibility(
    auth: &Option<AuthExtension>,
    artifact_id: Uuid,
    db: &sqlx::PgPool,
    action: &str,
) -> Result<()> {
    // Always fetch repo info so we can check both visibility and token scope.
    let repo_info: Option<(
        Uuid,
        String,
        crate::models::repository::RepositoryVisibility,
    )> = sqlx::query_as(
        "SELECT r.id, r.key, r.visibility FROM repositories r \
         JOIN artifacts a ON a.repository_id = r.id WHERE a.id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let Some((repo_id, repo_key, visibility)) = repo_info else {
        // No matching repo means the artifact query upstream will 404.
        return Ok(());
    };

    // #5694: from the moment its delete job is queued, a repository is renamed
    // to `~deleting~<job id>` and is gone on every by-key surface. Its
    // artifacts are gone on the by-id surfaces too, with the same 404 as a
    // missing id, although the job has not deleted their rows yet.
    if crate::models::repository::is_deleting_key(&repo_key) {
        return Err(AppError::NotFound("Artifact not found".to_string()));
    }

    // GHSA-cq62-w9h8-9q63: a READ by a credential that may not read
    // artifacts is decided as an anonymous one. A mutating caller keeps its
    // principal; its own action check decides it.
    let caller = if action == "read" {
        crate::api::middleware::auth::read_principal(auth.as_ref())
    } else {
        auth.as_ref()
    };
    match caller {
        Some(ext) => {
            // #3704: a public repository confers a read baseline that the token
            // repository-scope ceiling must not take away, since the `None` arm
            // below grants exactly that baseline with no credential at all.
            if crate::api::middleware::auth::public_read_satisfies_acl(visibility, action) {
                return Ok(());
            }
            // Enforce API token repository scope: if the token is restricted
            // to specific repos, the artifact's repo must be in that set.
            if !ext.can_access_repo(repo_id) {
                // #3717: past the public short-circuit a `read` refused here is
                // a read of a PRIVATE repository, so it answers the same
                // existence-hiding `NotFound("Artifact not found")` the
                // private-repo arm below and a nonexistent artifact id produce,
                // not a 403 that says the artifact exists. A `write` keeps the
                // 403; the label and SBOM mutations ask `read` here for that
                // reason.
                if action == "read" {
                    // Same fields and level as the middleware's ACL read
                    // denials, so the operator can still tell this from a
                    // missing artifact.
                    tracing::info!(
                        repository_id = %repo_id,
                        user_id = %ext.user_id,
                        "token repository scope denied read; answering the existence-hiding 404"
                    );
                    return Err(AppError::NotFound("Artifact not found".to_string()));
                }
                return Err(AppError::Authorization(
                    "Token does not have access to this repository".to_string(),
                ));
            }
            // Per-repo authorization for private repos: admins bypass; every
            // other caller must hold a role assignment scoped to the repo
            // (direct or global). NotFound (not Forbidden) avoids leaking the
            // existence of repositories the caller may not see.
            // `internal` grants this authenticated caller the read baseline
            // without a grant; `private` still requires one.
            if !visibility.allows_authenticated_read() && !ext.is_admin {
                let repo_service =
                    crate::services::repository_service::RepositoryService::new(db.clone());
                if !repo_service
                    .user_can_access_repo(
                        repo_id,
                        ext.user_id,
                        // CONTENT path (#3331): this gate fronts the artifact
                        // bytes and their label / security / SBOM / quality-gate
                        // siblings, so it asks for `read`, not merely "holds a
                        // grant".
                        crate::services::repository_service::RepoAccess::READ,
                    )
                    .await?
                {
                    return Err(AppError::NotFound("Artifact not found".to_string()));
                }
            }
            Ok(())
        }
        None => {
            if !visibility.allows_anonymous_read() {
                return Err(AppError::NotFound("Artifact not found".to_string()));
            }
            Ok(())
        }
    }
}

/// Create artifact routes
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/:id", get(get_artifact))
        .route("/:id/metadata", get(get_artifact_metadata))
        .route("/:id/stats", get(get_artifact_stats))
        .merge(super::artifact_labels::artifact_labels_router())
}

/// Row shape for the by-id artifact lookup.
///
/// Runtime `query_as` (not the compile-time macro) so the query needs no
/// `.sqlx` offline entry; the columns mirror what
/// [`ArtifactResponse`] needs.
#[derive(Debug, sqlx::FromRow)]
struct ArtifactByIdRow {
    id: Uuid,
    repository_key: String,
    path: String,
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: String,
    content_type: String,
    created_at: chrono::DateTime<chrono::Utc>,
    content_updated_at: Option<chrono::DateTime<chrono::Utc>>,
    quarantine_status: Option<String>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Uploader id from the `artifacts` row, plus the display name resolved
    /// by the same query's `LEFT JOIN users` (#3271) — so the detail view
    /// gets the uploader without a second, admin-only user lookup. The join
    /// is a LEFT one: a deleted uploader leaves the id with a `NULL` name.
    uploaded_by: Option<Uuid>,
    uploaded_by_username: Option<String>,
    /// The immutable origin record stamped at ingest (#4050), carried on the
    /// same joined query — no extra round-trip.
    origin: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtifactMetadataResponse {
    pub artifact_id: Uuid,
    pub format: String,
    pub metadata: serde_json::Value,
    pub properties: serde_json::Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtifactStatsResponse {
    pub artifact_id: Uuid,
    pub download_count: i64,
    pub first_downloaded: Option<chrono::DateTime<chrono::Utc>>,
    pub last_downloaded: Option<chrono::DateTime<chrono::Utc>>,
}

/// Get artifact by ID
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/artifacts",
    tag = "artifacts",
    params(
        ("id" = Uuid, Path, description = "Artifact ID")
    ),
    responses(
        (status = 200, description = "Artifact details. `metadata` is null while the artifact's download is refused (quarantine, rejection or scan policy)", body = ArtifactResponse),
        (status = 404, description = "Artifact not found", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn get_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ArtifactResponse>> {
    let artifact: ArtifactByIdRow = sqlx::query_as(
        "SELECT a.id, r.key AS repository_key, a.path, a.name, a.version, \
                a.size_bytes, a.checksum_sha256, a.content_type, a.created_at, \
                a.content_updated_at, a.quarantine_status, a.quarantine_until, \
                a.uploaded_by, u.username AS uploaded_by_username, a.origin \
         FROM artifacts a \
         JOIN repositories r ON r.id = a.repository_id \
         LEFT JOIN users u ON u.id = a.uploaded_by \
         WHERE a.id = $1 AND a.is_deleted = false",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact not found".to_string()))?;

    check_artifact_visibility(&auth, id, &state.db, "read").await?;
    require_mcp_servable(&state, &auth, id).await?;

    let download_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let metadata: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT metadata FROM artifact_metadata WHERE artifact_id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let metadata = match metadata {
        Some(_) if stored_metadata_withheld(&state.db, id).await? => None,
        other => other,
    };

    // #1758: the latest successful promotion, same contract as the listing.
    let last_promotion = crate::api::handlers::last_promotion::fetch_last_promotions(
        &state.db,
        &[id],
        auth.as_ref(),
    )
    .await
    .remove(&id);

    Ok(Json(ArtifactResponse {
        id: artifact.id,
        repository_key: artifact.repository_key,
        path: artifact.path,
        name: artifact.name,
        version: artifact.version,
        size_bytes: artifact.size_bytes,
        checksum_sha256: artifact.checksum_sha256,
        content_type: artifact.content_type,
        download_count,
        created_at: artifact.created_at,
        content_updated_at: artifact.content_updated_at,
        uploaded_by: artifact.uploaded_by,
        uploaded_by_username: artifact.uploaded_by_username,
        metadata,
        // This handler resolves a real `artifacts` row by id, so it is
        // always a hosted artifact (analyzable), matching the by-path
        // handler in repositories.rs.
        analyzable: true,
        // Proxy cache freshness is a Remote-repo, by-path concern; the
        // by-id surface does not resolve through the proxy cache.
        cache_cached_at: None,
        cache_expires_at: None,
        // Revision history is a by-path, versioned-repo concern (#2367);
        // the by-id surface leaves it unset.
        revision: None,
        version_label: None,
        // Surface the resolved row's quarantine state, matching the listing
        // (#2940). Same joined query — no extra round-trip.
        quarantine_status: crate::api::handlers::repositories::quarantine_status_label(
            artifact.quarantine_status.as_deref(),
        ),
        quarantine_until: artifact.quarantine_until,
        // #4050: an absent or hand-damaged document degrades to None rather
        // than failing the request.
        origin: artifact
            .origin
            .and_then(|v| crate::services::artifact_origin::ArtifactOrigin::for_response(&v)),
        last_promotion,
    }))
}

/// Precondition shared by the by-id sub-resource endpoints (`/metadata`,
/// `/stats`): the artifact must exist and not be soft-deleted, and the caller
/// must be allowed to see the repository that owns it.
///
/// `get_artifact_metadata` and `get_artifact_stats` carried byte-identical
/// copies of this guard. The ORDER is load-bearing and is preserved exactly:
/// the existence check runs first and returns the same generic "Artifact not
/// found" for a soft-deleted or non-existent id, and only then is
/// [`check_artifact_visibility`] consulted — so the pair of checks cannot be
/// used to distinguish "exists but you may not see it" from "does not exist".
async fn require_existing_visible_artifact(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    id: Uuid,
) -> Result<()> {
    let exists = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM artifacts WHERE id = $1 AND is_deleted = false)",
        id
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if exists != Some(true) {
        return Err(AppError::NotFound("Artifact not found".to_string()));
    }

    check_artifact_visibility(auth, id, &state.db, "read").await?;
    require_mcp_servable(state, auth, id).await
}

/// Whether the stored metadata document of artifact `id` is left out of an
/// answer that still shows the artifact's record.
///
/// The document can quote the artifact's own content (a Swift `Package.swift`,
/// a conda attestation bundle), so it is withheld exactly when the download is
/// refused: a hold, a rejection or the scan policy. The record itself stays
/// visible, because its quarantine state is what a user looks up. A gate that
/// cannot be evaluated is an error, never a pass.
pub(crate) async fn stored_metadata_withheld(db: &sqlx::PgPool, id: Uuid) -> Result<bool> {
    match crate::services::quarantine_service::check_artifact_download(db, id).await {
        Ok(()) => Ok(false),
        Err(AppError::Conflict(_) | AppError::Authorization(_)) => Ok(true),
        Err(e) => Err(e),
    }
}

/// The MCP serve decision on the by-id routes (#5253): an MCP server version
/// (or a bundle of one) that readers are not served now is "Artifact not
/// found" for a caller who does not hold the repository, as on the registry
/// surface ([`super::mcp::GenericArtifactGate`]). Other formats pass.
pub(crate) async fn require_mcp_servable(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    id: Uuid,
) -> Result<()> {
    if mcp_servable(state, auth.as_ref(), id).await? {
        Ok(())
    } else {
        Err(AppError::NotFound("Artifact not found".to_string()))
    }
}

/// Whether artifact `id` passes the MCP serve decision for `auth`
/// ([`require_mcp_servable`]): `true` for any artifact outside an MCP
/// registry (and for an id that names no artifact, which the caller answers
/// as missing itself), and for a repository holder. The routes that answer a
/// missing artifact with their own body (a `404` with another message, or an
/// empty listing) give that same answer when this is `false`, so a held
/// version cannot be told from a missing one.
pub(crate) async fn mcp_servable(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    id: Uuid,
) -> Result<bool> {
    let row: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT a.repository_id, a.path FROM artifacts a \
         JOIN repositories r ON r.id = a.repository_id \
         WHERE a.id = $1 AND r.format = 'mcp'",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let Some((repo_id, path)) = row else {
        return Ok(true);
    };
    Ok(super::mcp::GenericArtifactGate::new(state, auth)
        .visible(repo_id, &path)
        .await)
}

/// Get artifact metadata by artifact ID
#[utoipa::path(
    get,
    path = "/{id}/metadata",
    context_path = "/api/v1/artifacts",
    tag = "artifacts",
    params(
        ("id" = Uuid, Path, description = "Artifact ID")
    ),
    responses(
        (status = 200, description = "Artifact metadata. `metadata` and `properties` are empty while the artifact's download is refused (quarantine, rejection or scan policy)", body = ArtifactMetadataResponse),
        (status = 404, description = "Artifact or metadata not found", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn get_artifact_metadata(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(id): Path<Uuid>,
    base: crate::api::extractors::RequestBaseUrl,
) -> Result<axum::response::Response> {
    require_existing_visible_artifact(&state, &auth, id).await?;
    // #5452: an MCP server version's `server` is its served (pinned) form.
    let served = super::mcp::served_server_json(&state.db, id, base.as_str()).await?;

    let metadata = sqlx::query!(
        r#"
        SELECT artifact_id, format, metadata, properties
        FROM artifact_metadata
        WHERE artifact_id = $1
        "#,
        id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact metadata not found".to_string()))?;

    let embeds_mcp = served.is_some();
    let (document, properties) = if stored_metadata_withheld(&state.db, id).await? {
        (serde_json::json!({}), serde_json::json!({}))
    } else {
        (
            super::mcp::with_served_server(metadata.metadata, served),
            metadata.properties,
        )
    };
    let mut response =
        axum::response::IntoResponse::into_response(Json(ArtifactMetadataResponse {
            artifact_id: metadata.artifact_id,
            format: metadata.format,
            metadata: document,
            properties,
        }));
    if embeds_mcp {
        // The embedded server.json follows the request's base URL and the
        // serve decision of this read (#5452).
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    Ok(response)
}

/// Get artifact download statistics
#[utoipa::path(
    get,
    path = "/{id}/stats",
    context_path = "/api/v1/artifacts",
    tag = "artifacts",
    params(
        ("id" = Uuid, Path, description = "Artifact ID")
    ),
    responses(
        (status = 200, description = "Artifact download statistics", body = ArtifactStatsResponse),
        (status = 404, description = "Artifact not found", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn get_artifact_stats(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ArtifactStatsResponse>> {
    require_existing_visible_artifact(&state, &auth, id).await?;

    let stats = sqlx::query!(
        r#"
        SELECT
            COUNT(*) as "download_count!",
            MIN(downloaded_at) as first_downloaded,
            MAX(downloaded_at) as last_downloaded
        FROM download_statistics
        WHERE artifact_id = $1
        "#,
        id
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(Json(ArtifactStatsResponse {
        artifact_id: id,
        download_count: stats.download_count,
        first_downloaded: stats.first_downloaded,
        last_downloaded: stats.last_downloaded,
    }))
}

#[derive(OpenApi)]
#[openapi(
    paths(get_artifact, get_artifact_metadata, get_artifact_stats,),
    // `ArtifactResponse` is intentionally NOT registered here: the canonical
    // schema lives in repositories.rs (RepositoriesApiDoc). Registering a
    // second struct under the same name used to shadow it (utoipa merge is
    // first-wins on schema names) and published a stale shape for
    // GET /api/v1/artifacts/{id}. See the schema-name-uniqueness regression
    // test in openapi.rs.
    components(schemas(ArtifactMetadataResponse, ArtifactStatsResponse,))
)]
pub struct ArtifactsApiDoc;

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    /// Baseline `ArtifactResponse` for the serialization tests below.
    ///
    /// The tests differ in only a handful of fields each, so they share one
    /// constructor and override just what they exercise. Previously every test
    /// spelled out the whole literal, which meant each field added to the
    /// struct was duplicated four more times.
    fn sample_response() -> ArtifactResponse {
        ArtifactResponse {
            revision: None,
            version_label: None,
            id: Uuid::new_v4(),
            repository_key: "generic-local".to_string(),
            path: "file.tar.gz".to_string(),
            name: "file".to_string(),
            version: None,
            size_bytes: 0,
            checksum_sha256: "sha".to_string(),
            content_type: "application/octet-stream".to_string(),
            download_count: 0,
            created_at: Utc::now(),
            content_updated_at: None,
            uploaded_by: None,
            uploaded_by_username: None,
            metadata: None,
            analyzable: true,
            cache_cached_at: None,
            cache_expires_at: None,
            quarantine_status: "not_quarantined".to_string(),
            quarantine_until: None,
            origin: None,
            last_promotion: None,
        }
    }

    // ── ArtifactResponse serialization tests ────────────────────────
    //
    // The by-id endpoint now serves the canonical repositories.rs
    // ArtifactResponse (the shape the published OpenAPI spec has always
    // declared). These tests pin the on-the-wire contract of that shape as
    // served by GET /api/v1/artifacts/{id}.

    #[test]
    fn test_artifact_response_serialization_all_fields() {
        let id = Uuid::new_v4();
        let resp = ArtifactResponse {
            id,
            repository_key: "maven-releases".to_string(),
            path: "com/example/lib/1.0/lib-1.0.jar".to_string(),
            name: "lib".to_string(),
            version: Some("1.0".to_string()),
            size_bytes: 102400,
            checksum_sha256: "abc123".to_string(),
            content_type: "application/java-archive".to_string(),
            download_count: 42,
            metadata: Some(serde_json::json!({"groupId": "com.example"})),
            ..sample_response()
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], id.to_string());
        assert_eq!(json["repository_key"], "maven-releases");
        assert_eq!(json["path"], "com/example/lib/1.0/lib-1.0.jar");
        assert_eq!(json["name"], "lib");
        assert_eq!(json["version"], "1.0");
        assert_eq!(json["size_bytes"], 102400);
        assert_eq!(json["checksum_sha256"], "abc123");
        assert_eq!(json["content_type"], "application/java-archive");
        // Spec-required fields the by-id endpoint previously omitted (#98).
        assert_eq!(json["download_count"], 42);
        assert_eq!(json["analyzable"], true);
        assert_eq!(json["metadata"]["groupId"], "com.example");
    }

    #[test]
    fn test_artifact_response_no_undeclared_fields() {
        // The previous local ArtifactResponse leaked DB columns the spec
        // never declared. Pin their absence on the serialized output.
        let resp = sample_response();
        let json = serde_json::to_value(&resp).unwrap();
        let obj = json.as_object().unwrap();
        for undeclared in [
            "repository_id",
            "checksum_md5",
            "checksum_sha1",
            "updated_at",
        ] {
            assert!(
                !obj.contains_key(undeclared),
                "`{undeclared}` is not part of the published ArtifactResponse schema"
            );
        }
        // `updated_at` stays out: deletes and quarantine changes move it. The
        // content timestamp is declared and always sent, `null` when never
        // replaced (artifact-keeper-web#1042)
        assert!(json["content_updated_at"].is_null() && obj.contains_key("content_updated_at"));
        // Cache freshness fields are skip_serializing_if = None.
        assert!(!obj.contains_key("cache_cached_at"));
        assert!(!obj.contains_key("cache_expires_at"));
        assert!(json["version"].is_null());
        assert!(json["metadata"].is_null());
    }

    #[test]
    fn test_artifact_response_zero_size() {
        let resp = ArtifactResponse {
            path: "empty".to_string(),
            name: "empty".to_string(),
            size_bytes: 0,
            checksum_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            analyzable: false,
            ..sample_response()
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["size_bytes"], 0);
        assert_eq!(json["analyzable"], false);
    }

    // ── ArtifactMetadataResponse serialization tests ────────────────

    #[test]
    fn test_artifact_metadata_response_serialization() {
        let resp = ArtifactMetadataResponse {
            artifact_id: Uuid::new_v4(),
            format: "maven".to_string(),
            metadata: serde_json::json!({"groupId": "com.example", "artifactId": "lib"}),
            properties: serde_json::json!({"build.number": "42"}),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["format"], "maven");
        assert_eq!(json["metadata"]["groupId"], "com.example");
        assert_eq!(json["properties"]["build.number"], "42");
    }

    #[test]
    fn test_artifact_metadata_response_empty_metadata() {
        let resp = ArtifactMetadataResponse {
            artifact_id: Uuid::new_v4(),
            format: "generic".to_string(),
            metadata: serde_json::json!({}),
            properties: serde_json::json!({}),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json["metadata"].as_object().unwrap().is_empty());
        assert!(json["properties"].as_object().unwrap().is_empty());
    }

    #[test]
    fn test_artifact_metadata_response_complex_metadata() {
        let resp = ArtifactMetadataResponse {
            artifact_id: Uuid::new_v4(),
            format: "npm".to_string(),
            metadata: serde_json::json!({
                "name": "@scope/pkg",
                "version": "2.0.0",
                "dependencies": {"lodash": "^4.0.0"},
                "keywords": ["test", "example"]
            }),
            properties: serde_json::json!(null),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["metadata"]["dependencies"]["lodash"], "^4.0.0");
        assert!(json["properties"].is_null());
    }

    // ── ArtifactStatsResponse serialization tests ───────────────────

    #[test]
    fn test_artifact_stats_response_with_downloads() {
        let now = Utc::now();
        let resp = ArtifactStatsResponse {
            artifact_id: Uuid::new_v4(),
            download_count: 1234,
            first_downloaded: Some(now - chrono::Duration::days(30)),
            last_downloaded: Some(now),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["download_count"], 1234);
        assert!(!json["first_downloaded"].is_null());
        assert!(!json["last_downloaded"].is_null());
    }

    #[test]
    fn test_artifact_stats_response_no_downloads() {
        let resp = ArtifactStatsResponse {
            artifact_id: Uuid::new_v4(),
            download_count: 0,
            first_downloaded: None,
            last_downloaded: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["download_count"], 0);
        assert!(json["first_downloaded"].is_null());
        assert!(json["last_downloaded"].is_null());
    }

    #[test]
    fn test_artifact_stats_response_large_download_count() {
        let resp = ArtifactStatsResponse {
            artifact_id: Uuid::new_v4(),
            download_count: i64::MAX,
            first_downloaded: None,
            last_downloaded: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["download_count"], i64::MAX);
    }

    // ── Struct field visibility / construction tests ─────────────────

    #[test]
    fn test_artifact_response_debug_impl() {
        let resp = sample_response();
        let debug_str = format!("{:?}", resp);
        assert!(debug_str.contains("ArtifactResponse"));
    }

    #[test]
    fn test_artifact_metadata_response_debug_impl() {
        let resp = ArtifactMetadataResponse {
            artifact_id: Uuid::nil(),
            format: "generic".to_string(),
            metadata: serde_json::json!(null),
            properties: serde_json::json!(null),
        };
        let debug_str = format!("{:?}", resp);
        assert!(debug_str.contains("ArtifactMetadataResponse"));
    }
}

// ---------------------------------------------------------------------------
// #3704: the by-id artifact gate must not put a repository-scoped credential
// below the anonymous read baseline of a PUBLIC repository.
//
// Router-level and DB-backed, driven through the real `artifacts::router()`
// (which merges the label routes) so both the read and the write halves of
// `check_artifact_visibility` are proven where they actually run. No-ops when
// no database is configured; `AK_TESTS_REQUIRE_DB=1` turns an unreachable
// database into a hard failure rather than a silent skip.
// ---------------------------------------------------------------------------
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod public_read_repo_scope_3704 {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;

    /// The refusal the token repository-scope ceiling emits, rendered by
    /// `AppError::Authorization` (403 `FORBIDDEN`). Asserted as the BODY and
    /// not merely the status because this gate can also refuse with
    /// `AppError::NotFound` ("Artifact not found") from the private-repo arm
    /// below it — a status-only assertion cannot tell the two apart.
    fn scope_denied() -> (StatusCode, String) {
        (
            StatusCode::FORBIDDEN,
            "{\"code\":\"FORBIDDEN\",\"message\":\"Token does not have access to this \
             repository\"}"
                .to_string(),
        )
    }

    /// The existence-hiding refusal (`AppError::NotFound`, 404 `NOT_FOUND`): what
    /// the private-repo arm answers a non-member, what `get_artifact` answers for
    /// an id naming no artifact, and — since #3717 — what the scope ceiling
    /// answers a READ of a private repository outside the token's scope.
    fn not_found() -> (StatusCode, String) {
        (
            StatusCode::NOT_FOUND,
            "{\"code\":\"NOT_FOUND\",\"message\":\"Artifact not found\"}".to_string(),
        )
    }

    /// Verified-bug regression for #3717 (REST artifact read path).
    ///
    /// `check_artifact_visibility` answered 403 `FORBIDDEN` ("Token does not
    /// have access to this repository") for a READ of an artifact in an
    /// existing PRIVATE repository outside the token's `allowed_repo_ids`,
    /// while an id naming no artifact — and a private repository the caller
    /// simply holds no grant on — answered the existence-hiding 404. Reproduced
    /// live on `main`:
    ///
    ///   GET /api/v1/artifacts/{id-in-private-C}  token scoped to repo A -> 403
    ///   GET /api/v1/artifacts/{random-uuid}      token scoped to repo A -> 404
    ///
    /// Repository-scoped tokens are self-service, so that split let any holder
    /// of one confirm which artifact ids exist in private repositories. The two
    /// answers are compared as `(status, body)` pairs. The caller is GRANTED
    /// read on C, so only the scope ceiling can refuse it (drop the ceiling and
    /// it answers 200); the in-scope control reads a PRIVATE repository. The
    /// label PUT on C stays refused, with the same 404 as a missing id.
    #[tokio::test]
    async fn test_3717_private_repo_artifact_scope_denial_matches_the_missing_artifact_answer() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        // A: the token's own repository, PRIVATE and granted — positive control.
        // C: a PRIVATE repository outside the scope, granted, so only the scope
        //    ceiling can refuse it. Both stay private (`create_repo` default).
        let (repo_a, key_a, dir_a) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_c, key_c, dir_c) = tdh::create_repo(&pool, "local", "generic").await;
        for repo in [repo_a, repo_c] {
            tdh::grant_repo_access(&pool, repo, user_id).await;
            tdh::grant_repo_actions(&pool, repo, user_id, &["read", "write", "delete"]).await;
        }

        let state = tdh::build_state(pool.clone(), dir_a.to_str().unwrap());
        let seed = |repo: Uuid, key: &str, dir: &std::path::Path| {
            let state = state.clone();
            let pool = pool.clone();
            let info = tdh::make_repo_info(repo, key, dir, "local", None);
            async move {
                tdh::seed_artifact(
                    &state,
                    &pool,
                    &info,
                    "pkg/file.txt",
                    "pkg/file.txt",
                    "file.txt",
                    "1.0.0",
                    "text/plain",
                    Bytes::from_static(b"private-artifact-3717"),
                    user_id,
                )
                .await
            }
        };
        let art_a = seed(repo_a, &key_a, &dir_a).await;
        let art_c = seed(repo_c, &key_c, &dir_c).await;
        // An id naming no artifact.
        let art_missing = Uuid::new_v4();

        let mut scoped = tdh::make_auth(user_id, &username);
        scoped.is_api_token = true;
        scoped.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![repo_a]);

        let probe = |req: Request<Body>| {
            let state = state.clone();
            let auth = scoped.clone();
            async move {
                let app = tdh::router_with_auth(router(), state, auth);
                let (status, body) = tdh::send(app, req).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let labels_body = || Bytes::from_static(br#"{"labels":[{"key":"k","value":"v"}]}"#);

        let in_scope = probe(tdh::get(format!("/{art_a}"))).await;
        let private_get = probe(tdh::get(format!("/{art_c}"))).await;
        let missing_get = probe(tdh::get(format!("/{art_missing}"))).await;
        let private_metadata = probe(tdh::get(format!("/{art_c}/metadata"))).await;
        let missing_metadata = probe(tdh::get(format!("/{art_missing}/metadata"))).await;
        let private_put = probe(tdh::put_json(format!("/{art_c}/labels"), labels_body())).await;
        let missing_put = probe(tdh::put_json(
            format!("/{art_missing}/labels"),
            labels_body(),
        ))
        .await;

        for repo in [repo_a, repo_c] {
            tdh::cleanup(&pool, repo, user_id).await;
        }
        for dir in [&dir_a, &dir_c] {
            let _ = std::fs::remove_dir_all(dir);
        }

        assert_eq!(
            in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: the token must read the PRIVATE repository it IS \
             scoped to and granted on, or every assertion below is vacuous: \
             {in_scope:?}"
        );
        assert_eq!(
            missing_get,
            not_found(),
            "POSITIVE CONTROL / unchanged: an id naming no artifact answers the \
             existence-hiding 404"
        );

        // The bug.
        assert_eq!(
            private_get, missing_get,
            "#3717: a READ of an artifact in an existing PRIVATE repository outside \
             the token's scope must be indistinguishable -- same status, same body \
             -- from an id naming no artifact. Before the fix the scope ceiling \
             answered 403 `Token does not have access to this repository` here, \
             which told the holder of a self-service scoped token that the \
             artifact exists"
        );
        assert_eq!(
            private_metadata, missing_metadata,
            "#3717: the `/metadata` sub-resource shares the gate and must match too"
        );

        // The security half: the write stays refused. It is refused with the
        // missing-artifact answer, not a `403`: the token cannot read the
        // repository, so a `403` would confirm the artifact exists (#5458).
        assert_eq!(
            private_put, missing_put,
            "a label PUT on an artifact in a private repository outside the \
             token's scope must stay refused, with the same answer as an id \
             naming no artifact"
        );
        assert_eq!(
            missing_put,
            not_found(),
            "the refusal is the existence-hiding 404"
        );
    }

    /// Verified-bug regression for #3704 (REST artifact read path).
    ///
    /// `check_artifact_visibility` ran the #504 token repository-scope check
    /// before anything looked at `is_public`, while its own `None` arm serves
    /// an anonymous caller a public repository's artifact unconditionally.
    /// Reproduced live on `main`:
    ///
    ///   GET /api/v1/artifacts/{id-in-public-B}  no credential           -> 200
    ///   GET /api/v1/artifacts/{id-in-public-B}  token scoped to repo A  -> 403
    ///
    /// The fix is READ-ONLY, which matters more here than on the other #3704
    /// surfaces: `authorize_label_write` checks only the token's *action*
    /// scope, so this gate is the sole repository ceiling on the label
    /// mutations that share it. The write assertions below are therefore not
    /// vacuous — the caller holds a real `write`/`delete` grant on public repo
    /// B, so with the ceiling gone the PUT and the DELETE SUCCEED rather than
    /// falling through to a second refusal.
    #[tokio::test]
    async fn test_3704_public_repo_artifact_read_is_not_refused_to_an_out_of_scope_token() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        // A: the token's own repository (private, granted) — positive control.
        // B: a PUBLIC repository outside the scope — the subject.
        // C: a PRIVATE repository outside the scope, granted, so only the
        //    scope ceiling can refuse it.
        let (repo_a, key_a, dir_a) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, key_b, dir_b) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_c, key_c, dir_c) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::publish_repo(&pool, repo_b).await;
        for repo in [repo_a, repo_b, repo_c] {
            tdh::grant_repo_access(&pool, repo, user_id).await;
            // Fine-grained read/write/delete on every repository, so the ONLY
            // thing that can refuse below is the repository-scope ceiling.
            tdh::grant_repo_actions(&pool, repo, user_id, &["read", "write", "delete"]).await;
        }

        let state = tdh::build_state(pool.clone(), dir_b.to_str().unwrap());
        let seed = |repo: Uuid, key: &str, dir: &std::path::Path| {
            let state = state.clone();
            let pool = pool.clone();
            let info = tdh::make_repo_info(repo, key, dir, "local", None);
            async move {
                tdh::seed_artifact(
                    &state,
                    &pool,
                    &info,
                    "pkg/file.txt",
                    "pkg/file.txt",
                    "file.txt",
                    "1.0.0",
                    "text/plain",
                    Bytes::from_static(b"public-artifact-3704"),
                    user_id,
                )
                .await
            }
        };
        let art_a = seed(repo_a, &key_a, &dir_a).await;
        let art_b = seed(repo_b, &key_b, &dir_b).await;
        let art_c = seed(repo_c, &key_c, &dir_c).await;

        // Exactly what `optional_auth_middleware` injects for a repository-scoped
        // API token: `AccessScope::Restricted([A])`, which is what
        // `validate_api_token` builds from the `api_token_repositories` rows.
        let mut scoped = tdh::make_auth(user_id, &username);
        scoped.is_api_token = true;
        scoped.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![repo_a]);

        let probe = |auth: Option<AuthExtension>, req: Request<Body>| {
            let state = state.clone();
            async move {
                let app = match auth {
                    Some(a) => tdh::router_with_auth(router(), state, a),
                    None => tdh::router_anon(router(), state),
                };
                let (status, body) = tdh::send(app, req).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let labels_body = || Bytes::from_static(br#"{"labels":[{"key":"k","value":"v"}]}"#);
        let delete_label = |id: Uuid| {
            Request::builder()
                .method("DELETE")
                .uri(format!("/{id}/labels/k"))
                .body(Body::empty())
                .expect("build DELETE")
        };

        let in_scope = probe(Some(scoped.clone()), tdh::get(format!("/{art_a}"))).await;
        let public_anon = probe(None, tdh::get(format!("/{art_b}"))).await;
        let public_scoped = probe(Some(scoped.clone()), tdh::get(format!("/{art_b}"))).await;
        let metadata_anon = probe(None, tdh::get(format!("/{art_b}/metadata"))).await;
        let metadata_scoped =
            probe(Some(scoped.clone()), tdh::get(format!("/{art_b}/metadata"))).await;
        let stats_anon = probe(None, tdh::get(format!("/{art_b}/stats"))).await;
        let stats_scoped = probe(Some(scoped.clone()), tdh::get(format!("/{art_b}/stats"))).await;
        let public_put = probe(
            Some(scoped.clone()),
            tdh::put_json(format!("/{art_b}/labels"), labels_body()),
        )
        .await;
        let public_delete = probe(Some(scoped.clone()), delete_label(art_b)).await;
        let private_scoped = probe(Some(scoped.clone()), tdh::get(format!("/{art_c}"))).await;
        let private_anon = probe(None, tdh::get(format!("/{art_c}"))).await;
        // Positive control for the write half: the SAME PUT, in scope, succeeds.
        let in_scope_put = probe(
            Some(scoped.clone()),
            tdh::put_json(format!("/{art_a}/labels"), labels_body()),
        )
        .await;

        for repo in [repo_a, repo_b, repo_c] {
            tdh::cleanup(&pool, repo, user_id).await;
        }
        for dir in [&dir_a, &dir_b, &dir_c] {
            let _ = std::fs::remove_dir_all(dir);
        }

        assert_eq!(
            in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: the token must read the repository it IS scoped to, \
             or every assertion below is vacuous"
        );
        assert_eq!(
            public_anon.0,
            StatusCode::OK,
            "POSITIVE CONTROL / unchanged: an anonymous caller reads an artifact in \
             a public repository"
        );

        // The bug. The by-id read handler's response does not vary with the
        // caller, so status AND body must match the anonymous answer exactly.
        assert_eq!(
            public_scoped, public_anon,
            "#3704: reading an artifact in a PUBLIC repository with a token scoped \
             to another repository must answer exactly what NO credential answers. \
             Before the fix `check_artifact_visibility` ran the #504 scope check \
             before consulting `is_public`, so this was 403 while the anonymous \
             request was 200 -- a credential granting strictly less access than none"
        );
        assert_eq!(
            metadata_scoped, metadata_anon,
            "#3704: the `/metadata` sub-resource shares the gate and must match too"
        );
        assert_eq!(
            stats_scoped, stats_anon,
            "#3704: and so must `/stats` -- a per-handler fix would leave siblings \
             inverted, which is how this class of bug spread across four surfaces"
        );

        // The security half: reads only. `public_read_satisfies_acl` is
        // read-only by construction, and these are NOT vacuous -- the caller
        // holds `write`/`delete` on public repo B, so without the ceiling the
        // mutation succeeds rather than being refused somewhere else.
        assert_eq!(
            in_scope_put.0,
            StatusCode::OK,
            "POSITIVE CONTROL: the identical label PUT succeeds IN scope, so the \
             two refusals below are about the scope ceiling and not about a \
             broken fixture"
        );
        assert_eq!(
            public_put,
            scope_denied(),
            "#3704 must not widen writes: a token scoped to repo A still must not \
             SET labels on an artifact in public repo B. This gate is the only \
             repository ceiling on that path -- `authorize_label_write` checks the \
             token's action scope alone"
        );
        assert_eq!(
            public_delete,
            scope_denied(),
            "#3704 must not widen deletes: DELETE of a label on a public \
             repository outside the token's scope stays refused"
        );
        assert_eq!(
            private_scoped,
            not_found(),
            "#3704 must not widen private repositories: a PRIVATE repository \
             outside the token's scope never takes the public bypass. The caller \
             HOLDS a read grant on C, so this is not vacuous -- drop the ceiling \
             and it answers 200. Re-baselined by #3717: the read-side refusal is \
             the existence-hiding 404 a nonexistent artifact id gets, not 403"
        );
        assert_eq!(
            private_anon.0,
            StatusCode::NOT_FOUND,
            "unchanged: an anonymous caller still gets the existence-hiding 404 on \
             a private repository's artifact"
        );
    }
}

// ---------------------------------------------------------------------------
// #5694: by-id reads of a repository whose delete job is queued.
// ---------------------------------------------------------------------------
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod deleting_repository_by_id_5694 {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// One artifact row with a metadata row, so `/metadata` answers 200 for a
    /// live repository.
    async fn insert_artifact(pool: &sqlx::PgPool, repo_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO artifacts \
                 (id, repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, 'f.bin', 3, md5($3), 'application/octet-stream', $3)",
        )
        .bind(id)
        .bind(repo_id)
        .bind(format!("p/{id}.bin"))
        .execute(pool)
        .await
        .expect("insert artifact");
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata, properties) \
             VALUES ($1, 'generic', '{}'::jsonb, '{}'::jsonb)",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("insert metadata");
        id
    }

    /// #5694: once a repository's delete job is queued (the repository is
    /// renamed to `~deleting~<job id>`, its rows still there), its artifacts
    /// answer the generic 404 on `/api/v1/artifacts/{id}`, `/stats` and
    /// `/metadata`, as its key already does; an artifact of a live repository
    /// still answers 200.
    #[tokio::test]
    async fn test_artifacts_of_a_deleting_repository_are_gone_by_id_5694() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (doomed, doomed_key, doomed_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (live, _, live_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let gone = [
            insert_artifact(&pool, doomed).await,
            insert_artifact(&pool, doomed).await,
        ];
        let kept = insert_artifact(&pool, live).await;

        // What `DELETE /api/v1/repositories/{key}` does before its worker runs.
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO repository_delete_jobs \
                 (repository_id, repository_key, storage_backend, storage_path, created_by) \
             VALUES ($1, $2, 'filesystem', $3, $4) RETURNING id",
        )
        .bind(doomed)
        .bind(&doomed_key)
        .bind(doomed_dir.to_string_lossy().into_owned())
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("queue delete job");
        sqlx::query("UPDATE repositories SET key = $2 WHERE id = $1")
            .bind(doomed)
            .bind(format!(
                "{}{job_id}",
                crate::models::repository::DELETING_PREFIX
            ))
            .execute(&pool)
            .await
            .expect("rename as the delete does");

        let state = tdh::build_state(pool.clone(), live_dir.to_str().unwrap());
        let mut results = Vec::new();
        for id in gone.iter().chain(std::iter::once(&kept)) {
            for suffix in ["", "/stats", "/metadata"] {
                let app = tdh::router_with_auth(
                    router(),
                    state.clone(),
                    tdh::admin_auth(user_id, &username),
                );
                let (status, _) = tdh::send(app, tdh::get(format!("/{id}{suffix}"))).await;
                results.push((*id, suffix, status));
            }
        }

        let _ = sqlx::query("DELETE FROM repository_delete_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, doomed, user_id).await;
        tdh::cleanup(&pool, live, user_id).await;
        let _ = std::fs::remove_dir_all(&doomed_dir);
        let _ = std::fs::remove_dir_all(&live_dir);

        for (id, suffix, status) in results {
            let expected = if id == kept {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(status, expected, "GET /{id}{suffix}");
        }
    }
}

/// The stored metadata document can quote the artifact's content, so the three
/// routes that return it leave it out while the download is refused, and keep
/// showing the record.
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt, buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod stored_metadata_download_gate_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    const MARKER: &str = "stored-content-marker";

    /// The three answers for one artifact: by id, its metadata, and by path.
    async fn answers(fx: &tdh::Fixture, id: Uuid, path: &str) -> Vec<(StatusCode, String)> {
        let repositories = crate::api::handlers::repositories::router;
        let requests = [
            (router(), format!("/{id}")),
            (router(), format!("/{id}/metadata")),
            (repositories(), format!("/{}/artifacts/{path}", fx.repo_key)),
        ];
        let mut out = Vec::new();
        for (routes, uri) in requests {
            let (status, body) = tdh::send(fx.router_anon(routes), tdh::get(uri)).await;
            out.push((status, String::from_utf8_lossy(&body).into_owned()));
        }
        out
    }

    async fn check(format: &str, path: &str, document: serde_json::Value) {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let id = tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            path,
            path,
            "scope.pkg",
            "1.0.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"payload"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata, properties) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(format)
        .bind(document)
        .bind(serde_json::json!({ "note": MARKER }))
        .execute(&fx.pool)
        .await
        .expect("store the metadata document");

        let mut results = Vec::new();
        // The last state is the control: a released artifact shows it again.
        for (status, shown) in [
            (None, true),
            (Some("quarantined"), false),
            (Some("rejected"), false),
            (Some("released"), true),
        ] {
            sqlx::query("UPDATE artifacts SET quarantine_status = $2 WHERE id = $1")
                .bind(id)
                .bind(status)
                .execute(&fx.pool)
                .await
                .expect("set the quarantine state");
            results.push((status, shown, answers(&fx, id, path).await));
        }
        fx.teardown().await;

        for (state, shown, answers) in results {
            for (route, (status, body)) in answers.iter().enumerate() {
                let case = format!("{format}, {state:?}, route {route}: {body}");
                assert_eq!(*status, StatusCode::OK, "{case}");
                assert!(body.contains(&id.to_string()), "the record stays: {case}");
                assert_eq!(body.contains(MARKER), shown, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn swift_manifest_is_left_out_while_the_release_is_refused() {
        check(
            "swift",
            "scope.pkg/1.0.0.zip",
            serde_json::json!({ "manifest": format!("// swift-tools-version:5.9 {MARKER}") }),
        )
        .await;
    }

    #[tokio::test]
    async fn conda_attestation_is_left_out_while_the_package_is_refused() {
        check(
            "conda",
            "noarch/pkg-1.0.0-0.conda",
            serde_json::json!({ "attestation": { "note": MARKER } }),
        )
        .await;
    }
}
