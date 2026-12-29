//! Tree browser handler.
//!
//! Provides a virtual folder tree derived from artifact paths within a repository.

use axum::{
    extract::{Extension, Query, State},
    http::header,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", get(get_tree))
        .route("/content", get(get_content))
}

/// The `permissions` action every route on this router performs. Both are
/// `GET`s (`/` and `/content`), which `middleware::auth::action_for_method`
/// maps to `read`; naming it keeps the public-read exemption below visibly
/// read-only rather than an unconditional `is_public` short-circuit.
const TREE_READ_ACTION: &str = "read";

/// Pure authorization decision for a tree/content read of a single repository.
///
/// The tree-browser routes are nested under `optional_auth_middleware` only,
/// so they never pass through `repo_visibility_middleware` and must enforce
/// per-repo authorization themselves (#1803). This mirrors the visibility +
/// token-scope + role-grant logic of `repo_visibility_middleware` /
/// `RepositoryService::user_can_access_repo`:
///
/// * a public repo is readable by anyone, including anonymous callers;
/// * otherwise the token scope must permit the repo, admin or not;
/// * within the token scope an admin passes, an `internal` repo is readable
///   by any authenticated caller, and a private repo requires an
///   authenticated caller that holds a role assignment on it
///   (`has_role_grant`).
///
/// `token_allows` already encodes `AuthExtension::can_access_repo` (an
/// unrestricted token / non-API-token / anonymous caller passes `true`).
///
/// The public arm runs BEFORE the token-scope check (#3704). Both routes on
/// this router are `GET`s, so every request through here is a read, and
/// `public_read_satisfies_acl` is the same baseline `require_visible` and the
/// OCI `/v2` read gate apply (#2329): an anonymous caller passes `token_allows`
/// vacuously and is served a public repository, so testing the scope ceiling
/// first made a repository-scoped credential strictly worse off than no
/// credential at all — 404 where anonymous got 200. Private repositories never
/// take the shortcut, so the scope ceiling still confines them.
///
/// The admin arm runs AFTER the token-scope check, as in `require_visible`:
/// token scope binds ahead of admin (#3901). An admin-owned token carrying the
/// `admin` scope keeps `is_admin`, and before GHSA-8jr5-m466-gr96 such a token
/// restricted to one repository listed and downloaded every private and
/// internal repository here, which `require_visible` and search refuse it.
fn tree_access_allowed(
    is_admin: bool,
    visibility: crate::models::repository::RepositoryVisibility,
    is_authed: bool,
    token_allows: bool,
    has_role_grant: bool,
) -> bool {
    if crate::api::middleware::auth::public_read_satisfies_acl(visibility, TREE_READ_ACTION) {
        return true;
    }
    if !token_allows {
        return false;
    }
    if is_admin {
        return true;
    }
    // An `internal` repository is readable by any resolved principal without a
    // grant. It sits BELOW the token-scope check, unlike the public arm above:
    // an anonymous caller is refused an `internal` repository outright, so there
    // is no credential-free baseline for a scoped credential to have fallen
    // below, and the ceiling must keep confining it (#3704 applies to `public`
    // only).
    if is_authed
        && crate::api::middleware::auth::authenticated_read_satisfies_acl(
            visibility,
            TREE_READ_ACTION,
        )
    {
        return true;
    }
    // Private repo: must be authenticated AND hold a role grant on it.
    is_authed && has_role_grant
}

/// Resolve and enforce read authorization for a tree/content request against a
/// single repository, returning the existence-hiding 404 on denial so we never
/// leak whether a private repo exists (#1803).
async fn authorize_tree_read(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    repo_id: Uuid,
    visibility: crate::models::repository::RepositoryVisibility,
    repo_key: &str,
) -> Result<()> {
    let not_found = || AppError::NotFound(format!("Repository '{}' not found", repo_key));
    // GHSA-cq62-w9h8-9q63: a credential that may not read artifacts browses
    // what an anonymous caller browses.
    let auth = &crate::api::middleware::auth::read_principal(auth.as_ref()).cloned();

    let is_admin = auth.as_ref().map(|a| a.is_admin).unwrap_or(false);
    let is_authed = auth.is_some();
    // Token repo-scope (`allowed_repo_ids`): unrestricted / anonymous => true.
    let token_allows = auth
        .as_ref()
        .map(|a| a.can_access_repo(repo_id))
        .unwrap_or(true);

    // Only consult role grants when they can actually change the outcome
    // (private repo, non-admin, authenticated, token-permitted). This avoids
    // an unnecessary DB round-trip for public reads.
    let has_role_grant =
        if !is_admin && !visibility.allows_authenticated_read() && is_authed && token_allows {
            match auth.as_ref() {
                Some(a) => state
                    .create_repository_service()
                    .user_can_access_repo(
                        repo_id,
                        a.user_id,
                        // CONTENT (#3331): `/tree/content` serves artifact bytes, so
                        // the grant must carry `read`. Fails closed on error, as
                        // before.
                        crate::services::repository_service::RepoAccess::READ,
                    )
                    .await
                    .unwrap_or(false),
                None => false,
            }
        } else {
            false
        };

    if tree_access_allowed(
        is_admin,
        visibility,
        is_authed,
        token_allows,
        has_role_grant,
    ) {
        Ok(())
    } else {
        Err(not_found())
    }
}

/// A repository whose rows a tree read covers.
#[derive(sqlx::FromRow)]
struct TreeRepo {
    id: Uuid,
    visibility: crate::models::repository::RepositoryVisibility,
    storage_backend: String,
    storage_path: String,
    format: String,
    repo_type: crate::models::repository::RepositoryType,
}

/// Look up `repo_key` and authorize the read on it (#1803), with the
/// existence-hiding 404 on denial
async fn resolve_tree_repo(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    repo_key: &str,
) -> Result<TreeRepo> {
    let repo: TreeRepo = sqlx::query_as(
        "SELECT id, visibility, storage_backend, storage_path, format::text AS format, repo_type \
         FROM repositories WHERE key = $1 AND key NOT LIKE '~deleting~%'",
    )
    .bind(repo_key)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound(format!("Repository '{}' not found", repo_key)))?;
    authorize_tree_read(state, auth, repo.id, repo.visibility, repo_key).await?;
    Ok(repo)
}

impl From<crate::models::repository::Repository> for TreeRepo {
    fn from(m: crate::models::repository::Repository) -> Self {
        TreeRepo {
            id: m.id,
            visibility: m.visibility,
            storage_backend: m.storage_backend,
            storage_path: m.storage_path,
            format: m.format.as_key().to_string(),
            repo_type: m.repo_type,
        }
    }
}

/// A Virtual's members this caller may read, in priority order, through the
/// same read gate as a download through the Virtual (#3163, #3325). Nested
/// Virtuals are flattened, and a failed lookup never widens the set. An
/// anonymous caller who may read none of them is answered 401 (#6494).
async fn virtual_members(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    virtual_id: Uuid,
) -> Result<Vec<crate::models::repository::Repository>> {
    use crate::api::handlers::proxy_helpers;
    proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), virtual_id)
        .await
        .map_err(|resp| proxy_helpers::member_walk_app_error(&resp))
}

/// The repositories a tree read covers, in serve order: the repository
/// itself, or a Virtual's members this caller may read (#7274). A Virtual
/// holds no rows of its own, so reading its own id showed an empty tree.
async fn tree_scope(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    repo: TreeRepo,
) -> Result<Vec<TreeRepo>> {
    if repo.repo_type != crate::models::repository::RepositoryType::Virtual {
        return Ok(vec![repo]);
    }
    Ok(virtual_members(state, auth, repo.id)
        .await?
        .into_iter()
        .map(TreeRepo::from)
        .collect())
}

/// [`tree_scope`] for `/tree/content` of `path`, walked as the generic
/// download walks a Virtual (#7274). When a non-Remote member owns the path,
/// Remote members are left out (the B9 shadowing guard), and when Remote
/// members stay in play the #4442 scan-on-proxy refusal applies, so the
/// tree serves what the download serves and refuses where it refuses.
async fn content_scope(
    state: &SharedState,
    auth: &Option<AuthExtension>,
    repo: TreeRepo,
    path: &str,
) -> Result<std::result::Result<Vec<TreeRepo>, axum::response::Response>> {
    use crate::api::handlers::proxy_helpers;
    use crate::models::repository::RepositoryType;
    if repo.repo_type != RepositoryType::Virtual {
        return Ok(Ok(vec![repo]));
    }
    let members = virtual_members(state, auth, repo.id).await?;
    let owned_path =
        proxy_helpers::virtual_non_remote_owned_path(&state.db, repo.id, &[path.to_string()])
            .await
            .map_err(|_| AppError::Internal("virtual shadowing-guard query failed".to_string()))?;
    let owns_locally = owned_path.is_some();
    let virtual_repo = state.create_repository_service().get_by_id(repo.id).await?;
    // The download controls of the Virtual and of each member, as on the
    // generic download walk.
    let members = match crate::api::handlers::generic_route_gate::virtual_walk_members(
        state,
        &virtual_repo,
        path,
        members,
        owned_path.as_deref(),
    )
    .await
    {
        Ok(members) => members,
        Err(answer) => return Ok(Err(answer)),
    };
    let remotes_in_play = !owns_locally && state.proxy_service.is_some();
    if remotes_in_play {
        if let Some(refusal) = crate::api::handlers::repositories::generic_route_virtual_refusal(
            &state.db,
            &virtual_repo,
            &members,
            path,
        )
        .await
        {
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(members
        .into_iter()
        .filter(|m| remotes_in_play || m.repo_type != RepositoryType::Remote)
        .map(TreeRepo::from)
        .collect()))
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct TreeQuery {
    /// Repository key to browse
    pub repository_key: Option<String>,
    /// Path prefix to browse within the repository
    pub path: Option<String>,
    /// Whether to include metadata in the response
    pub include_metadata: Option<bool>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ContentQuery {
    /// Repository key containing the artifact
    pub repository_key: String,
    /// Full artifact path within the repository
    pub path: String,
    /// Optional maximum number of bytes to return (truncates the response)
    pub max_bytes: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TreeNodeResponse {
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children_count: Option<i64>,
    pub has_children: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TreeResponse {
    pub nodes: Vec<TreeNodeResponse>,
}

/// Row returned from folder query.
struct FolderEntry {
    segment: String,
    is_file: bool,
    artifact_id: Option<Uuid>,
    size_bytes: Option<i64>,
    created_at: Option<String>,
    child_count: i64,
}

#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/tree",
    tag = "repositories",
    params(TreeQuery),
    responses(
        (status = 200, description = "Virtual folder tree for the repository", body = TreeResponse),
        (status = 400, description = "Validation error (e.g. missing repository_key)", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Anonymous caller on a virtual repository none of whose members it may read", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_tree(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<TreeQuery>,
) -> Result<Json<TreeResponse>> {
    let repo_key = match params.repository_key {
        Some(k) if !k.is_empty() => k,
        _ => {
            return Err(AppError::Validation(
                "repository_key is required".to_string(),
            ));
        }
    };

    let repo = resolve_tree_repo(&state, &auth, &repo_key).await?;
    let scope = tree_scope(&state, &auth, repo).await?;
    let scope_ids: Vec<Uuid> = scope.iter().map(|r| r.id).collect();
    let remote_ids: Vec<Uuid> = scope
        .iter()
        .filter(|r| r.repo_type == crate::models::repository::RepositoryType::Remote)
        .map(|r| r.id)
        .collect();

    let prefix = params.path.unwrap_or_default();
    let prefix_depth = if prefix.is_empty() {
        0
    } else {
        prefix.chars().filter(|c| *c == '/').count() + 1
    };

    // Query all artifact paths in the scope and derive tree structure.
    // We split each path, pick the segment at the current depth, and group.
    // For a path several members hold, the row a download through a Virtual
    // serves comes first (#7274): a non-Remote member's, as the shadowing
    // guard skips Remote members when one owns the path, then member
    // priority.
    #[derive(sqlx::FromRow)]
    struct TreeRow {
        id: Uuid,
        repository_id: Uuid,
        path: String,
        size_bytes: i64,
        created_at: chrono::DateTime<chrono::Utc>,
    }
    let rows: Vec<TreeRow> = sqlx::query_as(
        r#"
        SELECT
            a.id,
            a.repository_id,
            a.path,
            a.size_bytes,
            a.created_at
        FROM artifacts a
        WHERE a.repository_id = ANY($1)
          AND a.is_deleted = false
          AND ($2 = '' OR a.path LIKE $2 || '%' ESCAPE '\')
        ORDER BY a.path, a.repository_id = ANY($3), array_position($1, a.repository_id)
        "#,
    )
    .bind(&scope_ids)
    // #3500: the requested folder is REQUEST input that becomes part of a
    // `LIKE` pattern, so it must be escaped before it is bound. Unescaped,
    // a `%` or `_` in the path acted as a wildcard and the listing pulled
    // in sibling folders, and a backslash — Postgres's DEFAULT `LIKE`
    // escape character — quoted the character after it, so browsing
    // `a\b` returned `ab/`'s contents and hid `a\b`'s own.
    //
    // Escaped in Rust with `ESCAPE '\'`, rather than the `ESCAPE ''` the
    // Maven rollup delete guards use (#3492/#3493): there the pattern is
    // derived in SQL and `escape_like_literal` cannot reach it, and
    // over-matching is the SAFE direction for a `NOT EXISTS` delete guard.
    // Here the pattern is a bind parameter, and on a read path
    // over-matching IS the defect — a folder listing that includes another
    // folder's entries. Same rule the shared helper documents, applied to
    // the operand shape this site actually has.
    .bind(if prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", crate::api::handlers::escape_like_literal(&prefix))
    })
    .bind(&remote_ids)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // MCP serve decision (#5253): a caller who does not hold an MCP registry
    // sees only the paths of the server versions it is served now, exactly
    // as the generic artifact listing does. A held, refused, resolving,
    // unresolvable, draft or soft-deleted version contributes no node, and a
    // folder that held versions alone fill is left out. Other formats pass.
    // Each row is decided on the member that holds it, and a path keeps its
    // first visible row only.
    let mut gate = crate::api::handlers::mcp::GenericArtifactGate::new(&state, auth.as_ref());
    let mut visible_rows: Vec<TreeRow> = Vec::with_capacity(rows.len());
    for row in rows {
        if visible_rows
            .last()
            .is_some_and(|last| last.path == row.path)
        {
            continue;
        }
        if gate.visible_listed(row.repository_id, &row.path).await {
            visible_rows.push(row);
        }
    }

    // Group by next path segment at current depth
    let mut folders: BTreeMap<String, FolderEntry> = BTreeMap::new();

    for row in &visible_rows {
        let parts: Vec<&str> = row.path.split('/').collect();
        if parts.len() <= prefix_depth {
            continue;
        }

        let segment = parts[prefix_depth].to_string();
        let is_file = parts.len() == prefix_depth + 1;

        let entry = folders.entry(segment.clone()).or_insert(FolderEntry {
            segment: segment.clone(),
            is_file,
            artifact_id: if is_file { Some(row.id) } else { None },
            size_bytes: if is_file { Some(row.size_bytes) } else { None },
            created_at: if is_file {
                Some(row.created_at.to_rfc3339())
            } else {
                None
            },
            child_count: 0,
        });

        if !is_file {
            entry.child_count += 1;
            // Folder always has children
            entry.is_file = false;
        }
    }

    let full_prefix = if prefix.is_empty() {
        repo_key.clone()
    } else {
        format!("{}/{}", repo_key, prefix)
    };

    let nodes: Vec<TreeNodeResponse> = folders
        .into_values()
        .map(|entry| {
            let node_path = format!("{}/{}", full_prefix, entry.segment);
            let node_id = entry
                .artifact_id
                .map(|aid| aid.to_string())
                .unwrap_or_else(|| format!("folder:{}", node_path));

            TreeNodeResponse {
                id: node_id,
                name: entry.segment,
                path: node_path,
                node_type: if entry.is_file {
                    "file".to_string()
                } else {
                    "folder".to_string()
                },
                size_bytes: entry.size_bytes,
                children_count: if !entry.is_file {
                    Some(entry.child_count)
                } else {
                    None
                },
                has_children: !entry.is_file,
                repository_key: Some(repo_key.clone()),
                created_at: entry.created_at,
            }
        })
        .collect();

    Ok(Json(TreeResponse { nodes }))
}

#[utoipa::path(
    get,
    path = "/content",
    context_path = "/api/v1/tree",
    tag = "repositories",
    params(ContentQuery),
    responses(
        (status = 200, description = "Artifact file content", content_type = "application/octet-stream"),
        (status = 400, description = "Validation error", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "A path on an age-gated Remote that cannot be matched to one package version, or a file of a Remote that scans on proxy: download it through the format's own route (`error: age_gate_route_required`, `format_route_required` or `scan_on_proxy_route_required`)"),
        (status = 451, description = "The version is withheld by the age gate, as on the format's own route (`error: age_gate_blocked`)"),
        (status = 503, description = "The repository's scan-on-proxy configuration could not be read"),
        (status = 401, description = "Anonymous caller on a virtual repository none of whose members it may read", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Artifact not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_content(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<ContentQuery>,
    method: axum::http::Method,
    base: crate::api::extractors::RequestBaseUrl,
) -> Result<axum::response::Response> {
    let repo = resolve_tree_repo(&state, &auth, &params.repository_key).await?;
    let root_visibility = repo.visibility;

    // This route returns a stored row's bytes, so it makes the same decisions as the
    // generic download routes: the download controls, then the scan-on-proxy refusal.
    // A Virtual's members are decided in `content_scope`.
    if repo.repo_type == crate::models::repository::RepositoryType::Remote {
        let remote = state.create_repository_service().get_by_id(repo.id).await?;
        if let Some(answer) =
            super::generic_route_gate::direct_remote(&state, &remote, &params.path).await
        {
            return Ok(answer);
        }
        if let Some(refusal) =
            super::repositories::generic_route_remote_refusal(&state.db, &remote, &params.path)
                .await?
        {
            return Ok(refusal);
        }
    }

    #[derive(sqlx::FromRow)]
    struct ArtifactRow {
        id: uuid::Uuid,
        size_bytes: i64,
        content_type: String,
        storage_key: String,
        checksum_sha256: String,
    }

    // The first repository in the scope that serves the path, in the order a
    // download through a Virtual walks its members (#7274). A member without
    // the path, whose MCP gate hides it or whose cache row nothing vouches
    // for answers as though it had no row, and the walk goes on. A quarantine
    // hold or a cache refusal is terminal, as on a download.
    let mut served = None;
    let mut gate = crate::api::handlers::mcp::GenericArtifactGate::new(&state, auth.as_ref());
    let scope = match content_scope(&state, &auth, repo, &params.path).await? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(refusal),
    };
    for member in scope {
        // Look up the artifact by repository_id + path
        let artifact = sqlx::query_as::<_, ArtifactRow>(
            r#"
            SELECT id, size_bytes, content_type, storage_key, checksum_sha256
            FROM artifacts
            WHERE repository_id = $1 AND path = $2 AND is_deleted = false
            "#,
        )
        .bind(member.id)
        .bind(&params.path)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let Some(artifact) = artifact else {
            continue;
        };

        // MCP serve decision (#5253): a server version a reader is not served
        // now (draft, held, refused, resolving, unresolvable, soft-deleted, or
        // matched by a deny list) is the same 404 as a path that does not
        // exist, decided before any byte is read. A holder reads every stored
        // version.
        if !gate.visible(member.id, &params.path).await {
            continue;
        }
        // Check quarantine status before serving; an OCI manifest is gated with
        // every alias of its digest (#5457).
        crate::services::oci_manifests::enforce_path_download_gate(
            &state.db,
            artifact.id,
            &params.path,
        )
        .await?;
        // #5452: an MCP server version's content is its served (pinned)
        // document, as the registry serves it, never the stored submission.
        // The quarantine gate above applies to it as to the download.
        if member.format == "mcp" {
            if let Some(doc) =
                crate::api::handlers::mcp::served_server_json(&state.db, artifact.id, base.as_str())
                    .await?
            {
                return Ok(
                    crate::api::handlers::repositories::mcp_server_json_response(&doc, false),
                );
            }
        }

        // #6433: a proxy-cache row is read only after its cache sidecar is
        // checked: held is the 409, a refusal the 403, and one nothing vouches
        // for is not shown.
        match crate::api::handlers::proxy_helpers::vouched_row(
            &state,
            member.id,
            Some(artifact),
            |a| {
                crate::api::handlers::proxy_helpers::ServedRowRef::new(
                    &a.storage_key,
                    Some(a.size_bytes),
                )
            },
        )
        .await
        {
            Ok(Some(artifact)) => {
                served = Some((member, artifact));
                break;
            }
            Ok(None) => continue,
            Err(refusal) => return Ok(refusal),
        }
    }
    let Some((member, artifact)) = served else {
        return Err(AppError::NotFound(format!(
            "Artifact '{}' not found",
            params.path
        )));
    };

    // Fetch content from storage
    let location = crate::storage::StorageLocation {
        backend: member.storage_backend,
        path: member.storage_path,
    };
    let storage = state.storage_for_repo(&location)?;
    // A shared cache may keep the bytes only when the repository asked for
    // and the one serving them are both public (#7274)
    let visibility = if root_visibility == crate::models::repository::RepositoryVisibility::Public {
        member.visibility
    } else {
        root_visibility
    };
    let format = member.format;

    // An OCI manifest row records the size of the image (0 for an index), so
    // the length of the manifest comes from storage, as on the generic
    // download route (#5594).
    let object_size = if crate::services::oci_manifests::is_manifest_path(&params.path) {
        let length = crate::api::handlers::repositories::stored_object_length(
            storage.as_ref(),
            &artifact.storage_key,
        )
        .await?;
        i64::try_from(length).unwrap_or(i64::MAX)
    } else {
        artifact.size_bytes
    };

    // #6465: a preview reads only its first `max_bytes` (at most
    // TREE_PREVIEW_MAX_BYTES), a download streams, so neither holds the whole
    // object in memory. The download keeps the object's size as its
    // Content-Length, so a stream that fails partway is a truncated body the
    // client can see, not a short 200
    let (body, content_length) = match params.max_bytes {
        Some(max) if max >= 0 && max < object_size => {
            let bytes = storage
                .get_range(
                    &artifact.storage_key,
                    0,
                    max.min(TREE_PREVIEW_MAX_BYTES) as usize,
                )
                .await?;
            let len = bytes.len() as i64;
            (axum::body::Body::from(bytes), Some(len))
        }
        _ => {
            let stream = match crate::storage::verify::verify_row_serve(
                storage.get_stream(&artifact.storage_key).await?,
                &artifact.checksum_sha256,
                &params.path,
                object_size,
                method == axum::http::Method::HEAD,
                || format!("{}/{}", params.repository_key, params.path),
            )
            .await
            {
                Ok(stream) => stream,
                Err(refusal) => return Ok(refusal),
            };
            (
                axum::body::Body::from_stream(stream),
                (object_size > 0).then_some(object_size),
            )
        }
    };

    // Detect content type: use the stored value, fall back to mime_guess
    let content_type = if artifact.content_type.is_empty()
        || artifact.content_type == "application/octet-stream"
    {
        mime_guess::from_path(&params.path)
            .first_or_octet_stream()
            .to_string()
    } else {
        artifact.content_type
    };

    let mut response = (
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::HeaderName::from_static("x-content-size"),
                object_size.to_string(),
            ),
            (
                header::CACHE_CONTROL,
                content_cache_control(&format, visibility).to_string(),
            ),
        ],
        body,
    )
        .into_response();
    if let Some(len) = content_length {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, header::HeaderValue::from(len));
    }
    Ok(response)
}

/// The most a `/tree/content` preview reads, whatever `max_bytes` asks for
const TREE_PREVIEW_MAX_BYTES: i64 = 1024 * 1024;

/// The `Cache-Control` of a `/tree/content` answer. Only a public
/// repository's bytes may sit in a shared cache. An MCP registry's never do:
/// whether a server version is served is decided per caller and can change
/// on the next read (a hold, a deny-list entry), so a cached copy would
/// outlive the decision. Any other repository's bytes stay in the caller's
/// own cache only.
fn content_cache_control(
    format: &str,
    visibility: crate::models::repository::RepositoryVisibility,
) -> &'static str {
    if format == "mcp" {
        "no-store"
    } else if visibility == crate::models::repository::RepositoryVisibility::Public {
        "public, max-age=3600"
    } else {
        "private, max-age=3600"
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(get_tree, get_content),
    components(schemas(TreeResponse, TreeNodeResponse,))
)]
pub struct TreeApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::repository::RepositoryVisibility;

    // ── TreeQuery deserialization tests ──────────────────────────────

    #[test]
    fn test_tree_query_empty() {
        let json = r#"{}"#;
        let q: TreeQuery = serde_json::from_str(json).unwrap();
        assert!(q.repository_key.is_none());
        assert!(q.path.is_none());
        assert!(q.include_metadata.is_none());
    }

    #[test]
    fn test_tree_query_with_repo_key() {
        let json = r#"{"repository_key": "maven-releases"}"#;
        let q: TreeQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.repository_key, Some("maven-releases".to_string()));
    }

    #[test]
    fn test_tree_query_with_path() {
        let json = r#"{"repository_key": "npm", "path": "lodash/4.0.0"}"#;
        let q: TreeQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.path, Some("lodash/4.0.0".to_string()));
    }

    #[test]
    fn test_tree_query_include_metadata() {
        let json = r#"{"repository_key": "x", "include_metadata": true}"#;
        let q: TreeQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.include_metadata, Some(true));
    }

    // ── Prefix depth calculation tests ──────────────────────────────

    #[test]
    fn test_prefix_depth_empty() {
        let prefix = "";
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.chars().filter(|c| *c == '/').count() + 1
        };
        assert_eq!(depth, 0);
    }

    #[test]
    fn test_prefix_depth_one_level() {
        let prefix = "com";
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.chars().filter(|c| *c == '/').count() + 1
        };
        assert_eq!(depth, 1);
    }

    #[test]
    fn test_prefix_depth_two_levels() {
        let prefix = "com/example";
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.chars().filter(|c| *c == '/').count() + 1
        };
        assert_eq!(depth, 2);
    }

    #[test]
    fn test_prefix_depth_deep_path() {
        let prefix = "com/example/lib/1.0";
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.chars().filter(|c| *c == '/').count() + 1
        };
        assert_eq!(depth, 4);
    }

    // ── FolderEntry and tree grouping logic tests ───────────────────

    #[test]
    fn test_folder_entry_construction() {
        let entry = FolderEntry {
            segment: "src".to_string(),
            is_file: false,
            artifact_id: None,
            size_bytes: None,
            created_at: None,
            child_count: 3,
        };
        assert_eq!(entry.segment, "src");
        assert!(!entry.is_file);
        assert!(entry.artifact_id.is_none());
        assert_eq!(entry.child_count, 3);
    }

    #[test]
    fn test_folder_entry_file() {
        let id = Uuid::new_v4();
        let entry = FolderEntry {
            segment: "pom.xml".to_string(),
            is_file: true,
            artifact_id: Some(id),
            size_bytes: Some(1024),
            created_at: Some("2024-01-01T00:00:00Z".to_string()),
            child_count: 0,
        };
        assert!(entry.is_file);
        assert_eq!(entry.artifact_id, Some(id));
        assert_eq!(entry.size_bytes, Some(1024));
    }

    // ── Path splitting / segment extraction tests ───────────────────

    #[test]
    fn test_path_segment_extraction_root() {
        let path = "com/example/lib/1.0/lib-1.0.jar";
        let parts: Vec<&str> = path.split('/').collect();
        let prefix_depth = 0;
        assert!(parts.len() > prefix_depth);
        assert_eq!(parts[prefix_depth], "com");
        let is_file = parts.len() == prefix_depth + 1;
        assert!(!is_file);
    }

    #[test]
    fn test_path_segment_extraction_leaf() {
        let path = "lib-1.0.jar";
        let parts: Vec<&str> = path.split('/').collect();
        let prefix_depth = 0;
        let is_file = parts.len() == prefix_depth + 1;
        assert!(is_file);
    }

    #[test]
    fn test_path_segment_extraction_nested() {
        let path = "com/example/lib/1.0/lib-1.0.jar";
        let parts: Vec<&str> = path.split('/').collect();
        let prefix_depth = 2;
        assert_eq!(parts[prefix_depth], "lib");
    }

    // ── TreeNodeResponse serialization tests ────────────────────────

    #[test]
    fn test_tree_node_response_file() {
        let node = TreeNodeResponse {
            id: Uuid::new_v4().to_string(),
            name: "lib-1.0.jar".to_string(),
            path: "maven-releases/com/example/lib-1.0.jar".to_string(),
            node_type: "file".to_string(),
            size_bytes: Some(102400),
            children_count: None,
            has_children: false,
            repository_key: Some("maven-releases".to_string()),
            created_at: Some("2024-01-01T00:00:00Z".to_string()),
        };
        let json = serde_json::to_value(&node).unwrap();
        assert_eq!(json["type"], "file");
        assert_eq!(json["name"], "lib-1.0.jar");
        assert_eq!(json["size_bytes"], 102400);
        assert_eq!(json["has_children"], false);
        // children_count should be absent (skip_serializing_if)
        assert!(json.get("children_count").is_none() || json["children_count"].is_null());
    }

    #[test]
    fn test_tree_node_response_folder() {
        let node = TreeNodeResponse {
            id: "folder:maven-releases/com".to_string(),
            name: "com".to_string(),
            path: "maven-releases/com".to_string(),
            node_type: "folder".to_string(),
            size_bytes: None,
            children_count: Some(5),
            has_children: true,
            repository_key: Some("maven-releases".to_string()),
            created_at: None,
        };
        let json = serde_json::to_value(&node).unwrap();
        assert_eq!(json["type"], "folder");
        assert_eq!(json["has_children"], true);
        assert_eq!(json["children_count"], 5);
        // size_bytes should be absent (skip_serializing_if)
        assert!(json.get("size_bytes").is_none() || json["size_bytes"].is_null());
    }

    #[test]
    fn test_tree_node_response_type_field_rename() {
        let node = TreeNodeResponse {
            id: "x".to_string(),
            name: "n".to_string(),
            path: "p".to_string(),
            node_type: "file".to_string(),
            size_bytes: None,
            children_count: None,
            has_children: false,
            repository_key: None,
            created_at: None,
        };
        let json = serde_json::to_value(&node).unwrap();
        // The field should be serialized as "type", not "node_type"
        assert!(json.get("type").is_some());
        assert!(json.get("node_type").is_none());
    }

    // ── TreeResponse serialization tests ────────────────────────────

    #[test]
    fn test_tree_response_empty() {
        let resp = TreeResponse { nodes: vec![] };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json["nodes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_tree_response_multiple_nodes() {
        let resp = TreeResponse {
            nodes: vec![
                TreeNodeResponse {
                    id: "1".to_string(),
                    name: "src".to_string(),
                    path: "repo/src".to_string(),
                    node_type: "folder".to_string(),
                    size_bytes: None,
                    children_count: Some(2),
                    has_children: true,
                    repository_key: Some("repo".to_string()),
                    created_at: None,
                },
                TreeNodeResponse {
                    id: "2".to_string(),
                    name: "README.md".to_string(),
                    path: "repo/README.md".to_string(),
                    node_type: "file".to_string(),
                    size_bytes: Some(256),
                    children_count: None,
                    has_children: false,
                    repository_key: Some("repo".to_string()),
                    created_at: Some("2024-01-01T00:00:00Z".to_string()),
                },
            ],
        };
        let json = serde_json::to_value(&resp).unwrap();
        let nodes = json["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0]["type"], "folder");
        assert_eq!(nodes[1]["type"], "file");
    }

    // ── Full prefix construction tests ──────────────────────────────

    #[test]
    fn test_full_prefix_empty_path() {
        let prefix = "";
        let repo_key = "maven-releases".to_string();
        let full_prefix = if prefix.is_empty() {
            repo_key.clone()
        } else {
            format!("{}/{}", repo_key, prefix)
        };
        assert_eq!(full_prefix, "maven-releases");
    }

    #[test]
    fn test_full_prefix_with_path() {
        let prefix = "com/example";
        let repo_key = "maven-releases".to_string();
        let full_prefix = if prefix.is_empty() {
            repo_key.clone()
        } else {
            format!("{}/{}", repo_key, prefix)
        };
        assert_eq!(full_prefix, "maven-releases/com/example");
    }

    // ── BTreeMap grouping logic simulation tests ────────────────────

    #[test]
    fn test_btree_grouping_single_file() {
        let paths = vec!["README.md"];
        let prefix_depth: usize = 0;
        let mut folders: BTreeMap<String, FolderEntry> = BTreeMap::new();

        for path in paths {
            let parts: Vec<&str> = path.split('/').collect();
            if parts.len() <= prefix_depth {
                continue;
            }
            let segment = parts[prefix_depth].to_string();
            let is_file = parts.len() == prefix_depth + 1;
            let entry = folders.entry(segment.clone()).or_insert(FolderEntry {
                segment: segment.clone(),
                is_file,
                artifact_id: None,
                size_bytes: None,
                created_at: None,
                child_count: 0,
            });
            if !is_file {
                entry.child_count += 1;
                entry.is_file = false;
            }
        }

        assert_eq!(folders.len(), 1);
        assert!(folders.get("README.md").unwrap().is_file);
    }

    #[test]
    fn test_btree_grouping_folder_with_children() {
        let paths = vec!["src/main.rs", "src/lib.rs", "src/util/mod.rs"];
        let prefix_depth: usize = 0;
        let mut folders: BTreeMap<String, FolderEntry> = BTreeMap::new();

        for path in paths {
            let parts: Vec<&str> = path.split('/').collect();
            if parts.len() <= prefix_depth {
                continue;
            }
            let segment = parts[prefix_depth].to_string();
            let is_file = parts.len() == prefix_depth + 1;
            let entry = folders.entry(segment.clone()).or_insert(FolderEntry {
                segment: segment.clone(),
                is_file,
                artifact_id: None,
                size_bytes: None,
                created_at: None,
                child_count: 0,
            });
            if !is_file {
                entry.child_count += 1;
                entry.is_file = false;
            }
        }

        assert_eq!(folders.len(), 1);
        let src = folders.get("src").unwrap();
        assert!(!src.is_file);
        assert_eq!(src.child_count, 3);
    }

    // ── ContentQuery deserialization tests ────────────────────────────

    #[test]
    fn test_content_query_required_fields() {
        let json = r#"{"repository_key": "maven-releases", "path": "com/example/lib-1.0.jar"}"#;
        let q: ContentQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.repository_key, "maven-releases");
        assert_eq!(q.path, "com/example/lib-1.0.jar");
        assert!(q.max_bytes.is_none());
    }

    #[test]
    fn test_content_query_with_max_bytes() {
        let json = r#"{"repository_key": "npm", "path": "lodash/package.json", "max_bytes": 4096}"#;
        let q: ContentQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.repository_key, "npm");
        assert_eq!(q.path, "lodash/package.json");
        assert_eq!(q.max_bytes, Some(4096));
    }

    #[test]
    fn test_content_query_max_bytes_zero() {
        let json = r#"{"repository_key": "x", "path": "y", "max_bytes": 0}"#;
        let q: ContentQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.max_bytes, Some(0));
    }

    // ── tree_access_allowed authorization decision (#1803) ───────────────

    /// Was `test_access_admin_always_allowed_even_private_out_of_scope`, which
    /// pinned the inverted behaviour (GHSA-8jr5-m466-gr96): token scope binds
    /// ahead of admin (#3901), so an admin token restricted to other
    /// repositories is refused a private or internal repository outside its
    /// scope, as `require_visible` refuses it.
    #[test]
    fn test_access_admin_out_of_scope_denied_unless_public() {
        for visibility in [
            RepositoryVisibility::Private,
            RepositoryVisibility::Internal,
        ] {
            assert!(!tree_access_allowed(
                /* is_admin */ true, visibility, /* is_authed */ true,
                /* token_allows */ false, /* has_role_grant */ false,
            ));
        }
        // A public repository stays readable, as it is anonymously (#3704).
        assert!(tree_access_allowed(
            true,
            RepositoryVisibility::Public,
            true,
            false,
            false
        ));
    }

    /// Within its scope an admin still bypasses role grants.
    #[test]
    fn test_access_admin_in_scope_allowed_without_grant() {
        assert!(tree_access_allowed(
            true,
            RepositoryVisibility::Private,
            true,
            true,
            false
        ));
    }

    #[test]
    fn test_access_public_anonymous_allowed() {
        assert!(tree_access_allowed(
            false,
            RepositoryVisibility::Public,
            false,
            true,
            false
        ));
    }

    /// Flipped by #3704 (was `test_access_public_out_of_token_scope_denied`,
    /// which pinned the inverted behaviour): a public repository is a read
    /// baseline the token-scope ceiling must not take away, because the
    /// anonymous caller — who passes `token_allows` vacuously — is served the
    /// same repository. `has_role_grant` is `false` here so the allowance can
    /// only come from the public arm.
    #[test]
    fn test_access_public_out_of_token_scope_allowed() {
        // Public repo, and the token's allowed_repo_ids does NOT include it.
        assert!(tree_access_allowed(
            false,
            RepositoryVisibility::Public,
            true,
            false,
            false
        ));
    }

    /// The other half of #3704: the exemption is scoped to PUBLIC repositories.
    /// A private repo outside the token's scope stays denied even when the
    /// caller holds a role grant on it — the ceiling is still a ceiling.
    #[test]
    fn test_access_private_out_of_token_scope_denied() {
        assert!(!tree_access_allowed(
            false,
            RepositoryVisibility::Private,
            true,
            false,
            true
        ));
    }

    #[test]
    fn test_access_private_with_grant_and_scope_allowed() {
        assert!(tree_access_allowed(
            false,
            RepositoryVisibility::Private,
            true,
            true,
            true
        ));
    }

    #[test]
    fn test_access_private_zero_grant_denied() {
        // The exact #1803 exploit shape: non-admin, authed, token scoped to a
        // public repo (token_allows happens to be true), zero role grants on
        // the private target -> must be denied.
        assert!(!tree_access_allowed(
            false,
            RepositoryVisibility::Private,
            true,
            true,
            false
        ));
    }

    #[test]
    fn test_access_private_anonymous_denied() {
        assert!(!tree_access_allowed(
            false,
            RepositoryVisibility::Private,
            false,
            true,
            false
        ));
    }

    /// An `internal` repository is readable by any authenticated caller with no
    /// role grant at all -- the case that distinguishes it from `private`.
    #[test]
    fn test_access_internal_authenticated_without_grant_allowed() {
        assert!(tree_access_allowed(
            false,
            RepositoryVisibility::Internal,
            true,
            true,
            false
        ));
    }

    /// ...but never anonymously. An anonymous caller passes `token_allows`
    /// vacuously, so without the `is_authed` conjunct this would have opened
    /// every internal repository to the world.
    #[test]
    fn test_access_internal_anonymous_denied() {
        assert!(!tree_access_allowed(
            false,
            RepositoryVisibility::Internal,
            false,
            true,
            false
        ));
    }

    /// The token-scope ceiling still confines `internal`, unlike `public`
    /// (#3704): an anonymous caller gets nothing from an internal repository,
    /// so a scoped credential has no baseline to have fallen below.
    #[test]
    fn test_access_internal_out_of_token_scope_denied() {
        assert!(!tree_access_allowed(
            false,
            RepositoryVisibility::Internal,
            true,
            false,
            false
        ));
    }

    // ── DB-backed handler authorization (#1803) ──────────────────────────
    //
    // No-ops when no test DB is configured (`try_pool` returns None).

    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;
    use bytes::Bytes;

    // ── #3500: the folder prefix is a LIKE pattern operand ────────────────
    //
    // `GET /tree?path=<folder>` built `a.path LIKE $2 || '%'` from the
    // requested folder with no `ESCAPE` clause, so the pattern stopped
    // describing the folder it was derived from whenever the folder contained
    // a `LIKE` metacharacter.

    /// Insert an `artifacts` row at `path`. The tree handler reads only the
    /// `artifacts` table, so no storage object is needed.
    async fn seed_tree_path(pool: &sqlx::PgPool, repo_id: Uuid, path: &str) {
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key) VALUES ($1, $2, $3, 1, \
             '0000000000000000000000000000000000000000000000000000000000000000', \
             'application/octet-stream', $2)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(path.rsplit('/').next().unwrap_or(path))
        .execute(pool)
        .await
        .expect("seed artifact row");
    }

    /// The segments `GET /tree?path=<folder>` reports, sorted.
    async fn tree_segments(state: &SharedState, repo_key: &str, folder: &str) -> Vec<String> {
        let app = tdh::router_anon(router(), state.clone());
        let uri = format!(
            "/?repository_key={}&path={}",
            repo_key,
            urlencoding::encode(folder)
        );
        let (status, body) = tdh::send(app, tdh::get(uri)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "GET /tree?path={folder} must be 200"
        );
        let v: serde_json::Value = serde_json::from_slice(&body).expect("tree JSON");
        let mut out: Vec<String> = v["nodes"]
            .as_array()
            .expect("nodes array")
            .iter()
            .map(|n| n["name"].as_str().expect("name").to_string())
            .collect();
        out.sort();
        out
    }

    /// #3500. Browsing a folder whose name contains a `LIKE` metacharacter
    /// must list that folder's own contents and nothing else.
    ///
    /// Both directions of the defect are asserted, because the unescaped
    /// pattern failed in both:
    ///
    /// * `\` is Postgres's DEFAULT `LIKE` escape character, so the pattern
    ///   `a\b/%` was read as `ab/%` — it MISSED the requested folder's own
    ///   entry and MATCHED the unrelated `ab/` folder instead.
    /// * `%` and `_` acted as wildcards, so `a%b/%` matched `axxxb/`.
    ///
    /// A plain folder in the same fixture is the positive control: escaping
    /// must not stop ordinary browsing from working.
    #[tokio::test]
    async fn test_get_tree_folder_with_like_metacharacters_lists_only_its_own_entries_3500() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::publish_repo(&pool, repo_id).await;

        for path in [
            r"a\b/real.jar",    // the requested folder's own entry
            "ab/collapsed.jar", // what the unescaped pattern matched instead
            "a%b/pct.jar",      // the requested folder's own entry
            "axxxb/wide.jar",   // what the `%` wildcard matched instead
            "a_b/underscore.jar",
            "aXb/single.jar", // what the `_` wildcard matched instead
            "plain/ok.jar",   // positive control
        ] {
            seed_tree_path(&pool, repo_id, path).await;
        }

        let state = tdh::build_state(pool.clone(), "/tmp");
        let backslash = tree_segments(&state, &repo_key, r"a\b").await;
        let percent = tree_segments(&state, &repo_key, "a%b").await;
        let underscore = tree_segments(&state, &repo_key, "a_b").await;
        let plain = tree_segments(&state, &repo_key, "plain").await;

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert_eq!(
            backslash,
            vec!["real.jar".to_string()],
            r"browsing `a\b` must list only its own entry: a backslash is \
              Postgres's default LIKE escape character, so the unescaped \
              pattern `a\b/%` was read as `ab/%` — it hid `a\b/real.jar` and \
              returned `ab/collapsed.jar` in its place"
        );
        assert_eq!(
            percent,
            vec!["pct.jar".to_string()],
            "browsing `a%b` must list only its own entry; unescaped, the `%` \
             is a wildcard and `axxxb/`'s contents appear in the folder view"
        );
        assert_eq!(
            underscore,
            vec!["underscore.jar".to_string()],
            "browsing `a_b` must list only its own entry; unescaped, the `_` \
             matches any single character and `aXb/`'s contents appear"
        );
        assert_eq!(
            plain,
            vec!["ok.jar".to_string()],
            "positive control: an ordinary folder must still browse normally, \
             so a fix that escaped its way into matching nothing fails here"
        );
    }

    /// A non-admin caller with NO role assignment on a private repo must get a
    /// 404 (existence-hiding) from GET /tree — not the private tree.
    #[tokio::test]
    async fn test_get_tree_private_zero_grant_nonadmin_denied() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        // create_repo defaults to is_public = false (private).
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "pypi").await;

        let auth = tdh::make_auth(user_id, &username);
        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = tdh::router_with_auth(router(), state, auth);

        let uri = format!("/?repository_key={}", repo_key);
        let (status, _body) = tdh::send(app, tdh::get(uri)).await;

        // Clean up before asserting so a failure does not leak rows.
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "zero-grant non-admin must be denied (404) on a private repo tree"
        );
    }

    /// A non-admin caller WITH a role grant on the private repo is authorized
    /// and reaches the handler (200 + empty node list for an empty repo).
    #[tokio::test]
    async fn test_get_tree_private_with_grant_nonadmin_allowed() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "pypi").await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;

        let auth = tdh::make_auth(user_id, &username);
        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = tdh::router_with_auth(router(), state, auth);

        let uri = format!("/?repository_key={}", repo_key);
        let (status, _body) = tdh::send(app, tdh::get(uri)).await;

        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_eq!(
            status,
            StatusCode::OK,
            "non-admin with a role grant must be allowed to browse the private tree"
        );
    }

    /// A token scoped to a different repo (allowed_repo_ids excludes the
    /// target) must be denied even though the caller holds a role grant.
    #[tokio::test]
    async fn test_get_tree_private_token_out_of_scope_denied() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "pypi").await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;

        // Token scoped to some OTHER repo id only.
        let mut auth = tdh::make_auth(user_id, &username);
        auth.is_api_token = true;
        auth.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![Uuid::new_v4()]);
        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = tdh::router_with_auth(router(), state, auth);

        let uri = format!("/?repository_key={}", repo_key);
        let (status, _body) = tdh::send(app, tdh::get(uri)).await;

        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "token whose scope excludes the repo must be denied even with a role grant"
        );
    }

    /// Verified-bug regression for #3704 (tree browser), the same shape #3703
    /// fixed in `repo_visibility_middleware` for the native format routes.
    ///
    /// `tree_access_allowed` tested the token repository-scope ceiling
    /// (`token_allows`) BEFORE the `is_public` arm. An anonymous caller passes
    /// `token_allows` vacuously (`can_access_repo` is unreachable with no
    /// `AuthExtension`), so it was served a public repository's tree, while the
    /// same request carrying a repository-scoped API token got the
    /// existence-hiding 404 — a credential granting strictly less access than
    /// none, on exactly the repositories that are readable by everyone.
    /// Reproduced live on `main`:
    ///
    ///   GET /tree?repository_key={public-B}  no credential           -> 200
    ///   GET /tree?repository_key={public-B}  token scoped to repo A  -> 404
    ///
    /// Both routes on this router are `GET`s, so there is no write case to pin
    /// here; the read-only half of the exemption is pinned by
    /// `test_access_private_out_of_token_scope_denied` above, and the private
    /// repository below is the router-level half of the same thing.
    ///
    /// The negative cases are deliberately NOT vacuous: the caller holds a real
    /// role grant on the private repository C, so the scope ceiling is the only
    /// thing that can refuse it. Remove the ceiling and C answers 200.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset, and `AK_TESTS_REQUIRE_DB=1`
    /// turns an unreachable database into a hard failure rather than a silent skip.
    #[tokio::test]
    async fn test_3704_public_repo_tree_is_not_refused_to_an_out_of_scope_token() {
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
        }

        let state = tdh::build_state(pool.clone(), dir_b.to_str().unwrap());
        let repo_b_info = tdh::make_repo_info(repo_b, &key_b, &dir_b, "local", None);
        let content = Bytes::from_static(b"public-tree-content-3704");
        tdh::seed_artifact(
            &state,
            &pool,
            &repo_b_info,
            "pkg/file.txt",
            "pkg/file.txt",
            "file.txt",
            "1.0.0",
            "text/plain",
            content.clone(),
            user_id,
        )
        .await;
        for repo in [repo_a, repo_c] {
            seed_tree_path(&pool, repo, "pkg/file.txt").await;
        }

        // Exactly what `optional_auth_middleware` injects for a repository-scoped
        // API token: `AccessScope::Restricted([A])`, which is what
        // `validate_api_token` builds from the `api_token_repositories` rows.
        let mut scoped = tdh::make_auth(user_id, &username);
        scoped.is_api_token = true;
        scoped.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![repo_a]);

        let probe = |auth: Option<AuthExtension>, uri: String| {
            let state = state.clone();
            async move {
                let app = match auth {
                    Some(a) => tdh::router_with_auth(router(), state, a),
                    None => tdh::router_anon(router(), state),
                };
                let (status, body) = tdh::send(app, tdh::get(uri)).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let tree_uri = |key: &str| format!("/?repository_key={}", key);
        let content_uri = |key: &str| format!("/content?repository_key={}&path=pkg/file.txt", key);

        let public_anon = probe(None, tree_uri(&key_b)).await;
        let public_scoped = probe(Some(scoped.clone()), tree_uri(&key_b)).await;
        let content_anon = probe(None, content_uri(&key_b)).await;
        let content_scoped = probe(Some(scoped.clone()), content_uri(&key_b)).await;
        let private_anon = probe(None, tree_uri(&key_c)).await;
        let private_scoped = probe(Some(scoped.clone()), tree_uri(&key_c)).await;
        let in_scope = probe(Some(scoped.clone()), tree_uri(&key_a)).await;

        for repo in [repo_a, repo_b, repo_c] {
            tdh::cleanup(&pool, repo, user_id).await;
        }
        for dir in [&dir_a, &dir_b, &dir_c] {
            let _ = std::fs::remove_dir_all(dir);
        }

        assert_eq!(
            in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: the token must browse the repository it IS scoped \
             to, or every assertion below is vacuous"
        );
        assert_eq!(
            public_anon.0,
            StatusCode::OK,
            "POSITIVE CONTROL / unchanged: an anonymous caller browses a public \
             repository's tree"
        );

        // The bug.
        assert_eq!(
            public_scoped, public_anon,
            "#3704: browsing a PUBLIC repository's tree with a token scoped to \
             another repository must answer exactly what NO credential answers \
             -- same status, same body. Before the fix `tree_access_allowed` \
             tested `token_allows` before `is_public`, so this was 404 while the \
             anonymous request was 200"
        );
        assert_eq!(
            content_scoped, content_anon,
            "#3704: /tree/content serves the artifact BYTES, so it must match the \
             anonymous answer too -- a fix applied to the listing alone would \
             leave the download half inverted"
        );
        assert_eq!(
            content_anon.1, "public-tree-content-3704",
            "POSITIVE CONTROL: the byte-parity assertion above is only meaningful \
             if the anonymous read actually served the seeded content"
        );

        // The security half: the exemption is PUBLIC-read only.
        assert_eq!(
            private_scoped,
            (
                StatusCode::NOT_FOUND,
                format!(
                    "{{\"code\":\"NOT_FOUND\",\"message\":\"Repository '{}' not found\"}}",
                    key_c
                )
            ),
            "#3704 must not widen private repositories: a PRIVATE repository \
             outside the token's scope never takes the public bypass, so the \
             scope ceiling still refuses it with the existence-hiding 404. The \
             caller HOLDS a role grant on C, so this assertion is not vacuous -- \
             drop the ceiling and it answers 200"
        );
        assert_eq!(
            private_anon.0,
            StatusCode::NOT_FOUND,
            "unchanged: an anonymous caller still cannot browse a private tree"
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod content_streaming_tests_6465 {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;
    use bytes::Bytes;
    use http_body::Body as _;
    use tower::ServiceExt;

    /// #6465: a download streams the stored object instead of reading it whole
    /// into memory first, and a preview reads only its first `max_bytes`
    #[tokio::test]
    async fn content_streams_downloads_and_range_reads_previews_6465() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::publish_repo(&pool, repo_id).await;
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let info = tdh::make_repo_info(repo_id, &key, &dir, "local", None);
        let content = Bytes::from_static(b"tree-content-streamed-6465");
        tdh::seed_artifact(
            &state,
            &pool,
            &info,
            "pkg/big.bin",
            "pkg/big.bin",
            "big.bin",
            "1.0.0",
            "application/octet-stream",
            content.clone(),
            user_id,
        )
        .await;

        let download = tdh::router_anon(router(), state.clone())
            .oneshot(tdh::get(format!(
                "/content?repository_key={key}&path=pkg/big.bin"
            )))
            .await
            .expect("download");
        let download_status = download.status();
        let download_length = download
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let streamed = download.body().size_hint().exact().is_none();
        let download_bytes = http_body_util::BodyExt::collect(download.into_body())
            .await
            .expect("download body")
            .to_bytes();
        let (preview_status, preview, headers) = tdh::send_with_headers(
            tdh::router_anon(router(), state.clone()),
            tdh::get(format!(
                "/content?repository_key={key}&path=pkg/big.bin&max_bytes=4"
            )),
        )
        .await;
        // A preview asking for all but the last byte of a large file still
        // reads at most TREE_PREVIEW_MAX_BYTES
        let large = Bytes::from(vec![b'x'; TREE_PREVIEW_MAX_BYTES as usize + 10]);
        tdh::seed_artifact(
            &state,
            &pool,
            &info,
            "pkg/large.bin",
            "pkg/large.bin",
            "large.bin",
            "1.0.0",
            "application/octet-stream",
            large.clone(),
            user_id,
        )
        .await;
        let (capped_status, capped, _) = tdh::send_with_headers(
            tdh::router_anon(router(), state),
            tdh::get(format!(
                "/content?repository_key={key}&path=pkg/large.bin&max_bytes={}",
                large.len() - 1
            )),
        )
        .await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(download_status, StatusCode::OK);
        assert!(
            streamed,
            "the download body is a stream, not a buffer holding the whole object"
        );
        assert_eq!(download_bytes, content);
        assert_eq!(
            download_length.as_deref(),
            Some(content.len().to_string().as_str()),
            "the download keeps the recorded size as its Content-Length"
        );
        assert_eq!(capped_status, StatusCode::OK);
        assert_eq!(capped.len(), TREE_PREVIEW_MAX_BYTES as usize);
        assert_eq!(preview_status, StatusCode::OK);
        assert_eq!(&preview[..], b"tree");
        assert_eq!(
            headers.get("x-content-size").and_then(|v| v.to_str().ok()),
            Some(content.len().to_string().as_str()),
            "the preview still reports the full size"
        );
    }

    /// An OCI manifest row records the size of the image, 0 for an index, and
    /// not the length of the manifest: an intact one is served whole with its
    /// own length, and a changed one is refused.
    #[tokio::test]
    async fn content_serves_an_intact_manifest_and_index() {
        use sha2::Digest as _;
        const MANIFEST: &[u8] = br#"{"schemaVersion":2,"config":{"size":7},"layers":[]}"#;
        const INDEX: &[u8] = br#"{"schemaVersion":2,"manifests":[]}"#;
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let mut answers = Vec::new();
        for (tag, recorded, stored, image_size) in [
            ("small", MANIFEST, MANIFEST, 7_i64),
            ("large", MANIFEST, MANIFEST, 50 * 1024 * 1024),
            ("index", INDEX, INDEX, 0),
            ("changed", INDEX, MANIFEST, 0),
        ] {
            let digest = hex::encode(sha2::Sha256::digest(recorded));
            let path = format!("v2/app/manifests/{tag}");
            let id = tdh::seed_artifact_with_checksum(
                &fx.state,
                &fx.pool,
                &fx.repo_info("local", None),
                &format!("test-manifests/{}", Uuid::new_v4()),
                &path,
                &format!("app:{tag}"),
                tag,
                "application/vnd.oci.image.manifest.v1+json",
                Bytes::from_static(stored),
                fx.user_id,
                &digest,
            )
            .await;
            sqlx::query("UPDATE artifacts SET size_bytes = $2 WHERE id = $1")
                .bind(id)
                .bind(image_size)
                .execute(&fx.pool)
                .await
                .expect("record the image size");
            let auth = tdh::admin_auth(fx.user_id, &fx.username);
            answers.push(
                tdh::send_with_headers(
                    tdh::router_with_auth(router(), fx.state.clone(), auth),
                    tdh::get(format!(
                        "/content?repository_key={}&path={path}",
                        fx.repo_key
                    )),
                )
                .await,
            );
        }
        fx.teardown().await;

        for ((status, body, headers), want) in answers.iter().zip([MANIFEST, MANIFEST, INDEX]) {
            assert_eq!(*status, StatusCode::OK, "{}", String::from_utf8_lossy(body));
            assert_eq!(&body[..], want);
            assert_eq!(
                headers.get("content-length").and_then(|v| v.to_str().ok()),
                Some(want.len().to_string().as_str())
            );
        }
        tdh::assert_integrity_refusal(answers[3].0, &answers[3].1, MANIFEST);
    }

    /// GHSA-8jr5-m466-gr96, on the real router. Formal model
    /// `formal/ArtifactKeeper/Auth/RepoReadGates.lean`,
    /// `tree_within_requireVisible`.
    ///
    /// An admin principal whose token is restricted to repository A (an
    /// admin-owned API token carrying the `admin` scope and a repository
    /// restriction keeps `is_admin` through `with_scope_gated_admin`) must not
    /// list or read private repository B outside its scope: token scope binds
    /// ahead of admin (#3901), as in `require_visible` and search. The same
    /// token still browses A.
    #[tokio::test]
    async fn scoped_admin_token_cannot_browse_private_repo_outside_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_a, key_a, dir_a) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, key_b, dir_b) = tdh::create_repo(&pool, "local", "generic").await;

        let state = tdh::build_state(pool.clone(), dir_b.to_str().unwrap());
        let repo_b_info = tdh::make_repo_info(repo_b, &key_b, &dir_b, "local", None);
        tdh::seed_artifact(
            &state,
            &pool,
            &repo_b_info,
            "secret/file.txt",
            "secret/file.txt",
            "file.txt",
            "1.0.0",
            "text/plain",
            Bytes::from_static(b"private-bytes-outside-scope"),
            user_id,
        )
        .await;

        let mut scoped_admin = tdh::make_auth(user_id, &username);
        scoped_admin.is_admin = true;
        scoped_admin.is_api_token = true;
        scoped_admin.scopes = Some(vec!["admin".to_string()]);
        scoped_admin.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![repo_a]);

        let tree_in_scope = tdh::send(
            tdh::router_with_auth(router(), state.clone(), scoped_admin.clone()),
            tdh::get(format!("/?repository_key={}", key_a)),
        )
        .await;
        let tree = tdh::send(
            tdh::router_with_auth(router(), state.clone(), scoped_admin.clone()),
            tdh::get(format!("/?repository_key={}", key_b)),
        )
        .await;
        let content = tdh::send(
            tdh::router_with_auth(router(), state.clone(), scoped_admin.clone()),
            tdh::get(format!(
                "/content?repository_key={}&path=secret/file.txt",
                key_b
            )),
        )
        .await;

        let repo_service =
            crate::services::repository_service::RepositoryService::new(pool.clone());
        let repo_b_row = repo_service.get_by_id(repo_b).await.expect("repo b");
        let visible = crate::api::handlers::repositories::require_visible(
            &repo_b_row,
            &Some(scoped_admin.clone()),
            &repo_service,
        )
        .await;
        let search_scope = crate::api::handlers::search::intersect_token_scope(
            crate::models::access_scope::AccessScope::Admin,
            &scoped_admin.access_scope(),
        );

        for repo in [repo_a, repo_b] {
            tdh::cleanup(&pool, repo, user_id).await;
        }
        for dir in [&dir_a, &dir_b] {
            let _ = std::fs::remove_dir_all(dir);
        }

        assert_eq!(
            repo_b_row.visibility,
            crate::models::repository::RepositoryVisibility::Private
        );
        assert!(
            matches!(visible, Err(AppError::NotFound(_))),
            "require_visible refuses the scoped admin: {visible:?}"
        );
        assert!(
            !search_scope.grants(repo_b),
            "search drops B for the scoped admin"
        );
        assert_eq!(
            tree.0,
            StatusCode::NOT_FOUND,
            "tree must not list private B outside the token scope"
        );
        assert_eq!(
            content.0,
            StatusCode::NOT_FOUND,
            "tree/content must not serve B's bytes outside the token scope"
        );
        assert!(
            !content
                .1
                .windows(b"private-bytes-outside-scope".len())
                .any(|w| w == b"private-bytes-outside-scope"),
            "no bytes of B in the refusal"
        );
        assert_eq!(
            tree_in_scope.0,
            StatusCode::OK,
            "the scoped admin token still browses A, inside its scope"
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod virtual_tree_tests_7274 {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;
    use bytes::Bytes;

    /// Seed `path` with `content` in a member repository
    async fn seed(
        state: &SharedState,
        pool: &sqlx::PgPool,
        member: (Uuid, &str, &std::path::Path),
        path: &str,
        content: &'static [u8],
        user_id: Uuid,
    ) -> Uuid {
        let info = tdh::make_repo_info(member.0, member.1, member.2, "local", None);
        tdh::seed_artifact(
            state,
            pool,
            &info,
            path,
            path,
            path.rsplit('/').next().unwrap_or(path),
            "1.0.0",
            "text/plain",
            Bytes::from_static(content),
            user_id,
        )
        .await
    }

    /// The names `GET /tree?path=<folder>` lists for `app`, sorted
    async fn names(app: axum::Router, key: &str, folder: &str) -> Vec<String> {
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/?repository_key={key}&path={folder}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "GET /tree {key} {folder}");
        let v: serde_json::Value = serde_json::from_slice(&body).expect("tree JSON");
        let mut out: Vec<String> = v["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .map(|n| n["name"].as_str().expect("name").to_string())
            .collect();
        out.sort();
        out
    }

    /// #7274: a Virtual's tree lists its members' files and `/content` serves
    /// them, where it listed nothing and answered 404
    #[tokio::test]
    async fn virtual_tree_reads_its_members_7274() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (local, local_key, local_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (virt, virt_key, virt_dir) = tdh::create_repo(&pool, "virtual", "generic").await;
        tdh::publish_repo(&pool, local).await;
        tdh::publish_repo(&pool, virt).await;
        tdh::link_virtual_member(&pool, virt, local, 0).await;
        let state = tdh::build_state(pool.clone(), local_dir.to_str().unwrap());
        seed(
            &state,
            &pool,
            (local, &local_key, &local_dir),
            "example/v1/manifest.json",
            b"manifest-7274",
            user_id,
        )
        .await;

        let root = names(tdh::router_anon(router(), state.clone()), &virt_key, "").await;
        let folder = names(
            tdh::router_anon(router(), state.clone()),
            &virt_key,
            "example/v1",
        )
        .await;
        let (status, body, headers) = tdh::send_with_headers(
            tdh::router_anon(router(), state.clone()),
            tdh::get(format!(
                "/content?repository_key={virt_key}&path=example/v1/manifest.json"
            )),
        )
        .await;

        tdh::cleanup_member_repo(&pool, local, &local_dir).await;
        tdh::cleanup(&pool, virt, user_id).await;
        let _ = std::fs::remove_dir_all(&virt_dir);

        assert_eq!(root, vec!["example"]);
        assert_eq!(folder, vec!["manifest.json"]);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"manifest-7274");
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=3600")
        );
    }

    /// #7274: a member the caller may not read adds nothing to the Virtual's
    /// tree and serves nothing through it, a token scoped to the Virtual
    /// reaches the members its owner may read and one scoped elsewhere does
    /// not, a path two members hold is listed once and served from the
    /// member a download walks first, and a private member's bytes are not
    /// marked for shared caches through a public Virtual
    #[tokio::test]
    async fn virtual_tree_keeps_member_gates_7274() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (first, first_key, first_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (second, second_key, second_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (private, private_key, private_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (other, _, other_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (virt, virt_key, virt_dir) = tdh::create_repo(&pool, "virtual", "generic").await;
        for id in [first, second, virt] {
            tdh::publish_repo(&pool, id).await;
        }
        tdh::grant_repo_role(&pool, private, user_id, "reader").await;
        tdh::link_virtual_member(&pool, virt, first, 0).await;
        tdh::link_virtual_member(&pool, virt, second, 1).await;
        tdh::link_virtual_member(&pool, virt, private, 2).await;
        let state = tdh::build_state(pool.clone(), first_dir.to_str().unwrap());
        seed(
            &state,
            &pool,
            (first, &first_key, &first_dir),
            "dup.txt",
            b"first",
            user_id,
        )
        .await;
        seed(
            &state,
            &pool,
            (second, &second_key, &second_dir),
            "dup.txt",
            b"second",
            user_id,
        )
        .await;
        seed(
            &state,
            &pool,
            (second, &second_key, &second_dir),
            "only2.txt",
            b"two",
            user_id,
        )
        .await;
        seed(
            &state,
            &pool,
            (private, &private_key, &private_dir),
            "secret.txt",
            b"secret-7274",
            user_id,
        )
        .await;

        let content = |app: axum::Router, path: &str| {
            let uri = format!("/content?repository_key={virt_key}&path={path}");
            async move { tdh::send_with_headers(app, tdh::get(uri)).await }
        };
        let user = tdh::make_auth(user_id, &username);
        let mut scoped_virtual = user.clone();
        scoped_virtual.is_api_token = true;
        scoped_virtual.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![virt]);
        let mut scoped_elsewhere = user.clone();
        scoped_elsewhere.is_api_token = true;
        scoped_elsewhere.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![other]);

        let anon_tree = names(tdh::router_anon(router(), state.clone()), &virt_key, "").await;
        let anon_secret = content(tdh::router_anon(router(), state.clone()), "secret.txt").await;
        let anon_dup = content(tdh::router_anon(router(), state.clone()), "dup.txt").await;
        let user_tree = names(
            tdh::router_with_auth(router(), state.clone(), user.clone()),
            &virt_key,
            "",
        )
        .await;
        let user_secret = content(
            tdh::router_with_auth(router(), state.clone(), user.clone()),
            "secret.txt",
        )
        .await;
        let virt_scoped_tree = names(
            tdh::router_with_auth(router(), state.clone(), scoped_virtual.clone()),
            &virt_key,
            "",
        )
        .await;
        let elsewhere_tree = names(
            tdh::router_with_auth(router(), state.clone(), scoped_elsewhere.clone()),
            &virt_key,
            "",
        )
        .await;
        let elsewhere_secret = content(
            tdh::router_with_auth(router(), state.clone(), scoped_elsewhere),
            "secret.txt",
        )
        .await;

        for (id, dir) in [
            (first, &first_dir),
            (second, &second_dir),
            (private, &private_dir),
            (other, &other_dir),
        ] {
            tdh::cleanup_member_repo(&pool, id, dir).await;
        }
        tdh::cleanup(&pool, virt, user_id).await;
        let _ = std::fs::remove_dir_all(&virt_dir);

        assert_eq!(anon_tree, vec!["dup.txt", "only2.txt"]);
        assert_eq!(anon_secret.0, StatusCode::NOT_FOUND);
        assert!(!anon_secret.1.windows(11).any(|w| w == b"secret-7274"));
        assert_eq!(anon_dup.0, StatusCode::OK);
        assert_eq!(&anon_dup.1[..], b"first", "the member walked first serves");
        assert_eq!(user_tree, vec!["dup.txt", "only2.txt", "secret.txt"]);
        assert_eq!(user_secret.0, StatusCode::OK);
        assert_eq!(&user_secret.1[..], b"secret-7274");
        assert_eq!(
            user_secret
                .2
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, max-age=3600"),
            "a private member's bytes stay out of shared caches"
        );
        assert_eq!(virt_scoped_tree, vec!["dup.txt", "only2.txt", "secret.txt"]);
        assert_eq!(elsewhere_tree, vec!["dup.txt", "only2.txt"]);
        assert_eq!(elsewhere_secret.0, StatusCode::NOT_FOUND);
    }

    /// #6494: the tree of a public Virtual whose members are all private asks
    /// an anonymous caller to sign in, as its downloads do, and does not fail
    /// with a server error. A signed-in caller without a grant sees nothing
    #[tokio::test]
    async fn virtual_tree_over_private_members_asks_anonymous_to_sign_in_6494() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (private, _, private_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (virt, virt_key, virt_dir) = tdh::create_repo(&pool, "virtual", "generic").await;
        tdh::publish_repo(&pool, virt).await;
        tdh::link_virtual_member(&pool, virt, private, 0).await;
        let state = tdh::build_state(pool.clone(), private_dir.to_str().unwrap());

        let tree = format!("/?repository_key={virt_key}");
        let content = format!("/content?repository_key={virt_key}&path=secret.txt");
        let mut anonymous = Vec::new();
        let mut outsider = Vec::new();
        for uri in [tree, content] {
            let anon = tdh::router_anon(router(), state.clone());
            anonymous.push(tdh::send(anon, tdh::get(uri.clone())).await.0);
            let auth = tdh::make_auth(user_id, &username);
            let signed_in = tdh::router_with_auth(router(), state.clone(), auth);
            outsider.push(tdh::send(signed_in, tdh::get(uri)).await.0);
        }

        tdh::cleanup_member_repo(&pool, private, &private_dir).await;
        tdh::cleanup(&pool, virt, user_id).await;
        let _ = std::fs::remove_dir_all(&virt_dir);

        assert_eq!(anonymous, [StatusCode::UNAUTHORIZED; 2]);
        assert_eq!(outsider, [StatusCode::OK, StatusCode::NOT_FOUND]);
    }

    /// A state with a proxy service, so Remote members are in play on a
    /// Virtual walk as on the download route
    fn proxy_state(pool: &sqlx::PgPool, dir: &std::path::Path) -> SharedState {
        let dir = dir.to_str().expect("utf-8 temp dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir);
        tdh::build_state_with_proxy(pool.clone(), dir, proxy)
    }

    /// #7274, B9: when a hosted member owns a path, the Virtual's tree shows
    /// and serves the hosted file, not a higher-priority Remote member's
    /// cached copy, as the download does
    #[tokio::test]
    async fn virtual_tree_prefers_the_hosted_owner_over_a_remote_7274() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (remote, remote_key, remote_dir) = tdh::create_repo(&pool, "remote", "generic").await;
        let (local, local_key, local_dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (virt, virt_key, virt_dir) = tdh::create_repo(&pool, "virtual", "generic").await;
        for id in [remote, local, virt] {
            tdh::publish_repo(&pool, id).await;
        }
        tdh::link_virtual_member(&pool, virt, remote, 0).await;
        tdh::link_virtual_member(&pool, virt, local, 1).await;
        let state = proxy_state(&pool, &virt_dir);
        seed(
            &state,
            &pool,
            (remote, &remote_key, &remote_dir),
            "x.tgz",
            b"remote-bytes",
            user_id,
        )
        .await;
        let hosted = seed(
            &state,
            &pool,
            (local, &local_key, &local_dir),
            "x.tgz",
            b"local",
            user_id,
        )
        .await;

        let (tree_status, tree) = tdh::send(
            tdh::router_anon(router(), state.clone()),
            tdh::get(format!("/?repository_key={virt_key}")),
        )
        .await;
        let (status, body) = tdh::send(
            tdh::router_anon(router(), state.clone()),
            tdh::get(format!("/content?repository_key={virt_key}&path=x.tgz")),
        )
        .await;
        let (download, download_body) = tdh::send(
            tdh::router_anon(
                crate::api::handlers::repositories::download_router(),
                state.clone(),
            ),
            tdh::get(format!("/{virt_key}/download/x.tgz")),
        )
        .await;

        for (id, dir) in [(remote, &remote_dir), (local, &local_dir)] {
            tdh::cleanup_member_repo(&pool, id, dir).await;
        }
        tdh::cleanup(&pool, virt, user_id).await;
        let _ = std::fs::remove_dir_all(&virt_dir);

        assert_eq!(tree_status, StatusCode::OK);
        let tree: serde_json::Value = serde_json::from_slice(&tree).expect("tree JSON");
        let nodes = tree["nodes"].as_array().expect("nodes");
        assert_eq!(nodes.len(), 1, "{tree}");
        assert_eq!(
            nodes[0]["id"],
            hosted.to_string(),
            "the hosted row is listed"
        );
        assert_eq!(nodes[0]["size_bytes"], 5);
        assert_eq!(
            (download, &download_body[..]),
            (StatusCode::OK, &b"local"[..])
        );
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            b"local",
            "the tree serves what the download serves"
        );
    }

    /// #7274, #4442: a Virtual whose Remote member scans on proxy refuses the
    /// member's cached file on the tree content as the download refuses it
    #[tokio::test]
    async fn virtual_tree_content_follows_the_scan_policy_refusal_7274() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (remote, remote_key, virt, virt_key) =
            tdh::create_remote_and_virtual(&pool, "npm", "http://127.0.0.1:9").await;
        tdh::publish_repo(&pool, virt).await;
        tdh::enable_proxy_scan(&pool, remote, "fail_open").await;
        let remote_dir = std::env::temp_dir().join(format!("ph-test-{remote}"));
        let virt_dir = std::env::temp_dir().join(format!("ph-test-{virt}"));
        let state = proxy_state(&pool, &virt_dir);
        let path = "left-pad/-/left-pad-1.3.0.tgz";
        seed(
            &state,
            &pool,
            (remote, &remote_key, &remote_dir),
            path,
            b"cached-unscanned",
            user_id,
        )
        .await;

        let (status, body) = tdh::send(
            tdh::router_anon(router(), state.clone()),
            tdh::get(format!("/content?repository_key={virt_key}&path={path}")),
        )
        .await;
        let (download, _) = tdh::send(
            tdh::router_anon(
                crate::api::handlers::repositories::download_router(),
                state.clone(),
            ),
            tdh::get(format!("/{virt_key}/download/{path}")),
        )
        .await;

        let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
            .bind(remote)
            .execute(&pool)
            .await;
        tdh::cleanup_member_repo(&pool, remote, &remote_dir).await;
        tdh::cleanup(&pool, virt, user_id).await;
        let _ = std::fs::remove_dir_all(&virt_dir);

        assert_eq!(download, StatusCode::FORBIDDEN);
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("refusal JSON");
        assert_eq!(json["error"], "scan_on_proxy_route_required");
    }
}

/// `GET /tree/content` returns a stored row's bytes, so it answers an age-gated
/// repository as the generic download routes do.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod age_gate_content_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    const PATH: &str = "simple/evil/evil-1.0-py3-none-any.whl";

    /// `(status, body)` of the content route for a Remote holding a rejected row. The
    /// row is the Remote's own: a proxy-cache one is served only with its sidecar.
    async fn content(
        format: &str,
        gated: bool,
        min_age: i32,
    ) -> Option<(StatusCode, bytes::Bytes)> {
        content_via(format, gated, min_age, false).await
    }

    /// [`content`], asked directly or through a public Virtual whose only
    /// member is the Remote (#7274).
    async fn content_via(
        format: &str,
        gated: bool,
        min_age: i32,
        through_virtual: bool,
    ) -> Option<(StatusCode, bytes::Bytes)> {
        let fx = tdh::Fixture::setup("remote", format).await?;
        sqlx::query(
            "UPDATE repositories SET upstream_url = 'http://127.0.0.1:9', is_public = true, \
             age_gate_enabled = $1, age_gate_min_age_days = $2 WHERE id = $3",
        )
        .bind(gated)
        .bind(min_age)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("configure");
        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
        let state = tdh::build_state_with_proxy_and_age_gate(fx.pool.clone(), &storage, proxy);
        let info = fx.repo_info("remote", None);
        let storage_key = format!("stored/{}", Uuid::new_v4());
        crate::api::handlers::proxy_helpers::put_artifact_bytes(
            &state,
            &info,
            &storage_key,
            bytes::Bytes::from_static(b"stored-bytes"),
        )
        .await
        .expect("seed payload");
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, uploaded_by) \
             VALUES ($1, $2, 'evil', '1.0', 12, 'x', 'application/zip', $3, $4)",
        )
        .bind(fx.repo_id)
        .bind(PATH)
        .bind(&storage_key)
        .bind(fx.user_id)
        .execute(&fx.pool)
        .await
        .expect("seed row");
        sqlx::query(
            "INSERT INTO age_gate_reviews (repository_id, package_name, package_version, status) \
             VALUES ($1, 'evil', '1.0', 'rejected')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("reject");
        let virt = if through_virtual {
            let (id, key, dir) = tdh::create_repo(&fx.pool, "virtual", format).await;
            tdh::publish_repo(&fx.pool, id).await;
            tdh::link_virtual_member(&fx.pool, id, fx.repo_id, 0).await;
            Some((id, key, dir))
        } else {
            None
        };
        let key = virt
            .as_ref()
            .map_or(fx.repo_key.as_str(), |(_, key, _)| key);
        let answer = tdh::send(
            tdh::router_anon(router(), state),
            tdh::get(format!("/content?repository_key={key}&path={PATH}")),
        )
        .await;
        if let Some((id, _, dir)) = &virt {
            let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
            tdh::cleanup_member_repo(&fx.pool, *id, dir).await;
        }
        fx.teardown().await;
        Some(answer)
    }

    #[tokio::test]
    async fn a_gated_remotes_rejected_file_is_refused_at_any_threshold() {
        for min_age in [7, 0] {
            let Some((status, body)) = content("pypi", true, min_age).await else {
                return;
            };
            assert_eq!(status.as_u16(), 451, "min_age={min_age}: {body:?}");
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(json["error"], "age_gate_blocked");
        }
    }

    /// #7274: a Virtual reads its gated Remote member's stored row only when the
    /// member's age gate lets it through, as the generic download walk does.
    #[tokio::test]
    async fn a_gated_remotes_rejected_file_is_refused_through_a_virtual_7274() {
        let Some((status, body)) = content_via("pypi", true, 7, true).await else {
            return;
        };
        assert_eq!(status.as_u16(), 451, "{body:?}");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"], "age_gate_blocked");
    }

    /// A Remote that scans on proxy serves an enforced format's files only through the
    /// format route, so its stored rows are refused here as on the download route.
    #[tokio::test]
    async fn a_scanning_remotes_stored_file_is_refused() {
        let bytes: &[u8] = b"stored-in-the-remote";
        for (format, scanning, refused) in [
            ("pypi", true, true),
            ("cargo", true, true),
            ("pypi", false, false),
            ("generic", true, false),
        ] {
            let Some(fx) = tdh::Fixture::setup("remote", format).await else {
                return;
            };
            tdh::publish_repo(&fx.pool, fx.repo_id).await;
            if scanning {
                tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
            }
            tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &fx.repo_info("remote", None),
                &format!("stored/{}", Uuid::new_v4()),
                "foo/1.0.0/foo-1.0.0.bin",
                "foo",
                "1.0.0",
                "application/octet-stream",
                bytes::Bytes::from_static(bytes),
                fx.user_id,
            )
            .await;
            let (status, body) = tdh::send(
                tdh::router_anon(router(), fx.state.clone()),
                tdh::get(format!(
                    "/content?repository_key={}&path=foo/1.0.0/foo-1.0.0.bin",
                    fx.repo_key
                )),
            )
            .await;
            fx.teardown().await;
            let case = format!("{format} scanning={scanning}: {body:?}");
            if refused {
                assert_eq!(status, StatusCode::FORBIDDEN, "{case}");
                let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
                assert_eq!(json["error"], "scan_on_proxy_route_required", "{case}");
            } else {
                assert_eq!(status, StatusCode::OK, "{case}");
                assert_eq!(&body[..], bytes, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn an_ungated_remote_and_a_format_with_no_gate_still_answer() {
        for (format, gated) in [("pypi", false), ("generic", true)] {
            let Some((status, body)) = content(format, gated, 7).await else {
                return;
            };
            assert_eq!(status, StatusCode::OK, "{format} gated={gated}: {body:?}");
            assert_eq!(&body[..], b"stored-bytes");
        }
    }
}
