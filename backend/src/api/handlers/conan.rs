//! Conan v2 Repository API handlers.
//!
//! Implements the Conan v2 REST API for C/C++ package management.
//!
//! Routes are mounted at `/conan/{repo_key}/...`:
//!   GET  /conan/{repo_key}/v2/ping                                                                         - Ping / capability check
//!   POST /conan/{repo_key}/v2/users/authenticate                                                           - Authenticate and get token
//!   GET  /conan/{repo_key}/v2/users/check_credentials                                                      - Check credentials
//!   GET  /conan/{repo_key}/v2/conans/search                                                                - Search packages
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/latest                               - Latest recipe revision
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions                            - List recipe revisions
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/files                - List recipe files
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/files/{path}         - Download recipe file
//!   PUT  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/files/{path}         - Upload recipe file
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages/{pkg_id}/latest           - Latest package revision
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages/{pkg_id}/revisions        - List package revisions
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages/{pkg_id}/revisions/{pkg_rev}/files                - List package files
//!   GET  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages/{pkg_id}/revisions/{pkg_rev}/files/{path} - Download package file
//!   PUT  /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages/{pkg_id}/revisions/{pkg_rev}/files/{path} - Upload package file
//!   DELETE /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}                                  - Remove a recipe (every revision) and its binaries
//!   DELETE /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}                  - Remove a recipe revision and its binaries
//!   DELETE /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages         - Remove every binary of a recipe revision
//!   DELETE /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions/{rev}/packages/{pkg_id}/revisions/{pkg_rev} - Remove a package revision

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use sqlx::PgPool;
use tracing::info;

use crate::api::handlers::error_helpers::{map_db_err, map_storage_err};
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::{
    require_auth_basic, require_auth_basic_scope, AuthExtension, DownloadTicketAuth,
    PresentedCredential,
};
use crate::api::SharedState;
use crate::models::repository::RepositoryType;
use crate::services::auth_service::AuthService;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Ping. Conan 2 clients probe `/v1/ping` for server capabilities
        // (the `x-conan-server-capabilities` header) even when using the v2
        // protocol — see `conan/internal/rest/rest_client.py::_get_api`. Both
        // routes return the same response.
        .route("/:repo_key/v1/ping", get(ping))
        .route("/:repo_key/v2/ping", get(ping))
        // Authentication
        .route(
            "/:repo_key/v2/users/authenticate",
            get(users_authenticate).post(users_authenticate),
        )
        .route(
            "/:repo_key/v2/users/check_credentials",
            get(check_credentials),
        )
        // Search
        .route("/:repo_key/v2/conans/search", get(search))
        // `conan remove` (#4333): a whole recipe, one recipe revision, every
        // binary of a recipe revision, or one package revision. These are the
        // URLs `conan/internal/rest/client_routes.py` deletes.
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel",
            delete(remove_recipe),
        )
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision",
            delete(remove_recipe_revision),
        )
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages",
            delete(remove_all_packages),
        )
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages/:package_id/revisions/:pkg_revision",
            delete(remove_package_revision),
        )
        // Recipe latest revision
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/latest",
            get(recipe_latest),
        )
        // Recipe revisions list
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions",
            get(recipe_revisions),
        )
        // Package search for a recipe revision (#2058). Conan 2's `download`
        // enumerates a recipe revision's package IDs via this endpoint; without
        // it the client 404s after `/latest` and the download fails. For remote
        // repos the query is forwarded to the (authenticated) upstream.
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/search",
            get(recipe_package_search),
        )
        // Recipe files list (must precede the wildcard route below so axum
        // matches exact `/files` requests here rather than treating them as
        // a wildcard with an empty path segment).
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/files",
            get(recipe_files_list),
        )
        // Recipe file download / upload
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/files/*file_path",
            get(recipe_file_download).put(recipe_file_upload),
        )
        // Package latest revision
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages/:package_id/latest",
            get(package_latest),
        )
        // Package revisions list
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages/:package_id/revisions",
            get(package_revisions),
        )
        // Package files list (precedes the wildcard route, same reason as
        // the recipe files-list route above).
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages/:package_id/revisions/:pkg_revision/files",
            get(package_files_list),
        )
        // Package file download / upload
        .route(
            "/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages/:package_id/revisions/:pkg_revision/files/*file_path",
            get(package_file_download).put(package_file_upload),
        )
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_conan_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["conan"], "a Conan").await
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Normalize user/channel: Conan uses "_" as the default placeholder.
fn normalize_user(user: &str) -> &str {
    if user == "_" {
        "_"
    } else {
        user
    }
}

fn normalize_channel(channel: &str) -> &str {
    if channel == "_" {
        "_"
    } else {
        channel
    }
}

/// Push items from `incoming` onto `sink`, skipping any whose key (per
/// `key_fn`) has already been recorded in `seen`. Used by `search` and by
/// [`ConanAnswer`] listings to dedupe metadata rows across sources while
/// preserving their priority order.
fn merge_unique_by<V, K, F>(
    incoming: Vec<V>,
    seen: &mut std::collections::HashSet<K>,
    sink: &mut Vec<V>,
    key_fn: F,
) where
    K: Eq + std::hash::Hash,
    F: Fn(&V) -> K,
{
    for v in incoming {
        if seen.insert(key_fn(&v)) {
            sink.push(v);
        }
    }
}

/// The storage key a new Conan object is written to, from its path under the
/// `conan/` prefix ([`recipe_storage_path`] / [`package_storage_path`]).
///
/// On a shared cloud namespace (S3/GCS/Azure) this is the repo-scoped
/// `conan/{repository_id}/{path}` of the #2624 scheme, so two repositories
/// holding the same recipe or package revision write two objects. The flat
/// `conan/{path}` key every repository used to share made the second
/// repository's upload fail the cross-repository write guard with 409
/// "already owned by another repository" (#4694), the defect npm had in
/// #4293. Filesystem backends (one directory per repository) and
/// `STORAGE_KEY_SCHEME=flat` keep the flat key. Existing objects are
/// untouched: every Conan read resolves the object through the
/// `storage_key` its artifact row recorded.
fn conan_storage_key(
    scheme: crate::storage::StorageKeyScheme,
    storage_backend: &str,
    repo_id: uuid::Uuid,
    path: &str,
) -> String {
    scheme.write_key(storage_backend, "conan", repo_id, path)
}

/// The path of a recipe file under the `conan/` storage prefix.
fn recipe_storage_path(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    file_path: &str,
) -> String {
    format!(
        "{}/{}/{}/{}/recipe/{}/{}",
        name,
        version,
        normalize_user(user),
        normalize_channel(channel),
        revision,
        file_path.trim_start_matches('/')
    )
}

/// The path of a package file under the `conan/` storage prefix.
#[allow(clippy::too_many_arguments)]
fn package_storage_path(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: &str,
    file_path: &str,
) -> String {
    format!(
        "{}/{}/{}/{}/package/{}/{}/{}/{}",
        name,
        version,
        normalize_user(user),
        normalize_channel(channel),
        revision,
        package_id,
        pkg_revision,
        file_path.trim_start_matches('/')
    )
}

/// Build the artifact path (stored in the `artifacts.path` column) for a recipe file.
fn recipe_artifact_path(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    file_path: &str,
) -> String {
    format!(
        "{}/{}/{}/{}/revisions/{}/files/{}",
        name,
        version,
        normalize_user(user),
        normalize_channel(channel),
        revision,
        file_path.trim_start_matches('/')
    )
}

/// Build the artifact path for a package file.
#[allow(clippy::too_many_arguments)]
fn package_artifact_path(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: &str,
    file_path: &str,
) -> String {
    format!(
        "{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
        name,
        version,
        normalize_user(user),
        normalize_channel(channel),
        revision,
        package_id,
        pkg_revision,
        file_path.trim_start_matches('/')
    )
}

fn content_type_for_conan_file(path: &str) -> &'static str {
    if path.ends_with(".py") || path.ends_with(".txt") {
        "text/plain"
    } else if path.ends_with(".tgz") || path.ends_with(".tar.gz") {
        "application/gzip"
    } else {
        "application/octet-stream"
    }
}

/// Maximum byte length for any single Conan reference path segment
/// (`name`, `version`, `user`, `channel`, `revision`, `package_id`,
/// `pkg_revision`, `file_path`). This matches the typical filesystem
/// `NAME_MAX` limit (255) and keeps storage-backend operations from
/// surfacing low-level filesystem errors as 5xx responses.
const CONAN_MAX_SEGMENT_LEN: usize = 255;

/// Validate the byte length of every user-supplied Conan path segment.
///
/// Returns a 414 (URI Too Long) plain-text error response when any segment
/// exceeds [`CONAN_MAX_SEGMENT_LEN`]. The first offending segment is named
/// in the response body so abuse / fuzzing payloads do not look like server
/// faults in monitoring (issue #990).
///
/// Each segment is also run through the shared reject-at-ingest path
/// validator: axum has percent-decoded every capture once by the time it
/// arrives here, so a `%2e%2f`-smuggled traversal is present in DECODED form
/// (`../`) inside the segment value and must be rejected rather than spliced
/// into the artifact path / storage key (GHSA-vcq6-8hxw-4q67).
#[allow(clippy::result_large_err)]
fn validate_conan_segments(segments: &[(&str, &str)]) -> Result<(), Response> {
    for (label, value) in segments {
        if value.len() > CONAN_MAX_SEGMENT_LEN {
            return Err((
                StatusCode::URI_TOO_LONG,
                format!(
                    "Conan path segment '{}' exceeds {} bytes (got {})",
                    label,
                    CONAN_MAX_SEGMENT_LEN,
                    value.len()
                ),
            )
                .into_response());
        }
        if let Err(e) = crate::services::upload_service::validate_artifact_path(value) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Conan path segment '{}' is invalid: {}", label, e),
            )
                .into_response());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /conan/{repo_key}/v2/ping
// ---------------------------------------------------------------------------

async fn ping(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let _repo = resolve_conan_repo(&state.db, &repo_key).await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("X-Conan-Server-Capabilities", "revisions")
        .body(Body::empty())
        .unwrap())
}

// ---------------------------------------------------------------------------
// POST /conan/{repo_key}/v2/users/authenticate
// ---------------------------------------------------------------------------

async fn users_authenticate(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    presented: Option<Extension<PresentedCredential>>,
    ticket: Option<Extension<DownloadTicketAuth>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    // Validate repo exists and is conan format
    let _repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // Authenticate user via Basic auth (middleware has already resolved the
    // credential into an AuthExtension). Keep the full extension so the minted
    // JWT can inherit the presenting credential's action-scope ceiling and
    // repository allow-list (#2430) — a read-only API token presented here
    // must not exchange up into a full-access Bearer JWT.
    //
    // A download ticket is a single-use, short-lived, read-only credential.
    // It must not be exchanged for an access token, which is reusable and
    // can mint other credentials (GHSA-462q-22qv-6crj): a ticket principal
    // is answered like a request with no credential.
    let auth = auth.filter(|_| ticket.is_none());
    let ext = require_auth_basic(auth, "conan")?;
    let user_id = ext.user_id;

    // The minted JWT must never outlive the credential presented here, or
    // re-presenting it renews access past that credential's expiry or
    // revocation (#3460, GHSA-r977-7gg9-r3gc). `repo_visibility_middleware`
    // records the credential where it validated it, for every carrier it
    // accepts. The JWT is capped at the credential's expiry, and joins its
    // family: the API token's id, or a presented JWT's own family. Revoking
    // that API token (or signing out that session) refuses the minted JWT
    // and every JWT exchanged from it. Without a recorded credential (a
    // download ticket) there is nothing to bound the JWT by: refuse.
    let Some(Extension(presented)) = presented else {
        return Err(conan_auth_required());
    };

    // Issue a real JWT access token. The Conan client stores the body of this
    // response and sends it back as `Authorization: Bearer <token>` on later
    // requests (e.g. check_credentials, uploads). Echoing the base64 Basic
    // value here (issue #1433) produced a string the Bearer/JWT validator in
    // the auth middleware rejected, so every privileged action returned 401.
    // A signed JWT is accepted by `validate_access_token_async`, which is the
    // first thing the Bearer path tries.
    let user = sqlx::query_as!(
        crate::models::user::User,
        r#"SELECT id, username, email, password_hash, display_name,
           auth_provider as "auth_provider: crate::models::user::AuthProvider",
           external_id, is_admin, is_active, is_service_account, must_change_password,
           totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
           failed_login_attempts, locked_until, last_failed_login_at,
           password_changed_at, last_login_at, created_at, updated_at
           FROM users WHERE id = $1 AND is_active = true"#,
        user_id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(map_db_err)?
    .ok_or_else(conan_auth_required)?;

    let auth_service =
        AuthService::new(state.db.clone(), std::sync::Arc::new(state.config.clone()));
    let tokens = auth_service
        .generate_exchange_tokens(
            &user,
            ext.scopes.clone(),
            ext.access_scope().as_allowed_repo_ids().map(<[_]>::to_vec),
            presented.expires_at,
            presented.root_family_id,
        )
        .map_err(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("token generation failed"))
                .unwrap()
        })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from(tokens.access_token))
        .unwrap())
}

/// The 401 `users_authenticate` answers when it will not mint a token.
fn conan_auth_required() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("WWW-Authenticate", "Basic realm=\"conan\"")
        .body(Body::from("Authentication required"))
        .unwrap()
}

// ---------------------------------------------------------------------------
// GET /conan/{repo_key}/v2/users/check_credentials
// ---------------------------------------------------------------------------

async fn check_credentials(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let _repo = resolve_conan_repo(&state.db, &repo_key).await?;
    let _user_id = require_auth_basic(auth, "conan")?.user_id;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap())
}

// ---------------------------------------------------------------------------
/// The upstream search path for `pattern`, relative to the remote's base. The
/// pattern is percent-encoded, so the query never carries a `/` (#4365 item 3:
/// `ProxyService::check_upstream_fetch_path` accepts it).
pub(crate) fn upstream_search_path(pattern: &str) -> String {
    format!("v2/conans/search?q={}", urlencoding::encode(pattern))
}

// GET /conan/{repo_key}/v2/conans/search?q=pattern
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct SearchQuery {
    q: Option<String>,
}

/// Pure helper extracted from [`search`] so the per-repo query can be reused
/// for both the non-virtual fast path and for virtual fan-out across hosted
/// member repositories. Returns the list of recipe references
/// (`name/version@user/channel`) for one repository matching `like_pattern`.
///
/// The pattern matches the name, `name/version`, `name/version@user` or the
/// full reference, as on a Remote and on conan_server (which tries every
/// prefix of the reference), so `conan list "name/*"`, `conan list
/// name/version` (#6501) and `conan list "name/*@user"` (#7279) find a hosted
/// recipe
async fn search_recipes_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    like_pattern: &str,
) -> Result<Vec<String>, sqlx::Error> {
    // Rows of a revision still being uploaded (`pending`, #4329) are not
    // published yet, so a recipe that has only those is not found.
    type Row = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        r#"
        SELECT DISTINCT
            a.name,
            a.version,
            am.metadata->>'version',
            am.metadata->>'user',
            am.metadata->>'channel'
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'pending' IS NULL
          AND (
            a.name LIKE $2
            OR a.name || '/' || COALESCE(am.metadata->>'version', a.version, '0.0.0') LIKE $2
            OR a.name || '/' || COALESCE(am.metadata->>'version', a.version, '0.0.0')
               || '@' || COALESCE(am.metadata->>'user', '_') LIKE $2
            OR a.name || '/' || COALESCE(am.metadata->>'version', a.version, '0.0.0')
               || '@' || COALESCE(am.metadata->>'user', '_')
               || '/' || COALESCE(am.metadata->>'channel', '_') LIKE $2
          )
        ORDER BY a.name, a.version
        "#,
    )
    .bind(repository_id)
    .bind(like_pattern)
    .fetch_all(db)
    .await?;

    // Build search results in Conan v2 format.
    //
    // Prefer the per-recipe values stored in `artifact_metadata.metadata`
    // (`version`, `user`, `channel`) so the response matches what the Conan
    // client uploaded. Fall back to the artifact column / spec defaults when
    // the JSON field is absent (preserves Conan v2 protocol: `_` is the
    // sentinel for "no user / no channel", `0.0.0` is the fallback version).
    Ok(rows
        .iter()
        .map(|(name, a_version, meta_version, meta_user, meta_channel)| {
            let version = meta_version
                .as_deref()
                .or(a_version.as_deref())
                .unwrap_or("0.0.0");
            let user = meta_user.as_deref().unwrap_or("_");
            let channel = meta_channel.as_deref().unwrap_or("_");
            build_conan_reference(name, version, user, channel)
        })
        .collect())
}

/// Forward a Conan v2 search query to a remote upstream and parse the JSON
/// `results: [...]` array. Returns `Ok(Vec::new())` on any non-200 response
/// or parse error — search is a best-effort, additive operation, so a remote
/// failure must not block locally-uploaded recipes from being returned. The
/// caller is responsible for merging the result with local hits.
async fn search_recipes_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    pattern: &str,
) -> Vec<String> {
    let upstream_path = upstream_search_path(pattern);
    match proxy_helpers::proxy_fetch_capped(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
    )
    .await
    {
        Ok((bytes, _ct)) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(v) => v
                .get("results")
                .and_then(|r| r.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            Err(e) => {
                tracing::warn!(
                    "conan search: failed to parse upstream JSON for member '{}': {}",
                    repo_key,
                    e
                );
                Vec::new()
            }
        },
        Err(_e) => {
            tracing::debug!(
                "conan search: upstream fetch failed or returned non-2xx for member '{}'",
                repo_key
            );
            Vec::new()
        }
    }
}

/// Parse an upstream Conan v2 revisions response body into `RecipeRevisionRow`s.
///
/// The upstream shape is identical to what these handlers emit:
/// `{"revisions":[{"revision":"...","time":"..."}]}`. The `time` field is
/// parsed as RFC3339 so merged rows can be re-sorted newest-first; an absent or
/// unparseable `time` falls back to "now" (the row is still returned). Returns
/// an empty `Vec` on any parse failure so a malformed upstream degrades to
/// local-only rather than erroring.
fn parse_recipe_revisions_json(bytes: &[u8]) -> Vec<RecipeRevisionRow> {
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                "conan recipe_revisions: failed to parse upstream JSON: {}",
                e
            );
            return Vec::new();
        }
    };
    parse_revisions_value(&value)
        .into_iter()
        .map(|(revision, created_at)| RecipeRevisionRow {
            revision,
            created_at,
        })
        .collect()
}

/// Parse an upstream Conan v2 package-revisions response body into
/// `PackageRevisionRow`s. Same shape and degradation rules as
/// [`parse_recipe_revisions_json`].
fn parse_package_revisions_json(bytes: &[u8]) -> Vec<PackageRevisionRow> {
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                "conan package_revisions: failed to parse upstream JSON: {}",
                e
            );
            return Vec::new();
        }
    };
    parse_revisions_value(&value)
        .into_iter()
        .map(|(revision, created_at)| PackageRevisionRow {
            revision,
            created_at,
        })
        .collect()
}

/// Parse an upstream Conan v2 package-search response body (`#2058`).
///
/// The endpoint returns a JSON object keyed by package ID, each value being
/// that package's configuration (settings/options/requires). We keep the shape
/// verbatim so a forwarded upstream response is passed through unchanged.
/// Anything that is not a JSON object (malformed body, empty upstream) degrades
/// to an empty map so the handler still returns `200 {}` rather than `500`.
fn parse_package_search_json(bytes: &[u8]) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(serde_json::Value::Object(map)) => map,
        Ok(_) => serde_json::Map::new(),
        Err(e) => {
            tracing::warn!("conan package_search: failed to parse upstream JSON: {}", e);
            serde_json::Map::new()
        }
    }
}

/// Parse an upstream Conan `time` string. Conan Center emits times with a
/// numeric `+0000` offset (e.g. `2025-12-09T12:51:39.337+0000`) which is NOT
/// strict RFC3339 (RFC3339 requires `Z` or `+00:00`), so try RFC3339 first and
/// fall back to the `%z` form. On any failure return `Utc::now()` so the row is
/// still surfaced (only its sort key is approximate).
fn parse_conan_time(t: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(t)
        .or_else(|_| chrono::DateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now())
}

/// Shared extraction of the `revisions: [{revision, time}]` array, returning
/// `(revision, created_at)` pairs. An entry without a string `revision` is
/// skipped; an absent/unparseable `time` falls back to `Utc::now()`.
fn parse_revisions_value(
    value: &serde_json::Value,
) -> Vec<(String, chrono::DateTime<chrono::Utc>)> {
    value
        .get("revisions")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let revision = item.get("revision").and_then(|v| v.as_str())?;
                    let created_at = item
                        .get("time")
                        .and_then(|v| v.as_str())
                        .map(parse_conan_time)
                        .unwrap_or_else(chrono::Utc::now);
                    Some((revision.to_string(), created_at))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A `.../latest` answer: the revision and the time to report for it.
#[derive(Debug, PartialEq, Eq)]
struct LatestRevision {
    revision: String,
    /// The revision's time as the source reported it (RFC 3339, or Conan
    /// Center's `+0000` form). `None` only when an upstream sent none.
    time: Option<String>,
}

impl LatestRevision {
    /// The `.../latest` JSON body. The time is the revision's own (#4335),
    /// never the time of the request, so repeated reads agree with each other
    /// and with the revision's entry in `/revisions`. Request time is only a
    /// last resort for an upstream that reported no time at all.
    fn into_response(self) -> Response {
        let json = serde_json::json!({
            "revision": self.revision,
            "time": self.time.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&json).unwrap()))
            .unwrap()
    }

    fn stored(revision: String, created_at: chrono::DateTime<chrono::Utc>) -> Self {
        Self {
            revision,
            time: Some(created_at.to_rfc3339()),
        }
    }
}

/// Parse an upstream Conan v2 `.../latest` response body. Shape:
/// `{"revision":"...","time":"..."}`; the upstream's `time` is passed through
/// unchanged (#4335). Returns `None` on a missing/unparseable body so a Remote
/// `/latest` falls through to 404 only when the upstream genuinely has nothing.
fn parse_latest_revision_json(bytes: &[u8]) -> Option<LatestRevision> {
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("conan latest: failed to parse upstream JSON: {}", e);
            return None;
        }
    };
    let revision = value.get("revision").and_then(|v| v.as_str())?.to_string();
    let time = value
        .get("time")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Some(LatestRevision { revision, time })
}

/// Parse an upstream Conan v2 files-list body `{"files":{"name":{}, ...}}` into
/// the list of file names. The shape is identical to what these handlers emit
/// via [`build_files_listing_json`], so parsing an upstream response = reading
/// the `.files` object keys. An empty/malformed upstream body yields an empty
/// `Vec` so the caller degrades to local-only rather than erroring.
fn parse_files_listing_json(bytes: &[u8]) -> Vec<String> {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(v) => v
            .get("files")
            .and_then(|f| f.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default(),
        Err(e) => {
            tracing::warn!("conan files_list: failed to parse upstream JSON: {}", e);
            Vec::new()
        }
    }
}

/// A Conan metadata query answered by a remote upstream (#3887).
///
/// * `Ok(Some(bytes))`: the upstream answered 2xx with a JSON body of the
///   expected shape (`shape_ok`).
/// * `Ok(None)`: the upstream answered 404, i.e. it does not hold the
///   reference. This is the ONLY outcome that means "absent".
/// * `Err(response)`: anything else. That is an upstream 5xx (folded to 503 by
///   `map_proxy_error`), a timeout / connect / TLS / upstream-credential
///   failure (502), or a 2xx body that is not the JSON shape Conan defines
///   (502). Callers must not turn this into a 404: a 404 tells a multi-remote
///   Conan client to try its NEXT remote, so reporting an outage as "not found"
///   would silently resolve the reference from a different, possibly
///   untrusted, remote (a dependency-confusion fail-open). Callers surface it
///   instead whenever their local cache contributed nothing.
async fn conan_upstream_json(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    upstream_path: &str,
    shape_ok: fn(&serde_json::Value) -> bool,
) -> Result<Option<Bytes>, Response> {
    match proxy_helpers::proxy_fetch_capped(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        upstream_path,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
    )
    .await
    {
        Ok((bytes, _ct)) => {
            let well_formed = serde_json::from_slice::<serde_json::Value>(&bytes)
                .map(|v| shape_ok(&v))
                .unwrap_or(false);
            if well_formed {
                Ok(Some(bytes))
            } else {
                tracing::warn!(
                    "conan: upstream of '{}' answered 2xx with a malformed body for '{}'",
                    repo_key,
                    upstream_path
                );
                Err(conan_bad_upstream_response())
            }
        }
        Err(resp) if resp.status() == StatusCode::NOT_FOUND => Ok(None),
        Err(resp) => {
            tracing::debug!(
                "conan: upstream of '{}' failed for '{}' with {}",
                repo_key,
                upstream_path,
                resp.status()
            );
            Err(resp)
        }
    }
}

/// 502 for a 2xx upstream body that is not the Conan JSON shape it should be.
fn conan_bad_upstream_response() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        "Upstream returned an invalid Conan response",
    )
        .into_response()
}

fn has_revisions_array(v: &serde_json::Value) -> bool {
    v.get("revisions").is_some_and(|r| r.is_array())
}

fn has_files_object(v: &serde_json::Value) -> bool {
    v.get("files").is_some_and(|f| f.is_object())
}

fn has_revision_string(v: &serde_json::Value) -> bool {
    v.get("revision").is_some_and(|r| r.is_string())
}

/// The answer to one Conan metadata query (a `.../latest` revision, or a
/// revisions or files listing), folded across the sources that contribute to
/// it: a repository's own rows, a Remote repository's upstream, and the
/// members of a virtual repository.
trait ConanAnswer: Default {
    /// Whether the source answered: a revision, or at least one listed entry.
    fn found(&self) -> bool;
    /// Whether no lower-priority source can change the answer. The first
    /// `.../latest` in priority order wins, while a listing merges every
    /// source.
    fn settled(&self) -> bool {
        false
    }
    /// Fold in the answer of a lower-priority source.
    fn absorb(&mut self, other: Self);
}

impl ConanAnswer for Option<LatestRevision> {
    fn found(&self) -> bool {
        self.is_some()
    }

    fn settled(&self) -> bool {
        self.is_some()
    }

    fn absorb(&mut self, other: Self) {
        if self.is_none() {
            *self = other;
        }
    }
}

/// An entry of a Conan listing. Merged listings keep the first entry per key.
trait ConanListed {
    fn listing_key(&self) -> &str;
}

impl ConanListed for String {
    fn listing_key(&self) -> &str {
        self
    }
}

impl<V: ConanListed> ConanAnswer for Vec<V> {
    fn found(&self) -> bool {
        !self.is_empty()
    }

    fn absorb(&mut self, other: Self) {
        let mut seen: std::collections::HashSet<String> =
            self.iter().map(|v| v.listing_key().to_owned()).collect();
        merge_unique_by(other, &mut seen, self, |v| v.listing_key().to_owned());
    }
}

/// The recipe name of a Conan reference (`name/version[@user/channel]`).
fn conan_reference_name(reference: &str) -> &str {
    reference.split('/').next().unwrap_or(reference)
}

/// Which of `names` are recipe names held by a hosted member in `members`
/// (#6500). A name a hosted member holds, in any version, belongs to the
/// hosted members: the Remote members of the same virtual repository do not
/// answer for it, so an upstream cannot add a version (say `acme/99.0` beside
/// the internal `acme/1.0`) that a version range would then resolve to. A row
/// still being uploaded counts: the name is claimed as soon as its upload
/// starts. `members` is the caller-authorized set (#3323), so a hosted member
/// the caller may not read claims nothing for that caller.
async fn hosted_recipe_names(
    db: &PgPool,
    members: &[crate::models::repository::Repository],
    names: &[&str],
) -> Result<std::collections::HashSet<String>, sqlx::Error> {
    let hosted: Vec<uuid::Uuid> = members
        .iter()
        .filter(|m| m.repo_type.is_hosted())
        .map(|m| m.id)
        .collect();
    if hosted.is_empty() || names.is_empty() {
        return Ok(Default::default());
    }
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let held: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT a.name
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1)
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND a.name = ANY($2)
        "#,
    )
    .bind(hosted)
    .bind(names)
    .fetch_all(db)
    .await?;
    Ok(held.into_iter().collect())
}

/// Whether the Remote members of a virtual repository are shut out for the
/// recipe `name` because a hosted member holds it ([`hosted_recipe_names`]).
/// No query is made when there is no Remote member to shut out.
async fn hosted_members_own_name(
    db: &PgPool,
    members: &[crate::models::repository::Repository],
    name: &str,
) -> Result<bool, Response> {
    if !members
        .iter()
        .any(|m| m.repo_type == RepositoryType::Remote)
    {
        return Ok(false);
    }
    Ok(!hosted_recipe_names(db, members, &[name])
        .await
        .map_err(map_db_err)?
        .is_empty())
}

/// Drop from a Remote member's search results every reference whose name a
/// hosted member holds ([`hosted_recipe_names`]).
async fn without_hosted_names(
    db: &PgPool,
    members: &[crate::models::repository::Repository],
    mut references: Vec<String>,
) -> Result<Vec<String>, Response> {
    let names: Vec<&str> = references.iter().map(|r| conan_reference_name(r)).collect();
    let held = hosted_recipe_names(db, members, &names)
        .await
        .map_err(map_db_err)?;
    if !held.is_empty() {
        references.retain(|r| !held.contains(conan_reference_name(r)));
    }
    Ok(references)
}

/// The file-download side of [`hosted_recipe_names`] (#6500): through a
/// virtual repository, a file of a recipe name that a hosted member holds is
/// served by the hosted members only, in priority order, and is a 404 when
/// none of them has it. Without this the download walk is plain priority
/// order, so a higher-priority Remote member could serve its upstream's bytes
/// for a revision a hosted member holds. `Ok(None)` for any other repository
/// or name: the caller keeps its untouched path.
async fn hosted_only_virtual_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    name: &str,
    upstream_path: &str,
    artifact_path: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    if repo.repo_type != RepositoryType::Virtual {
        return Ok(None);
    }
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
    if !hosted_members_own_name(&state.db, &members, name).await? {
        return Ok(None);
    }
    let hosted: Vec<_> = members
        .into_iter()
        .filter(|m| m.repo_type.is_hosted())
        .collect();
    let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo.id).await;
    let result = proxy_helpers::resolve_virtual_download_from_members(
        hosted,
        fallback,
        state.proxy_service.as_deref(),
        upstream_path,
        Some(ctx),
        |member_id, location| async move {
            proxy_helpers::local_fetch_by_path(
                &state.db,
                state,
                member_id,
                &location,
                artifact_path,
            )
            .await
        },
    )
    .await;
    Ok(Some(result.and_then(|found| {
        proxy_helpers::stream_fetch_result(found, "application/octet-stream", None)
    })))
}

/// Fold a Remote repository's upstream answer into `cached`, what its local
/// cache answered (#3887). The upstream is not asked when the cache settled
/// the query or when there is no upstream or proxy to ask. An upstream miss
/// answers `T::default()` and contributes nothing. An upstream failure is
/// surfaced only when the cache contributed nothing; with cached rows the
/// answer degrades to them.
async fn with_upstream_answer<'p, T, U, UF>(
    mut cached: T,
    proxy: Option<&'p crate::services::proxy_service::ProxyService>,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: Option<&str>,
    upstream: &U,
) -> Result<T, Response>
where
    T: ConanAnswer,
    U: Fn(&'p crate::services::proxy_service::ProxyService, uuid::Uuid, String, String) -> UF,
    UF: std::future::Future<Output = Result<T, Response>>,
{
    let (Some(proxy), Some(upstream_url)) = (proxy, upstream_url) else {
        return Ok(cached);
    };
    if cached.settled() {
        return Ok(cached);
    }
    // Boxed (#6270): an upstream fetch future held inline makes the handler
    // future large enough to overflow a debug-build test thread's stack.
    let outcome = Box::pin(upstream(
        proxy,
        repo_id,
        repo_key.to_owned(),
        upstream_url.to_owned(),
    ))
    .await;
    match outcome {
        Ok(answer) => cached.absorb(answer),
        Err(_) if cached.found() => {}
        Err(resp) => return Err(resp),
    }
    Ok(cached)
}

/// Answer one Conan metadata query for `repo`. `local` reads the rows one
/// repository stores (a hosted repository's uploads, or a Remote repository's
/// cache); `upstream` asks a Remote repository's upstream and answers
/// `T::default()` for an upstream 404 (see [`conan_upstream_json`]).
///
/// * A hosted repository answers from its own rows.
/// * A Remote repository answers from its cache, then its upstream
///   ([`with_upstream_answer`]).
/// * A virtual repository walks the members this caller may read (#3323) in
///   priority order, in two tiers (#6500). Hosted members answer first. Remote
///   members are asked only when no hosted member holds a recipe named `name`,
///   in any version ([`hosted_recipe_names`]), so a recipe uploaded to a
///   hosted member is never shadowed by, mixed with, or outranked by a newer
///   version of, a public recipe of the same name, whatever the members'
///   priorities. A query the hosted members cannot answer for a name they
///   hold is a miss, and no upstream is asked. Each Remote member answers as
///   a Remote repository does. One that fails is
///   passed over, and the first failure is the answer only when no member
///   found anything: a 404 would send a multi-remote Conan client on to its
///   next remote (#3887).
#[allow(clippy::too_many_arguments)]
async fn conan_metadata_answer<'p, T, L, LF, U, UF>(
    db: &PgPool,
    proxy: Option<&'p crate::services::proxy_service::ProxyService>,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    name: &str,
    local: L,
    upstream: U,
) -> Result<T, Response>
where
    T: ConanAnswer,
    L: Fn(uuid::Uuid) -> LF,
    LF: std::future::Future<Output = Result<T, sqlx::Error>>,
    U: Fn(&'p crate::services::proxy_service::ProxyService, uuid::Uuid, String, String) -> UF,
    UF: std::future::Future<Output = Result<T, Response>>,
{
    if repo.repo_type == RepositoryType::Remote {
        let cached = local(repo.id).await.map_err(map_db_err)?;
        let upstream_url = repo.upstream_url.as_deref();
        return with_upstream_answer(cached, proxy, repo.id, &repo.key, upstream_url, &upstream)
            .await;
    }
    if repo.repo_type != RepositoryType::Virtual {
        return local(repo.id).await.map_err(map_db_err);
    }

    // Caller-authorized member walk (#3323): recipe references, revisions,
    // package ids and file names are content, so a member this caller may
    // not read directly contributes none of them.
    let members = proxy_helpers::authorized_virtual_members(db, auth, repo.id).await?;
    let mut answer = T::default();
    for member in members.iter().filter(|m| m.repo_type.is_hosted()) {
        answer.absorb(local(member.id).await.map_err(map_db_err)?);
        if answer.settled() {
            return Ok(answer);
        }
    }
    if answer.found() || hosted_members_own_name(db, &members, name).await? {
        return Ok(answer);
    }

    let mut upstream_err: Option<Response> = None;
    for member in members
        .iter()
        .filter(|m| m.repo_type == RepositoryType::Remote)
    {
        let cached = local(member.id).await.map_err(map_db_err)?;
        let upstream_url = member.upstream_url.as_deref();
        match with_upstream_answer(
            cached,
            proxy,
            member.id,
            &member.key,
            upstream_url,
            &upstream,
        )
        .await
        {
            Ok(member_answer) => answer.absorb(member_answer),
            Err(resp) => {
                upstream_err.get_or_insert(resp);
            }
        }
        if answer.settled() {
            break;
        }
    }
    match upstream_err {
        Some(resp) if !answer.found() => Err(resp),
        _ => Ok(answer),
    }
}

/// Forward a recipe-revisions list query to a remote upstream and parse the
/// `revisions` array. See [`conan_upstream_json`] for the outcome contract.
#[allow(clippy::too_many_arguments)]
async fn recipe_revisions_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
) -> Result<Option<Vec<RecipeRevisionRow>>, Response> {
    let upstream_path = format!(
        "v2/conans/{}/{}/{}/{}/revisions",
        name, version, user, channel
    );
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        has_revisions_array,
    )
    .await?;
    Ok(body.map(|b| parse_recipe_revisions_json(&b)))
}

/// Forward a recipe files-list query to a remote upstream and parse the `files`
/// object keys. See [`conan_upstream_json`] for the outcome contract.
#[allow(clippy::too_many_arguments)]
async fn recipe_files_list_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
) -> Result<Option<Vec<String>>, Response> {
    let upstream_path = format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/files",
        name, version, user, channel, revision
    );
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        has_files_object,
    )
    .await?;
    Ok(body.map(|b| parse_files_listing_json(&b)))
}

/// Forward a package-search query for a recipe revision to a remote upstream
/// and parse the returned package map (#2058). Applies the repository's
/// configured upstream credentials via [`proxy_helpers::proxy_fetch_capped`]
/// (which loads them by `repo_id`), so an authenticated upstream registry is
/// queried with the stored basic/bearer auth. `Ok(Some(map))`, even an empty
/// one, proves the recipe revision exists upstream without binaries. A
/// non-object 2xx body is an upstream error, the same as a malformed `/files`
/// body. See [`conan_upstream_json`] for the outcome contract.
#[allow(clippy::too_many_arguments)]
async fn package_search_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>, Response> {
    let upstream_path = format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/search",
        name, version, user, channel, revision
    );
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        serde_json::Value::is_object,
    )
    .await?;
    Ok(body.map(|b| parse_package_search_json(&b)))
}

/// Forward a recipe `/latest` query to a remote upstream. `Ok(None)` only when
/// the upstream answered 404. An outage is an `Err` that the caller surfaces
/// instead of a 404 (#3887). See [`conan_upstream_json`].
#[allow(clippy::too_many_arguments)]
async fn recipe_latest_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
) -> Result<Option<LatestRevision>, Response> {
    let upstream_path = format!("v2/conans/{}/{}/{}/{}/latest", name, version, user, channel);
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        has_revision_string,
    )
    .await?;
    Ok(body.and_then(|b| parse_latest_revision_json(&b)))
}

/// Forward a package-revisions list query to a remote upstream and parse the
/// `revisions` array. See [`conan_upstream_json`] for the outcome contract.
#[allow(clippy::too_many_arguments)]
async fn package_revisions_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
) -> Result<Option<Vec<PackageRevisionRow>>, Response> {
    let upstream_path = format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/revisions",
        name, version, user, channel, revision, package_id
    );
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        has_revisions_array,
    )
    .await?;
    Ok(body.map(|b| parse_package_revisions_json(&b)))
}

/// Forward a package files-list query to a remote upstream and parse the `files`
/// object keys. See [`conan_upstream_json`] for the outcome contract.
#[allow(clippy::too_many_arguments)]
async fn package_files_list_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: &str,
) -> Result<Option<Vec<String>>, Response> {
    let upstream_path = format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files",
        name, version, user, channel, revision, package_id, pkg_revision
    );
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        has_files_object,
    )
    .await?;
    Ok(body.map(|b| parse_files_listing_json(&b)))
}

/// Forward a package `/latest` query to a remote upstream. Same outcome
/// contract as [`recipe_latest_from_remote`].
#[allow(clippy::too_many_arguments)]
async fn package_latest_from_remote(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
) -> Result<Option<LatestRevision>, Response> {
    let upstream_path = format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/latest",
        name, version, user, channel, revision, package_id
    );
    let body = conan_upstream_json(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        has_revision_string,
    )
    .await?;
    Ok(body.and_then(|b| parse_latest_revision_json(&b)))
}

async fn search(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    Query(query): Query<SearchQuery>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    let pattern = query.q.unwrap_or_else(|| "*".to_string());

    // Convert glob-like pattern to SQL LIKE pattern.
    let like_pattern = conan_glob_to_like(&pattern);

    // Aggregate using a deduped Vec so order is preserved across members.
    let mut seen = std::collections::HashSet::<String>::new();
    let mut results: Vec<String> = Vec::new();
    let push = |refs: Vec<String>, seen: &mut _, sink: &mut Vec<String>| {
        merge_unique_by(refs, seen, sink, |r| r.clone());
    };

    if repo.repo_type == RepositoryType::Virtual {
        // Walk virtual members in priority order. Hosted members are queried
        // directly; remote members are forwarded to their upstream. Each
        // member's results are merged and deduped, without a Remote member's
        // references to a name that a hosted member holds.
        // Caller-authorized member walk (#3323): recipe references, revisions,
        // package ids and file names are content, so a member this caller may
        // not read directly contributes none of them.
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        for member in &members {
            if member.repo_type.is_hosted() {
                let local = search_recipes_for_repo(&state.db, member.id, &like_pattern)
                    .await
                    .map_err(map_db_err)?;
                push(local, &mut seen, &mut results);
            } else if member.repo_type == RepositoryType::Remote {
                if let (Some(upstream_url), Some(proxy)) = (
                    member.upstream_url.as_deref(),
                    state.proxy_service.as_deref(),
                ) {
                    let remote = search_recipes_from_remote(
                        proxy,
                        member.id,
                        &member.key,
                        upstream_url,
                        &pattern,
                    )
                    .await;
                    // A name a hosted member holds is listed from the hosted
                    // members only (#6500).
                    let remote = without_hosted_names(&state.db, &members, remote).await?;
                    push(remote, &mut seen, &mut results);
                }
            }
        }
    } else if repo.repo_type == RepositoryType::Remote {
        // Local cache first, then forward upstream and merge any remote hits.
        let local = search_recipes_for_repo(&state.db, repo.id, &like_pattern)
            .await
            .map_err(map_db_err)?;
        push(local, &mut seen, &mut results);
        if let (Some(upstream_url), Some(proxy)) =
            (repo.upstream_url.as_deref(), state.proxy_service.as_deref())
        {
            let remote =
                search_recipes_from_remote(proxy, repo.id, &repo_key, upstream_url, &pattern).await;
            push(remote, &mut seen, &mut results);
        }
    } else {
        let local = search_recipes_for_repo(&state.db, repo.id, &like_pattern)
            .await
            .map_err(map_db_err)?;
        push(local, &mut seen, &mut results);
    }

    let json = serde_json::json!({ "results": results });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/latest
// ---------------------------------------------------------------------------

/// Look up the latest recipe revision for a single repository.
///
/// Pure helper extracted from [`recipe_latest`] so the per-repo query can be
/// reused both for the non-virtual fast path and for virtual fan-out across
/// member repositories. Returns `Ok(None)` when the repository has no
/// matching recipe rows.
/// The newest recipe revision a repository holds, with its stored time: the
/// first entry of [`recipe_revisions_for_repo`], so `/latest` and `/revisions`
/// can never disagree about a revision's time (#4335).
async fn latest_recipe_revision_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
) -> Result<Option<LatestRevision>, sqlx::Error> {
    Ok(
        recipe_revisions_for_repo(db, repository_id, name, version, user, channel)
            .await?
            .into_iter()
            .next()
            .map(|r| LatestRevision::stored(r.revision, r.created_at)),
    )
}

async fn recipe_latest(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel)): Path<(String, String, String, String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // Find the latest recipe revision by looking at the most recently created
    // artifact with a revision in its metadata. Must filter by user/channel so
    // revisions uploaded under one namespace (e.g. myuser/stable) do not leak
    // into the latest response for another (e.g. _/_).
    //
    // A Remote repository answers from its cache, then its upstream `/latest`;
    // a virtual one from the first member in priority order that has a
    // revision, hosted members first (#6500). An upstream outage surfaces as
    // its 5xx rather than a 404 (#3887), so a multi-remote client does not
    // silently fall through to its next remote.
    let db = &state.db;
    let (n, v, u, c) = (
        name.as_str(),
        version.as_str(),
        user.as_str(),
        channel.as_str(),
    );
    let revision: Option<LatestRevision> = conan_metadata_answer(
        db,
        state.proxy_service.as_deref(),
        auth.as_ref(),
        &repo,
        n,
        move |id| latest_recipe_revision_for_repo(db, id, n, v, u, c),
        move |proxy, id, key, url| async move {
            recipe_latest_from_remote(proxy, id, &key, &url, n, v, u, c).await
        },
    )
    .await?;
    let revision =
        revision.ok_or_else(|| (StatusCode::NOT_FOUND, "No revisions found").into_response())?;

    Ok(revision.into_response())
}

// ---------------------------------------------------------------------------
// GET /conan/{repo_key}/v2/conans/{name}/{version}/{user}/{channel}/revisions
// ---------------------------------------------------------------------------

/// Row shape for the revisions query, factored so the per-repo helper can be
/// reused for both the non-virtual fast path and virtual fan-out.
struct RecipeRevisionRow {
    revision: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl ConanListed for RecipeRevisionRow {
    fn listing_key(&self) -> &str {
        &self.revision
    }
}

async fn recipe_revisions_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
) -> Result<Vec<RecipeRevisionRow>, sqlx::Error> {
    // Newest first; revisions stored at the same instant are ordered by
    // their newest row id, so `/latest` (the first entry, #4335) is
    // deterministic.
    // A revision still being uploaded (`pending`, #4329) is not listed.
    let rows: Vec<(String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        r#"
        SELECT am.metadata->>'revision' AS revision,
               MAX(a.created_at) AS created_at
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'pending' IS NULL
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' IS NOT NULL
        GROUP BY am.metadata->>'revision'
        ORDER BY created_at DESC, MAX(a.id::text) DESC
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(normalize_user(user))
    .bind(normalize_channel(channel))
    .fetch_all(db)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(revision, created_at)| RecipeRevisionRow {
            revision,
            created_at,
        })
        .collect())
}

async fn recipe_revisions(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel)): Path<(String, String, String, String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // Must filter by user/channel so revisions uploaded under one namespace
    // (e.g. myuser/stable) do not appear in the revisions list for a different
    // namespace (e.g. _/_).
    //
    // A Remote repository merges its cache with its upstream's revisions; a
    // virtual one merges the revisions of its hosted members, or, when none
    // holds the recipe, of its Remote members (#6500). Deduped by revision id
    // and ordered newest first.
    let db = &state.db;
    let (n, v, u, c) = (
        name.as_str(),
        version.as_str(),
        user.as_str(),
        channel.as_str(),
    );
    let mut rows: Vec<RecipeRevisionRow> = conan_metadata_answer(
        db,
        state.proxy_service.as_deref(),
        auth.as_ref(),
        &repo,
        n,
        move |id| recipe_revisions_for_repo(db, id, n, v, u, c),
        move |proxy, id, key, url| async move {
            recipe_revisions_from_remote(proxy, id, &key, &url, n, v, u, c)
                .await
                .map(Option::unwrap_or_default)
        },
    )
    .await?;
    rows.sort_by_key(|r| std::cmp::Reverse(r.created_at));

    // No revision anywhere this caller may read: the recipe does not exist
    // here, which conan_server answers with 404 so the client tries its next
    // remote (#3887).
    if rows.is_empty() {
        return Err(conan_recipe_not_found(
            &name, &version, &user, &channel, None,
        ));
    }

    let revisions: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "revision": r.revision,
                "time": r.created_at.to_rfc3339()
            })
        })
        .collect();

    let json = serde_json::json!({
        "revisions": revisions
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET .../revisions/{rev}/search — Package search for a recipe revision (#2058)
// ---------------------------------------------------------------------------

/// Distinct package IDs stored locally for a given recipe revision.
///
/// Backs the hosted arm of [`recipe_package_search`]: Conan 2's `download`
/// enumerates a recipe revision's packages through the `/search` endpoint, so
/// we surface every `packageId` we hold for the (name, version, user, channel,
/// recipe-revision) tuple.
async fn package_ids_for_recipe_revision(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
) -> Result<Vec<String>, sqlx::Error> {
    // A package revision still being uploaded (`pending`, #4329) does not
    // make its package id appear.
    sqlx::query_scalar::<_, String>(
        r#"
        SELECT DISTINCT am.metadata->>'packageId'
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'pending' IS NULL
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' = $6
          AND am.metadata->>'type' = 'package'
          AND am.metadata->>'packageId' IS NOT NULL
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(normalize_user(user))
    .bind(normalize_channel(channel))
    .bind(revision)
    .fetch_all(db)
    .await
}

/// Whether the repository holds any artifact of the given recipe revision
/// (recipe files or binaries). Backs the not-found decision of
/// [`recipe_package_search`] (#3887): a revision that exists but has no
/// binaries answers `200 {}`, one that does not exist answers 404, matching
/// conan_server's `search_packages`.
#[allow(clippy::too_many_arguments)]
async fn recipe_revision_exists_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM artifacts a
            JOIN artifact_metadata am ON am.artifact_id = a.id
            WHERE a.repository_id = $1
              AND a.is_deleted = false
              AND am.format = 'conan'
              AND am.metadata->>'pending' IS NULL
              AND a.name = $2
              AND a.version = $3
              AND am.metadata->>'user' = $4
              AND am.metadata->>'channel' = $5
              AND am.metadata->>'revision' = $6
        )
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(normalize_user(user))
    .bind(normalize_channel(channel))
    .bind(revision)
    .fetch_one(db)
    .await
}

/// The newest stored `conaninfo.txt` of one package id, with the quarantine
/// fields the download decision needs.
#[derive(sqlx::FromRow)]
struct ConanInfoRow {
    package_id: String,
    artifact_id: uuid::Uuid,
    storage_key: String,
    quarantine_status: Option<String>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
}

/// The newest stored `conaninfo.txt` of each package id of a recipe revision.
/// Backs the configuration in [`hosted_package_search`] (#4334).
#[allow(clippy::too_many_arguments)]
async fn conaninfo_rows_for_recipe_revision(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
) -> Result<Vec<ConanInfoRow>, sqlx::Error> {
    sqlx::query_as::<_, ConanInfoRow>(
        r#"
        SELECT DISTINCT ON (am.metadata->>'packageId')
               am.metadata->>'packageId' AS package_id, a.id AS artifact_id,
               a.storage_key, a.quarantine_status, a.quarantine_until
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' = $6
          AND am.metadata->>'type' = 'package'
          AND am.metadata->>'file' = 'conaninfo.txt'
          AND am.metadata->>'pending' IS NULL
          AND am.metadata->>'packageId' IS NOT NULL
        ORDER BY am.metadata->>'packageId', a.created_at DESC, a.id DESC
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(normalize_user(user))
    .bind(normalize_channel(channel))
    .bind(revision)
    .fetch_all(db)
    .await
}

/// A hosted repository's contribution to [`recipe_package_search`]: each
/// package id it stores for the recipe revision mapped to its configuration,
/// and whether it holds that revision at all (only queried when there are no
/// ids, since ids imply it).
///
/// The configuration is conan_server's shape, `{"content": "<conaninfo.txt>"}`,
/// which the Conan 2 client parses with `load_binary_info` to filter on
/// settings and options (`conan list -p "os=Linux"`, `conan download -p ...`).
/// An empty object here made every such filter match nothing (#4334).
/// `list_only` (the client's own flag, for callers that only want the ids)
/// skips reading the files. A `conaninfo.txt` that cannot be read, or whose own
/// download is refused (a hold, a rejection, the scan policy), leaves that id's
/// object empty rather than failing the search.
#[allow(clippy::too_many_arguments)]
async fn hosted_package_search(
    state: &SharedState,
    repository_id: uuid::Uuid,
    location: &crate::storage::StorageLocation,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    list_only: bool,
) -> Result<(serde_json::Map<String, serde_json::Value>, bool), Response> {
    let db = &state.db;
    let ids =
        package_ids_for_recipe_revision(db, repository_id, name, version, user, channel, revision)
            .await
            .map_err(map_db_err)?;
    let mut packages: serde_json::Map<String, serde_json::Value> = ids
        .into_iter()
        .map(|id| (id, serde_json::Value::Object(serde_json::Map::new())))
        .collect();
    if packages.is_empty() {
        let exists = recipe_revision_exists_for_repo(
            db,
            repository_id,
            name,
            version,
            user,
            channel,
            revision,
        )
        .await
        .map_err(map_db_err)?;
        return Ok((packages, exists));
    }
    if list_only {
        return Ok((packages, true));
    }

    let rows = conaninfo_rows_for_recipe_revision(
        db,
        repository_id,
        name,
        version,
        user,
        channel,
        revision,
    )
    .await
    .map_err(map_db_err)?;
    let storage = state
        .storage_for_repo(location)
        .map_err(|e| e.into_response())?;
    // Stored file content, so the decision is the file route's own, uncached.
    let candidates: Vec<crate::services::quarantine_service::ListingCandidate<'_>> = rows
        .iter()
        .map(|r| crate::services::quarantine_service::ListingCandidate {
            artifact_id: r.artifact_id,
            quarantine_status: r.quarantine_status.as_deref(),
            quarantine_until: r.quarantine_until,
        })
        .collect();
    let refused =
        crate::services::quarantine_service::listing_refusals_fresh(db, repository_id, &candidates)
            .await
            .map_err(|e| e.into_response())?;
    for row in &rows {
        if refused.contains(&row.artifact_id) {
            continue;
        }
        let package_id = &row.package_id;
        let Some(entry) = packages.get_mut(package_id) else {
            continue;
        };
        match storage.get(&row.storage_key).await {
            Ok(bytes) => {
                *entry = serde_json::json!({
                    "content": String::from_utf8_lossy(&bytes),
                });
            }
            Err(e) => tracing::warn!(
                "conan package search: cannot read conaninfo.txt of {}: {}",
                package_id,
                e
            ),
        }
    }
    Ok((packages, true))
}

/// `?list_only=` on a package search: Conan sends `True` / `False`.
#[derive(serde::Deserialize, Default)]
struct PackageSearchQuery {
    list_only: Option<String>,
}

impl PackageSearchQuery {
    fn list_only(&self) -> bool {
        self.list_only
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    }
}

/// Fold one upstream package-search outcome into [`recipe_package_search`]'s
/// running state: a 2xx map proves the recipe revision exists and contributes
/// its packages, a 404 contributes nothing, and the first upstream failure is
/// kept so it can be surfaced if no source found the revision (#3887).
fn absorb_remote_search(
    outcome: Result<Option<serde_json::Map<String, serde_json::Value>>, Response>,
    packages: &mut serde_json::Map<String, serde_json::Value>,
    recipe_found: &mut bool,
    upstream_err: &mut Option<Response>,
) {
    match outcome {
        Ok(Some(remote)) => {
            *recipe_found = true;
            packages.extend(remote);
        }
        Ok(None) => {}
        Err(resp) => {
            upstream_err.get_or_insert(resp);
        }
    }
}

async fn recipe_package_search(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    query: Option<Query<PackageSearchQuery>>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;
    let list_only = query.map(|Query(q)| q).unwrap_or_default().list_only();

    // Package ID -> configuration map. Hosted rows contribute their stored
    // `conaninfo.txt` (#4334); a remote upstream contributes its own answer and
    // takes precedence for shared IDs.
    let mut packages = serde_json::Map::new();
    // Whether ANY consulted source holds the recipe revision. conan_server's
    // `search_packages` answers 404 for a missing recipe revision and `200 {}`
    // for one without binaries; an empty map alone cannot tell them apart
    // (#3887).
    let mut recipe_found = false;
    // First upstream failure (not a 404) from any consulted remote. Surfaced
    // instead of the 404 when nothing found the revision, so an outage is not
    // reported as "absent" (#3887).
    let mut upstream_err: Option<Response> = None;
    let add_local = |packages: &mut serde_json::Map<String, serde_json::Value>,
                     local: serde_json::Map<String, serde_json::Value>| {
        for (id, info) in local {
            packages.entry(id).or_insert(info);
        }
    };

    if repo.repo_type == RepositoryType::Virtual {
        // Caller-authorized member walk (#3323): recipe references, revisions,
        // package ids and file names are content, so a member this caller may
        // not read directly contributes none of them.
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        // A name a hosted member holds gets its binaries from the hosted
        // members only (#6500).
        let hosted_only = hosted_members_own_name(&state.db, &members, &name).await?;
        for member in &members {
            if member.repo_type.is_hosted() {
                let location = proxy_helpers::repo_info_from_member(member).storage_location();
                let (ids, exists) = hosted_package_search(
                    &state, member.id, &location, &name, &version, &user, &channel, &revision,
                    list_only,
                )
                .await?;
                recipe_found |= exists;
                add_local(&mut packages, ids);
            } else if member.repo_type == RepositoryType::Remote && !hosted_only {
                if let (Some(upstream_url), Some(proxy)) = (
                    member.upstream_url.as_deref(),
                    state.proxy_service.as_deref(),
                ) {
                    let outcome = package_search_from_remote(
                        proxy,
                        member.id,
                        &member.key,
                        upstream_url,
                        &name,
                        &version,
                        &user,
                        &channel,
                        &revision,
                    )
                    .await;
                    absorb_remote_search(
                        outcome,
                        &mut packages,
                        &mut recipe_found,
                        &mut upstream_err,
                    );
                }
            }
        }
    } else {
        let (ids, exists) = hosted_package_search(
            &state,
            repo.id,
            &repo.storage_location(),
            &name,
            &version,
            &user,
            &channel,
            &revision,
            list_only,
        )
        .await?;
        recipe_found = exists;
        add_local(&mut packages, ids);
        if repo.repo_type == RepositoryType::Remote {
            if let (Some(upstream_url), Some(proxy)) =
                (repo.upstream_url.as_deref(), state.proxy_service.as_deref())
            {
                let outcome = package_search_from_remote(
                    proxy,
                    repo.id,
                    &repo_key,
                    upstream_url,
                    &name,
                    &version,
                    &user,
                    &channel,
                    &revision,
                )
                .await;
                absorb_remote_search(outcome, &mut packages, &mut recipe_found, &mut upstream_err);
            }
        }
    }

    if !recipe_found {
        if let Some(resp) = upstream_err {
            return Err(resp);
        }
        return Err(conan_recipe_not_found(
            &name,
            &version,
            &user,
            &channel,
            Some(&revision),
        ));
    }

    let json = serde_json::Value::Object(packages);
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET  .../revisions/{rev}/files — List recipe files
// ---------------------------------------------------------------------------

async fn recipe_files_list_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
) -> Result<Vec<String>, sqlx::Error> {
    // A revision still being uploaded (`pending`, #4329) has no files yet.
    sqlx::query_scalar::<_, String>(
        r#"
        SELECT am.metadata->>'file'
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'pending' IS NULL
          AND am.metadata->>'type' = 'recipe'
          AND am.metadata->>'file' IS NOT NULL
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' = $6
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(normalize_user(user))
    .bind(normalize_channel(channel))
    .bind(revision)
    .fetch_all(db)
    .await
}

async fn recipe_files_list(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // A Remote repository merges its cache with its upstream's listing; a
    // virtual one merges the listings of its hosted members, or, when none
    // holds the revision, of its Remote members (#6500). Deduped by name;
    // upstream auth is inherited via proxy_fetch_capped.
    let db = &state.db;
    let (n, v, u, c, rrev) = (
        name.as_str(),
        version.as_str(),
        user.as_str(),
        channel.as_str(),
        revision.as_str(),
    );
    let filenames: Vec<String> = conan_metadata_answer(
        db,
        state.proxy_service.as_deref(),
        auth.as_ref(),
        &repo,
        n,
        move |id| recipe_files_list_for_repo(db, id, n, v, u, c, rrev),
        move |proxy, id, key, url| async move {
            recipe_files_list_from_remote(proxy, id, &key, &url, n, v, u, c, rrev)
                .await
                .map(Option::unwrap_or_default)
        },
    )
    .await?;

    // A stored recipe revision always carries at least `conanfile.py` and
    // `conanmanifest.txt`, so an empty listing means the revision does not
    // exist here (#3887). conan_server answers 404; a `200 {"files":{}}` makes
    // the client stop at this remote with "no conanfile" instead of falling
    // through to the next one.
    if filenames.is_empty() {
        return Err(conan_recipe_not_found(
            &name,
            &version,
            &user,
            &channel,
            Some(&revision),
        ));
    }

    Ok(files_listing_response(filenames))
}

// ---------------------------------------------------------------------------
// GET  .../revisions/{rev}/files/{path} — Download recipe file
// ---------------------------------------------------------------------------

async fn recipe_file_download(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision, file_path)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    let artifact_path =
        recipe_artifact_path(&name, &version, &user, &channel, &revision, &file_path);

    // Look up artifact
    let artifact = sqlx::query!(
        r#"
        SELECT id, size_bytes, checksum_sha256, storage_key
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path = $2
        LIMIT 1
        "#,
        repo.id,
        artifact_path,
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
    .ok_or_else(|| (StatusCode::NOT_FOUND, "File not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // #4108: a recipe archive (`conan_export.tgz`,
            // `conan_sources.tgz`) through a scanning Remote or Virtual goes
            // through the inline scan-and-block gate.
            let scan_path =
                build_recipe_upstream_path(&name, &version, &user, &channel, &revision, &file_path);
            if let Some(served) = hosted_only_virtual_download(
                &state,
                auth.as_ref(),
                &repo,
                &name,
                &scan_path,
                &artifact_path,
                &ctx,
            )
            .await?
            {
                return served;
            }
            if let Some(served) = serve_scanned_conan_file_download(
                &state,
                auth.as_ref(),
                &repo,
                &scan_path,
                &artifact_path,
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
                    let upstream_path = build_recipe_upstream_path(
                        &name, &version, &user, &channel, &revision, &file_path,
                    );
                    // #1608 Phase 4: stream the recipe file body (may be a
                    // large conan_export.tgz / conan_sources.tgz) straight to
                    // the client while teeing to the proxy cache, instead of
                    // buffering the whole artifact in memory. Tees via the
                    // merged coordinator so concurrent cold-misses collapse to
                    // a single upstream fetch (#1609). octet-stream default
                    // matches the buffered handler's prior fallback.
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
                let upstream_path = build_recipe_upstream_path(
                    &name, &version, &user, &channel, &revision, &file_path,
                );
                let vpath = artifact_path.clone();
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
                        let vpath = vpath.clone();
                        async move {
                            proxy_helpers::local_fetch_by_path(
                                &db, &state, member_id, &location, &vpath,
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

    serve_stored_conan_file(
        &state,
        &repo,
        storage.as_ref(),
        StoredConanFile {
            artifact_id: artifact.id,
            storage_key: &artifact.storage_key,
            size_bytes: artifact.size_bytes,
            checksum_sha256: &artifact.checksum_sha256,
            file_path: &file_path,
            reference: (&name, &version),
        },
        &ctx,
    )
    .await
}

// ---------------------------------------------------------------------------
// Streaming a hosted file in and out (#5364)
// ---------------------------------------------------------------------------

/// The largest `conanmanifest.txt` read into memory for the revision
/// admission (#4329, #5364). A manifest lists one `path: md5` line per file of
/// the revision, so even a recipe with tens of thousands of exported files
/// stays far below this; every other Conan file is never held on the heap.
const CONAN_MANIFEST_MAX_BYTES: i64 = 16 * 1024 * 1024;

/// A stored Conan file a download route is about to serve.
struct StoredConanFile<'a> {
    artifact_id: uuid::Uuid,
    storage_key: &'a str,
    size_bytes: i64,
    checksum_sha256: &'a str,
    file_path: &'a str,
    /// `(name, version)` of the recipe, for the scan gate's identity.
    reference: (&'a str, &'a str),
}

/// Serve a stored Conan file as a stream (#5364).
///
/// `conan_package.tgz` files are often hundreds of MB, and this read the
/// whole object into memory before the response started, so a burst of
/// parallel `conan install` jobs got the backend OOMKilled. The body is now
/// the storage backend's own stream. A scannable file of a Remote that scans
/// on proxy still goes through the #4514 gate ([`proxy_helpers::open_stored_row`],
/// which reads it into memory up to the scan cap, exactly as before); every
/// other file streams.
async fn serve_stored_conan_file(
    state: &SharedState,
    repo: &RepoInfo,
    storage: &dyn crate::storage::StorageBackend,
    file: StoredConanFile<'_>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let ct = content_type_for_conan_file(file.file_path);
    let opened = if conan_file_serve_key(file.file_path).scannable {
        let filename = file.file_path.rsplit('/').next().unwrap_or(file.file_path);
        let (name, version) = file.reference;
        proxy_helpers::open_stored_row(
            state,
            storage,
            &proxy_helpers::StoredRow {
                repo,
                filename,
                artifact_id: file.artifact_id,
                storage_key: file.storage_key,
                size_bytes: file.size_bytes,
                is_head: ctx.is_head,
            },
            ConanArchive {
                reference: Some((name.to_string(), version.to_string())),
            },
        )
        .await?
    } else {
        let body = storage
            .get_stream(file.storage_key)
            .await
            .map_err(map_storage_err)?;
        proxy_helpers::StoredRowBody {
            body: proxy_helpers::verify_opened_row(
                &state.db,
                repo,
                file.artifact_id,
                ctx.is_head,
                body,
            )
            .await?,
            scan: None,
        }
    };

    crate::services::artifact_service::record_download(&state.db, file.artifact_id, ctx).await;

    Ok(proxy_helpers::StoredRowBody::stamp(
        opened.scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, ct)
            .header(CONTENT_LENGTH, file.size_bytes.to_string())
            .header("X-Checksum-SHA256", file.checksum_sha256)
            .body(Body::from_stream(opened.body))
            .unwrap(),
    ))
}

/// A Conan file upload spooled off the heap (#5364): to local scratch, or to
/// a staging object on the repository's own backend, with its SHA-256
/// computed over exactly the bytes staged. Those bytes are what
/// [`proxy_helpers::put_staged_body`] later writes to the file's key, so the
/// checksum recorded on the row always describes the stored object, and
/// nothing reaches the final key before the upload's checks pass.
struct StagedConanFile {
    staged: super::repositories::GenericStagedBody,
    digests: crate::services::artifact_service::ContentDigests,
    /// The bytes of a `conanmanifest.txt`, which the revision admission
    /// parses (#4329); `None` for every other file.
    manifest: Option<Bytes>,
}

impl StagedConanFile {
    fn size_bytes(&self) -> i64 {
        self.staged.size_bytes()
    }

    /// The body the revision admission reads: the manifest's bytes, or
    /// nothing for any other file (the admission only parses the manifest).
    fn admission_body(&self) -> &[u8] {
        self.manifest.as_deref().unwrap_or_default()
    }
}

/// Stage a Conan file upload's body (#5364). It used to arrive through the
/// buffered `UploadBody` extractor, so every upload held the whole file on
/// the heap, however large the package archive.
async fn stage_conan_file(
    state: &SharedState,
    repo: &RepoInfo,
    headers: &HeaderMap,
    file_path: &str,
    body: Body,
) -> Result<StagedConanFile, Response> {
    let (staged, digests) = super::repositories::GenericStagedBody::stage_for_repo(
        state,
        repo,
        body.into_data_stream(),
    )
    .await?;
    // A body shorter (or longer) than its `Content-Length` is refused as
    // incomplete (408) and never stored, as the buffered extractor refused it.
    if let Some(expected) = super::upload_body::declared_content_length(headers) {
        let received = staged.size_bytes().max(0) as u64;
        if received != expected {
            return Err(super::upload_body::UploadBodyError::Incomplete {
                received,
                expected: Some(expected),
            }
            .into_response());
        }
    }
    let manifest = if file_path.trim_start_matches('/') == CONAN_MANIFEST_FILE {
        if staged.size_bytes() > CONAN_MANIFEST_MAX_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "{CONAN_MANIFEST_FILE} exceeds the maximum of {CONAN_MANIFEST_MAX_BYTES} bytes"
                ),
            )
                .into_response());
        }
        let storage = state
            .storage_for_repo(&repo.storage_location())
            .map_err(|e| e.into_response())?;
        Some(
            staged
                .read_all(storage.as_ref())
                .await
                .map_err(map_storage_err)?,
        )
    } else {
        None
    };
    Ok(StagedConanFile {
        staged,
        digests,
        manifest,
    })
}

/// Write a staged Conan file to `storage_key` (#5364), with the quota
/// preflight and cross-repository write guard the buffered write ran.
async fn put_staged_conan_file(
    state: &SharedState,
    repo: &RepoInfo,
    artifact_path: &str,
    storage_key: &str,
    file: StagedConanFile,
) -> Result<(), Response> {
    proxy_helpers::put_staged_body(
        state,
        repo,
        super::publish_quota::PublishAt::Path(artifact_path),
        storage_key,
        file.staged,
        &file.digests,
    )
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// PUT  .../revisions/{rev}/files/{path} — Upload recipe file
// ---------------------------------------------------------------------------

async fn recipe_file_upload(
    State(state): State<SharedState>,
    auth: Option<Extension<Option<AuthExtension>>>,
    Path((repo_key, name, version, user, channel, revision, file_path)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    // Reject path segments that exceed the filesystem NAME_MAX before any
    // DB, auth, or storage-backend call, so deeply-nested or fuzzing-style
    // payloads surface as a 414 instead of a low-level 500 (issue #990).
    // Path-shape is independent of authn/authz so it is safe (and useful
    // for monitoring) to fail it first.
    validate_conan_segments(&[
        ("name", &name),
        ("version", &version),
        ("user", &user),
        ("channel", &channel),
        ("revision", &revision),
        ("file_path", &file_path),
    ])?;

    // Validate the repo BEFORE checking auth, so an upload to a non-existent
    // repo returns 404 instead of 500 (issue #990). The repo-visibility
    // middleware skips the auth-extension insertion when the repo key is
    // unknown, so a strict `Extension<Option<AuthExtension>>` extractor
    // would surface a 500 here. Accepting the extension as `Option<...>`
    // lets us run the resolve-then-auth-then-validate sequence cleanly.
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;
    let auth_ext = auth.and_then(|Extension(a)| a);
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth_ext, "conan", "write:artifacts")?.user_id;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    let artifact_path =
        recipe_artifact_path(&name, &version, &user, &channel, &revision, &file_path);
    // Repo-scoped on a shared cloud namespace (#4694), so the guard below only
    // ever refuses a key another repository could own on the legacy flat
    // scheme (`STORAGE_KEY_SCHEME=flat`).
    let storage_key = conan_storage_key(
        crate::storage::StorageKeyScheme::from_env(),
        &repo.storage_backend,
        repo.id,
        &recipe_storage_path(&name, &version, &user, &channel, &revision, &file_path),
    );

    // Spool the body off the heap, hashing it on the way (#5364).
    let staged = stage_conan_file(&state, &repo, &headers, &file_path, body).await?;
    let checksum_sha256 = staged.digests.sha256.clone();
    let size_bytes = staged.size_bytes();
    let ct = content_type_for_conan_file(&file_path);

    // #4329: a recipe revision is published by its manifest.
    let rev = ConanRevisionRef {
        name: &name,
        version: &version,
        user: &user,
        channel: &channel,
        revision: &revision,
        package: None,
    };
    let is_manifest = file_path.trim_start_matches('/') == CONAN_MANIFEST_FILE;
    let pending = conan_upload_admission(
        &state.db,
        repo.id,
        &rev,
        &file_path,
        staged.admission_body(),
    )
    .await?;

    // Refuse an over-quota upload before the previous file at this path is
    // retired or any bytes are written (#4422).
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        size_bytes,
    )
    .await?;

    // Check for duplicate — allow overwrite for the same revision
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        repo.id,
        artifact_path,
    )
    .fetch_optional(&state.db)
    .await
    .map_err(map_db_err)?;

    if let Some(existing_id) = existing {
        // Soft-delete the old version to allow re-upload within same revision
        let _ = sqlx::query!(
            "UPDATE artifacts SET is_deleted = true WHERE id = $1",
            existing_id,
        )
        .execute(&state.db)
        .await;
    }

    // Clean up soft-deleted rows (including the one just soft-deleted above)
    // so the UNIQUE(repository_id, path) constraint won't block the INSERT.
    // The checked variant additionally rejects a release-immutability swap on
    // any coordinate the classifier marks immutable (Conan paths are mutable
    // today, so this is a no-op for them and preserves same-revision overwrite).
    super::cleanup_soft_deleted_artifact_checked(
        &state.db,
        &crate::models::repository::RepositoryFormat::Conan,
        repo.id,
        &artifact_path,
        &checksum_sha256,
    )
    .await
    .map_err(|e| e.into_response())?;

    // Store the file: the staged bytes, streamed or copied server-side, behind
    // the cross-repository write guard (#5364).
    put_staged_conan_file(&state, &repo, &artifact_path, &storage_key, staged).await?;

    // Insert the artifact record and its metadata together; the manifest
    // publishes the revision (#4329).
    let metadata = build_recipe_metadata(&name, &version, &user, &channel, &revision, &file_path);
    let artifact_id = insert_conan_artifact(
        &state,
        repo.id,
        &rev,
        &artifact_path,
        size_bytes,
        &checksum_sha256,
        ct,
        &storage_key,
        user_id,
        metadata,
        pending,
        is_manifest,
    )
    .await?;

    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    // Populate the packages catalog (the WebUI Packages tab reads the
    // `packages` table, not `artifacts`) the same way the other hosted
    // formats do (issue #2910). Keyed on the recipe reference —
    // `name@user/channel`, collapsing to bare `name` for the default
    // `_/_` — so recipe revisions and the multiple physical recipe files
    // upsert into one catalog row per reference. Fire-and-forget so a
    // packages-table failure never blocks the upload. A file of a revision
    // that is not published yet (#4329) is not catalogued; its manifest is.
    if !pending {
        crate::services::package_service::register_published_package_with_metadata(
            &state.db,
            &state.event_bus,
            crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
            repo.id,
            &conan_catalog_name(&name, &user, &channel),
            &version,
            size_bytes,
            &checksum_sha256,
            None,
            Some(serde_json::json!({
                "format": "conan",
                "user": normalize_user(&user),
                "channel": normalize_channel(&channel),
                "reference": build_conan_reference(&name, &version, &user, &channel),
            })),
        )
        .await;
    }

    // #4725: fan out to subscribed push peers. A peer-replicated write is
    // skipped by the header check inside the helper. A pending companion is
    // not published yet, so it is not queued — its revision's manifest upload
    // covers the whole revision, companions included. A manifest publishes the
    // revision, so it queues every live artifact of it.
    if is_manifest {
        queue_revision_push_sync_tasks(&state.db, &headers, repo.id, &rev).await;
    } else if !pending {
        super::queue_push_sync_tasks_for_upload(
            &state.db,
            &headers,
            repo.id,
            artifact_id,
            &artifact_path,
            size_bytes,
        )
        .await;
    }

    info!(
        "Conan recipe upload: {}/{} rev={} file={} to repo {}",
        name,
        version,
        revision,
        file_path.trim_start_matches('/'),
        repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Publishing a revision atomically (#4329)
// ---------------------------------------------------------------------------
//
// The Conan client uploads a revision's files one PUT at a time, in sorted
// order: the archives (`conan_export.tgz`, `conan_package.tgz`, ...) first and
// `conanmanifest.txt` last, and it carries on with the remaining files when
// one fails. A failed archive therefore used to leave the small files behind
// as a listed revision without its archive: consumers got "corrupted in the
// server, it doesn't contain a conan_package.t file", and re-running the
// upload skipped the revision as "already in server".
//
// So a revision is only published by its manifest:
//
// * A file uploaded to a revision that has no published manifest yet is stored
//   with `"pending": true` in its metadata. Every listing (`/latest`,
//   `/revisions`, `/search`, `/files`, recipe search) skips pending rows.
// * `conanmanifest.txt` is accepted only when the files the client's own
//   integrity checks need are stored (see `required_companions`); otherwise it
//   is refused with 409 and nothing is stored. Accepting it publishes the
//   whole revision in the same transaction that stores it.
//
// A failed upload thus leaves nothing visible, and the retry, which re-sends
// every file because the server does not list the revision, publishes it.

/// The manifest that publishes a Conan revision.
const CONAN_MANIFEST_FILE: &str = "conanmanifest.txt";

/// The revision an uploaded Conan file belongs to.
struct ConanRevisionRef<'a> {
    name: &'a str,
    version: &'a str,
    user: &'a str,
    channel: &'a str,
    revision: &'a str,
    /// `(package_id, package_revision)` for a binary package's file.
    package: Option<(&'a str, &'a str)>,
}

impl ConanRevisionRef<'_> {
    fn kind(&self) -> &'static str {
        if self.package.is_some() {
            "package"
        } else {
            "recipe"
        }
    }

    fn display(&self) -> String {
        let rref = conan_ref_display(
            self.name,
            self.version,
            self.user,
            self.channel,
            Some(self.revision),
        );
        match self.package {
            Some((pid, prev)) => format!("{rref}:{pid}#{prev}"),
            None => rref,
        }
    }
}

/// A file a manifest needs stored before it publishes the revision: an exact
/// name, or a name prefix for the compressed archives (`conan_package.t`
/// matches `.tgz` and the other compression formats, as the client does).
#[derive(Debug, PartialEq, Eq)]
enum Companion {
    Exact(&'static str),
    Prefix(&'static str),
}

impl Companion {
    fn matches(&self, file: &str) -> bool {
        match self {
            Self::Exact(name) => file == *name,
            Self::Prefix(prefix) => file.starts_with(prefix),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Exact(name) => (*name).to_string(),
            Self::Prefix(prefix) => format!("{prefix}gz"),
        }
    }
}

/// The files a revision's `conanmanifest.txt` needs alongside it.
///
/// A package needs `conaninfo.txt` and its `conan_package.t*` archive, the
/// files the client's download refuses a package without. A recipe needs
/// `conanfile.py`, plus `conan_export.t*` when the manifest names exported
/// files and `conan_sources.t*` when it names `export_source/` files: the
/// manifest lists every file of the recipe (`path: md5`, after a timestamp
/// line), and the client packs exports and export sources into those two
/// archives.
fn required_companions(kind: &str, manifest: &[u8]) -> Vec<Companion> {
    if kind == "package" {
        return vec![
            Companion::Exact("conaninfo.txt"),
            Companion::Prefix("conan_package.t"),
        ];
    }
    let mut required = vec![Companion::Exact("conanfile.py")];
    let text = String::from_utf8_lossy(manifest);
    let mut exports = false;
    let mut sources = false;
    for line in text.lines().skip(1) {
        let Some((path, _)) = line.rsplit_once(": ") else {
            continue;
        };
        let path = path.trim();
        if path.starts_with("export_source/") {
            sources = true;
        } else if !path.is_empty() && path != "conanfile.py" {
            exports = true;
        }
    }
    if exports {
        required.push(Companion::Prefix("conan_export.t"));
    }
    if sources {
        required.push(Companion::Prefix("conan_sources.t"));
    }
    required
}

/// The files currently stored for `rev`, each with whether it is pending.
async fn stored_revision_files(
    db: &PgPool,
    repository_id: uuid::Uuid,
    rev: &ConanRevisionRef<'_>,
) -> Result<Vec<(String, bool)>, sqlx::Error> {
    sqlx::query_as::<_, (String, bool)>(
        r#"
        SELECT am.metadata->>'file', am.metadata->>'pending' IS NOT NULL
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'file' IS NOT NULL
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' = $6
          AND am.metadata->>'type' = $7
          AND ($8::text IS NULL OR am.metadata->>'packageId' = $8)
          AND ($9::text IS NULL OR am.metadata->>'packageRevision' = $9)
        "#,
    )
    .bind(repository_id)
    .bind(rev.name)
    .bind(rev.version)
    .bind(normalize_user(rev.user))
    .bind(normalize_channel(rev.channel))
    .bind(rev.revision)
    .bind(rev.kind())
    .bind(rev.package.map(|(pid, _)| pid))
    .bind(rev.package.map(|(_, prev)| prev))
    .fetch_all(db)
    .await
}

/// Decide how an uploaded file joins its revision: `Ok(true)` when it is
/// stored pending (the revision has no published manifest yet), `Ok(false)`
/// when it is published at once, or a `409` refusing a manifest whose
/// companions are missing.
#[allow(clippy::result_large_err)]
async fn conan_upload_admission(
    db: &PgPool,
    repository_id: uuid::Uuid,
    rev: &ConanRevisionRef<'_>,
    file_path: &str,
    body: &[u8],
) -> Result<bool, Response> {
    let stored = stored_revision_files(db, repository_id, rev)
        .await
        .map_err(map_db_err)?;
    if file_path.trim_start_matches('/') != CONAN_MANIFEST_FILE {
        let published = stored
            .iter()
            .any(|(file, pending)| file == CONAN_MANIFEST_FILE && !pending);
        return Ok(!published);
    }
    let missing: Vec<String> = required_companions(rev.kind(), body)
        .into_iter()
        .filter(|c| !stored.iter().any(|(file, _)| c.matches(file)))
        .map(|c| c.label())
        .collect();
    if missing.is_empty() {
        return Ok(false);
    }
    tracing::warn!(
        "Conan upload: refusing {} for {} {}: missing {}",
        CONAN_MANIFEST_FILE,
        rev.kind(),
        rev.display(),
        missing.join(", ")
    );
    Err((
        StatusCode::CONFLICT,
        format!(
            "{} for {} '{}' refused: {} not uploaded. The revision is not published; \
             run the upload again to send its files",
            CONAN_MANIFEST_FILE,
            rev.kind(),
            rev.display(),
            missing.join(", ")
        ),
    )
        .into_response())
}

/// Publish every pending file of `rev`, inside the transaction that stores
/// its manifest.
async fn publish_conan_revision(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repository_id: uuid::Uuid,
    rev: &ConanRevisionRef<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE artifact_metadata SET metadata = metadata - 'pending'
        WHERE artifact_id IN (
            SELECT a.id
            FROM artifacts a
            JOIN artifact_metadata am ON am.artifact_id = a.id
            WHERE a.repository_id = $1
              AND a.is_deleted = false
              AND am.format = 'conan'
              AND am.metadata->>'pending' IS NOT NULL
              AND a.name = $2
              AND a.version = $3
              AND am.metadata->>'user' = $4
              AND am.metadata->>'channel' = $5
              AND am.metadata->>'revision' = $6
              AND am.metadata->>'type' = $7
              AND ($8::text IS NULL OR am.metadata->>'packageId' = $8)
              AND ($9::text IS NULL OR am.metadata->>'packageRevision' = $9)
        )
        "#,
    )
    .bind(repository_id)
    .bind(rev.name)
    .bind(rev.version)
    .bind(normalize_user(rev.user))
    .bind(normalize_channel(rev.channel))
    .bind(rev.revision)
    .bind(rev.kind())
    .bind(rev.package.map(|(pid, _)| pid))
    .bind(rev.package.map(|(_, prev)| prev))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// #4725: queue a push sync task for every live artifact of a published Conan
/// revision. A revision is published by its manifest, which also makes the
/// companions stored `pending` live, so the single-artifact queue would miss
/// them. Mirrors `publish_conan_revision`'s predicate; the request headers keep
/// a peer-replicated manifest from fanning back out.
async fn queue_revision_push_sync_tasks(
    db: &PgPool,
    headers: &HeaderMap,
    repository_id: uuid::Uuid,
    rev: &ConanRevisionRef<'_>,
) {
    let rows = sqlx::query_as::<_, (uuid::Uuid, String, i64)>(
        r#"
        SELECT a.id, a.path, a.size_bytes
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' = $6
          AND am.metadata->>'type' = $7
          AND ($8::text IS NULL OR am.metadata->>'packageId' = $8)
          AND ($9::text IS NULL OR am.metadata->>'packageRevision' = $9)
        ORDER BY a.path
        "#,
    )
    .bind(repository_id)
    .bind(rev.name)
    .bind(rev.version)
    .bind(normalize_user(rev.user))
    .bind(normalize_channel(rev.channel))
    .bind(rev.revision)
    .bind(rev.kind())
    .bind(rev.package.map(|(pid, _)| pid))
    .bind(rev.package.map(|(_, prev)| prev))
    .fetch_all(db)
    .await;
    let Ok(rows) = rows else {
        tracing::warn!(
            "Conan push sync: could not list revision {} for fan-out",
            rev.display()
        );
        return;
    };
    for (artifact_id, path, size_bytes) in rows {
        super::queue_push_sync_tasks_for_upload(
            db,
            headers,
            repository_id,
            artifact_id,
            &path,
            size_bytes,
        )
        .await;
    }
}

/// Store an uploaded Conan file's artifact row and metadata in one
/// transaction, publishing the revision when the file is its manifest
/// (#4329). Returns the artifact id.
#[allow(clippy::too_many_arguments)]
async fn insert_conan_artifact(
    state: &SharedState,
    repository_id: uuid::Uuid,
    rev: &ConanRevisionRef<'_>,
    artifact_path: &str,
    size_bytes: i64,
    checksum_sha256: &str,
    content_type: &str,
    storage_key: &str,
    user_id: uuid::Uuid,
    mut metadata: serde_json::Value,
    pending: bool,
    is_manifest: bool,
) -> Result<uuid::Uuid, Response> {
    if pending {
        metadata["pending"] = serde_json::Value::Bool(true);
    }
    let mut tx = super::publish_quota::begin_admitted_publish(
        &state.db,
        repository_id,
        artifact_path,
        size_bytes,
    )
    .await?;
    let artifact_id: uuid::Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO artifacts (
            repository_id, path, name, version, size_bytes,
            checksum_sha256, content_type, storage_key, uploaded_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id
        "#,
    )
    .bind(repository_id)
    .bind(artifact_path)
    .bind(rev.name)
    .bind(rev.version)
    .bind(size_bytes)
    .bind(checksum_sha256)
    .bind(content_type)
    .bind(storage_key)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_db_err)?;
    // The metadata is what every Conan listing reads, so it is written with
    // the row rather than after it: a request dropped in between used to leave
    // a row no listing could see but that still occupied its path.
    sqlx::query(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'conan', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
    )
    .bind(artifact_id)
    .bind(&metadata)
    .execute(&mut *tx)
    .await
    .map_err(map_db_err)?;
    if is_manifest {
        publish_conan_revision(&mut tx, repository_id, rev)
            .await
            .map_err(map_db_err)?;
    }
    // The upload hold commits with the row (GHSA-7jgx-44vm-93pr).
    crate::services::quarantine_service::apply_upload_hold_hosted(
        &mut tx,
        repository_id,
        artifact_id,
    )
    .await
    .map_err(IntoResponse::into_response)?;
    tx.commit().await.map_err(map_db_err)?;
    Ok(artifact_id)
}

// ---------------------------------------------------------------------------
// GET .../packages/{package_id}/latest — Latest package revision
// ---------------------------------------------------------------------------

/// The newest package revision a repository holds for a (name, version,
/// recipe revision, package_id), with its stored time: the first entry of
/// [`package_revisions_for_repo`], so `/latest` and `/revisions` agree (#4335).
/// Mirrors [`latest_recipe_revision_for_repo`].
async fn latest_package_revision_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    revision: &str,
    package_id: &str,
) -> Result<Option<LatestRevision>, sqlx::Error> {
    Ok(
        package_revisions_for_repo(db, repository_id, name, version, revision, package_id)
            .await?
            .into_iter()
            .next()
            .map(|r| LatestRevision::stored(r.revision, r.created_at)),
    )
}

async fn package_latest(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision, package_id)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // Same resolution as `recipe_latest`: a Remote repository answers from its
    // cache, then its upstream package `/latest`; a virtual one from the first
    // member in priority order that has a package revision, hosted members
    // first (#6500). An upstream outage surfaces as its 5xx (#3887).
    let db = &state.db;
    let (n, v, u, c, rrev, pid) = (
        name.as_str(),
        version.as_str(),
        user.as_str(),
        channel.as_str(),
        revision.as_str(),
        package_id.as_str(),
    );
    let pkg_revision: Option<LatestRevision> = conan_metadata_answer(
        db,
        state.proxy_service.as_deref(),
        auth.as_ref(),
        &repo,
        n,
        move |id| latest_package_revision_for_repo(db, id, n, v, rrev, pid),
        move |proxy, id, key, url| async move {
            package_latest_from_remote(proxy, id, &key, &url, n, v, u, c, rrev, pid).await
        },
    )
    .await?;
    let pkg_revision = pkg_revision
        .ok_or_else(|| (StatusCode::NOT_FOUND, "No package revisions found").into_response())?;

    Ok(pkg_revision.into_response())
}

// ---------------------------------------------------------------------------
// GET .../packages/{package_id}/revisions — List package revisions
// ---------------------------------------------------------------------------

/// Row shape for the package-revisions query. Mirrors [`RecipeRevisionRow`].
struct PackageRevisionRow {
    revision: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl ConanListed for PackageRevisionRow {
    fn listing_key(&self) -> &str {
        &self.revision
    }
}

async fn package_revisions_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    revision: &str,
    package_id: &str,
) -> Result<Vec<PackageRevisionRow>, sqlx::Error> {
    // Newest first, ties broken by the newest row id, as for recipes.
    // A package revision still being uploaded (`pending`, #4329) is not
    // listed, so `conan upload` re-sends it instead of skipping it.
    let rows: Vec<(String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        r#"
        SELECT am.metadata->>'packageRevision' AS pkg_revision,
               MAX(a.created_at) AS created_at
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'pending' IS NULL
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'revision' = $4
          AND am.metadata->>'packageId' = $5
          AND am.metadata->>'type' = 'package'
          AND am.metadata->>'packageRevision' IS NOT NULL
        GROUP BY am.metadata->>'packageRevision'
        ORDER BY created_at DESC, MAX(a.id::text) DESC
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(revision)
    .bind(package_id)
    .fetch_all(db)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(revision, created_at)| PackageRevisionRow {
            revision,
            created_at,
        })
        .collect())
}

async fn package_revisions(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision, package_id)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // Same resolution as `recipe_revisions` (#6500): deduped by revision id
    // and ordered newest first.
    let db = &state.db;
    let (n, v, u, c, rrev, pid) = (
        name.as_str(),
        version.as_str(),
        user.as_str(),
        channel.as_str(),
        revision.as_str(),
        package_id.as_str(),
    );
    let mut rows: Vec<PackageRevisionRow> = conan_metadata_answer(
        db,
        state.proxy_service.as_deref(),
        auth.as_ref(),
        &repo,
        n,
        move |id| package_revisions_for_repo(db, id, n, v, rrev, pid),
        move |proxy, id, key, url| async move {
            package_revisions_from_remote(proxy, id, &key, &url, n, v, u, c, rrev, pid)
                .await
                .map(Option::unwrap_or_default)
        },
    )
    .await?;
    rows.sort_by_key(|r| std::cmp::Reverse(r.created_at));

    // conan_server raises PackageNotFoundException (404) when the package id
    // has no revisions; an empty `200` list is not a valid answer (#3887).
    if rows.is_empty() {
        return Err(conan_package_not_found(
            &name,
            &version,
            &user,
            &channel,
            &revision,
            &package_id,
            None,
        ));
    }

    let revisions: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "revision": r.revision,
                "time": r.created_at.to_rfc3339()
            })
        })
        .collect();

    let json = serde_json::json!({
        "revisions": revisions
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET  .../packages/{pkg_id}/revisions/{pkg_rev}/files — List package files
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn package_files_list_for_repo(
    db: &PgPool,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: &str,
) -> Result<Vec<String>, sqlx::Error> {
    // A package revision still being uploaded (`pending`, #4329) has no files
    // yet: the client would otherwise download it as "corrupted".
    sqlx::query_scalar::<_, String>(
        r#"
        SELECT am.metadata->>'file'
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'conan'
          AND am.metadata->>'pending' IS NULL
          AND am.metadata->>'type' = 'package'
          AND am.metadata->>'file' IS NOT NULL
          AND a.name = $2
          AND a.version = $3
          AND am.metadata->>'user' = $4
          AND am.metadata->>'channel' = $5
          AND am.metadata->>'revision' = $6
          AND am.metadata->>'packageId' = $7
          AND am.metadata->>'packageRevision' = $8
        "#,
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .bind(normalize_user(user))
    .bind(normalize_channel(channel))
    .bind(revision)
    .bind(package_id)
    .bind(pkg_revision)
    .fetch_all(db)
    .await
}

#[allow(clippy::type_complexity)]
async fn package_files_list(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision, package_id, pkg_revision)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    // Same resolution as `recipe_files_list` (#6500): deduped by file name.
    let db = &state.db;
    let (n, v, u, c, rrev, pid, prev) = (
        name.as_str(),
        version.as_str(),
        user.as_str(),
        channel.as_str(),
        revision.as_str(),
        package_id.as_str(),
        pkg_revision.as_str(),
    );
    let filenames: Vec<String> = conan_metadata_answer(
        db,
        state.proxy_service.as_deref(),
        auth.as_ref(),
        &repo,
        n,
        move |id| package_files_list_for_repo(db, id, n, v, u, c, rrev, pid, prev),
        move |proxy, id, key, url| async move {
            package_files_list_from_remote(proxy, id, &key, &url, n, v, u, c, rrev, pid, prev)
                .await
                .map(Option::unwrap_or_default)
        },
    )
    .await?;

    // Empty listing = the package revision does not exist here (#3887); see
    // the matching check in `recipe_files_list`.
    if filenames.is_empty() {
        return Err(conan_package_not_found(
            &name,
            &version,
            &user,
            &channel,
            &revision,
            &package_id,
            Some(&pkg_revision),
        ));
    }

    Ok(files_listing_response(filenames))
}

/// Build the Conan v2 files-listing JSON body. The protocol shape is
/// `{"files": {"filename.ext": {}, ...}}` — see
/// `conan/internal/rest/rest_client_v2.py::_get_file_list_json`. The handlers
/// only call this with a non-empty list: a revision with no files does not
/// exist, and is answered 404 instead (#3887).
fn build_files_listing_json(filenames: Vec<String>) -> serde_json::Value {
    let mut files = serde_json::Map::new();
    for name in filenames {
        files.insert(name, serde_json::json!({}));
    }
    serde_json::json!({ "files": files })
}

fn files_listing_response(filenames: Vec<String>) -> Response {
    let body = build_files_listing_json(filenames);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap()
}

// ---------------------------------------------------------------------------
// GET  .../packages/{pkg_id}/revisions/{pkg_rev}/files/{path} — Download package file
// ---------------------------------------------------------------------------

#[allow(clippy::type_complexity)]
async fn package_file_download(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name, version, user, channel, revision, package_id, pkg_revision, file_path)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;

    let artifact_path = package_artifact_path(
        &name,
        &version,
        &user,
        &channel,
        &revision,
        &package_id,
        &pkg_revision,
        &file_path,
    );

    // Look up artifact
    let artifact = sqlx::query!(
        r#"
        SELECT id, size_bytes, checksum_sha256, storage_key
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path = $2
        LIMIT 1
        "#,
        repo.id,
        artifact_path,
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
    .ok_or_else(|| (StatusCode::NOT_FOUND, "File not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // #4108: a binary package archive (`conan_package.tgz`) through a
            // scanning Remote or Virtual goes through the inline
            // scan-and-block gate.
            let scan_path = build_package_upstream_path(
                &name,
                &version,
                &user,
                &channel,
                &revision,
                &package_id,
                &pkg_revision,
                &file_path,
            );
            if let Some(served) = hosted_only_virtual_download(
                &state,
                auth.as_ref(),
                &repo,
                &name,
                &scan_path,
                &artifact_path,
                &ctx,
            )
            .await?
            {
                return served;
            }
            if let Some(served) = serve_scanned_conan_file_download(
                &state,
                auth.as_ref(),
                &repo,
                &scan_path,
                &artifact_path,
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
                    let upstream_path = build_package_upstream_path(
                        &name,
                        &version,
                        &user,
                        &channel,
                        &revision,
                        &package_id,
                        &pkg_revision,
                        &file_path,
                    );
                    // #1608 Phase 4: stream the package file body (the
                    // conan_package.tgz binary can be very large) to the
                    // client while teeing to the proxy cache, instead of
                    // buffering it in memory. Single-flight via the merged
                    // coordinator (#1609). octet-stream default matches the
                    // buffered handler's prior fallback.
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
                let upstream_path = build_package_upstream_path(
                    &name,
                    &version,
                    &user,
                    &channel,
                    &revision,
                    &package_id,
                    &pkg_revision,
                    &file_path,
                );
                let vpath = artifact_path.clone();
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
                        let vpath = vpath.clone();
                        async move {
                            proxy_helpers::local_fetch_by_path(
                                &db, &state, member_id, &location, &vpath,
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

    serve_stored_conan_file(
        &state,
        &repo,
        storage.as_ref(),
        StoredConanFile {
            artifact_id: artifact.id,
            storage_key: &artifact.storage_key,
            size_bytes: artifact.size_bytes,
            checksum_sha256: &artifact.checksum_sha256,
            file_path: &file_path,
            reference: (&name, &version),
        },
        &ctx,
    )
    .await
}

// ---------------------------------------------------------------------------
// PUT  .../packages/{pkg_id}/revisions/{pkg_rev}/files/{path} — Upload package file
// ---------------------------------------------------------------------------

#[allow(clippy::type_complexity)]
async fn package_file_upload(
    State(state): State<SharedState>,
    auth: Option<Extension<Option<AuthExtension>>>,
    Path((repo_key, name, version, user, channel, revision, package_id, pkg_revision, file_path)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    // Reject excessively long path segments up front (before any DB, auth,
    // or storage-backend call) so the storage backend and DB never see paths
    // that would surface as opaque 5xx errors (issue #990).
    validate_conan_segments(&[
        ("name", &name),
        ("version", &version),
        ("user", &user),
        ("channel", &channel),
        ("revision", &revision),
        ("package_id", &package_id),
        ("pkg_revision", &pkg_revision),
        ("file_path", &file_path),
    ])?;

    // Resolve repo BEFORE auth so unknown repo keys surface as 404, not 500.
    // See `recipe_file_upload` for the full rationale (issue #990).
    let repo = resolve_conan_repo(&state.db, &repo_key).await?;
    let auth_ext = auth.and_then(|Extension(a)| a);
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth_ext, "conan", "write:artifacts")?.user_id;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    let artifact_path = package_artifact_path(
        &name,
        &version,
        &user,
        &channel,
        &revision,
        &package_id,
        &pkg_revision,
        &file_path,
    );
    // Repo-scoped on a shared cloud namespace (#4694); see `recipe_file_upload`.
    let storage_key = conan_storage_key(
        crate::storage::StorageKeyScheme::from_env(),
        &repo.storage_backend,
        repo.id,
        &package_storage_path(
            &name,
            &version,
            &user,
            &channel,
            &revision,
            &package_id,
            &pkg_revision,
            &file_path,
        ),
    );

    // Spool the body off the heap, hashing it on the way (#5364).
    let staged = stage_conan_file(&state, &repo, &headers, &file_path, body).await?;
    let checksum_sha256 = staged.digests.sha256.clone();
    let size_bytes = staged.size_bytes();
    let ct = content_type_for_conan_file(&file_path);

    // #4329: a package revision is published by its manifest, which needs
    // the package archive and conaninfo.txt stored first.
    let rev = ConanRevisionRef {
        name: &name,
        version: &version,
        user: &user,
        channel: &channel,
        revision: &revision,
        package: Some((&package_id, &pkg_revision)),
    };
    let is_manifest = file_path.trim_start_matches('/') == CONAN_MANIFEST_FILE;
    let pending = conan_upload_admission(
        &state.db,
        repo.id,
        &rev,
        &file_path,
        staged.admission_body(),
    )
    .await?;

    // Refuse an over-quota upload before the previous file at this path is
    // retired or any bytes are written (#4422).
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        size_bytes,
    )
    .await?;

    // Check for duplicate — allow overwrite within same revision
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        repo.id,
        artifact_path,
    )
    .fetch_optional(&state.db)
    .await
    .map_err(map_db_err)?;

    if let Some(existing_id) = existing {
        let _ = sqlx::query!(
            "UPDATE artifacts SET is_deleted = true WHERE id = $1",
            existing_id,
        )
        .execute(&state.db)
        .await;
    }

    // Clean up soft-deleted rows (including the one just soft-deleted above)
    // so the UNIQUE(repository_id, path) constraint won't block the INSERT.
    // The checked variant additionally rejects a release-immutability swap on
    // any coordinate the classifier marks immutable (Conan paths are mutable
    // today, so this is a no-op for them and preserves same-revision overwrite).
    super::cleanup_soft_deleted_artifact_checked(
        &state.db,
        &crate::models::repository::RepositoryFormat::Conan,
        repo.id,
        &artifact_path,
        &checksum_sha256,
    )
    .await
    .map_err(|e| e.into_response())?;

    // Store the file: the staged bytes, streamed or copied server-side, behind
    // the cross-repository write guard (#5364).
    put_staged_conan_file(&state, &repo, &artifact_path, &storage_key, staged).await?;

    let metadata = build_package_metadata(
        &name,
        &version,
        &user,
        &channel,
        &revision,
        &package_id,
        &pkg_revision,
        &file_path,
    );

    // Insert the artifact record and its metadata together; the manifest
    // publishes the revision (#4329).
    let artifact_id = insert_conan_artifact(
        &state,
        repo.id,
        &rev,
        &artifact_path,
        size_bytes,
        &checksum_sha256,
        ct,
        &storage_key,
        user_id,
        metadata,
        pending,
        is_manifest,
    )
    .await?;

    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    // #4725: fan out to subscribed push peers. See `recipe_file_upload` for
    // the pending/manifest semantics; the manifest publishes the package
    // revision, so it queues every live artifact of it.
    if is_manifest {
        queue_revision_push_sync_tasks(&state.db, &headers, repo.id, &rev).await;
    } else if !pending {
        super::queue_push_sync_tasks_for_upload(
            &state.db,
            &headers,
            repo.id,
            artifact_id,
            &artifact_path,
            size_bytes,
        )
        .await;
    }

    info!(
        "Conan package upload: {}/{} rev={} pkg={} pkg_rev={} file={} to repo {}",
        name,
        version,
        revision,
        package_id,
        pkg_revision,
        file_path.trim_start_matches('/'),
        repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

// ---------------------------------------------------------------------------
// DELETE — `conan remove` (#4333)
// ---------------------------------------------------------------------------

/// What one `conan remove` request covers. `None` fields match anything; the
/// recipe coordinate is always exact.
struct RemoveTarget<'a> {
    name: &'a str,
    version: &'a str,
    user: &'a str,
    channel: &'a str,
    revision: Option<&'a str>,
    /// Binaries only: the recipe files of the revision stay.
    packages_only: bool,
    package_id: Option<&'a str>,
    pkg_revision: Option<&'a str>,
}

impl RemoveTarget<'_> {
    /// The client's "not found" for this target: `conan remove` reports a 404
    /// as `Recipe not found` / `Binary package not found`.
    fn not_found(&self) -> Response {
        match (self.revision, self.package_id) {
            (Some(rrev), Some(pid)) => conan_package_not_found(
                self.name,
                self.version,
                self.user,
                self.channel,
                rrev,
                pid,
                self.pkg_revision,
            ),
            (Some(rrev), None) if self.packages_only => (
                StatusCode::NOT_FOUND,
                format!(
                    "No binary packages found for '{}'",
                    conan_ref_display(self.name, self.version, self.user, self.channel, Some(rrev))
                ),
            )
                .into_response(),
            (rrev, _) => {
                conan_recipe_not_found(self.name, self.version, self.user, self.channel, rrev)
            }
        }
    }
}

/// Soft-delete every artifact `target` covers in one statement, returning how
/// many were removed. The rows go the way every other delete path sends them
/// (`is_deleted = true`), so storage GC reclaims their bytes, and get the
/// per-artifact delete's peer, audit, event and search steps (#6489).
async fn soft_delete_conan_artifacts(
    state: &SharedState,
    repository_id: uuid::Uuid,
    target: &RemoveTarget<'_>,
) -> Result<u64, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let result = sqlx::query(
        r#"
        UPDATE artifacts SET is_deleted = true, updated_at = NOW()
        WHERE id IN (
            SELECT a.id
            FROM artifacts a
            JOIN artifact_metadata am ON am.artifact_id = a.id
            WHERE a.repository_id = $1
              AND a.is_deleted = false
              AND am.format = 'conan'
              AND a.name = $2
              AND a.version = $3
              AND am.metadata->>'user' = $4
              AND am.metadata->>'channel' = $5
              AND ($6::text IS NULL OR am.metadata->>'revision' = $6)
              AND (NOT $7::bool OR am.metadata->>'type' = 'package')
              AND ($8::text IS NULL OR am.metadata->>'packageId' = $8)
              AND ($9::text IS NULL OR am.metadata->>'packageRevision' = $9)
        )
        "#,
    )
    .bind(repository_id)
    .bind(target.name)
    .bind(target.version)
    .bind(normalize_user(target.user))
    .bind(normalize_channel(target.channel))
    .bind(target.revision)
    .bind(target.packages_only || target.package_id.is_some())
    .bind(target.package_id)
    .bind(target.pkg_revision)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        tx.commit().await?;
        return Ok(0);
    }
    let deleted_at =
        crate::services::lifecycle_service::owe_fanout_in_tx(&mut tx, repository_id).await?;
    tx.commit().await?;
    crate::services::lifecycle_service::finish_bulk_delete(state, repository_id, deleted_at).await;
    Ok(result.rows_affected())
}

/// Shared body of the `conan remove` routes: authenticate with the
/// `delete:artifacts` scope (the repository's `delete` permission is enforced
/// by `repo_visibility_middleware` for the DELETE method), refuse anything but
/// a hosted repository, and remove what `target` covers. `200` with an empty
/// body on success, which is what the client expects; `404` when nothing
/// matched, which it reports as not found.
async fn conan_remove(
    state: &SharedState,
    auth: Option<Extension<Option<AuthExtension>>>,
    repo_key: &str,
    target: RemoveTarget<'_>,
) -> Result<Response, Response> {
    let optional = [
        ("revision", target.revision),
        ("package_id", target.package_id),
        ("pkg_revision", target.pkg_revision),
    ];
    let mut segments = vec![
        ("name", target.name),
        ("version", target.version),
        ("user", target.user),
        ("channel", target.channel),
    ];
    segments.extend(optional.into_iter().filter_map(|(l, v)| v.map(|v| (l, v))));
    validate_conan_segments(&segments)?;
    // Resolve before auth so an unknown repository is a 404, as on upload.
    let repo = resolve_conan_repo(&state.db, repo_key).await?;
    let auth_ext = auth.and_then(|Extension(a)| a);
    let ext = require_auth_basic_scope(auth_ext, "conan", "delete:artifacts")?;
    if repo.repo_type == RepositoryType::Remote {
        return Err((
            StatusCode::METHOD_NOT_ALLOWED,
            "Cannot remove from a remote (proxy) repository",
        )
            .into_response());
    }
    if repo.repo_type == RepositoryType::Virtual {
        return Err((
            StatusCode::BAD_REQUEST,
            "Cannot remove from a virtual repository; remove from its member",
        )
            .into_response());
    }
    // A release repository's content leaves it through an approver, as for the
    // REST artifact delete.
    proxy_helpers::reject_direct_delete_if_promotion_only(
        repo.promotion_only,
        ext.is_admin || ext.is_service_account,
    )?;

    let removed = soft_delete_conan_artifacts(state, repo.id, &target)
        .await
        .map_err(map_db_err)?;
    if removed == 0 {
        return Err(target.not_found());
    }

    let _ = sqlx::query("UPDATE repositories SET updated_at = NOW() WHERE id = $1")
        .bind(repo.id)
        .execute(&state.db)
        .await;

    info!(
        "Conan remove: {} rev={:?} packages_only={} pkg={:?} pkg_rev={:?} from repo {} by {} ({} artifact(s))",
        conan_ref_display(target.name, target.version, target.user, target.channel, None),
        target.revision,
        target.packages_only,
        target.package_id,
        target.pkg_revision,
        repo_key,
        ext.username,
        removed
    );

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap())
}

/// `DELETE .../{channel}`: every revision of the recipe, with its binaries.
async fn remove_recipe(
    State(state): State<SharedState>,
    auth: Option<Extension<Option<AuthExtension>>>,
    Path((repo_key, name, version, user, channel)): Path<(String, String, String, String, String)>,
) -> Result<Response, Response> {
    let target = RemoveTarget {
        name: &name,
        version: &version,
        user: &user,
        channel: &channel,
        revision: None,
        packages_only: false,
        package_id: None,
        pkg_revision: None,
    };
    conan_remove(&state, auth, &repo_key, target).await
}

/// `DELETE .../revisions/{rev}`: one recipe revision, with its binaries.
async fn remove_recipe_revision(
    State(state): State<SharedState>,
    auth: Option<Extension<Option<AuthExtension>>>,
    Path((repo_key, name, version, user, channel, revision)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let target = RemoveTarget {
        name: &name,
        version: &version,
        user: &user,
        channel: &channel,
        revision: Some(&revision),
        packages_only: false,
        package_id: None,
        pkg_revision: None,
    };
    conan_remove(&state, auth, &repo_key, target).await
}

/// `DELETE .../revisions/{rev}/packages`: every binary of a recipe revision.
async fn remove_all_packages(
    State(state): State<SharedState>,
    auth: Option<Extension<Option<AuthExtension>>>,
    Path((repo_key, name, version, user, channel, revision)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let target = RemoveTarget {
        name: &name,
        version: &version,
        user: &user,
        channel: &channel,
        revision: Some(&revision),
        packages_only: true,
        package_id: None,
        pkg_revision: None,
    };
    conan_remove(&state, auth, &repo_key, target).await
}

/// `DELETE .../packages/{pkg_id}/revisions/{pkg_rev}`: one package revision.
#[allow(clippy::type_complexity)]
async fn remove_package_revision(
    State(state): State<SharedState>,
    auth: Option<Extension<Option<AuthExtension>>>,
    Path((repo_key, name, version, user, channel, revision, package_id, pkg_revision)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Response, Response> {
    let target = RemoveTarget {
        name: &name,
        version: &version,
        user: &user,
        channel: &channel,
        revision: Some(&revision),
        packages_only: true,
        package_id: Some(&package_id),
        pkg_revision: Some(&pkg_revision),
    };
    conan_remove(&state, auth, &repo_key, target).await
}

// ---------------------------------------------------------------------------
// Reference/metadata/upstream-path builders (single source of truth; unit
// tests pin these against hardcoded literals so a format change here fails
// the tests — #2657)
// ---------------------------------------------------------------------------

/// Convert a Conan glob pattern to a SQL LIKE pattern. Only `*` is a
/// wildcard: a `%` or `_` in the pattern matches itself (#7279), so the
/// `_` placeholder of `name/1.0@_/_` does not match any one character
fn conan_glob_to_like(pattern: &str) -> String {
    let mut like = String::with_capacity(pattern.len());
    for c in pattern.chars() {
        match c {
            '*' => like.push('%'),
            '%' | '_' | '\\' => {
                like.push('\\');
                like.push(c);
            }
            _ => like.push(c),
        }
    }
    like
}

/// Conan's display form of a recipe reference (`conans/model/recipe_ref.py`
/// `RecipeReference.__str__` / `repr_notime`): `name/version`, then
/// `@user/channel` only when they are not the `_` placeholders, then
/// `#revision` when one is given.
fn conan_ref_display(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: Option<&str>,
) -> String {
    let user = normalize_user(user);
    let channel = normalize_channel(channel);
    let mut out = format!("{}/{}", name, version);
    if user != "_" || channel != "_" {
        out.push_str(&format!("@{}/{}", user, channel));
    }
    if let Some(rev) = revision {
        out.push('#');
        out.push_str(rev);
    }
    out
}

/// 404 for a recipe (or recipe revision) the repository does not hold (#3887).
///
/// The official conan_server raises `RecipeNotFoundException` here, which its
/// bottle return-handler turns into a `404` with the exception text as a plain
/// body (`Recipe not found: '<ref>'`). The client maps a 404 to `NotFoundException`
/// and moves on to the NEXT configured remote; a `200` with an empty listing
/// instead reads as "found, no files" and aborts the install.
///
/// This answers only callers the route middleware already admitted to the
/// repository (a private repository answers 401 before the handler runs, #1808),
/// and virtual walks consult only caller-readable members (#3323), so the 404
/// reveals nothing a caller could not already list.
fn conan_recipe_not_found(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: Option<&str>,
) -> Response {
    (
        StatusCode::NOT_FOUND,
        format!(
            "Recipe not found: '{}'",
            conan_ref_display(name, version, user, channel, revision)
        ),
    )
        .into_response()
}

/// 404 for a binary package (or package revision) the repository does not hold
/// (#3887). Mirrors conan_server's `PackageNotFoundException` text
/// (`Binary package not found: '<ref>:<package_id>[#<prev>]'`); see
/// [`conan_recipe_not_found`] for why this must not be a `200` with an empty body.
#[allow(clippy::too_many_arguments)]
fn conan_package_not_found(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: Option<&str>,
) -> Response {
    let mut pref = format!(
        "{}:{}",
        conan_ref_display(name, version, user, channel, Some(revision)),
        package_id
    );
    if let Some(prev) = pkg_revision {
        pref.push('#');
        pref.push_str(prev);
    }
    (
        StatusCode::NOT_FOUND,
        format!("Binary package not found: '{}'", pref),
    )
        .into_response()
}

/// Build a Conan reference string: `name/version@user/channel`.
fn build_conan_reference(name: &str, version: &str, user: &str, channel: &str) -> String {
    format!("{}/{}@{}/{}", name, version, user, channel)
}

/// Catalog identity for a Conan recipe reference (issue #2910): bare `name`
/// when user/channel are the Conan defaults (`_/_`), otherwise
/// `name@user/channel`. Keeping user/channel in the key means distinct
/// channels stay distinct rows under `UNIQUE(repository_id, name)` instead of
/// overwriting each other; `'@'` cannot appear inside a Conan path segment
/// (rejected by `validate_conan_segments`), so this never collides with a
/// literal package name.
fn conan_catalog_name(name: &str, user: &str, channel: &str) -> String {
    let user = normalize_user(user);
    let channel = normalize_channel(channel);
    if user == "_" && channel == "_" {
        name.to_string()
    } else {
        format!("{}@{}/{}", name, user, channel)
    }
}

/// Build recipe metadata JSON.
fn build_recipe_metadata(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    file_path: &str,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "version": version,
        "user": normalize_user(user),
        "channel": normalize_channel(channel),
        "revision": revision,
        "type": "recipe",
        "file": file_path.trim_start_matches('/'),
    })
}

/// Build package metadata JSON.
#[allow(clippy::too_many_arguments)]
fn build_package_metadata(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: &str,
    file_path: &str,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "version": version,
        "user": normalize_user(user),
        "channel": normalize_channel(channel),
        "revision": revision,
        "packageId": package_id,
        "packageRevision": pkg_revision,
        "type": "package",
        "file": file_path.trim_start_matches('/'),
    })
}

/// Build the upstream path for proxying a recipe file.
fn build_recipe_upstream_path(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    file_path: &str,
) -> String {
    format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/files/{}",
        name,
        version,
        user,
        channel,
        revision,
        file_path.trim_start_matches('/')
    )
}

/// Build the upstream path for proxying a package file.
#[allow(clippy::too_many_arguments)]
fn build_package_upstream_path(
    name: &str,
    version: &str,
    user: &str,
    channel: &str,
    revision: &str,
    package_id: &str,
    pkg_revision: &str,
    file_path: &str,
) -> String {
    format!(
        "v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
        name,
        version,
        user,
        channel,
        revision,
        package_id,
        pkg_revision,
        file_path.trim_start_matches('/')
    )
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for recipe and package archives (#4108, on the #4098 gate)
// ---------------------------------------------------------------------------

/// The recipe and package files a Conan client reads as metadata, which
/// stream unscanned on a scanning repository (#4108). Matched exactly: the
/// client always asks for these spellings.
const CONAN_METADATA_FILES: &[&str] = &["conanfile.py", "conanmanifest.txt", "conaninfo.txt"];

/// The canonical `(cache_key, scannable)` decision for a proxied Conan file
/// (#4365 item 1). Like the Maven control, everything except a short
/// metadata allowlist ([`CONAN_METADATA_FILES`]) goes through the gate: the
/// `.tgz` archives (`conan_export.tgz`, `conan_sources.tgz`,
/// `conan_package.tgz`), and also any other file name, so an archive under
/// another name (a zstd `.tzst`, an upstream's own layout) is never streamed
/// unscanned. Cached under the upstream path the streaming arm commits to.
fn conan_file_serve_key(upstream_path: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::proxy_serve_key(upstream_path, |file| {
        !CONAN_METADATA_FILES.contains(&file)
    })
}

/// The Conan half of the generic gate (#4108). A Conan archive carries no
/// identity of its own (the reference lives in the URL and in the separate
/// `conaninfo.txt` / `conanfile.py`), so the rule is only that the bytes are
/// a readable gzipped tar. They are pinned as the `name/version` of the
/// requested reference (#4952), so the scanner grades that reference itself,
/// and graded on their contents too (a bundled `conanfile.txt` or
/// `conan.lock`, binaries the engine recognises).
struct ConanArchive {
    /// `(name, version)` of the requested reference, from the upstream path.
    reference: Option<(String, String)>,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for ConanArchive {
    const LABEL: &'static str = "conan archive";
    const CONTENT_TYPE: &'static str = "application/octet-stream";

    fn requested(&self) -> String {
        match &self.reference {
            Some((name, version)) => format!("conan archive of {name}/{version}"),
            None => "a conan archive".to_string(),
        }
    }

    fn identity(
        &self,
        _filename: &str,
        bytes: &bytes::Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        conan_archive_identity(self.reference.as_ref(), bytes)
    }
}

/// `(name, version)` of the reference a Conan v2 upstream path names
/// (`v2/conans/{name}/{version}/{user}/{channel}/...`), or `None` for any
/// other shape.
fn conan_reference_from_upstream_path(upstream_path: &str) -> Option<(String, String)> {
    let mut segments = upstream_path.trim_start_matches('/').split('/');
    if (segments.next(), segments.next()) != (Some("v2"), Some("conans")) {
        return None;
    }
    let name = segments.next().filter(|s| !s.is_empty())?;
    let version = segments.next().filter(|s| !s.is_empty())?;
    Some((name.to_string(), version.to_string()))
}

fn conan_archive_identity(
    reference: Option<&(String, String)>,
    bytes: &bytes::Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{read_tar_gz_entry, ArchiveIdentity};
    // No entry matches: a full header walk, which only a readable gzipped
    // tar survives.
    if let Err(e) = read_tar_gz_entry(bytes, |_| false) {
        return ArchiveIdentity::Unreadable(e);
    }
    match reference {
        Some((name, version)) => ArchiveIdentity::coordinate_pinned(
            crate::services::scanner_service::ComponentEcosystem::Conan,
            name,
            version,
        ),
        None => ArchiveIdentity::Unreadable("the path names no conan reference".to_string()),
    }
}

/// Inline scan-and-block for one Conan archive from one Remote repository
/// (#4108).
async fn serve_scanned_conan_archive(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    cache_key: &str,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let filename = cache_key.rsplit('/').next().unwrap_or(cache_key);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: crate::models::repository::RepositoryFormat::Conan,
        source_path: cache_key,
        cache_path: cache_key,
        filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: ConanArchive {
            reference: conan_reference_from_upstream_path(cache_key),
        },
        disposition: None,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of the recipe and package file routes (#4108):
/// `Ok(None)` for a file that is not an archive, or when nothing scans, so
/// the caller keeps its untouched path.
async fn serve_scanned_conan_file_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    upstream_path: &str,
    artifact_path: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    use crate::api::handlers::proxy_scan_archive::{LocalLookup, ScannedRoute};
    // #4365 item 3: on a proxying repository the reference and file path are
    // the upstream path and key the proxy cache, so an ambiguous one is a
    // 400 before anything is fetched, scanned or not.
    if repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual {
        crate::services::proxy_service::reject_ambiguous_client_path(upstream_path, false)
            .map_err(IntoResponse::into_response)?;
    }
    let serve_key = conan_file_serve_key(upstream_path);
    if !serve_key.scannable {
        return Ok(None);
    }
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let cache_key = serve_key.cache_key.as_str();
    let route = ScannedRoute {
        upstream_path: cache_key,
        lookup: LocalLookup::ExactPath(artifact_path),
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
            serve_scanned_conan_archive(
                state,
                proxy,
                (id, &key, &upstream_url),
                cache_key,
                policy,
                ctx,
            )
            .await
        },
    )
    .await
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn test_remote_recipe_file_download_streams_upstream_blob_1608() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "conan").await else {
            return;
        };
        let server = MockServer::start().await;
        let blob: &[u8] = b"\x00\x01\x02 #1608 phase4 streamed proxy blob \x03\x04\x05";
        Mock::given(method("GET"))
            .and(path(
                "/v2/conans/zlib/1.3/_/_/revisions/rev1/files/conan_sources.tgz",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/v2/conans/zlib/1.3/_/_/revisions/rev1/files/conan_sources.tgz",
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

    #[tokio::test]
    async fn test_remote_package_file_download_streams_upstream_blob_1608() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "conan").await else {
            return;
        };
        let server = MockServer::start().await;
        let blob: &[u8] = b"\x00\x01\x02 #1608 phase4 streamed proxy blob \x03\x04\x05";
        Mock::given(method("GET"))
            .and(path("/v2/conans/zlib/1.3/_/_/revisions/rev1/packages/pkgid123/revisions/prev1/files/conan_package.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(app, tdh::get(format!("/{key}/v2/conans/zlib/1.3/_/_/revisions/rev1/packages/pkgid123/revisions/prev1/files/conan_package.tgz", key = fx.repo_key))).await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 from streamed remote download, got {status}");
        }
        assert_eq!(&body[..], blob, "streamed body must equal upstream bytes");
        teardown().await;
    }

    #[tokio::test]
    async fn test_remote_recipe_files_list_forwards_upstream_2247() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "conan").await else {
            return;
        };
        let server = MockServer::start().await;
        // Upstream files-list for an uncached recipe revision. Pre-fix, the
        // Remote arm was missing so AK returned {"files":{}} (empty) and
        // `conan download` aborted with "no conanfile.py".
        Mock::given(method("GET"))
            .and(path("/v2/conans/zlib/1.3/_/_/revisions/rev1/files"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"files":{"conanfile.py":{},"conanmanifest.txt":{}}}"#),
            )
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/v2/conans/zlib/1.3/_/_/revisions/rev1/files",
                key = fx.repo_key
            )),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 from remote recipe files-list, got {status}");
        }
        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("files-list body must be JSON");
        let files = json
            .get("files")
            .and_then(|f| f.as_object())
            .cloned()
            .unwrap_or_default();
        let has_recipe = files.contains_key("conanfile.py");
        let has_manifest = files.contains_key("conanmanifest.txt");
        teardown().await;
        assert!(
            has_recipe,
            "remote recipe files-list must forward upstream 'conanfile.py' key (was empty pre-fix)"
        );
        assert!(
            has_manifest,
            "remote recipe files-list must forward upstream 'conanmanifest.txt' key"
        );
    }

    #[tokio::test]
    async fn test_remote_package_files_list_forwards_upstream_2247() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "conan").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/v2/conans/zlib/1.3/_/_/revisions/rev1/packages/pkgid123/revisions/prev1/files",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"files":{"conaninfo.txt":{},"conanmanifest.txt":{},"conan_package.tgz":{}}}"#,
            ))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(app, tdh::get(format!("/{key}/v2/conans/zlib/1.3/_/_/revisions/rev1/packages/pkgid123/revisions/prev1/files", key = fx.repo_key))).await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 from remote package files-list, got {status}");
        }
        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("files-list body must be JSON");
        let files = json
            .get("files")
            .and_then(|f| f.as_object())
            .cloned()
            .unwrap_or_default();
        let has_info = files.contains_key("conaninfo.txt");
        let has_manifest = files.contains_key("conanmanifest.txt");
        let has_pkg = files.contains_key("conan_package.tgz");
        teardown().await;
        assert!(
            has_info && has_manifest && has_pkg,
            "remote package files-list must forward all upstream file keys (was empty pre-fix)"
        );
    }

    #[test]
    fn test_parse_files_listing_json_2247() {
        // Happy path: reads the .files object keys.
        let body = br#"{"files":{"conanfile.py":{},"conanmanifest.txt":{}}}"#;
        let mut names = super::parse_files_listing_json(body);
        names.sort();
        assert_eq!(names, vec!["conanfile.py", "conanmanifest.txt"]);
        // Malformed body degrades to an empty Vec (caller falls back to local).
        assert!(super::parse_files_listing_json(b"not json").is_empty());
        // Missing `files` key also yields empty.
        assert!(super::parse_files_listing_json(br#"{"other":1}"#).is_empty());
    }

    use super::*;

    #[tokio::test]
    async fn ping_returns_revisions_capability() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        let app = f.router();
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/{}/v2/ping", f.repo_key))
            .body(Body::empty())
            .expect("build request");
        let resp = tower::ServiceExt::oneshot(app, req).await.expect("oneshot");

        assert_eq!(resp.status(), StatusCode::OK);
        let capabilities = resp
            .headers()
            .get("x-conan-server-capabilities")
            .expect("x-conan-server-capabilities header must be present")
            .to_str()
            .expect("header value must be ASCII")
            .to_string();
        assert!(
            capabilities.contains("revisions"),
            "capability header must advertise 'revisions', got: {capabilities}"
        );

        f.teardown().await;
    }

    #[tokio::test]
    async fn ping_returns_404_when_repo_missing() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        let bogus_key = format!("nonexistent-{}", uuid::Uuid::new_v4());
        let app = f.router();
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/{}/v2/ping", bogus_key))
            .body(Body::empty())
            .expect("build request");
        let resp = tower::ServiceExt::oneshot(app, req).await.expect("oneshot");

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        f.teardown().await;
    }

    #[test]
    fn build_files_listing_json_empty() {
        let json = build_files_listing_json(Vec::new());
        assert_eq!(json, serde_json::json!({ "files": {} }));
    }

    #[test]
    fn build_files_listing_json_with_filenames() {
        let json = build_files_listing_json(vec![
            "conanfile.py".to_string(),
            "conanmanifest.txt".to_string(),
            "conan_export.tgz".to_string(),
        ]);
        let files = json
            .get("files")
            .and_then(|v| v.as_object())
            .expect("response must have a 'files' object");
        assert_eq!(files.len(), 3);
        for name in ["conanfile.py", "conanmanifest.txt", "conan_export.tgz"] {
            assert_eq!(
                files.get(name),
                Some(&serde_json::json!({})),
                "missing or wrong value for {name}"
            );
        }
    }

    #[test]
    fn files_listing_response_returns_200_json() {
        let resp = files_listing_response(vec!["conanfile.py".to_string()]);
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(ct, "application/json");
    }

    #[test]
    fn files_listing_response_empty_returns_200() {
        let resp = files_listing_response(Vec::new());
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn build_files_listing_json_preserves_order_independent_keys() {
        // Verify that duplicate filenames collapse to one entry (last wins
        // with serde_json::Map insert semantics).
        let json =
            build_files_listing_json(vec!["conanfile.py".to_string(), "conanfile.py".to_string()]);
        let files = json
            .get("files")
            .and_then(|v| v.as_object())
            .expect("files object");
        assert_eq!(
            files.len(),
            1,
            "duplicate filenames should collapse to one key"
        );
    }

    // -----------------------------------------------------------------------
    // normalize_user
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_user_underscore() {
        assert_eq!(normalize_user("_"), "_");
    }

    #[test]
    fn test_normalize_user_custom() {
        assert_eq!(normalize_user("myuser"), "myuser");
    }

    #[test]
    fn test_normalize_user_empty() {
        assert_eq!(normalize_user(""), "");
    }

    // -----------------------------------------------------------------------
    // normalize_channel
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_channel_underscore() {
        assert_eq!(normalize_channel("_"), "_");
    }

    #[test]
    fn test_normalize_channel_custom() {
        assert_eq!(normalize_channel("stable"), "stable");
    }

    #[test]
    fn test_normalize_channel_empty() {
        assert_eq!(normalize_channel(""), "");
    }

    // -----------------------------------------------------------------------
    // recipe_storage_key
    // -----------------------------------------------------------------------

    /// The key a new object gets on a filesystem backend, where it stays the
    /// legacy flat `conan/{path}` key whatever the scheme (#4694).
    fn recipe_storage_key_on_filesystem(
        name: &str,
        version: &str,
        user: &str,
        channel: &str,
        revision: &str,
        file_path: &str,
    ) -> String {
        conan_storage_key(
            crate::storage::StorageKeyScheme::RepoScoped,
            "filesystem",
            uuid::Uuid::nil(),
            &recipe_storage_path(name, version, user, channel, revision, file_path),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn package_storage_key_on_filesystem(
        name: &str,
        version: &str,
        user: &str,
        channel: &str,
        revision: &str,
        package_id: &str,
        pkg_revision: &str,
        file_path: &str,
    ) -> String {
        conan_storage_key(
            crate::storage::StorageKeyScheme::RepoScoped,
            "filesystem",
            uuid::Uuid::nil(),
            &package_storage_path(
                name,
                version,
                user,
                channel,
                revision,
                package_id,
                pkg_revision,
                file_path,
            ),
        )
    }

    /// #4694: a shared cloud namespace gets the repo-scoped key for recipe
    /// and package files alike, and the `STORAGE_KEY_SCHEME=flat` opt-out
    /// keeps the legacy shared key.
    #[test]
    fn test_conan_storage_key_is_repo_scoped_on_cloud_4694() {
        use crate::storage::StorageKeyScheme;
        let repo_id = uuid::Uuid::new_v4();
        let recipe = recipe_storage_path("zlib", "1.2.13", "_", "_", "abc123", "conan_export.tgz");
        let package = package_storage_path(
            "zlib",
            "1.2.13",
            "_",
            "_",
            "abc123",
            "pkgid",
            "pkgrev",
            "conan_package.tgz",
        );
        for backend in ["s3", "gcs", "azure"] {
            for path in [&recipe, &package] {
                assert_eq!(
                    conan_storage_key(StorageKeyScheme::RepoScoped, backend, repo_id, path),
                    format!("conan/{repo_id}/{path}"),
                    "{backend}"
                );
                assert_eq!(
                    conan_storage_key(StorageKeyScheme::Flat, backend, repo_id, path),
                    format!("conan/{path}"),
                    "{backend}"
                );
            }
        }
    }

    #[test]
    fn test_recipe_storage_key_basic() {
        let key =
            recipe_storage_key_on_filesystem("zlib", "1.2.13", "_", "_", "abc123", "conanfile.py");
        assert_eq!(key, "conan/zlib/1.2.13/_/_/recipe/abc123/conanfile.py");
    }

    #[test]
    fn test_recipe_storage_key_with_user_and_channel() {
        let key = recipe_storage_key_on_filesystem(
            "boost",
            "1.80.0",
            "myuser",
            "stable",
            "def456",
            "conanmanifest.txt",
        );
        assert_eq!(
            key,
            "conan/boost/1.80.0/myuser/stable/recipe/def456/conanmanifest.txt"
        );
    }

    #[test]
    fn test_recipe_storage_key_leading_slash_in_path() {
        let key =
            recipe_storage_key_on_filesystem("zlib", "1.0", "_", "_", "rev1", "/conanfile.py");
        assert_eq!(key, "conan/zlib/1.0/_/_/recipe/rev1/conanfile.py");
    }

    // -----------------------------------------------------------------------
    // package_storage_key
    // -----------------------------------------------------------------------

    #[test]
    fn test_package_storage_key_basic() {
        let key = package_storage_key_on_filesystem(
            "zlib",
            "1.2.13",
            "_",
            "_",
            "abc123",
            "pkg-id-1",
            "pkg-rev-1",
            "conan_package.tgz",
        );
        assert_eq!(
            key,
            "conan/zlib/1.2.13/_/_/package/abc123/pkg-id-1/pkg-rev-1/conan_package.tgz"
        );
    }

    #[test]
    fn test_package_storage_key_leading_slash() {
        let key = package_storage_key_on_filesystem(
            "zlib",
            "1.0",
            "_",
            "_",
            "rev1",
            "pkgid",
            "pkgrev",
            "/conan_package.tgz",
        );
        assert_eq!(
            key,
            "conan/zlib/1.0/_/_/package/rev1/pkgid/pkgrev/conan_package.tgz"
        );
    }

    // -----------------------------------------------------------------------
    // recipe_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_recipe_artifact_path_basic() {
        let path = recipe_artifact_path("zlib", "1.2.13", "_", "_", "abc123", "conanfile.py");
        assert_eq!(path, "zlib/1.2.13/_/_/revisions/abc123/files/conanfile.py");
    }

    #[test]
    fn test_recipe_artifact_path_with_user() {
        let path =
            recipe_artifact_path("boost", "1.80", "myuser", "stable", "rev1", "conanfile.py");
        assert_eq!(
            path,
            "boost/1.80/myuser/stable/revisions/rev1/files/conanfile.py"
        );
    }

    #[test]
    fn test_recipe_artifact_path_strips_leading_slash() {
        let path = recipe_artifact_path("zlib", "1.0", "_", "_", "rev1", "/conanfile.py");
        assert_eq!(path, "zlib/1.0/_/_/revisions/rev1/files/conanfile.py");
    }

    // -----------------------------------------------------------------------
    // package_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_package_artifact_path_basic() {
        let path = package_artifact_path(
            "zlib",
            "1.2.13",
            "_",
            "_",
            "rev1",
            "pkgid",
            "pkgrev",
            "conan_package.tgz",
        );
        assert_eq!(
            path,
            "zlib/1.2.13/_/_/revisions/rev1/packages/pkgid/revisions/pkgrev/files/conan_package.tgz"
        );
    }

    #[test]
    fn test_package_artifact_path_strips_leading_slash() {
        let path = package_artifact_path(
            "zlib",
            "1.0",
            "_",
            "_",
            "rev1",
            "pkgid",
            "pkgrev",
            "/file.tgz",
        );
        assert_eq!(
            path,
            "zlib/1.0/_/_/revisions/rev1/packages/pkgid/revisions/pkgrev/files/file.tgz"
        );
    }

    // -----------------------------------------------------------------------
    // content_type_for_conan_file
    // -----------------------------------------------------------------------

    #[test]
    fn test_content_type_for_conan_file_python() {
        assert_eq!(content_type_for_conan_file("conanfile.py"), "text/plain");
    }

    #[test]
    fn test_content_type_for_conan_file_txt() {
        assert_eq!(
            content_type_for_conan_file("conanmanifest.txt"),
            "text/plain"
        );
    }

    #[test]
    fn test_content_type_for_conan_file_tgz() {
        assert_eq!(
            content_type_for_conan_file("conan_package.tgz"),
            "application/gzip"
        );
    }

    #[test]
    fn test_content_type_for_conan_file_tar_gz() {
        assert_eq!(
            content_type_for_conan_file("conan_sources.tar.gz"),
            "application/gzip"
        );
    }

    #[test]
    fn test_content_type_for_conan_file_other() {
        assert_eq!(
            content_type_for_conan_file("conaninfo"),
            "application/octet-stream"
        );
    }

    #[test]
    fn test_content_type_for_conan_file_no_extension() {
        assert_eq!(
            content_type_for_conan_file("somefile"),
            "application/octet-stream"
        );
    }

    // -----------------------------------------------------------------------
    // SearchQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_query_with_q() {
        let json = r#"{"q": "zlib*"}"#;
        let q: SearchQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.q, Some("zlib*".to_string()));
    }

    #[test]
    fn test_search_query_empty() {
        let json = r#"{}"#;
        let q: SearchQuery = serde_json::from_str(json).unwrap();
        assert!(q.q.is_none());
    }

    // -----------------------------------------------------------------------
    // conan_glob_to_like
    // -----------------------------------------------------------------------

    #[test]
    fn test_conan_glob_to_like_wildcard() {
        assert_eq!(conan_glob_to_like("zlib*"), "zlib%");
    }

    #[test]
    fn test_conan_glob_to_like_all() {
        assert_eq!(conan_glob_to_like("*"), "%");
    }

    #[test]
    fn test_conan_glob_to_like_no_wildcard() {
        assert_eq!(conan_glob_to_like("exact"), "exact");
    }

    #[test]
    fn test_conan_glob_to_like_multiple_wildcards() {
        assert_eq!(conan_glob_to_like("*lib*"), "%lib%");
    }

    #[test]
    fn test_conan_glob_to_like_empty() {
        assert_eq!(conan_glob_to_like(""), "");
    }

    /// #7279: only `*` is a wildcard, `_` and `%` match themselves
    #[test]
    fn test_conan_glob_to_like_escapes_like_wildcards() {
        assert_eq!(conan_glob_to_like("zlib/*@_/_"), r"zlib/%@\_/\_");
        assert_eq!(conan_glob_to_like("a%b"), r"a\%b");
        assert_eq!(conan_glob_to_like(r"a\b"), r"a\\b");
    }

    // -----------------------------------------------------------------------
    // build_conan_reference
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_conan_reference_basic() {
        assert_eq!(
            build_conan_reference("zlib", "1.2.13", "_", "_"),
            "zlib/1.2.13@_/_"
        );
    }

    #[test]
    fn test_build_conan_reference_boost() {
        assert_eq!(
            build_conan_reference("boost", "1.80.0", "_", "_"),
            "boost/1.80.0@_/_"
        );
    }

    #[test]
    fn test_build_conan_reference_empty_version() {
        assert_eq!(build_conan_reference("pkg", "", "_", "_"), "pkg/@_/_");
    }

    // -----------------------------------------------------------------------
    // build_recipe_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_recipe_metadata_basic() {
        let meta = build_recipe_metadata("zlib", "1.2.13", "_", "_", "rev1", "conanfile.py");
        assert_eq!(meta["name"], "zlib");
        assert_eq!(meta["version"], "1.2.13");
        assert_eq!(meta["user"], "_");
        assert_eq!(meta["channel"], "_");
        assert_eq!(meta["revision"], "rev1");
        assert_eq!(meta["type"], "recipe");
        assert_eq!(meta["file"], "conanfile.py");
    }

    #[test]
    fn test_build_recipe_metadata_strips_slash() {
        let meta = build_recipe_metadata("zlib", "1.0", "_", "_", "r", "/conanfile.py");
        assert_eq!(meta["file"], "conanfile.py");
    }

    #[test]
    fn test_build_recipe_metadata_custom_user_channel() {
        let meta = build_recipe_metadata("boost", "1.80", "myuser", "stable", "r1", "file.txt");
        assert_eq!(meta["user"], "myuser");
        assert_eq!(meta["channel"], "stable");
    }

    // -----------------------------------------------------------------------
    // build_package_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_package_metadata_basic() {
        let meta = build_package_metadata(
            "zlib",
            "1.2.13",
            "_",
            "_",
            "rev1",
            "pkgid",
            "pkgrev",
            "conan_package.tgz",
        );
        assert_eq!(meta["name"], "zlib");
        assert_eq!(meta["type"], "package");
        assert_eq!(meta["packageId"], "pkgid");
        assert_eq!(meta["packageRevision"], "pkgrev");
        assert_eq!(meta["file"], "conan_package.tgz");
    }

    #[test]
    fn test_build_package_metadata_strips_slash() {
        let meta = build_package_metadata("z", "1.0", "_", "_", "r", "p", "pr", "/file.tgz");
        assert_eq!(meta["file"], "file.tgz");
    }

    #[test]
    fn test_build_package_metadata_all_fields_present() {
        let meta = build_package_metadata("n", "v", "u", "c", "r", "pi", "pr", "f");
        assert!(meta.get("name").is_some());
        assert!(meta.get("version").is_some());
        assert!(meta.get("user").is_some());
        assert!(meta.get("channel").is_some());
        assert!(meta.get("revision").is_some());
        assert!(meta.get("packageId").is_some());
        assert!(meta.get("packageRevision").is_some());
        assert!(meta.get("type").is_some());
        assert!(meta.get("file").is_some());
    }

    // -----------------------------------------------------------------------
    // build_recipe_upstream_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_recipe_upstream_path_basic() {
        let path = build_recipe_upstream_path("zlib", "1.2.13", "_", "_", "rev1", "conanfile.py");
        assert_eq!(
            path,
            "v2/conans/zlib/1.2.13/_/_/revisions/rev1/files/conanfile.py"
        );
    }

    #[test]
    fn test_build_recipe_upstream_path_strips_slash() {
        let path = build_recipe_upstream_path("z", "1.0", "_", "_", "r", "/file.py");
        assert_eq!(path, "v2/conans/z/1.0/_/_/revisions/r/files/file.py");
    }

    #[test]
    fn test_build_recipe_upstream_path_custom_user() {
        let path =
            build_recipe_upstream_path("boost", "1.80", "user", "stable", "r1", "manifest.txt");
        assert_eq!(
            path,
            "v2/conans/boost/1.80/user/stable/revisions/r1/files/manifest.txt"
        );
    }

    // -----------------------------------------------------------------------
    // build_package_upstream_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_package_upstream_path_basic() {
        let path = build_package_upstream_path(
            "zlib",
            "1.2.13",
            "_",
            "_",
            "rev1",
            "pkgid",
            "pkgrev",
            "conan_package.tgz",
        );
        assert_eq!(
            path,
            "v2/conans/zlib/1.2.13/_/_/revisions/rev1/packages/pkgid/revisions/pkgrev/files/conan_package.tgz"
        );
    }

    #[test]
    fn test_build_package_upstream_path_strips_slash() {
        let path = build_package_upstream_path("z", "1.0", "_", "_", "r", "p", "pr", "/f.tgz");
        assert!(path.ends_with("/f.tgz"));
        assert!(!path.ends_with("//f.tgz"));
    }

    #[test]
    fn test_build_package_upstream_path_custom_user_channel() {
        let path = build_package_upstream_path(
            "boost", "1.80", "myuser", "stable", "r1", "pid", "prev", "file",
        );
        assert!(path.contains("/myuser/stable/"));
    }

    // -----------------------------------------------------------------------
    // test_helpers — shared scaffolding for DB-backed handler tests.
    //
    // Phase 1 agents build on this: they add `mod agent{N}_<area>` submodules
    // inside `mod tests` and call `super::test_helpers::*` from them. All
    // DB-backed tests must start with
    //
    //     let Some(pool) = test_helpers::try_pool().await else { return; };
    //
    // so they skip cleanly when `DATABASE_URL` is unset or unreachable.
    //
    // AuthExtension injection (resolved R2):
    //   Handlers extract `Extension<Option<AuthExtension>>`. In axum 0.7
    //   `Extension<T>` looks up exactly `T` in request extensions, so we
    //   insert `Option<AuthExtension>` (wrapped in `Some`) via
    //   `.layer(Extension(Some(auth)))`. See `router_with_auth` below.
    // -----------------------------------------------------------------------

    #[allow(dead_code)]
    pub(super) mod test_helpers {
        use std::path::PathBuf;
        use std::sync::Arc;

        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use axum::{Extension, Router};
        use bytes::Bytes;
        use sqlx::PgPool;
        use tower::ServiceExt;
        use uuid::Uuid;

        use crate::api::middleware::auth::AuthExtension;
        use crate::api::{AppState, SharedState};
        use crate::config::Config;

        // ------------------------------------------------------------------
        // Pool acquisition
        // ------------------------------------------------------------------

        /// Connect to the test database. Returns `None` if `DATABASE_URL` is
        /// unset or the pool cannot be established (e.g. Postgres is not
        /// running). All DB-backed tests start with
        /// `let Some(pool) = try_pool().await else { return; };` so the suite
        /// is a no-op in environments without Postgres.
        pub(crate) async fn try_pool() -> Option<PgPool> {
            // Skip only when no DB is configured/reachable AND not required; a
            // connect failure under AK_TESTS_REQUIRE_DB panics (no fiction-green,
            // #2924).
            crate::testing::try_pool_with(5).await
        }

        // ------------------------------------------------------------------
        // Config + SharedState construction
        // ------------------------------------------------------------------

        fn test_config(storage_path: &str) -> Config {
            Config {
                scan_worker_enabled: true,
                scan_queue_enabled: false,
                scan_worker_concurrency: None,
                scan_worker_trivy_adapter_url: None,
                scan_rescan_max_per_day: 0,
                database_url: std::env::var("DATABASE_URL").unwrap_or_default(),
                bind_address: "127.0.0.1:0".into(),
                log_level: "error".into(),
                storage_backend: "filesystem".into(),
                environment: "development".into(),
                storage_path: storage_path.into(),
                s3_bucket: None,
                backup_s3_bucket: None,
                gcs_bucket: None,
                s3_region: None,
                s3_endpoint: None,
                jwt_secret: "test-secret-at-least-32-bytes-long-for-testing".into(),
                signature_expiry_seconds: 604_800,
                signing_key_rotation_overlap_secs: 1_209_600,
                signing_auto_migrate_legacy_keys: false,
                jwt_expiration_secs: 86400,
                jwt_access_token_expiry_minutes: 30,
                jwt_refresh_token_expiry_days: 7,
                oidc_issuer: None,
                oidc_client_id: None,
                oidc_client_secret: None,
                ldap_url: None,
                ldap_base_dn: None,
                trivy_url: None,
                trivy_adapter_url: None,
                incus_scanner_enabled: true,
                trivy_ignore_embedded_pom_declarations: false,
                openscap_url: None,
                openscap_profile: "standard".into(),
                opensearch_url: None,
                opensearch_username: None,
                opensearch_password: None,
                opensearch_allow_invalid_certs: false,
                opensearch_index_prefix: String::new(),
                scan_workspace_path: "/tmp/scan".into(),
                demo_mode: false,
                guest_access_enabled: true,
                guest_access_env_pinned: false,
                expose_detailed_health: false,
                readyz_require_search: false,
                setup_password_hint: None,
                grpc_reflection_enabled: false,
                swagger_enabled: false,
                plugins_enabled: true,
                terraform_default_repo: None,
                plugins_require_signed: true,
                plugins_require_signed_manifest: false,
                plugins_trusted_pubkey: None,
                conda_attestation_require_verified: true,
                conda_attestation_issuers: Vec::new(),
                conda_attestation_identities: Vec::new(),
                conda_attestation_public_keys: Vec::new(),
                peer_instance_name: "test".into(),
                peer_public_endpoint: "http://localhost:8080".into(),
                peer_api_key: "test-key".into(),
                dependency_track_url: None,
                dependency_track_enabled: false,
                otel_exporter_otlp_endpoint: None,
                otel_service_name: "test".into(),
                gc_trash_retention_days: 0,
                gc_schedule: "0 0 * * * *".into(),
                storage_stats_schedule: "0 0 */4 * * *".into(),
                blob_gc_enabled: false,
                maven_flat_gc_enabled: false,
                blob_gc_sweep_grace_secs: 3600,
                blob_gc_min_age_secs: crate::services::storage_gc_service::MIN_BLOB_AGE_SECS,
                lifecycle_check_interval_secs: 60,
                stuck_scan_threshold_secs: 1800,
                stuck_scan_check_interval_secs: 600,
                stuck_scan_reap_limit: 1000,
                allow_local_admin_login: false,
                sso_disable_admin_break_glass: false,
                oidc_silent_sso_enabled: true,
                device_auth: Default::default(),
                proxy_upstream: Default::default(),
                totp_policy: None,
                api_token_expiry_policy: None,
                max_upload_size_bytes: 10_737_418_240,
                quotas: Default::default(),
                metrics_port: None,
                grpc_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
                metrics_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
                database_max_connections: 20,
                database_min_connections: 5,
                database_acquire_timeout_secs: 30,
                database_request_acquire_wait_ms: None,
                database_probe_connections: 1,
                database_request_concurrency: None,
                database_request_credentialed_reserve_percent: 25,
                database_request_client_share_percent: 25,
                database_idle_timeout_secs: 600,
                database_max_lifetime_secs: 1800,
                database_tcp_keepalives: true,
                auth_max_concurrency: crate::services::auth_service::TEST_AUTH_MAX_CONCURRENCY,
                global_max_concurrency: 512,
                global_request_timeout_secs: 120,
                proxy_scan_queue_wait_secs: 60,
                http_header_read_timeout_secs: 10,
                http_keep_alive_timeout_secs: 75,
                http_listen_backlog: 0,
                upload_progress_window_secs: 60,
                upload_min_progress_bytes: 16 * 1024,
                upload_max_in_flight_per_principal: 64,
                rate_limit_enabled: true,
                rate_limit_auth_per_window: 120,
                rate_limit_sso_per_window: 120,
                rate_limit_api_per_window: 5000,
                rate_limit_registry_per_window: 100000,
                rate_limit_registry_per_ip_per_window: 50000,
                rate_limit_search_per_window: 300,
                rate_limit_presign_per_window: 30,

                rate_limit_login_global_per_window: 8192,
                rate_limit_login_per_window: 10,
                rate_limit_login_window_secs: 900,
                rate_limit_login_failed_per_ip_per_window: 30,
                rate_limit_login_failed_per_ip_window_secs: 300,
                rate_limit_password_change_per_window: 5,
                rate_limit_password_change_window_secs: 900,
                rate_limit_window_secs: 60,
                rate_limit_exempt_usernames: Vec::new(),
                rate_limit_exempt_service_accounts: false,
                rate_limit_trusted_cidrs: Vec::new(),
                rate_limit_trusted_proxy_cidrs: Vec::new(),
                xff_trusted_for_authz: false,
                account_lockout_threshold: 5,
                account_lockout_duration_minutes: 30,
                quarantine_enabled: false,
                quarantine_duration_minutes: 60,
                password_history_count: 0,
                password_expiry_days: 0,
                password_expiry_warning_days: vec![14, 7, 1],
                password_expiry_check_interval_secs: 3600,
                password_min_length: 8,
                password_max_length: 128,
                password_require_uppercase: false,
                password_require_lowercase: false,
                password_require_digit: false,
                password_require_special: false,
                password_min_strength: 0,
                presigned_downloads_enabled: false,
                presigned_download_expiry_secs: 300,
                download_verify_checksums: true,
                oci_presign_repair_check_interval_secs: 24 * 60 * 60,
                storage_scrub_interval_secs: 0,
                storage_scrub_max_objects: 500,
                storage_scrub_max_bytes: 2 << 30,
                proxy_singleflight_advisory_locks_enabled: false,
                proxy_singleflight_lock_poll_interval_ms: 200,
                proxy_singleflight_lock_wait_timeout_secs: 65,
                proxy_stale_if_error_grace_secs:
                    crate::services::cache_classifier::STALE_IF_ERROR_GRACE_SECS,
                audit_upstream_fetches: Default::default(),
                oci_virtual_negative_cache_ttl_ms:
                    crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
                npm_virtual_negative_cache_ttl_ms:
                    crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
                oci_virtual_negative_cache_max_entries:
                    crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
                npm_virtual_negative_cache_max_entries:
                    crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
                smtp_host: None,
                smtp_port: 587,
                smtp_username: None,
                smtp_password: None,
                smtp_from_address: "noreply@artifact-keeper.local".to_string(),
                smtp_tls_mode: "starttls".to_string(),
                smtp_tls_ca_cert: None,
                smtp_tls_ca_cert_source: None,
                smtp_tls_skip_verify: false,
                npm_packument_cache_enabled: true,
                npm_packument_cache_fresh_ttl_secs: 300,
                npm_packument_cache_stale_max_secs: 86_400,
                npm_packument_cache_redis_url: None,
                npm_attestation_negative_cache_enabled: true,
                npm_attestation_negative_cache_ttl_secs: 86_400,
                npm_upstream_feed_enabled: false,
                upstream_jobs_paused: false,
                npm_upstream_feed_url:
                    crate::services::upstream_feed::NPM_REPLICATION_FEED_DEFAULT_URL.into(),
                scan_token_ttl_seconds: 300,
            }
        }

        /// Build a `SharedState` backed by `FilesystemStorage` rooted at
        /// `storage_path`. Pattern mirrored from
        /// `backend/tests/incus_upload_tests.rs::build_state`.
        pub fn build_state(pool: PgPool, storage_path: &str) -> SharedState {
            let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
                crate::storage::filesystem::FilesystemStorage::new(storage_path),
            );
            // Production parity (#3368): the registry knows the global storage
            // root, matching `test_db_helpers`' filesystem builders, so
            // reserved bucket-root namespaces resolve there.
            let registry = Arc::new(
                crate::storage::StorageRegistry::new(
                    std::collections::HashMap::new(),
                    "filesystem".to_string(),
                )
                .with_filesystem_bucket_root(storage_path),
            );
            Arc::new(AppState::new(
                test_config(storage_path),
                pool,
                storage,
                registry,
            ))
        }

        // ------------------------------------------------------------------
        // DB fixture helpers
        // ------------------------------------------------------------------

        /// Insert a test user with a bcrypt-hashed password (cost=4 for speed).
        /// Returns `(user_id, username, password)`. Username is UUID-suffixed
        /// so parallel tests on the same DB do not collide.
        pub(crate) async fn create_user(pool: &PgPool) -> (Uuid, String, String) {
            let id = Uuid::new_v4();
            let username = format!("conan-test-u-{}", id);
            let password = "conan-test-pw".to_string();
            let hash = bcrypt::hash(&password, 4).expect("bcrypt hash failed");
            // Watermark columns backdated 60s: conan tests login via the
            // real endpoint, whose token must not race the DB-clock-stamped
            // creation watermark across node clock skew.
            sqlx::query(
                r#"
                INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active,
                                   password_changed_at, privileges_changed_at, created_at, updated_at)
                VALUES ($1, $2, $3, $4, 'local', false, true,
                        NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds',
                        NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds')
                "#,
            )
            .bind(id)
            .bind(&username)
            .bind(format!("{}@test.local", username))
            .bind(&hash)
            .execute(pool)
            .await
            .expect("failed to create test user");
            (id, username, password)
        }

        /// Insert a test Conan repository. Returns `(repo_id, repo_key, storage_dir)`.
        /// `repo_type` is `"local"` | `"remote"` | `"virtual"`. The repo key is
        /// UUID-suffixed so parallel tests on the same DB do not collide.
        pub(crate) async fn create_conan_repo(
            pool: &PgPool,
            repo_type: &str,
        ) -> (Uuid, String, PathBuf) {
            let id = Uuid::new_v4();
            let key = format!("conan-test-{}", id);
            let storage_dir = std::env::temp_dir().join(format!("conan-test-{}", id));
            std::fs::create_dir_all(&storage_dir).expect("create storage dir");

            // Remote repos require a non-null upstream_url (check constraint).
            let upstream_url: Option<&str> = if repo_type == "remote" {
                Some("https://center.conan.io")
            } else {
                None
            };

            let sql = format!(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
                 VALUES ($1, $2, $3, $4, '{}'::repository_type, 'conan'::repository_format, $5)",
                repo_type
            );
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(&key)
                .bind(format!("conan-test-{}", id))
                .bind(&*storage_dir.to_string_lossy())
                .bind(upstream_url)
                .execute(pool)
                .await
                .expect("failed to create test conan repo");

            (id, key, storage_dir)
        }

        // ------------------------------------------------------------------
        // AuthExtension + Router construction
        // ------------------------------------------------------------------

        /// Construct a non-admin, non-API-token `AuthExtension` suitable for
        /// injection via a bare `Extension` layer. See the module-level R2
        /// note on injection semantics.
        pub fn make_auth(user_id: Uuid, username: &str) -> AuthExtension {
            AuthExtension {
                user_id,
                username: username.to_string(),
                email: format!("{}@test.local", username),
                is_admin: false,
                is_api_token: false,
                is_service_account: false,
                scopes: None,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
                iat_ms: None,
            }
        }

        /// Build the conan router + state with an `Option<AuthExtension>`
        /// pre-injected, bypassing real Basic auth middleware.
        ///
        /// Winning injection pattern (axum 0.7): `Extension<Option<T>>` looks
        /// up exactly `Option<T>` in request extensions, so we insert
        /// `Some(auth)` here — not a bare `AuthExtension`. Inserting the bare
        /// value would leave the handler's `Option<AuthExtension>` lookup
        /// empty and `require_auth_basic` would return 401.
        ///
        /// `make_auth` models a password principal, so the credential expiry
        /// `repo_visibility_middleware` would record for it is "never".
        pub fn router_with_auth(state: SharedState, auth: AuthExtension) -> Router {
            super::router()
                .with_state(state)
                .layer(Extension::<Option<AuthExtension>>(Some(auth)))
                .layer(Extension(
                    crate::api::middleware::auth::PresentedCredential::PASSWORD,
                ))
        }

        /// Build the conan router + state with NO auth injected. Used for
        /// 401 negative-path tests where we want the handler's
        /// `require_auth_basic(None, ...)` to fire.
        pub fn router_anon(state: SharedState) -> Router {
            // Insert an explicit `Option<AuthExtension>::None` so the handler's
            // `Extension<Option<AuthExtension>>` extractor succeeds with `None`
            // rather than failing the extraction entirely.
            super::router()
                .with_state(state)
                .layer(Extension::<Option<AuthExtension>>(None))
        }

        // ------------------------------------------------------------------
        // HTTP sugar
        // ------------------------------------------------------------------

        /// Build a `"Basic <base64(user:pass)>"` header value.
        pub fn basic_auth(user: &str, pass: &str) -> String {
            use base64::Engine;
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass));
            format!("Basic {}", encoded)
        }

        /// Dispatch a request through the router and collect the full body.
        pub(crate) async fn send(app: Router, req: Request<Body>) -> (StatusCode, Bytes) {
            let resp = app.oneshot(req).await.expect("router oneshot failed");
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 16 * 1024 * 1024)
                .await
                .expect("collect body");
            (status, body)
        }

        // ------------------------------------------------------------------
        // Composite upload helpers (used 3+ times across Phase 1 agents)
        // ------------------------------------------------------------------

        /// PUT a recipe file through the router and return the status code.
        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn upload_recipe_file(
            state: &SharedState,
            auth: &AuthExtension,
            repo_key: &str,
            name: &str,
            version: &str,
            user: &str,
            channel: &str,
            revision: &str,
            file_name: &str,
            body: &[u8],
        ) -> StatusCode {
            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/{}/{}/{}/{}/revisions/{}/files/{}",
                repo_key, name, version, user, channel, revision, file_name
            );
            let req = Request::builder()
                .method("PUT")
                .uri(uri)
                .header("Authorization", basic_auth(&auth.username, "irrelevant"))
                .body(Body::from(body.to_vec()))
                .expect("build request");
            let (status, _body) = send(app, req).await;
            status
        }

        /// PUT a package file through the router and return the status code.
        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn upload_package_file(
            state: &SharedState,
            auth: &AuthExtension,
            repo_key: &str,
            name: &str,
            version: &str,
            user: &str,
            channel: &str,
            revision: &str,
            package_id: &str,
            pkg_revision: &str,
            file_name: &str,
            body: &[u8],
        ) -> StatusCode {
            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
                repo_key,
                name,
                version,
                user,
                channel,
                revision,
                package_id,
                pkg_revision,
                file_name,
            );
            let req = Request::builder()
                .method("PUT")
                .uri(uri)
                .header("Authorization", basic_auth(&auth.username, "irrelevant"))
                .body(Body::from(body.to_vec()))
                .expect("build request");
            let (status, _body) = send(app, req).await;
            status
        }

        // ------------------------------------------------------------------
        // Direct DB seed helpers (bypass the upload handler)
        //
        // Used by tests that exercise read handlers without also exercising
        // the upload path. Mirrors the metadata JSON shape written by
        // `recipe_file_upload` and `package_file_upload`.
        // ------------------------------------------------------------------

        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn seed_recipe_row(
            pool: &PgPool,
            repo_id: Uuid,
            name: &str,
            version: &str,
            user: &str,
            channel: &str,
            revision: &str,
            file_name: &str,
        ) -> Uuid {
            let artifact_id = Uuid::new_v4();
            let path = format!(
                "{}/{}/{}/{}/revisions/{}/files/{}",
                name,
                version,
                user,
                channel,
                revision,
                file_name.trim_start_matches('/'),
            );
            let storage_key = format!(
                "conan/{}/{}/{}/{}/recipe/{}/{}",
                name,
                version,
                user,
                channel,
                revision,
                file_name.trim_start_matches('/'),
            );
            // Distinct checksum per row so UNIQUE(repo_id, path) collisions
            // don't silently mask test errors.
            let checksum = format!("{:0>64}", artifact_id.simple().to_string());

            sqlx::query(
                r#"
                INSERT INTO artifacts (
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, content_type, storage_key
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(artifact_id)
            .bind(repo_id)
            .bind(&path)
            .bind(name)
            .bind(version)
            .bind(0i64)
            .bind(&checksum)
            .bind("text/plain")
            .bind(&storage_key)
            .execute(pool)
            .await
            .expect("seed artifact row");

            let metadata = serde_json::json!({
                "name": name,
                "version": version,
                "user": user,
                "channel": channel,
                "revision": revision,
                "type": "recipe",
                "file": file_name.trim_start_matches('/'),
            });

            sqlx::query(
                r#"
                INSERT INTO artifact_metadata (artifact_id, format, metadata)
                VALUES ($1, 'conan', $2)
                "#,
            )
            .bind(artifact_id)
            .bind(&metadata)
            .execute(pool)
            .await
            .expect("seed artifact metadata");

            artifact_id
        }

        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn seed_package_row(
            pool: &PgPool,
            repo_id: Uuid,
            name: &str,
            version: &str,
            user: &str,
            channel: &str,
            revision: &str,
            package_id: &str,
            pkg_revision: &str,
            file_name: &str,
        ) -> Uuid {
            let artifact_id = Uuid::new_v4();
            let path = format!(
                "{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
                name,
                version,
                user,
                channel,
                revision,
                package_id,
                pkg_revision,
                file_name.trim_start_matches('/'),
            );
            let storage_key = format!(
                "conan/{}/{}/{}/{}/package/{}/{}/{}/{}",
                name,
                version,
                user,
                channel,
                revision,
                package_id,
                pkg_revision,
                file_name.trim_start_matches('/'),
            );
            let checksum = format!("{:0>64}", artifact_id.simple().to_string());

            sqlx::query(
                r#"
                INSERT INTO artifacts (
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, content_type, storage_key
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(artifact_id)
            .bind(repo_id)
            .bind(&path)
            .bind(name)
            .bind(version)
            .bind(0i64)
            .bind(&checksum)
            .bind("application/gzip")
            .bind(&storage_key)
            .execute(pool)
            .await
            .expect("seed artifact row");

            let metadata = serde_json::json!({
                "name": name,
                "version": version,
                "user": user,
                "channel": channel,
                "revision": revision,
                "type": "package",
                "packageId": package_id,
                "packageRevision": pkg_revision,
                "file": file_name.trim_start_matches('/'),
            });

            sqlx::query(
                r#"
                INSERT INTO artifact_metadata (artifact_id, format, metadata)
                VALUES ($1, 'conan', $2)
                "#,
            )
            .bind(artifact_id)
            .bind(&metadata)
            .execute(pool)
            .await
            .expect("seed artifact metadata");

            artifact_id
        }

        // ------------------------------------------------------------------
        // Sample byte helpers (content is arbitrary; only SHA256 distinctness
        // matters for handler-level tests).
        // ------------------------------------------------------------------

        pub fn sample_conanfile_py() -> &'static [u8] {
            b"from conan import ConanFile\nclass T(ConanFile):\n    name='t'\n"
        }

        pub fn sample_conanmanifest_txt() -> &'static [u8] {
            b"1700000000\nconanfile.py: abcd\n"
        }

        pub fn sample_conaninfo_txt() -> &'static [u8] {
            b"[settings]\nos=Linux\narch=x86_64\n"
        }

        pub fn sample_conan_package_tgz() -> Vec<u8> {
            // Gzip magic + a handful of deterministic bytes. Content is
            // never decompressed by the handlers, so validity is irrelevant.
            let mut v = vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
            v.extend_from_slice(b"conan-test-package-bytes");
            v
        }

        // ------------------------------------------------------------------
        // Cleanup
        // ------------------------------------------------------------------

        /// Delete all test rows in FK-order: artifact_metadata → artifacts →
        /// repositories → users.
        pub(crate) async fn cleanup(pool: &PgPool, repo_id: Uuid, user_id: Uuid) {
            let _ = sqlx::query(
                "DELETE FROM artifact_metadata WHERE artifact_id IN \
                 (SELECT id FROM artifacts WHERE repository_id = $1)",
            )
            .bind(repo_id)
            .execute(pool)
            .await;
            let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repo_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(pool)
                .await;
        }

        // ------------------------------------------------------------------
        // TestFixture: eliminates the 5-line setup + 2-line teardown
        // boilerplate that was duplicated across every DB-backed test.
        // ------------------------------------------------------------------

        /// Bundles a database pool, user, repository, state, and auth extension
        /// so each test body can focus on the actual assertions. Call
        /// `TestFixture::setup("local")` at the start and
        /// `fixture.teardown().await` at the end.
        pub struct TestFixture {
            pub pool: PgPool,
            pub user_id: Uuid,
            pub username: String,
            pub repo_id: Uuid,
            pub repo_key: String,
            pub storage_dir: PathBuf,
            pub state: SharedState,
            pub auth: AuthExtension,
        }

        impl TestFixture {
            /// Create a full test environment: pool, user, repo, state, auth.
            /// Returns `None` when `DATABASE_URL` is absent (the test skips).
            pub(crate) async fn setup(repo_type: &str) -> Option<Self> {
                let pool = try_pool().await?;
                let (user_id, username, _pw) = create_user(&pool).await;
                let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, repo_type).await;
                let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
                let auth = make_auth(user_id, &username);
                Some(Self {
                    pool,
                    user_id,
                    username,
                    repo_id,
                    repo_key,
                    storage_dir,
                    state,
                    auth,
                })
            }

            /// Clean up all test data and remove the storage directory.
            pub(crate) async fn teardown(&self) {
                cleanup(&self.pool, self.repo_id, self.user_id).await;
                let _ = std::fs::remove_dir_all(&self.storage_dir);
            }

            /// Shorthand: build a router with auth pre-injected.
            pub fn router(&self) -> Router {
                router_with_auth(self.state.clone(), self.auth.clone())
            }

            /// Shorthand: GET request with basic auth, returns (status, body).
            pub(crate) async fn get(&self, uri: String) -> (StatusCode, Bytes) {
                let app = self.router();
                let req = Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("Authorization", basic_auth(&self.username, "irrelevant"))
                    .body(Body::empty())
                    .expect("build request");
                send(app, req).await
            }
        }
    }

    // -----------------------------------------------------------------------
    // Smoke test — proves the scaffolding works end-to-end.
    //
    // Seeds two recipe revisions at different created_at timestamps, calls
    // GET /<repo>/v2/conans/<name>/<ver>/_/_/revisions through the
    // router_with_auth + send pipeline, and asserts the JSON response
    // contains both revisions in DESC-by-created_at order.
    //
    // If this passes, Phase 1 agents can rely on the test_helpers module.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn smoke_scaffolding_works() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        // Seed rev_old first, then rev_new. DESC ordering must return
        // rev_new before rev_old.
        let _a1 = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "smokelib",
            "1.0",
            "_",
            "_",
            "rev_old",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _a2 = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "smokelib",
            "1.0",
            "_",
            "_",
            "rev_new",
            "conanfile.py",
        )
        .await;

        let (status, body) = f
            .get(format!(
                "/{}/v2/conans/smokelib/1.0/_/_/revisions",
                f.repo_key
            ))
            .await;
        let body_str = String::from_utf8_lossy(&body).to_string();
        assert_eq!(status, StatusCode::OK, "smoke: {}", body_str);

        let json: serde_json::Value = serde_json::from_slice(&body).expect("response must be JSON");
        let revisions = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("response must contain a 'revisions' array");
        assert_eq!(revisions.len(), 2, "got: {}", body_str);
        assert_eq!(
            revisions[0].get("revision").and_then(|v| v.as_str()),
            Some("rev_new"),
        );
        assert_eq!(
            revisions[1].get("revision").and_then(|v| v.as_str()),
            Some("rev_old"),
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // recipe_latest / recipe_revisions: user/channel scoping regression tests.
    //
    // Bug: previously, recipe_latest and recipe_revisions ignored the
    // {user}/{channel} path segments. Uploads under one namespace
    // (e.g. myuser/stable) leaked into responses for another (e.g. _/_).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_latest_scopes_to_default_user_channel() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        // Upload one revision under _/_ and an unrelated revision under
        // myuser/stable for the same name+version. recipe_latest for _/_
        // must only see the _/_ revision.
        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "_",
            "_",
            "rev_default",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        // Seeded later so its created_at is newer; if scoping is broken,
        // the buggy query would return rev_user_stable here.
        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "myuser",
            "stable",
            "rev_user_stable",
            "conanfile.py",
        )
        .await;

        let (status, body) = f
            .get(format!("/{}/v2/conans/scopelib/1.0/_/_/latest", f.repo_key))
            .await;
        let body_str = String::from_utf8_lossy(&body).to_string();
        assert_eq!(status, StatusCode::OK, "body: {}", body_str);

        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(
            json.get("revision").and_then(|v| v.as_str()),
            Some("rev_default"),
            "latest for _/_ must NOT leak revision uploaded under myuser/stable; got: {}",
            body_str,
        );

        f.teardown().await;
    }

    #[tokio::test]
    async fn recipe_latest_scopes_to_custom_user_channel() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        // Inverse direction: querying myuser/stable must not return _/_ revisions.
        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "_",
            "_",
            "rev_default",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "myuser",
            "stable",
            "rev_user_stable",
            "conanfile.py",
        )
        .await;

        let (status, body) = f
            .get(format!(
                "/{}/v2/conans/scopelib/1.0/myuser/stable/latest",
                f.repo_key
            ))
            .await;
        let body_str = String::from_utf8_lossy(&body).to_string();
        assert_eq!(status, StatusCode::OK, "body: {}", body_str);

        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(
            json.get("revision").and_then(|v| v.as_str()),
            Some("rev_user_stable"),
            "latest for myuser/stable must NOT return _/_ revision; got: {}",
            body_str,
        );

        f.teardown().await;
    }

    #[tokio::test]
    async fn recipe_latest_404_when_namespace_empty() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        // Upload only under myuser/stable. _/_ should 404.
        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "myuser",
            "stable",
            "rev_only",
            "conanfile.py",
        )
        .await;

        let (status, _body) = f
            .get(format!("/{}/v2/conans/scopelib/1.0/_/_/latest", f.repo_key))
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "_/_ namespace has no revisions; must 404",
        );

        f.teardown().await;
    }

    #[tokio::test]
    async fn recipe_revisions_scopes_to_default_user_channel() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        // Two revisions under _/_, two under myuser/stable. The _/_ query
        // must return only the two _/_ revisions.
        for rev in ["rev_a", "rev_b"] {
            let _ = test_helpers::seed_recipe_row(
                &f.pool,
                f.repo_id,
                "scopelib",
                "1.0",
                "_",
                "_",
                rev,
                "conanfile.py",
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        for rev in ["rev_x", "rev_y"] {
            let _ = test_helpers::seed_recipe_row(
                &f.pool,
                f.repo_id,
                "scopelib",
                "1.0",
                "myuser",
                "stable",
                rev,
                "conanfile.py",
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let (status, body) = f
            .get(format!(
                "/{}/v2/conans/scopelib/1.0/_/_/revisions",
                f.repo_key
            ))
            .await;
        let body_str = String::from_utf8_lossy(&body).to_string();
        assert_eq!(status, StatusCode::OK, "body: {}", body_str);

        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        let revisions = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("revisions array");
        let names: Vec<&str> = revisions
            .iter()
            .filter_map(|r| r.get("revision").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(
            names.len(),
            2,
            "_/_ revisions must not include myuser/stable rows; got: {:?}",
            names,
        );
        assert!(names.contains(&"rev_a"));
        assert!(names.contains(&"rev_b"));
        assert!(
            !names.contains(&"rev_x") && !names.contains(&"rev_y"),
            "myuser/stable revisions leaked into _/_ response: {:?}",
            names,
        );

        f.teardown().await;
    }

    #[tokio::test]
    async fn recipe_revisions_scopes_to_custom_user_channel() {
        let Some(f) = test_helpers::TestFixture::setup("local").await else {
            return;
        };

        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "_",
            "_",
            "rev_default",
            "conanfile.py",
        )
        .await;
        let _ = test_helpers::seed_recipe_row(
            &f.pool,
            f.repo_id,
            "scopelib",
            "1.0",
            "myuser",
            "stable",
            "rev_user_stable",
            "conanfile.py",
        )
        .await;

        let (status, body) = f
            .get(format!(
                "/{}/v2/conans/scopelib/1.0/myuser/stable/revisions",
                f.repo_key
            ))
            .await;
        let body_str = String::from_utf8_lossy(&body).to_string();
        assert_eq!(status, StatusCode::OK, "body: {}", body_str);

        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        let revisions = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("revisions array");
        let names: Vec<&str> = revisions
            .iter()
            .filter_map(|r| r.get("revision").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(names, vec!["rev_user_stable"], "got: {}", body_str);

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Agent 1 — users_authenticate, check_credentials, search handlers.
    //
    // All tests are DB-backed and no-op when `DATABASE_URL` is unreachable.
    // -----------------------------------------------------------------------
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
    #[cfg(test)]
    mod agent1_auth_search {
        use super::test_helpers::*;
        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        use uuid::Uuid;

        // ---------------- users_authenticate ----------------

        /// Regression for issue #1433. The authenticate endpoint used to echo
        /// back the base64 Basic credential as the "token". Conan then sent
        /// that string as `Authorization: Bearer <token>`, which the Bearer
        /// validator rejected (it is not a JWT or API token), so every
        /// privileged action returned 401.
        ///
        /// This test proves the body is now a signed JWT access token that the
        /// same AuthService used by the middleware validates back to the
        /// authenticating user, so it works as a Bearer credential.
        #[tokio::test]
        async fn users_authenticate_returns_jwt_valid_for_bearer() {
            use crate::services::auth_service::AuthService;
            use std::sync::Arc;

            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let app = f.router();
            let basic = basic_auth(&f.username, "irrelevant");
            let basic_payload = basic.strip_prefix("Basic ").unwrap().to_string();
            let req = Request::builder()
                .method("POST")
                .uri(format!("/{}/v2/users/authenticate", f.repo_key))
                .header("Authorization", &basic)
                .body(Body::empty())
                .expect("build request");

            let (status, body) = send(app, req).await;
            assert_eq!(status, StatusCode::OK, "body={:?}", body);

            let token = String::from_utf8_lossy(&body).to_string();
            assert!(
                !token.is_empty(),
                "authenticate must return a non-empty token"
            );
            assert_ne!(
                token, basic_payload,
                "authenticate must not echo the base64 Basic credential back (issue #1433)",
            );

            // The returned token must validate as a JWT access token through the
            // exact path the Bearer auth middleware uses, and resolve to the
            // authenticating user.
            let auth_service = AuthService::new(f.pool.clone(), Arc::new(f.state.config.clone()));
            let claims = auth_service
                .validate_access_token_async(&token)
                .await
                .expect("authenticate token must validate as a Bearer JWT");
            assert_eq!(
                claims.sub, f.user_id,
                "JWT subject must be the authenticating user",
            );

            f.teardown().await;
        }

        #[tokio::test]
        async fn users_authenticate_404_when_repo_missing() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let bogus_key = format!("nonexistent-{}", Uuid::new_v4());
            let app = f.router();
            let req = Request::builder()
                .method("POST")
                .uri(format!("/{}/v2/users/authenticate", bogus_key))
                .header("Authorization", basic_auth(&f.username, "irrelevant"))
                .body(Body::empty())
                .expect("build request");

            let (status, _body) = send(app, req).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            f.teardown().await;
        }

        /// Coverage for the post-`require_auth_basic` user lookup in
        /// `users_authenticate`. The PR #1488 fix loads the user row from the
        /// database to mint a JWT; if `AuthExtension.user_id` does not resolve
        /// to an active row (account deleted between request arrival and the
        /// handler running, or deactivated), the handler must return 401 with
        /// `WWW-Authenticate: Basic realm="conan"` rather than mint a token
        /// for a phantom user.
        ///
        /// Exercises the `ok_or_else` UNAUTHORIZED branch of the
        /// `fetch_optional` result, which the happy-path test
        /// `users_authenticate_returns_jwt_valid_for_bearer` does not reach.
        /// Covered for both the user-id-does-not-exist case and the
        /// is_active=false case (both filtered by the same SQL `WHERE`).
        #[tokio::test]
        async fn users_authenticate_401_when_user_row_missing_or_inactive() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (real_user_id, real_username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());

            // Case 1: AuthExtension carries a user_id that does not exist in
            // the `users` table at all (e.g. row deleted after auth middleware
            // resolved the credential). The SQL `fetch_optional` returns None
            // and the handler must 401 via the `ok_or_else` closure.
            let phantom_user_id = Uuid::new_v4();
            let phantom_auth = make_auth(phantom_user_id, "phantom-user");
            let app = router_with_auth(state.clone(), phantom_auth);
            let req = Request::builder()
                .method("POST")
                .uri(format!("/{}/v2/users/authenticate", repo_key))
                .header("Authorization", basic_auth("phantom-user", "irrelevant"))
                .body(Body::empty())
                .expect("build request");
            let resp = app.oneshot(req).await.expect("oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "phantom user_id must not mint a JWT",
            );
            let www = resp
                .headers()
                .get("WWW-Authenticate")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            assert!(
                www.contains("Basic") && www.contains("conan"),
                "phantom-user 401 must advertise Basic realm=\"conan\", got: {}",
                www,
            );
            let body = to_bytes(resp.into_body(), 4096)
                .await
                .expect("collect body");
            assert_eq!(
                &body[..],
                b"Authentication required",
                "phantom-user 401 body must be the handler's literal, not a JWT",
            );

            // Case 2: AuthExtension carries the real user_id but the row was
            // flipped to is_active=false. The same SQL filter (`AND is_active
            // = true`) excludes it, and the handler must 401 the same way.
            // This proves the inactive-user branch is also defended.
            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(real_user_id)
                .execute(&pool)
                .await
                .expect("deactivate user");

            let real_auth = make_auth(real_user_id, &real_username);
            let app2 = router_with_auth(state, real_auth);
            let req2 = Request::builder()
                .method("POST")
                .uri(format!("/{}/v2/users/authenticate", repo_key))
                .header("Authorization", basic_auth(&real_username, "irrelevant"))
                .body(Body::empty())
                .expect("build request");
            let (status2, body2) = send(app2, req2).await;
            assert_eq!(
                status2,
                StatusCode::UNAUTHORIZED,
                "deactivated user must not mint a JWT, body={:?}",
                body2,
            );
            assert_eq!(
                &body2[..],
                b"Authentication required",
                "deactivated-user 401 body must be the handler's literal",
            );

            cleanup(&pool, repo_id, real_user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn users_authenticate_400_when_repo_wrong_format() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            // Seed a non-conan (maven) repository directly so
            // resolve_conan_repo rejects it with a 400 "not a Conan repo" body.
            let repo_id = Uuid::new_v4();
            let repo_key = format!("mvn-test-{}", repo_id);
            let storage_dir = std::env::temp_dir().join(format!("mvn-test-{}", repo_id));
            std::fs::create_dir_all(&storage_dir).expect("create storage dir");
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
                 VALUES ($1, $2, $3, $4, 'local'::repository_type, 'maven'::repository_format)",
            )
            .bind(repo_id)
            .bind(&repo_key)
            .bind(format!("mvn-test-{}", repo_id))
            .bind(&*storage_dir.to_string_lossy())
            .execute(&pool)
            .await
            .expect("seed maven repo");

            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);
            let app = router_with_auth(state, auth);
            let req = Request::builder()
                .method("POST")
                .uri(format!("/{}/v2/users/authenticate", repo_key))
                .header("Authorization", basic_auth(&username, "irrelevant"))
                .body(Body::empty())
                .expect("build request");

            let (status, _body) = send(app, req).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "wrong-format repo should fail resolve_conan_repo with 400",
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn users_authenticate_401_when_anon() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, _username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());

            let app = router_anon(state);
            let req = Request::builder()
                .method("POST")
                .uri(format!("/{}/v2/users/authenticate", repo_key))
                .body(Body::empty())
                .expect("build request");

            let resp = app.oneshot(req).await.expect("oneshot");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let www = resp
                .headers()
                .get("WWW-Authenticate")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            assert!(
                www.contains("Basic") && www.contains("conan"),
                "WWW-Authenticate header must advertise Basic realm=\"conan\", got: {}",
                www,
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ---------------- check_credentials ----------------

        #[tokio::test]
        async fn check_credentials_200_empty_body() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let (status, body) = f
                .get(format!("/{}/v2/users/check_credentials", f.repo_key))
                .await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                body.is_empty(),
                "check_credentials should return an empty body on success, got {} bytes",
                body.len(),
            );

            f.teardown().await;
        }

        #[tokio::test]
        async fn check_credentials_404_when_repo_missing() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let bogus_key = format!("nonexistent-{}", Uuid::new_v4());
            let (status, _body) = f
                .get(format!("/{}/v2/users/check_credentials", bogus_key))
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            f.teardown().await;
        }

        #[tokio::test]
        async fn check_credentials_401_when_anon() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, _username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());

            let app = router_anon(state);
            let req = Request::builder()
                .method("GET")
                .uri(format!("/{}/v2/users/check_credentials", repo_key))
                .body(Body::empty())
                .expect("build request");

            let (status, _body) = send(app, req).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ---------------- search ----------------

        async fn parse_search_results(body: &bytes::Bytes) -> Vec<String> {
            let json: serde_json::Value = serde_json::from_slice(body).expect("body is JSON");
            json.get("results")
                .and_then(|v| v.as_array())
                .expect("results array")
                .iter()
                .map(|v| v.as_str().expect("result is string").to_string())
                .collect()
        }

        #[tokio::test]
        async fn search_empty_repo_returns_empty_results() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let (status, body) = f.get(format!("/{}/v2/conans/search", f.repo_key)).await;
            assert_eq!(status, StatusCode::OK);
            let results = parse_search_results(&body).await;
            assert!(results.is_empty(), "expected no results, got {:?}", results);

            f.teardown().await;
        }

        #[tokio::test]
        async fn search_single_recipe_returns_one_reference() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let _ = seed_recipe_row(
                &f.pool,
                f.repo_id,
                "zlib",
                "1.3",
                "_",
                "_",
                "rev1",
                "conanfile.py",
            )
            .await;

            let (status, body) = f.get(format!("/{}/v2/conans/search", f.repo_key)).await;
            assert_eq!(status, StatusCode::OK);
            let results = parse_search_results(&body).await;
            assert_eq!(results, vec!["zlib/1.3@_/_".to_string()]);

            f.teardown().await;
        }

        #[tokio::test]
        async fn search_deduplicates_across_revisions_and_files() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            // Three rows but only two distinct (name, version) pairs.
            for (n, v, rev, file) in [
                ("fmt", "9.1", "rev1", "conanfile.py"),
                ("fmt", "9.1", "rev2", "conanmanifest.txt"),
                ("boost", "1.82", "rev1", "conanfile.py"),
            ] {
                let _ = seed_recipe_row(&f.pool, f.repo_id, n, v, "_", "_", rev, file).await;
            }

            let (_status, body) = f.get(format!("/{}/v2/conans/search", f.repo_key)).await;
            let results = parse_search_results(&body).await;
            assert_eq!(
                results,
                vec!["boost/1.82@_/_".to_string(), "fmt/9.1@_/_".to_string()],
                "expected de-duplicated, name-ASC-ordered results",
            );

            f.teardown().await;
        }

        #[tokio::test]
        async fn search_glob_wildcard_filters_by_prefix() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            for (n, v) in [("zlib", "1.3"), ("zstd", "1.5.5"), ("boost", "1.82")] {
                let _ = seed_recipe_row(&f.pool, f.repo_id, n, v, "_", "_", "rev1", "conanfile.py")
                    .await;
            }

            let (status, body) = f
                .get(format!("/{}/v2/conans/search?q=z*", f.repo_key))
                .await;
            assert_eq!(status, StatusCode::OK);
            let results = parse_search_results(&body).await;
            assert_eq!(
                results,
                vec!["zlib/1.3@_/_".to_string(), "zstd/1.5.5@_/_".to_string()],
                "glob z* must match zlib + zstd but exclude boost",
            );

            f.teardown().await;
        }

        #[tokio::test]
        async fn search_missing_q_defaults_to_match_all() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let _ = seed_recipe_row(
                &f.pool,
                f.repo_id,
                "libcurl",
                "8.5",
                "_",
                "_",
                "rev1",
                "conanfile.py",
            )
            .await;

            let (status, body) = f.get(format!("/{}/v2/conans/search", f.repo_key)).await;
            assert_eq!(status, StatusCode::OK);
            let results = parse_search_results(&body).await;
            assert_eq!(results, vec!["libcurl/8.5@_/_".to_string()]);

            f.teardown().await;
        }

        #[tokio::test]
        async fn search_excludes_soft_deleted_artifacts() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let visible = seed_recipe_row(
                &f.pool,
                f.repo_id,
                "openssl",
                "3.2",
                "_",
                "_",
                "rev1",
                "conanfile.py",
            )
            .await;
            let hidden = seed_recipe_row(
                &f.pool,
                f.repo_id,
                "sqlite3",
                "3.45",
                "_",
                "_",
                "rev1",
                "conanfile.py",
            )
            .await;
            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                .bind(hidden)
                .execute(&f.pool)
                .await
                .expect("soft-delete artifact");

            let (_status, body) = f.get(format!("/{}/v2/conans/search", f.repo_key)).await;
            let results = parse_search_results(&body).await;
            assert_eq!(
                results,
                vec!["openssl/3.2@_/_".to_string()],
                "soft-deleted sqlite3 must not appear in search output",
            );
            assert_ne!(visible, hidden);

            f.teardown().await;
        }

        #[tokio::test]
        async fn search_returns_real_user_channel_and_version_from_metadata() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let _ = seed_recipe_row(
                &f.pool,
                f.repo_id,
                "mylib",
                "2.5.1",
                "myorg",
                "stable",
                "rev1",
                "conanfile.py",
            )
            .await;

            let (status, body) = f.get(format!("/{}/v2/conans/search", f.repo_key)).await;
            assert_eq!(status, StatusCode::OK);
            let results = parse_search_results(&body).await;
            assert_eq!(
                results,
                vec!["mylib/2.5.1@myorg/stable".to_string()],
                "search response must use real user/channel/version from metadata",
            );

            f.teardown().await;
        }

        /// #6501: `conan list "name/*"` and `conan list name/version` send the
        /// reference, not the bare name, and found nothing on a hosted repo
        #[tokio::test]
        async fn search_matches_the_reference_pattern_6501() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let _ = seed_recipe_row(
                &f.pool,
                f.repo_id,
                "t17lib",
                "0.1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
            )
            .await;

            let mut found = Vec::new();
            for q in [
                "t17lib/*",
                "t17lib/0.1.0",
                "t17lib/0.1.0@_/_",
                "t17lib*",
                "other/*",
            ] {
                let (status, body) = f
                    .get(format!(
                        "/{}/v2/conans/search?q={}",
                        f.repo_key,
                        q.replace('*', "%2A")
                    ))
                    .await;
                assert_eq!(status, StatusCode::OK, "q={q}");
                found.push((q, parse_search_results(&body).await));
            }
            f.teardown().await;

            let hit = vec!["t17lib/0.1.0@_/_".to_string()];
            for (q, results) in &found[..4] {
                assert_eq!(results, &hit, "q={q} must find the hosted recipe");
            }
            assert!(found[4].1.is_empty(), "control: another name finds nothing");
        }

        /// #7279: `conan list "name/*@user"` and `"name/*@user/channel"`, and
        /// the version range lookup for `name/[>=1.0]@user/channel`, found
        /// nothing on a hosted repo. conan_server matches the pattern against
        /// every prefix of the reference, so `@user` alone finds the channels
        /// of that user
        #[tokio::test]
        async fn search_matches_user_and_channel_7279() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            for (version, user, channel) in [
                ("1.0", "acme", "stable"),
                ("1.1", "acme", "testing"),
                ("2.0", "other", "stable"),
                ("3.0", "_", "_"),
            ] {
                let _ = seed_recipe_row(
                    &f.pool,
                    f.repo_id,
                    "t79lib",
                    version,
                    user,
                    channel,
                    "rev1",
                    "conanfile.py",
                )
                .await;
            }

            let mut found = Vec::new();
            for q in [
                "t79lib/*@acme",
                "t79lib/*@acme/stable",
                "t79lib/*@acme/*",
                "t79lib/1.0@acme/stable",
                "t79lib/*@nobody",
                "t79lib/*",
            ] {
                let (status, body) = f
                    .get(format!(
                        "/{}/v2/conans/search?q={}",
                        f.repo_key,
                        urlencoding::encode(q)
                    ))
                    .await;
                assert_eq!(status, StatusCode::OK, "q={q}");
                let mut results = parse_search_results(&body).await;
                results.sort();
                found.push((q, results));
            }
            f.teardown().await;

            let acme = vec![
                "t79lib/1.0@acme/stable".to_string(),
                "t79lib/1.1@acme/testing".to_string(),
            ];
            let stable = vec!["t79lib/1.0@acme/stable".to_string()];
            assert_eq!(found[0].1, acme, "q={}", found[0].0);
            assert_eq!(found[1].1, stable, "q={}", found[1].0);
            assert_eq!(found[2].1, acme, "q={}", found[2].0);
            assert_eq!(found[3].1, stable, "q={}", found[3].0);
            assert!(found[4].1.is_empty(), "control: another user finds nothing");
            assert_eq!(found[5].1.len(), 4, "control: name/* finds every reference");
        }
    }

    // ========================================================================
    // Agent 3 — recipe_file_upload + package-side read handlers.
    // ========================================================================
    #[cfg(test)]
    mod agent3_mixed {
        use super::test_helpers::*;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};

        // Short helper to make GET requests (used by tests that haven't been
        // migrated to TestFixture yet).
        async fn get_json(
            app: axum::Router,
            uri: String,
            username: &str,
        ) -> (StatusCode, bytes::Bytes) {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .header("Authorization", basic_auth(username, "irrelevant"))
                .body(Body::empty())
                .expect("build request");
            send(app, req).await
        }

        // ================================================================
        // recipe_file_upload
        // ================================================================

        #[tokio::test]
        async fn recipe_file_upload_fresh_created_201_and_persists() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            let body_bytes = sample_conanfile_py();
            let status = upload_recipe_file(
                &f.state,
                &f.auth,
                &f.repo_key,
                "uplib",
                "1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
                body_bytes,
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);

            // Verify the artifact row + metadata landed.
            let art_path = "uplib/1.0/_/_/revisions/rev1/files/conanfile.py".to_string();
            let checksum: String = sqlx::query_scalar(
                "SELECT checksum_sha256 FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(f.repo_id)
            .bind(&art_path)
            .fetch_one(&f.pool)
            .await
            .expect("artifact row must exist");

            let meta_type: String = sqlx::query_scalar(
                "SELECT am.metadata->>'type' FROM artifact_metadata am \
                 JOIN artifacts a ON a.id = am.artifact_id \
                 WHERE a.repository_id = $1 AND a.path = $2 AND a.is_deleted = false",
            )
            .bind(f.repo_id)
            .bind(&art_path)
            .fetch_one(&f.pool)
            .await
            .expect("metadata row must exist");
            assert_eq!(meta_type, "recipe");

            let meta_format: String = sqlx::query_scalar(
                "SELECT am.format::text FROM artifact_metadata am \
                 JOIN artifacts a ON a.id = am.artifact_id \
                 WHERE a.repository_id = $1 AND a.path = $2 AND a.is_deleted = false",
            )
            .bind(f.repo_id)
            .bind(&art_path)
            .fetch_one(&f.pool)
            .await
            .expect("format");
            assert_eq!(meta_format, "conan");

            use sha2::{Digest, Sha256};
            let expected = format!("{:x}", Sha256::digest(body_bytes));
            assert_eq!(checksum, expected);

            f.teardown().await;
        }

        #[tokio::test]
        async fn recipe_file_upload_reupload_soft_deletes_prior() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            // First upload.
            let s1 = upload_recipe_file(
                &f.state,
                &f.auth,
                &f.repo_key,
                "relib",
                "1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
                b"first-bytes-v1",
            )
            .await;
            assert_eq!(s1, StatusCode::CREATED);

            // Second upload with different bytes at the same path.
            let new_body: &[u8] = b"second-bytes-v2-different";
            let s2 = upload_recipe_file(
                &f.state,
                &f.auth,
                &f.repo_key,
                "relib",
                "1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
                new_body,
            )
            .await;
            assert_eq!(s2, StatusCode::CREATED);

            // Exactly one non-deleted row at that path.
            let art_path = "relib/1.0/_/_/revisions/rev1/files/conanfile.py".to_string();
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(f.repo_id)
            .bind(&art_path)
            .fetch_one(&f.pool)
            .await
            .expect("count query");
            assert_eq!(count, 1, "re-upload must leave exactly one live row");

            use sha2::{Digest, Sha256};
            let want = format!("{:x}", Sha256::digest(new_body));
            let got: String = sqlx::query_scalar(
                "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(f.repo_id)
            .bind(&art_path)
            .fetch_one(&f.pool)
            .await
            .expect("checksum");
            assert_eq!(got, want);

            f.teardown().await;
        }

        #[tokio::test]
        async fn recipe_file_upload_401_when_anonymous() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, _username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());

            let app = router_anon(state.clone());
            let uri = format!(
                "/{}/v2/conans/anonlib/1.0/_/_/revisions/rev1/files/conanfile.py",
                repo_key
            );
            let req = Request::builder()
                .method("PUT")
                .uri(uri)
                .body(Body::from(sample_conanfile_py().to_vec()))
                .expect("build req");
            let (status, _body) = send(app, req).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn recipe_file_upload_405_on_remote_repo() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "remote").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let status = upload_recipe_file(
                &state,
                &auth,
                &repo_key,
                "rl",
                "1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn recipe_file_upload_400_on_virtual_repo() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "virtual").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let status = upload_recipe_file(
                &state,
                &auth,
                &repo_key,
                "vl",
                "1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn recipe_file_upload_bumps_repository_updated_at() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let before: chrono::DateTime<chrono::Utc> =
                sqlx::query_scalar("SELECT updated_at FROM repositories WHERE id = $1")
                    .bind(repo_id)
                    .fetch_one(&pool)
                    .await
                    .expect("before updated_at");

            tokio::time::sleep(std::time::Duration::from_millis(20)).await;

            let status = upload_recipe_file(
                &state,
                &auth,
                &repo_key,
                "stamp",
                "1.0",
                "_",
                "_",
                "rev1",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);

            let after: chrono::DateTime<chrono::Utc> =
                sqlx::query_scalar("SELECT updated_at FROM repositories WHERE id = $1")
                    .bind(repo_id)
                    .fetch_one(&pool)
                    .await
                    .expect("after updated_at");
            assert!(
                after > before,
                "updated_at must advance after upload (before={before}, after={after})"
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        /// Catalog-name identity rule (#2910): default `_/_` collapses to the
        /// bare name; any explicit user/channel is kept in the key.
        #[test]
        fn conan_catalog_name_pins_reference_identity() {
            use crate::api::handlers::conan::conan_catalog_name;

            assert_eq!(conan_catalog_name("zlib", "_", "_"), "zlib");
            assert_eq!(
                conan_catalog_name("zlib", "myuser", "stable"),
                "zlib@myuser/stable"
            );
            assert_eq!(
                conan_catalog_name("zlib", "myuser", "testing"),
                "zlib@myuser/testing"
            );
        }

        /// Core red→green for #2910: a Conan recipe upload must land one row
        /// in the `packages` catalog (what the WebUI Packages tab reads).
        /// Fails on the pre-fix code, which never called `PackageService`.
        #[tokio::test]
        async fn recipe_upload_populates_packages_catalog() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            // The client's order: conanfile.py, then the manifest that
            // publishes the revision (#4329).
            for (file_name, body) in [
                ("conanfile.py", &b"class ZlibConan: pass\n"[..]),
                ("conanmanifest.txt", &b"1 0\nconanfile.py: abc\n"[..]),
            ] {
                let status = upload_recipe_file(
                    &f.state,
                    &f.auth,
                    &f.repo_key,
                    "zlib",
                    "1.3.1",
                    "_",
                    "_",
                    "rev1",
                    file_name,
                    body,
                )
                .await;
                assert_eq!(status, StatusCode::CREATED);
            }

            let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
                "SELECT version, metadata FROM packages \
                 WHERE repository_id = $1 AND name = 'zlib'",
            )
            .bind(f.repo_id)
            .fetch_all(&f.pool)
            .await
            .expect("query packages catalog");
            assert_eq!(
                rows.len(),
                1,
                "recipe upload must create exactly one packages row"
            );
            let (version, metadata) = &rows[0];
            assert_eq!(version, "1.3.1");
            assert_eq!(metadata["format"], "conan");
            assert_eq!(metadata["reference"], "zlib/1.3.1@_/_");

            // The per-version row must land too.
            let version_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM package_versions pv \
                 JOIN packages p ON p.id = pv.package_id \
                 WHERE p.repository_id = $1 AND p.name = 'zlib' \
                   AND pv.version = '1.3.1'",
            )
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .expect("query package_versions");
            assert_eq!(version_count, 1);

            f.teardown().await;
        }

        /// Re-uploading the same file and uploading a second recipe revision
        /// (plus a second physical recipe file) must all UPSERT into the same
        /// catalog row — no duplicates (#2910).
        #[tokio::test]
        async fn recipe_reupload_and_new_revision_no_duplicate_catalog_rows() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            for (revision, file_name, body) in [
                ("rev1", "conanfile.py", &b"class ZlibConan: pass\n"[..]),
                ("rev1", "conanmanifest.txt", &b"1 0\nfirst\n"[..]),
                ("rev1", "conanmanifest.txt", &b"1 0\nsecond bytes\n"[..]),
                ("rev1", "conanfile.py", &b"class ZlibConan: pass\n"[..]),
                ("rev2", "conanfile.py", &b"class ZlibConan: pass  # 2\n"[..]),
                ("rev2", "conanmanifest.txt", &b"1 0\nthird\n"[..]),
            ] {
                let status = upload_recipe_file(
                    &f.state,
                    &f.auth,
                    &f.repo_key,
                    "zlib",
                    "1.3.1",
                    "_",
                    "_",
                    revision,
                    file_name,
                    body,
                )
                .await;
                assert_eq!(status, StatusCode::CREATED);
            }

            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM packages \
                 WHERE repository_id = $1 AND name = 'zlib'",
            )
            .bind(f.repo_id)
            .fetch_one(&f.pool)
            .await
            .expect("count packages rows");
            assert_eq!(
                count, 1,
                "re-uploads and new revisions must not duplicate catalog rows"
            );

            f.teardown().await;
        }

        /// Distinct user/channel combinations are distinct catalog entries
        /// under `UNIQUE(repository_id, name)` — they must not overwrite each
        /// other (#2910).
        #[tokio::test]
        async fn distinct_channels_are_distinct_catalog_rows() {
            let Some(f) = TestFixture::setup("local").await else {
                return;
            };

            for (user, channel) in [("_", "_"), ("myuser", "stable"), ("myuser", "testing")] {
                for (file_name, body) in [
                    ("conanfile.py", &b"class ZlibConan: pass\n"[..]),
                    ("conanmanifest.txt", &b"1 0\nmanifest\n"[..]),
                ] {
                    let status = upload_recipe_file(
                        &f.state,
                        &f.auth,
                        &f.repo_key,
                        "zlib",
                        "1.3.1",
                        user,
                        channel,
                        "rev1",
                        file_name,
                        body,
                    )
                    .await;
                    assert_eq!(status, StatusCode::CREATED, "upload {user}/{channel}");
                }
            }

            let mut names: Vec<String> =
                sqlx::query_scalar("SELECT name FROM packages WHERE repository_id = $1")
                    .bind(f.repo_id)
                    .fetch_all(&f.pool)
                    .await
                    .expect("list catalog names");
            names.sort();
            assert_eq!(
                names,
                vec![
                    "zlib".to_string(),
                    "zlib@myuser/stable".to_string(),
                    "zlib@myuser/testing".to_string(),
                ],
                "each user/channel must be its own catalog entry"
            );

            f.teardown().await;
        }

        // ================================================================
        // package_latest
        // ================================================================

        #[tokio::test]
        async fn package_latest_returns_newer_revision() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let _ = seed_package_row(
                &pool,
                repo_id,
                "plib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_old",
                "conan_package.tgz",
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let _ = seed_package_row(
                &pool,
                repo_id,
                "plib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_new",
                "conaninfo.txt",
            )
            .await;

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/plib/1.0/_/_/revisions/rrev/packages/pid/latest",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(json["revision"], "pkg_new");

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_latest_404_when_no_rows_match() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/nothing/1.0/_/_/revisions/r/packages/pid/latest",
                repo_key
            );
            let (status, _body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_latest_404_when_package_id_mismatches_existing_recipe_rev() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            // Recipe revision exists, but packageId 'pid-other' will not.
            let _ = seed_package_row(
                &pool,
                repo_id,
                "lib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid-here",
                "pkgrev",
                "conan_package.tgz",
            )
            .await;

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/lib/1.0/_/_/revisions/rrev/packages/pid-other/latest",
                repo_key
            );
            let (status, _body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        /// Tiebreaker test: two package rows with identical created_at values
        /// must still yield a deterministic winner. Paired with the fix
        /// `fix(conan): stable tiebreaker for package_latest ordering` —
        /// before that fix, ORDER BY created_at DESC alone picks an
        /// indeterminate row when timestamps collide.
        #[tokio::test]
        async fn package_latest_tiebreaker_is_deterministic() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let a1 = seed_package_row(
                &pool,
                repo_id,
                "tblib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_A",
                "conan_package.tgz",
            )
            .await;
            let a2 = seed_package_row(
                &pool,
                repo_id,
                "tblib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_B",
                "conaninfo.txt",
            )
            .await;

            // Force identical created_at on both rows.
            sqlx::query("UPDATE artifacts SET created_at = NOW() WHERE id = ANY($1::uuid[])")
                .bind(vec![a1, a2])
                .execute(&pool)
                .await
                .expect("normalize created_at");

            // Expected winner under `ORDER BY created_at DESC, id DESC`: max(id).
            let (winner_id, winner_label) = if a1 > a2 {
                (a1, "pkg_A")
            } else {
                (a2, "pkg_B")
            };
            let _ = winner_id;

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/tblib/1.0/_/_/revisions/rrev/packages/pid/latest",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(
                json["revision"], winner_label,
                "tiebreaker must pick the row with the lexicographically greater UUID"
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ================================================================
        // package_revisions
        // ================================================================

        #[tokio::test]
        async fn package_revisions_missing_package_returns_404_3887() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/nolib/1.0/_/_/revisions/r/packages/pid/revisions",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            // conan_server: PackageNotFoundException -> 404 (#3887).
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(
                String::from_utf8_lossy(&body),
                "Binary package not found: 'nolib/1.0#r:pid'"
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_revisions_multiple_in_desc_order() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let _ = seed_package_row(
                &pool,
                repo_id,
                "rlib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_old",
                "conan_package.tgz",
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let _ = seed_package_row(
                &pool,
                repo_id,
                "rlib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_new",
                "conaninfo.txt",
            )
            .await;

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/rlib/1.0/_/_/revisions/rrev/packages/pid/revisions",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            let arr = json["revisions"].as_array().expect("revisions array");
            assert_eq!(arr.len(), 2);
            assert_eq!(arr[0]["revision"], "pkg_new");
            assert_eq!(arr[1]["revision"], "pkg_old");

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_revisions_filters_soft_deleted() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let deleted_id = seed_package_row(
                &pool,
                repo_id,
                "slib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_deleted",
                "conan_package.tgz",
            )
            .await;
            let _live = seed_package_row(
                &pool,
                repo_id,
                "slib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkg_alive",
                "conaninfo.txt",
            )
            .await;

            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
                .bind(deleted_id)
                .execute(&pool)
                .await
                .expect("soft-delete");

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/slib/1.0/_/_/revisions/rrev/packages/pid/revisions",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            let arr = json["revisions"].as_array().expect("array");
            assert_eq!(arr.len(), 1, "soft-deleted rows must be filtered");
            assert_eq!(arr[0]["revision"], "pkg_alive");

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ================================================================
        // package_files_list
        // ================================================================

        #[tokio::test]
        async fn package_files_list_missing_revision_returns_404_3887() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/elib/1.0/_/_/revisions/r/packages/pid/revisions/pr/files",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            // conan_server: PackageNotFoundException -> 404 (#3887).
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(
                String::from_utf8_lossy(&body),
                "Binary package not found: 'elib/1.0#r:pid#pr'"
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_files_list_includes_all_filenames() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            for fname in ["conan_package.tgz", "conaninfo.txt", "conanmanifest.txt"] {
                let _ = seed_package_row(
                    &pool, repo_id, "mlib", "1.0", "_", "_", "rrev", "pid", "pkgrev", fname,
                )
                .await;
            }

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/mlib/1.0/_/_/revisions/rrev/packages/pid/revisions/pkgrev/files",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            let files = json["files"].as_object().expect("files object");
            for fname in ["conan_package.tgz", "conaninfo.txt", "conanmanifest.txt"] {
                assert!(files.contains_key(fname), "missing file: {}", fname);
            }

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_files_list_scoped_by_package_revision() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            // Two pkg revisions with overlapping file names. Scope query to
            // pr_A and assert pr_B's files are absent.
            let _ = seed_package_row(
                &pool,
                repo_id,
                "slib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pr_A",
                "only_in_A.tgz",
            )
            .await;
            let _ = seed_package_row(
                &pool,
                repo_id,
                "slib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pr_A",
                "conaninfo.txt",
            )
            .await;
            let _ = seed_package_row(
                &pool,
                repo_id,
                "slib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pr_B",
                "only_in_B.tgz",
            )
            .await;
            let _ = seed_package_row(
                &pool,
                repo_id,
                "slib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pr_B",
                "conaninfo.txt",
            )
            .await;

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/slib/1.0/_/_/revisions/rrev/packages/pid/revisions/pr_A/files",
                repo_key
            );
            let (status, body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            let files = json["files"].as_object().expect("files object");
            assert!(files.contains_key("only_in_A.tgz"));
            assert!(files.contains_key("conaninfo.txt"));
            assert!(
                !files.contains_key("only_in_B.tgz"),
                "pr_A query must NOT see pr_B's unique file"
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ================================================================
        // package_file_download
        // ================================================================

        #[tokio::test]
        async fn package_file_download_hosted_happy_path() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            // Upload via handler so bytes actually land on disk with matching
            // storage_key + checksum. Seeded rows use a synthetic checksum.
            let pkg_bytes = sample_conan_package_tgz();
            let s = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "dlib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkgrev",
                "conan_package.tgz",
                &pkg_bytes,
            )
            .await;
            assert_eq!(s, StatusCode::CREATED);

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/dlib/1.0/_/_/revisions/rrev/packages/pid/revisions/pkgrev/files/conan_package.tgz",
                repo_key
            );
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .header("Authorization", basic_auth(&username, "irrelevant"))
                .body(Body::empty())
                .expect("build req");
            let (status, body) = send(app, req).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.as_ref(), pkg_bytes.as_slice());

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_file_download_hosted_missing_file_404() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/miss/1.0/_/_/revisions/r/packages/pid/revisions/pr/files/nope.tgz",
                repo_key
            );
            let (status, _body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_file_download_remote_without_proxy_404() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "remote").await;
            // `build_state` wires no proxy_service, so remote-type repos
            // hit the not-found branch guard (state.proxy_service = None).
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/remotelib/1.0/_/_/revisions/r/packages/pid/revisions/pr/files/x.tgz",
                repo_key
            );
            let (status, _body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        #[tokio::test]
        async fn package_file_download_soft_deleted_returns_404() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let s = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "sdlib",
                "1.0",
                "_",
                "_",
                "rrev",
                "pid",
                "pkgrev",
                "conan_package.tgz",
                &sample_conan_package_tgz(),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED);

            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
                .bind(repo_id)
                .execute(&pool)
                .await
                .expect("soft-delete");

            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/sdlib/1.0/_/_/revisions/rrev/packages/pid/revisions/pkgrev/files/conan_package.tgz",
                repo_key
            );
            let (status, _body) = get_json(app, uri, &username).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }
    }

    // ========================================================================
    // Agent 4 — package_file_upload happy paths + HIGH cleanup-bug regression
    // + cross-cutting write-path guards (remote/virtual 405/400, anon 401).
    // ========================================================================
    #[cfg(test)]
    mod agent4_package_writes {
        use super::test_helpers::*;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use sha2::{Digest, Sha256};

        // ------------------------------------------------------------------
        // package_file_upload: fresh upload → 201 + artifact row + metadata
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_fresh_write_persists_artifact_and_metadata() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let body = sample_conan_package_tgz();
            let status = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "zlib",
                "1.2.13",
                "_",
                "_",
                "recrev1",
                "pkgid1",
                "pkgrev1",
                "conan_package.tgz",
                &body,
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);

            let expected_path =
                "zlib/1.2.13/_/_/revisions/recrev1/packages/pkgid1/revisions/pkgrev1/files/conan_package.tgz";
            let expected_sha = format!("{:x}", Sha256::digest(&body));

            let row: (String, i64, String) = sqlx::query_as(
                "SELECT path, size_bytes, checksum_sha256 FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(repo_id)
            .bind(expected_path)
            .fetch_one(&pool)
            .await
            .expect("artifact row must exist");
            assert_eq!(row.0, expected_path);
            assert_eq!(row.1, body.len() as i64);
            assert_eq!(row.2, expected_sha);

            let meta: (String, serde_json::Value) = sqlx::query_as(
                "SELECT am.format, am.metadata FROM artifact_metadata am \
                 JOIN artifacts a ON a.id = am.artifact_id \
                 WHERE a.repository_id = $1 AND a.path = $2",
            )
            .bind(repo_id)
            .bind(expected_path)
            .fetch_one(&pool)
            .await
            .expect("artifact_metadata row must exist");
            assert_eq!(meta.0, "conan");
            assert_eq!(meta.1["type"], "package");
            assert_eq!(meta.1["packageId"], "pkgid1");
            assert_eq!(meta.1["packageRevision"], "pkgrev1");
            assert_eq!(meta.1["revision"], "recrev1");
            assert_eq!(meta.1["file"], "conan_package.tgz");

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // package_file_upload: uploading three files under the same
        // (packageId, pkgRevision) → package_files_list returns all three.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_multiple_files_list_returns_all() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            // The client's order: archive first, manifest last (#4329).
            for (file, bytes) in [
                ("conan_package.tgz", sample_conan_package_tgz()),
                ("conaninfo.txt", sample_conaninfo_txt().to_vec()),
                ("conanmanifest.txt", sample_conanmanifest_txt().to_vec()),
            ] {
                let status = upload_package_file(
                    &state, &auth, &repo_key, "boost", "1.80", "_", "_", "rec1", "pid", "prev",
                    file, &bytes,
                )
                .await;
                assert_eq!(status, StatusCode::CREATED, "upload of {} failed", file);
            }

            // Call the package_files_list handler via the router to prove the
            // files are queryable end-to-end.
            let app = router_with_auth(state.clone(), auth.clone());
            let uri = format!(
                "/{}/v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files",
                repo_key, "boost", "1.80", "_", "_", "rec1", "pid", "prev",
            );
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .header("Authorization", basic_auth(&username, "irrelevant"))
                .body(Body::empty())
                .expect("build request");
            let (status, body) = send(app, req).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value =
                serde_json::from_slice(&body).expect("files-list must be JSON");
            let files = json
                .get("files")
                .and_then(|v| v.as_object())
                .expect("files-list must contain a 'files' object");
            assert_eq!(files.len(), 3, "expected 3 files, got: {}", json);
            for name in ["conanmanifest.txt", "conaninfo.txt", "conan_package.tgz"] {
                assert!(
                    files.contains_key(name),
                    "missing file {} in {}",
                    name,
                    json
                );
            }

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // package_file_upload: the repository.updated_at is bumped forward.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_bumps_repository_updated_at() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let before: chrono::DateTime<chrono::Utc> =
                sqlx::query_scalar("SELECT updated_at FROM repositories WHERE id = $1")
                    .bind(repo_id)
                    .fetch_one(&pool)
                    .await
                    .expect("read before-updated_at");

            // Sleep briefly so NOW() strictly exceeds `before`.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;

            let status = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "pkg",
                "1.0",
                "_",
                "_",
                "rec",
                "pid",
                "prev",
                "conan_package.tgz",
                &sample_conan_package_tgz(),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);

            let after: chrono::DateTime<chrono::Utc> =
                sqlx::query_scalar("SELECT updated_at FROM repositories WHERE id = $1")
                    .bind(repo_id)
                    .fetch_one(&pool)
                    .await
                    .expect("read after-updated_at");
            assert!(
                after > before,
                "updated_at must advance: before={} after={}",
                before,
                after,
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // HIGH-bug regression (commit c4fc666): uploading to the same
        // (repo, path) twice must succeed. Before c4fc666, the second upload
        // collided with the soft-deleted row on UNIQUE(repository_id, path)
        // and returned 500 because the soft-deleted row was not
        // removed between the UPDATE (soft-delete) and the INSERT.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_reupload_same_path_succeeds() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            // First upload (v1 bytes)
            let body_v1 = sample_conan_package_tgz();
            let status1 = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "fmt",
                "9.1.0",
                "_",
                "_",
                "rec",
                "pid",
                "prev",
                "conan_package.tgz",
                &body_v1,
            )
            .await;
            assert_eq!(status1, StatusCode::CREATED);

            // Second upload (DIFFERENT bytes) to the same path. Before the
            // fix in c4fc666 this returned 500 because the INSERT hit
            // UNIQUE(repository_id, path) against the row just soft-deleted.
            let mut body_v2 = sample_conan_package_tgz();
            body_v2.extend_from_slice(b"-v2-bytes-different");
            assert_ne!(body_v1, body_v2, "test bodies must differ");
            let status2 = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "fmt",
                "9.1.0",
                "_",
                "_",
                "rec",
                "pid",
                "prev",
                "conan_package.tgz",
                &body_v2,
            )
            .await;
            assert_eq!(
                status2,
                StatusCode::CREATED,
                "re-upload to same path must return 201, not 500 (HIGH bug fixed in c4fc666)",
            );

            // Exactly one non-deleted artifacts row must remain at that path.
            let expected_path =
                "fmt/9.1.0/_/_/revisions/rec/packages/pid/revisions/prev/files/conan_package.tgz";
            let live_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(repo_id)
            .bind(expected_path)
            .fetch_one(&pool)
            .await
            .expect("count live artifacts");
            assert_eq!(
                live_count, 1,
                "expected exactly one live row after re-upload"
            );

            // And the stored checksum must match the second upload's bytes.
            let expected_sha = format!("{:x}", Sha256::digest(&body_v2));
            let stored_sha: String = sqlx::query_scalar(
                "SELECT checksum_sha256 FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(repo_id)
            .bind(expected_path)
            .fetch_one(&pool)
            .await
            .expect("read live checksum");
            assert_eq!(
                stored_sha, expected_sha,
                "stored checksum must match v2 bytes"
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // Cross-cutting: reject_write_if_not_hosted on recipe uploads.
        // Remote repo → 405 METHOD_NOT_ALLOWED.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn recipe_file_upload_against_remote_repo_returns_405() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "remote").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let status = upload_recipe_file(
                &state,
                &auth,
                &repo_key,
                "zlib",
                "1.2.13",
                "_",
                "_",
                "rec",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // Cross-cutting: reject_write_if_not_hosted on recipe uploads.
        // Virtual repo → 400 BAD_REQUEST.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn recipe_file_upload_against_virtual_repo_returns_400() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "virtual").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let status = upload_recipe_file(
                &state,
                &auth,
                &repo_key,
                "zlib",
                "1.2.13",
                "_",
                "_",
                "rec",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // Cross-cutting: reject_write_if_not_hosted on package uploads.
        // Remote repo → 405.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_against_remote_repo_returns_405() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "remote").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let status = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "zlib",
                "1.2.13",
                "_",
                "_",
                "rec",
                "pid",
                "prev",
                "conan_package.tgz",
                &sample_conan_package_tgz(),
            )
            .await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // Cross-cutting: reject_write_if_not_hosted on package uploads.
        // Virtual repo → 400.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_against_virtual_repo_returns_400() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, username, _pw) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "virtual").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
            let auth = make_auth(user_id, &username);

            let status = upload_package_file(
                &state,
                &auth,
                &repo_key,
                "zlib",
                "1.2.13",
                "_",
                "_",
                "rec",
                "pid",
                "prev",
                "conan_package.tgz",
                &sample_conan_package_tgz(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // Cross-cutting: anonymous recipe upload → 401 + WWW-Authenticate.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn recipe_file_upload_anonymous_returns_401() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, _u, _p) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());

            let app = router_anon(state.clone());
            let uri = format!(
                "/{}/v2/conans/{}/{}/{}/{}/revisions/{}/files/{}",
                repo_key, "zlib", "1.2.13", "_", "_", "rec", "conanfile.py",
            );
            let req = Request::builder()
                .method("PUT")
                .uri(uri)
                .body(Body::from(sample_conanfile_py().to_vec()))
                .expect("build request");
            let resp = tower::ServiceExt::oneshot(app, req)
                .await
                .expect("router oneshot failed");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let www = resp
                .headers()
                .get("WWW-Authenticate")
                .expect("WWW-Authenticate header must be present")
                .to_str()
                .expect("ASCII header");
            assert!(
                www.contains("Basic") && www.contains("realm=\"conan\""),
                "unexpected WWW-Authenticate value: {}",
                www,
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }

        // ------------------------------------------------------------------
        // Cross-cutting: anonymous package upload → 401 + WWW-Authenticate.
        // ------------------------------------------------------------------
        #[tokio::test]
        async fn package_file_upload_anonymous_returns_401() {
            let Some(pool) = try_pool().await else {
                return;
            };
            let (user_id, _u, _p) = create_user(&pool).await;
            let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
            let state = build_state(pool.clone(), storage_dir.to_str().unwrap());

            let app = router_anon(state.clone());
            let uri = format!(
                "/{}/v2/conans/{}/{}/{}/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
                repo_key, "zlib", "1.2.13", "_", "_", "rec", "pid", "prev", "conan_package.tgz",
            );
            let req = Request::builder()
                .method("PUT")
                .uri(uri)
                .body(Body::from(sample_conan_package_tgz()))
                .expect("build request");
            let resp = tower::ServiceExt::oneshot(app, req)
                .await
                .expect("router oneshot failed");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let www = resp
                .headers()
                .get("WWW-Authenticate")
                .expect("WWW-Authenticate header must be present")
                .to_str()
                .expect("ASCII header");
            assert!(
                www.contains("Basic") && www.contains("realm=\"conan\""),
                "unexpected WWW-Authenticate value: {}",
                www,
            );

            cleanup(&pool, repo_id, user_id).await;
            let _ = std::fs::remove_dir_all(&storage_dir);
        }
    }

    // -----------------------------------------------------------------------
    // validate_conan_segments — issue #990 long-path guard
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_conan_segments_accepts_normal_segments() {
        let segments = [
            ("name", "zlib"),
            ("version", "1.3.1"),
            ("user", "_"),
            ("channel", "_"),
            ("revision", "deadbeefcafebabedeadbeefcafebabe"),
            ("file_path", "conanfile.py"),
        ];
        assert!(validate_conan_segments(&segments).is_ok());
    }

    #[test]
    fn test_validate_conan_segments_accepts_segment_at_max() {
        let max_segment: String = "a".repeat(CONAN_MAX_SEGMENT_LEN);
        let segments = [("name", max_segment.as_str())];
        assert!(
            validate_conan_segments(&segments).is_ok(),
            "exactly {} bytes must be accepted",
            CONAN_MAX_SEGMENT_LEN
        );
    }

    #[test]
    fn test_validate_conan_segments_rejects_overlong_name() {
        // Mirrors test-conan-errors.sh #15: a 300-char package name.
        let long_name: String = "a".repeat(300);
        let segments = [
            ("name", long_name.as_str()),
            ("version", "1.0.0"),
            ("user", "_"),
            ("channel", "_"),
            ("revision", "rev"),
            ("file_path", "conanfile.py"),
        ];
        let resp = validate_conan_segments(&segments).expect_err("must reject 300-char name");
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
    }

    #[test]
    fn test_validate_conan_segments_rejects_overlong_version() {
        let long_version: String = "1.".repeat(200); // 400 chars
        let segments = [("name", "zlib"), ("version", long_version.as_str())];
        let resp = validate_conan_segments(&segments).expect_err("must reject 400-char version");
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
    }

    #[test]
    fn test_validate_conan_segments_rejects_overlong_file_path() {
        let long_path: String = "x".repeat(CONAN_MAX_SEGMENT_LEN + 1);
        let segments = [("file_path", long_path.as_str())];
        let resp = validate_conan_segments(&segments).expect_err("must reject overlong file_path");
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
    }

    #[test]
    fn test_validate_conan_segments_rejects_traversal() {
        // GHSA-vcq6-8hxw-4q67: `%2e%2f`-style encodings bypassed the
        // length-only check because axum percent-decodes each capture before
        // the handler sees it — the traversal arrives in decoded form. Each
        // segment is now run through validate_artifact_path.
        for value in ["..", "../evil", "foo/../bar", "%2e%2e", "a\\b"] {
            let segments = [("name", value)];
            let resp = validate_conan_segments(&segments)
                .expect_err("traversal segment must be rejected with 400");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "value {value:?}");
        }
    }

    #[test]
    fn test_validate_conan_segments_accepts_nested_file_path() {
        // The `*file_path` wildcard may legitimately name a nested path; only
        // traversal inside it is rejected.
        let segments = [("file_path", "include/zlib.h")];
        assert!(validate_conan_segments(&segments).is_ok());
        let segments = [("file_path", "../evil.h")];
        assert!(validate_conan_segments(&segments).is_err());
    }
}

// ===========================================================================
// Agent 2 — recipe-side read handlers:
//   recipe_latest, recipe_revisions, recipe_files_list, recipe_file_download
// ===========================================================================

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod agent2_recipe_reads {
    use super::tests::test_helpers::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    /// Build an anonymous request for a recipe read endpoint (these handlers
    /// do not call `require_auth_basic`).
    fn get(uri: String) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .expect("build request")
    }

    // -----------------------------------------------------------------------
    // recipe_latest
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_latest_returns_newest_revision() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "boost",
            "1.83.0",
            "_",
            "_",
            "rev_old_hash",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "boost",
            "1.83.0",
            "_",
            "_",
            "rev_new_hash",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!("/{}/v2/conans/boost/1.83.0/_/_/latest", repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body={:?}", body);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json.get("revision").and_then(|v| v.as_str()),
            Some("rev_new_hash"),
            "expected newest revision; body={}",
            String::from_utf8_lossy(&body)
        );
        // RFC 3339 time string present and parseable.
        let time = json
            .get("time")
            .and_then(|v| v.as_str())
            .expect("time present");
        chrono::DateTime::parse_from_rfc3339(time).expect("valid rfc3339");

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_latest_404_when_no_rows() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let app = router_with_auth(state, auth);
        let (status, _body) = send(
            app,
            get(format!("/{}/v2/conans/nope/0.0.1/_/_/latest", repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_latest_404_when_other_ref_exists_but_query_ref_missing() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        // Seed a row for foo/1.0 — we then query bar/1.0 and expect 404.
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "foo",
            "1.0",
            "_",
            "_",
            "revX",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, _body) = send(
            app,
            get(format!("/{}/v2/conans/bar/1.0/_/_/latest", repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Tiebreaker bug: when two recipe rows share the same `created_at`, the
    /// handler must return a deterministic result. The fix adds `a.id DESC`
    /// to `ORDER BY`, so the row with the larger UUID wins.
    #[tokio::test]
    async fn recipe_latest_tiebreaker_is_deterministic_on_identical_created_at() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        // Two artifacts with EXACTLY the same explicit created_at. The
        // tiebreaker on `a.id DESC` should pick the larger UUID. We use
        // fresh UUIDs here (not hardcoded) so parallel/repeated test runs
        // on the same database don't collide on the primary key.
        let ts = chrono::Utc::now();
        let u_a = Uuid::new_v4();
        let u_b = Uuid::new_v4();
        let (id_lo, id_hi) = if u_a < u_b { (u_a, u_b) } else { (u_b, u_a) };

        for (aid, rev) in [(id_lo, "rev_low_id"), (id_hi, "rev_high_id")] {
            let path = format!("tbreak/1.0/_/_/revisions/{}/files/conanfile.py", rev);
            let storage_key = format!("conan/tbreak/1.0/_/_/recipe/{}/conanfile.py", rev);
            let checksum = format!("{:0>64}", aid.simple().to_string());
            sqlx::query(
                r#"
                INSERT INTO artifacts (
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, content_type, storage_key, created_at
                )
                VALUES ($1, $2, $3, 'tbreak', '1.0', 0, $4, 'text/plain', $5, $6)
                "#,
            )
            .bind(aid)
            .bind(repo_id)
            .bind(&path)
            .bind(&checksum)
            .bind(&storage_key)
            .bind(ts)
            .execute(&pool)
            .await
            .expect("seed artifact");
            let md = serde_json::json!({
                "name": "tbreak",
                "version": "1.0",
                "user": "_",
                "channel": "_",
                "revision": rev,
                "type": "recipe",
                "file": "conanfile.py",
            });
            sqlx::query(
                r#"
                INSERT INTO artifact_metadata (artifact_id, format, metadata)
                VALUES ($1, 'conan', $2)
                "#,
            )
            .bind(aid)
            .bind(md)
            .execute(&pool)
            .await
            .expect("seed metadata");
        }

        // The fix (`ORDER BY created_at DESC, id DESC`) picks the row with
        // the larger UUID, i.e. rev_high_id. Repeat the request several
        // times to make sure we always get the same answer (the pre-fix
        // code could return either, depending on storage order).
        let mut seen = std::collections::HashSet::new();
        for _ in 0..5 {
            let app = router_with_auth(state.clone(), auth.clone());
            let (status, body) = send(
                app,
                get(format!("/{}/v2/conans/tbreak/1.0/_/_/latest", repo_key)),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            seen.insert(
                json.get("revision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
        }
        assert_eq!(
            seen.len(),
            1,
            "recipe_latest must be deterministic across calls; saw: {:?}",
            seen
        );
        let chosen = seen.into_iter().next().unwrap();
        assert_eq!(
            chosen, "rev_high_id",
            "tiebreaker must pick the larger UUID (id DESC); got {}",
            chosen
        );

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Virtual fan-out regression: a virtual repo whose only member is a
    /// local repo with revisions for the requested name/version must return
    /// 200 with the member's latest revision. Before the fix, `recipe_latest`
    /// queried `repository_id = virtual_repo.id` directly and returned 404
    /// because virtual repos never own artifact rows themselves.
    ///
    /// Surfaced by `tests/formats/test-conan-remote.sh` assertion
    /// "Fetch locallib latest through virtual repo matches local"
    /// in release-gate run 24938542187.
    #[tokio::test]
    async fn recipe_latest_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (local_repo_id, _local_key, local_storage_dir) =
            create_conan_repo(&pool, "local").await;
        let (virtual_repo_id, virtual_key, virtual_storage_dir) =
            create_conan_repo(&pool, "virtual").await;
        let state = build_state(pool.clone(), virtual_storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        // Link the local repo as a member of the virtual repo.
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_repo_id)
        .bind(local_repo_id)
        .execute(&pool)
        .await
        .expect("link virtual member");
        // Entitle the caller on the PRIVATE member (#3323) — the subject here
        // is revision aggregation, not authorization.
        crate::api::handlers::test_db_helpers::grant_repo_access(&pool, local_repo_id, user_id)
            .await;

        // Seed two revisions in the local member; the newer one should win.
        let _ = seed_recipe_row(
            &pool,
            local_repo_id,
            "locallib",
            "1.0.0",
            "_",
            "_",
            "rev_old_v",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_recipe_row(
            &pool,
            local_repo_id,
            "locallib",
            "1.0.0",
            "_",
            "_",
            "rev_new_v",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/locallib/1.0.0/_/_/latest",
                virtual_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "virtual repo should aggregate to local member; body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json.get("revision").and_then(|v| v.as_str()),
            Some("rev_new_v"),
            "expected newest revision from local member; body={}",
            String::from_utf8_lossy(&body)
        );

        // Cleanup: drop the membership row first, then the artifacts/repos.
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_repo_id)
            .execute(&pool)
            .await;
        cleanup(&pool, local_repo_id, user_id).await;
        // Virtual repo has no artifacts; just drop the row.
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&local_storage_dir);
        let _ = std::fs::remove_dir_all(&virtual_storage_dir);
    }

    // -----------------------------------------------------------------------
    // recipe_revisions
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_revisions_missing_recipe_returns_404_3887() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!("/{}/v2/conans/ghost/0.0.0/_/_/revisions", repo_key)),
        )
        .await;
        // conan_server: RecipeNotFoundException -> 404, plain-text body (#3887).
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            String::from_utf8_lossy(&body),
            "Recipe not found: 'ghost/0.0.0'"
        );

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_revisions_single_entry() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "openssl",
            "3.0.0",
            "_",
            "_",
            "rev_only",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/openssl/3.0.0/_/_/revisions",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let revs = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("array");
        assert_eq!(revs.len(), 1);
        assert_eq!(
            revs[0].get("revision").and_then(|v| v.as_str()),
            Some("rev_only")
        );
        let time = revs[0]
            .get("time")
            .and_then(|v| v.as_str())
            .expect("time str");
        chrono::DateTime::parse_from_rfc3339(time).expect("rfc3339");

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_revisions_multiple_ordered_desc_by_created_at() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "zlib",
            "1.2.13",
            "_",
            "_",
            "rev_a",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "zlib",
            "1.2.13",
            "_",
            "_",
            "rev_b",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "zlib",
            "1.2.13",
            "_",
            "_",
            "rev_c",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!("/{}/v2/conans/zlib/1.2.13/_/_/revisions", repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let revs = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("array");
        let labels: Vec<&str> = revs
            .iter()
            .filter_map(|v| v.get("revision").and_then(|r| r.as_str()))
            .collect();
        assert_eq!(labels, vec!["rev_c", "rev_b", "rev_a"]);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_revisions_filters_soft_deleted_rows() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let a_del = seed_recipe_row(
            &pool,
            repo_id,
            "fmt",
            "10.0",
            "_",
            "_",
            "rev_gone",
            "conanfile.py",
        )
        .await;
        let _a_live = seed_recipe_row(
            &pool,
            repo_id,
            "fmt",
            "10.0",
            "_",
            "_",
            "rev_live",
            "conanfile.py",
        )
        .await;
        // Soft-delete a_del.
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
            .bind(a_del)
            .execute(&pool)
            .await
            .expect("soft delete");

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!("/{}/v2/conans/fmt/10.0/_/_/revisions", repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let revs = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("array");
        let labels: Vec<&str> = revs
            .iter()
            .filter_map(|v| v.get("revision").and_then(|r| r.as_str()))
            .collect();
        assert_eq!(labels, vec!["rev_live"]);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // -----------------------------------------------------------------------
    // recipe_files_list
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_files_list_missing_revision_returns_404_3887() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/nothing/1.0/_/_/revisions/revNone/files",
                repo_key
            )),
        )
        .await;
        // Pre-#3887 this was `200 {"files":{}}`, which the client reads as
        // "found, no conanfile" instead of trying its next remote.
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            String::from_utf8_lossy(&body),
            "Recipe not found: 'nothing/1.0#revNone'"
        );

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_files_list_single_file() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "cat",
            "2.0",
            "_",
            "_",
            "rev_one",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/cat/2.0/_/_/revisions/rev_one/files",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let files = json.get("files").and_then(|v| v.as_object()).expect("map");
        assert_eq!(files.len(), 1);
        assert_eq!(files.get("conanfile.py"), Some(&serde_json::json!({})));

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_files_list_multiple_files_for_revision() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        for fname in ["conanfile.py", "conanmanifest.txt", "conan_export.tgz"] {
            let _ = seed_recipe_row(&pool, repo_id, "multi", "1.0", "_", "_", "rev_m", fname).await;
        }
        // And seed one row for an unrelated revision — must NOT appear.
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "multi",
            "1.0",
            "_",
            "_",
            "rev_other",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/multi/1.0/_/_/revisions/rev_m/files",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let files = json.get("files").and_then(|v| v.as_object()).expect("map");
        assert_eq!(files.len(), 3, "files={:?}", files);
        for name in ["conanfile.py", "conanmanifest.txt", "conan_export.tgz"] {
            assert!(files.contains_key(name), "missing {}", name);
        }

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_files_list_user_channel_placeholder_underscore() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        // Seed with "_"/"_" as user/channel and a non-placeholder neighbor
        // — only the placeholder rows should come back.
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "plib",
            "1.0",
            "_",
            "_",
            "rev_u",
            "conanfile.py",
        )
        .await;
        let _ = seed_recipe_row(
            &pool,
            repo_id,
            "plib",
            "1.0",
            "acme",
            "stable",
            "rev_u",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/plib/1.0/_/_/revisions/rev_u/files",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let files = json.get("files").and_then(|v| v.as_object()).expect("map");
        assert_eq!(files.len(), 1);
        assert!(files.contains_key("conanfile.py"));

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // -----------------------------------------------------------------------
    // recipe_file_download
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_file_download_hosted_roundtrip() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, &username);

        let body = b"from conan import ConanFile\nclass T(ConanFile): pass\n";
        let put_status = upload_recipe_file(
            &state,
            &auth,
            &repo_key,
            "rt",
            "1.0",
            "_",
            "_",
            "rev_rt",
            "conanfile.py",
            body,
        )
        .await;
        assert!(put_status.is_success(), "upload failed: {}", put_status);

        let app = router_with_auth(state, auth);
        let (status, got) = send(
            app,
            get(format!(
                "/{}/v2/conans/rt/1.0/_/_/revisions/rev_rt/files/conanfile.py",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(got.as_ref(), body);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // -----------------------------------------------------------------------
    // Advertised-location conformance (#2657 class)
    //
    // The `build_files_listing_json` unit tests prove the listing echoes the
    // filenames it is handed; only downloading a file whose name the REAL
    // `/files` listing advertised — appended to the same `.../files/` base a
    // Conan client uses — proves that advertised name resolves against the
    // download route. A listing that names a file the download route 404s
    // passes every builder test yet breaks `conan install`.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_files_list_advertises_downloadable_file() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, &username);

        let contents = b"from conan import ConanFile\nclass T(ConanFile): pass\n";
        let put_status = upload_recipe_file(
            &state,
            &auth,
            &repo_key,
            "advurl",
            "1.0",
            "_",
            "_",
            "rev_adv",
            "conanfile.py",
            contents,
        )
        .await;
        assert!(put_status.is_success(), "upload failed: {}", put_status);
        // The manifest publishes the revision (#4329).
        let manifest_status = upload_recipe_file(
            &state,
            &auth,
            &repo_key,
            "advurl",
            "1.0",
            "_",
            "_",
            "rev_adv",
            "conanmanifest.txt",
            sample_conanmanifest_txt(),
        )
        .await;
        assert!(
            manifest_status.is_success(),
            "manifest: {}",
            manifest_status
        );

        // Read the file the `/files` listing advertises for this revision.
        let files_base = format!(
            "/{}/v2/conans/advurl/1.0/_/_/revisions/rev_adv/files",
            repo_key
        );
        let app = router_with_auth(state.clone(), auth.clone());
        let (list_status, list_body) = send(app, get(files_base.clone())).await;
        assert_eq!(list_status, StatusCode::OK, "files listing");
        let listing: serde_json::Value = serde_json::from_slice(&list_body).expect("json");
        let advertised = listing["files"]
            .as_object()
            .and_then(|m| m.keys().next())
            .cloned()
            .unwrap_or_default();

        // A Conan client downloads by appending the advertised name to the same
        // `.../files/` base the listing was served from.
        let app = router_with_auth(state.clone(), auth.clone());
        let (dl_status, dl_body) = if advertised.is_empty() {
            (StatusCode::NOT_FOUND, bytes::Bytes::new())
        } else {
            send(app, get(format!("{files_base}/{advertised}"))).await
        };

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert_eq!(
            advertised, "conanfile.py",
            "listing must advertise the file"
        );
        assert_eq!(
            dl_status,
            StatusCode::OK,
            "the advertised file ({advertised}) must resolve, not 404"
        );
        assert_eq!(
            dl_body.as_ref(),
            contents,
            "the advertised file must serve the uploaded bytes"
        );
    }

    #[tokio::test]
    async fn recipe_file_download_404_when_missing_in_hosted_repo() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let app = router_with_auth(state, auth);
        let (status, _body) = send(
            app,
            get(format!(
                "/{}/v2/conans/zz/1.0/_/_/revisions/rev_zz/files/conanfile.py",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_file_download_remote_without_proxy_returns_404() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "remote").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        // state.proxy_service is None in build_state — this branch returns
        // the original NOT_FOUND from the artifact lookup.
        let auth = make_auth(user_id, "dummy");

        let app = router_with_auth(state, auth);
        let (status, _body) = send(
            app,
            get(format!(
                "/{}/v2/conans/xx/9.9/_/_/revisions/revX/files/conanfile.py",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_file_download_virtual_with_no_member_returns_error() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "virtual").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let app = router_with_auth(state, auth);
        let (status, _body) = send(
            app,
            get(format!(
                "/{}/v2/conans/missing/1.0/_/_/revisions/revV/files/conanfile.py",
                repo_key
            )),
        )
        .await;
        // No members resolved; `resolve_virtual_download` returns a 404 or
        // similar non-success status. The exact status depends on
        // proxy_helpers; assert it's a client/server error and not 200.
        assert!(
            !status.is_success(),
            "virtual repo with no members should not return 200, got {}",
            status
        );

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_file_download_soft_deleted_artifact_returns_404() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, &username);

        let body = b"payload";
        let put_status = upload_recipe_file(
            &state,
            &auth,
            &repo_key,
            "soft",
            "1.0",
            "_",
            "_",
            "rev_sd",
            "conanfile.py",
            body,
        )
        .await;
        assert!(put_status.is_success(), "upload failed: {}", put_status);

        // Soft-delete the artifact row.
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true \
             WHERE repository_id = $1 AND name = 'soft'",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("soft delete");

        let app = router_with_auth(state, auth);
        let (status, _body) = send(
            app,
            get(format!(
                "/{}/v2/conans/soft/1.0/_/_/revisions/rev_sd/files/conanfile.py",
                repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    // -----------------------------------------------------------------------
    // Virtual fan-out for remaining metadata endpoints (#876)
    //
    // recipe_latest already aggregates across hosted virtual-repo members
    // (covered by `recipe_latest_aggregates_across_virtual_members` in the
    // `tests` module). The same pattern is required for recipe_revisions,
    // recipe_files_list, package_latest, package_revisions, and
    // package_files_list. The tests below seed a hosted member of a virtual
    // repo and exercise each handler through the virtual key.
    // -----------------------------------------------------------------------

    /// Helper: build a virtual repo with one hosted member already linked.
    /// Returns `(virtual_repo_id, virtual_key, member_repo_id, virtual_storage_dir,
    /// member_storage_dir, user_id, state, auth)`. Tests should cleanup all
    /// returned resources at the end.
    #[allow(clippy::type_complexity)]
    async fn setup_virtual_with_member(
        pool: &sqlx::PgPool,
    ) -> (
        Uuid,
        String,
        Uuid,
        std::path::PathBuf,
        std::path::PathBuf,
        Uuid,
        crate::api::SharedState,
        crate::api::middleware::auth::AuthExtension,
    ) {
        let (user_id, _u, _p) = create_user(pool).await;
        let (member_id, _member_key, member_dir) = create_conan_repo(pool, "local").await;
        let (virtual_id, virtual_key, virtual_dir) = create_conan_repo(pool, "virtual").await;
        let state = build_state(pool.clone(), virtual_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_id)
        .bind(member_id)
        .execute(pool)
        .await
        .expect("link virtual member");
        // The member is PRIVATE (`create_conan_repo` leaves `is_public` false)
        // and since #3323 a virtual repo resolves only the members the CALLER
        // may read directly. These fixtures probe with `auth`, so entitle that
        // user on the member: the subject of every test below is the virtual
        // AGGREGATION, and without the grant they would be asserting the
        // unauthorized walk instead.
        crate::api::handlers::test_db_helpers::grant_repo_access(pool, member_id, user_id).await;
        (
            virtual_id,
            virtual_key,
            member_id,
            virtual_dir,
            member_dir,
            user_id,
            state,
            auth,
        )
    }

    async fn cleanup_virtual_pair(
        pool: &sqlx::PgPool,
        virtual_id: Uuid,
        member_id: Uuid,
        virtual_dir: &std::path::Path,
        member_dir: &std::path::Path,
        user_id: Uuid,
    ) {
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(pool)
            .await;
        cleanup(pool, member_id, user_id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(pool)
            .await;
        let _ = std::fs::remove_dir_all(virtual_dir);
        let _ = std::fs::remove_dir_all(member_dir);
    }

    #[tokio::test]
    async fn recipe_revisions_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_recipe_row(
            &pool,
            member_id,
            "vlib",
            "1.0",
            "_",
            "_",
            "rev_alpha",
            "conanfile.py",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_recipe_row(
            &pool,
            member_id,
            "vlib",
            "1.0",
            "_",
            "_",
            "rev_beta",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!("/{}/v2/conans/vlib/1.0/_/_/revisions", virtual_key)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let revs = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("array");
        let ids: Vec<&str> = revs
            .iter()
            .filter_map(|r| r.get("revision").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(
            ids,
            vec!["rev_beta", "rev_alpha"],
            "virtual recipe_revisions must aggregate hosted member rows, newest first"
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    #[tokio::test]
    async fn recipe_files_list_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_recipe_row(
            &pool,
            member_id,
            "flib",
            "1.0",
            "_",
            "_",
            "rev_files",
            "conanfile.py",
        )
        .await;
        let _ = seed_recipe_row(
            &pool,
            member_id,
            "flib",
            "1.0",
            "_",
            "_",
            "rev_files",
            "conanmanifest.txt",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/flib/1.0/_/_/revisions/rev_files/files",
                virtual_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let files = json
            .get("files")
            .and_then(|v| v.as_object())
            .expect("object");
        assert!(
            files.contains_key("conanfile.py") && files.contains_key("conanmanifest.txt"),
            "virtual recipe_files_list must surface both seeded files, got {:?}",
            files.keys().collect::<Vec<_>>()
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    #[tokio::test]
    async fn package_latest_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_package_row(
            &pool,
            member_id,
            "plib",
            "1.0",
            "_",
            "_",
            "recipe_rev_x",
            "pkgid1",
            "pkg_rev_old",
            "conan_package.tgz",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_package_row(
            &pool,
            member_id,
            "plib",
            "1.0",
            "_",
            "_",
            "recipe_rev_x",
            "pkgid1",
            "pkg_rev_new",
            "conan_package.tgz",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/plib/1.0/_/_/revisions/recipe_rev_x/packages/pkgid1/latest",
                virtual_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json.get("revision").and_then(|v| v.as_str()),
            Some("pkg_rev_new"),
            "virtual package_latest must return newest member revision"
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    #[tokio::test]
    async fn package_revisions_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_package_row(
            &pool,
            member_id,
            "prlib",
            "1.0",
            "_",
            "_",
            "rrev_a",
            "pkgid2",
            "pkg_rev_one",
            "conan_package.tgz",
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = seed_package_row(
            &pool,
            member_id,
            "prlib",
            "1.0",
            "_",
            "_",
            "rrev_a",
            "pkgid2",
            "pkg_rev_two",
            "conan_package.tgz",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/prlib/1.0/_/_/revisions/rrev_a/packages/pkgid2/revisions",
                virtual_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let revs = json
            .get("revisions")
            .and_then(|v| v.as_array())
            .expect("array");
        let ids: Vec<&str> = revs
            .iter()
            .filter_map(|r| r.get("revision").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(
            ids,
            vec!["pkg_rev_two", "pkg_rev_one"],
            "virtual package_revisions must aggregate hosted member rows, newest first"
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    #[tokio::test]
    async fn package_files_list_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_package_row(
            &pool,
            member_id,
            "pflib",
            "1.0",
            "_",
            "_",
            "rrev_pf",
            "pkgid3",
            "pkgrev_pf",
            "conan_package.tgz",
        )
        .await;
        let _ = seed_package_row(
            &pool,
            member_id,
            "pflib",
            "1.0",
            "_",
            "_",
            "rrev_pf",
            "pkgid3",
            "pkgrev_pf",
            "conaninfo.txt",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/pflib/1.0/_/_/revisions/rrev_pf/packages/pkgid3/revisions/pkgrev_pf/files",
                virtual_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let files = json
            .get("files")
            .and_then(|v| v.as_object())
            .expect("object");
        assert!(
            files.contains_key("conan_package.tgz") && files.contains_key("conaninfo.txt"),
            "virtual package_files_list must surface both seeded files, got {:?}",
            files.keys().collect::<Vec<_>>()
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    #[tokio::test]
    async fn search_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_recipe_row(
            &pool,
            member_id,
            "searchlib",
            "1.2.3",
            "myuser",
            "stable",
            "rev_s",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!("/{}/v2/conans/search?q=searchlib*", virtual_key)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let results = json
            .get("results")
            .and_then(|v| v.as_array())
            .expect("array");
        let refs: Vec<&str> = results.iter().filter_map(|v| v.as_str()).collect();
        assert!(
            refs.iter()
                .any(|r| r.starts_with("searchlib/1.2.3@myuser/stable")),
            "virtual search must aggregate from hosted member, got {:?}",
            refs
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    // -----------------------------------------------------------------------
    // recipe_package_search (#2058): /revisions/{rrev}/search
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn recipe_package_search_lists_hosted_package_ids() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        // Two distinct package IDs under the same recipe revision.
        let _ = seed_package_row(
            &pool,
            repo_id,
            "pslib",
            "1.0",
            "_",
            "_",
            "rrev_ps",
            "pkgid_a",
            "prev1",
            "conaninfo.txt",
        )
        .await;
        let _ = seed_package_row(
            &pool,
            repo_id,
            "pslib",
            "1.0",
            "_",
            "_",
            "rrev_ps",
            "pkgid_b",
            "prev1",
            "conaninfo.txt",
        )
        .await;
        // A package under a DIFFERENT recipe revision must NOT appear.
        let _ = seed_package_row(
            &pool,
            repo_id,
            "pslib",
            "1.0",
            "_",
            "_",
            "rrev_other",
            "pkgid_c",
            "prev1",
            "conaninfo.txt",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/pslib/1.0/_/_/revisions/rrev_ps/search",
                repo_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let map = json
            .as_object()
            .expect("search response must be a JSON object");
        assert!(
            map.contains_key("pkgid_a") && map.contains_key("pkgid_b"),
            "hosted package search must list both package IDs for the revision, got {:?}",
            map.keys().collect::<Vec<_>>()
        );
        assert!(
            !map.contains_key("pkgid_c"),
            "packages from other recipe revisions must not leak, got {:?}",
            map.keys().collect::<Vec<_>>()
        );

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn recipe_package_search_aggregates_across_virtual_members() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, member_id, virtual_dir, member_dir, user_id, state, auth) =
            setup_virtual_with_member(&pool).await;

        let _ = seed_package_row(
            &pool,
            member_id,
            "vpslib",
            "1.0",
            "_",
            "_",
            "rrev_v",
            "pkgid_v",
            "prev1",
            "conaninfo.txt",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/vpslib/1.0/_/_/revisions/rrev_v/search",
                virtual_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let map = json.as_object().expect("object");
        assert!(
            map.contains_key("pkgid_v"),
            "virtual package search must aggregate hosted member package IDs, got {:?}",
            map.keys().collect::<Vec<_>>()
        );

        cleanup_virtual_pair(
            &pool,
            virtual_id,
            member_id,
            &virtual_dir,
            &member_dir,
            user_id,
        )
        .await;
    }

    #[tokio::test]
    async fn recipe_package_search_remote_without_proxy_returns_local_only() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _username, _pw) = create_user(&pool).await;
        // `build_state` leaves `proxy_service` as None, so the Remote arm must
        // skip the upstream forward and return only locally-cached package IDs.
        let (repo_id, repo_key, storage_dir) = create_conan_repo(&pool, "remote").await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = make_auth(user_id, "dummy");

        let _ = seed_package_row(
            &pool,
            repo_id,
            "rpslib",
            "2.0",
            "_",
            "_",
            "rrev_r",
            "pkgid_r",
            "prev1",
            "conaninfo.txt",
        )
        .await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            get(format!(
                "/{}/v2/conans/rpslib/2.0/_/_/revisions/rrev_r/search",
                repo_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "body={}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let map = json.as_object().expect("object");
        assert!(
            map.contains_key("pkgid_r"),
            "remote-without-proxy search must still return the local package ID, got {:?}",
            map.keys().collect::<Vec<_>>()
        );

        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[test]
    fn test_parse_package_search_json_happy() {
        let body = br#"{"pkgid_a":{"settings":{"os":"Linux"}},"pkgid_b":{}}"#;
        let map = super::parse_package_search_json(body);
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("pkgid_a"));
        assert_eq!(
            map.get("pkgid_a").and_then(|v| v.get("settings")),
            Some(&serde_json::json!({"os": "Linux"}))
        );
    }

    #[test]
    fn test_parse_package_search_json_non_object_is_empty() {
        // Upstream that returns a non-object (e.g. an array or a string) must
        // degrade to an empty map, not error.
        assert!(super::parse_package_search_json(br#"["a","b"]"#).is_empty());
        assert!(super::parse_package_search_json(br#""nope""#).is_empty());
    }

    #[test]
    fn test_parse_package_search_json_malformed_is_empty() {
        assert!(super::parse_package_search_json(b"not json {").is_empty());
        assert!(super::parse_package_search_json(b"").is_empty());
    }

    // -----------------------------------------------------------------------
    // Upstream-revisions JSON parsing (Remote pull-through resolution).
    //
    // These cover the pure parse+row-mapping logic used by the new
    // `*_from_remote` helpers without requiring a live upstream: a happy-path
    // parse must yield the upstream revisions (merge-ready), and a malformed /
    // shapeless body must degrade to an empty Vec / None so the handler
    // returns 200 / 404 instead of 500.
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_recipe_revisions_json_happy() {
        let body = br#"{"revisions":[
            {"revision":"rev-a","time":"2026-01-02T00:00:00Z"},
            {"revision":"rev-b","time":"2026-01-01T00:00:00Z"}
        ]}"#;
        let rows = super::parse_recipe_revisions_json(body);
        assert_eq!(rows.len(), 2);
        let revs: Vec<&str> = rows.iter().map(|r| r.revision.as_str()).collect();
        assert!(revs.contains(&"rev-a"));
        assert!(revs.contains(&"rev-b"));
        // RFC3339 time is parsed into created_at so the caller can re-sort.
        let a = rows.iter().find(|r| r.revision == "rev-a").unwrap();
        let b = rows.iter().find(|r| r.revision == "rev-b").unwrap();
        assert!(a.created_at > b.created_at);
    }

    #[test]
    fn test_parse_recipe_revisions_json_missing_time_falls_back() {
        // No `time` field: row is still returned (created_at defaults to now).
        let body = br#"{"revisions":[{"revision":"only"}]}"#;
        let rows = super::parse_recipe_revisions_json(body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].revision, "only");
    }

    #[test]
    fn test_parse_recipe_revisions_json_unparsable_is_empty() {
        // Garbage body -> empty Vec (degrade to local-only, no 500).
        assert!(super::parse_recipe_revisions_json(b"not json").is_empty());
    }

    #[test]
    fn test_parse_recipe_revisions_json_no_revisions_key_is_empty() {
        // Valid JSON but wrong shape -> empty Vec.
        assert!(super::parse_recipe_revisions_json(br#"{"other":1}"#).is_empty());
    }

    #[test]
    fn test_parse_recipe_revisions_json_skips_non_string_revision() {
        let body = br#"{"revisions":[{"revision":42},{"revision":"good"}]}"#;
        let rows = super::parse_recipe_revisions_json(body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].revision, "good");
    }

    #[test]
    fn test_parse_package_revisions_json_happy() {
        let body = br#"{"revisions":[{"revision":"prev-1","time":"2026-03-04T05:06:07Z"}]}"#;
        let rows = super::parse_package_revisions_json(body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].revision, "prev-1");
    }

    #[test]
    fn test_parse_package_revisions_json_unparsable_is_empty() {
        assert!(super::parse_package_revisions_json(b"<html>oops</html>").is_empty());
    }

    #[test]
    fn test_parse_latest_revision_json_happy() {
        let body = br#"{"revision":"latest-rev","time":"2026-01-01T00:00:00Z"}"#;
        assert_eq!(
            super::parse_latest_revision_json(body),
            Some(super::LatestRevision {
                revision: "latest-rev".to_string(),
                time: Some("2026-01-01T00:00:00Z".to_string()),
            })
        );
    }

    #[test]
    fn test_parse_latest_revision_json_missing_revision_is_none() {
        assert_eq!(super::parse_latest_revision_json(br#"{"time":"x"}"#), None);
    }

    #[test]
    fn test_parse_latest_revision_json_unparsable_is_none() {
        assert_eq!(super::parse_latest_revision_json(b"502 Bad Gateway"), None);
    }

    #[test]
    fn test_parse_revisions_value_empty_array() {
        let v = serde_json::json!({"revisions": []});
        assert!(super::parse_revisions_value(&v).is_empty());
    }

    #[test]
    fn test_parse_conan_time_rfc3339() {
        let dt = super::parse_conan_time("2025-12-09T12:51:39.337Z");
        assert_eq!(dt.format("%Y-%m-%d").to_string(), "2025-12-09");
    }

    #[test]
    fn test_parse_conan_time_numeric_offset() {
        // Conan Center's actual format: numeric +0000 offset (not RFC3339).
        let dt = super::parse_conan_time("2025-12-09T12:51:39.337+0000");
        assert_eq!(
            dt.format("%Y-%m-%dT%H:%M:%S").to_string(),
            "2025-12-09T12:51:39"
        );
    }

    #[test]
    fn test_parse_revisions_value_preserves_numeric_offset_ordering() {
        // With real Conan-Center-shaped times, rows keep their true timestamps so
        // the caller's newest-first sort is correct (not collapsed to "now").
        let body = br#"{"revisions":[
            {"revision":"newer","time":"2025-12-09T12:51:39.337+0000"},
            {"revision":"older","time":"2024-01-23T08:39:53.687+0000"}
        ]}"#;
        let rows = super::parse_recipe_revisions_json(body);
        let newer = rows.iter().find(|r| r.revision == "newer").unwrap();
        let older = rows.iter().find(|r| r.revision == "older").unwrap();
        assert!(newer.created_at > older.created_at);
    }
    // -----------------------------------------------------------------------
    // Exchange cap on the Conan authenticate endpoint (#3460)
    // -----------------------------------------------------------------------

    /// `GET /conan/{repo}/v2/users/authenticate` mints a JWT from whatever
    /// credential authenticated the request, and `repo_visibility_middleware`
    /// accepts that JWT again as a Conan Basic password — so before the cap a
    /// holder could re-exchange forever and outlive the API token that started
    /// the chain, escaping the #3460 expiration policy exactly the way the
    /// three `/v2/token` arms did. The minted JWT's `exp` must not exceed the
    /// presenting credential's own expiry.
    ///
    /// DB-backed; no-ops when no database is configured.
    #[tokio::test]
    async fn test_3460_conan_authenticate_caps_the_minted_jwt_at_the_credential_expiry() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_service::AuthService;
        use axum::body::Body;
        use axum::http::header::AUTHORIZATION;
        use axum::http::StatusCode;
        use base64::Engine as _;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "conan").await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;

        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let base_ttl_minutes = state.config.jwt_access_token_expiry_minutes;
        let auth_service = AuthService::new(pool.clone(), Arc::new(state.config.clone()));

        // `GET /conan/<repo>/v2/users/authenticate` carrying `Basic <username>:<secret>`.
        let req = |secret: &str| {
            let enc =
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{secret}"));
            axum::http::Request::builder()
                .uri(format!("/conan/{repo_key}/v2/users/authenticate"))
                .header(AUTHORIZATION, format!("Basic {enc}"))
                .body(Body::empty())
                .unwrap()
        };

        // Negative control: a far-future token exchanges into the full base
        // TTL — the cap must only ever narrow.
        let (long_tok, _long_id) = auth_service
            .generate_api_token(
                user_id,
                "conan-cap-far",
                vec!["read:artifacts".into()],
                Some(30),
            )
            .await
            .expect("mint long-lived token");
        // Through the real middleware, which records the credential's expiry.
        let app = crate::api::routes::create_router(state.clone());
        let (status, body) = tdh::send(app, req(&long_tok)).await;
        assert_eq!(status, StatusCode::OK, "authenticate must succeed");
        let jwt = String::from_utf8(body.to_vec()).expect("jwt body");
        let claims = auth_service
            .validate_access_token(&jwt)
            .expect("minted jwt validates");
        let remaining = claims.exp - chrono::Utc::now().timestamp();
        assert!(
            remaining > (base_ttl_minutes * 60) - 120,
            "a far-expiry credential must still get the uncapped base TTL: {remaining}s"
        );

        // A token with ~5 minutes left must not mint a longer-lived JWT.
        let (short_tok, short_id) = auth_service
            .generate_api_token(
                user_id,
                "conan-cap-soon",
                vec!["read:artifacts".into()],
                Some(1),
            )
            .await
            .expect("mint short-lived token");
        sqlx::query(
            "UPDATE api_tokens SET expires_at = NOW() + interval '5 minutes' WHERE id = $1",
        )
        .bind(short_id)
        .execute(&pool)
        .await
        .expect("shorten expiry");
        // Through the real middleware, which records the credential's expiry.
        let app = crate::api::routes::create_router(state.clone());
        let (status, body) = tdh::send(app, req(&short_tok)).await;
        assert_eq!(status, StatusCode::OK, "authenticate must succeed");
        let jwt = String::from_utf8(body.to_vec()).expect("jwt body");
        let claims = auth_service
            .validate_access_token(&jwt)
            .expect("minted jwt validates");
        let remaining = claims.exp - chrono::Utc::now().timestamp();
        assert!(
            remaining <= 300,
            "the Conan exchange must not outlive the API token (~300s left): got {remaining}s"
        );
        assert!(
            remaining >= 200,
            "the cap should track the credential's remaining lifetime: got {remaining}s"
        );

        tdh::cleanup_user(&pool, user_id).await;
    }
}

// ===========================================================================
// GHSA-r977-7gg9-r3gc: `users/authenticate` caps the JWT it mints at the
// presented credential's own expiry, whichever carrier presents it.
//
// Every request goes through `create_router`, so `repo_visibility_middleware`
// resolves the credential and records its expiry the way it does in
// production.
// ===========================================================================

#[allow(clippy::disallowed_methods)]
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod exchange_expiry_cap {
    use super::tests::test_helpers::{cleanup, create_user};
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::models::user::User;
    use crate::services::auth_service::AuthService;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use base64::Engine as _;
    use sqlx::PgPool;
    use std::sync::Arc;
    use uuid::Uuid;

    /// Slack, in seconds, between "capped at the credential's expiry" and
    /// what the clock shows a moment later.
    const SLACK: i64 = 5;

    /// How a credential is carried to `users/authenticate`: every form
    /// `repo_visibility_middleware` accepts for a header credential.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Carrier {
        Basic,
        Bearer,
        XApiKey,
        Token,
        ApiKey,
        Bare,
        Cookie,
    }

    impl Carrier {
        /// The carriers an API token is accepted on.
        const FOR_API_TOKEN: [Carrier; 6] = [
            Carrier::Basic,
            Carrier::Bearer,
            Carrier::XApiKey,
            Carrier::Token,
            Carrier::ApiKey,
            Carrier::Bare,
        ];

        /// The carriers a JWT is accepted on (`ApiKey` and `X-API-Key` take
        /// API tokens only).
        const FOR_JWT: [Carrier; 5] = [
            Carrier::Basic,
            Carrier::Bearer,
            Carrier::Token,
            Carrier::Bare,
            Carrier::Cookie,
        ];

        fn header(self, username: &str, secret: &str) -> (&'static str, String) {
            match self {
                Carrier::Basic => (
                    "Authorization",
                    format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD
                            .encode(format!("{username}:{secret}"))
                    ),
                ),
                Carrier::Bearer => ("Authorization", format!("Bearer {secret}")),
                Carrier::XApiKey => ("X-API-Key", secret.to_string()),
                Carrier::Token => ("Authorization", format!("Token {secret}")),
                Carrier::ApiKey => ("Authorization", format!("ApiKey {secret}")),
                Carrier::Bare => ("Authorization", secret.to_string()),
                Carrier::Cookie => ("Cookie", format!("ak_access_token={secret}")),
            }
        }
    }

    /// A non-admin user with a password and a public local Conan repository.
    struct Fx {
        pool: PgPool,
        state: crate::api::SharedState,
        auth: AuthService,
        user: User,
        password: String,
        repo_id: Uuid,
        repo_key: String,
        base_ttl_secs: i64,
        _token_policy: tdh::TokenPolicySerialGuard,
    }

    impl Fx {
        async fn new(pool: &PgPool) -> Self {
            // An API-token expiry policy set by another test must not move
            // the expiries these tests measure.
            let token_policy = tdh::token_policy_serial_lock().await;
            let (user_id, _username, password) = create_user(pool).await;
            let (repo_id, repo_key, dir) = tdh::create_repo(pool, "local", "conan").await;
            tdh::publish_repo(pool, repo_id).await;
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let auth = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
            let base_ttl_secs = state.config.jwt_access_token_expiry_minutes * 60;
            let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(pool)
                .await
                .expect("load user");
            Self {
                pool: pool.clone(),
                state,
                auth,
                user,
                password,
                repo_id,
                repo_key,
                base_ttl_secs,
                _token_policy: token_policy,
            }
        }

        /// An API token (`read:artifacts`) whose expiry is `secs` from now.
        async fn api_token_expiring_in(&self, name: &str, secs: i64) -> (String, Uuid) {
            let (tok, id) = self
                .auth
                .generate_api_token(self.user.id, name, vec!["read:artifacts".into()], Some(1))
                .await
                .expect("mint API token");
            sqlx::query(
                "UPDATE api_tokens SET expires_at = NOW() + make_interval(secs => $2) \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(secs as f64)
            .execute(&self.pool)
            .await
            .expect("shorten API token expiry");
            (tok, id)
        }

        /// An access JWT whose `exp` is `secs` from now.
        fn jwt_expiring_in(&self, secs: i64) -> String {
            let exp = chrono::Utc::now() + chrono::Duration::seconds(secs);
            self.auth
                .generate_tokens_with_scope_capped(&self.user, None, None, Some(exp))
                .expect("mint JWT")
                .access_token
        }

        async fn send(&self, req: Request<Body>) -> (StatusCode, String) {
            let (status, body) =
                tdh::send(crate::api::routes::create_router(self.state.clone()), req).await;
            (status, String::from_utf8_lossy(&body).to_string())
        }

        /// `GET /conan/<repo>/v2/users/authenticate` with `secret` on
        /// `carrier`. Returns the status and, on 200, the minted JWT.
        async fn exchange(&self, carrier: Carrier, secret: &str) -> (StatusCode, Option<String>) {
            let (name, value) = carrier.header(&self.user.username, secret);
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("/conan/{}/v2/users/authenticate", self.repo_key))
                .header(name, value)
                .body(Body::empty())
                .unwrap();
            let (status, body) = self.send(req).await;
            let jwt = (status == StatusCode::OK)
                .then(|| body.trim().to_string())
                .filter(|t| !t.is_empty());
            (status, jwt)
        }

        /// Seconds until the JWT's `exp`.
        fn remaining(&self, jwt: &str) -> i64 {
            let claims = self
                .auth
                .validate_access_token(jwt)
                .expect("minted JWT validates");
            claims.exp - chrono::Utc::now().timestamp()
        }

        /// An interactive session's access token (it carries a session
        /// family, like a web login).
        fn session(&self) -> String {
            self.auth
                .generate_tokens(&self.user)
                .expect("session")
                .access_token
        }

        /// `POST /api/v1/auth/logout` with `Bearer <jwt>`.
        async fn logout(&self, jwt: &str) -> StatusCode {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/logout")
                .header("Authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap();
            self.send(req).await.0
        }

        /// `DELETE /api/v1/auth/tokens/{id}` by the owner.
        async fn revoke(&self, token_id: Uuid) -> StatusCode {
            let req = Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/auth/tokens/{token_id}"))
                .header("Authorization", format!("Bearer {}", self.session()))
                .body(Body::empty())
                .unwrap();
            self.send(req).await.0
        }

        /// `GET /v2/token` with `authorization`: the status and the bearer.
        async fn v2_token(&self, authorization: String) -> (StatusCode, Option<String>) {
            let req = Request::builder()
                .uri("/v2/token")
                .header("Authorization", authorization)
                .body(Body::empty())
                .unwrap();
            let (status, body) = self.send(req).await;
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            (status, v["token"].as_str().map(String::from))
        }

        /// Wait out this replica's cached "not revoked" verdicts, as a change
        /// made in the database by another replica is seen once they age out.
        async fn past_revocation_cache_ttl(&self) {
            let ttl = crate::services::auth_service::session_revocation_cache_ttl();
            tokio::time::sleep(ttl + std::time::Duration::from_millis(250)).await;
        }

        /// `GET /api/v1/auth/me` with `Bearer <jwt>`.
        async fn me(&self, jwt: &str) -> StatusCode {
            let req = Request::builder()
                .uri("/api/v1/auth/me")
                .header("Authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap();
            self.send(req).await.0
        }

        async fn cleanup(&self) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(self.user.id)
                .execute(&self.pool)
                .await;
            cleanup(&self.pool, self.repo_id, self.user.id).await;
        }
    }

    /// Exchange `secret` on every carrier and list the ones that did not
    /// answer 200 with a JWT capped at `left` seconds.
    async fn uncapped(fx: &Fx, carriers: &[Carrier], secret: &str, left: i64) -> Vec<String> {
        let mut bad = Vec::new();
        for &c in carriers {
            let (status, jwt) = fx.exchange(c, secret).await;
            let rem = jwt.as_deref().map(|j| fx.remaining(j));
            if status != StatusCode::OK || !rem.is_some_and(|r| r <= left + SLACK) {
                bad.push(format!("{c:?} -> {status}, JWT exp in {rem:?}s"));
            }
        }
        bad
    }

    /// An API token with 300 s left exchanges into a JWT capped at 300 s on
    /// every carrier the middleware accepts it on, not only `Basic`, `Bearer`
    /// and `X-API-Key`.
    #[tokio::test]
    async fn authenticate_caps_every_carrier_at_the_api_token_expiry() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let left: i64 = 300;
        let (tok, _id) = fx.api_token_expiring_in("conan-cap-carriers", left).await;

        let bad = uncapped(&fx, &Carrier::FOR_API_TOKEN, &tok, left).await;
        fx.cleanup().await;

        assert!(
            bad.is_empty(),
            "an API token with {left}s left must exchange into a JWT capped at its expiry on \
             every carrier (base TTL {}s); not capped: {bad:?}",
            fx.base_ttl_secs
        );
    }

    /// A JWT with 300 s left, presented again, is capped at its own `exp` on
    /// every carrier a JWT is accepted on, including the session cookie.
    #[tokio::test]
    async fn authenticate_caps_every_carrier_at_the_presented_jwt_expiry() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let left: i64 = 300;
        let jwt = fx.jwt_expiring_in(left);

        let bad = uncapped(&fx, &Carrier::FOR_JWT, &jwt, left).await;
        fx.cleanup().await;

        assert!(
            bad.is_empty(),
            "a JWT with {left}s left must exchange into a JWT capped at its own exp on every \
             carrier; not capped: {bad:?}"
        );
    }

    /// A password does not expire: the Conan login with a username and
    /// password still gets the full access TTL.
    #[tokio::test]
    async fn authenticate_with_a_password_gets_the_full_ttl() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (status, jwt) = fx.exchange(Carrier::Basic, &fx.password.clone()).await;
        let rem = jwt.as_deref().map(|j| fx.remaining(j));
        fx.cleanup().await;

        assert_eq!(status, StatusCode::OK, "password login succeeds");
        assert!(
            rem.is_some_and(|r| r > fx.base_ttl_secs - 120),
            "a password login gets the base TTL ({}s): {rem:?}s",
            fx.base_ttl_secs
        );
    }

    /// A principal with no recorded credential expiry (a download ticket, or
    /// a middleware that does not record one) gets no JWT: there is nothing
    /// to cap it at.
    #[tokio::test]
    async fn authenticate_without_a_recorded_expiry_is_refused() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let auth = super::tests::test_helpers::make_auth(fx.user.id, &fx.user.username);
        let app = super::router()
            .with_state(fx.state.clone())
            .layer(axum::Extension::<Option<super::AuthExtension>>(Some(auth)));
        let req = Request::builder()
            .uri(format!("/{}/v2/users/authenticate", fx.repo_key))
            .body(Body::empty())
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        fx.cleanup().await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(&body[..], b"Authentication required");
    }

    /// Revoking the API token ends every JWT exchanged from it: the JWTs
    /// already minted are refused on `/api/v1` and can no longer be exchanged
    /// again, whichever carrier presented the token. Before the revocation the
    /// chain works, and never outlives the token.
    #[tokio::test]
    async fn authenticate_chain_ends_when_the_api_token_is_revoked() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let left: i64 = 300;
        let (tok, tok_id) = fx.api_token_expiring_in("conan-cap-renew", left).await;
        let session = fx
            .auth
            .generate_tokens(&fx.user)
            .expect("session")
            .access_token;

        // The chain before revocation: Token <API token> -> J1, Bearer <J1> -> J2.
        let (s1, j1) = fx.exchange(Carrier::Token, &tok).await;
        let j1 = j1.unwrap_or_else(|| panic!("Token exchange of the API token: {s1}"));
        let j1_rem = fx.remaining(&j1);
        let (s2, j2) = fx.exchange(Carrier::Bearer, &j1).await;
        let j2 = j2.unwrap_or_else(|| panic!("Bearer exchange of J1: {s2}"));
        let j2_rem = fx.remaining(&j2);
        let me_before = fx.me(&j2).await;

        // The owner revokes the API token.
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/auth/tokens/{tok_id}"))
            .header("Authorization", format!("Bearer {session}"))
            .body(Body::empty())
            .unwrap();
        let (revoke_status, revoke_body) = fx.send(req).await;

        let after_token = fx.exchange(Carrier::Bearer, &tok).await.0;
        let me_j1 = fx.me(&j1).await;
        let me_j2 = fx.me(&j2).await;
        let mut re_exchange = Vec::new();
        for (name, jwt) in [("J1", &j1), ("J2", &j2)] {
            for c in [Carrier::Token, Carrier::Bearer, Carrier::Basic] {
                let (status, _) = fx.exchange(c, jwt).await;
                if status != StatusCode::UNAUTHORIZED {
                    re_exchange.push(format!("{c:?} <{name}> -> {status}"));
                }
            }
        }
        let session_after = fx.me(&session).await;
        fx.cleanup().await;

        assert_eq!(
            me_before,
            StatusCode::OK,
            "control: J2 works before revocation"
        );
        assert!(
            revoke_status.is_success(),
            "revocation succeeds: {revoke_status} {revoke_body}"
        );
        assert_eq!(
            after_token,
            StatusCode::UNAUTHORIZED,
            "the revoked API token itself no longer authenticates"
        );
        assert_eq!(
            (me_j1, me_j2),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
            "JWTs exchanged from a revoked API token are refused on /api/v1"
        );
        assert!(
            re_exchange.is_empty(),
            "JWTs exchanged from a revoked API token cannot be exchanged again: {re_exchange:?}"
        );
        assert_eq!(
            session_after,
            StatusCode::OK,
            "the owner's own session is not affected"
        );
        assert!(
            j1_rem <= left + SLACK && j2_rem <= j1_rem + SLACK,
            "the chain is capped at the API token's expiry: J1 {j1_rem}s, J2 {j2_rem}s"
        );
    }

    /// The revocation is read from the database, so it holds on a replica
    /// that did not handle the revocation, once that replica's cached
    /// verdict ages out.
    #[tokio::test]
    async fn authenticate_chain_ends_when_the_api_token_is_revoked_elsewhere() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (tok, tok_id) = fx.api_token_expiring_in("conan-cap-replica", 300).await;
        let (s1, j1) = fx.exchange(Carrier::ApiKey, &tok).await;
        let j1 = j1.unwrap_or_else(|| panic!("ApiKey exchange of the API token: {s1}"));
        let me_before = fx.me(&j1).await;

        // Revoked behind this process's back, as another replica would.
        sqlx::query("UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1")
            .bind(tok_id)
            .execute(&fx.pool)
            .await
            .expect("revoke");
        fx.past_revocation_cache_ttl().await;
        let me_j1 = fx.me(&j1).await;
        let (re_status, _) = fx.exchange(Carrier::Bearer, &j1).await;
        fx.cleanup().await;

        assert_eq!(me_before, StatusCode::OK, "control: J1 works before");
        assert_eq!(me_j1, StatusCode::UNAUTHORIZED, "J1 on /api/v1");
        assert_eq!(re_status, StatusCode::UNAUTHORIZED, "J1 exchanged again");
    }

    /// Signing out with a JWT exchanged from an API token ends that JWT (and
    /// anything exchanged from it), not the API token: a fresh exchange of
    /// the still-valid token works on Conan and on `/v2/token`. Logout used
    /// to record the token's id as a signed-out family, which refused every
    /// later exchange of the token for days.
    #[tokio::test]
    async fn logout_with_an_exchanged_jwt_does_not_disable_the_api_token() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (tok, _) = fx.api_token_expiring_in("logout-exchanged", 3600).await;
        let (s1, j1) = fx.exchange(Carrier::Token, &tok).await;
        let j1 = j1.unwrap_or_else(|| panic!("Token exchange of the API token: {s1}"));
        let me_before = fx.me(&j1).await;

        let logout = fx.logout(&j1).await;
        let me_j1 = fx.me(&j1).await;
        let (s2, j2) = fx.exchange(Carrier::Bearer, &tok).await;
        let me_j2 = match j2.as_deref() {
            Some(j) => fx.me(j).await,
            None => s2,
        };
        let (s3, bearer) = fx.v2_token(format!("Bearer {tok}")).await;
        let me_bearer = match bearer.as_deref() {
            Some(b) => fx.me(b).await,
            None => s3,
        };
        fx.cleanup().await;

        assert_eq!(me_before, StatusCode::OK, "control: J1 works before logout");
        assert!(logout.is_success(), "logout: {logout}");
        assert_eq!(me_j1, StatusCode::UNAUTHORIZED, "the signed-out JWT ends");
        assert_eq!(
            (me_j2, me_bearer),
            (StatusCode::OK, StatusCode::OK),
            "a fresh exchange of the API token (Conan, /v2/token) still works"
        );
    }

    /// Signing out with a JWT exchanged from a web session does not sign out
    /// that session; signing out of the session ends the exchanged JWT.
    #[tokio::test]
    async fn logout_and_the_session_a_jwt_was_exchanged_from() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;

        // Logout with the exchanged JWT keeps the session.
        let s1 = fx.session();
        let (st, j1) = fx.exchange(Carrier::Bearer, &s1).await;
        let j1 = j1.unwrap_or_else(|| panic!("Bearer exchange of the session: {st}"));
        let j1_before = fx.me(&j1).await;
        let logout_j1 = fx.logout(&j1).await;
        let j1_after = fx.me(&j1).await;
        let s1_after = fx.me(&s1).await;

        // Logout of the session ends the JWT exchanged from it.
        let s2 = fx.session();
        let (st, j2) = fx.exchange(Carrier::Bearer, &s2).await;
        let j2 = j2.unwrap_or_else(|| panic!("Bearer exchange of the session: {st}"));
        let j2_before = fx.me(&j2).await;
        let logout_s2 = fx.logout(&s2).await;
        let s2_after = fx.me(&s2).await;
        let j2_after = fx.me(&j2).await;
        let (re_j2, _) = fx.exchange(Carrier::Bearer, &j2).await;
        fx.cleanup().await;

        assert_eq!((j1_before, j2_before), (StatusCode::OK, StatusCode::OK));
        assert!(logout_j1.is_success() && logout_s2.is_success());
        assert_eq!(
            j1_after,
            StatusCode::UNAUTHORIZED,
            "the signed-out JWT ends"
        );
        assert_eq!(
            s1_after,
            StatusCode::OK,
            "signing out an exchanged JWT keeps the session it came from"
        );
        assert_eq!(s2_after, StatusCode::UNAUTHORIZED, "the session ends");
        assert_eq!(
            (j2_after, re_j2),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
            "a JWT exchanged from a signed-out session ends, and cannot be exchanged"
        );
    }

    /// An API token whose expiry is brought forward (the database's
    /// `expires_at`, not the JWT's capped `exp`) ends the JWTs exchanged
    /// from it.
    #[tokio::test]
    async fn authenticate_chain_ends_when_the_api_token_expires() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (tok, tok_id) = fx.api_token_expiring_in("conan-cap-expire", 300).await;
        let (s1, j1) = fx.exchange(Carrier::Token, &tok).await;
        let j1 = j1.unwrap_or_else(|| panic!("Token exchange of the API token: {s1}"));
        let me_before = fx.me(&j1).await;
        sqlx::query("UPDATE api_tokens SET expires_at = NOW() - interval '1 second' WHERE id = $1")
            .bind(tok_id)
            .execute(&fx.pool)
            .await
            .expect("expire");
        fx.past_revocation_cache_ttl().await;
        let me_after = fx.me(&j1).await;
        let (re, _) = fx.exchange(Carrier::Bearer, &j1).await;
        fx.cleanup().await;

        assert_eq!(me_before, StatusCode::OK, "control: J1 works before");
        assert_eq!(me_after, StatusCode::UNAUTHORIZED, "J1 on /api/v1");
        assert_eq!(re, StatusCode::UNAUTHORIZED, "J1 exchanged again");
    }

    /// An API token without an expiry (the usual CI token) exchanges into a
    /// full-lifetime JWT, which still ends when the token is revoked.
    #[tokio::test]
    async fn authenticate_chain_of_a_non_expiring_api_token_ends_on_revocation() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (tok, tok_id) = fx.api_token_expiring_in("conan-cap-forever", 300).await;
        sqlx::query("UPDATE api_tokens SET expires_at = NULL WHERE id = $1")
            .bind(tok_id)
            .execute(&fx.pool)
            .await
            .expect("no expiry");
        let (s1, j1) = fx.exchange(Carrier::Token, &tok).await;
        let j1 = j1.unwrap_or_else(|| panic!("Token exchange of the API token: {s1}"));
        let left = fx.remaining(&j1);
        let me_before = fx.me(&j1).await;
        let revoke = fx.revoke(tok_id).await;
        let me_after = fx.me(&j1).await;
        let (re, _) = fx.exchange(Carrier::Bearer, &j1).await;
        fx.cleanup().await;

        assert!(
            left > fx.base_ttl_secs - SLACK,
            "a non-expiring token exchanges into a full-lifetime JWT: {left}s"
        );
        assert_eq!(me_before, StatusCode::OK, "control: J1 works before");
        assert!(revoke.is_success(), "revocation: {revoke}");
        assert_eq!(
            (me_after, re),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
            "J1 on /api/v1 and exchanged again"
        );
    }

    /// `docker login -p <bearer>`: the `/v2/token` Basic slot with a JWT as
    /// the password keeps the bearer's link to its API token.
    #[tokio::test]
    async fn v2_token_basic_jwt_swap_ends_when_the_api_token_is_revoked() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (tok, tok_id) = fx.api_token_expiring_in("v2-basic-jwt", 300).await;
        let (s1, b1) = fx.v2_token(format!("Bearer {tok}")).await;
        let b1 = b1.unwrap_or_else(|| panic!("/v2/token with the API token: {s1}"));
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{b1}", fx.user.username));
        let (s2, b2) = fx.v2_token(format!("Basic {basic}")).await;
        let b2 = b2.unwrap_or_else(|| panic!("/v2/token Basic with the bearer: {s2}"));
        let me_before = fx.me(&b2).await;
        let revoke = fx.revoke(tok_id).await;
        let me_after = fx.me(&b2).await;
        fx.cleanup().await;

        assert_eq!(me_before, StatusCode::OK, "control: B2 works before");
        assert!(revoke.is_success(), "revocation: {revoke}");
        assert_eq!(me_after, StatusCode::UNAUTHORIZED, "B2 on /api/v1");
    }

    /// `/v2/token` exchanges an API token into a bearer in the token's family
    /// too: revoking the token ends the bearer and its swap.
    #[tokio::test]
    async fn v2_token_bearer_ends_when_the_api_token_is_revoked() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (tok, tok_id) = fx.api_token_expiring_in("v2-token-revoke", 300).await;
        let v2_token = |bearer: String| {
            Request::builder()
                .uri("/v2/token")
                .header("Authorization", format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap()
        };
        let (status, body) = fx.send(v2_token(tok.clone())).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let bearer = v["token"]
            .as_str()
            .unwrap_or_else(|| panic!("/v2/token with the API token: {status} {body}"))
            .to_string();
        let (swap_before, _) = fx.send(v2_token(bearer.clone())).await;

        // The owner revokes the API token.
        let session = fx
            .auth
            .generate_tokens(&fx.user)
            .expect("session")
            .access_token;
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/auth/tokens/{tok_id}"))
            .header("Authorization", format!("Bearer {session}"))
            .body(Body::empty())
            .unwrap();
        let (revoke_status, _) = fx.send(req).await;
        let me_after = fx.me(&bearer).await;
        let (swap_after, _) = fx.send(v2_token(bearer.clone())).await;
        let (conan_after, _) = fx.exchange(Carrier::Bearer, &bearer).await;
        fx.cleanup().await;

        assert_eq!(
            swap_before,
            StatusCode::OK,
            "control: the swap works before"
        );
        assert!(revoke_status.is_success(), "revocation: {revoke_status}");
        assert_eq!(me_after, StatusCode::UNAUTHORIZED, "bearer on /api/v1");
        assert_eq!(
            swap_after,
            StatusCode::UNAUTHORIZED,
            "bearer swapped on /v2/token"
        );
        assert_eq!(
            conan_after,
            StatusCode::UNAUTHORIZED,
            "bearer exchanged on Conan"
        );
    }
}

// ===========================================================================
// #3887 — missing recipe / revision / package answers 404, not an empty 200.
//
// conan_server raises RecipeNotFoundException / PackageNotFoundException on
// every v2 listing endpoint when the reference does not exist, and the client
// maps that 404 to "try the next remote". An empty `200` instead reads as
// "found here, with nothing in it", so a multi-remote client stops at the
// first Artifact Keeper remote and fails the install.
// ===========================================================================

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod not_found_3887 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    fn text(body: &bytes::Bytes) -> String {
        String::from_utf8_lossy(body).into_owned()
    }

    #[test]
    fn conan_ref_display_matches_conan_repr() {
        assert_eq!(
            super::conan_ref_display("qt", "6.11.1", "_", "_", None),
            "qt/6.11.1"
        );
        assert_eq!(
            super::conan_ref_display("qt", "6.11.1", "_", "_", Some("abc")),
            "qt/6.11.1#abc"
        );
        assert_eq!(
            super::conan_ref_display("qt", "6.11.1", "me", "stable", Some("abc")),
            "qt/6.11.1@me/stable#abc"
        );
    }

    #[test]
    fn not_found_responses_are_404_with_conan_server_text() {
        let r = super::conan_recipe_not_found("zlib", "1.3", "_", "_", Some("r1"));
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = super::conan_package_not_found("zlib", "1.3", "_", "_", "r1", "pid", Some("p1"));
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    /// The exact scenario of #3887: the recipe exists, the requested revision
    /// does not. The known revision still lists its files; the unknown one
    /// answers 404 so the client falls through to its next remote.
    #[tokio::test]
    async fn recipe_files_list_unknown_revision_of_existing_recipe_is_404() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        seed_recipe_row(
            &pool,
            repo_id,
            "qt",
            "6.11.1",
            "_",
            "_",
            "rev_a",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state.clone(), make_auth(user_id, "u"));
        let (ok_status, ok_body) = send(
            app.clone(),
            tdh::get(format!(
                "/{repo_key}/v2/conans/qt/6.11.1/_/_/revisions/rev_a/files"
            )),
        )
        .await;
        let (status, body) = send(
            app,
            tdh::get(format!(
                "/{repo_key}/v2/conans/qt/6.11.1/_/_/revisions/rev_b/files"
            )),
        )
        .await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(ok_status, StatusCode::OK, "body={}", text(&ok_body));
        assert!(text(&ok_body).contains("conanfile.py"));
        assert_eq!(status, StatusCode::NOT_FOUND, "body={}", text(&body));
        assert_eq!(text(&body), "Recipe not found: 'qt/6.11.1#rev_b'");
    }

    /// Revisions stored under another user/channel do not make this one exist.
    #[tokio::test]
    async fn recipe_revisions_other_namespace_only_is_404() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        seed_recipe_row(
            &pool,
            repo_id,
            "nslib",
            "1.0",
            "me",
            "stable",
            "r1",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, make_auth(user_id, "u"));
        let (hit, _) = send(
            app.clone(),
            tdh::get(format!(
                "/{repo_key}/v2/conans/nslib/1.0/me/stable/revisions"
            )),
        )
        .await;
        let (default_ns, default_body) = send(
            app.clone(),
            tdh::get(format!("/{repo_key}/v2/conans/nslib/1.0/_/_/revisions")),
        )
        .await;
        let (other_ns, other_body) = send(
            app,
            tdh::get(format!(
                "/{repo_key}/v2/conans/nslib/1.0/me/testing/revisions"
            )),
        )
        .await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(hit, StatusCode::OK);
        assert_eq!(default_ns, StatusCode::NOT_FOUND);
        assert_eq!(text(&default_body), "Recipe not found: 'nslib/1.0'");
        assert_eq!(other_ns, StatusCode::NOT_FOUND);
        assert_eq!(
            text(&other_body),
            "Recipe not found: 'nslib/1.0@me/testing'"
        );
    }

    /// conan_server's `search_packages`: a recipe revision without binaries is
    /// `200 {}`, a recipe revision that does not exist is 404.
    #[tokio::test]
    async fn recipe_package_search_distinguishes_no_binaries_from_missing_revision() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        seed_recipe_row(
            &pool,
            repo_id,
            "srch",
            "1.0",
            "_",
            "_",
            "r_src",
            "conanfile.py",
        )
        .await;

        let app = router_with_auth(state, make_auth(user_id, "u"));
        let (exists, exists_body) = send(
            app.clone(),
            tdh::get(format!(
                "/{repo_key}/v2/conans/srch/1.0/_/_/revisions/r_src/search"
            )),
        )
        .await;
        let (missing, missing_body) = send(
            app,
            tdh::get(format!(
                "/{repo_key}/v2/conans/srch/1.0/_/_/revisions/r_nope/search"
            )),
        )
        .await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(exists, StatusCode::OK, "body={}", text(&exists_body));
        let json: serde_json::Value = serde_json::from_slice(&exists_body).expect("json");
        assert_eq!(json, serde_json::json!({}));
        assert_eq!(missing, StatusCode::NOT_FOUND);
        assert_eq!(text(&missing_body), "Recipe not found: 'srch/1.0#r_nope'");
    }

    /// Package revisions and package files: the known package / revision is
    /// served, an unknown package id or package revision is 404.
    #[tokio::test]
    async fn package_endpoints_unknown_package_or_revision_is_404() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        seed_package_row(
            &pool,
            repo_id,
            "plib",
            "1.0",
            "_",
            "_",
            "rr",
            "pid_a",
            "prev1",
            "conaninfo.txt",
        )
        .await;

        let app = router_with_auth(state, make_auth(user_id, "u"));
        let base = format!("/{repo_key}/v2/conans/plib/1.0/_/_/revisions/rr/packages");
        let mut results = Vec::new();
        for uri in [
            format!("{base}/pid_a/revisions"),
            format!("{base}/pid_b/revisions"),
            format!("{base}/pid_a/revisions/prev1/files"),
            format!("{base}/pid_a/revisions/prev2/files"),
        ] {
            results.push(send(app.clone(), tdh::get(uri)).await);
        }
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(results[0].0, StatusCode::OK);
        assert_eq!(results[1].0, StatusCode::NOT_FOUND);
        assert_eq!(
            text(&results[1].1),
            "Binary package not found: 'plib/1.0#rr:pid_b'"
        );
        assert_eq!(results[2].0, StatusCode::OK);
        assert_eq!(results[3].0, StatusCode::NOT_FOUND);
        assert_eq!(
            text(&results[3].1),
            "Binary package not found: 'plib/1.0#rr:pid_a#prev2'"
        );
    }

    /// Authz (#3323 / #1808): content held only by a virtual member the caller
    /// may not read answers exactly like content that does not exist — same
    /// status, same body — so the 404 is not an existence oracle. The entitled
    /// caller still gets 200 through the same virtual.
    #[tokio::test]
    async fn virtual_unreadable_member_answers_like_absent() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (reader_id, _u, _p) = create_user(&pool).await;
        let (outsider_id, _u2, _p2) = create_user(&pool).await;
        let (member_id, _mk, member_dir) = create_conan_repo(&pool, "local").await;
        let (virtual_id, virtual_key, virtual_dir) = create_conan_repo(&pool, "virtual").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_id)
        .bind(member_id)
        .execute(&pool)
        .await
        .expect("link virtual member");
        tdh::grant_repo_access(&pool, member_id, reader_id).await;
        seed_recipe_row(
            &pool,
            member_id,
            "vlib",
            "1.0",
            "_",
            "_",
            "rv",
            "conanfile.py",
        )
        .await;
        let state = build_state(pool.clone(), virtual_dir.to_str().unwrap());

        let uris = [
            format!("/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions"),
            format!("/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions/rv/files"),
            format!("/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions/rv/search"),
        ];
        let mut reader = Vec::new();
        let mut outsider = Vec::new();
        for uri in &uris {
            let app = router_with_auth(state.clone(), make_auth(reader_id, "r"));
            reader.push(send(app, tdh::get(uri.clone())).await);
            let app = router_with_auth(state.clone(), make_auth(outsider_id, "o"));
            outsider.push(send(app, tdh::get(uri.clone())).await);
        }
        // The same probes for a reference that exists nowhere.
        let app = router_with_auth(state.clone(), make_auth(reader_id, "r"));
        let (absent_status, absent_body) = send(
            app,
            tdh::get(format!(
                "/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions/rv_absent/files"
            )),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        cleanup(&pool, member_id, reader_id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, outsider_id).await;
        let _ = std::fs::remove_dir_all(&member_dir);
        let _ = std::fs::remove_dir_all(&virtual_dir);

        for (i, (status, body)) in reader.iter().enumerate() {
            assert_eq!(
                *status,
                StatusCode::OK,
                "reader {}: {}",
                uris[i],
                text(body)
            );
        }
        assert_eq!(outsider[0].0, StatusCode::NOT_FOUND);
        assert_eq!(text(&outsider[0].1), "Recipe not found: 'vlib/1.0'");
        assert_eq!(outsider[1].0, StatusCode::NOT_FOUND);
        assert_eq!(text(&outsider[1].1), "Recipe not found: 'vlib/1.0#rv'");
        assert_eq!(outsider[2].0, StatusCode::NOT_FOUND);
        assert_eq!(text(&outsider[2].1), "Recipe not found: 'vlib/1.0#rv'");
        // Hidden and absent are shaped identically.
        assert_eq!(absent_status, StatusCode::NOT_FOUND);
        assert_eq!(text(&absent_body), "Recipe not found: 'vlib/1.0#rv_absent'");
    }

    /// Remote repo: nothing cached and the upstream answers 404, so Artifact
    /// Keeper answers 404 too rather than masking the miss as an empty 200.
    /// An upstream `200 {}` package search still proves the recipe revision
    /// exists and is relayed as `200 {}`.
    #[tokio::test]
    async fn remote_upstream_miss_is_404_and_upstream_empty_search_is_200() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "conan").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/conans/up/1.0/_/_/revisions/rr/search"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        // Everything else (files, revisions, other searches) is a wiremock 404.

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let key = fx.repo_key.clone();
        let mut results = Vec::new();
        for uri in [
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/rr/files"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/rr/packages/pid/revisions"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/rr/packages/pid/revisions/p1/files"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/rr/search"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/gone/search"),
        ] {
            let app = tdh::router_anon(super::router(), state.clone());
            results.push(send(app, tdh::get(uri)).await);
        }
        fx.teardown().await;

        for (i, expected) in [
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
            StatusCode::OK,
            StatusCode::NOT_FOUND,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                results[i].0,
                *expected,
                "probe {i}: body={}",
                text(&results[i].1)
            );
        }
        let json: serde_json::Value = serde_json::from_slice(&results[4].1).expect("json");
        assert_eq!(json, serde_json::json!({}));
    }

    // -----------------------------------------------------------------------
    // Upstream outage vs upstream miss (#3887 review S1). Only an upstream 404
    // means "absent". A 5xx, a timeout-class transport failure or a malformed
    // 2xx must NOT answer 404: that is the signal that sends a multi-remote
    // Conan client on to its next remote (dependency-confusion fail-open).
    // -----------------------------------------------------------------------

    /// Every Conan v2 read endpoint that consults a remote upstream, for the
    /// reference `up/1.0@_/_#rr:pid#p1`.
    fn remote_probe_uris(key: &str) -> Vec<String> {
        let base = format!("/{key}/v2/conans/up/1.0/_/_");
        let pkg = format!("{base}/revisions/rr/packages/pid");
        vec![
            format!("{base}/latest"),
            format!("{base}/revisions"),
            format!("{base}/revisions/rr/files"),
            format!("{base}/revisions/rr/search"),
            format!("{pkg}/latest"),
            format!("{pkg}/revisions"),
            format!("{pkg}/revisions/p1/files"),
        ]
    }

    /// Point a fresh Remote repo (own proxy cache, nothing cached locally) at
    /// `upstream` and probe every endpoint. Returns `(uri, status, body)`.
    async fn probe_remote(upstream: &str) -> Option<Vec<(String, StatusCode, String)>> {
        let fx = tdh::Fixture::setup("remote", "conan").await?;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, upstream).await;
        let mut out = Vec::new();
        for uri in remote_probe_uris(&fx.repo_key) {
            let app = tdh::router_anon(super::router(), state.clone());
            let (status, body) = send(app, tdh::get(uri.clone())).await;
            out.push((uri, status, text(&body)));
        }
        fx.teardown().await;
        Some(out)
    }

    async fn upstream_answering(template: wiremock::ResponseTemplate) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(template)
            .mount(&server)
            .await;
        server
    }

    fn assert_outage_surfaced(label: &str, results: &[(String, StatusCode, String)]) {
        for (uri, status, body) in results {
            assert!(
                status.is_server_error(),
                "{label}: {uri} must surface the upstream failure as 5xx, not \
                 {status} (a 404 would send the client to its next remote); body={body}"
            );
        }
    }

    #[tokio::test]
    async fn remote_upstream_5xx_is_not_404_on_any_endpoint() {
        let server = upstream_answering(wiremock::ResponseTemplate::new(503)).await;
        let Some(results) = probe_remote(&server.uri()).await else {
            return;
        };
        assert_outage_surfaced("upstream 503", &results);
        for (uri, status, _) in &results {
            assert_eq!(*status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        }
    }

    #[tokio::test]
    async fn remote_upstream_gateway_timeout_is_not_404_on_any_endpoint() {
        let server = upstream_answering(wiremock::ResponseTemplate::new(504)).await;
        let Some(results) = probe_remote(&server.uri()).await else {
            return;
        };
        assert_outage_surfaced("upstream 504", &results);
    }

    /// Transport-level failure: the same `map_proxy_error` arm (502) that a
    /// read/connect timeout takes. A real timeout needs the 60s
    /// `HTTP_TIMEOUT_SECS` to elapse, so this uses a refused connection to a
    /// port nothing listens on.
    #[tokio::test]
    async fn remote_upstream_unreachable_is_not_404_on_any_endpoint() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr").port()
        };
        let Some(results) = probe_remote(&format!("http://127.0.0.1:{port}")).await else {
            return;
        };
        assert_outage_surfaced("unreachable upstream", &results);
    }

    /// Review N1: a 2xx with a body that is not the Conan JSON shape is an
    /// upstream error on every endpoint (search included), not "exists".
    #[tokio::test]
    async fn remote_upstream_malformed_2xx_is_not_404_or_200() {
        let server = upstream_answering(
            wiremock::ResponseTemplate::new(200).set_body_string("<html>proxy error</html>"),
        )
        .await;
        let Some(results) = probe_remote(&server.uri()).await else {
            return;
        };
        for (uri, status, body) in &results {
            assert_eq!(*status, StatusCode::BAD_GATEWAY, "{uri}: body={body}");
        }
    }

    #[tokio::test]
    async fn remote_upstream_404_is_404_on_every_endpoint() {
        let server = upstream_answering(wiremock::ResponseTemplate::new(404)).await;
        let Some(results) = probe_remote(&server.uri()).await else {
            return;
        };
        for (uri, status, body) in &results {
            assert_eq!(*status, StatusCode::NOT_FOUND, "{uri}: body={body}");
        }
    }

    /// With something cached locally, an upstream outage still degrades to the
    /// cache (the pre-#3887 behaviour) instead of failing the listing.
    #[tokio::test]
    async fn remote_upstream_outage_degrades_to_local_cache() {
        let server = upstream_answering(wiremock::ResponseTemplate::new(503)).await;
        let Some(fx) = tdh::Fixture::setup("remote", "conan").await else {
            return;
        };
        seed_recipe_row(
            &fx.pool,
            fx.repo_id,
            "up",
            "1.0",
            "_",
            "_",
            "rr",
            "conanfile.py",
        )
        .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let key = fx.repo_key.clone();
        let mut results = Vec::new();
        for uri in [
            format!("/{key}/v2/conans/up/1.0/_/_/revisions"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/rr/files"),
            format!("/{key}/v2/conans/up/1.0/_/_/revisions/rr/search"),
            format!("/{key}/v2/conans/up/1.0/_/_/latest"),
        ] {
            let app = tdh::router_anon(super::router(), state.clone());
            let (status, body) = send(app, tdh::get(uri.clone())).await;
            results.push((uri, status, text(&body)));
        }
        fx.teardown().await;
        for (uri, status, body) in &results {
            assert_eq!(*status, StatusCode::OK, "{uri}: body={body}");
        }
    }

    /// Review N3: a Remote member inside a virtual whose upstream errors on
    /// `/search`: with no hosted member holding the revision, the virtual
    /// surfaces the upstream failure rather than a 404. An upstream 404 there
    /// is still a 404.
    #[tokio::test]
    async fn virtual_remote_member_search_upstream_error_is_not_404() {
        async fn run(template: wiremock::ResponseTemplate) -> Option<(StatusCode, String)> {
            let fx = tdh::Fixture::setup("virtual", "conan").await?;
            let server = upstream_answering(template).await;
            let (member_id, _mk, member_dir) = tdh::create_repo(&fx.pool, "remote", "conan").await;
            sqlx::query(
                "UPDATE repositories SET upstream_url = $1, is_public = true WHERE id = $2",
            )
            .bind(server.uri())
            .bind(member_id)
            .execute(&fx.pool)
            .await
            .expect("configure remote member");
            tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, 1).await;
            let storage = fx.storage_dir.to_str().unwrap().to_string();
            let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
            let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage, proxy);
            let app = tdh::router_anon(super::router(), state);
            let (status, body) = send(
                app,
                tdh::get(format!(
                    "/{}/v2/conans/vup/1.0/_/_/revisions/rr/search",
                    fx.repo_key
                )),
            )
            .await;
            tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
            fx.teardown().await;
            Some((status, text(&body)))
        }

        let Some((outage, outage_body)) = run(wiremock::ResponseTemplate::new(503)).await else {
            return;
        };
        let Some((miss, _)) = run(wiremock::ResponseTemplate::new(404)).await else {
            return;
        };
        assert_eq!(
            outage,
            StatusCode::SERVICE_UNAVAILABLE,
            "virtual /search must surface a remote member's outage; body={outage_body}"
        );
        assert_eq!(miss, StatusCode::NOT_FOUND);
    }

    /// #6500: probe every endpoint of [`remote_probe_uris`] through a virtual
    /// repository whose Remote member (priority 1) points at `upstream`.
    /// `remote_public: false` leaves that member unreadable for the anonymous
    /// caller. `hosted_rev` adds a public hosted member at the LOWER priority 2
    /// holding `up/1.0@_/_#<hosted_rev>`.
    async fn probe_virtual_remote(
        upstream: &str,
        remote_public: bool,
        hosted_rev: Option<&str>,
    ) -> Option<Vec<(String, StatusCode, String)>> {
        probe_virtual_remote_uris(upstream, remote_public, hosted_rev, remote_probe_uris).await
    }

    /// [`probe_virtual_remote`] for the URIs `uris` builds from the virtual
    /// repository's key.
    async fn probe_virtual_remote_uris(
        upstream: &str,
        remote_public: bool,
        hosted_rev: Option<&str>,
        uris: fn(&str) -> Vec<String>,
    ) -> Option<Vec<(String, StatusCode, String)>> {
        let fx = tdh::Fixture::setup("virtual", "conan").await?;
        let mut members =
            vec![tdh::attach_remote_member(&fx.pool, fx.repo_id, "conan", upstream, 1).await];
        let set_public = "UPDATE repositories SET is_public = $1 WHERE id = $2";
        sqlx::query(set_public)
            .bind(remote_public)
            .bind(members[0].0)
            .execute(&fx.pool)
            .await
            .expect("set remote visibility");
        if let Some(rev) = hosted_rev {
            let (id, key, dir) = tdh::create_repo(&fx.pool, "local", "conan").await;
            sqlx::query(set_public)
                .bind(true)
                .bind(id)
                .execute(&fx.pool)
                .await
                .expect("publish hosted member");
            tdh::link_virtual_member(&fx.pool, fx.repo_id, id, 2).await;
            seed_recipe_row(&fx.pool, id, "up", "1.0", "_", "_", rev, "conanfile.py").await;
            members.push((id, key, dir));
        }
        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage, proxy);
        let mut out = Vec::new();
        for uri in uris(&fx.repo_key) {
            let app = tdh::router_anon(super::router(), state.clone());
            let (status, body) = send(app, tdh::get(uri.clone())).await;
            out.push((uri, status, text(&body)));
        }
        for (id, _key, dir) in &members {
            tdh::cleanup_member_repo(&fx.pool, *id, dir).await;
        }
        fx.teardown().await;
        Some(out)
    }

    /// An upstream answering revision `rr` on every endpoint: one body that
    /// passes the `/latest`, `/revisions`, `/files` and `/search` shape checks.
    async fn upstream_with_rr() -> wiremock::MockServer {
        let rev = serde_json::json!({"revision": "rr", "time": "2026-01-01T00:00:00Z"});
        let body = serde_json::json!({
            "revision": "rr",
            "time": "2026-01-01T00:00:00Z",
            "revisions": [rev],
            "files": {"conanfile.py": {}},
        });
        upstream_answering(wiremock::ResponseTemplate::new(200).set_body_json(body)).await
    }

    #[tokio::test]
    async fn virtual_resolves_metadata_through_remote_member() {
        let server = upstream_with_rr().await;
        let Some(results) = probe_virtual_remote(&server.uri(), true, None).await else {
            return;
        };
        for (uri, status, body) in &results {
            assert_eq!(*status, StatusCode::OK, "{uri}: body={body}");
        }
        assert!(results[0].2.contains("\"rr\""), "latest: {}", results[0].2);
        assert!(
            results[1].2.contains("\"rr\""),
            "revisions: {}",
            results[1].2
        );
    }

    #[tokio::test]
    async fn virtual_remote_member_outage_is_not_404() {
        let server = upstream_answering(wiremock::ResponseTemplate::new(503)).await;
        let Some(results) = probe_virtual_remote(&server.uri(), true, None).await else {
            return;
        };
        assert_outage_surfaced("virtual remote member 503", &results);
    }

    /// The caller-authorized member walk (#3323) covers Remote members too: a
    /// member the caller may not read is never asked upstream.
    #[tokio::test]
    async fn virtual_unreadable_remote_member_contributes_nothing() {
        let server = upstream_with_rr().await;
        let Some(results) = probe_virtual_remote(&server.uri(), false, None).await else {
            return;
        };
        for (uri, status, body) in &results {
            assert_eq!(*status, StatusCode::NOT_FOUND, "{uri}: body={body}");
        }
        assert!(server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    /// A hosted member's recipe is never shadowed by, or mixed with, a public
    /// recipe of the same name, even from a higher-priority Remote member.
    #[tokio::test]
    async fn virtual_hosted_member_wins_over_remote_member() {
        let server = upstream_with_rr().await;
        let Some(results) = probe_virtual_remote(&server.uri(), true, Some("hosted")).await else {
            return;
        };
        for (uri, status, body) in &results[..2] {
            assert_eq!(*status, StatusCode::OK, "{uri}: body={body}");
            assert!(body.contains("\"hosted\""), "{uri}: body={body}");
            assert!(!body.contains("\"rr\""), "{uri}: body={body}");
        }
        // The upstream's revision `rr` of the hosted name does not exist
        // through the virtual: its files, binaries and package revisions are
        // misses, and the upstream is never asked about the name.
        for (uri, status, body) in &results[2..] {
            assert_eq!(*status, StatusCode::NOT_FOUND, "{uri}: body={body}");
        }
        let asked = server.received_requests().await.unwrap_or_default();
        assert!(asked.is_empty(), "upstream was asked: {asked:?}");
    }

    /// Every probe of [`remote_probe_uris`] for `up/2.0`, a version only the
    /// upstream has, then the recipe search.
    fn upstream_only_version_uris(key: &str) -> Vec<String> {
        let mut uris: Vec<String> = remote_probe_uris(key)
            .into_iter()
            .map(|uri| uri.replace("/up/1.0/", "/up/2.0/"))
            .collect();
        uris.push(format!("/{key}/v2/conans/search?q=*"));
        uris
    }

    /// Hosted-first is per recipe NAME (#6500 review): with `up/1.0` in a
    /// hosted member, the upstream's `up/2.0` is not listed by `/search` and
    /// not answered by any metadata endpoint, so a client resolving
    /// `up/[>=1.0]` through the virtual cannot be handed the upstream's
    /// version. The upstream is asked for the search only, and its other
    /// names are still listed.
    #[tokio::test]
    async fn virtual_hosted_name_shuts_out_remote_versions() {
        let rev = serde_json::json!({"revision": "rr", "time": "2026-01-01T00:00:00Z"});
        let body = serde_json::json!({
            "revision": "rr",
            "time": "2026-01-01T00:00:00Z",
            "revisions": [rev],
            "files": {"conanfile.py": {}},
            "results": ["up/2.0", "zlib/1.3"],
        });
        let server =
            upstream_answering(wiremock::ResponseTemplate::new(200).set_body_json(body)).await;
        let Some(results) = probe_virtual_remote_uris(
            &server.uri(),
            true,
            Some("hosted"),
            upstream_only_version_uris,
        )
        .await
        else {
            return;
        };
        let (search, metadata) = results.split_last().expect("probes");
        for (uri, status, body) in metadata {
            assert_eq!(*status, StatusCode::NOT_FOUND, "{uri}: body={body}");
        }
        let (uri, status, body) = search;
        assert_eq!(*status, StatusCode::OK, "{uri}: body={body}");
        assert!(body.contains("\"up/1.0@_/_\""), "{uri}: body={body}");
        assert!(body.contains("\"zlib/1.3\""), "{uri}: body={body}");
        assert!(!body.contains("up/2.0"), "{uri}: body={body}");
        for request in server.received_requests().await.unwrap_or_default() {
            assert_eq!(request.url.path(), "/v2/conans/search", "{request:?}");
        }
    }

    /// Recipe and package file downloads of the hosted name `up`: a file of
    /// the hosted revision, then files of the upstream's revision `rr`.
    fn hosted_name_file_uris(key: &str) -> Vec<String> {
        let base = format!("/{key}/v2/conans/up/1.0/_/_/revisions");
        vec![
            format!("{base}/hosted/files/conanfile.py"),
            format!("{base}/rr/files/conanfile.py"),
            format!("{base}/rr/files/conan_export.tgz"),
            format!("{base}/rr/packages/pid/revisions/p1/files/conan_package.tgz"),
        ]
    }

    /// File downloads follow the per-name rule (#6500 review): the Remote
    /// member at the HIGHER priority is never asked for a file of a name the
    /// hosted member holds, so it cannot serve its upstream's bytes for a
    /// hosted revision, and its own revisions of that name are 404.
    #[tokio::test]
    async fn virtual_hosted_name_files_are_never_fetched_from_remote_member() {
        let server =
            upstream_answering(wiremock::ResponseTemplate::new(200).set_body_string("UPSTREAM"))
                .await;
        let Some(results) =
            probe_virtual_remote_uris(&server.uri(), true, Some("hosted"), hosted_name_file_uris)
                .await
        else {
            return;
        };
        for (uri, status, body) in &results {
            assert_ne!(body, "UPSTREAM", "{uri}: status={status}");
        }
        for (uri, status, body) in &results[1..] {
            assert_eq!(*status, StatusCode::NOT_FOUND, "{uri}: body={body}");
        }
        let asked = server.received_requests().await.unwrap_or_default();
        assert!(asked.is_empty(), "upstream was asked: {asked:?}");
    }

    #[test]
    fn conan_reference_name_is_the_part_before_the_version() {
        assert_eq!(super::conan_reference_name("zlib/1.3"), "zlib");
        assert_eq!(super::conan_reference_name("zlib/1.3@user/stable"), "zlib");
        assert_eq!(super::conan_reference_name("zlib"), "zlib");
    }

    /// Review N2: the no-leak claim, pinned properly. Through the real
    /// `repo_visibility_middleware` and the SAME URL, a revision that exists
    /// only in a member the caller cannot read answers byte-identically
    /// (status, headers, body) to that revision not existing at all, for an
    /// authenticated non-reader and for an anonymous caller. The entitled
    /// reader sees it.
    #[tokio::test]
    async fn virtual_hidden_revision_is_byte_identical_to_absent_through_middleware() {
        use crate::api::middleware::auth::{repo_visibility_middleware, RepoVisibilityState};
        use crate::services::auth_service::AuthService;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = try_pool().await else {
            return;
        };
        let (reader_id, reader, reader_pw) = create_user(&pool).await;
        let (outsider_id, outsider, outsider_pw) = create_user(&pool).await;
        let (member_id, _mk, member_dir) = create_conan_repo(&pool, "local").await;
        let (virtual_id, virtual_key, virtual_dir) = create_conan_repo(&pool, "virtual").await;
        // Public virtual so both callers pass the URL-repo gate; PRIVATE member
        // readable by `reader` only.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await
            .expect("make virtual public");
        tdh::link_virtual_member(&pool, virtual_id, member_id, 0).await;
        tdh::grant_repo_access(&pool, member_id, reader_id).await;
        seed_recipe_row(
            &pool,
            member_id,
            "vlib",
            "1.0",
            "_",
            "_",
            "rv",
            "conanfile.py",
        )
        .await;

        let state = build_state(pool.clone(), virtual_dir.to_str().unwrap());
        let vis_state = RepoVisibilityState {
            auth_service: Arc::new(AuthService::new(
                pool.clone(),
                Arc::new(state.config.clone()),
            )),
            db: pool.clone(),
            repo_cache: state.repo_cache.clone(),
            repo_miss_cache: state.repo_miss_cache.clone(),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };
        let app = axum::Router::new()
            .nest("/conan", super::router())
            .with_state(state.clone())
            .layer(axum::middleware::from_fn_with_state(
                vis_state,
                repo_visibility_middleware,
            ));
        let call = |uri: String, cred: Option<(String, String)>| {
            let app = app.clone();
            async move {
                let mut b = axum::http::Request::builder().uri(uri);
                if let Some((u, p)) = cred {
                    b = b.header(axum::http::header::AUTHORIZATION, basic_auth(&u, &p));
                }
                let req = b.body(axum::body::Body::empty()).expect("request");
                let (status, body, headers) = tdh::send_with_headers(app, req).await;
                (status, headers, body)
            }
        };

        let uris = [
            format!("/conan/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions"),
            format!("/conan/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions/rv/files"),
            format!("/conan/{virtual_key}/v2/conans/vlib/1.0/_/_/revisions/rv/search"),
        ];
        let reader_cred = Some((reader.clone(), reader_pw.clone()));
        let outsider_cred = Some((outsider.clone(), outsider_pw.clone()));
        let mut reader_hidden = Vec::new();
        let mut outsider_hidden = Vec::new();
        let mut anon_hidden = Vec::new();
        for uri in &uris {
            reader_hidden.push(call(uri.clone(), reader_cred.clone()).await);
            outsider_hidden.push(call(uri.clone(), outsider_cred.clone()).await);
            anon_hidden.push(call(uri.clone(), None).await);
        }
        // Now make the revision genuinely absent and probe the SAME URLs.
        let _ = sqlx::query(
            "DELETE FROM artifact_metadata WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(member_id)
        .execute(&pool)
        .await;
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(member_id)
            .execute(&pool)
            .await;
        let mut reader_absent = Vec::new();
        let mut anon_absent = Vec::new();
        for uri in &uris {
            reader_absent.push(call(uri.clone(), reader_cred.clone()).await);
            anon_absent.push(call(uri.clone(), None).await);
        }

        tdh::cleanup_member_repo(&pool, member_id, &member_dir).await;
        cleanup(&pool, virtual_id, reader_id).await;
        tdh::cleanup_user(&pool, outsider_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        for (i, uri) in uris.iter().enumerate() {
            assert_eq!(
                reader_hidden[i].0,
                StatusCode::OK,
                "entitled reader must see {uri}"
            );
            assert_eq!(reader_absent[i].0, StatusCode::NOT_FOUND, "{uri}");
            let hidden = &outsider_hidden[i];
            assert_eq!(hidden.0, reader_absent[i].0, "outsider status for {uri}");
            assert_eq!(hidden.1, reader_absent[i].1, "outsider headers for {uri}");
            assert_eq!(hidden.2, reader_absent[i].2, "outsider body for {uri}");
            // #6494: anonymous is challenged, so a client sends credentials,
            // and the challenge does not depend on whether the revision exists
            assert_eq!(
                anon_hidden[i].0,
                StatusCode::UNAUTHORIZED,
                "anonymous status for {uri}"
            );
            assert_eq!(
                anon_absent[i].0, anon_hidden[i].0,
                "anonymous status for {uri}"
            );
            assert_eq!(
                anon_absent[i].1, anon_hidden[i].1,
                "anonymous headers for {uri}"
            );
            assert_eq!(
                anon_absent[i].2, anon_hidden[i].2,
                "anonymous body for {uri}"
            );
        }
    }
}

/// #4335: the recipe and package `/latest` endpoints report the selected
/// revision's stored time, the same value its `/revisions` entry carries,
/// instead of the time of the request.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod latest_time_4335 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    const STORED: &str = "2021-03-04T05:06:07.123456+00:00";

    async fn backdate(pool: &sqlx::PgPool, repo_id: uuid::Uuid) {
        sqlx::query("UPDATE artifacts SET created_at = $2::timestamptz WHERE repository_id = $1")
            .bind(repo_id)
            .bind(STORED)
            .execute(pool)
            .await
            .expect("backdate rows");
    }

    fn json(body: &bytes::Bytes) -> serde_json::Value {
        serde_json::from_slice(body).unwrap_or_else(|_| {
            panic!("not json: {}", String::from_utf8_lossy(body));
        })
    }

    fn time_of(v: &serde_json::Value) -> chrono::DateTime<chrono::Utc> {
        let t = v["time"].as_str().expect("time string");
        chrono::DateTime::parse_from_rfc3339(t)
            .expect("rfc3339 time")
            .with_timezone(&chrono::Utc)
    }

    #[tokio::test]
    async fn latest_time_is_the_stored_revision_time_and_stable() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        for file in ["conanfile.py", "conanmanifest.txt"] {
            seed_recipe_row(&pool, repo_id, "ltime", "1.0", "_", "_", "rrev1", file).await;
        }
        for file in ["conan_package.tgz", "conaninfo.txt", "conanmanifest.txt"] {
            seed_package_row(
                &pool, repo_id, "ltime", "1.0", "_", "_", "rrev1", "pid1", "prev1", file,
            )
            .await;
        }
        backdate(&pool, repo_id).await;

        let app = router_with_auth(state, make_auth(user_id, "u"));
        let base = format!("/{repo_key}/v2/conans/ltime/1.0/_/_");
        let pkg = format!("{base}/revisions/rrev1/packages/pid1");
        let mut answers = Vec::new();
        for uri in [
            format!("{base}/latest"),
            format!("{base}/revisions"),
            format!("{pkg}/latest"),
            format!("{pkg}/revisions"),
        ] {
            answers.push(send(app.clone(), tdh::get(uri)).await);
        }
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (_, recipe_again) = send(app.clone(), tdh::get(format!("{base}/latest"))).await;
        let (_, pkg_again) = send(app, tdh::get(format!("{pkg}/latest"))).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        for (status, body) in &answers {
            assert_eq!(*status, StatusCode::OK, "{}", String::from_utf8_lossy(body));
        }
        let stored = chrono::DateTime::parse_from_rfc3339(STORED)
            .unwrap()
            .with_timezone(&chrono::Utc);

        let recipe_latest = json(&answers[0].1);
        let recipe_hist = json(&answers[1].1);
        assert_eq!(recipe_latest["revision"], "rrev1");
        assert_eq!(
            time_of(&recipe_latest),
            stored,
            "recipe latest: {recipe_latest}"
        );
        assert_eq!(recipe_latest["time"], recipe_hist["revisions"][0]["time"]);
        assert_eq!(
            json(&recipe_again),
            recipe_latest,
            "recipe latest must be stable"
        );

        let pkg_latest = json(&answers[2].1);
        let pkg_hist = json(&answers[3].1);
        assert_eq!(pkg_latest["revision"], "prev1");
        assert_eq!(time_of(&pkg_latest), stored, "package latest: {pkg_latest}");
        assert_eq!(pkg_latest["time"], pkg_hist["revisions"][0]["time"]);
        assert_eq!(
            json(&pkg_again),
            pkg_latest,
            "package latest must be stable"
        );
    }

    /// With two revisions, `/latest` names the newest one and its own time.
    #[tokio::test]
    async fn latest_picks_newest_revision_with_its_time() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        for (rev, at) in [
            ("old", "2020-01-01T00:00:00+00:00"),
            ("new", "2022-02-02T00:00:00+00:00"),
        ] {
            for file in ["conanfile.py", "conanmanifest.txt"] {
                let id = seed_recipe_row(&pool, repo_id, "ltwo", "1.0", "_", "_", rev, file).await;
                sqlx::query("UPDATE artifacts SET created_at = $2::timestamptz WHERE id = $1")
                    .bind(id)
                    .bind(at)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
        }
        let app = router_with_auth(state, make_auth(user_id, "u"));
        let (status, body) = send(
            app,
            tdh::get(format!("/{repo_key}/v2/conans/ltwo/1.0/_/_/latest")),
        )
        .await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::OK);
        let v = json(&body);
        assert_eq!(v["revision"], "new");
        assert_eq!(
            time_of(&v),
            chrono::DateTime::parse_from_rfc3339("2022-02-02T00:00:00+00:00").unwrap()
        );
    }

    #[test]
    fn parse_latest_keeps_upstream_time() {
        let parsed = super::parse_latest_revision_json(
            br#"{"revision":"abc","time":"2025-12-09T12:51:39.337+0000"}"#,
        )
        .expect("parsed");
        assert_eq!(parsed.revision, "abc");
        assert_eq!(parsed.time.as_deref(), Some("2025-12-09T12:51:39.337+0000"));
    }
}

/// #4334: a hosted package search returns each binary's `conaninfo.txt` as
/// `{"content": ...}` (conan_server's shape), so `conan list -p "os=Linux"`
/// and `conan download -p ...` can filter on settings.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod package_search_settings_4334 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    fn conaninfo(os: &str) -> Vec<u8> {
        format!("[settings]\narch=x86_64\nbuild_type=Release\nos={os}\n").into_bytes()
    }

    async fn publish(
        state: &crate::api::SharedState,
        auth: &crate::api::middleware::auth::AuthExtension,
        repo_key: &str,
    ) {
        for (file, body) in [
            ("conanfile.py", sample_conanfile_py().to_vec()),
            ("conanmanifest.txt", sample_conanmanifest_txt().to_vec()),
        ] {
            let s = upload_recipe_file(
                state, auth, repo_key, "osq", "1.0", "_", "_", "rr1", file, &body,
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "recipe {file}");
        }
        for (pid, os) in [
            ("pid_linux", "Linux"),
            ("pid_windows", "Windows"),
            ("pid_macos", "Macos"),
        ] {
            for (file, body) in [
                ("conan_package.tgz", sample_conan_package_tgz()),
                ("conaninfo.txt", conaninfo(os)),
                (
                    "conanmanifest.txt",
                    b"1700000000\nlib/payload.txt: 00\n".to_vec(),
                ),
            ] {
                let s = upload_package_file(
                    state, auth, repo_key, "osq", "1.0", "_", "_", "rr1", pid, "prev1", file, &body,
                )
                .await;
                assert_eq!(s, StatusCode::CREATED, "{pid} {file}");
            }
        }
    }

    #[tokio::test]
    async fn hosted_search_carries_each_binarys_conaninfo() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key).await;

        let app = router_with_auth(state, auth);
        let base = format!("/{repo_key}/v2/conans/osq/1.0/_/_/revisions/rr1/search");
        let (full, full_body) =
            send(app.clone(), tdh::get(format!("{base}?list_only=False"))).await;
        let (listed, listed_body) = send(app, tdh::get(format!("{base}?list_only=True"))).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            full,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&full_body)
        );
        let v: serde_json::Value = serde_json::from_slice(&full_body).unwrap();
        for (pid, os) in [
            ("pid_linux", "Linux"),
            ("pid_windows", "Windows"),
            ("pid_macos", "Macos"),
        ] {
            let content = v[pid]["content"].as_str().unwrap_or_else(|| {
                panic!("{pid} has no conaninfo content: {v}");
            });
            assert!(content.contains(&format!("os={os}")), "{pid}: {content}");
            assert!(content.contains("[settings]"), "{pid}: {content}");
        }

        assert_eq!(listed, StatusCode::OK);
        let l: serde_json::Value = serde_json::from_slice(&listed_body).unwrap();
        let mut keys: Vec<_> = l.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["pid_linux", "pid_macos", "pid_windows"]);
    }

    /// The search returns the content of a stored file, so a `conaninfo.txt`
    /// whose own download is refused contributes no content; the other
    /// binaries of the recipe revision keep theirs.
    #[tokio::test]
    async fn hosted_search_leaves_out_the_conaninfo_of_a_held_binary() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key).await;
        for (pid, status) in [("pid_linux", "quarantined"), ("pid_macos", "rejected")] {
            let held = sqlx::query(
                "UPDATE artifacts a SET quarantine_status = $3 FROM artifact_metadata am \
                 WHERE am.artifact_id = a.id AND a.repository_id = $1 \
                   AND am.metadata->>'packageId' = $2",
            )
            .bind(repo_id)
            .bind(pid)
            .bind(status)
            .execute(&pool)
            .await
            .expect("hold the binary");
            assert_eq!(held.rows_affected(), 3, "{pid}");
        }

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            tdh::get(format!(
                "/{repo_key}/v2/conans/osq/1.0/_/_/revisions/rr1/search?list_only=False"
            )),
        )
        .await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["pid_linux"]["content"].is_null(), "quarantined: {v}");
        assert!(v["pid_macos"]["content"].is_null(), "rejected: {v}");
        let kept = v["pid_windows"]["content"].as_str().unwrap_or_default();
        assert!(kept.contains("os=Windows"), "control: {v}");
    }

    /// A virtual repository's search carries its hosted member's configuration
    /// too.
    #[tokio::test]
    async fn virtual_search_carries_hosted_member_conaninfo() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let (virt_id, virt_key, vdir) = create_conan_repo(&pool, "virtual").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virt_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("add member");
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        publish(&state, &auth, &repo_key).await;

        let app = router_with_auth(state, auth);
        let (status, body) = send(
            app,
            tdh::get(format!(
                "/{virt_key}/v2/conans/osq/1.0/_/_/revisions/rr1/search?list_only=False"
            )),
        )
        .await;
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virt_id)
            .execute(&pool)
            .await;
        cleanup(&pool, virt_id, user_id).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&vdir);

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let content = v["pid_linux"]["content"].as_str().unwrap_or_default();
        assert!(content.contains("os=Linux"), "virtual search: {v}");
    }
}

/// #4333: `conan remove` deletes recipe revisions, all of a recipe revision's
/// binaries, and single package revisions through the Conan v2 DELETE routes.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod remove_4333 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    fn delete(uri: String) -> Request<Body> {
        Request::builder()
            .method("DELETE")
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    async fn publish(
        state: &crate::api::SharedState,
        auth: &crate::api::middleware::auth::AuthExtension,
        repo_key: &str,
        rrev: &str,
        pids: &[&str],
    ) {
        for (file, body) in [
            ("conanfile.py", sample_conanfile_py().to_vec()),
            ("conanmanifest.txt", sample_conanmanifest_txt().to_vec()),
        ] {
            let s = upload_recipe_file(
                state, auth, repo_key, "rmme", "1.0", "_", "_", rrev, file, &body,
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "recipe {file}");
        }
        for pid in pids {
            for (file, body) in [
                ("conan_package.tgz", sample_conan_package_tgz()),
                ("conaninfo.txt", sample_conaninfo_txt().to_vec()),
                ("conanmanifest.txt", b"1700000000\nlib/a.txt: 00\n".to_vec()),
            ] {
                let s = upload_package_file(
                    state, auth, repo_key, "rmme", "1.0", "_", "_", rrev, pid, "prev1", file, &body,
                )
                .await;
                assert_eq!(s, StatusCode::CREATED, "{pid} {file}");
            }
        }
    }

    async fn live_rows(pool: &sqlx::PgPool, repo_id: uuid::Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// #6489: a `conan remove` runs the per-artifact delete's remaining
    /// steps, one `ARTIFACT_DELETED` audit row per removed row, and leaves no
    /// pending fan-out behind
    #[tokio::test]
    async fn remove_recipe_revision_audits_each_removed_row_6489() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key, "rrA", &["pidA"]).await;
        let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .unwrap();

        let app = router_with_auth(state.clone(), auth.clone());
        let (status, body) = send(
            app,
            delete(format!("/{repo_key}/v2/conans/rmme/1.0/_/_/revisions/rrA")),
        )
        .await;
        // A second remove matches nothing and must owe no fan-out
        let (again, _) = send(
            router_with_auth(state, auth),
            delete(format!("/{repo_key}/v2/conans/rmme/1.0/_/_/revisions/rrA")),
        )
        .await;
        let audited: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log \
             WHERE action = 'ARTIFACT_DELETED' AND resource_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_one(&pool)
        .await
        .unwrap();
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM lifecycle_sweep_fanouts WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let live = live_rows(&pool, repo_id).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(live, 0, "the recipe revision and its binaries are removed");
        assert_eq!(again, StatusCode::NOT_FOUND);
        assert!(!ids.is_empty());
        assert_eq!(
            audited,
            ids.len() as i64,
            "one ARTIFACT_DELETED row per removed row"
        );
        assert_eq!(pending, 0, "the fan-out finished");
    }

    #[tokio::test]
    async fn remove_package_revision_then_recipe_revision() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key, "rrA", &["pidA", "pidB"]).await;
        publish(&state, &auth, &repo_key, "rrB", &["pidA"]).await;

        let app = router_with_auth(state, auth);
        let base = format!("/{repo_key}/v2/conans/rmme/1.0/_/_");
        // One package revision.
        let (rm_prev, rm_prev_body) = send(
            app.clone(),
            delete(format!(
                "{base}/revisions/rrA/packages/pidA/revisions/prev1"
            )),
        )
        .await;
        let (pid_a_after, _) = send(
            app.clone(),
            tdh::get(format!("{base}/revisions/rrA/packages/pidA/revisions")),
        )
        .await;
        let (pid_b_after, _) = send(
            app.clone(),
            tdh::get(format!("{base}/revisions/rrA/packages/pidB/revisions")),
        )
        .await;
        // Removing it again is the client's "not found".
        let (rm_prev_again, _) = send(
            app.clone(),
            delete(format!(
                "{base}/revisions/rrA/packages/pidA/revisions/prev1"
            )),
        )
        .await;
        // A whole recipe revision takes its binaries with it, and leaves the
        // other revision alone.
        let (rm_rrev, rm_rrev_body) =
            send(app.clone(), delete(format!("{base}/revisions/rrA"))).await;
        let (revs_after, revs_body) =
            send(app.clone(), tdh::get(format!("{base}/revisions"))).await;
        let (search_after, _) = send(
            app.clone(),
            tdh::get(format!("{base}/revisions/rrA/search")),
        )
        .await;
        let (rm_missing, rm_missing_body) =
            send(app.clone(), delete(format!("{base}/revisions/nope"))).await;
        let rows = live_rows(&pool, repo_id).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            rm_prev,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&rm_prev_body)
        );
        assert_eq!(pid_a_after, StatusCode::NOT_FOUND);
        assert_eq!(pid_b_after, StatusCode::OK);
        assert_eq!(rm_prev_again, StatusCode::NOT_FOUND);
        assert_eq!(
            rm_rrev,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&rm_rrev_body)
        );
        assert_eq!(revs_after, StatusCode::OK);
        let revs: serde_json::Value = serde_json::from_slice(&revs_body).unwrap();
        let names: Vec<_> = revs["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["revision"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["rrB"]);
        assert_eq!(search_after, StatusCode::NOT_FOUND);
        assert_eq!(rm_missing, StatusCode::NOT_FOUND);
        assert_eq!(
            String::from_utf8_lossy(&rm_missing_body),
            "Recipe not found: 'rmme/1.0#nope'"
        );
        // rrB: two recipe files + one binary's three files.
        assert_eq!(rows, 5);
    }

    #[tokio::test]
    async fn remove_all_packages_and_whole_recipe() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key, "rrA", &["pidA", "pidB"]).await;
        publish(&state, &auth, &repo_key, "rrB", &[]).await;

        let app = router_with_auth(state, auth);
        let base = format!("/{repo_key}/v2/conans/rmme/1.0/_/_");
        let (rm_pkgs, _) = send(
            app.clone(),
            delete(format!("{base}/revisions/rrA/packages")),
        )
        .await;
        let (search, search_body) = send(
            app.clone(),
            tdh::get(format!("{base}/revisions/rrA/search")),
        )
        .await;
        let (rm_pkgs_none, _) = send(
            app.clone(),
            delete(format!("{base}/revisions/rrA/packages")),
        )
        .await;
        let (rm_all, _) = send(app.clone(), delete(base.clone())).await;
        let (revs, _) = send(app.clone(), tdh::get(format!("{base}/revisions"))).await;
        let rows = live_rows(&pool, repo_id).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(rm_pkgs, StatusCode::OK);
        // The recipe revision survives without binaries: `200 {}`.
        assert_eq!(search, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&search_body).unwrap(),
            serde_json::json!({})
        );
        assert_eq!(rm_pkgs_none, StatusCode::NOT_FOUND);
        assert_eq!(rm_all, StatusCode::OK);
        assert_eq!(revs, StatusCode::NOT_FOUND);
        assert_eq!(rows, 0);
    }

    /// #5244: removing a scanned recipe takes its findings out of the
    /// repository's security score
    #[tokio::test]
    async fn remove_recipe_refreshes_security_score_5244() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key, "rrA", &["pidA"]).await;
        let artifact_id: uuid::Uuid = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false \
             ORDER BY path LIMIT 1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("recipe row");
        tdh::score_one_high_finding(&pool, repo_id, artifact_id).await;

        let app = router_with_auth(state, auth);
        let (status, _) = send(app, delete(format!("/{repo_key}/v2/conans/rmme/1.0/_/_"))).await;
        let score = tdh::score_findings_settled(&pool, repo_id, (0, 0)).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::OK);
        assert_eq!(score, (0, 0));
    }

    /// On a `promotion_only` repository every `conan remove` route refuses an
    /// ordinary principal, as the REST artifact delete does; an administrator
    /// may still retract a release.
    #[tokio::test]
    async fn remove_from_a_promotion_only_repository_needs_an_admin() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key, "rrA", &["pidA"]).await;
        let flag = |on: bool| {
            sqlx::query("UPDATE repositories SET promotion_only = $2 WHERE id = $1")
                .bind(repo_id)
                .bind(on)
                .execute(&pool)
        };
        flag(true).await.expect("set promotion_only");
        let recipe = format!("/{repo_key}/v2/conans/rmme/1.0/_/_");

        let member = router_with_auth(state.clone(), auth.clone());
        let mut refused = Vec::new();
        for route in [
            "",
            "/revisions/rrA",
            "/revisions/rrA/packages",
            "/revisions/rrA/packages/pidA/revisions/prev1",
        ] {
            let (status, _) = send(member.clone(), delete(format!("{recipe}{route}"))).await;
            refused.push((route, status));
        }
        let kept = live_rows(&pool, repo_id).await;

        let mut admin = auth.clone();
        admin.is_admin = true;
        let (by_admin, _) = send(
            router_with_auth(state.clone(), admin),
            delete(format!("{recipe}/revisions/rrA/packages")),
        )
        .await;
        let after_admin = live_rows(&pool, repo_id).await;

        flag(false).await.expect("clear promotion_only");
        let (unflagged, _) = send(router_with_auth(state, auth), delete(recipe)).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        for (route, status) in refused {
            assert_eq!(status, StatusCode::FORBIDDEN, "{route:?}");
        }
        assert_eq!(kept, 5, "nothing removed by the member");
        assert_eq!(by_admin, StatusCode::OK, "control: an admin may retract");
        assert_eq!(after_admin, 2, "the recipe files stay");
        assert_eq!(unflagged, StatusCode::OK, "control: no flag, no refusal");
    }

    /// Removal needs the `delete:artifacts` scope, and is refused on a remote.
    #[tokio::test]
    async fn remove_requires_delete_scope_and_a_hosted_repo() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let (remote_id, remote_key, rdir) = create_conan_repo(&pool, "remote").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        publish(&state, &auth, &repo_key, "rrA", &["pidA"]).await;

        let mut write_only = auth.clone();
        write_only.scopes = Some(vec!["read:artifacts".into(), "write:artifacts".into()]);
        let (scoped, _) = send(
            router_with_auth(state.clone(), write_only),
            delete(format!("/{repo_key}/v2/conans/rmme/1.0/_/_/revisions/rrA")),
        )
        .await;
        let (remote, _) = send(
            router_with_auth(state, auth),
            delete(format!(
                "/{remote_key}/v2/conans/rmme/1.0/_/_/revisions/rrA"
            )),
        )
        .await;
        let rows = live_rows(&pool, repo_id).await;
        cleanup(&pool, remote_id, user_id).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&rdir);

        assert_eq!(scoped, StatusCode::FORBIDDEN);
        assert_eq!(remote, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(rows, 5, "nothing removed");
    }
}

/// #4329: an interrupted Conan upload leaves no partial revision visible, and
/// re-running the upload completes it.
///
/// The Conan client uploads a revision's files in sorted order, archives
/// first and `conanmanifest.txt` last, and keeps going after a file fails. So
/// a failed `conan_package.tgz` used to leave `conaninfo.txt` and
/// `conanmanifest.txt` behind as a listed package revision without its
/// archive: consumers got "corrupted in the server" and a re-run of the upload
/// was skipped as "already in server".
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod atomic_upload_4329 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    const PKG_MANIFEST: &[u8] = b"1700000000\nlib/a.txt: 00\n";

    #[allow(clippy::too_many_arguments)]
    async fn put_pkg(
        state: &crate::api::SharedState,
        auth: &crate::api::middleware::auth::AuthExtension,
        repo_key: &str,
        prev: &str,
        file: &str,
        body: &[u8],
    ) -> StatusCode {
        upload_package_file(
            state, auth, repo_key, "big", "1.0", "_", "_", "rr1", "pid1", prev, file, body,
        )
        .await
    }

    async fn put_recipe(
        state: &crate::api::SharedState,
        auth: &crate::api::middleware::auth::AuthExtension,
        repo_key: &str,
        rrev: &str,
        file: &str,
        body: &[u8],
    ) -> StatusCode {
        upload_recipe_file(
            state, auth, repo_key, "big", "1.0", "_", "_", rrev, file, body,
        )
        .await
    }

    /// The client's view of the package: (revisions, latest, search, files).
    async fn package_views(app: &axum::Router, repo_key: &str, prev: &str) -> [StatusCode; 4] {
        let base = format!("/{repo_key}/v2/conans/big/1.0/_/_/revisions/rr1");
        let (revs, _) = send(
            app.clone(),
            tdh::get(format!("{base}/packages/pid1/revisions")),
        )
        .await;
        let (latest, _) = send(
            app.clone(),
            tdh::get(format!("{base}/packages/pid1/latest")),
        )
        .await;
        let (search, search_body) = send(app.clone(), tdh::get(format!("{base}/search"))).await;
        let search_has_pid = search == StatusCode::OK
            && serde_json::from_slice::<serde_json::Value>(&search_body)
                .ok()
                .and_then(|v| v.get("pid1").cloned())
                .is_some();
        let (files, _) = send(
            app.clone(),
            tdh::get(format!("{base}/packages/pid1/revisions/{prev}/files")),
        )
        .await;
        [
            revs,
            latest,
            if search_has_pid {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            },
            files,
        ]
    }

    #[tokio::test]
    async fn package_missing_its_archive_stays_invisible_and_a_retry_completes_it() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        for (file, body) in [
            ("conanfile.py", sample_conanfile_py()),
            ("conanmanifest.txt", sample_conanmanifest_txt()),
        ] {
            assert_eq!(
                put_recipe(&state, &auth, &repo_key, "rr1", file, body).await,
                StatusCode::CREATED
            );
        }

        // First attempt: conan_package.tgz never arrives (the proxy 502'd),
        // the client carries on with the two small files.
        let info = put_pkg(
            &state,
            &auth,
            &repo_key,
            "prev1",
            "conaninfo.txt",
            sample_conaninfo_txt(),
        )
        .await;
        let manifest = put_pkg(
            &state,
            &auth,
            &repo_key,
            "prev1",
            "conanmanifest.txt",
            PKG_MANIFEST,
        )
        .await;
        let app = router_with_auth(state.clone(), auth.clone());
        let after_failure = package_views(&app, &repo_key, "prev1").await;

        // Retry: the whole package again, archive first.
        let retry = [
            put_pkg(
                &state,
                &auth,
                &repo_key,
                "prev1",
                "conan_package.tgz",
                &sample_conan_package_tgz(),
            )
            .await,
            put_pkg(
                &state,
                &auth,
                &repo_key,
                "prev1",
                "conaninfo.txt",
                sample_conaninfo_txt(),
            )
            .await,
            put_pkg(
                &state,
                &auth,
                &repo_key,
                "prev1",
                "conanmanifest.txt",
                PKG_MANIFEST,
            )
            .await,
        ];
        let after_retry = package_views(&app, &repo_key, "prev1").await;
        let (_, files_body) = send(
            app,
            tdh::get(format!(
                "/{repo_key}/v2/conans/big/1.0/_/_/revisions/rr1/packages/pid1/revisions/prev1/files"
            )),
        )
        .await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(info, StatusCode::CREATED);
        assert_eq!(
            manifest,
            StatusCode::CONFLICT,
            "a package manifest without its archive must be refused"
        );
        assert_eq!(
            after_failure,
            [StatusCode::NOT_FOUND; 4],
            "[revisions, latest, search, files] after the failed upload"
        );
        assert_eq!(retry, [StatusCode::CREATED; 3]);
        assert_eq!(after_retry, [StatusCode::OK; 4]);
        let files: serde_json::Value = serde_json::from_slice(&files_body).unwrap();
        for f in ["conan_package.tgz", "conaninfo.txt", "conanmanifest.txt"] {
            assert!(files["files"].get(f).is_some(), "{f} missing: {files}");
        }
    }

    /// A recipe whose manifest names exported files needs `conan_export.tgz`
    /// before the manifest is accepted; until then the revision is not listed.
    #[tokio::test]
    async fn recipe_missing_its_export_archive_stays_invisible() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        let manifest: &[u8] =
            b"1700000000\nLICENSE.txt: 00\nconanfile.py: 11\nexport_source/src/a.c: 22\n";

        let first = [
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conan_sources.tgz",
                &sample_conan_package_tgz(),
            )
            .await,
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await,
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conanmanifest.txt",
                manifest,
            )
            .await,
        ];
        let app = router_with_auth(state.clone(), auth.clone());
        let base = format!("/{repo_key}/v2/conans/big/1.0/_/_");
        let (revs_failed, _) = send(app.clone(), tdh::get(format!("{base}/revisions"))).await;
        let (latest_failed, _) = send(app.clone(), tdh::get(format!("{base}/latest"))).await;
        let (files_failed, _) =
            send(app.clone(), tdh::get(format!("{base}/revisions/rrX/files"))).await;

        let retry = [
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conan_export.tgz",
                &sample_conan_package_tgz(),
            )
            .await,
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conan_sources.tgz",
                &sample_conan_package_tgz(),
            )
            .await,
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conanfile.py",
                sample_conanfile_py(),
            )
            .await,
            put_recipe(
                &state,
                &auth,
                &repo_key,
                "rrX",
                "conanmanifest.txt",
                manifest,
            )
            .await,
        ];
        let (latest_ok, latest_body) = send(app.clone(), tdh::get(format!("{base}/latest"))).await;
        let (files_ok, _) = send(app, tdh::get(format!("{base}/revisions/rrX/files"))).await;
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(first[..2], [StatusCode::CREATED; 2]);
        assert_eq!(first[2], StatusCode::CONFLICT);
        assert_eq!(revs_failed, StatusCode::NOT_FOUND);
        assert_eq!(latest_failed, StatusCode::NOT_FOUND);
        assert_eq!(files_failed, StatusCode::NOT_FOUND);
        assert_eq!(retry, [StatusCode::CREATED; 4]);
        assert_eq!(latest_ok, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&latest_body).unwrap();
        assert_eq!(v["revision"], "rrX");
        assert_eq!(files_ok, StatusCode::OK);
    }

    /// A body shorter than its `Content-Length` is refused as incomplete
    /// (408) and nothing is stored, instead of being stored truncated.
    #[tokio::test]
    async fn truncated_body_is_refused_and_not_stored() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, _u, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        let state = build_state(pool.clone(), dir.to_str().unwrap());
        let auth = make_auth(user_id, "u");
        let req = Request::builder()
            .method("PUT")
            .uri(format!(
                "/{repo_key}/v2/conans/big/1.0/_/_/revisions/rr1/packages/pid1/revisions/prev1/files/conan_package.tgz"
            ))
            .header("Authorization", basic_auth("u", "irrelevant"))
            .header("Content-Length", "1048576")
            .body(Body::from(vec![0x1f, 0x8b, 0x08, 0x00]))
            .unwrap();
        let (status, _) = send(router_with_auth(state, auth), req).await;
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(rows, 0);
    }

    /// Conan file transfers are byte transfers: the global request timeout
    /// (120 s by default) must not cut a multi-GB `conan_package.tgz` upload
    /// off mid-body, which is what turned into the reporter's 502s.
    #[test]
    fn conan_file_transfers_are_exempt_from_the_request_timeout() {
        use crate::api::routes::is_byte_transfer_path;
        for path in [
            "/conan/k/v2/conans/qt/6.8/_/_/revisions/r/packages/p/revisions/pr/files/conan_package.tgz",
            "/conan/k/v2/conans/qt/6.8/_/_/revisions/r/files/conan_export.tgz",
        ] {
            assert!(is_byte_transfer_path(path), "{path}");
        }
        for path in [
            "/conan/k/v2/conans/qt/6.8/_/_/revisions",
            "/conan/k/v2/conans/qt/6.8/_/_/revisions/r/files",
            "/conan/k/v2/conans/search",
        ] {
            assert!(!is_byte_transfer_path(path), "{path}");
        }
    }
}

/// #4694: Conan storage keys are repository-scoped on shared cloud storage.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod repo_scoped_keys_4694 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::storage::StorageBackend;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    const RREV: &str = "4694rrev";
    const PID: &str = "4694pid";
    const PREV: &str = "4694prev";

    async fn cloud_conan_repo(pool: &sqlx::PgPool) -> (uuid::Uuid, String, std::path::PathBuf) {
        let (repo_id, repo_key, dir) = create_conan_repo(pool, "local").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("set cloud backend");
        (repo_id, repo_key, dir)
    }

    /// Upload one recipe revision and one package revision; every status.
    async fn publish(
        state: &crate::api::SharedState,
        auth: &crate::api::middleware::auth::AuthExtension,
        repo_key: &str,
    ) -> Vec<(String, StatusCode)> {
        let mut statuses = Vec::new();
        for (file, body) in [
            ("conanfile.py", sample_conanfile_py().to_vec()),
            ("conanmanifest.txt", sample_conanmanifest_txt().to_vec()),
        ] {
            let s = upload_recipe_file(
                state, auth, repo_key, "samerev", "1.0", "_", "_", RREV, file, &body,
            )
            .await;
            statuses.push((format!("recipe {file}"), s));
        }
        for (file, body) in [
            ("conan_package.tgz", sample_conan_package_tgz()),
            ("conaninfo.txt", sample_conaninfo_txt().to_vec()),
            ("conanmanifest.txt", b"1700000000\nlib/a.txt: 00\n".to_vec()),
        ] {
            let s = upload_package_file(
                state, auth, repo_key, "samerev", "1.0", "_", "_", RREV, PID, PREV, file, &body,
            )
            .await;
            statuses.push((format!("package {file}"), s));
        }
        statuses
    }

    async fn download(state: &crate::api::SharedState, uri: String) -> (StatusCode, bytes::Bytes) {
        let app = router_anon(state.clone());
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .expect("build request");
        send(app, req).await
    }

    fn recipe_uri(repo_key: &str, file: &str) -> String {
        format!("/{repo_key}/v2/conans/samerev/1.0/_/_/revisions/{RREV}/files/{file}")
    }

    fn package_uri(repo_key: &str, file: &str) -> String {
        format!(
            "/{repo_key}/v2/conans/samerev/1.0/_/_/revisions/{RREV}/packages/{PID}/revisions/{PREV}/files/{file}"
        )
    }

    /// The same recipe and package revision publish into two Conan
    /// repositories on a shared cloud namespace, and each serves its own copy.
    /// On main the second repository's first upload answered 409 "already
    /// owned by another repository; refusing cross-repository overwrite".
    #[tokio::test]
    async fn same_revision_publishes_to_two_cloud_repositories_4694() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, username, _p) = create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let auth = make_auth(user_id, &username);
        let mut repos = Vec::new();
        for _ in 0..2 {
            repos.push(cloud_conan_repo(&pool).await);
        }

        let mut outcomes = Vec::new();
        for (repo_id, repo_key, _) in &repos {
            let statuses = publish(&state, &auth, repo_key).await;
            let recipe = download(&state, recipe_uri(repo_key, "conanfile.py")).await;
            let package = download(&state, package_uri(repo_key, "conan_package.tgz")).await;
            let keys: Vec<String> = sqlx::query_scalar(
                "SELECT storage_key FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
            )
            .bind(repo_id)
            .fetch_all(&pool)
            .await
            .expect("row keys");
            outcomes.push((*repo_id, statuses, recipe, package, keys));
        }
        let objects: Vec<String> = mem.objects.lock().unwrap().keys().cloned().collect();

        for (repo_id, _, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *repo_id, dir).await;
        }
        tdh::cleanup_user(&pool, user_id).await;

        for (repo_id, statuses, recipe, package, keys) in outcomes {
            for (what, status) in statuses {
                assert_eq!(
                    status,
                    StatusCode::CREATED,
                    "{what} into repository {repo_id} must be accepted"
                );
            }
            assert_eq!(recipe.0, StatusCode::OK, "recipe download from {repo_id}");
            assert_eq!(&recipe.1[..], sample_conanfile_py());
            assert_eq!(package.0, StatusCode::OK, "package download from {repo_id}");
            assert_eq!(&package.1[..], &sample_conan_package_tgz()[..]);
            assert_eq!(keys.len(), 5, "{keys:?}");
            let prefix = format!("conan/{repo_id}/samerev/1.0/_/_/");
            for key in keys {
                assert!(key.starts_with(&prefix), "{key} must be repo-scoped");
                assert!(objects.contains(&key), "{key} must be written");
            }
        }
        assert!(
            !objects.iter().any(|k| k.starts_with("conan/samerev/")),
            "the legacy flat key must not be written on a cloud backend: {objects:?}"
        );
    }

    /// Existing data keeps serving: a recipe file whose row records the
    /// legacy flat `conan/{name}/...` key is still downloadable after the
    /// switch, and a re-upload of the same file moves it to the scoped key.
    #[tokio::test]
    async fn legacy_flat_key_recipe_still_downloadable_4694() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, username, _p) = create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let auth = make_auth(user_id, &username);
        let (repo_id, repo_key, dir) = cloud_conan_repo(&pool).await;

        let legacy_key = format!("conan/samerev/1.0/_/_/recipe/{RREV}/conanfile.py");
        let artifact_id = seed_recipe_row(
            &pool,
            repo_id,
            "samerev",
            "1.0",
            "_",
            "_",
            RREV,
            "conanfile.py",
        )
        .await;
        let row_key: String = sqlx::query_scalar("SELECT storage_key FROM artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_one(&pool)
            .await
            .expect("seeded row");
        mem.put(&legacy_key, bytes::Bytes::from_static(b"legacy recipe"))
            .await
            .expect("seed legacy object");
        // The download is verified against the row, so it records these bytes.
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2, size_bytes = $3 WHERE id = $1")
            .bind(artifact_id)
            .bind(
                crate::services::storage_service::StorageService::calculate_hash(b"legacy recipe"),
            )
            .bind(b"legacy recipe".len() as i64)
            .execute(&pool)
            .await
            .expect("record legacy object");

        let before = download(&state, recipe_uri(&repo_key, "conanfile.py")).await;
        let reupload = upload_recipe_file(
            &state,
            &auth,
            &repo_key,
            "samerev",
            "1.0",
            "_",
            "_",
            RREV,
            "conanfile.py",
            sample_conanfile_py(),
        )
        .await;
        let after = download(&state, recipe_uri(&repo_key, "conanfile.py")).await;
        let new_key: Option<String> = sqlx::query_scalar(
            "SELECT storage_key FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("row");

        tdh::cleanup_member_repo(&pool, repo_id, &dir).await;
        tdh::cleanup_user(&pool, user_id).await;

        assert_eq!(row_key, legacy_key, "fixture must record the legacy key");
        assert_eq!(
            before.0,
            StatusCode::OK,
            "legacy-key recipe must still download"
        );
        assert_eq!(&before.1[..], b"legacy recipe");
        assert_eq!(reupload, StatusCode::CREATED);
        assert_eq!(after.0, StatusCode::OK);
        assert_eq!(&after.1[..], sample_conanfile_py());
        assert_eq!(
            new_key,
            Some(format!(
                "conan/{repo_id}/samerev/1.0/_/_/recipe/{RREV}/conanfile.py"
            ))
        );
    }
}

// ---------------------------------------------------------------------------
// #4725: native Conan uploads must fan out push sync tasks to subscribed
// push peers, once the revision is published.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod push_sync_4725 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    /// PUT a recipe file through the router; `replication` adds the header the
    /// sync worker sends on peer replication writes.
    async fn put_recipe_file(
        f: &tdh::Fixture,
        revision: &str,
        file: &str,
        body: &[u8],
        replication: bool,
    ) -> StatusCode {
        let mut builder = Request::builder()
            .method("PUT")
            .uri(format!(
                "/{}/v2/conans/lib/1.0/_/_/revisions/{}/files/{}",
                f.repo_key, revision, file
            ))
            .header("Authorization", basic_auth(&f.username, "irrelevant"));
        if replication {
            builder = builder.header("x-artifact-keeper-replication", "true");
        }
        let req = builder.body(Body::from(body.to_vec())).expect("build PUT");
        let (status, _) = send(f.router_with_auth(super::router()), req).await;
        status
    }

    /// A companion file of an unpublished revision is stored `pending` and
    /// must not be queued; the manifest that publishes the revision queues the
    /// whole revision — companion and manifest alike. A revision that arrives
    /// as peer replication must queue nothing.
    #[tokio::test]
    async fn recipe_manifest_publish_queues_revision_push_sync_task_4725() {
        let Some(f) = tdh::Fixture::setup("local", "conan").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&f.pool, f.repo_id, "conan").await;

        assert_eq!(
            put_recipe_file(&f, "rrev1", "conanfile.py", sample_conanfile_py(), false).await,
            StatusCode::CREATED
        );
        assert!(
            tdh::queued_push_paths(&f.pool, peer_id, f.repo_id)
                .await
                .is_empty(),
            "a pending companion must not queue a push task"
        );
        assert_eq!(
            put_recipe_file(
                &f,
                "rrev1",
                "conanmanifest.txt",
                sample_conanmanifest_txt(),
                false
            )
            .await,
            StatusCode::CREATED
        );

        // The same revision arriving as peer replication stores its files but
        // must not fan back out.
        assert_eq!(
            put_recipe_file(&f, "rrev2", "conanfile.py", sample_conanfile_py(), true).await,
            StatusCode::CREATED
        );
        assert_eq!(
            put_recipe_file(
                &f,
                "rrev2",
                "conanmanifest.txt",
                sample_conanmanifest_txt(),
                true
            )
            .await,
            StatusCode::CREATED
        );

        let queued = tdh::queued_push_paths(&f.pool, peer_id, f.repo_id).await;
        tdh::delete_push_peer(&f.pool, peer_id).await;
        f.teardown().await;
        assert_eq!(
            queued,
            vec![
                "lib/1.0/_/_/revisions/rrev1/files/conanfile.py".to_string(),
                "lib/1.0/_/_/revisions/rrev1/files/conanmanifest.txt".to_string(),
            ],
            "the manifest publish must queue the whole revision; a replicated publish must queue nothing"
        );
    }
}

/// #4108: scan-on-proxy on Conan archives, Remote and Virtual, through the
/// shared archive scenarios, plus which files the gate sees.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scan_on_proxy_4108 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;

    const REV: &str = "0123456789abcdef0123456789abcdef";
    const PKG: &str = "fedcba9876543210fedcba9876543210fedcba98";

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

    fn case(_mock: &str) -> ArchiveCase {
        let path = build_package_upstream_path(
            "dtfscan",
            "1.0.0",
            "_",
            "_",
            REV,
            PKG,
            REV,
            "conan_package.tgz",
        );
        ArchiveCase {
            format: "conan",
            router: super::router,
            uri: Box::new(|key| {
                format!(
                    "/{key}/v2/conans/dtfscan/1.0.0/_/_/revisions/{REV}/packages/{PKG}/revisions/{REV}/files/conan_package.tgz"
                )
            }),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: tar_gz(&[
                (
                    "conaninfo.txt",
                    format!("[settings]\n# {}\n", uuid::Uuid::new_v4()),
                ),
                ("lib/libdtf.a", "!<arch>\n".to_string()),
            ]),
            recorded_path: path,
            file: "conan_package.tgz".to_string(),
            pin: Some(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Conan,
                "dtfscan",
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
            for uri in [format!("/{key}/v2/conans/dtfscan/1.0.0/_/_/revisions/{REV}/packages/{PKG}/revisions/{REV}/files/conan_package.tgz%3Fx"), format!("/{key}/v2/conans/dtfscan/1.0.0/_/_/revisions/{REV}/files/conanfile.py%3Fx")] {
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

    /// An archive under a name outside the metadata allowlist (a zstd
    /// `.tzst`) goes through the gate like a `.tgz`: under `fail_closed` the
    /// bytes, which are not a gzipped tar, are withheld and never streamed.
    #[tokio::test]
    async fn an_archive_under_another_name_is_gated() {
        let Some(rig) = crate::api::handlers::proxy_scan_archive::test_support::Rig::new(
            case,
            Some("fail_closed"),
        )
        .await
        else {
            return;
        };
        let tzst = format!(
            "/{}/v2/conans/dtfscan/1.0.0/_/_/revisions/{REV}/packages/{PKG}/revisions/{REV}/files/conan_package.tzst",
            rig.fx.repo_key
        );
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!(
                "/v2/conans/dtfscan/1.0.0/_/_/revisions/{REV}/packages/{PKG}/revisions/{REV}/files/conan_package.tzst"
            )))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(b"(zstd frame)".to_vec()))
            .mount(&rig.server)
            .await;
        let (status, body, _) = crate::api::handlers::test_db_helpers::send_with_headers(
            crate::api::handlers::test_db_helpers::router_anon(super::router(), rig.state.clone()),
            crate::api::handlers::test_db_helpers::get(tzst),
        )
        .await;
        assert_eq!(status, StatusCode::LOCKED);
        assert_ne!(&body[..], b"(zstd frame)");
        rig.teardown().await;
    }

    #[test]
    fn only_a_readable_gzipped_tar_is_graded() {
        let reference = ("dtfscan".to_string(), "1.0.0".to_string());
        let ok = Bytes::from(tar_gz(&[("conanfile.txt", "[requires]\n".to_string())]));
        assert_eq!(
            conan_archive_identity(Some(&reference), &ok),
            ArchiveIdentity::Pinned(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Conan,
                "dtfscan",
                "1.0.0",
            ))
        );
        assert!(matches!(
            conan_archive_identity(Some(&reference), &Bytes::from_static(b"not a tarball")),
            ArchiveIdentity::Unreadable(_)
        ));
        assert!(matches!(
            conan_archive_identity(None, &ok),
            ArchiveIdentity::Unreadable(_)
        ));
    }

    /// #4952: the reference a pin is built from is the requested one.
    #[test]
    fn the_pinned_reference_comes_from_the_upstream_path() {
        let path = build_package_upstream_path(
            "zlib",
            "1.2.11",
            "_",
            "_",
            REV,
            PKG,
            REV,
            "conan_package.tgz",
        );
        assert_eq!(
            conan_reference_from_upstream_path(&path),
            Some(("zlib".to_string(), "1.2.11".to_string()))
        );
        let recipe =
            build_recipe_upstream_path("zlib", "1.2.11", "_", "_", REV, "conan_sources.tgz");
        assert_eq!(
            conan_reference_from_upstream_path(&recipe),
            Some(("zlib".to_string(), "1.2.11".to_string()))
        );
        assert_eq!(conan_reference_from_upstream_path("v1/files/x.tgz"), None);
    }
}

/// #4365 item 1: Conan decides by file name: the `.tgz` archives are gated,
/// the recipe and package text files are not.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn conan_file_serve_key_table() {
        let base = "v2/conans/zlib/1.3/_/_/revisions/r/files";
        for (file, scannable) in [
            ("conan_export.tgz", true),
            ("conan_sources.tgz", true),
            ("CONAN_PACKAGE.TGZ", true),
            ("conanfile.py", false),
            ("conanmanifest.txt", false),
            ("conaninfo.txt", false),
            ("conan_package.tgz;x", true),
            // Anything outside the metadata allowlist is gated, as on Maven.
            ("conan_package.tzst", true),
            ("conan_sources.tar.gz", true),
            ("metadata/logs/build.log", true),
            ("ConanFile.py", true),
        ] {
            let got = conan_file_serve_key(&format!("{base}/{file}"));
            assert_eq!(got.scannable, scannable, "{file}");
            assert_eq!(got.cache_key, format!("{base}/{file}"));
        }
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
    async fn an_archive_with_a_repeated_entry_is_not_established() {
        let kind = || ConanArchive {
            reference: Some(("demo".to_string(), "1.0.0".to_string())),
        };
        let check =
            |bytes: &[u8]| archive_identities(kind(), DupFormat::Conan, "conan_export.tgz", bytes);
        let dup = tar_gz_with(&[
            ("conanfile.py", b"a"),
            ("conandata.yml", b""),
            ("conanfile.py", b"b"),
        ]);
        let (own, gate) = check(&dup);
        assert!(matches!(own, ProxyScanIdentity::Established(_)));
        assert!(unestablished(&gate));
        let single = tar_gz_with(&[("conanfile.py", b"a"), ("conandata.yml", b"")]);
        assert!(matches!(
            check(&single).1,
            ProxyScanIdentity::Established(_)
        ));
    }
}

/// #5364: hosted Conan file uploads and downloads stream instead of holding
/// the whole file on the heap.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod streaming_5364 {
    use super::tests::test_helpers::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const RREV: &str = "5364rrev";
    const PID: &str = "5364pid";
    const PREV: &str = "5364prev";
    /// Served in chunks of this size, the way an object store answers.
    const CHUNK: usize = 64 * 1024;

    /// A cloud backend that records how each object was written and read: a
    /// buffered `put` / `get` holds the whole object in memory at once, a
    /// `put_stream` / `get_stream` moves it chunk by chunk.
    #[derive(Default)]
    struct StreamObservingStorage {
        objects: Mutex<HashMap<String, Bytes>>,
        buffered_puts: AtomicUsize,
        buffered_gets: AtomicUsize,
        streamed_puts: AtomicUsize,
        streamed_gets: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for StreamObservingStorage {
        async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
            self.buffered_puts.fetch_add(1, Ordering::SeqCst);
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), content);
            Ok(())
        }
        async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
            self.buffered_gets.fetch_add(1, Ordering::SeqCst);
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| crate::error::AppError::NotFound(key.to_string()))
        }
        async fn get_stream(
            &self,
            key: &str,
        ) -> crate::error::Result<futures::stream::BoxStream<'static, crate::error::Result<Bytes>>>
        {
            use futures::StreamExt;
            self.streamed_gets.fetch_add(1, Ordering::SeqCst);
            let object = self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| crate::error::AppError::NotFound(key.to_string()))?;
            let chunks: Vec<crate::error::Result<Bytes>> = (0..object.len())
                .step_by(CHUNK)
                .map(|at| Ok(object.slice(at..(at + CHUNK).min(object.len()))))
                .collect();
            Ok(futures::stream::iter(chunks).boxed())
        }
        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            Ok(self.objects.lock().unwrap().contains_key(key))
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
        async fn copy(&self, source: &str, dest: &str) -> crate::error::Result<()> {
            let mut objects = self.objects.lock().unwrap();
            let object = objects
                .get(source)
                .cloned()
                .ok_or_else(|| crate::error::AppError::NotFound(source.to_string()))?;
            objects.insert(dest.to_string(), object);
            Ok(())
        }
        async fn put_stream(
            &self,
            key: &str,
            mut stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            use futures::StreamExt;
            self.streamed_puts.fetch_add(1, Ordering::SeqCst);
            let mut object = Vec::new();
            while let Some(chunk) = stream.next().await {
                object.extend_from_slice(&chunk?);
            }
            let result = crate::storage::PutStreamResult {
                checksum_sha256: format!("{:x}", Sha256::digest(&object)),
                bytes_written: object.len() as u64,
            };
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), Bytes::from(object));
            Ok(result)
        }
        fn supports_streamed_assembly(&self) -> bool {
            true
        }
    }

    /// A package archive spanning many of the backend's chunks (kept under
    /// the test router's default 2 MiB body limit, so the buffered extractor
    /// on `main` accepts it and the assertions below are what refuse it).
    fn large_package() -> Vec<u8> {
        (0..3 * 512 * 1024 + 17)
            .map(|i: usize| (i % 251) as u8)
            .collect()
    }

    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test exempt — collecting a response body in an
    // assertion is not an artifact path (#1608).
    async fn download(state: &crate::api::SharedState, uri: String) -> (StatusCode, Bytes, String) {
        use tower::ServiceExt;
        let response = router_anon(state.clone())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("router oneshot");
        let status = response.status();
        let checksum = response
            .headers()
            .get("X-Checksum-SHA256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .expect("collect body");
        (status, body, checksum)
    }

    /// Before the fix both routes took the body through the buffered
    /// `UploadBody` extractor and wrote it with `storage.put`, and both
    /// download routes read the object with `storage.get` before the response
    /// started, so a large `conan_package.tgz` sat in memory whole on the way
    /// in and again on every download: a burst of parallel `conan install`
    /// jobs OOMKilled the backend. Every write and read of the file must now
    /// go through the backend's streaming calls, and the row's checksum must
    /// still describe exactly the stored bytes.
    #[tokio::test]
    async fn hosted_file_upload_and_download_stream_5364() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let (user_id, username, _p) = create_user(&pool).await;
        let (repo_id, repo_key, dir) = create_conan_repo(&pool, "local").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("move repository onto the observing backend");
        let observed = Arc::new(StreamObservingStorage::default());
        let mut backends: HashMap<String, Arc<dyn crate::storage::StorageBackend>> = HashMap::new();
        backends.insert("s3".to_string(), observed.clone());
        let base = build_state(pool.clone(), dir.to_str().unwrap());
        let mut next = (*base).clone();
        next.storage_registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            "s3".to_string(),
        ));
        let state: crate::api::SharedState = Arc::new(next);
        let auth = make_auth(user_id, &username);

        let package = large_package();
        let mut statuses = Vec::new();
        for (file, body) in [
            ("conanfile.py", sample_conanfile_py().to_vec()),
            ("conanmanifest.txt", sample_conanmanifest_txt().to_vec()),
        ] {
            let status = upload_recipe_file(
                &state, &auth, &repo_key, "big5364", "1.0", "_", "_", RREV, file, &body,
            )
            .await;
            statuses.push((format!("recipe {file}"), status));
        }
        for (file, body) in [
            ("conan_package.tgz", package.clone()),
            ("conaninfo.txt", sample_conaninfo_txt().to_vec()),
            ("conanmanifest.txt", b"1700000000\nlib/a.txt: 00\n".to_vec()),
        ] {
            let status = upload_package_file(
                &state, &auth, &repo_key, "big5364", "1.0", "_", "_", RREV, PID, PREV, file, &body,
            )
            .await;
            statuses.push((format!("package {file}"), status));
        }
        let uploads_buffered = observed.buffered_puts.load(Ordering::SeqCst);
        // The two manifests are read back for the revision admission; nothing
        // else is.
        let upload_reads = observed.buffered_gets.load(Ordering::SeqCst);

        let (package_status, package_body, package_checksum) = download(
            &state,
            format!(
                "/{repo_key}/v2/conans/big5364/1.0/_/_/revisions/{RREV}/packages/{PID}/revisions/{PREV}/files/conan_package.tgz"
            ),
        )
        .await;
        let (recipe_status, recipe_body, _) = download(
            &state,
            format!("/{repo_key}/v2/conans/big5364/1.0/_/_/revisions/{RREV}/files/conanfile.py"),
        )
        .await;
        let stored_checksum: Option<String> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = false AND path LIKE '%conan_package.tgz'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("package row");

        tdh::cleanup_member_repo(&pool, repo_id, &dir).await;
        tdh::cleanup_user(&pool, user_id).await;

        for (what, status) in statuses {
            assert_eq!(status, StatusCode::CREATED, "{what}");
        }
        assert_eq!(
            uploads_buffered, 0,
            "a Conan file upload must reach storage through put_stream/copy, never a buffered put"
        );
        assert!(observed.streamed_puts.load(Ordering::SeqCst) >= 5);
        assert_eq!(package_status, StatusCode::OK);
        assert_eq!(recipe_status, StatusCode::OK);
        assert_eq!(package_body.as_ref(), package.as_slice());
        assert_eq!(recipe_body.as_ref(), sample_conanfile_py());
        let want = format!("{:x}", Sha256::digest(&package));
        assert_eq!(package_checksum, want, "served checksum");
        assert_eq!(
            stored_checksum.as_deref(),
            Some(want.as_str()),
            "row checksum"
        );
        assert_eq!(upload_reads, 2, "only the two manifests are read back");
        assert_eq!(
            observed.buffered_gets.load(Ordering::SeqCst) - upload_reads,
            0,
            "a hosted Conan download must stream the object, never read it whole"
        );
        assert_eq!(observed.streamed_gets.load(Ordering::SeqCst), 2);
    }

    /// The revision admission still reads a `conanmanifest.txt` (#4329), so
    /// that file is the one read back into memory; an oversized one is
    /// refused before anything reaches its key.
    #[tokio::test]
    async fn oversized_manifest_is_refused_413_5364() {
        let Some(f) = TestFixture::setup("local").await else {
            return;
        };
        let manifest = vec![b'a'; (super::CONAN_MANIFEST_MAX_BYTES + 1) as usize];
        let status = upload_recipe_file(
            &f.state,
            &f.auth,
            &f.repo_key,
            "huge5364",
            "1.0",
            "_",
            "_",
            RREV,
            "conanmanifest.txt",
            &manifest,
        )
        .await;
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("count rows");
        f.teardown().await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(rows, 0);
    }
}

#[cfg(ak_test_shard = "handlers-1")]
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

    /// #7237: upstream re-dates the revision listings on every upload, so on
    /// main one young revision held them. The young file stays held
    #[tokio::test]
    async fn age_policy_serves_conan_listings_and_holds_the_young_file_7237() {
        tdh::assert_age_policy_statuses(
            "conan",
            super::router,
            vec![
                file(
                    "v2/conans/zlib/1.3/_/_/latest",
                    br#"{"revision":"abc","time":"2026-12-17T00:00:00Z"}"#,
                    true,
                ),
                file(
                    "v2/conans/zlib/1.3/_/_/revisions",
                    br#"{"revisions":[{"revision":"abc","time":"2026-12-17T00:00:00Z"}]}"#,
                    true,
                ),
                file(
                    "v2/conans/zlib/1.3/_/_/revisions/abc/files",
                    br#"{"files":{"conanfile.py":{}}}"#,
                    true,
                ),
                file(
                    "v2/conans/zlib/1.3/_/_/revisions/abc/files/conanfile.py",
                    b"young recipe",
                    true,
                ),
            ],
            &[
                ("v2/conans/zlib/1.3/_/_/latest", StatusCode::OK),
                ("v2/conans/zlib/1.3/_/_/revisions", StatusCode::OK),
                ("v2/conans/zlib/1.3/_/_/revisions/abc/files", StatusCode::OK),
                (
                    "v2/conans/zlib/1.3/_/_/revisions/abc/files/conanfile.py",
                    StatusCode::CONFLICT,
                ),
            ],
        )
        .await;
    }
}
