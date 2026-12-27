//! Composer (PHP) Repository API handlers.
//!
//! Implements the endpoints required for `composer install` and `composer require`
//! per the Packagist/Composer repository specification.
//!
//! Routes are mounted at `/composer/{repo_key}/...`:
//!   GET  /composer/{repo_key}/packages.json                           - Root packages index
//!   GET  /composer/{repo_key}/p2/{vendor}/{package}.json              - Package metadata (v2)
//!   GET  /composer/{repo_key}/p/{vendor}/{package}${hash}.json        - Package metadata (v1)
//!   GET  /composer/{repo_key}/dist/{vendor}/{package}/{version}/{ref}.zip - Download archive
//!   GET  /composer/{repo_key}/search.json?q=query                     - Search packages
//!   PUT  /composer/{repo_key}/api/packages                            - Upload/register package
//!   POST /composer/{repo_key}/api/packages                            - Upload/register package

use crate::api::handlers::upload_body::UploadBody;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::info;

use crate::api::extractors::RequestBaseUrl;
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::validation::validate_outbound_url;
use crate::api::SharedState;
use crate::formats::composer::ComposerHandler;
use crate::models::repository::{RepositoryFormat, RepositoryType};
use crate::services::quarantine_service::HeldRows;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Root packages index
        .route("/:repo_key/packages.json", get(packages_json))
        // Composer v2 metadata: /p2/{vendor}/{package}.json
        .route("/:repo_key/p2/:vendor/:package", get(metadata_v2))
        // Composer v1 metadata: /p/{vendor}/{package_hash}.json
        .route("/:repo_key/p/:vendor/:package_hash", get(metadata_v1))
        // Distribution archive download
        .route(
            "/:repo_key/dist/:vendor/:package/:version/:reference",
            get(download_archive),
        )
        // Search
        .route("/:repo_key/search.json", get(search))
        // Upload/register package (PUT and POST)
        .route("/:repo_key/api/packages", put(upload).post(upload))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_composer_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["composer", "php"], "a Composer").await
}

// ---------------------------------------------------------------------------
// Composer metadata helpers
// ---------------------------------------------------------------------------

/// Build the upstream path for the Composer v2 metadata document of a package.
///
/// The Composer v2 wire shape is `p2/{vendor}/{package}.json`. Helper-extracted
/// so the proxy fallback in `metadata_v2` is unit-testable without spinning up
/// a database + proxy_service (#1096).
fn composer_v2_upstream_path(full_name: &str) -> String {
    format!("p2/{}.json", full_name)
}

/// Build the upstream path for the Composer v1 metadata document of a package.
///
/// The Composer v1 wire shape is `p/{vendor}/{package}.json`. Helper-extracted
/// for the same reason as [`composer_v2_upstream_path`] (#1096).
fn composer_v1_upstream_path(full_name: &str) -> String {
    format!("p/{}.json", full_name)
}

/// Build the 200 response that the metadata_v1 / metadata_v2 proxy fallback
/// returns to the composer client. Extracted from the handler body so the
/// response-construction path (status, content-type default, body wiring) is
/// unit-testable without DB or proxy_service (#1096).
///
/// `content_type` is taken from the upstream response when present; we default
/// to `application/json` because the composer client treats anything else as
/// a fetch error.
fn build_composer_proxy_response(content: Bytes, content_type: Option<String>) -> Response {
    let ct = content_type.unwrap_or_else(|| "application/json".to_string());
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, ct)
        .body(Body::from(content))
        .unwrap()
}

/// Keys of a composer version entry that are OWNED by the metadata builder and
/// must never be overwritten by values merged from the stored composer.json.
/// `name`/`version` carry the authoritative artifact identity, `dist`/`source`
/// the download coordinates the download route matches on, and `uid` the
/// Composer-required inline identifier — an uploaded composer.json must not be
/// able to spoof any of them. Every OTHER property is copied through verbatim
/// (#2846).
const COMPOSER_RESERVED_ENTRY_KEYS: &[&str] = &["name", "version", "dist", "source", "uid"];

/// Merge composer.json metadata fields into a version entry JSON object.
///
/// Every property from the stored `composer` document is preserved EXCEPT the
/// builder-owned keys in [`COMPOSER_RESERVED_ENTRY_KEYS`]. Previously only a
/// fixed nine-key allowlist was copied, which silently dropped valid Composer
/// schema properties such as `bin` and `extra`; that broke `vendor/bin`
/// symlinks and made composer-plugin installs fail ("composer-plugin packages
/// should have a class defined in their extra key") (#2846).
fn merge_composer_metadata(
    version_entry: &mut serde_json::Value,
    metadata: Option<&serde_json::Value>,
) {
    let Some(composer) = metadata.and_then(|m| m.get("composer")) else {
        return;
    };
    let Some(composer_obj) = composer.as_object() else {
        return;
    };

    for (key, val) in composer_obj {
        if COMPOSER_RESERVED_ENTRY_KEYS.contains(&key.as_str()) {
            continue;
        }
        // Skip JSON null so absent optional fields are omitted from the
        // version entry rather than serialized as `"field": null`. This
        // matters for records stored before ComposerJson gained
        // `skip_serializing_if`, whose metadata still carries null fields
        // (#1781).
        if val.is_null() {
            continue;
        }
        version_entry[key.as_str()] = val.clone();
    }
}

/// Row shape shared by the v1/v2 metadata queries. Holds just the fields
/// needed to render a composer version entry. Extracted so the per-member
/// fan-out in virtual repos can reuse one query + one renderer (#1715).
struct ComposerArtifactRow {
    version: Option<String>,
    checksum_sha256: String,
    metadata: Option<serde_json::Value>,
}

/// Look up all (non-deleted) artifacts named `full_name` in a single repository.
///
/// Used by `metadata_v2` / `metadata_v1` for the repo's own artifacts and,
/// for virtual repos, by the per-member fan-out (#1715). Returning the rows
/// (rather than a built response) lets callers decide between the v1 and v2
/// wire shapes from the same query.
///
/// `None` when the repository holds no such package. A package it holds comes
/// back without the versions on hold, so the list may be
/// empty; a Virtual then still answers from this member.
async fn fetch_composer_artifacts(
    db: &PgPool,
    repo_id: uuid::Uuid,
    full_name: &str,
) -> Result<Option<Vec<ComposerArtifactRow>>, Response> {
    type Row = (
        uuid::Uuid,
        Option<String>,
        String,
        Option<serde_json::Value>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        r#"
        SELECT a.id, a.version, a.checksum_sha256, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND a.name = $2
        ORDER BY a.created_at ASC
        "#,
    )
    .bind(repo_id)
    .bind(full_name)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let refused =
        crate::services::quarantine_service::held_listing_ids(db, &[repo_id], Some(full_name))
            .await
            .map_err(IntoResponse::into_response)?;

    Ok(Some(
        rows.into_iter()
            .filter(|(id, ..)| !refused.contains(id))
            .map(
                |(_, version, checksum_sha256, metadata)| ComposerArtifactRow {
                    version,
                    checksum_sha256,
                    metadata,
                },
            )
            .collect(),
    ))
}

/// Row shape for the root `packages.json` index: one row per
/// (name, version) artifact plus its merged composer metadata.
struct PackageIndexRow {
    name: String,
    version: Option<String>,
    checksum_sha256: String,
    metadata: Option<serde_json::Value>,
}

/// Fetch every (non-deleted) artifact in `repo_id`, with or without the
/// `held`, for the root packages index. Returning rows (rather than a built
/// map) lets the virtual `packages_json` fan-out aggregate rows from several
/// members before rendering (#1781).
async fn fetch_package_index_rows(
    db: &PgPool,
    repo_id: uuid::Uuid,
    held: HeldRows,
) -> Result<Vec<PackageIndexRow>, Response> {
    let refused = held
        .left_out(db, &[repo_id], None)
        .await
        .map_err(IntoResponse::into_response)?;
    let rows: Vec<(String, Option<String>, String, Option<serde_json::Value>)> = sqlx::query_as(
        r#"
        SELECT DISTINCT a.name, a.version,
               a.checksum_sha256,
               am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1 AND a.is_deleted = false
          AND a.id <> ALL($2)
        ORDER BY a.name, a.version
        "#,
    )
    .bind(repo_id)
    .bind(&refused)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    Ok(rows
        .into_iter()
        .map(
            |(name, version, checksum_sha256, metadata)| PackageIndexRow {
                name,
                version,
                checksum_sha256,
                metadata,
            },
        )
        .collect())
}

/// Build the `packages` map of the root `packages.json` index from artifact
/// rows, grouping versions under each package name. `repo_key` is threaded
/// into the dist URLs so (for virtual repos) downloads route back through the
/// virtual repo rather than the member. Pure, so it is unit-testable (#1781).
fn build_packages_index(
    base_url: &str,
    repo_key: &str,
    rows: &[PackageIndexRow],
) -> serde_json::Map<String, serde_json::Value> {
    let mut by_name: std::collections::HashMap<String, Vec<serde_json::Value>> =
        std::collections::HashMap::new();

    for row in rows {
        let version = row.version.as_deref().unwrap_or("dev-main");
        let mut entry = build_version_entry(
            base_url,
            repo_key,
            &row.name,
            version,
            &row.checksum_sha256,
            row.metadata.as_ref(),
        );
        // Composer's `ComposerRepository` requires a `uid` on every inline
        // ("partial") version object embedded in the root packages.json; inject
        // it here (only the inline root-doc path) so the v2 `p2`/v1 wire shapes
        // stay untouched. `uid` is in `COMPOSER_RESERVED_ENTRY_KEYS`, so the
        // metadata merge inside `build_version_entry` cannot clobber it (#2250).
        if let Some(obj) = entry.as_object_mut() {
            obj.insert(
                "uid".to_string(),
                serde_json::json!(composer_inline_uid(
                    &row.name,
                    version,
                    &row.checksum_sha256
                )),
            );
        }
        by_name.entry(row.name.clone()).or_default().push(entry);
    }

    let mut packages_map: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    for (name, versions) in by_name {
        packages_map.insert(name, serde_json::Value::Array(versions));
    }
    packages_map
}

/// Render the Composer v2 "minified" metadata document from a member's
/// artifact rows. The `dist.url` is rewritten to point at the *virtual*
/// repo_key so the composer client routes a locally-served package's download
/// back through us rather than to an upstream host (#1715).
fn build_metadata_v2_response(
    base_url: &str,
    repo_key: &str,
    full_name: &str,
    artifacts: &[ComposerArtifactRow],
) -> Response {
    let versions: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|a| {
            let version = a.version.as_deref().unwrap_or("dev-main");
            build_version_entry(
                base_url,
                repo_key,
                full_name,
                version,
                &a.checksum_sha256,
                a.metadata.as_ref(),
            )
        })
        .collect();

    let mut packages_map = serde_json::Map::new();
    packages_map.insert(full_name.to_string(), serde_json::Value::Array(versions));

    let response = serde_json::json!({
        "packages": packages_map,
        "minified": "composer/2.0",
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&response).unwrap()))
        .unwrap()
}

/// Render the Composer v1 metadata document from a member's artifact rows.
fn build_metadata_v1_response(
    base_url: &str,
    repo_key: &str,
    full_name: &str,
    artifacts: &[ComposerArtifactRow],
) -> Response {
    let mut version_map = serde_json::Map::new();
    for a in artifacts {
        let version = a.version.as_deref().unwrap_or("dev-main");
        let entry = build_version_entry(
            base_url,
            repo_key,
            full_name,
            version,
            &a.checksum_sha256,
            a.metadata.as_ref(),
        );
        version_map.insert(version.to_string(), entry);
    }

    let mut packages_map = serde_json::Map::new();
    packages_map.insert(
        full_name.to_string(),
        serde_json::Value::Object(version_map),
    );

    let response = serde_json::json!({
        "packages": packages_map,
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&response).unwrap()))
        .unwrap()
}

/// Resolve composer package metadata for a VIRTUAL repository by fanning out
/// across member repos in priority order (#1715).
///
/// Mirrors the npm virtual-metadata pattern: Local/Staging members are served
/// from the local DB (rendered into the requested wire shape), then Remote
/// members are proxied from upstream (and proxy-cached). First member that has
/// the package wins. Returns 404 only when no member can satisfy the request.
///
/// `render_local` builds the response from a member's DB rows; `upstream_path`
/// is the v1 or v2 path proxied from remote members. The virtual `repo_key` and
/// `base_url` are threaded through so every `dist.url` — locally rendered or
/// proxied from a member (#4951) — is absolute and routes back through us.
#[allow(clippy::too_many_arguments)]
async fn resolve_virtual_composer_metadata<R>(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    virtual_repo_id: uuid::Uuid,
    virtual_repo_key: &str,
    base_url: &str,
    full_name: &str,
    upstream_path: &str,
    render_local: R,
) -> Result<Response, Response>
where
    R: Fn(&str, &str, &[ComposerArtifactRow]) -> Response,
{
    // Caller-authorized member walk (#3323): package metadata is content, so a
    // member this caller may not read directly is neither rendered from nor
    // proxied through.
    let members =
        proxy_helpers::authorized_virtual_members(&state.db, auth, virtual_repo_id).await?;

    if members.is_empty() {
        return Err(proxy_helpers::no_accessible_members_response());
    }

    // #5620: whether a Remote member could not answer (an upstream `5xx`, a
    // transport failure or timeout, an open circuit), as opposed to not having
    // the package. When no member serves, "not found" is unknowable.
    let mut unavailable = false;
    for member in &members {
        // Local/Staging members: serve from the local DB.
        if member.repo_type == RepositoryType::Local || member.repo_type == RepositoryType::Staging
        {
            if let Some(artifacts) =
                fetch_composer_artifacts(&state.db, member.id, full_name).await?
            {
                return Ok(render_local(virtual_repo_key, full_name, &artifacts));
            }
            continue;
        }

        // Remote members: proxy (and cache) metadata from upstream.
        if member.repo_type != RepositoryType::Remote {
            continue;
        }
        let Some(ref upstream_url) = member.upstream_url else {
            continue;
        };
        let Some(ref proxy) = state.proxy_service else {
            continue;
        };

        // #2693: same v1-provider-discovery fallback as the single-repo
        // remote path — the reported repro was a v1-only upstream behind a
        // group (virtual) repo, which 404'd every member lookup.
        match fetch_remote_composer_metadata(
            proxy,
            member.id,
            &member.key,
            upstream_url,
            upstream_path,
            full_name,
        )
        .await
        {
            Ok((content, content_type)) => {
                // #4951: rewrite the member's `dist.url`s to this VIRTUAL
                // repo, exactly as the single-repo Remote path does. Serving
                // them verbatim would send the Composer client straight to the
                // off-registry dist host, bypassing the virtual repo (and its
                // proxy cache) entirely.
                let content = rewrite_remote_metadata_body(base_url, virtual_repo_key, &content);
                return Ok(build_composer_proxy_response(content, content_type));
            }
            Err(e) => {
                tracing::debug!(
                    member_key = %member.key,
                    path = %upstream_path,
                    "composer metadata proxy fetch missed for virtual member"
                );
                unavailable |= proxy_helpers::is_member_unavailable_response(&e);
            }
        }
    }

    Err(composer_walk_miss(unavailable))
}

/// The answer of a virtual Composer metadata walk (`p2/` and v1 `p/`) no member
/// served (#5620): the retryable 503 with `Retry-After` when a member could not
/// answer, the 404 otherwise. A 404 tells Composer the package does not exist.
fn composer_walk_miss(unavailable: bool) -> Response {
    if unavailable {
        proxy_helpers::member_unavailable_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            "Package not found in any member repository",
        )
            .into_response()
    }
}

/// Build a version entry JSON for a composer package.
///
/// `base_url` is the external base URL (scheme + authority, no trailing
/// slash) derived via [`RequestBaseUrl`] — `AK_EXTERNAL_URL` /
/// `X-Forwarded-Host` / request authority / `Host` header. It is prefixed
/// onto `dist.url` so the emitted URL is ABSOLUTE: Composer does not resolve
/// a root-relative `dist.url` against the repository URL and instead tries
/// to open it as a literal filesystem path, failing every install from a
/// Local/hosted repo. The same base-URL derivation was rolled out to the
/// other format handlers (npm, cargo, nuget, OCI, Git LFS, wasm) in #1921;
/// composer was missed (#2361).
///
/// `dist.shasum` is emitted EMPTY on purpose: Composer defines that field as
/// the SHA-1 of the archive and verifies it with `sha1_file()` when
/// non-empty. The previous value here was our SHA-256 hex, so once the URL
/// became downloadable every install failed checksum verification. An empty
/// shasum (exactly what packagist emits when no SHA-1 is known) makes
/// Composer skip that check; content integrity still rides on
/// `dist.reference`, which stays the SHA-256 the download route matches on
/// (#2361).
fn build_version_entry(
    base_url: &str,
    repo_key: &str,
    name: &str,
    version: &str,
    checksum_sha256: &str,
    metadata: Option<&serde_json::Value>,
) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "name": name,
        "version": version,
        "dist": {
            "type": "zip",
            "url": format!("{}/composer/{}/dist/{}/{}/{}.zip",
                base_url, repo_key, name, version, checksum_sha256
            ),
            "reference": checksum_sha256,
            "shasum": "",
        },
    });

    merge_composer_metadata(&mut entry, metadata);
    entry
}

/// Derive the `uid` Composer requires on every inline ("partial") version object
/// in the root `packages.json`. Its absence crashes `composer install` with
/// `Undefined array key "uid"` (#2250). The value must be STABLE across requests
/// (Composer caches/dedups on it) and unique per version, so it is derived purely
/// from the package identity plus content digest — independent of DB row order or
/// virtual fan-out aggregation order. `sha2::Sha256` is used (not
/// `DefaultHasher`/`RandomState`, which are per-process randomized). Masked into
/// the non-negative i64 range so PHP treats it as a native integer everywhere.
fn composer_inline_uid(name: &str, version: &str, checksum_sha256: &str) -> i64 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update([0u8]);
    hasher.update(version.as_bytes());
    hasher.update([0u8]);
    hasher.update(checksum_sha256.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(bytes) & 0x7FFF_FFFF_FFFF_FFFF) as i64
}

// ---------------------------------------------------------------------------
// Remote proxy dist-URL rewriting + resolution (#1652)
//
// A Remote composer repo proxies packagist's `p2` (and legacy `p`) metadata
// document. That document carries the *real* `dist.url` on an off-registry host
// (a GitHub zipball, a CDN mirror, ...). Serving it verbatim makes
// `composer install` pull the archive straight from upstream, bypassing our
// proxy cache entirely — only the metadata `.json` was ever cached, never the
// package zip.
//
// The fix mirrors the proven PyPI remote pattern (`resolve_pypi_remote_fetch_target`
// + `fetch_from_pypi_remote_streaming`): rewrite every served `dist.url` back to
// our in-registry `/composer/{key}/dist/...` form (preserving `reference`,
// serving `shasum` empty, #6767), then in `download_archive` resolve the real
// upstream dist URL from the (warm-cached) metadata, SSRF-check it, and
// stream+tee it into the proxy cache pinned by reference, checked against the
// upstream sha1 on the fill.
//
// The small URL-split helper is kept LOCAL to this handler on purpose: composer.rs
// is jscpd-exempt (see `.jscpd.json`), and the shared `proxy_helpers` module is
// owned by an in-flight PR, so a local copy avoids parallel-merge drift.
// ---------------------------------------------------------------------------

/// The version a composer version entry is served under: its own `version`,
/// or `version_hint` when it has none (the v1 wire shape keys versions by the
/// map key rather than an inline field).
fn composer_entry_version(entry: &serde_json::Value, version_hint: &str) -> String {
    entry
        .get("version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(version_hint)
        .to_string()
}

/// The last segment of the in-registry dist URL served for a version entry:
/// the git `reference`, else the version, so it stays the same however often
/// the upstream rebuilds the archive (#6767; an upstream `shasum` changes with
/// every build). A value outside the reference charset the download route
/// accepts ([`is_valid_dist_reference`]) is served as `x` plus the first 40
/// hex of its SHA-256 instead of a URL that route would refuse. The route
/// finds the entry again by this exact value.
fn served_dist_reference(
    dist: &serde_json::Map<String, serde_json::Value>,
    version: &str,
) -> String {
    let raw = dist
        .get("reference")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(version);
    if is_valid_dist_reference(raw) {
        raw.to_string()
    } else {
        format!("x{}", &hex::encode(Sha256::digest(raw.as_bytes()))[..40])
    }
}

/// Rewrite the `dist.url` of a single composer version entry to the ABSOLUTE
/// in-registry download URL (`base_url` prefixed, same derivation as
/// [`build_version_entry`]), preserving `dist.reference` and every other
/// field. Composer does not resolve a root-relative `dist.url` against the
/// repository URL, so a relative form makes it fall back to a source clone and
/// bypass the proxy cache (#2370). Entries without a `dist.url` (e.g. the
/// delta rows of the "minified" format) are left untouched. `version_hint` is
/// used when the entry itself omits a `version` field.
///
/// `dist.shasum` is served empty, as for hosted packages (#2361). The
/// upstream value describes the archive the upstream built for that one
/// document, and an upstream that builds archives on request (#6767) answers
/// a later fetch with different bytes, so a client checking it fails. Artifact
/// Keeper checks the upstream sha1 itself when it fills the cache and pins the
/// archive by reference, see [`composer_dist_cache_path`].
fn rewrite_dist_url_in_entry(
    base_url: &str,
    repo_key: &str,
    name: &str,
    version_hint: &str,
    entry: &mut serde_json::Value,
) {
    let version = composer_entry_version(entry, version_hint);

    let Some(dist) = entry.get_mut("dist").and_then(|d| d.as_object_mut()) else {
        return;
    };
    if !dist.contains_key("url") {
        return;
    }

    let reference = served_dist_reference(dist, &version);

    dist.insert(
        "url".to_string(),
        serde_json::Value::String(format!(
            "{}/composer/{}/dist/{}/{}/{}.zip",
            base_url, repo_key, name, version, reference
        )),
    );
    if dist.contains_key("shasum") {
        dist.insert(
            "shasum".to_string(),
            serde_json::Value::String(String::new()),
        );
    }
}

/// Rewrite every `packages.*[].dist.url` in a proxied composer metadata document
/// so the composer client fetches the archive back through us rather than the
/// upstream host directly. Handles both wire shapes: the v2 `packages` map of
/// version *arrays* and the v1 map of version *objects*. Pure + DB-free so it is
/// unit-testable (#1652).
fn rewrite_remote_dist_urls(base_url: &str, repo_key: &str, doc: &mut serde_json::Value) {
    let Some(packages) = doc.get_mut("packages").and_then(|p| p.as_object_mut()) else {
        return;
    };
    for (name, versions) in packages.iter_mut() {
        match versions {
            serde_json::Value::Array(arr) => {
                for entry in arr.iter_mut() {
                    rewrite_dist_url_in_entry(base_url, repo_key, name, "dev-main", entry);
                }
            }
            serde_json::Value::Object(map) => {
                for (ver, entry) in map.iter_mut() {
                    let hint = ver.clone();
                    rewrite_dist_url_in_entry(base_url, repo_key, name, &hint, entry);
                }
            }
            _ => {}
        }
    }
}

/// Parse a proxied composer metadata document, rewrite its dist URLs, and
/// re-serialize. On any JSON parse failure the original bytes are returned
/// unchanged so a non-JSON (or unexpected) upstream body is still served
/// verbatim rather than dropped. Pure so the transform is unit-testable (#1652).
fn rewrite_remote_metadata_body(base_url: &str, repo_key: &str, content: &Bytes) -> Bytes {
    match serde_json::from_slice::<serde_json::Value>(content) {
        Ok(mut doc) => {
            rewrite_remote_dist_urls(base_url, repo_key, &mut doc);
            match serde_json::to_vec(&doc) {
                Ok(bytes) => Bytes::from(bytes),
                Err(_) => content.clone(),
            }
        }
        Err(_) => content.clone(),
    }
}

/// Split a URL into its base (scheme + authority) and path (+ query)
/// components, e.g. `https://api.github.com/repos/x/y/zipball/ref?t=1` →
/// `("https://api.github.com", "repos/x/y/zipball/ref?t=1")`. The query is
/// kept: a gateway or signed dist URL names the archive with it (#6767).
/// Returns `None` for a non-http(s) scheme or an empty path. Kept local to
/// this jscpd-exempt handler to avoid editing the shared `proxy_helpers`
/// module (#1652).
fn split_url_base_and_path(url_str: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(url_str).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    let base = format!("{}://{}", parsed.scheme(), parsed.authority());
    let path = parsed.path().strip_prefix('/').unwrap_or(parsed.path());
    if path.is_empty() {
        return None;
    }
    match parsed.query() {
        Some(query) => Some((base, format!("{path}?{query}"))),
        None => Some((base, path.to_string())),
    }
}

/// A Composer `dist.shasum` as the lowercase SHA-1 hex the cache commit gate
/// compares, or `None` when it is not one (absent, empty, or another shape,
/// which an upstream may serve but nothing can check against).
fn normalize_composer_shasum(raw: &str) -> Option<String> {
    let candidate = raw.trim();
    (candidate.len() == 40 && candidate.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| candidate.to_ascii_lowercase())
}

/// Locate the real upstream `dist.url` (+ its `shasum`, when it is a SHA-1)
/// for a specific version/reference inside a proxied composer metadata
/// document. Matches only the entry whose served version and dist reference
/// ([`served_dist_reference`]) are exactly the requested ones, so a dist URL
/// can only ever fill the cache key of the entry it was served for (#6767).
/// Pure + DB-free for unit testing (#1652).
#[cfg(test)]
fn find_remote_dist(
    doc: &serde_json::Value,
    full_name: &str,
    version: &str,
    reference: &str,
) -> Option<(String, Option<String>)> {
    find_remote_dist_entry(doc, full_name, version, reference).map(|e| (e.url, e.sha1))
}

/// The dist entry [`find_remote_dist_entry`] matched.
struct RemoteDistEntry {
    url: String,
    /// Its `shasum`, when it is a SHA-1.
    sha1: Option<String>,
    /// Its [`served_dist_reference`], which keys its cache.
    served: String,
    /// Whether it names a git `reference`, which fixes its content.
    has_reference: bool,
}

/// [`find_remote_dist`], with what keys the entry's cache. A request may also
/// name a reference-less entry by its `shasum`, the segment URLs served before
/// #6767 ended in, so lockfiles written then still resolve, to the same cache
/// key.
fn find_remote_dist_entry(
    doc: &serde_json::Value,
    full_name: &str,
    version: &str,
    reference: &str,
) -> Option<RemoteDistEntry> {
    let versions = doc.get("packages")?.get(full_name)?;
    let entries: Vec<(&serde_json::Value, &str)> = match versions {
        serde_json::Value::Array(arr) => arr.iter().map(|e| (e, "dev-main")).collect(),
        serde_json::Value::Object(map) => map.iter().map(|(k, e)| (e, k.as_str())).collect(),
        _ => return None,
    };

    let (dist, served) = entries.iter().find_map(|(entry, hint)| {
        let entry_version = composer_entry_version(entry, hint);
        if entry_version != version {
            return None;
        }
        let dist = entry.get("dist")?.as_object()?;
        let served = served_dist_reference(dist, &entry_version);
        let legacy = || {
            dist.get("reference")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty)
                && dist.get("shasum").and_then(|v| v.as_str()) == Some(reference)
        };
        (served == reference || legacy()).then_some((dist, served))
    })?;

    let url = dist.get("url").and_then(|u| u.as_str())?.to_string();
    let shasum = dist
        .get("shasum")
        .and_then(|s| s.as_str())
        .and_then(normalize_composer_shasum);
    let has_reference = dist
        .get("reference")
        .and_then(|v| v.as_str())
        .is_some_and(|r| !r.is_empty());
    Some(RemoteDistEntry {
        url,
        sha1: shasum,
        served,
        has_reference,
    })
}

/// Proxy-cache key for a remote composer dist, by version and reference
/// (#6767), never by the upstream URL (packagist dist URLs rotate hosts and
/// carry expiring query params) nor by the upstream `shasum` (an upstream that
/// builds archives on request publishes a new one per document).
///
/// `pinned` is for an archive checked against the upstream sha1 when it was
/// filled: it lives under `dist-pinned/`, which the cache classifier keeps for
/// good, so every later lockfile install gets the same bytes. An archive the
/// upstream published no sha1 for lives under `dist/` and revalidates like
/// before, as do entries cached by earlier releases. Pure (#1652).
fn composer_dist_cache_path(
    full_name: &str,
    version: &str,
    reference: &str,
    pinned: bool,
) -> String {
    let root = if pinned { "dist-pinned" } else { "dist" };
    format!("{}/{}/{}/{}.zip", root, full_name, version, reference)
}

/// Whether a client-supplied dist reference may become part of a proxy-cache
/// key (#6767): a git sha, a sha1, or a version string, and nothing else.
fn is_valid_dist_reference(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= 128
        && !reference.starts_with('.')
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// Resolved fetch target for a remote composer dist archive.
#[derive(Debug)]
struct ComposerRemoteDistTarget {
    /// `scheme://authority` of the REAL upstream dist URL.
    fetch_base: String,
    /// The REAL upstream dist URL, absolute, so its query reaches the
    /// upstream as published, `/` included, as on the Virtual walk.
    fetch_path: String,
    /// Stable proxy-cache key (independent of the volatile URL).
    cache_path: String,
    /// The upstream's `dist.shasum` (lowercase SHA-1 hex) in the document the
    /// dist URL was read from. A fresh fill must match it (#6767).
    expected_sha1: Option<String>,
}

/// Turn a parsed composer metadata document into a [`ComposerRemoteDistTarget`]:
/// find the real dist URL for the requested version/reference, run it through
/// the outbound SSRF allowlist, then split it into base/path and derive the
/// content-addressed cache key. Pure (no IO), so the SSRF-rejection, URL-split
/// and cache-key logic are all unit-testable without a DB or proxy (#1652).
// The small `Ok` variant makes the boxed-Response `Err` dominate the `Result`
// size; the whole handler family returns `Result<_, Response>` this way (see
// pypi.rs `resolve_pypi_remote_fetch_target`).
#[allow(clippy::result_large_err)]
fn build_remote_dist_target(
    doc: &serde_json::Value,
    full_name: &str,
    version: &str,
    reference: &str,
) -> Result<ComposerRemoteDistTarget, Response> {
    let entry = find_remote_dist_entry(doc, full_name, version, reference).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "Package version not found in upstream metadata",
        )
            .into_response()
    })?;

    // SSRF guard: a hostile or compromised upstream could point `dist.url` at a
    // loopback / link-local / cloud-metadata address (169.254.169.254,
    // 127.0.0.1, a cluster service name, ...). Refuse before any outbound fetch,
    // exactly as the PyPI remote path does (pypi.rs).
    validate_outbound_url(&entry.url, "Composer upstream dist URL").map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Upstream metadata contains a disallowed dist URL: {}", e),
        )
            .into_response()
    })?;

    let (fetch_base, relative_path) = split_url_base_and_path(&entry.url).ok_or_else(|| {
        (
            StatusCode::BAD_GATEWAY,
            "Upstream dist URL is not a valid http(s) URL",
        )
            .into_response()
    })?;
    let fetch_path = format!("{fetch_base}/{relative_path}");

    // Pinned only when checked AND fixed by a git reference: an archive named
    // only by its version can be rebuilt, so it revalidates (#6767).
    let cache_path = composer_dist_cache_path(
        full_name,
        version,
        &entry.served,
        entry.sha1.is_some() && entry.has_reference,
    );
    let shasum = entry.sha1;

    Ok(ComposerRemoteDistTarget {
        fetch_base,
        fetch_path,
        cache_path,
        expected_sha1: shasum,
    })
}

/// Resolve the real upstream dist archive URL for a Remote composer repo by
/// re-reading the (warm proxy-cached) `p2` metadata document — the composer
/// client fetched that same document microseconds ago, so this is a cache hit —
/// and running it through [`build_remote_dist_target`]. Mirrors
/// `resolve_pypi_remote_fetch_target` (pypi.rs) (#1652).
#[allow(clippy::result_large_err)]
async fn resolve_composer_remote_dist_target(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    full_name: &str,
    version: &str,
    reference: &str,
) -> Result<ComposerRemoteDistTarget, Response> {
    let upstream_path = composer_v2_upstream_path(full_name);
    // #2693: falls back to v1 provider discovery when the upstream does not
    // speak the v2 protocol, mirroring the metadata handlers — otherwise the
    // dist download would 404 against the same v1-only upstream whose
    // metadata we just served.
    let (content, _content_type) = fetch_remote_composer_metadata(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &upstream_path,
        full_name,
    )
    .await?;

    let doc: serde_json::Value = serde_json::from_slice(&content).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Upstream composer metadata was not valid JSON",
        )
            .into_response()
    })?;

    build_remote_dist_target(&doc, full_name, version, reference)
}

// ---------------------------------------------------------------------------
// Composer v1 (providers-url / provider-includes) upstream discovery (#2693)
//
// Not every "composer" upstream speaks the v2 `p2/{vendor}/{package}.json`
// protocol. Legacy v1 repositories (e.g. asset-packagist.org) advertise their
// packages through the root `packages.json` -> `provider-includes` (hash-named
// provider index files) -> `providers-url` (a per-package, hash-named metadata
// document template), or through a `provider-lazy-url` template. The remote
// proxy previously assumed v2 unconditionally, so every lookup against a
// v1-only upstream returned (and negative-cached) a 404 even though the
// package existed upstream (#2693).
//
// When the direct fetch of the requested metadata path 404s, we now read the
// upstream's OWN `packages.json` and follow its v2 `metadata-url` when it
// advertises one (#6767), otherwise whichever v1 mechanism it declares. Every hop
// rides `proxy_fetch_capped`, so the root index, the provider indexes (which
// are hash-named and therefore immutable) and the final package document are
// all proxy-cached like any other metadata fetch.
// ---------------------------------------------------------------------------

/// Ceiling on how many `provider-includes` index files a single lookup will
/// fetch. Real v1 upstreams ship a handful (asset-packagist: 2); the cap
/// bounds the work a hostile or misconfigured upstream can trigger per
/// request.
const V1_PROVIDER_INCLUDES_MAX: usize = 50;

/// Strip the Composer 2 `~dev` metadata suffix from a package name. Composer 2
/// requests `p2/{vendor}/{pkg}~dev.json` for dev versions, but the v1 protocol
/// has no such split: both stability tiers live in one per-package document
/// keyed by the bare name, and the Composer client filters versions by
/// stability itself.
fn composer_v1_base_name(full_name: &str) -> &str {
    full_name.strip_suffix("~dev").unwrap_or(full_name)
}

/// Substitute the `%package%` / `%hash%` placeholders of a v1 URL template
/// (`providers-url`, `provider-lazy-url`, or a `provider-includes` key) and
/// normalize the result to an upstream-relative path.
///
/// Returns `None` when the template is an absolute URL (the discovery walk
/// never leaves the configured upstream host) or when a placeholder cannot be
/// filled (e.g. a `providers-url` requiring `%hash%` when no hash was found).
fn v1_template_path(template: &str, package: Option<&str>, hash: Option<&str>) -> Option<String> {
    if template.contains("://") {
        return None;
    }
    // One pass (GHSA-pmhv-9r7x-w9rh): the package name comes from the request,
    // so a placeholder inside it is never expanded. A placeholder left unfilled
    // stays literal and is refused below, as is a name that contains one.
    let path = crate::util::template::expand_markers(
        template,
        &[
            ("%package%", package.unwrap_or("%package%")),
            ("%hash%", hash.unwrap_or("%hash%")),
        ],
    );
    if path.contains("%package%") || path.contains("%hash%") {
        return None;
    }
    Some(path.trim_start_matches('/').to_string())
}

/// Extract `providers.{package}.sha256` from a v1 provider index document
/// (either the root `packages.json`'s inline `providers` map or a fetched
/// `provider-includes` file).
fn v1_provider_hash(doc: &serde_json::Value, package: &str) -> Option<String> {
    doc.get("providers")?
        .get(package)?
        .get("sha256")?
        .as_str()
        .map(str::to_string)
}

/// Whether `full_name` is a Composer package name (`vendor/package`, plus the
/// Composer 2 `~dev` suffix), the only text the upstream's `metadata-url`
/// template is filled with (#6767).
fn is_composer_package_name(full_name: &str) -> bool {
    let part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let base = full_name.strip_suffix("~dev").unwrap_or(full_name);
    matches!(base.split_once('/'), Some((vendor, package)) if part(vendor) && part(package))
}

/// The absolute URL of `full_name`'s v2 metadata document an upstream
/// advertises with `metadata-url` in its root `packages.json` (#6767):
/// `%package%` filled once, the result resolved against the `packages.json`
/// URL the way Composer resolves it, so `/composer/p2/%package%.json` is
/// relative to the host root. `None` unless it is an http(s) URL.
fn composer_metadata_url(upstream_url: &str, template: &str, full_name: &str) -> Option<url::Url> {
    let expanded = crate::util::template::expand_markers(template, &[("%package%", full_name)]);
    let root = url::Url::parse(&format!(
        "{}/packages.json",
        upstream_url.trim_end_matches('/')
    ))
    .ok()?;
    let joined = root.join(&expanded).ok()?;
    matches!(joined.scheme(), "http" | "https").then_some(joined)
}

/// Fetch a v2 metadata document through the upstream's own `metadata-url`
/// (#6767), for an upstream whose `packages.json` puts its documents somewhere
/// other than `<upstream>/p2/` (the October CMS gateway serves them under
/// `/composer/p2/` of its host root). Only asked after `<upstream>/p2/...`
/// answered 404, so a packagist-style upstream pays nothing.
///
/// Same origin as the configured upstream: fetched like any upstream path.
/// Another origin: refused unless it passes the outbound address policy, and
/// fetched WITHOUT the upstream credentials (the proxy withholds them
/// off-origin, GHSA-24rf-2gv2-j47c). Cached under its own key, since the
/// direct `p2/` path holds the negative-cached 404.
///
/// `Ok(None)` when there is nothing more to try (a v1 request, a name that is
/// not a package name, a template that resolves to the path that just 404'd,
/// a refused address, or a 404 there too).
async fn fetch_via_metadata_url(
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key): (uuid::Uuid, &str),
    upstream_url: &str,
    template: &str,
    upstream_path: &str,
    full_name: &str,
) -> Result<Option<(Bytes, Option<String>)>, Response> {
    let v2_path = composer_v2_upstream_path(full_name);
    if upstream_path != v2_path || !is_composer_package_name(full_name) {
        return Ok(None);
    }
    let Some(target) = composer_metadata_url(upstream_url, template, full_name) else {
        return Ok(None);
    };
    let direct = url::Url::parse(&format!(
        "{}/{}",
        upstream_url.trim_end_matches('/'),
        v2_path
    ))
    .ok();
    if direct.as_ref() == Some(&target) {
        return Ok(None);
    }
    let same_origin = url::Url::parse(upstream_url)
        .is_ok_and(|configured| configured.origin() == target.origin());
    if !same_origin {
        if let Err(e) = validate_outbound_url(target.as_str(), "Composer upstream metadata-url") {
            tracing::warn!(
                repo_key = %repo_key,
                "upstream metadata-url refused by the outbound address policy: {e}"
            );
            return Ok(None);
        }
    }
    let cache_path = format!("metadata-url/{v2_path}");
    let _budget_permit = proxy_helpers::proxy_metadata_budget()
        .reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
        .await;
    match proxy_helpers::proxy_fetch_capped_with_cache_key(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        target.as_str(),
        &cache_path,
        proxy_helpers::LARGE_METADATA_MAX_BYTES,
    )
    .await
    {
        Ok(fetched) => Ok(Some(fetched)),
        Err(resp) if resp.status() == StatusCode::NOT_FOUND => Ok(None),
        Err(e) => Err(e),
    }
}

/// Resolve a package's metadata document from an upstream whose direct
/// `p2/...` (or `p/...`) path 404'd, by following the mechanism its root
/// `packages.json` advertises: the v2 `metadata-url` (#6767), or the v1
/// provider chain.
///
/// Returns `Ok(None)` when `metadata-url` leads nowhere either, the upstream
/// advertises no v1 mechanism, or does not know the package; the caller then
/// surfaces its original 404 unchanged. Discovery-step failures degrade to
/// `Ok(None)` for the same reason; only a non-404 failure fetching the final
/// package document is propagated.
///
/// Every fetch here reserves from the shared buffered-metadata budget (#2684),
/// and each reservation is scoped so it is released before the next one is
/// requested: a request holds at most ONE slice of that budget at a time
/// (#4162).
async fn resolve_v1_provider_metadata(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    upstream_path: &str,
    full_name: &str,
) -> Result<Option<(Bytes, Option<String>)>, Response> {
    let package = composer_v1_base_name(full_name);

    // The upstream's own root index decides the protocol.
    //
    // The reservation and the buffered bytes are scoped to the parse and
    // released here, BEFORE any of the fetches below exists (#4162). Every
    // fetch in this function reserves `LARGE_METADATA_MAX_BYTES` from the SAME
    // process-wide buffered-metadata budget, so holding this permit across one
    // of them is hold-and-wait with no preemption and no timeout: the shipped
    // 1 GiB default is exactly eight such buffers, so eight concurrent
    // (anonymous, un-rate-limited) v1 fallbacks reserved the whole budget and
    // then each awaited bytes only the others could release — stalling the
    // shared buffered-metadata path for EVERY format (RPM repodata, npm
    // packuments, the PyPI simple index, Debian dists) until the 120 s global
    // request timeout or a client disconnect dropped them. This is the
    // Composer instance of the conda hazard fixed in #4145; the pin
    // `composer_v1_provider_fallback_takes_no_nested_budget_reservation_4162`
    // keeps every fetch here scoped this way.
    let root = {
        let Ok((root_bytes, _ct, _budget_permit)) = proxy_helpers::proxy_fetch_capped_budgeted(
            proxy,
            repo_id,
            repo_key,
            upstream_url,
            "packages.json",
            proxy_helpers::LARGE_METADATA_MAX_BYTES,
            RepositoryFormat::Composer,
        )
        .await
        else {
            return Ok(None);
        };
        let Ok(root) = serde_json::from_slice::<serde_json::Value>(&root_bytes) else {
            return Ok(None);
        };
        root
    };

    // v2 upstream: its `metadata-url` names where the documents live. The
    // root's budget permit is already released here (#4162).
    if let Some(template) = root.get("metadata-url") {
        let Some(template) = template.as_str() else {
            return Ok(None);
        };
        return fetch_via_metadata_url(
            proxy,
            (repo_id, repo_key),
            upstream_url,
            template,
            upstream_path,
            full_name,
        )
        .await;
    }

    // Find the package's provider hash: the root's inline `providers` map
    // first, then each hash-named `provider-includes` index file.
    let mut hash = v1_provider_hash(&root, package);
    if hash.is_none() {
        if let Some(includes) = root.get("provider-includes").and_then(|v| v.as_object()) {
            for (template, meta) in includes.iter().take(V1_PROVIDER_INCLUDES_MAX) {
                let include_hash = meta.get("sha256").and_then(|s| s.as_str());
                let Some(include_path) = v1_template_path(template, None, include_hash) else {
                    continue;
                };
                // Scoped like the root fetch: this permit is released before
                // the next iteration reserves and before the per-package
                // document fetch below, so the request never holds two slices
                // of the shared budget at once (#4162).
                let index = {
                    let Ok((bytes, _ct, _budget_permit)) =
                        proxy_helpers::proxy_fetch_capped_budgeted(
                            proxy,
                            repo_id,
                            repo_key,
                            upstream_url,
                            &include_path,
                            proxy_helpers::LARGE_METADATA_MAX_BYTES,
                            RepositoryFormat::Composer,
                        )
                        .await
                    else {
                        continue;
                    };
                    let Ok(index) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                        continue;
                    };
                    index
                };
                hash = v1_provider_hash(&index, package);
                if hash.is_some() {
                    break;
                }
            }
        }
    }

    // Build the final per-package document path from the advertised template:
    // hashed `providers-url` when the hash was discovered, otherwise the
    // hashless `provider-lazy-url`.
    let doc_path = match (
        hash.as_deref(),
        root.get("providers-url").and_then(|v| v.as_str()),
    ) {
        (Some(h), Some(template)) => v1_template_path(template, Some(package), Some(h)),
        _ => None,
    }
    .or_else(|| {
        root.get("provider-lazy-url")
            .and_then(|v| v.as_str())
            .and_then(|template| v1_template_path(template, Some(package), None))
    });
    let Some(doc_path) = doc_path else {
        return Ok(None);
    };

    match proxy_helpers::proxy_fetch_capped_budgeted(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &doc_path,
        proxy_helpers::LARGE_METADATA_MAX_BYTES,
        RepositoryFormat::Composer,
    )
    .await
    {
        Ok((content, content_type, _budget_permit)) => Ok(Some((content, content_type))),
        Err(resp) if resp.status() == StatusCode::NOT_FOUND => Ok(None),
        Err(e) => Err(e),
    }
}

/// Fetch a composer metadata document from a Remote repo's upstream: try the
/// requested wire path (`p2/...` or `p/...`) directly, and on an upstream 404
/// follow the upstream's own `metadata-url` (#6767) or fall back to Composer
/// v1 provider discovery (#2693). Non-404 failures and misses there too
/// surface unchanged, so behaviour against a genuine v2 upstream
/// (packagist.org) is identical to the direct fetch.
async fn fetch_remote_composer_metadata(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    upstream_path: &str,
    full_name: &str,
) -> Result<(Bytes, Option<String>), Response> {
    match proxy_helpers::proxy_fetch_capped_budgeted(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        upstream_path,
        proxy_helpers::LARGE_METADATA_MAX_BYTES,
        RepositoryFormat::Composer,
    )
    .await
    {
        Ok((content, content_type, _budget_permit)) => Ok((content, content_type)),
        Err(resp) if resp.status() == StatusCode::NOT_FOUND => {
            match resolve_v1_provider_metadata(
                proxy,
                repo_id,
                repo_key,
                upstream_url,
                upstream_path,
                full_name,
            )
            .await?
            {
                Some(fetched) => Ok(fetched),
                None => Err(resp),
            }
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// GET /composer/{repo_key}/packages.json - Root packages index
// ---------------------------------------------------------------------------

async fn packages_json(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_composer_repo(&state.db, &repo_key).await?;

    // Virtual repos aggregate the index from their local/staging members:
    // collect every member's artifacts and render them under the *virtual*
    // repo key so dist URLs route back through us. Without this fan-out a
    // virtual repo returned an empty `{}` even when a member held packages
    // (#1781). Remote members are not aggregated into the root index (Composer
    // resolves those per-package via the metadata-url).
    let rows = if repo.repo_type == RepositoryType::Virtual {
        // Caller-authorized member walk (#3323): the root index enumerates
        // every package name a member holds.
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        let mut aggregated: Vec<PackageIndexRow> = Vec::new();
        for member in &members {
            if member.repo_type == RepositoryType::Local
                || member.repo_type == RepositoryType::Staging
            {
                aggregated.extend(
                    fetch_package_index_rows(&state.db, member.id, HeldRows::Listed).await?,
                );
            }
        }
        aggregated
    } else {
        fetch_package_index_rows(&state.db, repo.id, HeldRows::LeftOut).await?
    };

    let packages_map = build_packages_index(base_url.as_str(), &repo_key, &rows);

    // `metadata-url` stays root-relative on purpose: the Composer spec resolves
    // it against the repository URL (packagist.org itself serves a relative
    // "/p2/%package%.json"). Only `dist.url` must be absolute (#2361).
    let response = serde_json::json!({
        "packages": packages_map,
        "metadata-url": format!("/composer/{}/p2/%package%.json", repo_key),
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&response).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /composer/{repo_key}/p2/{vendor}/{package}.json - Package metadata (v2)
// ---------------------------------------------------------------------------

async fn metadata_v2(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, vendor, package_file)): Path<(String, String, String)>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_composer_repo(&state.db, &repo_key).await?;

    // Strip .json extension from package name
    let package = package_file.trim_end_matches(".json");
    let full_name = format!("{}/{}", vendor, package);

    // #1715: Virtual repos resolve p2 metadata across member repos (local
    // first, then remote upstream) in priority order. Without this branch a
    // virtual repo always returned 404 even when a member had the package.
    if repo.repo_type == RepositoryType::Virtual {
        let upstream_path = composer_v2_upstream_path(&full_name);
        return resolve_virtual_composer_metadata(
            &state,
            auth.as_ref(),
            repo.id,
            &repo_key,
            base_url.as_str(),
            &full_name,
            &upstream_path,
            |repo_key, full_name, artifacts| {
                build_metadata_v2_response(base_url.as_str(), repo_key, full_name, artifacts)
            },
        )
        .await;
    }

    let artifacts = fetch_composer_artifacts(&state.db, repo.id, &full_name)
        .await?
        .unwrap_or_default();

    if artifacts.is_empty() {
        // #1096: For remote repos, proxy the v2 metadata document from
        // upstream when we have nothing cached locally. The composer CLI
        // hits `/p2/{vendor}/{package}.json` as its first lookup; returning
        // 404 here means `composer install` fails even when the upstream
        // (packagist.org or any mirror) has the package. The proxy_service
        // also caches the response body so subsequent requests hit the
        // cache, matching the behaviour of the PyPI and OCI handlers.
        if repo.repo_type == RepositoryType::Remote {
            if let (Some(ref upstream_url), Some(ref proxy)) =
                (&repo.upstream_url, &state.proxy_service)
            {
                // #2693: not every upstream speaks v2 — on a p2 404, fall
                // back to v1 provider discovery before giving up.
                let upstream_path = composer_v2_upstream_path(&full_name);
                let (content, content_type) = fetch_remote_composer_metadata(
                    proxy,
                    repo.id,
                    &repo_key,
                    upstream_url,
                    &upstream_path,
                    &full_name,
                )
                .await?;
                // #1652: rewrite the upstream `dist.url`s to our in-registry
                // `/composer/{key}/dist/...` form so `composer install` fetches
                // the archive back through us (and we can proxy-cache it),
                // instead of pulling it straight from the off-registry host. The
                // proxy cache still stores the original upstream bytes; only the
                // served copy is transformed. The rewritten URL is ABSOLUTE
                // (base-URL prefixed) — Composer does not resolve a relative
                // dist.url and would bypass the proxy cache (#2370).
                let content = rewrite_remote_metadata_body(base_url.as_str(), &repo_key, &content);
                return Ok(build_composer_proxy_response(content, content_type));
            }
        }
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    // Build the v2 "minified" format: {"packages": {"vendor/package": [...]}}
    Ok(build_metadata_v2_response(
        base_url.as_str(),
        &repo_key,
        &full_name,
        &artifacts,
    ))
}

// ---------------------------------------------------------------------------
// GET /composer/{repo_key}/p/{vendor}/{package_hash}.json - Package metadata (v1)
// ---------------------------------------------------------------------------

async fn metadata_v1(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, vendor, package_hash)): Path<(String, String, String)>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_composer_repo(&state.db, &repo_key).await?;

    // Parse: {package}${sha256}.json or {package}.json
    let raw = package_hash.trim_end_matches(".json");
    let package = raw.split('$').next().unwrap_or(raw);
    let full_name = format!("{}/{}", vendor, package);

    // #1715: Virtual repos resolve legacy p (v1) metadata across members too.
    if repo.repo_type == RepositoryType::Virtual {
        let upstream_path = composer_v1_upstream_path(&full_name);
        return resolve_virtual_composer_metadata(
            &state,
            auth.as_ref(),
            repo.id,
            &repo_key,
            base_url.as_str(),
            &full_name,
            &upstream_path,
            |repo_key, full_name, artifacts| {
                build_metadata_v1_response(base_url.as_str(), repo_key, full_name, artifacts)
            },
        )
        .await;
    }

    let artifacts = fetch_composer_artifacts(&state.db, repo.id, &full_name)
        .await?
        .unwrap_or_default();

    if artifacts.is_empty() {
        // #1096: Also proxy the v1 metadata format for older composer
        // clients. The upstream path mirrors the v1 URL shape (`p/`).
        if repo.repo_type == RepositoryType::Remote {
            if let (Some(ref upstream_url), Some(ref proxy)) =
                (&repo.upstream_url, &state.proxy_service)
            {
                // #2693: a v1 upstream with a hashed `providers-url` 404s the
                // hashless `p/{vendor}/{package}.json` shape too — the same
                // provider discovery recovers the hashed document.
                let upstream_path = composer_v1_upstream_path(&full_name);
                let (content, content_type) = fetch_remote_composer_metadata(
                    proxy,
                    repo.id,
                    &repo_key,
                    upstream_url,
                    &upstream_path,
                    &full_name,
                )
                .await?;
                // #1652: rewrite upstream `dist.url`s to route dist downloads
                // back through us (see metadata_v2 for the rationale); absolute
                // per #2370.
                let content = rewrite_remote_metadata_body(base_url.as_str(), &repo_key, &content);
                return Ok(build_composer_proxy_response(content, content_type));
            }
        }
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    // Build v1 format: {"packages": {"vendor/package": {"version": {...}}}}
    Ok(build_metadata_v1_response(
        base_url.as_str(),
        &repo_key,
        &full_name,
        &artifacts,
    ))
}

// ---------------------------------------------------------------------------
// GET /composer/{repo_key}/dist/{vendor}/{package}/{version}/{ref}.zip
// ---------------------------------------------------------------------------

async fn download_archive(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, vendor, package, version, reference)): Path<(
        String,
        String,
        String,
        String,
        String,
    )>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_composer_repo(&state.db, &repo_key).await?;
    let full_name = format!("{}/{}", vendor, package);

    // Strip .zip extension from reference if present
    let reference = reference.trim_end_matches(".zip");
    // #4365 item 3 (#4105): on a proxying repository these segments name the
    // upstream metadata document and the dist the gate fetches and caches.
    let proxied =
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual;
    proxy_helpers::reject_ambiguous_client_segments(
        proxied,
        &[&vendor, &package, &version, reference],
    )?;
    // #6767: on a proxying repository the reference names the proxy-cache
    // key the archive is pinned under.
    if proxied && !is_valid_dist_reference(reference) {
        return Err((StatusCode::BAD_REQUEST, "Invalid dist reference").into_response());
    }

    // Find the artifact by name, version, and sha256 reference
    let artifact = sqlx::query!(
        r#"
        SELECT id, path, name, size_bytes, checksum_sha256, storage_key
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND name = $2
          AND version = $3
          AND checksum_sha256 = $4
        LIMIT 1
        "#,
        repo.id,
        full_name,
        version,
        reference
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
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Archive not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    // #1652: the real dist archive lives on an off-registry host
                    // named only inside the `p2` metadata (a GitHub zipball, a
                    // CDN mirror, ...), NOT under packagist's own base — so the
                    // old synthesized `{upstream_url}/dist/...` path 404'd. Read
                    // the (warm-cached) metadata to recover the real dist URL,
                    // SSRF-check it, then stream+tee it into the proxy cache
                    // under a content-addressed key. #1608 Phase 4 streaming /
                    // #1609 single-flight semantics are preserved by reusing the
                    // shared streaming primitive.
                    let target = resolve_composer_remote_dist_target(
                        proxy,
                        repo.id,
                        &repo_key,
                        upstream_url,
                        &full_name,
                        &version,
                        reference,
                    )
                    .await?;
                    // #4105: scan-on-proxy routes the dist archive through the
                    // inline scan-and-block gate INSTEAD of the streaming path
                    // below, under the same cache key. Repositories that have
                    // not opted in keep the streaming path.
                    if let Some(policy) =
                        proxy_helpers::remote_scan_policy(&state.db, repo.id).await?
                    {
                        let dist = ComposerDistCoordinate {
                            full_name: &full_name,
                            package: &package,
                            version: &version,
                            reference,
                        };
                        return serve_scanned_composer_dist(
                            &state,
                            proxy,
                            (repo.id, &repo_key),
                            &target,
                            &dist,
                            policy,
                            None,
                            &ctx,
                        )
                        .await;
                    }
                    let response =
                        serve_remote_composer_dist(proxy, (repo.id, &repo_key), &target, &ctx)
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
                        &target.cache_path,
                        &ctx,
                    )
                    .await;
                    return Ok(response);
                }
            }
            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                // #4105: a member with scan-on-proxy on (stricter of virtual
                // and member policy) serves only through the inline gate,
                // fetching from the dist URL its own metadata names.
                // #4951: members that do not scan resolve that same real dist
                // URL instead of a synthesized one their upstream never served.
                if let Some(proxy) = state.proxy_service.as_deref() {
                    let dist = ComposerDistCoordinate {
                        full_name: &full_name,
                        package: &package,
                        version: &version,
                        reference,
                    };
                    if let Some(served) = serve_virtual_composer_dist(
                        &state,
                        auth.as_ref(),
                        proxy,
                        repo.id,
                        &dist,
                        &ctx,
                    )
                    .await?
                    {
                        return served;
                    }
                }
                let db = state.db.clone();
                let vname = full_name.clone();
                let vversion = version.clone();
                let upstream_path =
                    format!("dist/{}/{}/{}/{}.zip", vendor, package, version, reference);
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

                let filename = format!("{}-{}.zip", package, version);

                return proxy_helpers::stream_fetch_result(
                    result,
                    "application/zip",
                    Some(&filename),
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

    let filename = format!("{}-{}.zip", package, version);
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
        ComposerDist {
            full_name: &full_name,
            version: &version,
            expected_sha1: None,
            cached_sha256: None,
        },
    )
    .await?;

    // Record download
    crate::services::artifact_service::record_download(&state.db, artifact.id, &ctx).await;

    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/zip")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .header("X-Checksum-SHA256", &artifact.checksum_sha256)
            .body(Body::from_stream(stream))
            .unwrap(),
    ))
}

// ---------------------------------------------------------------------------
// Remote dist serve, checked against the upstream sha1 on a fill (#6767)
// ---------------------------------------------------------------------------

/// The SHA-256 of the archive the cache holds for `target` now, from its
/// sidecar alone (#6767). That entry was checked against the document it was
/// filled from and is served as it is, even after an upstream that builds
/// archives on request publishes another sha1 for the same reference.
async fn composer_cached_sha256(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_key: &str,
    target: &ComposerRemoteDistTarget,
) -> Option<String> {
    target.expected_sha1.as_ref()?;
    proxy
        .fresh_cache_validator(repo_key, &target.cache_path)
        .await
}

/// Serve one dist archive of a Remote that does not scan: a cached reference
/// as it is, a fill only once it matches the sha1 of the document its URL was
/// read from (#6767), so neither the client nor the cache ever gets an
/// archive the upstream did not vouch for. A mismatch is a `502` and is not
/// cached.
async fn serve_remote_composer_dist(
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key): (uuid::Uuid, &str),
    target: &ComposerRemoteDistTarget,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let Some(sha1) = target.expected_sha1.as_deref() else {
        let result = proxy_helpers::proxy_fetch_streaming_with_cache_key(
            proxy,
            repo_id,
            repo_key,
            &target.fetch_base,
            &target.fetch_path,
            &target.cache_path,
            RepositoryFormat::Composer,
            ctx.is_head,
        )
        .await?;
        return proxy_helpers::stream_fetch_result(result, "application/zip", None);
    };
    // A cached reference is served as it is, by the SHA-256 its sidecar
    // recorded; anything fetched, including a refill of an entry that went
    // away in between, has to match the sha1.
    let cached = composer_cached_sha256(proxy, repo_key, target).await;
    let result = proxy_helpers::proxy_fetch_streaming_with_cache_key_sha1(
        proxy,
        repo_id,
        repo_key,
        &target.fetch_base,
        &target.fetch_path,
        &target.cache_path,
        sha1,
        cached.as_deref(),
        RepositoryFormat::Composer,
        ctx.is_head,
    )
    .await?;
    proxy_helpers::stream_fetch_result(result, "application/zip", None)
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for dist archives (#4105, on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// The `{vendor}/{package}` `{version}` one dist request asks for, as the
/// route named it.
struct ComposerDistCoordinate<'a> {
    full_name: &'a str,
    package: &'a str,
    version: &'a str,
    reference: &'a str,
}

impl ComposerDistCoordinate<'_> {
    /// The file name the gate names the scan, the block body and the 423
    /// after, and the Virtual arm's attachment name.
    fn filename(&self) -> String {
        format!("{}-{}.zip", self.package, self.version)
    }
}

/// The canonical `(cache_key, scannable)` decision for a proxied dist
/// archive (#4365 item 1): every file on the dist route is a package, cached
/// under the content-addressed key [`composer_dist_cache_path`] derives.
fn composer_dist_serve_key(cache_path: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(cache_path)
}

/// The Composer half of the generic gate: a dist archive must be the
/// package the request names (#4105), and a fill must match the sha1 its
/// upstream published (#6767).
struct ComposerDist<'a> {
    full_name: &'a str,
    version: &'a str,
    /// The sha1 the dist URL's document published (#6767).
    expected_sha1: Option<String>,
    /// The SHA-256 of the entry already cached for it, when one was.
    cached_sha256: Option<String>,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for ComposerDist<'_> {
    const LABEL: &'static str = "composer dist";
    const CONTENT_TYPE: &'static str = "application/zip";

    fn requested(&self) -> String {
        format!("{} {}", self.full_name, self.version)
    }

    fn identity(
        &self,
        _filename: &str,
        bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        composer_dist_identity(self.full_name, self.version, bytes)
    }

    fn expected_sha1(&self) -> Option<&str> {
        self.expected_sha1.as_deref()
    }

    fn cached_sha256(&self) -> Option<&str> {
        self.cached_sha256.as_deref()
    }
}

/// What a dist archive says about itself (#4105): its package's own
/// `composer.json`, at the archive root or under the single top-level
/// directory a VCS zipball wraps it in, must name the requested package, and
/// a `version` it declares (most do not) must be the requested one. A
/// nested `composer.json` (a vendored or test fixture package) is never
/// consulted. An archive that agrees is pinned as the requested package and
/// version (#4952), so the scanner grades that version itself as well as a
/// bundled `composer.lock` or a vendored package.
fn composer_dist_identity(
    full_name: &str,
    version: &str,
    bytes: &Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{
        read_zip_entry, zip_entry_names, ArchiveIdentity,
    };
    let Some(names) = zip_entry_names(bytes) else {
        return ArchiveIdentity::Unreadable("not a readable zip".to_string());
    };
    let manifest = names.iter().find(|n| *n == "composer.json").or_else(|| {
        let top = names.first()?.split('/').next()?;
        let wrapped = names
            .iter()
            .all(|n| n.split('/').next() == Some(top) && n.len() > top.len());
        let entry = format!("{top}/composer.json");
        wrapped
            .then(|| names.iter().find(|n| **n == entry))
            .flatten()
    });
    let Some(manifest) = manifest else {
        return ArchiveIdentity::Unreadable("no top-level composer.json".to_string());
    };
    let body = match read_zip_entry(bytes, manifest) {
        Ok(Some(body)) => body,
        Ok(None) => return ArchiveIdentity::Unreadable("composer.json unreadable".to_string()),
        Err(e) => return ArchiveIdentity::Unreadable(e),
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return ArchiveIdentity::Unreadable("composer.json is not JSON".to_string());
    };
    let Some(declared) = doc.get("name").and_then(|n| n.as_str()) else {
        return ArchiveIdentity::Unreadable("composer.json names no package".to_string());
    };
    if !declared.eq_ignore_ascii_case(full_name) {
        return ArchiveIdentity::Disagrees(format!("composer.json names {declared}"));
    }
    let bare = |v: &str| v.trim().trim_start_matches(['v', 'V']).to_string();
    match doc.get("version").and_then(|v| v.as_str()) {
        Some(declared) if bare(declared) != bare(version) => {
            ArchiveIdentity::Disagrees(format!("composer.json declares version {declared}"))
        }
        _ => ArchiveIdentity::coordinate_pinned(
            crate::services::scanner_service::ComponentEcosystem::Composer,
            full_name,
            version,
        ),
    }
}

/// Inline scan-and-block for one dist archive from one Remote repository
/// (#4105), fetched from the dist URL the repository's own metadata names.
#[allow(clippy::too_many_arguments)]
async fn serve_scanned_composer_dist(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key): (uuid::Uuid, &str),
    target: &ComposerRemoteDistTarget,
    dist: &ComposerDistCoordinate<'_>,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    disposition: Option<&str>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let serve_key = composer_dist_serve_key(&target.cache_path);
    let filename = dist.filename();
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: &target.fetch_base,
        format: RepositoryFormat::Composer,
        source_path: &target.fetch_path,
        cache_path: &serve_key.cache_key,
        filename: &filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: ComposerDist {
            full_name: dist.full_name,
            version: dist.version,
            expected_sha1: target.expected_sha1.clone(),
            cached_sha256: composer_cached_sha256(proxy, repo_key, target).await,
        },
        disposition,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The real upstream dist URL of a Remote member, resolved from that member's
/// own metadata, keyed by member id, and the sha1 that metadata publishes for
/// it, which a fill from that member must match (#6767).
///
/// A Composer dist URL cannot be synthesized from the member's upstream base:
/// Packagist-style upstreams advertise the archive on a different host (a
/// GitHub zipball, a CDN mirror, ...) in their `p2` document. The virtual walk
/// must therefore fetch each Remote member's metadata to learn where its bytes
/// actually live (#4951). Members whose metadata does not name the requested
/// reference/version are omitted and simply miss.
async fn composer_virtual_member_dist_urls(
    proxy: &crate::services::proxy_service::ProxyService,
    members: &[crate::models::repository::Repository],
    dist: &ComposerDistCoordinate<'_>,
) -> ComposerVirtualDistTargets {
    let mut targets = ComposerVirtualDistTargets::default();
    let mut cache_paths = std::collections::BTreeSet::new();
    let remotes: Vec<_> = members
        .iter()
        .filter(|m| m.repo_type == RepositoryType::Remote && m.upstream_url.is_some())
        .collect();
    for batch in remotes.chunks(proxy_helpers::MAX_VIRTUAL_FANOUT) {
        let lookups = batch.iter().map(|member| async move {
            let upstream_url = member.upstream_url.as_deref().unwrap_or_default();
            let target = resolve_composer_remote_dist_target(
                proxy,
                member.id,
                &member.key,
                upstream_url,
                dist.full_name,
                dist.version,
                dist.reference,
            )
            .await;
            (member.id, target)
        });
        for (member_id, target) in futures::future::join_all(lookups).await {
            match target {
                Ok(target) => {
                    targets.urls.insert(member_id, target.fetch_path);
                    if let Some(sha1) = target.expected_sha1 {
                        targets.sha1.insert(member_id, sha1);
                    }
                    cache_paths.insert(target.cache_path);
                }
                Err(resp) if proxy_helpers::is_member_unavailable_response(&resp) => {
                    targets.unavailable.insert(member_id);
                }
                Err(_) => {}
            }
        }
    }
    // The key each member's own Remote route keeps the archive under, when
    // they agree, so a member serves the same bytes whichever route filled
    // it. Otherwise the revalidating key of the requested reference, which no
    // unchecked fill can pin (#6767).
    targets.cache_path = match cache_paths.len() {
        1 => cache_paths.pop_first(),
        _ => None,
    };
    targets
}

/// What [`composer_virtual_member_dist_urls`] resolved for the Remote members
/// of a Virtual dist walk (#4951, #6767).
#[derive(Default)]
struct ComposerVirtualDistTargets {
    /// The real dist URL each member's metadata names.
    urls: std::collections::HashMap<uuid::Uuid, String>,
    /// The sha1 that metadata published, when it did.
    sha1: std::collections::HashMap<uuid::Uuid, String>,
    /// Members whose metadata could not be read (an upstream outage).
    unavailable: std::collections::HashSet<uuid::Uuid>,
    /// The cache key every resolved member's Remote route uses, if one.
    cache_path: Option<String>,
}

/// The Virtual dist walk (#4105, #4951).
///
/// Scanning Remote members resolve their dist URL from their own metadata and
/// serve through the inline gate under their own id; runs of members that do
/// not scan go through the shared resolver with each Remote member's real
/// upstream dist URL (rather than a synthesized path no Packagist-style
/// upstream serves). When no member scans this falls back to the same
/// resolver over the whole authorized member list.
async fn serve_virtual_composer_dist(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    proxy: &crate::services::proxy_service::ProxyService,
    virtual_id: uuid::Uuid,
    dist: &ComposerDistCoordinate<'_>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, virtual_id).await?;
    let filename = dist.filename();
    let targets = composer_virtual_member_dist_urls(proxy, &members, dist).await;
    let upstream_path = targets.cache_path.clone().unwrap_or_else(|| {
        composer_dist_cache_path(dist.full_name, dist.version, dist.reference, false)
    });
    let verified = proxy_helpers::VerifiedMemberFetch {
        sha1: &targets.sha1,
        unavailable: &targets.unavailable,
    };
    let (name, version) = (dist.full_name, dist.version);
    let local_fetch = |member_id: uuid::Uuid, location: crate::storage::StorageLocation| async move {
        proxy_helpers::local_fetch_by_name_version(
            &state.db, state, member_id, &location, name, version,
        )
        .await
    };
    let runs = crate::api::handlers::proxy_scan_archive::UnscannedArchiveRuns {
        proxy,
        path: &upstream_path,
        member_fetch_urls: &targets.urls,
        verified: Some(&verified),
        local_fetch: &local_fetch,
        default_content_type: "application/zip",
        disposition: Some(&filename),
        ctx,
        report_refusals: false,
    };
    let filename = &filename;
    let scanned = |member: crate::models::repository::Repository, policy| async move {
        let upstream_url = member.upstream_url.clone().unwrap_or_default();
        let target = resolve_composer_remote_dist_target(
            proxy,
            member.id,
            &member.key,
            &upstream_url,
            dist.full_name,
            dist.version,
            dist.reference,
        )
        .await?;
        serve_scanned_composer_dist(
            state,
            proxy,
            (member.id, &member.key),
            &target,
            dist,
            policy,
            Some(filename),
            ctx,
        )
        .await
    };
    // The walk borrows the member list it is given, so the no-scanning
    // fallback below can still resolve over all of them.
    if let Some(served) = crate::api::handlers::proxy_scan_archive::walk_scanned_archive_members(
        state,
        virtual_id,
        members.clone(),
        runs,
        scanned,
    )
    .await
    {
        return Ok(Some(served));
    }

    // #5810: no member scans; the virtual's member-fallback policy.
    let fallback = proxy_helpers::virtual_member_fallback(&state.db, virtual_id).await;
    let result = proxy_helpers::resolve_virtual_download_from_members_with_verified_fetch_urls(
        members,
        fallback,
        Some(proxy),
        &upstream_path,
        &targets.urls,
        &verified,
        Some(ctx),
        &local_fetch,
    )
    .await?;
    Ok(Some(proxy_helpers::stream_fetch_result(
        result,
        "application/zip",
        Some(filename),
    )))
}

// ---------------------------------------------------------------------------
// GET /composer/{repo_key}/search.json?q=query - Search packages
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct SearchQuery {
    q: Option<String>,
    #[serde(rename = "type")]
    package_type: Option<String>,
    per_page: Option<i64>,
    page: Option<i64>,
}

/// Build the `next` pagination URL for the search response, preserving the
/// active `per_page` and `type` query parameters so paginated, filtered
/// searches keep working past page 1 (#1781).
///
/// `per_page` is the *raw* request value (`None` when the client did not send
/// one); we only append it when explicitly provided so default-page links stay
/// clean. `query_str` and `type_filter` are percent-encoded (#6285).
fn build_search_next_url(
    repo_key: &str,
    query_str: &str,
    page: i64,
    per_page: Option<i64>,
    type_filter: Option<&str>,
) -> String {
    let per_page_param = match per_page {
        Some(pp) => format!("&per_page={}", pp),
        None => String::new(),
    };
    let type_param = match type_filter {
        Some(t) => format!("&type={}", urlencoding::encode(t)),
        None => String::new(),
    };
    format!(
        "/composer/{}/search.json?q={}&page={}{}{}",
        repo_key,
        urlencoding::encode(query_str),
        page + 1,
        per_page_param,
        type_param,
    )
}

/// The normalised parameters of one search request.
struct SearchParams<'a> {
    query: &'a str,
    type_filter: Option<&'a str>,
    per_page: i64,
    page: i64,
}

/// One page of search hits over a set of hosted repositories (#6285).
#[derive(Debug, Default)]
struct SearchPage {
    results: Vec<serde_json::Value>,
    total: i64,
    has_next: bool,
}

/// One search hit in the wire shape, its `url` pointing at the p2 metadata of
/// the repository the client asked (the Virtual for a member's hit).
fn search_hit(repo_key: &str, name: &str, description: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "description": description,
        "url": format!("/composer/{}/p2/{}.json", repo_key, name),
    })
}

/// Search the hosted rows of `repo_ids`, one hit per package name. When a name
/// is in several repositories the hit (and its description) comes from the
/// first of `repo_ids` holding it, so a Virtual passes its members in priority
/// order (#6285).
async fn search_hosted(
    db: &PgPool,
    repo_ids: &[uuid::Uuid],
    url_repo_key: &str,
    params: &SearchParams<'_>,
) -> Result<SearchPage, Response> {
    if repo_ids.is_empty() {
        return Ok(SearchPage::default());
    }
    // #3557: the free-text term is a literal substring, so `%`/`_`/`\` in it
    // must match themselves; escaped here and matched under `ESCAPE '\'`.
    let search_pattern = format!("%{}%", super::escape_like_literal(params.query));
    let offset = (params.page - 1) * params.per_page;

    let refused = crate::services::quarantine_service::held_listing_ids(db, repo_ids, None)
        .await
        .map_err(IntoResponse::into_response)?;

    // The `type` filter is applied in SQL (against the composer metadata) so
    // that pagination LIMIT/OFFSET and the total count both see the same
    // filtered row set (#1781). `$3::text IS NULL` short-circuits the
    // predicate when no type is requested.
    let rows: Vec<(String, Option<serde_json::Value>)> = sqlx::query_as(
        r#"
        SELECT DISTINCT ON (a.name) a.name, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1)
          AND a.is_deleted = false
          AND a.id <> ALL($6)
          AND a.name ILIKE $2 ESCAPE '\'
          AND ($3::text IS NULL OR am.metadata #>> '{composer,type}' = $3)
        ORDER BY a.name, array_position($1, a.repository_id), a.created_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(repo_ids)
    .bind(&search_pattern)
    .bind(params.type_filter)
    .bind(params.per_page)
    .bind(offset)
    .bind(&refused)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Count total results for pagination — must honor the same `type`
    // predicate as the page query (#1781).
    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(DISTINCT a.name)
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1)
          AND a.is_deleted = false
          AND a.id <> ALL($4)
          AND a.name ILIKE $2 ESCAPE '\'
          AND ($3::text IS NULL OR am.metadata #>> '{composer,type}' = $3)
        "#,
    )
    .bind(repo_ids)
    .bind(&search_pattern)
    .bind(params.type_filter)
    .bind(&refused)
    .fetch_one(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let results = rows
        .iter()
        .map(|(name, metadata)| {
            let description = metadata
                .as_ref()
                .and_then(|m| m.pointer("/composer/description"))
                .and_then(|d| d.as_str())
                .unwrap_or("");
            search_hit(url_repo_key, name, description)
        })
        .collect();
    let total_pages = ((total as f64) / (params.per_page as f64)).ceil() as i64;
    Ok(SearchPage {
        results,
        total,
        has_next: params.page < total_pages,
    })
}

/// Merge source pages in priority order (#6332): the first source naming a
/// package keeps it, and there is a next page while any source has one. Every
/// source is asked for the same page, so each of its hits shows up on some
/// page. `total` counts hits that can be returned: each source's total, less
/// the hits of this page another source already named. It stays an upper
/// bound across pages (a name two sources share on a page not fetched is
/// counted twice), never a count of hits this answer dropped.
fn merge_search_pages(pages: Vec<SearchPage>) -> SearchPage {
    let mut seen = std::collections::HashSet::new();
    let mut merged = SearchPage::default();
    for page in pages {
        let offered = page.results.len() as i64;
        let mut kept = 0i64;
        merged.has_next |= page.has_next;
        for hit in page.results {
            let name = hit["name"].as_str().unwrap_or_default().to_string();
            if seen.insert(name) {
                merged.results.push(hit);
                kept += 1;
            }
        }
        let total = page.total.saturating_sub(offered - kept).max(kept);
        merged.total = merged.total.saturating_add(total);
    }
    merged
}

/// What one search reads: hosted repositories, and the Remotes whose
/// upstream it may be forwarded to (#6332) before their opt-in is checked.
struct SearchSources {
    hosted: Vec<uuid::Uuid>,
    remotes: Vec<RepoInfo>,
}

/// The repositories a search reads. A Virtual stores nothing itself, so it
/// searches its Local and Staging members, walked as `packages.json` walks
/// them: only members this caller may read (#3323), in priority order
/// (#6285). A Remote searches its own cached rows. Remotes, direct or
/// member, are upstream candidates; only those opted in are forwarded to.
async fn search_sources(
    db: &PgPool,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
) -> Result<SearchSources, Response> {
    if repo.repo_type != RepositoryType::Virtual {
        let remotes = if repo.repo_type == RepositoryType::Remote {
            vec![repo.clone()]
        } else {
            Vec::new()
        };
        return Ok(SearchSources {
            hosted: vec![repo.id],
            remotes,
        });
    }
    let members = proxy_helpers::authorized_virtual_members(db, auth, repo.id).await?;
    Ok(SearchSources {
        hosted: members
            .iter()
            .filter(|m| m.repo_type.is_hosted())
            .map(|m| m.id)
            .collect(),
        remotes: members
            .iter()
            .filter(|m| m.repo_type == RepositoryType::Remote)
            .map(proxy_helpers::repo_info_from_member)
            .collect(),
    })
}

/// The opted-in Remotes' upstream pages for `params` (#6332), curated, and
/// the keys of those that were unavailable.
async fn search_upstreams(
    state: &SharedState,
    repo: &RepoInfo,
    url_repo_key: &str,
    remotes: Vec<RepoInfo>,
    params: &SearchParams<'_>,
) -> (Vec<SearchPage>, Vec<String>) {
    use super::composer_upstream_search as up;
    let Some(proxy) = state.proxy_service.as_deref() else {
        return (Vec::new(), Vec::new());
    };
    let remotes = up::forwarding_remotes(&state.db, remotes).await;
    if remotes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let req = up::SearchRequest {
        query: params.query,
        type_filter: params.type_filter,
        per_page: params.per_page,
        page: params.page,
    };
    let outcomes = futures::future::join_all(
        remotes
            .iter()
            .map(|remote| up::search_remote(&state.db, proxy, remote, &req)),
    )
    .await;
    let mut pages = Vec::new();
    let mut unavailable = Vec::new();
    for (remote, outcome) in remotes.iter().zip(outcomes) {
        match outcome {
            up::Outcome::Page(page) => {
                let mut targets = vec![remote];
                if repo.id != remote.id {
                    targets.push(repo);
                }
                let hits = up::curated(&state.db, &targets, &page).await;
                // Curated-out hits are not returned, so they are not counted.
                let dropped = (page.hits.len() - hits.len()) as i64;
                pages.push(SearchPage {
                    results: hits
                        .iter()
                        .map(|h| search_hit(url_repo_key, &h.name, &h.description))
                        .collect(),
                    total: page.total.saturating_sub(dropped).max(hits.len() as i64),
                    has_next: page.has_next,
                });
            }
            up::Outcome::Miss => {}
            up::Outcome::Unavailable => unavailable.push(remote.key.clone()),
        }
    }
    (pages, unavailable)
}

async fn search(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    Query(params): Query<SearchQuery>,
) -> Result<Response, Response> {
    let repo = resolve_composer_repo(&state.db, &repo_key).await?;

    let query_str = params.q.clone().unwrap_or_default();
    let type_filter = params.package_type.as_deref();
    let search_params = SearchParams {
        query: &query_str,
        type_filter,
        per_page: params.per_page.unwrap_or(15).clamp(1, 100),
        page: params.page.unwrap_or(1).max(1),
    };

    let sources = search_sources(&state.db, auth.as_ref(), &repo).await?;
    // Hosted hits first, then each forwarding Remote's in priority order.
    let mut pages =
        vec![search_hosted(&state.db, &sources.hosted, &repo_key, &search_params).await?];
    let (upstream_pages, unavailable) =
        search_upstreams(&state, &repo, &repo_key, sources.remotes, &search_params).await;
    pages.extend(upstream_pages);
    let page = merge_search_pages(pages);

    // #5495: a Virtual whose search returns nothing while a forwarded member
    // was down cannot say "no such package"; the client retries instead. The
    // test is on what is returned, so hits curation removed do not hide it. A
    // Remote asked directly, or a Virtual with hits, fails soft.
    if repo.repo_type == RepositoryType::Virtual
        && !unavailable.is_empty()
        && page.results.is_empty()
    {
        return Err(super::composer_upstream_search::nothing_found_while_unavailable());
    }

    let mut response = serde_json::json!({
        "results": page.results,
        "total": page.total,
    });

    if page.has_next {
        response["next"] = serde_json::Value::String(build_search_next_url(
            &repo_key,
            &query_str,
            search_params.page,
            // The clamped size, and only when the client sent one.
            params.per_page.map(|_| search_params.per_page),
            type_filter,
        ));
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json");
    if !unavailable.is_empty() {
        // The upstreams this answer is missing, as the partial merges name them.
        builder = builder.header(proxy_helpers::PARTIAL_MEMBERS_HEADER, unavailable.join(","));
    }
    Ok(builder
        .body(Body::from(serde_json::to_string(&response).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// PUT/POST /composer/{repo_key}/api/packages - Upload/register package
// ---------------------------------------------------------------------------

async fn upload(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // Authenticate
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "composer", "write:artifacts")?.user_id;
    let repo = resolve_composer_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    // The body should be a zip archive containing composer.json
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Empty request body").into_response());
    }

    // Parse composer.json from the archive to extract metadata
    // #2561: permit-scoped decode; on saturation it waits briefly
    // for a slot, then sheds 503 (#6230).
    let composer_json = crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
        ComposerHandler::parse_composer_json(&body)
    })
    .await
    .map_err(|e| e.into_response())?
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Failed to parse composer.json from archive: {}", e),
        )
            .into_response()
    })?;

    // Validate package name has vendor/package format
    let full_name = &composer_json.name;
    if !full_name.contains('/') {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Invalid package name '{}': must be in vendor/package format",
                full_name
            ),
        )
            .into_response());
    }

    let version = composer_json
        .version
        .as_deref()
        .unwrap_or("dev-main")
        .to_string();

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let sha256 = format!("{:x}", hasher.finalize());

    // Build artifact path
    let artifact_path = format!("{}/{}/{}.zip", full_name, version, sha256);

    // GHSA-vcq6-8hxw-4q67: the composer.json name/version are spliced into
    // the path verbatim; reject traversal at ingest.
    crate::services::upload_service::validate_artifact_path(&artifact_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    // Check for duplicate
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND name = $2 AND version = $3 AND is_deleted = false",
        repo.id,
        full_name,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        crate::api::handlers::db_err(e)
    })?;

    if existing.is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("Version {} of {} already exists", version, full_name),
        )
            .into_response());
    }

    // GHSA-2f3m-rx6c-qp6f: the sha256 is in the path, so other bytes of a
    // trashed version land at another path, out of the path-keyed check's
    // reach, and the client resolves `v1.0` and `1.0.0` to one release.
    super::refuse_version_at_other_path(
        &state.db,
        repo.id,
        (full_name, &version, &artifact_path),
        super::VersionIdentity::Composer,
        || {
            (
                StatusCode::CONFLICT,
                format!("Version {} of {} already exists", version, full_name),
            )
                .into_response()
        },
    )
    .await?;

    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        body.len() as i64,
    )
    .await?;

    super::cleanup_soft_deleted_artifact_checked(
        &state.db,
        &crate::models::repository::RepositoryFormat::Composer,
        repo.id,
        &artifact_path,
        &sha256,
    )
    .await
    .map_err(|e| e.into_response())?;
    // Store the archive.
    // Repo-scoped on a shared cloud namespace (#5662), so two repositories
    // holding the same package version do not collide on one key; reads go
    // through the row's storage_key, so legacy flat-key rows keep serving.
    let storage_key = crate::storage::StorageKeyScheme::from_env().write_key(
        &repo.storage_backend,
        "composer",
        repo.id,
        &format!("{}/{}/{}.zip", full_name, version, sha256),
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
        full_name,
        version,
        size_bytes,
        sha256,
        "application/zip",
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
    let composer_metadata = serde_json::json!({
        "name": full_name,
        "version": version,
        "composer": serde_json::to_value(&composer_json).unwrap_or_default(),
    });

    let _ = sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'composer', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        composer_metadata,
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

    // Populate packages / package_versions tables (best-effort).
    //
    // #1341: the WebUI Packages tab reads the `packages` table, not
    // `artifacts`. Every other artifact-publishing handler (npm, pypi,
    // nuget) calls PackageService after the artifact insert; the Composer
    // handler did not, so a successfully uploaded Composer package was
    // stored and served over the Composer wire protocol but never appeared
    // in the WebUI. Mirror the npm/pypi pattern here. The call is
    // fire-and-forget so a packages-table failure never blocks the upload.
    crate::services::package_service::register_published_package_with_metadata(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        full_name,
        &version,
        size_bytes,
        &sha256,
        composer_json.description.as_deref(),
        Some(serde_json::json!({ "format": "composer" })),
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
        "Composer upload: {} {} to repo {}",
        full_name, version, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_string(&serde_json::json!({
                "status": "ok",
                "package": full_name,
                "version": version,
                "sha256": sha256,
            }))
            .unwrap(),
        ))
        .unwrap())
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {

    #[test]
    fn test_upload_artifact_path_traversal_rejected() {
        // GHSA-vcq6-8hxw-4q67: composer.json name (only required to contain
        // `/`) and version were spliced into the artifact path verbatim.
        // upload now routes the composed path through validate_artifact_path.
        let sha = "a".repeat(64);
        for (name, version) in [
            ("../evil/pkg", "1.0.0"),
            ("vendor/pkg", "1.0/../../x"),
            ("vendor/%2e%2e", "1.0.0"),
        ] {
            let path = format!("{}/{}/{}.zip", name, version, sha);
            assert!(
                crate::services::upload_service::validate_artifact_path(&path).is_err(),
                "composed path from {name:?}@{version:?} must be rejected"
            );
        }
        let ok = format!("{}/{}/{}.zip", "vendor/pkg", "1.0.0", sha);
        assert!(crate::services::upload_service::validate_artifact_path(&ok).is_ok());
    }

    /// #1652: a Remote composer repo must rewrite the upstream `dist.url` in the
    /// proxied `p2` metadata to our in-registry `/composer/{key}/dist/...` form
    /// so `composer install` fetches the archive back through us (and we can
    /// proxy-cache it). `reference`, `shasum` and `minified` are preserved.
    #[tokio::test]
    async fn test_remote_metadata_v2_rewrites_dist_url_1652() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        // Packagist-shaped p2 document whose dist.url points at an off-registry
        // host (a GitHub zipball) — the exact shape the old code proxied verbatim.
        let doc = serde_json::json!({
            "minified": "composer/2.0",
            "packages": {
                "monolog/monolog": [{
                    "name": "monolog/monolog",
                    "version": "2.0.0",
                    "dist": {
                        "type": "zip",
                        "url": "https://api.github.com/repos/Seldaek/monolog/zipball/abc123",
                        "reference": "abc123",
                        "shasum": "deadbeef"
                    }
                }]
            }
        });
        Mock::given(method("GET"))
            .and(path("/p2/monolog/monolog.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(doc.to_string()),
            )
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{key}/p2/monolog/monolog.json", key = fx.repo_key)),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 from remote metadata proxy, got {status}");
        }
        let served: serde_json::Value =
            serde_json::from_slice(&body).expect("served metadata must be JSON");
        let entry = &served["packages"]["monolog/monolog"][0];
        // #2370: the rewritten dist.url is now ABSOLUTE (RequestBaseUrl-prefixed;
        // the test request carries no Host header, so the base falls back to
        // http://localhost) so Composer clients that resolve a repo via a
        // remote/proxied `metadata-url` template still get a fetchable dist.
        let dist_url = entry["dist"]["url"].as_str().unwrap_or_default();
        let expected_suffix = format!(
            "/composer/{key}/dist/monolog/monolog/2.0.0/abc123.zip",
            key = fx.repo_key
        );
        let ok = dist_url.starts_with("http://localhost/")
            && dist_url.ends_with(&expected_suffix)
            && entry["dist"]["reference"] == serde_json::json!("abc123")
            && entry["dist"]["shasum"] == serde_json::json!("")
            && served["minified"] == serde_json::json!("composer/2.0");
        teardown().await;
        assert!(
            ok,
            "remote metadata dist.url must be rewritten in-registry with reference/minified preserved and shasum served empty (#6767), got: {}",
            serde_json::to_string(&served).unwrap()
        );
    }

    /// #1652: when the metadata resolves a dist to a loopback / link-local
    /// address, the download must be refused by the outbound SSRF guard and the
    /// upstream dist never contacted.
    #[tokio::test]
    async fn test_remote_dist_download_refuses_ssrf_1652() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        let doc = serde_json::json!({
            "minified": "composer/2.0",
            "packages": {
                "monolog/monolog": [{
                    "name": "monolog/monolog",
                    "version": "2.0.0",
                    "dist": {
                        "type": "zip",
                        "url": "http://169.254.169.254/latest/meta-data/",
                        "reference": "abc123",
                        "shasum": "deadbeef"
                    }
                }]
            }
        });
        Mock::given(method("GET"))
            .and(path("/p2/monolog/monolog.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(doc.to_string()),
            )
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, _body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/dist/monolog/monolog/2.0.0/abc123",
                key = fx.repo_key
            )),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        let refused = status.is_client_error();
        teardown().await;
        assert!(
            refused,
            "SSRF-blocked upstream dist URL must be refused with a 4xx, got {status}"
        );
    }

    /// #2693: a Remote composer repo whose upstream speaks only the v1
    /// protocol (root packages.json advertising `providers-url` +
    /// `provider-includes`, e.g. asset-packagist.org) must resolve package
    /// metadata by following the v1 provider chain instead of propagating the
    /// upstream's `p2/...` 404. The served document must still get the #1652
    /// in-registry dist.url rewrite, and the Composer 2 `~dev` variant of the
    /// same lookup must resolve through the same (bare-named) v1 document.
    #[tokio::test]
    async fn test_remote_metadata_v2_falls_back_to_v1_providers_2693() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        // v1-only upstream: no `metadata-url`, so every `p2/...` fetch 404s.
        Mock::given(method("GET"))
            .and(path("/p2/npm-asset/jquery.json"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/packages.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(
                    serde_json::json!({
                        "providers-url": "/p/%package%$%hash%.json",
                        "provider-includes": {
                            "p/provider-latest$%hash%.json": { "sha256": "aa11" }
                        }
                    })
                    .to_string(),
                ),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/p/provider-latest$aa11.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(
                    serde_json::json!({
                        "providers": {
                            "npm-asset/jquery": { "sha256": "bb22" }
                        }
                    })
                    .to_string(),
                ),
            )
            .mount(&server)
            .await;
        // The v1 per-package document: version map keyed by version string,
        // both stability tiers in one file (the v1 wire shape).
        Mock::given(method("GET"))
            .and(path("/p/npm-asset/jquery$bb22.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(
                    serde_json::json!({
                        "packages": {
                            "npm-asset/jquery": {
                                "3.7.1": {
                                    "name": "npm-asset/jquery",
                                    "version": "3.7.1",
                                    "dist": {
                                        "type": "zip",
                                        "url": "https://cdn.example.org/jquery-3.7.1.zip",
                                        "reference": "cc33"
                                    }
                                }
                            }
                        }
                    })
                    .to_string(),
                ),
            )
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state.clone());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/p2/npm-asset/jquery.json",
                key = fx.repo_key
            )),
        )
        .await;

        // Composer 2 also asks for the `~dev` split; the v1 chain resolves it
        // from the same bare-named provider entry.
        let app_dev = tdh::router_anon(super::router(), state);
        let (dev_status, _dev_body) = tdh::send(
            app_dev,
            tdh::get(format!(
                "/{key}/p2/npm-asset/jquery~dev.json",
                key = fx.repo_key
            )),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 via v1 provider fallback, got {status}");
        }
        let served: serde_json::Value =
            serde_json::from_slice(&body).expect("served metadata must be JSON");
        let entry = &served["packages"]["npm-asset/jquery"]["3.7.1"];
        let dist_url = entry["dist"]["url"].as_str().unwrap_or_default();
        let expected_suffix = format!(
            "/composer/{key}/dist/npm-asset/jquery/3.7.1/cc33.zip",
            key = fx.repo_key
        );
        let ok = dist_url.starts_with("http://localhost/")
            && dist_url.ends_with(&expected_suffix)
            && entry["dist"]["reference"] == serde_json::json!("cc33")
            && dev_status == axum::http::StatusCode::OK;
        teardown().await;
        assert!(
            ok,
            "v1-provider metadata must be served with in-registry dist.url \
             (and the ~dev variant must resolve, got {dev_status}); served: {}",
            serde_json::to_string(&served).unwrap()
        );
    }

    /// #2693: an upstream advertising `provider-lazy-url` (no hashed provider
    /// indexes) resolves through direct template substitution.
    #[tokio::test]
    async fn test_remote_metadata_v1_lazy_url_fallback_2693() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/packages.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                serde_json::json!({ "provider-lazy-url": "/lazy/%package%.json" }).to_string(),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/lazy/acme/widget.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(
                    serde_json::json!({
                        "packages": {
                            "acme/widget": {
                                "1.0.0": { "name": "acme/widget", "version": "1.0.0" }
                            }
                        }
                    })
                    .to_string(),
                ),
            )
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{key}/p2/acme/widget.json", key = fx.repo_key)),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 via provider-lazy-url fallback, got {status}");
        }
        let served: serde_json::Value =
            serde_json::from_slice(&body).expect("served metadata must be JSON");
        let ok =
            served["packages"]["acme/widget"]["1.0.0"]["version"] == serde_json::json!("1.0.0");
        teardown().await;
        assert!(
            ok,
            "provider-lazy-url metadata must be served, got: {}",
            serde_json::to_string(&served).unwrap()
        );
    }

    /// #2693 guard: when the upstream DOES advertise the v2 `metadata-url`, a
    /// `p2/...` 404 is authoritative — no v1 walk, the 404 surfaces unchanged
    /// (identical behaviour to before the fix for packagist-style upstreams).
    #[tokio::test]
    async fn test_remote_metadata_v2_upstream_404_stays_404_2693() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/packages.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                serde_json::json!({ "metadata-url": "/p2/%package%.json" }).to_string(),
            ))
            .mount(&server)
            .await;
        // `p2/...` is unmatched -> wiremock's default 404, i.e. a genuine miss.

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, _body) = tdh::send(
            app,
            tdh::get(format!("/{key}/p2/acme/missing.json", key = fx.repo_key)),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        let not_found = status == axum::http::StatusCode::NOT_FOUND;
        teardown().await;
        assert!(not_found, "v2 upstream miss must stay a 404, got {status}");
    }
    use super::*;

    /// #5620: a virtual Composer metadata walk no member served answers the
    /// retryable 503 when a member could not answer, and the 404 otherwise.
    #[test]
    fn test_composer_walk_miss_5620() {
        let down = composer_walk_miss(true);
        assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(down.headers().contains_key(axum::http::header::RETRY_AFTER));
        assert_eq!(composer_walk_miss(false).status(), StatusCode::NOT_FOUND);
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
            storage_path: "/data/composer".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: Some("https://packagist.org".to_string()),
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
        assert_eq!(info.upstream_url, Some("https://packagist.org".to_string()));
    }

    // -----------------------------------------------------------------------
    // SearchQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_query_defaults() {
        let q: SearchQuery = serde_json::from_str(r#"{}"#).unwrap();
        assert!(q.q.is_none());
        assert!(q.package_type.is_none());
        assert!(q.per_page.is_none());
        assert!(q.page.is_none());
    }

    #[test]
    fn test_search_query_with_type() {
        let q: SearchQuery =
            serde_json::from_str(r#"{"q":"monolog","type":"library","per_page":30,"page":2}"#)
                .unwrap();
        assert_eq!(q.q, Some("monolog".to_string()));
        assert_eq!(q.package_type, Some("library".to_string()));
        assert_eq!(q.per_page, Some(30));
        assert_eq!(q.page, Some(2));
    }

    // -----------------------------------------------------------------------
    // Package name validation (vendor/package format)
    // -----------------------------------------------------------------------

    #[test]
    fn test_package_name_valid() {
        let name = "monolog/monolog";
        assert!(name.contains('/'));
    }

    #[test]
    fn test_package_name_invalid_no_slash() {
        let name = "no-vendor";
        assert!(!name.contains('/'));
    }

    // -----------------------------------------------------------------------
    // Composer v1 metadata package hash parsing
    // -----------------------------------------------------------------------

    #[test]
    fn test_v1_package_hash_parsing_with_hash() {
        let package_hash = "monolog$abc123.json";
        let raw = package_hash.trim_end_matches(".json");
        let package = raw.split('$').next().unwrap_or(raw);
        assert_eq!(package, "monolog");
    }

    #[test]
    fn test_v1_package_hash_parsing_without_hash() {
        let package_hash = "monolog.json";
        let raw = package_hash.trim_end_matches(".json");
        let package = raw.split('$').next().unwrap_or(raw);
        assert_eq!(package, "monolog");
    }

    #[test]
    fn test_v1_full_name_construction() {
        let vendor = "monolog";
        let package = "monolog";
        let full_name = format!("{}/{}", vendor, package);
        assert_eq!(full_name, "monolog/monolog");
    }

    // -----------------------------------------------------------------------
    // Composer v2 package file parsing
    // -----------------------------------------------------------------------

    #[test]
    fn test_v2_package_file_trim() {
        let package_file = "monolog.json";
        let package = package_file.trim_end_matches(".json");
        assert_eq!(package, "monolog");
    }

    // -----------------------------------------------------------------------
    // Artifact path and storage key generation
    // -----------------------------------------------------------------------

    #[test]
    fn test_composer_artifact_path() {
        let full_name = "vendor/package";
        let version = "1.2.3";
        let sha256 = "abc123def456";
        let artifact_path = format!("{}/{}/{}.zip", full_name, version, sha256);
        assert_eq!(artifact_path, "vendor/package/1.2.3/abc123def456.zip");
    }

    #[test]
    fn test_composer_storage_key() {
        let full_name = "monolog/monolog";
        let version = "3.0.0";
        let sha256 = "fedcba987654";
        let storage_key = format!("composer/{}/{}/{}.zip", full_name, version, sha256);
        assert_eq!(
            storage_key,
            "composer/monolog/monolog/3.0.0/fedcba987654.zip"
        );
    }

    // -----------------------------------------------------------------------
    // SHA256 checksum
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256() {
        let data = b"composer package";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let checksum = format!("{:x}", hasher.finalize());
        assert_eq!(checksum.len(), 64);
    }

    // -----------------------------------------------------------------------
    // Distribution URL formatting
    // -----------------------------------------------------------------------

    #[test]
    fn test_dist_url_format() {
        let repo_key = "php-repo";
        let name = "vendor/package";
        let version = "1.0.0";
        let sha256 = "abc123";
        let url = format!(
            "/composer/{}/dist/{}/{}/{}.zip",
            repo_key, name, version, sha256
        );
        assert_eq!(
            url,
            "/composer/php-repo/dist/vendor/package/1.0.0/abc123.zip"
        );
    }

    // -----------------------------------------------------------------------
    // Reference .zip strip
    // -----------------------------------------------------------------------

    #[test]
    fn test_reference_strip_zip() {
        let reference = "abc123def.zip";
        let stripped = reference.trim_end_matches(".zip");
        assert_eq!(stripped, "abc123def");
    }

    #[test]
    fn test_reference_no_zip() {
        let reference = "abc123def";
        let stripped = reference.trim_end_matches(".zip");
        assert_eq!(stripped, "abc123def");
    }

    // -----------------------------------------------------------------------
    // Metadata URL pattern
    // -----------------------------------------------------------------------

    #[test]
    fn test_metadata_url_pattern() {
        let repo_key = "composer-hosted";
        let metadata_url = format!("/composer/{}/p2/%package%.json", repo_key);
        assert_eq!(metadata_url, "/composer/composer-hosted/p2/%package%.json");
    }

    // -----------------------------------------------------------------------
    // Composer v1 provider discovery helpers (#2693)
    // -----------------------------------------------------------------------

    #[test]
    fn test_v1_template_path_substitution_2693() {
        // providers-url: both placeholders, leading slash normalized away.
        assert_eq!(
            v1_template_path(
                "/p/%package%$%hash%.json",
                Some("npm-asset/jquery"),
                Some("bb22")
            )
            .as_deref(),
            Some("p/npm-asset/jquery$bb22.json")
        );
        // provider-includes key: hash only, no leading slash.
        assert_eq!(
            v1_template_path("p/provider-latest$%hash%.json", None, Some("aa11")).as_deref(),
            Some("p/provider-latest$aa11.json")
        );
        // provider-lazy-url: package only.
        assert_eq!(
            v1_template_path("/lazy/%package%.json", Some("acme/widget"), None).as_deref(),
            Some("lazy/acme/widget.json")
        );
    }

    #[test]
    fn test_v1_template_path_rejects_unfilled_and_offhost_2693() {
        // A hashed template with no hash available must not produce a path.
        assert!(v1_template_path("/p/%package%$%hash%.json", Some("a/b"), None).is_none());
        // Absolute URLs are refused: discovery never leaves the configured upstream.
        assert!(v1_template_path(
            "https://evil.example/p/%package%.json",
            Some("a/b"),
            Some("h")
        )
        .is_none());
    }

    /// GHSA-pmhv-9r7x-w9rh: a placeholder inside the requested package name is
    /// never filled with the upstream hash; such a name gets no path at all.
    #[test]
    fn test_v1_template_path_does_not_expand_placeholders_in_the_package() {
        assert!(
            v1_template_path("/p/%package%$%hash%.json", Some("a/%hash%"), Some("bb22")).is_none()
        );
        assert!(v1_template_path("/lazy/%package%.json", Some("a/%package%"), None).is_none());
    }

    #[test]
    fn test_composer_v1_base_name_2693() {
        assert_eq!(
            composer_v1_base_name("npm-asset/jquery~dev"),
            "npm-asset/jquery"
        );
        assert_eq!(
            composer_v1_base_name("npm-asset/jquery"),
            "npm-asset/jquery"
        );
    }

    #[test]
    fn test_v1_provider_hash_2693() {
        let doc = serde_json::json!({
            "providers": { "npm-asset/jquery": { "sha256": "bb22" } }
        });
        assert_eq!(
            v1_provider_hash(&doc, "npm-asset/jquery").as_deref(),
            Some("bb22")
        );
        assert!(v1_provider_hash(&doc, "acme/missing").is_none());
        assert!(v1_provider_hash(&serde_json::json!({}), "npm-asset/jquery").is_none());
    }

    // -----------------------------------------------------------------------
    // Search pagination logic
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_pagination() {
        let per_page = 15i64;
        let page = 1i64;
        let offset = (page - 1) * per_page;
        assert_eq!(offset, 0);

        let total_count = 45i64;
        let total_pages = ((total_count as f64) / (per_page as f64)).ceil() as i64;
        assert_eq!(total_pages, 3);
        let has_next = page < total_pages;
        assert!(has_next);
    }

    #[test]
    fn test_search_per_page_clamping() {
        let per_page_input = 200i64;
        let per_page = per_page_input.min(100);
        assert_eq!(per_page, 100);
    }

    #[test]
    fn test_search_page_clamping() {
        let page_input = 0i64;
        let page = page_input.max(1);
        assert_eq!(page, 1);
    }

    // -----------------------------------------------------------------------
    // Default version handling
    // -----------------------------------------------------------------------

    #[test]
    fn test_default_version() {
        let resolved: &str = "dev-main";
        assert_eq!(resolved, "dev-main");
    }

    // -----------------------------------------------------------------------
    // merge_composer_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_merge_composer_metadata_all_keys() {
        let mut entry = serde_json::json!({"name": "vendor/pkg", "version": "1.0.0"});
        let metadata = serde_json::json!({
            "composer": {
                "description": "A PHP library",
                "type": "library",
                "license": "MIT",
                "require": {"php": ">=8.1"},
                "require-dev": {"phpunit/phpunit": "^10"},
                "autoload": {"psr-4": {"Vendor\\": "src/"}},
                "authors": [{"name": "Jane"}],
                "keywords": ["php", "library"],
                "homepage": "https://example.com"
            }
        });
        merge_composer_metadata(&mut entry, Some(&metadata));

        assert_eq!(entry["description"], "A PHP library");
        assert_eq!(entry["type"], "library");
        assert_eq!(entry["license"], "MIT");
        assert_eq!(entry["require"]["php"], ">=8.1");
        assert_eq!(entry["require-dev"]["phpunit/phpunit"], "^10");
        assert!(entry["autoload"]["psr-4"].is_object());
        assert_eq!(entry["authors"][0]["name"], "Jane");
        assert_eq!(entry["keywords"][0], "php");
        assert_eq!(entry["homepage"], "https://example.com");
    }

    #[test]
    fn test_merge_composer_metadata_no_composer_key() {
        let mut entry = serde_json::json!({"name": "vendor/pkg"});
        let metadata = serde_json::json!({"format": "composer"});
        merge_composer_metadata(&mut entry, Some(&metadata));
        assert!(entry.get("description").is_none());
    }

    #[test]
    fn test_merge_composer_metadata_none() {
        let mut entry = serde_json::json!({"name": "vendor/pkg"});
        merge_composer_metadata(&mut entry, None);
        assert!(entry.get("description").is_none());
    }

    #[test]
    fn test_merge_composer_metadata_partial_keys() {
        let mut entry = serde_json::json!({"name": "vendor/pkg"});
        let metadata = serde_json::json!({
            "composer": {
                "description": "Partial",
                "license": ["MIT", "Apache-2.0"]
            }
        });
        merge_composer_metadata(&mut entry, Some(&metadata));
        assert_eq!(entry["description"], "Partial");
        assert!(entry["license"].is_array());
        assert!(entry.get("type").is_none());
        assert!(entry.get("require").is_none());
    }

    #[test]
    fn test_merge_composer_metadata_does_not_overwrite_existing() {
        let mut entry = serde_json::json!({
            "name": "vendor/pkg",
            "description": "original"
        });
        let metadata = serde_json::json!({
            "composer": {
                "description": "from composer.json"
            }
        });
        merge_composer_metadata(&mut entry, Some(&metadata));
        assert_eq!(entry["description"], "from composer.json");
    }

    // -----------------------------------------------------------------------
    // build_version_entry
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_version_entry_basic() {
        let entry = build_version_entry(
            "https://ak.example.com",
            "php-hosted",
            "monolog/monolog",
            "3.0.0",
            "abc123def456",
            None,
        );
        assert_eq!(entry["name"], "monolog/monolog");
        assert_eq!(entry["version"], "3.0.0");
        assert_eq!(entry["dist"]["type"], "zip");
        assert_eq!(entry["dist"]["reference"], "abc123def456");
        // shasum must be EMPTY: Composer verifies a non-empty shasum with
        // sha1_file(), and our digest is a SHA-256 — a non-empty value fails
        // every install (#2361). Integrity rides on `reference`.
        assert_eq!(entry["dist"]["shasum"], "");
        let url = entry["dist"]["url"].as_str().unwrap();
        assert_eq!(
            url,
            "https://ak.example.com/composer/php-hosted/dist/monolog/monolog/3.0.0/abc123def456.zip"
        );
    }

    /// #2361: the `dist.url` a Local/hosted composer repo emits must be an
    /// ABSOLUTE URL (scheme + host + path). Composer's downloader does not
    /// resolve a root-relative dist.url against the repository URL — it
    /// treats it as a literal filesystem path and every install fails with
    /// "Failed to open stream: No such file or directory".
    #[test]
    fn test_build_version_entry_dist_url_absolute_2361() {
        let entry = build_version_entry(
            "https://registry.example.com:8443",
            "composer-local",
            "dev/helper-component",
            "3.1.0",
            "a7f0860669",
            None,
        );
        let url = entry["dist"]["url"].as_str().unwrap();
        assert!(
            url.starts_with("https://registry.example.com:8443/composer/"),
            "dist.url must carry scheme+host, got: {url}"
        );
        let parsed = url::Url::parse(url).expect("dist.url must be an absolute, parseable URL");
        assert_eq!(parsed.scheme(), "https");
        assert_eq!(parsed.host_str(), Some("registry.example.com"));
        assert_eq!(parsed.port(), Some(8443));
        assert_eq!(
            parsed.path(),
            "/composer/composer-local/dist/dev/helper-component/3.1.0/a7f0860669.zip"
        );
    }

    #[test]
    fn test_build_version_entry_with_metadata() {
        let metadata = serde_json::json!({
            "composer": {
                "description": "Sends logs to files, sockets, inboxes, and databases",
                "type": "library",
                "license": "MIT",
                "require": {"php": ">=8.1", "psr/log": "^3"}
            }
        });
        let entry = build_version_entry(
            "http://localhost",
            "repo",
            "monolog/monolog",
            "3.5.0",
            "fedcba",
            Some(&metadata),
        );
        assert_eq!(
            entry["description"],
            "Sends logs to files, sockets, inboxes, and databases"
        );
        assert_eq!(entry["type"], "library");
        assert_eq!(entry["license"], "MIT");
        assert_eq!(entry["require"]["php"], ">=8.1");
    }

    #[test]
    fn test_build_version_entry_dist_url_format() {
        let entry = build_version_entry(
            "http://localhost:8080",
            "my-repo",
            "laravel/framework",
            "11.0.0",
            "sha256hex",
            None,
        );
        let url = entry["dist"]["url"].as_str().unwrap();
        assert!(url.starts_with("http://localhost:8080/composer/my-repo/dist/"));
        assert!(url.ends_with("/sha256hex.zip"));
        assert!(url.contains("laravel/framework"));
        assert!(url.contains("11.0.0"));
    }

    // -----------------------------------------------------------------------
    // COMPOSER_RESERVED_ENTRY_KEYS
    // -----------------------------------------------------------------------

    #[test]
    fn test_composer_reserved_entry_keys() {
        // The builder-owned keys that a merged composer.json must never spoof.
        for k in ["name", "version", "dist", "source", "uid"] {
            assert!(
                COMPOSER_RESERVED_ENTRY_KEYS.contains(&k),
                "`{}` must be a reserved entry key",
                k
            );
        }
        // Real composer schema properties must NOT be reserved (they flow
        // through the merge).
        for k in ["bin", "extra", "scripts", "require", "type", "autoload"] {
            assert!(
                !COMPOSER_RESERVED_ENTRY_KEYS.contains(&k),
                "`{}` must NOT be reserved — it has to pass through",
                k
            );
        }
    }

    // #2846: every valid composer.json property (not just the old nine-key
    // allowlist) must survive into the served version entry. `bin` and `extra`
    // are the fields the reporter needed for composer-plugin installs.
    #[test]
    fn test_merge_composer_metadata_preserves_bin_and_extra() {
        let mut entry = serde_json::json!({"name": "vendor/pkg", "version": "1.0.0"});
        let metadata = serde_json::json!({
            "composer": {
                "type": "composer-plugin",
                "bin": ["bin/dummy"],
                "extra": {"class": "SNSConsulting\\DummyPackage\\Plugin"},
                "scripts": {"post-install-cmd": "echo hi"},
                "minimum-stability": "dev",
                "prefer-stable": true
            }
        });
        merge_composer_metadata(&mut entry, Some(&metadata));

        assert_eq!(entry["type"], "composer-plugin");
        assert_eq!(entry["bin"], serde_json::json!(["bin/dummy"]));
        assert_eq!(
            entry["extra"]["class"],
            "SNSConsulting\\DummyPackage\\Plugin"
        );
        assert_eq!(entry["scripts"]["post-install-cmd"], "echo hi");
        assert_eq!(entry["minimum-stability"], "dev");
        assert_eq!(entry["prefer-stable"], true);
    }

    // #2846: an uploaded composer.json must not be able to overwrite the
    // builder-owned identity/download keys via the merge.
    #[test]
    fn test_merge_composer_metadata_does_not_clobber_reserved_keys() {
        let mut entry = serde_json::json!({
            "name": "vendor/pkg",
            "version": "1.0.0",
            "dist": {"type": "zip", "url": "https://ak/real.zip", "reference": "abc"},
        });
        let metadata = serde_json::json!({
            "composer": {
                "name": "attacker/evil",
                "version": "9.9.9",
                "dist": {"type": "zip", "url": "https://evil/x.zip"},
                "source": {"url": "https://evil/src"},
                "uid": 1,
                "extra": {"class": "Legit\\Plugin"}
            }
        });
        merge_composer_metadata(&mut entry, Some(&metadata));

        // Reserved keys keep their builder-provided values.
        assert_eq!(entry["name"], "vendor/pkg");
        assert_eq!(entry["version"], "1.0.0");
        assert_eq!(entry["dist"]["url"], "https://ak/real.zip");
        assert!(entry.get("source").is_none());
        assert!(entry.get("uid").is_none());
        // Non-reserved property still flows through.
        assert_eq!(entry["extra"]["class"], "Legit\\Plugin");
    }

    // -----------------------------------------------------------------------
    // Search next page URL generation
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_next_page_url() {
        // Plain query, default per_page, no type filter: only q + page appear.
        let next_url = build_search_next_url("composer-hosted", "monolog", 2, None, None);
        assert_eq!(
            next_url,
            "/composer/composer-hosted/search.json?q=monolog&page=3"
        );
    }

    #[test]
    fn test_search_next_page_url_preserves_per_page() {
        // #1781: per_page must survive into the next link so paginated
        // searches keep the same page size.
        let next_url = build_search_next_url("repo", "", 1, Some(1), None);
        assert_eq!(next_url, "/composer/repo/search.json?q=&page=2&per_page=1");
    }

    #[test]
    fn test_search_next_page_url_preserves_type() {
        // #1781: a type-filtered search must keep the type on the next link,
        // otherwise page 2 silently widens to all packages.
        let next_url = build_search_next_url("repo", "", 1, None, Some("library"));
        assert_eq!(
            next_url,
            "/composer/repo/search.json?q=&page=2&type=library"
        );
    }

    #[test]
    fn test_search_next_page_url_preserves_per_page_and_type() {
        // Both active parameters appear together, per_page before type.
        let next_url = build_search_next_url("repo", "log", 2, Some(5), Some("composer-plugin"));
        assert_eq!(
            next_url,
            "/composer/repo/search.json?q=log&page=3&per_page=5&type=composer-plugin"
        );
    }

    // -----------------------------------------------------------------------
    // build_packages_index (#1781) — virtual repo packages.json aggregation
    // -----------------------------------------------------------------------

    fn index_rows() -> Vec<PackageIndexRow> {
        vec![
            PackageIndexRow {
                name: "testvendor/lib1".to_string(),
                version: Some("1.0.0".to_string()),
                checksum_sha256: "hash1".to_string(),
                metadata: Some(serde_json::json!({"composer": {"type": "library"}})),
            },
            PackageIndexRow {
                name: "testvendor/lib1".to_string(),
                version: Some("1.1.0".to_string()),
                checksum_sha256: "hash2".to_string(),
                metadata: None,
            },
            PackageIndexRow {
                name: "testvendor/myplugin".to_string(),
                version: Some("2.0.0".to_string()),
                checksum_sha256: "hash3".to_string(),
                metadata: Some(serde_json::json!({"composer": {"type": "composer-plugin"}})),
            },
        ]
    }

    #[test]
    fn test_build_packages_index_groups_versions_by_name() {
        let map = build_packages_index("http://localhost", "virt", &index_rows());
        assert_eq!(map.len(), 2, "two distinct package names");
        let lib1 = map["testvendor/lib1"].as_array().unwrap();
        assert_eq!(lib1.len(), 2, "lib1 has two versions");
        let plugin = map["testvendor/myplugin"].as_array().unwrap();
        assert_eq!(plugin.len(), 1);
        assert_eq!(plugin[0]["type"], "composer-plugin");
    }

    #[test]
    fn test_build_packages_index_dist_url_uses_repo_key() {
        // For a virtual repo the index is rendered under the virtual repo key
        // so dist downloads route back through us, not the member.
        let map = build_packages_index("https://ak.example.com", "vf-virt", &index_rows());
        let url = map["testvendor/myplugin"][0]["dist"]["url"]
            .as_str()
            .unwrap();
        assert_eq!(
            url,
            "https://ak.example.com/composer/vf-virt/dist/testvendor/myplugin/2.0.0/hash3.zip"
        );
    }

    #[test]
    fn test_build_packages_index_empty_rows_is_empty_map() {
        let map = build_packages_index("http://localhost", "virt", &[]);
        assert!(map.is_empty());
    }

    #[test]
    fn test_build_packages_index_null_version_falls_back_to_dev_main() {
        let rows = [PackageIndexRow {
            name: "vendor/pkg".to_string(),
            version: None,
            checksum_sha256: "h".to_string(),
            metadata: None,
        }];
        let map = build_packages_index("http://localhost", "r", &rows);
        assert_eq!(map["vendor/pkg"][0]["version"], "dev-main");
    }

    // -----------------------------------------------------------------------
    // Inline root-doc `uid` injection (#2250)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_packages_index_inline_entries_have_uid() {
        // Every inline ("partial") version object in the root packages.json must
        // carry an integer `uid`; its absence crashes `composer install`.
        let map = build_packages_index("http://localhost", "virt", &index_rows());
        for (name, versions) in &map {
            for entry in versions.as_array().unwrap() {
                let uid = entry["uid"].as_i64();
                assert!(
                    uid.is_some(),
                    "inline entry for {name} is missing an integer uid: {entry}"
                );
                assert!(uid.unwrap() >= 0, "uid must be non-negative for PHP");
            }
        }
    }

    #[test]
    fn test_build_packages_index_uid_stable_across_generations() {
        // The uid is derived purely from (name, version, checksum), so it must be
        // identical across two independent generations (Composer caches on it).
        let first = build_packages_index("http://localhost", "virt", &index_rows());
        let second = build_packages_index("http://localhost", "virt", &index_rows());

        let uid_of =
            |map: &serde_json::Map<String, serde_json::Value>, name: &str, version: &str| {
                map[name]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["version"] == version)
                    .unwrap()["uid"]
                    .as_i64()
                    .unwrap()
            };

        assert_eq!(
            uid_of(&first, "testvendor/lib1", "1.0.0"),
            uid_of(&second, "testvendor/lib1", "1.0.0"),
        );
        assert_eq!(
            uid_of(&first, "testvendor/myplugin", "2.0.0"),
            uid_of(&second, "testvendor/myplugin", "2.0.0"),
        );
    }

    #[test]
    fn test_build_packages_index_uid_unique_per_version() {
        // The 3 fixture rows are distinct versions → 3 distinct uids.
        let map = build_packages_index("http://localhost", "virt", &index_rows());
        let mut uids = std::collections::HashSet::new();
        for versions in map.values() {
            for entry in versions.as_array().unwrap() {
                uids.insert(entry["uid"].as_i64().unwrap());
            }
        }
        assert_eq!(uids.len(), 3, "each version must get a distinct uid");
    }

    #[test]
    fn test_composer_inline_uid_is_deterministic() {
        let a = composer_inline_uid("vendor/pkg", "1.0.0", "abc");
        let b = composer_inline_uid("vendor/pkg", "1.0.0", "abc");
        assert_eq!(a, b, "same inputs must produce the same uid");
        assert!(a >= 0, "uid must be non-negative for PHP");

        let different_version = composer_inline_uid("vendor/pkg", "2.0.0", "abc");
        assert_ne!(a, different_version, "different version must differ");
    }

    #[tokio::test]
    async fn test_metadata_v2_response_has_no_uid() {
        // Regression: the v2 `p2` (minified composer/2.0) output must stay
        // byte-identical and must NOT gain a `uid` — the fix is scoped to the
        // inline root-doc path only.
        let artifacts = vec![ComposerArtifactRow {
            version: Some("1.0.0".to_string()),
            checksum_sha256: "hashX".to_string(),
            metadata: None,
        }];
        let response =
            build_metadata_v2_response("http://localhost", "virt", "vendor/pkg", &artifacts);
        let json = body_json(response).await;
        assert_eq!(json["minified"], "composer/2.0");
        let entry = &json["packages"]["vendor/pkg"][0];
        assert!(
            entry.get("uid").is_none(),
            "v2 p2 output must not contain uid: {entry}"
        );
    }

    // -----------------------------------------------------------------------
    // merge_composer_metadata: JSON null fields are omitted (#1781)
    // -----------------------------------------------------------------------

    #[test]
    fn test_merge_composer_metadata_skips_json_null() {
        // Records stored before ComposerJson gained skip_serializing_if carry
        // explicit nulls for absent optional fields. Those must NOT leak into
        // the rendered version entry as `"field": null`.
        let mut entry = serde_json::json!({"name": "vendor/pkg", "version": "1.0.0"});
        let metadata = serde_json::json!({
            "composer": {
                "description": serde_json::Value::Null,
                "type": "library",
                "license": serde_json::Value::Null,
                "require": serde_json::Value::Null,
            }
        });
        merge_composer_metadata(&mut entry, Some(&metadata));
        assert_eq!(entry["type"], "library");
        assert!(
            entry.get("description").is_none(),
            "null description must be omitted, not serialized as null"
        );
        assert!(entry.get("license").is_none());
        assert!(entry.get("require").is_none());
    }

    #[test]
    fn test_search_total_pages_rounding() {
        let total_count = 1i64;
        let per_page = 15i64;
        let total_pages = ((total_count as f64) / (per_page as f64)).ceil() as i64;
        assert_eq!(total_pages, 1);
        let has_next = 1 < total_pages;
        assert!(!has_next);
    }

    #[test]
    fn test_search_total_pages_exact_division() {
        let total_count = 30i64;
        let per_page = 15i64;
        let total_pages = ((total_count as f64) / (per_page as f64)).ceil() as i64;
        assert_eq!(total_pages, 2);
    }

    // -----------------------------------------------------------------------
    // Search result JSON structure
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_result_json_structure() {
        let repo_key = "php-repo";
        let name = "vendor/package";
        let description = "A PHP package";
        let url = format!("/composer/{}/p2/{}.json", repo_key, name);
        let result = serde_json::json!({
            "name": name,
            "description": description,
            "url": url,
        });
        assert_eq!(result["name"], "vendor/package");
        assert_eq!(result["url"], "/composer/php-repo/p2/vendor/package.json");
    }

    // -----------------------------------------------------------------------
    // Download filename generation
    // -----------------------------------------------------------------------

    #[test]
    fn test_download_filename() {
        let package = "monolog";
        let version = "3.5.0";
        let filename = format!("{}-{}.zip", package, version);
        assert_eq!(filename, "monolog-3.5.0.zip");
    }

    // -----------------------------------------------------------------------
    // Upload response JSON structure
    // -----------------------------------------------------------------------

    #[test]
    fn test_upload_response_structure() {
        let full_name = "vendor/my-package";
        let version = "1.2.3";
        let sha256 = "abcdef1234567890";
        let response = serde_json::json!({
            "status": "ok",
            "package": full_name,
            "version": version,
            "sha256": sha256,
        });
        assert_eq!(response["status"], "ok");
        assert_eq!(response["package"], "vendor/my-package");
        assert_eq!(response["version"], "1.2.3");
        assert_eq!(response["sha256"], "abcdef1234567890");
    }

    // -----------------------------------------------------------------------
    // Composer metadata JSON for storage
    // -----------------------------------------------------------------------

    #[test]
    fn test_composer_metadata_json_structure() {
        let full_name = "vendor/pkg";
        let version = "2.0.0";
        let composer_json_val = serde_json::json!({
            "name": "vendor/pkg",
            "description": "Test",
            "version": "2.0.0"
        });
        let metadata = serde_json::json!({
            "name": full_name,
            "version": version,
            "composer": composer_json_val,
        });
        assert_eq!(metadata["name"], "vendor/pkg");
        assert_eq!(metadata["version"], "2.0.0");
        assert_eq!(metadata["composer"]["description"], "Test");
    }

    // -----------------------------------------------------------------------
    // Upstream path construction for remote-proxy fallback (#1096)
    // -----------------------------------------------------------------------

    #[test]
    fn test_composer_v2_upstream_path_simple() {
        // The v2 wire shape is `p2/{vendor}/{package}.json` (no leading slash;
        // proxy_service prepends the upstream base URL itself).
        assert_eq!(
            composer_v2_upstream_path("monolog/monolog"),
            "p2/monolog/monolog.json"
        );
    }

    #[test]
    fn test_composer_v2_upstream_path_keeps_full_name_verbatim() {
        // No re-canonicalization: a hyphen-separated package name flows
        // through unchanged so Packagist sees the same path the client used.
        assert_eq!(
            composer_v2_upstream_path("symfony/http-foundation"),
            "p2/symfony/http-foundation.json"
        );
    }

    #[test]
    fn test_composer_v2_upstream_path_does_not_include_leading_slash() {
        // proxy_service::build_upstream_url joins base + "/" + path; a leading
        // slash here would produce `https://packagist.org//p2/...` which some
        // mirrors reject.
        let path = composer_v2_upstream_path("acme/widget");
        assert!(!path.starts_with('/'), "path must be relative: {}", path);
    }

    #[test]
    fn test_composer_v1_upstream_path_simple() {
        // The v1 wire shape is `p/{vendor}/{package}.json` (older Composer
        // clients hit this before p2).
        assert_eq!(
            composer_v1_upstream_path("monolog/monolog"),
            "p/monolog/monolog.json"
        );
    }

    #[test]
    fn test_composer_v1_upstream_path_keeps_full_name_verbatim() {
        assert_eq!(
            composer_v1_upstream_path("symfony/http-foundation"),
            "p/symfony/http-foundation.json"
        );
    }

    #[test]
    fn test_composer_v1_and_v2_paths_diverge_on_p_segment() {
        // Regression guard: the only difference between v1 and v2 in the
        // upstream URL is the leading `p/` vs `p2/`. If a future refactor
        // unifies the two helpers, this assertion fails loudly.
        let v1 = composer_v1_upstream_path("vendor/pkg");
        let v2 = composer_v2_upstream_path("vendor/pkg");
        assert_ne!(v1, v2);
        assert!(v1.starts_with("p/"));
        assert!(v2.starts_with("p2/"));
        assert!(v1.ends_with(".json"));
        assert!(v2.ends_with(".json"));
    }

    // -----------------------------------------------------------------------
    // build_composer_proxy_response (#1096)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_composer_proxy_response_status_is_ok() {
        let body = Bytes::from_static(br#"{"packages":{}}"#);
        let resp = build_composer_proxy_response(body, Some("application/json".to_string()));
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn test_build_composer_proxy_response_uses_upstream_content_type() {
        // Upstream told us the body is JSON: pass that through unchanged.
        let body = Bytes::from_static(b"{}");
        let resp = build_composer_proxy_response(body, Some("application/json".to_string()));
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .expect("response must set Content-Type");
        assert_eq!(ct.to_str().unwrap(), "application/json");
    }

    #[test]
    fn test_build_composer_proxy_response_defaults_content_type_to_json() {
        // Cache hits with empty metadata can land here without a content_type;
        // default to `application/json` because the composer client treats
        // anything else as a fetch error.
        let body = Bytes::from_static(b"{}");
        let resp = build_composer_proxy_response(body, None);
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .expect("response must set Content-Type");
        assert_eq!(ct.to_str().unwrap(), "application/json");
    }

    #[test]
    fn test_build_composer_proxy_response_preserves_custom_content_type() {
        // If the upstream returns a vendor-prefixed JSON content type
        // (some mirrors do), we must not silently rewrite it.
        let body = Bytes::from_static(b"{}");
        let resp = build_composer_proxy_response(
            body,
            Some("application/vnd.composer+json; charset=utf-8".to_string()),
        );
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .expect("response must set Content-Type");
        assert_eq!(
            ct.to_str().unwrap(),
            "application/vnd.composer+json; charset=utf-8"
        );
    }

    #[test]
    fn test_build_composer_proxy_response_empty_body_is_ok() {
        // Upstream returned an empty body but a 200 status: pass through.
        let resp = build_composer_proxy_response(Bytes::new(), None);
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn test_composer_v2_upstream_path_with_subnamespace() {
        // Vendor namespaces with dots / numeric suffixes (e.g.
        // `phpunit/phpunit`, `psr/log`, `aws/aws-sdk-php-v2`) must round-trip
        // through the helper untouched.
        assert_eq!(composer_v2_upstream_path("psr/log"), "p2/psr/log.json");
        assert_eq!(
            composer_v2_upstream_path("aws/aws-sdk-php-v2"),
            "p2/aws/aws-sdk-php-v2.json"
        );
        assert_eq!(
            composer_v2_upstream_path("phpunit/phpunit"),
            "p2/phpunit/phpunit.json"
        );
    }

    #[test]
    fn test_composer_v1_upstream_path_with_subnamespace() {
        assert_eq!(composer_v1_upstream_path("psr/log"), "p/psr/log.json");
        assert_eq!(
            composer_v1_upstream_path("aws/aws-sdk-php-v2"),
            "p/aws/aws-sdk-php-v2.json"
        );
    }

    // -----------------------------------------------------------------------
    // Virtual metadata rendering (#1715)
    //
    // The render functions are the local-member half of the virtual fan-out:
    // for a Local/Staging member they build the v1/v2 wire shape directly from
    // DB rows. They are pure, so we can assert the document shape without a DB.
    // -----------------------------------------------------------------------

    fn sample_rows() -> Vec<ComposerArtifactRow> {
        vec![
            ComposerArtifactRow {
                version: Some("3.0.0".to_string()),
                checksum_sha256: "aaa111".to_string(),
                metadata: Some(serde_json::json!({
                    "composer": {
                        "description": "Logging library",
                        "type": "library",
                        "require": {"php": ">=8.1"}
                    }
                })),
            },
            ComposerArtifactRow {
                version: Some("3.1.0".to_string()),
                checksum_sha256: "bbb222".to_string(),
                metadata: None,
            },
        ]
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn test_build_metadata_v2_response_shape() {
        let resp = build_metadata_v2_response(
            "http://localhost",
            "virt",
            "monolog/monolog",
            &sample_rows(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;

        assert_eq!(json["minified"], "composer/2.0");
        let versions = json["packages"]["monolog/monolog"].as_array().unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0]["version"], "3.0.0");
        // composer.json metadata is merged into the entry.
        assert_eq!(versions[0]["description"], "Logging library");
        assert_eq!(versions[0]["type"], "library");
    }

    #[tokio::test]
    async fn test_build_metadata_v2_response_dist_url_uses_virtual_repo_key() {
        // #1715: locally-rendered dist URLs must point back at the
        // *virtual* repo key so the composer client routes downloads through us.
        let resp = build_metadata_v2_response(
            "http://localhost",
            "virt",
            "monolog/monolog",
            &sample_rows(),
        );
        let json = body_json(resp).await;
        let url = json["packages"]["monolog/monolog"][0]["dist"]["url"]
            .as_str()
            .unwrap();
        assert_eq!(
            url,
            "http://localhost/composer/virt/dist/monolog/monolog/3.0.0/aaa111.zip"
        );
    }

    /// #2361: the p2 (metadata_v2) wire shape must emit an ABSOLUTE dist.url
    /// for locally-hosted artifacts, prefixed with the request-derived base
    /// URL. #2370 brings the proxied/remote rewrite path (#1652, covered by
    /// `test_remote_metadata_v2_rewrites_dist_url_1652`) to the same absolute
    /// shape so remote/proxied `metadata-url` clients get a fetchable dist.
    #[tokio::test]
    async fn test_build_metadata_v2_response_dist_url_absolute_2361() {
        let resp = build_metadata_v2_response(
            "https://ak.example.com",
            "composer-local",
            "monolog/monolog",
            &sample_rows(),
        );
        let json = body_json(resp).await;
        for entry in json["packages"]["monolog/monolog"].as_array().unwrap() {
            let url = entry["dist"]["url"].as_str().unwrap();
            let parsed = url::Url::parse(url).expect("dist.url must be an absolute, parseable URL");
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(parsed.host_str(), Some("ak.example.com"));
            assert!(
                parsed.path().starts_with("/composer/composer-local/dist/"),
                "path must stay in-registry, got: {url}"
            );
        }
    }

    /// #2361: same absoluteness guarantee for the legacy v1 wire shape.
    #[tokio::test]
    async fn test_build_metadata_v1_response_dist_url_absolute_2361() {
        let resp = build_metadata_v1_response(
            "https://ak.example.com",
            "composer-local",
            "monolog/monolog",
            &sample_rows(),
        );
        let json = body_json(resp).await;
        let url = json["packages"]["monolog/monolog"]["3.0.0"]["dist"]["url"]
            .as_str()
            .unwrap();
        assert_eq!(
            url,
            "https://ak.example.com/composer/composer-local/dist/monolog/monolog/3.0.0/aaa111.zip"
        );
    }

    #[tokio::test]
    async fn test_build_metadata_v1_response_shape() {
        let resp = build_metadata_v1_response(
            "http://localhost",
            "virt",
            "monolog/monolog",
            &sample_rows(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;

        // v1 keys versions by version string (object, not array).
        let pkg = &json["packages"]["monolog/monolog"];
        assert!(pkg.is_object());
        assert_eq!(pkg["3.0.0"]["version"], "3.0.0");
        assert_eq!(pkg["3.1.0"]["version"], "3.1.0");
        // v1 must not carry the v2-only "minified" marker.
        assert!(json.get("minified").is_none());
    }

    #[tokio::test]
    async fn test_build_metadata_v2_response_empty_rows_is_empty_array() {
        // A member with no matching artifacts renders an empty version list,
        // not an error — the fan-out treats this as "miss, try next member".
        let resp = build_metadata_v2_response("http://localhost", "virt", "monolog/monolog", &[]);
        let json = body_json(resp).await;
        let versions = json["packages"]["monolog/monolog"].as_array().unwrap();
        assert!(versions.is_empty());
    }

    #[test]
    fn test_composer_artifact_row_version_fallback() {
        // Rows with a NULL version fall back to dev-main in the rendered entry,
        // matching the legacy inline behaviour.
        let rows = [ComposerArtifactRow {
            version: None,
            checksum_sha256: "ccc333".to_string(),
            metadata: None,
        }];
        let entry = build_version_entry(
            "http://localhost",
            "virt",
            "vendor/pkg",
            rows[0].version.as_deref().unwrap_or("dev-main"),
            &rows[0].checksum_sha256,
            rows[0].metadata.as_ref(),
        );
        assert_eq!(entry["version"], "dev-main");
    }
}

// ---------------------------------------------------------------------------
// DB-backed router tests for the packages-index population added in
// fix/1341-composer-webui-packages:
//
// After a successful Composer upload, the handler calls
// `PackageService::try_create_or_update_from_artifact` so the package
// surfaces in the WebUI Packages tab (which reads the `packages` table,
// not `artifacts`). Before this fix, Composer was the only publishing
// handler that did not populate `packages` / `package_versions`.
//
// These tests rely on `DATABASE_URL` being set. CI seeds + migrates a
// Postgres before running `cargo llvm-cov --lib`, so they execute there
// and cover the new lib lines in `upload`. In local environments without
// a database they no-op cleanly via `tdh::Fixture::setup` returning None.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod upload_db_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use std::io::Write;

    /// Build a minimal valid Composer package archive: a zip with a single
    /// `composer.json` entry carrying the required fields. Stored (no
    /// compression) so the tiny payload doesn't pay the deflate cost.
    fn build_composer_zip(name: &str, version: &str, description: &str) -> Vec<u8> {
        let composer_json = serde_json::json!({
            "name": name,
            "version": version,
            "description": description,
            "type": "library",
            "license": "MIT",
        });
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            // A fixed time: the default is now, so the same content built
            // twice could differ.
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .last_modified_time(zip::DateTime::default());
            zip.start_file("composer.json", options)
                .expect("start composer.json");
            zip.write_all(serde_json::to_string(&composer_json).unwrap().as_bytes())
                .expect("write composer.json");
            zip.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    /// Build a PUT request shaped like a real Composer publish.
    fn put_composer(uri: String, zip_bytes: Vec<u8>) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("PUT")
            .uri(uri)
            .header("content-type", "application/zip")
            .body(axum::body::Body::from(zip_bytes))
            .expect("build PUT request")
    }

    /// GHSA-2f3m-rx6c-qp6f: a trashed Composer version is not published
    /// again with other bytes. The sha256 is in the path, so the other bytes
    /// land at another path: before, they went live beside the tombstone, and
    /// restoring it gave the version two live rows.
    #[tokio::test]
    async fn trashed_version_republish_with_other_bytes_is_refused() {
        use sha2::Digest;
        let f = tdh::Fixture::setup("local", "composer")
            .await
            .expect("database required");
        let name = "vendor/pkgtrashed";
        let a = build_composer_zip(name, "1.0.0", "original bytes A");
        let b = build_composer_zip(name, "1.0.0", "swapped bytes B!");
        assert_ne!(a, b);
        let sha_b = format!("{:x}", sha2::Sha256::digest(&b));
        let key = f.repo_key.clone();
        let outcome = tdh::republish_over_trashed_release(
            &f,
            super::router,
            &|body| put_composer(format!("/{key}/api/packages"), body.to_vec()),
            &a,
            &b,
        )
        .await;
        let live: Vec<(String,)> = sqlx::query_as(
            "SELECT checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND name = $2 AND version = '1.0.0' AND NOT is_deleted",
        )
        .bind(f.repo_id)
        .bind(name)
        .fetch_all(&f.pool)
        .await
        .expect("live rows");
        let (dl_status, dl_body) = tdh::send(
            f.router_with_auth(super::router()),
            tdh::get(format!("/{key}/dist/{name}/1.0.0/{sha_b}.zip")),
        )
        .await;
        f.teardown().await;
        assert_eq!(
            outcome.status,
            axum::http::StatusCode::CONFLICT,
            "republish of trashed 1.0.0 with other bytes must be refused: {outcome:?}"
        );
        assert_eq!(outcome.tombstones, 1, "{outcome:?}");
        assert_eq!(outcome.swapped_copies, 0, "{outcome:?}");
        assert!(
            live.is_empty(),
            "no live row for the trashed version: {live:?}"
        );
        assert_ne!(
            dl_status,
            axum::http::StatusCode::OK,
            "the other bytes are not served"
        );
        assert_ne!(
            dl_body.as_ref(),
            b.as_slice(),
            "the other bytes are not served"
        );
    }

    /// What happens to the first publish before the second.
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        /// It stays live.
        Live,
        /// It goes to the trash.
        Trash,
        /// It goes to the trash, and storage GC removes the trash row.
        Reclaim,
    }

    /// Publish `first`, then trash it (and reclaim it) or keep it live,
    /// publish `second`, and return the second publish's status and the
    /// (version, is_deleted) rows.
    async fn publish_after(
        f: &tdh::Fixture,
        first: Vec<u8>,
        then: Then,
        second: Vec<u8>,
    ) -> (axum::http::StatusCode, Vec<(String, bool)>) {
        let key = f.repo_key.clone();
        let (status, body) = tdh::send(
            f.router_with_auth(super::router()),
            put_composer(format!("/{key}/api/packages"), first),
        )
        .await;
        assert!(status.is_success(), "first publish: {status} {body:?}");
        if then != Then::Live {
            sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
                .bind(f.repo_id)
                .execute(&f.pool)
                .await
                .expect("trash");
        }
        if then == Then::Reclaim {
            tdh::reclaim_trash(f).await;
        }
        let (status, _) = tdh::send(
            f.router_with_auth(super::router()),
            put_composer(format!("/{key}/api/packages"), second),
        )
        .await;
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT version, is_deleted FROM artifacts \
             WHERE repository_id = $1 ORDER BY is_deleted, version",
        )
        .bind(f.repo_id)
        .fetch_all(&f.pool)
        .await
        .expect("rows");
        (status, rows)
    }

    /// GHSA-2f3m-rx6c-qp6f round 3: branch versions have no release
    /// identity, so a live branch never blocks another branch whose name
    /// would normalise alike (`1.x-dev` and `1.0.x-dev`, `dev-Feature` and
    /// `dev-feature`). At 59bfcae6 the second publish got 409.
    #[tokio::test]
    async fn live_branch_versions_of_different_depth_both_publish() {
        let name = "vendor/pkgbr";
        for (first, second) in [("1.x-dev", "1.0.x-dev"), ("dev-Feature", "dev-feature")] {
            let f = tdh::Fixture::setup("local", "composer")
                .await
                .expect("database required");
            let (status, rows) = publish_after(
                &f,
                build_composer_zip(name, first, "branch a"),
                Then::Live,
                build_composer_zip(name, second, "branch b"),
            )
            .await;
            f.teardown().await;
            assert_eq!(
                status,
                axum::http::StatusCode::CREATED,
                "{first} then {second}: {rows:?}"
            );
            assert_eq!(rows.len(), 2, "two live branches: {rows:?}");
        }
    }

    /// GHSA-2f3m-rx6c-qp6f round 2: a Composer branch version (`dev-main`,
    /// the default for an archive without a version, or `1.x-dev`) is a
    /// pointer, not a release, so once it is in the trash it can be
    /// published again with other bytes, as a Maven `-SNAPSHOT` can. A
    /// trashed release with its own bytes still comes back.
    #[tokio::test]
    async fn trashed_branch_version_and_identical_release_can_be_published_again() {
        let name = "vendor/pkgbranch";
        for (version, first, second) in [
            ("dev-main", "branch build one", "branch build two"),
            ("1.x-dev", "branch build one", "branch build two"),
            ("2.0.0", "release bytes AA", "release bytes AA"),
        ] {
            let f = tdh::Fixture::setup("local", "composer")
                .await
                .expect("database required");
            let (status, rows) = publish_after(
                &f,
                build_composer_zip(name, version, first),
                Then::Trash,
                build_composer_zip(name, version, second),
            )
            .await;
            f.teardown().await;
            assert_eq!(
                status,
                axum::http::StatusCode::CREATED,
                "{version}: {rows:?}"
            );
            assert!(
                rows.contains(&(version.to_string(), false)),
                "{version}: {rows:?}"
            );
        }
    }

    /// GHSA-2f3m-rx6c-qp6f: a deleted Composer release stays reserved by
    /// name and version after storage GC removes its trash row. Other bytes
    /// land at another path (the path carries their sha256), so only the
    /// name-and-version check sees the release: another spelling of it and
    /// the same spelling are refused. A branch version is not a release and
    /// takes other bytes after GC, and the original bytes come back.
    #[tokio::test]
    async fn reclaimed_release_stays_reserved_by_name_and_version() {
        let name = "vendor/pkgreclaim";
        for (first, second, expected) in [
            ("1.0.0", "v1.0", axum::http::StatusCode::CONFLICT),
            ("1.0.0", "1.0.0", axum::http::StatusCode::CONFLICT),
            ("dev-main", "dev-main", axum::http::StatusCode::CREATED),
        ] {
            let f = tdh::Fixture::setup("local", "composer")
                .await
                .expect("database required");
            let (status, rows) = publish_after(
                &f,
                build_composer_zip(name, first, "release bytes A"),
                Then::Reclaim,
                build_composer_zip(name, second, "release bytes B"),
            )
            .await;
            let (own, _) = tdh::send(
                f.router_with_auth(super::router()),
                put_composer(
                    format!("/{}/api/packages", f.repo_key),
                    build_composer_zip(name, first, "release bytes A"),
                ),
            )
            .await;
            f.teardown().await;
            assert_eq!(status, expected, "{first} then {second}: {rows:?}");
            if expected == axum::http::StatusCode::CONFLICT {
                assert!(rows.is_empty(), "{first} then {second}: {rows:?}");
                assert_eq!(
                    own,
                    axum::http::StatusCode::CREATED,
                    "{first}: the original bytes come back"
                );
            }
        }
    }

    /// #5662: the same package version uploads into two Composer repositories
    /// on a shared cloud namespace (on main the second answered 409).
    #[tokio::test]
    async fn same_package_version_uploads_to_two_cloud_repositories_5662() {
        use sha2::Digest;
        let zip = build_composer_zip("acme/scoped5662", "1.0.0", "one package two repos");
        let reference = format!("{:x}", sha2::Sha256::digest(&zip));
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "composer",
            key_prefix: "composer",
            router: super::router,
            publish: &|key| vec![put_composer(format!("/{key}/api/packages"), zip.clone())],
            download: &|key| tdh::get(format!("/{key}/dist/acme/scoped5662/1.0.0/{reference}.zip")),
            expected: &zip,
        })
        .await;
    }

    // -----------------------------------------------------------------------
    // Happy path: a Composer upload populates the `packages` table with the
    // description from composer.json and the `format: composer` metadata
    // tag, AND inserts the matching `package_versions` row keyed by the
    // package id. This is the new lib code path the coverage gate watches.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_populates_packages_index_with_description() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        let name = "acme/widget";
        let version = "1.2.3";
        let description = "An indexed Composer package (#1341)";
        let zip = build_composer_zip(name, version, description);
        let app = f.router_with_auth(super::router());
        let req = put_composer(format!("/{}/api/packages", f.repo_key), zip);
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "expected 2xx for Composer upload, got {}: {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // The artifact row was already correct pre-fix.
        let artifact_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM artifacts \
             WHERE repository_id = $1 AND name = $2 AND version = $3 AND is_deleted = false",
        )
        .bind(f.repo_id)
        .bind(name)
        .bind(version)
        .fetch_one(&f.pool)
        .await
        .expect("query artifacts");
        assert_eq!(
            artifact_count.0, 1,
            "exactly one artifact row expected after upload"
        );

        // The regression assertion: the packages row must exist with the
        // description folded from composer.json and the format-tag metadata
        // the handler passes to PackageService.
        let row: Option<(String, Option<String>, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT name, description, metadata FROM packages \
             WHERE repository_id = $1 AND name = $2 AND version = $3",
        )
        .bind(f.repo_id)
        .bind(name)
        .bind(version)
        .fetch_optional(&f.pool)
        .await
        .expect("query packages");

        let (pkg_name, desc, meta) = row.expect("packages row must exist after Composer upload");
        assert_eq!(pkg_name, name);
        assert_eq!(
            desc.as_deref(),
            Some(description),
            "composer.json description must be persisted to packages.description"
        );
        let meta = meta.expect("metadata must be set");
        assert_eq!(
            meta["format"], "composer",
            "handler passes {{format: composer}} to PackageService"
        );

        // package_versions UPSERTed by PackageService.
        let version_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND p.name = $2 AND pv.version = $3",
        )
        .bind(f.repo_id)
        .bind(name)
        .bind(version)
        .fetch_one(&f.pool)
        .await
        .expect("query package_versions");
        assert_eq!(
            version_count.0, 1,
            "exactly one package_versions row expected after a single upload"
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // composer.json without a `description` key: the handler passes
    // `composer_json.description.as_deref()` (== None) into
    // `try_create_or_update_from_artifact`, which must land as NULL in the
    // packages table (COALESCE keeps existing NULL on conflict).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_packages_index_missing_description_maps_to_null() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        // No `description` field in the composer.json.
        let composer_json = serde_json::json!({
            "name": "acme/no-desc",
            "version": "0.1.0",
            "type": "library",
            "license": "MIT",
        });
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zip.start_file("composer.json", options).unwrap();
            zip.write_all(serde_json::to_string(&composer_json).unwrap().as_bytes())
                .unwrap();
            zip.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();

        let app = f.router_with_auth(super::router());
        let req = put_composer(format!("/{}/api/packages", f.repo_key), zip_bytes);
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "upload without description must still succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT description FROM packages \
             WHERE repository_id = $1 AND name = $2 AND version = $3",
        )
        .bind(f.repo_id)
        .bind("acme/no-desc")
        .bind("0.1.0")
        .fetch_optional(&f.pool)
        .await
        .expect("query packages");

        let (desc,) = row.expect("packages row must exist even without description");
        assert!(
            desc.is_none(),
            "missing composer.json description must fold to NULL, got {:?}",
            desc
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // composer.json without `version`: the handler defaults to `dev-main`
    // (see `composer_json.version.as_deref().unwrap_or("dev-main")`). The
    // packages-index row must use that resolved version so the WebUI lists
    // the package as a dev branch rather than dropping it. Covers the
    // `&version` argument the new code passes after the fallback resolves.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_default_version_indexed_as_dev_main() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        // No `version` field: the handler should fall back to "dev-main".
        let composer_json = serde_json::json!({
            "name": "acme/dev-pkg",
            "description": "dev-branch package",
            "type": "library",
            "license": "MIT",
        });
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zip.start_file("composer.json", options).unwrap();
            zip.write_all(serde_json::to_string(&composer_json).unwrap().as_bytes())
                .unwrap();
            zip.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();

        let app = f.router_with_auth(super::router());
        let req = put_composer(format!("/{}/api/packages", f.repo_key), zip_bytes);
        let (status, _) = tdh::send(app, req).await;
        assert!(status.is_success(), "upload must succeed: {}", status);

        let row: Option<(String,)> = sqlx::query_as(
            "SELECT version FROM packages \
             WHERE repository_id = $1 AND name = $2",
        )
        .bind(f.repo_id)
        .bind("acme/dev-pkg")
        .fetch_optional(&f.pool)
        .await
        .expect("query packages");

        let (ver,) = row.expect("packages row must exist for default-version upload");
        assert_eq!(
            ver, "dev-main",
            "missing composer.json version must index as dev-main"
        );

        // And the matching package_versions row carries the resolved
        // `&sha256` checksum (non-empty hex string) the handler passed.
        let checksum: (String,) = sqlx::query_as(
            "SELECT pv.checksum_sha256 FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND p.name = $2 AND pv.version = $3",
        )
        .bind(f.repo_id)
        .bind("acme/dev-pkg")
        .bind("dev-main")
        .fetch_one(&f.pool)
        .await
        .expect("query package_versions checksum");
        assert_eq!(
            checksum.0.len(),
            64,
            "package_versions.checksum_sha256 must be a 64-char hex digest"
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // POST verb: composer's upload route is `put(upload).post(upload)`, so
    // a POST publish must follow the same code path and end up in the
    // packages index too. Guards against a future refactor that drops the
    // POST handler and silently regresses CI clients that publish with
    // POST.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn upload_via_post_also_populates_packages_index() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        let name = "acme/postpkg";
        let version = "2.0.0";
        let zip = build_composer_zip(name, version, "posted via POST");
        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/packages", f.repo_key))
            .header("content-type", "application/zip")
            .body(axum::body::Body::from(zip))
            .expect("build POST request");
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "POST publish must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT name, size_bytes FROM packages \
             WHERE repository_id = $1 AND name = $2 AND version = $3",
        )
        .bind(f.repo_id)
        .bind(name)
        .bind(version)
        .fetch_optional(&f.pool)
        .await
        .expect("query packages");
        let (got_name, size) = row.expect("packages row must exist after POST publish");
        assert_eq!(got_name, name);
        assert!(
            size > 0,
            "size_bytes must be the archive length the handler passed, got {}",
            size
        );

        f.teardown().await;
    }

    /// #6230: a Composer publish whose repository's ingest bucket is full
    /// waits for a permit instead of shedding 503 at once, and succeeds once
    /// one frees.
    #[tokio::test]
    async fn upload_waits_for_ingest_permit_6230() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        let zip = build_composer_zip("acme/queuedpkg", "1.0.0", "queued behind a burst");
        let app = f.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/packages", f.repo_key))
            .header("content-type", "application/zip")
            .body(axum::body::Body::from(zip))
            .expect("build POST request");
        let ((status, body), queued) =
            crate::util::bounded_archive::test_support::run_queued_behind_full_tenant(
                crate::util::bounded_archive::TenantKey::Repo(f.repo_id),
                tdh::send(app, req),
            )
            .await;
        f.teardown().await;
        assert!(queued, "the publish must have waited for a permit");
        assert!(
            status.is_success(),
            "a queued Composer publish must succeed once a permit frees: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
    }

    /// #4725: a Composer publish to a hosted repository must queue a push sync
    /// task for a subscribed push peer, and a publish that arrives as peer
    /// replication must not be fanned back out. Fails on `main` (nothing queued).
    #[tokio::test]
    async fn composer_upload_queues_push_sync_task_4725() {
        use sha2::{Digest, Sha256};

        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&f.pool, f.repo_id, "composer").await;
        let name = "acme/repl4725";

        let zip = build_composer_zip(name, "1.2.3", "4725 push-peer fan-out");
        let sha = format!("{:x}", Sha256::digest(&zip));
        let app = f.router_with_auth(super::router());
        let req = put_composer(format!("/{}/api/packages", f.repo_key), zip);
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "expected 2xx for Composer upload, got {}: {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // A replicated publish (as the sync worker sends it) stores the package
        // but must not queue another task.
        let zip = build_composer_zip(name, "2.0.0", "4725 push-peer fan-out");
        let mut req = put_composer(format!("/{}/api/packages", f.repo_key), zip);
        req.headers_mut().insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_static("true"),
        );
        let app = f.router_with_auth(super::router());
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "expected 2xx for replicated Composer upload, got {}: {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let queued = tdh::queued_push_paths(&f.pool, peer_id, f.repo_id).await;
        tdh::delete_push_peer(&f.pool, peer_id).await;
        f.teardown().await;
        assert_eq!(
            queued,
            vec![format!("{name}/1.2.3/{sha}.zip")],
            "only the client publish queues a push task; the replicated one must not"
        );
    }

    /// #5685: `upload`'s `storage.put` answered a hard-coded 500 on any
    /// storage failure. A store that is down now answers `503` with
    /// `Retry-After`, one that is full `507` without it, and neither body
    /// carries the backend's text.
    #[tokio::test]
    async fn upload_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        use axum::http::StatusCode;

        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        // The storage key is not repository-scoped, and on the shared (s3)
        // namespace the cross-repo write guard refuses a key another
        // repository owns, so the package name carries this fixture's id.
        let name = format!("outage5685/p{}", f.repo_id.simple());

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
                tdh::route_repo_to_failing_storage(&f.pool, &f.state, f.repo_id, &message).await;
            let app = tdh::router_with_auth(
                super::router(),
                state,
                tdh::make_auth(f.user_id, &f.username),
            );
            let req = put_composer(
                format!("/{}/api/packages", f.repo_key),
                build_composer_zip(&name, "1.0.0", "storage outage (#5685)"),
            );
            let (status, body, headers) = tdh::send_with_headers(app, req).await;
            assert_eq!(status, want, "upload: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(&body[..], want_body.as_bytes());
            tdh::assert_no_storage_backend_text("composer upload", &body);
        }
        f.teardown().await;
    }
}

// ---------------------------------------------------------------------------
// DB-backed metadata resolution tests for the p2/p endpoints (#1715).
//
// These exercise the local-repo lookup path (`fetch_composer_artifacts` +
// `build_metadata_v{1,2}_response`) and the virtual fan-out
// (`resolve_virtual_composer_metadata`) against a real Postgres. They no-op
// gracefully when `DATABASE_URL` is unset (CI provides one).
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod metadata_db_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use uuid::Uuid;

    /// Insert a composer artifact row (+ optional metadata) directly so the
    /// metadata endpoints have something to resolve without a full upload.
    async fn insert_artifact(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        name: &str,
        version: &str,
        sha256: &str,
        metadata: Option<serde_json::Value>,
    ) {
        let artifact_id = Uuid::new_v4();
        let path = format!("{}/{}/{}.zip", name, version, sha256);
        let storage_key = format!("composer/{}", path);
        sqlx::query(
            "INSERT INTO artifacts \
             (id, repository_id, name, version, path, storage_key, size_bytes, \
              checksum_sha256, content_type, is_deleted) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'application/zip',false)",
        )
        .bind(artifact_id)
        .bind(repo_id)
        .bind(name)
        .bind(version)
        .bind(&path)
        .bind(&storage_key)
        .bind(10_i64)
        .bind(sha256)
        .execute(pool)
        .await
        .expect("insert artifact");

        if let Some(meta) = metadata {
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                 VALUES ($1, 'composer', $2)",
            )
            .bind(artifact_id)
            .bind(meta)
            .execute(pool)
            .await
            .expect("insert artifact_metadata");
        }
    }

    /// Link `member_repo_id` into `virtual_repo_id` at the given priority.
    async fn add_member(
        pool: &sqlx::PgPool,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
        priority: i32,
    ) {
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, $3)",
        )
        .bind(virtual_repo_id)
        .bind(member_repo_id)
        .bind(priority)
        .execute(pool)
        .await
        .expect("add virtual member");
    }

    async fn body_json(body: &bytes::Bytes) -> serde_json::Value {
        serde_json::from_slice(body).expect("parse json body")
    }

    // -- Local repo: p2 returns the package when present -------------------

    #[tokio::test]
    async fn local_p2_returns_package_with_versions() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        insert_artifact(
            &f.pool,
            f.repo_id,
            "monolog/monolog",
            "3.0.0",
            "deadbeef",
            Some(serde_json::json!({"composer": {"description": "Logging"}})),
        )
        .await;

        let app = f.router_anon(super::router());
        let req = tdh::get(format!("/{}/p2/monolog/monolog.json", f.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let json = body_json(&body).await;
        assert_eq!(json["minified"], "composer/2.0");
        let versions = json["packages"]["monolog/monolog"].as_array().unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["version"], "3.0.0");
        assert_eq!(versions[0]["description"], "Logging");

        f.teardown().await;
    }

    // -- Local repo: p1 (legacy) returns version-keyed object -------------

    #[tokio::test]
    async fn local_p1_returns_version_keyed_object() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        insert_artifact(&f.pool, f.repo_id, "psr/log", "3.0.0", "cafe01", None).await;

        let app = f.router_anon(super::router());
        let req = tdh::get(format!("/{}/p/psr/log.json", f.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let json = body_json(&body).await;
        let pkg = &json["packages"]["psr/log"];
        assert!(pkg.is_object());
        assert_eq!(pkg["3.0.0"]["version"], "3.0.0");
        assert!(json.get("minified").is_none());

        f.teardown().await;
    }

    // -- Local repo: missing package is 404 ------------------------------

    #[tokio::test]
    async fn local_p2_missing_package_is_404() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let req = tdh::get(format!("/{}/p2/no/such.json", f.repo_key));
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        f.teardown().await;
    }

    // -- Virtual repo: p2 resolves from a local member (#1715) -----------

    #[tokio::test]
    async fn virtual_p2_resolves_from_local_member() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        // A local member that actually holds the package.
        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "local", "composer").await;
        insert_artifact(
            &vf.pool,
            member_id,
            "symfony/serializer-pack",
            "1.2.0",
            "abc123",
            Some(serde_json::json!({"composer": {"type": "metapackage"}})),
        )
        .await;
        add_member(&vf.pool, vf.repo_id, member_id, 0).await;
        // The member is PRIVATE (`create_repo` leaves `is_public` at its false
        // default), and since #3323 a virtual repo resolves only the members
        // the CALLER may read directly. Entitle the fixture user on the member
        // so this test asserts what #1715 is actually about — that a virtual
        // repo resolves p2 from its local member — rather than incidentally
        // depending on the unauthorized walk. The anonymous direction is
        // asserted below.
        tdh::grant_repo_access(&vf.pool, member_id, vf.user_id).await;

        let app = vf.router_with_auth(super::router());
        let req = tdh::get(format!("/{}/p2/symfony/serializer-pack.json", vf.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "virtual repo must resolve p2 from its local member (#1715)"
        );
        let json = body_json(&body).await;
        let versions = json["packages"]["symfony/serializer-pack"]
            .as_array()
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["version"], "1.2.0");
        // dist.url is rewritten to the virtual repo key so downloads route back.
        // #2361: the URL is ABSOLUTE (RequestBaseUrl-prefixed; the test
        // request carries no Host header, so the base falls back to
        // http://localhost) and must still route through the virtual key.
        let url = versions[0]["dist"]["url"].as_str().unwrap();
        assert!(
            url.starts_with("http://localhost/")
                && url.contains(&format!("/composer/{}/dist/", vf.repo_key)),
            "dist url must be absolute and point at virtual repo, got {}",
            url
        );

        // #3323, the other direction: the same request with NO caller must not
        // resolve the private member's package through the virtual parent.
        let anon_app = vf.router_anon(super::router());
        let anon_req = tdh::get(format!("/{}/p2/symfony/serializer-pack.json", vf.repo_key));
        let (anon_status, _anon_body) = tdh::send(anon_app, anon_req).await;
        assert_ne!(
            anon_status,
            axum::http::StatusCode::OK,
            "#3323: an anonymous caller must not resolve a PRIVATE member's package \
             metadata through the virtual parent, got {anon_status}"
        );

        // cleanup member rows + repo
        tdh::cleanup(&vf.pool, member_id, Uuid::new_v4()).await;
        let _ = std::fs::remove_dir_all(member_dir);
        vf.teardown().await;
    }

    // -- Virtual repo: p1 (legacy) also resolves from a local member -----

    #[tokio::test]
    async fn virtual_p1_resolves_from_local_member() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "local", "composer").await;
        insert_artifact(
            &vf.pool,
            member_id,
            "vendor/legacy",
            "1.0.0",
            "ff00ff",
            None,
        )
        .await;
        add_member(&vf.pool, vf.repo_id, member_id, 0).await;
        // Entitle the caller on the PRIVATE member — see the #3323 note on
        // `virtual_p2_resolves_from_local_member`.
        tdh::grant_repo_access(&vf.pool, member_id, vf.user_id).await;

        let app = vf.router_with_auth(super::router());
        let req = tdh::get(format!("/{}/p/vendor/legacy.json", vf.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let json = body_json(&body).await;
        assert_eq!(
            json["packages"]["vendor/legacy"]["1.0.0"]["version"],
            "1.0.0"
        );

        tdh::cleanup(&vf.pool, member_id, Uuid::new_v4()).await;
        let _ = std::fs::remove_dir_all(member_dir);
        vf.teardown().await;
    }

    // -- Virtual repo: 404 only when no member has the package -----------

    #[tokio::test]
    async fn virtual_p2_404_when_no_member_has_package() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "local", "composer").await;
        // member exists but holds a DIFFERENT package
        insert_artifact(&vf.pool, member_id, "other/pkg", "1.0.0", "0011", None).await;
        add_member(&vf.pool, vf.repo_id, member_id, 0).await;

        let app = vf.router_anon(super::router());
        let req = tdh::get(format!("/{}/p2/missing/pkg.json", vf.repo_key));
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);

        tdh::cleanup(&vf.pool, member_id, Uuid::new_v4()).await;
        let _ = std::fs::remove_dir_all(member_dir);
        vf.teardown().await;
    }

    // -- Virtual repo: no members at all is 404 --------------------------

    #[tokio::test]
    async fn virtual_p2_no_members_is_404() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let app = vf.router_anon(super::router());
        let req = tdh::get(format!("/{}/p2/any/pkg.json", vf.repo_key));
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        vf.teardown().await;
    }

    // -- Virtual repo: packages.json aggregates from local members (#1781) --

    #[tokio::test]
    async fn virtual_packages_json_aggregates_member_packages() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "local", "composer").await;
        // The member holds two packages; the virtual root index must surface
        // both (pre-fix it returned an empty `{}`).
        insert_artifact(
            &vf.pool,
            member_id,
            "testvendor/mypackage",
            "1.0.0",
            "aaa111",
            Some(serde_json::json!({"composer": {"type": "library"}})),
        )
        .await;
        insert_artifact(
            &vf.pool,
            member_id,
            "testvendor/myplugin",
            "2.0.0",
            "bbb222",
            Some(serde_json::json!({"composer": {"type": "composer-plugin"}})),
        )
        .await;
        add_member(&vf.pool, vf.repo_id, member_id, 0).await;
        // Entitle the caller on the PRIVATE member — see the #3323 note on
        // `virtual_p2_resolves_from_local_member`.
        tdh::grant_repo_access(&vf.pool, member_id, vf.user_id).await;

        let app = vf.router_with_auth(super::router());
        let req = tdh::get(format!("/{}/packages.json", vf.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let json = body_json(&body).await;
        let packages = json["packages"].as_object().unwrap();
        assert_eq!(
            packages.len(),
            2,
            "virtual packages.json must aggregate both member packages (#1781)"
        );
        assert!(packages.contains_key("testvendor/mypackage"));
        assert!(packages.contains_key("testvendor/myplugin"));
        // dist URLs route back through the virtual repo, not the member.
        // #2361: absolute (RequestBaseUrl-prefixed) but still on the virtual key.
        let url = packages["testvendor/mypackage"][0]["dist"]["url"]
            .as_str()
            .unwrap();
        assert!(
            url.starts_with("http://localhost/")
                && url.contains(&format!("/composer/{}/dist/", vf.repo_key)),
            "dist url must be absolute and point at virtual repo, got {}",
            url
        );

        tdh::cleanup(&vf.pool, member_id, Uuid::new_v4()).await;
        let _ = std::fs::remove_dir_all(member_dir);
        vf.teardown().await;
    }

    // -- Search: type filter must constrain BOTH results and total (#1781) --

    #[tokio::test]
    async fn search_type_filter_constrains_total_count() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };
        // Three libraries, one plugin: a `type=composer-plugin` search must
        // report total=1, not total=4 (the old count ignored `type`).
        insert_artifact(
            &f.pool,
            f.repo_id,
            "testvendor/lib1",
            "1.0.0",
            "h1",
            Some(serde_json::json!({"composer": {"type": "library"}})),
        )
        .await;
        insert_artifact(
            &f.pool,
            f.repo_id,
            "testvendor/lib2",
            "1.0.0",
            "h2",
            Some(serde_json::json!({"composer": {"type": "library"}})),
        )
        .await;
        insert_artifact(
            &f.pool,
            f.repo_id,
            "testvendor/lib3",
            "1.0.0",
            "h3",
            Some(serde_json::json!({"composer": {"type": "library"}})),
        )
        .await;
        insert_artifact(
            &f.pool,
            f.repo_id,
            "testvendor/myplugin",
            "1.0.0",
            "h4",
            Some(serde_json::json!({"composer": {"type": "composer-plugin"}})),
        )
        .await;

        let app = f.router_anon(super::router());
        let req = tdh::get(format!("/{}/search.json?type=composer-plugin", f.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let json = body_json(&body).await;
        let results = json["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "only the plugin matches");
        assert_eq!(results[0]["name"], "testvendor/myplugin");
        assert_eq!(
            json["total"], 1,
            "total must honor the type filter, not report all packages (#1781)"
        );

        // And a type-filtered, paginated search keeps type + per_page on next.
        let app2 = f.router_anon(super::router());
        let req2 = tdh::get(format!(
            "/{}/search.json?type=library&per_page=1&page=1",
            f.repo_key
        ));
        let (status2, body2) = tdh::send(app2, req2).await;
        assert_eq!(status2, axum::http::StatusCode::OK);
        let json2 = body_json(&body2).await;
        assert_eq!(json2["total"], 3, "three libraries");
        let next = json2["next"].as_str().expect("next link present");
        assert!(
            next.contains("type=library"),
            "next must preserve type filter, got {}",
            next
        );
        assert!(
            next.contains("per_page=1"),
            "next must preserve per_page, got {}",
            next
        );

        f.teardown().await;
    }

    // -- Search across a Virtual's members (#6285) -------------------------

    #[test]
    fn search_next_url_encodes_the_term_and_type_6285() {
        assert_eq!(
            build_search_next_url("r", "a b&c", 1, Some(100), Some("x y")),
            "/composer/r/search.json?q=a%20b%26c&page=2&per_page=100&type=x%20y"
        );
    }

    async fn search_names(
        app: axum::Router,
        uri: String,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let (status, body) = tdh::send(app, tdh::get(uri)).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn virtual_search_finds_readable_hosted_members_in_priority_order_6285() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (m1, _k1, d1) = tdh::create_repo(&vf.pool, "local", "composer").await;
        let (m2, _k2, d2) = tdh::create_repo(&vf.pool, "local", "composer").await;
        let (hidden, _k3, d3) = tdh::create_repo(&vf.pool, "local", "composer").await;
        let meta = |d: &str| Some(serde_json::json!({"composer": {"description": d}}));
        insert_artifact(&vf.pool, m1, "aktest/lib", "1.0.0", "s1", meta("from m1")).await;
        insert_artifact(&vf.pool, m2, "aktest/lib", "2.0.0", "s2", meta("from m2")).await;
        insert_artifact(&vf.pool, m2, "aktest/util", "1.0.0", "s3", None).await;
        insert_artifact(&vf.pool, hidden, "aktest/secret", "1.0.0", "s4", None).await;
        add_member(&vf.pool, vf.repo_id, m1, 10).await;
        add_member(&vf.pool, vf.repo_id, m2, 0).await;
        add_member(&vf.pool, vf.repo_id, hidden, 5).await;
        // The caller may read m1 and m2 only (#3323).
        tdh::grant_repo_access(&vf.pool, m1, vf.user_id).await;
        tdh::grant_repo_access(&vf.pool, m2, vf.user_id).await;

        let (status, json) = search_names(
            vf.router_with_auth(super::router()),
            format!("/{}/search.json?q=aktest", vf.repo_key),
        )
        .await;
        let (paged_status, paged) = search_names(
            vf.router_with_auth(super::router()),
            format!("/{}/search.json?q=aktest&per_page=1", vf.repo_key),
        )
        .await;

        for (id, dir) in [(m1, d1), (m2, d2), (hidden, d3)] {
            tdh::cleanup(&vf.pool, id, Uuid::new_v4()).await;
            let _ = std::fs::remove_dir_all(dir);
        }
        vf.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            json,
            serde_json::json!({
                "results": [
                    {"name": "aktest/lib", "description": "from m2", "url": format!("/composer/{}/p2/aktest/lib.json", vf.repo_key)},
                    {"name": "aktest/util", "description": "", "url": format!("/composer/{}/p2/aktest/util.json", vf.repo_key)},
                ],
                "total": 2,
            }),
            "one hit per name, from the higher-priority member, none from an unreadable member"
        );
        assert_eq!(paged_status, axum::http::StatusCode::OK);
        assert_eq!(paged["results"].as_array().map(Vec::len), Some(1));
        assert_eq!(paged["total"], 2);
        assert!(paged["next"].as_str().is_some_and(|n| n.contains("page=2")));
    }

    /// A Remote's search stays local in 1.12.4 (#6285): the free-text term is
    /// not sent upstream, so a Remote still answers the empty 200.
    #[tokio::test]
    async fn remote_search_is_not_forwarded_upstream_6285() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(
                    serde_json::json!({"results": [{"name": "monolog/monolog"}], "total": 1})
                        .to_string(),
                ),
            )
            .expect(0)
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

        let (status, json) = search_names(
            tdh::router_anon(super::router(), state),
            format!("/{}/search.json?q=monolog", fx.repo_key),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(json, serde_json::json!({"results": [], "total": 0}));
        server.verify().await;
    }

    // -- Upstream search forwarding, opt-in per Remote (#6332) -------------

    async fn opt_in_upstream_search(pool: &PgPool, repo_id: Uuid) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, 'true') \
             ON CONFLICT (repository_id, key) DO UPDATE SET value = 'true'",
        )
        .bind(repo_id)
        .bind(super::super::composer_upstream_search::CONFIG_KEY)
        .execute(pool)
        .await
        .expect("opt in");
    }

    fn upstream_answer(names: &[&str]) -> wiremock::ResponseTemplate {
        let results: Vec<_> = names
            .iter()
            .map(|n| serde_json::json!({"name": n, "description": format!("up {n}"), "url": "https://x"}))
            .collect();
        wiremock::ResponseTemplate::new(200).set_body_string(
            serde_json::json!({"results": results, "total": names.len()}).to_string(),
        )
    }

    /// Opted in, a Remote's search returns the upstream's hits re-pointed at
    /// the Remote, and an identical search inside the TTL reads nothing
    /// upstream (one read for two searches).
    #[tokio::test]
    async fn remote_search_forwards_when_opted_in_and_shares_one_read_6332() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .and(query_param("q", "monolog"))
            .and(query_param("per_page", "15"))
            .and(query_param("page", "1"))
            .respond_with(upstream_answer(&["monolog/monolog", "../evil"]))
            .expect(1)
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        opt_in_upstream_search(&fx.pool, fx.repo_id).await;

        let uri = format!("/{}/search.json?q=monolog", fx.repo_key);
        let (status, json) = search_names(
            tdh::router_anon(super::router(), state.clone()),
            uri.clone(),
        )
        .await;
        let (again_status, again) =
            search_names(tdh::router_anon(super::router(), state), uri).await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            json,
            serde_json::json!({
                "results": [{
                    "name": "monolog/monolog",
                    "description": "up monolog/monolog",
                    "url": format!("/composer/{}/p2/monolog/monolog.json", fx.repo_key),
                }],
                // The unusable `../evil` is not returned, so not counted.
                "total": 1,
            })
        );
        assert_eq!(again_status, axum::http::StatusCode::OK);
        assert_eq!(again, json);
        server.verify().await;
    }

    /// Opted in, an upstream that is down costs the search nothing but its
    /// hits: 200 with the local answer, the Remote named as missing.
    #[tokio::test]
    async fn remote_search_fails_soft_when_the_upstream_is_down_6332() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        opt_in_upstream_search(&fx.pool, fx.repo_id).await;

        let (status, body, headers) = tdh::send_with_headers(
            tdh::router_anon(super::router(), state),
            tdh::get(format!("/{}/search.json?q=monolog", fx.repo_key)),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json, serde_json::json!({"results": [], "total": 0}));
        assert_eq!(
            headers
                .get(proxy_helpers::PARTIAL_MEMBERS_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(fx.repo_key.as_str())
        );
    }

    /// A Virtual merges hosted hits first, then an opted-in Remote member's
    /// upstream hits, one per name; a Remote member that did not opt in is
    /// never asked; a curation `block` on the forwarding Remote drops a hit.
    #[tokio::test]
    async fn virtual_search_merges_hosted_then_opted_in_upstreams_6332() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer};

        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (local, _lk, ld) = tdh::create_repo(&vf.pool, "local", "composer").await;
        let meta = Some(serde_json::json!({"composer": {"description": "hosted"}}));
        insert_artifact(&vf.pool, local, "aktest/lib", "1.0.0", "u1", meta).await;

        let on = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(upstream_answer(&[
                "aktest/lib",
                "aktest/remote",
                "aktest/blocked",
            ]))
            .expect(1)
            .mount(&on)
            .await;
        let off = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(upstream_answer(&["aktest/never"]))
            .expect(0)
            .mount(&off)
            .await;
        let (remote_on, _k1, d1) = tdh::create_repo(&vf.pool, "remote", "composer").await;
        let (remote_off, _k2, d2) = tdh::create_repo(&vf.pool, "remote", "composer").await;
        for (id, url) in [(remote_on, on.uri()), (remote_off, off.uri())] {
            sqlx::query(
                "UPDATE repositories SET upstream_url = $1, curation_enabled = true, \
                 curation_default_action = 'allow' WHERE id = $2",
            )
            .bind(url)
            .bind(id)
            .execute(&vf.pool)
            .await
            .expect("remote member");
        }
        sqlx::query(
            "INSERT INTO curation_rules (staging_repo_id, package_pattern, version_constraint, \
             architecture, action, priority, reason, created_by) \
             VALUES ($1, 'aktest/blocked', '*', '*', 'block', 100, '#6332 test block', $2)",
        )
        .bind(remote_on)
        .bind(vf.user_id)
        .execute(&vf.pool)
        .await
        .expect("block rule");
        opt_in_upstream_search(&vf.pool, remote_on).await;
        add_member(&vf.pool, vf.repo_id, local, 0).await;
        add_member(&vf.pool, vf.repo_id, remote_on, 5).await;
        add_member(&vf.pool, vf.repo_id, remote_off, 10).await;
        for m in [local, remote_on, remote_off] {
            tdh::grant_repo_access(&vf.pool, m, vf.user_id).await;
        }
        let cache = tempfile::tempdir().expect("proxy cache dir");
        let state = tdh::build_state_with_proxy(
            vf.pool.clone(),
            cache.path().to_str().unwrap(),
            tdh::build_proxy_service_with_fs(vf.pool.clone(), cache.path().to_str().unwrap()),
        );
        let auth = tdh::make_auth(vf.user_id, &vf.username);

        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/search.json?q=aktest", vf.repo_key)),
        )
        .await;
        let _ = sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
            .bind(remote_on)
            .execute(&vf.pool)
            .await;
        for (id, dir) in [(local, ld), (remote_on, d1), (remote_off, d2)] {
            tdh::cleanup(&vf.pool, id, Uuid::new_v4()).await;
            let _ = std::fs::remove_dir_all(dir);
        }
        vf.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let hit = |name: &str, d: &str| {
            serde_json::json!({"name": name, "description": d,
                "url": format!("/composer/{}/p2/{name}.json", vf.repo_key)})
        };
        assert_eq!(
            json,
            serde_json::json!({
                "results": [hit("aktest/lib", "hosted"), hit("aktest/remote", "up aktest/remote")],
                // 1 hosted + 3 upstream, less the curated-out hit and the
                // name the hosted member already returned: what is returned.
                "total": 2,
            })
        );
        on.verify().await;
        off.verify().await;
    }

    /// A Virtual with hosted hits serves them when its forwarded member is
    /// down; with nothing found at all it answers 503, since "no such
    /// package" is unknowable while a member is down (#5495).
    #[tokio::test]
    async fn virtual_search_with_a_down_member_serves_local_or_503_6332() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (local, _lk, ld) = tdh::create_repo(&vf.pool, "local", "composer").await;
        insert_artifact(&vf.pool, local, "aktest/lib", "1.0.0", "u2", None).await;
        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&down)
            .await;
        let (remote, _rk, rd) = tdh::create_repo(&vf.pool, "remote", "composer").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(down.uri())
            .bind(remote)
            .execute(&vf.pool)
            .await
            .expect("remote member");
        opt_in_upstream_search(&vf.pool, remote).await;
        add_member(&vf.pool, vf.repo_id, local, 0).await;
        add_member(&vf.pool, vf.repo_id, remote, 5).await;
        for m in [local, remote] {
            tdh::grant_repo_access(&vf.pool, m, vf.user_id).await;
        }
        let cache = tempfile::tempdir().expect("proxy cache dir");
        let state = tdh::build_state_with_proxy(
            vf.pool.clone(),
            cache.path().to_str().unwrap(),
            tdh::build_proxy_service_with_fs(vf.pool.clone(), cache.path().to_str().unwrap()),
        );
        let auth = tdh::make_auth(vf.user_id, &vf.username);
        let ask = |q: &str| {
            tdh::send(
                tdh::router_with_auth(super::router(), state.clone(), auth.clone()),
                tdh::get(format!("/{}/search.json?q={q}", vf.repo_key)),
            )
        };
        let (found_status, found_body) = ask("aktest").await;
        let (none_status, _) = ask("nothing-matches-this").await;
        for (id, dir) in [(local, ld), (remote, rd)] {
            tdh::cleanup(&vf.pool, id, Uuid::new_v4()).await;
            let _ = std::fs::remove_dir_all(dir);
        }
        vf.teardown().await;

        assert_eq!(found_status, axum::http::StatusCode::OK);
        let found: serde_json::Value = serde_json::from_slice(&found_body).unwrap();
        assert_eq!(found["total"], 1);
        assert_eq!(found["results"][0]["name"], "aktest/lib");
        assert_eq!(none_status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    /// No hosted hit, one forwarding Remote whose every hit curation drops,
    /// one forwarding Remote down: nothing is returned while a member was
    /// unavailable, so the Virtual answers the #5495 503, not an empty 200.
    #[tokio::test]
    async fn virtual_search_with_everything_curated_out_and_a_member_down_is_503_6332() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let curated = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(upstream_answer(&["evil/one", "evil/two"]))
            .mount(&curated)
            .await;
        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        let (r_cur, _k1, d1) = tdh::create_repo(&vf.pool, "remote", "composer").await;
        let (r_down, _k2, d2) = tdh::create_repo(&vf.pool, "remote", "composer").await;
        for (id, url, curation) in [(r_cur, curated.uri(), true), (r_down, down.uri(), false)] {
            sqlx::query(
                "UPDATE repositories SET upstream_url = $1, curation_enabled = $2, \
                 curation_default_action = 'allow' WHERE id = $3",
            )
            .bind(url)
            .bind(curation)
            .bind(id)
            .execute(&vf.pool)
            .await
            .expect("remote member");
            opt_in_upstream_search(&vf.pool, id).await;
        }
        sqlx::query(
            "INSERT INTO curation_rules (staging_repo_id, package_pattern, version_constraint, \
             architecture, action, priority, reason, created_by) \
             VALUES ($1, 'evil/*', '*', '*', 'block', 100, '#6332 test block', $2)",
        )
        .bind(r_cur)
        .bind(vf.user_id)
        .execute(&vf.pool)
        .await
        .expect("block rule");
        add_member(&vf.pool, vf.repo_id, r_cur, 0).await;
        add_member(&vf.pool, vf.repo_id, r_down, 5).await;
        for m in [r_cur, r_down] {
            tdh::grant_repo_access(&vf.pool, m, vf.user_id).await;
        }
        let cache = tempfile::tempdir().expect("proxy cache dir");
        let state = tdh::build_state_with_proxy(
            vf.pool.clone(),
            cache.path().to_str().unwrap(),
            tdh::build_proxy_service_with_fs(vf.pool.clone(), cache.path().to_str().unwrap()),
        );
        let auth = tdh::make_auth(vf.user_id, &vf.username);
        let (status, _) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/search.json?q=evil", vf.repo_key)),
        )
        .await;
        let _ = sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
            .bind(r_cur)
            .execute(&vf.pool)
            .await;
        for (id, dir) in [(r_cur, d1), (r_down, d2)] {
            tdh::cleanup(&vf.pool, id, Uuid::new_v4()).await;
            let _ = std::fs::remove_dir_all(dir);
        }
        vf.teardown().await;
        assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn merged_total_counts_only_returned_hits_6332() {
        let hit = |n: &str| serde_json::json!({"name": n});
        let merged = merge_search_pages(vec![
            SearchPage {
                results: vec![hit("a/a")],
                total: 1,
                has_next: false,
            },
            SearchPage {
                results: vec![hit("a/a"), hit("b/b")],
                total: 2,
                has_next: false,
            },
        ]);
        assert_eq!(merged.results.len(), 2);
        assert_eq!(merged.total, 2);
        // A later page another source has stays counted (upper bound).
        let paged = merge_search_pages(vec![SearchPage {
            results: vec![hit("c/c")],
            total: 30,
            has_next: true,
        }]);
        assert_eq!((paged.total, paged.has_next), (30, true));
    }

    // -- Virtual repo: priority order — first member with the package wins -

    #[tokio::test]
    async fn virtual_p2_respects_member_priority() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (m1, _k1, d1) = tdh::create_repo(&vf.pool, "local", "composer").await;
        let (m2, _k2, d2) = tdh::create_repo(&vf.pool, "local", "composer").await;
        // Both members hold the same package at different versions.
        insert_artifact(&vf.pool, m1, "dup/pkg", "1.0.0", "v1hash", None).await;
        insert_artifact(&vf.pool, m2, "dup/pkg", "2.0.0", "v2hash", None).await;
        // m2 has higher priority (lower number) so it should win.
        add_member(&vf.pool, vf.repo_id, m1, 10).await;
        add_member(&vf.pool, vf.repo_id, m2, 0).await;
        // Entitle the caller on BOTH private members — see the #3323 note on
        // `virtual_p2_resolves_from_local_member`. Granting both keeps the
        // subject of this test the PRIORITY order, not the authorization: if
        // the filter silently dropped one member the winner would change and
        // this assertion would catch it.
        tdh::grant_repo_access(&vf.pool, m1, vf.user_id).await;
        tdh::grant_repo_access(&vf.pool, m2, vf.user_id).await;

        let app = vf.router_with_auth(super::router());
        let req = tdh::get(format!("/{}/p2/dup/pkg.json", vf.repo_key));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let json = body_json(&body).await;
        let versions = json["packages"]["dup/pkg"].as_array().unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(
            versions[0]["version"], "2.0.0",
            "higher-priority member (priority 0) must win the first-hit resolution"
        );

        tdh::cleanup(&vf.pool, m1, Uuid::new_v4()).await;
        tdh::cleanup(&vf.pool, m2, Uuid::new_v4()).await;
        let _ = std::fs::remove_dir_all(d1);
        let _ = std::fs::remove_dir_all(d2);
        vf.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #1652: remote dist-URL rewrite + resolve (pure, DB-free)
    // -----------------------------------------------------------------------

    fn packagist_v2_doc() -> serde_json::Value {
        serde_json::json!({
            "minified": "composer/2.0",
            "packages": {
                "monolog/monolog": [{
                    "name": "monolog/monolog",
                    "version": "2.0.0",
                    "require": {"php": ">=7.2"},
                    "dist": {
                        "type": "zip",
                        "url": "https://api.github.com/repos/Seldaek/monolog/zipball/aaa111",
                        "reference": "aaa111",
                        "shasum": "da39a3ee5e6b4b0d3255bfef95601890afd80709"
                    }
                }]
            }
        })
    }

    #[test]
    fn test_rewrite_remote_dist_urls_v2_array() {
        let mut doc = packagist_v2_doc();
        rewrite_remote_dist_urls("https://ak.example.com", "php-remote", &mut doc);
        let entry = &doc["packages"]["monolog/monolog"][0];
        assert_eq!(
            entry["dist"]["url"],
            "https://ak.example.com/composer/php-remote/dist/monolog/monolog/2.0.0/aaa111.zip"
        );
        // reference, minified, and unrelated fields preserved, the upstream
        // shasum served empty (#6767).
        assert_eq!(entry["dist"]["reference"], "aaa111");
        assert_eq!(entry["dist"]["shasum"], "");
        assert_eq!(entry["dist"]["type"], "zip");
        assert_eq!(entry["require"]["php"], ">=7.2");
        assert_eq!(doc["minified"], "composer/2.0");
    }

    #[test]
    fn test_rewrite_remote_dist_urls_v1_object() {
        // Legacy v1 wire shape: packages -> name -> {version -> entry}.
        let mut doc = serde_json::json!({
            "packages": {
                "monolog/monolog": {
                    "1.0.0": {
                        "version": "1.0.0",
                        "dist": {
                            "type": "zip",
                            "url": "https://codeload.github.com/x/y/zip/bbb222",
                            "reference": "bbb222",
                            "shasum": ""
                        }
                    }
                }
            }
        });
        rewrite_remote_dist_urls("https://ak.example.com", "legacy", &mut doc);
        let entry = &doc["packages"]["monolog/monolog"]["1.0.0"];
        assert_eq!(
            entry["dist"]["url"],
            "https://ak.example.com/composer/legacy/dist/monolog/monolog/1.0.0/bbb222.zip"
        );
        assert_eq!(entry["dist"]["reference"], "bbb222");
    }

    #[test]
    fn test_rewrite_remote_dist_urls_entry_without_dist_untouched() {
        let mut doc = serde_json::json!({
            "packages": {
                "vendor/pkg": [{"name": "vendor/pkg", "version": "9.9.9"}]
            }
        });
        rewrite_remote_dist_urls("https://ak.example.com", "k", &mut doc);
        assert!(doc["packages"]["vendor/pkg"][0].get("dist").is_none());
    }

    #[test]
    fn test_rewrite_remote_metadata_body_non_json_passthrough() {
        let raw = bytes::Bytes::from_static(b"<html>not json</html>");
        let out = rewrite_remote_metadata_body("https://ak.example.com", "k", &raw);
        assert_eq!(out, raw, "non-JSON upstream body is served verbatim");
    }

    #[test]
    fn test_rewrite_remote_metadata_body_rewrites() {
        let raw = bytes::Bytes::from(packagist_v2_doc().to_string());
        let out = rewrite_remote_metadata_body("https://ak.example.com", "php-remote", &raw);
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            parsed["packages"]["monolog/monolog"][0]["dist"]["url"],
            "https://ak.example.com/composer/php-remote/dist/monolog/monolog/2.0.0/aaa111.zip"
        );
    }

    /// #2370 regression gate: the rewritten remote `dist.url` must be an
    /// ABSOLUTE http(s) URL rooted at the request base URL. Composer does not
    /// resolve a root-relative dist.url against the repository URL, so a
    /// relative form makes it fall back to a source clone and bypass the
    /// proxy cache.
    #[test]
    fn test_rewrite_remote_dist_url_is_absolute() {
        let base = "https://ak.example.com";
        let mut doc = packagist_v2_doc();
        rewrite_remote_dist_urls(base, "php-remote", &mut doc);
        let url = doc["packages"]["monolog/monolog"][0]["dist"]["url"]
            .as_str()
            .unwrap();
        assert!(
            url.starts_with(&format!("{}/composer/php-remote/dist/", base)),
            "dist.url must be prefixed with the request base URL, got {url}"
        );
        let parsed = url::Url::parse(url).expect("dist.url must be a valid absolute URL");
        assert!(
            parsed.scheme() == "http" || parsed.scheme() == "https",
            "dist.url must be http(s), got {}",
            parsed.scheme()
        );
    }

    #[test]
    fn test_find_remote_dist_by_reference() {
        let doc = packagist_v2_doc();
        let (url, shasum) = find_remote_dist(&doc, "monolog/monolog", "2.0.0", "aaa111").unwrap();
        assert_eq!(
            url,
            "https://api.github.com/repos/Seldaek/monolog/zipball/aaa111"
        );
        assert_eq!(
            shasum.as_deref(),
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
    }

    /// #6767: a dist URL only ever fills the cache key of the entry it was
    /// served for, so a request naming another reference or version of the
    /// same package finds nothing.
    #[test]
    fn test_find_remote_dist_needs_the_served_version_and_reference() {
        let doc = packagist_v2_doc();
        assert!(find_remote_dist(&doc, "monolog/monolog", "2.0.0", "no-such-ref").is_none());
        assert!(find_remote_dist(&doc, "monolog/monolog", "9.9.9", "aaa111").is_none());
    }

    /// #6767: an entry without a `reference` is found by the segment its
    /// rewritten URL carries, the upstream shasum, then the version.
    #[test]
    fn test_find_remote_dist_without_reference_matches_the_served_segment() {
        let doc = serde_json::json!({ "packages": { "v/p": [
            {"version": "1.0.0", "dist": {"url": "https://h/a.zip", "shasum": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}},
            {"version": "2.0.0", "dist": {"url": "https://h/b.zip"}},
        ]}});
        let mut rewritten = doc.clone();
        rewrite_remote_dist_urls("https://ak", "k", &mut rewritten);
        for (n, version) in ["1.0.0", "2.0.0"].iter().enumerate() {
            let url = rewritten["packages"]["v/p"][n]["dist"]["url"]
                .as_str()
                .unwrap();
            let segment = url.rsplit('/').next().unwrap().trim_end_matches(".zip");
            assert_eq!(
                segment, *version,
                "no reference: the version, not the shasum"
            );
            assert!(
                find_remote_dist(&doc, "v/p", version, segment).is_some(),
                "{url}"
            );
        }
        // A lockfile written before #6767 ends the URL in the shasum: it
        // still resolves, to the key of the version segment.
        let sha = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let target = build_remote_dist_target(&doc, "v/p", "1.0.0", sha).expect("legacy segment");
        assert_eq!(
            target.cache_path, "dist/v/p/1.0.0/1.0.0.zip",
            "no reference: never pinned"
        );
    }

    /// #6767 N4: an upstream reference outside the route's charset is served
    /// as a stable hashed segment the route accepts and resolves.
    #[test]
    fn test_unroutable_reference_is_served_hashed() {
        let doc = serde_json::json!({ "packages": { "v/p": [
            {"version": "1.0.0", "dist": {"url": "https://h/a.zip", "reference": "feature/x y"}},
        ]}});
        let mut rewritten = doc.clone();
        rewrite_remote_dist_urls("https://ak", "k", &mut rewritten);
        let url = rewritten["packages"]["v/p"][0]["dist"]["url"]
            .as_str()
            .unwrap();
        let segment = url.rsplit('/').next().unwrap().trim_end_matches(".zip");
        assert!(is_valid_dist_reference(segment), "{segment}");
        assert!(find_remote_dist(&doc, "v/p", "1.0.0", segment).is_some());
        assert_eq!(
            rewritten["packages"]["v/p"][0]["dist"]["reference"],
            "feature/x y"
        );
    }

    #[test]
    fn test_find_remote_dist_missing_returns_none() {
        let doc = packagist_v2_doc();
        assert!(find_remote_dist(&doc, "no/pkg", "1.0.0", "x").is_none());
    }

    #[test]
    fn test_find_remote_dist_empty_shasum_is_none() {
        let doc = serde_json::json!({
            "packages": {"v/p": [{"version": "1.0.0", "dist": {"url": "https://h/z", "reference": "r", "shasum": ""}}]}
        });
        let (_url, shasum) = find_remote_dist(&doc, "v/p", "1.0.0", "r").unwrap();
        assert!(shasum.is_none(), "empty shasum must be treated as absent");
    }

    #[test]
    fn test_split_url_base_and_path() {
        let (base, path) =
            split_url_base_and_path("https://api.github.com/repos/x/y/zipball/ref").unwrap();
        assert_eq!(base, "https://api.github.com");
        assert_eq!(path, "repos/x/y/zipball/ref");
        // #6767: the query names the archive on a gateway or signed URL.
        let (_, path) =
            split_url_base_and_path("https://gw.example/dl/a-v1-713841.zip?token=abc&x=1").unwrap();
        assert_eq!(path, "dl/a-v1-713841.zip?token=abc&x=1");
    }

    #[test]
    fn test_split_url_base_and_path_rejects_non_http() {
        assert!(split_url_base_and_path("ftp://h/f.zip").is_none());
        assert!(split_url_base_and_path("not-a-url").is_none());
        assert!(split_url_base_and_path("https://api.github.com").is_none());
    }

    /// #6767: by version and reference, never by the upstream shasum, which
    /// an upstream that builds archives on request changes per document; only
    /// a checked fill goes under the pinned root.
    #[test]
    fn test_composer_dist_cache_path_pins_the_reference() {
        assert_eq!(
            composer_dist_cache_path("monolog/monolog", "2.0.0", "aaa111", true),
            "dist-pinned/monolog/monolog/2.0.0/aaa111.zip"
        );
        assert_eq!(
            composer_dist_cache_path("monolog/monolog", "2.0.0", "aaa111", false),
            "dist/monolog/monolog/2.0.0/aaa111.zip"
        );
    }

    #[test]
    fn test_build_remote_dist_target_happy_path() {
        let doc = packagist_v2_doc();
        let target = build_remote_dist_target(&doc, "monolog/monolog", "2.0.0", "aaa111")
            .expect("public github dist URL must resolve");
        assert_eq!(target.fetch_base, "https://api.github.com");
        assert_eq!(
            target.fetch_path,
            "https://api.github.com/repos/Seldaek/monolog/zipball/aaa111"
        );
        // #6767: pinned by reference, the upstream sha1 kept for the fill.
        assert_eq!(
            target.cache_path,
            "dist-pinned/monolog/monolog/2.0.0/aaa111.zip"
        );
        assert_eq!(
            target.expected_sha1.as_deref(),
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
    }

    #[test]
    fn test_build_remote_dist_target_rejects_link_local_ssrf() {
        let doc = serde_json::json!({
            "packages": {"v/p": [{"version": "1.0.0", "dist": {"url": "http://169.254.169.254/latest/meta-data/", "reference": "r"}}]}
        });
        let err = build_remote_dist_target(&doc, "v/p", "1.0.0", "r")
            .expect_err("link-local dist URL must be refused");
        assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_build_remote_dist_target_rejects_loopback_ssrf() {
        let doc = serde_json::json!({
            "packages": {"v/p": [{"version": "1.0.0", "dist": {"url": "http://127.0.0.1:8080/x.zip", "reference": "r"}}]}
        });
        let err = build_remote_dist_target(&doc, "v/p", "1.0.0", "r")
            .expect_err("loopback dist URL must be refused");
        assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_build_remote_dist_target_missing_version_404() {
        let doc = packagist_v2_doc();
        let err = build_remote_dist_target(&doc, "monolog/monolog", "9.9.9", "nope")
            .expect_err("absent version/reference must 404");
        assert_eq!(err.status(), axum::http::StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // Advertised-location conformance (#2657 / #2361 class)
    //
    // The `build_version_entry` unit tests prove the builder emits a `dist.url`
    // string; only routing that URL against the REAL router proves a Composer
    // client can actually download the package. Regression guard: a
    // root-relative or wrongly-shaped `dist.url` passes every metadata test yet
    // 404s (or fails a filesystem-path open) on `composer install` (#2361).
    // -----------------------------------------------------------------------

    /// The Composer routes mounted exactly where `api::routes` nests them. The
    /// advertised `dist.url` is absolute and carries the `/composer` prefix, so
    /// a router mounted at the root could not resolve it.
    fn mounted_router() -> Router<SharedState> {
        Router::new().nest("/composer", super::router())
    }

    /// Resolve an advertised URL against the document that carried it and return
    /// the path+query to request (dropping any fragment).
    fn resolve_advertised(document_url: &str, advertised: &str) -> String {
        let base = reqwest::Url::parse(document_url).expect("document url");
        let joined = base.join(advertised).expect("advertised url must resolve");
        joined[url::Position::BeforePath..url::Position::AfterQuery].to_string()
    }

    /// The `dist.url` the `p2` metadata document advertises for a locally-hosted
    /// package must resolve against the real download route and serve the
    /// published archive bytes.
    #[tokio::test]
    async fn test_advertised_dist_url_resolves_against_real_router() {
        let Some(f) = tdh::Fixture::setup("local", "composer").await else {
            return;
        };

        let full_name = "acme/widget";
        let version = "1.0.0";
        let archive: &[u8] = b"PK\x03\x04 composer package archive bytes";

        // Seed a hosted package with the archive's own sha256 and size: the
        // download route finds the row by the digest, which the advertised
        // `dist.reference` carries, and checks the stored bytes against both.
        let sha256 = format!("{:x}", Sha256::digest(archive));
        insert_artifact(&f.pool, f.repo_id, full_name, version, &sha256, None).await;
        sqlx::query("UPDATE artifacts SET size_bytes = $2 WHERE repository_id = $1")
            .bind(f.repo_id)
            .bind(archive.len() as i64)
            .execute(&f.pool)
            .await
            .expect("record the archive's size");
        // Write the archive bytes at the exact storage key `insert_artifact` derives.
        let storage_key = format!("composer/{full_name}/{version}/{sha256}.zip");
        proxy_helpers::put_artifact_bytes(
            &f.state,
            &f.repo_info("local", None),
            &storage_key,
            bytes::Bytes::from_static(archive),
        )
        .await
        .expect("write archive bytes");

        let (vendor, package) = full_name.split_once('/').unwrap();
        let meta_path = format!("/composer/{}/p2/{}/{}.json", f.repo_key, vendor, package);
        let meta_doc_url = format!("http://ak.test{meta_path}");
        let (meta_status, meta_body) =
            tdh::send(f.router_anon(mounted_router()), tdh::get(meta_path.clone())).await;
        let meta: serde_json::Value = serde_json::from_slice(&meta_body).unwrap_or_default();
        let dist_url = meta["packages"][full_name][0]["dist"]["url"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        let (dl_status, dl_body) = if dist_url.is_empty() {
            (axum::http::StatusCode::NOT_FOUND, bytes::Bytes::new())
        } else {
            let path = resolve_advertised(&meta_doc_url, &dist_url);
            tdh::send(f.router_anon(mounted_router()), tdh::get(path)).await
        };

        f.teardown().await;

        assert_eq!(meta_status, axum::http::StatusCode::OK, "p2 metadata");
        assert!(!dist_url.is_empty(), "metadata must advertise a dist.url");
        assert_eq!(
            dl_status,
            axum::http::StatusCode::OK,
            "the advertised dist.url ({dist_url}) must resolve, not 404"
        );
        assert_eq!(
            &dl_body[..],
            archive,
            "the advertised dist.url must serve the published archive bytes"
        );
    }

    /// #4951: a Composer Virtual over a Packagist-style Remote must serve the
    /// package's metadata and its dist archive through the virtual key.
    ///
    /// The upstream advertises the real off-registry dist URL in its `p2`
    /// document (the Packagist shape: `.../p2/<vendor>/<package>.json` plus a
    /// dist URL on another host). A non-scanning Remote member under a Virtual
    /// used to answer 404 for the dist because the virtual walk synthesized
    /// `dist/<vendor>/<package>/<version>/<ref>.zip` against the member's
    /// upstream base, which no Packagist-style upstream serves. The same walk
    /// also served the member's metadata verbatim, so the advertised `dist.url`
    /// bypassed the virtual repo entirely. Both directions are asserted here.
    #[tokio::test]
    async fn virtual_remote_member_resolves_packagist_metadata_and_dist_4951() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const NAME: &str = "dtf/vulnpkg";
        const REFERENCE: &str = "0123456789abcdef0123456789abcdef01234567";
        let archive: &[u8] = b"PK\x03\x04 composer package archive bytes";

        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let metadata = serde_json::json!({
            "packages": {
                NAME: [{
                    "name": NAME,
                    "version": "1.0.0",
                    "dist": {
                        "type": "zip",
                        "url": format!("{}/composer/zipball/vulnpkg.zip", server.uri()),
                        "reference": REFERENCE,
                    }
                }]
            }
        });
        Mock::given(method("GET"))
            .and(path(format!("/composer/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(metadata.to_string()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/composer/zipball/vulnpkg.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.to_vec()))
            .mount(&server)
            .await;

        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "remote", "composer").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/composer", server.uri()))
            .bind(member_id)
            .execute(&vf.pool)
            .await
            .expect("set member upstream");
        add_member(&vf.pool, vf.repo_id, member_id, 0).await;
        tdh::grant_repo_access(&vf.pool, member_id, vf.user_id).await;

        let cache = tempfile::tempdir().expect("proxy cache dir");
        let state = tdh::build_state_with_proxy(
            vf.pool.clone(),
            cache.path().to_str().unwrap(),
            tdh::build_proxy_service_with_fs(vf.pool.clone(), cache.path().to_str().unwrap()),
        );
        let auth = tdh::make_auth(vf.user_id, &vf.username);

        let (meta_status, meta_body) = tdh::send(
            tdh::router_with_auth(super::router(), state.clone(), auth.clone()),
            tdh::get(format!("/{}/p2/{NAME}.json", vf.repo_key)),
        )
        .await;
        assert_eq!(meta_status, StatusCode::OK, "virtual p2 metadata");
        let meta: serde_json::Value = serde_json::from_slice(&meta_body).expect("metadata is JSON");
        let dist_url = meta["packages"][NAME][0]["dist"]["url"]
            .as_str()
            .expect("metadata advertises dist.url");
        assert!(
            dist_url.contains(&format!("/composer/{}/dist/{NAME}/", vf.repo_key)),
            "the virtual metadata must route downloads back through the virtual repo, got {dist_url}"
        );

        let (dist_status, dist_body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/dist/{NAME}/1.0.0/{REFERENCE}.zip",
                vf.repo_key
            )),
        )
        .await;
        assert_eq!(
            dist_status,
            StatusCode::OK,
            "a non-scanning Remote member's dist must resolve from its own metadata"
        );
        assert_eq!(
            &dist_body[..],
            archive,
            "the virtual must stream the member's real dist bytes"
        );

        tdh::cleanup(&vf.pool, member_id, Uuid::new_v4()).await;
        let _ = std::fs::remove_dir_all(member_dir);
        vf.teardown().await;
    }
}

/// #6767: a Composer Remote over an upstream that builds dist archives on
/// request (a new zip, a new `shasum` and a new URL with a query string per
/// metadata document) and that keeps its metadata under its own
/// `metadata-url`, through the real router against wiremock upstreams.
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod remote_dist_6767 {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use uuid::Uuid;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    const NAME: &str = "acme/widget";
    const REFERENCE: &str = "0123456789abcdef0123456789abcdef01234567";

    fn sha1_hex(bytes: &[u8]) -> String {
        use sha1::Digest as _;
        hex::encode(sha1::Sha1::digest(bytes))
    }

    /// A v2 metadata document with one version whose dist lives at `url`.
    fn doc(url: &str, shasum: &str) -> String {
        serde_json::json!({
            "minified": "composer/2.0",
            "packages": { NAME: [{
                "name": NAME,
                "version": "1.0.0",
                "dist": {
                    "type": "zip",
                    "url": url,
                    "reference": REFERENCE,
                    "shasum": shasum,
                },
            }]},
        })
        .to_string()
    }

    /// Answers `bodies[phase]`, the phase being moved by the test, so an
    /// upstream can publish a new document between two client requests.
    #[derive(Clone)]
    struct Phased {
        phase: Arc<AtomicUsize>,
        bodies: Arc<Vec<Vec<u8>>>,
    }

    impl Respond for Phased {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let at = self.phase.load(Ordering::SeqCst).min(self.bodies.len() - 1);
            ResponseTemplate::new(200).set_body_bytes(self.bodies[at].clone())
        }
    }

    /// A second wiremock on the same allowed address as `first`, so it is
    /// another origin the outbound policy admits.
    async fn second_server(first: &MockServer) -> MockServer {
        let listener =
            std::net::TcpListener::bind((first.address().ip(), 0)).expect("bind second upstream");
        MockServer::builder().listener(listener).start().await
    }

    /// Metadata is revalidated on every request (`cache_ttl_secs` 0), so each
    /// client request reads the upstream document of the current phase.
    async fn always_revalidate(pool: &sqlx::PgPool, repo_id: Uuid) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'cache_ttl_secs', '0')",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("cache_ttl_secs override");
    }

    async fn get(app: axum::Router, uri: String) -> (StatusCode, Bytes) {
        tdh::send(app, tdh::get(uri)).await
    }

    /// The status and, unless the response was cut short, the whole body.
    async fn get_whole(app: axum::Router, uri: String) -> (StatusCode, Option<Bytes>) {
        use tower::ServiceExt as _;
        let resp = app.oneshot(tdh::get(uri)).await.expect("oneshot");
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024)
            .await
            .ok();
        (status, body)
    }

    /// Whether `uri` answered 200 with exactly `bytes`, whole.
    async fn serves_whole(app: axum::Router, uri: String, bytes: &[u8]) -> bool {
        let (status, body) = get_whole(app, uri).await;
        status == StatusCode::OK && body.as_deref() == Some(bytes)
    }

    /// A Virtual over one Remote member on `upstream`, revalidating its
    /// metadata every request. Returns the fixture, the member id and its
    /// storage dir, and a router factory.
    async fn virtual_over(
        upstream: &str,
    ) -> Option<(
        tdh::Fixture,
        Uuid,
        std::path::PathBuf,
        tempfile::TempDir,
        crate::api::SharedState,
        crate::api::middleware::auth::AuthExtension,
    )> {
        let vf = tdh::Fixture::setup("virtual", "composer").await?;
        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "remote", "composer").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream)
            .bind(member_id)
            .execute(&vf.pool)
            .await
            .expect("set member upstream");
        always_revalidate(&vf.pool, member_id).await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(vf.repo_id)
        .bind(member_id)
        .execute(&vf.pool)
        .await
        .expect("add virtual member");
        tdh::grant_repo_access(&vf.pool, member_id, vf.user_id).await;
        let cache = tempfile::tempdir().expect("proxy cache dir");
        let state = tdh::build_state_with_proxy(
            vf.pool.clone(),
            cache.path().to_str().unwrap(),
            tdh::build_proxy_service_with_fs(vf.pool.clone(), cache.path().to_str().unwrap()),
        );
        let auth = tdh::make_auth(vf.user_id, &vf.username);
        Some((vf, member_id, member_dir, cache, state, auth))
    }

    fn served_shasum(body: &[u8]) -> String {
        let doc: serde_json::Value = serde_json::from_slice(body).expect("metadata is JSON");
        doc["packages"][NAME][0]["dist"]["shasum"]
            .as_str()
            .unwrap_or("<absent>")
            .to_string()
    }

    fn dist_uri(key: &str) -> String {
        format!("/{key}/dist/{NAME}/1.0.0/{REFERENCE}.zip")
    }

    /// The October gateway names each archive with a query string: the
    /// archive is fetched from the dist URL as published, query included.
    #[tokio::test]
    async fn remote_dist_keeps_the_upstream_query_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let archive = b"PK\x03\x04 the archive the token names".to_vec();
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/dl/widget.zip?token=abc", server.uri()),
                &sha1_hex(&archive),
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .and(query_param("token", "abc"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(b"PK\x03\x04 no token".to_vec()),
            )
            .with_priority(2)
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

        let (status, body) = get(
            tdh::router_anon(super::router(), state),
            dist_uri(&fx.repo_key),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            &archive[..],
            "the dist URL's query must reach the upstream"
        );
    }

    /// A signed or gateway dist URL can carry an unencoded `/` in its query.
    /// A Remote fetches it absolute, as the Virtual walk does, so the relative
    /// path check that refuses a `/` after `?` never sees it.
    #[tokio::test]
    async fn remote_dist_query_with_a_slash_is_fetched_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let archive = b"PK\x03\x04 the archive the gateway names".to_vec();
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/dl?file=builds/widget.zip&sig=abc", server.uri()),
                &sha1_hex(&archive),
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl"))
            .and(query_param("file", "builds/widget.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

        let (status, body) = get(
            tdh::router_anon(super::router(), state),
            dist_uri(&fx.repo_key),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], &archive[..]);
    }

    /// The upstream publishes a new archive (new URL, new `shasum`) with every
    /// document. What the client downloads must match what the metadata it
    /// was served says, and a later lockfile install gets the archive the
    /// first install got.
    #[tokio::test]
    async fn remote_dist_matches_served_metadata_and_is_pinned_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let archives: Vec<Vec<u8>> = (1..=3)
            .map(|n| format!("PK\x03\x04 build {n}").into_bytes())
            .collect();
        let phase = Arc::new(AtomicUsize::new(0));
        let docs = archives
            .iter()
            .enumerate()
            .map(|(n, a)| {
                doc(
                    &format!("{}/dl/widget-{n}.zip?t={n}", server.uri()),
                    &sha1_hex(a),
                )
                .into_bytes()
            })
            .collect();
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(docs),
            })
            .mount(&server)
            .await;
        for (n, archive) in archives.iter().enumerate() {
            Mock::given(method("GET"))
                .and(path(format!("/dl/widget-{n}.zip")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
                .mount(&server)
                .await;
        }
        always_revalidate(&fx.pool, fx.repo_id).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let (meta_status, meta) = get(app(), format!("/{}/p2/{NAME}.json", fx.repo_key)).await;
        phase.store(1, Ordering::SeqCst);
        let (first_status, first) = get(app(), dist_uri(&fx.repo_key)).await;
        phase.store(2, Ordering::SeqCst);
        let (replay_status, replay) = get(app(), dist_uri(&fx.repo_key)).await;
        fx.teardown().await;

        assert_eq!(meta_status, StatusCode::OK);
        assert_eq!(first_status, StatusCode::OK);
        let shasum = served_shasum(&meta);
        assert!(
            shasum.is_empty() || shasum == sha1_hex(&first),
            "served shasum {shasum} does not describe the served archive"
        );
        assert_eq!(replay_status, StatusCode::OK);
        assert_eq!(
            replay, first,
            "a lockfile install after the upstream rebuilt the archive must get the pinned bytes"
        );
    }

    /// An archive that does not match the `shasum` its own document publishes
    /// is refused with 502 and not cached.
    #[tokio::test]
    async fn remote_dist_sha1_mismatch_is_502_and_not_cached_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let bad = b"PK\x03\x04 not what the shasum says".to_vec();
        let good = b"PK\x03\x04 the published archive".to_vec();
        let phase = Arc::new(AtomicUsize::new(0));
        let url = format!("{}/dl/widget.zip", server.uri());
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(&url, &sha1_hex(&good))))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(vec![bad.clone(), good.clone()]),
            })
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let (refused, _) = get(app(), dist_uri(&fx.repo_key)).await;
        phase.store(1, Ordering::SeqCst);
        let (after, body) = get(app(), dist_uri(&fx.repo_key)).await;
        fx.teardown().await;

        assert_eq!(refused, StatusCode::BAD_GATEWAY);
        assert_eq!(after, StatusCode::OK);
        assert_eq!(
            &body[..],
            &good[..],
            "the refused archive must not have been cached"
        );
    }

    /// Scan-on-proxy fills through the buffered gate: a mismatch is refused
    /// there too, before anything is scanned or cached.
    #[tokio::test]
    async fn scanned_remote_dist_sha1_mismatch_is_502_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let bad = b"PK\x03\x04 not what the shasum says".to_vec();
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/dl/widget.zip", server.uri()),
                &sha1_hex(b"something else"),
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bad))
            .mount(&server)
            .await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

        let (status, _) = get(
            tdh::router_anon(super::router(), state),
            dist_uri(&fx.repo_key),
        )
        .await;
        let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }

    /// The same flows through a Virtual over the Remote: the virtual's
    /// metadata serves no upstream `shasum`, the archive is pinned, and a
    /// member whose archive does not match is passed over, nothing cached.
    #[tokio::test]
    async fn virtual_dist_matches_served_metadata_and_refuses_mismatch_6767() {
        let Some(vf) = tdh::Fixture::setup("virtual", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let archives: Vec<Vec<u8>> = (1..=3)
            .map(|n| format!("PK\x03\x04 build {n}").into_bytes())
            .collect();
        let phase = Arc::new(AtomicUsize::new(0));
        let mut docs: Vec<Vec<u8>> = archives
            .iter()
            .enumerate()
            .map(|(n, a)| {
                doc(
                    &format!("{}/dl/widget-{n}.zip?t={n}", server.uri()),
                    &sha1_hex(a),
                )
                .into_bytes()
            })
            .collect();
        // Phase 3: another version whose archive does not match its shasum.
        docs.push(
            serde_json::json!({ "packages": { NAME: [{
                "name": NAME, "version": "2.0.0",
                "dist": {
                    "type": "zip",
                    "url": format!("{}/dl/widget-bad.zip", server.uri()),
                    "reference": REFERENCE,
                    "shasum": sha1_hex(b"something else"),
                },
            }]}})
            .to_string()
            .into_bytes(),
        );
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(docs),
            })
            .mount(&server)
            .await;
        for (n, archive) in archives.iter().enumerate() {
            Mock::given(method("GET"))
                .and(path(format!("/dl/widget-{n}.zip")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/dl/widget-bad.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"PK\x03\x04 bad".to_vec()))
            .mount(&server)
            .await;

        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&vf.pool, "remote", "composer").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(server.uri())
            .bind(member_id)
            .execute(&vf.pool)
            .await
            .expect("set member upstream");
        always_revalidate(&vf.pool, member_id).await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(vf.repo_id)
        .bind(member_id)
        .execute(&vf.pool)
        .await
        .expect("add virtual member");
        tdh::grant_repo_access(&vf.pool, member_id, vf.user_id).await;
        let cache = tempfile::tempdir().expect("proxy cache dir");
        let state = tdh::build_state_with_proxy(
            vf.pool.clone(),
            cache.path().to_str().unwrap(),
            tdh::build_proxy_service_with_fs(vf.pool.clone(), cache.path().to_str().unwrap()),
        );
        let auth = tdh::make_auth(vf.user_id, &vf.username);
        let app = || tdh::router_with_auth(super::router(), state.clone(), auth.clone());
        let bad_uri = format!("/{}/dist/{NAME}/2.0.0/{REFERENCE}.zip", vf.repo_key);

        let (meta_status, meta) = get(app(), format!("/{}/p2/{NAME}.json", vf.repo_key)).await;
        phase.store(1, Ordering::SeqCst);
        let (first_status, first) = get(app(), dist_uri(&vf.repo_key)).await;
        phase.store(2, Ordering::SeqCst);
        let (replay_status, replay) = get(app(), dist_uri(&vf.repo_key)).await;
        phase.store(3, Ordering::SeqCst);
        let bad = b"PK\x03\x04 bad".as_slice();
        let bad_served = serves_whole(app(), bad_uri.clone(), bad).await;
        let bad_again = serves_whole(app(), bad_uri, bad).await;

        tdh::cleanup_member_repo(&vf.pool, member_id, &member_dir).await;
        vf.teardown().await;

        assert_eq!(meta_status, StatusCode::OK);
        let shasum = served_shasum(&meta);
        assert!(
            shasum.is_empty() || shasum == sha1_hex(&first),
            "the virtual served shasum {shasum}, which does not describe the archive it serves"
        );
        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(replay_status, StatusCode::OK);
        assert_eq!(replay, first, "the virtual must serve the pinned archive");
        assert!(
            !bad_served,
            "a mismatched member archive must not be served whole"
        );
        assert!(!bad_again, "a mismatched member archive must not be cached");
    }

    /// B1: a member whose metadata does not name the requested reference is
    /// a miss in the Virtual walk, never a GET of `<upstream>/dist/...` whose
    /// answer would be served and cached under the archive's key.
    #[tokio::test]
    async fn virtual_member_without_the_reference_is_a_miss_6767() {
        const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let Some((vf, member_id, member_dir, _cache, state, auth)) =
            virtual_over(&server.uri()).await
        else {
            return;
        };
        let synthesized = format!("/dist/{NAME}/1.0.0/{OTHER}.zip");
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(doc(&format!("{}/dl/widget.zip", server.uri()), "")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(synthesized.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"PK\x03\x04 not it".to_vec()))
            .mount(&server)
            .await;
        // The dist URL the metadata names for 1.0.0 under its own reference.
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"PK\x03\x04 1.0.0".to_vec()))
            .mount(&server)
            .await;
        let app = || tdh::router_with_auth(super::router(), state.clone(), auth.clone());
        let uri = format!("/{}/dist/{NAME}/1.0.0/{OTHER}.zip", vf.repo_key);

        let (first, _) = get_whole(app(), uri.clone()).await;
        let (second, _) = get_whole(app(), uri).await;
        let asked = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == synthesized)
            .count();
        tdh::cleanup_member_repo(&vf.pool, member_id, &member_dir).await;
        vf.teardown().await;

        assert_ne!(
            first,
            StatusCode::OK,
            "no archive for a reference the metadata does not name"
        );
        assert_ne!(second, StatusCode::OK);
        assert_eq!(asked, 0, "no synthesized dist path may be fetched");
    }

    /// S1: an archive that does not match its sha1 is not an outage of the
    /// member: after more mismatches than the download breaker allows, the
    /// member still serves once its upstream is right again.
    #[tokio::test]
    async fn virtual_sha1_mismatch_does_not_open_the_member_breaker_6767() {
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let Some((vf, member_id, member_dir, _cache, state, auth)) =
            virtual_over(&server.uri()).await
        else {
            return;
        };
        let good = b"PK\x03\x04 the published archive".to_vec();
        let phase = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/dl/widget.zip", server.uri()),
                &sha1_hex(&good),
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(vec![b"PK\x03\x04 rebuilt badly".to_vec(), good.clone()]),
            })
            .mount(&server)
            .await;
        let app = || tdh::router_with_auth(super::router(), state.clone(), auth.clone());

        let breaker = crate::services::virtual_member_breaker::DEFAULT_BREAKER_FAILURES as usize;
        let mut mismatches_served = 0;
        for _ in 0..=breaker {
            if serves_whole(app(), dist_uri(&vf.repo_key), b"PK\x03\x04 rebuilt badly").await {
                mismatches_served += 1;
            }
        }
        phase.store(1, Ordering::SeqCst);
        let (status, body) = get_whole(app(), dist_uri(&vf.repo_key)).await;
        tdh::cleanup_member_repo(&vf.pool, member_id, &member_dir).await;
        vf.teardown().await;

        assert_eq!(mismatches_served, 0, "a mismatch is never served whole");
        assert_eq!(
            status,
            StatusCode::OK,
            "the member's breaker must stay closed"
        );
        assert_eq!(body.as_deref(), Some(good.as_slice()));
    }

    /// Scan-on-proxy serves the pinned archive after the upstream rebuilt it
    /// and published another sha1 for the same reference.
    #[tokio::test]
    async fn scanned_remote_dist_is_pinned_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let archives: Vec<Vec<u8>> = (1..=3)
            .map(|n| format!("PK\x03\x04 scanned build {n} {}", Uuid::new_v4()).into_bytes())
            .collect();
        let phase = Arc::new(AtomicUsize::new(0));
        let docs = archives
            .iter()
            .enumerate()
            .map(|(n, a)| {
                doc(&format!("{}/dl/widget-{n}.zip", server.uri()), &sha1_hex(a)).into_bytes()
            })
            .collect();
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(docs),
            })
            .mount(&server)
            .await;
        for (n, archive) in archives.iter().enumerate() {
            Mock::given(method("GET"))
                .and(path(format!("/dl/widget-{n}.zip")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
                .mount(&server)
                .await;
        }
        always_revalidate(&fx.pool, fx.repo_id).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        phase.store(1, Ordering::SeqCst);
        let (first_status, first) = get(app(), dist_uri(&fx.repo_key)).await;
        phase.store(2, Ordering::SeqCst);
        let (replay_status, replay) = get(app(), dist_uri(&fx.repo_key)).await;
        let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(&first[..], &archives[1][..]);
        assert_eq!(replay_status, StatusCode::OK);
        assert_eq!(
            replay, first,
            "the scanned Remote must serve the pinned archive"
        );
    }

    /// Remove every cached body under `dir`, leaving the sidecars: the
    /// moment between the cache probe and the fetch in which an entry goes
    /// away, made deterministic.
    fn remove_cached_bodies(dir: &std::path::Path) -> usize {
        let mut removed = 0;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(at) = stack.pop() {
            for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.file_name().is_some_and(|n| n == "__content__")
                    && p.to_string_lossy().contains("widget")
                {
                    std::fs::remove_file(&p).expect("remove cached body");
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Item 1 of the #6767 review: an entry whose sidecar still says it is
    /// cached but whose body went away is refetched, and that refill must
    /// match the sha1 of the current document, on the streaming Remote and
    /// through scan-on-proxy alike.
    #[tokio::test]
    async fn refill_of_a_vanished_entry_is_checked_6767() {
        for scan in [false, true] {
            let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
                return;
            };
            let (server, _guard) = tdh::non_loopback_mock_server().await;
            let first = format!("PK\x03\x04 first {}", Uuid::new_v4()).into_bytes();
            let phase = Arc::new(AtomicUsize::new(0));
            let docs = vec![
                doc(
                    &format!("{}/dl/widget.zip", server.uri()),
                    &sha1_hex(&first),
                )
                .into_bytes(),
                doc(
                    &format!("{}/dl/widget.zip", server.uri()),
                    &sha1_hex(b"published"),
                )
                .into_bytes(),
            ];
            Mock::given(method("GET"))
                .and(path(format!("/p2/{NAME}.json")))
                .respond_with(Phased {
                    phase: phase.clone(),
                    bodies: Arc::new(docs),
                })
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/dl/widget.zip"))
                .respond_with(Phased {
                    phase: phase.clone(),
                    bodies: Arc::new(vec![first.clone(), b"PK\x03\x04 not published".to_vec()]),
                })
                .mount(&server)
                .await;
            always_revalidate(&fx.pool, fx.repo_id).await;
            if scan {
                tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
            }
            let (state, cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
            let app = || tdh::router_anon(super::router(), state.clone());

            let filled = serves_whole(app(), dist_uri(&fx.repo_key), &first).await;
            // The cache commit lands after the response; wait for it.
            let mut removed = 0;
            for _ in 0..50 {
                removed = remove_cached_bodies(cache.path());
                if removed > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            phase.store(1, Ordering::SeqCst);
            let refill_served =
                serves_whole(app(), dist_uri(&fx.repo_key), b"PK\x03\x04 not published").await;
            let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
                .bind(fx.repo_id)
                .execute(&fx.pool)
                .await;
            fx.teardown().await;

            assert!(filled, "scan={scan}: the first fill is served");
            assert!(
                removed > 0,
                "scan={scan}: the pinned body was cached on disk"
            );
            assert!(
                !refill_served,
                "scan={scan}: an unchecked refill must not be served whole"
            );
        }
    }

    /// A HEAD against an upstream that refuses HEAD falls back to a GET; an
    /// archive that does not match its sha1 is not committed by it.
    #[tokio::test]
    async fn head_fallback_commits_no_mismatch_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let good = b"PK\x03\x04 the published archive".to_vec();
        let phase = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/dl/widget.zip", server.uri()),
                &sha1_hex(&good),
            )))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path("/dl/widget.zip"))
            .respond_with(ResponseTemplate::new(405))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(vec![b"PK\x03\x04 rebuilt badly".to_vec(), good.clone()]),
            })
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let _ = tdh::send(app(), tdh::head(dist_uri(&fx.repo_key))).await;
        let fell_back = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|r| r.method.as_str() == "GET" && r.url.path() == "/dl/widget.zip");
        phase.store(1, Ordering::SeqCst);
        let (status, body) = get_whole(app(), dist_uri(&fx.repo_key)).await;
        fx.teardown().await;

        assert!(fell_back, "the HEAD fell back to a GET of the archive");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.as_deref(),
            Some(good.as_slice()),
            "the HEAD committed the mismatch"
        );
    }

    /// An archive above the 32 MiB buffer is streamed: a mismatch is cut
    /// short and not cached, a match is served whole.
    #[tokio::test]
    async fn large_remote_dist_mismatch_is_cut_short_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let good: Vec<u8> = (0..33 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        let phase = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path(format!("/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/dl/widget.zip", server.uri()),
                &sha1_hex(&good),
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/widget.zip"))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(vec![bad.clone(), good.clone()]),
            })
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let (bad_status, bad_body) = get_whole(app(), dist_uri(&fx.repo_key)).await;
        phase.store(1, Ordering::SeqCst);
        let good_served = serves_whole(app(), dist_uri(&fx.repo_key), &good).await;
        fx.teardown().await;

        assert!(
            bad_status != StatusCode::OK || bad_body.is_none(),
            "a large mismatch must not be served whole"
        );
        assert!(
            good_served,
            "the mismatch was not cached; the right archive is served whole"
        );
    }

    /// An upstream at its host root whose `packages.json` keeps the documents
    /// under `/composer/p2/%package%.json` (the October gateway): metadata and
    /// dist resolve through its `metadata-url`.
    #[tokio::test]
    async fn remote_follows_metadata_url_at_host_root_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let archive = b"PK\x03\x04 gateway archive".to_vec();
        Mock::given(method("GET"))
            .and(path("/packages.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                serde_json::json!({ "metadata-url": "/composer/p2/%package%.json" }).to_string(),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/composer/p2/{NAME}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc(
                &format!("{}/composer/dl/widget.zip", server.uri()),
                &sha1_hex(&archive),
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/composer/dl/widget.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let (meta_status, _) = get(app(), format!("/{}/p2/{NAME}.json", fx.repo_key)).await;
        let (dist_status, body) = get(app(), dist_uri(&fx.repo_key)).await;
        fx.teardown().await;

        assert_eq!(
            meta_status,
            StatusCode::OK,
            "p2 through the upstream's metadata-url"
        );
        assert_eq!(
            dist_status,
            StatusCode::OK,
            "dist through the upstream's metadata-url"
        );
        assert_eq!(&body[..], &archive[..]);
    }

    /// A `metadata-url` on another origin is fetched without the Remote's
    /// upstream credentials, and one the outbound address policy refuses is
    /// never fetched.
    #[tokio::test]
    async fn off_origin_metadata_url_gets_no_credentials_and_is_ssrf_checked_6767() {
        // `save_upstream_auth` encrypts via `encryption_key()`.
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            return;
        }
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        let other = second_server(&server).await;
        let loopback = MockServer::start().await;
        let phase = Arc::new(AtomicUsize::new(0));
        let roots = vec![
            serde_json::json!({ "metadata-url": format!("{}/p2/%package%.json", other.uri()) })
                .to_string()
                .into_bytes(),
            serde_json::json!({ "metadata-url": format!("{}/p2/%package%.json", loopback.uri()) })
                .to_string()
                .into_bytes(),
        ];
        Mock::given(method("GET"))
            .and(path("/packages.json"))
            .respond_with(Phased {
                phase: phase.clone(),
                bodies: Arc::new(roots),
            })
            .mount(&server)
            .await;
        for upstream in [&other, &loopback] {
            Mock::given(method("GET"))
                .and(path(format!("/p2/{NAME}.json")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string(doc(&format!("{}/dl/widget.zip", upstream.uri()), "")),
                )
                .mount(upstream)
                .await;
        }
        always_revalidate(&fx.pool, fx.repo_id).await;
        let creds = crate::services::upstream_auth::build_credentials_json(
            &crate::services::upstream_auth::UpstreamAuthType::Basic {
                username: "licensee".to_string(),
                password: format!("pw-{}", fx.repo_id),
            },
        );
        crate::services::upstream_auth::save_upstream_auth(&fx.pool, fx.repo_id, "basic", &creds)
            .await
            .expect("save upstream auth");
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let (off_origin, _) = get(app(), format!("/{}/p2/{NAME}.json", fx.repo_key)).await;
        phase.store(1, Ordering::SeqCst);
        let (refused, _) = get(app(), format!("/{}/p2/acme/other.json", fx.repo_key)).await;
        fx.teardown().await;

        let authorized = |requests: Vec<Request>| {
            requests
                .iter()
                .filter(|r| r.headers.contains_key("authorization"))
                .count()
        };
        let configured = server.received_requests().await.unwrap_or_default();
        let elsewhere = other.received_requests().await.unwrap_or_default();
        assert_eq!(
            off_origin,
            StatusCode::OK,
            "an off-origin metadata-url is followed"
        );
        assert!(
            authorized(configured) > 0,
            "the configured upstream gets its credentials"
        );
        assert!(!elsewhere.is_empty(), "the off-origin document was fetched");
        assert_eq!(
            authorized(elsewhere),
            0,
            "credentials must not leave the configured origin"
        );
        assert_eq!(refused, StatusCode::NOT_FOUND);
        assert!(
            loopback
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "a metadata-url the outbound policy refuses must never be fetched"
        );
    }

    /// The template is filled once: a requested name that itself contains
    /// `%package%` is not a package name and is never expanded again.
    #[tokio::test]
    async fn metadata_url_is_expanded_once_6767() {
        let Some(fx) = tdh::Fixture::setup("remote", "composer").await else {
            return;
        };
        let (server, _guard) = tdh::non_loopback_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/packages.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                serde_json::json!({ "metadata-url": "/composer/p2/%package%.json" }).to_string(),
            ))
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

        let (status, _) = get(
            tdh::router_anon(super::router(), state),
            format!("/{}/p2/acme/%25package%25.json", fx.repo_key),
        )
        .await;
        fx.teardown().await;

        let paths: Vec<String> = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert!(status.is_client_error(), "got {status}");
        assert!(
            paths.iter().all(|p| !p.contains("acme/acme")),
            "the requested name was expanded into the template twice: {paths:?}"
        );
    }

    #[test]
    fn composer_dist_paths_are_immutable_only_when_pinned_by_reference_6767() {
        use crate::services::cache_classifier::classify;
        let composer = crate::models::repository::RepositoryFormat::Composer;
        assert!(classify(
            &composer,
            &format!("dist-pinned/{NAME}/1.0.0/{REFERENCE}.zip")
        )
        .is_immutable());
        assert!(
            !classify(&composer, &format!("dist/{NAME}/1.0.0/{REFERENCE}.zip")).is_immutable(),
            "an unchecked fill revalidates"
        );
        assert!(
            !classify(&composer, &format!("dist-pinned/{NAME}/1.0.0/1.0.0.zip")).is_immutable()
        );
        assert!(!classify(&composer, &format!("p2/{NAME}.json")).is_immutable());
        assert!(!classify(&composer, "packages.json").is_immutable());
    }

    #[test]
    fn dist_reference_charset_6767() {
        for ok in [REFERENCE, "v4.4.15", "1.0.0+build.1", "dev-main"] {
            assert!(is_valid_dist_reference(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            ".hidden",
            "a/b",
            "a%2Fb",
            "a b",
            "x?y",
            &"a".repeat(129),
        ] {
            assert!(!is_valid_dist_reference(bad), "{bad}");
        }
    }
}

/// #4105: scan-on-proxy on Composer dist archives, Remote and Virtual,
/// through the shared archive scenarios, plus the dist identity rule.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scan_on_proxy_4105 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;

    const NAME: &str = "dtf/scanned";
    const REFERENCE: &str = "0123456789abcdef0123456789abcdef01234567";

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

    /// A VCS zipball (`{top}/composer.json`) whose manifest names
    /// `declared`. The random description keeps every digest unique.
    fn zipball(declared: &str, version: Option<&str>) -> Vec<u8> {
        let mut manifest = serde_json::json!({
            "name": declared,
            "description": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(v) = version {
            manifest["version"] = serde_json::Value::String(v.to_string());
        }
        zip_of(&[
            ("dtf-scanned-0123456/composer.json", manifest.to_string()),
            ("dtf-scanned-0123456/src/X.php", "<?php\n".to_string()),
        ])
    }

    fn case(mock: &str) -> ArchiveCase {
        let metadata = serde_json::json!({
            "packages": { NAME: [{
                "name": NAME,
                "version": "1.0.0",
                "dist": {
                    "type": "zip",
                    "url": format!("{mock}/zipball/dtf-scanned-1.0.0.zip"),
                    "reference": REFERENCE,
                },
            }]},
        });
        let body = zipball(NAME, None);
        ArchiveCase {
            format: "composer",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/dist/{NAME}/1.0.0/{REFERENCE}.zip")),
            package_path: "/zipball/dtf-scanned-1.0.0.zip".to_string(),
            // The metadata the Remote arm reads the real dist URL from, and
            // the synthesized `dist/` path the unscanned Virtual resolver
            // fetches from a member.
            extra: vec![
                (
                    format!("/p2/{NAME}.json"),
                    metadata.to_string().into_bytes(),
                ),
                (format!("/dist/{NAME}/1.0.0/{REFERENCE}.zip"), body.clone()),
            ],
            body,
            recorded_path: format!("dist/{NAME}/1.0.0/{REFERENCE}.zip"),
            file: "scanned-1.0.0.zip".to_string(),
            pin: Some(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Composer,
                NAME,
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
                format!("/{key}/dist/{NAME}/1.0.0%3Fx/{REFERENCE}.zip"),
                format!("/{key}/dist/{NAME}/1.0.0/{REFERENCE}%3Bx.zip"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/dist/{NAME}/1%252e0.0/{REFERENCE}.zip"),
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
    fn a_dist_that_names_the_requested_package_is_pinned_as_it() {
        let pinned =
            ArchiveIdentity::Pinned(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Composer,
                NAME,
                "1.0.0",
            ));
        let wrapped = Bytes::from(zipball(NAME, None));
        assert_eq!(composer_dist_identity(NAME, "1.0.0", &wrapped), pinned);
        // Names compare ignoring case; a declared version may carry a `v`.
        let declared = Bytes::from(zipball("DTF/Scanned", Some("v1.0.0")));
        assert_eq!(composer_dist_identity(NAME, "1.0.0", &declared), pinned);
        // `composer archive` output: the manifest at the root, and a nested
        // fixture package that is never consulted.
        let root = Bytes::from(zip_of(&[
            ("composer.json", format!("{{\"name\":\"{NAME}\"}}")),
            (
                "tests/fixture/composer.json",
                "{\"name\":\"other/pkg\"}".to_string(),
            ),
        ]));
        assert_eq!(composer_dist_identity(NAME, "1.0.0", &root), pinned);
        // A coordinate a pin cannot carry exactly is not graded as anything.
        assert!(matches!(
            composer_dist_identity("dtf/a b", "1.0.0", &Bytes::from(zipball("dtf/a b", None))),
            ArchiveIdentity::Unreadable(_)
        ));
    }

    #[test]
    fn a_dist_that_is_not_the_requested_package_is_unestablished() {
        let other = Bytes::from(zipball("other/pkg", None));
        assert!(matches!(
            composer_dist_identity(NAME, "1.0.0", &other),
            ArchiveIdentity::Disagrees(_)
        ));
        let version = Bytes::from(zipball(NAME, Some("2.0.0")));
        assert!(matches!(
            composer_dist_identity(NAME, "1.0.0", &version),
            ArchiveIdentity::Disagrees(_)
        ));
        // Only a nested manifest: nothing names the package itself.
        let nested = Bytes::from(zip_of(&[
            ("a/composer.json", format!("{{\"name\":\"{NAME}\"}}")),
            ("b/x.php", "<?php\n".to_string()),
        ]));
        for bytes in [
            nested,
            Bytes::from_static(b"not a zip"),
            Bytes::from(zip_of(&[("x/composer.json", "not json".to_string())])),
            Bytes::from(zip_of(&[("composer.json", "{}".to_string())])),
        ] {
            assert!(matches!(
                composer_dist_identity(NAME, "1.0.0", &bytes),
                ArchiveIdentity::Unreadable(_)
            ));
        }
    }
}

/// #4365 item 1: Composer decides by route (every file on the `dist/` route
/// is a package); the cache key is the content-addressed dist key.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn composer_dist_serve_key_table() {
        for (name, version, reference, pinned, key) in [
            ("a/b", "1.0.0", "ref", false, "dist/a/b/1.0.0/ref.zip"),
            ("a/b", "2.0.0", "abc", true, "dist-pinned/a/b/2.0.0/abc.zip"),
        ] {
            let got = composer_dist_serve_key(&composer_dist_cache_path(
                name, version, reference, pinned,
            ));
            assert_eq!(got.cache_key, key);
            assert!(got.scannable);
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
    async fn a_dist_with_two_composer_json_entries_is_not_established() {
        let good: &[u8] = br#"{"name":"acme/demo"}"#;
        let other: &[u8] = br#"{"name":"acme/other"}"#;
        let kind = || ComposerDist {
            full_name: "acme/demo",
            version: "1.0.0",
            expected_sha1: None,
            cached_sha256: None,
        };
        let check = |bytes: &[u8]| {
            archive_identities(kind(), DupFormat::Composer, "acme-demo-1.0.0.zip", bytes)
        };
        let normalised = zip_with(&[
            ("composer.json", good),
            ("src/A.php", b""),
            ("./composer.json", other),
        ]);
        let repeated = zip_with(&[("composer.json", other), ("composer.json", good)]);
        for dup in [normalised, repeated] {
            let (own, gate) = check(&dup);
            assert!(matches!(own, ProxyScanIdentity::Established(_)));
            assert!(unestablished(&gate));
        }
        let single = zip_with(&[("composer.json", good), ("src/A.php", b"")]);
        assert!(matches!(
            check(&single).1,
            ProxyScanIdentity::Established(_)
        ));
    }
}
