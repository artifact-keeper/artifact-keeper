//! Hex.pm API handlers.
//!
//! Implements the endpoints required for `mix hex.publish` and `mix hex.package`.
//!
//! Routes are mounted at `/hex/{repo_key}/...`:
//!   GET  /hex/{repo_key}/packages/{name}              - Package info (JSON with releases)
//!   GET  /hex/{repo_key}/tarballs/{name}-{version}.tar - Download package tarball
//!   POST /hex/{repo_key}/publish                       - Publish package (auth required)
//!   GET  /hex/{repo_key}/names                         - List all package names
//!   GET  /hex/{repo_key}/versions                      - List all packages with versions

use crate::api::handlers::upload_body::UploadBody;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::handlers::publish_lock::{PublishRules, TrashedRow};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::formats::hex::{
    is_valid_hex_package_name, package_name_from_tarball_filename, HexHandler,
};
use crate::formats::hex_registry;
use crate::models::repository::{Repository, RepositoryFormat, RepositoryType};
use crate::services::curation_service::version_compare;
use crate::services::signing_service::SigningService;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Publish package
        .route("/:repo_key/publish", post(publish_package))
        // Package info
        .route("/:repo_key/packages/:name", get(package_info))
        // List all package names
        .route("/:repo_key/names", get(list_names))
        // List all packages with versions
        .route("/:repo_key/versions", get(list_versions))
        // Download tarball - use a wildcard to capture name-version.tar
        .route("/:repo_key/tarballs/*tarball_file", get(download_tarball))
        // Registry public key (hosted repos) - clients pin this via
        // `mix hex.repo add <name> <url> --public-key=<file>`
        .route("/:repo_key/public_key", get(public_key))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_hex_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["hex"], "a Hex").await
}

// ---------------------------------------------------------------------------
// Hosted registry resources (signed protobuf)
// ---------------------------------------------------------------------------

/// True when `repo_type` is a repository whose contents this instance owns and
/// must therefore describe with its own signed registry (as opposed to a
/// Remote proxy, which passes upstream's already-signed bytes through).
fn is_hosted(repo_type: &str) -> bool {
    // `repo.repo_type` arrives as text (`repo_type::text` in proxy_helpers),
    // so parse it back to the enum and defer to the canonical predicate
    // rather than re-encoding the `Local | Staging` set here. Unknown
    // strings are not hosted.
    RepositoryType::from_db_str(repo_type).is_some_and(|t| t.is_hosted())
}

/// Sign `payload` with the repository's hex registry key and wrap it in the
/// gzipped `Signed` envelope the client expects.
async fn signed_registry_response(
    state: &SharedState,
    repo_id: uuid::Uuid,
    payload: Vec<u8>,
) -> Result<Response, Response> {
    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret);
    let key = signing_svc
        .get_or_create_hex_registry_key(repo_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::api::handlers::internal_err_message(
                    "Failed to load hex registry signing key",
                    &e,
                ),
            )
                .into_response()
        })?;
    let signature = signing_svc.sign_hex_registry(&key, &payload).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to sign hex registry resource", &e),
        )
            .into_response()
    })?;
    let body = hex_registry::signed_gzip(payload, signature).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message(
                "Failed to encode hex registry resource",
                &e,
            ),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, hex_registry::REGISTRY_CONTENT_TYPE)
        .body(Body::from(body))
        .unwrap())
}

/// Read a release's `inner_checksum` and dependencies out of the artifact's
/// recorded hex metadata.
///
/// Returns `None` when the row predates registry-fact capture at publish, in
/// which case the caller re-derives them from the stored tarball.
fn release_facts_from_metadata(
    metadata: Option<&serde_json::Value>,
) -> Option<(Vec<u8>, Vec<hex_registry::HexDependency>)> {
    let metadata = metadata?;
    let inner_hex = metadata.get("inner_checksum")?.as_str()?;
    let inner = hex_registry::decode_inner_checksum(inner_hex).ok()?;
    let dependencies = match metadata.get("requirements") {
        Some(v) => serde_json::from_value(v.clone()).ok()?,
        None => Vec::new(),
    };
    Some((inner, dependencies))
}

/// Persist registry facts recovered from a stored tarball back onto the
/// artifact, so the expensive path runs at most once per artifact.
///
/// This is the backfill. A SQL migration cannot do it: `inner_checksum` lives in
/// the `CHECKSUM` member *inside* the tarball, which is in object storage, not
/// in any column — deriving it requires fetching and parsing the bytes. So the
/// backfill is lazy, driven by the first read of each release, and from then on
/// that release takes the same fast path a newly published one does.
///
/// Best-effort by construction: the value is a pure function of bytes we
/// already hold, so a failed write-back costs a re-derive on the next read and
/// nothing else. It must never fail the request — the caller already has the
/// correct answer in hand.
async fn backfill_release_facts(
    state: &SharedState,
    artifact_id: Uuid,
    inner_hex: &str,
    dependencies: &[hex_registry::HexDependency],
) {
    let patch = serde_json::json!({
        "inner_checksum": inner_hex,
        "requirements": dependencies,
    });

    // The artifact may have no `artifact_metadata` row at all (LEFT JOIN on the
    // read side), so this upserts. `metadata || patch` merges at the top level,
    // preserving whatever else the row carries and making a concurrent
    // write-back of the same facts idempotent.
    let result = sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'hex', $2)
        ON CONFLICT (artifact_id)
        DO UPDATE SET metadata = artifact_metadata.metadata || $2
        "#,
        artifact_id,
        patch,
    )
    .execute(&state.db)
    .await;

    if let Err(e) = result {
        tracing::warn!(
            artifact_id = %artifact_id,
            "Hex registry: could not back-fill registry facts (will re-derive next read): {}",
            e
        );
    }
}

/// Resolve the `inner_checksum` + dependencies a release must advertise.
///
/// Fast path: the facts recorded at publish, or back-filled by an earlier read.
/// Fallback: re-read the stored tarball, which is what artifacts published
/// before those facts were captured need. `inner_checksum` is a required field
/// the client copies into `mix.lock`, so there is no correct way to omit it — a
/// release we cannot describe is an error rather than a silently incomplete
/// registry.
///
/// The fallback is the expensive path — a storage GET plus a tar parse, once per
/// release — so it does two things to stay off the ingest path's back:
///
/// * it draws on the *registry* extraction budget, never the ingest one, so a
///   burst of registry reads can never 503 publishes (`with_registry_extraction`);
/// * it writes what it recovers back onto the artifact, so a given release takes
///   this path at most once in its lifetime instead of on every request.
///
/// Without the write-back this is not a "fallback" at all on an existing
/// deployment — no artifact published before this change has the facts, so
/// every release of every package would re-read its tarball on every request,
/// forever.
async fn resolve_release_facts(
    state: &SharedState,
    repo: &RepoInfo,
    artifact_id: Uuid,
    storage_key: &str,
    metadata: Option<&serde_json::Value>,
) -> Result<(Vec<u8>, Vec<hex_registry::HexDependency>), Response> {
    if let Some(facts) = release_facts_from_metadata(metadata) {
        return Ok(facts);
    }

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::api::handlers::internal_err_message("Failed to open storage", &e),
            )
                .into_response()
        })?;
    let bytes = storage.get(storage_key).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to read package tarball", &e),
        )
            .into_response()
    })?;

    let facts = crate::util::bounded_archive::with_registry_extraction(|| {
        extract_registry_facts_from_tarball(&bytes)
    })
    .map_err(|e| e.into_response())?
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to parse stored hex tarball: {}", e),
        )
            .into_response()
    })?;

    let inner_hex = facts.inner_checksum_hex.ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored hex tarball has no CHECKSUM member; cannot build registry entry",
        )
            .into_response()
    })?;
    let inner = hex_registry::decode_inner_checksum(&inner_hex).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Stored hex tarball has an unusable CHECKSUM: {}", e),
        )
            .into_response()
    })?;

    backfill_release_facts(state, artifact_id, &inner_hex, &facts.dependencies).await;

    Ok((inner, facts.dependencies))
}

// ---------------------------------------------------------------------------
// GET /hex/{repo_key}/public_key -- Registry public key (hosted repos)
// ---------------------------------------------------------------------------

/// Serve the PEM public key that verifies this repository's registry
/// signatures.
///
/// `mix` has no auto-discovery for this: the operator pins it explicitly with
/// `mix hex.repo add <name> <url> --public-key=<file>`, and a repo added
/// without one fails inside `:mix_hex_registry.key/1`. The key is served in
/// SubjectPublicKeyInfo PEM (`BEGIN PUBLIC KEY`), which the client's
/// `public_key:pem_entry_decode/1` accepts just as it does the PKCS#1 form
/// `mix hex.registry build` writes.
async fn public_key(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_hex_repo(&state.db, &repo_key).await?;

    if !is_hosted(&repo.repo_type) {
        return Err((
            StatusCode::NOT_FOUND,
            "Only hosted hex repositories publish a registry public key",
        )
            .into_response());
    }

    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret);
    let key = signing_svc
        .get_or_create_hex_registry_key(repo.id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::api::handlers::internal_err_message(
                    "Failed to load hex registry signing key",
                    &e,
                ),
            )
                .into_response()
        })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-pem-file")
        .body(Body::from(key.public_key_pem))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /hex/{repo_key}/packages/{name} -- Package info (JSON with releases)
// ---------------------------------------------------------------------------

async fn package_info(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, name)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_hex_repo(&state.db, &repo_key).await?;
    // The name is joined into the upstream path and keys the proxy cache.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[&name],
    )?;

    // Remote: the registry resource is upstream's already-signed protobuf —
    // pass it through regardless of local cache state. This used to be gated
    // on the local `artifacts` rows being empty, so the first cached tarball
    // silently flipped the response to the plain-JSON arm below, which the
    // hex client cannot consume (it gunzips every registry response first,
    // so it dies in `:zlib.gunzip/1`) — the repo "worked until it cached its
    // first artifact" (#2658). Cached tarball BYTES still serve locally via
    // `download_tarball`; only the registry metadata stays a pass-through,
    // which also keeps the client's pinned upstream signing key valid.
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            // Verbatim pass-through of upstream's signed registry bytes: the
            // upstream `Content-Encoding` is re-declared when present
            // (RFC 9110 §8.4, #3260) — nothing on this path decodes.
            let upstream_path = format!("packages/{}", name);
            let proxy_helpers::CachedBody {
                content,
                content_type,
                content_encoding,
                stale_since,
                ..
            } = proxy_helpers::proxy_fetch_capped_encoded(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &upstream_path,
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            )
            .await?;
            return Ok(proxy_helpers::forward_verbatim_metadata(
                content,
                content_type,
                "application/json",
                content_encoding,
                stale_since,
            ));
        }
    }

    let artifacts = sqlx::query!(
        r#"
        SELECT a.id, a.name, a.version, a.size_bytes, a.checksum_sha256,
               a.storage_key, a.created_at,
               am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND LOWER(a.name) = LOWER($2)
        ORDER BY a.created_at DESC, a.name DESC
        "#,
        repo.id,
        name
    )
    .fetch_all(&state.db)
    .await
    .map_err(super::db_err)?;

    // The releases that are not on hold; `artifacts` above still says
    // whether the repository holds the package at all.
    let refused =
        crate::services::quarantine_service::held_listing_ids(&state.db, &[repo.id], Some(&name))
            .await
            .map_err(IntoResponse::into_response)?;
    let known = !artifacts.is_empty();
    let artifacts: Vec<_> = artifacts
        .into_iter()
        .filter(|a| !refused.contains(&a.id))
        .collect();
    if known && artifacts.is_empty() {
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    if artifacts.is_empty() {
        // Virtual: check every member's `artifacts` table (local or remote
        // cache) before falling back to remote upstream proxy. The previous
        // implementation called `resolve_virtual_metadata` directly, which
        // only iterates Remote members and never sees packages published
        // to a local/staging member (#973).
        //
        // Pass order:
        //   1. All non-Remote members' DBs (locally-hosted packages win).
        //   2. All Remote members' DBs (already-cached pull-through hits).
        //   3. Remote upstream proxy for any remaining members.
        // This ordering blocks an upstream from shadowing a locally
        // published name. Local-first lookup also avoids an unnecessary
        // network round-trip when the package is already known to a member.
        if repo.repo_type == RepositoryType::Virtual {
            // Caller-authorized member walk (#3323): the registry document is
            // content, so a member this caller may not read directly is neither
            // consulted locally nor proxied.
            let members =
                proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id)
                    .await?;

            // Pass 1+2: any member that already has artifact rows for this name.
            // Non-Remote members run first so they shadow Remote upstreams; this
            // matches the supply-chain-attack guard documented on PR #974.
            let ordered_members = order_members_local_first(&members);

            for member in ordered_members {
                if let Some(resp) =
                    fetch_package_info_from_member(&state, member, &repo_key, &name).await?
                {
                    return Ok(resp);
                }
            }

            // Pass 3: fall through to remote proxy for un-cached packages.
            // Verbatim forward of the member's registry bytes: its
            // `Content-Encoding` is re-declared when present (RFC 9110 §8.4,
            // #3260) and its own `Content-Type` is served (#3281) — the
            // member's registry blob is a signed protobuf, not JSON, and the
            // Remote arm of this same endpoint already forwards the
            // upstream's type. The literal survives only as the fallback for
            // a member that declared none. A member that could not answer
            // makes an empty walk the retryable 503, not a 404 (#6426).
            let upstream_path = format!("packages/{}", name);
            return proxy_helpers::resolve_virtual_metadata_reporting_unavailable(
                &state.db,
                auth.as_ref(),
                state.proxy_service.as_deref(),
                repo.id,
                &upstream_path,
                |content, content_type, content_encoding, stale_since, _member_key| async move {
                    Ok(proxy_helpers::forward_verbatim_metadata(
                        content,
                        content_type,
                        "application/json",
                        content_encoding,
                        stale_since,
                    ))
                },
            )
            .await;
        }

        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    // Hosted: emit the real registry resource — gzipped, signed protobuf.
    // See `list_names` for why plain JSON is not consumable by `mix`.
    if is_hosted(&repo.repo_type) {
        // The name the registry advertises for this package. The client
        // pattern-matches this field against the name it asked for and rejects
        // a mismatch (`bad_repo_name`), so it must be a spelling `/names`
        // advertises. Derive it through the same fold — at the same
        // whole-second precision — `/names` uses, rather than trusting the
        // SQL ordering's first row: `ORDER BY created_at DESC` compares at
        // microsecond precision, so it picks a different winner than the
        // fold whenever two case variants land within the same second. See
        // `fold_spelling_winner`.
        let canonical_name =
            canonical_hex_spelling(artifacts.iter().map(|a| (a.name.as_str(), a.created_at)))
                .unwrap_or_else(|| name.clone());

        // Reconcile the release list to ONE row per version (#2674). The
        // case-insensitive name match above unions every case-variant row
        // into this payload, so two rows `foo/1.0.0` and `Foo/1.0.0` would
        // otherwise advertise the same version twice with two different
        // `outer_checksum`s — while `/versions` dedupes to one entry.
        //
        // Winner per version: the row spelled exactly `canonical_name` when
        // one exists (the winning spelling's own release is authoritative for
        // its package), otherwise the first row in the query's `ORDER BY
        // created_at DESC, name DESC` (the newest publish). `download_tarball`
        // resolves the advertised `<canonical>-<version>.tar` through the same
        // two-step rule — exact-spelling match first, then the case-insensitive
        // fallback ordered by the identical `created_at DESC, name DESC`
        // clause (`find_hosted_tarball_case_insensitive`) — so the row whose
        // checksum is advertised here is the row the download serves.
        let mut chosen: Vec<_> = Vec::new();
        {
            let mut slot_by_version: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for a in &artifacts {
                let version = a.version.as_deref().unwrap_or_default();
                match slot_by_version.entry(version) {
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(chosen.len());
                        chosen.push(a);
                    }
                    std::collections::hash_map::Entry::Occupied(e) => {
                        let slot = &mut chosen[*e.get()];
                        if slot.name != canonical_name && a.name == canonical_name {
                            *slot = a;
                        }
                    }
                }
            }
        }

        // Advertise ascending by VERSION, matching `mix hex.registry build`,
        // which sorts releases by version rather than by publish time. Ordering
        // by `created_at` agrees with that only while versions happen to be
        // published in order; publishing 1.0.0 and then backporting 0.9.0 makes
        // the two diverge. `artifacts` arrives newest-first by `created_at`.
        let mut ordered = chosen;
        ordered.sort_by(|a, b| {
            version_compare(
                a.version.as_deref().unwrap_or_default(),
                b.version.as_deref().unwrap_or_default(),
            )
            .cmp(&0)
        });

        let mut releases = Vec::with_capacity(ordered.len());
        for a in &ordered {
            let version = a.version.clone().unwrap_or_default();
            let outer_checksum =
                hex_registry::decode_outer_checksum(&a.checksum_sha256).map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!(
                            "Stored checksum for {} {} is unusable: {}",
                            a.name, version, e
                        ),
                    )
                        .into_response()
                })?;
            let (inner_checksum, dependencies) =
                resolve_release_facts(&state, &repo, a.id, &a.storage_key, a.metadata.as_ref())
                    .await?;
            releases.push(hex_registry::HexRelease {
                version,
                inner_checksum,
                outer_checksum,
                dependencies,
            });
        }
        let payload = hex_registry::encode_package_payload(&repo_key, &canonical_name, &releases);
        return signed_registry_response(&state, repo.id, payload).await;
    }

    let releases: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|a| {
            let version = a.version.clone().unwrap_or_default();
            build_hex_release_entry(&repo_key, &name, &version, Some(&a.checksum_sha256))
        })
        .collect();

    // Get download count across all versions
    let artifact_ids: Vec<uuid::Uuid> = artifacts.iter().map(|a| a.id).collect();
    let download_count: i64 = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = ANY($1)",
        &artifact_ids
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or(Some(0))
    .unwrap_or(0);

    let json = serde_json::json!({
        "name": name,
        "releases": releases,
        "downloads": download_count,
    });

    Ok(super::json_response(&json))
}

// ---------------------------------------------------------------------------
// GET /hex/{repo_key}/tarballs/{name}-{version}.tar -- Download tarball
// ---------------------------------------------------------------------------

async fn download_tarball(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, tarball_file)): Path<(String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_hex_repo(&state.db, &repo_key).await?;

    let filename = tarball_file.trim_start_matches('/');
    // As for the package info. On a Virtual the guard below also takes the
    // package name from this file name.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[filename],
    )?;

    let local_hit =
        match proxy_helpers::find_servable_local_by_filename_suffix(&state, repo.id, filename)
            .await?
        {
            Some(a) => Some(a),
            // #2674: a hosted registry advertises every case-variant row's
            // releases under the case-fold winner's spelling (`package_info`
            // matches `LOWER(name)`), but a release contributed by a LOSING
            // spelling is stored at that spelling's path — `Foo/2.0.0/
            // Foo-2.0.0.tar` advertised as `foo-2.0.0.tar`. The exact-spelling
            // lookup above is case-sensitive, so without this fallback the
            // registry advertises a release the client cannot download. Retry
            // case-insensitively, hosted only: Remote/Virtual misses must keep
            // falling through to the upstream proxy fan-out unchanged.
            None if is_hosted(&repo.repo_type) => {
                find_hosted_tarball_case_insensitive(&state.db, repo.id, filename).await?
            }
            None => None,
        };

    let artifact = match local_hit {
        Some(a) => a,
        None => {
            let upstream_path = format!("tarballs/{}", filename);

            // Virtual: if any non-Remote member already owns this package
            // name, an upstream Remote member must NOT be allowed to serve
            // a tarball for it. Otherwise a malicious upstream that pushes
            // a package named `phoenix` shadows the operator's locally
            // published `phoenix`. The metadata side of this guard
            // (`/packages/{name}`) is enforced by `order_members_local_first`
            // in `package_info`; this is the matching guard on the bytes
            // side. Forward-ported from PR #974 (#973).
            if repo.repo_type == RepositoryType::Virtual
                && virtual_local_owns_tarball_name(&state.db, repo.id, filename).await?
            {
                return serve_virtual_tarball_local_only(
                    &state,
                    auth.as_ref(),
                    repo.id,
                    &upstream_path,
                    filename,
                )
                .await;
            }

            // Remote: no Content-Disposition; Virtual: include filename.
            let cd_filename = if repo.repo_type == RepositoryType::Virtual {
                Some(filename)
            } else {
                None
            };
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
                    // Shadowing guard handled above by the explicit
                    // `virtual_local_owns_tarball_name` branch + the
                    // `serve_virtual_tarball_local_only` call. Reaching here
                    // means no local member claims this name, so we can let
                    // the standard proxy fan-out run.
                    suppress_upstream_proxy: false,
                },
            )
            .await?
            {
                return Ok(resp);
            }
            return Err((StatusCode::NOT_FOUND, "Tarball not found").into_response());
        }
    };

    proxy_helpers::serve_local_artifact(
        &state,
        &repo,
        artifact.id,
        &artifact.storage_key,
        "application/octet-stream",
        Some(filename),
        &ctx,
    )
    .await
}

/// Case-insensitive fallback lookup for a hosted hex tarball (#2674).
///
/// Runs ONLY after the exact-spelling lookup
/// (`find_local_by_filename_suffix`) misses, so every request for a row
/// stored exactly as spelled — the entire pre-#2674 working population —
/// resolves through the same query it always did. This fallback exists for
/// rows whose spelling differs from the advertised one only by case:
/// legacy rows published before the `is_valid_hex_package_name` gate
/// (#1217) and rows written through the generic chunked-upload path, which
/// applies no hex name validation.
///
/// Winner agreement: `package_info` advertises one release per version —
/// the `canonical_name`-spelled row when one exists, else the first row
/// under `ORDER BY created_at DESC, name DESC`. The download resolves the
/// same way: a canonical-spelled row is caught by the exact-spelling pass
/// (its path embeds the canonical spelling the client requested), and this
/// fallback only runs when no such row exists — where it picks the newest
/// case-variant row under the IDENTICAL `created_at DESC, name DESC`
/// clause, i.e. exactly the row whose `outer_checksum` the payload
/// advertised. This is deliberately NOT the whole-second
/// `fold_spelling_winner` rule: that fold arbitrates which *spelling* the
/// registry echoes across `/names`/`/versions`/`/packages`; both ends of
/// the per-version row selection consume the same SQL ordering, so no
/// precision truncation is needed for them to agree.
///
/// The LIKE pattern mirrors `reverse_suffix_for_like` in `proxy_helpers`
/// (reverse first, then escape — the escape char must land on the LEFT of
/// the escaped char in the reversed string), applied to the lowercased
/// suffix against `reverse(LOWER(path))`. The `LOWER(path) = $3` arm covers
/// root-stored rows (generic uploads with no directory component), matching
/// the exact-path fallback of the case-sensitive resolver.
#[allow(clippy::result_large_err)]
async fn find_hosted_tarball_case_insensitive(
    db: &PgPool,
    repository_id: uuid::Uuid,
    filename: &str,
) -> Result<Option<proxy_helpers::LocalArtifactHit>, Response> {
    use sqlx::Row as _;

    let lowered = filename.to_lowercase();
    let mut with_slash = String::with_capacity(lowered.len() + 1);
    with_slash.push('/');
    with_slash.push_str(&lowered);
    let reversed: String = with_slash.chars().rev().collect();
    let reversed_pattern = super::escape_like_literal(&reversed);

    let row = sqlx::query(
        "SELECT id, storage_key FROM artifacts \
         WHERE repository_id = $1 \
           AND is_deleted = false \
           AND (reverse(LOWER(path)) LIKE $2 || '%' ESCAPE '\\' \
                OR LOWER(path) = $3) \
         ORDER BY created_at DESC, name DESC \
         LIMIT 1",
    )
    .bind(repository_id)
    .bind(&reversed_pattern)
    .bind(&lowered)
    .fetch_optional(db)
    .await
    .map_err(super::db_err)?;

    Ok(row.map(|r| proxy_helpers::LocalArtifactHit {
        id: r.try_get("id").unwrap_or_default(),
        storage_key: r.try_get("storage_key").unwrap_or_default(),
    }))
}

/// Returns true if any non-Remote member of a virtual repo has an artifact
/// row matching the package name parsed from a tarball filename. When true,
/// the caller must block an upstream Remote member from satisfying the
/// download (supply-chain name-shadowing guard, #973 / PR #974).
///
/// Falls back to `false` if the filename does not parse as a hex tarball.
async fn virtual_local_owns_tarball_name(
    db: &PgPool,
    virtual_repo_id: uuid::Uuid,
    filename: &str,
) -> Result<bool, Response> {
    let Some(pkg_name) = package_name_from_tarball_filename(filename) else {
        return Ok(false);
    };

    // Delegate to the cross-format primitive (#1217 follow-up, ak-hv3s).
    // The hex-specific work is parsing the tarball filename into a
    // package name; the DB lookup is shared with cargo / npm / pypi /
    // maven / rubygems.
    proxy_helpers::virtual_non_remote_owns_name(db, virtual_repo_id, &pkg_name, "hex").await
}

/// Serve a tarball download restricted to the virtual repo's non-Remote
/// members by passing `proxy_service: None` to `resolve_virtual_download`.
///
/// **Security invariant**: the `None` proxy argument is load-bearing, not
/// a performance optimization or a default. `resolve_virtual_download`
/// passes that argument through `virtual_member_fetch_strategy`, which
/// returns `Skip` for Remote members whenever the proxy service is None.
/// That `Skip` is exactly what prevents an upstream from satisfying a
/// download whose package name a local member already owns. Any future
/// refactor that threads a real proxy service through this call would
/// silently re-open the supply-chain shadowing attack from #973 / PR
/// #974. Pair with `virtual_local_owns_tarball_name` (download side)
/// and `order_members_local_first` (metadata side, see `package_info`).
async fn serve_virtual_tarball_local_only(
    state: &SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    virtual_repo_id: uuid::Uuid,
    upstream_path: &str,
    filename: &str,
) -> Result<Response, Response> {
    let state_arc = state.clone();
    let suffix = filename.to_string();

    let result = proxy_helpers::resolve_virtual_download(
        &state.db,
        auth,
        // Explicit None: any Remote member would route to upstream, which is
        // exactly what the shadowing guard must block. Local members fall
        // through to `local_fetch_by_path_suffix` regardless of proxy state.
        None,
        virtual_repo_id,
        upstream_path,
        // No proxy, so no Remote member can win: nothing for the resolver to
        // record (#3844).
        None,
        move |member_id, location| {
            let state = state_arc.clone();
            let suffix = suffix.clone();
            async move {
                proxy_helpers::local_fetch_by_path_suffix(
                    &state.db, &state, member_id, &location, &suffix,
                )
                .await
            }
        },
    )
    .await?;

    proxy_helpers::stream_fetch_result(result, "application/octet-stream", Some(filename))
}

// ---------------------------------------------------------------------------
// POST /hex/{repo_key}/publish -- Publish package (raw tarball body)
// ---------------------------------------------------------------------------

async fn publish_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "hex", "write:artifacts")?.user_id;
    let repo = resolve_hex_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Empty tarball").into_response());
    }

    // Validate the tarball path using the HexHandler
    let tarball_path = "tarballs/package-0.0.0.tar".to_string();
    HexHandler::parse_path(&tarball_path).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid hex package: {}", e),
        )
            .into_response()
    })?;

    // Extract package name and version from the tarball metadata.
    // Hex tarballs contain a metadata.config file at the top level.
    // For now, we require name and version as query params or from the tarball contents.
    // The Hex spec includes metadata inside the tarball as an outer tar containing:
    //   - VERSION (text file with "3")
    //   - metadata.config (Erlang term format)
    //   - contents.tar.gz (the actual package files)
    //   - CHECKSUM (SHA-256 of the above)
    // #2561: permit-scoped decode; on saturation it waits briefly
    // for a slot, then sheds 503 (#6230).
    let (pkg_name, pkg_version) =
        crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
            extract_name_version_from_tarball(&body)
        })
        .await
        .map_err(|e| e.into_response())?
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Invalid hex tarball: {}", e),
            )
                .into_response()
        })?;

    if pkg_name.is_empty() || pkg_version.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Package name and version are required",
        )
            .into_response());
    }

    // Reject names that violate the hex.pm package-name spec (`[a-z][a-z0-9_-]*`)
    // before they reach `storage_key` or `artifact_path`. Previously only
    // emptiness was checked, so an attacker could publish a tarball whose
    // `metadata.config` carried `../evil` or `Phoenix` (uppercase) and have
    // the malformed name persist in storage. The download-side shadowing
    // guard (#1217) already refused to interpret such names, but the upload
    // side did not. Apply the same character-set gate the download parser
    // uses so uploads and downloads agree on what counts as a valid hex
    // package name. (#1217 audit follow-up, ak-xf8w.)
    if !is_valid_hex_package_name(&pkg_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid hex package name: must match [a-z][a-z0-9_-]*",
        )
            .into_response());
    }
    // The version comes from the same file and becomes part of the storage key.
    let release_path = build_hex_artifact_path(&pkg_name, &pkg_version);
    crate::services::upload_service::validate_artifact_path(&release_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    // Record the facts the signed registry has to advertise for this release:
    // the tarball's inner checksum and its declared requirements. Both are
    // derivable from the bytes we already hold, so capturing them here keeps
    // the read path from re-opening the tarball on every registry fetch.
    //
    // #2904: required, and checked BEFORE anything is stored. `inner_checksum`
    // is a field the client copies into `mix.lock`, so a release without a
    // usable CHECKSUM member can never be served (`package_info` fail-closes
    // with a 500 on it). Accepting such a tarball only moved the failure to
    // every later read; rejecting it here with a 422 tells the publisher now
    // and leaves no artifact row or storage object behind.
    let registry_facts = crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
        extract_registry_facts_from_tarball(&body)
    })
    .await
    .map_err(|e| e.into_response())?;
    let (inner_checksum, requirements) = publishable_registry_facts(registry_facts)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e).into_response())?;
    let hex_metadata =
        build_hex_publish_metadata(&pkg_name, &pkg_version, &inner_checksum, &requirements);

    let filename = build_hex_filename(&pkg_name, &pkg_version);

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let computed_sha256 = format!("{:x}", hasher.finalize());

    let artifact_path = build_hex_artifact_path(&pkg_name, &pkg_version);

    let taken = "Package version already exists";
    proxy_helpers::reject_if_path_taken(&state.db, repo.id, &artifact_path, taken).await?;

    let storage_key = build_hex_storage_key(
        crate::storage::StorageKeyScheme::from_env(),
        &repo.storage_backend,
        repo.id,
        &pkg_name,
        &pkg_version,
    );

    let size_bytes = body.len() as i64;

    // Store the tarball and its artifact record
    let artifact_id = proxy_helpers::publish_artifact(
        &state,
        &repo,
        PublishRules::new(TrashedRow::Released(&RepositoryFormat::Hex), || {
            (StatusCode::CONFLICT, taken).into_response()
        }),
        proxy_helpers::NewArtifact {
            repository_id: repo.id,
            path: &artifact_path,
            name: &pkg_name,
            version: &pkg_version,
            size_bytes,
            checksum_sha256: &computed_sha256,
            content_type: "application/octet-stream",
            storage_key: &storage_key,
            uploaded_by: user_id,
        },
        proxy_helpers::PublishBody::Bytes(body),
    )
    .await?;

    // Store metadata
    proxy_helpers::record_artifact_metadata(&state.db, artifact_id, repo.id, "hex", &hex_metadata)
        .await;
    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    // Catalog row + the one artifact.uploaded webhook event this publish fires
    // (#3659, #3939). Not inside `publish_artifact`: its other callers already
    // register, so emitting there would double-deliver.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "hex",
        &pkg_name,
        &pkg_version,
        size_bytes,
        &computed_sha256,
        None,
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
        "Hex publish: {} {} ({}) to repo {}",
        pkg_name, pkg_version, filename, repo_key
    );

    let response_json = build_hex_publish_response(&repo_key, &pkg_name, &pkg_version);

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&response_json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /hex/{repo_key}/names -- List all package names
// ---------------------------------------------------------------------------

/// Fold one `(spelling, created_at)` artifact row into the running winner
/// for its case-folded package group: the newer row's spelling wins, and a
/// whole-second timestamp tie goes to the byte-wise greater name.
///
/// This is the single implementation of the registry's winner rule. `/names`
/// ([`canonical_hex_names`]), `/versions` ([`canonical_hex_versions`]) and
/// `/packages/{name}` ([`canonical_hex_spelling`], via `package_info`) all
/// pick the advertised spelling through this fold, at the same whole-second
/// precision, so they cannot disagree by construction. A disagreement is
/// exactly the `bad_repo_name` failure this module exists to prevent, and two
/// independent implementations get there easily: SQL `ORDER BY created_at
/// DESC, name DESC` compares at microsecond precision under DB collation, so
/// the moment two case variants land within the same second it picks a
/// different winner than a whole-second fold that ties. Do not reimplement
/// this rule anywhere else (in SQL or in Rust).
///
/// The fold takes the row's full-precision [`DateTime<Utc>`] and truncates to
/// whole seconds HERE — the one and only precision drop in the module. It
/// used to take a bare `i64` and trust every call site to pass
/// `.timestamp()`; a caller reaching for `.timestamp_millis()` instead would
/// have compiled fine and silently re-opened the same-second divergence.
/// With the `DateTime` parameter no call site can choose a precision at all.
///
/// `winner` starts as `None` (no rows seen); the first row always seeds it,
/// through the same truncation. Losing rows never carry a timestamp greater
/// than the winner's (a strictly newer timestamp always wins), so the
/// winner's seconds are also the group's max — callers that advertise a
/// group-level `updated_at` can read it directly.
fn fold_spelling_winner(winner: &mut Option<(String, i64)>, name: &str, created_at: DateTime<Utc>) {
    let created_at_secs = created_at.timestamp();
    let beats = match winner {
        Some((w_name, w_secs)) => (created_at_secs, name) > (*w_secs, w_name.as_str()),
        None => true,
    };
    if beats {
        *winner = Some((name.to_string(), created_at_secs));
    }
}

/// Pick the one spelling `/packages/{name}` may echo for a set of case-variant
/// artifact rows, through the same fold — and the same whole-second timestamp
/// precision — as [`canonical_hex_names`]. Returns `None` for no rows.
fn canonical_hex_spelling<'a>(
    rows: impl IntoIterator<Item = (&'a str, DateTime<Utc>)>,
) -> Option<String> {
    let mut winner = None;
    for (name, created_at) in rows {
        fold_spelling_winner(&mut winner, name, created_at);
    }
    winner.map(|(name, _)| name)
}

/// Fold case-variant spellings of a package name down to the single name the
/// registry advertises, newest-first wins.
///
/// `/names` groups artifacts by exact name, but `/packages/{name}` matches
/// case-insensitively (`LOWER(a.name) = LOWER($2)`) and echoes back the newest
/// matching artifact's spelling. Two artifacts differing only in case therefore
/// desynchronize the two resources: `/names` advertises both `Foo` and `foo`,
/// and a client that dutifully asks for `Foo` gets a payload naming `foo`. The
/// hex client pattern-matches that field against the name it requested and
/// rejects the mismatch (`bad_repo_name`), so the package is simply unusable.
///
/// Folding here makes `/names` advertise exactly the names `/packages/{name}`
/// can echo: both derive the winner through [`fold_spelling_winner`]. The
/// group's `updated_at` is the newest across all variants, since they are all
/// the same package (the fold maintains that: a losing row's timestamp is
/// never greater than the winner's).
fn canonical_hex_names(rows: &[(String, DateTime<Utc>)]) -> Vec<hex_registry::HexPackageName> {
    let mut folded: std::collections::BTreeMap<String, Option<(String, i64)>> =
        std::collections::BTreeMap::new();

    for (name, updated_at) in rows {
        let key = name.to_lowercase();
        fold_spelling_winner(folded.entry(key).or_default(), name, *updated_at);
    }

    let mut out: Vec<hex_registry::HexPackageName> = folded
        .into_values()
        // Every entry was folded at least once, so the winner is always Some.
        .flatten()
        .map(|(name, updated_at_secs)| hex_registry::HexPackageName {
            name,
            updated_at_secs: Some(updated_at_secs),
        })
        .collect();
    // `mix hex.registry build` advertises names in sorted order.
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

async fn list_names(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_hex_repo(&state.db, &repo_key).await?;

    let refused =
        crate::services::quarantine_service::held_listing_ids(&state.db, &[repo.id], None)
            .await
            .map_err(IntoResponse::into_response)?;
    let name_rows: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT name, MAX(created_at)
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND id <> ALL($2)
        GROUP BY name
        ORDER BY name
        "#,
    )
    .bind(repo.id)
    .bind(&refused)
    .fetch_all(&state.db)
    .await
    .map_err(super::db_err)?;
    let names: Vec<String> = name_rows.iter().map(|(name, _)| name.clone()).collect();

    // Hosted: emit the real registry resource — gzipped, signed protobuf.
    // A `mix` client gunzips the body before anything else, so the plain JSON
    // this used to return failed at `:zlib.gunzip/1` with `:data_error` and
    // made hosted hex repos unusable by the real client.
    if is_hosted(&repo.repo_type) {
        // Fold case variants so every advertised name is one `/packages/{name}`
        // can echo back verbatim. The JSON arm below is left as-is: it is the
        // remote/virtual path and is not consumed by the `mix` client, so it
        // does not carry the name-matching constraint.
        let packages = canonical_hex_names(&name_rows);
        let payload = hex_registry::encode_names_payload(&repo_key, &packages);
        return signed_registry_response(&state, repo.id, payload).await;
    }

    // Remote: proxy the names list from upstream regardless of local cache
    // state. hex.pm's /names endpoint returns a signed protobuf payload; pass
    // it through as-is. Gating this on the cache being empty made the first
    // cached artifact flip the response to the JSON arm below, which the hex
    // client cannot gunzip (#2658).
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            // Verbatim pass-through: re-declare the upstream
            // `Content-Encoding` when present (RFC 9110 §8.4, #3260).
            let proxy_helpers::CachedBody {
                content,
                content_type,
                content_encoding,
                stale_since,
                ..
            } = proxy_helpers::proxy_fetch_capped_encoded(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                "names",
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            )
            .await?;
            return Ok(proxy_helpers::forward_verbatim_metadata(
                content,
                content_type,
                "application/json",
                content_encoding,
                stale_since,
            ));
        }
    }
    // Virtual: merge package names from all member repositories (local DB + remote proxy).
    if repo.repo_type == RepositoryType::Virtual {
        // Caller-authorized member walk (#3323). This site additionally had no
        // `repo_type` filter at all, so a Remote member's cached rows were
        // exposed alongside the local ones.
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        let mut merged = query_local_member_names(&state.db, &members).await?;

        let remote_results = proxy_helpers::collect_virtual_metadata(
            &state.db,
            auth.as_ref(),
            state.proxy_service.as_deref(),
            repo.id,
            "names",
            |bytes, member_key| async move {
                parse_member_document(&bytes, &member_key, "names", parse_upstream_names)
            },
        )
        .await?;
        for (_key, remote_names) in remote_results.documents {
            merged.extend(remote_names);
        }

        let deduped = merge_and_sort_names(merged);
        let json = serde_json::json!(deduped);

        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&json).unwrap()))
            .unwrap();
        remote_results.partial.mark(&mut response);
        return Ok(response);
    }

    let json = serde_json::json!(names);

    Ok(super::json_response(&json))
}

// ---------------------------------------------------------------------------
// GET /hex/{repo_key}/versions -- List all packages with versions
// ---------------------------------------------------------------------------

/// Group `(name, version, created_at_secs)` rows into the `(name, versions)`
/// pairs `/versions` advertises.
///
/// Applies the same case-folding rule as [`canonical_hex_names`] — `/versions`
/// keys packages by name too, so it has to agree with `/names` and
/// `/packages/{name}` about which spelling is real, or the client looks up a
/// package it was told exists and misses.
///
/// Versions within a package are ordered ascending by version, matching `mix
/// hex.registry build`. Ordering by `created_at` instead only coincides with
/// that while releases are published in version order — a backported 0.9.0
/// published after 1.0.0 would be advertised last.
fn canonical_hex_versions(rows: &[(String, String, DateTime<Utc>)]) -> Vec<(String, Vec<String>)> {
    struct Group {
        winner: Option<(String, i64)>,
        versions: Vec<String>,
    }
    let mut folded: std::collections::BTreeMap<String, Group> = std::collections::BTreeMap::new();

    for (name, version, created_at) in rows {
        let key = name.to_lowercase();
        let group = folded.entry(key).or_insert_with(|| Group {
            winner: None,
            versions: Vec::new(),
        });
        fold_spelling_winner(&mut group.winner, name, *created_at);
        if !group.versions.contains(version) {
            group.versions.push(version.clone());
        }
    }

    let mut out: Vec<(String, Vec<String>)> = folded
        .into_values()
        // Every group was folded at least once, so the winner is always Some.
        .filter_map(|mut g| {
            g.versions.sort_by(|a, b| version_compare(a, b).cmp(&0));
            g.winner.map(|(name, _)| (name, g.versions))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

async fn list_versions(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_hex_repo(&state.db, &repo_key).await?;

    let refused =
        crate::services::quarantine_service::held_listing_ids(&state.db, &[repo.id], None)
            .await
            .map_err(IntoResponse::into_response)?;
    let artifacts: Vec<(String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT name, version, created_at
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND id <> ALL($2)
        ORDER BY name, created_at DESC
        "#,
    )
    .bind(repo.id)
    .bind(&refused)
    .fetch_all(&state.db)
    .await
    .map_err(super::db_err)?;

    // Group versions by package name
    let mut packages: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();

    for (name, version, _) in &artifacts {
        packages
            .entry(name.clone())
            .or_default()
            .push(version.clone().unwrap_or_default());
    }

    // Hosted: emit the real registry resource — gzipped, signed protobuf.
    // See `list_names` for why plain JSON is not consumable by `mix`.
    if is_hosted(&repo.repo_type) {
        let rows: Vec<(String, String, DateTime<Utc>)> = artifacts
            .iter()
            .map(|(name, version, created_at)| {
                (
                    name.clone(),
                    version.clone().unwrap_or_default(),
                    *created_at,
                )
            })
            .collect();
        let pkgs = canonical_hex_versions(&rows);
        let payload = hex_registry::encode_versions_payload(&repo_key, &pkgs);
        return signed_registry_response(&state, repo.id, payload).await;
    }

    // Remote: proxy the versions list from upstream regardless of local cache
    // state. hex.pm's /versions endpoint returns a signed protobuf payload;
    // pass it through as-is. Gating this on the cache being empty made the
    // first cached artifact flip the response to the JSON arm below, which
    // the hex client cannot gunzip (#2658).
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            // Verbatim pass-through: re-declare the upstream
            // `Content-Encoding` when present (RFC 9110 §8.4, #3260).
            let proxy_helpers::CachedBody {
                content,
                content_type,
                content_encoding,
                stale_since,
                ..
            } = proxy_helpers::proxy_fetch_capped_encoded(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                "versions",
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            )
            .await?;
            return Ok(proxy_helpers::forward_verbatim_metadata(
                content,
                content_type,
                "application/json",
                content_encoding,
                stale_since,
            ));
        }
    }
    // Virtual: merge versions from all member repositories (local DB + remote proxy).
    if repo.repo_type == RepositoryType::Virtual {
        // Caller-authorized member walk (#3323).
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        let mut merged = query_local_member_versions(&state.db, &members).await?;

        let remote_results = proxy_helpers::collect_virtual_metadata(
            &state.db,
            auth.as_ref(),
            state.proxy_service.as_deref(),
            repo.id,
            "versions",
            |bytes, member_key| async move {
                parse_member_document(&bytes, &member_key, "versions", parse_upstream_versions)
            },
        )
        .await?;
        for (_key, remote_versions) in remote_results.documents {
            for (name, versions) in remote_versions {
                merged.entry(name).or_default().extend(versions);
            }
        }

        let result = build_versions_response(merged);
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&result).unwrap()))
            .unwrap();
        remote_results.partial.mark(&mut response);
        return Ok(response);
    }

    let result: Vec<serde_json::Value> = packages
        .into_iter()
        .map(|(name, versions)| {
            serde_json::json!({
                "name": name,
                "versions": versions,
            })
        })
        .collect();

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&result).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Virtual repo merging helpers
// ---------------------------------------------------------------------------

/// Order virtual repo members so non-Remote members come before Remote
/// members, preserving the original priority ordering within each group.
///
/// Pure function so the supply-chain-shadowing rule from PR #974 can be
/// unit-tested without standing up a real virtual-repo configuration.
/// Non-Remote-first ordering prevents an upstream from shadowing a
/// locally-published package name (#973).
fn order_members_local_first(members: &[Repository]) -> Vec<&Repository> {
    let mut ordered: Vec<&Repository> = Vec::with_capacity(members.len());
    ordered.extend(
        members
            .iter()
            .filter(|m| m.repo_type != RepositoryType::Remote),
    );
    ordered.extend(
        members
            .iter()
            .filter(|m| m.repo_type == RepositoryType::Remote),
    );
    ordered
}

/// Build a `/hex/<repo>/packages/<name>` JSON response from artifact rows
/// in a single member repo. Returns `Ok(None)` if the member has no
/// artifacts for `name`, so the caller can advance to the next member.
///
/// Tarball URLs are emitted against the *virtual* repo key (not the member
/// key) so subsequent `mix deps.get` fetches stay routed through the same
/// virtual endpoint the client originally asked for.
async fn fetch_package_info_from_member(
    state: &SharedState,
    member: &Repository,
    virtual_repo_key: &str,
    name: &str,
) -> Result<Option<Response>, Response> {
    use sqlx::Row;

    // Uses runtime `sqlx::query` (not `query!`) so we avoid adding a
    // `.sqlx/` offline cache entry for the lowercased-name lookup.
    let rows = sqlx::query(
        "SELECT a.id, a.version, a.checksum_sha256 \
         FROM artifacts a \
         WHERE a.repository_id = $1 \
           AND a.is_deleted = false \
           AND LOWER(a.name) = LOWER($2) \
         ORDER BY a.created_at DESC",
    )
    .bind(member.id)
    .bind(name)
    .fetch_all(&state.db)
    .await
    .map_err(super::db_err)?;

    if rows.is_empty() {
        return Ok(None);
    }

    // A member that has the package answers for it even when all of its
    // releases are on hold: no other member is asked instead.
    let refused =
        crate::services::quarantine_service::held_listing_ids(&state.db, &[member.id], Some(name))
            .await
            .map_err(IntoResponse::into_response)?;
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|r| !refused.contains(&r.get::<uuid::Uuid, _>("id")))
        .collect();

    let artifact_ids: Vec<uuid::Uuid> = rows
        .iter()
        .filter_map(|r| r.try_get::<uuid::Uuid, _>("id").ok())
        .collect();

    let release_rows: Vec<(Option<String>, String)> = rows
        .iter()
        .map(|r| {
            let version: Option<String> = r.try_get("version").ok();
            let checksum: String = r.try_get("checksum_sha256").unwrap_or_default();
            (version, checksum)
        })
        .collect();

    let download_count: i64 = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = ANY($1)",
        &artifact_ids
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or(Some(0))
    .unwrap_or(0);

    let json = build_package_info_json(virtual_repo_key, name, &release_rows, download_count);
    Ok(Some(package_info_response(&json)))
}

/// Pure helper that serializes a hex `/packages/<name>` JSON value into
/// the final HTTP response. Extracted from
/// [`fetch_package_info_from_member`] so the Content-Type and status
/// can be exercised without a database.
fn package_info_response(json: &serde_json::Value) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(json).unwrap()))
        .unwrap()
}

/// Build the `/hex/<repo>/packages/<name>` JSON payload from a list of
/// (version, checksum) pairs and a precomputed download count.
///
/// Pure transformation factored out so the tarball URL formatting and
/// release-array shape can be unit-tested without a database.
fn build_package_info_json(
    virtual_repo_key: &str,
    name: &str,
    release_rows: &[(Option<String>, String)],
    download_count: i64,
) -> serde_json::Value {
    let releases: Vec<serde_json::Value> = release_rows
        .iter()
        .map(|(version, checksum)| {
            let v = version.clone().unwrap_or_default();
            build_hex_release_entry(virtual_repo_key, name, &v, Some(checksum))
        })
        .collect();
    serde_json::json!({
        "name": name,
        "releases": releases,
        "downloads": download_count,
    })
}

/// Query distinct package names from every virtual member's artifacts table.
///
/// Includes Remote members because cached pull-through packages are recorded
/// as `artifacts` rows by `ProxyService`, and a virtual repo's `/names`
/// index must surface those alongside locally hosted ones (#973).
async fn query_local_member_names(
    db: &PgPool,
    members: &[Repository],
) -> Result<Vec<String>, Response> {
    let mut all_names = Vec::new();
    for member in members {
        let names: Vec<String> = sqlx::query_scalar(
            r#"
        SELECT DISTINCT name
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
        ORDER BY name
        "#,
        )
        .bind(member.id)
        .fetch_all(db)
        .await
        .map_err(crate::api::handlers::db_err)?;
        all_names.extend(names);
    }
    Ok(all_names)
}

/// Query name/version pairs from every virtual member's artifacts table,
/// grouped by package name.
///
/// Includes Remote members because their proxy cache populates `artifacts`
/// rows on pull-through (#973), and versions on hold (see `HeldRows`).
async fn query_local_member_versions(
    db: &PgPool,
    members: &[Repository],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, Response> {
    let mut packages: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for member in members {
        let artifacts: Vec<(String, Option<String>)> = sqlx::query_as(
            r#"
        SELECT name, version
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
        ORDER BY name, created_at DESC
        "#,
        )
        .bind(member.id)
        .fetch_all(db)
        .await
        .map_err(crate::api::handlers::db_err)?;
        for (name, version) in artifacts {
            packages
                .entry(name)
                .or_default()
                .push(version.unwrap_or_default());
        }
    }
    Ok(packages)
}

/// Parse one Remote member's `/names` or `/versions` body for a virtual merge.
///
/// A member backed by the real registry (`repo.hex.pm`) serves a gzipped,
/// signed protobuf there, not the JSON this merge reads (#4629). It publishes
/// no JSON document at all, so it contributes nothing, exactly like a member
/// that answers 404. Any other body that does not parse still fails the merge
/// naming the member (#4192), or is reported missing when the virtual allows
/// partial merges.
#[allow(clippy::result_large_err)]
fn parse_member_document<T: Default>(
    bytes: &[u8],
    member_key: &str,
    resource: &str,
    parse: fn(&[u8]) -> Result<T, Response>,
) -> Result<T, Response> {
    match parse(bytes) {
        Ok(document) => Ok(document),
        Err(_) if hex_registry::is_registry_resource(bytes) => {
            info!(
                member = member_key,
                resource,
                "virtual hex member serves the signed registry, not JSON; it contributes nothing to the merge"
            );
            Ok(T::default())
        }
        Err(e) => Err(e),
    }
}

/// Parse an upstream JSON names response.
///
/// Artifact Keeper hex repos return a JSON array of strings: `["phoenix", "ecto"]`.
/// A body that is not JSON is an error here; [`parse_member_document`] decides
/// whether that is a registry member contributing nothing or a merge failure.
#[allow(clippy::result_large_err)]
fn parse_upstream_names(bytes: &[u8]) -> Result<Vec<String>, Response> {
    serde_json::from_slice::<Vec<String>>(bytes).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Failed to parse upstream names response as JSON",
        )
            .into_response()
    })
}

/// Parse an upstream JSON versions response.
///
/// Artifact Keeper hex repos return an array of objects:
/// `[{"name": "phoenix", "versions": ["1.7.0", "1.7.1"]}]`.
/// Returns a map of name to versions for merging.
#[allow(clippy::result_large_err)]
fn parse_upstream_versions(
    bytes: &[u8],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, Response> {
    let entries: Vec<serde_json::Value> = serde_json::from_slice(bytes).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Failed to parse upstream versions response as JSON",
        )
            .into_response()
    })?;

    let mut packages: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for entry in &entries {
        let name = entry["name"].as_str().unwrap_or_default().to_string();
        if name.is_empty() {
            continue;
        }
        let versions: Vec<String> = entry["versions"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        packages.entry(name).or_default().extend(versions);
    }
    Ok(packages)
}

/// Deduplicate and sort a list of package names (case-insensitive dedup).
fn merge_and_sort_names(names: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut unique: Vec<String> = names
        .into_iter()
        .filter(|n| seen.insert(n.to_lowercase()))
        .collect();
    unique.sort();
    unique
}

/// Build the versions response array from a merged BTreeMap, deduplicating
/// version strings within each package.
fn build_versions_response(
    packages: std::collections::BTreeMap<String, Vec<String>>,
) -> Vec<serde_json::Value> {
    packages
        .into_iter()
        .map(|(name, versions)| {
            let mut seen = std::collections::HashSet::new();
            let unique: Vec<String> = versions
                .into_iter()
                .filter(|v| seen.insert(v.clone()))
                .collect();
            serde_json::json!({
                "name": name,
                "versions": unique,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract package name and version from a Hex tarball.
///
/// Hex tarballs are outer tar archives containing:
///   - VERSION (text: "3")
///   - metadata.config (Erlang term format with package name/version)
///   - contents.tar.gz
///   - CHECKSUM
///
/// We parse the metadata.config to extract the name and version fields.
fn extract_name_version_from_tarball(data: &[u8]) -> Result<(String, String), String> {
    // Bound the (plain) tar walk: entry-count cap + per-metadata-entry cap so a
    // crafted tarball cannot buffer an unbounded metadata.config during parsing
    // (#2556).
    let content = crate::util::bounded_archive::read_metadata_from_tar(data, |path| {
        path == std::path::Path::new("metadata.config")
    })
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "metadata.config not found in tarball".to_string())?;

    let content =
        String::from_utf8(content).map_err(|e| format!("Failed to read metadata.config: {}", e))?;

    let name = extract_erlang_term_value(&content, "name")
        .ok_or_else(|| "Missing 'name' in metadata.config".to_string())?;
    let version = extract_erlang_term_value(&content, "version")
        .ok_or_else(|| "Missing 'version' in metadata.config".to_string())?;

    Ok((name, version))
}

/// Registry-relevant facts carried inside a hex tarball, beyond the name and
/// version the publish path already needs.
struct HexRegistryFacts {
    /// ASCII-hex contents of the tarball's `CHECKSUM` member, when present.
    inner_checksum_hex: Option<String>,
    dependencies: Vec<hex_registry::HexDependency>,
}

/// Read the `CHECKSUM` member and the declared requirements out of a hex
/// tarball. Both feed the signed `/packages/{name}` resource.
fn extract_registry_facts_from_tarball(data: &[u8]) -> Result<HexRegistryFacts, String> {
    let checksum = crate::util::bounded_archive::read_metadata_from_tar(data, |path| {
        path == std::path::Path::new("CHECKSUM")
    })
    .map_err(|e| e.to_string())?;

    let inner_checksum_hex = match checksum {
        Some(bytes) => {
            let text =
                String::from_utf8(bytes).map_err(|e| format!("Failed to read CHECKSUM: {}", e))?;
            // Validate now so a malformed digest is caught at publish rather
            // than surfacing as an unusable registry later.
            hex_registry::decode_inner_checksum(&text)?;
            Some(text.trim().to_string())
        }
        None => None,
    };

    let metadata = crate::util::bounded_archive::read_metadata_from_tar(data, |path| {
        path == std::path::Path::new("metadata.config")
    })
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "metadata.config not found in tarball".to_string())?;
    let metadata = String::from_utf8(metadata)
        .map_err(|e| format!("Failed to read metadata.config: {}", e))?;

    Ok(HexRegistryFacts {
        inner_checksum_hex,
        dependencies: hex_registry::parse_requirements(&metadata)?,
    })
}

/// The registry facts a publish must carry (#2904): a tarball whose facts
/// cannot be read, or that has no `CHECKSUM` member, is refused with the
/// returned message. A malformed CHECKSUM is already an `Err` from
/// [`extract_registry_facts_from_tarball`].
fn publishable_registry_facts(
    facts: Result<HexRegistryFacts, String>,
) -> Result<(String, Vec<hex_registry::HexDependency>), String> {
    let facts = facts.map_err(|e| format!("Invalid hex tarball: {}", e))?;
    let inner = facts.inner_checksum_hex.ok_or_else(|| {
        "Invalid hex tarball: no CHECKSUM member; build the package with `mix hex.build`"
            .to_string()
    })?;
    Ok((inner, facts.dependencies))
}

/// Extract a string value from Erlang term format metadata.
///
/// Hex metadata.config uses Erlang term format like:
///   {<<"name">>, <<"phoenix">>}.
///   {<<"version">>, <<"1.7.0">>}.
///
/// This is a simple parser that extracts binary string values for known keys.
fn extract_erlang_term_value(content: &str, key: &str) -> Option<String> {
    let search_pattern = format!("<<\"{}\">>", key);

    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.contains(&search_pattern) {
            continue;
        }

        // Find the value part: the second <<"...">> in the line
        let after_key = &trimmed[trimmed.find(&search_pattern)? + search_pattern.len()..];
        let value_start = after_key.find("<<\"")?;
        let value_content = &after_key[value_start + 3..];
        let value_end = value_content.find("\">>").unwrap_or(value_content.len());
        return Some(value_content[..value_end].to_string());
    }

    None
}

// ---------------------------------------------------------------------------
// Path/URL builders (single source of truth; unit tests pin these against
// hardcoded literals so a format change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Build the standard hex tarball filename: `{name}-{version}.tar`
fn build_hex_filename(name: &str, version: &str) -> String {
    format!("{}-{}.tar", name, version)
}

/// Build the artifact storage path: `{name}/{version}/{name}-{version}.tar`
fn build_hex_artifact_path(name: &str, version: &str) -> String {
    let filename = build_hex_filename(name, version);
    format!("{}/{}/{}", name, version, filename)
}

/// Build the storage key: `hex/{name}/{version}/{name}-{version}.tar`.
///
/// Repo-scoped on a shared cloud namespace (#5662), so two repositories
/// holding the same package version do not collide on one key; reads go
/// through the row's storage_key, so legacy flat-key rows keep serving.
fn build_hex_storage_key(
    scheme: crate::storage::StorageKeyScheme,
    storage_backend: &str,
    repo_id: Uuid,
    name: &str,
    version: &str,
) -> String {
    let filename = build_hex_filename(name, version);
    scheme.write_key(
        storage_backend,
        "hex",
        repo_id,
        &format!("{}/{}/{}", name, version, filename),
    )
}

/// Build a tarball download URL: `/hex/{repo_key}/tarballs/{name}-{version}.tar`
fn build_hex_tarball_url(repo_key: &str, name: &str, version: &str) -> String {
    let filename = build_hex_filename(name, version);
    format!("/hex/{}/tarballs/{}", repo_key, filename)
}

/// Build hex metadata JSON for a package.
fn build_hex_metadata(name: &str, version: &str) -> serde_json::Value {
    let filename = build_hex_filename(name, version);
    serde_json::json!({
        "format": "hex",
        "name": name,
        "version": version,
        "filename": filename,
    })
}

/// [`build_hex_metadata`] plus the registry facts recorded at publish, which
/// `release_facts_from_metadata` reads back on the fast path.
fn build_hex_publish_metadata(
    name: &str,
    version: &str,
    inner_checksum: &str,
    requirements: &[hex_registry::HexDependency],
) -> serde_json::Value {
    let mut metadata = build_hex_metadata(name, version);
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "inner_checksum".to_string(),
            serde_json::json!(inner_checksum),
        );
        obj.insert("requirements".to_string(), serde_json::json!(requirements));
    }
    metadata
}

/// Build the JSON publish response.
fn build_hex_publish_response(repo_key: &str, name: &str, version: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "version": version,
        "url": build_hex_tarball_url(repo_key, name, version),
    })
}

/// Build a release entry for the package info endpoint.
fn build_hex_release_entry(
    repo_key: &str,
    name: &str,
    version: &str,
    checksum: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "version": version,
        "url": build_hex_tarball_url(repo_key, name, version),
        "checksum": checksum,
    })
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    // -----------------------------------------------------------------------
    // #3718: the signed-registry 500s must not echo the service error
    // -----------------------------------------------------------------------

    /// #3718. `sign_and_respond` and `serve_signed_registry_resource` are
    /// reached from the anonymous hex registry endpoints (`/names`,
    /// `/versions`, `/packages/{name}`), and their 500 arms interpolated the
    /// signing-key lookup failure — a sqlx/Postgres message, a decrypt
    /// failure, unparseable key material — into the body. This is the same
    /// case #3711 fixed in `error_helpers::require_signing_key` for RPM, in
    /// different words, which is why the #3667 gate did not see it. The 500
    /// and the wording of the operation stay; the error goes to the log.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test exempt — a small plain-text error body is not
    // an artifact path (#1608).
    async fn test_signing_key_failure_body_carries_no_service_text_3718() {
        let raw =
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#;
        let response = (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message(
                "Failed to load hex registry signing key",
                raw,
            ),
        )
            .into_response();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("invalid byte sequence") && !text.contains("UTF8"),
            "the hex signing-key 500 leaked the lookup error: {text}"
        );
        assert_eq!(text, "Failed to load hex registry signing key");
    }

    /// The storage read behind `/tarballs/{name}-{version}.tar` is the other
    /// #3718 site in this file: `Failed to read package tarball: {e}` carried
    /// the filesystem backend's storage KEY and OS error.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test exempt — a small plain-text error body is not
    // an artifact path (#1608).
    async fn test_tarball_read_failure_body_carries_no_storage_key_3718() {
        let raw = "Failed to read /srv/artifact-keeper/data/hex/acme-1.0.0.tar: \
                   Permission denied (os error 13)";
        let response = (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to read package tarball", raw),
        )
            .into_response();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("/srv/artifact-keeper") && !text.contains("os error"),
            "the hex tarball 500 leaked the storage key: {text}"
        );
        assert_eq!(text, "Failed to read package tarball");
    }

    // -----------------------------------------------------------------------
    // is_hosted — decides which repos get their own signed registry (#2641)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_hosted_covers_local_and_staging() {
        assert!(is_hosted("local"));
        assert!(is_hosted("staging"));
    }

    // -----------------------------------------------------------------------
    // canonical_hex_names / canonical_hex_versions — /names, /versions and
    // /packages/{name} must agree on which spelling of a name is real, and on
    // release ordering (#2641 review)
    // -----------------------------------------------------------------------

    /// Whole-second UTC stamp for fold tests.
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("valid test timestamp")
    }

    /// UTC stamp with a sub-second component, as real `created_at` rows have.
    fn ts_micros(secs: i64, micros: u32) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, micros * 1_000).expect("valid test timestamp")
    }

    #[test]
    fn test_canonical_hex_names_folds_case_variants_to_one_name() {
        // `/packages/{name}` matches case-insensitively and echoes the newest
        // artifact's spelling. If `/names` advertised both spellings, a client
        // asking for the older one would get a payload naming the other and
        // reject it as `bad_repo_name`.
        let out =
            canonical_hex_names(&[("Foo".to_string(), ts(100)), ("foo".to_string(), ts(200))]);
        assert_eq!(out.len(), 1, "case variants must collapse to one name");
        assert_eq!(out[0].name, "foo", "the newest spelling wins");
        assert_eq!(
            out[0].updated_at_secs,
            Some(200),
            "updated_at must span the whole group"
        );
    }

    #[test]
    fn test_canonical_hex_names_newest_spelling_wins_regardless_of_row_order() {
        // Same data, opposite input order — the winner must not depend on it.
        let a = canonical_hex_names(&[("foo".to_string(), ts(200)), ("Foo".to_string(), ts(100))]);
        let b = canonical_hex_names(&[("Foo".to_string(), ts(100)), ("foo".to_string(), ts(200))]);
        assert_eq!(a[0].name, "foo");
        assert_eq!(b[0].name, "foo");
    }

    #[test]
    fn test_canonical_hex_names_ties_break_deterministically() {
        // Equal timestamps must still yield a stable, order-independent winner
        // (the byte-wise greater name — see `fold_spelling_winner`).
        let a = canonical_hex_names(&[("Foo".to_string(), ts(100)), ("foo".to_string(), ts(100))]);
        let b = canonical_hex_names(&[("foo".to_string(), ts(100)), ("Foo".to_string(), ts(100))]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].name, "foo", "greater name wins a timestamp tie");
        assert_eq!(
            a[0].name, b[0].name,
            "the tiebreak must be order-independent"
        );
    }

    #[test]
    fn test_canonical_hex_names_distinct_names_are_untouched_and_sorted() {
        let out = canonical_hex_names(&[
            ("zeta".to_string(), ts(100)),
            ("alpha".to_string(), ts(200)),
            ("mid".to_string(), ts(150)),
        ]);
        let names: Vec<&str> = out.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "mid", "zeta"]);
    }

    #[test]
    fn test_canonical_hex_names_empty_repo() {
        assert!(canonical_hex_names(&[]).is_empty());
    }

    #[test]
    fn test_canonical_hex_versions_orders_by_version_not_publish_time() {
        // The regression: `mix hex.registry build` sorts releases ascending by
        // VERSION. Ordering by publish time diverges the moment a backport is
        // published after a newer release — here 0.9.0 published last.
        let out = canonical_hex_versions(&[
            ("p".to_string(), "1.0.0".to_string(), ts(100)),
            ("p".to_string(), "0.9.0".to_string(), ts(300)),
            ("p".to_string(), "1.1.0".to_string(), ts(200)),
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].1,
            vec!["0.9.0", "1.0.0", "1.1.0"],
            "releases must be advertised ascending by version, not by publish time"
        );
    }

    #[test]
    fn test_canonical_hex_versions_sorts_numerically_not_lexically() {
        // Lexical ordering would put 10.0.0 before 9.0.0.
        let out = canonical_hex_versions(&[
            ("p".to_string(), "10.0.0".to_string(), ts(100)),
            ("p".to_string(), "9.0.0".to_string(), ts(200)),
            ("p".to_string(), "2.0.0".to_string(), ts(300)),
        ]);
        assert_eq!(out[0].1, vec!["2.0.0", "9.0.0", "10.0.0"]);
    }

    #[test]
    fn test_canonical_hex_versions_folds_case_variants() {
        let out = canonical_hex_versions(&[
            ("Foo".to_string(), "1.0.0".to_string(), ts(100)),
            ("foo".to_string(), "2.0.0".to_string(), ts(200)),
        ]);
        assert_eq!(out.len(), 1, "case variants are one package");
        assert_eq!(out[0].0, "foo", "newest spelling wins, as in /names");
        assert_eq!(
            out[0].1,
            vec!["1.0.0", "2.0.0"],
            "both variants' releases belong to the folded package"
        );
    }

    #[test]
    fn test_canonical_hex_versions_agrees_with_canonical_hex_names_on_the_winner() {
        // The invariant that matters: whatever `/names` advertises must be what
        // `/versions` keys the package under, or a client looks up a package it
        // was just told exists and misses.
        let rows = [
            ("Foo".to_string(), "1.0.0".to_string(), ts(100)),
            ("foo".to_string(), "2.0.0".to_string(), ts(200)),
            ("BAR".to_string(), "1.0.0".to_string(), ts(500)),
            ("bar".to_string(), "0.1.0".to_string(), ts(50)),
        ];
        let name_rows: Vec<(String, DateTime<Utc>)> = rows
            .iter()
            .map(|(n, _, t)| (n.clone(), *t))
            .fold(Vec::new(), |mut acc, (n, t)| {
                // Mimic `/names`' GROUP BY name → MAX(created_at) per spelling.
                match acc
                    .iter_mut()
                    .find(|(an, _): &&mut (String, DateTime<Utc>)| *an == n)
                {
                    Some(entry) => entry.1 = entry.1.max(t),
                    None => acc.push((n, t)),
                }
                acc
            });

        let advertised: Vec<String> = canonical_hex_names(&name_rows)
            .into_iter()
            .map(|p| p.name)
            .collect();
        let keyed: Vec<String> = canonical_hex_versions(&rows)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            advertised, keyed,
            "/names and /versions must advertise identical package names"
        );
        assert_eq!(advertised, vec!["BAR".to_string(), "foo".to_string()]);
    }

    #[test]
    fn test_package_info_echo_agrees_with_names_for_same_second_case_variants() {
        // Two case-variant spellings published within the same second:
        //   foo 1.0.0 @ 10:00:00.100
        //   Foo 2.0.0 @ 10:00:00.500   (truly newest at microsecond precision)
        //
        // `/names` folds timestamps at whole-second precision, so it sees a
        // tie and its byte-wise tiebreak picks "foo". `/packages/{name}`'s
        // SQL (`ORDER BY created_at DESC, name DESC`) compares at
        // microsecond precision, sees no tie, and puts "Foo" first. The
        // spelling `/packages/{name}` echoes must be one `/names`
        // advertises, or the client rejects the payload (`bad_repo_name`).
        //
        // NOTE: this test pins the tie-break DIRECTION through the shared
        // fold. The guard that `package_info` actually ROUTES through the
        // fold is the DB-backed
        // `test_package_info_echo_matches_names_for_same_second_case_variants_db`,
        // which drives the handler end-to-end and fails if the handler goes
        // back to trusting the SQL row order.
        let t = 1_000_000_000i64; // whole second both rows share

        // Rows as SQL hands them to `package_info`: newest first at
        // microsecond precision ("Foo" @ .000500 sorts before "foo" @
        // .000100 — no tie at that precision). The fold truncates the
        // sub-second parts internally, sees the tie, and picks "foo". The
        // pre-fix code took the first row ("Foo") and desynchronized from
        // `/names`.
        let echoed =
            canonical_hex_spelling([("Foo", ts_micros(t, 500)), ("foo", ts_micros(t, 100))])
                .unwrap();

        // `/names` input: GROUP BY name -> MAX(created_at).
        let advertised = canonical_hex_names(&[
            ("Foo".to_string(), ts_micros(t, 500)),
            ("foo".to_string(), ts_micros(t, 100)),
        ]);
        assert_eq!(advertised.len(), 1);
        assert_eq!(
            echoed, advertised[0].name,
            "/packages/{{name}} must echo the spelling /names advertises"
        );
        assert_eq!(
            echoed, "foo",
            "whole-second tie goes to the byte-wise greater name"
        );
    }

    #[test]
    fn test_canonical_hex_spelling_newest_wins_and_ignores_row_order() {
        // `package_info` feeds rows in SQL order (newest first); the winner
        // must not depend on that.
        let a = canonical_hex_spelling([("Foo", ts(200)), ("foo", ts(100))]);
        let b = canonical_hex_spelling([("foo", ts(100)), ("Foo", ts(200))]);
        assert_eq!(a.as_deref(), Some("Foo"), "the newest spelling wins");
        assert_eq!(a, b, "the winner must be order-independent");
    }

    #[test]
    fn test_canonical_hex_spelling_empty_rows() {
        assert_eq!(
            canonical_hex_spelling(std::iter::empty::<(&str, DateTime<Utc>)>()),
            None
        );
    }

    #[test]
    fn test_canonical_hex_spelling_agrees_with_names_and_versions_winner() {
        // The three endpoints share one fold; pin that they agree on a
        // non-tied group too.
        let echoed = canonical_hex_spelling([("foo", ts(200)), ("Foo", ts(100))]).unwrap();
        let advertised =
            canonical_hex_names(&[("Foo".to_string(), ts(100)), ("foo".to_string(), ts(200))]);
        let keyed = canonical_hex_versions(&[
            ("Foo".to_string(), "1.0.0".to_string(), ts(100)),
            ("foo".to_string(), "2.0.0".to_string(), ts(200)),
        ]);
        assert_eq!(echoed, advertised[0].name);
        assert_eq!(echoed, keyed[0].0);
    }

    #[test]
    fn test_canonical_hex_versions_dedupes_identical_versions_across_case_variants() {
        let out = canonical_hex_versions(&[
            ("Foo".to_string(), "1.0.0".to_string(), ts(100)),
            ("foo".to_string(), "1.0.0".to_string(), ts(200)),
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1, vec!["1.0.0"], "a version must be advertised once");
    }

    #[test]
    fn test_is_hosted_excludes_remote_so_upstream_bytes_pass_through() {
        // A Remote repo proxies hex.pm's already-signed protobuf; re-signing it
        // with our key would break the client's pinned upstream key.
        assert!(!is_hosted("remote"));
    }

    #[test]
    fn test_is_hosted_excludes_virtual() {
        assert!(!is_hosted("virtual"));
    }

    // -----------------------------------------------------------------------
    // extract_registry_facts_from_tarball (#2641)
    // -----------------------------------------------------------------------

    /// Build a tar carrying the given members, mirroring a hex tarball layout.
    fn build_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in members {
            let mut header = tar::Header::new_gnu();
            header.set_path(path).unwrap();
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    // The literal CHECKSUM member of the real `dtf_marker-1.0.0.tar` produced
    // by `mix hex.build` (elixir:1.17 / hex 2.5.1).
    const REAL_CHECKSUM: &str = "4157D617FA279E00440545FBDB0BB74B8E0A96A776DAACCE33C690721F09A9C1";

    #[test]
    fn test_extract_registry_facts_reads_checksum_and_requirements() {
        let metadata = br#"{<<"name">>,<<"dep_pkg">>}.
{<<"version">>,<<"2.1.0">>}.
{<<"requirements">>,[[{<<"name">>,<<"jason">>},{<<"app">>,<<"jason">>},{<<"optional">>,false},{<<"requirement">>,<<"~> 1.4">>},{<<"repository">>,<<"hexpm">>}]]}.
"#;
        let tar = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata),
        ]);

        let facts = extract_registry_facts_from_tarball(&tar).unwrap();
        assert_eq!(facts.inner_checksum_hex.as_deref(), Some(REAL_CHECKSUM));
        assert_eq!(facts.dependencies.len(), 1);
        assert_eq!(facts.dependencies[0].package, "jason");
        assert_eq!(facts.dependencies[0].requirement, "~> 1.4");
    }

    #[test]
    fn test_extract_registry_facts_without_checksum_member_reports_none() {
        // The parser itself only reports the member as absent: the read-path
        // backfill (`resolve_release_facts`) needs that distinction for
        // releases stored before #2904. Refusing it is the publish path's job.
        let metadata = br#"{<<"name">>,<<"a">>}.
{<<"version">>,<<"1.0.0">>}.
{<<"requirements">>,[]}.
"#;
        let tar = build_tar(&[("metadata.config", metadata)]);
        let facts = extract_registry_facts_from_tarball(&tar).unwrap();
        assert!(facts.inner_checksum_hex.is_none());
        assert!(facts.dependencies.is_empty());
    }

    // -----------------------------------------------------------------------
    // publishable_registry_facts / build_hex_publish_metadata (#2904)
    // -----------------------------------------------------------------------

    #[test]
    fn test_publishable_registry_facts_rejects_missing_checksum_member() {
        let metadata = br#"{<<"name">>,<<"a">>}.
{<<"version">>,<<"1.0.0">>}.
"#;
        let tar = build_tar(&[("metadata.config", metadata)]);
        let err = publishable_registry_facts(extract_registry_facts_from_tarball(&tar))
            .expect_err("a tarball without CHECKSUM must not be publishable (#2904)");
        assert!(err.contains("CHECKSUM"), "{err}");
    }

    #[test]
    fn test_publishable_registry_facts_rejects_unparseable_facts() {
        let err = publishable_registry_facts(Err("bad digest".to_string())).unwrap_err();
        assert_eq!(err, "Invalid hex tarball: bad digest");
    }

    #[test]
    fn test_publishable_registry_facts_returns_checksum_and_requirements() {
        let metadata = br#"{<<"name">>,<<"dep_pkg">>}.
{<<"version">>,<<"2.1.0">>}.
{<<"requirements">>,[[{<<"name">>,<<"jason">>},{<<"app">>,<<"jason">>},{<<"optional">>,false},{<<"requirement">>,<<"~> 1.4">>},{<<"repository">>,<<"hexpm">>}]]}.
"#;
        let tar = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata),
        ]);
        let (inner, deps) =
            publishable_registry_facts(extract_registry_facts_from_tarball(&tar)).unwrap();
        assert_eq!(inner, REAL_CHECKSUM);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].package, "jason");
    }

    #[test]
    fn test_build_hex_publish_metadata_round_trips_through_fast_path() {
        let meta = build_hex_publish_metadata("a", "1.0.0", REAL_CHECKSUM, &[]);
        assert_eq!(meta["format"], "hex");
        assert_eq!(meta["filename"], "a-1.0.0.tar");
        assert_eq!(meta["inner_checksum"], REAL_CHECKSUM);
        assert_eq!(meta["requirements"], serde_json::json!([]));
        // What publish records is exactly what the registry's fast path reads.
        let (inner, deps) = release_facts_from_metadata(Some(&meta)).unwrap();
        assert_eq!(inner.len(), 32);
        assert!(deps.is_empty());
    }

    #[test]
    fn test_extract_registry_facts_rejects_malformed_checksum_at_publish() {
        let metadata = br#"{<<"name">>,<<"a">>}.
{<<"version">>,<<"1.0.0">>}.
"#;
        let tar = build_tar(&[
            ("CHECKSUM", b"not-a-valid-digest"),
            ("metadata.config", metadata),
        ]);
        assert!(extract_registry_facts_from_tarball(&tar).is_err());
    }

    #[test]
    fn test_extract_registry_facts_requires_metadata_config() {
        let tar = build_tar(&[("CHECKSUM", REAL_CHECKSUM.as_bytes())]);
        assert!(extract_registry_facts_from_tarball(&tar).is_err());
    }

    // -----------------------------------------------------------------------
    // release_facts_from_metadata (#2641)
    // -----------------------------------------------------------------------

    #[test]
    fn test_release_facts_from_metadata_reads_publish_recorded_facts() {
        let meta = serde_json::json!({
            "format": "hex",
            "inner_checksum": REAL_CHECKSUM,
            "requirements": [{
                "package": "jason",
                "requirement": "~> 1.4",
                "optional": false,
                "app": "jason",
                "repository": "hexpm"
            }],
        });
        let (inner, deps) = release_facts_from_metadata(Some(&meta)).unwrap();
        assert_eq!(inner.len(), 32);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].package, "jason");
    }

    #[test]
    fn test_release_facts_from_metadata_without_requirements_yields_no_deps() {
        let meta = serde_json::json!({ "inner_checksum": REAL_CHECKSUM });
        let (_, deps) = release_facts_from_metadata(Some(&meta)).unwrap();
        assert!(deps.is_empty());
    }

    #[test]
    fn test_release_facts_from_metadata_falls_back_when_checksum_absent() {
        // Rows published before registry facts were captured: the caller must
        // re-derive from storage rather than emit a wrong checksum.
        let meta = serde_json::json!({ "format": "hex", "name": "a" });
        assert!(release_facts_from_metadata(Some(&meta)).is_none());
    }

    #[test]
    fn test_release_facts_from_metadata_falls_back_when_checksum_malformed() {
        let meta = serde_json::json!({ "inner_checksum": "zzzz" });
        assert!(release_facts_from_metadata(Some(&meta)).is_none());
    }

    #[test]
    fn test_release_facts_from_metadata_none_metadata_falls_back() {
        assert!(release_facts_from_metadata(None).is_none());
    }

    // -----------------------------------------------------------------------
    // order_members_local_first (#973 supply-chain-shadowing rule)
    // -----------------------------------------------------------------------

    fn make_member(repo_type: RepositoryType, key: &str) -> Repository {
        use crate::models::repository::{ReplicationPriority, RepositoryFormat};
        Repository {
            versioning_enabled: false,
            id: uuid::Uuid::new_v4(),
            key: key.to_string(),
            name: key.to_string(),
            description: None,
            format: RepositoryFormat::Hex,
            repo_type,
            storage_backend: "filesystem".to_string(),
            storage_path: String::new(),
            upstream_url: None,
            visibility: crate::models::repository::RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::OnDemand,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 0,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn test_order_members_local_first_puts_local_before_remote() {
        let m1 = make_member(RepositoryType::Remote, "remote-1");
        let m2 = make_member(RepositoryType::Local, "local-1");
        let m3 = make_member(RepositoryType::Remote, "remote-2");
        let members = vec![m1, m2, m3];
        let ordered = order_members_local_first(&members);
        assert_eq!(ordered[0].key, "local-1");
        assert_eq!(ordered[1].key, "remote-1");
        assert_eq!(ordered[2].key, "remote-2");
    }

    #[test]
    fn test_order_members_local_first_preserves_priority_within_group() {
        // Multiple non-Remote members keep their original relative order;
        // same for Remote members.
        let m1 = make_member(RepositoryType::Staging, "stage");
        let m2 = make_member(RepositoryType::Remote, "remote-high");
        let m3 = make_member(RepositoryType::Local, "local");
        let m4 = make_member(RepositoryType::Remote, "remote-low");
        let members = vec![m1, m2, m3, m4];
        let ordered = order_members_local_first(&members);
        assert_eq!(ordered[0].key, "stage");
        assert_eq!(ordered[1].key, "local");
        assert_eq!(ordered[2].key, "remote-high");
        assert_eq!(ordered[3].key, "remote-low");
    }

    #[test]
    fn test_order_members_local_first_empty_input() {
        let members: Vec<Repository> = Vec::new();
        let ordered = order_members_local_first(&members);
        assert!(ordered.is_empty());
    }

    #[test]
    fn test_order_members_local_first_all_remote() {
        let members = vec![
            make_member(RepositoryType::Remote, "r1"),
            make_member(RepositoryType::Remote, "r2"),
        ];
        let ordered = order_members_local_first(&members);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].key, "r1");
    }

    // -----------------------------------------------------------------------
    // build_package_info_json (#973)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_package_info_json_emits_virtual_key_tarball_urls() {
        // The tarball URL must reference the virtual repo's key, not the
        // member repo's key, so subsequent `mix deps.get` fetches stay
        // routed through the same virtual endpoint.
        let release_rows = vec![
            (Some("1.7.0".to_string()), "sha-1".to_string()),
            (Some("1.7.1".to_string()), "sha-2".to_string()),
        ];
        let json = build_package_info_json("hex-virtual", "phoenix", &release_rows, 42);
        assert_eq!(json["name"].as_str(), Some("phoenix"));
        assert_eq!(json["downloads"].as_i64(), Some(42));
        let releases = json["releases"].as_array().unwrap();
        assert_eq!(releases.len(), 2);
        assert_eq!(
            releases[0]["url"].as_str(),
            Some("/hex/hex-virtual/tarballs/phoenix-1.7.0.tar")
        );
        assert_eq!(releases[0]["checksum"].as_str(), Some("sha-1"));
        assert_eq!(releases[1]["version"].as_str(), Some("1.7.1"));
    }

    #[test]
    fn test_build_package_info_json_handles_empty_releases() {
        let json = build_package_info_json("v", "lonely", &[], 0);
        assert_eq!(json["releases"].as_array().unwrap().len(), 0);
        assert_eq!(json["downloads"].as_i64(), Some(0));
    }

    #[test]
    fn test_build_package_info_json_missing_version_becomes_empty_string() {
        // Defensive against rows where `a.version IS NULL` (shouldn't
        // happen for Hex but the DB doesn't constrain it).
        let release_rows = vec![(None, "sha".to_string())];
        let json = build_package_info_json("v", "p", &release_rows, 0);
        let r = &json["releases"][0];
        assert_eq!(r["version"].as_str(), Some(""));
        assert_eq!(r["url"].as_str(), Some("/hex/v/tarballs/p-.tar"));
    }

    // -----------------------------------------------------------------------
    // package_info_response (#973)
    //
    // Pure helper that finalises a hex `/packages/<name>` JSON body into
    // an HTTP response. Covers the JSON serialization + Content-Type
    // wiring without needing a DB-backed handler call.
    // -----------------------------------------------------------------------

    #[test]
    fn test_package_info_response_uses_json_content_type() {
        let json = build_package_info_json(
            "v",
            "p",
            &[(Some("1.0.0".to_string()), "sha".to_string())],
            7,
        );
        let resp = package_info_response(&json);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
    }

    #[tokio::test]
    async fn test_package_info_response_body_round_trips_through_serde_json() {
        // The body must serialize the JSON value exactly (no extra
        // wrapping). We collect the body bytes and re-parse, then
        // assert structural equality on the round-tripped value.
        let release_rows = vec![
            (Some("1.0.0".to_string()), "sha-a".to_string()),
            (Some("1.1.0".to_string()), "sha-b".to_string()),
        ];
        let json = build_package_info_json("hex-virt", "logger", &release_rows, 99);
        let resp = package_info_response(&json);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("valid JSON");
        assert_eq!(parsed["name"].as_str(), Some("logger"));
        assert_eq!(parsed["downloads"].as_i64(), Some(99));
        assert_eq!(parsed["releases"].as_array().map(|a| a.len()), Some(2));
    }

    #[test]
    fn test_order_members_local_first_all_local() {
        let members = vec![
            make_member(RepositoryType::Local, "l1"),
            make_member(RepositoryType::Staging, "s1"),
        ];
        let ordered = order_members_local_first(&members);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].key, "l1");
        assert_eq!(ordered[1].key, "s1");
    }

    // -----------------------------------------------------------------------
    // extract_credentials
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // extract_erlang_term_value
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_erlang_term_name() {
        let content = r#"{<<"name">>, <<"phoenix">>}.
{<<"version">>, <<"1.7.0">>}.
"#;
        let result = extract_erlang_term_value(content, "name");
        assert_eq!(result, Some("phoenix".to_string()));
    }

    #[test]
    fn test_extract_erlang_term_version() {
        let content = r#"{<<"name">>, <<"phoenix">>}.
{<<"version">>, <<"1.7.0">>}.
"#;
        let result = extract_erlang_term_value(content, "version");
        assert_eq!(result, Some("1.7.0".to_string()));
    }

    #[test]
    fn test_extract_erlang_term_missing_key() {
        let content = r#"{<<"name">>, <<"phoenix">>}.
{<<"version">>, <<"1.7.0">>}.
"#;
        let result = extract_erlang_term_value(content, "description");
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_erlang_term_empty_content() {
        let result = extract_erlang_term_value("", "name");
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_erlang_term_with_hyphens_in_name() {
        let content = r#"{<<"name">>, <<"my-elixir-lib">>}.
{<<"version">>, <<"0.1.0">>}.
"#;
        let result = extract_erlang_term_value(content, "name");
        assert_eq!(result, Some("my-elixir-lib".to_string()));
    }

    #[test]
    fn test_extract_erlang_term_app_key() {
        let content = r#"{<<"app">>, <<"myapp">>}.
{<<"name">>, <<"myapp">>}.
{<<"version">>, <<"2.0.0">>}.
"#;
        let result = extract_erlang_term_value(content, "app");
        assert_eq!(result, Some("myapp".to_string()));
    }

    #[test]
    fn test_extract_erlang_term_with_extra_whitespace() {
        let content = "  {<<\"name\">>, <<\"ecto\">>}.  \n";
        let result = extract_erlang_term_value(content, "name");
        assert_eq!(result, Some("ecto".to_string()));
    }

    // -----------------------------------------------------------------------
    // extract_name_version_from_tarball
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_name_version_from_tarball_empty() {
        let result = extract_name_version_from_tarball(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_name_version_from_tarball_invalid() {
        let result = extract_name_version_from_tarball(b"not a tarball");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_name_version_from_tarball_no_metadata() {
        // Create a valid tar with no metadata.config file
        let mut builder = tar::Builder::new(Vec::new());
        let data = b"3";
        let mut header = tar::Header::new_gnu();
        header.set_path("VERSION").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();
        let tar_data = builder.into_inner().unwrap();

        let result = extract_name_version_from_tarball(&tar_data);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("metadata.config not found"));
    }

    #[test]
    fn test_extract_name_version_from_tarball_valid() {
        // Create a valid tar with metadata.config
        let mut builder = tar::Builder::new(Vec::new());

        let metadata = r#"{<<"name">>, <<"phoenix">>}.
{<<"version">>, <<"1.7.0">>}.
"#;
        let data = metadata.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_path("metadata.config").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, data).unwrap();
        let tar_data = builder.into_inner().unwrap();

        let result = extract_name_version_from_tarball(&tar_data);
        assert!(result.is_ok());
        let (name, version) = result.unwrap();
        assert_eq!(name, "phoenix");
        assert_eq!(version, "1.7.0");
    }

    // -----------------------------------------------------------------------
    // build_hex_filename
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_hex_filename() {
        assert_eq!(build_hex_filename("plug", "1.15.0"), "plug-1.15.0.tar");
    }

    #[test]
    fn test_build_hex_filename_hyphenated_name() {
        assert_eq!(
            build_hex_filename("my-elixir-lib", "0.1.0"),
            "my-elixir-lib-0.1.0.tar"
        );
    }

    #[test]
    fn test_build_hex_filename_underscore_name() {
        assert_eq!(
            build_hex_filename("ecto_sql", "3.11.0"),
            "ecto_sql-3.11.0.tar"
        );
    }

    // -----------------------------------------------------------------------
    // build_hex_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_hex_artifact_path() {
        assert_eq!(
            build_hex_artifact_path("ecto", "3.11.0"),
            "ecto/3.11.0/ecto-3.11.0.tar"
        );
    }

    #[test]
    fn test_build_hex_artifact_path_prerelease() {
        assert_eq!(
            build_hex_artifact_path("phoenix", "1.8.0-rc.1"),
            "phoenix/1.8.0-rc.1/phoenix-1.8.0-rc.1.tar"
        );
    }

    #[test]
    fn test_build_hex_artifact_path_simple() {
        assert_eq!(
            build_hex_artifact_path("jason", "1.4.0"),
            "jason/1.4.0/jason-1.4.0.tar"
        );
    }

    // -----------------------------------------------------------------------
    // build_hex_storage_key
    // -----------------------------------------------------------------------

    /// The key on a filesystem backend, which keeps the legacy flat layout.
    fn fs_hex_storage_key(name: &str, version: &str) -> String {
        build_hex_storage_key(
            crate::storage::StorageKeyScheme::RepoScoped,
            "filesystem",
            Uuid::new_v4(),
            name,
            version,
        )
    }

    #[test]
    fn test_build_hex_storage_key() {
        assert_eq!(
            fs_hex_storage_key("jason", "1.4.0"),
            "hex/jason/1.4.0/jason-1.4.0.tar"
        );
    }

    #[test]
    fn test_build_hex_storage_key_starts_with_hex() {
        let key = fs_hex_storage_key("plug", "2.0.0");
        assert!(key.starts_with("hex/"));
    }

    #[test]
    fn test_build_hex_storage_key_contains_filename() {
        let key = fs_hex_storage_key("ecto", "3.11.0");
        assert!(key.ends_with("ecto-3.11.0.tar"));
    }

    #[test]
    fn hex_storage_key_is_repo_scoped_on_cloud_5662() {
        use crate::storage::StorageKeyScheme;
        let repo_id = Uuid::new_v4();
        let key =
            |scheme, backend| build_hex_storage_key(scheme, backend, repo_id, "jason", "1.4.0");
        for backend in ["s3", "gcs", "azure"] {
            assert_eq!(
                key(StorageKeyScheme::RepoScoped, backend),
                format!("hex/{repo_id}/jason/1.4.0/jason-1.4.0.tar"),
                "{backend}"
            );
            assert_eq!(
                key(StorageKeyScheme::Flat, backend),
                "hex/jason/1.4.0/jason-1.4.0.tar",
                "{backend}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // build_hex_tarball_url
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_hex_tarball_url() {
        assert_eq!(
            build_hex_tarball_url("hex-local", "plug", "1.15.0"),
            "/hex/hex-local/tarballs/plug-1.15.0.tar"
        );
    }

    #[test]
    fn test_build_hex_tarball_url_starts_with_hex() {
        let url = build_hex_tarball_url("my-repo", "phoenix", "1.7.0");
        assert!(url.starts_with("/hex/"));
    }

    #[test]
    fn test_build_hex_tarball_url_contains_tarballs() {
        let url = build_hex_tarball_url("repo", "ecto", "3.0.0");
        assert!(url.contains("/tarballs/"));
    }

    // -----------------------------------------------------------------------
    // build_hex_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_hex_metadata() {
        let meta = build_hex_metadata("phoenix", "1.7.0");
        assert_eq!(meta["format"], "hex");
        assert_eq!(meta["name"], "phoenix");
        assert_eq!(meta["version"], "1.7.0");
        assert_eq!(meta["filename"], "phoenix-1.7.0.tar");
    }

    #[test]
    fn test_build_hex_metadata_has_all_keys() {
        let meta = build_hex_metadata("ecto", "3.11.0");
        let obj = meta.as_object().unwrap();
        assert!(obj.contains_key("format"));
        assert!(obj.contains_key("name"));
        assert!(obj.contains_key("version"));
        assert!(obj.contains_key("filename"));
    }

    #[test]
    fn test_build_hex_metadata_four_keys() {
        let meta = build_hex_metadata("plug", "1.0.0");
        assert_eq!(meta.as_object().unwrap().len(), 4);
    }

    // -----------------------------------------------------------------------
    // build_hex_publish_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_hex_publish_response() {
        let resp = build_hex_publish_response("hex-local", "phoenix", "1.7.0");
        assert_eq!(resp["name"], "phoenix");
        assert_eq!(resp["version"], "1.7.0");
        assert_eq!(resp["url"], "/hex/hex-local/tarballs/phoenix-1.7.0.tar");
    }

    #[test]
    fn test_build_hex_publish_response_has_url() {
        let resp = build_hex_publish_response("repo", "ecto", "3.0.0");
        let url = resp["url"].as_str().unwrap();
        assert!(url.starts_with("/hex/"));
        assert!(url.contains("ecto-3.0.0.tar"));
    }

    #[test]
    fn test_build_hex_publish_response_three_keys() {
        let resp = build_hex_publish_response("r", "p", "1.0.0");
        assert_eq!(resp.as_object().unwrap().len(), 3);
    }

    // -----------------------------------------------------------------------
    // build_hex_release_entry
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_hex_release_entry() {
        let entry = build_hex_release_entry("hex-local", "plug", "1.15.0", Some("abc123"));
        assert_eq!(entry["version"], "1.15.0");
        assert_eq!(entry["checksum"], "abc123");
        assert!(entry["url"].as_str().unwrap().contains("plug-1.15.0.tar"));
    }

    #[test]
    fn test_build_hex_release_entry_no_checksum() {
        let entry = build_hex_release_entry("repo", "ecto", "3.11.0", None);
        assert_eq!(entry["version"], "3.11.0");
        assert!(entry["checksum"].is_null());
    }

    #[test]
    fn test_build_hex_release_entry_url_format() {
        let entry = build_hex_release_entry("my-repo", "phoenix", "1.7.0", None);
        assert_eq!(entry["url"], "/hex/my-repo/tarballs/phoenix-1.7.0.tar");
    }

    // -----------------------------------------------------------------------
    // SHA256 computation
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256_computation() {
        let mut hasher = Sha256::new();
        hasher.update(b"hex package data");
        let result = format!("{:x}", hasher.finalize());
        assert_eq!(result.len(), 64);
    }

    // -----------------------------------------------------------------------
    // RepoInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_info_hosted() {
        let id = uuid::Uuid::new_v4();
        let repo = RepoInfo {
            id,
            key: String::new(),
            storage_path: "/data/hex".to_string(),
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
        assert_eq!(repo.repo_type, "hosted");
        assert!(repo.upstream_url.is_none());
    }

    #[test]
    fn test_repo_info_remote() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/cache".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some("https://repo.hex.pm".to_string()),
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.upstream_url.as_deref(), Some("https://repo.hex.pm"));
    }

    // -----------------------------------------------------------------------
    // Proxy fallback: upstream paths
    // -----------------------------------------------------------------------
    //
    // The handler builds these paths when proxying to the upstream registry.
    // package_info constructs "packages/{name}" via format!().
    // list_names and list_versions use bare literals: "names", "versions".

    #[test]
    fn test_proxy_upstream_paths() {
        assert_eq!(format!("packages/{}", "phoenix"), "packages/phoenix");
        assert_eq!(
            format!("packages/{}", "plug_cowboy"),
            "packages/plug_cowboy"
        );
        // list_names and list_versions use bare endpoint names
        let names_path = "names";
        let versions_path = "versions";
        assert!(!names_path.contains('/'));
        assert!(!versions_path.contains('/'));
    }

    // -----------------------------------------------------------------------
    // Proxy fallback: branch eligibility by repo type
    // -----------------------------------------------------------------------
    //
    // The handler uses two conditions for the proxy fallback:
    //   1. repo.repo_type == RepositoryType::Remote && repo.upstream_url.is_some()
    //   2. repo.repo_type == RepositoryType::Virtual (iterates members)
    // These tests document which RepoInfo configurations satisfy each branch.

    #[test]
    fn test_local_repo_ineligible_for_proxy() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/data".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "local".to_string(),
            upstream_url: None,
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_ne!(repo.repo_type, "remote");
        assert_ne!(repo.repo_type, "virtual");
        assert!(repo.upstream_url.is_none());
    }

    #[test]
    fn test_remote_repo_eligible_for_proxy() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/cache".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some("https://repo.hex.pm".to_string()),
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.repo_type, "remote");
        assert!(repo.upstream_url.is_some());
    }

    #[test]
    fn test_remote_repo_without_upstream_skips_proxy() {
        // Even though repo_type is "remote", missing upstream_url means
        // the (upstream_url, proxy_service) destructure won't match.
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/cache".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: None,
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.repo_type, "remote");
        assert!(repo.upstream_url.is_none());
    }

    #[test]
    fn test_virtual_repo_eligible_for_member_iteration() {
        // Virtual repos resolve through their members, not their own upstream_url.
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/virtual".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "virtual".to_string(),
            upstream_url: None,
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.repo_type, "virtual");
    }

    // -----------------------------------------------------------------------
    // parse_upstream_names
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_upstream_names_valid_json() {
        let data = br#"["phoenix","ecto","plug"]"#;
        let result = parse_upstream_names(data);
        assert!(result.is_ok());
        let names = result.unwrap();
        assert_eq!(names, vec!["phoenix", "ecto", "plug"]);
    }

    #[test]
    fn test_parse_upstream_names_empty_array() {
        let data = b"[]";
        let result = parse_upstream_names(data);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_parse_upstream_names_invalid_json() {
        let data = b"not json at all";
        let result = parse_upstream_names(data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_upstream_names_protobuf_bytes_fail() {
        // Simulates a hex.pm signed protobuf response, which should fail
        // gracefully since it is not valid JSON.
        let data: Vec<u8> = vec![
            0x08, 0x01, 0x12, 0x07, 0x70, 0x68, 0x6f, 0x65, 0x6e, 0x69, 0x78,
        ];
        let result = parse_upstream_names(&data);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // parse_member_document (#4629)
    // -----------------------------------------------------------------------

    fn hexpm_registry_blob() -> Vec<u8> {
        let payload = hex_registry::encode_names_payload("hexpm", &[]);
        hex_registry::signed_gzip(payload, vec![0u8; 256]).unwrap()
    }

    #[test]
    fn test_parse_member_document_registry_member_contributes_no_names_4629() {
        let names = parse_member_document(
            &hexpm_registry_blob(),
            "hexpm-remote",
            "names",
            parse_upstream_names,
        )
        .expect("a repo.hex.pm member must not fail the merge");
        assert!(names.is_empty());
    }

    #[test]
    fn test_parse_member_document_registry_member_contributes_no_versions_4629() {
        let versions = parse_member_document(
            &hexpm_registry_blob(),
            "hexpm-remote",
            "versions",
            parse_upstream_versions,
        )
        .expect("a repo.hex.pm member must not fail the merge");
        assert!(versions.is_empty());
    }

    #[test]
    fn test_parse_member_document_still_merges_json_members_4629() {
        let names = parse_member_document(
            br#"["phoenix","ecto"]"#,
            "ak-remote",
            "names",
            parse_upstream_names,
        )
        .unwrap();
        assert_eq!(names, vec!["phoenix", "ecto"]);
    }

    #[test]
    fn test_parse_member_document_unparseable_body_still_fails_the_merge_4192() {
        let result = parse_member_document(
            b"<html>502 Bad Gateway</html>",
            "broken-remote",
            "names",
            parse_upstream_names,
        );
        assert_eq!(result.unwrap_err().status(), StatusCode::BAD_GATEWAY);
    }

    // -----------------------------------------------------------------------
    // parse_upstream_versions
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_upstream_versions_valid_json() {
        let data = br#"[{"name":"phoenix","versions":["1.7.0","1.7.1"]},{"name":"ecto","versions":["3.11.0"]}]"#;
        let result = parse_upstream_versions(data);
        assert!(result.is_ok());
        let map = result.unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map["phoenix"], vec!["1.7.0", "1.7.1"]);
        assert_eq!(map["ecto"], vec!["3.11.0"]);
    }

    #[test]
    fn test_parse_upstream_versions_empty_array() {
        let data = b"[]";
        let result = parse_upstream_versions(data);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_parse_upstream_versions_invalid_json() {
        let data = b"this is not json";
        let result = parse_upstream_versions(data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_upstream_versions_skips_empty_names() {
        let data = br#"[{"name":"","versions":["1.0.0"]},{"name":"plug","versions":["2.0.0"]}]"#;
        let result = parse_upstream_versions(data);
        assert!(result.is_ok());
        let map = result.unwrap();
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("plug"));
    }

    #[test]
    fn test_parse_upstream_versions_missing_versions_field() {
        let data = br#"[{"name":"phoenix"}]"#;
        let result = parse_upstream_versions(data);
        assert!(result.is_ok());
        let map = result.unwrap();
        assert_eq!(map.len(), 1);
        assert!(map["phoenix"].is_empty());
    }

    // -----------------------------------------------------------------------
    // merge_and_sort_names
    // -----------------------------------------------------------------------

    #[test]
    fn test_merge_and_sort_names_basic() {
        let names = vec![
            "ecto".to_string(),
            "phoenix".to_string(),
            "plug".to_string(),
        ];
        let result = merge_and_sort_names(names);
        assert_eq!(result, vec!["ecto", "phoenix", "plug"]);
    }

    #[test]
    fn test_merge_and_sort_names_deduplicates() {
        let names = vec![
            "phoenix".to_string(),
            "ecto".to_string(),
            "phoenix".to_string(),
            "plug".to_string(),
            "ecto".to_string(),
        ];
        let result = merge_and_sort_names(names);
        assert_eq!(result, vec!["ecto", "phoenix", "plug"]);
    }

    #[test]
    fn test_merge_and_sort_names_case_insensitive_dedup() {
        let names = vec![
            "Phoenix".to_string(),
            "phoenix".to_string(),
            "PHOENIX".to_string(),
        ];
        let result = merge_and_sort_names(names);
        // Keeps the first occurrence
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], "Phoenix");
    }

    #[test]
    fn test_merge_and_sort_names_empty() {
        let result = merge_and_sort_names(vec![]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_merge_and_sort_names_single() {
        let result = merge_and_sort_names(vec!["plug".to_string()]);
        assert_eq!(result, vec!["plug"]);
    }

    // -----------------------------------------------------------------------
    // build_versions_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_versions_response_basic() {
        let mut packages = std::collections::BTreeMap::new();
        packages.insert(
            "phoenix".to_string(),
            vec!["1.7.0".to_string(), "1.7.1".to_string()],
        );
        packages.insert("ecto".to_string(), vec!["3.11.0".to_string()]);

        let result = build_versions_response(packages);
        assert_eq!(result.len(), 2);
        // BTreeMap iterates in sorted order: ecto before phoenix
        assert_eq!(result[0]["name"], "ecto");
        assert_eq!(result[0]["versions"], serde_json::json!(["3.11.0"]));
        assert_eq!(result[1]["name"], "phoenix");
        assert_eq!(result[1]["versions"], serde_json::json!(["1.7.0", "1.7.1"]));
    }

    #[test]
    fn test_build_versions_response_deduplicates_versions() {
        let mut packages = std::collections::BTreeMap::new();
        packages.insert(
            "plug".to_string(),
            vec![
                "1.0.0".to_string(),
                "2.0.0".to_string(),
                "1.0.0".to_string(),
            ],
        );

        let result = build_versions_response(packages);
        assert_eq!(result.len(), 1);
        let versions = result[0]["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0], "1.0.0");
        assert_eq!(versions[1], "2.0.0");
    }

    #[test]
    fn test_build_versions_response_empty() {
        let packages = std::collections::BTreeMap::new();
        let result = build_versions_response(packages);
        assert!(result.is_empty());
    }

    #[test]
    fn test_build_versions_response_preserves_order() {
        let mut packages = std::collections::BTreeMap::new();
        packages.insert("zlib".to_string(), vec!["1.0.0".to_string()]);
        packages.insert("absinthe".to_string(), vec!["1.7.0".to_string()]);
        packages.insert("jason".to_string(), vec!["1.4.0".to_string()]);

        let result = build_versions_response(packages);
        assert_eq!(result[0]["name"], "absinthe");
        assert_eq!(result[1]["name"], "jason");
        assert_eq!(result[2]["name"], "zlib");
    }

    // -----------------------------------------------------------------------
    // Note: parser/validator unit tests live in `crate::formats::hex` alongside
    // the implementations they cover (moved as part of the #1217 audit
    // follow-up, ak-niid). The DB-backed router tests below exercise the
    // download-side shadowing guard end-to-end.
    // -----------------------------------------------------------------------
    // DB-backed router tests for the proxy_helpers-call paths.
    // -----------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;

    /// POST `tar_data` to the fixture repo's publish route as the fixture user.
    async fn publish_hex(f: &tdh::Fixture, tar_data: Vec<u8>) -> (StatusCode, bytes::Bytes) {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/publish", f.repo_key))
            .body(axum::body::Body::from(tar_data))
            .unwrap();
        tdh::send(f.router_with_auth(super::router()), req).await
    }

    /// GHSA-2f3m-rx6c-qp6f: a trashed release is not republished with other
    /// bytes, and the refused publish leaves the trashed object untouched.
    #[tokio::test]
    async fn republish_of_trashed_release_with_different_bytes_is_refused() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let tarball = |contents: &[u8]| {
            build_tar(&[
                ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
                (
                    "metadata.config",
                    b"{<<\"name\">>, <<\"trashed_hex\">>}.\n{<<\"version\">>, <<\"1.0.0\">>}.\n",
                ),
                ("contents.tar.gz", contents),
            ])
        };
        let (original, swapped) = (tarball(b"original"), tarball(b"swapped!"));
        let key = f.repo_key.clone();
        let outcome = tdh::republish_over_trashed_release(
            &f,
            super::router,
            &|body| {
                tdh::post(
                    format!("/{key}/publish"),
                    "application/octet-stream",
                    bytes::Bytes::copy_from_slice(body),
                )
            },
            &original,
            &swapped,
        )
        .await;
        f.teardown().await;
        outcome.assert_refused_untouched();
    }

    /// #5662: the same package version publishes into two Hex repositories on
    /// a shared cloud namespace (on main the second answered 409).
    #[tokio::test]
    async fn same_package_publishes_to_two_cloud_repositories_5662() {
        let metadata = r#"{<<"name">>, <<"shared5662">>}.
{<<"version">>, <<"1.0.0">>}.
"#;
        let tar_data = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "hex",
            key_prefix: "hex",
            router: super::router,
            publish: &|key| {
                vec![tdh::post(
                    format!("/{key}/publish"),
                    "application/octet-stream",
                    bytes::Bytes::from(tar_data.clone()),
                )]
            },
            download: &|key| tdh::get(format!("/{key}/tarballs/shared5662-1.0.0.tar")),
            expected: &tar_data,
        })
        .await;
    }

    /// #6972: two racing uploads of one release must leave the winner's bytes under
    /// the winner's row.
    #[tokio::test]
    async fn racing_publishes_of_one_release_6972() {
        tdh::assert_publish_race("hex", super::router, |key, publisher| {
            let metadata = "{<<\"name\">>, <<\"race\">>}.\n{<<\"version\">>, <<\"1.0.0\">>}.\n";
            let release = bytes::Bytes::from(build_tar(&[
                ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
                ("metadata.config", metadata.as_bytes()),
                ("contents.tar.gz", publisher.as_bytes()),
            ]));
            let request = tdh::post(
                format!("/{key}/publish"),
                "application/octet-stream",
                release.clone(),
            );
            (request, vec![release])
        })
        .await;
    }

    /// #2561: an authenticated hex publish decodes the outer tarball through
    /// the permit-scoped decode (uncontended) and stores the package.
    ///
    /// Also #3939: it registers the catalog row and fires exactly one
    /// `artifact.uploaded` (a hex publish used to fire none).
    #[tokio::test]
    async fn test_hex_publish_succeeds_2561() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let metadata = r#"{<<"name">>, <<"pushpkg">>}.
{<<"version">>, <<"1.2.3">>}.
"#;
        let tar_data = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);

        let mut events = f.state.event_bus.subscribe();
        let (status, body) = publish_hex(&f, tar_data).await;
        assert!(
            status.is_success(),
            "hex publish must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
        tdh::assert_one_artifact_uploaded(&mut events, &f.pool, f.repo_id, "pushpkg", "1.2.3")
            .await;
        let row = tdh::catalog_row(&f.pool, f.repo_id, "pushpkg").await;
        f.teardown().await;
        assert!(row.is_some(), "a hex publish must write a packages row");
    }

    /// #6230: a hex publish whose repository's ingest bucket is full waits for
    /// a permit instead of shedding 503 at once, and succeeds once one frees.
    #[tokio::test]
    async fn test_hex_publish_waits_for_ingest_permit_6230() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let metadata = r#"{<<"name">>, <<"queuedpkg">>}.
{<<"version">>, <<"1.0.0">>}.
"#;
        let tar_data = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/publish", f.repo_key))
            .body(axum::body::Body::from(tar_data))
            .unwrap();
        let ((status, body), queued) =
            crate::util::bounded_archive::test_support::run_queued_behind_full_tenant(
                crate::util::bounded_archive::TenantKey::Repo(f.repo_id),
                tdh::send(f.router_with_auth(super::router()), req),
            )
            .await;
        f.teardown().await;
        assert!(queued, "the publish must have waited for a permit");
        assert!(
            status.is_success(),
            "a queued hex publish must succeed once a permit frees: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );
    }

    /// #4725: a hosted hex publish must queue a push sync task for a
    /// subscribed push peer, and a publish arriving as peer replication must
    /// not be fanned back out. Fails on `main` (nothing queued).
    #[tokio::test]
    async fn hex_publish_queues_push_sync_task_4725() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&f.pool, f.repo_id, "hex").await;

        let metadata = r#"{<<"name">>, <<"pushsync">>}.
{<<"version">>, <<"1.0.0">>}.
"#;
        let tar_data = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);
        let (status, body) = publish_hex(&f, tar_data).await;
        assert!(
            status.is_success(),
            "hex publish must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // A replicated publish (as the sync worker sends it) stores the
        // package but must not queue another task.
        let metadata = r#"{<<"name">>, <<"pushsync">>}.
{<<"version">>, <<"2.0.0">>}.
"#;
        let tar_data = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/publish", f.repo_key))
            .header("x-artifact-keeper-replication", "true")
            .body(axum::body::Body::from(tar_data))
            .unwrap();
        let (status, body) = tdh::send(f.router_with_auth(super::router()), req).await;
        assert!(
            status.is_success(),
            "replicated hex publish must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let queued = tdh::queued_push_paths(&f.pool, peer_id, f.repo_id).await;
        tdh::delete_push_peer(&f.pool, peer_id).await;
        f.teardown().await;
        assert_eq!(
            queued,
            vec!["pushsync/1.0.0/pushsync-1.0.0.tar".to_string()],
            "only the client publish queues a push task; the replicated one must not"
        );
    }

    /// #2904: a tarball whose CHECKSUM member is missing or malformed can never
    /// be served by the registry, so publish refuses it with 422 up front and
    /// leaves NOTHING behind: no artifacts row, no storage object, no event.
    /// Before, the bytes were stored and the row written, and every later
    /// `/packages/{name}` read failed with a 500.
    #[tokio::test]
    async fn test_hex_publish_rejects_tarball_without_usable_checksum_2904() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let metadata = r#"{<<"name">>, <<"nosum">>}.
{<<"version">>, <<"0.1.0">>}.
"#;
        let missing = build_tar(&[("metadata.config", metadata.as_bytes())]);
        let malformed = build_tar(&[
            ("CHECKSUM", b"not-a-valid-digest"),
            ("metadata.config", metadata.as_bytes()),
        ]);

        let mut events = f.state.event_bus.subscribe();
        let mut outcomes = Vec::new();
        for tar_data in [missing, malformed] {
            let (status, body) = publish_hex(&f, tar_data).await;
            outcomes.push((status, String::from_utf8_lossy(&body).into_owned()));
        }

        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("count artifacts");
        let stored = walkdir_file_count(&f.storage_dir);
        let emitted = std::iter::from_fn(|| events.try_recv().ok()).count();
        f.teardown().await;

        for (status, body) in &outcomes {
            assert_eq!(*status, StatusCode::UNPROCESSABLE_ENTITY, "body: {body}");
            assert!(body.contains("CHECKSUM"), "the 422 must say why: {body}");
        }
        assert_eq!(rows, 0, "a refused publish must not write an artifacts row");
        assert_eq!(stored, 0, "a refused publish must not store any bytes");
        assert_eq!(emitted, 0, "a refused publish must not emit any event");
    }

    /// Regular files under `dir`, recursively (0 when it does not exist).
    fn walkdir_file_count(dir: &std::path::Path) -> usize {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        entries
            .flatten()
            .map(|e| {
                let p = e.path();
                if p.is_dir() {
                    walkdir_file_count(&p)
                } else {
                    1
                }
            })
            .sum()
    }

    #[tokio::test]
    async fn test_hex_tarball_download_404_when_missing() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/missing-1.0.0.tar", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        f.teardown().await;
    }

    #[tokio::test]
    async fn test_hex_tarball_download_serves_local() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let repo = f.repo_info("local", None);
        tdh::seed_artifact(
            &f.state,
            &f.pool,
            &repo,
            "hex/jason/1.4.1/jason-1.4.1.tar",
            "jason/1.4.1/jason-1.4.1.tar",
            "jason",
            "1.4.1",
            "application/octet-stream",
            bytes::Bytes::from_static(b"hex-tar"),
            f.user_id,
        )
        .await;

        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/jason-1.4.1.tar", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"hex-tar");
        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Advertised-location conformance (#2657 class)
    //
    // The `build_hex_tarball_url` unit tests prove the builder emits a string;
    // only routing the URL the `/packages/{name}` document actually advertises
    // against the REAL router (mounted where `api::routes` nests it) proves a
    // hex client can fetch the published tarball. A wrongly-shaped or
    // wrongly-prefixed release `url` passes every builder test yet 404s on
    // `mix deps.get`.
    // -----------------------------------------------------------------------

    /// The hex routes mounted exactly where `api::routes` nests them. The
    /// advertised release `url` is root-absolute and carries the `/hex` prefix.
    fn mounted_router() -> Router<SharedState> {
        Router::new().nest("/hex", super::router())
    }

    /// Resolve an advertised URL against the document that carried it and return
    /// the path+query to request (dropping any fragment).
    fn resolve_advertised(document_url: &str, advertised: &str) -> String {
        let base = reqwest::Url::parse(document_url).expect("document url");
        let joined = base.join(advertised).expect("advertised url must resolve");
        joined[url::Position::BeforePath..url::Position::AfterQuery].to_string()
    }

    /// The tarball `url` the `/packages/{name}` document advertises (the JSON
    /// release resource a Virtual hex repo serves) must resolve against the real
    /// download route and serve the published tarball bytes. The advertised url
    /// carries the VIRTUAL repo key, so a client following it lands back on the
    /// same virtual repo, which serves the local member's bytes.
    #[tokio::test]
    async fn test_advertised_release_url_resolves_against_real_router() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (local_repo_id, _local_key, local_storage_dir) =
            tdh::create_repo(&pool, "local", "hex").await;
        let (virtual_repo_id, virtual_key, _virtual_storage_dir) =
            tdh::create_repo(&pool, "virtual", "hex").await;
        let state = tdh::build_state(pool.clone(), local_storage_dir.to_str().unwrap());

        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_repo_id)
        .bind(local_repo_id)
        .execute(&pool)
        .await
        .expect("link virtual member");
        // #3178: the virtual byte/metadata paths filter members by CALLER using
        // `require_visible`. This fixture is about resolution order, not
        // authorization, so publish the members -- `require_visible`
        // early-returns on a public repo. (Before #3178 the fixture passed
        // with private members because the predicate fell open for any
        // authenticated caller; that fail-open is the bug.) Authorization is
        // covered by `repositories::virtual_member_authz_tests`.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![local_repo_id])
            .execute(&pool)
            .await
            .expect("publish virtual members");

        let name = "jason";
        let version = "1.4.1";
        let tarball: &[u8] = b"hex-tarball-bytes-for-advertised-url";
        let local_repo =
            tdh::make_repo_info(local_repo_id, "local-hex", &local_storage_dir, "hex", None);
        tdh::seed_artifact(
            &state,
            &pool,
            &local_repo,
            &format!("hex/{name}/{version}/{name}-{version}.tar"),
            &format!("{name}/{version}/{name}-{version}.tar"),
            name,
            version,
            "application/octet-stream",
            bytes::Bytes::from_static(tarball),
            user_id,
        )
        .await;

        // Read the release `url` the package-info document advertises.
        let meta_path = format!("/hex/{virtual_key}/packages/{name}");
        let meta_doc_url = format!("http://ak.test{meta_path}");
        let (meta_status, meta_body) = tdh::send(
            tdh::router_anon(mounted_router(), state.clone()),
            tdh::get(meta_path),
        )
        .await;
        let meta: serde_json::Value = serde_json::from_slice(&meta_body).unwrap_or_default();
        let advertised = meta["releases"][0]["url"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        let (dl_status, dl_body) = if advertised.is_empty() {
            (StatusCode::NOT_FOUND, Bytes::new())
        } else {
            let path = resolve_advertised(&meta_doc_url, &advertised);
            tdh::send(
                tdh::router_anon(mounted_router(), state.clone()),
                tdh::get(path),
            )
            .await
        };

        tdh::cleanup(&pool, virtual_repo_id, user_id).await;
        tdh::cleanup(&pool, local_repo_id, user_id).await;

        assert_eq!(meta_status, StatusCode::OK, "package-info document");
        assert!(
            !advertised.is_empty(),
            "package-info must advertise a release url"
        );
        assert_eq!(
            dl_status,
            StatusCode::OK,
            "the advertised release url ({advertised}) must resolve, not 404"
        );
        assert_eq!(
            &dl_body[..],
            tarball,
            "the advertised release url must serve the published tarball bytes"
        );
    }

    #[tokio::test]
    async fn test_hex_package_info_404_when_missing() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let (status, _) =
            tdh::send(app, tdh::get(format!("/{}/packages/missing", f.repo_key))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        f.teardown().await;
    }

    #[tokio::test]
    async fn test_hex_publish_unauthenticated_401() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let app = f.router_anon(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/publish", f.repo_key))
            .body(axum::body::Body::from("data"))
            .unwrap();
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Shadowing-guard end-to-end tests (#973 / PR #974). These exercise
    // `virtual_local_owns_tarball_name` + `serve_virtual_tarball_local_only`
    // through the router, which the unit tests on the parser alone cannot.
    // -----------------------------------------------------------------------

    /// Virtual hex repo with a Local member that owns `phoenix`: a GET for
    /// `phoenix-1.0.0.tar` must serve the local bytes, NOT attempt an
    /// upstream proxy fetch. Without the shadowing guard, the request would
    /// either fall through to `resolve_virtual_download` and be served from
    /// the configured priority order (which may prefer Remote), or 404.
    #[tokio::test]
    async fn test_hex_tarball_virtual_shadowing_guard_serves_local() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (local_repo_id, _local_key, local_storage_dir) =
            tdh::create_repo(&pool, "local", "hex").await;
        let (virtual_repo_id, virtual_key, _virtual_storage_dir) =
            tdh::create_repo(&pool, "virtual", "hex").await;
        let state = tdh::build_state(pool.clone(), local_storage_dir.to_str().unwrap());

        // Link the local repo as a member of the virtual repo so the guard
        // sees a non-Remote member that owns the `phoenix` name.
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_repo_id)
        .bind(local_repo_id)
        .execute(&pool)
        .await
        .expect("link virtual member");
        // #3178: the virtual byte/metadata paths filter members by CALLER using
        // `require_visible`. This fixture is about resolution order, not
        // authorization, so publish the members -- `require_visible`
        // early-returns on a public repo. (Before #3178 the fixture passed
        // with private members because the predicate fell open for any
        // authenticated caller; that fail-open is the bug.) Authorization is
        // covered by `repositories::virtual_member_authz_tests`.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![local_repo_id])
            .execute(&pool)
            .await
            .expect("publish virtual members");

        let local_repo =
            tdh::make_repo_info(local_repo_id, "local-hex", &local_storage_dir, "hex", None);
        tdh::seed_artifact(
            &state,
            &pool,
            &local_repo,
            "hex/phoenix/1.0.0/phoenix-1.0.0.tar",
            "phoenix/1.0.0/phoenix-1.0.0.tar",
            "phoenix",
            "1.0.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"local-phoenix-bytes"),
            user_id,
        )
        .await;

        let app = tdh::router_anon(super::router(), state.clone());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/phoenix-1.0.0.tar", virtual_key)),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "guard must serve from local member");
        assert_eq!(&body[..], b"local-phoenix-bytes");

        tdh::cleanup(&pool, virtual_repo_id, user_id).await;
        tdh::cleanup(&pool, local_repo_id, user_id).await;
    }

    /// Virtual hex repo with no non-Remote members: the guard's
    /// `non_remote_ids.is_empty()` short-circuit must fire so the request
    /// falls through to the existing `try_remote_or_virtual_download`
    /// path. Without configured upstream, that yields a 404 rather than
    /// a 500 (which would indicate the guard accidentally errored).
    #[tokio::test]
    async fn test_hex_tarball_virtual_no_non_remote_members_passes_guard() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (virtual_repo_id, virtual_key, virtual_storage_dir) =
            tdh::create_repo(&pool, "virtual", "hex").await;
        let state = tdh::build_state(pool.clone(), virtual_storage_dir.to_str().unwrap());

        // Virtual repo has zero members. The guard should see an empty
        // non_remote_ids vec and short-circuit to Ok(false), then the
        // outer download path falls through to try_remote_or_virtual_download
        // which returns NOT_FOUND because there's no proxy service.
        let app = tdh::router_anon(super::router(), state.clone());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/nothing-1.0.0.tar", virtual_key)),
        )
        .await;

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "empty-members guard must return 404, not 500"
        );

        tdh::cleanup(&pool, virtual_repo_id, user_id).await;
    }

    // -----------------------------------------------------------------------
    // Registry-fact backfill (#2641 review)
    //
    // Artifacts published before registry-fact capture existed carry no
    // `inner_checksum`, so on any upgraded deployment the "fallback" path is
    // 100% of the data, not an edge case. These tests pin the two properties
    // that keep that from being a per-request tarball re-read on the global
    // ingest budget.
    // -----------------------------------------------------------------------

    /// Seed a hex artifact the way a pre-change publish left it: a real tarball
    /// in storage, a valid outer checksum, and NO recorded registry facts.
    async fn seed_pre_change_release(
        f: &tdh::Fixture,
        name: &str,
        version: &str,
    ) -> (Uuid, String) {
        let metadata =
            format!("{{<<\"name\">>,<<\"{name}\">>}}.\n{{<<\"version\">>,<<\"{version}\">>}}.\n");
        let tar = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);
        let repo = f.repo_info("local", None);
        let storage_key = format!("{name}-{version}.tar");
        let artifact_id = tdh::seed_artifact(
            &f.state,
            &f.pool,
            &repo,
            &storage_key,
            &storage_key,
            name,
            version,
            "application/octet-stream",
            bytes::Bytes::from(tar),
            f.user_id,
        )
        .await;

        // `seed_artifact` stores a placeholder checksum; the registry needs a
        // real 32-byte digest to advertise as `outer_checksum`.
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $1 WHERE id = $2")
            .bind("9c3091fb556d0b0aa0bd5df5a40466b1c18bac00538d0169a35e067598ff7456")
            .bind(artifact_id)
            .execute(&f.pool)
            .await
            .expect("set checksum");

        // Pre-change rows have no registry facts recorded.
        sqlx::query("DELETE FROM artifact_metadata WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&f.pool)
            .await
            .expect("clear metadata");

        (artifact_id, storage_key)
    }

    async fn recorded_inner_checksum(f: &tdh::Fixture, artifact_id: Uuid) -> Option<String> {
        let row: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT metadata FROM artifact_metadata WHERE artifact_id = $1")
                .bind(artifact_id)
                .fetch_optional(&f.pool)
                .await
                .expect("read metadata");
        row.and_then(|m| {
            m.get("inner_checksum")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
    }

    /// A pre-change release must resolve, and resolving it must WRITE BACK the
    /// facts so the tarball re-read happens once per artifact rather than once
    /// per request. Without this, every release of every package re-reads its
    /// tarball on every registry fetch, forever.
    #[tokio::test]
    async fn test_pre_change_release_backfills_registry_facts_on_first_read() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let (artifact_id, _) = seed_pre_change_release(&f, "oldpkg", "1.0.0").await;

        assert!(
            recorded_inner_checksum(&f, artifact_id).await.is_none(),
            "precondition: the seeded row must have no registry facts"
        );

        let app = f.router_anon(super::router());
        let (status, _) =
            tdh::send(app, tdh::get(format!("/{}/packages/oldpkg", f.repo_key))).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a pre-change release must still resolve"
        );

        assert_eq!(
            recorded_inner_checksum(&f, artifact_id).await.as_deref(),
            Some(REAL_CHECKSUM),
            "the first read must back-fill inner_checksum so later reads take the fast path"
        );

        // And the backfilled facts serve an identical response.
        let app = f.router_anon(super::router());
        let (status2, _) =
            tdh::send(app, tdh::get(format!("/{}/packages/oldpkg", f.repo_key))).await;
        assert_eq!(status2, StatusCode::OK, "the fast path must serve the same");

        f.teardown().await;
    }

    /// The read path must not draw on the INGEST budget. With every ingest
    /// permit held, a registry read of a pre-change release — the expensive
    /// path, which really does re-read the tarball — must still succeed.
    ///
    /// Before this change it shared the process-wide ingest semaphore, so ~8
    /// concurrent anonymous registry GETs could exhaust the budget that every
    /// format's publish path depends on and 503 uploads product-wide.
    #[tokio::test]
    async fn test_registry_read_does_not_consume_the_ingest_budget() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        // The ingest semaphore is process-wide; serialize against other tests
        // that touch it.
        let _lock = crate::util::bounded_archive::test_support::lock_singletons_async().await;
        let (artifact_id, _) = seed_pre_change_release(&f, "budgetpkg", "1.0.0").await;

        // Hold EVERY ingest permit, as a burst of concurrent publishes would.
        let mut held = Vec::new();
        while let Ok(g) = crate::util::bounded_archive::acquire_ingest_extraction() {
            held.push(g);
        }
        assert!(!held.is_empty(), "ingest budget must have had permits");
        assert!(
            crate::util::bounded_archive::acquire_ingest_extraction().is_err(),
            "precondition: the ingest budget is saturated"
        );

        let app = f.router_anon(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/packages/budgetpkg", f.repo_key))).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a registry read must not be shed by a saturated INGEST budget: {:?}",
            String::from_utf8_lossy(&body[..])
        );
        assert_eq!(
            recorded_inner_checksum(&f, artifact_id).await.as_deref(),
            Some(REAL_CHECKSUM),
            "the read really did take the tarball re-read path"
        );

        drop(held);
        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Same-second case-variant echo (#2641 review MUST-FIX)
    // -----------------------------------------------------------------------

    /// Drive `package_info` END-TO-END through the router against real rows
    /// and assert the name the signed payload echoes is the one `/names`
    /// advertises.
    ///
    /// This is the guard the pure-fold unit test above cannot be: that test
    /// derives both sides through `fold_spelling_winner`, so it holds by
    /// construction no matter what the handler does. This one seeds the exact
    /// divergence — two case variants inside the same whole second, with the
    /// fold's LOSING spelling ("Foo") the microsecond-newer row — so the
    /// handler's SQL (`ORDER BY created_at DESC` at microsecond precision)
    /// puts "Foo" first while the whole-second fold ties and picks "foo".
    /// Reverting the handler to trust the SQL first row (`artifacts.first()`)
    /// makes this test FAIL; routing through the shared fold makes it pass.
    #[tokio::test]
    async fn test_package_info_echo_matches_names_for_same_second_case_variants_db() {
        use prost::Message as _;
        use std::io::Read as _;

        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        seed_pre_change_release(&f, "foo", "1.0.0").await;
        seed_pre_change_release(&f, "Foo", "2.0.0").await;

        // Same whole second; "Foo" is newer by 400µs. Postgres timestamptz
        // keeps microseconds, so the handler's ORDER BY sees "Foo" first.
        let same_second = 1_750_000_000i64;
        for (spelling, micros) in [("foo", 100u32), ("Foo", 500u32)] {
            let stamp = chrono::DateTime::from_timestamp(same_second, micros * 1_000)
                .expect("valid seed timestamp");
            sqlx::query(
                "UPDATE artifacts SET created_at = $1 WHERE repository_id = $2 AND name = $3",
            )
            .bind(stamp)
            .bind(f.repo_id)
            .bind(spelling)
            .execute(&f.pool)
            .await
            .expect("pin created_at");
        }

        /// Gunzip a registry response body and return the `Signed` payload.
        fn signed_payload(body: &[u8]) -> Vec<u8> {
            let mut gz = flate2::read::GzDecoder::new(body);
            let mut raw = Vec::new();
            gz.read_to_end(&mut raw).expect("gunzip registry body");
            hex_registry::pb::signed::Signed::decode(raw.as_slice())
                .expect("decode Signed envelope")
                .payload
        }

        // What `/names` advertises for this group.
        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(app, tdh::get(format!("/{}/names", f.repo_key))).await;
        assert_eq!(status, StatusCode::OK, "/names must serve");
        let names = hex_registry::pb::names::Names::decode(signed_payload(&body).as_slice())
            .expect("decode Names payload");
        let advertised: Vec<&str> = names
            .packages
            .iter()
            .map(|p| p.name.as_str())
            .filter(|n| n.eq_ignore_ascii_case("foo"))
            .collect();
        assert_eq!(
            advertised,
            vec!["foo"],
            "/names must fold the same-second case variants to the byte-wise greater spelling"
        );

        // What `/packages/foo` echoes for the same group.
        let app = f.router_anon(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/packages/foo", f.repo_key))).await;
        assert_eq!(status, StatusCode::OK, "/packages/foo must serve");
        let pkg = hex_registry::pb::pkg::Package::decode(signed_payload(&body).as_slice())
            .expect("decode Package payload");
        assert_eq!(
            pkg.name, "foo",
            "/packages/{{name}} must echo the /names winner, not the SQL first row \
             (microsecond-newer \"Foo\") — the client rejects a mismatch as bad_repo_name"
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Case-variant release reconciliation (#2674)
    // -----------------------------------------------------------------------

    /// Seed a hex release row at an explicit `path` — a real tarball in
    /// storage, recorded with its real SHA-256 as the outer checksum (the
    /// download verifies the bytes against it, #4989) — the way
    /// legacy / generic-upload rows exist in the wild: the row's spelling can
    /// disagree in case with the fold-winner spelling the registry
    /// advertises. Returns the artifact id and the stored tarball bytes.
    async fn seed_release_at_path(
        f: &tdh::Fixture,
        name: &str,
        version: &str,
        path: &str,
    ) -> (Uuid, Vec<u8>) {
        let metadata =
            format!("{{<<\"name\">>,<<\"{name}\">>}}.\n{{<<\"version\">>,<<\"{version}\">>}}.\n");
        let tar = build_tar(&[
            ("CHECKSUM", REAL_CHECKSUM.as_bytes()),
            ("metadata.config", metadata.as_bytes()),
        ]);
        let repo = f.repo_info("local", None);
        let artifact_id = tdh::seed_artifact(
            &f.state,
            &f.pool,
            &repo,
            path,
            path,
            name,
            version,
            "application/octet-stream",
            bytes::Bytes::from(tar.clone()),
            f.user_id,
        )
        .await;
        let checksum = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&tar));
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $1 WHERE id = $2")
            .bind(checksum)
            .bind(artifact_id)
            .execute(&f.pool)
            .await
            .expect("set checksum");
        (artifact_id, tar)
    }

    /// Pin an artifact row's `created_at` to an exact instant so the tests
    /// control the `ORDER BY created_at DESC` winner and the spelling fold.
    async fn pin_created_at(f: &tdh::Fixture, artifact_id: Uuid, secs: i64, micros: u32) {
        let stamp =
            chrono::DateTime::from_timestamp(secs, micros * 1_000).expect("valid seed timestamp");
        sqlx::query("UPDATE artifacts SET created_at = $1 WHERE id = $2")
            .bind(stamp)
            .bind(artifact_id)
            .execute(&f.pool)
            .await
            .expect("pin created_at");
    }

    /// Gunzip a signed registry body and decode the `Package` payload.
    fn decode_package_payload(body: &[u8]) -> hex_registry::pb::pkg::Package {
        use prost::Message as _;
        use std::io::Read as _;
        let mut gz = flate2::read::GzDecoder::new(body);
        let mut raw = Vec::new();
        gz.read_to_end(&mut raw).expect("gunzip registry body");
        let signed = hex_registry::pb::signed::Signed::decode(raw.as_slice())
            .expect("decode Signed envelope");
        hex_registry::pb::pkg::Package::decode(signed.payload.as_slice())
            .expect("decode Package payload")
    }

    /// #2674 regression: a release contributed by a LOSING case-variant
    /// spelling is advertised under the fold winner's name, but its artifact
    /// is stored at the loser's path. Before the fix, `download_tarball`'s
    /// case-sensitive path lookup missed it and the advertised URL 404'd —
    /// the registry advertised a release the client could not download.
    #[tokio::test]
    async fn test_hex_case_variant_advertised_release_is_downloadable_db() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };

        // Loser spelling "Foo" owns 2.0.0 (older row); winner spelling "foo"
        // owns 1.0.0 on a strictly newer second, so the fold picks "foo".
        let (foo2_id, foo2_tar) =
            seed_release_at_path(&f, "Foo", "2.0.0", "Foo/2.0.0/Foo-2.0.0.tar").await;
        let (foo1_id, foo1_tar) =
            seed_release_at_path(&f, "foo", "1.0.0", "foo/1.0.0/foo-1.0.0.tar").await;
        // Unrelated package: must keep resolving to its own bytes.
        let (bar_id, bar_tar) =
            seed_release_at_path(&f, "bar", "1.0.0", "bar/1.0.0/bar-1.0.0.tar").await;
        pin_created_at(&f, foo2_id, 1_750_000_000, 0).await;
        pin_created_at(&f, foo1_id, 1_750_000_010, 0).await;
        pin_created_at(&f, bar_id, 1_750_000_020, 0).await;

        // The registry advertises the loser-contributed 2.0.0 under "foo".
        let app = f.router_anon(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/packages/foo", f.repo_key))).await;
        assert_eq!(status, StatusCode::OK, "/packages/foo must serve");
        let pkg = decode_package_payload(&body);
        assert_eq!(pkg.name, "foo");
        let versions: Vec<&str> = pkg.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(
            versions,
            vec!["1.0.0", "2.0.0"],
            "both spellings' releases are advertised under the winner"
        );

        // THE BUG: the advertised release must be downloadable.
        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/foo-2.0.0.tar", f.repo_key)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "an advertised release must be downloadable at the advertised name"
        );
        assert_eq!(
            &body[..],
            &foo2_tar[..],
            "the bytes must be the advertised row's tarball"
        );

        // Exact-spelling requests keep resolving to their own rows.
        for (uri, expected) in [
            (format!("/{}/tarballs/foo-1.0.0.tar", f.repo_key), &foo1_tar),
            (format!("/{}/tarballs/Foo-2.0.0.tar", f.repo_key), &foo2_tar),
            (format!("/{}/tarballs/bar-1.0.0.tar", f.repo_key), &bar_tar),
        ] {
            let app = f.router_anon(super::router());
            let (status, body) = tdh::send(app, tdh::get(uri.clone())).await;
            assert_eq!(status, StatusCode::OK, "{uri} must serve");
            assert_eq!(&body[..], &expected[..], "{uri} must serve its own row");
        }

        // The case-insensitive fallback must not invent matches.
        let app = f.router_anon(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/baz-1.0.0.tar", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "unknown package stays 404");

        f.teardown().await;
    }

    /// #2674: same-version case variants must collapse to ONE advertised
    /// release whose checksum belongs to the row the download actually
    /// serves. Before the fix the payload carried the version twice, with
    /// two different `outer_checksum`s, while `/versions` deduped to one —
    /// and the download could serve the row whose checksum was NOT
    /// advertised.
    #[tokio::test]
    async fn test_hex_same_version_case_variants_advertise_one_downloadable_release_db() {
        let Some(f) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };

        // foo/1.0.0 (oldest), Foo/1.0.0 (newer), foo/2.0.0 (newest — so the
        // fold winner stays "foo" even though the loser's 1.0.0 row is newer
        // than the winner's). The canonical-spelling row must win version
        // 1.0.0: it is the row the exact-spelling download for
        // `foo-1.0.0.tar` resolves.
        let (foo1_id, foo1_tar) =
            seed_release_at_path(&f, "foo", "1.0.0", "foo/1.0.0/foo-1.0.0.tar").await;
        let (big1_id, _) =
            seed_release_at_path(&f, "Foo", "1.0.0", "Foo/1.0.0/Foo-1.0.0.tar").await;
        let (foo2_id, _) =
            seed_release_at_path(&f, "foo", "2.0.0", "foo/2.0.0/foo-2.0.0.tar").await;
        pin_created_at(&f, foo1_id, 1_750_000_000, 0).await;
        pin_created_at(&f, big1_id, 1_750_000_010, 0).await;
        pin_created_at(&f, foo2_id, 1_750_000_020, 0).await;

        let app = f.router_anon(super::router());
        let (status, body) =
            tdh::send(app, tdh::get(format!("/{}/packages/foo", f.repo_key))).await;
        assert_eq!(status, StatusCode::OK, "/packages/foo must serve");
        let pkg = decode_package_payload(&body);
        assert_eq!(pkg.name, "foo");
        let versions: Vec<&str> = pkg.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(
            versions,
            vec!["1.0.0", "2.0.0"],
            "one release per version — no duplicate same-version entries"
        );
        assert_eq!(
            pkg.releases[0].outer_checksum,
            Some(<sha2::Sha256 as sha2::Digest>::digest(&foo1_tar).to_vec()),
            "the advertised 1.0.0 checksum must be the canonical-spelling row's"
        );

        // The download for the advertised name serves that same row, so the
        // advertised checksum matches the served bytes.
        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/foo-1.0.0.tar", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            &foo1_tar[..],
            "the served bytes must belong to the row whose checksum was advertised"
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #2658: a Remote hex repo's registry must stay an upstream pass-through
    // after its first artifact is cached. The old code gated the pass-through
    // on the local cache being empty, so the first successful `deps.get`
    // flipped /names, /versions and /packages/{name} to the plain-JSON arm,
    // which the hex client cannot gunzip — the repo worked exactly once.
    // -----------------------------------------------------------------------

    /// Distinctive stand-in for upstream's signed+gzipped protobuf registry
    /// bytes. The assertions only need to tell "upstream bytes passed
    /// through verbatim" apart from "locally rebuilt JSON".
    const UPSTREAM_SIGNED_REGISTRY: &[u8] = b"\x1f\x8b\x08upstream-signed-registry-bytes";

    #[tokio::test]
    async fn test_hex_remote_registry_stays_passthrough_after_first_cache_db() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "hex").await else {
            return;
        };

        let upstream = MockServer::start().await;
        for p in ["/versions", "/names", "/packages/phoenix"] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(UPSTREAM_SIGNED_REGISTRY)
                        .insert_header("content-type", "application/octet-stream"),
                )
                .mount(&upstream)
                .await;
        }
        let (state, _cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;

        let resources = [
            format!("/{}/versions", fx.repo_key),
            format!("/{}/names", fx.repo_key),
            format!("/{}/packages/phoenix", fx.repo_key),
        ];

        // Before anything is cached: all three registry resources pass
        // upstream's bytes through (the state the issue calls "works").
        for uri in &resources {
            let app = tdh::router_anon(super::router(), state.clone());
            let (status, body) = tdh::send(app, tdh::get(uri.clone())).await;
            assert_eq!(status, StatusCode::OK, "{uri} must serve pre-cache");
            assert_eq!(
                &body[..],
                UPSTREAM_SIGNED_REGISTRY,
                "{uri} must pass upstream bytes through pre-cache"
            );
        }

        // Cache one artifact, exactly as the first successful `deps.get`
        // would leave the repository.
        let repo = fx.repo_info("remote", Some(&upstream.uri()));
        tdh::seed_artifact(
            &state,
            &fx.pool,
            &repo,
            "hex/phoenix/1.7.0/phoenix-1.7.0.tar",
            "phoenix/1.7.0/phoenix-1.7.0.tar",
            "phoenix",
            "1.7.0",
            "application/octet-stream",
            bytes::Bytes::from_static(b"cached-tarball-bytes"),
            fx.user_id,
        )
        .await;

        // After caching: the registry must STILL be the upstream
        // pass-through, not a locally rebuilt JSON document (#2658).
        for uri in &resources {
            let app = tdh::router_anon(super::router(), state.clone());
            let (status, body) = tdh::send(app, tdh::get(uri.clone())).await;
            assert_eq!(status, StatusCode::OK, "{uri} must serve post-cache");
            assert_eq!(
                &body[..],
                UPSTREAM_SIGNED_REGISTRY,
                "{uri} must stay an upstream pass-through after the first artifact is cached (#2658)"
            );
        }

        // The cached tarball itself still serves from the local cache.
        let app = tdh::router_anon(super::router(), state.clone());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/tarballs/phoenix-1.7.0.tar", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "cached tarball must serve locally");
        assert_eq!(&body[..], b"cached-tarball-bytes");

        fx.teardown().await;
    }

    /// #3260: the Remote arms of `/packages/{name}`, `/names` and `/versions`
    /// and the Virtual arm of `/packages/{name}` forward upstream's signed
    /// registry bytes VERBATIM (see the #2658 pass-through contract above),
    /// so the upstream `Content-Encoding` must be re-declared (RFC 9110 §8.4)
    /// and `Content-Length` must describe the coded bytes actually sent
    /// (§8.6). Nothing on this path decodes (`http_client` disables every
    /// codec and advertises `Accept-Encoding: identity`), so before the fix
    /// `mix` received coded bytes labelled as plain.
    ///
    /// GZIP-coded upstream plus an uncoded control in the SAME fixture. The
    /// coding deliberately differs from the goproxy / rubygems arms' deflate:
    /// if every #3260 suite mounted one coding, pinning the production
    /// builder to that literal would leave them all green — which is exactly
    /// the hole `tdh::coded_fixture`'s doc comment was written about, and
    /// exactly the hole this suite originally shipped with.
    #[tokio::test]
    async fn test_hex_registry_forwards_upstream_content_encoding_verbatim_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "hex").await else {
            return;
        };
        let up = tdh::coded_and_plain_upstreams(
            "gzip",
            "application/octet-stream",
            b"hex-registry-3260 ",
        )
        .await;

        // fx repo = the coded Remote (Remote-arm probes); a second coded
        // Remote wrapped by a Virtual (Virtual-arm probe); a plain Remote +
        // Virtual pair as the uncoded control.
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &up.coded_mock.uri()).await;
        let (coded_member_id, _cm_key, virt_coded_id, virt_coded_key) =
            tdh::create_remote_and_virtual(&fx.pool, "hex", &up.coded_mock.uri()).await;
        let (plain_id, plain_key, virt_plain_id, virt_plain_key) =
            tdh::create_remote_and_virtual(&fx.pool, "hex", &up.plain_mock.uri()).await;

        // Remote arms: all three registry resources.
        for resource in ["packages/pkg3260", "names", "versions"] {
            let uri = format!("/{}/{}", fx.repo_key, resource);
            let (body, headers) =
                tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
            up.assert_coded_forward(&headers, &body, &format!("remote {resource}"));
        }

        // Virtual arm: `/packages/{name}` pass 3 (`resolve_virtual_metadata`).
        let uri = format!("/{}/packages/pkg3260", virt_coded_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_coded_forward(&headers, &body, "virtual packages (cold, Pass 2)");

        // Controls: uncoded upstream through the Remote and Virtual arms.
        for (key, resource, what) in [
            (&plain_key, "packages/pkg3260", "control remote packages"),
            (&plain_key, "names", "control remote names"),
            (
                &virt_plain_key,
                "packages/pkg3260",
                "control virtual packages",
            ),
        ] {
            let uri = format!("/{}/{}", key, resource);
            let (body, headers) =
                tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
            up.assert_plain_forward(&headers, &body, what);
        }

        for id in [virt_coded_id, coded_member_id, virt_plain_id, plain_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
    }

    /// #6426: through a Virtual, `/packages/{name}` answers a member that
    /// could not answer (here its upstream is unreachable) with 503 +
    /// `Retry-After`, and a member whose upstream does not have the package
    /// with 404. Both answered 404 before.
    #[tokio::test]
    async fn test_virtual_package_walk_answers_member_outage_with_503_6426() {
        let Some(fx) = tdh::Fixture::setup("remote", "hex").await else {
            return;
        };
        let missing = wiremock::MockServer::start().await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &missing.uri()).await;
        let (dead_id, _, dead_virt, dead_key) =
            tdh::create_remote_and_virtual(&fx.pool, "hex", "http://127.0.0.1:1").await;
        let (miss_id, _, miss_virt, miss_key) =
            tdh::create_remote_and_virtual(&fx.pool, "hex", &missing.uri()).await;
        let mut got = Vec::new();
        for key in [&dead_key, &miss_key] {
            let app = tdh::router_anon(super::router(), state.clone());
            let uri = format!("/{key}/packages/nopkg6426");
            got.push(tdh::send_with_headers(app, tdh::get(uri)).await);
        }
        for id in [dead_virt, dead_id, miss_virt, miss_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
        assert_eq!(
            got[0].0,
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable member"
        );
        assert!(
            got[0].2.contains_key("retry-after"),
            "503 carries Retry-After"
        );
        assert_eq!(
            got[1].0,
            StatusCode::NOT_FOUND,
            "a member that does not have it"
        );
    }

    /// #3281: the Virtual arm of `package_info` (pass 3,
    /// `resolve_virtual_metadata`) forwards the member's signed registry blob
    /// verbatim and must serve the member's own `Content-Type` — the Remote
    /// arm of the same endpoint already does — keeping the `application/json`
    /// literal only for a member that declares none. Before the fix a `mix`
    /// client got the member's protobuf labelled `application/json`.
    #[tokio::test]
    async fn test_hex_virtual_packages_forwards_member_content_type_3281_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "hex").await else {
            return;
        };
        let rig = tdh::setup_ct_3281_rig(&fx, "hex", b"hex-registry-blob-3281").await;
        rig.assert_member_ct_forwarded(
            super::router(),
            |key| format!("/{key}/packages/pkg3281"),
            "application/json",
            "hex virtual packages",
        )
        .await;
        rig.cleanup(&fx.pool).await;
        fx.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod db_cov_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // Exercises the DB-query happy paths so the sweep's db_err/db_status
    // call-site lines are covered by cargo llvm-cov --lib (#2083).
    #[tokio::test]
    async fn test_hex_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/packages/name"),
            format!("/{k}/names"),
            format!("/{k}/versions"),
            format!("/{k}/tarballs/name-1.0.0.tar"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }

    /// A hosted registry is signed by an RSA-4096 key, and its resources
    /// verify with SHA-512 against the key `/public_key` serves (#6814)
    #[tokio::test]
    async fn test_hosted_registry_is_signed_by_a_4096_bit_key_6814() {
        use crate::formats::hex_registry::pb::signed::Signed;
        use prost::Message;
        use rsa::pkcs8::DecodePublicKey;
        use rsa::signature::Verifier;
        use rsa::traits::PublicKeyParts;

        let Some(fx) = tdh::Fixture::setup("local", "hex").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let (status, names) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{k}/names")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let (status, pem) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{k}/public_key")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        fx.teardown().await;

        let public = rsa::RsaPublicKey::from_public_key_pem(std::str::from_utf8(&pem).unwrap())
            .expect("served public key");
        assert_eq!(public.n().bits(), 4096);

        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&names[..]), &mut raw)
            .expect("gunzip /names");
        let signed = Signed::decode(&raw[..]).expect("Signed envelope");
        let signature = signed.signature.expect("signature");
        rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(public)
            .verify(
                &signed.payload,
                &rsa::pkcs1v15::Signature::try_from(signature.as_slice()).unwrap(),
            )
            .expect("/names verifies against /public_key");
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

    /// #7237: upstream re-dates the registry resources on every release, so
    /// on main one young release held them. The young tarball stays held
    #[tokio::test]
    async fn age_policy_serves_hex_listings_and_holds_the_young_tarball_7237() {
        tdh::assert_age_policy_statuses(
            "hex",
            super::router,
            vec![
                file("names", b"signed names", true),
                file("versions", b"signed versions", true),
                file("packages/jason", b"signed package", true),
                file("tarballs/jason-1.4.0.tar", b"young tarball", true),
            ],
            &[
                ("names", StatusCode::OK),
                ("versions", StatusCode::OK),
                ("packages/jason", StatusCode::OK),
                ("tarballs/jason-1.4.0.tar", StatusCode::CONFLICT),
            ],
        )
        .await;
    }
}
